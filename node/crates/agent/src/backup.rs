//! Takes a snapshot of etcd on the operator's order, seals it to the site's
//! recovery key, and sends it where the order says (docs/self-managed.md,
//! "Backup and restore").
//!
//! Only control-plane nodes can reach etcd, so this is done here, as removing
//! a member is. The operator holds the buckets' credentials and gives this
//! node only a URL that takes one upload. The recovery key comes from this
//! node's own signed machine config, never from the order: whoever can write
//! the order can't have a snapshot sealed to a key of their own, and so do
//! the site's backup servers, so they can't have it sent to a server of
//! their own either.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_recovery::backup::Sealer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use x509_cert::Certificate as X509;
use x509_cert::der::{DecodePem, Encode};

use crate::handover::hex;
use crate::{Result, etcd, log};

/// Where a snapshot is kept while it's sent. /var is encrypted, and it's
/// sealed anyway.
const DIR: &str = "/var/lib/crucible/backup";
/// A snapshot of a large etcd takes a while, and so does sending it.
const PATIENCE: Duration = Duration::from_secs(25 * 60);
/// What's left of the order's time once the snapshot is sent, to report it:
/// the operator ignores a report that comes after `before`.
const MARGIN: Duration = Duration::from_secs(60);
const SHA256: usize = 32;

/// What internal/controller/backup.go orders: v1alpha1.BackupOrder.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Order {
    pub id: String,
    pub cluster: String,
    #[serde(default)]
    pub time: String,
    pub before: u64,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub location: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub ca_bundle: String,
    /// Every server in the machine config's backupServers, in place of a URL.
    #[serde(default)]
    pub site_servers: bool,
}

/// What the node's signed machine config says about its snapshots.
#[derive(Clone, Debug, Default)]
pub struct Setup {
    /// The site's recovery key, which they're sealed to.
    pub recovery_key: Option<String>,
    /// The backup servers' URLs and public keys.
    pub servers: Vec<(String, String)>,
}

/// What it answers: v1alpha1.BackupReport.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub id: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub revision: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub size: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<String, String>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// What's in the clear at the start of a snapshot: internal/backup's Header.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Header<'a> {
    cluster: &'a str,
    node: &'a str,
    machine: &'a str,
    id: &'a str,
    time: &'a str,
    #[serde(skip_serializing_if = "is_zero")]
    revision: i64,
    ca_hash: String,
}

/// The order being carried out, or the last one, so that it's done once.
static TAKEN: Mutex<Option<String>> = Mutex::new(None);

/// Carries out an order in a thread of its own, unless it's under way or
/// done. `answer` reports how it went.
pub fn start(order: Order, setup: Setup, node: String, machine: String, answer: impl FnOnce(Report) + Send + 'static) {
    {
        let mut taken = TAKEN.lock().unwrap_or_else(|e| e.into_inner());
        if taken.as_deref() == Some(&order.id) {
            return;
        }
        *taken = Some(order.id.clone());
    }
    let spawned = std::thread::Builder::new().name("backup".into()).spawn(move || {
        log(&format!("taking snapshot {} of etcd", order.id));
        let report = take(&order, &setup, &node, &machine);
        if report.error.is_empty() {
            log(&format!("took snapshot {} of etcd: {} bytes, sent to {:?}", order.id, report.size, report.targets));
        } else {
            log(&format!("can't take snapshot {} of etcd: {}", order.id, report.error));
        }
        answer(report);
    });
    if let Err(e) = spawned {
        log(&format!("can't start taking a snapshot: {e}"));
    }
}

fn take(order: &Order, setup: &Setup, node: &str, machine: &str) -> Report {
    let mut report = Report { id: order.id.clone(), ..Report::default() };
    let file = Path::new(DIR).join(format!("{}.backup", order.id.replace(['/', '.'], "_")));
    let taken = (|| -> Result<(i64, i64)> {
        let recovery_key =
            setup.recovery_key.as_deref().ok_or("the machine config has no recoveryKey to seal it to")?;
        let (revision, learner) = status()?;
        if learner {
            return Err("this node's etcd member is a learner, which may be behind".into());
        }
        let keys = keys()?;
        let header = Header {
            cluster: &order.cluster,
            node,
            machine,
            id: &order.id,
            time: &order.time,
            revision,
            ca_hash: ca_hash(&keys["ca.crt"])?,
        };
        fs::create_dir_all(DIR)?;
        let size = write(&file, recovery_key, &serde_json::to_vec(&header)?, &keys)?;
        Ok((revision, size))
    })();
    match taken {
        Ok((revision, size)) => {
            report.revision = revision;
            report.size = size;
            match time_left(order.before, SystemTime::now()) {
                Ok(left) => report.targets = to_targets(&file, &order.targets, &setup.servers, left),
                Err(e) => report.error = e.to_string(),
            }
        }
        Err(e) => report.error = e.to_string(),
    }
    let _ = fs::remove_file(&file);
    report
}

/// etcd's revision, and whether this member is a learner.
fn status() -> Result<(i64, bool)> {
    let etcd = etcd::client(Duration::from_secs(15))?;
    let mut answer = etcd::post(&etcd, &format!("{}/v3/maintenance/status", etcd::ETCD), &json!({}))?;
    let status: Value = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
    Ok((number(&status["header"]["revision"]).unwrap_or(0), status["isLearner"].as_bool().unwrap_or(false)))
}

/// The gateway writes 64-bit integers as strings.
fn number(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}

fn keys() -> Result<BTreeMap<String, String>> {
    crate::handover::read_keys()
}

/// As in kubeadm's caCertHashes.
pub(crate) fn ca_hash(pem: &str) -> Result<String> {
    let public = X509::from_pem(pem)?.tbs_certificate().subject_public_key_info().to_der()?;
    Ok(format!("sha256:{}", hex(&Sha256::digest(&public))))
}

/// Seals the cluster's keys and etcd's snapshot into the file, and returns
/// its size. In the sealed part: the keys' length, 4 bytes big-endian, the
/// keys as JSON, and etcd's snapshot with the SHA-256 that etcd appends.
fn write(file: &Path, recovery_key: &str, header: &[u8], keys: &BTreeMap<String, String>) -> Result<i64> {
    let out = BufWriter::new(File::create(file)?);
    let mut sealer = Sealer::new(out, recovery_key, header)?;
    let keys = serde_json::to_vec(keys)?;
    sealer.write_all(&u32::try_from(keys.len())?.to_be_bytes())?;
    sealer.write_all(&keys)?;
    let etcd = etcd::client(PATIENCE)?;
    let answer = etcd::post(&etcd, &format!("{}/v3/maintenance/snapshot", etcd::ETCD), &json!({}))?;
    snapshot(BufReader::new(answer.into_body().into_reader()), &mut sealer)?;
    sealer.finish()?.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    Ok(i64::try_from(fs::metadata(file)?.len())?)
}

/// Copies the gateway's stream of snapshot messages, one JSON object to a
/// line, and checks the SHA-256 that etcd sends last against what came
/// before it.
pub(crate) fn snapshot(stream: impl BufRead, out: &mut impl Write) -> Result<u64> {
    let mut hash = Sha256::new();
    // The last 32 bytes so far, which may be the hash.
    let mut tail: Vec<u8> = Vec::with_capacity(2 * SHA256);
    let mut total = 0u64;
    for line in stream.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = serde_json::from_str(&line)?;
        if let Some(error) = message.get("error") {
            return Err(format!("etcd: {}", error["message"].as_str().unwrap_or("it failed")).into());
        }
        let blob = message["result"]["blob"].as_str().unwrap_or_default();
        let blob = STANDARD.decode(blob)?;
        out.write_all(&blob)?;
        total += blob.len() as u64;
        tail.extend_from_slice(&blob);
        if tail.len() > SHA256 {
            let hashed = tail.len() - SHA256;
            hash.update(&tail[..hashed]);
            tail.drain(..hashed);
        }
    }
    if tail.len() < SHA256 || hash.finalize()[..] != tail[..] {
        return Err("etcd's snapshot doesn't match its hash: it may be cut short".into());
    }
    Ok(total)
}

/// How long sending may take, so the report comes before the order's
/// `before`, a time in seconds since the epoch.
fn time_left(before: u64, now: SystemTime) -> Result<Duration> {
    let now = now.duration_since(UNIX_EPOCH)?.as_secs();
    let left = Duration::from_secs(before.saturating_sub(now)).saturating_sub(MARGIN);
    if left.is_zero() {
        return Err("the order's time ran out before the snapshot could be sent".into());
    }
    Ok(left.min(PATIENCE))
}

/// Sends the file to every target at once, each within `left`: one after
/// another, a large snapshot to a few targets would take longer than the
/// order lasts.
fn to_targets(
    file: &Path,
    targets: &[Target],
    servers: &[(String, String)],
    left: Duration,
) -> BTreeMap<String, String> {
    std::thread::scope(|scope| {
        let sending: Vec<_> = targets
            .iter()
            .map(|target| {
                let sent = scope.spawn(move || {
                    if target.site_servers {
                        return to_site_servers(file, servers, left);
                    }
                    let sent = send(file, target, left).map_err(|e| e.to_string()).err().unwrap_or_default();
                    vec![(target.location.clone(), sent)]
                });
                (target, sent)
            })
            .collect();
        sending
            .into_iter()
            .flat_map(|(target, sent)| {
                let name = if target.site_servers { "siteServers" } else { &target.location };
                sent.join().unwrap_or_else(|_| vec![(name.to_string(), "sending it panicked".into())])
            })
            .collect()
    })
}

/// Sends the file to every backup server at once, each of which is a target
/// of its own: `site:` and the server's address, then where it keeps it.
fn to_site_servers(file: &Path, servers: &[(String, String)], left: Duration) -> Vec<(String, String)> {
    if servers.is_empty() {
        return vec![("siteServers".into(), "the machine config names no backupServers".into())];
    }
    let digest = match digest(file) {
        Ok(digest) => digest,
        Err(e) => return vec![("siteServers".into(), e.to_string())],
    };
    let digest = &digest;
    std::thread::scope(|scope| {
        let sending: Vec<_> = servers
            .iter()
            .map(|(url, key)| {
                let server = format!("site:{}", url.trim_start_matches("http://").trim_end_matches('/'));
                // The error isn't Send, so it comes back as a string.
                let sent = scope.spawn(move || {
                    crucible_attest::send_backup(url, key, file, digest, left, log).map_err(|e| e.to_string())
                });
                (server, sent)
            })
            .collect();
        sending
            .into_iter()
            .map(|(server, sent)| match sent.join() {
                Ok(Ok(location)) => (format!("{server}/{location}"), String::new()),
                Ok(Err(e)) => (server, e),
                Err(_) => (server, "sending it panicked".into()),
            })
            .collect()
    })
}

fn digest(file: &Path) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut f = BufReader::with_capacity(1 << 20, File::open(file)?);
    loop {
        let read = f.fill_buf()?;
        if read.is_empty() {
            return Ok(hash.finalize().into());
        }
        hash.update(read);
        let n = read.len();
        f.consume(n);
    }
}

/// Uploads the file with the URL the operator presigned.
fn send(file: &Path, target: &Target, left: Duration) -> Result<()> {
    let mut tls = TlsConfig::builder();
    if !target.ca_bundle.is_empty() {
        let certs = pem_certificates(&target.ca_bundle)?;
        tls = tls.root_certs(RootCerts::new_with_certs(&certs));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(left))
        .max_redirects(0)
        .proxy(None)
        .tls_config(tls.build())
        .build()
        .into();
    agent.put(&target.url).send(File::open(file)?)?;
    Ok(())
}

fn pem_certificates(bundle: &str) -> Result<Vec<Certificate<'static>>> {
    let mut certs = Vec::new();
    for block in bundle.split_inclusive("-----END CERTIFICATE-----") {
        if block.contains("-----BEGIN CERTIFICATE-----") {
            certs.push(Certificate::from_pem(block.trim().as_bytes())?.to_owned());
        }
    }
    if certs.is_empty() {
        return Err("the CA bundle has no certificate".into());
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As for images: the orders' loop and the agent's API both start a
    /// snapshot here.
    #[test]
    fn a_snapshot_ordered_twice_is_taken_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let answers = Arc::new(AtomicUsize::new(0));
        let given = |id: &str| {
            let answers = answers.clone();
            let order =
                Order { id: id.into(), cluster: "c".into(), time: String::new(), before: u64::MAX, targets: vec![] };
            // No recovery key: it fails at once, before etcd.
            start(order, Setup::default(), "cp1".into(), "m".into(), move |_| {
                answers.fetch_add(1, Ordering::SeqCst);
            });
        };
        given("b1");
        given("b1");
        let deadline = Instant::now() + Duration::from_secs(10);
        while answers.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        given("b1");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(answers.load(Ordering::SeqCst), 1, "it was taken more than once");
    }

    fn message(blob: &[u8], remaining: usize) -> String {
        json!({"result": {"remaining_bytes": remaining.to_string(), "blob": STANDARD.encode(blob)}}).to_string()
    }

    #[test]
    fn copies_a_snapshot_that_matches_its_hash() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 253) as u8).collect();
        let sum = Sha256::digest(&data);
        let mut stream = String::new();
        for piece in data.chunks(32 * 1024) {
            stream += &message(piece, 0);
            stream += "\n";
        }
        stream += &message(&sum, 0);
        let mut out = Vec::new();
        assert_eq!(snapshot(stream.as_bytes(), &mut out).unwrap(), data.len() as u64 + 32);
        assert_eq!(&out[..data.len()], &data[..]);
        assert_eq!(&out[data.len()..], &sum[..]);

        // Without its last message, the hash isn't there.
        let cut = stream.rsplit_once('\n').unwrap().0;
        assert!(snapshot(cut.as_bytes(), &mut Vec::new()).is_err());
        let error = r#"{"error":{"grpc_code":14,"message":"etcdserver: too many requests"}}"#;
        let failed = snapshot(format!("{}\n{error}\n", message(&data[..10], 0)).as_bytes(), &mut Vec::new());
        assert!(failed.unwrap_err().to_string().contains("too many requests"));
    }

    #[test]
    fn reads_an_order() {
        let order: Order = serde_json::from_str(
            r#"{"id":"20270101T000000Z","cluster":"hub","time":"2027-01-01T00:00:00Z","before":1798763400,
                "targets":[{"location":"s3://b/hub/20270101T000000Z.backup","url":"https://s3.example/b?X-Amz-Signature=1"}]}"#,
        )
        .unwrap();
        assert_eq!(order.targets[0].ca_bundle, "");
        assert!(!order.targets[0].site_servers);
        let site: Target = serde_json::from_str(r#"{"location":"siteServers","siteServers":true}"#).unwrap();
        assert!(site.site_servers && site.url.is_empty());

        // Without servers in the machine config, the target says so.
        let targets = to_targets(Path::new("/nonexistent"), &[site], &[], PATIENCE);
        assert_eq!(targets["siteServers"], "the machine config names no backupServers");
        let report = Report {
            id: order.id,
            size: 10,
            targets: BTreeMap::from([(order.targets[0].location.clone(), String::new())]),
            ..Report::default()
        };
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"id":"20270101T000000Z","size":10,"targets":{"s3://b/hub/20270101T000000Z.backup":""}}"#
        );
    }

    #[test]
    fn sends_within_the_orders_time() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(time_left(1_000_000 + 3600, now).unwrap(), PATIENCE, "never longer than PATIENCE");
        assert_eq!(time_left(1_000_000 + 600, now).unwrap(), Duration::from_secs(540), "less MARGIN");
        assert!(time_left(1_000_000 + 60, now).is_err());
        assert!(time_left(999_000, now).is_err(), "it's past");
    }

    #[test]
    fn hashes_a_ca_as_kubeadm_does() {
        let ca = crate::ca::Ca::make(std::time::SystemTime::now()).unwrap();
        let hash = ca_hash(&ca.certificate).unwrap();
        let mut keys = crate::handover::Keys::new();
        for name in crate::handover::FILES {
            keys.insert(name.to_string(), String::new());
        }
        keys.insert("ca.crt".into(), ca.certificate.clone());
        // What handover checks a CA against.
        assert!(hash.starts_with("sha256:") && hash.len() == 7 + 64);
        assert_eq!(pem_certificates(&format!("{}{}", ca.certificate, ca.certificate)).unwrap().len(), 2);
        assert!(pem_certificates("nothing").is_err());
    }
}
