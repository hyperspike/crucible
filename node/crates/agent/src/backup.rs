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
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_recovery::backup::Sealer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use x509_cert::Certificate as X509;
use x509_cert::der::{DecodePem, Encode};

use crate::handover::{FILES, PKI, hex};
use crate::{Result, etcd, log};

/// Where a snapshot is kept while it's sent. /var is encrypted, and it's
/// sealed anyway.
const DIR: &str = "/var/lib/crucible/backup";
/// A snapshot of a large etcd takes a while, and so does sending it.
const PATIENCE: Duration = Duration::from_secs(25 * 60);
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
            for target in &order.targets {
                if target.site_servers {
                    to_site_servers(&file, &setup.servers, &mut report.targets);
                    continue;
                }
                let sent = send(&file, target).map_err(|e| e.to_string()).err().unwrap_or_default();
                report.targets.insert(target.location.clone(), sent);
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
    FILES
        .iter()
        .map(|name| {
            let path = Path::new(PKI).join(name);
            Ok((name.to_string(), fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?))
        })
        .collect()
}

/// As in kubeadm's caCertHashes.
fn ca_hash(pem: &str) -> Result<String> {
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
fn snapshot(stream: impl BufRead, out: &mut impl Write) -> Result<u64> {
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

/// Sends the file to every backup server, each of which is a target of its
/// own: `site:` and the server's address, then where it keeps it.
fn to_site_servers(file: &Path, servers: &[(String, String)], targets: &mut BTreeMap<String, String>) {
    if servers.is_empty() {
        targets.insert("siteServers".into(), "the machine config names no backupServers".into());
        return;
    }
    let digest = match digest(file) {
        Ok(digest) => digest,
        Err(e) => {
            targets.insert("siteServers".into(), e.to_string());
            return;
        }
    };
    for (url, key) in servers {
        let server = format!("site:{}", url.trim_start_matches("http://").trim_end_matches('/'));
        match crucible_attest::send_backup(url, key, file, &digest, PATIENCE, log) {
            Ok(location) => targets.insert(format!("{server}/{location}"), String::new()),
            Err(e) => targets.insert(server, e.to_string()),
        };
    }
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
fn send(file: &Path, target: &Target) -> Result<()> {
    let mut tls = TlsConfig::builder();
    if !target.ca_bundle.is_empty() {
        let certs = pem_certificates(&target.ca_bundle)?;
        tls = tls.root_certs(RootCerts::new_with_certs(&certs));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(PATIENCE))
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
        let mut targets = BTreeMap::new();
        to_site_servers(Path::new("/nonexistent"), &[], &mut targets);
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
    fn hashes_a_ca_as_kubeadm_does() {
        let ca = crate::ca::Ca::make(std::time::SystemTime::now()).unwrap();
        let hash = ca_hash(&ca.certificate).unwrap();
        let mut keys = crate::handover::Keys::new();
        for name in FILES {
            keys.insert(name.to_string(), String::new());
        }
        keys.insert("ca.crt".into(), ca.certificate.clone());
        // What handover checks a CA against.
        assert!(hash.starts_with("sha256:") && hash.len() == 7 + 64);
        assert_eq!(pem_certificates(&format!("{}{}", ca.certificate, ca.certificate)).unwrap().len(), 2);
        assert!(pem_certificates("nothing").is_err());
    }
}
