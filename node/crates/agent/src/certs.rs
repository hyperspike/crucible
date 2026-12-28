//! Renews kubeadm's certificates on a control-plane node, on the operator's
//! order, and says on every node when its certificates run out
//! (docs/self-managed.md, "Certificate renewal").
//!
//! kubeadm renews them only on an upgrade, and they last a year. Renewing
//! restarts the control plane's static pods, so the operator orders one node
//! at a time, and this restarts one pod at a time.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use x509_cert::Certificate;
use x509_cert::der::DecodePem;

use crate::{Result, etcd, kubeadm, log};

const KUBERNETES: &str = "/etc/kubernetes";
/// What kubelet runs static pods from. It watches only this directory.
const MANIFESTS: &str = "manifests";
/// Where a manifest waits while its pod is stopped: beside the directory, so
/// kubelet doesn't run it, and on the same file system, so it moves at once.
const ASIDE: &str = "crucible-renewing";
/// kubelet rotates it itself, on every node.
const KUBELET: &str = "/var/lib/kubelet/pki/kubelet-client-current.pem";
/// What `kubeadm certs renew all` renews, under /etc/kubernetes.
const CERTIFICATES: [&str; 7] = [
    "pki/apiserver.crt",
    "pki/apiserver-kubelet-client.crt",
    "pki/apiserver-etcd-client.crt",
    "pki/front-proxy-client.crt",
    "pki/etcd/server.crt",
    "pki/etcd/peer.crt",
    "pki/etcd/healthcheck-client.crt",
];
/// Kubeconfigs with a certificate of their own in them. kubelet.conf points at
/// the file kubelet rotates instead.
const KUBECONFIGS: [&str; 4] = ["admin.conf", "super-admin.conf", "controller-manager.conf", "scheduler.conf"];

/// The static pods, in the order they're restarted, with where each says it's
/// healthy. etcd comes first: the others need it.
const PODS: [(&str, &str); 4] = [
    ("etcd", "http://127.0.0.1:2381/health"),
    ("kube-apiserver", "https://127.0.0.1:6443/livez"),
    ("kube-controller-manager", "https://127.0.0.1:10257/healthz"),
    ("kube-scheduler", "https://127.0.0.1:10259/livez"),
];
const STOP: Duration = Duration::from_secs(120);
const START: Duration = Duration::from_secs(300);

/// With less than this left and no order, a control-plane node renews by
/// itself: no API server may be left to order it.
pub const ALONE: Duration = Duration::from_secs(24 * 60 * 60);

/// The earliest certificate on the node, as the operator reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Expiry {
    /// RFC 3339.
    pub time: String,
    pub file: String,
    #[serde(skip)]
    pub unix: u64,
}

/// An order to renew: crucible.hyperspike.io/renew-certificates.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Order {
    pub id: String,
    /// When it runs out, in Unix time.
    pub before: u64,
}

/// The answer: crucible.hyperspike.io/renewed-certificates.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub id: String,
    /// The new earliest expiry, RFC 3339.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expires: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// The earliest of the certificates a renewal renews, on a control-plane
/// node; on a worker, which has none of them, kubelet's. A control-plane
/// node's own kubelet certificate is left out: `kubeadm certs renew` doesn't
/// move it, so with it in, the earliest might never move however often the
/// operator ordered a renewal. If its rotation fails, kubelet stops talking
/// to the API server and the node goes NotReady, which shows anyway.
pub fn earliest() -> Result<Option<Expiry>> {
    earliest_in(Path::new(KUBERNETES), Path::new(KUBELET))
}

fn earliest_in(root: &Path, kubelet: &Path) -> Result<Option<Expiry>> {
    let mut found: Vec<Expiry> = Vec::new();
    for name in CERTIFICATES {
        if let Some(pem) = read(&root.join(name))? {
            found.push(expiry(name.into(), &pem)?);
        }
    }
    for name in KUBECONFIGS {
        if let Some(config) = read(&root.join(name))?
            && let Some(pem) = embedded(&String::from_utf8_lossy(&config))
        {
            found.push(expiry(name.into(), &pem)?);
        }
    }
    if found.is_empty()
        && let Some(pem) = read(kubelet)?
    {
        found.push(expiry(kubelet.display().to_string(), &pem)?);
    }
    Ok(found.into_iter().min_by_key(|e| e.unix))
}

/// When the first certificate in a PEM file runs out.
fn expiry(file: String, pem: &[u8]) -> Result<Expiry> {
    let certificate = Certificate::from_pem(first_certificate(pem).ok_or(format!("{file} has no certificate"))?)
        .map_err(|e| format!("{file}: {e}"))?;
    let after = certificate.tbs_certificate().validity().not_after;
    Ok(Expiry { time: after.to_date_time().to_string(), file, unix: after.to_unix_duration().as_secs() })
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// The first certificate of a PEM file that may hold a key as well, as
/// kubelet's does.
fn first_certificate(pem: &[u8]) -> Option<&[u8]> {
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let start = pem.windows(27).position(|w| w == b"-----BEGIN CERTIFICATE-----")?;
    let end = start + pem[start..].windows(END.len()).position(|w| w == END)? + END.len();
    Some(&pem[start..end])
}

/// A kubeconfig's client-certificate-data, which kubeadm writes for its one
/// user. It's YAML, but kubeadm writes each key on a line of its own.
fn embedded(config: &str) -> Option<Vec<u8>> {
    let value = config.lines().find_map(|l| l.trim().strip_prefix("client-certificate-data:"))?;
    STANDARD.decode(value.trim()).ok()
}

/// The order being carried out, or the last one, so that it's done once.
static TAKEN: Mutex<Option<String>> = Mutex::new(None);
/// Whether one is under way: the operator's and the node's own mustn't both
/// restart the pods.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Carries out an order in a thread of its own, unless it's under way or done.
/// An order without `quorum` is the node's own, when nothing can order it:
/// then no member may answer, so it doesn't ask. `answer` says how it went.
pub fn start(order: Order, quorum: bool, answer: impl FnOnce(Report) + Send + 'static) {
    {
        let mut taken = TAKEN.lock().unwrap_or_else(|e| e.into_inner());
        // One that's under way is looked at again when it's done.
        if taken.as_deref() == Some(&order.id) || RUNNING.swap(true, Ordering::SeqCst) {
            return;
        }
        *taken = Some(order.id.clone());
    }
    let spawned = thread::Builder::new().name("certificates".into()).spawn(move || {
        log(&format!("renewing kubeadm's certificates ({})", order.id));
        let mut report = Report { id: order.id.clone(), ..Report::default() };
        match renew(quorum) {
            Ok(expiry) => {
                log(&format!(
                    "renewed kubeadm's certificates: the earliest, {}, runs out at {}",
                    expiry.file, expiry.time
                ));
                report.expires = expiry.time;
            }
            Err(e) => {
                log(&format!("can't renew kubeadm's certificates: {e}"));
                report.error = e.to_string();
            }
        }
        RUNNING.store(false, Ordering::SeqCst);
        answer(report);
    });
    if let Err(e) = spawned {
        RUNNING.store(false, Ordering::SeqCst);
        log(&format!("can't start renewing the certificates: {e}"));
    }
}

fn renew(quorum: bool) -> Result<Expiry> {
    put_back(Path::new(KUBERNETES))?;
    if quorum {
        let (voting, others) = etcd::answering()?;
        // A cluster of one has no other way to renew.
        if voting > 1 && others < voting / 2 + 1 {
            return Err(format!(
                "etcd would lose its quorum: {others} of the other members answer, of {voting} that vote"
            )
            .into());
        }
    }
    kubeadm::run(&["certs", "renew", "all"])?;
    for (pod, health) in PODS {
        restart(Path::new(KUBERNETES), pod, health)?;
    }
    earliest()?.ok_or_else(|| "there are no certificates after renewing them".into())
}

/// Stops a static pod by taking its manifest away, waits for its process to
/// go, and starts it again with the new certificates.
fn restart(root: &Path, pod: &str, health: &str) -> Result<()> {
    let manifest = root.join(MANIFESTS).join(format!("{pod}.yaml"));
    let aside = root.join(ASIDE);
    fs::create_dir_all(&aside)?;
    let away = aside.join(format!("{pod}.yaml"));
    fs::rename(&manifest, &away).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let deadline = Instant::now() + STOP;
    while running(pod)? {
        if Instant::now() > deadline {
            fs::rename(&away, &manifest)?;
            return Err(format!("kubelet didn't stop {pod} in {}s", STOP.as_secs()).into());
        }
        thread::sleep(Duration::from_secs(1));
    }
    fs::rename(&away, &manifest)?;
    let deadline = Instant::now() + START;
    let client = health_client()?;
    loop {
        match client.get(health).call() {
            Ok(_) => return Ok(()),
            Err(e) if Instant::now() > deadline => {
                return Err(format!("{pod} isn't healthy {}s after it restarted: {e}", START.as_secs()).into());
            }
            Err(_) => thread::sleep(Duration::from_secs(2)),
        }
    }
}

/// Puts back what a renewal that didn't finish took away, so that a restart of
/// the agent can't leave a static pod stopped.
pub fn put_back(root: &Path) -> Result<()> {
    let aside = root.join(ASIDE);
    let Ok(entries) = fs::read_dir(&aside) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        let to: PathBuf = root.join(MANIFESTS).join(entry.file_name());
        log(&format!("putting {} back, after a renewal that didn't finish", to.display()));
        fs::rename(entry.path(), to)?;
    }
    Ok(())
}

/// Whether a process of that name runs on the node. Pods' processes are in
/// /proc too, as the agent runs in the host's PID namespace.
fn running(name: &str) -> Result<bool> {
    // The kernel keeps 15 bytes of it.
    let comm = &name[..name.len().min(15)];
    for entry in fs::read_dir("/proc")? {
        let path = entry?.path();
        if let Ok(found) = fs::read_to_string(path.join("comm"))
            && found.trim_end() == comm
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The components serve their health on 127.0.0.1 with certificates they
/// signed themselves, and say nothing secret there, so it isn't checked.
fn health_client() -> Result<ureq::Agent> {
    let tls = ureq::tls::TlsConfig::builder().disable_verification(true).build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .max_redirects(0)
        .proxy(None)
        .tls_config(tls)
        .build()
        .into())
}

/// The node's own order, when a certificate is about to run out and none came.
/// Its ID changes with the expiry, so it's done once for each.
pub fn own_order(expiry: &Expiry, now: SystemTime) -> Option<Order> {
    let now = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (expiry.unix < now + ALONE.as_secs()).then(|| Order { id: format!("self-{}", expiry.unix), before: u64::MAX })
}

#[cfg(test)]
fn rfc3339(unix: u64) -> String {
    x509_cert::der::DateTime::from_unix_duration(Duration::from_secs(unix)).unwrap().to_string()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate;
    use p256::pkcs8::EncodePublicKey;

    use super::*;
    use crate::ca::Ca;

    const T: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    /// A certificate that runs out a day after `at`.
    fn certificate(ca: &Ca, at: u64) -> String {
        let key = SigningKey::generate();
        let public = key.verifying_key().to_public_key_der().unwrap();
        ca.admin(public.as_bytes(), UNIX_EPOCH + Duration::from_secs(at)).unwrap()
    }

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn finds_the_earliest_of_files_and_kubeconfigs_or_else_kubelets() {
        let dir = std::env::temp_dir().join(format!("crucible-certs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (root, kubelet) = (dir.join("kubernetes"), dir.join("kubelet.pem"));
        let ca = Ca::make(UNIX_EPOCH + Duration::from_secs(T)).unwrap();
        assert_eq!(earliest_in(&root, &kubelet).unwrap(), None, "nothing yet");

        write(&root.join("pki/apiserver.crt"), &certificate(&ca, T + 30 * DAY));
        write(&root.join("pki/etcd/peer.crt"), &certificate(&ca, T + 20 * DAY));
        let found = earliest_in(&root, &kubelet).unwrap().unwrap();
        assert_eq!((found.file.as_str(), found.unix), ("pki/etcd/peer.crt", T + 21 * DAY));
        assert_eq!(found.time, rfc3339(T + 21 * DAY));

        // A worker has only kubelet's, whose file has its key after the
        // certificate.
        let worker = dir.join("worker");
        write(
            &kubelet,
            &(certificate(&ca, T + 5 * DAY) + "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"),
        );
        let found = earliest_in(&worker, &kubelet).unwrap().unwrap();
        assert_eq!((found.file, found.unix), (kubelet.display().to_string(), T + 6 * DAY));
        assert!(found.time.ends_with('Z') && found.time.contains('T'), "{}", found.time);

        let data = STANDARD.encode(certificate(&ca, T + 10 * DAY));
        write(
            &root.join("admin.conf"),
            &format!(
                "users:\n- name: kubernetes-admin\n  user:\n    client-certificate-data: {data}\n    client-key-data: a2V5\n"
            ),
        );
        // kubelet.conf points at a file, and isn't read.
        write(
            &root.join("kubelet.conf"),
            "users:\n- user:\n    client-certificate: /var/lib/kubelet/pki/kubelet-client-current.pem\n",
        );
        // kubelet's, earlier still, isn't one a renewal renews.
        assert_eq!(earliest_in(&root, &kubelet).unwrap().unwrap().file, "admin.conf");

        write(&root.join("pki/front-proxy-client.crt"), "not a certificate");
        assert!(earliest_in(&root, &kubelet).is_err(), "a broken file is reported, not passed over");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn puts_back_what_a_renewal_took_away() {
        let dir = std::env::temp_dir().join(format!("crucible-aside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        write(&dir.join(ASIDE).join("etcd.yaml"), "kind: Pod\n");
        fs::create_dir_all(dir.join(MANIFESTS)).unwrap();
        put_back(&dir).unwrap();
        assert_eq!(fs::read_to_string(dir.join(MANIFESTS).join("etcd.yaml")).unwrap(), "kind: Pod\n");
        assert!(fs::read_dir(dir.join(ASIDE)).unwrap().next().is_none());
        put_back(&dir.join("nothing")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn renews_alone_only_at_the_last_moment() {
        let expiry = |unix| Expiry { time: rfc3339(unix), file: "pki/apiserver.crt".into(), unix };
        let now = UNIX_EPOCH + Duration::from_secs(T);
        assert!(own_order(&expiry(T + 2 * DAY), now).is_none());
        let order = own_order(&expiry(T + DAY - 1), now).unwrap();
        assert_eq!(order.id, format!("self-{}", T + DAY - 1));
        assert!(own_order(&expiry(T - 1), now).is_some(), "it has run out");
    }

    #[test]
    fn reads_an_order_and_writes_an_answer() {
        let order: Order = serde_json::from_str(r#"{"id":"r1","before":1001}"#).unwrap();
        assert_eq!((order.id.as_str(), order.before), ("r1", 1001));
        let done = Report { id: "r1".into(), expires: rfc3339(T), ..Report::default() };
        assert_eq!(serde_json::to_string(&done).unwrap(), r#"{"id":"r1","expires":"2027-01-15T08:00:00Z"}"#);
        let failed = Report { id: "r1".into(), error: "no".into(), ..Report::default() };
        assert_eq!(serde_json::to_string(&failed).unwrap(), r#"{"id":"r1","error":"no"}"#);
        let expiry = Expiry { time: rfc3339(T), file: "admin.conf".into(), unix: T };
        assert_eq!(serde_json::to_string(&expiry).unwrap(), r#"{"time":"2027-01-15T08:00:00Z","file":"admin.conf"}"#);
    }
}
