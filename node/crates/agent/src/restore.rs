//! Makes a cluster again from a snapshot of etcd (docs/self-managed.md,
//! "Restoring"), on the machine whose config says `"action": "Restore"`.
//!
//! The seed has the snapshot, sealed to its own key. The node attests to it
//! and downloads it, opened and encrypted for this TPM alone. It checks that
//! the cluster's CA in it is the one its signed config names, puts the
//! cluster's keys in place, restores etcd's data as a cluster of one member,
//! and then runs `kubeadm init` over that, which makes the rest of the
//! certificates from those keys.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crucible_config::{Machine, Secrets};

use crate::handover::{FILES, Keys};
use crate::{Result, backup, host, log};

/// What was downloaded, on the encrypted /var, so that a kubeadm run that
/// fails is tried again without the seed. Both go once the node has joined.
const SNAPSHOT: &str = "/var/lib/crucible/restore.db";
const KEYS: &str = "/var/lib/crucible/restore-keys.json";
/// kubeadm's dataDir for etcd, which a node that restores has to keep.
const ETCD: &str = "/var/lib/etcd";
const ETCD_MANIFEST: &str = "/etc/kubernetes/manifests/etcd.yaml";
/// A large snapshot takes a while.
const PATIENCE: Duration = Duration::from_secs(30 * 60);
/// As far as the revision jumps, so that nothing watching sees it go back:
/// what Kubernetes' documentation suggests.
const BUMP: &str = "1000000000";
const MAX_KEYS: usize = 1 << 20;

/// The cluster's keys from the snapshot, which is downloaded first unless
/// it's here from an earlier try.
pub fn fetch(machine: &Machine, from: &Secrets) -> Result<Keys> {
    if Path::new(SNAPSHOT).exists() {
        match fs::read(KEYS) {
            Ok(raw) => return Ok(serde_json::from_slice(&raw)?),
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            Err(_) => {}
        }
    }
    let partial = format!("{SNAPSHOT}.partial");
    let mut split =
        Split { size: Vec::new(), keys: Vec::new(), want: None, db: BufWriter::new(File::create(&partial)?) };
    crucible_attest::fetch_restore(&from.url, &from.key, PATIENCE, &mut split, log)?;
    let keys = split.keys()?;
    split.db.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    check(&keys, machine.kubeadm.ca_cert_hash.as_deref().ok_or("the config has no caCertHash")?)?;
    host::write(Path::new(KEYS), serde_json::to_vec(&keys)?, 0o600)?;
    fs::rename(&partial, SNAPSHOT)?;
    log("got the snapshot to restore the cluster from");
    Ok(keys)
}

/// Whether the snapshot has every key, and is of the cluster the config says.
fn check(keys: &Keys, ca_cert_hash: &str) -> Result<()> {
    if let Some(missing) = FILES.iter().find(|f| !keys.contains_key(**f)) {
        return Err(format!("the snapshot has no {missing}").into());
    }
    let found = backup::ca_hash(&keys["ca.crt"])?;
    if found != ca_cert_hash {
        return Err(format!("the snapshot is of the cluster whose CA is {found}, not {ca_cert_hash}").into());
    }
    Ok(())
}

/// Restores etcd's data, in place of any there, for kubeadm's etcd to start
/// with. Its one member is this node, as kubeadm will start it: etcd keeps
/// the member's name and peer URL in its data and ignores its flags once
/// there's data, so they have to be the ones in kubeadm's manifest.
pub fn etcd(config: &str) -> Result<()> {
    let (name, peer) = kubeadm_member(config)?;
    match fs::remove_dir_all(ETCD) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let output = Command::new("/usr/bin/etcdutl")
        .args(["snapshot", "restore", SNAPSHOT, "--data-dir", ETCD, "--name", &name])
        .args(["--initial-cluster", &format!("{name}={peer}"), "--initial-advertise-peer-urls", &peer])
        .args(["--bump-revision", BUMP, "--mark-compacted"])
        .stdin(Stdio::null())
        .output()?;
    print!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(format!("etcdutl snapshot restore ended with {}", output.status).into());
    }
    log(&format!("restored etcd's data, as member {name} at {peer}"));
    Ok(())
}

/// The name and peer URL kubeadm gives this node's etcd member. They come
/// from `nodeRegistration.name` and `localAPIEndpoint.advertiseAddress`,
/// or kubeadm's defaults, the hostname and the default route's address, so
/// kubeadm is asked: it writes the manifest `kubeadm init` would, and that
/// goes again, as `init` refuses to start with it there.
fn kubeadm_member(config: &str) -> Result<(String, String)> {
    crate::kubeadm::run(&["init", "phase", "etcd", "local", "--config", config])?;
    let manifest = fs::read_to_string(ETCD_MANIFEST)?;
    fs::remove_file(ETCD_MANIFEST)?;
    member(&manifest)
}

/// The member's name and peer URL in kubeadm's manifest for etcd.
fn member(manifest: &str) -> Result<(String, String)> {
    let flag = |flag: &str| {
        manifest
            .lines()
            .find_map(|l| l.trim().strip_prefix("- ")?.strip_prefix(flag)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("kubeadm's manifest for etcd has no {flag}"))
    };
    let (name, peer) = (flag("--name")?, flag("--initial-advertise-peer-urls")?);
    if !peer.starts_with("https://") || peer.contains(',') {
        return Err(format!("kubeadm's etcd has the peer URL {peer:?}, not one https:// URL").into());
    }
    Ok((name, peer))
}

/// Removes what was downloaded, once kubeadm has what it needs.
pub fn forget() -> Result<()> {
    for path in [SNAPSHOT, KEYS] {
        match fs::remove_file(path) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

/// Splits the opened snapshot: the keys' length, 4 bytes big-endian, the
/// keys as JSON, and etcd's snapshot, which goes to a file.
struct Split<W> {
    size: Vec<u8>,
    keys: Vec<u8>,
    want: Option<usize>,
    db: W,
}

impl<W: Write> Write for Split<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut rest = buf;
        while !rest.is_empty() {
            match self.want {
                None => {
                    let n = (4 - self.size.len()).min(rest.len());
                    self.size.extend_from_slice(&rest[..n]);
                    rest = &rest[n..];
                    if self.size.len() == 4 {
                        let want = u32::from_be_bytes(self.size[..].try_into().unwrap_or_default()) as usize;
                        if want > MAX_KEYS {
                            return Err(std::io::Error::other("the snapshot's keys are too long"));
                        }
                        self.want = Some(want);
                    }
                }
                Some(want) if self.keys.len() < want => {
                    let n = (want - self.keys.len()).min(rest.len());
                    self.keys.extend_from_slice(&rest[..n]);
                    rest = &rest[n..];
                }
                Some(_) => {
                    self.db.write_all(rest)?;
                    rest = &[];
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.db.flush()
    }
}

impl<W> Split<W> {
    fn keys(&self) -> Result<Keys> {
        match self.want {
            Some(want) if self.keys.len() == want => {
                Ok(serde_json::from_slice::<BTreeMap<String, String>>(&self.keys)?)
            }
            _ => Err("the snapshot has no keys".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_member_from_kubeadm_s_manifest() {
        let manifest = r#"
spec:
  containers:
  - command:
    - etcd
    - --advertise-client-urls=https://10.0.1.7:2379
    - --initial-advertise-peer-urls=https://10.0.1.7:2380
    - --initial-cluster=cp-a=https://10.0.1.7:2380
    - --name=cp-a
    - --name-unrelated=x
"#;
        assert_eq!(member(manifest).unwrap(), ("cp-a".into(), "https://10.0.1.7:2380".into()));
        assert!(member(&manifest.replace("    - --name=cp-a\n", "")).is_err(), "no name");
        assert!(member(&manifest.replace("https://10.0.1.7:2380\n", "http://10.0.1.7:2380\n")).is_err());
        let v6 = manifest.replace("https://10.0.1.7:2380\n", "https://[fd00::7]:2380\n");
        assert_eq!(member(&v6).unwrap().1, "https://[fd00::7]:2380");
    }

    #[test]
    fn splits_the_keys_from_etcd_s_data() {
        let keys = br#"{"ca.crt":"x"}"#;
        let stream = [&(keys.len() as u32).to_be_bytes()[..], keys, b"etcd's data"].concat();
        // However it's cut up.
        for piece in [1, 3, 5, stream.len()] {
            let mut split = Split { size: Vec::new(), keys: Vec::new(), want: None, db: Vec::new() };
            for chunk in stream.chunks(piece) {
                split.write_all(chunk).unwrap();
            }
            assert_eq!(split.keys().unwrap()["ca.crt"], "x");
            assert_eq!(split.db, b"etcd's data");
        }
        let mut short = Split { size: Vec::new(), keys: Vec::new(), want: None, db: Vec::new() };
        short.write_all(&stream[..6]).unwrap();
        assert!(short.keys().is_err());
        let mut long = Split { size: Vec::new(), keys: Vec::new(), want: None, db: Vec::new() };
        assert!(long.write_all(&u32::MAX.to_be_bytes()).is_err());
    }

    #[test]
    fn a_snapshot_is_of_the_cluster_the_config_names() {
        let ca = crate::ca::Ca::make(std::time::SystemTime::now()).unwrap();
        let mut keys: Keys = FILES.iter().map(|f| (f.to_string(), String::new())).collect();
        keys.insert("ca.crt".into(), ca.certificate.clone());
        let hash = backup::ca_hash(&ca.certificate).unwrap();
        assert!(check(&keys, &hash).is_ok());
        assert!(check(&keys, &format!("sha256:{}", "0".repeat(64))).unwrap_err().to_string().contains("not sha256:0"));
        keys.remove("sa.key");
        assert!(check(&keys, &hash).unwrap_err().to_string().contains("sa.key"));
    }
}
