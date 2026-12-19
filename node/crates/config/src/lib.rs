//! The machine config: the one document that describes a node.
//!
//! The installer leaves it on the node, signed by the site (crates/trust), and
//! /var keeps it, so it survives upgrades. It holds a bootstrap token and may
//! hold the cluster CA's key, so only root reads it.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::Deserialize;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub const PATH: &str = "/var/lib/crucible/machine.json";
/// Where a reinstall that kept /var leaves a newer one. Nobody has checked it.
pub const NEW: &str = "/var/lib/crucible/machine.json.new";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Machine {
    pub hostname: String,
    pub network: Network,
    pub kubeadm: Kubeadm,
    /// Where the node gets what mustn't be in this document, which anyone
    /// near the boot server can read.
    pub secrets: Option<Secrets>,
    /// The public half of a key the site keeps offline. It opens /var if the
    /// TPM is lost (node/README.md).
    pub recovery_key: Option<String>,
    /// Servers that the node needs to open /var.
    pub boot_key: Option<BootKey>,
    /// The site servers that a control-plane node sends snapshots of etcd to,
    /// for a Cluster whose backup has a siteServers target. They come from
    /// here, not from the operator's order, so that whoever can write the
    /// order can't send them anywhere else.
    #[serde(default)]
    pub backup_servers: Vec<Secrets>,
    /// The API servers of the cluster's control-plane nodes. The agent passes
    /// connections to 127.0.0.1:7443 on to one that answers.
    #[serde(default)]
    pub api_servers: Vec<SocketAddr>,
    /// Whether the site's server may order a new /var, which loses everything on
    /// this one. For workers that keep nothing.
    #[serde(default)]
    pub wipe: bool,
    /// Which disk to install on. Only the installer reads it.
    #[serde(default)]
    pub install_disk: InstallDisk,
}

/// What the disk to install on has to be. What's left out matches any.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InstallDisk {
    /// In bytes.
    #[serde(default)]
    pub min_size: u64,
    /// May end in *.
    pub model: Option<String>,
    pub serial: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Network {
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub nameservers: Vec<IpAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Interface {
    /// What the node calls it, by role: node0, storage0. Cilium and macvlan
    /// need the same name on every node, whatever the hardware.
    pub name: String,
    /// Which NIC it is.
    pub mac: String,
    #[serde(default)]
    pub addresses: Vec<Cidr>,
    pub gateway: Option<IpAddr>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Kubeadm {
    pub action: Action,
    /// kubeadm's own configuration, passed to it as it is.
    pub config: String,
    /// For the node that runs `kubeadm init`, or restores, and only there: the public half
    /// of the admin's key, P-256, as base64 of its DER. The node makes the
    /// cluster's CA, and sends back a certificate for this key
    /// (docs/self-managed.md, "The cluster's CA").
    pub admin: Option<String>,
    /// For a node that joins: whether it's to be a control-plane node. Those
    /// that are there give it the cluster's keys only if this says so.
    #[serde(default)]
    pub control_plane: bool,
    /// For a node that restores: the CA of the cluster it restores, as in
    /// kubeadm's caCertHashes. The seed gives it a snapshot only of that
    /// cluster, and it checks that the snapshot's CA is this one.
    pub ca_cert_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Action {
    Init,
    Join,
    /// Makes the cluster again from a snapshot of etcd that the seed has
    /// (docs/self-managed.md, "Restoring"), as the one control-plane node of
    /// a cluster that's lost all of them. kubeadm's config is one for
    /// `kubeadm init`.
    Restore,
}

impl Action {
    /// Whether the node is the first control-plane node of its cluster, so
    /// it runs `kubeadm init`.
    pub fn is_first(self) -> bool {
        matches!(self, Self::Init | Self::Restore)
    }
}

/// An address and its prefix length, such as 10.0.0.11/24.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl TryFrom<String> for Cidr {
    type Error = String;

    fn try_from(s: String) -> std::result::Result<Self, String> {
        let parse = || {
            let (address, prefix) = s.split_once('/')?;
            let (address, prefix): (IpAddr, u8) = (address.parse().ok()?, prefix.parse().ok()?);
            let max = if address.is_ipv4() { 32 } else { 128 };
            (prefix <= max).then_some(Self { address, prefix })
        };
        parse().ok_or_else(|| format!("{s:?} isn't an address and prefix length"))
    }
}

impl Machine {
    pub fn parse(json: &str) -> Result<Self> {
        let m: Self = serde_json::from_str(json)?;
        if !is_dns_name(&m.hostname) {
            return Err(format!("hostname {:?} isn't a lower-case DNS name", m.hostname).into());
        }
        for (i, a) in m.network.interfaces.iter().enumerate() {
            // The kernel's limit is 15 characters.
            let valid = |c: char| c.is_ascii_alphanumeric() || c == '-';
            if a.name.is_empty() || a.name.len() > 15 || !a.name.chars().all(valid) {
                return Err(format!("{:?} isn't an interface name", a.name).into());
            }
            for b in &m.network.interfaces[..i] {
                if a.name == b.name || a.mac.eq_ignore_ascii_case(&b.mac) {
                    return Err(format!("{} and {} share a name or a MAC", a.name, b.name).into());
                }
            }
        }
        if m.secrets.is_some() != m.kubeadm.config.contains(JOIN_TOKEN) {
            return Err(
                format!("kubeadm's config needs {JOIN_TOKEN} if there's a secrets server, and only then").into()
            );
        }
        if m.kubeadm.action.is_first() != m.kubeadm.admin.is_some() {
            return Err("kubeadm.admin is for the node that makes the cluster, which needs it".into());
        }
        if m.kubeadm.admin.is_some() && m.secrets.is_none() {
            return Err("a node that makes a cluster needs a secrets server, to send the admin's certificate to".into());
        }
        if m.kubeadm.control_plane {
            if m.kubeadm.action != Action::Join || m.secrets.is_none() || m.api_servers.is_empty() {
                return Err(
                    "kubeadm.controlPlane is for a node that joins, with a secrets server and apiServers".into()
                );
            }
            if !m.kubeadm.config.contains("sha256:") {
                return Err("a control-plane node's kubeadm config needs caCertHashes".into());
            }
        }
        if (m.kubeadm.action == Action::Restore) != m.kubeadm.ca_cert_hash.is_some() {
            return Err("kubeadm.caCertHash is for a node that restores, which needs it".into());
        }
        if m.kubeadm.ca_cert_hash.as_deref().is_some_and(|h| !is_ca_hash(h)) {
            return Err("kubeadm.caCertHash isn't sha256: and 64 hex digits".into());
        }
        if m.wipe && (m.kubeadm.control_plane || m.kubeadm.action.is_first()) {
            return Err("wipe is for workers: a control-plane node has the cluster's state".into());
        }
        if m.recovery_key.as_deref().is_some_and(|key| !is_recovery_key(key)) {
            return Err("recoveryKey isn't what `crucible recovery keygen` prints".into());
        }
        if let Some(boot_key) = &m.boot_key {
            if boot_key.servers.is_empty() {
                return Err("bootKey needs a server".into());
            }
            if let Some(server) = boot_key.servers.iter().find(|s| !has_ip_address(&s.url)) {
                return Err(format!("bootKey: {:?} isn't http:// and an IP address", server.url).into());
            }
            if m.recovery_key.is_none() {
                return Err("bootKey needs a recoveryKey, or losing the servers would lose /var".into());
            }
        }
        if !m.backup_servers.is_empty() && !m.kubeadm.control_plane && !m.kubeadm.action.is_first() {
            return Err("backupServers are for control-plane nodes: only they take snapshots".into());
        }
        if !m.backup_servers.is_empty() && m.recovery_key.is_none() {
            return Err("backupServers needs a recoveryKey, which snapshots are sealed to".into());
        }
        // Attesting needs no TLS: what's sent is sealed, and bound to the
        // attestation, and the server signs what it has.
        if let Some(server) = m.backup_servers.iter().find(|s| !s.url.starts_with("http://")) {
            return Err(format!("backupServers: {:?} isn't an http:// URL", server.url).into());
        }
        if m.api_servers.iter().any(|s| s.ip().is_loopback() || s.ip().is_unspecified() || s.port() == 0) {
            return Err("apiServers are the control-plane nodes' own addresses and ports".into());
        }
        Ok(m)
    }

    /// The MAC of the first interface with an IPv4 address: the NIC the site's
    /// DHCP server gives the node's address to, and its name in DNS is for
    /// (internal/site's Lease.Primary).
    pub fn primary_mac(&self) -> Option<String> {
        let first = self.network.interfaces.iter().find(|i| i.addresses.iter().any(|a| a.address.is_ipv4()))?;
        Some(first.mac.to_ascii_lowercase())
    }
}

/// Key servers (docs/node-trust.md, "A key from the network"). The node asks
/// them before it has name servers, so their URLs need IP addresses.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BootKey {
    /// Every one of them can open /var on its own.
    pub servers: Vec<Secrets>,
    /// False makes the TPM enough again. The servers have to stay until the
    /// node has started with that once, as it needs them one last time.
    #[serde(default = "yes")]
    pub required: bool,
}

/// Whether a URL works without name servers. One that doesn't would be found
/// out only once the node needs it to open /var.
fn has_ip_address(url: &str) -> bool {
    let host = url.strip_prefix("http://").and_then(|rest| rest.split('/').next()).unwrap_or_default();
    host.parse::<SocketAddr>().is_ok()
        || host.parse::<Ipv4Addr>().is_ok()
        || host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).is_some_and(|h| h.parse::<Ipv6Addr>().is_ok())
}

fn yes() -> bool {
    true
}

/// Catches a key that was cut short or is of another kind, so that the
/// installer refuses it. The agent finds out whether it's any good.
fn is_recovery_key(key: &str) -> bool {
    // An ML-KEM-768 and an X25519 public key, 1216 bytes, in base64.
    key.strip_prefix("crucible-recovery-public-1:").is_some_and(|key| {
        key.len() == 1622 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn is_ca_hash(h: &str) -> bool {
    h.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Stands for the join token in kubeadm's configuration.
pub const JOIN_TOKEN: &str = "${CRUCIBLE_JOIN_TOKEN}";

/// A server that gives an attested node its secrets
/// (docs/node-attestation.md).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Secrets {
    pub url: String,
    /// Its P-256 public key, in base64.
    pub key: String,
}

fn is_dns_name(s: &str) -> bool {
    // Linux limits a hostname to 64 bytes, and Kubernetes a node's name to
    // a DNS subdomain.
    s.len() <= 64
        && s.split('.').all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Puts a newer config in place of the current one if the check passes, and
/// removes it if not, so a bad one can't stop a node that has a good one.
pub fn adopt(new: &Path, current: &Path, check: impl FnOnce(&[u8]) -> Result<()>) -> Result<bool> {
    let signed = match fs::read(new) {
        Ok(signed) => signed,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = check(&signed) {
        fs::remove_file(new)?;
        return Err(e);
    }
    fs::rename(new, current)?;
    // The TPM is told of it next, and then the old one would be refused.
    File::open(current.parent().ok_or("no directory")?)?.sync_all()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_config_that_passes_replaces_the_current_one() {
        let dir = std::env::temp_dir().join(format!("crucible-agent-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (new, current) = (dir.join("new"), dir.join("current"));
        fs::write(&current, "old").unwrap();
        let check = |signed: &[u8]| if signed == b"good" { Ok(()) } else { Err("bad".into()) };
        assert!(!adopt(&new, &current, check).unwrap());
        fs::write(&new, "planted").unwrap();
        assert!(adopt(&new, &current, check).is_err());
        assert!(!new.exists());
        assert_eq!(fs::read(&current).unwrap(), b"old");
        fs::write(&new, "good").unwrap();
        assert!(adopt(&new, &current, check).unwrap());
        assert_eq!(fs::read(&current).unwrap(), b"good");
        fs::remove_dir_all(dir).unwrap();
    }

    fn json(hostname: &str, interfaces: &str) -> String {
        format!(
            r#"{{"hostname": "{hostname}", "network": {{"interfaces": [{interfaces}]}},
                "kubeadm": {{"action": "Join", "config": ""}}}}"#
        )
    }

    const NODE0: &str = r#"{"name": "node0", "mac": "52:54:00:00:00:01", "addresses": ["10.0.0.11/24"]}"#;

    #[test]
    fn the_primary_mac_is_the_first_with_an_ipv4_address() {
        let interfaces = r#"{"name": "v6", "mac": "52:54:00:00:00:0A", "addresses": ["fd00::11/64"]},
            {"name": "node0", "mac": "52:54:00:00:00:0B", "addresses": ["fd00::12/64", "10.0.0.11/24"]},
            {"name": "storage0", "mac": "52:54:00:00:00:0C", "addresses": ["10.1.0.11/24"]}"#;
        let m = Machine::parse(&json("n1", interfaces)).unwrap();
        assert_eq!(m.primary_mac().as_deref(), Some("52:54:00:00:00:0b"));
        assert_eq!(Machine::parse(&json("n1", "")).unwrap().primary_mac(), None);
    }

    #[test]
    fn parses() {
        let m = Machine::parse(&json("cp1", NODE0)).unwrap();
        assert_eq!(m.network.interfaces[0].addresses[0], Cidr { address: "10.0.0.11".parse().unwrap(), prefix: 24 });
        assert_eq!(m.kubeadm.action, Action::Join);
    }

    #[test]
    fn a_token_is_fetched_only_if_it_has_a_place() {
        let with = |secrets: &str, config: &str| {
            let kubeadm = format!(r#""config": "{config}"}}{secrets}"#);
            Machine::parse(&json("cp1", NODE0).replace(r#""config": ""}"#, &kubeadm))
        };
        let secrets = r#", "secrets": {"url": "http://10.0.0.5", "key": ""}"#;
        assert!(with(secrets, JOIN_TOKEN).is_ok());
        assert!(with(secrets, "abcdef.0123456789abcdef").is_err());
        assert!(with("", JOIN_TOKEN).is_err());
    }

    #[test]
    fn only_a_worker_may_be_wiped() {
        let parse = |kubeadm: &str| {
            Machine::parse(&format!(
                r#"{{"hostname": "n1", "network": {{"interfaces": []}}, "wipe": true, "apiServers": ["10.0.0.11:6443"],
                    "secrets": {{"url": "http://10.0.0.5", "key": ""}},
                    "kubeadm": {{"config": "{JOIN_TOKEN} sha256:", {kubeadm}}}}}"#
            ))
        };
        assert!(parse(r#""action": "Join""#).unwrap().wipe);
        for control_plane in [r#""action": "Join", "controlPlane": true"#, r#""action": "Init", "admin": "MFkw""#] {
            assert!(parse(control_plane).unwrap_err().to_string().starts_with("wipe is for workers"));
        }
        assert!(!Machine::parse(&json("n1", NODE0)).unwrap().wipe);
    }

    #[test]
    fn a_boot_key_needs_a_server_and_a_way_out() {
        let parse = |fields: &str| {
            Machine::parse(&format!(
                r#"{{"hostname": "n1", "network": {{"interfaces": []}}, "kubeadm": {{"action": "Join", "config": ""}}{fields}}}"#
            ))
        };
        let recovery = format!(r#", "recoveryKey": "crucible-recovery-public-1:{}""#, "A".repeat(1622));
        let servers = r#""servers": [{"url": "http://10.0.0.5:8081", "key": "AAAA"}]"#;
        let m = parse(&format!(r#"{recovery}, "bootKey": {{{servers}}}"#)).unwrap();
        assert!(m.boot_key.unwrap().required);
        let m = parse(&format!(r#"{recovery}, "bootKey": {{{servers}, "required": false}}"#)).unwrap();
        assert!(!m.boot_key.unwrap().required);
        assert!(parse(&format!(r#"{recovery}, "bootKey": {{"servers": []}}"#)).is_err());
        for (url, good) in [
            ("http://10.0.0.5", true),
            ("http://10.0.0.5:8081/", true),
            ("http://[fd00::5]:8081", true),
            ("http://[fd00::5]", true),
            ("http://keys.example:8081", false),
            ("http://localhost", false),
            ("10.0.0.5:8081", false),
            ("http://", false),
        ] {
            let servers = format!(r#"{{"servers": [{{"url": "{url}", "key": "AAAA"}}]}}"#);
            assert_eq!(parse(&format!(r#"{recovery}, "bootKey": {servers}"#)).is_ok(), good, "{url}");
        }
        assert!(parse(&format!(r#", "bootKey": {{{servers}}}"#)).is_err(), "no recovery key");
    }

    #[test]
    fn a_node_that_restores_names_the_cluster_s_ca() {
        let parse = |kubeadm: &str| {
            Machine::parse(&format!(
                r#"{{"hostname": "n1", "network": {{"interfaces": []}}, "secrets": {{"url": "http://10.0.0.5", "key": ""}},
                    "kubeadm": {{"config": "{JOIN_TOKEN}", {kubeadm}}}}}"#
            ))
        };
        let ca = format!(r#""caCertHash": "sha256:{}""#, "ab".repeat(32));
        let m = parse(&format!(r#""action": "Restore", "admin": "MFkw", {ca}"#)).unwrap();
        assert!(m.kubeadm.action.is_first());
        assert!(parse(r#""action": "Restore", "admin": "MFkw""#).is_err(), "no CA");
        assert!(parse(&format!(r#""action": "Restore", {ca}"#)).is_err(), "no admin");
        assert!(parse(&format!(r#""action": "Init", "admin": "MFkw", {ca}"#)).is_err(), "a CA to init");
        let short = r#""action": "Restore", "admin": "MFkw", "caCertHash": "sha256:ab""#;
        assert!(parse(short).is_err());
    }

    #[test]
    fn backup_servers_are_for_control_plane_nodes_with_a_recovery_key() {
        let parse = |fields: &str| {
            Machine::parse(&format!(
                r#"{{"hostname": "n1", "network": {{"interfaces": []}}, "secrets": {{"url": "http://10.0.0.5", "key": ""}},
                    "kubeadm": {{"action": "Init", "admin": "MFkw", "config": "{JOIN_TOKEN}"}}{fields}}}"#
            ))
        };
        let recovery = format!(r#", "recoveryKey": "crucible-recovery-public-1:{}""#, "A".repeat(1622));
        let servers = r#", "backupServers": [{"url": "http://10.0.0.5:8445", "key": "AAAA"}]"#;
        assert_eq!(parse(&format!("{recovery}{servers}")).unwrap().backup_servers[0].url, "http://10.0.0.5:8445");
        assert!(parse(&recovery).unwrap().backup_servers.is_empty());
        assert!(parse(servers).is_err(), "no recovery key");
        assert!(parse(&format!(r#"{recovery}, "backupServers": [{{"url": "10.0.0.5:8445", "key": ""}}]"#)).is_err());
        let worker = json("n1", NODE0);
        let worker = Machine::parse(&format!("{}{recovery}{servers}}}", worker.strip_suffix('}').unwrap()));
        assert!(worker.unwrap_err().to_string().contains("control-plane"));
    }

    #[test]
    fn api_servers_are_other_machines_addresses() {
        let parse = |servers: &str| {
            let fields = format!(r#""apiServers": [{servers}], "hostname""#);
            Machine::parse(&json("n1", NODE0).replacen(r#""hostname""#, &fields, 1))
        };
        assert_eq!(parse(r#""10.0.0.11:6443", "[fd00::11]:6443""#).unwrap().api_servers.len(), 2);
        for bad in ["10.0.0.11", "cp1:6443", "127.0.0.1:7443", "0.0.0.0:6443", "10.0.0.11:0"] {
            assert!(parse(&format!("{bad:?}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_recovery_key_is_whole() {
        assert!(is_recovery_key(&format!("crucible-recovery-public-1:{}", "A".repeat(1622))));
        assert!(!is_recovery_key(&format!("crucible-recovery-public-1:{}", "A".repeat(1621))));
        assert!(!is_recovery_key(&format!("crucible-recovery-private-1:{}", "A".repeat(1622))));
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for bad in [
            json("cp1", r#"{"name": "node0", "mac": "x", "vlan": 7}"#),
            json("cp1", r#"{"name": "node0", "mac": "x", "addresses": ["10.0.0.1"]}"#),
            json("cp1", r#"{"name": "node0", "mac": "x", "addresses": ["10.0.0.1/33"]}"#),
            json("cp1", r#"{"name": "a/b", "mac": "x"}"#),
            json("cp1", r#"{"name": "sixteen-letters-", "mac": "x"}"#),
            json("cp1", &format!("{NODE0}, {NODE0}")),
            json("CP1", NODE0),
            json("cp1\\nx", NODE0),
            json("", NODE0),
        ] {
            assert!(Machine::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_node_that_makes_the_cluster_has_an_admin() {
        let with = |action: &str, admin: &str, secrets: &str| {
            let kubeadm = format!(r#""action": "{action}", "config": "{JOIN_TOKEN}"{admin}}}{secrets}"#);
            Machine::parse(&json("cp1", NODE0).replace(r#""action": "Join", "config": ""}"#, &kubeadm))
        };
        let admin = r#", "admin": "MFkw""#;
        let secrets = r#", "secrets": {"url": "http://10.0.0.5", "key": ""}"#;
        assert!(with("Init", admin, secrets).is_ok());
        assert!(with("Join", "", secrets).is_ok());
        assert!(with("Init", "", secrets).is_err());
        assert!(with("Join", admin, secrets).is_err());
        // Refused, and not just ignored: no private key belongs in here.
        assert!(with("Init", r#", "admin": "MFkw", "ca": {"cert": "", "key": ""}"#, secrets).is_err());
    }
}
