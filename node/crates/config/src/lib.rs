//! The machine config: the one document that describes a node.
//!
//! The installer leaves it on the node, signed by the site (crates/trust), and
//! /var keeps it, so it survives upgrades. It holds a bootstrap token and may
//! hold the cluster CA's key, so only root reads it.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::IpAddr;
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
    /// The cluster's CA, for the node that runs `kubeadm init`. Without it
    /// kubeadm makes one. A stopgap for test clusters: a real one's key must
    /// not travel in its machine config (docs/self-managed.md, "The cluster's
    /// CA").
    pub ca: Option<Ca>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Action {
    Init,
    Join,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Ca {
    pub cert: String,
    pub key: String,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca(..)")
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
        Ok(m)
    }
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
    fn parses() {
        let m = Machine::parse(&json("cp1", NODE0)).unwrap();
        assert_eq!(m.network.interfaces[0].addresses[0], Cidr { address: "10.0.0.11".parse().unwrap(), prefix: 24 });
        assert_eq!(m.kubeadm.action, Action::Join);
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
    fn debug_does_not_print_the_key() {
        let ca = Ca { cert: "c".into(), key: "secret".into() };
        assert!(!format!("{ca:?}").contains("secret"));
    }
}
