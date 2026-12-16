//! Picks the disk to install on.
//!
//! A disk that holds anything crucible didn't put there is never written to,
//! whatever the rule says: it may be Rook's, or someone's only copy. Nothing
//! signs the rule yet, so this is also what keeps a false one harmless.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{Result, layout};

/// Which disks may be installed on. What's left out matches any.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Rule {
    /// In bytes.
    #[serde(default)]
    pub min_size: u64,
    /// May end in *.
    pub model: Option<String>,
    pub serial: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub path: PathBuf,
    pub size: u64,
    pub model: String,
    pub serial: String,
    pub holds: Holds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    Nothing,
    Node,
    Other,
}

/// The disk with a node on it, or else the only empty one that matches.
pub fn pick<'a>(disks: &'a [Disk], rule: &Rule) -> Result<&'a Disk> {
    let only = |holds, what| -> Result<Option<&'a Disk>> {
        let found: Vec<_> = disks.iter().filter(|d| d.holds == holds && rule.matches(d)).collect();
        match found[..] {
            [] => Ok(None),
            [disk] => Ok(Some(disk)),
            _ => Err(format!("more than one disk {what}: {}", list(&found)).into()),
        }
    };
    // A node that's there but doesn't match must not get a second one beside
    // it: which of the two boots, and whose /var is it?
    if let Some(d) = disks.iter().find(|d| d.holds == Holds::Node && !rule.matches(d)) {
        return Err(
            format!("there's a node on {}, which the rule for this machine leaves out", d.path.display()).into()
        );
    }
    match only(Holds::Node, "has a node")? {
        Some(disk) => Ok(disk),
        None => only(Holds::Nothing, "is empty and matches")?.ok_or_else(|| {
            format!("no empty disk matches {rule:?}; there are: {}", list(&disks.iter().collect::<Vec<_>>())).into()
        }),
    }
}

fn list(disks: &[&Disk]) -> String {
    let one = |d: &&Disk| {
        format!("{} ({:?}, serial {:?}, {} bytes, holds {:?})", d.path.display(), d.model, d.serial, d.size, d.holds)
    };
    disks.iter().map(one).collect::<Vec<_>>().join(", ")
}

impl Rule {
    fn matches(&self, disk: &Disk) -> bool {
        let model = self.model.as_deref().is_none_or(|m| match m.strip_suffix('*') {
            Some(start) => disk.model.starts_with(start),
            None => disk.model == m,
        });
        model && disk.size >= self.min_size && self.serial.as_deref().is_none_or(|s| disk.serial == s)
    }
}

/// The machine's disks, without partitions, virtual devices, and what's
/// removable or read-only, such as a BMC's virtual media.
pub fn find() -> Result<Vec<Disk>> {
    let mut disks = Vec::new();
    for entry in fs::read_dir("/sys/block")? {
        let entry = entry?;
        let (sys, name) = (entry.path(), entry.file_name());
        let read = |file: &str| fs::read_to_string(sys.join(file)).unwrap_or_default().trim().to_string();
        let off = |file: &str| matches!(read(file).as_str(), "" | "0");
        if !sys.join("device").exists() || !off("removable") || !off("ro") || !off("hidden") {
            continue;
        }
        let size = read("size").parse::<u64>()? * 512;
        if size == 0 {
            continue;
        }
        let path = Path::new("/dev").join(name);
        let holds = holds(&path, size).map_err(|e| format!("{}: {e}", path.display()))?;
        let serial = [read("device/serial"), read("serial")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
        disks.push(Disk { path, size, model: read("device/model"), serial, holds });
    }
    Ok(disks)
}

pub fn holds(path: &Path, size: u64) -> Result<Holds> {
    // Partition tables, filesystems, LVM, RAID and Ceph all put something at
    // one end of a disk or the other.
    const END: u64 = 4 << 20;
    let mut f = File::open(path)?;
    let empty = is_zero(&mut f, 0, END.min(size))? && is_zero(&mut f, size.saturating_sub(END), END.min(size))?;
    Ok(if empty {
        Holds::Nothing
    } else if layout::is_node(path) {
        Holds::Node
    } else {
        Holds::Other
    })
}

/// Whether a part of a disk is all zeros.
pub fn is_zero(f: &mut File, start: u64, length: u64) -> Result<bool> {
    f.seek(SeekFrom::Start(start))?;
    let mut left = length;
    let mut buffer = vec![0; 1 << 20];
    while left > 0 {
        let n = left.min(buffer.len() as u64) as usize;
        f.read_exact(&mut buffer[..n])?;
        if buffer[..n].iter().any(|b| *b != 0) {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(name: &str, size: u64, holds: Holds) -> Disk {
        let path = Path::new("/dev").join(name);
        Disk { path, size, model: "SAMSUNG MZ7".into(), serial: name.to_uppercase(), holds }
    }

    fn picked(disks: &[Disk], rule: &str) -> std::result::Result<String, String> {
        let rule = serde_json::from_str(rule).unwrap();
        pick(disks, &rule).map(|d| d.path.display().to_string()).map_err(|e| e.to_string())
    }

    #[test]
    fn picks_the_only_empty_match() {
        let disks = [disk("sda", 500, Holds::Nothing), disk("sdb", 100, Holds::Nothing)];
        assert_eq!(picked(&disks, r#"{"minSize": 400}"#).unwrap(), "/dev/sda");
        assert_eq!(picked(&disks, r#"{"serial": "SDB"}"#).unwrap(), "/dev/sdb");
        assert!(picked(&disks, r#"{"model": "SAMSUNG*"}"#).unwrap_err().contains("more than one"));
        assert!(picked(&disks, r#"{"model": "SAMSUNG"}"#).unwrap_err().contains("no empty disk"));
    }

    #[test]
    fn never_picks_a_disk_in_use() {
        let disks = [disk("sda", 500, Holds::Other), disk("sdb", 100, Holds::Nothing)];
        assert!(picked(&disks, r#"{"minSize": 400}"#).is_err());
        assert_eq!(picked(&disks, "{}").unwrap(), "/dev/sdb");
    }

    #[test]
    fn reinstalls_where_the_node_is() {
        let disks = [disk("sda", 500, Holds::Nothing), disk("sdb", 500, Holds::Node)];
        assert_eq!(picked(&disks, "{}").unwrap(), "/dev/sdb");
        assert!(picked(&disks, r#"{"serial": "SDA"}"#).unwrap_err().contains("there's a node on /dev/sdb"));
        let two = [disk("sda", 500, Holds::Node), disk("sdb", 500, Holds::Node)];
        assert!(picked(&two, "{}").is_err());
    }
}
