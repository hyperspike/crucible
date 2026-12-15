//! Finding partitions through sysfs, before udevd runs.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Result;

/// How long a disk may take to appear. Storage controllers and their disks
/// are probed while init already runs.
const TIMEOUT: Duration = Duration::from_secs(60);

/// Waits for the partition whose uevent has key=value, and returns its name.
pub fn wait(key: &str, value: &str, disk: Option<&str>) -> Result<String> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(name) = find(Path::new("/sys"), key, value, disk)? {
            return Ok(name);
        }
        if Instant::now() > deadline {
            return Err(format!("no partition with {key}={value} after {}s", TIMEOUT.as_secs()).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn node(name: &str) -> PathBuf {
    Path::new("/dev").join(name)
}

/// Looks for a partition on any disk, or on the one given. Two matches are
/// an error, because picking one could boot or mount the wrong disk.
fn find(sys: &Path, key: &str, value: &str, disk: Option<&str>) -> Result<Option<String>> {
    let mut found = None;
    for entry in fs::read_dir(sys.join("class/block"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // A device can go away while the directory is read.
        let Ok(uevent) = fs::read_to_string(entry.path().join("uevent")) else { continue };
        let matches =
            uevent.lines().filter_map(|l| l.split_once('=')).any(|(k, v)| k == key && v.eq_ignore_ascii_case(value));
        if !matches || disk.is_some_and(|d| parent(sys, &name).as_deref() != Some(d)) {
            continue;
        }
        if let Some(other) = found.replace(name.clone()) {
            return Err(format!("{other} and {name} both have {key}={value}").into());
        }
    }
    Ok(found)
}

/// The disk a partition is on: the directory its sysfs directory is in.
fn parent(sys: &Path, partition: &str) -> Option<String> {
    let path = fs::canonicalize(sys.join("class/block").join(partition)).ok()?;
    path.join("partition").exists().then_some(())?;
    Some(path.parent()?.file_name()?.to_str()?.to_string())
}

/// The disk that holds the verity root, so /var is only ever taken from the
/// disk this node booted from.
pub fn root_disk(partition_uuid: &str) -> Result<String> {
    let name = wait("PARTUUID", partition_uuid, None)?;
    parent(Path::new("/sys"), &name).ok_or_else(|| format!("{name} isn't a partition").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn sys(name: &str, parts: &[(&str, &str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("crucible-block-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("class/block")).unwrap();
        for (disk, part, uevent) in parts {
            let dir = root.join("devices").join(disk).join(part);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("partition"), "1").unwrap();
            fs::write(dir.join("uevent"), uevent).unwrap();
            symlink(&dir, root.join("class/block").join(part)).unwrap();
        }
        root
    }

    #[test]
    fn finds_by_key_and_disk() {
        let s = sys("disk", &[("vda", "vda4", "PARTNAME=var\n"), ("vdb", "vdb1", "PARTNAME=var\n")]);
        assert!(find(&s, "PARTNAME", "var", None).is_err());
        assert_eq!(find(&s, "PARTNAME", "var", Some("vda")).unwrap().as_deref(), Some("vda4"));
        assert_eq!(find(&s, "PARTNAME", "other", None).unwrap(), None);
        fs::remove_dir_all(s).unwrap();
    }

    #[test]
    fn uuids_compare_without_case() {
        let s = sys("case", &[("vda", "vda2", "DEVNAME=vda2\nPARTUUID=ab-cd\n")]);
        assert_eq!(find(&s, "PARTUUID", "AB-CD", None).unwrap().as_deref(), Some("vda2"));
        fs::remove_dir_all(s).unwrap();
    }
}
