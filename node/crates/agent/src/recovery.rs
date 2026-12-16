//! Keeps a copy of /var's key on the disk that only the site's offline
//! recovery key opens (crates/recovery).

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crucible_recovery::{OFFSET, SIZE, is_for, seal};
use crucible_tpm::{Tpm, VAR_KEY};

use crate::{Result, host};

/// What the record should be. /var is encrypted and the partition's start
/// isn't, so a difference means that someone or something damaged that one.
const COPY: &str = "/var/lib/crucible/recovery";

/// Makes the disk's record what the config asks for, and says what it did.
pub fn keep(public: Option<&str>) -> Result<Option<&'static str>> {
    let mut tpm = Tpm::open()?;
    let partition = partition()?;
    let Some(public) = public else { return remove(&partition, Path::new(COPY)) };
    let machine = crucible_trust::machine_id(&mut tpm)?;
    keep_on(&partition, Path::new(COPY), public, &machine, || {
        let key = tpm.load(VAR_KEY)?.ok_or("the TPM has no key for /var")?;
        seal(public, &machine, &key.0)
    })
}

fn keep_on(
    partition: &Path,
    copy: &Path,
    public: &str,
    machine: &str,
    make: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Option<&'static str>> {
    let current = read(partition)?;
    let wanted = match fs::read(copy) {
        Ok(wanted) if is_for(&wanted, public, machine)? => Some(wanted),
        Ok(_) => None,
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    match wanted {
        Some(wanted) if wanted == current => Ok(None),
        Some(wanted) => {
            write(partition, &wanted)?;
            Ok(Some("repaired the disk's recovery record, which had changed"))
        }
        None => {
            let record = make()?;
            write(partition, &record)?;
            // Last: until it's there, the next boot does this again.
            host::write(copy, &record, 0o600)?;
            Ok(Some("the site's recovery key can open /var"))
        }
    }
}

fn remove(partition: &Path, copy: &Path) -> Result<Option<&'static str>> {
    if read(partition)?.iter().all(|b| *b == 0) {
        return Ok(None);
    }
    write(partition, &[0; SIZE])?;
    match fs::remove_file(copy) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(Some("removed the disk's recovery record: the machine config has no recovery key")),
    }
}

fn read(partition: &Path) -> Result<Vec<u8>> {
    let mut record = vec![0; SIZE];
    File::open(partition)?.read_exact_at(&mut record, OFFSET)?;
    Ok(record)
}

fn write(partition: &Path, record: &[u8]) -> Result<()> {
    let f = OpenOptions::new().write(true).open(partition)?;
    f.write_all_at(record, OFFSET)?;
    Ok(f.sync_all()?)
}

/// The partition under the /var that's open, whatever other disks there are.
fn partition() -> Result<PathBuf> {
    for device in fs::read_dir("/sys/block")? {
        let device = device?.path();
        if fs::read_to_string(device.join("dm/name")).is_ok_and(|name| name.trim() == "crucible-var") {
            let under = fs::read_dir(device.join("slaves"))?.next().ok_or("/var has no partition")??;
            return Ok(Path::new("/dev").join(under.file_name()));
        }
    }
    Err("/var isn't open".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn the_disk_gets_the_record_the_config_asks_for() {
        let dir = std::env::temp_dir().join(format!("crucible-recovery-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (partition, copy) = (dir.join("partition"), dir.join("copy"));
        fs::write(&partition, [b"crucible-var 1\n".as_slice(), &[0; 16369]].concat()).unwrap();
        // A public key is only hashed here, so any bytes do.
        let (first, second) = ("crucible-recovery-public-1:AAAA", "crucible-recovery-public-1:BBBB");
        let machine = "ab".repeat(32);
        let record = |public: &str| {
            // What `seal` starts a record with.
            let mut record = vec![0; SIZE];
            let key = if public == first { [0u8; 3] } else { [4, 16, 65] };
            let head = [b"crucible-recovery 1\n", machine.as_bytes(), sha2::Sha256::digest(key).as_slice()].concat();
            record[..head.len()].copy_from_slice(&head);
            record[SIZE - 1] = 1;
            record
        };
        let keep = |public: &str| {
            keep_on(&partition, &copy, public, &machine, || Ok(record(public))).unwrap().unwrap_or("nothing")
        };
        let on_disk = || read(&partition).unwrap();

        assert!(keep(first).contains("can open"));
        assert_eq!(on_disk(), record(first));
        assert_eq!(keep(first), "nothing");
        write(&partition, &[9; SIZE]).unwrap();
        assert!(keep(first).contains("repaired"));
        assert_eq!(on_disk(), record(first));
        assert!(keep(second).contains("can open"), "a new recovery key");
        assert_eq!(on_disk(), record(second));
        assert!(remove(&partition, &copy).unwrap().is_some());
        assert_eq!(on_disk(), [0; SIZE]);
        assert!(remove(&partition, &copy).unwrap().is_none());
        assert!(!copy.exists());
        assert!(fs::read(&partition).unwrap().starts_with(b"crucible-var 1\n"));
        fs::remove_dir_all(dir).unwrap();
    }
}
