//! The machine config's copy on the EFI system partition. A node that needs a
//! key server has to know where it is before it can open /var. The config is
//! signed and has no secrets, so it can be there for anyone to read, and the
//! TPM refuses an older one.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::Result;

/// Two, because FAT can lose a file that's being written when the power goes.
/// One of them is always whole.
const COPIES: [&str; 2] = ["crucible/boot-1.json", "crucible/boot-2.json"];

/// Every copy there is.
pub fn read(esp: &Path) -> Result<Vec<Vec<u8>>> {
    Ok(read_all(esp)?.into_iter().flatten().collect())
}

/// Whether both copies are this config.
pub fn is_current(esp: &Path, config: &[u8]) -> Result<bool> {
    Ok(read_all(esp)?.iter().all(|c| c.as_deref() == Some(config)))
}

/// Makes both copies this config. `is_good` says which of those that are there
/// a node can still use: they're written last.
pub fn write(esp: &Path, config: &[u8], mut is_good: impl FnMut(&[u8]) -> bool) -> Result<()> {
    fs::create_dir_all(esp.join("crucible"))?;
    for name in order(esp, &mut is_good)? {
        let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(esp.join(name))?;
        f.write_all(config)?;
        f.sync_all()?;
        sync(esp)?;
    }
    Ok(())
}

/// The copies, the ones that are no use first.
fn order(esp: &Path, mut is_good: impl FnMut(&[u8]) -> bool) -> Result<[&'static str; 2]> {
    let [first, second] = read_all(esp)?.map(|c| c.is_some_and(|c| is_good(&c)));
    Ok(if first && !second { [COPIES[1], COPIES[0]] } else { COPIES })
}

pub fn remove(esp: &Path) -> Result<()> {
    for name in COPIES {
        match fs::remove_file(esp.join(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("{name}: {e}").into()),
            _ => {}
        }
    }
    Ok(())
}

fn read_all(esp: &Path) -> Result<[Option<Vec<u8>>; 2]> {
    let read = |name: &str| match fs::read(esp.join(name)) {
        Ok(config) => Ok(Some(config)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{name}: {e}")),
    };
    Ok([read(COPIES[0])?, read(COPIES[1])?])
}

fn sync(esp: &Path) -> Result<()> {
    Ok(File::open(esp.join("crucible"))?.sync_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_good_copy_is_never_the_first_to_go() {
        let esp = std::env::temp_dir().join(format!("crucible-boot-key-{}", std::process::id()));
        fs::create_dir_all(&esp).unwrap();
        assert!(read(&esp).unwrap().is_empty());
        write(&esp, b"first", |_| false).unwrap();
        assert!(is_current(&esp, b"first").unwrap());

        // Whichever was cut short, the other one is written last.
        for cut in [0, 1] {
            fs::write(esp.join(COPIES[cut]), b"fir").unwrap();
            assert!(!is_current(&esp, b"first").unwrap());
            assert_eq!(order(&esp, |c| c == b"first").unwrap(), [COPIES[cut], COPIES[1 - cut]]);
            write(&esp, b"first", |c| c == b"first").unwrap();
            assert!(is_current(&esp, b"first").unwrap());
        }
        remove(&esp).unwrap();
        assert!(read(&esp).unwrap().is_empty());
        fs::remove_dir_all(esp).unwrap();
    }
}
