//! The machine config's copy on the EFI system partition. A node that needs a
//! key server has to know where it is before it can open /var. The config is
//! signed and has no secrets, so it can be there for anyone to read, and the
//! TPM refuses an older one.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::Result;

const CURRENT: &str = "crucible/boot.json";
/// FAT can lose a file that's being renamed, so this one counts too.
const NEXT: &str = "crucible/boot.new";

/// Every copy there is, the one to try first in front.
pub fn read(esp: &Path) -> Result<Vec<Vec<u8>>> {
    let mut found = Vec::new();
    for name in [CURRENT, NEXT] {
        match fs::read(esp.join(name)) {
            Ok(config) => found.push(config),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{name}: {e}").into()),
        }
    }
    Ok(found)
}

pub fn write(esp: &Path, config: &[u8]) -> Result<()> {
    let (current, next) = (esp.join(CURRENT), esp.join(NEXT));
    fs::create_dir_all(esp.join("crucible"))?;
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(&next)?;
    f.write_all(config)?;
    f.sync_all()?;
    sync(esp)?;
    fs::rename(&next, &current)?;
    sync(esp)
}

pub fn remove(esp: &Path) -> Result<()> {
    for name in [CURRENT, NEXT] {
        match fs::remove_file(esp.join(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("{name}: {e}").into()),
            _ => {}
        }
    }
    sync(esp)
}

fn sync(esp: &Path) -> Result<()> {
    Ok(File::open(esp.join("crucible"))?.sync_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_replaces_the_one_before() {
        let esp = std::env::temp_dir().join(format!("crucible-boot-key-{}", std::process::id()));
        fs::create_dir_all(&esp).unwrap();
        assert!(read(&esp).unwrap().is_empty());
        write(&esp, b"first").unwrap();
        write(&esp, b"second").unwrap();
        assert_eq!(read(&esp).unwrap(), [b"second"]);
        // Cut off between writing it and renaming it.
        fs::write(esp.join(NEXT), b"third").unwrap();
        assert_eq!(read(&esp).unwrap(), [b"second".as_slice(), b"third"]);
        remove(&esp).unwrap();
        assert!(read(&esp).unwrap().is_empty());
        fs::remove_dir_all(esp).unwrap();
    }
}
