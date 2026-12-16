//! The dm-verity root.
//!
//! Everything the kernel needs to check the root (its hash and its size)
//! comes from the signed command line. The hash partition holds only the
//! hash tree, with no superblock, so nothing read from the disk is trusted
//! before it has been checked.

use std::path::{Path, PathBuf};

use crucible_dm::Access;

use crate::Result;

const BLOCK: u64 = 4096;
const SECTOR: u64 = 512;

#[derive(Debug, PartialEq, Eq)]
pub struct Root {
    blocks: u64,
    hash: String,
}

impl Root {
    pub fn new(blocks: u64, hash: &str) -> Result<Self> {
        if blocks == 0 || blocks > u64::MAX / BLOCK {
            return Err("the root's size is out of range".into());
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the root hash isn't a SHA-256 in hex".into());
        }
        Ok(Self { blocks, hash: hash.to_ascii_lowercase() })
    }

    /// The root partition's UUID: the hash's first 128 bits, as in the
    /// Discoverable Partitions Specification.
    pub fn data_uuid(&self) -> String {
        uuid(&self.hash[..32])
    }

    /// The hash partition's UUID: the hash's last 128 bits.
    pub fn hash_uuid(&self) -> String {
        uuid(&self.hash[32..])
    }

    fn sectors(&self) -> u64 {
        self.blocks * (BLOCK / SECTOR)
    }

    /// The dm-verity target's parameters. There is no salt: it would only
    /// matter if someone could choose the root's contents, and they're
    /// signed. A bad block panics, so the node reboots and falls back
    /// instead of running with part of its root unreadable.
    fn table(&self, data: &Path, hash: &Path) -> String {
        format!(
            "1 {} {} {BLOCK} {BLOCK} {} 0 sha256 {} - 1 panic_on_corruption",
            data.display(),
            hash.display(),
            self.blocks,
            self.hash
        )
    }

    /// Creates the mapped device and returns its node.
    pub fn open(&self, data: &Path, hash: &Path) -> Result<PathBuf> {
        crucible_dm::create("crucible-root", self.sectors(), "verity", &self.table(data, hash), Access::ReadOnly)
            .map_err(Into::into)
    }
}

fn uuid(hex: &str) -> String {
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "00112233445566778899AABBCCDDEEFF0123456789abcdef0123456789abcdef";

    #[test]
    fn uuids_come_from_the_hash() {
        let r = Root::new(10, HASH).unwrap();
        assert_eq!(r.data_uuid(), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(r.hash_uuid(), "01234567-89ab-cdef-0123-456789abcdef");
    }

    #[test]
    fn table_covers_the_whole_root() {
        let r = Root::new(10, HASH).unwrap();
        assert_eq!(r.sectors(), 80);
        assert_eq!(
            r.table(Path::new("/dev/vda2"), Path::new("/dev/vda3")),
            format!("1 /dev/vda2 /dev/vda3 4096 4096 10 0 sha256 {} - 1 panic_on_corruption", HASH.to_lowercase())
        );
    }
}
