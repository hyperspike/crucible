//! The dm-verity root.
//!
//! Everything the kernel needs to check the root (its hash and its size)
//! comes from the signed command line. The hash partition holds only the
//! hash tree, with no superblock, so nothing read from the disk is trusted
//! before it has been checked.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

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
        let dm = OpenOptions::new().read(true).write(true).open("/dev/mapper/control")?;
        let mut buf = Buf::new("crucible-root")?;
        buf.ioctl(&dm, DEV_CREATE)?;
        let minor = buf.minor();
        let mut load = Buf::new("crucible-root")?;
        load.target(self.sectors(), "verity", &self.table(data, hash))?;
        load.ioctl(&dm, TABLE_LOAD)?;
        // Without DM_SUSPEND_FLAG, DEV_SUSPEND resumes, which makes the
        // loaded table live.
        Buf::new("crucible-root")?.ioctl(&dm, DEV_SUSPEND)?;
        Ok(PathBuf::from(format!("/dev/dm-{minor}")))
    }
}

fn uuid(hex: &str) -> String {
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

// From linux/dm-ioctl.h.
const DEV_CREATE: u32 = 3;
const DEV_SUSPEND: u32 = 6;
const TABLE_LOAD: u32 = 9;
const READONLY_FLAG: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct DmIoctl {
    version: [u32; 3],
    data_size: u32,
    data_start: u32,
    target_count: u32,
    open_count: i32,
    flags: u32,
    event_nr: u32,
    padding: u32,
    dev: u64,
    name: [u8; 128],
    uuid: [u8; 129],
    data: [u8; 7],
}

#[repr(C)]
struct DmTargetSpec {
    sector_start: u64,
    length: u64,
    status: i32,
    next: u32,
    target_type: [u8; 16],
}

const HEADER: usize = size_of::<DmIoctl>();
const SPEC: usize = size_of::<DmTargetSpec>();
const BUF: usize = 2048;
const _: () = assert!(HEADER == 312 && SPEC == 40);

/// An ioctl buffer: the header, then one target and its parameters.
#[repr(C, align(8))]
struct Buf {
    header: DmIoctl,
    spec: DmTargetSpec,
    params: [u8; BUF - HEADER - SPEC],
}

impl Buf {
    fn new(name: &str) -> Result<Box<Self>> {
        let mut header = DmIoctl {
            version: [4, 0, 0],
            data_size: BUF as u32,
            data_start: HEADER as u32,
            target_count: 0,
            open_count: 0,
            flags: READONLY_FLAG,
            event_nr: 0,
            padding: 0,
            dev: 0,
            name: [0; 128],
            uuid: [0; 129],
            data: [0; 7],
        };
        copy(&mut header.name, name)?;
        let spec = DmTargetSpec { sector_start: 0, length: 0, status: 0, next: 0, target_type: [0; 16] };
        Ok(Box::new(Self { header, spec, params: [0; BUF - HEADER - SPEC] }))
    }

    fn target(&mut self, sectors: u64, kind: &str, params: &str) -> Result<()> {
        self.header.target_count = 1;
        self.spec.length = sectors;
        copy(&mut self.spec.target_type, kind)?;
        copy(&mut self.params, params)
    }

    fn ioctl(&mut self, dm: &File, cmd: u32) -> Result<()> {
        // _IOWR(0xfd, cmd, struct dm_ioctl)
        let request = (3u32 << 30) | ((HEADER as u32) << 16) | (0xfd << 8) | cmd;
        // SAFETY: the kernel reads and writes at most data_size bytes, which
        // is exactly this struct's size.
        let rc = unsafe { libc::ioctl(dm.as_raw_fd(), request as _, std::ptr::from_mut(self)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("device-mapper command {cmd}: {err}").into());
        }
        Ok(())
    }

    /// The minor number, from the kernel's huge_encode_dev.
    fn minor(&self) -> u64 {
        let dev = self.header.dev;
        (dev & 0xff) | ((dev >> 12) & 0xfff00)
    }
}

const _: () = assert!(size_of::<Buf>() == BUF);

/// Copies a string and leaves room for its NUL.
fn copy(dst: &mut [u8], src: &str) -> Result<()> {
    if src.len() >= dst.len() {
        return Err(format!("{src:?} is too long for device-mapper").into());
    }
    dst[..src.len()].copy_from_slice(src.as_bytes());
    Ok(())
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

    #[test]
    fn long_strings_are_refused() {
        assert!(Buf::new(&"x".repeat(128)).is_err());
        assert!(Buf::new(&"x".repeat(127)).is_ok());
    }
}
