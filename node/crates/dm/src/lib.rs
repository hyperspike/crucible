//! Device-mapper, through the kernel's ioctls: just enough to create a device
//! with one target.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::PathBuf;

#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

/// Creates a device of one target, and returns its node. devtmpfs makes the
/// node, so this works before udevd runs.
pub fn create(name: &str, sectors: u64, kind: &str, params: &str, access: Access) -> Result<PathBuf, Error> {
    let flags = SECURE_DATA_FLAG | if access == Access::ReadOnly { READONLY_FLAG } else { 0 };
    let dm = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")
        .map_err(|e| Error(format!("open /dev/mapper/control: {e}")))?;
    let mut buf = Buf::new(name, flags)?;
    buf.ioctl(&dm, DEV_CREATE)?;
    let minor = buf.minor();
    let mut load = Buf::new(name, flags)?;
    load.target(sectors, kind, params)?;
    load.ioctl(&dm, TABLE_LOAD)?;
    // Without DM_SUSPEND_FLAG, DEV_SUSPEND resumes, which makes the loaded
    // table live.
    Buf::new(name, flags)?.ioctl(&dm, DEV_SUSPEND)?;
    Ok(PathBuf::from(format!("/dev/dm-{minor}")))
}

/// Removes a device that nothing has open.
pub fn remove(name: &str) -> Result<(), Error> {
    let dm = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")
        .map_err(|e| Error(format!("open /dev/mapper/control: {e}")))?;
    Buf::new(name, 0)?.ioctl(&dm, DEV_REMOVE)
}

// From linux/dm-ioctl.h.
const DEV_CREATE: u32 = 3;
const DEV_REMOVE: u32 = 4;
const DEV_SUSPEND: u32 = 6;
const TABLE_LOAD: u32 = 9;
const READONLY_FLAG: u32 = 1;
/// The kernel wipes its own copies of the buffer.
const SECURE_DATA_FLAG: u32 = 1 << 15;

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
    fn new(name: &str, flags: u32) -> Result<Box<Self>, Error> {
        let mut header = DmIoctl {
            version: [4, 0, 0],
            data_size: BUF as u32,
            data_start: HEADER as u32,
            target_count: 0,
            open_count: 0,
            flags,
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

    fn target(&mut self, sectors: u64, kind: &str, params: &str) -> Result<(), Error> {
        self.header.target_count = 1;
        self.spec.length = sectors;
        copy(&mut self.spec.target_type, kind)?;
        copy(&mut self.params, params)
    }

    fn ioctl(&mut self, dm: &File, cmd: u32) -> Result<(), Error> {
        // _IOWR(0xfd, cmd, struct dm_ioctl)
        let request = (3u32 << 30) | ((HEADER as u32) << 16) | (0xfd << 8) | cmd;
        // SAFETY: the kernel reads and writes at most data_size bytes, which
        // is exactly this struct's size.
        let rc = unsafe { libc::ioctl(dm.as_raw_fd(), request as _, std::ptr::from_mut(self)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(Error(format!("device-mapper command {cmd}: {err}")));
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

impl Drop for Buf {
    /// The parameters may hold a key.
    fn drop(&mut self) {
        for b in &mut self.params {
            // SAFETY: b is a valid reference; volatile, so it isn't optimized
            // away as a write nobody reads.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// Copies a string and leaves room for its NUL.
fn copy(dst: &mut [u8], src: &str) -> Result<(), Error> {
    if src.len() >= dst.len() {
        // Not the string itself, which may hold a key.
        return Err(Error(format!("a string of {} bytes is too long for device-mapper", src.len())));
    }
    dst[..src.len()].copy_from_slice(src.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_strings_are_refused() {
        assert!(Buf::new(&"x".repeat(128), 0).is_err());
        assert!(Buf::new(&"x".repeat(127), 0).is_ok());
    }
}
