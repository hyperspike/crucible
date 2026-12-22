//! The firmware's variables and boot entries, through efivarfs. PID 1 uses it
//! too, so it needs little and panics at nothing it reads.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Where efivarfs has to be mounted.
pub const VARIABLES: &str = "/sys/firmware/efi/efivars";
/// Whose variables the specification's own are.
pub const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// Whose crucible's are.
pub const CRUCIBLE: &str = "5f0e7c52-3b1d-4d5e-9a57-0c9e2f6b41d3";
/// The entry that starts the node on the disk, from the committed kernel at
/// the removable-media path (KERNEL). The firmware's menu shows it.
pub const NODE: &str = "crucible";
/// Where the firmware looks when no boot entry says otherwise, so a machine
/// that lost its boot entries still starts. It holds the committed kernel.
pub const KERNEL: &str = "EFI/BOOT/BOOTX64.EFI";

/// One of the two slots of a disk: a root, its hash tree, and a kernel on the
/// EFI system partition (docs/self-managed.md, "Booting without a bootloader").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub fn letter(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// Its boot entry's name.
    pub fn entry(self) -> &'static str {
        match self {
            Self::A => "crucible-a",
            Self::B => "crucible-b",
        }
    }

    /// Its kernel's path on the EFI system partition.
    pub fn kernel(self) -> String {
        format!("EFI/crucible/{}.efi", self.letter())
    }
}
/// The entry that starts the installer from the network.
pub const INSTALLER: &str = "crucible installer";

/// Non-volatile, and usable by the firmware and the OS.
const ATTRIBUTES: u32 = 7;

nix::ioctl_read!(get_flags, b'f', 1, libc::c_long);
nix::ioctl_write_ptr!(set_flags, b'f', 2, libc::c_long);
const IMMUTABLE: libc::c_long = 0x10;

/// An EFI_LOAD_OPTION that the firmware has.
pub struct Entry {
    pub number: u16,
    option: Vec<u8>,
}

impl Entry {
    pub fn new(number: u16, option: Vec<u8>) -> Self {
        Self { number, option }
    }

    pub fn is_named(&self, name: &str) -> bool {
        let name = utf16(name);
        self.option.get(6..6 + name.len()) == Some(&name)
    }

    /// The device path: where the program is.
    pub fn path(&self) -> Option<&[u8]> {
        let length = u16::from_le_bytes(self.option.get(4..6)?.try_into().ok()?);
        let name = self.option.get(6..)?.as_chunks::<2>().0.iter().position(|c| *c == [0, 0])?;
        let start = 6 + 2 * (name + 1);
        self.option.get(start..start + usize::from(length))
    }

    /// The first node of its path, if that's a partition of a disk.
    pub fn partition(&self) -> Option<&[u8]> {
        let path = self.path()?;
        let length = usize::from(u16::from_le_bytes(path.get(2..4)?.try_into().ok()?));
        (path.get(..2) == Some(&[4, 1]) && length >= 4).then(|| path.get(..length)).flatten()
    }

    /// Whether it starts something from the network: its path has a network
    /// card's address in it.
    pub fn is_network(&self) -> bool {
        let mut rest = self.path().unwrap_or_default();
        while let [kind, subkind, low, high, ..] = *rest {
            if (kind, subkind) == (3, 11) {
                return true;
            }
            match rest.get(usize::from(u16::from_le_bytes([low, high])).max(4)..) {
                Some(next) => rest = next,
                None => return false,
            }
        }
        false
    }
}

/// An EFI_LOAD_OPTION for a program at a device path.
pub fn option(name: &str, path: &[u8]) -> Result<Vec<u8>> {
    Ok([&1u32.to_le_bytes()[..], &u16::try_from(path.len())?.to_le_bytes(), &utf16(name), path].concat())
}

/// A device path's node for a GPT partition.
pub fn partition(number: u32, first_block: u64, blocks: u64, id: &[u8; 16]) -> Vec<u8> {
    let data = [
        &number.to_le_bytes()[..],
        &first_block.to_le_bytes(),
        &blocks.to_le_bytes(),
        id,
        // A GPT partition, and its ID is a GUID.
        &[2, 2],
    ]
    .concat();
    node(4, 1, &data)
}

/// A device path for a file on a partition, as `partition` or
/// `Entry::partition` gives it: the partition, the file's path, the end.
pub fn file_path(partition: &[u8], file: &str) -> Vec<u8> {
    let file = utf16(&format!("\\{}", file.replace('/', "\\")));
    [partition, &node(4, 4, &file), &node(0x7f, 0xff, &[])].concat()
}

fn node(kind: u8, subkind: u8, data: &[u8]) -> Vec<u8> {
    let length = (data.len() as u16 + 4).to_le_bytes();
    [&[kind, subkind, length[0], length[1]], data].concat()
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

pub fn entries() -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for file in fs::read_dir(VARIABLES)? {
        let file = file?.file_name();
        let number = file.to_str().and_then(|f| f.strip_suffix(GLOBAL)?.strip_suffix('-')?.strip_prefix("Boot"));
        let Some(number) = number.filter(|n| n.len() == 4).and_then(|n| u16::from_str_radix(n, 16).ok()) else {
            continue;
        };
        entries.push(Entry::new(number, read(&entry_name(number), GLOBAL)?.unwrap_or_default()));
    }
    Ok(entries)
}

pub fn entry_name(number: u16) -> String {
    format!("Boot{number:04X}")
}

/// The entries the firmware tries, in order.
pub fn boot_order() -> Result<Vec<u16>> {
    Ok(read("BootOrder", GLOBAL)?.unwrap_or_default().as_chunks().0.iter().copied().map(u16::from_le_bytes).collect())
}

pub fn set_boot_order(order: &[u16]) -> Result<()> {
    write("BootOrder", GLOBAL, &order.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>())
}

/// The entry the firmware started this boot with. A kexec doesn't change it.
pub fn boot_current() -> Result<Option<u16>> {
    Ok(read("BootCurrent", GLOBAL)?.and_then(|n| Some(u16::from_le_bytes(n.try_into().ok()?))))
}

/// The number of the entry with this name, or one that's free and not taken.
pub fn number(known: &[Entry], name: &str, taken: &[u16]) -> u16 {
    let free = |n: &u16| !taken.contains(n) && known.iter().all(|e| e.number != *n);
    known.iter().find(|e| e.is_named(name)).map_or_else(|| (0..u16::MAX).find(free).unwrap_or(0), |e| e.number)
}

/// Has the firmware start this entry the next time, and only then.
pub fn boot_next(number: u16) -> Result<()> {
    write("BootNext", GLOBAL, &number.to_le_bytes())
}

fn path(name: &str, vendor: &str) -> PathBuf {
    Path::new(VARIABLES).join(format!("{name}-{vendor}"))
}

pub fn read(name: &str, vendor: &str) -> Result<Option<Vec<u8>>> {
    match fs::read(path(name, vendor)) {
        // Four bytes of attributes come first.
        Ok(v) => Ok(Some(v.get(4..).unwrap_or_default().to_vec())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {name}: {e}").into()),
    }
}

/// Deletes a variable, if it's there.
pub fn remove(name: &str, vendor: &str) -> Result<()> {
    let path = path(name, vendor);
    match File::open(&path) {
        Ok(f) => mutable(&f, name)?,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{name}: {e}").into()),
    }
    fs::remove_file(&path).map_err(|e| format!("remove {name}: {e}").into())
}

/// The kernel makes most variables immutable, against rm -rf.
fn mutable(f: &File, name: &str) -> Result<()> {
    let mut flags = 0;
    // SAFETY: f is open, and flags outlives both calls.
    unsafe {
        get_flags(f.as_raw_fd(), &mut flags).map_err(|e| format!("{name}: {e}"))?;
        flags &= !IMMUTABLE;
        set_flags(f.as_raw_fd(), &flags).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

pub fn write(name: &str, vendor: &str, value: &[u8]) -> Result<()> {
    let path = path(name, vendor);
    match File::open(&path) {
        Ok(f) => mutable(&f, name)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{name}: {e}").into()),
    }
    let mut f = OpenOptions::new().write(true).create(true).truncate(false).open(&path)?;
    // One write is one update of the variable.
    let value = [&ATTRIBUTES.to_le_bytes(), value].concat();
    let n = f.write(&value).map_err(|e| format!("write {name}: {e}"))?;
    if n != value.len() {
        return Err(format!("write {name}: only {n} bytes").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK: &[u8] = &[4, 1, 6, 0, 1, 2, 0x7f, 0xff, 4, 0];
    const NETWORK: &[u8] = &[2, 1, 4, 0, 3, 11, 6, 0, 0, 0, 3, 24, 4, 0, 0x7f, 0xff, 4, 0];

    #[test]
    fn tells_entries_apart() {
        let node = Entry::new(1, option(NODE, DISK).unwrap());
        let installer = Entry::new(2, [option(INSTALLER, NETWORK).unwrap(), b"optional data".to_vec()].concat());
        assert!(node.is_named(NODE) && !node.is_named(INSTALLER));
        assert!(installer.is_named(INSTALLER) && !installer.is_named(NODE));
        assert_eq!((node.path(), installer.path()), (Some(DISK), Some(NETWORK)));
        assert!(!node.is_network() && installer.is_network());
    }

    #[test]
    fn a_file_on_a_partition() {
        let hd = partition(1, 2048, 524_288, &[0xab; 16]);
        let path = file_path(&hd, &Slot::B.kernel());
        // Walking the nodes by their lengths ends exactly at the end.
        let (mut at, mut kinds) = (0, Vec::new());
        while at < path.len() {
            kinds.push((path[at], path[at + 1], u16::from_le_bytes([path[at + 2], path[at + 3]])));
            at += usize::from(kinds.last().unwrap().2);
        }
        assert_eq!(at, path.len());
        assert_eq!(kinds, [(4, 1, 42), (4, 4, 4 + 2 * 20), (0x7f, 0xff, 4)]);
        let entry = Entry::new(3, option(Slot::B.entry(), &path).unwrap());
        assert_eq!(entry.partition(), Some(&hd[..]));
        assert_eq!(file_path(entry.partition().unwrap(), KERNEL), file_path(&hd, KERNEL));
        assert!(Entry::new(0, option(NODE, DISK).unwrap()).partition().is_some());
        assert!(Entry::new(0, option(INSTALLER, NETWORK).unwrap()).partition().is_none());
    }

    #[test]
    fn entries_are_reused() {
        let other = |n| Entry::new(n, option("UEFI HTTPv4", b"").unwrap());
        assert_eq!(number(&[other(0), other(1)], NODE, &[]), 2);
        assert_eq!(number(&[other(0), other(1)], INSTALLER, &[2]), 3);
        let ours = Entry::new(7, option(NODE, DISK).unwrap());
        assert_eq!(number(&[other(0), ours], NODE, &[]), 7);
        assert_eq!(number(&[], NODE, &[]), 0);
    }

    #[test]
    fn a_malformed_entry_is_no_network_entry() {
        let good = option("x", NETWORK).unwrap();
        for length in 0..good.len() {
            let e = Entry::new(0, good[..length].to_vec());
            assert!(e.path().is_none() && !e.is_network(), "{length} bytes");
        }
        // A node of no length, and one that's longer than the path.
        for path in [&[1, 1, 0, 0][..], &[1, 1, 200, 0], &[1, 1]] {
            assert!(!Entry::new(0, option("x", path).unwrap()).is_network());
        }
    }
}
