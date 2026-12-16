//! Makes the firmware boot what was installed, before anything else it knows.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::layout::{Esp, KERNEL};

const VARIABLES: &str = "/sys/firmware/efi/efivars";
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// Non-volatile, and usable by the firmware and the OS.
const ATTRIBUTES: u32 = 7;
/// What the firmware's menu calls the entry, and how it's found again.
const NAME: &str = "crucible";

nix::ioctl_read!(get_flags, b'f', 1, libc::c_long);
nix::ioctl_write_ptr!(set_flags, b'f', 2, libc::c_long);
const IMMUTABLE: libc::c_long = 0x10;

pub fn set(esp: &Esp) -> Result<()> {
    let order = read("BootOrder")?.unwrap_or_default();
    let order: Vec<u16> = order.as_chunks().0.iter().copied().map(u16::from_le_bytes).collect();
    let mut entries = Vec::new();
    for file in fs::read_dir(VARIABLES)? {
        let file = file?.file_name();
        let number = file.to_str().and_then(|f| f.strip_suffix(GLOBAL)?.strip_suffix('-')?.strip_prefix("Boot"));
        let Some(number) = number.filter(|n| n.len() == 4).and_then(|n| u16::from_str_radix(n, 16).ok()) else {
            continue;
        };
        entries.push((number, read(&format!("Boot{number:04X}"))?.unwrap_or_default()));
    }
    let (number, order) = plan(&entries, &order);
    write(&format!("Boot{number:04X}"), &entry(esp))?;
    write("BootOrder", &order.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>())
}

/// Which entry to write, reusing ours if there is one, and the new order with
/// it first.
fn plan(entries: &[(u16, Vec<u8>)], order: &[u16]) -> (u16, Vec<u16>) {
    let name = utf16(NAME);
    let ours = entries.iter().find(|(_, e)| e.get(6..6 + name.len()) == Some(&name)).map(|(n, _)| *n);
    let number = ours.unwrap_or_else(|| (0..u16::MAX).find(|n| entries.iter().all(|(m, _)| m != n)).unwrap_or(0));
    let rest = order.iter().copied().filter(|n| *n != number);
    (number, std::iter::once(number).chain(rest).collect())
}

/// An EFI_LOAD_OPTION for the kernel: the partition it's on, and its path.
fn entry(esp: &Esp) -> Vec<u8> {
    let node = |kind: u8, subkind: u8, data: &[u8]| {
        let length = (data.len() as u16 + 4).to_le_bytes();
        [&[kind, subkind, length[0], length[1]], data].concat()
    };
    let partition = [
        &esp.number.to_le_bytes()[..],
        &esp.first_block.to_le_bytes(),
        &esp.blocks.to_le_bytes(),
        &esp.id,
        // A GPT partition, and its ID is a GUID.
        &[2, 2],
    ]
    .concat();
    let file = utf16(&format!("\\{}", KERNEL.replace('/', "\\")));
    let path = [node(4, 1, &partition), node(4, 4, &file), node(0x7f, 0xff, &[])].concat();
    [&1u32.to_le_bytes()[..], &(path.len() as u16).to_le_bytes(), &utf16(NAME), &path].concat()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn path(name: &str) -> PathBuf {
    Path::new(VARIABLES).join(format!("{name}-{GLOBAL}"))
}

fn read(name: &str) -> Result<Option<Vec<u8>>> {
    match fs::read(path(name)) {
        // Four bytes of attributes come first.
        Ok(v) => Ok(Some(v.get(4..).unwrap_or_default().to_vec())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {name}: {e}").into()),
    }
}

fn write(name: &str, value: &[u8]) -> Result<()> {
    let path = path(name);
    // The kernel makes most variables immutable, against rm -rf.
    match File::open(&path) {
        Ok(f) => {
            let mut flags = 0;
            // SAFETY: f is open, and flags outlives both calls.
            unsafe {
                get_flags(f.as_raw_fd(), &mut flags)?;
                flags &= !IMMUTABLE;
                set_flags(f.as_raw_fd(), &flags)?;
            }
        }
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

    const ESP: Esp = Esp { number: 1, first_block: 2048, blocks: 524_288, id: [0xab; 16] };

    #[test]
    fn the_entry_is_a_load_option() {
        let e = entry(&ESP);
        assert_eq!(&e[..4], 1u32.to_le_bytes());
        let path = &e[6 + utf16(NAME).len()..];
        assert_eq!(usize::from(u16::from_le_bytes([e[4], e[5]])), path.len());
        // Walking the nodes by their lengths ends exactly at the end.
        let (mut at, mut kinds) = (0, Vec::new());
        while at < path.len() {
            kinds.push((path[at], path[at + 1], u16::from_le_bytes([path[at + 2], path[at + 3]])));
            at += usize::from(kinds.last().unwrap().2);
        }
        assert_eq!(at, path.len());
        assert_eq!(kinds, [(4, 1, 42), (4, 4, 4 + 2 * 22), (0x7f, 0xff, 4)]);
    }

    #[test]
    fn goes_first_and_is_reused() {
        let other = vec![0; 40];
        let entries = [(0, other.clone()), (1, other)];
        assert_eq!(plan(&entries, &[1, 0]), (2, vec![2, 1, 0]));
        let entries = [&entries[..], &[(7, entry(&ESP))]].concat();
        assert_eq!(plan(&entries, &[1, 7, 0]), (7, vec![7, 1, 0]));
        assert_eq!(plan(&[], &[]), (0, vec![0]));
    }
}
