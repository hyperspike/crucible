//! Makes the firmware boot what was installed, before anything else it knows.

use crucible_efi::{Entry, GLOBAL, INSTALLER, NODE, boot_next, entries, entry_name, option, read, utf16, write};

use crate::Result;
use crate::layout::{Esp, KERNEL};

/// Puts the node first, and keeps the way this installer was started as an
/// entry of its own, so that a node that can't boot can start it again
/// (crates/init, failed_boots.rs). The firmware numbers its own entries anew
/// when the hardware changes, and may have several for the network. This one is
/// known to work.
pub fn set(esp: &Esp) -> Result<()> {
    let known = entries()?;
    let current = read("BootCurrent", GLOBAL)?.and_then(|n| Some(u16::from_le_bytes(n.try_into().ok()?)));
    let from = known.iter().find(|e| Some(e.number) == current && e.is_network());
    let mut order: Vec<u16> =
        read("BootOrder", GLOBAL)?.unwrap_or_default().as_chunks().0.iter().copied().map(u16::from_le_bytes).collect();

    let node = number(&known, NODE, &[]);
    write(&entry_name(node), GLOBAL, &option(NODE, &path(esp))?)?;
    if let Some(path) = from.and_then(Entry::path) {
        let installer = number(&known, INSTALLER, &[node]);
        write(&entry_name(installer), GLOBAL, &option(INSTALLER, path)?)?;
        order = last(installer, &order);
    }
    write("BootOrder", GLOBAL, &first(node, &order).iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>())
}

/// Boots the node next, even if the firmware tries the network first.
pub fn node_next() -> Result<()> {
    let node = entries()?.into_iter().find(|e| e.is_named(NODE)).ok_or("the firmware lost the node's boot entry")?;
    boot_next(node.number)
}

/// The number of the entry with this name, or one that's free.
fn number(known: &[Entry], name: &str, taken: &[u16]) -> u16 {
    let free = |n: &u16| !taken.contains(n) && known.iter().all(|e| e.number != *n);
    known.iter().find(|e| e.is_named(name)).map_or_else(|| (0..u16::MAX).find(free).unwrap_or(0), |e| e.number)
}

fn first(number: u16, order: &[u16]) -> Vec<u16> {
    std::iter::once(number).chain(without(number, order)).collect()
}

fn last(number: u16, order: &[u16]) -> Vec<u16> {
    without(number, order).chain([number]).collect()
}

fn without(number: u16, order: &[u16]) -> impl Iterator<Item = u16> {
    order.iter().copied().filter(move |n| *n != number)
}

/// The kernel's device path: the partition it's on, and its path there.
fn path(esp: &Esp) -> Vec<u8> {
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
    [node(4, 1, &partition), node(4, 4, &file), node(0x7f, 0xff, &[])].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESP: Esp = Esp { number: 1, first_block: 2048, blocks: 524_288, id: [0xab; 16] };

    #[test]
    fn the_path_is_a_device_path() {
        let path = path(&ESP);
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
    fn entries_are_reused() {
        let other = |n| Entry::new(n, option("UEFI HTTPv4", b"").unwrap());
        assert_eq!(number(&[other(0), other(1)], NODE, &[]), 2);
        assert_eq!(number(&[other(0), other(1)], INSTALLER, &[2]), 3);
        let ours = Entry::new(7, option(NODE, &path(&ESP)).unwrap());
        assert_eq!(number(&[other(0), ours], NODE, &[]), 7);
        assert_eq!(number(&[], NODE, &[]), 0);
    }

    #[test]
    fn the_node_goes_first_and_the_installer_last() {
        assert_eq!(first(2, &[1, 0]), [2, 1, 0]);
        assert_eq!(first(7, &[1, 7, 0]), [7, 1, 0]);
        assert_eq!(last(7, &[7, 1, 0]), [1, 0, 7]);
        assert_eq!(first(0, &[]), [0]);
    }
}
