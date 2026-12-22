//! Makes the firmware boot what was installed, before anything else it knows.

use crucible_efi::{
    Entry, GLOBAL, INSTALLER, KERNEL, NODE, Slot, boot_current, boot_next, boot_order, entries, entry_name, file_path,
    number, option, partition, set_boot_order, write,
};

use crate::Result;
use crate::layout::Esp;

/// Puts the node first, and keeps the way this installer was started as an
/// entry of its own, so that a node that can't boot can start it again
/// (crates/init, failed_boots.rs). The firmware numbers its own entries anew
/// when the hardware changes, and may have several for the network. This one is
/// known to work.
///
/// If slot A was just written (`slot_a`, on a disk with two slots), its entry
/// goes first, then the node's, which starts the same kernel from where the
/// firmware looks without entries. Slot B is empty then, so its entry, if an
/// earlier install left one, leaves the order. Otherwise the slots' entries
/// stay as the agent left them, behind the node's, which starts the committed
/// kernel.
pub fn set(esp: &Esp, slot_a: bool) -> Result<()> {
    let known = entries()?;
    let current = boot_current()?;
    let from = known.iter().find(|e| Some(e.number) == current && e.is_network());
    let mut order = boot_order()?;

    let node = number(&known, NODE, &[]);
    write(&entry_name(node), GLOBAL, &option(NODE, &path(esp, KERNEL))?)?;
    let mut taken = vec![node];
    if let Some(path) = from.and_then(Entry::path) {
        let installer = number(&known, INSTALLER, &taken);
        write(&entry_name(installer), GLOBAL, &option(INSTALLER, path)?)?;
        taken.push(installer);
        order = last(installer, &order);
    }
    order = first(node, &order);
    if slot_a {
        let a = number(&known, Slot::A.entry(), &taken);
        write(&entry_name(a), GLOBAL, &option(Slot::A.entry(), &path(esp, &Slot::A.kernel()))?)?;
        if let Some(b) = known.iter().find(|e| e.is_named(Slot::B.entry())) {
            order = without(b.number, &order).collect();
        }
        order = first(a, &order);
    }
    set_boot_order(&order)
}

/// Boots the node next, even if the firmware tries the network first.
///
/// It's the slot the firmware would start, the first of them in BootOrder:
/// after an upgrade that's B, which the node entry, pointing at slot A's
/// kernel, isn't. A node installed before slot B has only the node entry.
pub fn node_next() -> Result<()> {
    let next = chosen(&entries()?, &boot_order()?).ok_or("the firmware lost the node's boot entry")?;
    boot_next(next)
}

fn chosen(known: &[Entry], order: &[u16]) -> Option<u16> {
    let named = |name: &str| known.iter().find(|e| e.is_named(name)).map(|e| e.number);
    let slots: Vec<u16> = [Slot::A, Slot::B].iter().filter_map(|s| named(s.entry())).collect();
    order.iter().copied().find(|n| slots.contains(n)).or_else(|| slots.first().copied()).or_else(|| named(NODE))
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

/// A kernel's device path: the partition it's on, and its path there.
fn path(esp: &Esp, file: &str) -> Vec<u8> {
    file_path(&partition(esp.number, esp.first_block, esp.blocks, &esp.id), file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESP: Esp = Esp { number: 1, first_block: 2048, blocks: 524_288, id: [0xab; 16] };

    #[test]
    fn the_path_is_a_device_path() {
        let path = path(&ESP, KERNEL);
        // Walking the nodes by their lengths ends exactly at the end.
        let (mut at, mut kinds) = (0, Vec::new());
        while at < path.len() {
            kinds.push((path[at], path[at + 1], u16::from_le_bytes([path[at + 2], path[at + 3]])));
            at += usize::from(kinds.last().unwrap().2);
        }
        assert_eq!(at, path.len());
        assert_eq!(kinds, [(4, 1, 42), (4, 4, 4 + 2 * 22), (0x7f, 0xff, 4)]);
    }

    fn entry(number: u16, name: &str) -> Entry {
        Entry::new(number, option(name, &[0x7f, 0xff, 4, 0]).unwrap())
    }

    #[test]
    fn the_node_boots_next_from_its_committed_slot() {
        let known = [entry(1, NODE), entry(2, Slot::A.entry()), entry(3, Slot::B.entry()), entry(4, INSTALLER)];
        assert_eq!(chosen(&known, &[2, 1, 4]), Some(2));
        assert_eq!(chosen(&known, &[3, 1, 2, 4]), Some(3), "upgraded to B");
        assert_eq!(chosen(&known, &[4]), Some(2), "neither slot in the order");
        assert_eq!(chosen(&known[..1], &[1]), Some(1), "installed before slot B");
        assert_eq!(chosen(&known[3..], &[4]), None);
    }

    #[test]
    fn the_node_goes_first_and_the_installer_last() {
        assert_eq!(first(2, &[1, 0]), [2, 1, 0]);
        assert_eq!(first(7, &[1, 7, 0]), [7, 1, 0]);
        assert_eq!(last(7, &[7, 1, 0]), [1, 0, 7]);
        assert_eq!(first(0, &[]), [0]);
    }
}
