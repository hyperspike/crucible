//! The node that a disk already has. The installer changes nothing on it
//! unless the site's server says so (docs/node-trust.md, "Repair").

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crucible_attest::Orders;
use nix::mount::{MsFlags, mount, umount};

use crate::disk::{self, Disk, Holds};
use crate::layout::{Esp, KERNEL, Target};
use crate::{Result, kernel, log};

/// How long disks have to appear. Storage controllers and their disks are
/// probed while this already runs.
const APPEAR: Duration = Duration::from_secs(15);
const MOUNT: &str = "/run/esp";
const ORDER: &str = "crucible/order";

pub struct Node {
    pub esp: Esp,
    /// Why its OS can't start, if it can't.
    pub damage: Option<String>,
    /// The order it was last installed by.
    followed: Option<String>,
}

/// The disk with a node on it, if there is one.
pub fn find() -> Result<Option<Disk>> {
    let deadline = Instant::now() + APPEAR;
    loop {
        let mut nodes: Vec<_> = disk::find()?.into_iter().filter(|d| d.holds == Holds::Node).collect();
        match nodes.len() {
            0 if Instant::now() < deadline => std::thread::sleep(Duration::from_secs(1)),
            0 | 1 => return Ok(nodes.pop()),
            _ => return Err("two disks have a node".into()),
        }
    }
}

impl Node {
    pub fn read(disk: &Disk, target: &mut Target) -> Result<Self> {
        let esp = target.esp().ok_or("the disk has no node")?;
        let (files, order) = match with_esp(disk, |at| {
            let order = match fs::read_to_string(at.join(ORDER)) {
                Ok(order) => Some(order).filter(|o| !o.is_empty()),
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{ORDER}: {e}").into()),
            };
            let kernel = fs::read(at.join(KERNEL)).map_err(|e| format!("{KERNEL}: {e}"))?;
            Ok((if kernel::is_whole(&kernel) { Ok(()) } else { Err("the kernel is damaged".into()) }, order))
        }) {
            Ok(read) => read,
            // An install that was cut off leaves no file system either.
            Err(e) => (Err(e), None),
        };
        let damage = files.and_then(|()| target.check_root()).err().map(|e| e.to_string());
        Ok(Self { esp, damage, followed: order })
    }

    /// Why to install over this node, if the orders say to.
    pub fn reason(&self, orders: &Orders) -> Option<String> {
        if let Some(order) = &orders.reinstall
            && self.followed.as_ref() != Some(order)
        {
            return Some(format!("it's ordered to, by {order:?}"));
        }
        // The server may say so to one that isn't.
        self.damage.as_ref().filter(|_| orders.repair).map(|why| format!("the site wants it repaired: {why}"))
    }
}

/// Reads the disk's EFI system partition.
fn with_esp<T>(disk: &Disk, read: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let partition = partition(disk)?;
    fs::create_dir_all(MOUNT)?;
    let flags = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(&partition), MOUNT, Some("vfat"), flags, None::<&str>)
        .map_err(|e| format!("the EFI system partition has no file system: {e}"))?;
    let result = read(Path::new(MOUNT));
    // An install writes to the partition underneath.
    umount(MOUNT).map_err(|e| format!("unmount {MOUNT}: {e}"))?;
    result
}

fn partition(disk: &Disk) -> Result<PathBuf> {
    let name = disk.path.file_name().ok_or("the disk has no name")?;
    for entry in fs::read_dir(Path::new("/sys/block").join(name))? {
        let entry = entry?;
        let uevent = fs::read_to_string(entry.path().join("uevent")).unwrap_or_default();
        if uevent.lines().any(|l| l == "PARTNAME=crucible-esp") {
            return Ok(Path::new("/dev").join(entry.file_name()));
        }
    }
    Err("the disk has no EFI system partition".into())
}

/// Says what the installer found, for whoever reads the console.
pub fn report(disk: &Disk, node: &Node) {
    let state = node.damage.as_deref().map_or("is whole".into(), |why| format!("can't start: {why}"));
    log(&format!("{} has this machine's node, and its OS {state}", disk.path.display()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_is_left_alone_without_a_new_order() {
        let node = |damage: Option<&str>, followed: Option<&str>| Node {
            esp: Esp { number: 1, first_block: 0, blocks: 0, id: [0; 16] },
            damage: damage.map(Into::into),
            followed: followed.map(Into::into),
        };
        let orders = |reinstall: Option<&str>, repair| Orders { reinstall: reinstall.map(Into::into), repair };
        let damaged = Some("the root is damaged");
        for (node, orders, installs) in [
            (node(None, None), orders(None, false), false),
            (node(damaged, None), orders(None, false), false),
            (node(None, None), orders(None, true), false),
            (node(damaged, None), orders(None, true), true),
            (node(None, None), orders(Some("1"), false), true),
            (node(None, Some("1")), orders(Some("1"), false), false),
            (node(None, Some("1")), orders(Some("2"), false), true),
            (node(damaged, Some("1")), orders(Some("1"), false), false),
            (node(damaged, Some("1")), orders(Some("1"), true), true),
        ] {
            assert_eq!(node.reason(&orders).is_some(), installs, "{:?} {orders:?}", node.damage);
        }
    }
}
