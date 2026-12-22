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
use crate::{Result, log};
use crucible_image::kernel;

/// How long disks have to appear. Storage controllers and their disks are
/// probed while this already runs.
const APPEAR: Duration = Duration::from_secs(15);
const MOUNT: &str = "/run/esp";
const ORDER: &str = "crucible/order";
const RESET: &str = "crucible/reset";

pub struct Node {
    pub esp: Esp,
    /// Why its OS can't start, if it can't.
    pub damage: Option<String>,
    /// What it was installed by before.
    followed: Followed,
    /// It was to reset its /var, and hasn't started since.
    resets: bool,
}

/// The last orders that were followed, each once. An install notes them on the
/// disk, a line for each.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Followed {
    reinstall: Option<String>,
    reset: Option<String>,
    wipe: Option<String>,
}

impl Followed {
    fn parse(text: &str) -> Self {
        let mut lines = text.lines().map(|l| Some(l.to_string()).filter(|l| !l.is_empty()));
        let mut next = || lines.next().flatten();
        Self { reinstall: next(), reset: next(), wipe: next() }
    }

    /// These and the new ones.
    pub fn and(self, orders: &Orders) -> Self {
        Self {
            reinstall: orders.reinstall.clone().or(self.reinstall),
            reset: orders.reset.clone().or(self.reset),
            wipe: orders.wipe.clone().or(self.wipe),
        }
    }

    pub fn note(&self) -> String {
        [&self.reinstall, &self.reset, &self.wipe].map(|o| format!("{}\n", o.as_deref().unwrap_or_default())).concat()
    }

    /// The order to wipe the machine, if it's a new one.
    pub fn new_wipe<'a>(&self, orders: &'a Orders) -> Option<&'a String> {
        orders.wipe.as_ref().filter(|order| self.wipe.as_ref() != Some(order))
    }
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
        let (files, followed, resets) = match with_esp(disk, |at| {
            let note = |name: &str| match fs::read_to_string(at.join(name)) {
                Ok(note) => Ok(note),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
                Err(e) => Err(format!("{name}: {e}")),
            };
            let (followed, resets) = (Followed::parse(&note(ORDER)?), !note(RESET)?.is_empty());
            let kernel = fs::read(at.join(KERNEL)).map_err(|e| format!("{KERNEL}: {e}"))?;
            let files = if kernel::is_whole(&kernel) { Ok(()) } else { Err("the kernel is damaged".into()) };
            Ok((files, followed, resets))
        }) {
            Ok(read) => read,
            // An install that was cut off leaves no file system either.
            Err(e) => (Err(e), Followed::default(), false),
        };
        let damage = files.and_then(|()| target.check_root()).err().map(|e| e.to_string());
        Ok(Self { esp, damage, followed, resets })
    }

    /// Why to install over this node, if the orders say to.
    pub fn reason(&self, orders: &Orders) -> Option<String> {
        if let Some(order) = self.followed.new_wipe(orders) {
            return Some(format!("it's ordered to, and to make a new /var, by {order:?}"));
        }
        if let Some(order) = &orders.reinstall
            && self.followed.reinstall.as_ref() != Some(order)
        {
            return Some(format!("it's ordered to, by {order:?}"));
        }
        if let Some(order) = self.new_reset(orders) {
            return Some(format!("it's ordered to, and to reset /var, by {order:?}"));
        }
        // The server may say so to one that isn't.
        self.damage.as_ref().filter(|_| orders.repair).map(|why| format!("the site wants it repaired: {why}"))
    }
}

impl Node {
    fn new_reset<'a>(&self, orders: &'a Orders) -> Option<&'a String> {
        orders.reset.as_ref().filter(|order| self.followed.reset.as_ref() != Some(order))
    }

    /// Whether the node has to reset its /var once it's installed again.
    pub fn resets(&self, orders: &Orders) -> bool {
        self.resets || self.new_reset(orders).is_some()
    }

    pub fn followed(&self) -> Followed {
        self.followed.clone()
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
            followed: Followed { reinstall: followed.map(Into::into), ..Followed::default() },
            resets: false,
        };
        let orders = |reinstall: Option<&str>, repair| Orders {
            reinstall: reinstall.map(Into::into),
            repair,
            ..Orders::default()
        };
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
            assert!(!node.resets(&orders), "nobody ordered that");
        }
    }

    #[test]
    fn var_is_reset_once_for_each_order() {
        let mut node = Node {
            esp: Esp { number: 1, first_block: 0, blocks: 0, id: [0; 16] },
            damage: None,
            // As it was noted before there were resets.
            followed: Followed::parse("1"),
            resets: false,
        };
        let orders = |reset: Option<&str>| Orders {
            reinstall: Some("1".into()),
            reset: reset.map(Into::into),
            ..Orders::default()
        };
        let installs = |node: &Node, orders: &Orders| (node.reason(orders).is_some(), node.resets(orders));
        assert_eq!(installs(&node, &orders(None)), (false, false));
        assert_eq!(installs(&node, &orders(Some("a"))), (true, true));

        node.followed = Followed::parse(&node.followed().and(&orders(Some("a"))).note());
        assert_eq!(node.followed, Followed { reinstall: Some("1".into()), reset: Some("a".into()), wipe: None });
        assert_eq!(installs(&node, &orders(Some("a"))), (false, false));
        assert_eq!(installs(&node, &orders(Some("b"))), (true, true));
        // An install that has no such order forgets none.
        assert_eq!(node.followed().and(&orders(None)), node.followed);
        // Installed again before it started.
        node.resets = true;
        assert!(node.resets(&orders(None)));
    }
    #[test]
    fn a_machine_is_wiped_once_for_each_order() {
        let orders = |wipe: Option<&str>| Orders { wipe: wipe.map(Into::into), ..Orders::default() };
        // As it was noted before there was wiping.
        let mut node = Node {
            esp: Esp { number: 1, first_block: 0, blocks: 0, id: [0; 16] },
            damage: None,
            followed: Followed::parse("1\n2\n"),
            resets: false,
        };
        assert!(node.reason(&orders(None)).is_none());
        assert!(node.reason(&orders(Some("a"))).is_some());
        assert!(!node.resets(&orders(Some("a"))), "there's nothing left to reset");
        node.followed = Followed::parse(&node.followed().and(&orders(Some("a"))).note());
        assert_eq!(node.followed.note(), "1\n2\na\n");
        assert!(node.reason(&orders(Some("a"))).is_none());
        assert!(node.reason(&orders(Some("b"))).is_some());
    }
}
