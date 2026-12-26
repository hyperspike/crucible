//! Moves the node to another release on the operator's order, through the
//! slot it isn't running (docs/self-managed.md, "Upgrades"), and reports what
//! it runs.
//!
//! A release is a root, its size, and the signed kernel whose command line
//! names the root's hash. Everything is checked against the order's hashes
//! before it's used, so where it's fetched from doesn't matter. The kernel's
//! signature is checked again by whatever starts it: the running kernel for a
//! kexec, the firmware for a reboot.
//!
//! A slot is committed once the firmware itself has started it and the node
//! came up: then its entry is first in BootOrder and its kernel is the one at
//! the removable-media path. A slot that was only kexec'd into isn't, and the
//! other slot, the way back, isn't written over until it is. The next upgrade
//! of such a node reboots it through the firmware first.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crucible_dm::Access;
use crucible_efi::{
    Entry, GLOBAL, KERNEL, Slot, VARIABLES, boot_current, boot_next, boot_order, entries, entry_name, file_path,
    number, option, partition, set_boot_order, write,
};
use crucible_image::{hex, kernel, parse_hash, slots, verity};
use crucible_init_api::{Request, SOCKET, call};
use nix::mount::{MsFlags, mount, umount};
use serde::{Deserialize, Serialize};

use crate::boot_key::on_esp;
use crate::{Result, etcd, host, kubeadm, log};

/// What it carried out of an order, so that a boot that comes back on the old
/// release says so instead of trying again.
const STATE: &str = "/var/lib/crucible/upgrade.json";
/// Where the new root is mounted while its kubeadm runs.
const NEXT_ROOT: &str = "/run/crucible/next";
const NEXT_DEVICE: &str = "crucible-next";
/// The kernel crucible-init is to kexec into: /run, because the EFI system
/// partition is mounted only while the agent uses it.
const NEXT_KERNEL: &str = "/run/crucible/next.efi";
/// A root of 1 GiB over a slow link, and the kernel.
const FETCH: Duration = Duration::from_secs(20 * 60);
const MAX_KERNEL: u64 = 256 << 20;
const BLOCK: u64 = verity::BLOCK as u64;

/// What internal/controller orders: v1alpha1.UpgradeOrder.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Order {
    pub id: String,
    pub before: u64,
    pub method: Method,
    #[serde(default)]
    pub kubeadm: Kubeadm,
    #[serde(default)]
    pub kubernetes: String,
    pub release: Release,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Method {
    Kexec,
    Reboot,
    /// The operator reboots the node into the installer, which writes the
    /// release. The agent only runs kubeadm once it's back.
    Reinstall,
}

/// What kubeadm is to do before the node switches.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum Kubeadm {
    /// The release has the same Kubernetes version.
    #[default]
    #[serde(rename = "")]
    Nothing,
    /// `kubeadm upgrade apply`, on the first control-plane node to take it.
    #[serde(rename = "apply")]
    Apply,
    /// `kubeadm upgrade node`, on every other.
    #[serde(rename = "node")]
    Node,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Release {
    pub blocks: u64,
    pub root: String,
    pub kernel: String,
}

impl Release {
    fn hashes(&self) -> Result<([u8; 32], [u8; 32])> {
        let root = parse_hash(&self.root).ok_or("the release's root isn't a SHA-256 in hex")?;
        let kernel = parse_hash(&self.kernel).ok_or("the release's kernel isn't a SHA-256 in hex")?;
        if self.blocks == 0 {
            return Err("the release's root has no blocks".into());
        }
        Ok((root, kernel))
    }
}

/// The answer: an error stops the rollout. Success only says so; the operator
/// goes by the release report, the Node's Ready and kubelet's version.
#[derive(Debug, Serialize, PartialEq)]
pub struct Answer {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What it runs, on its Node: crucible.hyperspike.io/release.
#[derive(Debug, Serialize, PartialEq)]
pub struct Report {
    /// The Authenticode digest of the kernel it booted.
    pub kernel: String,
    /// The root's hash, from the kernel's command line.
    pub root: String,
    pub slot: &'static str,
    pub committed: bool,
    /// Disks installed before slot B have one, and upgrade by reinstalling.
    pub slots: usize,
    /// Whether it can write BootNext and BootOrder.
    pub efi: bool,
}

/// What this boot runs, which doesn't change until the next.
pub struct Booted {
    root: String,
    slot: Slot,
    slots: usize,
    /// The disk's directory in sysfs.
    disk: PathBuf,
    /// Its node in /dev.
    device: PathBuf,
    block: u64,
    /// The digest of the slot's kernel, once it has been read.
    kernel: Mutex<Option<String>>,
}

impl Booted {
    pub fn find() -> Result<Self> {
        Self::from_sys(Path::new("/sys/class/block"), &fs::read_to_string("/proc/cmdline")?)
    }

    fn from_sys(class: &Path, cmdline: &str) -> Result<Self> {
        let verity = cmdline
            .split_ascii_whitespace()
            .find_map(|w| w.strip_prefix("crucible.verity="))
            .ok_or("the kernel's command line has no crucible.verity=")?;
        let root = verity.split_once(':').map(|(_, h)| h.to_ascii_lowercase()).ok_or("crucible.verity= has no hash")?;
        let id = uuid_text(&root).ok_or("crucible.verity='s hash isn't a SHA-256 in hex")?;
        let mut found = None;
        for entry in fs::read_dir(class)? {
            let path = entry?.path();
            let Ok(uevent) = fs::read_to_string(path.join("uevent")) else { continue };
            if value(&uevent, "PARTUUID").is_some_and(|v| v.eq_ignore_ascii_case(&id)) {
                found = Some((fs::canonicalize(&path)?, uevent));
            }
        }
        let (partition, uevent) = found.ok_or("no partition has the root's ID")?;
        let slot = match value(&uevent, "PARTNAME") {
            Some("crucible-root-a") => Slot::A,
            Some("crucible-root-b") => Slot::B,
            other => return Err(format!("the root is on a partition named {other:?}").into()),
        };
        let disk = partition.parent().ok_or("the root's partition has no disk")?.to_path_buf();
        let name = disk.file_name().ok_or("the disk has no name")?.to_string_lossy().into_owned();
        let block = fs::read_to_string(disk.join("queue/logical_block_size")).ok().and_then(|b| b.trim().parse().ok());
        let mut booted = Self {
            root,
            slot,
            slots: 1,
            device: Path::new("/dev").join(name),
            disk,
            block: block.unwrap_or(512),
            kernel: Mutex::new(None),
        };
        if booted.device_of("crucible-root-b").is_ok() && booted.device_of("crucible-verity-b").is_ok() {
            booted.slots = 2;
        }
        Ok(booted)
    }

    /// The node in /dev of the partition with this name, on the root's disk.
    fn device_of(&self, name: &str) -> Result<PathBuf> {
        for entry in fs::read_dir(&self.disk)? {
            let Ok(uevent) = fs::read_to_string(entry?.path().join("uevent")) else { continue };
            if value(&uevent, "PARTNAME") == Some(name)
                && let Some(device) = value(&uevent, "DEVNAME")
            {
                return Ok(Path::new("/dev").join(device));
            }
        }
        Err(format!("the disk has no partition {name}").into())
    }

    /// The digest of the kernel this boot started: its slot's, or with one
    /// slot the one the firmware boots. Only this slot's file is never written
    /// while it runs, so it's read once.
    pub fn kernel(&self) -> Result<String> {
        let mut known = self.kernel.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(digest) = &*known {
            return Ok(digest.clone());
        }
        let digest = on_esp(MsFlags::MS_RDONLY, |at| {
            let file = at.join(self.slot.kernel());
            let file = if self.slots == 2 && file.exists() { file } else { at.join(KERNEL) };
            let kernel = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            Ok(hex(&kernel::digest(&kernel).ok_or("the kernel isn't a signed EFI program")?))
        })?;
        *known = Some(digest.clone());
        Ok(digest)
    }

    pub fn report(&self) -> Result<Report> {
        let firmware = Firmware::read();
        Ok(Report {
            kernel: self.kernel()?,
            root: self.root.clone(),
            slot: self.slot.letter(),
            committed: committed(self.slot, self.slots, &firmware),
            slots: self.slots,
            efi: firmware.writable,
        })
    }

    /// Whether the firmware started this slot, which isn't committed yet.
    fn awaits_commit(&self) -> bool {
        let firmware = Firmware::read();
        let own = firmware.number(self.slot.entry());
        self.slots == 2 && own.is_some() && firmware.current == own && !committed(self.slot, self.slots, &firmware)
    }

    fn runs(&self, release: &Release) -> bool {
        self.root == release.root.to_ascii_lowercase()
            && self.kernel().is_ok_and(|k| k == release.kernel.to_ascii_lowercase())
    }

    /// Has the firmware start this slot at the next boot, once, through
    /// BootNext, for a reboot that someone asked for. The other slot has an
    /// entry only once an upgrade has written and checked it.
    pub fn boot_next(&self, letter: &str) -> Result<Slot> {
        let slot = match letter {
            "a" => Slot::A,
            "b" => Slot::B,
            other => return Err(format!("there's no slot {other:?}: it's a or b").into()),
        };
        let firmware = Firmware::read();
        if self.slots != 2 {
            return Err("the disk has one slot".into());
        }
        if !firmware.writable {
            return Err("the firmware's variables can't be written".into());
        }
        let entry = firmware.number(slot.entry()).ok_or_else(|| format!("slot {letter} has no boot entry"))?;
        boot_next(entry)?;
        Ok(slot)
    }

    /// Commits this slot if the firmware started it and the node is Ready:
    /// its kernel goes where the firmware looks without entries, and then its
    /// entry goes first. The order is what commits it, so a copy that's cut
    /// off is made again.
    pub fn commit(&self, ready: bool) -> Result<()> {
        let firmware = Firmware::read();
        let own = firmware.number(self.slot.entry());
        if self.slots != 2 || !firmware.writable || !ready || committed(self.slot, self.slots, &firmware) {
            return Ok(());
        }
        if own.is_none() || firmware.current != own {
            // Only kexec'd into, or started from another entry.
            return Ok(());
        }
        let digest = self.kernel()?;
        on_esp(MsFlags::empty(), |at| {
            let kernel = fs::read(at.join(self.slot.kernel()))?;
            if kernel::digest(&kernel).map(|d| hex(&d)) != Some(digest.clone()) {
                return Err("the slot's kernel isn't the one that runs".into());
            }
            put(at, KERNEL, &kernel)
        })?;
        let other = firmware.number(self.slot.other().entry());
        // The old slot leaves the order: the way back is an order of its own.
        let rest = firmware.order.iter().copied().filter(|n| Some(*n) != own && Some(*n) != other);
        set_boot_order(&own.into_iter().chain(rest).collect::<Vec<_>>())?;
        log(&format!("committed slot {}: the firmware started it, and the node is Ready", self.slot.letter()));
        Ok(())
    }
}

/// The firmware's boot entries and order, as far as they can be read.
struct Firmware {
    entries: Vec<Entry>,
    order: Vec<u16>,
    current: Option<u16>,
    writable: bool,
}

impl Firmware {
    fn read() -> Self {
        let order = boot_order().unwrap_or_default();
        let rw = nix::sys::statvfs::statvfs(VARIABLES)
            .is_ok_and(|s| !s.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY));
        Self {
            entries: entries().unwrap_or_default(),
            current: boot_current().ok().flatten(),
            writable: rw && !order.is_empty(),
            order,
        }
    }

    fn number(&self, name: &str) -> Option<u16> {
        self.entries.iter().find(|e| e.is_named(name)).map(|e| e.number)
    }
}

/// Whether the firmware would start this slot: the first slot's entry in
/// BootOrder is its own. A disk with one slot has nothing else to start, and
/// one where neither slot has an entry in the order starts slot A's kernel from
/// the removable-media path, as image/disk.sh makes it.
fn committed(slot: Slot, slots: usize, firmware: &Firmware) -> bool {
    if slots < 2 {
        return true;
    }
    let first = firmware.order.iter().find_map(|n| {
        let entry = firmware.entries.iter().find(|e| e.number == *n)?;
        [Slot::A, Slot::B].into_iter().find(|s| entry.is_named(s.entry()))
    });
    first.map_or(slot == Slot::A, |s| s == slot)
}

/// What it carried out of the order it was given last.
#[derive(Debug, Default, Deserialize, Serialize)]
struct State {
    id: String,
    /// It rebooted to commit the slot it ran before it writes the other.
    #[serde(default)]
    committing: bool,
    /// It switched to the new slot.
    #[serde(default)]
    switched: bool,
}

impl State {
    fn load() -> Self {
        fs::read(STATE).ok().and_then(|s| serde_json::from_slice(&s).ok()).unwrap_or_default()
    }

    fn save(&self) -> Result<()> {
        host::write(Path::new(STATE), serde_json::to_vec(self)?, 0o600)
    }
}

/// The order being carried out, or the last one, so that it's done once.
static TAKEN: Mutex<Option<String>> = Mutex::new(None);

/// What the machine config says that upgrades need.
#[derive(Clone, Debug, Default)]
pub struct Setup {
    /// The boot server it attests to, which serves releases at
    /// /images/<kernel digest>/.
    pub url: Option<String>,
    pub control_plane: bool,
}

/// Follows an order, in a thread of its own, unless it's under way or done.
/// `answer` is called at most once.
pub fn follow(
    order: Order,
    booted: &'static Booted,
    setup: Setup,
    ready: bool,
    answer: impl FnOnce(Answer) + Send + 'static,
) {
    // What isn't known isn't a refusal: the next look tries again.
    if let Err(e) = booted.kernel() {
        log(&format!("upgrade {}: can't read the kernel this boot started: {e}", order.id));
        return;
    }
    if booted.runs(&order.release) {
        if !ready {
            return;
        }
        if order.method == Method::Reinstall && order.kubeadm != Kubeadm::Nothing {
            // Reinstalled: the new root runs, and its kubeadm hasn't. Ready
            // means kubelet, new, runs the old static pods.
            let mut taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if taken.as_deref() == Some(&order.id) {
                return;
            }
            *taken = Some(order.id.clone());
            drop(taken);
            let spawned = std::thread::Builder::new().name("upgrade".into()).spawn(move || {
                let error = match kubeadm_reinstalled(&order) {
                    Ok(()) => {
                        log(&format!("upgrade {}: kubeadm upgraded the reinstalled node", order.id));
                        None
                    }
                    Err(e) => {
                        log(&format!("upgrade {}: {e}", order.id));
                        Some(e.to_string())
                    }
                };
                answer(Answer { id: order.id, error });
            });
            if let Err(e) = spawned {
                log(&format!("can't start an upgrade: {e}"));
            }
            return;
        }
        log(&format!("upgrade {}: runs the release from slot {}", order.id, booted.slot.letter()));
        let _ = fs::remove_file(STATE);
        answer(Answer { id: order.id, error: None });
        return;
    }
    if order.method == Method::Reinstall {
        // The operator has it start the installer; there's nothing to do
        // on this release.
        return;
    }
    if booted.awaits_commit() {
        // Rebooted to commit this slot: the orders' loop does once the node
        // is Ready, and then the order goes on.
        return;
    }
    // Taken in this boot: the upgrade thread is at work, or has switched and
    // the node is on its way down. Saved state says "switched" from then on,
    // and only a later boot may read that as having come back.
    let mut taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if taken.as_deref() == Some(&order.id) {
        return;
    }
    let state = State::load();
    if state.id == order.id && state.switched {
        let why = format!(
            "came back on slot {} without the release: the new slot didn't start, or the firmware didn't take BootNext",
            booted.slot.letter()
        );
        log(&format!("upgrade {}: {why}", order.id));
        drop(taken);
        return answer(Answer { id: order.id, error: Some(why) });
    }
    *taken = Some(order.id.clone());
    drop(taken);
    let spawned = std::thread::Builder::new().name("upgrade".into()).spawn(move || {
        log(&format!("upgrade {}: to root {} and kernel {}", order.id, order.release.root, order.release.kernel));
        if let Err(e) = upgrade(&order, booted, &setup) {
            log(&format!("upgrade {}: {e}", order.id));
            answer(Answer { id: order.id, error: Some(e.to_string()) });
        }
    });
    if let Err(e) = spawned {
        log(&format!("can't start an upgrade: {e}"));
    }
}

/// Returns only with an error, which it found before it switched: otherwise
/// the node goes down into the new slot.
fn upgrade(order: &Order, booted: &Booted, setup: &Setup) -> Result<()> {
    let (root, kernel) = order.release.hashes()?;
    if booted.slots != 2 {
        return Err("this disk has one slot: it's upgraded by reinstalling".into());
    }
    let firmware = Firmware::read();
    if !firmware.writable {
        return Err("the agent can't write the firmware's variables: it's upgraded by reinstalling".into());
    }
    if order.kubeadm != Kubeadm::Nothing && !is_version(&order.kubernetes) {
        return Err(format!("{:?} isn't a Kubernetes version", order.kubernetes).into());
    }
    if root == parse_hash(&booted.root).unwrap_or_default() {
        return Err("the release has this slot's root, but another kernel".into());
    }
    if setup.control_plane && etcd::serving() {
        etcd::healthy().map_err(|e| format!("etcd isn't healthy: {e}"))?;
    }
    let target = booted.slot.other();
    let held = holds(booted, target, &root, &kernel)?;
    // Going back, from a slot that never got committed to the one that is,
    // which has the release: committing this one first would be the wrong
    // way round.
    if !committed(booted.slot, booted.slots, &firmware) && !held {
        commit_first(order, booted, &firmware)?;
    }
    let url = setup.url.as_deref().ok_or("the machine config names no boot server to fetch the release from")?;
    let base = format!("{}/images/{}", url.trim_end_matches('/'), order.release.kernel.to_ascii_lowercase());
    if held {
        log(&format!("upgrade {}: slot {} has the release already", order.id, target.letter()));
    } else {
        write_slot(booted, target, &order.release, (&root, &kernel), &base)?;
        log(&format!("upgrade {}: wrote the release to slot {}", order.id, target.letter()));
    }

    let esp = slots::read(&booted.device, booted.block)?
        .into_iter()
        .find(|p| p.name == "crucible-esp")
        .ok_or("the disk has no EFI system partition")?;
    let path = file_path(&partition(esp.number, esp.first_block, esp.blocks, &esp.id_bytes()), &target.kernel());
    let entry = number(&firmware.entries, target.entry(), &[]);
    write(&entry_name(entry), GLOBAL, &option(target.entry(), &path)?)?;

    match order.kubeadm {
        Kubeadm::Nothing => {}
        how => {
            run_kubeadm(booted, target, &order.release, how, &order.kubernetes)?;
            log(&format!("upgrade {}: kubeadm from slot {} is done", order.id, target.letter()));
        }
    }

    State { id: order.id.clone(), switched: true, ..State::default() }.save()?;
    boot_next(entry)?;
    let switched = match order.method {
        Method::Reboot => crate::reboot(&format!("upgrade {}, into slot {}", order.id, target.letter())),
        Method::Kexec => kexec(target, &kernel),
        Method::Reinstall => Err("a node that's reinstalled doesn't switch slots".into()),
    };
    // Nothing went down: the node stays on this slot.
    let _ = crucible_efi::remove("BootNext", GLOBAL);
    let _ = fs::remove_file(STATE);
    switched.map_err(|e| format!("can't kexec into slot {}: {e}", target.letter()).into())
}

/// Reboots through the firmware into the slot that runs, so that it's
/// committed and the other one may be written over. Once an order: if it
/// still isn't committed then, the firmware doesn't take BootNext.
fn commit_first(order: &Order, booted: &Booted, firmware: &Firmware) -> Result<()> {
    let state = State::load();
    if state.id == order.id && state.committing {
        return Err(format!(
            "slot {} still isn't committed after a reboot through the firmware, so slot {} is the only way back",
            booted.slot.letter(),
            booted.slot.other().letter()
        )
        .into());
    }
    let own = firmware.number(booted.slot.entry()).ok_or("the slot that runs has no boot entry")?;
    State { id: order.id.clone(), committing: true, ..State::default() }.save()?;
    boot_next(own)?;
    crate::reboot(&format!(
        "slot {} was only kexec'd into: committing it before upgrade {} writes slot {}",
        booted.slot.letter(),
        order.id,
        booted.slot.other().letter()
    ))
}

/// Whether the slot holds this release: its partitions have the root's IDs,
/// which they get only once it's written and checked, and its kernel is the
/// release's.
fn holds(booted: &Booted, slot: Slot, root: &[u8; 32], kernel: &[u8; 32]) -> Result<bool> {
    let (data, tree) = slots::root_ids(root);
    let partitions = slots::read(&booted.device, booted.block)?;
    let id = |name: String| partitions.iter().find(|p| p.name == name).map(|p| p.id);
    if id(format!("crucible-root-{}", slot.letter())) != Some(data)
        || id(format!("crucible-verity-{}", slot.letter())) != Some(tree)
    {
        return Ok(false);
    }
    on_esp(MsFlags::MS_RDONLY, |at| {
        Ok(fs::read(at.join(slot.kernel())).ok().and_then(|k| kernel::digest(&k)) == Some(*kernel))
    })
}

/// Writes a release to a slot. Its partitions lose the IDs they had first, so
/// that a slot that's half written holds no release, and get the root's once
/// it has proved to be the one ordered.
fn write_slot(
    booted: &Booted,
    slot: Slot,
    release: &Release,
    hashes: (&[u8; 32], &[u8; 32]),
    base: &str,
) -> Result<()> {
    let (root, kernel_digest) = hashes;
    let (data_name, tree_name) =
        (format!("crucible-root-{}", slot.letter()), format!("crucible-verity-{}", slot.letter()));
    let partitions = slots::read(&booted.device, booted.block)?;
    let size = |name: &str| partitions.iter().find(|p| p.name == name).map(|p| p.blocks * booted.block);
    let (data_size, tree_size) = (size(&data_name).unwrap_or(0), size(&tree_name).unwrap_or(0));
    if release.blocks > data_size / BLOCK {
        return Err(format!("the release's root doesn't fit {data_name}").into());
    }
    // A kexec that failed may have left the new root mapped.
    let _ = crucible_dm::remove(NEXT_DEVICE);
    slots::set_ids(&booted.device, booted.block, &[(&data_name, uuid()), (&tree_name, uuid())])?;

    let http: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(FETCH)).proxy(None).build().into();
    let get = |file: &str| -> Result<ureq::Body> {
        let answer = http.get(format!("{base}/{file}")).call().map_err(|e| format!("{base}/{file}: {e}"))?;
        Ok(answer.into_body())
    };
    let new_kernel = get("kernel.signed.efi")?.with_config().limit(MAX_KERNEL).read_to_vec()?;
    kernel::check(&new_kernel, kernel_digest)?;

    let device = booted.device_of(&data_name)?;
    let mut out = BufWriter::with_capacity(1 << 20, OpenOptions::new().write(true).open(&device)?);
    let tree = verity::copy(release.blocks, root, &mut get("root.erofs")?.into_reader(), &mut out)?;
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    if tree.len() as u64 > tree_size {
        return Err(format!("the release's hash tree doesn't fit {tree_name}").into());
    }
    let mut out = OpenOptions::new().write(true).open(booted.device_of(&tree_name)?)?;
    std::io::Write::write_all(&mut out, &tree)?;
    out.sync_all()?;

    on_esp(MsFlags::empty(), |at| put(at, &slot.kernel(), &new_kernel))?;
    let (data, tree) = slots::root_ids(root);
    slots::set_ids(&booted.device, booted.block, &[(&data_name, data), (&tree_name, tree)])
}

/// Runs the new root's kubeadm, with the root mounted through dm-verity, so
/// the control plane's static pods are new before kubelet is.
fn run_kubeadm(booted: &Booted, slot: Slot, release: &Release, how: Kubeadm, version: &str) -> Result<()> {
    let data = booted.device_of(&format!("crucible-root-{}", slot.letter()))?;
    let tree = booted.device_of(&format!("crucible-verity-{}", slot.letter()))?;
    let _ = crucible_dm::remove(NEXT_DEVICE);
    // Without panic_on_corruption: a bad block of the new root is an error
    // here, not a reason to take the running node down.
    let table = format!(
        "1 {} {} {BLOCK} {BLOCK} {} 0 sha256 {} -",
        data.display(),
        tree.display(),
        release.blocks,
        release.root.to_ascii_lowercase()
    );
    let device = crucible_dm::create(NEXT_DEVICE, release.blocks * (BLOCK / 512), "verity", &table, Access::ReadOnly)?;
    let result = (|| -> Result<()> {
        fs::create_dir_all(NEXT_ROOT)?;
        let flags = MsFlags::MS_RDONLY | MsFlags::MS_NODEV | MsFlags::MS_NOSUID;
        mount(Some(&device), NEXT_ROOT, Some("erofs"), flags, None::<&str>)
            .map_err(|e| format!("mount slot {}: {e}", slot.letter()))?;
        let kubeadm = Path::new(NEXT_ROOT).join("usr/bin/kubeadm");
        let args = upgrade_args(how, version);
        let ran = kubeadm::run_with(&kubeadm, &args.iter().map(String::as_str).collect::<Vec<_>>());
        umount(NEXT_ROOT)?;
        ran
    })();
    let removed = crucible_dm::remove(NEXT_DEVICE);
    result?;
    removed.map_err(Into::into)
}

/// What kubeadm is told to do, to take a node to a Kubernetes version.
fn upgrade_args(how: Kubeadm, version: &str) -> Vec<String> {
    match how {
        // CoreDNS is crucible's add-on, not kubeadm's: the cluster's config
        // disables kubeadm's, so it's never upgraded here. kubeadm still looks
        // at the coredns Deployment before it starts, and refuses a version it
        // doesn't know how to migrate.
        Kubeadm::Apply => vec![
            "upgrade".into(),
            "apply".into(),
            format!("v{version}"),
            "--yes".into(),
            "--ignore-preflight-errors=CoreDNSMigration,CoreDNSUnsupportedPlugins".into(),
        ],
        Kubeadm::Node | Kubeadm::Nothing => vec!["upgrade".into(), "node".into()],
    }
}

/// Runs this root's kubeadm on a node that was reinstalled with it: the
/// installer writes the root and kernel, but the static pods and kubelet's
/// config on /var are still the old version's. kubelet is restarted after, to
/// read the config kubeadm wrote.
fn kubeadm_reinstalled(order: &Order) -> Result<()> {
    if !is_version(&order.kubernetes) {
        return Err(format!("{:?} isn't a Kubernetes version", order.kubernetes).into());
    }
    let args = upgrade_args(order.kubeadm, &order.kubernetes);
    kubeadm::run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    call(Path::new(SOCKET), &Request::Restart("kubelet".into())).map_err(|e| format!("restart kubelet: {e}"))?;
    Ok(())
}

/// Has crucible-init load the slot's kernel and stop everything. Returns only
/// if it refused.
fn kexec(slot: Slot, digest: &[u8; 32]) -> Result<()> {
    let kernel = on_esp(MsFlags::MS_RDONLY, |at| Ok(fs::read(at.join(slot.kernel()))?))?;
    if kernel::digest(&kernel) != Some(*digest) {
        return Err("the slot's kernel isn't the release's".into());
    }
    host::write(Path::new(NEXT_KERNEL), &kernel, 0o600)?;
    let asked = call(Path::new(SOCKET), &Request::Kexec(NEXT_KERNEL.into()));
    if let Err(e) = asked {
        let _ = fs::remove_file(NEXT_KERNEL);
        return Err(e.into());
    }
    log(&format!("kexec into slot {}", slot.letter()));
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Writes a file on the EFI system partition whole or not at all.
fn put(esp: &Path, path: &str, contents: &[u8]) -> Result<()> {
    let file = esp.join(path);
    let dir = file.parent().ok_or("no directory")?;
    fs::create_dir_all(dir)?;
    let new = file.with_extension("new");
    let mut out = File::create(&new)?;
    std::io::Write::write_all(&mut out, contents)?;
    out.sync_all()?;
    fs::rename(&new, &file)?;
    File::open(dir)?.sync_all()?;
    // A file that's read back is what the firmware will find.
    let mut back = Vec::with_capacity(contents.len());
    File::open(&file)?.read_to_end(&mut back)?;
    if back != contents {
        return Err(format!("{path} isn't what was written").into());
    }
    Ok(())
}

fn uuid() -> uuid::Uuid {
    uuid::Uuid::new_v4()
}

/// A Kubernetes version as releases have it: 1.37.4, with no v.
pub(crate) fn is_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A hash's first 128 bits as a partition's ID: the Discoverable Partitions
/// Specification's root.
fn uuid_text(hash: &str) -> Option<String> {
    let bytes = parse_hash(hash)?;
    Some(slots::root_ids(&bytes).0.to_string())
}

fn value<'a>(uevent: &'a str, key: &str) -> Option<&'a str> {
    uevent.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const HASH: &str = "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef";

    #[test]
    fn reads_an_order() {
        let order: Order = serde_json::from_str(&format!(
            r#"{{"id":"20261221T120000Z","before":1000,"method":"Kexec","kubeadm":"apply","kubernetes":"1.37.5",
                "release":{{"blocks":262144,"root":"{HASH}","kernel":"{HASH}"}}}}"#
        ))
        .unwrap();
        assert_eq!((order.method, order.kubeadm, order.release.blocks), (Method::Kexec, Kubeadm::Apply, 262_144));
        assert!(order.release.hashes().is_ok());
        let same: Order = serde_json::from_str(&format!(
            r#"{{"id":"x","before":1,"method":"Reboot","kubeadm":"","release":{{"blocks":1,"root":"{HASH}","kernel":"{HASH}"}}}}"#
        ))
        .unwrap();
        assert_eq!((same.method, same.kubeadm), (Method::Reboot, Kubeadm::Nothing));
        let bad = Release { blocks: 1, root: "00".into(), kernel: HASH.into() };
        assert!(bad.hashes().is_err());
        assert!(serde_json::from_str::<Order>(r#"{"id":"x","before":1,"method":"Reinstall","release":{}}"#).is_err());
        let reinstall: Order = serde_json::from_str(&format!(
            r#"{{"id":"x","before":1,"method":"Reinstall","kubeadm":"node","kubernetes":"1.37.4",
                "release":{{"blocks":1,"root":"{HASH}","kernel":"{HASH}"}}}}"#
        ))
        .unwrap();
        assert_eq!((reinstall.method, reinstall.kubeadm), (Method::Reinstall, Kubeadm::Node));
    }

    #[test]
    fn answers_and_reports_as_the_operator_reads_them() {
        let ok = Answer { id: "u1".into(), error: None };
        assert_eq!(serde_json::to_string(&ok).unwrap(), r#"{"id":"u1"}"#);
        let failed = Answer { id: "u1".into(), error: Some("etcd isn't healthy".into()) };
        assert_eq!(serde_json::to_string(&failed).unwrap(), r#"{"id":"u1","error":"etcd isn't healthy"}"#);
        let report = Report { kernel: "k".into(), root: "r".into(), slot: "b", committed: false, slots: 2, efi: true };
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"kernel":"k","root":"r","slot":"b","committed":false,"slots":2,"efi":true}"#
        );
    }

    fn firmware(order: &[u16], named: &[(u16, &str)]) -> Firmware {
        let entries =
            named.iter().map(|(n, name)| Entry::new(*n, option(name, &[0x7f, 0xff, 4, 0]).unwrap())).collect();
        Firmware { entries, order: order.to_vec(), current: None, writable: true }
    }

    #[test]
    fn the_first_slot_in_the_order_is_committed() {
        let named = [(1, "crucible"), (2, "crucible-a"), (3, "crucible-b"), (4, "crucible installer")];
        let installed = firmware(&[2, 1, 4], &named);
        assert!(committed(Slot::A, 2, &installed) && !committed(Slot::B, 2, &installed));
        let upgraded = firmware(&[1, 3, 2, 4], &named);
        assert!(committed(Slot::B, 2, &upgraded) && !committed(Slot::A, 2, &upgraded));
        // As image/disk.sh makes a disk: no entries of its own.
        let bare = firmware(&[7], &[(7, "UEFI QEMU HARDDISK")]);
        assert!(committed(Slot::A, 2, &bare) && !committed(Slot::B, 2, &bare));
        assert!(committed(Slot::A, 1, &bare), "one slot is always committed");
    }

    #[test]
    fn kubeadm_is_told_what_to_do() {
        assert_eq!(
            upgrade_args(Kubeadm::Apply, "1.37.4"),
            [
                "upgrade",
                "apply",
                "v1.37.4",
                "--yes",
                "--ignore-preflight-errors=CoreDNSMigration,CoreDNSUnsupportedPlugins"
            ]
        );
        assert_eq!(upgrade_args(Kubeadm::Node, "1.37.4"), ["upgrade", "node"]);
    }

    #[test]
    fn kubernetes_versions() {
        assert!(is_version("1.37.4") && is_version("1.38.0"));
        for bad in ["v1.37.4", "1.37", "1.37.4-rc.1", "", "1..4", "1.37.4 --yes"] {
            assert!(!is_version(bad), "{bad:?}");
        }
    }

    /// A disk as sysfs shows it, with the root in `slot`.
    fn sys(name: &str, slot: &str, slot_b: bool) -> PathBuf {
        let root = std::env::temp_dir().join(format!("crucible-upgrade-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let class = root.join("class");
        fs::create_dir_all(&class).unwrap();
        let disk = root.join("devices/vda");
        fs::create_dir_all(disk.join("queue")).unwrap();
        fs::write(disk.join("queue/logical_block_size"), "4096\n").unwrap();
        let id = uuid_text(HASH).unwrap().to_uppercase();
        let mut parts = vec![("vda1", "crucible-esp", "1".to_string()), ("vda2", "crucible-root-a", "2".into())];
        parts.push(("vda3", "crucible-verity-a", "3".into()));
        if slot_b {
            parts.push(("vda4", "crucible-root-b", "4".into()));
            parts.push(("vda5", "crucible-verity-b", "5".into()));
        }
        for (dev, partname, uuid) in parts {
            let dir = disk.join(dev);
            fs::create_dir_all(&dir).unwrap();
            let uuid = if partname == format!("crucible-root-{slot}") { id.clone() } else { uuid };
            fs::write(dir.join("uevent"), format!("DEVNAME={dev}\nPARTNAME={partname}\nPARTUUID={uuid}\n")).unwrap();
            symlink(&dir, class.join(dev)).unwrap();
        }
        root
    }

    #[test]
    fn finds_the_slot_it_booted() {
        let cmdline = format!("console=ttyS0 crucible.verity=300:{}\n", HASH.to_uppercase());
        let b = Booted::from_sys(&sys("b", "b", true).join("class"), &cmdline).unwrap();
        assert_eq!((b.slot, b.slots, b.block, b.root.as_str()), (Slot::B, 2, 4096, HASH));
        assert_eq!(b.device, Path::new("/dev/vda"));
        assert_eq!(b.device_of("crucible-verity-a").unwrap(), Path::new("/dev/vda3"));
        assert!(b.device_of("crucible-var").is_err());
        let one = Booted::from_sys(&sys("one", "a", false).join("class"), &cmdline).unwrap();
        assert_eq!((one.slot, one.slots), (Slot::A, 1));
        assert!(Booted::from_sys(&sys("none", "a", true).join("class"), "console=ttyS0").is_err());
        let other = format!("crucible.verity=300:{}", "ab".repeat(32));
        assert!(Booted::from_sys(&sys("other", "a", true).join("class"), &other).is_err());
    }
}
