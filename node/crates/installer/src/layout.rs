//! The layout of a node's disk: the EFI system partition, two slots of a root
//! and its hash tree, and /var. image/disk.sh makes the same one for tests.
//!
//! The installer writes slot A and leaves slot B empty: the agent writes B when
//! it upgrades the node (docs/self-managed.md, "The disk's layout"). Disks
//! installed before slot B existed have one slot, and /var right after it. A
//! reinstall keeps that, as moving /var would mean wiping it.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use gpt::GptConfig;
use gpt::disk::LogicalBlockSize;
use gpt::partition::Partition;
use gpt::partition_types::{OperatingSystem, Type};

use crucible_image::verity;

use crate::Result;
use crate::disk::{Holds, is_zero};
use crate::fat::{Notes, Volume};
use crate::release::Release;

const MIB: u64 = 1 << 20;
const ESP: u64 = 256 * MIB;
/// With 4 KiB blocks, 256 MiB has too few of them for FAT32.
const ESP_4K: u64 = 260 * MIB;
const ROOT: u64 = 1024 * MIB;
const VERITY: u64 = 16 * MIB;
/// Enough to start; a real node's /var also holds its container images.
const MIN_VAR: u64 = 256 * MIB;
/// The start of /var says whether it was ever made. The node writes it, and
/// refuses a partition where it holds anything else (crates/var).
pub const VAR_HEADER: u64 = 16 * MIB;
const VAR_MARK: &[u8] = b"crucible-var 1\n";

/// The partitions' names, and their types in the Discoverable Partitions
/// Specification, in their order on a disk with two slots.
const PARTITIONS: [(&str, &str); 6] = [
    ("crucible-esp", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
    ("crucible-root-a", ROOT_TYPE),
    ("crucible-verity-a", VERITY_TYPE),
    ("crucible-root-b", ROOT_TYPE),
    ("crucible-verity-b", VERITY_TYPE),
    ("crucible-var", "4d21b016-b534-45c2-a9fb-5c16e091fd2d"),
];
const ROOT_TYPE: &str = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
const VERITY_TYPE: &str = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5";

/// The partitions of a layout: with two slots, or with one, as disks were
/// installed before slot B.
fn partitions(slots: usize) -> Vec<(&'static str, &'static str)> {
    if slots == 2 { PARTITIONS.to_vec() } else { [&PARTITIONS[..3], &PARTITIONS[5..]].concat() }
}

/// Where the firmware looks when no boot entry says otherwise, so a machine
/// that lost its boot entries still starts. fat.rs puts it there.
pub use crucible_efi::KERNEL;
/// Everything that goes on the disk, already checked.
pub struct Contents<'a> {
    pub root: &'a mut dyn Read,
    pub tree: &'a [u8],
    pub kernel: &'a [u8],
    pub notes: Notes<'a>,
}

/// The EFI system partition, as a boot entry describes it.
#[derive(Debug, PartialEq, Eq)]
pub struct Esp {
    pub number: u32,
    pub first_block: u64,
    pub blocks: u64,
    pub id: [u8; 16],
}

/// A partition's place on the disk, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    start: u64,
    size: u64,
}

pub struct Target {
    file: File,
    block: LogicalBlockSize,
    size: u64,
    /// The partitions of the node that's there already, if there is one.
    existing: Option<Table>,
}

/// A node's partitions, as `partitions` lists them for its number of slots.
#[derive(Debug, Clone)]
struct Table {
    places: Vec<Place>,
    ids: Vec<uuid::Uuid>,
}

impl Table {
    fn slots(&self) -> usize {
        if self.places.len() == PARTITIONS.len() { 2 } else { 1 }
    }

    fn esp(&self) -> Place {
        self.places[0]
    }

    /// Slot A's root and hash tree, the ones the installer writes.
    fn slot_a(&self) -> (Place, Place) {
        (self.places[1], self.places[2])
    }

    fn var(&self) -> Place {
        self.places[self.places.len() - 1]
    }
}

/// Whether a disk has a node's partitions.
pub fn is_node(path: &Path) -> bool {
    [LogicalBlockSize::Lb512, LogicalBlockSize::Lb4096]
        .into_iter()
        .any(|block| File::open(path).is_ok_and(|f| read_table(&f, block).is_some()))
}

/// Reads the table, if it's one this program could have written: these
/// partitions, in this order, and no others, with one slot or two.
fn read_table(file: &File, block: LogicalBlockSize) -> Option<Table> {
    let disk = GptConfig::new().writable(false).logical_block_size(block).open_from_device(file).ok()?;
    let used: Vec<_> = disk.partitions().iter().filter(|(_, p)| p.is_used()).collect();
    let expected = [1, 2].into_iter().map(partitions).find(|names| names.len() == used.len())?;
    let mut places = Vec::new();
    let mut ids = Vec::new();
    for (i, (number, p)) in used.into_iter().enumerate() {
        if *number != i as u32 + 1 || p.name != expected[i].0 {
            return None;
        }
        places.push(Place { start: p.bytes_start(block).ok()?, size: p.bytes_len(block).ok()? });
        ids.push(p.part_guid);
    }
    let roots_fit = places[1..places.len() - 1].chunks(2).all(|slot| slot[0].size >= ROOT && slot[1].size >= VERITY);
    (places[0].size >= ESP && roots_fit).then_some(Table { places, ids })
}

impl Target {
    pub fn open(path: &Path, size: u64, block: u32, holds: Holds) -> Result<Self> {
        let block = match block {
            512 => LogicalBlockSize::Lb512,
            4096 => LogicalBlockSize::Lb4096,
            other => return Err(format!("{}: blocks of {other} bytes", path.display()).into()),
        };
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let existing = match holds {
            Holds::Nothing => None,
            Holds::Node => Some(read_table(&file, block).ok_or("its partitions can't be read")?),
            Holds::Other => return Err(format!("{} holds something else", path.display()).into()),
        };
        Ok(Self { file, block, size, existing })
    }

    /// The EFI system partition of the node that's there.
    pub fn esp(&self) -> Option<Esp> {
        self.existing.as_ref().map(|t| self.describe(t.esp(), t.ids[0]))
    }

    /// How many slots the node that's there has, if there is one.
    pub fn slots(&self) -> Option<usize> {
        self.existing.as_ref().map(Table::slots)
    }

    fn describe(&self, esp: Place, id: uuid::Uuid) -> Esp {
        let block = self.block.as_u64();
        Esp { number: 1, first_block: esp.start / block, blocks: esp.size / block, id: id.to_bytes_le() }
    }

    /// Reads the whole root, and says if dm-verity would refuse any of it. The
    /// partitions' IDs are the two halves of its hash.
    pub fn check_root(&mut self) -> Result<()> {
        let Some(table) = &self.existing else {
            return Err("there's no root".into());
        };
        let ((root, tree), ids) = (table.slot_a(), table.ids.clone());
        // EROFS has its size in its superblock: the magic number first, and the
        // blocks at 36.
        let mut superblock = [0; 40];
        self.file.seek(SeekFrom::Start(root.start + 1024))?;
        self.file.read_exact(&mut superblock)?;
        let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| superblock[at + i]));
        let blocks = u64::from(word(36));
        if word(0) != 0xe0f5_e1e2 || blocks == 0 || blocks * verity::BLOCK as u64 > root.size {
            return Err("the root isn't one".into());
        }
        self.file.seek(SeekFrom::Start(root.start))?;
        let mut from = BufReader::with_capacity(MIB as usize, &self.file).take(blocks * verity::BLOCK as u64);
        let (hash, expected) = verity::hash(blocks, &mut from, &mut io::sink())?;
        if [ids[1], ids[2]].iter().flat_map(|i| *i.as_bytes()).ne(hash) {
            return Err("the root is damaged".into());
        }
        let mut found = vec![0; expected.len()];
        self.file.seek(SeekFrom::Start(tree.start))?;
        self.file.read_exact(&mut found)?;
        if found != expected { Err("the root's hash tree is damaged".into()) } else { Ok(()) }
    }

    /// Whether there's a finished /var, which the node keeps. An error if the
    /// node would refuse what's in its partition.
    pub fn has_var(&mut self) -> Result<bool> {
        let Some(var) = self.existing.as_ref().map(Table::var) else { return Ok(false) };
        if is_zero(&mut self.file, var.start, VAR_HEADER)? {
            return Ok(false);
        }
        let mut mark = [0; VAR_MARK.len()];
        self.file.seek(SeekFrom::Start(var.start))?;
        self.file.read_exact(&mut mark)?;
        if mark != VAR_MARK {
            return Err("the disk's crucible-var partition holds something a node didn't put there".into());
        }
        Ok(true)
    }

    /// The record that opens a finished /var without the TPM it was made with
    /// (crates/recovery), if the node left one.
    pub fn recovery_record(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(var) = self.existing.as_ref().map(Table::var) else { return Ok(None) };
        if !self.has_var()? {
            return Ok(None);
        }
        let mut record = vec![0; crucible_recovery::SIZE];
        self.file.seek(SeekFrom::Start(var.start + crucible_recovery::OFFSET))?;
        self.file.read_exact(&mut record)?;
        Ok(record.starts_with(crucible_recovery::MAGIC).then_some(record))
    }

    /// Has the node make a new /var, whatever is there, once its key is gone too.
    /// First the firmware is kept from starting the old node, as it is during an
    /// install. Then the mark goes last: without it, but with something after it, the
    /// node and the installer would both refuse the partition.
    pub fn clear_var(&mut self) -> Result<()> {
        let Some((esp, var)) = self.existing.as_ref().map(|t| (t.esp(), t.var())) else { return Ok(()) };
        let mark = self.block.as_u64();
        for (start, size) in [(esp.start, mark), (var.start + mark, VAR_HEADER - mark), (var.start, mark)] {
            self.put(Place { start, size }, &mut io::repeat(0).take(size))?;
            self.file.sync_all()?;
        }
        Ok(())
    }

    /// Writes a node to the disk. The first sector of the EFI system partition
    /// is wiped first and written last: without it the firmware finds nothing
    /// to boot and goes on to the network, so an install that's cut off starts
    /// again.
    pub fn install(&mut self, release: &Release, contents: Contents) -> Result<Esp> {
        if contents.tree.len() as u64 > VERITY || release.blocks * verity::BLOCK as u64 > ROOT {
            return Err("the release doesn't fit the partitions".into());
        }
        let places = match &self.existing {
            Some(table) => table.places.clone(),
            None => {
                let esp = if self.block == LogicalBlockSize::Lb4096 { ESP_4K } else { ESP };
                let var = self.size.checked_sub(MIB + esp + 2 * (ROOT + VERITY) + MIB).map(|v| v / MIB * MIB);
                let var = var.filter(|v| *v >= MIN_VAR).ok_or("the disk is too small")?;
                let mut start = MIB;
                [esp, ROOT, VERITY, ROOT, VERITY, var]
                    .map(|size| {
                        let place = Place { start, size };
                        start += size;
                        place
                    })
                    .to_vec()
            }
        };
        let table = Table { places: places.clone(), ids: Vec::new() };
        let (esp, (root, tree), var) = (table.esp(), table.slot_a(), table.var());
        let block = self.block.as_u64();
        let two_slots = places.len() == PARTITIONS.len();
        let boot =
            Volume::new(esp.size, block as usize, esp.start / block, contents.kernel, &contents.notes, two_slots)
                .map_err(|e| format!("the EFI system partition: {e}"))?;
        if self.existing.is_none() {
            // Only its ends were known to be empty.
            self.put(var, &mut io::repeat(0).take(VAR_HEADER))?;
        }
        self.put(esp, &mut io::repeat(0).take(block))?;
        self.file.sync_all()?;
        let id = self.write_table(&places, release)?;
        self.file.sync_all()?;
        self.put(root, contents.root)?;
        self.put(tree, &mut { contents.tree })?;
        self.file.sync_all()?;
        let rest = Place { start: esp.start + block, size: esp.size - block };
        self.put(rest, &mut boot.rest())?;
        self.file.sync_all()?;
        self.put(esp, &mut boot.first())?;
        self.file.sync_all()?;
        Ok(self.describe(esp, id))
    }

    /// Writes the partition table, and returns the ID of the EFI system
    /// partition. Slot B, if there is one, gets IDs that no root's hash has, so
    /// what it held can't be found: the slot is empty.
    fn write_table(&self, places: &[Place], release: &Release) -> Result<uuid::Uuid> {
        let block = self.block.as_u64();
        let mut file = &self.file;
        let protective = u32::try_from(self.size / block - 1).unwrap_or(u32::MAX);
        gpt::mbr::ProtectiveMBR::with_lb_size(protective).overwrite_lba0(&mut file)?;

        // The root's partitions are found by the two halves of its hash.
        let half = |i: usize| -> Result<uuid::Uuid> { Ok(uuid::Uuid::from_slice(&release.root[i..i + 16])?) };
        let mut ids = vec![uuid::Uuid::new_v4(), half(0)?, half(16)?];
        ids.resize_with(places.len(), uuid::Uuid::new_v4);
        let names = partitions(if places.len() == PARTITIONS.len() { 2 } else { 1 });
        let mut partitions = BTreeMap::new();
        for (i, (place, (name, kind))) in places.iter().zip(names).enumerate() {
            partitions.insert(
                i as u32 + 1,
                Partition {
                    part_type_guid: Type { guid: kind.parse()?, os: OperatingSystem::None },
                    part_guid: ids[i],
                    first_lba: place.start / block,
                    last_lba: (place.start + place.size) / block - 1,
                    flags: 0,
                    name: name.into(),
                },
            );
        }
        let mut disk = GptConfig::new().writable(true).logical_block_size(self.block).create_from_device(file, None)?;
        disk.update_partitions(partitions)?;
        disk.write()?;
        Ok(ids[0])
    }

    fn put(&mut self, place: Place, from: &mut dyn Read) -> Result<()> {
        self.file.seek(SeekFrom::Start(place.start))?;
        let mut from = from.take(place.size + 1);
        let mut buffer = vec![0; MIB as usize];
        let mut left = place.size;
        loop {
            let n = from.read(&mut buffer)?;
            if n == 0 {
                return Ok(());
            }
            left = left.checked_sub(n as u64).ok_or("it doesn't fit its partition")?;
            self.file.write_all(&buffer[..n])?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::holds;
    use std::fs;
    use std::path::PathBuf;

    const SIZE: u64 = 3072 * MIB + 12345 * 4096;

    struct Image(PathBuf);

    impl Image {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("crucible-layout-{}-{name}", std::process::id()));
            File::create(&path).unwrap().set_len(SIZE).unwrap();
            Self(path)
        }

        fn open(&self, block: u32) -> Target {
            Target::open(&self.0, SIZE, block, holds(&self.0, SIZE).unwrap()).unwrap()
        }

        fn write(&self, at: u64, bytes: &[u8]) {
            let mut f = OpenOptions::new().write(true).open(&self.0).unwrap();
            f.seek(SeekFrom::Start(at)).unwrap();
            f.write_all(bytes).unwrap();
        }

        fn read(&self, at: u64, length: usize) -> Vec<u8> {
            let mut f = File::open(&self.0).unwrap();
            f.seek(SeekFrom::Start(at)).unwrap();
            let mut out = vec![0; length];
            f.read_exact(&mut out).unwrap();
            out
        }
    }

    impl Drop for Image {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn release(byte: u8) -> Release {
        Release { blocks: 1, root: [byte; 32], kernel: [0; 32] }
    }

    fn install(t: &mut Target, byte: u8, config: &[u8]) -> Esp {
        let root = [byte; 4096];
        t.install(
            &release(byte),
            Contents {
                root: &mut &root[..],
                tree: &[byte; 4096],
                kernel: &[byte; 9000],
                notes: Notes { config, ..Notes::default() },
            },
        )
        .unwrap()
    }

    fn on_esp(image: &Image, path: &str) -> Vec<u8> {
        let esp = std::io::Cursor::new(image.read(MIB, ESP as usize));
        let fs = fatfs::FileSystem::new(esp, fatfs::FsOptions::new()).unwrap();
        let mut out = Vec::new();
        fs.root_dir().open_file(path).unwrap().read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn installs_and_reinstalls() {
        for block in [512, 4096] {
            let image = Image::new(&format!("install-{block}"));
            let root = MIB + if block == 512 { ESP } else { ESP_4K };
            let var = root + 2 * (ROOT + VERITY);
            // Left behind where the check for an empty disk doesn't look.
            image.write(var + 5000, b"old");
            assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Nothing);
            let mut t = image.open(block);
            assert!(!t.has_var().unwrap());
            let esp = install(&mut t, 1, b"config");
            assert_eq!((esp.number, esp.first_block), (1, MIB / u64::from(block)));
            assert_eq!(image.open(block).slots(), Some(2));
            assert_eq!(on_esp(&image, KERNEL), [1; 9000]);
            assert_eq!(on_esp(&image, "crucible/machine.json"), b"config");
            assert_eq!(image.read(root, 4096), [1; 4096]);
            assert_eq!(image.read(root + ROOT, 4096), [1; 4096]);

            // Cut off before the node ever booted: there's no /var to keep.
            assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Node);
            assert!(!image.open(block).has_var().unwrap());

            // The node made its /var, so a reinstall leaves it as it is.
            image.write(var, VAR_MARK);
            image.write(var + VAR_HEADER, b"data");
            let mut t = image.open(block);
            assert!(t.has_var().unwrap());
            assert_eq!(t.recovery_record().unwrap(), None);
            image.write(var + 4096, b"crucible-recovery 1\nand the rest");
            let record = image.open(block).recovery_record().unwrap().unwrap();
            assert_eq!(record, image.read(var + 4096, 4096));
            install(&mut t, 2, b"newer");
            assert_eq!(on_esp(&image, KERNEL), [2; 9000]);
            assert_eq!(on_esp(&image, "crucible/machine.json"), b"newer");
            assert_eq!(image.read(var, VAR_MARK.len()), VAR_MARK);
            assert_eq!(image.read(var + VAR_HEADER, 4), b"data");

            image.open(block).clear_var().unwrap();
            let mut t = image.open(block);
            assert!(!t.has_var().unwrap());
            assert_eq!(image.read(MIB, 512), [0; 512], "the firmware could still start the old node");
            assert!(image.read(var, VAR_HEADER as usize).iter().all(|b| *b == 0));
            install(&mut t, 3, b"newest");
            assert_eq!(on_esp(&image, "crucible/machine.json"), b"newest");

            image.write(var, b"LUKS");
            assert!(image.open(block).has_var().is_err());
        }
    }

    /// A disk made before slot B, as image/disk.sh made them: one slot, and
    /// /var right after it.
    fn one_slot(image: &Image) -> (u64, u64) {
        let (root, var) = (MIB + ESP, MIB + ESP + ROOT + VERITY);
        let f = OpenOptions::new().read(true).write(true).open(&image.0).unwrap();
        gpt::mbr::ProtectiveMBR::with_lb_size(u32::try_from(SIZE / 512 - 1).unwrap()).overwrite_lba0(&mut &f).unwrap();
        let mut disk = GptConfig::new()
            .writable(true)
            .logical_block_size(LogicalBlockSize::Lb512)
            .create_from_device(&f, None)
            .unwrap();
        let mut table = BTreeMap::new();
        let places = [(MIB, ESP), (root, ROOT), (root + ROOT, VERITY), (var, 300 * MIB)];
        for (i, ((start, size), (name, kind))) in places.into_iter().zip(partitions(1)).enumerate() {
            table.insert(
                i as u32 + 1,
                Partition {
                    part_type_guid: Type { guid: kind.parse().unwrap(), os: OperatingSystem::None },
                    part_guid: uuid::Uuid::new_v4(),
                    first_lba: start / 512,
                    last_lba: (start + size) / 512 - 1,
                    flags: 0,
                    name: name.into(),
                },
            );
        }
        disk.update_partitions(table).unwrap();
        disk.write().unwrap();
        (root, var)
    }

    #[test]
    fn keeps_a_disk_with_one_slot() {
        let image = Image::new("one-slot");
        let (root, var) = one_slot(&image);
        image.write(var, VAR_MARK);
        image.write(var + VAR_HEADER, b"data");
        assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Node);
        let mut t = image.open(512);
        assert_eq!(t.slots(), Some(1));
        assert!(t.has_var().unwrap());
        install(&mut t, 4, b"config");
        let t = image.open(512);
        assert_eq!(t.slots(), Some(1), "a reinstall doesn't add slot B, which would move /var");
        assert_eq!(image.read(root, 4096), [4; 4096]);
        assert_eq!(image.read(var, VAR_MARK.len()), VAR_MARK);
        assert_eq!(image.read(var + VAR_HEADER, 4), b"data");
    }

    #[test]
    fn slot_b_is_empty_after_a_reinstall() {
        let image = Image::new("slot-b");
        install(&mut image.open(512), 5, b"");
        let ids = |image: &Image| image.open(512).existing.unwrap().ids;
        let first = ids(&image);
        assert_eq!(first[1].as_bytes(), &[5; 16]);
        assert_ne!(first[3].as_bytes(), &[5; 16], "slot B holds nothing");
        install(&mut image.open(512), 6, b"");
        let second = ids(&image);
        assert_eq!(second[1].as_bytes(), &[6; 16]);
        assert_ne!(second[3], first[3], "slot B gets new IDs, so what it held is gone");
    }

    #[test]
    fn finds_a_damaged_root() {
        let image = Image::new("damage");
        let mut root = vec![7; 300 * verity::BLOCK];
        root[1024..1028].copy_from_slice(&0xe0f5_e1e2u32.to_le_bytes());
        root[1060..1064].copy_from_slice(&300u32.to_le_bytes());
        let (hash, tree) = verity::hash(300, &mut root.as_slice(), &mut io::sink()).unwrap();
        let release = Release { blocks: 300, root: hash, kernel: [0; 32] };
        let contents =
            Contents { root: &mut root.as_slice(), tree: &tree, kernel: &[1; 9000], notes: Notes::default() };
        let installed = image.open(512).install(&release, contents).unwrap();

        let mut t = image.open(512);
        assert_eq!(t.esp(), Some(installed));
        t.check_root().unwrap();
        let at = MIB + ESP;
        for at in [at, at + 1025, at + 1060, at + 299 * 4096, at + ROOT, at + ROOT + 4096] {
            let was = image.read(at, 1);
            image.write(at, &[was[0] ^ 1]);
            assert!(t.check_root().is_err(), "byte {at}");
            image.write(at, &was);
        }
        t.check_root().unwrap();
    }

    #[test]
    fn leaves_other_disks_alone() {
        let image = Image::new("other");
        for (at, what) in [(0, "a table"), (1024, "a filesystem"), (SIZE - 100, "a RAID member")] {
            image.write(at, b"x");
            assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Other, "{what}");
            image.write(at, &[0]);
        }
        assert!(Target::open(&image.0, SIZE, 512, Holds::Other).is_err());
    }
}
