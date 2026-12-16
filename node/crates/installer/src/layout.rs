//! The layout of a node's disk: the EFI system partition, one slot's root and
//! hash tree, and /var. image/disk.sh makes the same one for tests.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use fscommon::{BufStream, StreamSlice};
use gpt::GptConfig;
use gpt::disk::LogicalBlockSize;
use gpt::partition::Partition;
use gpt::partition_types::{OperatingSystem, Type};

use crate::disk::{Holds, is_zero};
use crate::release::Release;
use crate::{Result, verity};

const MIB: u64 = 1 << 20;
const ESP: u64 = 256 * MIB;
const ROOT: u64 = 1024 * MIB;
const VERITY: u64 = 16 * MIB;
/// Enough to start; a real node's /var also holds its container images.
const MIN_VAR: u64 = 256 * MIB;
/// The start of /var says whether it was ever made. The node writes it, and
/// refuses a partition where it holds anything else (crates/var).
pub const VAR_HEADER: u64 = 16 * MIB;
const VAR_MARK: &[u8] = b"crucible-var 1\n";

/// The partitions' names, and their types in the Discoverable Partitions
/// Specification.
const PARTITIONS: [(&str, &str); 4] = [
    ("crucible-esp", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
    ("crucible-root-a", "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"),
    ("crucible-verity-a", "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"),
    ("crucible-var", "4d21b016-b534-45c2-a9fb-5c16e091fd2d"),
];

/// Where the firmware looks when no boot entry says otherwise, so a machine
/// that lost its boot entries still starts.
pub const KERNEL: &str = "EFI/BOOT/BOOTX64.EFI";
/// Where the node takes its first machine config from.
const CONFIG: &str = "crucible/machine.json";

/// Everything that goes on the disk, already checked.
pub struct Contents<'a> {
    pub root: &'a mut dyn Read,
    pub tree: &'a [u8],
    pub kernel: &'a [u8],
    /// For a node whose /var is still to be made.
    pub config: Option<&'a [u8]>,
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
    existing: Option<[Place; 4]>,
}

/// Whether a disk has a node's partitions.
pub fn is_node(path: &Path) -> bool {
    [LogicalBlockSize::Lb512, LogicalBlockSize::Lb4096]
        .into_iter()
        .any(|block| File::open(path).is_ok_and(|f| read_table(&f, block).is_some()))
}

/// Reads the table, if it's one this program could have written: these
/// partitions, in this order, and no others.
fn read_table(file: &File, block: LogicalBlockSize) -> Option<[Place; 4]> {
    let disk = GptConfig::new().writable(false).logical_block_size(block).open_from_device(file).ok()?;
    let used: Vec<_> = disk.partitions().iter().filter(|(_, p)| p.is_used()).collect();
    if used.len() != PARTITIONS.len() {
        return None;
    }
    let mut places = [Place { start: 0, size: 0 }; 4];
    for (i, (number, p)) in used.into_iter().enumerate() {
        if *number != i as u32 + 1 || p.name != PARTITIONS[i].0 {
            return None;
        }
        places[i] = Place { start: p.bytes_start(block).ok()?, size: p.bytes_len(block).ok()? };
    }
    (places[0].size >= ESP && places[1].size >= ROOT && places[2].size >= VERITY).then_some(places)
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

    /// Whether the node will make its /var when it first boots, and so needs
    /// a machine config. Otherwise it has both already.
    pub fn needs_config(&mut self) -> Result<bool> {
        let Some([.., var]) = self.existing else { return Ok(true) };
        if is_zero(&mut self.file, var.start, VAR_HEADER)? {
            return Ok(true);
        }
        let mut mark = [0; VAR_MARK.len()];
        self.file.seek(SeekFrom::Start(var.start))?;
        self.file.read_exact(&mut mark)?;
        if mark != VAR_MARK {
            return Err("the disk's crucible-var partition holds something a node didn't put there".into());
        }
        Ok(false)
    }

    /// Writes a node to the disk. The kernel goes last: until it's there the
    /// firmware finds nothing to boot and goes on to the network, so an
    /// install that's cut off starts again.
    pub fn install(&mut self, release: &Release, contents: Contents) -> Result<Esp> {
        if contents.tree.len() as u64 > VERITY || release.blocks * verity::BLOCK as u64 > ROOT {
            return Err("the release doesn't fit the partitions".into());
        }
        let places = match self.existing {
            Some(places) => places,
            None => {
                let var = self.size.checked_sub(MIB + ESP + ROOT + VERITY + MIB).map(|v| v / MIB * MIB);
                let var = var.filter(|v| *v >= MIN_VAR).ok_or("the disk is too small")?;
                let mut start = MIB;
                [ESP, ROOT, VERITY, var].map(|size| {
                    let place = Place { start, size };
                    start += size;
                    place
                })
            }
        };
        let [esp, root, tree, var] = places;
        if self.existing.is_none() {
            // Only its ends were known to be empty.
            self.put(var, &mut io::repeat(0).take(VAR_HEADER))?;
        }
        self.format(esp)?;
        self.file.sync_all()?;
        let id = self.write_table(places, release)?;
        self.file.sync_all()?;
        self.put(root, contents.root)?;
        self.put(tree, &mut { contents.tree })?;
        self.file.sync_all()?;
        if let Some(config) = contents.config {
            self.add(esp, CONFIG, config)?;
            self.file.sync_all()?;
        }
        self.add(esp, KERNEL, contents.kernel)?;
        self.file.sync_all()?;
        let block = self.block.as_u64();
        Ok(Esp { number: 1, first_block: esp.start / block, blocks: esp.size / block, id })
    }

    /// Writes the partition table, and returns the ID of the EFI system
    /// partition.
    fn write_table(&self, places: [Place; 4], release: &Release) -> Result<[u8; 16]> {
        let block = self.block.as_u64();
        let mut file = &self.file;
        let protective = u32::try_from(self.size / block - 1).unwrap_or(u32::MAX);
        gpt::mbr::ProtectiveMBR::with_lb_size(protective).overwrite_lba0(&mut file)?;

        // The root's partitions are found by the two halves of its hash.
        let half = |i: usize| -> Result<uuid::Uuid> { Ok(uuid::Uuid::from_slice(&release.root[i..i + 16])?) };
        let ids = [uuid::Uuid::new_v4(), half(0)?, half(16)?, uuid::Uuid::new_v4()];
        let mut partitions = BTreeMap::new();
        for (i, (place, (name, kind))) in places.into_iter().zip(PARTITIONS).enumerate() {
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
        Ok(ids[0].to_bytes_le())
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

    fn slice(&self, place: Place) -> Result<BufStream<StreamSlice<File>>> {
        Ok(BufStream::new(StreamSlice::new(self.file.try_clone()?, place.start, place.start + place.size)?))
    }

    fn format(&self, esp: Place) -> Result<()> {
        let block = u16::try_from(self.block.as_u64())?;
        let sectors = u32::try_from(esp.size / self.block.as_u64())?;
        let options = fatfs::FormatVolumeOptions::new()
            .bytes_per_sector(block)
            .total_sectors(sectors)
            .volume_label(*b"CRUCIBLE   ");
        // FAT32 whatever the size, as firmware expects, except that 4 KiB
        // blocks make too few clusters for it here.
        let options = if block == 512 { options.fat_type(fatfs::FatType::Fat32) } else { options };
        let mut slice = self.slice(esp)?;
        fatfs::format_volume(&mut slice, options)?;
        Ok(slice.flush()?)
    }

    /// Adds a file to the EFI system partition, and its directories.
    fn add(&self, esp: Place, path: &str, contents: &[u8]) -> Result<()> {
        let fs = fatfs::FileSystem::new(self.slice(esp)?, fatfs::FsOptions::new())?;
        {
            let root = fs.root_dir();
            for (i, _) in path.match_indices('/') {
                root.create_dir(&path[..i])?;
            }
            let mut file = root.create_file(path)?;
            file.truncate()?;
            file.write_all(contents)?;
            file.flush()?;
        }
        Ok(fs.unmount()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::holds;
    use std::fs;
    use std::path::PathBuf;

    const SIZE: u64 = 2048 * MIB + 12345 * 4096;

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

    fn install(t: &mut Target, byte: u8, config: Option<&[u8]>) -> Esp {
        let root = [byte; 4096];
        t.install(&release(byte), Contents { root: &mut &root[..], tree: &[byte; 4096], kernel: &[byte; 9000], config })
            .unwrap()
    }

    fn on_esp(t: &Target, path: &str) -> Option<Vec<u8>> {
        let place = Place { start: MIB, size: ESP };
        let fs = fatfs::FileSystem::new(t.slice(place).unwrap(), fatfs::FsOptions::new()).unwrap();
        let mut out = Vec::new();
        fs.root_dir().open_file(path).ok()?.read_to_end(&mut out).unwrap();
        Some(out)
    }

    #[test]
    fn installs_and_reinstalls() {
        for block in [512, 4096] {
            let image = Image::new(&format!("install-{block}"));
            let var = MIB + ESP + ROOT + VERITY;
            // Left behind where the check for an empty disk doesn't look.
            image.write(var + 5000, b"old");
            assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Nothing);
            let mut t = image.open(block);
            assert!(t.needs_config().unwrap());
            let esp = install(&mut t, 1, Some(b"config"));
            assert_eq!((esp.number, esp.first_block), (1, MIB / u64::from(block)));
            assert_eq!(on_esp(&t, KERNEL).unwrap(), [1; 9000]);
            assert_eq!(on_esp(&t, CONFIG).unwrap(), b"config");
            assert_eq!(image.read(MIB + ESP, 4096), [1; 4096]);
            assert_eq!(image.read(MIB + ESP + ROOT, 4096), [1; 4096]);

            // Cut off before the node ever booted: it still needs its config.
            assert_eq!(holds(&image.0, SIZE).unwrap(), Holds::Node);
            assert!(image.open(block).needs_config().unwrap());

            // The node made its /var, so a reinstall leaves it as it is.
            image.write(var, VAR_MARK);
            image.write(var + VAR_HEADER, b"data");
            let mut t = image.open(block);
            assert!(!t.needs_config().unwrap());
            install(&mut t, 2, None);
            assert_eq!(on_esp(&t, KERNEL).unwrap(), [2; 9000]);
            assert_eq!(on_esp(&t, CONFIG), None);
            assert_eq!(image.read(var, VAR_MARK.len()), VAR_MARK);
            assert_eq!(image.read(var + VAR_HEADER, 4), b"data");

            image.write(var, b"LUKS");
            assert!(image.open(block).needs_config().is_err());
        }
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
