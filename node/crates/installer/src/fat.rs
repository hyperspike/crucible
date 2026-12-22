//! Makes the EFI system partition: a FAT32 volume that holds the kernel, a
//! machine config, and what the installer notes there. With two slots the
//! kernel is there twice: as slot A's, EFI/crucible/a.efi, and as the one the
//! firmware boots when no entry says otherwise. The agent adds slot B's. It only ever makes a whole
//! volume with these files, so it's small, and everything is in one piece on the disk.
//!
//! Layouts are from Microsoft's "FAT32 File System Specification".

use crate::Result;

/// FAT is told apart by its number of clusters alone. This is the fewest that
/// FAT32 has.
const MIN_CLUSTERS: usize = 65525;
const RESERVED: usize = 32;
const END: u32 = 0x0fff_ffff;
/// 1 January 1980, the first date there is.
const DATE: u16 = 0x21;
const ENTRY: usize = 32;

const DIRECTORY: u8 = 0x10;
const LABEL: u8 = 0x08;
const FILE: u8 = 0x20;
const LONG_NAME: u8 = 0x0f;
/// Windows NT's flags for a short name shown in lower case: its base and its
/// extension. Linux and the firmware find a file whatever its case.
const LOWER: u8 = 0x18;

/// The files in crucible/.
#[derive(Clone, Copy, Default)]
pub struct Notes<'a> {
    /// machine.json, the signed machine config.
    pub config: &'a [u8],
    /// order, with the orders that were followed.
    pub order: &'a [u8],
    /// reset, which isn't empty if the node is to reset its /var.
    pub reset: &'a [u8],
}

/// The partition, as far as it's in use.
pub struct Volume {
    bytes: Vec<u8>,
    sector: usize,
}

impl Volume {
    /// Makes a volume for a partition, given its size and first sector. It has
    /// EFI/BOOT/BOOTX64.EFI, the notes in crucible/, and an EFI/crucible/ that
    /// has the kernel again as a.efi if `slot_a`.
    pub fn new(size: u64, sector: usize, first: u64, kernel: &[u8], notes: &Notes, slot_a: bool) -> Result<Self> {
        let Notes { config, order, reset } = *notes;
        // One sector to a cluster, because a volume this small has too few
        // clusters otherwise.
        let sectors = usize::try_from(size)? / sector;
        let fat = (sectors * 4).div_ceil(sector);
        let data = RESERVED + 2 * fat;
        let clusters = sectors.checked_sub(data).filter(|c| *c >= MIN_CLUSTERS).ok_or("it's too small for FAT32")?;

        let chain = |bytes: &[u8]| bytes.len().div_ceil(sector);
        let slot: &[u8] = if slot_a { kernel } else { &[] };
        // Five directories, of a cluster each, and then the files.
        let (root, efi, boot, crucible, slots) = (2u32, 3, 4, 5, 6);
        let kernel_at = 7;
        let config_at = kernel_at + u32::try_from(chain(kernel))?;
        let order_at = config_at + u32::try_from(chain(config))?;
        let reset_at = order_at + u32::try_from(chain(order))?;
        let slot_at = reset_at + u32::try_from(chain(reset))?;
        let used = 5 + chain(kernel) + chain(config) + chain(order) + chain(reset) + chain(slot);
        if used > clusters {
            return Err("the kernel doesn't fit it".into());
        }

        let mut v = Self { bytes: vec![0; (data + used) * sector], sector };
        v.boot_sector(sectors, fat, first)?;
        v.info_sector(clusters - used, u32::try_from(2 + used)?);

        let mut table = vec![0x0fff_fff8, END, END, END, END, END, END];
        for file in [kernel, config, order, reset, slot] {
            let start = table.len() as u32;
            let length = chain(file) as u32;
            table.extend((start + 1..start + length).chain((length > 0).then_some(END)));
        }
        let table: Vec<u8> = table.into_iter().flat_map(u32::to_le_bytes).collect();
        v.put(RESERVED * sector, &table);
        v.put((RESERVED + fat) * sector, &table);

        let at = |cluster: u32| (data + cluster as usize - 2) * sector;
        let directory = |own: u32, parent: u32| {
            [entry(b".          ", DIRECTORY, own, 0), entry(b"..         ", DIRECTORY, parent, 0)].concat()
        };
        v.put(
            at(root),
            &[
                entry(b"CRUCIBLE   ", LABEL, 0, 0),
                entry(b"EFI        ", DIRECTORY, efi, 0),
                // The label doesn't count as having the same name.
                entry(b"CRUCIBLE   ", DIRECTORY, crucible, 0),
            ]
            .concat(),
        );
        // The root's number is always written as 0 here.
        let mut slots_entry = entry(b"CRUCIBLE   ", DIRECTORY, slots, 0);
        slots_entry[12] = LOWER;
        v.put(
            at(efi),
            &[directory(efi, 0), entry(b"BOOT       ", DIRECTORY, boot, 0).into(), slots_entry.into()].concat(),
        );
        let mut slot_entry = entry(b"A       EFI", FILE, slot_at, u32::try_from(slot.len())?);
        slot_entry[12] = LOWER;
        let slot_files: &[[u8; ENTRY]] = if slot_a { &[slot_entry] } else { &[] };
        v.put(at(slots), &[directory(slots, efi), slot_files.concat()].concat());
        let file = entry(b"BOOTX64 EFI", FILE, kernel_at, u32::try_from(kernel.len())?);
        v.put(at(boot), &[directory(boot, efi), file.into()].concat());
        // Its extension has four letters, so it needs a long name as well.
        let short = b"MACHIN~1JSO";
        let file = |name, file: &[u8], at| -> Result<[u8; ENTRY]> {
            Ok(entry(name, FILE, if file.is_empty() { 0 } else { at }, u32::try_from(file.len())?))
        };
        let files = [
            long_name("machine.json", short),
            file(short, config, config_at)?,
            file(b"ORDER      ", order, order_at)?,
            file(b"RESET      ", reset, reset_at)?,
        ];
        v.put(at(crucible), &[directory(crucible, 0), files.concat()].concat());
        v.put(at(kernel_at), kernel);
        v.put(at(config_at), config);
        v.put(at(order_at), order);
        v.put(at(reset_at), reset);
        v.put(at(slot_at), slot);
        Ok(v)
    }

    /// The first sector, without which there's no volume. It's for writing
    /// last.
    pub fn first(&self) -> &[u8] {
        &self.bytes[..self.sector]
    }

    /// All but the first sector.
    pub fn rest(&self) -> &[u8] {
        &self.bytes[self.sector..]
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// The boot sector and its copy in sector 6.
    fn boot_sector(&mut self, sectors: usize, fat: usize, first: u64) -> Result<()> {
        let mut s = vec![0; 512];
        let mut put = |at: usize, bytes: &[u8]| s[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, &[0xeb, 0x58, 0x90]); // a jump over this table
        put(3, b"crucible");
        put(11, &u16::try_from(self.sector)?.to_le_bytes());
        put(13, &[1]); // sectors in a cluster
        put(14, &(RESERVED as u16).to_le_bytes());
        put(16, &[2]); // tables
        put(21, &[0xf8]); // a fixed disk
        put(24, &32u16.to_le_bytes()); // sectors in a track, and heads
        put(26, &64u16.to_le_bytes());
        put(28, &u32::try_from(first).unwrap_or(0).to_le_bytes());
        put(32, &u32::try_from(sectors)?.to_le_bytes());
        put(36, &u32::try_from(fat)?.to_le_bytes());
        put(44, &2u32.to_le_bytes()); // the root's cluster
        put(48, &1u16.to_le_bytes()); // the information sector
        put(50, &6u16.to_le_bytes()); // the copy of this one
        put(64, &[0x80, 0, 0x29]); // a hard disk, and the next three are there
        put(67, &uuid::Uuid::new_v4().as_bytes()[..4]);
        put(71, b"CRUCIBLE   ");
        put(82, b"FAT32   ");
        put(90, &[0xf4, 0xeb, 0xfd]); // halt, for whatever would run it
        put(510, &[0x55, 0xaa]);
        for at in [0, 6] {
            self.put(at * self.sector, &s);
        }
        Ok(())
    }

    /// How much is free, and where it starts. Sector 7 has the copy.
    fn info_sector(&mut self, free: usize, next: u32) {
        let mut s = vec![0; 512];
        s[..4].copy_from_slice(b"RRaA");
        s[484..488].copy_from_slice(b"rrAa");
        s[488..492].copy_from_slice(&(free as u32).to_le_bytes());
        s[492..496].copy_from_slice(&next.to_le_bytes());
        s[510..].copy_from_slice(&[0x55, 0xaa]);
        for at in [1, 7] {
            self.put(at * self.sector, &s);
        }
    }
}

fn entry(name: &[u8; 11], kind: u8, cluster: u32, size: u32) -> [u8; ENTRY] {
    let mut e = [0; ENTRY];
    e[..11].copy_from_slice(name);
    e[11] = kind;
    for at in [16, 18, 24] {
        e[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..].copy_from_slice(&size.to_le_bytes());
    e
}

/// The entry that gives the one after it a name of up to 12 letters.
fn long_name(name: &str, short: &[u8; 11]) -> [u8; ENTRY] {
    let mut e = [0xff; ENTRY];
    e[0] = 0x41; // the first and last part
    e[11] = LONG_NAME;
    e[12] = 0;
    e[13] = short.iter().fold(0u8, |sum, b| sum.rotate_right(1).wrapping_add(*b));
    e[26..28].fill(0);
    let places = (1..11).step_by(2).chain((14..26).step_by(2)).chain([28, 30]);
    for (at, letter) in places.zip(name.encode_utf16().chain([0])) {
        e[at..at + 2].copy_from_slice(&letter.to_le_bytes());
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    const MIB: u64 = 1 << 20;

    /// Reads a file with someone else's FAT code.
    fn read(size: u64, v: &Volume, path: &str) -> Vec<u8> {
        let mut disk = [v.first(), v.rest()].concat();
        disk.resize(size as usize, 0);
        let fs = fatfs::FileSystem::new(Cursor::new(disk), fatfs::FsOptions::new()).unwrap();
        assert_eq!(fs.fat_type(), fatfs::FatType::Fat32);
        let mut out = Vec::new();
        fs.root_dir().open_file(path).unwrap().read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn holds_its_files() {
        let notes = Notes { config: b"{}", order: b"7", reset: b"1" };
        for (size, sector) in [(256 * MIB, 512), (260 * MIB, 4096)] {
            for length in [1, sector, sector + 1, 3_000_000] {
                let kernel: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
                let v = Volume::new(size, sector, 2048, &kernel, &notes, true).unwrap();
                // To check with other tools, such as fsck.vfat.
                if let Ok(dir) = std::env::var("FAT_SAMPLES") {
                    let path = format!("{dir}/{sector}-{length}");
                    std::fs::write(&path, [v.first(), v.rest()].concat()).unwrap();
                    std::fs::File::options().write(true).open(path).unwrap().set_len(size).unwrap();
                }
                assert_eq!(read(size, &v, "EFI/BOOT/BOOTX64.EFI"), kernel);
                assert_eq!(read(size, &v, "EFI/crucible/a.efi"), kernel);
                assert_eq!(read(size, &v, "crucible/machine.json"), b"{}");
                assert_eq!(read(size, &v, "crucible/order"), b"7");
                assert_eq!(read(size, &v, "crucible/reset"), b"1");
            }
        }
    }

    #[test]
    fn one_slot_has_one_kernel() {
        let v = Volume::new(256 * MIB, 512, 2048, b"kernel", &Notes::default(), false).unwrap();
        assert_eq!(read(256 * MIB, &v, "EFI/BOOT/BOOTX64.EFI"), b"kernel");
        let mut disk = [v.first(), v.rest()].concat();
        disk.resize(256 * MIB as usize, 0);
        let fs = fatfs::FileSystem::new(Cursor::new(disk), fatfs::FsOptions::new()).unwrap();
        assert!(fs.root_dir().open_file("EFI/crucible/a.efi").is_err());
        let names: Vec<String> =
            fs.root_dir().open_dir("EFI").unwrap().iter().map(|e| e.unwrap().file_name()).collect();
        assert!(names.contains(&"crucible".to_string()), "{names:?}");
    }

    #[test]
    fn refuses_what_does_not_fit() {
        assert!(Volume::new(256 * MIB, 4096, 0, b"", &Notes::default(), true).is_err(), "too few clusters");
        assert!(Volume::new(40 * MIB, 512, 0, &vec![0; 40 << 20], &Notes::default(), true).is_err());
    }
}
