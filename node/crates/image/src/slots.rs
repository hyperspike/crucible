//! The partitions of a node's disk, as the agent sees them while the node
//! runs: it reads the partition table itself, because the kernel's view of it
//! is from boot, and changes only the IDs of the slot it writes.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::Path;

use gpt::GptConfig;
use gpt::disk::LogicalBlockSize;

use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub number: u32,
    pub name: String,
    pub first_block: u64,
    pub blocks: u64,
    pub id: uuid::Uuid,
}

impl Partition {
    /// The ID as the firmware's device paths have it.
    pub fn id_bytes(&self) -> [u8; 16] {
        self.id.to_bytes_le()
    }
}

/// The partitions of a disk, by number.
pub fn read(disk: &Path, block: u64) -> Result<Vec<Partition>> {
    let gpt = GptConfig::new().writable(false).logical_block_size(size(block)?).open(disk)?;
    Ok(gpt
        .partitions()
        .iter()
        .filter(|(_, p)| p.is_used())
        .map(|(n, p)| Partition {
            number: *n,
            name: p.name.clone(),
            first_block: p.first_lba,
            blocks: p.last_lba + 1 - p.first_lba,
            id: p.part_guid,
        })
        .collect())
}

/// Gives the partitions with these names these IDs, and changes nothing else.
/// A root's partitions are found by the halves of its hash, so this is what
/// makes a slot hold a release, or none.
pub fn set_ids(disk: &Path, block: u64, ids: &[(&str, uuid::Uuid)]) -> Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(disk)?;
    let mut gpt = GptConfig::new().writable(true).logical_block_size(size(block)?).open_from_device(file)?;
    let mut partitions: BTreeMap<u32, gpt::partition::Partition> = gpt.partitions().clone();
    for (name, id) in ids {
        let mut found = partitions.values_mut().filter(|p| p.is_used() && p.name == *name);
        let partition = found.next().ok_or_else(|| format!("the disk has no partition {name}"))?;
        partition.part_guid = *id;
        if found.next().is_some() {
            return Err(format!("the disk has two partitions named {name}").into());
        }
    }
    gpt.update_partitions(partitions)?;
    let file = gpt.write()?;
    file.sync_all()?;
    Ok(())
}

/// A root's partitions' IDs: the halves of its hash.
pub fn root_ids(root: &[u8; 32]) -> (uuid::Uuid, uuid::Uuid) {
    let (data, tree) = crate::partition_ids(root);
    (uuid::Uuid::from_bytes(data), uuid::Uuid::from_bytes(tree))
}

fn size(block: u64) -> Result<LogicalBlockSize> {
    match block {
        512 => Ok(LogicalBlockSize::Lb512),
        4096 => Ok(LogicalBlockSize::Lb4096),
        _ => Err(format!("blocks of {block} bytes").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpt::partition_types::Type;

    #[test]
    fn changes_only_the_ids() {
        let path = std::env::temp_dir().join(format!("crucible-slots-{}", std::process::id()));
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        f.set_len(64 << 20).unwrap();
        gpt::mbr::ProtectiveMBR::with_lb_size(u32::try_from((64 << 20) / 512 - 1).unwrap())
            .overwrite_lba0(&mut &f)
            .unwrap();
        let mut disk = GptConfig::new()
            .writable(true)
            .logical_block_size(LogicalBlockSize::Lb512)
            .create_from_device(&f, None)
            .unwrap();
        let mut partitions = BTreeMap::new();
        for (n, name) in [(1, "crucible-esp"), (2, "crucible-root-b"), (3, "crucible-verity-b")] {
            partitions.insert(
                n,
                gpt::partition::Partition {
                    part_type_guid: Type {
                        guid: uuid::Uuid::new_v4(),
                        os: gpt::partition_types::OperatingSystem::None,
                    },
                    part_guid: uuid::Uuid::new_v4(),
                    first_lba: u64::from(n) * 2048,
                    last_lba: u64::from(n) * 2048 + 2047,
                    flags: 0,
                    name: name.into(),
                },
            );
        }
        disk.update_partitions(partitions).unwrap();
        disk.write().unwrap();

        let before = read(&path, 512).unwrap();
        let (data, tree) = root_ids(&[7; 32]);
        set_ids(&path, 512, &[("crucible-root-b", data), ("crucible-verity-b", tree)]).unwrap();
        let after = read(&path, 512).unwrap();
        assert_eq!(after[0], before[0]);
        assert_eq!((after[1].id, after[2].id), (data, tree));
        assert_eq!((after[1].first_block, after[1].blocks, &after[1].name), (4096, 2048, &before[1].name));
        assert_eq!(after[0].id_bytes(), before[0].id.to_bytes_le());
        assert!(set_ids(&path, 512, &[("crucible-root-c", data)]).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
