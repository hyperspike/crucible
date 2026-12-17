//! Builds a dm-verity hash tree in the format the image build uses: SHA-256,
//! 4 KiB blocks, no salt and no superblock. The installer makes the tree
//! itself, so the only thing it has to trust is the root hash.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

use crate::Result;
use crate::release::Release;

pub const BLOCK: usize = 4096;

/// Copies a root, and returns its hash tree once it has proved to be the
/// one expected. What was copied must not be used before that.
pub fn copy(release: &Release, from: &mut impl Read, to: &mut impl Write) -> Result<Vec<u8>> {
    let (hash, tree) = hash(release.blocks, from, to)?;
    if hash != release.root {
        return Err("the root isn't the one this installer was made for".into());
    }
    Ok(tree)
}

/// Copies a root of this many blocks, and returns its hash and its hash tree.
pub fn hash(blocks: u64, from: &mut impl Read, to: &mut impl Write) -> Result<([u8; 32], Vec<u8>)> {
    let mut block = [0; BLOCK];
    let mut digests = Vec::new();
    for _ in 0..blocks {
        from.read_exact(&mut block).map_err(|e| format!("read the root: {e}"))?;
        to.write_all(&block)?;
        digests.extend_from_slice(&Sha256::digest(block));
    }
    if from.read(&mut block)? != 0 {
        return Err("the root is longer than it should be".into());
    }
    Ok(tree(digests))
}

/// Hashes the digests of the data blocks up to one hash. The tree starts
/// with its top level.
fn tree(mut digests: Vec<u8>) -> ([u8; 32], Vec<u8>) {
    let mut levels = Vec::new();
    loop {
        digests.resize(digests.len().next_multiple_of(BLOCK), 0);
        let above: Vec<u8> = digests.chunks(BLOCK).flat_map(Sha256::digest).collect();
        levels.push(digests);
        if let Ok(root) = <[u8; 32]>::try_from(above.as_slice()) {
            return (root, levels.into_iter().rev().flatten().collect());
        }
        digests = above;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::tests::release;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 300 blocks, so the tree has two levels. The expected values are
    /// veritysetup's, from
    /// `veritysetup format --no-superblock --salt=- --hash=sha256`.
    fn sample() -> Vec<u8> {
        (0..300u32).flat_map(|i| [(i % 251) as u8; BLOCK]).collect()
    }
    const ROOT: &str = "edc24cd4615abcd726845d41c1e48a99aeb5837da57ffd6c74dce3919d1d6447";
    const TREE_SHA256: &str = "2c8f983923c575e65043b4b1205ca1b13f632e5dc9aca7e73d5c7faed2d264a4";

    #[test]
    fn matches_veritysetup() {
        let mut out = Vec::new();
        let tree = copy(&release(300, ROOT, ROOT), &mut sample().as_slice(), &mut out).unwrap();
        assert_eq!(out, sample());
        assert_eq!(hex(&Sha256::digest(&tree)), TREE_SHA256);
    }

    #[test]
    fn refuses_any_other_root() {
        let good = sample();
        let mut changed = good.clone();
        changed[1_000_000] ^= 1;
        let longer = [&good[..], &[0; BLOCK]].concat();
        for bad in [&changed[..], &good[..good.len() - 1], &longer] {
            assert!(copy(&release(300, ROOT, ROOT), &mut &*bad, &mut std::io::sink()).is_err());
        }
    }
}
