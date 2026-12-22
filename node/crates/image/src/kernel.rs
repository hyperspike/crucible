//! What a signature of a kernel covers: its Authenticode digest. Signing
//! doesn't change it, so the build can put the digest of the unsigned kernel
//! in the installer and in release.json, and the signing key never has to be
//! where things are built.

use sha2::{Digest, Sha256};

use crate::Result;

/// Checks that a signed kernel is the one expected. Whether the signature
/// itself is good is for the firmware to say, when it boots it.
pub fn check(kernel: &[u8], expected: &[u8; 32]) -> Result<()> {
    if digest(kernel).ok_or("the node's kernel isn't a signed EFI program")? != *expected {
        return Err("the node's kernel isn't the one expected".into());
    }
    Ok(())
}

/// Whether a signed kernel is still what was signed. It can be of another
/// release than the one expected, so its signature says what it should be: the
/// digest is in there as it is. This finds damage, not an attacker.
pub fn is_whole(kernel: &[u8]) -> bool {
    let Some(digest) = digest(kernel) else { return false };
    // digest() checked that the signatures are the end of the file.
    let signatures = &kernel[signatures_at(kernel).unwrap_or(kernel.len())..];
    signatures.windows(digest.len()).any(|w| w == digest)
}

fn signatures_at(file: &[u8]) -> Option<usize> {
    let word = |at: usize| Some(u32::from_le_bytes(file.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize);
    word(word(0x3c)? + 24 + 144)
}

/// The digest of a signed PE32+ file: all of it but its checksum, the entry
/// that says where its signatures are, and the signatures.
pub fn digest(file: &[u8]) -> Option<[u8; 32]> {
    let word = |at: usize| Some(u32::from_le_bytes(file.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize);
    let pe = word(0x3c)?;
    if file.get(..2)? != b"MZ" || file.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = pe + 24;
    if file.get(optional..optional + 2)? != [0x0b, 0x02] {
        return None;
    }
    let (checksum, entry) = (optional + 64, optional + 144);
    let (signatures, size) = (word(entry)?, word(entry + 4)?);
    // Anything after the signatures would be neither signed nor hashed here.
    if size == 0 || signatures < entry + 8 || signatures.checked_add(size)? != file.len() {
        return None;
    }
    let mut hash = Sha256::new();
    for part in [0..checksum, checksum + 4..entry, entry + 8..signatures] {
        hash.update(file.get(part)?);
    }
    Some(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The least that's a signed PE32+ file.
    fn signed() -> Vec<u8> {
        let mut f = vec![7; 512];
        f[..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        f[64..68].copy_from_slice(b"PE\0\0");
        f[88..90].copy_from_slice(&[0x0b, 0x02]);
        f[232..236].copy_from_slice(&480u32.to_le_bytes());
        f[236..240].copy_from_slice(&32u32.to_le_bytes());
        f
    }

    #[test]
    fn only_the_signature_and_checksum_may_differ() {
        let file = signed();
        let expected = digest(&file).unwrap();
        for (at, same) in [(152, true), (500, true), (200, false), (300, false), (479, false)] {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert_eq!(check(&changed, &expected).is_ok(), same, "byte {at}");
        }
    }

    #[test]
    fn finds_damage_without_knowing_the_release() {
        let mut file = signed();
        // Room for a digest in the signatures, which it doesn't cover.
        file.extend([0; 32]);
        file[236..240].copy_from_slice(&64u32.to_le_bytes());
        assert!(!is_whole(&file));
        let digest = digest(&file).unwrap();
        file[490..522].copy_from_slice(&digest);
        assert!(is_whole(&file));
        file[300] ^= 1;
        assert!(!is_whole(&file));
        assert!(!is_whole(b"") && !is_whole(&file[..100]));
    }

    #[test]
    fn refuses_what_is_not_a_signed_program() {
        let file = signed();
        let mut unsigned = file.clone();
        unsigned[232..240].fill(0);
        let mut far = file.clone();
        far[0x3c..0x40].fill(0xff);
        for bad in [&[][..], b"MZ", &file[..100], &unsigned, &far, &[&file[..], b"more"].concat()] {
            assert!(digest(bad).is_none());
        }
    }
}
