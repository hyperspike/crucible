//! The other way into a node's /var: its disk key, sealed to a key the site
//! keeps offline, for when the TPM that held it is gone.
//!
//! The record is kept in the clear at the start of /var's partition.
//! `crucible recovery` (internal/recovery) opens it, so the two have to agree
//! on everything here.

pub mod backup;
mod transfer;

pub use transfer::Transfer;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hpke::{Deserializable, Kem, OpModeS, Serializable};
use sha2::{Digest, Sha256};

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// The suite crucible seals a seed's credentials with: hybrid ML-KEM-768 and
// X25519, because a disk copied today can wait for a quantum computer.
pub(crate) type SealKem = hpke::kem::XWing;
pub(crate) type SealKdf = hpke::kdf::HkdfSha256;
pub(crate) type SealAead = hpke::aead::ChaCha20Poly1305;

pub const PUBLIC_PREFIX: &str = "crucible-recovery-public-1:";
/// Where the record is in the partition, and the space it has.
pub const OFFSET: u64 = 4096;
pub const SIZE: usize = 4096;
/// How a record starts.
pub const MAGIC: &[u8] = b"crucible-recovery 1\n";
const INFO: &[u8] = b"crucible var recovery 1\n";
const MACHINE: usize = 64;
/// The magic, the machine's ID and the recovery key's hash.
const HEAD: usize = MAGIC.len() + MACHINE + 32;

/// Seals a disk key. The record starts with whose it is and which recovery
/// key opens it, and neither can be changed without it failing to open.
pub fn seal(public: &str, machine: &str, key: &[u8]) -> Result<Vec<u8>> {
    let public = decode(public)?;
    let mut record = head(&public, machine)?;
    let public = <SealKem as Kem>::PublicKey::from_bytes(&public).map_err(|e| format!("the recovery key: {e}"))?;
    let (encapsulated, sealed) =
        hpke::single_shot_seal::<SealAead, SealKdf, SealKem>(&OpModeS::Base, &public, INFO, key, &record)
            .map_err(|e| format!("seal the disk key: {e}"))?;
    record.extend_from_slice(&encapsulated.to_bytes());
    record.extend(sealed);
    if record.len() > SIZE {
        return Err("the sealed disk key is too long".into());
    }
    record.resize(SIZE, 0);
    Ok(record)
}

/// Whether a record was made for this recovery key and machine. Only the
/// recovery key itself can tell whether it opens.
pub fn is_for(record: &[u8], public: &str, machine: &str) -> Result<bool> {
    Ok(record.len() == SIZE && record.starts_with(&head(&decode(public)?, machine)?))
}

fn head(public: &[u8], machine: &str) -> Result<Vec<u8>> {
    if machine.len() != MACHINE {
        return Err("that isn't a machine ID".into());
    }
    let mut head = Vec::with_capacity(HEAD);
    head.extend_from_slice(MAGIC);
    head.extend_from_slice(machine.as_bytes());
    head.extend_from_slice(&Sha256::digest(public));
    Ok(head)
}

pub(crate) fn decode(public: &str) -> Result<Vec<u8>> {
    let encoded = public.trim().strip_prefix(PUBLIC_PREFIX).ok_or("that isn't a crucible recovery public key")?;
    Ok(URL_SAFE_NO_PAD.decode(encoded).map_err(|e| format!("the recovery key: {e}"))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::OpModeR;

    // internal/recovery checks that Go makes the same public key of it.
    const PRIVATE: [u8; 32] = [7; 32];

    fn keys() -> (<SealKem as Kem>::PrivateKey, String) {
        let private = <SealKem as Kem>::PrivateKey::from_bytes(&PRIVATE).unwrap();
        let public = SealKem::sk_to_pk(&private).to_bytes();
        (private, format!("{PUBLIC_PREFIX}{}", URL_SAFE_NO_PAD.encode(public)))
    }

    #[test]
    fn only_the_recovery_key_opens_it() {
        let (private, public) = keys();
        let machine = "ab".repeat(32);
        let record = seal(&public, &machine, &[0x5a; 64]).unwrap();
        assert_eq!(record.len(), SIZE);
        assert!(!record.windows(16).any(|w| w == [0x5a; 16]));
        let open = |record: &[u8]| {
            let (encapsulated, sealed) = record[HEAD..HEAD + 1120 + 64 + 16].split_at(1120);
            let encapsulated = <SealKem as Kem>::EncappedKey::from_bytes(encapsulated).unwrap();
            hpke::single_shot_open::<SealAead, SealKdf, SealKem>(
                &OpModeR::Base,
                &private,
                &encapsulated,
                INFO,
                sealed,
                &record[..HEAD],
            )
        };
        assert_eq!(open(&record).unwrap(), [0x5a; 64]);
        let mut other = record.clone();
        other[MAGIC.len()] = b'0'; // another machine's
        assert!(open(&other).is_err());
        // For `internal/recovery/testdata/record`.
        if let Some(path) = std::env::var_os("CRUCIBLE_WRITE_RECORD") {
            std::fs::write(path, &record).unwrap();
        }
    }

    #[test]
    fn a_record_is_for_one_key_and_machine() {
        let (_, public) = keys();
        let (machine, other) = ("ab".repeat(32), "cd".repeat(32));
        let record = seal(&public, &machine, &[1; 64]).unwrap();
        assert!(is_for(&record, &public, &machine).unwrap());
        assert!(!is_for(&record, &public, &other).unwrap());
        let another = SealKem::sk_to_pk(&<SealKem as Kem>::PrivateKey::from_bytes(&[8; 32]).unwrap()).to_bytes();
        let another = format!("{PUBLIC_PREFIX}{}", URL_SAFE_NO_PAD.encode(another));
        assert!(!is_for(&record, &another, &machine).unwrap());
        assert!(!is_for(&[0; SIZE], &public, &machine).unwrap());
        assert!(!is_for(&[], &public, &machine).unwrap());
        assert!(seal("crucible-seed-public-1:AAAA", &machine, &[1; 64]).is_err());
        assert!(seal(&format!("{PUBLIC_PREFIX}AAAA"), &machine, &[1; 64]).is_err());
    }
}
