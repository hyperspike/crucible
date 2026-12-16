//! A disk's key on its way to a new TPM: `crucible recovery transfer`
//! (internal/recovery) makes it, offline.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::{MACHINE, Result};

const MAGIC: &[u8] = b"crucible-transfer 1\n";
/// An AES-256 XTS key and a tag.
const SEALED: usize = 64 + 16;

pub struct Transfer<'a> {
    /// The machine the disk was in.
    pub from: &'a str,
    /// What the TPM needs for TPM2_ActivateCredential: a TPM2B_ID_OBJECT and a
    /// TPM2B_ENCRYPTED_SECRET.
    pub credential: &'a [u8],
    pub secret: &'a [u8],
    head: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Transfer<'a> {
    /// Reads a transfer, and refuses one for another machine than this.
    pub fn parse(blob: &'a [u8], machine: &str) -> Result<Self> {
        let cut = || "the transferred key is cut short";
        let rest = blob.strip_prefix(MAGIC).ok_or("that isn't a transferred disk key")?;
        let (from, rest) = rest.split_at_checked(MACHINE).ok_or_else(cut)?;
        let (to, rest) = rest.split_at_checked(MACHINE).ok_or_else(cut)?;
        if to != machine.as_bytes() {
            return Err(format!("the disk's key was transferred to {}, not to this machine", to.escape_ascii()).into());
        }
        let (credential, rest) = sized(rest).ok_or_else(cut)?;
        let (secret, sealed) = sized(rest).ok_or_else(cut)?;
        if sealed.len() != SEALED {
            return Err("the transferred key has the wrong length".into());
        }
        let head = &blob[..blob.len() - SEALED];
        Ok(Self { from: std::str::from_utf8(from)?, credential, secret, head, sealed })
    }

    /// The disk's key, given what the TPM recovered.
    pub fn open(&self, recovered: &[u8]) -> Result<Vec<u8>> {
        let key = <&Key<Aes256Gcm>>::try_from(recovered).map_err(|_| "the TPM recovered something else")?;
        Aes256Gcm::new(key)
            .decrypt(&Nonce::default(), Payload { msg: self.sealed, aad: self.head })
            .map_err(|_| "the transferred key was changed".into())
    }
}

/// A TPM2B with its length in front, and what follows it.
fn sized(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, _) = bytes.split_first_chunk::<2>()?;
    bytes.split_at_checked(2 + usize::from(u16::from_be_bytes(*length)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// internal/recovery's test makes it, if $CRUCIBLE_WRITE_TRANSFER names a
    /// file.
    const BLOB: &[u8] = include_bytes!("../testdata/transfer");

    #[test]
    fn opens_what_crucible_made_for_this_machine() {
        let (old, new) = ("ab".repeat(32), "cd".repeat(32));
        let transfer = Transfer::parse(BLOB, &new).unwrap();
        assert_eq!(transfer.from, old);
        assert_eq!((transfer.credential, transfer.secret), (&b"\0\x0acredential"[..], &b"\0\x06secret"[..]));
        assert_eq!(transfer.open(&[3; 32]).unwrap(), [0x5a; 64]);
        assert!(transfer.open(&[4; 32]).is_err());
        assert!(transfer.open(&[3; 31]).is_err());
        assert!(Transfer::parse(BLOB, &old).is_err(), "another machine's");

        let mut changed = BLOB.to_vec();
        changed[MAGIC.len()] = b'0'; // the old machine's ID
        assert!(Transfer::parse(&changed, &new).unwrap().open(&[3; 32]).is_err());
        for length in 0..BLOB.len() {
            assert!(Transfer::parse(&BLOB[..length], &new).is_err(), "cut to {length}");
        }
    }
}
