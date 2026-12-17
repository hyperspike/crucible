//! A disk key that takes more than the TPM to use (docs/node-trust.md, "A key
//! from the network").
//!
//! Normally the TPM holds the key of /var as it is. A site can ask for the
//! TPM to hold it encrypted with a boot key instead, which the node gets from
//! a key server at every boot. The node makes the boot key itself, and the
//! servers never see the disk's.

pub mod copy;

use std::fs::File;
use std::io::Read;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce};
use crucible_tpm::{Secret, Tpm, VAR_KEY, WRAPPED_VAR_KEY};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const ID: usize = 8;
const NONCE: usize = 12;

/// The key that the servers keep.
pub struct BootKey(Secret);

impl BootKey {
    pub const SIZE: usize = 32;

    pub fn generate() -> Result<Self> {
        let mut key = Secret(vec![0; Self::SIZE]);
        random(&mut key.0)?;
        Ok(Self(key))
    }

    pub fn new(key: Secret) -> Result<Self> {
        if key.0.len() == Self::SIZE { Ok(Self(key)) } else { Err("that isn't a boot key".into()) }
    }

    pub fn secret(&self) -> &Secret {
        &self.0
    }

    /// Tells a machine's boot keys apart. It says nothing about the key.
    pub fn id(&self) -> String {
        hex(&self.short())
    }

    fn short(&self) -> [u8; ID] {
        let digest = Sha256::new().chain_update(b"crucible boot key id\n").chain_update(&self.0.0).finalize();
        *digest.first_chunk().expect("a SHA-256 has 32 bytes")
    }

    fn cipher(&self) -> Result<Aes256Gcm> {
        let key = <&AesKey<Aes256Gcm>>::try_from(self.0.0.as_slice()).map_err(|_| "that isn't a boot key")?;
        Ok(Aes256Gcm::new(key))
    }
}

/// A disk key encrypted with a boot key: the boot key's ID, a nonce, and the
/// encrypted key with its tag.
pub struct Wrapped(Secret);

impl Wrapped {
    fn new(disk: &Secret, with: &BootKey) -> Result<Self> {
        let mut nonce = [0; NONCE];
        random(&mut nonce)?;
        let id = with.short();
        let sealed = with
            .cipher()?
            .encrypt(&Nonce::from(nonce), Payload { msg: &disk.0, aad: &id })
            .map_err(|_| "the disk's key can't be encrypted")?;
        Ok(Self(Secret([id.as_slice(), &nonce, &sealed].concat())))
    }

    /// Which boot key opens it.
    pub fn boot_key_id(&self) -> String {
        hex(&self.0.0[..ID])
    }

    pub fn open(&self, with: &BootKey) -> Result<Secret> {
        let (id, rest) = self.0.0.split_at(ID);
        if id != with.short() {
            return Err(format!("the disk's key needs boot key {}, not {}", hex(id), with.id()).into());
        }
        let (nonce, sealed) = rest.split_first_chunk::<NONCE>().ok_or("the disk's key in the TPM is cut short")?;
        with.cipher()?
            .decrypt(&Nonce::from(*nonce), Payload { msg: sealed, aad: id })
            .map(Secret)
            .map_err(|_| "the boot key doesn't open the disk's key".into())
    }
}

/// How the TPM holds the key of /var.
pub enum Held {
    Nothing,
    Plain(Secret),
    Wrapped(Wrapped),
}

/// What the TPM holds. Only the plain key counts if it has both: it was
/// switching when the power went.
pub fn held(tpm: &mut Tpm) -> Result<Held> {
    if let Some(key) = tpm.load(VAR_KEY)? {
        return Ok(Held::Plain(key));
    }
    Ok(tpm.load(WRAPPED_VAR_KEY)?.map_or(Held::Nothing, |w| Held::Wrapped(Wrapped(w))))
}

/// Makes the TPM need the boot key from now on. A server has to have it
/// already.
pub fn require(tpm: &mut Tpm, disk: &Secret, with: &BootKey) -> Result<()> {
    let wrapped = Wrapped::new(disk, with)?;
    tpm.store(WRAPPED_VAR_KEY, &wrapped.0)?;
    let stored = Wrapped(tpm.load(WRAPPED_VAR_KEY)?.ok_or("the TPM didn't keep the disk's key")?);
    if stored.open(with)?.0 != disk.0 {
        return Err("the TPM didn't keep the disk's key".into());
    }
    tpm.delete(VAR_KEY)
}

/// Makes the TPM enough again.
pub fn release(tpm: &mut Tpm, disk: &Secret) -> Result<()> {
    tpm.store(VAR_KEY, disk)?;
    tpm.delete(WRAPPED_VAR_KEY)
}

/// Forgets the key of /var, which nobody without the site's recovery key can
/// read from then on. The node makes another /var at its next boot.
pub fn forget(tpm: &mut Tpm) -> Result<()> {
    tpm.delete(WRAPPED_VAR_KEY)?;
    tpm.delete(VAR_KEY)
}

fn random(bytes: &mut [u8]) -> Result<()> {
    Ok(File::open("/dev/urandom")?.read_exact(bytes)?)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_boot_key_opens_a_disk_key() {
        let (key, other) = (BootKey::generate().unwrap(), BootKey::generate().unwrap());
        let disk = Secret((0..64).collect());
        let wrapped = Wrapped::new(&disk, &key).unwrap();
        assert_eq!(wrapped.0.0.len(), usize::from(WRAPPED_VAR_KEY.size()));
        assert_eq!(wrapped.boot_key_id(), key.id());
        assert_eq!(wrapped.open(&key).unwrap().0, disk.0);
        assert!(wrapped.open(&other).is_err());
        assert!(!wrapped.0.0.windows(16).any(|w| w == &disk.0[..16]));
        for at in [0, ID, ID + NONCE, wrapped.0.0.len() - 1] {
            let mut changed = wrapped.0.0.clone();
            changed[at] ^= 1;
            assert!(Wrapped(Secret(changed)).open(&key).is_err(), "byte {at}");
        }
    }

    #[test]
    fn the_id_is_the_one_the_servers_use() {
        // crates/attest and internal/attest pin the same one.
        assert_eq!(BootKey::new(Secret(vec![7; 32])).unwrap().id(), "4bc4628c3e4bd2fa");
        assert!(BootKey::new(Secret(vec![7; 31])).is_err());
    }
}
