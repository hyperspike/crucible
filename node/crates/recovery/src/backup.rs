//! Seals an etcd snapshot to the site's recovery key as it's written, so that
//! a snapshot of any size is never whole in memory (docs/self-managed.md,
//! "Backup and restore"). internal/backup reads it, so the two have to agree
//! on everything here:
//!
//! ```text
//! "crucible-backup 1\n"
//! the header's length, 4 bytes big-endian, and the header: JSON, in the
//!   clear, which says whose snapshot it is
//! SHA-256 of the public key it's sealed to
//! HPKE's encapsulated key
//! chunks: each one's length, 4 bytes big-endian, and one HPKE seal of at
//!   most CHUNK bytes. The additional data is 1 for the last chunk and 0
//!   for the others, then SHA-256 of everything before the encapsulated
//!   key. So the header can't be changed, chunks can't be reordered, and a
//!   snapshot that's cut short doesn't open.
//! ```

use std::io::{self, Write};

use hpke::{Deserializable, OpModeS, Serializable};
use sha2::{Digest, Sha256};

use crate::{Result, SealAead, SealKdf, SealKem, decode};

pub const MAGIC: &[u8] = b"crucible-backup 1\n";
const INFO: &[u8] = b"crucible backup 1\n";
/// The most a chunk holds before it's sealed.
pub const CHUNK: usize = 1 << 20;
/// The most a header may be.
pub const MAX_HEADER: usize = 64 << 10;

/// Writes a sealed snapshot. What's written to it is sealed; finish seals the
/// rest, which has to happen or the snapshot won't open.
pub struct Sealer<W: Write> {
    out: W,
    context: hpke::aead::AeadCtxS<SealAead, SealKdf, SealKem>,
    /// SHA-256 of what came before the encapsulated key.
    bound: [u8; 32],
    buffer: Vec<u8>,
    /// CHUNK, but less in tests.
    chunk: usize,
}

impl<W: Write> Sealer<W> {
    /// Starts a snapshot sealed to a recovery key's public half, in the form
    /// `crucible recovery keygen` prints, with a header in the clear.
    pub fn new(mut out: W, public: &str, header: &[u8]) -> Result<Self> {
        if header.len() > MAX_HEADER {
            return Err("the backup's header is too long".into());
        }
        let public = decode(public)?;
        let mut head = Vec::with_capacity(MAGIC.len() + 4 + header.len() + 32);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&u32::try_from(header.len())?.to_be_bytes());
        head.extend_from_slice(header);
        head.extend_from_slice(&Sha256::digest(&public));
        let public =
            <SealKem as hpke::Kem>::PublicKey::from_bytes(&public).map_err(|e| format!("the recovery key: {e}"))?;
        let (encapsulated, context) = hpke::setup_sender::<SealAead, SealKdf, SealKem>(&OpModeS::Base, &public, INFO)
            .map_err(|e| format!("seal the backup: {e}"))?;
        out.write_all(&head)?;
        out.write_all(&encapsulated.to_bytes())?;
        Ok(Self { out, context, bound: Sha256::digest(&head).into(), buffer: Vec::with_capacity(CHUNK), chunk: CHUNK })
    }

    fn seal(&mut self, len: usize, last: bool) -> io::Result<()> {
        let mut aad = [0; 33];
        aad[0] = u8::from(last);
        aad[1..].copy_from_slice(&self.bound);
        let sealed = self.context.seal(&self.buffer[..len], &aad).map_err(|e| io::Error::other(e.to_string()))?;
        self.out.write_all(&u32::try_from(sealed.len()).map_err(io::Error::other)?.to_be_bytes())?;
        self.out.write_all(&sealed)?;
        self.buffer.drain(..len);
        Ok(())
    }

    /// Seals the last chunk, and returns what it was written to.
    pub fn finish(mut self) -> Result<W> {
        self.seal(self.buffer.len(), true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        // Only a full chunk with more after it: the last one is finish's.
        while self.buffer.len() > self.chunk {
            self.seal(self.chunk, false)?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PUBLIC_PREFIX;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hpke::{Kem, OpModeR};

    /// Opens what Sealer wrote, as internal/backup does.
    fn open(sealed: &[u8], private: &<SealKem as Kem>::PrivateKey) -> Result<Vec<u8>> {
        let n = u32::from_be_bytes(sealed[MAGIC.len()..MAGIC.len() + 4].try_into()?) as usize;
        let head = MAGIC.len() + 4 + n + 32;
        let bound = Sha256::digest(&sealed[..head]);
        let encapsulated = <SealKem as Kem>::EncappedKey::from_bytes(&sealed[head..head + 1120])?;
        let mut context =
            hpke::setup_receiver::<SealAead, SealKdf, SealKem>(&OpModeR::Base, private, &encapsulated, INFO)?;
        let (mut rest, mut plain) = (&sealed[head + 1120..], Vec::new());
        loop {
            let len = u32::from_be_bytes(rest.get(..4).ok_or("cut short")?.try_into()?) as usize;
            let chunk = rest.get(4..4 + len).ok_or("cut short")?;
            rest = &rest[4 + len..];
            let mut aad = vec![u8::from(rest.is_empty())];
            aad.extend_from_slice(&bound);
            plain.extend(context.open(chunk, &aad)?);
            if rest.is_empty() {
                return Ok(plain);
            }
        }
    }

    fn keys() -> (<SealKem as Kem>::PrivateKey, String) {
        let private = <SealKem as Kem>::PrivateKey::from_bytes(&[7; 32]).unwrap();
        let public = SealKem::sk_to_pk(&private).to_bytes();
        (private, format!("{PUBLIC_PREFIX}{}", URL_SAFE_NO_PAD.encode(public)))
    }

    #[test]
    fn only_the_recovery_key_opens_it_whole() {
        let (private, public) = keys();
        for size in [0, 1, CHUNK, CHUNK + 1, 2 * CHUNK + 5] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut sealer = Sealer::new(Vec::new(), &public, br#"{"cluster":"hub"}"#).unwrap();
            for piece in data.chunks(7000) {
                sealer.write_all(piece).unwrap();
            }
            let sealed = sealer.finish().unwrap();
            assert!(sealed.starts_with(b"crucible-backup 1\n\0\0\0\x11{\"cluster\":\"hub\"}"));
            assert_eq!(open(&sealed, &private).unwrap(), data, "{size} bytes");
            if size == 2 * CHUNK + 5 {
                // Without its last chunk, it doesn't open.
                let cut = sealed.len() - (4 + 5 + 16);
                assert!(open(&sealed[..cut], &private).is_err());
                // Nor with another header.
                let mut other = sealed.clone();
                other[MAGIC.len() + 6] = b'C';
                assert!(open(&other, &private).is_err());
                let another = <SealKem as Kem>::PrivateKey::from_bytes(&[8; 32]).unwrap();
                assert!(open(&sealed, &another).is_err());
            }
        }
    }

    /// For internal/backup/testdata/backup: three chunks of at most 8 bytes.
    #[test]
    fn writes_what_go_opens() {
        let (private, public) = keys();
        let mut sealer = Sealer::new(Vec::new(), &public, br#"{"cluster":"hub"}"#).unwrap();
        sealer.chunk = 8;
        sealer.write_all(b"etcd's snapshot").unwrap();
        let sealed = sealer.finish().unwrap();
        assert_eq!(open(&sealed, &private).unwrap(), b"etcd's snapshot");
        if let Some(path) = std::env::var_os("CRUCIBLE_WRITE_BACKUP") {
            std::fs::write(path, &sealed).unwrap();
        }
    }

    #[test]
    fn a_header_has_a_limit() {
        let (_, public) = keys();
        assert!(Sealer::new(Vec::new(), &public, &[b' '; MAX_HEADER + 1]).is_err());
        assert!(Sealer::new(Vec::new(), "crucible-seed-public-1:AAAA", b"{}").is_err());
    }
}
