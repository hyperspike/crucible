//! The few TPM 2.0 commands a node uses, spoken straight to the kernel's
//! resource manager. Numbers and layouts are from the TCG's "TPM 2.0
//! Library", parts 2 and 3.
//!
//! What a node keeps in its TPM is in NV indices that can be read and written
//! only while PCR 7 has the value it had when the index was made. PCR 7
//! records the firmware's Secure Boot settings and the certificate that
//! verified the kernel.

mod attest;

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

pub use attest::{Attester, Encrypted, Quote};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const DEVICE: &str = "/dev/tpmrm0";

/// Somewhere to keep a few bytes in the TPM. The handles are in the range the
/// TPM's owner hands out; anything else on a node that uses the TPM has to
/// stay clear of them.
#[derive(Clone, Copy)]
pub struct Index {
    handle: u32,
    size: u16,
}

/// The key of /var.
pub const VAR_KEY: Index = Index { handle: 0x0180_c7b1, size: 64 };
/// Whose machine configs this machine takes, and the last one it took.
pub const SITE: Index = Index { handle: 0x0180_c7b2, size: 72 };

/// The key of /var, encrypted with a boot key (crates/boot-key). It's there
/// instead of VAR_KEY on a node that needs a key server.
pub const WRAPPED_VAR_KEY: Index = Index { handle: 0x0180_c7b3, size: 100 };

impl Index {
    pub fn size(&self) -> u16 {
        self.size
    }
}

/// Bytes that are wiped when they're no longer needed.
pub struct Secret(pub Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: b is a valid reference; volatile, so it isn't optimized
        // away as a write nobody reads.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const SHA256: u16 = 0x000b;
const ALG_NULL: u16 = 0x0010;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RH_ENDORSEMENT: u32 = 0x4000_000b;
const RS_PASSWORD: u32 = 0x4000_0009;
const SESSION_POLICY: u8 = 1;
const SESSION_TRIAL: u8 = 3;

const NV_UNDEFINE_SPACE: u32 = 0x122;
const NV_DEFINE_SPACE: u32 = 0x12a;
const CREATE_PRIMARY: u32 = 0x131;
const NV_WRITE: u32 = 0x137;
const NV_READ: u32 = 0x14e;
const FLUSH_CONTEXT: u32 = 0x165;
const NV_READ_PUBLIC: u32 = 0x169;
const START_AUTH_SESSION: u32 = 0x176;
const POLICY_PCR: u32 = 0x17f;
const POLICY_GET_DIGEST: u32 = 0x189;

/// "There's no such handle", about a command's first handle.
const RC_HANDLE_1: u32 = 0x18b;

const POLICYWRITE: u32 = 1 << 3;
const POLICYREAD: u32 = 1 << 19;
const NO_DA: u32 = 1 << 25;
const WRITTEN: u32 = 1 << 29;
/// No one but a holder of the policy can read or write the index. Whoever
/// owns the TPM, which is anyone who can boot another OS on the machine, can
/// delete it and make another, but can't fill that one unless it looks
/// different from ours.
const ATTRIBUTES: u32 = POLICYWRITE | POLICYREAD | NO_DA;

/// PCR 7 of the SHA-256 bank, as a TPML_PCR_SELECTION.
const PCR_7: [u8; 10] = [0, 0, 0, 1, 0, 0x0b, 3, 0x80, 0, 0];

pub struct Tpm {
    device: File,
}

impl Tpm {
    /// The driver may still be probing the TPM when stage 2 starts.
    pub fn open() -> Result<Self> {
        for _ in 0..100 {
            match OpenOptions::new().read(true).write(true).open(DEVICE) {
                Ok(device) => return Ok(Self { device }),
                Err(e) if e.kind() == ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return Err(format!("{DEVICE}: {e}").into()),
            }
        }
        Err("this machine has no TPM 2.0, which a node needs for its disk's key".into())
    }

    /// Reads an index, after checking that only this firmware state could have
    /// written it. None means nothing was ever written, or not completely.
    pub fn load(&mut self, index: Index) -> Result<Option<Secret>> {
        let Some(public) = self.public(index)? else { return Ok(None) };
        public.check(index, &self.policy_digest()?)?;
        if public.attributes & WRITTEN == 0 {
            return Ok(None);
        }
        let session = self.policy_session(SESSION_POLICY)?;
        let mut args = Vec::new();
        args.extend(index.size.to_be_bytes());
        args.extend(0u16.to_be_bytes());
        let reply = self.run(NV_READ, &[index.handle, index.handle], &[session], &args)?;
        let mut reply = Reply(&reply.0);
        reply.take(4)?; // the size of the parameters
        let data = reply.sized()?;
        if data.len() != index.size.into() {
            return Err("the TPM returned less than was stored".into());
        }
        Ok(Some(Secret(data.to_vec())))
    }

    /// Writes an index, and makes it first if it isn't there.
    pub fn store(&mut self, index: Index, data: &Secret) -> Result<()> {
        if data.0.len() != index.size.into() {
            return Err("that doesn't fit its place in the TPM".into());
        }
        let policy = self.policy_digest()?;
        match self.public(index)? {
            Some(public) => public.check(index, &policy)?,
            None => {
                let public = Public { handle: index.handle, attributes: ATTRIBUTES, policy, size: index.size }.encode();
                let mut args = vec![0, 0]; // no password
                args.extend((public.len() as u16).to_be_bytes());
                args.extend(public);
                self.run(NV_DEFINE_SPACE, &[RH_OWNER], &[RS_PASSWORD], &args)?;
            }
        }
        let session = self.policy_session(SESSION_POLICY)?;
        // Big enough from the start: growing would leave a copy behind.
        let mut args = Secret(Vec::with_capacity(data.0.len() + 4));
        args.0.extend(index.size.to_be_bytes());
        args.0.extend(&data.0);
        args.0.extend(0u16.to_be_bytes());
        self.run(NV_WRITE, &[index.handle, index.handle], &[session], &args.0)?;
        match self.load(index)? {
            Some(stored) if stored.0 == data.0 => Ok(()),
            _ => Err("the TPM didn't keep what was stored".into()),
        }
    }

    /// Deletes an index, if it's there.
    pub fn delete(&mut self, index: Index) -> Result<()> {
        if self.public(index)?.is_some() {
            self.run(NV_UNDEFINE_SPACE, &[RH_OWNER, index.handle], &[RS_PASSWORD], &[])?;
        }
        if self.public(index)?.is_some() { Err("the TPM didn't delete an index".into()) } else { Ok(()) }
    }

    /// The public half of the endorsement key, a TPMT_PUBLIC. Its maker built
    /// the TPM with the seed of this key, so it's the same for the machine's
    /// life, whatever is cleared or installed.
    pub fn endorsement_key(&mut self) -> Result<Vec<u8>> {
        let (key, public) = self.create_primary(&EK_TEMPLATE)?;
        self.run(FLUSH_CONTEXT, &[key], &[], &[])?;
        Ok(public)
    }

    /// Derives a key from the endorsement hierarchy's seed: the same one for
    /// the same template. Returns its handle and TPMT_PUBLIC.
    fn create_primary(&mut self, template: &[u8]) -> Result<(u32, Vec<u8>)> {
        let mut args = vec![0, 4, 0, 0, 0, 0]; // no password, no data
        args.extend((template.len() as u16).to_be_bytes());
        args.extend(template);
        args.extend([0; 6]); // nothing to record about its creation
        let reply = self.run(CREATE_PRIMARY, &[RH_ENDORSEMENT], &[RS_PASSWORD], &args)?;
        let mut reply = Reply(&reply.0);
        let key = reply.u32()?;
        reply.take(4)?; // the size of the parameters
        Ok((key, reply.sized()?.to_vec()))
    }

    fn public(&mut self, index: Index) -> Result<Option<Public>> {
        match self.try_run(NV_READ_PUBLIC, &[index.handle], &[], &[])? {
            Ok(reply) => Public::decode(Reply(&reply.0).sized()?).map(Some),
            Err(RC_HANDLE_1) => Ok(None),
            Err(code) => Err(format!("the TPM refused to describe index {:#x}: {code:#x}", index.handle).into()),
        }
    }

    /// The policy "PCR 7 is what it is now", worked out by the TPM.
    fn policy_digest(&mut self) -> Result<Vec<u8>> {
        let session = self.policy_session(SESSION_TRIAL)?;
        let reply = self.run(POLICY_GET_DIGEST, &[session], &[], &[])?;
        let digest = Reply(&reply.0).sized()?.to_vec();
        self.run(FLUSH_CONTEXT, &[session], &[], &[])?;
        Ok(digest)
    }

    /// A policy session that has checked PCR 7. The TPM ends it after the
    /// command it authorizes.
    fn policy_session(&mut self, kind: u8) -> Result<u32> {
        let session = self.start_session(kind)?;
        let mut args = vec![0, 0]; // whatever PCR 7 is now
        args.extend(PCR_7);
        self.run(POLICY_PCR, &[session], &[], &args)?;
        Ok(session)
    }

    fn start_session(&mut self, kind: u8) -> Result<u32> {
        let mut args = vec![0, 16];
        args.extend([0; 16]); // our nonce, which matters only to sessions with an HMAC
        args.extend([0, 0]); // no salt
        args.push(kind);
        args.extend(ALG_NULL.to_be_bytes());
        args.extend(SHA256.to_be_bytes());
        let reply = self.run(START_AUTH_SESSION, &[RH_NULL, RH_NULL], &[], &args)?;
        Reply(&reply.0).u32()
    }

    fn run(&mut self, code: u32, handles: &[u32], sessions: &[u32], args: &[u8]) -> Result<Secret> {
        self.try_run(code, handles, sessions, args)?
            .map_err(|rc| format!("TPM command {code:#x} failed with {rc:#x}").into())
    }

    /// Runs a command. The inner error is the TPM's response code. Buffers
    /// are wiped, because some hold the key.
    fn try_run(
        &mut self,
        code: u32,
        handles: &[u32],
        sessions: &[u32],
        args: &[u8],
    ) -> Result<std::result::Result<Secret, u32>> {
        let mut command = Secret(vec![0; BUF]);
        let size = encode(&mut command.0, code, handles, sessions, args)?;
        self.device.write_all(&command.0[..size])?;
        let mut reply = Secret(vec![0; BUF]);
        let size = self.device.read(&mut reply.0)?;
        let mut header = Reply(&reply.0[..size]);
        header.take(2)?;
        if header.u32()? as usize != size {
            return Err("the TPM's reply was cut short".into());
        }
        let rc = header.u32()?;
        if rc != 0 {
            return Ok(Err(rc));
        }
        reply.0.copy_within(10.., 0);
        Ok(Ok(reply))
    }
}

const BUF: usize = 1024;

/// The TCG's template for an endorsement key on P-256 ("EK Credential
/// Profile", template L-2). Every tool that follows it gets the same key.
const EK_TEMPLATE: [u8; 122] = {
    let head = [
        0x00, 0x23, 0x00, 0x0b, // ECC, SHA-256
        0x00, 0x03, 0x00, 0xb2, // fixed to this TPM, restricted to decryption
        0x00, 0x20, // the policy: whoever may use the endorsement hierarchy
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24, //
        0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa, //
        0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // AES-128 CFB
        0x00, 0x10, 0x00, 0x03, 0x00, 0x10, // no scheme, P-256, no KDF
        0x00, 0x20,
    ];
    // Then 32 zeros, and another 32 with their length.
    let mut out = [0; 122];
    let mut i = 0;
    while i < head.len() {
        out[i] = head[i];
        i += 1;
    }
    out[head.len() + 33] = 0x20;
    out
};

fn encode(buf: &mut [u8], code: u32, handles: &[u32], sessions: &[u32], args: &[u8]) -> Result<usize> {
    let mut size = 10;
    let mut put = |bytes: &[u8]| -> Result<()> {
        buf.get_mut(size..size + bytes.len()).ok_or("a TPM command is too long")?.copy_from_slice(bytes);
        size += bytes.len();
        Ok(())
    };
    for h in handles {
        put(&h.to_be_bytes())?;
    }
    if !sessions.is_empty() {
        put(&(9 * sessions.len() as u32).to_be_bytes())?; // the size of what follows
        for session in sessions {
            put(&session.to_be_bytes())?;
            put(&[0; 5])?; // no nonce, no attributes, no HMAC or password
        }
    }
    put(args)?;
    let tag = if !sessions.is_empty() { SESSIONS } else { NO_SESSIONS };
    buf[..2].copy_from_slice(&tag.to_be_bytes());
    buf[2..6].copy_from_slice(&(size as u32).to_be_bytes());
    buf[6..10].copy_from_slice(&code.to_be_bytes());
    Ok(size)
}

const NOT_OURS: &str = "the index in the TPM isn't one a node made";

/// What the TPM says about an index.
#[derive(Debug, PartialEq, Eq)]
struct Public {
    handle: u32,
    attributes: u32,
    policy: Vec<u8>,
    size: u16,
}

impl Public {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(self.handle.to_be_bytes());
        out.extend(SHA256.to_be_bytes());
        out.extend(self.attributes.to_be_bytes());
        out.extend((self.policy.len() as u16).to_be_bytes());
        out.extend(&self.policy);
        out.extend(self.size.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reply(bytes);
        let handle = r.u32()?;
        if r.u16()? != SHA256 {
            return Err(NOT_OURS.into());
        }
        Ok(Self { handle, attributes: r.u32()?, policy: r.sized()?.to_vec(), size: r.u16()? })
    }

    /// Whether only a node booted the way this one is can have written it.
    fn check(&self, index: Index, policy: &[u8]) -> Result<()> {
        if self.handle != index.handle || self.size != index.size || self.attributes & !WRITTEN != ATTRIBUTES {
            return Err(NOT_OURS.into());
        }
        if self.policy != policy {
            return Err("the TPM keeps it for other Secure Boot settings than the firmware has now".into());
        }
        Ok(())
    }
}

struct Reply<'a>(&'a [u8]);

impl<'a> Reply<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or("the TPM's reply is too short")?;
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    /// Bytes with their length in front, a TPM2B.
    fn sized(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()?;
        self.take(n.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours() -> Public {
        Public { handle: VAR_KEY.handle, attributes: ATTRIBUTES | WRITTEN, policy: vec![7; 32], size: VAR_KEY.size }
    }

    #[test]
    fn only_an_index_like_ours_is_trusted() {
        assert!(ours().check(VAR_KEY, &[7; 32]).is_ok());
        assert!(ours().check(VAR_KEY, &[8; 32]).is_err(), "another firmware state");
        // What an attacker could make and fill from another OS.
        for extra in [1 << 1, 1 << 2, 1 << 16, 1 << 17, 1 << 18] {
            let planted = Public { attributes: ours().attributes | extra, ..ours() };
            assert!(planted.check(VAR_KEY, &[7; 32]).is_err(), "attribute {extra:#x}");
        }
        assert!(Public { size: 32, ..ours() }.check(VAR_KEY, &[7; 32]).is_err());
    }

    #[test]
    fn the_endorsement_key_template_is_the_standard_one() {
        assert_eq!(EK_TEMPLATE.len(), 56 + 2 + 32 + 32);
        assert_eq!(EK_TEMPLATE[54..56], [0, 0x20]);
        assert_eq!(EK_TEMPLATE[88..90], [0, 0x20]);
    }

    #[test]
    fn an_index_survives_the_wire() {
        assert_eq!(Public::decode(&ours().encode()).unwrap(), ours());
        assert!(Public::decode(&ours().encode()[..20]).is_err());
    }

    #[test]
    fn commands_have_the_layout_the_tpm_expects() {
        let mut buf = [0; 64];
        let size =
            encode(&mut buf, NV_READ, &[VAR_KEY.handle, VAR_KEY.handle], &[0x0300_0000], &[0, 64, 0, 0]).unwrap();
        assert_eq!(
            buf[..size],
            [
                0x80, 2, 0, 0, 0, 35, 0, 0, 1, 0x4e, // header
                1, 0x80, 0xc7, 0xb1, 1, 0x80, 0xc7, 0xb1, // handles
                0, 0, 0, 9, 3, 0, 0, 0, 0, 0, 0, 0, 0, // the session
                0, 64, 0, 0,
            ]
        );
        assert!(encode(&mut [0; 16], NV_READ, &[VAR_KEY.handle, VAR_KEY.handle], &[], &[]).is_err());
    }
}
