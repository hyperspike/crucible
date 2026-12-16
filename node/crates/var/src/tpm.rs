//! The few TPM 2.0 commands that keep one key in the TPM, spoken straight to
//! the kernel's resource manager. Numbers and layouts are from the TCG's
//! "TPM 2.0 Library", parts 2 and 3.
//!
//! The key is in an NV index that can be read and written only while PCR 7
//! has the value it had when the index was made. PCR 7 records the firmware's
//! Secure Boot settings and the certificate that verified the kernel.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

use crate::{Result, Secret};

const DEVICE: &str = "/dev/tpmrm0";
/// In the range the TPM's owner hands out. Anything else on a node that uses
/// the TPM has to stay clear of it.
const INDEX: u32 = 0x0180_c7b1;
pub const KEY: usize = 64;

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const SHA256: u16 = 0x000b;
const ALG_NULL: u16 = 0x0010;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PASSWORD: u32 = 0x4000_0009;
const SESSION_POLICY: u8 = 1;
const SESSION_TRIAL: u8 = 3;

const NV_DEFINE_SPACE: u32 = 0x12a;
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

pub enum Stored {
    Key(Secret<KEY>),
    /// Nothing was ever stored, or storing it was interrupted.
    Nothing,
}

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

    /// Reads the key, after checking that only this firmware state could have
    /// stored it.
    pub fn load(&mut self) -> Result<Stored> {
        let Some(public) = self.public()? else { return Ok(Stored::Nothing) };
        public.check(&self.policy_digest()?)?;
        if public.attributes & WRITTEN == 0 {
            return Ok(Stored::Nothing);
        }
        let session = self.policy_session(SESSION_POLICY)?;
        let mut args = Vec::new();
        args.extend((KEY as u16).to_be_bytes());
        args.extend(0u16.to_be_bytes());
        let reply = self.run(NV_READ, &[INDEX, INDEX], Some(session), &args)?;
        let mut reply = Reply(&reply.0);
        reply.take(4)?; // the size of the parameters
        Ok(Stored::Key(Secret(reply.sized()?.try_into()?)))
    }

    /// Stores a key where none is.
    pub fn store(&mut self, key: &Secret<KEY>) -> Result<()> {
        let policy = self.policy_digest()?;
        if self.public()?.is_none() {
            let public = Public { attributes: ATTRIBUTES, policy, size: KEY as u16 }.encode();
            let mut args = vec![0, 0]; // no password
            args.extend((public.len() as u16).to_be_bytes());
            args.extend(public);
            self.run(NV_DEFINE_SPACE, &[RH_OWNER], Some(RS_PASSWORD), &args)?;
        }
        let session = self.policy_session(SESSION_POLICY)?;
        let mut args = Secret([0; 2 + KEY + 2]);
        args.0[..2].copy_from_slice(&(KEY as u16).to_be_bytes());
        args.0[2..2 + KEY].copy_from_slice(&key.0);
        self.run(NV_WRITE, &[INDEX, INDEX], Some(session), &args.0)?;
        match self.load()? {
            Stored::Key(stored) if stored.0 == key.0 => Ok(()),
            _ => Err("the TPM didn't keep the key".into()),
        }
    }

    fn public(&mut self) -> Result<Option<Public>> {
        match self.try_run(NV_READ_PUBLIC, &[INDEX], None, &[])? {
            Ok(reply) => Public::decode(Reply(&reply.0).sized()?).map(Some),
            Err(RC_HANDLE_1) => Ok(None),
            Err(code) => Err(format!("the TPM refused to describe the key's index: {code:#x}").into()),
        }
    }

    /// The policy "PCR 7 is what it is now", worked out by the TPM.
    fn policy_digest(&mut self) -> Result<Vec<u8>> {
        let session = self.policy_session(SESSION_TRIAL)?;
        let reply = self.run(POLICY_GET_DIGEST, &[session], None, &[])?;
        let digest = Reply(&reply.0).sized()?.to_vec();
        self.run(FLUSH_CONTEXT, &[session], None, &[])?;
        Ok(digest)
    }

    /// A policy session that has checked PCR 7. The TPM ends it after the
    /// command it authorizes.
    fn policy_session(&mut self, kind: u8) -> Result<u32> {
        let mut args = vec![0, 16];
        args.extend([0; 16]); // our nonce, which matters only to sessions with an HMAC
        args.extend([0, 0]); // no salt
        args.push(kind);
        args.extend(ALG_NULL.to_be_bytes());
        args.extend(SHA256.to_be_bytes());
        let reply = self.run(START_AUTH_SESSION, &[RH_NULL, RH_NULL], None, &args)?;
        let session = Reply(&reply.0).u32()?;
        let mut args = vec![0, 0]; // whatever PCR 7 is now
        args.extend(PCR_7);
        self.run(POLICY_PCR, &[session], None, &args)?;
        Ok(session)
    }

    fn run(&mut self, code: u32, handles: &[u32], session: Option<u32>, args: &[u8]) -> Result<Secret<BUF>> {
        self.try_run(code, handles, session, args)?
            .map_err(|rc| format!("TPM command {code:#x} failed with {rc:#x}").into())
    }

    /// Runs a command. The inner error is the TPM's response code. Buffers
    /// are wiped, because some hold the key.
    fn try_run(
        &mut self,
        code: u32,
        handles: &[u32],
        session: Option<u32>,
        args: &[u8],
    ) -> Result<std::result::Result<Secret<BUF>, u32>> {
        let mut command = Secret([0; BUF]);
        let size = encode(&mut command.0, code, handles, session, args)?;
        self.device.write_all(&command.0[..size])?;
        let mut reply = Secret([0; BUF]);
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

fn encode(buf: &mut [u8], code: u32, handles: &[u32], session: Option<u32>, args: &[u8]) -> Result<usize> {
    let mut size = 10;
    let mut put = |bytes: &[u8]| -> Result<()> {
        buf.get_mut(size..size + bytes.len()).ok_or("a TPM command is too long")?.copy_from_slice(bytes);
        size += bytes.len();
        Ok(())
    };
    for h in handles {
        put(&h.to_be_bytes())?;
    }
    if let Some(session) = session {
        put(&9u32.to_be_bytes())?; // the size of what follows
        put(&session.to_be_bytes())?;
        put(&[0; 5])?; // no nonce, no attributes, no HMAC or password
    }
    put(args)?;
    let tag = if session.is_some() { SESSIONS } else { NO_SESSIONS };
    buf[..2].copy_from_slice(&tag.to_be_bytes());
    buf[2..6].copy_from_slice(&(size as u32).to_be_bytes());
    buf[6..10].copy_from_slice(&code.to_be_bytes());
    Ok(size)
}

/// What the TPM says about the index.
#[derive(Debug, PartialEq, Eq)]
struct Public {
    attributes: u32,
    policy: Vec<u8>,
    size: u16,
}

impl Public {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(INDEX.to_be_bytes());
        out.extend(SHA256.to_be_bytes());
        out.extend(self.attributes.to_be_bytes());
        out.extend((self.policy.len() as u16).to_be_bytes());
        out.extend(&self.policy);
        out.extend(self.size.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reply(bytes);
        if r.u32()? != INDEX || r.u16()? != SHA256 {
            return Err("the key's index in the TPM isn't one a node made".into());
        }
        Ok(Self { attributes: r.u32()?, policy: r.sized()?.to_vec(), size: r.u16()? })
    }

    /// Whether only a node booted the way this one is can have written it.
    fn check(&self, policy: &[u8]) -> Result<()> {
        if self.attributes & !WRITTEN != ATTRIBUTES || usize::from(self.size) != KEY {
            return Err("the key's index in the TPM isn't one a node made".into());
        }
        if self.policy != policy {
            return Err("the TPM keeps the key for other Secure Boot settings than the firmware has now".into());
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
        Public { attributes: ATTRIBUTES | WRITTEN, policy: vec![7; 32], size: KEY as u16 }
    }

    #[test]
    fn only_an_index_like_ours_is_trusted() {
        assert!(ours().check(&[7; 32]).is_ok());
        assert!(ours().check(&[8; 32]).is_err(), "another firmware state");
        // What an attacker could make and fill from another OS.
        for extra in [1 << 1, 1 << 2, 1 << 16, 1 << 17, 1 << 18] {
            let planted = Public { attributes: ours().attributes | extra, ..ours() };
            assert!(planted.check(&[7; 32]).is_err(), "attribute {extra:#x}");
        }
        assert!(Public { size: 32, ..ours() }.check(&[7; 32]).is_err());
    }

    #[test]
    fn an_index_survives_the_wire() {
        assert_eq!(Public::decode(&ours().encode()).unwrap(), ours());
        assert!(Public::decode(&ours().encode()[..20]).is_err());
    }

    #[test]
    fn commands_have_the_layout_the_tpm_expects() {
        let mut buf = [0; 64];
        let size = encode(&mut buf, NV_READ, &[INDEX, INDEX], Some(0x0300_0000), &[0, 64, 0, 0]).unwrap();
        assert_eq!(
            buf[..size],
            [
                0x80, 2, 0, 0, 0, 35, 0, 0, 1, 0x4e, // header
                1, 0x80, 0xc7, 0xb1, 1, 0x80, 0xc7, 0xb1, // handles
                0, 0, 0, 9, 3, 0, 0, 0, 0, 0, 0, 0, 0, // the session
                0, 64, 0, 0,
            ]
        );
        assert!(encode(&mut [0; 16], NV_READ, &[INDEX, INDEX], None, &[]).is_err());
    }
}
