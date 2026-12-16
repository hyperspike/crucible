//! Proving which TPM this is, and what it saw the firmware start.

use super::*;

const ACTIVATE_CREDENTIAL: u32 = 0x147;
const POLICY_SECRET: u32 = 0x151;
const LOAD_EXTERNAL: u32 = 0x167;
const MAKE_CREDENTIAL: u32 = 0x168;
const QUOTE: u32 = 0x158;
const PCR_READ: u32 = 0x17e;
const PCR_EXTEND: u32 = 0x182;

/// Where a maker leaves its certificate for the P-256 endorsement key.
const EK_CERTIFICATE: u32 = 0x01c0_000a;
/// The most every TPM reads at once.
const CHUNK: u16 = 512;

/// The PCR a node measures its site into. Neither the firmware nor the kernel
/// uses it.
const SITE_PCR: u32 = 14;
/// PCRs 0 to 7 of the SHA-256 bank, what the firmware measured before it
/// started the kernel, and SITE_PCR. The TPM reads at most eight at once.
const QUOTED: [u8; 10] = [0, 0, 0, 1, 0, 0x0b, 3, 0xff, 0x40, 0];
const PCRS_0_TO_7: [u8; 10] = [0, 0, 0, 1, 0, 0x0b, 3, 0xff, 0, 0];
const PCR_14: [u8; 10] = [0, 0, 0, 1, 0, 0x0b, 3, 0, 0x40, 0];

/// A P-256 key that signs only what the TPM itself says. Its attributes are
/// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, restricted and
/// sign.
// `crucible recovery transfer` encrypts to the key that the installer announced,
// and the node opens that in a later boot. So a change here cuts off transfers
// that are under way.
const AK_TEMPLATE: [u8; 24] = [
    0x00, 0x23, 0x00, 0x0b, // ECC, SHA-256
    0x00, 0x05, 0x00, 0x72, // the attributes
    0x00, 0x00, // no policy
    0x00, 0x10, // not for encryption
    0x00, 0x18, 0x00, 0x0b, // ECDSA with SHA-256
    0x00, 0x03, 0x00, 0x10, // P-256, no KDF
    0x00, 0x00, 0x00, 0x00, // nothing of our own in its seed
];

pub struct Quote {
    /// A TPMS_ATTEST.
    pub attest: Vec<u8>,
    /// A TPMT_SIGNATURE.
    pub signature: Vec<u8>,
    /// PCRs 0 to 7, then the site's.
    pub pcrs: Vec<Vec<u8>>,
}

/// The endorsement key, and an attestation key made for this exchange. Both
/// are gone from the TPM when its device is closed.
pub struct Attester<'a> {
    tpm: &'a mut Tpm,
    ek: u32,
    ak: u32,
    /// TPMT_PUBLICs.
    pub endorsement_key: Vec<u8>,
    pub attestation_key: Vec<u8>,
}

/// A secret that only one TPM can recover, as `Attester::activate` takes it.
pub struct Encrypted {
    /// A TPM2B_ID_OBJECT.
    pub credential: Vec<u8>,
    /// A TPM2B_ENCRYPTED_SECRET.
    pub secret: Vec<u8>,
}

impl<'a> Attester<'a> {
    pub fn new(tpm: &'a mut Tpm) -> Result<Self> {
        let (ek, endorsement_key) = tpm.create_primary(&EK_TEMPLATE)?;
        let (ak, attestation_key) = tpm.create_primary(&AK_TEMPLATE)?;
        Ok(Self { tpm, ek, ak, endorsement_key, attestation_key })
    }

    /// Recovers the secret from a TPM2_MakeCredential, which only the TPM that
    /// holds both keys can. The arguments are a TPM2B_ID_OBJECT and a
    /// TPM2B_ENCRYPTED_SECRET.
    pub fn activate(&mut self, credential: &[u8], secret: &[u8]) -> Result<Secret> {
        for blob in [credential, secret] {
            let mut r = Reply(blob);
            r.sized()?;
            if !r.0.is_empty() {
                return Err("the server's challenge is malformed".into());
            }
        }
        // The endorsement key's policy: whoever may use its hierarchy.
        let policy = self.tpm.start_session(SESSION_POLICY)?;
        // No nonce, parameters' hash or reference, and no expiry.
        self.tpm.run(POLICY_SECRET, &[RH_ENDORSEMENT, policy], &[RS_PASSWORD], &[0; 10])?;
        let args = [credential, secret].concat();
        let reply = self.tpm.run(ACTIVATE_CREDENTIAL, &[self.ak, self.ek], &[RS_PASSWORD, policy], &args)?;
        let mut reply = Reply(&reply.0);
        reply.take(4)?; // the size of the parameters
        Ok(Secret(reply.sized()?.to_vec()))
    }

    /// Signs PCRs 0 to 7 and the site's, with 32 bytes of the caller's beside them.
    pub fn quote(&mut self, extra: &[u8; 32]) -> Result<Quote> {
        let mut args = vec![0, 32];
        args.extend(extra);
        args.extend(ALG_NULL.to_be_bytes()); // the key's own scheme
        args.extend(QUOTED);
        let reply = self.tpm.run(QUOTE, &[self.ak], &[RS_PASSWORD], &args)?;
        let mut reply = Reply(&reply.0);
        reply.take(4)?;
        let attest = reply.sized()?.to_vec();
        let start = reply.0;
        reply.take(4)?; // ECDSA, SHA-256
        reply.sized()?;
        reply.sized()?;
        let signature = start[..start.len() - reply.0.len()].to_vec();

        let mut pcrs = self.tpm.read_pcrs(&PCRS_0_TO_7, 8)?;
        pcrs.extend(self.tpm.read_pcrs(&PCR_14, 1)?);
        Ok(Quote { attest, signature, pcrs })
    }
}

impl Tpm {
    fn read_pcrs(&mut self, which: &[u8; 10], count: u32) -> Result<Vec<Vec<u8>>> {
        let reply = self.run(PCR_READ, &[], &[], which)?;
        let mut reply = Reply(&reply.0);
        reply.take(4 + which.len())?; // a counter, and what was read
        if reply.u32()? != count {
            return Err("the TPM didn't return every PCR it was asked for".into());
        }
        (0..count).map(|_| reply.sized().map(<[u8]>::to_vec)).collect()
    }

    /// Encrypts a secret of up to 32 bytes to another machine's TPM. The keys
    /// are its endorsement key and the attestation key it makes, both
    /// TPMT_PUBLICs. That TPM decrypts it whatever its machine booted, so it
    /// goes only to one that has attested.
    pub fn encrypt_to(&mut self, endorsement_key: &[u8], attestation_key: &[u8], secret: &Secret) -> Result<Encrypted> {
        // All but the point itself, which is the last 2 * 34 bytes.
        let template = EK_TEMPLATE.len() - 68;
        if endorsement_key.len() != EK_TEMPLATE.len() || endorsement_key[..template] != EK_TEMPLATE[..template] {
            // In any other key the TPM might recover it for the wrong caller.
            return Err("that isn't a standard P-256 endorsement key".into());
        }
        // Only its name is needed, and the TPM works that out.
        let (handle, name) = self.load_public(attestation_key)?;
        self.run(FLUSH_CONTEXT, &[handle], &[], &[])?;
        let (key, _) = self.load_public(endorsement_key)?;
        // Big enough from the start: growing would leave a copy behind.
        let mut args = Secret(Vec::with_capacity(4 + secret.0.len() + name.len()));
        for part in [&secret.0, &name] {
            args.0.extend(u16::try_from(part.len())?.to_be_bytes());
            args.0.extend(part);
        }
        let made = self.run(MAKE_CREDENTIAL, &[key], &[], &args.0);
        self.run(FLUSH_CONTEXT, &[key], &[], &[])?;
        let made = made?;
        let mut reply = Reply(&made.0);
        let mut next = || reply.sized().map(|b| [&(b.len() as u16).to_be_bytes(), b].concat());
        Ok(Encrypted { credential: next()?, secret: next()? })
    }

    /// Loads another TPM's public key. Returns its handle and its name.
    fn load_public(&mut self, public: &[u8]) -> Result<(u32, Vec<u8>)> {
        let mut args = vec![0, 0]; // there's no private half
        args.extend(u16::try_from(public.len())?.to_be_bytes());
        args.extend(public);
        args.extend(RH_NULL.to_be_bytes());
        let reply = self.run(LOAD_EXTERNAL, &[], &[], &args)?;
        let mut reply = Reply(&reply.0);
        Ok((reply.u32()?, reply.sized()?.to_vec()))
    }

    /// The PCR the node measures its site into. It's zero until then.
    pub fn site_pcr(&mut self) -> Result<[u8; 32]> {
        Ok(self.read_pcrs(&PCR_14, 1)?[0].as_slice().try_into()?)
    }

    /// Nothing but a reset of the machine undoes it.
    pub fn extend_site_pcr(&mut self, digest: &[u8; 32]) -> Result<()> {
        let mut args = vec![0, 0, 0, 1];
        args.extend(SHA256.to_be_bytes());
        args.extend(digest);
        self.run(PCR_EXTEND, &[SITE_PCR], &[RS_PASSWORD], &args)?;
        Ok(())
    }

    /// The maker's certificate for the endorsement key, if there is one.
    pub fn endorsement_certificate(&mut self) -> Result<Option<Vec<u8>>> {
        let Ok(public) = self.try_run(NV_READ_PUBLIC, &[EK_CERTIFICATE], &[], &[])? else { return Ok(None) };
        let size = Public::decode(Reply(&public.0).sized()?)?.size;
        let mut out = Vec::new();
        while out.len() < size.into() {
            let at = out.len() as u16;
            let args = [(size - at).min(CHUNK).to_be_bytes(), at.to_be_bytes()].concat();
            let reply = self.run(NV_READ, &[EK_CERTIFICATE, EK_CERTIFICATE], &[RS_PASSWORD], &args)?;
            let mut reply = Reply(&reply.0);
            reply.take(4)?;
            let data = reply.sized()?;
            if data.is_empty() {
                return Err("the TPM stopped short of the certificate's end".into());
            }
            out.extend(data);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Command};
    use std::time::Duration;

    use super::*;

    /// A software TPM, as another machine's. Nothing manages its few slots for
    /// keys, as the kernel does on a node.
    struct Swtpm(Child, std::path::PathBuf);

    impl Swtpm {
        /// None without swtpm. `make node-lint` has it.
        fn start(name: &str) -> Option<(Self, Tpm)> {
            let dir = std::env::temp_dir().join(format!("crucible-tpm-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("socket");
            let child = Command::new("swtpm")
                .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
                .arg("--tpmstate")
                .arg(format!("dir={}", dir.display()))
                .arg("--server")
                .arg(format!("type=unixio,path={}", socket.display()))
                .spawn();
            let swtpm = match child {
                Ok(child) => Self(child, dir),
                Err(e) if std::env::var_os("CRUCIBLE_NEED_SWTPM").is_none() => {
                    eprintln!("not tested: swtpm: {e}");
                    return None;
                }
                Err(e) => panic!("swtpm: {e}"),
            };
            for _ in 0..100 {
                if let Ok(stream) = UnixStream::connect(&socket) {
                    return Some((swtpm, Tpm { device: File::from(OwnedFd::from(stream)) }));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("swtpm didn't start");
        }
    }

    impl Drop for Swtpm {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    #[test]
    fn only_the_tpm_it_is_for_recovers_a_secret() {
        let Some((_a, mut from)) = Swtpm::start("from") else { return };
        let (_b, mut to) = Swtpm::start("to").unwrap();
        let (_c, mut other) = Swtpm::start("other").unwrap();
        let secret = Secret((0..32).collect());

        let mut to = Attester::new(&mut to).unwrap();
        let made = from.encrypt_to(&to.endorsement_key, &to.attestation_key, &secret).unwrap();
        assert_eq!(to.activate(&made.credential, &made.secret).unwrap().0, secret.0);

        let mut other = Attester::new(&mut other).unwrap();
        assert!(other.activate(&made.credential, &made.secret).is_err(), "another TPM");
        let made = from.encrypt_to(&to.endorsement_key, &other.attestation_key, &secret).unwrap();
        assert!(to.activate(&made.credential, &made.secret).is_err(), "another attestation key");
        assert!(from.encrypt_to(&to.attestation_key, &to.attestation_key, &secret).is_err(), "not an endorsement key");
    }
}
