//! Proving which TPM this is, and what it saw the firmware start.

use super::*;

const ACTIVATE_CREDENTIAL: u32 = 0x147;
const POLICY_SECRET: u32 = 0x151;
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
