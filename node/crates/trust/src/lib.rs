//! Whether to believe a machine config.
//!
//! It arrives over a network nobody has vouched for, or on a disk partition
//! anyone with the disk can write. So it's signed by the site, names the one
//! machine it's for, and has a serial number that only goes up. The TPM
//! remembers the site's key and the last config taken, where neither the
//! network nor the disk can change them.
//!
//! The document is a DSSE envelope (github.com/secure-systems-lab/dsse) with
//! one ECDSA P-256 signature, which an HSM or a cloud's KMS can make. Its
//! `keyid` is the site's public key itself. That's only a claim until the TPM
//! confirms it: a machine that has no site yet belongs to the first that
//! configures it.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_tpm::{SITE, Secret, Tpm};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

pub use crucible_tpm::Result;

const CLOSED: &[u8] = b"crucible attest closed\n";
pub const PAYLOAD_TYPE: &str = "application/vnd.crucible.machine-config.v1+json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    payload_type: String,
    payload: String,
    signatures: Vec<EnvelopeSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeSignature {
    keyid: String,
    sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload<'a> {
    /// The machine it's for, as machine_id gives it.
    machine: String,
    serial: u64,
    #[serde(borrow)]
    config: &'a RawValue,
}

/// What the TPM remembers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    /// SHA-256 of the site's public key.
    site: [u8; 32],
    serial: u64,
    /// SHA-256 of the last payload, so one serial can't mean two configs.
    payload: [u8; 32],
}

impl Record {
    fn encode(&self) -> Secret {
        Secret([&self.site[..], &self.serial.to_be_bytes(), &self.payload].concat())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            site: bytes[..32].try_into()?,
            serial: u64::from_be_bytes(bytes[32..40].try_into()?),
            payload: bytes[40..].try_into()?,
        })
    }
}

/// What names a machine: the SHA-256 of its TPM's endorsement key, in hex.
/// tpm2-tools calls it the key's name, with 000b in front.
pub fn machine_id(tpm: &mut Tpm) -> Result<String> {
    Ok(Sha256::digest(tpm.endorsement_key()?).iter().map(|b| format!("{b:02x}")).collect())
}

/// Checks a signed machine config and returns the config in it, without
/// remembering it. It's for a config that isn't in place yet: if the TPM knew
/// of it and the power went, the node would refuse the one it still has.
pub fn verify(envelope: &[u8], tpm: &mut Tpm) -> Result<String> {
    Ok(check_with(envelope, tpm)?.0)
}

/// Checks the signed machine config this node runs with, and returns the
/// config in it. The TPM remembers it, so from then on an older one is
/// refused.
///
/// It also measures the site into a PCR, before anything from the config is
/// used. A machine someone took over with a config of their own can then not
/// pass for one of ours (docs/node-attestation.md).
pub fn accept(envelope: &[u8], tpm: &mut Tpm) -> Result<String> {
    let (config, record, known) = check_with(envelope, tpm)?;
    // The TPM's memory wears out, so it's written only when it changes.
    if known.as_ref() != Some(&record) {
        tpm.store(SITE, &record.encode())?;
    }
    measure(tpm, &record.site)?;
    Ok(config)
}

/// Checks another machine's signed config and returns the config in it. It has
/// to be from the site that this machine belongs to. Whether that machine has
/// had a newer one since, only its own TPM knows.
pub fn verify_other(envelope: &[u8], machine: &str, tpm: &mut Tpm) -> Result<String> {
    let known = tpm.load(SITE)?.ok_or("this machine has no site")?;
    let (site, payload) = signed(envelope)?;
    of_site(&site, &Record::decode(&known.0)?)?;
    Ok(body_for(machine, &payload)?.config.get().to_owned())
}

/// Measures the site of a machine that has one, so that it can attest before
/// it has settled on a machine config.
pub fn measure_site(tpm: &mut Tpm) -> Result<()> {
    let known = tpm.load(SITE)?.ok_or("this machine has no site")?;
    let site = Record::decode(&known.0)?.site;
    measure(tpm, &site)
}

fn measure(tpm: &mut Tpm, site: &[u8; 32]) -> Result<()> {
    if tpm.site_pcr()? == [0; 32] { tpm.extend_site_pcr(site) } else { Ok(()) }
}

/// Whether a machine can attest, which takes a reset to change back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attesting {
    /// It has measured its site, and nothing after it.
    Open,
    Closed,
    /// Something else has measured into the PCR kept for the site, so no
    /// server would believe this machine.
    Foreign,
}

impl Attesting {
    fn of(pcr: &[u8; 32], site: &[u8; 32]) -> Self {
        let open = extended(&[0; 32], site);
        if *pcr == open {
            Self::Open
        } else if *pcr == extended(&open, &Sha256::digest(CLOSED).into()) {
            Self::Closed
        } else {
            Self::Foreign
        }
    }
}

pub fn attesting(tpm: &mut Tpm) -> Result<Attesting> {
    let known = tpm.load(SITE)?.ok_or("this machine has no site")?;
    Ok(Attesting::of(&tpm.site_pcr()?, &Record::decode(&known.0)?.site))
}

/// Makes the machine unable to attest until it's reset, so that nothing that
/// gets root on it later can ask for secrets in its name. Unless this
/// succeeds, the machine may still be able to.
pub fn close(tpm: &mut Tpm) -> Result<()> {
    close_with(tpm, attesting, |tpm| tpm.extend_site_pcr(&Sha256::digest(CLOSED).into()))
}

fn close_with<T>(
    tpm: &mut T,
    state: impl Fn(&mut T) -> Result<Attesting>,
    extend: impl Fn(&mut T) -> Result<()>,
) -> Result<()> {
    if state(tpm)? != Attesting::Open {
        return Ok(());
    }
    extend(tpm)?;
    if state(tpm)? == Attesting::Open { Err("the TPM didn't measure that the node is closed".into()) } else { Ok(()) }
}

/// What extending a PCR makes of it.
fn extended(pcr: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(pcr).chain_update(digest).finalize().into()
}

fn check_with(envelope: &[u8], tpm: &mut Tpm) -> Result<(String, Record, Option<Record>)> {
    let machine = machine_id(tpm)?;
    let known = tpm.load(SITE)?.map(|r| Record::decode(&r.0)).transpose()?;
    let (config, record) = check(envelope, &machine, known.as_ref())?;
    Ok((config, record, known))
}

/// The SHA-256 of the site's key that signed a config, and the payload.
fn signed(envelope: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let envelope: Envelope = serde_json::from_slice(envelope).map_err(|e| format!("it isn't a signed config: {e}"))?;
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(format!("it's a {}, not a {PAYLOAD_TYPE}", envelope.payload_type).into());
    }
    let [signature] = envelope.signatures.as_slice() else {
        return Err("it doesn't have exactly one signature".into());
    };
    let payload = STANDARD.decode(&envelope.payload)?;
    let site = STANDARD.decode(&signature.keyid)?;
    let key = VerifyingKey::from_public_key_der(&site).map_err(|_| "its keyid isn't a P-256 public key")?;
    let signature = Signature::from_der(&STANDARD.decode(&signature.sig)?).map_err(|_| "its signature is malformed")?;
    key.verify(&signed_bytes(&payload), &signature).map_err(|_| "its signature is wrong")?;
    Ok((Sha256::digest(&site).into(), payload))
}

fn of_site(site: &[u8; 32], known: &Record) -> Result<()> {
    if known.site == *site { Ok(()) } else { Err("it's signed by another site than this machine belongs to".into()) }
}

fn body_for<'a>(machine: &str, payload: &'a [u8]) -> Result<Payload<'a>> {
    let body: Payload = serde_json::from_slice(payload)?;
    if body.machine != machine {
        return Err(format!("it's for machine {}, and this is {machine}", body.machine).into());
    }
    Ok(body)
}

fn check(envelope: &[u8], machine: &str, known: Option<&Record>) -> Result<(String, Record)> {
    let (site, payload) = signed(envelope)?;
    if let Some(known) = known {
        of_site(&site, known)?;
    }
    let body = body_for(machine, &payload)?;
    let record = Record { site, serial: body.serial, payload: Sha256::digest(&payload).into() };
    if let Some(known) = known {
        if record.serial < known.serial {
            return Err(format!("it's number {}, and this machine has had {}", record.serial, known.serial).into());
        }
        if record.serial == known.serial && record.payload != known.payload {
            return Err(format!("it differs from the number {} this machine has had", known.serial).into());
        }
    }
    Ok((body.config.get().to_owned(), record))
}

/// DSSE's pre-authentication encoding.
fn signed_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {PAYLOAD_TYPE} {} ", PAYLOAD_TYPE.len(), payload.len()).into_bytes();
    out.extend(payload);
    out
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey;

    use super::*;

    const MACHINE: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

    fn site(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn sign(site: &SigningKey, payload: &str) -> serde_json::Value {
        let sig: Signature = site.sign(&signed_bytes(payload.as_bytes()));
        serde_json::json!({
            "payloadType": PAYLOAD_TYPE,
            "payload": STANDARD.encode(payload),
            "signatures": [{
                "keyid": STANDARD.encode(site.verifying_key().to_public_key_der().unwrap()),
                "sig": STANDARD.encode(sig.to_der()),
            }],
        })
    }

    fn config(serial: u64, name: &str) -> String {
        format!(r#"{{"machine":"{MACHINE}","serial":{serial},"config":{{"hostname":"{name}"}}}}"#)
    }

    fn try_one(envelope: &serde_json::Value, known: Option<&Record>) -> std::result::Result<(String, Record), String> {
        check(envelope.to_string().as_bytes(), MACHINE, known).map_err(|e| e.to_string())
    }

    #[test]
    fn the_first_site_wins_and_serials_go_up() {
        let (got, first) = try_one(&sign(&site(1), &config(5, "a")), None).unwrap();
        assert_eq!(got, r#"{"hostname":"a"}"#);
        assert_eq!(Record::decode(&first.encode().0).unwrap(), first);
        assert_eq!(first.encode().0.len(), 72);

        let again = |key, serial, name| try_one(&sign(&site(key), &config(serial, name)), Some(&first));
        assert_eq!(again(1, 5, "a").unwrap().1, first, "the same one, at every boot");
        assert_eq!(again(1, 6, "b").unwrap().1.serial, 6);
        assert!(again(1, 4, "a").unwrap_err().contains("has had 5"));
        assert!(again(1, 5, "b").unwrap_err().contains("differs"));
        assert!(again(2, 6, "b").unwrap_err().contains("another site"));
    }

    #[test]
    fn a_machine_is_closed_only_once_the_tpm_says_so() {
        let site = [9; 32];
        let open = extended(&[0; 32], &site);
        let closed = extended(&open, &Sha256::digest(CLOSED).into());
        assert_eq!(Attesting::of(&open, &site), Attesting::Open);
        assert_eq!(Attesting::of(&closed, &site), Attesting::Closed);
        assert_eq!(Attesting::of(&[0; 32], &site), Attesting::Foreign);
        assert_eq!(Attesting::of(&open, &[8; 32]), Attesting::Foreign);

        let works = |pcr: &mut [u8; 32]| Ok(Attesting::of(pcr, &site));
        let extend = |pcr: &mut [u8; 32]| {
            *pcr = extended(pcr, &Sha256::digest(CLOSED).into());
            Ok(())
        };
        let mut pcr = open;
        close_with(&mut pcr, works, extend).unwrap();
        assert_eq!(pcr, closed);
        close_with(&mut pcr, works, extend).unwrap();
        assert_eq!(pcr, closed, "closing twice changes nothing");

        let mut pcr = open;
        assert!(close_with(&mut pcr, |_| Err("busy".into()), extend).is_err(), "a TPM that can't be read");
        assert!(close_with(&mut pcr, works, |_| Err("busy".into())).is_err(), "one that can't be written");
        assert!(close_with(&mut pcr, works, |_| Ok(())).is_err(), "one that ignored it");
    }

    #[test]
    fn a_changed_or_misdirected_config_is_refused() {
        let good = sign(&site(1), &config(1, "a"));
        let mut changed = good.clone();
        changed["payload"] = STANDARD.encode(config(1, "b")).into();
        assert!(try_one(&changed, None).unwrap_err().contains("signature is wrong"));
        let mut claimed = good.clone();
        claimed["signatures"][0]["keyid"] = sign(&site(2), "")["signatures"][0]["keyid"].clone();
        assert!(try_one(&claimed, None).unwrap_err().contains("signature is wrong"));
        let mut kind = good.clone();
        kind["payloadType"] = "text/plain".into();
        assert!(try_one(&kind, None).is_err());
        let mut unsigned = good;
        unsigned["signatures"] = serde_json::json!([]);
        assert!(try_one(&unsigned, None).is_err());
        let other = config(1, "a").replace("aa\"", "bb\"");
        assert!(try_one(&sign(&site(1), &other), None).unwrap_err().contains("this is"));
        assert!(check(br#"{"hostname":"a"}"#, MACHINE, None).is_err(), "an unsigned config");
    }

    /// Signed by the Go half, pkg/machineconfig, whose test checks that it
    /// still makes the same payload.
    #[test]
    fn a_config_signed_in_go_is_accepted() {
        let envelope = include_bytes!("../testdata/signed.json");
        let (config, record) = check(envelope, MACHINE, None).unwrap();
        assert_eq!(config, r#"{"hostname":"from-go"}"#);
        assert_eq!(record.serial, 7);
    }
}
