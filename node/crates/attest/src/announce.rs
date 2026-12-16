//! Telling the site about a machine that isn't a node yet.

use hmac::{Hmac, KeyInit, Mac};

use super::*;

const ANNOUNCE: &[u8] = b"crucible machine v1 announce\n";

/// What tells a person which machine this is. Nothing vouches for it.
#[derive(Serialize, Default)]
pub struct Facts {
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub macs: Vec<String>,
    /// The recovery record of the disk's /var, as it's on the disk.
    #[serde(rename = "recoveryRecord", serialize_with = "base64", skip_serializing_if = "Option::is_none")]
    pub recovery_record: Option<Vec<u8>>,
}

fn base64<S: serde::Serializer>(record: &Option<Vec<u8>>, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_some(&record.as_ref().map(|r| STANDARD.encode(r)))
}

impl Facts {
    /// What the firmware says the machine is.
    pub fn new(macs: Vec<String>) -> Self {
        let dmi = |name| fact(&fs::read_to_string(format!("/sys/class/dmi/id/{name}")).unwrap_or_default());
        Self {
            manufacturer: dmi("sys_vendor"),
            model: dmi("product_name"),
            serial: dmi("product_serial"),
            macs,
            recovery_record: None,
        }
    }
}

/// Only what the server takes: firmware has all kinds of things here.
fn fact(text: &str) -> String {
    text.trim().chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(128).collect()
}

#[derive(Serialize)]
struct Announcement {
    session: String,
    facts: String,
    proof: String,
}

/// Announces this machine, so that someone can accept it. Its TPM proves that
/// the machine is here, and not just its public key.
pub fn announce(url: &str, tpm: &mut Tpm, facts: &Facts, log: impl Fn(&str)) -> Result<()> {
    let certificate = certificate(tpm, &log);
    let mut attester = Attester::new(tpm)?;
    let begun = begin(&mut attester, certificate, url, None, TIMEOUT)?;
    let facts = serde_json::to_vec(facts)?;
    let announcement = Announcement {
        proof: STANDARD.encode(prove(&begun.secret, &transcript(&[&begun.begin, &begun.challenged, &facts]))?),
        session: begun.session,
        facts: STANDARD.encode(facts),
    };
    post(url, "machines/finish", &serde_json::to_vec(&announcement)?, TIMEOUT)?;
    Ok(())
}

fn prove(secret: &Secret, transcript: &[u8; 32]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret.0).map_err(|e| e.to_string())?;
    mac.update(ANNOUNCE);
    mac.update(transcript);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_are_short_printable_text() {
        assert_eq!(fact(" PowerEdge R650\n"), "PowerEdge R650");
        assert_eq!(fact("\u{1b}[2J\0\u{ff}S1"), "[2JS1");
        assert_eq!(fact(&"x".repeat(500)).len(), 128);
    }

    #[test]
    fn a_record_is_sent_only_if_there_is_one() {
        let json = |recovery_record| serde_json::to_string(&Facts { recovery_record, ..Facts::default() }).unwrap();
        assert!(!json(None).contains("recoveryRecord"));
        assert!(json(Some(vec![1, 2, 3])).contains(r#""recoveryRecord":"AQID""#));
    }
}
