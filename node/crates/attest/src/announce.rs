//! Telling the site about a machine that isn't a node yet.

use hmac::{Hmac, KeyInit, Mac};

use super::*;

const ANNOUNCE: &[u8] = b"crucible machine v1 announce\n";
const ORDERS: &[u8] = b"crucible machine v1 orders\n";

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
    /// The OS on the disk can't start.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub damaged: bool,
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
            damaged: false,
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

/// What a machine that has a node on it is to do.
#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Orders {
    /// Write the OS again, once for each value.
    pub reinstall: Option<String>,
    /// Write the OS again, once for each value, and then reset /var.
    pub reset: Option<String>,
    /// Write the OS again, once for each value, and have the node make a new /var.
    /// Only for a machine whose config allows it.
    pub wipe: Option<String>,
    /// Write the OS again because it's damaged.
    pub repair: bool,
}

/// The server's answer. A machine only knows whose signature it needs once it
/// has its config.
pub struct Announced {
    transcript: [u8; 32],
    answer: Vec<u8>,
}

#[derive(Deserialize)]
struct Answer {
    orders: String,
    signature: String,
}

impl Announced {
    /// The orders in it, if they're from the server with this key.
    pub fn orders(&self, server: &str) -> Result<Orders> {
        let answer: Answer = serde_json::from_slice(&self.answer)?;
        let orders = STANDARD.decode(answer.orders)?;
        verify(&server_key(server)?, &[ORDERS, &self.transcript, &orders].concat(), &answer.signature)?;
        Ok(serde_json::from_slice(&orders)?)
    }
}

/// Announces this machine, so that someone can accept it. Its TPM proves that
/// the machine is here, and not just its public key.
pub fn announce(url: &str, tpm: &mut Tpm, facts: &Facts, log: impl Fn(&str)) -> Result<Announced> {
    let certificate = certificate(tpm, &log);
    let mut attester = Attester::new(tpm)?;
    let begun = begin(&mut attester, certificate, url, None, TIMEOUT)?;
    let facts = serde_json::to_vec(facts)?;
    let announcement = Announcement {
        proof: STANDARD.encode(prove(&begun.secret, &transcript(&[&begun.begin, &begun.challenged, &facts]))?),
        session: begun.session,
        facts: STANDARD.encode(facts),
    };
    let finish = serde_json::to_vec(&announcement)?;
    let answer = post(url, "machines/finish", &finish, TIMEOUT)?;
    Ok(Announced { transcript: transcript(&[&begun.begin, &begun.challenged, &finish]), answer })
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
    fn only_the_servers_orders_for_this_exchange_count() {
        use p256::ecdsa::SigningKey;
        use p256::ecdsa::signature::Signer;
        use p256::pkcs8::EncodePublicKey;
        let key = |n| SigningKey::from_slice(&[n; 32]).unwrap();
        let public = STANDARD.encode(key(1).verifying_key().to_public_key_der().unwrap());
        let orders = |signer: u8, transcript: [u8; 32], text: &str| {
            // internal/attest pins the same message.
            let said = [&b"crucible machine v1 orders\n"[..], &[3; 32], text.as_bytes()].concat();
            let signature: Signature = key(signer).sign(&said);
            let answer = serde_json::json!({
                "orders": STANDARD.encode(text), "signature": STANDARD.encode(signature.to_der()),
            });
            Announced { transcript, answer: answer.to_string().into_bytes() }.orders(&public)
        };
        let all = r#"{"reinstall":"1","reset":"2","wipe":"3","repair":true}"#;
        let expected =
            Orders { reinstall: Some("1".into()), reset: Some("2".into()), wipe: Some("3".into()), repair: true };
        assert_eq!(orders(1, [3; 32], all).unwrap(), expected);
        assert_eq!(orders(1, [3; 32], "{}").unwrap(), Orders::default());
        assert!(orders(2, [3; 32], all).is_err(), "another server's");
        assert!(orders(1, [4; 32], all).is_err(), "another exchange's");
        assert!(orders(1, [3; 32], r#"{"selfDestruct":true}"#).is_err(), "one it doesn't know");
        assert!(Announced { transcript: [3; 32], answer: b"{}".to_vec() }.orders(&public).is_err());
    }

    #[test]
    fn a_record_is_sent_only_if_there_is_one() {
        let json = |recovery_record| serde_json::to_string(&Facts { recovery_record, ..Facts::default() }).unwrap();
        assert!(!json(None).contains("recoveryRecord"));
        assert!(json(Some(vec![1, 2, 3])).contains(r#""recoveryRecord":"AQID""#));
    }
}
