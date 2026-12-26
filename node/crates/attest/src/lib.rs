//! The node's side of docs/node-attestation.md.

mod announce;
mod backup;
mod bootkey;
mod restore;

use std::fs;
use std::io::Read;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_tpm::{Attester, Result, Secret, Tpm};
use hkdf::Hkdf;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use announce::{Announced, Facts, Orders, announce};
pub use backup::send_backup;
pub use bootkey::{boot_key_id, fetch_boot_key, give_boot_key};
pub use restore::fetch_restore;

const EVENT_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
const QUOTE: &[u8] = b"crucible attest v1 quote\n";
const CLUSTER_QUOTE: &[u8] = b"crucible attest v1 quote, new cluster\n";
const ANSWER_KEY: &[u8] = b"crucible attest v1 answer";
const ANSWER: &[u8] = b"crucible attest v1 answer\n";
const BEGIN: &[u8] = b"crucible attest v1 begin\n";
const VOUCH: &[u8] = b"crucible attest v1 vouch\n";
const TIMEOUT: Duration = Duration::from_secs(30);

/// What a node can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Want {
    /// A token to join the cluster with.
    JoinToken,
    /// The key of a /var that another machine made, encrypted to this TPM.
    VarKey,
    /// The key this node gave the server before. `fetch_boot_key` asks for it.
    BootKey,
    /// The server's word that this machine attested. `get_vouched_for` asks
    /// for it.
    Vouch,
    /// A token that uploads one snapshot of etcd. `send_backup` asks for it.
    Backup,
    /// What downloads the snapshot to restore the cluster from.
    /// `fetch_restore` asks for it.
    Restore,
}

/// The answer, with what was asked for.
pub struct Secrets {
    pub join_token: Option<String>,
    pub var_key: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Sealed {
    join_token: Option<String>,
    var_key: Option<String>,
    boot_key: Option<String>,
    vouch: Option<String>,
    backup: Option<String>,
    restore: Option<restore::Grant>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Begin {
    endorsement_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    endorsement_certificate: Option<String>,
    attestation_key: String,
    /// So that the server's answer can't be one from an earlier boot.
    nonce: String,
}

#[derive(Deserialize)]
struct Challenge {
    session: String,
    credential: String,
    secret: String,
    signature: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Finish {
    session: String,
    want: Vec<Want>,
    quote: String,
    signature: String,
    pcrs: Vec<String>,
    event_log: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster: Option<String>,
    #[serde(rename = "bootKeyID", skip_serializing_if = "Option::is_none")]
    boot_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    give_boot_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vouch_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_size: Option<u64>,
}

/// What the node that makes a cluster tells the site about it. Each is a
/// certificate in PEM.
#[derive(Serialize)]
pub struct NewCluster {
    pub ca: String,
    /// For the admin's key, from that CA.
    pub admin: String,
    /// The CA of the agents' API, which the node makes with the cluster's.
    #[serde(rename = "machineCA", skip_serializing_if = "Option::is_none")]
    pub machine_ca: Option<String>,
    /// For the admin's key as well, from the machine CA.
    #[serde(rename = "nodeAdmin", skip_serializing_if = "Option::is_none")]
    pub node_admin: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    sealed: String,
    signature: String,
}

/// Attests to a server, and returns the secrets it has for this machine. Only
/// an answer signed with the server's key is believed, and only this
/// machine's TPM can have decrypted it.
///
/// The TPM vouches for the cluster this machine is about to make, if it is, so
/// the site knows whose CA it is.
pub fn fetch(
    url: &str,
    server: &str,
    want: &[Want],
    cluster: Option<&NewCluster>,
    log: impl Fn(&str),
) -> Result<Secrets> {
    let ask = Ask { want, cluster, ..Ask::default() };
    let sealed = exchange(url, server, &ask, TIMEOUT, log)?;
    Ok(Secrets { join_token: sealed.join_token, var_key: sealed.var_key.map(|k| STANDARD.decode(k)).transpose()? })
}

#[derive(Default)]
struct Ask<'a> {
    want: &'a [Want],
    cluster: Option<&'a NewCluster>,
    boot_key_id: Option<&'a str>,
    give_boot_key: Option<&'a Secret>,
    vouch_nonce: Option<&'a [u8]>,
    /// The SHA-256 and size of a snapshot to upload.
    backup: Option<(&'a [u8; 32], u64)>,
}

/// Attests, and returns the server's signature that says so to whoever made the
/// nonce. They check it with `check_vouch`.
pub fn get_vouched_for(url: &str, server: &str, nonce: &[u8], log: impl Fn(&str)) -> Result<String> {
    let ask = Ask { want: &[Want::Vouch], vouch_nonce: Some(nonce), ..Ask::default() };
    Ok(exchange(url, server, &ask, TIMEOUT, log)?.vouch.ok_or("the server didn't vouch for this machine")?)
}

/// Whether a server says that a machine attested after this nonce was made.
pub fn check_vouch(server: &str, machine: &str, nonce: &[u8; 32], vouch: &str) -> Result<()> {
    verify(&server_key(server)?, &[VOUCH, machine.as_bytes(), nonce].concat(), vouch)
}

fn server_key(server: &str) -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_public_key_der(&STANDARD.decode(server)?)
        .map_err(|_| "the secrets server's key isn't a P-256 public key")?)
}

fn exchange(url: &str, server: &str, ask: &Ask, timeout: Duration, log: impl Fn(&str)) -> Result<Sealed> {
    let server = server_key(server)?;
    let mut tpm = Tpm::open()?;
    let certificate = certificate(&mut tpm, &log);
    let mut attester = Attester::new(&mut tpm)?;
    let Begun { begin, challenged, session, secret } = begin(&mut attester, certificate, url, Some(&server), timeout)?;

    let cluster = ask.cluster.map(serde_json::to_vec).transpose()?;
    let quote = attester.quote(&extra_data(&secret, cluster.as_deref()))?;
    let finish = serde_json::to_vec(&Finish {
        session,
        want: ask.want.to_vec(),
        quote: STANDARD.encode(quote.attest),
        signature: STANDARD.encode(quote.signature),
        pcrs: quote.pcrs.iter().map(|p| STANDARD.encode(p)).collect(),
        event_log: STANDARD.encode(fs::read(EVENT_LOG).map_err(|e| format!("the firmware's event log: {e}"))?),
        cluster: cluster.map(|c| STANDARD.encode(c)),
        boot_key_id: ask.boot_key_id.map(str::to_owned),
        give_boot_key: match ask.give_boot_key {
            Some(key) => Some(STANDARD.encode(bootkey::seal(key, &secret, &transcript(&[&begin, &challenged]))?)),
            None => None,
        },
        vouch_nonce: ask.vouch_nonce.map(|n| STANDARD.encode(n)),
        backup_digest: ask.backup.map(|(digest, _)| STANDARD.encode(digest)),
        backup_size: ask.backup.map(|(_, size)| size),
    })?;
    let answer = post(url, "attest/finish", &finish, timeout)?;
    let secrets = open(&answer, &server, &secret, &transcript(&[&begin, &challenged, &finish]))?;
    if secrets.join_token.is_some() != ask.want.contains(&Want::JoinToken)
        || secrets.var_key.is_some() != ask.want.contains(&Want::VarKey)
        || secrets.boot_key.is_some() != ask.want.contains(&Want::BootKey)
        || secrets.vouch.is_some() != ask.want.contains(&Want::Vouch)
        || secrets.backup.is_some() != ask.want.contains(&Want::Backup)
        || secrets.restore.is_some() != ask.want.contains(&Want::Restore)
    {
        return Err("the answer isn't what this node asked for".into());
    }
    Ok(secrets)
}

fn extra_data(secret: &Secret, cluster: Option<&[u8]>) -> [u8; 32] {
    match cluster {
        None => Sha256::new().chain_update(QUOTE).chain_update(&secret.0),
        Some(c) => Sha256::new().chain_update(CLUSTER_QUOTE).chain_update(&secret.0).chain_update(Sha256::digest(c)),
    }
    .finalize()
    .into()
}

/// Optional, and makers differ in how they store it. Whether to do without is
/// up to the server.
fn certificate(tpm: &mut Tpm, log: &impl Fn(&str)) -> Option<Vec<u8>> {
    tpm.endorsement_certificate().unwrap_or_else(|e| {
        log(&format!("going on without the TPM maker's certificate: {e}"));
        None
    })
}

/// The first half of an exchange, and the secret that only this machine's TPM
/// could recover from it.
struct Begun {
    begin: Vec<u8>,
    challenged: Vec<u8>,
    session: String,
    secret: Secret,
}

/// Attests if it's given the server's key, and announces if not: a machine that
/// isn't a node yet knows no server.
fn begin(
    attester: &mut Attester,
    certificate: Option<Vec<u8>>,
    url: &str,
    server: Option<&VerifyingKey>,
    timeout: Duration,
) -> Result<Begun> {
    let mut nonce = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let begin = serde_json::to_vec(&Begin {
        endorsement_key: STANDARD.encode(&attester.endorsement_key),
        endorsement_certificate: certificate.map(|c| STANDARD.encode(c)),
        attestation_key: STANDARD.encode(&attester.attestation_key),
        nonce: STANDARD.encode(nonce),
    })?;
    let path = if server.is_some() { "attest/begin" } else { "machines/begin" };
    let challenged = post(url, path, &begin, timeout)?;
    let challenge: Challenge = serde_json::from_slice(&challenged)?;
    let (credential, sealed) = (STANDARD.decode(&challenge.credential)?, STANDARD.decode(&challenge.secret)?);
    if let Some(server) = server {
        let said = transcript(&[&begin, challenge.session.as_bytes(), &credential, &sealed]);
        let signature = challenge.signature.ok_or("the server doesn't sign its first answer; is it an older one?")?;
        verify(server, &[BEGIN, &said].concat(), &signature)?;
    }
    let secret = attester.activate(&credential, &sealed)?;
    Ok(Begun { begin, challenged, session: challenge.session, secret })
}

fn post(url: &str, path: &str, body: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        // It only ever talks to the server the site named.
        .max_redirects(0)
        .proxy(None)
        .build()
        .into();
    let mut answer = agent
        .post(format!("{}/v1/{path}", url.trim_end_matches('/')))
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)
}

/// What both sides said, so that an answer fits no other exchange.
fn transcript(bodies: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for body in bodies {
        hash.update((body.len() as u64).to_be_bytes());
        hash.update(body);
    }
    hash.finalize().into()
}

/// Anyone can make an answer that this TPM decrypts. Only the site's server can
/// sign one.
fn verify(server: &VerifyingKey, message: &[u8], signature: &str) -> Result<()> {
    let signature = Signature::from_der(&STANDARD.decode(signature)?).map_err(|_| "its signature is malformed")?;
    Ok(server.verify(message, &signature).map_err(|_| "the answer isn't from the site's secrets server")?)
}

/// For one message of a session: the key is used once, so the nonce can be
/// fixed.
fn cipher(secret: &Secret, transcript: &[u8; 32], info: &[u8]) -> Result<Aes256Gcm> {
    let mut key = Secret(vec![0; 32]);
    Hkdf::<Sha256>::new(Some(transcript), &secret.0).expand(info, &mut key.0).map_err(|e| e.to_string())?;
    Ok(Aes256Gcm::new_from_slice(&key.0).map_err(|e| e.to_string())?)
}

fn open(answer: &[u8], server: &VerifyingKey, secret: &Secret, transcript: &[u8; 32]) -> Result<Sealed> {
    let answer: Answer = serde_json::from_slice(answer)?;
    let sealed = STANDARD.decode(answer.sealed)?;
    verify(server, &[ANSWER, transcript, &sealed].concat(), &answer.signature)?;
    let opened = cipher(secret, transcript, ANSWER_KEY)?
        .decrypt(&Nonce::from([0; 12]), sealed.as_slice())
        .map_err(|_| "the answer doesn't decrypt")?;
    // Not serde's own message, which could quote a secret.
    Ok(serde_json::from_slice(&Secret(opened).0).map_err(|_| "the answer isn't what a node expects")?)
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    use super::*;

    const T: [u8; 32] = [3; 32];

    fn answer(server: &SigningKey, secret: &[u8], t: &[u8; 32], text: &str) -> Vec<u8> {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(Some(t), secret).expand(ANSWER_KEY, &mut key).unwrap();
        let sealed = Aes256Gcm::new_from_slice(&key).unwrap().encrypt(&Nonce::from([0; 12]), text.as_bytes()).unwrap();
        let signature: Signature = server.sign(&[ANSWER, t, &sealed].concat());
        serde_json::json!({"sealed": STANDARD.encode(sealed), "signature": STANDARD.encode(signature.to_der())})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn only_the_servers_answer_to_this_exchange_is_believed() {
        let (server, stranger) = (SigningKey::from_slice(&[1; 32]).unwrap(), SigningKey::from_slice(&[2; 32]).unwrap());
        let secret = Secret(vec![7; 32]);
        let text = r#"{"joinToken":"abcdef.0123456789abcdef"}"#;
        let check = |answer: Vec<u8>| open(&answer, server.verifying_key(), &secret, &T).map_err(|e| e.to_string());
        assert_eq!(check(answer(&server, &[7; 32], &T, text)).unwrap().join_token.unwrap(), "abcdef.0123456789abcdef");
        for (bad, why) in [
            (answer(&stranger, &[7; 32], &T, text), "isn't from"),
            (answer(&server, &[7; 32], &[4; 32], text), "isn't from"),
            (answer(&server, &[8; 32], &T, text), "doesn't decrypt"),
            (answer(&server, &[7; 32], &T, r#"{"joinToken":"a","b":""}"#), "expects"),
        ] {
            assert!(check(bad).err().unwrap().contains(why), "{why}");
        }
    }

    #[test]
    fn a_vouch_is_for_one_machine_and_nonce() {
        use p256::pkcs8::EncodePublicKey;
        let server = SigningKey::from_slice(&[1; 32]).unwrap();
        let key = STANDARD.encode(server.verifying_key().to_public_key_der().unwrap());
        let machine = "aa".repeat(32);
        // internal/attest pins the same message.
        let message = [&b"crucible attest v1 vouch\n"[..], machine.as_bytes(), &[7; 32]].concat();
        let signature: Signature = server.sign(&message);
        let vouch = STANDARD.encode(signature.to_der());
        assert!(check_vouch(&key, &machine, &[7; 32], &vouch).is_ok());
        assert!(check_vouch(&key, &machine, &[8; 32], &vouch).is_err());
        assert!(check_vouch(&key, &"ab".repeat(32), &[7; 32], &vouch).is_err());
    }

    #[test]
    fn a_transcript_keeps_the_bodies_apart() {
        assert_ne!(transcript(&[b"ab", b"c", b""]), transcript(&[b"a", b"bc", b""]));
    }
}
