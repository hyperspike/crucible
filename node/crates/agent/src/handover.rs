//! Gives the cluster's keys to the next control-plane node
//! (docs/self-managed.md, "More control-plane nodes").
//!
//! Whoever has them owns the cluster, so two parties have to agree on who gets
//! them. The site signs a machine config that makes a machine a control-plane
//! node, and the server named in that config says that the machine attested
//! just now. The keys are then encrypted to that machine's TPM, so it doesn't
//! matter who carries them, or who else asks.
//!
//! Messages are JSON with their length in front, over plain TCP:
//!
//!     new node                              control-plane node
//!     its config, its TPM's public keys ->
//!                                        <- 32 random bytes
//!     (attests, with those)
//!     the server's signature over them  ->
//!                                        <- the keys, encrypted

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_config::{Machine, Secrets};
use crucible_tpm::{Attester, Encrypted, Secret, Tpm};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{DecodePem, Encode};

use crate::{Result, config, log};

const PORT: u16 = 7444;
pub const PKI: &str = "/etc/kubernetes/pki";
/// What every control-plane node needs the same of. kubeadm makes the rest.
pub(crate) const FILES: [&str; 8] =
    ["ca.crt", "ca.key", "sa.pub", "sa.key", "front-proxy-ca.crt", "front-proxy-ca.key", "etcd/ca.crt", "etcd/ca.key"];
/// The machine CA, both or neither: a cluster made before there was one has
/// none, and its nodes serve no API.
pub(crate) const OPTIONAL_FILES: [&str; 2] = [crate::ca::MACHINE_CA_CERTIFICATE, crate::ca::MACHINE_CA_KEY];
/// The machine CA's revocation list, which only a cluster with the CA has, and
/// only once something has been revoked. It goes with the keys so that a new
/// control-plane node, or a restore, doesn't let back in whom it shut out.
pub(crate) const REVOCATIONS: &str = crate::revocation::PKI_FILE;

/// The cluster's keys, as this control-plane node has them.
pub(crate) fn read_keys() -> Result<Keys> {
    let mut keys = Keys::new();
    for name in FILES {
        keys.insert(name.into(), fs::read_to_string(Path::new(PKI).join(name)).map_err(|e| format!("{name}: {e}"))?);
    }
    let optional: Vec<_> = OPTIONAL_FILES.iter().filter(|name| Path::new(PKI).join(name).exists()).collect();
    if optional.len() == OPTIONAL_FILES.len() {
        for name in optional {
            let content = fs::read_to_string(Path::new(PKI).join(name)).map_err(|e| format!("{name}: {e}"))?;
            keys.insert(name.to_string(), content);
        }
        match fs::read_to_string(Path::new(PKI).join(REVOCATIONS)) {
            Ok(content) => {
                keys.insert(REVOCATIONS.into(), content);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{REVOCATIONS}: {e}").into()),
        }
    }
    Ok(keys)
}

/// Whether these are the names of the cluster's keys: all of FILES, all of
/// OPTIONAL_FILES or none, and REVOCATIONS only with OPTIONAL_FILES.
pub(crate) fn complete(keys: &Keys) -> bool {
    let optional = OPTIONAL_FILES.iter().filter(|name| keys.contains_key(**name)).count();
    let revocations = usize::from(keys.contains_key(REVOCATIONS));
    FILES.iter().all(|name| keys.contains_key(*name))
        && (optional == 0 || optional == OPTIONAL_FILES.len())
        && (revocations == 0 || optional == OPTIONAL_FILES.len())
        && keys.len() == FILES.len() + optional + revocations
}
const MAGIC: &[u8] = b"crucible-control-plane 1\n";
const CONNECT: Duration = Duration::from_secs(3);
/// A node attests in the middle of it, and some TPMs are slow.
const PATIENCE: Duration = Duration::from_secs(90);
const MAX_MESSAGE: usize = 256 << 10;
const MAX_AT_ONCE: usize = 8;

/// Files under PKI, by name.
pub type Keys = BTreeMap<String, String>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    /// The new node's signed machine config.
    config: String,
    /// TPMT_PUBLICs.
    endorsement_key: String,
    attestation_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vouched {
    vouch: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    keys: String,
}

/// Answers new control-plane nodes until the agent exits, if this node is one.
pub fn start() -> Result<()> {
    if !Path::new(PKI).join("ca.key").exists() {
        return Ok(());
    }
    // Takes IPv4 connections as well.
    let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, PORT)).map_err(|e| format!("listen on {PORT}: {e}"))?;
    thread::Builder::new().name("handover".into()).spawn(move || serve(&listener))?;
    Ok(())
}

fn serve(listener: &TcpListener) {
    static BUSY: AtomicUsize = AtomicUsize::new(0);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            thread::sleep(Duration::from_secs(1));
            continue;
        };
        if BUSY.fetch_add(1, Ordering::Relaxed) >= MAX_AT_ONCE {
            BUSY.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let spawned = thread::Builder::new().spawn(move || {
            let from = stream.peer_addr().map_or_else(|_| "someone".into(), |a| a.ip().to_canonical().to_string());
            match answer(&mut stream) {
                Ok(machine) => log(&format!("gave the cluster's keys to machine {machine}, at {from}")),
                // It isn't told why.
                Err(e) => log(&format!("didn't give the cluster's keys to {from}: {e}")),
            }
            BUSY.fetch_sub(1, Ordering::Relaxed);
        });
        if spawned.is_err() {
            BUSY.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

fn answer(stream: &mut TcpStream) -> Result<String> {
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(CONNECT))?;
    let request: Request = receive(stream)?;
    let (ek, ak) = (STANDARD.decode(&request.endorsement_key)?, STANDARD.decode(&request.attestation_key)?);
    let machine = hex(&Sha256::digest(&ek));
    let signed = crucible_trust::verify_other(request.config.as_bytes(), &machine, &mut Tpm::open()?)?;
    let config = Machine::parse(&signed)?;
    let server = may_have_them(&config)?;

    let mut nonce = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    send(stream, &Challenge { nonce: STANDARD.encode(nonce) })?;
    let vouched: Vouched = receive(stream)?;
    crucible_attest::check_vouch(&server.key, &machine, &nonce, &vouched.vouch)?;

    let keys = read_keys()?;
    let mut wrapping = Secret(vec![0; 32]);
    File::open("/dev/urandom")?.read_exact(&mut wrapping.0)?;
    let encrypted = Tpm::open()?.encrypt_to(&ek, &ak, &wrapping)?;
    send(stream, &Answer { keys: STANDARD.encode(seal(&keys, &machine, &encrypted, &wrapping)?) })?;
    Ok(machine)
}

/// The server that has to vouch for a machine with this config, if the config
/// makes it a control-plane node.
fn may_have_them(config: &Machine) -> Result<&Secrets> {
    if !config.kubeadm.control_plane {
        return Err(format!("{} isn't to be a control-plane node", config.hostname).into());
    }
    Ok(config.secrets.as_ref().ok_or("its config names no server to attest to")?)
}

/// Gets the cluster's keys from one of its control-plane nodes.
pub fn fetch(machine: &Machine) -> Result<Keys> {
    let server = may_have_them(machine)?;
    let own: Vec<IpAddr> = machine.network.interfaces.iter().flat_map(|i| &i.addresses).map(|a| a.address).collect();
    let mut why = Vec::new();
    for address in machine.api_servers.iter().map(|s| s.ip()).filter(|ip| !own.contains(ip)) {
        match ask(SocketAddr::new(address, PORT), server).and_then(|keys| {
            check(&keys, &machine.kubeadm.config)?;
            Ok(keys)
        }) {
            Ok(keys) => {
                log(&format!("got the cluster's keys from {address}"));
                return Ok(keys);
            }
            Err(e) => why.push(format!("{address}: {e}")),
        }
    }
    Err(why.join("; ").into())
}

fn ask(address: SocketAddr, server: &Secrets) -> Result<Keys> {
    let mut stream = TcpStream::connect_timeout(&address, CONNECT)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(CONNECT))?;
    let mut tpm = Tpm::open()?;
    let id = crucible_trust::machine_id(&mut tpm)?;
    let (endorsement_key, attestation_key) = {
        let attester = Attester::new(&mut tpm)?;
        (STANDARD.encode(&attester.endorsement_key), STANDARD.encode(&attester.attestation_key))
    };
    // The keys in the TPM go when its device is closed, and it has few slots.
    drop(tpm);
    send(&mut stream, &Request { config: fs::read_to_string(config::PATH)?, endorsement_key, attestation_key })?;
    let refused = |e| format!("it refused, and its log says why ({e})");
    let challenge: Challenge = receive(&mut stream).map_err(refused)?;
    let nonce = STANDARD.decode(challenge.nonce)?;
    let vouch = crucible_attest::get_vouched_for(&server.url, &server.key, &nonce, log)?;
    send(&mut stream, &Vouched { vouch })?;
    let answer: Answer = receive(&mut stream).map_err(refused)?;
    let sealed = STANDARD.decode(answer.keys)?;
    let sealed = Sealed::parse(&sealed, &id)?;
    let wrapping = Attester::new(&mut Tpm::open()?)?.activate(sealed.credential, sealed.secret)?;
    sealed.open(&wrapping)
}

/// Anyone could have answered, with keys of their own making. Only a node of
/// this cluster has the key of the CA whose hash the site signed, and the keys
/// come in one piece, so that vouches for the others.
fn check(keys: &Keys, kubeadm: &str) -> Result<()> {
    if !complete(keys) {
        return Err("those aren't the files a control-plane node needs".into());
    }
    let ca = Certificate::from_pem(&keys["ca.crt"])?;
    let public = ca.tbs_certificate().subject_public_key_info().to_der()?;
    if !kubeadm.contains(&format!("sha256:{}", hex(&Sha256::digest(&public)))) {
        return Err("that's the CA of another cluster than the machine config's caCertHashes".into());
    }
    let key = SigningKey::from_pkcs8_pem(&keys["ca.key"]).map_err(|_| "the CA's key isn't a P-256 key in PKCS #8")?;
    if key.verifying_key().to_public_key_der()?.as_bytes() != public {
        return Err("the CA's key isn't for its certificate".into());
    }
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Encrypts the keys, bound to the machine they're for.
fn seal(keys: &Keys, machine: &str, to: &Encrypted, wrapping: &Secret) -> Result<Vec<u8>> {
    let mut out = [MAGIC, machine.as_bytes(), &to.credential, &to.secret].concat();
    let plain = Secret(serde_json::to_vec(keys)?);
    // The wrapping key is used once, so the nonce can be fixed.
    let sealed = Aes256Gcm::new_from_slice(&wrapping.0)
        .map_err(|e| e.to_string())?
        .encrypt(&Nonce::from([0; 12]), Payload { msg: &plain.0, aad: &out })
        .map_err(|_| "the cluster's keys can't be encrypted")?;
    out.extend(sealed);
    Ok(out)
}

struct Sealed<'a> {
    credential: &'a [u8],
    secret: &'a [u8],
    head: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Sealed<'a> {
    fn parse(blob: &'a [u8], machine: &str) -> Result<Self> {
        let rest = blob.strip_prefix(MAGIC).ok_or("those aren't a cluster's keys")?;
        let rest = rest.strip_prefix(machine.as_bytes()).ok_or("they're for another machine")?;
        let sized = |bytes: &'a [u8]| -> Option<(&'a [u8], &'a [u8])> {
            let (length, _) = bytes.split_first_chunk::<2>()?;
            bytes.split_at_checked(2 + usize::from(u16::from_be_bytes(*length)))
        };
        let (credential, rest) = sized(rest).ok_or("the cluster's keys are cut short")?;
        let (secret, sealed) = sized(rest).ok_or("the cluster's keys are cut short")?;
        Ok(Self { credential, secret, head: &blob[..blob.len() - sealed.len()], sealed })
    }

    fn open(&self, wrapping: &Secret) -> Result<Keys> {
        let plain = Aes256Gcm::new_from_slice(&wrapping.0)
            .map_err(|_| "the TPM recovered something else")?
            .decrypt(&Nonce::from([0; 12]), Payload { msg: self.sealed, aad: self.head })
            .map_err(|_| "the cluster's keys were changed")?;
        // Not serde's own message, which could quote a key.
        Ok(serde_json::from_slice(&Secret(plain).0).map_err(|_| "the cluster's keys aren't what a node expects")?)
    }
}

fn send(stream: &mut impl Write, message: &impl Serialize) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    Ok(stream.write_all(&[&u32::try_from(body.len())?.to_be_bytes(), body.as_slice()].concat())?)
}

fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(format!("a message of {length} bytes is too long").into());
    }
    let mut body = Vec::new();
    stream.take(length as u64).read_to_end(&mut body)?;
    if body.len() != length {
        return Err("a message was cut short".into());
    }
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::ca::Ca;

    const ID: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

    fn keys() -> (Keys, String) {
        let ca = Ca::make(SystemTime::now()).unwrap();
        let mut keys: Keys = FILES.iter().map(|f| (f.to_string(), format!("the contents of {f}"))).collect();
        let public = Certificate::from_pem(&ca.certificate).unwrap();
        let public = public.tbs_certificate().subject_public_key_info().to_der().unwrap();
        keys.insert("ca.crt".into(), ca.certificate);
        keys.insert("ca.key".into(), ca.key.to_string());
        (keys, format!("caCertHashes: [\"sha256:{}\"]", hex(&Sha256::digest(&public))))
    }

    #[test]
    fn the_machine_ca_comes_whole_or_not_at_all() {
        let (mut keys, _) = keys();
        assert!(complete(&keys));
        keys.insert(OPTIONAL_FILES[0].into(), String::new());
        assert!(!complete(&keys), "a machine CA without its key");
        keys.insert(OPTIONAL_FILES[1].into(), String::new());
        assert!(complete(&keys));
        keys.insert(REVOCATIONS.into(), String::new());
        assert!(complete(&keys));
        keys.insert("something.key".into(), String::new());
        assert!(!complete(&keys));
        keys.remove("something.key");
        keys.remove("sa.key");
        assert!(!complete(&keys));
        keys.insert("sa.key".into(), String::new());
        keys.remove(OPTIONAL_FILES[0]);
        keys.remove(OPTIONAL_FILES[1]);
        assert!(!complete(&keys), "a revocation list without the machine CA");
    }

    #[test]
    fn keys_are_only_for_the_machine_they_name() {
        let (keys, _) = keys();
        let to = Encrypted { credential: vec![0, 2, 7, 7], secret: vec![0, 1, 8] };
        let wrapping = Secret(vec![5; 32]);
        let blob = seal(&keys, ID, &to, &wrapping).unwrap();
        let sealed = Sealed::parse(&blob, ID).unwrap();
        assert_eq!((sealed.credential, sealed.secret), (&to.credential[..], &to.secret[..]));
        assert_eq!(sealed.open(&wrapping).unwrap(), keys);
        assert!(sealed.open(&Secret(vec![6; 32])).is_err());
        assert!(Sealed::parse(&blob, &ID.replace('a', "b")).is_err());
        assert!(!blob.windows(16).any(|w| w == &b"the contents of "[..]));
        for at in [MAGIC.len() + ID.len() + 3, blob.len() - 1] {
            let mut changed = blob.clone();
            changed[at] ^= 1;
            assert!(Sealed::parse(&changed, ID).unwrap().open(&wrapping).is_err(), "byte {at}");
        }
        assert!(Sealed::parse(&blob[..MAGIC.len() + ID.len() + 5], ID).is_err());
    }

    #[test]
    fn only_keys_of_the_cluster_the_site_signed_are_used() {
        let ((good, kubeadm), (stranger, _)) = (keys(), keys());
        assert!(check(&good, &kubeadm).is_ok());
        assert!(check(&stranger, &kubeadm).is_err(), "another cluster's");
        let mut mixed = good.clone();
        mixed.insert("ca.key".into(), stranger["ca.key"].clone());
        assert!(check(&mixed, &kubeadm).is_err(), "someone who only has the CA's certificate");
        let mut more = good.clone();
        more.insert("../manifests/evil.yaml".into(), String::new());
        assert!(check(&more, &kubeadm).is_err());
        let mut fewer = good;
        fewer.remove("sa.key");
        assert!(check(&fewer, &kubeadm).is_err());
    }

    #[test]
    fn only_a_config_that_says_so_gets_the_keys() {
        let parse = |control_plane: bool| {
            Machine::parse(&format!(
                r#"{{"hostname": "cp2", "network": {{"interfaces": []}}, "apiServers": ["10.0.0.11:6443"],
                "kubeadm": {{"action": "Join", "config": "sha256: {}", "controlPlane": {control_plane}}},
                "secrets": {{"url": "http://10.0.0.5", "key": "AAAA"}}}}"#,
                crucible_config::JOIN_TOKEN
            ))
            .unwrap()
        };
        assert_eq!(may_have_them(&parse(true)).unwrap().key, "AAAA");
        assert!(may_have_them(&parse(false)).is_err());
    }

    #[test]
    fn a_message_has_a_limit() {
        let mut wire = Vec::new();
        send(&mut wire, &Challenge { nonce: "abc".into() }).unwrap();
        assert_eq!(receive::<Challenge>(&mut wire.as_slice()).unwrap().nonce, "abc");
        assert!(receive::<Challenge>(&mut &wire[..wire.len() - 1]).is_err());
        assert!(receive::<Challenge>(&mut &[0xff; 8][..]).err().unwrap().to_string().contains("too long"));
    }
}
