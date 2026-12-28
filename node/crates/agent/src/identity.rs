//! The agent's own key and server certificate, for its API (docs/self-managed.md,
//! "The node agent's API").
//!
//! A control-plane node has the machine CA's key, with the cluster's other
//! keys, and signs its own. Any other node asks for one with a
//! CertificateSigningRequest, as its kubelet, and a control-plane node's agent
//! signs it (`start_signer`). The answer comes through the API server, which
//! the node already trusts, and brings the machine CA with it: the CA that a
//! node trusts its callers by comes from nobody else.
//!
//! The same signer gives crucible-operator a client certificate, in
//! NODE_OPERATORS, for a week, so that it can hand nodes their orders through
//! the API as well as on their Nodes (docs/node-trust.md, "How a node gets
//! its orders"). Only its service account, or an admin of the cluster, may
//! ask for one.
//!
//! Both are kept on the encrypted /var, so that a node serves its API whether
//! or not the API server answers, once it has had a certificate.

use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::zeroize::Zeroizing;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::builder::Builder;
use x509_cert::der::{DecodePem, Encode, EncodePem};
use x509_cert::request::{CertReq, RequestBuilder};

use crate::ca::Ca;
use crate::handover::{PKI, hex};
use crate::{Result, api_proxy, ca, host, log};

const KEY: &str = "/var/lib/crucible/agent.key";
const CERTIFICATE: &str = "/var/lib/crucible/agent.crt";
/// The machine CA, which it trusts its callers' certificates by.
const TRUSTED: &str = "/var/lib/crucible/agent-ca.crt";
/// The signer the agents' requests name. kube-controller-manager signs none
/// of them.
pub const SIGNER: &str = "crucible.hyperspike.io/agent";
const CSRS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const LIFE: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// It's renewed once less than this is left.
const RENEW: Duration = Duration::from_secs(120 * 24 * 60 * 60);
/// How long a node waits for a control-plane node to sign its request.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// What a request has to ask for, and nothing else.
const USAGES: [&str; 2] = ["digital signature", "server auth"];
/// crucible-operator's service account, as config/default names it, which is
/// what the seed and the Helm chart install (the chart's check in the
/// Makefile holds it to the name). Whoever can run a pod as it can already
/// reboot nodes, by annotating their Nodes.
const OPERATOR_ACCOUNT: &str = "system:serviceaccount:crucible-system:crucible-controller-manager";
/// Groups that can do all the operator does and more, whose members may ask
/// as well: an operator run from outside the cluster, with an admin's
/// kubeconfig, as node/test/cluster.py runs it.
const ADMIN_GROUPS: [&str; 2] = ["kubeadm:cluster-admins", "system:masters"];
/// The one name the operator's certificate may have.
pub const OPERATOR_NAME: &str = "CN=crucible-operator,O=crucible:node-operators";
const OPERATOR_USAGES: [&str; 2] = ["client auth", "digital signature"];
/// It's renewed at half that. A short life, because nothing revokes it when
/// the operator's pod goes: it's on no disk, so it only goes stale.
const OPERATOR_LIFE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The shortest a CertificateSigningRequest may ask for.
const LEAST_LIFE: Duration = Duration::from_secs(10 * 60);

/// In PEM.
pub struct Identity {
    pub certificate: String,
    pub key: Zeroizing<String>,
    /// The machine CA's certificate.
    pub ca: String,
}

impl Identity {
    /// The one this node has, if it has one.
    pub fn load() -> Result<Option<Self>> {
        let certificate = match fs::read_to_string(CERTIFICATE) {
            Ok(certificate) => certificate,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Self { certificate, key: Zeroizing::new(fs::read_to_string(KEY)?), ca: fs::read_to_string(TRUSTED)? }))
    }

    /// When it's to be renewed.
    pub fn renew_at(&self) -> Result<SystemTime> {
        let end = Certificate::from_pem(&self.certificate)?.tbs_certificate().validity().not_after.to_system_time();
        Ok(end.checked_sub(RENEW).unwrap_or(SystemTime::UNIX_EPOCH))
    }

    /// The key is there already. The certificate goes last, so that it's never
    /// there without the CA.
    fn save(&self) -> Result<()> {
        host::write(Path::new(TRUSTED), &self.ca, 0o644)?;
        host::write(Path::new(CERTIFICATE), &self.certificate, 0o644)
    }
}

/// The agent's key, which is made the first time and kept.
fn key() -> Result<SigningKey> {
    match fs::read_to_string(KEY) {
        Ok(pem) => return Ok(SigningKey::from_pkcs8_pem(&pem)?),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    let key = SigningKey::generate();
    host::write(Path::new(KEY), key.to_pkcs8_pem(LineEnding::LF)?.as_bytes(), 0o600)?;
    Ok(key)
}

/// Signs this control-plane node's own, for its name and addresses.
pub fn sign_own(ca: &Ca, node: &str, addresses: &[IpAddr]) -> Result<Identity> {
    let key = key()?;
    let certificate = ca.server(&(*key.verifying_key()).into(), node, addresses, SystemTime::now(), LIFE)?;
    let identity = Identity { certificate, key: key.to_pkcs8_pem(LineEnding::LF)?, ca: ca.certificate.clone() };
    identity.save()?;
    Ok(identity)
}

/// Asks the cluster for one, as kubelet, and waits for a control-plane node to
/// sign it.
pub fn request(node: &str) -> Result<Identity> {
    let key = key()?;
    let public = key.verifying_key().to_public_key_der()?;
    // The same for the same key, so that asking again finds the request.
    let name = format!("crucible-agent-{node}-{}", &hex(&Sha256::digest(public.as_bytes()))[..10]);
    let request = RequestBuilder::new(format!("CN={node}").parse()?)?.build::<_, DerSignature>(&key)?;
    let body = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {
            "request": STANDARD.encode(request.to_pem(LineEnding::LF)?),
            "signerName": SIGNER,
            "usages": USAGES,
            "expirationSeconds": LIFE.as_secs(),
        },
    });
    let api = api_proxy::client()?;
    match api.post(api_proxy::url(CSRS)).header("Content-Type", "application/json").send(serde_json::to_vec(&body)?) {
        Ok(_) | Err(ureq::Error::StatusCode(409)) => {}
        Err(e) => return Err(format!("ask for a certificate: {e}").into()),
    }
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut answer = api.get(api_proxy::url(&format!("{CSRS}/{name}"))).call()?;
        let csr: Value = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
        if let Some(why) = refused(&csr) {
            return Err(format!("certificate request {name} was refused: {why}").into());
        }
        if let Some(issued) = csr["status"]["certificate"].as_str().filter(|c| !c.is_empty()) {
            let issued = String::from_utf8(STANDARD.decode(issued)?)?;
            let identity = take(&issued, key.verifying_key(), key.to_pkcs8_pem(LineEnding::LF)?)?;
            identity.save()?;
            return Ok(identity);
        }
        if Instant::now() > deadline {
            return Err(format!("no control-plane node has signed certificate request {name}").into());
        }
        thread::sleep(Duration::from_secs(5));
    }
}

/// The certificate and the CA from a signer's answer, which has to be for this
/// node's key.
fn take(issued: &str, own: &VerifyingKey, key: Zeroizing<String>) -> Result<Identity> {
    let blocks = pem_blocks(issued);
    let [certificate, ca] = &blocks[..] else {
        return Err("the answer isn't a certificate and its CA".into());
    };
    let (leaf, issuer) = (Certificate::from_pem(certificate)?, Certificate::from_pem(ca)?);
    if leaf.tbs_certificate().subject_public_key_info().to_der()? != own.to_public_key_der()?.as_bytes() {
        return Err("the certificate is for another key".into());
    }
    if leaf.tbs_certificate().issuer() != issuer.tbs_certificate().subject() || !signed_by(&leaf, &issuer)? {
        return Err("the certificate isn't from the CA that came with it".into());
    }
    Ok(Identity { certificate: certificate.clone(), key, ca: ca.clone() })
}

/// Whether the CA's key signed the certificate. Both CAs and agents' keys are
/// P-256, signed with SHA-256.
fn signed_by(certificate: &Certificate, ca: &Certificate) -> Result<bool> {
    let public = ca.tbs_certificate().subject_public_key_info().to_der()?;
    let Ok(public) = p256::PublicKey::from_public_key_der(&public) else { return Ok(false) };
    let Some(signature) = certificate.signature().as_bytes() else { return Ok(false) };
    let Ok(signature) = DerSignature::from_bytes(signature) else { return Ok(false) };
    Ok(VerifyingKey::from(public).verify(&certificate.tbs_certificate().to_der()?, &signature).is_ok())
}

fn pem_blocks(text: &str) -> Vec<String> {
    text.split_inclusive("-----END CERTIFICATE-----")
        .filter(|b| b.contains("-----BEGIN CERTIFICATE-----"))
        .map(|b| format!("{}\n", b.trim()))
        .collect()
}

/// Why a request was refused, if it was.
fn refused(csr: &Value) -> Option<String> {
    csr["status"]["conditions"].as_array()?.iter().find_map(|c| {
        let kind = c["type"].as_str()?;
        (matches!(kind, "Denied" | "Failed") && c["status"].as_str() != Some("False"))
            .then(|| c["message"].as_str().unwrap_or(kind).to_string())
    })
}

/// Signs the agents' requests until the agent exits, on a control-plane node
/// that has the machine CA. Every control-plane node does: the first that gets
/// to a request signs it, and the others' writes conflict.
///
/// It also hands on the machine CA's revocation list, every minute: a node
/// that wasn't reached when something was revoked gets it through its Node.
pub fn start_signer(node: String) -> Result<()> {
    thread::Builder::new().name("signer".into()).spawn(move || {
        let mut problems = [String::new(), String::new()];
        let mut report = |which: usize, what: &str, result: Result<()>| match result {
            Ok(()) => problems[which].clear(),
            Err(e) if e.to_string() != problems[which] => {
                problems[which] = e.to_string();
                log(&format!("{what}: {e}"));
            }
            Err(_) => {}
        };
        let mut round = 0u64;
        loop {
            report(0, "can't sign the agents' certificate requests", sign_pending(&node));
            round = round.wrapping_add(1);
            if round % 6 == 1 {
                let published = admin(&node).and_then(|found| match found {
                    Some((machine_ca, api)) => crate::revocation::publish(&api, &machine_ca),
                    None => Ok(()),
                });
                report(1, "can't hand on the machine CA's revocation list", published);
            }
            thread::sleep(Duration::from_secs(10));
        }
    })?;
    Ok(())
}

/// The machine CA, if this cluster has one, and a client of the API server as
/// an admin of the cluster, for an hour: approving and signing aren't what
/// kubelet's certificate may do. This node holds the CA's key anyway.
fn admin(own: &str) -> Result<Option<(Ca, ureq::Agent)>> {
    let Some(machine_ca) = ca::machine()? else { return Ok(None) };
    let pki = Path::new(PKI);
    let cluster = Ca {
        certificate: fs::read_to_string(pki.join("ca.crt"))?,
        key: Zeroizing::new(fs::read_to_string(pki.join("ca.key"))?),
    };
    let key = SigningKey::generate();
    let subject = format!("CN=crucible-agent-signer:{own},O=kubeadm:cluster-admins");
    let certificate = cluster.client(&(*key.verifying_key()).into(), &subject, SystemTime::now(), HOUR)?;
    let api = api_proxy::client_as(certificate.as_bytes(), key.to_pkcs8_pem(LineEnding::LF)?.as_bytes())?;
    Ok(Some((machine_ca, api)))
}

fn sign_pending(own: &str) -> Result<()> {
    let Some((machine_ca, api)) = admin(own)? else { return Ok(()) };

    let selector = format!("spec.signerName={SIGNER}").replace('=', "%3D").replace('/', "%2F");
    let mut answer = api.get(api_proxy::url(&format!("{CSRS}?fieldSelector={selector}"))).call()?;
    let list: Value = serde_json::from_slice(&answer.body_mut().with_config().limit(16 << 20).read_to_vec()?)?;
    for csr in list["items"].as_array().into_iter().flatten() {
        let name = csr["metadata"]["name"].as_str().unwrap_or_default();
        if refused(csr).is_some() || csr["status"]["certificate"].as_str().is_some_and(|c| !c.is_empty()) {
            continue;
        }
        let asked = match check(csr) {
            Ok(found) => found,
            Err(why) => {
                log(&format!("refusing certificate request {name}: {why}"));
                decide(&api, csr, "Denied", &why.to_string())?;
                continue;
            }
        };
        let (issued, why, done) = match asked {
            Asked::Agent { node, public } => {
                // Until kubelet has reported them.
                let addresses = addresses(&api, &node)?;
                if addresses.is_empty() {
                    continue;
                }
                let issued = machine_ca.server(&public, &node, &addresses, SystemTime::now(), LIFE)?;
                let done = format!("signed the agent's certificate for {node}, for {addresses:?}");
                (issued, "the node's kubelet asked for its agent", done)
            }
            Asked::Operator { public, life, by } => {
                let issued = machine_ca.client(&public, OPERATOR_NAME, SystemTime::now(), life)?;
                let done = format!("signed crucible-operator's certificate for {by}, for {}h", life.as_secs() / 3600);
                (issued, "crucible-operator asked for its orders to nodes", done)
            }
        };
        let mut approved = decide(&api, csr, "Approved", why)?;
        approved["status"]["certificate"] = json!(STANDARD.encode(format!("{issued}{}", machine_ca.certificate)));
        let url = api_proxy::url(&format!("{CSRS}/{name}/status"));
        match api.put(url).header("Content-Type", "application/json").send(serde_json::to_vec(&approved)?) {
            Ok(_) => log(&done),
            // Another control-plane node got to it first.
            Err(ureq::Error::StatusCode(409)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// What a request asks for.
#[derive(Debug, PartialEq)]
enum Asked {
    /// A node's agent's server certificate.
    Agent { node: String, public: p256::PublicKey },
    /// crucible-operator's client certificate, asked for by `by`.
    Operator { public: p256::PublicKey, life: Duration, by: String },
}

/// What a request is for, if it may have it: a node's kubelet asks for its
/// agent's, and crucible-operator for its own.
fn check(csr: &Value) -> Result<Asked> {
    let user = csr["spec"]["username"].as_str().unwrap_or_default();
    if user.starts_with("system:node:") {
        let (node, public) = check_agent(csr)?;
        return Ok(Asked::Agent { node, public });
    }
    check_operator(csr)
}

/// The operator's: from its service account or an admin of the cluster, for
/// a client certificate with OPERATOR_NAME and nothing else, signed by its
/// key. It lasts OPERATOR_LIFE, or less if it asks.
fn check_operator(csr: &Value) -> Result<Asked> {
    let spec = &csr["spec"];
    let user = spec["username"].as_str().unwrap_or_default();
    let admin = spec["groups"].as_array().is_some_and(|g| g.iter().any(|g| ADMIN_GROUPS.iter().any(|a| g == a)));
    if user != OPERATOR_ACCOUNT && !admin {
        return Err(format!("it isn't from a node's kubelet, nor from {OPERATOR_ACCOUNT}").into());
    }
    let mut usages: Vec<&str> = spec["usages"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    usages.sort_unstable();
    if usages != OPERATOR_USAGES {
        return Err(format!("it asks for {usages:?}, not {OPERATOR_USAGES:?}").into());
    }
    let public = signed_request(spec, OPERATOR_NAME)?;
    let life = match spec["expirationSeconds"].as_u64() {
        Some(asked) => Duration::from_secs(asked).clamp(LEAST_LIFE, OPERATOR_LIFE),
        None => OPERATOR_LIFE,
    };
    Ok(Asked::Operator { public, life, by: user.to_string() })
}

/// The key of a request in the spec of a CertificateSigningRequest, which has
/// to name `subject` and nothing else, and be signed by that key.
fn signed_request(spec: &Value, subject: &str) -> Result<p256::PublicKey> {
    let pem = STANDARD.decode(spec["request"].as_str().unwrap_or_default())?;
    let request = CertReq::from_pem(&pem).map_err(|_| "its request isn't a CSR in PEM")?;
    if request.info.subject.to_string() != subject {
        return Err(format!("it names {}, not {subject}", request.info.subject).into());
    }
    let public = p256::PublicKey::from_public_key_der(&request.info.public_key.to_der()?)
        .map_err(|_| "its key isn't a P-256 key")?;
    let signature = DerSignature::from_bytes(request.signature.raw_bytes())?;
    VerifyingKey::from(public)
        .verify(&request.info.to_der()?, &signature)
        .map_err(|_| "it isn't signed by the key it's for")?;
    Ok(public)
}

/// The node a request is for, and its key: it has to come from that node's
/// kubelet, name the node and nothing else, and be signed by its key.
fn check_agent(csr: &Value) -> Result<(String, p256::PublicKey)> {
    let spec = &csr["spec"];
    let user = spec["username"].as_str().unwrap_or_default();
    let node = user.strip_prefix("system:node:").filter(|n| !n.is_empty()).ok_or("it isn't from a node's kubelet")?;
    if !spec["groups"].as_array().is_some_and(|g| g.iter().any(|g| g == "system:nodes")) {
        return Err("it isn't from a node's kubelet".into());
    }
    let mut usages: Vec<&str> = spec["usages"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    usages.sort_unstable();
    if usages != USAGES {
        return Err(format!("it asks for {usages:?}, not {USAGES:?}").into());
    }
    let public = signed_request(spec, &format!("CN={node}"))?;
    Ok((node.to_string(), public))
}

/// Adds a condition to a request, and returns the request as it is then.
fn decide(api: &ureq::Agent, csr: &Value, kind: &str, message: &str) -> Result<Value> {
    let mut csr = csr.clone();
    let condition = json!({"type": kind, "status": "True", "reason": "CrucibleAgent", "message": message});
    match csr["status"]["conditions"].as_array_mut() {
        Some(conditions) => conditions.push(condition),
        None => csr["status"]["conditions"] = json!([condition]),
    }
    let name = csr["metadata"]["name"].as_str().unwrap_or_default();
    let url = api_proxy::url(&format!("{CSRS}/{name}/approval"));
    let mut answer = api.put(url).header("Content-Type", "application/json").send(serde_json::to_vec(&csr)?)?;
    Ok(serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?)
}

/// The node's addresses, as its kubelet reports them.
fn addresses(api: &ureq::Agent, node: &str) -> Result<Vec<IpAddr>> {
    let mut answer = match api.get(api_proxy::url(&format!("/api/v1/nodes/{node}"))).call() {
        Ok(answer) => answer,
        Err(ureq::Error::StatusCode(404)) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let node: Value = serde_json::from_slice(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)?;
    Ok(node_addresses(&node))
}

fn node_addresses(node: &Value) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = node["status"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| matches!(a["type"].as_str(), Some("InternalIP" | "ExternalIP")))
        .filter_map(|a| a["address"].as_str()?.parse().ok())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csr(node: &str, user: &str, key: &SigningKey) -> Value {
        let request =
            RequestBuilder::new(format!("CN={node}").parse().unwrap()).unwrap().build::<_, DerSignature>(key).unwrap();
        json!({"metadata": {"name": "a"}, "spec": {
            "username": user,
            "groups": ["system:nodes", "system:authenticated"],
            "usages": ["server auth", "digital signature"],
            "request": STANDARD.encode(request.to_pem(LineEnding::LF).unwrap()),
        }})
    }

    #[test]
    fn signs_only_what_a_nodes_kubelet_asks_for_itself() {
        let key = SigningKey::generate();
        let asked = check(&csr("w1", "system:node:w1", &key)).unwrap();
        assert_eq!(asked, Asked::Agent { node: "w1".into(), public: (*key.verifying_key()).into() });

        // Another node's, or not a node's at all.
        assert!(check(&csr("w2", "system:node:w1", &key)).is_err());
        assert!(check(&csr("w1", "admin", &key)).is_err());
        let mut not_a_node = csr("w1", "system:node:w1", &key);
        not_a_node["spec"]["groups"] = json!(["system:authenticated"]);
        assert!(check(&not_a_node).is_err());
        // More than serving.
        let mut more = csr("w1", "system:node:w1", &key);
        more["spec"]["usages"] = json!(["digital signature", "server auth", "client auth"]);
        assert!(check(&more).is_err());
        // Signed by another key than the one it's for.
        let mut swapped = csr("w1", "system:node:w1", &key);
        let other = csr("w1", "system:node:w1", &SigningKey::generate());
        let (a, b) = (STANDARD.decode(swapped["spec"]["request"].as_str().unwrap()).unwrap(), {
            STANDARD.decode(other["spec"]["request"].as_str().unwrap()).unwrap()
        });
        let (mut mine, theirs) = (CertReq::from_pem(&a).unwrap(), CertReq::from_pem(&b).unwrap());
        mine.signature = theirs.signature;
        swapped["spec"]["request"] = json!(STANDARD.encode(mine.to_pem(LineEnding::LF).unwrap()));
        assert!(check(&swapped).unwrap_err().to_string().contains("isn't signed"));
        // A kubelet's can't be the operator's.
        let mut posing = operator_csr(OPERATOR_NAME, "system:node:w1", &key);
        posing["spec"]["groups"] = json!(["system:nodes", "system:authenticated"]);
        assert!(check(&posing).unwrap_err().to_string().contains("asks for"));
        posing["spec"]["usages"] = json!(["digital signature", "server auth"]);
        assert!(check(&posing).unwrap_err().to_string().contains("names CN=crucible-operator"));
    }

    fn operator_csr(subject: &str, user: &str, key: &SigningKey) -> Value {
        let request = RequestBuilder::new(subject.parse().unwrap()).unwrap().build::<_, DerSignature>(key).unwrap();
        json!({"metadata": {"name": "o"}, "spec": {
            "username": user,
            "groups": ["system:serviceaccounts", "system:serviceaccounts:crucible-system", "system:authenticated"],
            "usages": ["client auth", "digital signature"],
            "expirationSeconds": 7 * 24 * 3600,
            "request": STANDARD.encode(request.to_pem(LineEnding::LF).unwrap()),
        }})
    }

    #[test]
    fn signs_the_operators_and_nobody_elses() {
        let key = SigningKey::generate();
        let public: p256::PublicKey = (*key.verifying_key()).into();
        let asked = check(&operator_csr(OPERATOR_NAME, OPERATOR_ACCOUNT, &key)).unwrap();
        assert_eq!(asked, Asked::Operator { public, life: OPERATOR_LIFE, by: OPERATOR_ACCOUNT.into() });

        // Another service account, even in the operator's namespace.
        let other = "system:serviceaccount:crucible-system:default";
        assert!(check(&operator_csr(OPERATOR_NAME, other, &key)).is_err());
        assert!(check(&operator_csr(OPERATOR_NAME, "alice", &key)).is_err());
        // An admin of the cluster, as an operator run from outside it is.
        let mut admin = operator_csr(OPERATOR_NAME, "crucible-admin", &key);
        admin["spec"]["groups"] = json!(["kubeadm:cluster-admins", "system:authenticated"]);
        assert!(matches!(check(&admin).unwrap(), Asked::Operator { .. }));
        // Another subject: an admin's role, or a group more.
        for subject in [
            "CN=crucible-node-admin,O=crucible:node-admins",
            "CN=crucible-operator,O=crucible:node-admins",
            "CN=crucible-operator,O=crucible:node-operators,O=crucible:node-admins",
            "CN=crucible-operator",
        ] {
            assert!(check(&operator_csr(subject, OPERATOR_ACCOUNT, &key)).is_err(), "{subject}");
        }
        // Serving, or more than a client's.
        for usages in [
            json!(["digital signature", "server auth"]),
            json!(["digital signature", "client auth", "server auth"]),
            json!(["client auth"]),
        ] {
            let mut more = operator_csr(OPERATOR_NAME, OPERATOR_ACCOUNT, &key);
            more["spec"]["usages"] = usages.clone();
            assert!(check(&more).is_err(), "{usages}");
        }
        // Longer than a week is a week; shorter is fine.
        let mut long = operator_csr(OPERATOR_NAME, OPERATOR_ACCOUNT, &key);
        long["spec"]["expirationSeconds"] = json!(365 * 24 * 3600);
        assert!(matches!(check(&long).unwrap(), Asked::Operator { life, .. } if life == OPERATOR_LIFE));
        long["spec"]["expirationSeconds"] = json!(3600);
        assert!(matches!(check(&long).unwrap(), Asked::Operator { life, .. } if life == HOUR));

        // What's signed is a client's certificate, in the operators' group.
        let ca = Ca::make_machine(SystemTime::now()).unwrap();
        let pem = ca.client(&public, OPERATOR_NAME, SystemTime::now(), OPERATOR_LIFE).unwrap();
        let issued = Certificate::from_pem(&pem).unwrap();
        assert_eq!(issued.tbs_certificate().subject().to_string(), OPERATOR_NAME);
        let usage: x509_cert::ext::pkix::ExtendedKeyUsage =
            issued.tbs_certificate().get_extension().unwrap().unwrap().1;
        assert_eq!(usage.0, [x509_cert::der::oid::db::rfc5280::ID_KP_CLIENT_AUTH]);
    }

    #[test]
    fn takes_only_a_certificate_for_its_own_key() {
        let ca = Ca::make_machine(SystemTime::now()).unwrap();
        let key = SigningKey::generate();
        let public: p256::PublicKey = (*key.verifying_key()).into();
        let addresses = ["10.10.0.21".parse().unwrap()];
        let issued = ca.server(&public, "w1", &addresses, SystemTime::now(), LIFE).unwrap();
        let pem = Zeroizing::new(String::new());
        let identity = take(&format!("{issued}{}", ca.certificate), key.verifying_key(), pem.clone()).unwrap();
        assert_eq!(identity.ca, ca.certificate);
        assert!(identity.renew_at().unwrap() > SystemTime::now() + LIFE - RENEW - HOUR);
        assert!(take(&issued, key.verifying_key(), pem.clone()).is_err(), "no CA");
        let other = SigningKey::generate();
        assert!(take(&format!("{issued}{}", ca.certificate), other.verifying_key(), pem.clone()).is_err());
        let another = Ca::make_machine(SystemTime::now()).unwrap();
        assert!(take(&format!("{issued}{}", another.certificate), key.verifying_key(), pem).is_err());
    }

    #[test]
    fn reads_refusals_and_addresses() {
        assert_eq!(refused(&json!({"status": {}})), None);
        let denied = json!({"status": {"conditions": [{"type": "Denied", "status": "True", "message": "no"}]}});
        assert_eq!(refused(&denied).as_deref(), Some("no"));
        let approved = json!({"status": {"conditions": [{"type": "Approved", "status": "True"}]}});
        assert_eq!(refused(&approved), None);
        let node = json!({"status": {"addresses": [
            {"type": "Hostname", "address": "w1"},
            {"type": "InternalIP", "address": "10.10.0.21"},
            {"type": "InternalIP", "address": "fd00::21"},
            {"type": "InternalIP", "address": "10.10.0.21"},
        ]}});
        let want: Vec<IpAddr> = vec!["10.10.0.21".parse().unwrap(), "fd00::21".parse().unwrap()];
        assert_eq!(node_addresses(&node), want);
    }
}
