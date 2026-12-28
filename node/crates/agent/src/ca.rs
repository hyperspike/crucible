//! The CAs of a cluster that this node makes: Kubernetes's, and the machine
//! CA, which the agents' API trusts (docs/self-managed.md, "The node agent's
//! API").
//!
//! Their keys are made here and stay on the encrypted /var. The admin has a
//! key of their own, of which the machine config holds the public half. They
//! get a certificate for it from the cluster's CA that's good for a day, which
//! is long enough to set up another way in, and one from the machine CA for the
//! agents' API, kept offline for when the cluster is down.

use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::zeroize::Zeroizing;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
use x509_cert::der::{DecodePem, EncodePem};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

use crate::{Result, host};

const KEY: &str = "/var/lib/crucible/ca.key";
const CERTIFICATE: &str = "/var/lib/crucible/ca.crt";
const MACHINE_KEY: &str = "/var/lib/crucible/machine-ca.key";
const MACHINE_CERTIFICATE: &str = "/var/lib/crucible/machine-ca.crt";
/// Where the machine CA is kept on control-plane nodes, under
/// handover::PKI, so that it goes with the cluster's other keys to new
/// control-plane nodes and into snapshots.
pub const MACHINE_CA_CERTIFICATE: &str = "crucible-machine-ca.crt";
pub const MACHINE_CA_KEY: &str = "crucible-machine-ca.key";

const HOUR: Duration = Duration::from_secs(60 * 60);
/// The same as kubeadm's own.
const CA_LIFE: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);
/// For clocks that are behind this one.
const EARLY: Duration = Duration::from_secs(5 * 60);
const CA_NAME: &str = "CN=kubernetes";
/// kubeadm gives the group its rights with a ClusterRoleBinding, so they can be
/// taken away again. Those of system:masters can't.
const ADMIN_NAME: &str = "CN=crucible-admin,O=kubeadm:cluster-admins";
const MACHINE_CA_NAME: &str = "CN=crucible-machine-ca";
/// Who may call the agents' API. A node's own certificate is for serving it
/// only, so it can't call another node's.
pub const NODE_ADMINS: &str = "crucible:node-admins";
/// Who may call only what reads, and holds no secret: a node's status, its
/// logs, and etcd's members.
pub const NODE_VIEWERS: &str = "crucible:node-viewers";
/// crucible-operator, which may only hand nodes the orders it also writes on
/// their Nodes. It gets its certificate through a CertificateSigningRequest
/// (identity, `check`), not IssueCertificate.
pub const NODE_OPERATORS: &str = "crucible:node-operators";
/// The longest a certificate `crucible node certificate` asks for may last.
/// Only the first admin's lasts as long as the CA.
pub const MOST_LIFE: Duration = Duration::from_secs(366 * 24 * 60 * 60);
const NODE_ADMIN_NAME: &str = "CN=crucible-node-admin,O=crucible:node-admins";

/// Both in PEM.
pub struct Ca {
    pub certificate: String,
    pub key: Zeroizing<String>,
}

/// This node's CA, which is made the first time. An attempt that was cut short
/// goes on with the one the site may already know.
pub fn load_or_make() -> Result<Ca> {
    load_or_make_at(CERTIFICATE, KEY, Ca::make)
}

/// The same for the machine CA.
pub fn load_or_make_machine() -> Result<Ca> {
    load_or_make_at(MACHINE_CERTIFICATE, MACHINE_KEY, Ca::make_machine)
}

fn load_or_make_at(certificate: &str, key: &str, make: fn(SystemTime) -> Result<Ca>) -> Result<Ca> {
    match fs::read_to_string(certificate) {
        Ok(certificate) => return Ok(Ca { certificate, key: Zeroizing::new(fs::read_to_string(key)?) }),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    let ca = make(SystemTime::now())?;
    // The certificate goes last, so it's never there without its key.
    host::write(Path::new(key), ca.key.as_bytes(), 0o600)?;
    host::write(Path::new(certificate), &ca.certificate, 0o644)?;
    Ok(ca)
}

/// The machine CA that a control-plane node keeps with the cluster's keys, if
/// it has one. A cluster made before there was one has none.
pub fn machine() -> Result<Option<Ca>> {
    let pki = Path::new(crate::handover::PKI);
    match fs::read_to_string(pki.join(MACHINE_CA_CERTIFICATE)) {
        Ok(certificate) => {
            Ok(Some(Ca { certificate, key: Zeroizing::new(fs::read_to_string(pki.join(MACHINE_CA_KEY))?) }))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Removes this copy of the CAs. kubeadm has its own by now, and the machine
/// CA is next to it.
pub fn forget() -> Result<()> {
    for path in [CERTIFICATE, KEY, MACHINE_CERTIFICATE, MACHINE_KEY] {
        match fs::remove_file(path) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

impl Ca {
    /// The cluster's CA from its keys, such as those of a snapshot.
    pub fn from_keys(keys: &crate::handover::Keys) -> Result<Self> {
        let get = |name: &str| keys.get(name).cloned().ok_or_else(|| format!("there's no {name}"));
        Ok(Self { certificate: get("ca.crt")?, key: Zeroizing::new(get("ca.key")?) })
    }

    /// The machine CA from the cluster's keys, if they have one: a snapshot of
    /// a cluster made before there was one has none.
    pub fn machine_from_keys(keys: &crate::handover::Keys) -> Option<Self> {
        Some(Self {
            certificate: keys.get(MACHINE_CA_CERTIFICATE)?.clone(),
            key: Zeroizing::new(keys.get(MACHINE_CA_KEY)?.clone()),
        })
    }

    pub fn make(now: SystemTime) -> Result<Self> {
        Self::make_named(CA_NAME, now)
    }

    pub fn make_machine(now: SystemTime) -> Result<Self> {
        Self::make_named(MACHINE_CA_NAME, now)
    }

    fn make_named(name: &str, now: SystemTime) -> Result<Self> {
        let key = SigningKey::generate();
        let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key())?;
        let name: Name = name.parse()?;
        let profile = Profile { issuer: name.clone(), subject: name, usage: Usage::Ca };
        let certificate = issue(&key, profile, spki, now, CA_LIFE)?;
        Ok(Self { certificate, key: key.to_pkcs8_pem(LineEnding::LF)? })
    }

    /// A certificate for the admin's public key, in DER, that's good for a day.
    pub fn admin(&self, public: &[u8], now: SystemTime) -> Result<String> {
        self.client(&p256_der(public)?, ADMIN_NAME, now, 24 * HOUR)
    }

    /// From the machine CA: a certificate for the admin's public key, in DER,
    /// for the agents' API. It's good for as long as the CA, because it's for
    /// when nothing else works, and nothing renews it.
    pub fn node_admin(&self, public: &[u8], now: SystemTime) -> Result<String> {
        let ca = Certificate::from_pem(&self.certificate)?;
        let end = ca.tbs_certificate().validity().not_after.to_system_time();
        let life = end.duration_since(now).map_err(|_| "the machine CA has run out")?;
        self.client(&p256_der(public)?, NODE_ADMIN_NAME, now, life)
    }

    /// From the machine CA: a certificate for someone, by name, in one of the
    /// API's groups, for a key in DER, no longer than the CA lasts.
    pub fn member(&self, public: &[u8], name: &str, group: &str, now: SystemTime, life: Duration) -> Result<String> {
        if name.is_empty()
            || name.len() > 64
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        {
            return Err(format!("{name:?} isn't a name: letters, digits and -_.@ only, at most 64").into());
        }
        if ![NODE_ADMINS, NODE_VIEWERS].contains(&group) {
            return Err(format!("{group} isn't one of the API's groups").into());
        }
        let ca = Certificate::from_pem(&self.certificate)?;
        let end = ca.tbs_certificate().validity().not_after.to_system_time();
        let left = end.duration_since(now).map_err(|_| "the machine CA has run out")?;
        self.client(&p256_der(public)?, &format!("CN={name},O={group}"), now, life.min(left))
    }

    /// A client certificate, for a name such as "CN=me,O=group".
    pub fn client(&self, public: &p256::PublicKey, subject: &str, now: SystemTime, life: Duration) -> Result<String> {
        let profile = Profile { issuer: self.name()?, subject: subject.parse()?, usage: Usage::Client };
        issue(&SigningKey::from_pkcs8_pem(&self.key)?, profile, SubjectPublicKeyInfoOwned::from_key(public)?, now, life)
    }

    /// A server certificate for an agent, for its node's name and addresses.
    pub fn server(
        &self,
        public: &p256::PublicKey,
        node: &str,
        addresses: &[IpAddr],
        now: SystemTime,
        life: Duration,
    ) -> Result<String> {
        let usage = Usage::Server { names: vec![node.to_string()], addresses: addresses.to_vec() };
        let profile = Profile { issuer: self.name()?, subject: format!("CN={node}").parse()?, usage };
        issue(&SigningKey::from_pkcs8_pem(&self.key)?, profile, SubjectPublicKeyInfoOwned::from_key(public)?, now, life)
    }

    fn name(&self) -> Result<Name> {
        Ok(Certificate::from_pem(&self.certificate)?.tbs_certificate().subject().clone())
    }
}

/// A P-256 public key from DER, which checks that it's a point on the curve as
/// well.
fn p256_der(public: &[u8]) -> Result<p256::PublicKey> {
    Ok(<p256::PublicKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(public)
        .map_err(|_| "that isn't a P-256 public key")?)
}

fn issue(
    key: &SigningKey,
    profile: Profile,
    public: SubjectPublicKeyInfoOwned,
    now: SystemTime,
    life: Duration,
) -> Result<String> {
    let validity = Validity::new(Time::try_from(now - EARLY)?, Time::try_from(now + life)?);
    // Random, and positive as it has to be.
    let mut serial = [0; 16];
    serial.copy_from_slice(&SigningKey::generate().to_bytes()[..16]);
    serial[0] = serial[0] & 0x7f | 0x40;
    let builder = CertificateBuilder::new(profile, SerialNumber::new(&serial)?, validity, public)?;
    Ok(builder.build::<_, DerSignature>(key)?.to_pem(LineEnding::LF)?)
}

struct Profile {
    issuer: Name,
    subject: Name,
    usage: Usage,
}

enum Usage {
    Ca,
    Client,
    Server { names: Vec<String>, addresses: Vec<IpAddr> },
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        public: SubjectPublicKeyInfoRef<'_>,
        issuer: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let mut out = Vec::new();
        let name = tbs.subject();
        let purpose = match &self.usage {
            Usage::Ca => {
                let usage = KeyUsages::DigitalSignature | KeyUsages::KeyCertSign | KeyUsages::CRLSign;
                out.push(KeyUsage(usage).to_extension(name, &out)?);
                out.push(BasicConstraints { ca: true, path_len_constraint: None }.to_extension(name, &out)?);
                // What the cluster's certificates name their issuer by.
                out.push(SubjectKeyIdentifier::try_from(public)?.to_extension(name, &out)?);
                return Ok(out);
            }
            Usage::Client => ID_KP_CLIENT_AUTH,
            Usage::Server { names, addresses } => {
                let mut alt = Vec::new();
                for n in names {
                    alt.push(GeneralName::DnsName(Ia5String::new(n)?));
                }
                for a in addresses {
                    let bytes = match a {
                        IpAddr::V4(a) => a.octets().to_vec(),
                        IpAddr::V6(a) => a.octets().to_vec(),
                    };
                    alt.push(GeneralName::IpAddress(OctetString::new(bytes)?));
                }
                out.push(SubjectAltName(alt).to_extension(name, &out)?);
                ID_KP_SERVER_AUTH
            }
        };
        out.push(KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(name, &out)?);
        out.push(BasicConstraints { ca: false, path_len_constraint: None }.to_extension(name, &out)?);
        out.push(ExtendedKeyUsage(vec![purpose]).to_extension(name, &out)?);
        let id: OctetString = SubjectKeyIdentifier::try_from(issuer)?.0;
        let by = AuthorityKeyIdentifier { key_identifier: Some(id), ..Default::default() };
        out.push(by.to_extension(name, &out)?);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use p256::pkcs8::EncodePublicKey;
    use x509_cert::der::Decode;

    use super::*;

    #[test]
    fn certifies_the_admins_key_and_nothing_else() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ca = Ca::make(now).unwrap();
        let admin = SigningKey::generate();
        let public = admin.verifying_key().to_public_key_der().unwrap();
        let pem = ca.admin(public.as_bytes(), now).unwrap();
        let (issuer, client) = (Certificate::from_pem(&ca.certificate).unwrap(), Certificate::from_pem(&pem).unwrap());
        let tbs = client.tbs_certificate();
        assert_eq!(tbs.issuer(), issuer.tbs_certificate().subject());
        assert_eq!(tbs.subject().to_string(), "CN=crucible-admin,O=kubeadm:cluster-admins");
        assert_eq!(tbs.subject_public_key_info(), &SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap());
        assert_eq!(tbs.validity().not_after.to_unix_duration().as_secs(), 1_800_000_000 + 24 * 60 * 60);
        assert_ne!(tbs.serial_number(), issuer.tbs_certificate().serial_number());
        assert!(ca.admin(b"not a key", now).is_err());
        // Go checks these: internal/attest/testdata.
        if let Ok(dir) = std::env::var("CRUCIBLE_WRITE_TESTDATA") {
            fs::write(format!("{dir}/ca.crt"), &ca.certificate).unwrap();
            fs::write(format!("{dir}/ca.key"), ca.key.as_bytes()).unwrap(); // not one to keep
            fs::write(format!("{dir}/admin.crt"), &pem).unwrap();
            let machine = Ca::make_machine(now).unwrap();
            fs::write(format!("{dir}/machine-ca.crt"), &machine.certificate).unwrap();
            fs::write(format!("{dir}/node-admin.crt"), machine.node_admin(public.as_bytes(), now).unwrap()).unwrap();
        }
    }

    #[test]
    fn the_machine_ca_certifies_admins_for_its_life_and_agents_for_serving() {
        use x509_cert::der::oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
        use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ca = Ca::make_machine(now).unwrap();
        let issuer = Certificate::from_pem(&ca.certificate).unwrap();
        assert_eq!(issuer.tbs_certificate().subject().to_string(), "CN=crucible-machine-ca");
        let admin = SigningKey::generate();
        let public = admin.verifying_key().to_public_key_der().unwrap();
        let pem = ca.node_admin(public.as_bytes(), now).unwrap();
        let client = Certificate::from_pem(&pem).unwrap();
        let tbs = client.tbs_certificate();
        assert_eq!(tbs.subject().to_string(), "CN=crucible-node-admin,O=crucible:node-admins");
        assert_eq!(tbs.validity().not_after, issuer.tbs_certificate().validity().not_after);
        let usage: ExtendedKeyUsage = tbs.get_extension().unwrap().unwrap().1;
        assert_eq!(usage.0, [ID_KP_CLIENT_AUTH]);

        let agent = SigningKey::generate();
        let addresses: [IpAddr; 2] = ["10.10.0.11".parse().unwrap(), "fd00::11".parse().unwrap()];
        let pem = ca.server(&(*agent.verifying_key()).into(), "cp1", &addresses, now, HOUR).unwrap();
        let server = Certificate::from_pem(&pem).unwrap();
        let tbs = server.tbs_certificate();
        assert_eq!(tbs.subject().to_string(), "CN=cp1");
        let usage: ExtendedKeyUsage = tbs.get_extension().unwrap().unwrap().1;
        assert_eq!(usage.0, [ID_KP_SERVER_AUTH], "a node's certificate can't call another node");
        let names: SubjectAltName = tbs.get_extension().unwrap().unwrap().1;
        assert_eq!(names.0.len(), 3);
        assert!(ca.node_admin(b"not a key", now).is_err());
        assert!(ca.node_admin(public.as_bytes(), now + CA_LIFE + HOUR).is_err(), "the CA has run out");

        let pem = ca.member(public.as_bytes(), "alice@site", NODE_VIEWERS, now, 30 * 24 * HOUR).unwrap();
        let viewer = Certificate::from_pem(&pem).unwrap();
        assert_eq!(viewer.tbs_certificate().subject().to_string(), "CN=alice@site,O=crucible:node-viewers");
        let near_the_end = now + CA_LIFE - HOUR;
        let pem = ca.member(public.as_bytes(), "bob", NODE_ADMINS, near_the_end, 30 * 24 * HOUR).unwrap();
        let late = Certificate::from_pem(&pem).unwrap();
        assert_eq!(late.tbs_certificate().validity().not_after, issuer.tbs_certificate().validity().not_after);
        for name in ["", "a,O=crucible:node-admins", "a b", &"x".repeat(65)] {
            assert!(ca.member(public.as_bytes(), name, NODE_VIEWERS, now, HOUR).is_err(), "{name:?}");
        }
        assert!(ca.member(public.as_bytes(), "a", "system:masters", now, HOUR).is_err());
    }
}
