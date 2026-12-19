//! The CA of a cluster that this node makes.
//!
//! Its key is made here and stays on the encrypted /var. The admin has a key of
//! their own, of which the machine config holds the public half. They get a
//! certificate for it that's good for a day, which is long enough to set up
//! another way in.

use std::fs;
use std::io::ErrorKind;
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
use x509_cert::der::asn1::OctetString;
use x509_cert::der::oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use x509_cert::der::{DecodePem, EncodePem};
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

use crate::{Result, host};

const KEY: &str = "/var/lib/crucible/ca.key";
const CERTIFICATE: &str = "/var/lib/crucible/ca.crt";

const HOUR: Duration = Duration::from_secs(60 * 60);
/// The same as kubeadm's own.
const CA_LIFE: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);
/// For clocks that are behind this one.
const EARLY: Duration = Duration::from_secs(5 * 60);
const CA_NAME: &str = "CN=kubernetes";
/// kubeadm gives the group its rights with a ClusterRoleBinding, so they can be
/// taken away again. Those of system:masters can't.
const ADMIN_NAME: &str = "CN=crucible-admin,O=kubeadm:cluster-admins";

/// Both in PEM.
pub struct Ca {
    pub certificate: String,
    pub key: Zeroizing<String>,
}

/// This node's CA, which is made the first time. An attempt that was cut short
/// goes on with the one the site may already know.
pub fn load_or_make() -> Result<Ca> {
    match fs::read_to_string(CERTIFICATE) {
        Ok(certificate) => return Ok(Ca { certificate, key: Zeroizing::new(fs::read_to_string(KEY)?) }),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    let ca = Ca::make(SystemTime::now())?;
    // The certificate goes last, so it's never there without its key.
    host::write(Path::new(KEY), ca.key.as_bytes(), 0o600)?;
    host::write(Path::new(CERTIFICATE), &ca.certificate, 0o644)?;
    Ok(ca)
}

/// Removes this copy of the CA. kubeadm has its own by now.
pub fn forget() -> Result<()> {
    for path in [CERTIFICATE, KEY] {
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

    pub fn make(now: SystemTime) -> Result<Self> {
        let key = SigningKey::generate();
        let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key())?;
        let name: Name = CA_NAME.parse()?;
        let certificate = issue(&key, Profile { issuer: name.clone(), subject: name, ca: true }, spki, now, CA_LIFE)?;
        Ok(Self { certificate, key: key.to_pkcs8_pem(LineEnding::LF)? })
    }

    /// A certificate for the admin's public key, in DER, that's good for a day.
    pub fn admin(&self, public: &[u8], now: SystemTime) -> Result<String> {
        // Checks that it's a point on the curve as well.
        let public = <p256::PublicKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(public)
            .map_err(|_| "kubeadm.admin isn't a P-256 public key")?;
        let key = SigningKey::from_pkcs8_pem(&self.key)?;
        let issuer = Certificate::from_pem(&self.certificate)?.tbs_certificate().subject().clone();
        let profile = Profile { issuer, subject: ADMIN_NAME.parse()?, ca: false };
        issue(&key, profile, SubjectPublicKeyInfoOwned::from_key(&public)?, now, 24 * HOUR)
    }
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
    ca: bool,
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
        if self.ca {
            let usage = KeyUsages::DigitalSignature | KeyUsages::KeyCertSign | KeyUsages::CRLSign;
            out.push(KeyUsage(usage).to_extension(name, &out)?);
            out.push(BasicConstraints { ca: true, path_len_constraint: None }.to_extension(name, &out)?);
            // What the cluster's certificates name their issuer by.
            out.push(SubjectKeyIdentifier::try_from(public)?.to_extension(name, &out)?);
        } else {
            out.push(KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(name, &out)?);
            out.push(BasicConstraints { ca: false, path_len_constraint: None }.to_extension(name, &out)?);
            out.push(ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]).to_extension(name, &out)?);
            let id: OctetString = SubjectKeyIdentifier::try_from(issuer)?.0;
            let by = AuthorityKeyIdentifier { key_identifier: Some(id), ..Default::default() };
            out.push(by.to_extension(name, &out)?);
        }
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
        }
    }
}
