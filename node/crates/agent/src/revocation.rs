//! Revoking certificates from the machine CA (docs/self-managed.md, "Who may
//! call it").
//!
//! The list of what's revoked is an X.509 CRL, signed by the machine CA, so a
//! node can take one from anyone and check it: from `crucible node`, from its
//! own Node's annotation, or with the cluster's keys. A node keeps the one with
//! the highest number. Only control-plane nodes, which hold the CA's key, make
//! lists, and they merge any two they see, so that revocations made on two of
//! them at once both stay.
//!
//! The list is read each time a call is authorized rather than kept in memory:
//! a new control-plane node or a restore writes it with the cluster's keys,
//! behind the agent's back, and it's small.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey, signature::Verifier};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, LineEnding};
use x509_cert::Certificate;
use x509_cert::builder::{Builder, CrlBuilder};
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::{CertificateList, RevokedCert};
use x509_cert::der::{Decode, DecodePem, Encode, EncodePem};
use x509_cert::ext::pkix::CrlNumber;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Time;

use crate::ca::Ca;
use crate::{Result, host, log};

/// On every Node, put there by the control-plane nodes, so that a node that
/// wasn't reached when something was revoked learns of it. internal/controller
/// leaves it alone.
pub const ANNOTATION: &str = "crucible.hyperspike.io/machine-crl";
/// Under handover::PKI on control-plane nodes, with the machine CA.
pub const PKI_FILE: &str = "crucible-machine-ca.crl";
/// On other nodes.
const NODE_FILE: &str = "/var/lib/crucible/machine-ca.crl";
/// How many serials one list may hold: it has to fit in an annotation.
pub const MOST: usize = 2000;

/// A revocation list that's been checked.
#[derive(Debug, Clone, PartialEq)]
pub struct List {
    pub pem: String,
    pub number: u64,
    /// Without leading zeroes, as Go's big.Int.Bytes has them.
    pub serials: BTreeSet<Vec<u8>>,
    issuer: Vec<u8>,
}

/// A serial number's bytes, without the leading zeroes DER may give it.
pub fn serial(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

impl List {
    /// A list in PEM, if `ca`, a certificate in PEM, signed it.
    pub fn parse(pem: &str, ca: &str) -> Result<Self> {
        let list =
            CertificateList::<Rfc5280>::from_pem(pem.as_bytes()).map_err(|_| "it isn't a revocation list in PEM")?;
        Self::check(list, ca)
    }

    /// The same, from DER.
    pub fn parse_der(der: &[u8], ca: &str) -> Result<Self> {
        let list = CertificateList::<Rfc5280>::from_der(der).map_err(|_| "it isn't a revocation list in DER")?;
        Self::check(list, ca)
    }

    fn check(list: CertificateList, ca: &str) -> Result<Self> {
        let ca = Certificate::from_pem(ca)?;
        let tbs = &list.tbs_cert_list;
        if tbs.issuer != *ca.tbs_certificate().subject() {
            return Err(format!("it's from {}, not the machine CA", tbs.issuer).into());
        }
        let public = ca.tbs_certificate().subject_public_key_info().to_der()?;
        let public = p256::PublicKey::from_public_key_der(&public).map_err(|_| "the machine CA's key isn't P-256")?;
        let signature = list.signature.as_bytes().ok_or("it has no signature")?;
        let signature = DerSignature::from_bytes(signature).map_err(|_| "its signature is malformed")?;
        VerifyingKey::from(public).verify(&tbs.to_der()?, &signature).map_err(|_| "the machine CA didn't sign it")?;
        let mut number = None;
        for extension in tbs.crl_extensions.iter().flatten() {
            if extension.extn_id == <CrlNumber as x509_cert::der::oid::AssociatedOid>::OID {
                let value = CrlNumber::from_der(extension.extn_value.as_bytes())?;
                let bytes = serial(value.0.as_bytes());
                if bytes.len() > 8 {
                    return Err("its number is too big".into());
                }
                number = Some(bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)));
            }
        }
        let serials = tbs.revoked_certificates.iter().flatten().map(|r| serial(r.serial_number.as_bytes())).collect();
        Ok(Self {
            pem: list.to_pem(LineEnding::LF)?,
            number: number.ok_or("it has no number")?,
            serials,
            issuer: tbs.issuer.to_der()?,
        })
    }

    /// A list of `serials`, numbered `number`, signed by the machine CA.
    pub fn sign(ca: &Ca, number: u64, serials: &BTreeSet<Vec<u8>>, now: SystemTime) -> Result<Self> {
        if serials.len() > MOST {
            return Err(format!("a list holds at most {MOST} certificates").into());
        }
        let certificate = Certificate::from_pem(&ca.certificate)?;
        let at = Time::try_from(now)?;
        let revoked = serials
            .iter()
            .map(|s| {
                // DER's integers are signed: a serial whose first bit is set
                // needs a zero in front.
                let mut bytes = s.clone();
                if bytes.first().is_none_or(|b| b & 0x80 != 0) {
                    bytes.insert(0, 0);
                }
                Ok(RevokedCert::<Rfc5280> {
                    serial_number: SerialNumber::new(&bytes)?,
                    revocation_date: at,
                    crl_entry_extensions: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let builder = CrlBuilder::<Rfc5280>::new_with_this_update(&certificate, CrlNumber::try_from(number)?, at)?
            .with_certificates(revoked.into_iter());
        let key = SigningKey::from_pkcs8_pem(&ca.key)?;
        let list = builder.build::<_, DerSignature>(&key)?;
        Self::parse(&list.to_pem(LineEnding::LF)?, &ca.certificate)
    }

    /// Whether this list should give way to `other`, which is good: it's
    /// newer, or from another CA than the one it came from.
    fn older_than(&self, other: &Self) -> bool {
        self.issuer != other.issuer || other.number > self.number
    }
}

/// Where a node keeps its list.
pub struct Store {
    path: PathBuf,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// This node's: with the cluster's keys on a control-plane node, which
/// hands it on with them.
pub fn store(control_plane: bool) -> &'static Store {
    STORE.get_or_init(|| {
        let path =
            if control_plane { Path::new(crate::handover::PKI).join(PKI_FILE) } else { PathBuf::from(NODE_FILE) };
        Store { path }
    })
}

impl Store {
    #[cfg(test)]
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The list, as it was written. Only this agent and the cluster's keys
    /// write it, and both checked it first.
    pub fn current(&self, ca: &str) -> Result<Option<List>> {
        match fs::read_to_string(&self.path) {
            Ok(pem) => Ok(Some(List::parse(&pem, ca)?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the certificate with this serial is revoked. A list that can't
    /// be read lets everyone in, and says so: shutting out everyone would shut
    /// out the admin who could fix it, when the API is the only way in.
    pub fn revoked(&self, ca: &str, serial_number: &[u8]) -> bool {
        match self.current(ca) {
            Ok(list) => list.is_some_and(|l| l.serials.contains(&serial(serial_number))),
            Err(e) => {
                log(&format!("can't read the machine CA's revocation list, {}: {e}", self.path.display()));
                false
            }
        }
    }

    /// Keeps `offered`, a list in PEM, if `ca` signed it and it's newer than
    /// this node's. Whether it was kept.
    pub fn offer(&self, ca: &str, offered: &str) -> Result<bool> {
        let offered = List::parse(offered, ca)?;
        let current = self.current(ca).ok().flatten();
        if current.as_ref().is_some_and(|c| !c.older_than(&offered)) {
            return Ok(false);
        }
        self.write(&offered)?;
        Ok(true)
    }

    /// On a control-plane node: revokes `serials`, with a list numbered after
    /// this node's.
    pub fn revoke(&self, ca: &Ca, serials: &[Vec<u8>], now: SystemTime) -> Result<List> {
        let current = self.current(&ca.certificate)?;
        let mut all = current.as_ref().map(|c| c.serials.clone()).unwrap_or_default();
        all.extend(serials.iter().map(|s| serial(s)));
        let list = List::sign(ca, current.map_or(1, |c| c.number + 1), &all, now)?;
        self.write(&list)?;
        Ok(list)
    }

    /// On a control-plane node: takes in another node's list. A newer one
    /// that has all of this one's serials is kept as it is; one that's missing
    /// some, though newer or as new, is merged into a list numbered after both.
    /// Whether this node's list changed.
    pub fn merge(&self, ca: &Ca, offered: &str, now: SystemTime) -> Result<bool> {
        let offered = List::parse(offered, &ca.certificate)?;
        let Some(current) = self.current(&ca.certificate)? else {
            self.write(&offered)?;
            return Ok(true);
        };
        if offered.serials.is_subset(&current.serials) && offered.number <= current.number {
            return Ok(false);
        }
        if current.serials.is_subset(&offered.serials) && offered.number > current.number {
            self.write(&offered)?;
            return Ok(true);
        }
        let all = current.serials.union(&offered.serials).cloned().collect();
        let list = List::sign(ca, current.number.max(offered.number) + 1, &all, now)?;
        self.write(&list)?;
        Ok(true)
    }

    fn write(&self, list: &List) -> Result<()> {
        host::write(&self.path, &list.pem, 0o644)?;
        log(&format!(
            "the machine CA's revocation list is number {}, of {} certificates",
            list.number,
            list.serials.len()
        ));
        Ok(())
    }
}

/// On a control-plane node, as an admin of the cluster: merges the lists on
/// every Node into this node's, then puts this node's on those that have an
/// older one, or none.
pub fn publish(api: &ureq::Agent, ca: &Ca) -> Result<()> {
    let store = store(true);
    let mut answer = api.get(crate::api_proxy::url("/api/v1/nodes")).call()?;
    let nodes: serde_json::Value =
        serde_json::from_slice(&answer.body_mut().with_config().limit(64 << 20).read_to_vec()?)?;
    let nodes = nodes["items"].as_array().cloned().unwrap_or_default();
    let annotation = |node: &serde_json::Value| node["metadata"]["annotations"][ANNOTATION].as_str().map(String::from);
    for (name, pem) in nodes.iter().filter_map(|n| Some((n["metadata"]["name"].as_str()?, annotation(n)?))) {
        if let Err(e) = store.merge(ca, &pem, SystemTime::now()) {
            log(&format!("ignoring the revocation list on {name}: {e}"));
        }
    }
    let Some(own) = store.current(&ca.certificate)? else { return Ok(()) };
    for node in &nodes {
        let name = node["metadata"]["name"].as_str().unwrap_or_default();
        let theirs = annotation(node).and_then(|pem| List::parse(&pem, &ca.certificate).ok());
        if theirs.as_ref().is_some_and(|t| !t.older_than(&own)) {
            continue;
        }
        let patch = serde_json::json!({"metadata": {"annotations": BTreeMap::from([(ANNOTATION, &own.pem)])}});
        api.patch(crate::api_proxy::url(&format!("/api/v1/nodes/{name}")))
            .header("Content-Type", "application/merge-patch+json")
            .send(serde_json::to_vec(&patch)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn temporary(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crucible-revocation-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("list.crl")
    }

    fn set(serials: &[&[u8]]) -> BTreeSet<Vec<u8>> {
        serials.iter().map(|s| s.to_vec()).collect()
    }

    #[test]
    fn signs_and_checks_lists() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ca = Ca::make_machine(now).unwrap();
        let serials = set(&[&[0x41, 1], &[0xc0, 2], &[7]]);
        let list = List::sign(&ca, 3, &serials, now).unwrap();
        assert_eq!(list.number, 3);
        assert_eq!(list.serials, serials, "a serial with its first bit set, as well");
        assert_eq!(List::parse(&list.pem, &ca.certificate).unwrap(), list);
        let der = CertificateList::<Rfc5280>::from_pem(list.pem.as_bytes()).unwrap().to_der().unwrap();
        assert_eq!(List::parse_der(&der, &ca.certificate).unwrap(), list);

        let other = Ca::make_machine(now).unwrap();
        assert!(List::parse(&list.pem, &other.certificate).is_err(), "another CA's");
        let forged = List::sign(&Ca { certificate: ca.certificate.clone(), key: other.key.clone() }, 4, &serials, now)
            .map(|l| l.pem);
        assert!(forged.is_err(), "signed by another key under the CA's name");
        assert!(List::parse("not a list", &ca.certificate).is_err());
        let many: BTreeSet<Vec<u8>> = (0..=MOST as u32).map(|n| n.to_be_bytes().to_vec()).collect();
        assert!(List::sign(&ca, 1, &many, now).is_err());
        assert_eq!(serial(&[0, 0, 5, 0]), [5, 0]);
    }

    #[test]
    fn keeps_the_newest_and_merges_on_control_plane_nodes() {
        let now = SystemTime::now();
        let ca = Ca::make_machine(now).unwrap();
        let store = Store::at(temporary("store"));
        assert!(!store.revoked(&ca.certificate, &[1]));
        let first = store.revoke(&ca, &[vec![0, 1]], now).unwrap();
        assert_eq!((first.number, first.serials.clone()), (1, set(&[&[1]])));
        assert!(store.revoked(&ca.certificate, &[1]) && store.revoked(&ca.certificate, &[0, 0, 1]));
        assert!(!store.revoked(&ca.certificate, &[2]));

        // A worker takes only newer lists.
        let worker = Store::at(temporary("worker"));
        assert!(worker.offer(&ca.certificate, &first.pem).unwrap());
        assert!(!worker.offer(&ca.certificate, &first.pem).unwrap());
        let second = store.revoke(&ca, &[vec![2]], now).unwrap();
        assert_eq!(second.number, 2);
        assert!(worker.offer(&ca.certificate, &second.pem).unwrap());
        assert!(!worker.offer(&ca.certificate, &first.pem).unwrap(), "an older one");
        assert!(worker.revoked(&ca.certificate, &[1]) && worker.revoked(&ca.certificate, &[2]));
        let stranger = Ca::make_machine(now).unwrap();
        let theirs = List::sign(&stranger, 9, &set(&[]), now).unwrap();
        assert!(worker.offer(&ca.certificate, &theirs.pem).is_err(), "another CA's");
        assert!(worker.revoked(&ca.certificate, &[2]));

        // Two control-plane nodes revoke at once: both stay.
        let other = Store::at(temporary("other"));
        other.merge(&ca, &first.pem, now).unwrap();
        let theirs = other.revoke(&ca, &[vec![3]], now).unwrap();
        assert_eq!(theirs.number, 2, "as new as this node's second");
        assert!(store.merge(&ca, &theirs.pem, now).unwrap());
        let merged = store.current(&ca.certificate).unwrap().unwrap();
        assert_eq!((merged.number, merged.serials.clone()), (3, set(&[&[1], &[2], &[3]])));
        assert!(!store.merge(&ca, &theirs.pem, now).unwrap(), "nothing new");
        assert!(other.merge(&ca, &merged.pem, now).unwrap());
        assert_eq!(other.current(&ca.certificate).unwrap().unwrap(), merged, "taken as it is");
    }
}
