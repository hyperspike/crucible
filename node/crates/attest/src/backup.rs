//! Sends a snapshot of etcd to a site's backup server (internal/attest's
//! BackupStore). The node attests for a token that uploads only a snapshot
//! of the SHA-256 and size it names, and the server signs a receipt once
//! it has it on its disk. The snapshot is sealed to the site's recovery key
//! already, so none of this needs TLS.

use std::fs::File;
use std::path::Path;

use super::*;

const KEPT: &[u8] = b"crucible backup v1 kept\n";

#[derive(Deserialize)]
struct Receipt {
    location: String,
    signature: String,
}

/// Uploads the file, whose SHA-256 is `digest`, and returns where the server
/// keeps it, once it's on the server's disk.
pub fn send_backup(
    url: &str,
    server: &str,
    file: &Path,
    digest: &[u8; 32],
    timeout: Duration,
    log: impl Fn(&str),
) -> Result<String> {
    let size = fs::metadata(file)?.len();
    let ask = Ask { want: &[Want::Backup], backup: Some((digest, size)), ..Ask::default() };
    let token = exchange(url, server, &ask, TIMEOUT, log)?.backup.ok_or("there's no token in the answer")?;
    // The token is base32, so it can be in a path as it is.
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("the server's token isn't one".into());
    }
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(timeout)).max_redirects(0).proxy(None).build().into();
    let mut answer = agent
        .put(format!("{}/v1/backups/{token}", url.trim_end_matches('/')))
        .header("Content-Type", "application/octet-stream")
        .header("Content-Length", size.to_string())
        .send(File::open(file)?)
        .map_err(|e| format!("backups: {e}"))?;
    let receipt = answer.body_mut().with_config().limit(1 << 16).read_to_vec()?;
    check(&receipt, &server_key(server)?, digest)
}

/// The receipt's location, if the server signed it for this snapshot.
fn check(receipt: &[u8], server: &VerifyingKey, digest: &[u8; 32]) -> Result<String> {
    let receipt: Receipt = serde_json::from_slice(receipt)?;
    verify(server, &[KEPT, digest, receipt.location.as_bytes()].concat(), &receipt.signature)
        .map_err(|_| "the receipt isn't signed with the backup server's key")?;
    Ok(receipt.location)
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};

    use super::*;

    /// internal/attest's test checks the same message.
    #[test]
    fn a_receipt_is_for_one_snapshot_from_one_server() {
        let (server, stranger) = (SigningKey::from_slice(&[1; 32]).unwrap(), SigningKey::from_slice(&[2; 32]).unwrap());
        let receipt = |key: &SigningKey, digest: &[u8; 32], location: &str| {
            let signature: Signature = key.sign(&[KEPT, digest, location.as_bytes()].concat());
            serde_json::json!({"location": location, "signature": STANDARD.encode(signature.to_der())})
                .to_string()
                .into_bytes()
        };
        let good = receipt(&server, &[7; 32], "hub/20270101T000000Z.backup");
        assert_eq!(check(&good, server.verifying_key(), &[7; 32]).unwrap(), "hub/20270101T000000Z.backup");
        assert!(check(&good, server.verifying_key(), &[8; 32]).is_err(), "another snapshot");
        assert!(check(&receipt(&stranger, &[7; 32], "hub/a"), server.verifying_key(), &[7; 32]).is_err());
        let moved = String::from_utf8(good).unwrap().replace("hub/", "other/");
        assert!(check(moved.as_bytes(), server.verifying_key(), &[7; 32]).is_err(), "another location");
    }
}
