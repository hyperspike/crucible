//! The key that opens a node's /var, kept by a server away from the node.

use super::*;

const SEAL: &[u8] = b"crucible attest v1 boot key";
const ID: &[u8] = b"crucible boot key id\n";
const SIZE: usize = 32;

/// Tells a machine's boot keys apart, and gives nothing of them away.
pub fn boot_key_id(key: &Secret) -> String {
    let sum = Sha256::new().chain_update(ID).chain_update(&key.0).finalize();
    sum[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Gives a server this machine's boot key. Once it returns, the server has it
/// on its disk. Giving it the same one again is fine.
pub fn give_boot_key(url: &str, server: &str, key: &Secret, timeout: Duration, log: impl Fn(&str)) -> Result<()> {
    if key.0.len() != SIZE {
        return Err("a boot key has 32 bytes".into());
    }
    exchange(url, server, &Ask { give_boot_key: Some(key), ..Ask::default() }, timeout, log)?;
    Ok(())
}

/// Gets back the boot key with this ID.
pub fn fetch_boot_key(url: &str, server: &str, id: &str, timeout: Duration, log: impl Fn(&str)) -> Result<Secret> {
    let ask = Ask { want: &[Want::BootKey], boot_key_id: Some(id), ..Ask::default() };
    let sealed = exchange(url, server, &ask, timeout, log)?;
    let key = Secret(STANDARD.decode(sealed.boot_key.ok_or("there's no boot key in the answer")?)?);
    if key.0.len() != SIZE || boot_key_id(&key) != id {
        return Err("the server gave another boot key".into());
    }
    Ok(key)
}

pub(crate) fn seal(key: &Secret, secret: &Secret, transcript: &[u8; 32]) -> Result<Vec<u8>> {
    Ok(cipher(secret, transcript, SEAL)?
        .encrypt(&Nonce::from([0; 12]), key.0.as_slice())
        .map_err(|_| "can't encrypt the boot key")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// internal/attest has the same numbers in its test.
    #[test]
    fn a_boot_key_is_sealed_as_the_server_expects() {
        let (key, secret) = (Secret(vec![1; 32]), Secret(vec![7; 32]));
        assert_eq!(boot_key_id(&key), "4f5bc876998438b1");
        assert_eq!(boot_key_id(&Secret(vec![7; 32])), "4bc4628c3e4bd2fa");
        let sealed = seal(&key, &secret, &transcript(&[b"begin", b"answer"])).unwrap();
        let hex: String = sealed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "100c0297a90a253e8707b457d1bad11d69487f9e2d004dd7e6bb077c2adb3b9440e363a86dd9488392d87f2a1dbf1941"
        );
    }
}
