//! Downloads the snapshot of etcd that the seed restores the cluster from
//! (internal/attest's Restore). The node attests for a token and a key, both
//! sealed to its TPM, and the seed sends the snapshot in chunks of
//! AES-256-GCM under that key, so only this machine can read it.

use std::io::{BufRead, BufReader, Write};

use aes_gcm::aead::Payload;

use super::*;

/// The most a chunk holds before it's encrypted.
const CHUNK: usize = 1 << 20;
const TAG: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Grant {
    token: String,
    key: String,
}

/// Attests to the seed, and writes the snapshot, opened, to `out`: the
/// cluster's keys, with their length in front, and then etcd's data. It's
/// whole once this returns.
pub fn fetch_restore(
    url: &str,
    server: &str,
    timeout: Duration,
    out: &mut impl Write,
    log: impl Fn(&str),
) -> Result<()> {
    let ask = Ask { want: &[Want::Restore], ..Ask::default() };
    let grant = exchange(url, server, &ask, TIMEOUT, log)?.restore.ok_or("there's no snapshot in the answer")?;
    if grant.token.is_empty() || !grant.token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("the seed's token isn't one".into());
    }
    let key = Secret(STANDARD.decode(&grant.key)?);
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(timeout)).max_redirects(0).proxy(None).build().into();
    let answer = agent
        .get(format!("{}/v1/restore/{}", url.trim_end_matches('/'), grant.token))
        .call()
        .map_err(|e| format!("restore: {e}"))?;
    decrypt(BufReader::new(answer.into_body().into_reader()), &key, out)
}

fn decrypt(mut stream: impl BufRead, key: &Secret, out: &mut impl Write) -> Result<()> {
    let gcm = Aes256Gcm::new_from_slice(&key.0).map_err(|_| "the seed's key isn't 32 bytes")?;
    for n in 0u64.. {
        let mut size = [0; 4];
        stream.read_exact(&mut size).map_err(|_| "the snapshot is cut short")?;
        let size = u32::from_be_bytes(size) as usize;
        if size > CHUNK + TAG {
            return Err("a chunk of the snapshot is too large".into());
        }
        let mut sealed = vec![0; size];
        stream.read_exact(&mut sealed).map_err(|_| "the snapshot is cut short")?;
        let last = stream.fill_buf()?.is_empty();
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&n.to_be_bytes());
        let plain = gcm
            .decrypt(&Nonce::from(nonce), Payload { msg: &sealed, aad: &[u8::from(last)] })
            .map_err(|_| "the snapshot is damaged, or cut short")?;
        out.write_all(&plain)?;
        if last {
            return Ok(());
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// internal/attest's TestARestoreStreamIsAsTheNodeReadsIt makes this.
    #[test]
    fn reads_what_the_seed_sends() {
        let sealed: Vec<u8> = (0..20)
            .map(|i| u8::from_str_radix(&"04acc7d69fe30c81ee9a9c25bf185002cb48c9d2"[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let stream = [&20u32.to_be_bytes()[..], &sealed].concat();
        let key = Secret(vec![7; 32]);
        let mut out = Vec::new();
        decrypt(stream.as_slice(), &key, &mut out).unwrap();
        assert_eq!(out, b"etcd");
        assert!(decrypt(&stream[..stream.len() - 1], &key, &mut Vec::new()).is_err(), "cut short");
        assert!(decrypt(stream.as_slice(), &Secret(vec![8; 32]), &mut Vec::new()).is_err(), "another key");
        // As a chunk that isn't the last, it doesn't open.
        let more = [&stream[..], &stream[..]].concat();
        assert!(decrypt(more.as_slice(), &key, &mut Vec::new()).is_err());
    }
}
