//! What the installer and the agent both check of a release before they write
//! it: the root's dm-verity hash, which they compute themselves, and the
//! signed kernel's Authenticode digest. And the partitions of a slot, which
//! the agent writes another release to.

pub mod kernel;
pub mod slots;
pub mod verity;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The partitions' UUIDs of a root, as the Discoverable Partitions
/// Specification has them: the root's is the first 128 bits of its hash, the
/// hash tree's the last 128.
pub fn partition_ids(root: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    let mut data = [0; 16];
    let mut tree = [0; 16];
    data.copy_from_slice(&root[..16]);
    tree.copy_from_slice(&root[16..]);
    (data, tree)
}

/// A hash as lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 hex digits as 32 bytes.
pub fn parse_hash(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_go_both_ways() {
        let hash = parse_hash(&"0a".repeat(32)).unwrap();
        assert_eq!(hash, [10; 32]);
        assert_eq!(hex(&hash), "0a".repeat(32));
        assert!(parse_hash("0a").is_none() && parse_hash(&"zz".repeat(32)).is_none());
        let mut root = [0; 32];
        root[0] = 1;
        root[16] = 2;
        let (data, tree) = partition_ids(&root);
        assert_eq!((data[0], tree[0]), (1, 2));
    }
}
