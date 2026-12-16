//! The kernel command line. It is built into the signed kernel, so what it
//! says is as trusted as the kernel.

use crate::{Result, verity};

const VERITY: &str = "crucible.verity=";

/// The root to boot, from `crucible.verity=<data blocks>:<root hash>`.
pub fn root(cmdline: &str) -> Result<verity::Root> {
    let mut found = cmdline.split_ascii_whitespace().filter_map(|w| w.strip_prefix(VERITY));
    let value = found.next().ok_or("no crucible.verity= on the kernel command line")?;
    if found.next().is_some() {
        return Err("more than one crucible.verity= on the kernel command line".into());
    }
    let (blocks, hash) = value.split_once(':').ok_or("crucible.verity= isn't <blocks>:<hash>")?;
    verity::Root::new(blocks.parse()?, hash)
}

/// Whether this kernel is a release's installer, not a node's.
pub fn is_installer(cmdline: &str) -> bool {
    cmdline.split_ascii_whitespace().any(|w| w.starts_with("crucible.install="))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef";

    #[test]
    fn finds_the_root() {
        let r = root(&format!("console=ttyS0 crucible.verity=100:{HASH} panic=10\n")).unwrap();
        assert_eq!(r, verity::Root::new(100, HASH).unwrap());
    }

    #[test]
    fn refuses_a_missing_repeated_or_malformed_root() {
        for c in [
            "console=ttyS0".into(),
            format!("crucible.verity=1:{HASH} crucible.verity=2:{HASH}"),
            format!("crucible.verity={HASH}"),
            format!("crucible.verity=0:{HASH}"),
            format!("crucible.verity=x:{HASH}"),
            "crucible.verity=1:abcd".into(),
        ] {
            assert!(root(&c).is_err(), "{c}");
        }
    }
}
