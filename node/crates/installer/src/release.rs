//! The one release this installer may install. It's on the installer's own
//! command line, which is part of what Secure Boot checked, so it can be
//! trusted when nothing that comes over the network can.

use crate::Result;

#[derive(Debug, PartialEq, Eq)]
pub struct Release {
    /// How many 4 KiB blocks the root has.
    pub blocks: u64,
    /// The root's dm-verity hash.
    pub root: [u8; 32],
    /// What a signature of the node's kernel covers (see kernel.rs).
    pub kernel: [u8; 32],
}

impl Release {
    /// Reads crucible.install=<blocks>:<root hash>:<kernel hash>.
    pub fn from_cmdline(cmdline: &str) -> Result<Self> {
        let mut values = cmdline.split_ascii_whitespace().filter_map(|w| w.strip_prefix("crucible.install="));
        let (Some(value), None) = (values.next(), values.next()) else {
            return Err("the command line must have one crucible.install=".into());
        };
        let parse = || {
            let mut fields = value.split(':');
            let blocks = fields.next()?.parse().ok().filter(|b| *b > 0)?;
            let release = Self { blocks, root: hash(fields.next()?)?, kernel: hash(fields.next()?)? };
            fields.next().is_none().then_some(release)
        };
        parse().ok_or_else(|| format!("crucible.install={value} isn't <blocks>:<root hash>:<kernel hash>").into())
    }
}

fn hash(hex: &str) -> Option<[u8; 32]> {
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
pub mod tests {
    use super::*;

    pub fn release(blocks: u64, root: &str, kernel: &str) -> Release {
        Release::from_cmdline(&format!("console=tty0 crucible.install={blocks}:{root}:{kernel} panic=10\n")).unwrap()
    }

    #[test]
    fn reads_the_command_line() {
        let r = release(7, &"0a".repeat(32), &"ff".repeat(32));
        assert_eq!(r, Release { blocks: 7, root: [10; 32], kernel: [255; 32] });
    }

    #[test]
    fn refuses_a_missing_repeated_or_malformed_release() {
        let h = "0".repeat(64);
        let good = format!("crucible.install=1:{h}:{h}");
        for bad in [
            "console=ttyS0".into(),
            format!("{good} {good}"),
            format!("{good}:{h}"),
            format!("crucible.install=1:{h}"),
            format!("crucible.install=0:{h}:{h}"),
            format!("crucible.install=x:{h}:{h}"),
            format!("crucible.install=1:{}:{h}", "+0".repeat(32)),
            format!("crucible.install=1:{}:{h}", "é".repeat(32)),
        ] {
            assert!(Release::from_cmdline(&bad).is_err(), "{bad}");
        }
    }
}
