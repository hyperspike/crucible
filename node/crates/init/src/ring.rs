//! A service's recent output.

use std::collections::VecDeque;

/// How much of each service's output is kept.
const SIZE: usize = 256 * 1024;

#[derive(Default)]
pub struct Ring(VecDeque<u8>);

impl Ring {
    pub fn push(&mut self, bytes: &[u8]) {
        let bytes = &bytes[bytes.len().saturating_sub(SIZE)..];
        let over = (self.0.len() + bytes.len()).saturating_sub(SIZE);
        self.0.drain(..over);
        self.0.extend(bytes);
    }

    pub fn contents(&self) -> Vec<u8> {
        self.0.iter().copied().collect()
    }

    /// The last n lines, for the kernel log when a service fails.
    pub fn tail(&self, n: usize) -> Vec<String> {
        let all = self.contents();
        let text = String::from_utf8_lossy(&all);
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(n)..].iter().map(|l| l.to_string()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_newest_bytes() {
        let mut r = Ring::default();
        r.push(&vec![b'a'; SIZE]);
        r.push(b"bcd");
        assert_eq!(r.contents().len(), SIZE);
        assert!(r.contents().ends_with(b"abcd"));
        r.push(&vec![b'z'; SIZE * 2]);
        assert_eq!(r.contents(), vec![b'z'; SIZE]);
    }

    #[test]
    fn tail_is_the_last_lines() {
        let mut r = Ring::default();
        r.push(b"one\ntwo\nthree\n");
        assert_eq!(r.tail(2), ["two", "three"]);
        assert_eq!(r.tail(9).len(), 3);
    }
}
