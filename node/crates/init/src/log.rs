//! crucible-init's own messages go to the kernel log, the one log that
//! exists before anything else does.

use std::fs::OpenOptions;
use std::io::Write;

pub fn info(msg: &str) {
    write(6, msg);
}

pub fn error(msg: &str) {
    write(3, msg);
}

fn write(level: u8, msg: &str) {
    let line = format!("<{level}>crucible-init: {msg}\n");
    let sent = OpenOptions::new().write(true).open("/dev/kmsg").and_then(|mut f| f.write_all(line.as_bytes()));
    if sent.is_err() {
        // Before /dev is mounted. eprintln! would panic if this failed too.
        let _ = writeln!(std::io::stderr(), "crucible-init: {msg}");
    }
}
