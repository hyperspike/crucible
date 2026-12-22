//! crucible-init: PID 1 of a crucible node.
//!
//! One binary, two stages. Stage 1 runs from the initramfs, sets up the
//! dm-verity root and switches into it. Stage 2 runs from that root, mounts
//! what a node needs and supervises a fixed list of services.
//!
//! In the installer's initramfs stage 1 runs crucible-installer instead.
//!
//! Returning an error ends the process, so the kernel panics and, with
//! `panic=` on the command line, reboots. That is deliberate: a node that
//! can't boot should fall back to its other slot, not wait for a person.

mod block;
mod cmdline;
mod control;
mod failed_boots;
mod install;
mod kexec;
mod log;
mod ring;
mod service;
mod stage1;
mod stage2;
mod supervisor;
mod verity;
mod watchdog;

use std::path::Path;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Where the binary is in the root, and so what stage 1 executes.
const STAGE2: &str = "/usr/bin/crucible-init";

fn main() -> ExitCode {
    if std::process::id() != 1 {
        eprintln!("crucible-init only runs as PID 1");
        return ExitCode::FAILURE;
    }
    // Only the initramfs has /init.
    let (stage, result) =
        if Path::new("/init").exists() { ("stage 1", stage1::run()) } else { ("stage 2", stage2::run()) };
    let Err(err) = result;
    log::error(&format!("{stage}: {err}"));
    ExitCode::FAILURE
}
