//! The installer's whole life as PID 1: run crucible-installer from the
//! initramfs, then reboot. Here too, PID 1 never touches the network.

use std::convert::Infallible;
use std::process::Command;

use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot};
use nix::unistd::sync;

use crate::{Result, log, watchdog};

const INSTALLER: &str = "/usr/bin/crucible-installer";

/// An error reboots too, through a kernel panic, and so tries again.
pub fn run() -> Result<Infallible> {
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    for (kind, target) in [("tmpfs", "/run"), ("efivarfs", "/sys/firmware/efi/efivars")] {
        mount(Some(kind), target, Some(kind), flags, None::<&str>).map_err(|e| format!("mount {target}: {e}"))?;
    }
    // Only for a kernel that hangs. The installer has limits of its own.
    watchdog::start();
    log::info("installing");
    let status = Command::new(INSTALLER).status().map_err(|e| format!("{INSTALLER}: {e}"))?;
    if !status.success() {
        return Err(format!("{INSTALLER}: {status}").into());
    }
    log::info("rebooting into the node");
    sync();
    match reboot(RebootMode::RB_AUTOBOOT)? {}
}
