//! Counts the boots that fail, and after three in a row starts the installer
//! once, so that the site's server can say what to do (docs/node-trust.md,
//! "Repair"). A damaged root panics the kernel wherever it's read, so nothing
//! on the node can tell what's wrong: it can only count.
//!
//! The count is in the firmware's variables. It's the one place that stage 1
//! can write to without trusting what's on the disk.

use std::thread;
use std::time::Duration;

use crucible_efi::{CRUCIBLE, INSTALLER, VARIABLES, boot_next, entries, read, write};
use nix::mount::{MsFlags, mount, umount};
use nix::sys::reboot::{RebootMode, reboot};

use crate::{Result, log};

const COUNT: &str = "FailedBoots";
const LIMIT: u8 = 3;
/// A node that runs this long has started, even if it still waits for a key
/// server to open /var.
const STARTED: Duration = Duration::from_secs(5 * 60);

/// Counts this boot as failed until it proves otherwise. It doesn't return if
/// the installer is to run instead. Trouble with the count is no reason not to
/// boot.
pub fn count() {
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    if let Err(e) = mount(Some("efivarfs"), VARIABLES, Some("efivarfs"), flags, None::<&str>) {
        return log::error(&format!("not counting failed boots: {e}"));
    }
    if let Err(e) = add() {
        log::error(&format!("counting failed boots: {e}"));
    }
    // Stage 2 mounts it for itself.
    if let Err(e) = umount(VARIABLES) {
        log::error(&format!("unmount {VARIABLES}: {e}"));
    }
}

fn add() -> Result<()> {
    let failed = failed()?;
    if failed < LIMIT {
        if failed > 0 {
            log::info(&format!("the last {failed} boots failed"));
        }
        return set(failed + 1);
    }
    let Some(installer) = entries()?.into_iter().find(|e| e.is_named(INSTALLER)) else {
        // Counting on would only wear out the firmware's flash.
        log::info(&format!("the last {LIMIT} boots failed, and the firmware has no entry for the installer"));
        return Ok(());
    };
    // First, so it's the installer once and then the disk again.
    set(0)?;
    boot_next(installer.number)?;
    log::info(&format!("the last {LIMIT} boots failed, starting the installer"));
    match reboot(RebootMode::RB_AUTOBOOT)? {}
}

fn failed() -> Result<u8> {
    Ok(read(COUNT, CRUCIBLE)?.and_then(|v| v.first().copied()).unwrap_or(0))
}

fn set(failed: u8) -> Result<()> {
    write(COUNT, CRUCIBLE, &[failed])
}

/// Clears the count once the node has run for a while.
pub fn watch() {
    let wait = || {
        thread::sleep(STARTED);
        started();
    };
    if let Err(e) = thread::Builder::new().name("failed-boots".into()).spawn(wait) {
        log::error(&format!("this boot will count as failed: {e}"));
    }
}

/// This boot didn't fail.
pub fn started() {
    let clear = || if failed()? == 0 { Ok(()) } else { set(0) };
    if let Err(e) = clear() {
        log::error(&format!("clear the failed boots: {e}"));
    }
}
