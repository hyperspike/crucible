//! The hardware watchdog: a timer that resets the machine unless it's fed.
//!
//! A thread feeds it for as long as the node can still help itself. Not being
//! Ready, or reaching no one, is no reason to stop: the whole site would reboot
//! with its network. What's left is a node that only a reset gets going again:
//! a frozen kernel, a disk that doesn't answer, or a process that can't be
//! killed.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Result, log};

const DEVICE: &str = "/dev/watchdog";
/// Until stage 2 feeds it: finding the disks takes a while on some servers.
const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
const TIMEOUT: Duration = Duration::from_secs(60);
const FEED_EVERY: Duration = Duration::from_secs(10);
const READ_EVERY: Duration = Duration::from_secs(30);

/// PID 1's event loop calls `alive` at least this often.
pub const ALIVE_EVERY: Duration = Duration::from_secs(10);
/// How long it may go without.
const LOOP_LIMIT: Duration = Duration::from_secs(60);
/// How long the disk may take for one small read. A read doesn't wait for what
/// others have yet to write, as a write would on a slow disk.
const DISK_LIMIT: Duration = Duration::from_secs(120);
/// How long a process may take to end once it's killed.
const KILL_LIMIT: Duration = Duration::from_secs(120);
/// How long stopping everything may take.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(300);

nix::ioctl_readwrite!(set_timeout, b'W', 6, libc::c_int);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Opening /var can take for ever, if it needs a key server that's down.
    Booting,
    Running {
        alive: Instant,
        read: Instant,
        killing: Option<Instant>,
    },
    Stopping {
        since: Instant,
    },
}

static STATE: Mutex<State> = Mutex::new(State::Booting);

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    /// Why to let the watchdog reset the machine.
    fn trouble(&self, now: Instant) -> Option<&'static str> {
        let over = |since: Instant, limit| now.saturating_duration_since(since) > limit;
        match *self {
            Self::Booting => None,
            Self::Running { alive, .. } if over(alive, LOOP_LIMIT) => Some("crucible-init is stuck"),
            Self::Running { read, .. } if over(read, DISK_LIMIT) => Some("the disk doesn't answer"),
            Self::Running { killing: Some(since), .. } if over(since, KILL_LIMIT) => Some("a service can't be killed"),
            Self::Running { .. } => None,
            Self::Stopping { since } => over(since, SHUTDOWN_LIMIT).then_some("shutting down takes too long"),
        }
    }
}

/// Starts the timer for stage 1, which is too short to feed it. The kernel
/// keeps it running when the device is closed (WATCHDOG_NOWAYOUT).
pub fn arm() {
    if let Err(e) = open(BOOT_TIMEOUT) {
        log::info(&format!("no watchdog: {e}"));
    }
}

/// Feeds the watchdog from here on, if there is one.
pub fn start() {
    let Ok(device) = open(TIMEOUT) else { return };
    match thread::Builder::new().name("watchdog".into()).spawn(move || feed(device)) {
        Ok(_) => log::info(&format!("the watchdog resets a hang after {}s", TIMEOUT.as_secs())),
        // It's running, so the machine resets. That beats never noticing.
        Err(e) => log::error(&format!("can't feed the watchdog: {e}")),
    }
}

fn open(timeout: Duration) -> Result<File> {
    let device = OpenOptions::new().write(true).open(DEVICE).map_err(|e| format!("{DEVICE}: {e}"))?;
    let mut seconds = timeout.as_secs() as libc::c_int;
    // SAFETY: the kernel reads and writes the one int.
    unsafe { set_timeout(device.as_raw_fd(), &mut seconds) }.map_err(|e| format!("{DEVICE}: {e}"))?;
    Ok(device)
}

fn feed(mut device: File) {
    let mut last = None;
    loop {
        let trouble = state().trouble(Instant::now());
        if trouble != last {
            match trouble {
                Some(why) => log::error(&format!("letting the watchdog reset the node: {why}")),
                None => log::info("feeding the watchdog again"),
            }
            last = trouble;
        }
        if trouble.is_none()
            && let Err(e) = device.write_all(b"1")
        {
            log::error(&format!("feed the watchdog: {e}"));
        }
        thread::sleep(FEED_EVERY);
    }
}

/// Holds the node to more than its kernel running, once its services start.
/// The disk is the one with /var and the root.
pub fn running(disk: PathBuf) -> Result<()> {
    let now = Instant::now();
    *state() = State::Running { alive: now, read: now, killing: None };
    thread::Builder::new().name("disk".into()).spawn(move || watch_disk(&disk))?;
    Ok(())
}

/// Says that the event loop runs, and since when it has waited for a process
/// that it killed.
pub fn alive(now: Instant, waiting: Option<Instant>) {
    if let State::Running { alive, killing, .. } = &mut *state() {
        (*alive, *killing) = (now, waiting);
    }
}

pub fn stopping() {
    *state() = State::Stopping { since: Instant::now() };
}

#[repr(align(4096))]
struct Block([u8; 4096]);

fn watch_disk(disk: &Path) {
    let mut last = None;
    loop {
        // An error is an answer. It's for the cluster to see, as a reset
        // rarely mends a disk and would only start over.
        let error = read(disk).err().map(|e| e.to_string());
        if let State::Running { read, .. } = &mut *state() {
            *read = Instant::now();
        }
        if error != last {
            if let Some(e) = &error {
                log::error(&format!("read {}: {e}", disk.display()));
            }
            last = error;
        }
        thread::sleep(READ_EVERY);
    }
}

/// Reads from the disk itself, not from memory.
fn read(disk: &Path) -> std::io::Result<()> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(disk)?;
    let mut block = Block([0; 4096]);
    file.read_exact_at(&mut block.0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_a_reset_mends_is_trouble() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(State::Booting.trouble(at(1_000_000)), None, "waiting for a key server");

        let running = |alive, read, killing: Option<u64>| State::Running {
            alive: at(alive),
            read: at(read),
            killing: killing.map(at),
        };
        assert_eq!(running(1000, 1000, None).trouble(at(1010)), None);
        assert_eq!(running(1000, 930, Some(930)).trouble(at(1010)), None, "a slow disk, and a slow end");
        assert!(running(900, 1000, None).trouble(at(1010)).unwrap().contains("crucible-init"));
        assert!(running(1000, 880, None).trouble(at(1010)).unwrap().contains("disk"));
        assert!(running(1000, 1000, Some(880)).trouble(at(1010)).unwrap().contains("killed"));
        assert_eq!(running(1010, 1010, None).trouble(at(1000)), None, "noted since the time was taken");

        let stopping = State::Stopping { since: at(1000) };
        assert_eq!(stopping.trouble(at(1200)), None);
        assert!(stopping.trouble(at(1400)).is_some());
    }
}
