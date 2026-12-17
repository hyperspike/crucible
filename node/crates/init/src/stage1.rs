//! Stage 1, in the initramfs: set up the verity root and switch into it.

use std::convert::Infallible;
use std::ffi::CString;
use std::fs;

use nix::mount::{MsFlags, mount};
use nix::unistd::{chdir, chroot, execv};

use crate::{Result, STAGE2, block, cmdline, failed_boots, install, log, watchdog};

const ROOT: &str = "/sysroot";

pub fn run() -> Result<Infallible> {
    let quiet = MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC;
    for (kind, target, flags) in [
        ("devtmpfs", "/dev", MsFlags::MS_NOSUID),
        ("proc", "/proc", quiet | MsFlags::MS_NODEV),
        ("sysfs", "/sys", quiet | MsFlags::MS_NODEV),
    ] {
        mount(Some(kind), target, Some(kind), flags, None::<&str>).map_err(|e| format!("mount {target}: {e}"))?;
    }

    let cmdline = fs::read_to_string("/proc/cmdline")?;
    if cmdline::is_installer(&cmdline) {
        return install::run();
    }
    watchdog::arm();
    failed_boots::count();
    let root = cmdline::root(&cmdline)?;
    let data = block::wait("PARTUUID", &root.data_uuid(), None)?;
    let hash = block::wait("PARTUUID", &root.hash_uuid(), None)?;
    let dev = root.open(&block::node(&data), &block::node(&hash))?;
    mount(Some(&dev), ROOT, Some("erofs"), MsFlags::MS_RDONLY | MsFlags::MS_NODEV, None::<&str>)
        .map_err(|e| format!("mount the root: {e}"))?;
    log::info(&format!("verity root on {data}, hash tree on {hash}"));

    for dir in ["/dev", "/proc", "/sys"] {
        mount(Some(dir), &*format!("{ROOT}{dir}"), None::<&str>, MsFlags::MS_MOVE, None::<&str>)
            .map_err(|e| format!("move {dir}: {e}"))?;
    }
    // The initramfs can't be unmounted, so free what it holds.
    fs::remove_file("/init")?;
    chdir(ROOT)?;
    mount(Some("."), "/", None::<&str>, MsFlags::MS_MOVE, None::<&str>).map_err(|e| format!("move the root: {e}"))?;
    chroot(".")?;
    chdir("/")?;
    let init = CString::new(STAGE2)?;
    execv(&init, &[&init]).map_err(|e| format!("run {STAGE2}: {e}").into())
}
