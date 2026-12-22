//! Loads the kernel to kexec into at shutdown (docs/self-managed.md,
//! "Upgrades"). It's loaded when asked, not at shutdown, so a kernel that the
//! running one refuses (CONFIG_KEXEC_SIG_FORCE checks its signature against the
//! keys the firmware trusts) is an error for whoever asked, while every
//! service still runs.

use std::fs::File;
use std::io::Error;
use std::os::fd::AsRawFd;
use std::path::Path;

const KEXEC_FILE_LOAD: libc::c_long = 320;
const KEXEC_FILE_NO_INITRAMFS: libc::c_ulong = 4;

/// The kernel's initramfs and command line are built into it, and it ignores
/// the one given here (CONFIG_CMDLINE_OVERRIDE).
pub fn load(kernel: &Path) -> std::result::Result<(), String> {
    let file = File::open(kernel).map_err(|e| format!("open {}: {e}", kernel.display()))?;
    let cmdline = c"crucible.ignored";
    // SAFETY: the descriptor is open for the call, and the command line is
    // valid for the length given, which counts its NUL.
    let done = unsafe {
        libc::syscall(
            KEXEC_FILE_LOAD,
            file.as_raw_fd(),
            -1,
            cmdline.count_bytes() + 1,
            cmdline.as_ptr(),
            KEXEC_FILE_NO_INITRAMFS,
        )
    };
    if done == 0 { Ok(()) } else { Err(format!("load {}: {}", kernel.display(), Error::last_os_error())) }
}
