//! Tries, as root, to start kernels that a node must refuse. It's PID 1 of a
//! kernel built and signed like a node's, and is never in a node's image.
//! node/test/kexec.py boots it, and reads the console.
//!
//! What it loads comes from a disk kexec.py makes: a table, then each file.

use std::ffi::c_int;
use std::fs::{self, File};
use std::io::{Error, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The serial number of the disk with the files.
const SERIAL: &str = "kexec-test";
/// Where each file starts, in order; the first slot is the table's.
const SLOT: u64 = 64 << 20;
const FILES: [&str; 5] = ["signed", "unsigned", "altered", "stranger", "initramfs"];
/// What the initramfs on the disk would add, if the kernel unpacked it.
const INJECTED: &str = "/injected";
/// libc doesn't have it for every machine the linter runs on.
const KEXEC_FILE_LOAD: libc::c_long = if cfg!(target_arch = "x86_64") { 320 } else { 294 };
const KEXEC_FILE_NO_INITRAMFS: libc::c_ulong = 4;

fn main() -> ExitCode {
    let Err(e) = run();
    println!("kexec-test: FAILED: {e}");
    ExitCode::FAILURE
}

fn run() -> Result<std::convert::Infallible> {
    for (kind, target) in [("devtmpfs", "/dev"), ("sysfs", "/sys"), ("securityfs", "/sys/kernel/security")] {
        mount(Some(kind), target, Some(kind), MsFlags::empty(), None::<&str>)
            .map_err(|e| format!("mount {target}: {e}"))?;
    }
    let mut disk = File::options().read(true).write(true).open(find_disk()?)?;
    let mut table = [0; 512];
    disk.read_exact(&mut table)?;

    // The second time round, the first one's kexec worked.
    if table[0] != 0 {
        if Path::new(INJECTED).exists() {
            return Err("the kernel unpacked an unsigned initramfs".into());
        }
        println!("kexec-test: PASSED");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    let lockdown = fs::read_to_string("/sys/kernel/security/lockdown")?;
    if !lockdown.contains("[integrity]") {
        return Err(format!("lockdown is {lockdown}").into());
    }
    // SAFETY: no segments are passed, so the kernel follows no pointer.
    let old = unsafe { libc::syscall(libc::SYS_kexec_load, 0, 0, std::ptr::null::<u8>(), 0) };
    let error = Error::last_os_error();
    if old == 0 || error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(format!("the kexec_load system call is there: {old}, {error}").into());
    }

    for (i, name) in FILES.iter().enumerate() {
        let at = 8 * (i + 1);
        let size = u64::from_le_bytes(table[at..at + 8].try_into()?);
        disk.seek(SeekFrom::Start(SLOT * (i as u64 + 1)))?;
        let copied = std::io::copy(&mut (&mut disk).take(size), &mut File::create(format!("/{name}"))?)?;
        if size == 0 || copied != size {
            return Err(format!("{name}: read {copied} bytes of {size}").into());
        }
    }
    for name in ["unsigned", "altered", "stranger"] {
        match load(name, None) {
            Ok(()) => return Err(format!("the kernel took the {name} kernel").into()),
            // These mean it was never asked to check a signature.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::ENOEXEC | libc::EPERM | libc::ENOMEM)) => {
                return Err(format!("the {name} kernel was refused for another reason: {e}").into());
            }
            Err(e) => println!("kexec-test: refused the {name} kernel: {e}"),
        }
    }

    load("signed", Some("initramfs")).map_err(|e| format!("the signed kernel was refused: {e}"))?;
    disk.seek(SeekFrom::Start(0))?;
    disk.write_all(&[1])?;
    disk.sync_all()?;
    println!("kexec-test: starting the signed kernel with an unsigned initramfs");
    let Err(e) = reboot(RebootMode::RB_KEXEC);
    Err(format!("kexec: {e}").into())
}

fn load(kernel: &str, initramfs: Option<&str>) -> std::io::Result<()> {
    let kernel = File::open(format!("/{kernel}"))?;
    let initramfs = initramfs.map(|f| File::open(format!("/{f}"))).transpose()?;
    let fd: c_int = initramfs.as_ref().map_or(-1, |f| f.as_raw_fd());
    let flags = if initramfs.is_some() { 0 } else { KEXEC_FILE_NO_INITRAMFS };
    let cmdline = c"crucible.ignored";
    // SAFETY: both descriptors are open for the call, and the command line is
    // valid for the length given, which counts its NUL.
    let done = unsafe {
        libc::syscall(
            KEXEC_FILE_LOAD,
            kernel.as_raw_fd(),
            fd,
            cmdline.count_bytes() + 1,
            cmdline.as_ptr(),
            flags,
        )
    };
    if done == 0 { Ok(()) } else { Err(Error::last_os_error()) }
}

/// Disks may still be appearing when PID 1 starts.
fn find_disk() -> Result<String> {
    for _ in 0..300 {
        for entry in fs::read_dir("/sys/block")? {
            let entry = entry?;
            if fs::read_to_string(entry.path().join("serial")).is_ok_and(|s| s.trim() == SERIAL) {
                return Ok(format!("/dev/{}", entry.file_name().to_string_lossy()));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("no disk to load kernels from".into())
}
