//! Stage 2, PID 1 in the real root: mount what a node needs, then supervise
//! its services until it's told to shut down.

use std::convert::Infallible;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crucible_init_api::{Request, SOCKET};
use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::reboot::{RebootMode, reboot, set_cad_enabled};
use nix::sys::signal::{SigSet, Signal, kill};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, sync};

use crate::control::{self, Client, Progress};
use crate::service::SERVICES;
use crate::supervisor::Supervisor;
use crate::{Result, block, cmdline, failed_boots, kexec, log, watchdog};

/// The GPT name of the persistent partition.
const VAR: &str = "crucible-var";
/// The GPT name of the EFI system partition, where an installer leaves the
/// machine config.
const ESP: &str = "crucible-esp";
/// Opens /var with a key from the TPM.
const VAR_OPENER: &str = "/usr/bin/crucible-var";

pub fn run() -> Result<Infallible> {
    // Ctrl-Alt-Del becomes a SIGINT to PID 1, and so a clean reboot, instead
    // of the kernel resetting the machine under its services.
    set_cad_enabled(false)?;
    let mut mask = SigSet::empty();
    for signal in [Signal::SIGCHLD, Signal::SIGINT, Signal::SIGTERM] {
        mask.add(signal);
    }
    mask.thread_block()?;
    let signals = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)?;

    // Mounts made in a pod have to reach the host and the other way round,
    // which is how CSI drivers hand volumes to kubelet.
    mount(None::<&str>, "/", None::<&str>, MsFlags::MS_SHARED | MsFlags::MS_REC, None::<&str>)?;
    mount_all()?;
    watchdog::start();
    failed_boots::watch();
    watchdog::running(mount_var()?)?;
    let how = supervise(&signals)?;
    shut_down(how)
}

fn mount_all() -> Result<()> {
    let safe = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    let sealed = safe | MsFlags::MS_NOEXEC;
    let tty = MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC;
    for (kind, target, flags, data) in [
        ("tmpfs", "/run", safe, "mode=0755"),
        ("tmpfs", "/tmp", sealed, "mode=1777"),
        ("devpts", "/dev/pts", tty, "mode=0620,gid=5,ptmxmode=0666"),
        ("tmpfs", "/dev/shm", sealed, "mode=1777"),
        ("cgroup2", "/sys/fs/cgroup", sealed, "nsdelegate"),
        ("bpf", "/sys/fs/bpf", sealed, "mode=0700"),
        // Where the kernel shows the firmware's log of what it measured.
        ("securityfs", "/sys/kernel/security", sealed, ""),
        ("efivarfs", "/sys/firmware/efi/efivars", sealed, ""),
    ] {
        // /dev is a devtmpfs, so directories in it have to be made.
        if target.starts_with("/dev/") {
            fs::create_dir_all(target)?;
        }
        mount(Some(kind), target, Some(kind), flags, Some(data)).map_err(|e| format!("mount {target}: {e}"))?;
    }
    Ok(())
}

/// Mounts /var, encrypted, from the disk the root is on. Static pods run as
/// root from /var, so one that this node didn't make must never be mounted.
/// Returns the partition.
fn mount_var() -> Result<PathBuf> {
    let root = cmdline::root(&fs::read_to_string("/proc/cmdline")?)?;
    let disk = block::root_disk(&root.data_uuid())?;
    let part = block::wait("PARTNAME", VAR, Some(&disk))?;
    let esp = block::wait("PARTNAME", ESP, Some(&disk))?;
    // It says in the kernel log why it fails.
    let opened = Command::new(VAR_OPENER).arg(block::node(&part)).arg(block::node(&esp)).output()?;
    if !opened.status.success() {
        return Err(format!("{VAR_OPENER} didn't open {part}: {}", opened.status).into());
    }
    let device = String::from_utf8(opened.stdout)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(device.trim_end()), "/var", Some("ext4"), flags, None::<&str>)
        .map_err(|e| format!("mount /var from {part}: {e}"))?;
    // Two places have to allow programs to run. Pods run what they put in
    // an emptyDir, and the CNI plugins are copied onto the node.
    for dir in ["/var/lib/kubelet", "/var/lib/cni/bin"] {
        fs::create_dir_all(dir)?;
        let exec = flags.difference(MsFlags::MS_NOEXEC);
        mount(Some(dir), dir, None::<&str>, MsFlags::MS_BIND, None::<&str>)
            .and_then(|()| {
                mount(None::<&str>, dir, None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REMOUNT | exec, None::<&str>)
            })
            .map_err(|e| format!("mount {dir}: {e}"))?;
    }
    // Programs still use the old name, some from a chroot of the host.
    if fs::symlink_metadata("/var/run").is_err() {
        std::os::unix::fs::symlink("/run", "/var/run")?;
    }
    fs::create_dir_all("/var/tmp")?;
    // Set afterwards, because creating it applies the umask.
    fs::set_permissions("/var/tmp", fs::Permissions::from_mode(0o1777))?;
    log::info(&format!("/var on {part}, encrypted"));
    Ok(block::node(&part))
}

/// The event loop. Returns once every service has stopped.
fn supervise(signals: &SignalFd) -> Result<RebootMode> {
    let listener = control::listen(Path::new(SOCKET))?;
    let mut clients: Vec<Client> = Vec::new();
    let mut supervisor = Supervisor::new(SERVICES);
    let mut shutdown = None;
    log::info("starting services");

    loop {
        let now = Instant::now();
        let mut wait = supervisor.tick(now);
        watchdog::alive(now, supervisor.killing_since());
        wait = Some(wait.map_or(watchdog::ALIVE_EVERY, |w| w.min(watchdog::ALIVE_EVERY)));
        if let Some(how) = shutdown
            && supervisor.is_down()
        {
            return Ok(how);
        }
        clients.retain(|c| !c.remaining(now).is_zero());
        for c in &clients {
            wait = Some(wait.map_or(c.remaining(now), |w| w.min(c.remaining(now))));
        }

        let (outputs, ready) = {
            let mut fds =
                vec![PollFd::new(signals.as_fd(), PollFlags::POLLIN), PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
            for c in &clients {
                let events = if c.is_replying() { PollFlags::POLLOUT } else { PollFlags::POLLIN };
                fds.push(PollFd::new(c.conn.as_fd(), events));
            }
            let outputs: Vec<(usize, &File)> = supervisor.outputs().collect();
            fds.extend(outputs.iter().map(|(_, f)| PollFd::new(f.as_fd(), PollFlags::POLLIN)));
            match poll(&mut fds, timeout(wait)) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => return Err(format!("poll: {e}").into()),
            }
            let ready: Vec<bool> = fds.iter().map(|f| f.any().unwrap_or(true)).collect();
            (outputs.iter().map(|(i, _)| *i).collect::<Vec<_>>(), ready)
        };
        let now = Instant::now();

        // Output first: an exit closes the pipe, and its last lines say why.
        for (unit, _) in outputs.iter().zip(&ready[2 + clients.len()..]).filter(|(_, r)| **r) {
            supervisor.read_output(*unit);
        }
        if ready[0] {
            while let Ok(Some(info)) = signals.read_signal() {
                if info.ssi_signo == Signal::SIGINT as u32 {
                    log::info("Ctrl-Alt-Del, rebooting");
                    shutdown.get_or_insert(RebootMode::RB_AUTOBOOT);
                    supervisor.shut_down();
                }
            }
            reap(&mut supervisor, now);
        }

        let mut flags = ready[2..].iter();
        clients.retain_mut(|c| {
            if !flags.next().copied().unwrap_or(false) {
                return true;
            }
            match c.serve() {
                Progress::Pending => true,
                Progress::Closed => false,
                Progress::Request(request) => {
                    let result = request.and_then(|r| handle(r, &mut supervisor, &mut shutdown, now));
                    c.reply(result);
                    true
                }
            }
        });
        // Last, so the readiness above still lines up with the clients.
        control::accept(&listener, &mut clients, now);
    }
}

fn handle(
    request: Request,
    supervisor: &mut Supervisor,
    shutdown: &mut Option<RebootMode>,
    now: Instant,
) -> std::result::Result<Vec<u8>, String> {
    match request {
        Request::Status => return Ok(supervisor.status().iter().flat_map(|s| s.encode().into_bytes()).collect()),
        Request::Logs(name) => return supervisor.logs(&name),
        Request::Start(name) => supervisor.start(&name)?,
        Request::Stop(name) => supervisor.stop(&name, now)?,
        Request::Restart(name) => supervisor.restart(&name, now)?,
        Request::Reboot | Request::PowerOff => {
            let off = request == Request::PowerOff;
            log::info(if off { "asked to power off" } else { "asked to reboot" });
            shutdown.get_or_insert(if off { RebootMode::RB_POWER_OFF } else { RebootMode::RB_AUTOBOOT });
            supervisor.shut_down();
        }
        Request::Kexec(kernel) => {
            if shutdown.is_some() {
                return Err("already shutting down".into());
            }
            kexec::load(Path::new(&kernel))?;
            log::info(&format!("asked to kexec into {kernel}"));
            *shutdown = Some(RebootMode::RB_KEXEC);
            supervisor.shut_down();
        }
    }
    Ok(Vec::new())
}

/// Rounds up, so the loop doesn't spin through a deadline's last millisecond.
fn timeout(wait: Option<Duration>) -> PollTimeout {
    wait.map_or(PollTimeout::NONE, |w| PollTimeout::try_from(w.as_micros().div_ceil(1000)).unwrap_or(PollTimeout::MAX))
}

/// Reaps every process that has exited, orphans included.
fn reap(supervisor: &mut Supervisor, now: Instant) {
    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, code)) => {
                supervisor.exited(pid.as_raw(), &format!("status {code}"), code == 0, now);
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                supervisor.exited(pid.as_raw(), &format!("killed by {signal}"), false, now);
            }
            Err(Errno::EINTR) => {}
            Ok(WaitStatus::StillAlive) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// How long containers have to exit. Draining the node is what stops them
/// properly; this is for what a drain leaves, such as etcd.
const CONTAINERS_TIMEOUT: Duration = Duration::from_secs(20);

fn shut_down(how: RebootMode) -> Result<Infallible> {
    watchdog::stopping();
    failed_boots::started();
    let everyone = Pid::from_raw(-1);
    let _ = kill(everyone, Signal::SIGTERM);
    let deadline = Instant::now() + CONTAINERS_TIMEOUT;
    while Instant::now() < deadline {
        match waitpid(everyone, Some(WaitPidFlag::WNOHANG)) {
            Err(Errno::ECHILD) => break,
            Ok(WaitStatus::StillAlive) => std::thread::sleep(Duration::from_millis(50)),
            _ => {}
        }
    }
    let _ = kill(everyone, Signal::SIGKILL);
    while waitpid(everyone, None).is_ok() {}
    sync();
    // The last mounted first, so whatever is on top of another goes before it.
    let mounts = mounts_on_var(&fs::read_to_string("/proc/self/mountinfo")?);
    for target in mounts.iter().rev() {
        if let Err(e) = umount2(target.as_str(), MntFlags::empty()) {
            // It has been synced, and its journal covers the rest.
            log::error(&format!("unmount {target}: {e}"));
        }
    }
    if mounts_on_var(&fs::read_to_string("/proc/self/mountinfo")?).is_empty() {
        log::info("/var unmounted");
    }
    log::info("going down");
    match reboot(how)? {}
}

/// The mounts that keep /var busy, in the order they were made: everything
/// under it, and what is bound from it into /etc.
fn mounts_on_var(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .filter(|t| {
            ["/var", "/etc"].iter().any(|d| t.strip_prefix(d).is_some_and(|r| r.is_empty() || r.starts_with('/')))
        })
        .map(unescape)
        .collect()
}

/// Undoes the octal escapes mountinfo uses for spaces and the like.
fn unescape(s: &str) -> String {
    let mut out = Vec::new();
    let mut rest = s.as_bytes();
    while let [first, tail @ ..] = rest {
        let code = tail.get(..3).and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        match code {
            Some(code) if *first == b'\\' => {
                out.push(code);
                rest = &tail[3..];
            }
            _ => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_keeps_var_busy() {
        let mountinfo = "20 1 253:4 / /var rw - ext4 /dev/vda4 rw\n\
                         21 1 0:20 / /run rw - tmpfs tmpfs rw\n\
                         22 20 0:30 / /var/lib/kubelet/a\\040b rw shared:1 - tmpfs tmpfs rw\n\
                         23 1 0:31 / /etc rw - tmpfs tmpfs rw\n\
                         24 1 0:32 / /various rw - tmpfs tmpfs rw\n";
        assert_eq!(mounts_on_var(mountinfo), ["/var", "/var/lib/kubelet/a b", "/etc"]);
    }

    #[test]
    fn timeouts_round_up() {
        assert_eq!(timeout(Some(Duration::from_micros(1))), PollTimeout::from(1u8));
        assert_eq!(timeout(None), PollTimeout::NONE);
    }
}
