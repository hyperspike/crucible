//! Stage 2, PID 1 in the real root: mount what a node needs, then supervise
//! its services until it's told to shut down.

use std::convert::Infallible;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::path::Path;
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
use crate::{Result, block, cmdline, log};

/// The GPT name of the persistent partition.
const VAR: &str = "crucible-var";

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

    mount_all()?;
    mount_var()?;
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

/// Mounts /var from the disk the root is on.
fn mount_var() -> Result<()> {
    let root = cmdline::root(&fs::read_to_string("/proc/cmdline")?)?;
    let disk = block::root_disk(&root.data_uuid())?;
    let part = block::wait("PARTNAME", VAR, Some(&disk))?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some(&block::node(&part)), "/var", Some("ext4"), flags, None::<&str>)
        .map_err(|e| format!("mount /var from {part}: {e}"))?;
    log::info(&format!("/var on {part}"));
    Ok(())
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

fn shut_down(how: RebootMode) -> Result<Infallible> {
    // Anything still running, so nothing keeps /var busy.
    let everyone = Pid::from_raw(-1);
    let _ = kill(everyone, Signal::SIGKILL);
    while waitpid(everyone, None).is_ok() {}
    sync();
    match umount2("/var", MntFlags::empty()) {
        Ok(()) => log::info("/var unmounted"),
        // It has been synced, and its journal covers the rest.
        Err(e) => log::error(&format!("unmount /var: {e}")),
    }
    log::info("going down");
    match reboot(how)? {}
}
