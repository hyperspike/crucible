//! Starts services, restarts them, and stops them.
//!
//! Nothing here blocks: the event loop in stage 2 calls in when a child
//! exits, a pipe has output or a deadline passes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crucible_init_api::ServiceStatus;
use nix::fcntl::OFlag;
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, pipe2};

use crate::Result;
use crate::log;
use crate::ring::Ring;
use crate::service::{Kind, Service};

const CGROUPS: &str = "/sys/fs/cgroup/crucible";
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A service that ran this long was healthy, so its backoff starts over.
const HEALTHY: Duration = Duration::from_secs(60);
/// How long a service has to exit after SIGTERM.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a service's `after` path is looked for while one is waited on.
const PATH_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Running { pid: i32, since: Instant },
    Backoff { until: Instant },
    Stopping { pid: i32, deadline: Instant, again: bool },
    Stopped,
    Done,
}

struct Unit {
    service: &'static Service,
    state: State,
    restarts: u32,
    backoff: Duration,
    /// When it was killed for not stopping, until it exits.
    killed: Option<Instant>,
    output: Option<File>,
    log: Ring,
}

pub struct Supervisor {
    units: Vec<Unit>,
    shutting_down: bool,
}

impl Supervisor {
    pub fn new(services: &'static [Service]) -> Self {
        let units = services
            .iter()
            .map(|service| Unit {
                service,
                state: State::Waiting,
                restarts: 0,
                backoff: BACKOFF_MIN,
                killed: None,
                output: None,
                log: Ring::default(),
            })
            .collect();
        Self { units, shutting_down: false }
    }

    /// Does whatever is due: starts services, and kills those that didn't
    /// stop in time. Returns how long until it next has something to do.
    pub fn tick(&mut self, now: Instant) -> Option<Duration> {
        if self.shutting_down {
            self.stop_next(now);
        }
        for unit in &mut self.units {
            match unit.state {
                State::Waiting if unit.service.after.iter().all(|p| Path::new(p).exists()) => unit.start(now),
                State::Backoff { until } if until <= now => unit.start(now),
                State::Stopping { pid, deadline, again } if deadline <= now => {
                    log::error(&format!("{} didn't stop in time, killing it", unit.service.name));
                    unit.kill_cgroup();
                    unit.killed.get_or_insert(now);
                    unit.state = State::Stopping { pid, deadline: now + STOP_TIMEOUT, again };
                }
                _ => {}
            }
        }
        self.units
            .iter()
            .filter_map(|u| match u.state {
                State::Waiting => Some(PATH_INTERVAL),
                State::Backoff { until: t } | State::Stopping { deadline: t, .. } => {
                    Some(t.saturating_duration_since(now))
                }
                _ => None,
            })
            .min()
    }

    /// Records that a process exited. PID 1 also reaps orphans, which
    /// belong to no service.
    pub fn exited(&mut self, pid: i32, how: &str, success: bool, now: Instant) {
        if let Some(unit) = self.units.iter_mut().find(|u| u.pid() == Some(pid)) {
            unit.read_output();
            unit.exited(how, success, now);
        }
    }

    /// Since when a service that was killed hasn't ended. The kernel keeps a
    /// process that waits for a device that doesn't answer.
    pub fn killing_since(&self) -> Option<Instant> {
        self.units.iter().filter_map(|u| u.killed).min()
    }

    /// The pipes to watch, each with its unit's index.
    pub fn outputs(&self) -> impl Iterator<Item = (usize, &File)> {
        self.units.iter().enumerate().filter_map(|(i, u)| Some((i, u.output.as_ref()?)))
    }

    pub fn read_output(&mut self, unit: usize) {
        self.units[unit].read_output();
    }

    pub fn status(&self) -> Vec<ServiceStatus> {
        self.units
            .iter()
            .map(|u| ServiceStatus {
                name: u.service.name.into(),
                state: match u.state {
                    State::Waiting => "waiting",
                    // A oneshot that still runs hasn't done its job yet.
                    State::Running { .. } if matches!(u.service.kind, Kind::Oneshot) => "starting",
                    State::Running { .. } => "running",
                    State::Backoff { .. } => "backoff",
                    State::Stopping { .. } => "stopping",
                    State::Stopped => "stopped",
                    State::Done => "done",
                }
                .into(),
                pid: u.pid(),
                restarts: u.restarts,
            })
            .collect()
    }

    pub fn logs(&self, name: &str) -> std::result::Result<Vec<u8>, String> {
        let unit = self.units.iter().find(|u| u.service.name == name);
        unit.map(|u| u.log.contents()).ok_or_else(|| format!("no service {name}"))
    }

    pub fn start(&mut self, name: &str) -> std::result::Result<(), String> {
        let unit = self.find(name)?;
        match &mut unit.state {
            State::Running { .. } | State::Waiting => {}
            State::Stopping { again, .. } => *again = true,
            state => *state = State::Waiting,
        }
        Ok(())
    }

    pub fn stop(&mut self, name: &str, now: Instant) -> std::result::Result<(), String> {
        self.find(name)?.stop(now, false);
        Ok(())
    }

    pub fn restart(&mut self, name: &str, now: Instant) -> std::result::Result<(), String> {
        self.find(name)?.stop(now, true);
        Ok(())
    }

    /// Stops everything, last started first, as tick is called.
    pub fn shut_down(&mut self) {
        self.shutting_down = true;
    }

    pub fn is_down(&self) -> bool {
        self.shutting_down && self.units.iter().all(|u| matches!(u.state, State::Stopped | State::Done))
    }

    fn find(&mut self, name: &str) -> std::result::Result<&mut Unit, String> {
        if self.shutting_down {
            return Err("the node is shutting down".into());
        }
        self.units.iter_mut().find(|u| u.service.name == name).ok_or_else(|| format!("no service {name}"))
    }

    fn stop_next(&mut self, now: Instant) {
        for unit in self.units.iter_mut().rev() {
            unit.stop(now, false);
            if unit.pid().is_some() {
                return;
            }
        }
    }
}

impl Unit {
    fn pid(&self) -> Option<i32> {
        match self.state {
            State::Running { pid, .. } | State::Stopping { pid, .. } => Some(pid),
            _ => None,
        }
    }

    fn cgroup(&self) -> PathBuf {
        Path::new(CGROUPS).join(self.service.name)
    }

    fn start(&mut self, now: Instant) {
        match self.spawn() {
            Ok(pid) => self.state = State::Running { pid, since: now },
            Err(e) => {
                log::error(&format!("can't start {}: {e}", self.service.name));
                self.back_off(now);
            }
        }
    }

    fn spawn(&mut self) -> Result<i32> {
        let cgroup = self.cgroup();
        fs::create_dir_all(&cgroup)?;
        let mut procs = OpenOptions::new().write(true).open(cgroup.join("cgroup.procs"))?;
        let (read, write) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)?;
        // Only our end doesn't block: a service isn't written to expect
        // EAGAIN from its own stdout.
        // SAFETY: write is an open pipe, and F_SETFL takes an int.
        if unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, 0) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut cmd = Command::new(self.service.argv[0]);
        cmd.args(&self.service.argv[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/usr/sbin")
            .env("HOME", "/")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::from(write.try_clone()?))
            .stderr(Stdio::from(write));
        // SAFETY: both calls are async-signal-safe, and allocate only to
        // report an error. The child joins its cgroup itself, so nothing it
        // runs is ever outside it. Command resets the signal mask.
        unsafe {
            cmd.pre_exec(move || {
                procs.write_all(b"0")?;
                if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            });
        }
        let child = cmd.spawn()?;
        self.output = Some(File::from(read));
        // Not waited on here: stage 2 reaps every child of PID 1.
        Ok(child.id() as i32)
    }

    fn exited(&mut self, how: &str, success: bool, now: Instant) {
        // Workers the service left behind would hold on to its devices and
        // sockets, and so get in the way of its next run. Containers aren't
        // among them: they and their monitors run in their pods' cgroups.
        self.kill_cgroup();
        self.output = None;
        self.killed = None;
        match self.state {
            State::Stopping { again: true, .. } => self.state = State::Waiting,
            State::Stopping { again: false, .. } => self.state = State::Stopped,
            State::Running { .. } if success && matches!(self.service.kind, Kind::Oneshot) => {
                log::info(&format!("{} is done", self.service.name));
                self.state = State::Done;
            }
            State::Running { since, .. } => {
                log::error(&format!("{} exited: {how}", self.service.name));
                for line in self.log.tail(5) {
                    log::error(&format!("{}: {line}", self.service.name));
                }
                if now.saturating_duration_since(since) >= HEALTHY {
                    self.backoff = BACKOFF_MIN;
                }
                self.back_off(now);
            }
            _ => {}
        }
    }

    fn back_off(&mut self, now: Instant) {
        self.restarts += 1;
        self.state = State::Backoff { until: now + self.backoff };
        self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
    }

    fn stop(&mut self, now: Instant, again: bool) {
        match &mut self.state {
            State::Running { pid, .. } => {
                let pid = *pid;
                let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
                self.state = State::Stopping { pid, deadline: now + STOP_TIMEOUT, again };
            }
            State::Stopping { again: a, .. } => *a = again,
            // A oneshot that is done stays done, unless it's run again.
            State::Done if !again => {}
            state => *state = if again { State::Waiting } else { State::Stopped },
        }
    }

    fn kill_cgroup(&self) {
        if let Err(e) = fs::write(self.cgroup().join("cgroup.kill"), "1") {
            log::error(&format!("kill what's left of {}: {e}", self.service.name));
        }
    }

    /// Reads what the service has written, up to a limit, so one that
    /// never stops writing can't keep PID 1 from everything else.
    fn read_output(&mut self) {
        let Some(output) = &mut self.output else { return };
        let mut buf = [0; 16 * 1024];
        for _ in 0..4 {
            match output.read(&mut buf) {
                Ok(0) => {
                    self.output = None;
                    return;
                }
                Ok(n) => self.log.push(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(_) => {
                    self.output = None;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SERVICES: &[Service] = &[
        Service { name: "daemon", argv: &["/x"], kind: Kind::Daemon, after: &["/nonexistent"] },
        Service { name: "once", argv: &["/x"], kind: Kind::Oneshot, after: &["/nonexistent"] },
    ];

    fn running(now: Instant) -> Supervisor {
        let mut s = Supervisor::new(SERVICES);
        // PIDs above the kernel's limit, so a signal reaches nothing.
        s.units[0].state = State::Running { pid: 1 << 30, since: now };
        s.units[1].state = State::Running { pid: (1 << 30) + 1, since: now };
        s
    }

    fn state(s: &Supervisor, name: &str) -> String {
        s.status().into_iter().find(|u| u.name == name).unwrap().state
    }

    #[test]
    fn a_daemon_is_restarted_and_a_oneshot_is_done() {
        let now = Instant::now();
        let mut s = running(now);
        assert_eq!((state(&s, "daemon"), state(&s, "once")), ("running".into(), "starting".into()));
        s.exited(1 << 30, "status 0", true, now);
        s.exited((1 << 30) + 1, "status 0", true, now);
        assert_eq!(state(&s, "daemon"), "backoff");
        assert_eq!(state(&s, "once"), "done");
    }

    #[test]
    fn a_failed_oneshot_is_retried() {
        let now = Instant::now();
        let mut s = running(now);
        s.exited((1 << 30) + 1, "status 1", false, now);
        assert_eq!(state(&s, "once"), "backoff");
    }

    #[test]
    fn backoff_doubles_to_a_limit_and_resets_after_a_healthy_run() {
        let now = Instant::now();
        let mut s = running(now);
        for _ in 0..10 {
            s.units[0].state = State::Running { pid: 1 << 30, since: now };
            s.exited(1 << 30, "status 1", false, now);
        }
        assert_eq!(s.units[0].state, State::Backoff { until: now + BACKOFF_MAX });
        s.units[0].state = State::Running { pid: 1 << 30, since: now };
        s.exited(1 << 30, "status 1", false, now + HEALTHY);
        assert_eq!(s.units[0].state, State::Backoff { until: now + HEALTHY + BACKOFF_MIN });
    }

    #[test]
    fn a_stopped_service_stays_stopped_and_a_restarted_one_does_not() {
        let now = Instant::now();
        let mut s = running(now);
        s.stop("daemon", now).unwrap();
        s.exited(1 << 30, "signal", false, now);
        assert_eq!(state(&s, "daemon"), "stopped");

        let mut s = running(now);
        s.restart("daemon", now).unwrap();
        s.exited(1 << 30, "signal", false, now);
        assert_eq!(state(&s, "daemon"), "waiting");
    }

    #[test]
    fn shutdown_stops_the_last_service_first() {
        let now = Instant::now();
        let mut s = running(now);
        s.shut_down();
        s.tick(now);
        assert_eq!((state(&s, "daemon"), state(&s, "once")), ("running".into(), "stopping".into()));
        s.exited((1 << 30) + 1, "signal", false, now);
        s.tick(now);
        assert_eq!(state(&s, "daemon"), "stopping");
        assert!(!s.is_down());
        s.exited(1 << 30, "signal", false, now);
        s.tick(now);
        assert!(s.is_down());
        assert!(s.start("daemon").is_err());
    }
}
