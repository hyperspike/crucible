//! The protocol of crucible-init's control socket.
//!
//! One request per connection: a line of text in, then the reply. A reply's
//! first line is `ok` or `error <why>`, its body follows, and the server
//! closes the connection at its end. It is text and not gRPC or JSON because
//! PID 1 parses the requests, and the less code that does, the better.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Where crucible-init listens. Only root can open it.
pub const SOCKET: &str = "/run/crucible/init.sock";

/// The longest request line crucible-init reads.
pub const MAX_REQUEST: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Status,
    Start(String),
    Stop(String),
    Restart(String),
    /// What a service has written lately, from its ring buffer.
    Logs(String),
    Reboot,
    PowerOff,
    /// Stops every service, then starts the kernel at this absolute path with
    /// kexec, without the firmware. crucible-init loads it before it answers,
    /// so a kernel the running one refuses is an error and nothing stops.
    Kexec(String),
}

impl Request {
    pub fn parse(line: &str) -> Result<Self, String> {
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        Ok(match words[..] {
            ["status"] => Self::Status,
            ["start", s] => Self::Start(s.into()),
            ["stop", s] => Self::Stop(s.into()),
            ["restart", s] => Self::Restart(s.into()),
            ["logs", s] => Self::Logs(s.into()),
            ["reboot"] => Self::Reboot,
            ["poweroff"] => Self::PowerOff,
            ["kexec", k] if k.starts_with('/') => Self::Kexec(k.into()),
            _ => return Err("unknown request".into()),
        })
    }

    pub fn encode(&self) -> String {
        match self {
            Self::Status => "status\n".into(),
            Self::Start(s) => format!("start {s}\n"),
            Self::Stop(s) => format!("stop {s}\n"),
            Self::Restart(s) => format!("restart {s}\n"),
            Self::Logs(s) => format!("logs {s}\n"),
            Self::Reboot => "reboot\n".into(),
            Self::PowerOff => "poweroff\n".into(),
            Self::Kexec(k) => format!("kexec {k}\n"),
        }
    }
}

/// One line of a `status` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    /// waiting, starting (a oneshot that hasn't finished), running, done,
    /// backoff, stopping or stopped. A service is up when running or done.
    pub state: String,
    pub pid: Option<i32>,
    pub restarts: u32,
}

impl ServiceStatus {
    pub fn encode(&self) -> String {
        let pid = self.pid.map_or("-".into(), |p| p.to_string());
        format!("{} {} {} {}\n", self.name, self.state, pid, self.restarts)
    }

    pub fn parse(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        let [name, state, pid, restarts] = words[..] else {
            return None;
        };
        Some(Self {
            name: name.into(),
            state: state.into(),
            pid: if pid == "-" { None } else { Some(pid.parse().ok()?) },
            restarts: restarts.parse().ok()?,
        })
    }
}

/// Sends one request and returns the reply's body.
pub fn call(socket: &Path, req: &Request) -> io::Result<Vec<u8>> {
    let mut conn = UnixStream::connect(socket)?;
    conn.set_read_timeout(Some(Duration::from_secs(10)))?;
    conn.set_write_timeout(Some(Duration::from_secs(10)))?;
    conn.write_all(req.encode().as_bytes())?;
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply)?;
    let end = reply
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated reply"))?;
    let body = reply.split_off(end + 1);
    match &reply[..end] {
        b"ok" => Ok(body),
        other => Err(io::Error::other(String::from_utf8_lossy(other).trim_start_matches("error ").to_string())),
    }
}

/// The status of every service.
pub fn status(socket: &Path) -> io::Result<Vec<ServiceStatus>> {
    let body = call(socket, &Request::Status)?;
    String::from_utf8_lossy(&body)
        .lines()
        .map(|l| ServiceStatus::parse(l).ok_or_else(|| io::Error::other(format!("bad status line {l:?}"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        for r in [
            Request::Status,
            Request::Start("udevd".into()),
            Request::Stop("udevd".into()),
            Request::Restart("udevd".into()),
            Request::Logs("agent".into()),
            Request::Reboot,
            Request::PowerOff,
            Request::Kexec("/run/crucible/esp/EFI/crucible/b.efi".into()),
        ] {
            assert_eq!(Request::parse(&r.encode()), Ok(r));
        }
    }

    #[test]
    fn bad_requests_are_refused() {
        for l in ["", "status now", "start", "start a b", "exec /bin/sh", "kexec", "kexec b.efi"] {
            assert!(Request::parse(l).is_err(), "{l:?}");
        }
    }

    #[test]
    fn status_round_trips() {
        for pid in [None, Some(42)] {
            let s = ServiceStatus { name: "agent".into(), state: "running".into(), pid, restarts: 3 };
            assert_eq!(ServiceStatus::parse(&s.encode()), Some(s));
        }
    }
}
