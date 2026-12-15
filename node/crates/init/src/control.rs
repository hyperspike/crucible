//! The control socket. See crucible-init-api for the protocol.
//!
//! Clients are root, but a slow or stuck one must still not hold up PID 1,
//! so every connection is non-blocking and has a deadline.

use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use crucible_init_api::{MAX_REQUEST, Request};

use crate::Result;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 16;

pub struct Client {
    pub conn: UnixStream,
    deadline: Instant,
    request: Vec<u8>,
    reply: Vec<u8>,
    sent: usize,
}

/// What came of serving a client.
pub enum Progress {
    Pending,
    Request(std::result::Result<Request, String>),
    Closed,
}

/// Listens in a directory only root can enter.
pub fn listen(path: &Path) -> Result<UnixListener> {
    let dir = path.parent().ok_or("the socket has no directory")?;
    DirBuilder::new().mode(0o700).create(dir)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Takes new connections. Over the limit, the oldest is dropped, so stuck
/// clients can't shut out a working one.
pub fn accept(listener: &UnixListener, clients: &mut Vec<Client>, now: Instant) {
    while let Ok((conn, _)) = listener.accept() {
        if conn.set_nonblocking(true).is_err() {
            continue;
        }
        if clients.len() == MAX_CLIENTS {
            clients.remove(0);
        }
        clients.push(Client { conn, deadline: now + TIMEOUT, request: Vec::new(), reply: Vec::new(), sent: 0 });
    }
}

impl Client {
    pub fn is_replying(&self) -> bool {
        !self.reply.is_empty()
    }

    pub fn remaining(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    pub fn reply(&mut self, result: std::result::Result<Vec<u8>, String>) {
        self.reply = match result {
            Ok(body) => [b"ok\n".as_slice(), &body].concat(),
            Err(e) => format!("error {e}\n").into_bytes(),
        };
    }

    /// Reads or writes as much as it can without blocking.
    pub fn serve(&mut self) -> Progress {
        if self.is_replying() { self.write() } else { self.read() }
    }

    fn read(&mut self) -> Progress {
        let mut buf = [0; MAX_REQUEST];
        match self.conn.read(&mut buf) {
            Ok(0) => Progress::Closed,
            Ok(n) => {
                self.request.extend(&buf[..n]);
                if let Some(end) = self.request.iter().position(|&b| b == b'\n') {
                    let line = String::from_utf8_lossy(&self.request[..end]);
                    Progress::Request(Request::parse(&line))
                } else if self.request.len() >= MAX_REQUEST {
                    Progress::Request(Err("the request is too long".into()))
                } else {
                    Progress::Pending
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Progress::Pending,
            Err(_) => Progress::Closed,
        }
    }

    fn write(&mut self) -> Progress {
        match self.conn.write(&self.reply[self.sent..]) {
            Ok(n) => {
                self.sent += n;
                if self.sent == self.reply.len() { Progress::Closed } else { Progress::Pending }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Progress::Pending,
            Err(_) => Progress::Closed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> (Client, UnixStream) {
        let (conn, peer) = UnixStream::pair().unwrap();
        conn.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        (Client { conn, deadline, request: Vec::new(), reply: Vec::new(), sent: 0 }, peer)
    }

    #[test]
    fn a_request_can_arrive_in_pieces() {
        let (mut c, mut peer) = client();
        assert!(matches!(c.serve(), Progress::Pending));
        peer.write_all(b"sta").unwrap();
        assert!(matches!(c.serve(), Progress::Pending));
        peer.write_all(b"tus\n").unwrap();
        assert!(matches!(c.serve(), Progress::Request(Ok(Request::Status))));
        c.reply(Err("no".into()));
        assert!(matches!(c.serve(), Progress::Closed));
        drop(c);
        let mut got = String::new();
        peer.read_to_string(&mut got).unwrap();
        assert_eq!(got, "error no\n");
    }

    #[test]
    fn an_endless_request_is_refused() {
        let (mut c, mut peer) = client();
        peer.write_all(&[b'x'; MAX_REQUEST]).unwrap();
        assert!(matches!(c.serve(), Progress::Request(Err(_))));
    }

    #[test]
    fn a_large_reply_does_not_block() {
        let (mut c, mut peer) = client();
        c.reply(Ok(vec![b'x'; 4 << 20]));
        assert!(matches!(c.serve(), Progress::Pending));
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            got.len()
        });
        while !matches!(c.serve(), Progress::Closed) {}
        drop(c);
        assert_eq!(reader.join().unwrap(), (4 << 20) + 3);
    }
}
