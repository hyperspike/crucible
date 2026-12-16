//! Passes connections on 127.0.0.1 on to an API server that answers.
//!
//! Everything on the node that needs the API server uses this address, so the
//! node goes on working when a control-plane node is lost
//! (docs/self-managed.md, "More control-plane nodes"). It sees only TLS that it
//! can't read, and the API server's certificate is checked by who connects.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{setsockopt, sockopt};

use crate::{Result, log};
use crucible_config::Machine;

/// `controlPlaneEndpoint` in kubeadm's configuration, and Cilium's
/// `k8sServiceHost` and `k8sServicePort`.
const LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443);
/// They're on the site's own network, so one that's up answers at once.
const CONNECT: Duration = Duration::from_secs(1);
/// How long one that didn't answer is tried only after the others.
const AVOID: Duration = Duration::from_secs(10);
/// How long a server may be silent before its connections are dropped. One that
/// lost power never closes them.
const DEAD: Duration = Duration::from_secs(15);

struct Servers(Vec<(SocketAddr, Mutex<Option<Instant>>)>);

/// Serves until the agent exits, if the config names API servers.
pub fn start(machine: &Machine) -> Result<()> {
    if machine.api_servers.is_empty() {
        return Ok(());
    }
    let own: Vec<IpAddr> = machine.network.interfaces.iter().flat_map(|i| &i.addresses).map(|a| a.address).collect();
    let servers = Servers::new(order(&machine.api_servers, &own, &machine.hostname));
    let listener = TcpListener::bind(LISTEN).map_err(|e| format!("listen on {LISTEN}: {e}"))?;
    thread::Builder::new().name("api-proxy".into()).spawn(move || serve(&listener, &Arc::new(servers)))?;
    log(&format!("the API server is at {LISTEN}"));
    Ok(())
}

/// A control-plane node's own server first. Other nodes each start somewhere
/// else in the list, so they don't all use the same one.
fn order(servers: &[SocketAddr], own: &[IpAddr], hostname: &str) -> Vec<SocketAddr> {
    let mut hasher = DefaultHasher::new();
    hostname.hash(&mut hasher);
    let mut servers = servers.to_vec();
    let first = hasher.finish() % servers.len() as u64;
    servers.rotate_left(first as usize);
    servers.sort_by_key(|s| !own.contains(&s.ip()));
    servers
}

fn serve(listener: &TcpListener, servers: &Arc<Servers>) {
    loop {
        let accepted = listener.accept().and_then(|(client, _)| {
            let servers = servers.clone();
            thread::Builder::new().spawn(move || {
                if let Some(server) = servers.connect() {
                    // Whichever end went away, there's no one left to tell.
                    let _ = join(&client, &server);
                }
            })
        });
        if let Err(e) = accepted {
            log(&format!("the API server's proxy: {e}"));
            thread::sleep(Duration::from_secs(1));
        }
    }
}

impl Servers {
    fn new(servers: Vec<SocketAddr>) -> Self {
        Self(servers.into_iter().map(|s| (s, Mutex::new(None))).collect())
    }

    fn connect(&self) -> Option<TcpStream> {
        let failed = |at: &Mutex<Option<Instant>>| at.lock().is_ok_and(|at| at.is_some_and(|at| at.elapsed() < AVOID));
        let mut servers: Vec<_> = self.0.iter().map(|s| (failed(&s.1), s)).collect();
        servers.sort_by_key(|(failed, _)| *failed);
        for (_, (address, at)) in servers {
            let connected = TcpStream::connect_timeout(address, CONNECT).ok();
            if let Ok(mut at) = at.lock() {
                *at = if connected.is_some() { None } else { Some(Instant::now()) };
            }
            if connected.is_some() {
                return connected;
            }
        }
        None
    }
}

/// Copies both ways until both ends are done, or one of them fails.
fn join(client: &TcpStream, server: &TcpStream) -> io::Result<()> {
    for stream in [client, server] {
        stream.set_nodelay(true)?;
    }
    let seconds = |d: Duration| d.as_secs() as u32;
    setsockopt(server, sockopt::KeepAlive, &true)?;
    setsockopt(server, sockopt::TcpKeepIdle, &seconds(DEAD / 3))?;
    setsockopt(server, sockopt::TcpKeepInterval, &seconds(DEAD / 3))?;
    setsockopt(server, sockopt::TcpUserTimeout, &(DEAD.as_millis() as u32))?;
    let copy = |mut from: &TcpStream, mut to: &TcpStream| {
        let how = match io::copy(&mut from, &mut to) {
            // It may have only finished sending.
            Ok(_) => Shutdown::Write,
            Err(_) => {
                let _ = from.shutdown(Shutdown::Both);
                Shutdown::Both
            }
        };
        let _ = to.shutdown(how);
    };
    thread::scope(|s| {
        thread::Builder::new().spawn_scoped(s, || copy(client, server))?;
        copy(server, client);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    fn at(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    /// A server that answers with its name and what it was sent, once the
    /// client has finished sending.
    fn server(name: &'static str) -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let accepting = listener.try_clone().unwrap();
        thread::spawn(move || {
            while let Ok((mut stream, _)) = accepting.accept() {
                let mut sent = String::new();
                stream.read_to_string(&mut sent).unwrap();
                write!(stream, "{name}: {sent}").unwrap();
            }
        });
        (listener, address)
    }

    fn ask(proxy: SocketAddr) -> String {
        let mut stream = TcpStream::connect(proxy).unwrap();
        stream.write_all(b"hello").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    #[test]
    fn a_control_plane_node_uses_itself_first_and_others_spread_out() {
        let all = [at("10.0.0.11:6443"), at("10.0.0.12:6443"), at("10.0.0.13:6443")];
        let own = order(&all, &["10.0.0.12".parse().unwrap()], "cp2");
        assert_eq!(own[0], all[1]);
        assert_eq!(own.len(), 3);
        let mut first: Vec<_> = (0..50).map(|n| order(&all, &[], &format!("worker{n}"))[0]).collect();
        first.sort();
        first.dedup();
        assert_eq!(first, all);
    }

    #[test]
    fn goes_on_with_another_server_when_one_is_lost() {
        // Nothing listens on a port that was just given back.
        let lost = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (_one, address) = server("one");
        let servers = Arc::new(Servers::new(vec![lost, address]));
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = proxy.local_addr().unwrap();
        let used = servers.clone();
        thread::spawn(move || serve(&proxy, &used));
        assert_eq!(ask(listen), "one: hello");
        assert!(servers.0[0].1.lock().unwrap().is_some(), "it would be tried first again");
        assert!(servers.0[1].1.lock().unwrap().is_none());
        assert_eq!(ask(listen), "one: hello");
    }

    #[test]
    fn a_client_is_let_go_when_no_server_answers() {
        let lost = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = proxy.local_addr().unwrap();
        thread::spawn(move || serve(&proxy, &Arc::new(Servers::new(vec![lost]))));
        let mut stream = TcpStream::connect(listen).unwrap();
        assert!(matches!(stream.read(&mut [0; 1]), Ok(0) | Err(_)));
    }
}
