//! Passes connections on 127.0.0.1 on to an API server that answers.
//!
//! Everything on the node that needs the API server uses this address, so the
//! node goes on working when a control-plane node is lost
//! (docs/self-managed.md, "More control-plane nodes"). It sees only TLS that it
//! can't read, and the API server's certificate is checked by who connects.

use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{setsockopt, sockopt};
use serde::Deserialize;
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};

use crate::{Result, host, log};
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

/// The API servers the cluster has had lately, for the next boot.
const LEARNED: &str = "/var/lib/crucible/api-servers.json";
/// Of those, how many to keep.
const MAX_LEARNED: usize = 8;
const LEARN_EVERY: Duration = Duration::from_secs(300);
/// Until it has worked once.
const LEARN_RETRY: Duration = Duration::from_secs(10);
/// Every node may read this one.
const ENDPOINTS: &str = "/api/v1/namespaces/default/endpoints/kubernetes";
const CLUSTER_CA: &str = "/etc/kubernetes/pki/ca.crt";
const KUBELET: &str = "/var/lib/kubelet/pki/kubelet-client-current.pem";

pub struct Servers {
    configured: Vec<SocketAddr>,
    own: Vec<IpAddr>,
    hostname: String,
    /// In the order to try them, and when each last didn't answer.
    list: Mutex<Vec<(SocketAddr, Option<Instant>)>>,
}

/// Serves until the agent exits, if the config names API servers.
pub fn start(machine: &Machine) -> Result<Option<Arc<Servers>>> {
    if machine.api_servers.is_empty() {
        return Ok(None);
    }
    let own = machine.network.interfaces.iter().flat_map(|i| &i.addresses).map(|a| a.address).collect();
    let servers = Arc::new(Servers::new(machine.api_servers.clone(), own, &machine.hostname));
    servers.update(&read_learned(Path::new(LEARNED)));
    let listener = TcpListener::bind(LISTEN).map_err(|e| format!("listen on {LISTEN}: {e}"))?;
    let used = servers.clone();
    thread::Builder::new().name("api-proxy".into()).spawn(move || serve(&listener, &used))?;
    log(&format!("the API server is at {LISTEN}"));
    Ok(Some(servers))
}

/// Keeps up with the cluster's own list of API servers until the agent exits,
/// once the node is in the cluster. A wrong address in it does no harm, as
/// whoever connects checks the server's certificate.
pub fn learn(servers: Arc<Servers>) -> Result<()> {
    thread::Builder::new().name("api-servers".into()).spawn(move || {
        let (mut known, mut problem) = (read_learned(Path::new(LEARNED)), String::new());
        let mut pause = LEARN_RETRY;
        loop {
            let learned = ask().and_then(|now| {
                let merged = merge(&now, &known);
                if merged != known {
                    host::write(Path::new(LEARNED), &serde_json::to_string(&merged)?, 0o644)?;
                    log(&format!("the cluster's API servers: {merged:?}"));
                    servers.update(&merged);
                    known = merged;
                }
                Ok(())
            });
            match learned {
                Ok(()) => {
                    pause = LEARN_EVERY;
                    problem.clear();
                }
                Err(e) if e.to_string() != problem => {
                    problem = e.to_string();
                    log(&format!("can't read the cluster's list of API servers: {problem}"));
                }
                Err(_) => {}
            }
            thread::sleep(pause);
        }
    })?;
    Ok(())
}

/// What was learned before the last reboot. The configured servers do without.
fn read_learned(path: &Path) -> Vec<SocketAddr> {
    fs::read(path).ok().and_then(|json| serde_json::from_slice(&json).ok()).unwrap_or_default()
}

/// Those the cluster has now, then those it had. The cluster drops a server
/// from its list as soon as it's down, and that may be the one that's up next
/// time.
fn merge(now: &[SocketAddr], known: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut merged = now.to_vec();
    merged.sort();
    merged.extend(known.iter().filter(|s| !now.contains(s)));
    merged.truncate(MAX_LEARNED);
    merged
}

/// Asks the cluster, through the proxy, as this node's kubelet.
fn ask() -> Result<Vec<SocketAddr>> {
    let mut answer = client()?.get(url(ENDPOINTS)).call()?;
    parse(&answer.body_mut().with_config().limit(1 << 20).read_to_vec()?)
}

pub fn url(path: &str) -> String {
    format!("https://{LISTEN}{path}")
}

/// A client of the API server, with kubelet's certificate. It's made anew each
/// time, because kubelet renews that.
pub fn client() -> Result<ureq::Agent> {
    let kubelet = fs::read(KUBELET).map_err(|e| format!("{KUBELET}: {e}"))?;
    client_as(&kubelet, &kubelet)
}

/// A client of the API server, through the proxy, with a certificate and key
/// in PEM.
pub fn client_as(certificate: &[u8], key: &[u8]) -> Result<ureq::Agent> {
    let read = |path: &str| fs::read(path).map_err(|e| format!("{path}: {e}"));
    let client = ClientCert::new_with_certs(&[Certificate::from_pem(certificate)?], PrivateKey::from_pem(key)?);
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&[Certificate::from_pem(&read(CLUSTER_CA)?)?]))
        .client_cert(Some(client))
        .build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .proxy(None)
        .tls_config(tls)
        .build()
        .into())
}

#[derive(Deserialize)]
struct Endpoints {
    #[serde(default)]
    subsets: Vec<Subset>,
}

#[derive(Deserialize)]
struct Subset {
    #[serde(default)]
    addresses: Vec<Address>,
    #[serde(default)]
    ports: Vec<Port>,
}

#[derive(Deserialize)]
struct Address {
    ip: IpAddr,
}

#[derive(Deserialize)]
struct Port {
    port: u16,
}

fn parse(json: &[u8]) -> Result<Vec<SocketAddr>> {
    let endpoints: Endpoints = serde_json::from_slice(json)?;
    let servers: Vec<_> = endpoints
        .subsets
        .iter()
        .flat_map(|s| s.addresses.iter().flat_map(|a| s.ports.iter().map(|p| SocketAddr::new(a.ip, p.port))))
        // The proxy would connect to itself.
        .filter(|s| !s.ip().is_loopback() && !s.ip().is_unspecified())
        .collect();
    if servers.is_empty() { Err("it's empty".into()) } else { Ok(servers) }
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
    fn new(configured: Vec<SocketAddr>, own: Vec<IpAddr>, hostname: &str) -> Self {
        let servers = Self { configured, own, hostname: hostname.into(), list: Mutex::default() };
        servers.update(&[]);
        servers
    }

    /// Uses these beside the configured ones.
    fn update(&self, learned: &[SocketAddr]) {
        let mut all = self.configured.clone();
        all.extend(learned.iter().filter(|s| !self.configured.contains(s)));
        let mut list = self.lock();
        let failed = |server| list.iter().find(|(s, _)| *s == server).and_then(|(_, at)| *at);
        let new = order(&all, &self.own, &self.hostname).into_iter().map(|s| (s, failed(s))).collect();
        *list = new;
    }

    fn lock(&self) -> MutexGuard<'_, Vec<(SocketAddr, Option<Instant>)>> {
        // It's whole even if a thread died with it.
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connect(&self) -> Option<TcpStream> {
        let mut servers = self.lock().clone();
        servers.sort_by_key(|(_, at)| at.is_some_and(|at| at.elapsed() < AVOID));
        for (address, _) in servers {
            let connected = TcpStream::connect_timeout(&address, CONNECT).ok();
            if let Some((_, at)) = self.lock().iter_mut().find(|(s, _)| *s == address) {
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

    fn say_hello(proxy: SocketAddr) -> String {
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
        let servers = Arc::new(Servers::new(vec![lost], vec![], "n1"));
        servers.update(&[address]);
        // Whichever the name picks first.
        servers.lock().sort_by_key(|(s, _)| *s != lost);
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = proxy.local_addr().unwrap();
        let used = servers.clone();
        thread::spawn(move || serve(&proxy, &used));
        assert_eq!(say_hello(listen), "one: hello");
        let failed = |address| servers.lock().iter().find(|(s, _)| *s == address).unwrap().1.is_some();
        assert!(failed(lost), "it would be tried first again");
        assert!(!failed(address));
        servers.update(&[address, at("10.0.0.13:6443")]);
        assert!(failed(lost), "a new list forgets nothing");
        assert_eq!(say_hello(listen), "one: hello");
    }

    #[test]
    fn learns_the_clusters_servers_and_keeps_the_ones_it_had() {
        let json = br#"{"kind": "Endpoints", "subsets": [{"addresses": [{"ip": "10.0.0.12"}, {"ip": "10.0.0.11"}],
            "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}]}]}"#;
        let now = parse(json).unwrap();
        let (one, two, three) = (at("10.0.0.11:6443"), at("10.0.0.12:6443"), at("10.0.0.13:6443"));
        assert_eq!(merge(&now, &[]), [one, two]);
        assert_eq!(merge(&now, &[three, two]), [one, two, three], "one that's down");
        let many: Vec<_> = (1..=20).map(|port| SocketAddr::new(three.ip(), port)).collect();
        let merged = merge(&now, &many);
        assert_eq!((merged.len(), &merged[..2]), (MAX_LEARNED, &[one, two][..]));
        assert!(parse(br#"{"kind": "Endpoints"}"#).is_err());
        assert!(parse(br#"{"subsets": [{"addresses": [{"ip": "127.0.0.1"}], "ports": [{"port": 7443}]}]}"#).is_err());

        let servers = Servers::new(vec![one], vec![three.ip()], "cp3");
        servers.update(&[two, three, one]);
        let list: Vec<_> = servers.lock().iter().map(|(s, _)| *s).collect();
        assert_eq!((list.len(), list[0]), (3, three));
        assert!(read_learned(Path::new("/nonexistent")).is_empty());
    }

    #[test]
    fn a_client_is_let_go_when_no_server_answers() {
        let lost = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = proxy.local_addr().unwrap();
        thread::spawn(move || serve(&proxy, &Arc::new(Servers::new(vec![lost], vec![], "n1"))));
        let mut stream = TcpStream::connect(listen).unwrap();
        assert!(matches!(stream.read(&mut [0; 1]), Ok(0) | Err(_)));
    }
}
