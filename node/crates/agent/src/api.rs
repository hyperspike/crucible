//! The agent's API, for `crucible node` (docs/self-managed.md, "The node
//! agent's API"): gRPC over TLS, on every node.
//!
//! It's for when Kubernetes doesn't work, so it needs nothing of it: the
//! server's certificate and the CA its callers' are checked against are on
//! /var (see identity). Only a client certificate from the machine CA, for the
//! group NODE_ADMINS, may call it. Nodes' own certificates are for serving, so
//! a node can't call another's.

use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

use crucible_config::Machine;
use crucible_init_api::{Request as InitRequest, SOCKET, call, status};
use nix::fcntl::OFlag;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate as TlsCertificate, Identity as TlsIdentity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use x509_cert::Certificate;
use x509_cert::der::{Decode, DecodePem};

use crate::identity::{self, Identity};
use crate::{Result, ca, etcd, log, upgrade};

pub mod pb {
    #![allow(clippy::all)]
    tonic::include_proto!("crucible.node.v1");
}

use pb::agent_server::{Agent, AgentServer};

pub const PORT: u16 = 7445;
/// The size of a piece of a log or a snapshot.
const CHUNK: usize = 64 << 10;
/// A snapshot of a large etcd takes a while.
const SNAPSHOT_TIME: Duration = Duration::from_secs(30 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// What the API reads and does on the node, apart from the API itself, so that
/// it can be tested without crucible-init, the TPM or etcd.
pub trait Host: Send + Sync + 'static {
    fn status(&self) -> std::result::Result<pb::StatusResponse, Status>;
    /// A service's log, or the kernel's, and then what's added if `follow`,
    /// until `out` is closed.
    fn logs(&self, service: &str, follow: bool, out: &Sink) -> std::result::Result<(), Status>;
    fn reboot(&self, slot: &str, by: &str) -> std::result::Result<(), Status>;
    fn etcd_members(&self) -> std::result::Result<Vec<pb::EtcdMember>, Status>;
    fn etcd_snapshot(&self, out: &mut dyn Write) -> std::result::Result<(), Status>;
}

/// Where a stream's pieces go, from a thread that may block.
pub struct Sink(mpsc::Sender<std::result::Result<Vec<u8>, Status>>);

impl Sink {
    /// Whether the caller still listens.
    pub fn send(&self, data: Vec<u8>) -> bool {
        data.is_empty() || self.0.blocking_send(Ok(data)).is_ok()
    }

    pub fn closed(&self) -> bool {
        self.0.is_closed()
    }
}

impl Write for &Sink {
    /// A piece at most CHUNK long, as gRPC messages should be.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let piece = &data[..data.len().min(CHUNK)];
        if self.send(piece.to_vec()) { Ok(piece.len()) } else { Err(ErrorKind::BrokenPipe.into()) }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serves the API until the agent exits, from a thread of its own. A node
/// that has no certificate yet gets one first.
pub fn start(machine: &Machine, control_plane: bool) -> Result<()> {
    let node = machine.hostname.clone();
    let addresses: Vec<IpAddr> =
        machine.network.interfaces.iter().flat_map(|i| i.addresses.iter().map(|a| a.address)).collect();
    let host = Arc::new(NodeHost::new(&node, control_plane));
    thread::Builder::new().name("api".into()).spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(runtime) => runtime,
            Err(e) => return log(&format!("can't serve the agent's API: {e}")),
        };
        let mut problem = String::new();
        let mut delay = Duration::from_secs(10);
        loop {
            let (identity, until) = match fresh(&node, &addresses, control_plane) {
                Ok(identity) => {
                    problem.clear();
                    let until = identity.renew_at().unwrap_or_else(|_| SystemTime::now() + HOUR);
                    (identity, until)
                }
                Err(e) => {
                    if e.to_string() != problem {
                        problem = e.to_string();
                        log(&format!("can't get a certificate for the agent's API: {problem}"));
                    }
                    // The one it has, until it can renew it.
                    match Identity::load().ok().flatten().filter(usable) {
                        Some(identity) => (identity, SystemTime::now() + HOUR),
                        None => {
                            thread::sleep(delay);
                            delay = (delay * 2).min(Duration::from_secs(600));
                            continue;
                        }
                    }
                }
            };
            let wait = until.duration_since(SystemTime::now()).unwrap_or_default().max(Duration::from_secs(60));
            let served = runtime.block_on(async {
                let incoming = TcpIncoming::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), PORT))
                    .map_err(|e| format!("listen on {PORT}: {e}"))?;
                serve(host.clone(), &identity, incoming, tokio::time::sleep(wait)).await
            });
            if let Err(e) = served {
                log(&format!("the agent's API stopped: {e}"));
                thread::sleep(Duration::from_secs(10));
            }
        }
    })?;
    Ok(())
}

/// This node's certificate: the one it has, unless it's due to be renewed.
fn fresh(node: &str, addresses: &[IpAddr], control_plane: bool) -> Result<Identity> {
    let now = SystemTime::now();
    let current = Identity::load()?;
    if control_plane {
        let ca = ca::machine()?.ok_or("this cluster has no machine CA: it was made before there was one")?;
        match current {
            Some(identity) if identity.ca == ca.certificate && identity.renew_at()? > now => Ok(identity),
            _ => identity::sign_own(&ca, node, addresses),
        }
    } else {
        match current {
            Some(identity) if identity.renew_at()? > now => Ok(identity),
            _ => identity::request(node),
        }
    }
}

fn usable(identity: &Identity) -> bool {
    Certificate::from_pem(&identity.certificate)
        .is_ok_and(|c| c.tbs_certificate().validity().not_after.to_system_time() > SystemTime::now())
}

pub async fn serve(
    host: Arc<dyn Host>,
    identity: &Identity,
    incoming: TcpIncoming,
    until: impl Future<Output = ()>,
) -> std::result::Result<(), String> {
    let tls = ServerTlsConfig::new()
        .identity(TlsIdentity::from_pem(&identity.certificate, identity.key.as_bytes()))
        .client_ca_root(TlsCertificate::from_pem(&identity.ca));
    Server::builder()
        .tls_config(tls)
        .map_err(|e| e.to_string())?
        .timeout(SNAPSHOT_TIME)
        .add_service(AgentServer::new(Api { host }))
        .serve_with_incoming_shutdown(incoming, until)
        .await
        .map_err(|e| e.to_string())
}

struct Api {
    host: Arc<dyn Host>,
}

/// Who called, if they may: the subject of a client certificate from the
/// machine CA, which TLS has checked, in the group NODE_ADMINS.
fn authorize<T>(request: &Request<T>) -> std::result::Result<String, Status> {
    let certificates = request.peer_certs().ok_or_else(|| Status::unauthenticated("no client certificate"))?;
    let leaf = certificates.first().ok_or_else(|| Status::unauthenticated("no client certificate"))?;
    let leaf = Certificate::from_der(leaf.as_ref()).map_err(|_| Status::unauthenticated("a malformed certificate"))?;
    let subject = leaf.tbs_certificate().subject().to_string();
    let group = format!("O={}", ca::NODE_ADMINS);
    if !subject.split(',').any(|part| part == group) {
        return Err(Status::permission_denied(format!("{subject} isn't one of {}", ca::NODE_ADMINS)));
    }
    let from = request.remote_addr().map_or_else(|| "somewhere".into(), |a| a.ip().to_canonical().to_string());
    Ok(format!("{subject}, from {from}"))
}

type Stream<T> = Pin<Box<dyn tokio_stream::Stream<Item = std::result::Result<T, Status>> + Send>>;

/// Runs `produce` on a thread that may block, and streams what it sends.
fn stream<T: Send + 'static>(
    produce: impl FnOnce(&Sink) -> std::result::Result<(), Status> + Send + 'static,
    wrap: fn(Vec<u8>) -> T,
) -> Stream<T> {
    let (tx, rx) = mpsc::channel(8);
    tokio::task::spawn_blocking(move || {
        let sink = Sink(tx);
        if let Err(status) = produce(&sink) {
            let _ = sink.0.blocking_send(Err(status));
        }
    });
    Box::pin(tokio_stream::StreamExt::map(ReceiverStream::new(rx), move |piece| piece.map(wrap)))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::result::Result<T, Status> + Send + 'static,
) -> std::result::Result<T, Status> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Status::internal(e.to_string()))?
}

#[tonic::async_trait]
impl Agent for Api {
    type LogsStream = Stream<pb::LogChunk>;
    type EtcdSnapshotStream = Stream<pb::EtcdSnapshotChunk>;

    async fn status(
        &self,
        request: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusResponse>, Status> {
        authorize(&request)?;
        let host = self.host.clone();
        Ok(Response::new(blocking(move || host.status()).await?))
    }

    async fn logs(&self, request: Request<pb::LogsRequest>) -> std::result::Result<Response<Self::LogsStream>, Status> {
        authorize(&request)?;
        let pb::LogsRequest { service, follow } = request.into_inner();
        if service != "kernel" && !is_service_name(&service) {
            return Err(Status::invalid_argument(format!("{service:?} isn't a service's name")));
        }
        let host = self.host.clone();
        Ok(Response::new(stream(move |out| host.logs(&service, follow, out), |data| pb::LogChunk { data })))
    }

    async fn reboot(
        &self,
        request: Request<pb::RebootRequest>,
    ) -> std::result::Result<Response<pb::RebootResponse>, Status> {
        let by = authorize(&request)?;
        let slot = request.into_inner().slot.to_ascii_lowercase();
        let host = self.host.clone();
        blocking(move || host.reboot(&slot, &by)).await?;
        Ok(Response::new(pb::RebootResponse {}))
    }

    async fn etcd_members(
        &self,
        request: Request<pb::EtcdMembersRequest>,
    ) -> std::result::Result<Response<pb::EtcdMembersResponse>, Status> {
        authorize(&request)?;
        let host = self.host.clone();
        Ok(Response::new(pb::EtcdMembersResponse { members: blocking(move || host.etcd_members()).await? }))
    }

    async fn etcd_snapshot(
        &self,
        request: Request<pb::EtcdSnapshotRequest>,
    ) -> std::result::Result<Response<Self::EtcdSnapshotStream>, Status> {
        let by = authorize(&request)?;
        log(&format!("a snapshot of etcd, through the agent's API, for {by}"));
        let host = self.host.clone();
        Ok(Response::new(stream(
            move |out| {
                let mut chunks = io::BufWriter::with_capacity(CHUNK, out);
                host.etcd_snapshot(&mut chunks)?;
                chunks.flush().map_err(|e| Status::aborted(e.to_string()))
            },
            |data| pb::EtcdSnapshotChunk { data },
        )))
    }
}

/// What crucible-init's services may be called: its requests are words.
fn is_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// The node itself.
struct NodeHost {
    hostname: String,
    machine: String,
    control_plane: bool,
    booted: Option<upgrade::Booted>,
}

impl NodeHost {
    fn new(hostname: &str, control_plane: bool) -> Self {
        let machine = crucible_tpm::Tpm::open()
            .and_then(|mut tpm| crucible_trust::machine_id(&mut tpm))
            .unwrap_or_else(|e| format!("unknown: {e}"));
        Self { hostname: hostname.into(), machine, control_plane, booted: upgrade::Booted::find().ok() }
    }

    fn control_plane(&self) -> std::result::Result<(), Status> {
        if self.control_plane {
            Ok(())
        } else {
            Err(Status::failed_precondition(format!("{} isn't a control-plane node", self.hostname)))
        }
    }
}

fn unavailable(e: impl std::fmt::Display) -> Status {
    Status::unavailable(e.to_string())
}

impl Host for NodeHost {
    fn status(&self) -> std::result::Result<pb::StatusResponse, Status> {
        let services = status(Path::new(SOCKET)).map_err(|e| unavailable(format!("crucible-init: {e}")))?;
        let release = self.booted.as_ref().and_then(|b| b.report().ok()).map(|r| pb::Release {
            kernel: r.kernel,
            root: r.root,
            slot: r.slot.into(),
            committed: r.committed,
            slots: u32::try_from(r.slots).unwrap_or(u32::MAX),
            efi: r.efi,
        });
        let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
        Ok(pb::StatusResponse {
            hostname: self.hostname.clone(),
            machine: self.machine.clone(),
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into(),
            uptime_seconds: uptime.split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0),
            control_plane: self.control_plane,
            release,
            services: services
                .into_iter()
                .map(|s| pb::Service {
                    name: s.name,
                    state: s.state,
                    pid: s.pid.and_then(|p| u32::try_from(p).ok()).unwrap_or(0),
                    restarts: s.restarts,
                })
                .collect(),
            version: env!("CARGO_PKG_VERSION").into(),
        })
    }

    fn logs(&self, service: &str, follow: bool, out: &Sink) -> std::result::Result<(), Status> {
        if service == "kernel" {
            return kernel_log(follow, out);
        }
        let read = || {
            call(Path::new(SOCKET), &InitRequest::Logs(service.into())).map_err(|e| match e.kind() {
                ErrorKind::Other => Status::not_found(e.to_string()),
                _ => unavailable(format!("crucible-init: {e}")),
            })
        };
        let mut last = read()?;
        for piece in last.chunks(CHUNK) {
            if !out.send(piece.to_vec()) {
                return Ok(());
            }
        }
        while follow && !out.closed() {
            thread::sleep(Duration::from_secs(1));
            let now = read()?;
            if !out.send(added(&last, &now).to_vec()) {
                return Ok(());
            }
            last = now;
        }
        Ok(())
    }

    fn reboot(&self, slot: &str, by: &str) -> std::result::Result<(), Status> {
        let into = if slot.is_empty() {
            String::new()
        } else {
            let booted = self.booted.as_ref().ok_or_else(|| Status::failed_precondition("can't tell the slots"))?;
            let slot = booted.boot_next(slot).map_err(|e| Status::failed_precondition(e.to_string()))?;
            format!(", into slot {}", slot.letter())
        };
        let why = format!("asked through the agent's API by {by}{into}");
        // After the answer has gone.
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(1));
            crate::reboot(&why)
        });
        Ok(())
    }

    fn etcd_members(&self) -> std::result::Result<Vec<pb::EtcdMember>, Status> {
        self.control_plane()?;
        let members = etcd::list().map_err(|e| unavailable(format!("etcd: {e}")))?;
        Ok(members
            .into_iter()
            .map(|m| pb::EtcdMember {
                id: etcd::id_text(&m.id),
                name: m.name,
                peer_urls: m.peer_urls,
                client_urls: m.client_urls,
                learner: m.learner,
            })
            .collect())
    }

    fn etcd_snapshot(&self, out: &mut dyn Write) -> std::result::Result<(), Status> {
        self.control_plane()?;
        let fail = |e: Box<dyn std::error::Error>| unavailable(format!("etcd: {e}"));
        let client = etcd::client(SNAPSHOT_TIME).map_err(fail)?;
        let answer = etcd::post(&client, &format!("{}/v3/maintenance/snapshot", etcd::ETCD), &serde_json::json!({}))
            .map_err(fail)?;
        crate::backup::snapshot(BufReader::new(answer.into_body().into_reader()), &mut WriteOf(out))
            .map_err(|e| Status::aborted(e.to_string()))?;
        Ok(())
    }
}

/// backup::snapshot takes a Write that's Sized.
struct WriteOf<'a>(&'a mut dyn Write);

impl Write for WriteOf<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// What a ring buffer has that it didn't have before, though what's oldest
/// may have dropped off its start since. The end of what was there is found
/// in what's there now; if it isn't, all of it is new. A log that repeats
/// itself may come out twice, but nothing is left out.
fn added<'a>(before: &[u8], now: &'a [u8]) -> &'a [u8] {
    if before.is_empty() {
        return now;
    }
    let end = &before[before.len().saturating_sub(4096)..];
    match now.windows(end.len()).position(|w| w == end) {
        Some(at) => &now[at + end.len()..],
        None => now,
    }
}

/// The kernel's log, from /dev/kmsg, as dmesg shows it.
fn kernel_log(follow: bool, out: &Sink) -> std::result::Result<(), Status> {
    let mut kmsg = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open("/dev/kmsg")
        .map_err(|e| unavailable(format!("/dev/kmsg: {e}")))?;
    let mut record = vec![0; 8192];
    let mut text = Vec::new();
    loop {
        match kmsg.read(&mut record) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if let Some(line) = kernel_line(&record[..n]) {
                    text.extend_from_slice(line.as_bytes());
                }
                if text.len() < CHUNK {
                    continue;
                }
            }
            // Overwritten before it was read.
            Err(e) if e.raw_os_error() == Some(nix::libc::EPIPE) => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if !follow {
                    out.send(std::mem::take(&mut text));
                    return Ok(());
                }
                if !out.send(std::mem::take(&mut text)) || out.closed() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            Err(e) => return Err(unavailable(format!("/dev/kmsg: {e}"))),
        }
        if !out.send(std::mem::take(&mut text)) {
            return Ok(());
        }
    }
}

/// One record of /dev/kmsg, "level,sequence,microseconds,flags;text", and
/// its continuation lines, which are left out.
fn kernel_line(record: &[u8]) -> Option<String> {
    let record = String::from_utf8_lossy(record);
    let first = record.lines().next()?;
    let (head, message) = first.split_once(';')?;
    let micros: u64 = head.split(',').nth(2)?.parse().ok()?;
    Some(format!("[{:5}.{:06}] {message}\n", micros / 1_000_000, micros % 1_000_000))
}

#[cfg(test)]
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate;
    use p256::elliptic_curve::zeroize::Zeroizing;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use tonic::transport::{Channel, ClientTlsConfig};

    use super::*;
    use crate::ca::Ca;

    #[derive(Default)]
    struct Fake {
        rebooted: Mutex<Vec<String>>,
    }

    impl Host for Fake {
        fn status(&self) -> std::result::Result<pb::StatusResponse, Status> {
            Ok(pb::StatusResponse { hostname: "w1".into(), ..Default::default() })
        }

        fn logs(&self, service: &str, _: bool, out: &Sink) -> std::result::Result<(), Status> {
            out.send(format!("the log of {service}\n").into_bytes());
            Ok(())
        }

        fn reboot(&self, slot: &str, by: &str) -> std::result::Result<(), Status> {
            self.rebooted.lock().unwrap().push(format!("{slot} {by}"));
            Ok(())
        }

        fn etcd_members(&self) -> std::result::Result<Vec<pb::EtcdMember>, Status> {
            Err(Status::failed_precondition("w1 isn't a control-plane node"))
        }

        fn etcd_snapshot(&self, out: &mut dyn Write) -> std::result::Result<(), Status> {
            out.write_all(&vec![7; 3 * CHUNK + 5]).map_err(|e| Status::aborted(e.to_string()))
        }
    }

    fn key_pem(key: &SigningKey) -> Zeroizing<String> {
        key.to_pkcs8_pem(LineEnding::LF).unwrap()
    }

    async fn client(ca: &Ca, port: u16, subject: &str) -> pb::agent_client::AgentClient<Channel> {
        let key = SigningKey::generate();
        let public = key.verifying_key().to_public_key_der().unwrap();
        let certificate = if subject.is_empty() {
            ca.node_admin(public.as_bytes(), SystemTime::now()).unwrap()
        } else {
            ca.client(&(*key.verifying_key()).into(), subject, SystemTime::now(), HOUR).unwrap()
        };
        let tls = ClientTlsConfig::new()
            .domain_name("w1")
            .ca_certificate(TlsCertificate::from_pem(&ca.certificate))
            .identity(TlsIdentity::from_pem(certificate, key_pem(&key).as_bytes()));
        let channel = Channel::from_shared(format!("https://127.0.0.1:{port}"))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
        pb::agent_client::AgentClient::new(channel)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_the_node_admins_and_nobody_else() {
        let ca = Ca::make_machine(SystemTime::now()).unwrap();
        let key = SigningKey::generate();
        let addresses: [IpAddr; 1] = ["127.0.0.1".parse().unwrap()];
        let certificate = ca.server(&(*key.verifying_key()).into(), "w1", &addresses, SystemTime::now(), HOUR).unwrap();
        let identity = Identity { certificate, key: key_pem(&key), ca: ca.certificate.clone() };
        let port = free_port();
        let incoming = TcpIncoming::bind(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let fake = Arc::new(Fake::default());
        let host: Arc<dyn Host> = fake.clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(host, &identity, incoming, async {
                let _ = stopped.await;
            })
            .await
        });

        let mut admin = client(&ca, port, "").await;
        assert_eq!(admin.status(pb::StatusRequest {}).await.unwrap().into_inner().hostname, "w1");
        let mut logs = admin.logs(pb::LogsRequest { service: "kubelet".into(), follow: false }).await.unwrap();
        let piece = logs.get_mut().message().await.unwrap().unwrap();
        assert_eq!(piece.data, b"the log of kubelet\n");
        assert!(logs.get_mut().message().await.unwrap().is_none());
        let bad = admin.logs(pb::LogsRequest { service: "kubelet\nreboot".into(), follow: false }).await;
        assert_eq!(bad.unwrap_err().code(), tonic::Code::InvalidArgument);
        admin.reboot(pb::RebootRequest { slot: "B".into() }).await.unwrap();
        let rebooted = fake.rebooted.lock().unwrap().clone();
        assert_eq!(rebooted.len(), 1);
        assert!(
            rebooted[0].starts_with("b CN=crucible-node-admin,O=crucible:node-admins, from 127.0.0.1"),
            "{rebooted:?}"
        );
        let members = admin.etcd_members(pb::EtcdMembersRequest {}).await.unwrap_err();
        assert_eq!(members.code(), tonic::Code::FailedPrecondition);
        let mut snapshot = admin.etcd_snapshot(pb::EtcdSnapshotRequest {}).await.unwrap().into_inner();
        let mut got = Vec::new();
        while let Some(piece) = snapshot.message().await.unwrap() {
            assert!(piece.data.len() <= CHUNK);
            got.extend(piece.data);
        }
        assert_eq!(got, vec![7; 3 * CHUNK + 5]);

        // From the machine CA, but not an admin's.
        let mut other = client(&ca, port, "CN=someone,O=crucible:other").await;
        assert_eq!(other.status(pb::StatusRequest {}).await.unwrap_err().code(), tonic::Code::PermissionDenied);
        assert_eq!(fake.rebooted.lock().unwrap().len(), 1);

        // From another CA: the handshake fails.
        let stranger = Ca::make_machine(SystemTime::now()).unwrap();
        let key = SigningKey::generate();
        let certificate = stranger
            .node_admin(key.verifying_key().to_public_key_der().unwrap().as_bytes(), SystemTime::now())
            .unwrap();
        let tls = ClientTlsConfig::new()
            .domain_name("w1")
            .ca_certificate(TlsCertificate::from_pem(&ca.certificate))
            .identity(TlsIdentity::from_pem(certificate, key_pem(&key).as_bytes()));
        let channel = Channel::from_shared(format!("https://127.0.0.1:{port}")).unwrap().tls_config(tls).unwrap();
        let refused = match channel.connect().await {
            Err(_) => true,
            Ok(channel) => pb::agent_client::AgentClient::new(channel).status(pb::StatusRequest {}).await.is_err(),
        };
        assert!(refused);

        // A node's own certificate is for serving only.
        let node = SigningKey::generate();
        let theirs = ca.server(&(*node.verifying_key()).into(), "w2", &[], SystemTime::now(), HOUR).unwrap();
        let tls = ClientTlsConfig::new()
            .domain_name("w1")
            .ca_certificate(TlsCertificate::from_pem(&ca.certificate))
            .identity(TlsIdentity::from_pem(theirs, key_pem(&node).as_bytes()));
        let channel = Channel::from_shared(format!("https://127.0.0.1:{port}")).unwrap().tls_config(tls).unwrap();
        let refused = match channel.connect().await {
            Err(_) => true,
            Ok(channel) => pb::agent_client::AgentClient::new(channel).status(pb::StatusRequest {}).await.is_err(),
        };
        assert!(refused);

        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }

    #[test]
    fn finds_what_a_ring_buffer_added() {
        // Text that doesn't repeat itself, as a log mostly doesn't.
        let mut seed = 1u32;
        let log: Vec<u8> = (0..20_000)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (seed >> 16) as u8
            })
            .collect();
        assert_eq!(added(b"", &log[..10]), &log[..10]);
        assert_eq!(added(&log[..8000], &log[..9000]), &log[8000..9000]);
        // The start dropped off.
        assert_eq!(added(&log[..8000], &log[3000..12000]), &log[8000..12000]);
        assert_eq!(added(&log[..8000], &log[..8000]), b"");
        // All of it went: all of it is new.
        assert_eq!(added(&log[..8000], &log[10000..]), &log[10000..]);
    }

    #[test]
    fn reads_the_kernels_records() {
        assert_eq!(
            kernel_line(b"6,1234,5012345,-;crucible-agent: node is up\n SUBSYSTEM=net\n").as_deref(),
            Some("[    5.012345] crucible-agent: node is up\n")
        );
        assert_eq!(kernel_line(b"nonsense"), None);
        assert!(is_service_name("kubelet") && is_service_name("crio-wipe.1"));
        assert!(!is_service_name("") && !is_service_name("a b") && !is_service_name("../x"));
    }
}
