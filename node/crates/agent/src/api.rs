//! The agent's API, for `crucible node` (docs/self-managed.md, "The node
//! agent's API"): gRPC over TLS, on every node.
//!
//! It's for when Kubernetes doesn't work, so it needs nothing of it: the
//! server's certificate and the CA its callers' are checked against are on
//! /var (see identity). Only a client certificate from the machine CA that
//! isn't revoked (see revocation), in the group NODE_ADMINS, may make every
//! call; one in NODE_VIEWERS, those that only read and hold no secret; one in
//! NODE_OPERATORS, crucible-operator's, only Order. Nodes' own certificates
//! are for serving, so a node can't call another's.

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

use crate::ca::Ca;
use crate::debug::{self, Bundle, Capture};
use crate::identity::{self, Identity};
use crate::revocation::{self, Store};
use crate::{Result, ca, etcd, log, orders, upgrade};

pub mod pb {
    #![allow(clippy::all)]
    tonic::include_proto!("crucible.node.v1");
}

use pb::agent_server::{Agent, AgentServer};

pub const PORT: u16 = 7445;
/// The size of a piece of a log or a snapshot.
pub const CHUNK: usize = 64 << 10;
/// A snapshot of a large etcd takes a while.
const SNAPSHOT_TIME: Duration = Duration::from_secs(30 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// How long a certificate from IssueCertificate lasts, unless asked otherwise.
const DEFAULT_LIFE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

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
    /// The machine CA, with its key: control-plane nodes only.
    fn machine_ca(&self) -> std::result::Result<Ca, Status>;
    /// A regular file, from `offset`, as debug::read_file reads it.
    fn read_file(&self, path: &Path, offset: u64, limit: u64, out: &mut dyn Write) -> std::result::Result<(), Status>;
    fn list_directory(&self, path: &Path) -> std::result::Result<pb::ListDirectoryResponse, Status>;
    /// A tar.gz, as debug::Bundle writes it.
    fn support_bundle(&self, out: &mut dyn Write) -> std::result::Result<(), Status>;
    /// A pcap file, until the capture's limits or `out` is closed.
    fn packet_capture(&self, capture: &Capture, out: &Sink) -> std::result::Result<debug::Captured, Status>;
    /// Follows an order of the operator's, as orders does one from the Node.
    fn order(&self, order: orders::Order, by: &str) -> std::result::Result<(), Status>;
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
    let revocations = revocation::store(control_plane);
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
                serve(host.clone(), revocations, &identity, incoming, tokio::time::sleep(wait)).await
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
    revocations: &'static Store,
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
        .add_service(AgentServer::new(Api { host, revocations, ca: identity.ca.clone() }))
        .serve_with_incoming_shutdown(incoming, until)
        .await
        .map_err(|e| e.to_string())
}

struct Api {
    host: Arc<dyn Host>,
    revocations: &'static Store,
    /// The machine CA, which signs revocation lists.
    ca: String,
}

/// What a call needs of its caller.
#[derive(Clone, Copy, PartialEq)]
enum Need {
    /// It only reads, and nothing it reads is secret.
    View,
    /// It's an order of the operator's, which it also writes on the Node.
    Order,
    Admin,
}

/// Who called.
struct Caller {
    /// The subject of their certificate, and where they called from.
    by: String,
    serial: Vec<u8>,
}

impl Api {
    /// Who called, if they may: a client certificate from the machine CA,
    /// which TLS has checked, that isn't revoked and is in a group that may
    /// make the call.
    fn authorize<T>(&self, request: &Request<T>, need: Need) -> std::result::Result<Caller, Status> {
        let certificates = request.peer_certs().ok_or_else(|| Status::unauthenticated("no client certificate"))?;
        let leaf = certificates.first().ok_or_else(|| Status::unauthenticated("no client certificate"))?;
        let leaf =
            Certificate::from_der(leaf.as_ref()).map_err(|_| Status::unauthenticated("a malformed certificate"))?;
        let tbs = leaf.tbs_certificate();
        let subject = tbs.subject().to_string();
        let serial = revocation::serial(tbs.serial_number().as_bytes());
        if self.revocations.revoked(&self.ca, &serial) {
            return Err(Status::unauthenticated(format!("the certificate of {subject} is revoked")));
        }
        // Each attribute on its own: a name can have a comma in it.
        let groups: Vec<String> = tbs.subject().iter().map(ToString::to_string).collect();
        let is = |group: &str| groups.iter().any(|g| *g == format!("O={group}"));
        let may = is(ca::NODE_ADMINS)
            || (need == Need::View && is(ca::NODE_VIEWERS))
            || (need == Need::Order && is(ca::NODE_OPERATORS));
        if !may {
            let wanted = match need {
                Need::View => format!("{} or {}", ca::NODE_ADMINS, ca::NODE_VIEWERS),
                Need::Order => format!("{} or {}", ca::NODE_ADMINS, ca::NODE_OPERATORS),
                Need::Admin => ca::NODE_ADMINS.to_string(),
            };
            return Err(Status::permission_denied(format!("{subject} isn't one of {wanted}")));
        }
        let from = request.remote_addr().map_or_else(|| "somewhere".into(), |a| a.ip().to_canonical().to_string());
        Ok(Caller { by: format!("{subject}, from {from}"), serial })
    }

    fn list(&self) -> std::result::Result<pb::RevocationList, Status> {
        let current = self.revocations.current(&self.ca).map_err(|e| Status::internal(e.to_string()))?;
        Ok(current.map_or_else(
            || pb::RevocationList { crl: Vec::new(), number: 0 },
            |list| pb::RevocationList { crl: der(&list.pem), number: list.number },
        ))
    }
}

/// A list's DER, from the PEM it was written in after it was checked.
fn der(pem: &str) -> Vec<u8> {
    use x509_cert::crl::CertificateList;
    use x509_cert::der::Encode;
    CertificateList::<x509_cert::certificate::Rfc5280>::from_pem(pem.as_bytes())
        .and_then(|l| l.to_der())
        .unwrap_or_default()
}

/// The group of a role, as IssueCertificate names it.
fn group(role: &str) -> std::result::Result<&'static str, Status> {
    match role {
        "admin" => Ok(ca::NODE_ADMINS),
        "viewer" => Ok(ca::NODE_VIEWERS),
        _ => Err(Status::invalid_argument(format!("{role:?} isn't a role: admin or viewer"))),
    }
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
    type ReadFileStream = Stream<pb::FileChunk>;
    type SupportBundleStream = Stream<pb::SupportBundleChunk>;
    type PacketCaptureStream = Stream<pb::PacketCaptureChunk>;

    async fn status(
        &self,
        request: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusResponse>, Status> {
        self.authorize(&request, Need::View)?;
        let host = self.host.clone();
        Ok(Response::new(blocking(move || host.status()).await?))
    }

    async fn logs(&self, request: Request<pb::LogsRequest>) -> std::result::Result<Response<Self::LogsStream>, Status> {
        self.authorize(&request, Need::View)?;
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
        let by = self.authorize(&request, Need::Admin)?.by;
        let slot = request.into_inner().slot.to_ascii_lowercase();
        let host = self.host.clone();
        blocking(move || host.reboot(&slot, &by)).await?;
        Ok(Response::new(pb::RebootResponse {}))
    }

    async fn etcd_members(
        &self,
        request: Request<pb::EtcdMembersRequest>,
    ) -> std::result::Result<Response<pb::EtcdMembersResponse>, Status> {
        self.authorize(&request, Need::View)?;
        let host = self.host.clone();
        Ok(Response::new(pb::EtcdMembersResponse { members: blocking(move || host.etcd_members()).await? }))
    }

    async fn etcd_snapshot(
        &self,
        request: Request<pb::EtcdSnapshotRequest>,
    ) -> std::result::Result<Response<Self::EtcdSnapshotStream>, Status> {
        let by = self.authorize(&request, Need::Admin)?.by;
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

    async fn issue_certificate(
        &self,
        request: Request<pb::IssueCertificateRequest>,
    ) -> std::result::Result<Response<pb::IssueCertificateResponse>, Status> {
        let by = self.authorize(&request, Need::Admin)?.by;
        let pb::IssueCertificateRequest { public_key, name, role, life_seconds } = request.into_inner();
        let group = group(&role)?;
        let life = if life_seconds == 0 { DEFAULT_LIFE } else { Duration::from_secs(life_seconds) };
        if life > ca::MOST_LIFE || life < HOUR {
            return Err(Status::invalid_argument("a certificate lasts from an hour to a year"));
        }
        let host = self.host.clone();
        let (certificate, ca) = blocking(move || {
            let ca = host.machine_ca()?;
            let certificate = ca
                .member(&public_key, &name, group, SystemTime::now(), life)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            log(&format!("issued a certificate for {name}, in {group}, for {}h, for {by}", life.as_secs() / 3600));
            Ok((certificate, ca.certificate))
        })
        .await?;
        Ok(Response::new(pb::IssueCertificateResponse { certificate, ca }))
    }

    async fn revoke_certificates(
        &self,
        request: Request<pb::RevokeCertificatesRequest>,
    ) -> std::result::Result<Response<pb::RevocationList>, Status> {
        let caller = self.authorize(&request, Need::Admin)?;
        let serials: Vec<Vec<u8>> = request.into_inner().serial_numbers.iter().map(|s| revocation::serial(s)).collect();
        if serials.is_empty() || serials.iter().any(Vec::is_empty) {
            return Err(Status::invalid_argument("no serial numbers to revoke"));
        }
        if serials.contains(&caller.serial) {
            return Err(Status::invalid_argument("that's the certificate you called with: revoke it with another"));
        }
        let (host, revocations) = (self.host.clone(), self.revocations);
        let list = blocking(move || {
            let ca = host.machine_ca()?;
            let list = revocations
                .revoke(&ca, &serials, SystemTime::now())
                .map_err(|e| Status::failed_precondition(e.to_string()))?;
            let hex: Vec<String> = serials.iter().map(|s| crate::handover::hex(s)).collect();
            log(&format!("revoked the certificates {}, for {}", hex.join(", "), caller.by));
            Ok(list)
        })
        .await?;
        Ok(Response::new(pb::RevocationList { crl: der(&list.pem), number: list.number }))
    }

    async fn put_revocations(
        &self,
        request: Request<pb::PutRevocationsRequest>,
    ) -> std::result::Result<Response<pb::PutRevocationsResponse>, Status> {
        self.authorize(&request, Need::Admin)?;
        let crl = request.into_inner().crl;
        let (host, revocations, trusted) = (self.host.clone(), self.revocations, self.ca.clone());
        let changed = blocking(move || {
            let offered = revocation::List::parse_der(&crl, &trusted)
                .map_err(|e| Status::invalid_argument(format!("that revocation list: {e}")))?;
            let changed = match host.machine_ca() {
                Ok(ca) => revocations.merge(&ca, &offered.pem, SystemTime::now()),
                Err(_) => revocations.offer(&trusted, &offered.pem),
            };
            changed.map_err(|e| Status::internal(e.to_string()))
        })
        .await?;
        let number = self.list()?.number;
        Ok(Response::new(pb::PutRevocationsResponse { changed, number }))
    }

    async fn revocations(
        &self,
        request: Request<pb::RevocationsRequest>,
    ) -> std::result::Result<Response<pb::RevocationList>, Status> {
        self.authorize(&request, Need::View)?;
        Ok(Response::new(self.list()?))
    }

    // Admin only: files hold keys.
    async fn read_file(
        &self,
        request: Request<pb::ReadFileRequest>,
    ) -> std::result::Result<Response<Self::ReadFileStream>, Status> {
        let by = self.authorize(&request, Need::Admin)?.by;
        let pb::ReadFileRequest { path, offset, limit } = request.into_inner();
        let path = debug::clean_path(&path)?;
        // Debug, so that a name with a newline in it is one line of the log.
        log(&format!("reading {path:?}, through the agent's API, for {by}"));
        let host = self.host.clone();
        Ok(Response::new(stream(
            move |out| {
                let mut chunks = io::BufWriter::with_capacity(CHUNK, out);
                host.read_file(&path, offset, limit, &mut chunks)?;
                chunks.flush().map_err(|e| Status::aborted(e.to_string()))
            },
            |data| pb::FileChunk { data },
        )))
    }

    // Admin only: the names of files can say what's on a node, and this goes
    // with ReadFile.
    async fn list_directory(
        &self,
        request: Request<pb::ListDirectoryRequest>,
    ) -> std::result::Result<Response<pb::ListDirectoryResponse>, Status> {
        self.authorize(&request, Need::Admin)?;
        let path = debug::clean_path(&request.into_inner().path)?;
        let host = self.host.clone();
        Ok(Response::new(blocking(move || host.list_directory(&path)).await?))
    }

    // Viewers too: a bundle has no keys, by construction (debug::BUNDLE_FILES).
    async fn support_bundle(
        &self,
        request: Request<pb::SupportBundleRequest>,
    ) -> std::result::Result<Response<Self::SupportBundleStream>, Status> {
        let by = self.authorize(&request, Need::View)?.by;
        log(&format!("a support bundle, through the agent's API, for {by}"));
        let host = self.host.clone();
        Ok(Response::new(stream(
            move |out| {
                let mut chunks = io::BufWriter::with_capacity(CHUNK, out);
                host.support_bundle(&mut chunks)?;
                chunks.flush().map_err(|e| Status::aborted(e.to_string()))
            },
            |data| pb::SupportBundleChunk { data },
        )))
    }

    // Admin only: traffic can hold secrets.
    async fn packet_capture(
        &self,
        request: Request<pb::PacketCaptureRequest>,
    ) -> std::result::Result<Response<Self::PacketCaptureStream>, Status> {
        let by = self.authorize(&request, Need::Admin)?.by;
        let capture = Capture::new(request.into_inner())?;
        log(&format!(
            "a capture of {}'s packets, for {}s, through the agent's API, for {by}",
            capture.interface,
            capture.duration.as_secs()
        ));
        let host = self.host.clone();
        Ok(Response::new(stream(
            move |out| {
                let got = host.packet_capture(&capture, out)?;
                log(&format!(
                    "the capture of {}'s packets is done: {} packets, {} dropped",
                    capture.interface, got.packets, got.dropped
                ));
                Ok(())
            },
            |data| pb::PacketCaptureChunk { data },
        )))
    }

    async fn order(
        &self,
        request: Request<pb::OrderRequest>,
    ) -> std::result::Result<Response<pb::OrderResponse>, Status> {
        let by = self.authorize(&request, Need::Order)?.by;
        let pb::OrderRequest { kind, order } = request.into_inner();
        let order = orders::Order::parse(&kind, &order).map_err(Status::invalid_argument)?;
        // Which way an order came, for whoever reads the kernel's log.
        log(&format!("an order to {kind}, through the agent's API, from {by}"));
        let host = self.host.clone();
        blocking(move || host.order(order, &by)).await?;
        Ok(Response::new(pb::OrderResponse {}))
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
            return kernel_log(follow, &mut |piece| out.send(piece), &|| out.closed());
        }
        let read = || service_log(service);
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

    fn machine_ca(&self) -> std::result::Result<Ca, Status> {
        self.control_plane()?;
        ca::machine()
            .map_err(|e| unavailable(format!("the machine CA: {e}")))?
            .ok_or_else(|| Status::failed_precondition("this cluster has no machine CA"))
    }
    fn read_file(&self, path: &Path, offset: u64, limit: u64, out: &mut dyn Write) -> std::result::Result<(), Status> {
        debug::read_file(path, offset, limit, out)
    }

    fn list_directory(&self, path: &Path) -> std::result::Result<pb::ListDirectoryResponse, Status> {
        debug::list_directory(path)
    }

    fn support_bundle(&self, out: &mut dyn Write) -> std::result::Result<(), Status> {
        let failed = |e: io::Error| Status::aborted(e.to_string());
        let mut bundle = Bundle::new(WriteOf(out), SystemTime::now());
        let status = self.status();
        bundle
            .add(
                "status.txt",
                status.as_ref().map(|s| format!("{s:#?}\n").into_bytes()).map_err(|e| e.message().into()),
            )
            .map_err(failed)?;
        let services: Vec<String> = match &status {
            Ok(s) => s.services.iter().map(|s| s.name.clone()).collect(),
            Err(_) => Vec::new(),
        };
        for service in services.iter().filter(|s| is_service_name(s)) {
            let log = service_log(service).map_err(|e| e.message().to_owned());
            bundle.add(&format!("logs/{service}.log"), log).map_err(failed)?;
        }
        let mut kernel = Vec::new();
        let read = kernel_log(
            false,
            &mut |piece| {
                kernel.extend(piece);
                true
            },
            &|| false,
        );
        bundle.add("logs/kernel.log", read.map(|()| kernel).map_err(|e| e.message().to_owned())).map_err(failed)?;
        for path in debug::bundle_files() {
            bundle.add(&debug::bundle_name(&path), debug::bundle_file(&path)).map_err(failed)?;
        }
        bundle.finish().map_err(failed)?;
        Ok(())
    }

    fn packet_capture(&self, capture: &Capture, out: &Sink) -> std::result::Result<debug::Captured, Status> {
        debug::capture(capture, &mut { out }, &|| out.closed())
    }

    fn order(&self, order: orders::Order, by: &str) -> std::result::Result<(), Status> {
        orders::deliver(order, by).map_err(|e| {
            log(&format!("refusing an order through the agent's API, from {by}: {e}"));
            Status::failed_precondition(e)
        })
    }
}

/// A service's log, from crucible-init's ring buffer.
fn service_log(service: &str) -> std::result::Result<Vec<u8>, Status> {
    call(Path::new(SOCKET), &InitRequest::Logs(service.into())).map_err(|e| match e.kind() {
        ErrorKind::Other => Status::not_found(e.to_string()),
        _ => unavailable(format!("crucible-init: {e}")),
    })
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

/// The kernel's log, from /dev/kmsg, as dmesg shows it, to `send`, which
/// says whether its caller still listens.
fn kernel_log(
    follow: bool,
    send: &mut dyn FnMut(Vec<u8>) -> bool,
    closed: &dyn Fn() -> bool,
) -> std::result::Result<(), Status> {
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
                    send(std::mem::take(&mut text));
                    return Ok(());
                }
                if !send(std::mem::take(&mut text)) || closed() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            Err(e) => return Err(unavailable(format!("/dev/kmsg: {e}"))),
        }
        if !send(std::mem::take(&mut text)) {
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

    struct Fake {
        rebooted: Mutex<Vec<String>>,
        ordered: Mutex<Vec<(orders::Order, String)>>,
        ca: Ca,
        read: Mutex<Vec<String>>,
        captured: Mutex<Vec<Capture>>,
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

        fn machine_ca(&self) -> std::result::Result<Ca, Status> {
            Ok(Ca { certificate: self.ca.certificate.clone(), key: self.ca.key.clone() })
        }
        fn read_file(
            &self,
            path: &Path,
            offset: u64,
            limit: u64,
            out: &mut dyn Write,
        ) -> std::result::Result<(), Status> {
            self.read.lock().unwrap().push(format!("{} {offset} {limit}", path.display()));
            if path != Path::new("/etc/hosts") {
                return Err(Status::not_found(format!("{}: No such file or directory", path.display())));
            }
            out.write_all(&vec![b'h'; 2 * CHUNK + 1]).map_err(|e| Status::aborted(e.to_string()))
        }

        fn list_directory(&self, path: &Path) -> std::result::Result<pb::ListDirectoryResponse, Status> {
            Ok(pb::ListDirectoryResponse {
                entries: vec![pb::DirectoryEntry { name: path.display().to_string(), ..Default::default() }],
                truncated: false,
            })
        }

        fn support_bundle(&self, out: &mut dyn Write) -> std::result::Result<(), Status> {
            let mut bundle = Bundle::new(WriteOf(out), SystemTime::now());
            bundle.add("status.txt", Ok(b"w1\n".to_vec())).unwrap();
            bundle.add("logs/kubelet.log", Ok(vec![b'k'; 3 * CHUNK])).unwrap();
            bundle.finish().map_err(|e| Status::aborted(e.to_string()))?;
            Ok(())
        }

        fn packet_capture(&self, capture: &Capture, out: &Sink) -> std::result::Result<debug::Captured, Status> {
            self.captured.lock().unwrap().push(capture.clone());
            let mut pcap = debug::pcap_header(capture.snaplen, debug::LINKTYPE_ETHERNET).to_vec();
            debug::pcap_record(&mut pcap, Duration::from_secs(1), b"a packet", 8);
            out.send(pcap);
            Ok(debug::Captured { packets: 1, dropped: 0 })
        }

        fn order(&self, order: orders::Order, by: &str) -> std::result::Result<(), Status> {
            if matches!(&order, orders::Order::Reboot { boot, .. } if boot != "this") {
                return Err(Status::failed_precondition("that reboot was for another boot"));
            }
            self.ordered.lock().unwrap().push((order, by.into()));
            Ok(())
        }
    }

    async fn collect<T>(
        mut stream: tonic::Streaming<T>,
        data: fn(T) -> Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Status> {
        let mut got = Vec::new();
        while let Some(piece) = stream.message().await? {
            let piece = data(piece);
            assert!(piece.len() <= CHUNK);
            got.extend(piece);
        }
        Ok(got)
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
        client_with(ca, port, &certificate, &key).await
    }

    async fn client_with(
        ca: &Ca,
        port: u16,
        certificate: &str,
        key: &SigningKey,
    ) -> pb::agent_client::AgentClient<Channel> {
        let tls = ClientTlsConfig::new()
            .domain_name("w1")
            .ca_certificate(TlsCertificate::from_pem(&ca.certificate))
            .identity(TlsIdentity::from_pem(certificate, key_pem(key).as_bytes()));
        let channel = Channel::from_shared(format!("https://127.0.0.1:{port}"))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
        pb::agent_client::AgentClient::new(channel)
    }

    fn serial_of(certificate: &str) -> Vec<u8> {
        revocation::serial(Certificate::from_pem(certificate).unwrap().tbs_certificate().serial_number().as_bytes())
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
        let fake = Arc::new(Fake {
            rebooted: Mutex::default(),
            ordered: Mutex::default(),
            ca: Ca { certificate: ca.certificate.clone(), key: ca.key.clone() },
            read: Mutex::default(),
            captured: Mutex::default(),
        });
        let host: Arc<dyn Host> = fake.clone();
        let dir = std::env::temp_dir().join(format!("crucible-api-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let revocations: &'static Store = Box::leak(Box::new(Store::at(dir.join("list.crl"))));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(host, revocations, &identity, incoming, async {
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

        let file = admin.read_file(pb::ReadFileRequest { path: "//etc/hosts".into(), offset: 1, limit: 2 }).await;
        assert_eq!(collect(file.unwrap().into_inner(), |c| c.data).await.unwrap(), vec![b'h'; 2 * CHUNK + 1]);
        let missing = admin.read_file(pb::ReadFileRequest { path: "/none".into(), ..Default::default() }).await;
        assert_eq!(collect(missing.unwrap().into_inner(), |c| c.data).await.unwrap_err().code(), tonic::Code::NotFound);
        let sneaky = pb::ReadFileRequest { path: "/etc/../var/lib/crucible/agent.key".into(), ..Default::default() };
        assert_eq!(admin.read_file(sneaky).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(*fake.read.lock().unwrap(), ["/etc/hosts 1 2", "/none 0 0"]);
        let listed = admin.list_directory(pb::ListDirectoryRequest { path: "/var/".into() }).await.unwrap();
        assert_eq!(listed.into_inner().entries[0].name, "/var");
        let relative = admin.list_directory(pb::ListDirectoryRequest { path: "var".into() }).await;
        assert_eq!(relative.unwrap_err().code(), tonic::Code::InvalidArgument);

        let bundle = admin.support_bundle(pb::SupportBundleRequest {}).await.unwrap().into_inner();
        let bundle = collect(bundle, |c| c.data).await.unwrap();
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bundle.as_slice()));
        let names: Vec<String> =
            tar.entries().unwrap().map(|e| e.unwrap().path().unwrap().display().to_string()).collect();
        assert_eq!(
            names,
            ["crucible-support/status.txt", "crucible-support/logs/kubelet.log", "crucible-support/MANIFEST"]
        );

        let capture = pb::PacketCaptureRequest { interface: "eth0".into(), duration_seconds: 5, ..Default::default() };
        let pcap = admin.packet_capture(capture.clone()).await.unwrap().into_inner();
        let pcap = collect(pcap, |c| c.data).await.unwrap();
        assert_eq!(pcap.len(), 24 + 16 + 8);
        assert_eq!(fake.captured.lock().unwrap()[0].duration, Duration::from_secs(5));
        let forever = pb::PacketCaptureRequest { duration_seconds: 0, ..capture };
        assert_eq!(admin.packet_capture(forever).await.unwrap_err().code(), tonic::Code::InvalidArgument);

        // From the machine CA, but not an admin's.
        let mut other = client(&ca, port, "CN=someone,O=crucible:other").await;
        assert_eq!(other.status(pb::StatusRequest {}).await.unwrap_err().code(), tonic::Code::PermissionDenied);
        let file = other.read_file(pb::ReadFileRequest { path: "/etc/hosts".into(), ..Default::default() }).await;
        assert_eq!(file.unwrap_err().code(), tonic::Code::PermissionDenied);
        let capture = pb::PacketCaptureRequest { interface: "eth0".into(), duration_seconds: 5, ..Default::default() };
        assert_eq!(other.packet_capture(capture).await.unwrap_err().code(), tonic::Code::PermissionDenied);
        assert_eq!(fake.read.lock().unwrap().len(), 2);
        assert_eq!(fake.captured.lock().unwrap().len(), 1);
        assert_eq!(fake.rebooted.lock().unwrap().len(), 1);
        // A name with a comma in it isn't a group.
        let mut sly = client(&ca, port, "CN=a\\,O=crucible:node-admins,O=crucible:other").await;
        assert_eq!(sly.status(pb::StatusRequest {}).await.unwrap_err().code(), tonic::Code::PermissionDenied);

        // A viewer, from IssueCertificate, reads and does nothing else.
        let viewer_key = SigningKey::generate();
        let public_key = viewer_key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let ask = |role: &str, life_seconds| pb::IssueCertificateRequest {
            public_key: public_key.clone(),
            name: "alice".into(),
            role: role.into(),
            life_seconds,
        };
        for bad in [ask("root", 0), ask("viewer", 60), ask("viewer", 400 * 24 * 3600)] {
            assert_eq!(admin.issue_certificate(bad).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        }
        let issued = admin.issue_certificate(ask("viewer", 0)).await.unwrap().into_inner();
        assert_eq!(issued.ca, ca.certificate);
        let mut viewer = client_with(&ca, port, &issued.certificate, &viewer_key).await;
        assert_eq!(viewer.status(pb::StatusRequest {}).await.unwrap().into_inner().hostname, "w1");
        let mut logs = viewer.logs(pb::LogsRequest { service: "kubelet".into(), follow: false }).await.unwrap();
        assert!(logs.get_mut().message().await.unwrap().is_some());
        assert_eq!(viewer.revocations(pb::RevocationsRequest {}).await.unwrap().into_inner().number, 0);
        for denied in [
            viewer.reboot(pb::RebootRequest { slot: String::new() }).await.map(|_| ()),
            viewer.etcd_snapshot(pb::EtcdSnapshotRequest {}).await.map(|_| ()),
            viewer.issue_certificate(ask("admin", 0)).await.map(|_| ()),
            viewer
                .revoke_certificates(pb::RevokeCertificatesRequest { serial_numbers: vec![vec![1]] })
                .await
                .map(|_| ()),
            viewer
                .read_file(pb::ReadFileRequest { path: "/etc/hostname".into(), offset: 0, limit: 0 })
                .await
                .map(|_| ()),
            viewer.list_directory(pb::ListDirectoryRequest { path: "/".into() }).await.map(|_| ()),
            viewer
                .packet_capture(pb::PacketCaptureRequest {
                    interface: "lo".into(),
                    duration_seconds: 1,
                    ..Default::default()
                })
                .await
                .map(|_| ()),
        ] {
            assert_eq!(denied.unwrap_err().code(), tonic::Code::PermissionDenied);
        }
        assert_eq!(fake.rebooted.lock().unwrap().len(), 1);
        let mut bundle = viewer.support_bundle(pb::SupportBundleRequest {}).await.unwrap().into_inner();
        while bundle.message().await.unwrap().is_some() {}
        let order = || pb::OrderRequest { kind: "reboot".into(), order: r#"{"boot":"this"}"#.into() };
        assert_eq!(viewer.order(order()).await.unwrap_err().code(), tonic::Code::PermissionDenied);

        // The operator gives orders, and does nothing else.
        let mut operator = client(&ca, port, identity::OPERATOR_NAME).await;
        operator.order(order()).await.unwrap();
        let installer = pb::OrderRequest { kind: "reboot".into(), order: r#"{"boot":"this","to":"installer"}"#.into() };
        operator.order(installer).await.unwrap();
        let backup = r#"{"id":"b1","cluster":"hub","before":1,"targets":[]}"#;
        operator.order(pb::OrderRequest { kind: "backup".into(), order: backup.into() }).await.unwrap();
        {
            let ordered = fake.ordered.lock().unwrap();
            let kinds: Vec<_> = ordered.iter().map(|(o, _)| o.clone()).collect();
            assert!(matches!(&kinds[..], [
                orders::Order::Reboot { start: orders::Start::Node, .. },
                orders::Order::Reboot { start: orders::Start::Installer, .. },
                orders::Order::Backup(b),
            ] if b.id == "b1"));
            assert!(ordered[0].1.starts_with("CN=crucible-operator,O=crucible:node-operators, from 127.0.0.1"));
        }
        for (kind, order, code) in [
            ("reboot", r#"{"boot":"last"}"#, tonic::Code::FailedPrecondition),
            ("reboot", r#"{"boot":"this","to":"elsewhere"}"#, tonic::Code::InvalidArgument),
            ("reboot", r#"{"boot":""}"#, tonic::Code::InvalidArgument),
            ("wipe", "{}", tonic::Code::InvalidArgument),
            ("upgrade", "{", tonic::Code::InvalidArgument),
        ] {
            let refused = operator.order(pb::OrderRequest { kind: kind.into(), order: order.into() }).await;
            assert_eq!(refused.unwrap_err().code(), code, "{kind} {order}");
        }
        assert_eq!(fake.ordered.lock().unwrap().len(), 3);
        for denied in [
            operator.status(pb::StatusRequest {}).await.map(|_| ()),
            operator.logs(pb::LogsRequest { service: "kubelet".into(), follow: false }).await.map(|_| ()),
            operator.reboot(pb::RebootRequest { slot: String::new() }).await.map(|_| ()),
            operator.etcd_members(pb::EtcdMembersRequest {}).await.map(|_| ()),
            operator.etcd_snapshot(pb::EtcdSnapshotRequest {}).await.map(|_| ()),
            operator.issue_certificate(ask("viewer", 0)).await.map(|_| ()),
            operator.revocations(pb::RevocationsRequest {}).await.map(|_| ()),
            operator
                .revoke_certificates(pb::RevokeCertificatesRequest { serial_numbers: vec![vec![1]] })
                .await
                .map(|_| ()),
            operator.put_revocations(pb::PutRevocationsRequest { crl: vec![] }).await.map(|_| ()),
        ] {
            assert_eq!(denied.unwrap_err().code(), tonic::Code::PermissionDenied);
        }
        assert_eq!(fake.rebooted.lock().unwrap().len(), 1);
        // An admin may give orders too.
        admin.order(order()).await.unwrap();
        assert_eq!(fake.ordered.lock().unwrap().len(), 4);

        // Revoked, it can't call at all; nor can an admin revoke their own.
        let own = admin.status(pb::StatusRequest {}).await.map(|_| ());
        assert!(own.is_ok());
        let list = admin
            .revoke_certificates(pb::RevokeCertificatesRequest { serial_numbers: vec![serial_of(&issued.certificate)] })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list.number, 1);
        let parsed = revocation::List::parse_der(&list.crl, &ca.certificate).unwrap();
        assert!(parsed.serials.contains(&serial_of(&issued.certificate)));
        assert_eq!(viewer.status(pb::StatusRequest {}).await.unwrap_err().code(), tonic::Code::Unauthenticated);
        let empty = admin.revoke_certificates(pb::RevokeCertificatesRequest { serial_numbers: vec![] }).await;
        assert_eq!(empty.unwrap_err().code(), tonic::Code::InvalidArgument);

        // A list from elsewhere: kept if it's newer, refused if it's not the CA's.
        let newer = revocation::List::sign(&ca, 5, &parsed.serials, SystemTime::now()).unwrap();
        let put = |pem: &str| pb::PutRevocationsRequest { crl: der(pem) };
        let answer = admin.put_revocations(put(&newer.pem)).await.unwrap().into_inner();
        assert!(answer.changed);
        assert_eq!(answer.number, 5);
        assert!(!admin.put_revocations(put(&newer.pem)).await.unwrap().into_inner().changed);
        let stranger = Ca::make_machine(SystemTime::now()).unwrap();
        let theirs = revocation::List::sign(&stranger, 9, &Default::default(), SystemTime::now()).unwrap();
        assert_eq!(admin.put_revocations(put(&theirs.pem)).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(admin.revocations(pb::RevocationsRequest {}).await.unwrap().into_inner().number, 5);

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
