//! What a person looks at a node with, through the agent's API (api): its
//! files, a support bundle and its packets. A node has no shell and no SSH, so
//! these are the only way to look at one.

use std::ffi::{CString, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use nix::fcntl::OFlag;
use nix::libc;
use tonic::Status;

use crate::api::{CHUNK, PORT, pb};

/// The most one ReadFile sends: the rest of a larger file needs an offset.
pub const MAX_READ: u64 = 64 << 20;
/// The most entries one ListDirectory answers with.
pub const MAX_ENTRIES: usize = 10_000;

/// A path to look at: absolute, with no "." or "..", so the path that's
/// logged is the one that's opened, symbolic links aside. Repeated slashes
/// are dropped.
pub fn clean_path(path: &str) -> Result<PathBuf, Status> {
    let bad = |why: &str| Status::invalid_argument(format!("{path:?} {why}"));
    if !path.starts_with('/') {
        return Err(bad("isn't an absolute path"));
    }
    if path.contains('\0') {
        return Err(bad("has a NUL in it"));
    }
    // Components() drops "." itself, so look at the words.
    if path.split('/').any(|w| w == "." || w == "..") {
        return Err(bad("has . or .. in it"));
    }
    let mut clean = PathBuf::from("/");
    for part in Path::new(path).components() {
        if let Component::Normal(part) = part {
            clean.push(part);
        }
    }
    Ok(clean)
}

fn io_status(path: &Path, e: &io::Error) -> Status {
    let message = format!("{}: {e}", path.display());
    match e.kind() {
        ErrorKind::NotFound => Status::not_found(message),
        ErrorKind::PermissionDenied => Status::permission_denied(message),
        ErrorKind::IsADirectory | ErrorKind::NotADirectory | ErrorKind::InvalidInput => {
            Status::invalid_argument(message)
        }
        _ => Status::unavailable(message),
    }
}

/// Opens a regular file to read, and nothing else: opening a device can do
/// something (a watchdog starts), and reading a FIFO or a socket can block.
/// It's checked before it's opened, so no other kind is ever opened, and again
/// after, in case it was swapped in between.
fn open_regular(path: &Path) -> Result<File, Status> {
    let not_regular = || Status::invalid_argument(format!("{} isn't a regular file", path.display()));
    if !fs::metadata(path).map_err(|e| io_status(path, &e))?.is_file() {
        return Err(not_regular());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOCTTY | OFlag::O_NONBLOCK).bits())
        .open(path)
        .map_err(|e| io_status(path, &e))?;
    if !file.metadata().map_err(|e| io_status(path, &e))?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Sends a regular file from `offset`, until its end: files of /proc and /sys
/// say they're empty. At most `limit` bytes, or MAX_READ if it's 0, when
/// what's left over is an error.
pub fn read_file(path: &Path, offset: u64, limit: u64, out: &mut dyn Write) -> Result<(), Status> {
    if limit > MAX_READ {
        return Err(Status::invalid_argument(format!("a limit of {limit} bytes is over {MAX_READ}")));
    }
    let mut file = open_regular(path)?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).map_err(|e| io_status(path, &e))?;
    }
    let most = if limit == 0 { MAX_READ } else { limit };
    let mut sent = 0;
    let mut piece = vec![0; CHUNK];
    while sent < most {
        let want = usize::try_from(most - sent).unwrap_or(CHUNK).min(CHUNK);
        match file.read(&mut piece[..want]) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                out.write_all(&piece[..n]).map_err(|e| Status::aborted(e.to_string()))?;
                sent += n as u64;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // A file of a kernel's that would wait for more, like a trace
            // pipe: what it had is all there is.
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(io_status(path, &e)),
        }
    }
    if limit == 0 && file.read(&mut piece[..1]).is_ok_and(|n| n > 0) {
        return Err(Status::out_of_range(format!(
            "{} has more than {} MiB from {offset}: read the rest from offset {}",
            path.display(),
            MAX_READ >> 20,
            offset + sent
        )));
    }
    Ok(())
}

/// What a directory holds, sorted by name, without following links.
pub fn list_directory(path: &Path) -> Result<pb::ListDirectoryResponse, Status> {
    // read_dir opens it with O_DIRECTORY: anything else fails without being
    // opened.
    let mut answer = pb::ListDirectoryResponse::default();
    for entry in fs::read_dir(path).map_err(|e| io_status(path, &e))? {
        let entry = entry.map_err(|e| io_status(path, &e))?;
        if answer.entries.len() == MAX_ENTRIES {
            answer.truncated = true;
            break;
        }
        // One that went since, as a process of /proc does.
        let Ok(meta) = entry.metadata() else { continue };
        let kind = meta.file_type();
        let file_type = if kind.is_symlink() {
            pb::FileType::Symlink
        } else if kind.is_dir() {
            pb::FileType::Directory
        } else if kind.is_file() {
            pb::FileType::File
        } else {
            pb::FileType::Other
        };
        let target = if kind.is_symlink() {
            fs::read_link(entry.path()).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default()
        } else {
            String::new()
        };
        answer.entries.push(pb::DirectoryEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            r#type: file_type.into(),
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            modified_seconds: meta.mtime(),
            target,
        });
    }
    answer.entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(answer)
}

/// The files a support bundle has, as well as the status and logs. None holds
/// a key: not /var/lib/crucible's keys, boot-key.json, restore-keys.json or
/// the machine config (which can hold a join token and the backup servers'
/// keys), not /etc/kubernetes (its pki, and kubeconfigs with keys in them),
/// not /run/crucible/kubeadm.yaml (a token). Certificates are public.
pub const BUNDLE_FILES: &[&str] = &[
    "/proc/cmdline",
    "/proc/version",
    "/proc/uptime",
    "/proc/loadavg",
    "/proc/stat",
    "/proc/meminfo",
    "/proc/vmstat",
    "/proc/cpuinfo",
    "/proc/interrupts",
    "/proc/modules",
    "/proc/partitions",
    "/proc/diskstats",
    "/proc/mdstat",
    "/proc/swaps",
    "/proc/self/mountinfo",
    "/proc/pressure/cpu",
    "/proc/pressure/memory",
    "/proc/pressure/io",
    "/proc/pressure/irq",
    "/proc/sys/kernel/random/boot_id",
    "/proc/sys/kernel/tainted",
    "/proc/net/dev",
    "/proc/net/route",
    "/proc/net/ipv6_route",
    "/proc/net/if_inet6",
    "/proc/net/arp",
    "/proc/net/snmp",
    "/proc/net/netstat",
    "/proc/net/sockstat",
    "/proc/net/sockstat6",
    "/sys/fs/cgroup/cpu.stat",
    "/sys/fs/cgroup/memory.stat",
    "/sys/fs/cgroup/cpu.pressure",
    "/sys/fs/cgroup/memory.pressure",
    "/sys/fs/cgroup/io.pressure",
    "/etc/os-release",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/run/crucible/configured",
    "/var/lib/crucible/machine-id",
    "/var/lib/crucible/bootstrapped",
    "/var/lib/crucible/upgrade.json",
    "/var/lib/crucible/api-servers.json",
    "/var/lib/crucible/agent.crt",
    "/var/lib/crucible/agent-ca.crt",
    "/var/lib/kubelet/config.yaml",
];

/// crucible-init's cgroups, one a service, and what of each a bundle has.
pub const SERVICE_CGROUPS: &str = "/sys/fs/cgroup/crucible";
pub const CGROUP_FILES: &[&str] = &[
    "cgroup.procs",
    "memory.current",
    "memory.peak",
    "memory.events",
    "memory.pressure",
    "cpu.stat",
    "cpu.pressure",
    "io.pressure",
    "pids.current",
];

/// The most of one file that goes in a bundle.
pub const BUNDLE_FILE_MAX: u64 = 8 << 20;

/// The files of a bundle that are on the node: BUNDLE_FILES, and each
/// service's cgroup's.
pub fn bundle_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = BUNDLE_FILES.iter().map(PathBuf::from).collect();
    let mut services: Vec<PathBuf> = fs::read_dir(SERVICE_CGROUPS)
        .map(|dir| dir.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect())
        .unwrap_or_default();
    services.sort();
    for service in services {
        files.extend(CGROUP_FILES.iter().map(|f| service.join(f)));
    }
    files
}

/// A file of a bundle, for its MANIFEST, as read_file reads it.
pub fn bundle_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut content = Vec::new();
    match read_file(path, 0, BUNDLE_FILE_MAX, &mut content) {
        Ok(()) => Ok(content),
        Err(status) => Err(status.message().to_owned()),
    }
}

/// A tar.gz of what's added, with a MANIFEST at its end of what it has and
/// what it couldn't get.
pub struct Bundle<W: Write> {
    tar: tar::Builder<GzEncoder<W>>,
    manifest: String,
    mtime: u64,
}

impl<W: Write> Bundle<W> {
    pub fn new(out: W, now: SystemTime) -> Self {
        Self {
            tar: tar::Builder::new(GzEncoder::new(out, Compression::default())),
            manifest: String::new(),
            mtime: now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        }
    }

    /// Adds `content` as `name`, or notes in the MANIFEST why there's none.
    pub fn add(&mut self, name: &str, content: Result<Vec<u8>, String>) -> io::Result<()> {
        match content {
            Ok(content) => {
                self.manifest.push_str(&format!("{name}\t{} bytes\n", content.len()));
                self.entry(name, &content)
            }
            Err(why) => {
                self.manifest.push_str(&format!("{name}\tleft out: {why}\n"));
                Ok(())
            }
        }
    }

    fn entry(&mut self, name: &str, content: &[u8]) -> io::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(self.mtime);
        header.set_entry_type(tar::EntryType::Regular);
        self.tar.append_data(&mut header, format!("crucible-support/{name}"), content)
    }

    /// Writes the MANIFEST and the end of the archive.
    pub fn finish(mut self) -> io::Result<W> {
        let manifest = std::mem::take(&mut self.manifest);
        self.entry("MANIFEST", manifest.as_bytes())?;
        self.tar.into_inner()?.finish()
    }
}

/// What a bundle calls a file of the node's: files/<its path>.
pub fn bundle_name(path: &Path) -> String {
    format!("files{}", path.display())
}

/// A capture that's been asked for, within its limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub interface: String,
    pub duration: Duration,
    pub max_packets: u32,
    pub snaplen: u32,
    /// (code, jt, jf, k).
    pub bpf: Vec<(u16, u8, u8, u32)>,
}

pub const MAX_DURATION: u32 = 600;
pub const DEFAULT_PACKETS: u32 = 10_000;
pub const MAX_PACKETS: u32 = 100_000;
pub const MAX_SNAPLEN: u32 = 65_535;
/// The most a capture sends, whatever its packets.
pub const MAX_CAPTURE_BYTES: usize = 256 << 20;
/// The kernel's BPF_MAXINSNS.
const MAX_BPF: usize = 4096;

impl Capture {
    pub fn new(request: pb::PacketCaptureRequest) -> Result<Self, Status> {
        let bad = |why: String| Err(Status::invalid_argument(why));
        let pb::PacketCaptureRequest { interface, duration_seconds, max_packets, snaplen, bpf } = request;
        if !is_interface_name(&interface) {
            return bad(format!("{interface:?} isn't an interface's name"));
        }
        if duration_seconds == 0 || duration_seconds > MAX_DURATION {
            return bad(format!("a capture takes 1 to {MAX_DURATION} seconds, not {duration_seconds}"));
        }
        if max_packets > MAX_PACKETS {
            return bad(format!("a capture takes at most {MAX_PACKETS} packets, not {max_packets}"));
        }
        if snaplen > MAX_SNAPLEN {
            return bad(format!("a snaplen is at most {MAX_SNAPLEN}, not {snaplen}"));
        }
        if bpf.len() > MAX_BPF {
            return bad(format!("a BPF program has at most {MAX_BPF} instructions, not {}", bpf.len()));
        }
        let mut program = Vec::with_capacity(bpf.len());
        for (at, i) in bpf.iter().enumerate() {
            match (u16::try_from(i.code), u8::try_from(i.jt), u8::try_from(i.jf)) {
                (Ok(code), Ok(jt), Ok(jf)) => program.push((code, jt, jf, i.k)),
                _ => return bad(format!("BPF instruction {at} doesn't fit: code is 16 bits, jt and jf 8")),
            }
        }
        Ok(Self {
            interface,
            duration: Duration::from_secs(duration_seconds.into()),
            max_packets: if max_packets == 0 { DEFAULT_PACKETS } else { max_packets },
            snaplen: if snaplen == 0 { MAX_SNAPLEN } else { snaplen },
            bpf: program,
        })
    }
}

/// A name the kernel could give an interface: IFNAMSIZ less its NUL.
fn is_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

pub const LINKTYPE_ETHERNET: u32 = 1;
/// Packets that start with their IP header.
pub const LINKTYPE_RAW: u32 = 101;

/// A pcap file's header: libpcap's classic format, version 2.4, with
/// microsecond timestamps.
pub fn pcap_header(snaplen: u32, linktype: u32) -> [u8; 24] {
    let mut header = [0; 24];
    header[0..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    header[4..6].copy_from_slice(&2u16.to_le_bytes());
    header[6..8].copy_from_slice(&4u16.to_le_bytes());
    // thiszone and sigfigs stay 0.
    header[16..20].copy_from_slice(&snaplen.to_le_bytes());
    header[20..24].copy_from_slice(&linktype.to_le_bytes());
    header
}

/// One packet's record: what was kept of it, and how long it was.
pub fn pcap_record(out: &mut Vec<u8>, at: Duration, kept: &[u8], length: usize) {
    let seconds = u32::try_from(at.as_secs()).unwrap_or(u32::MAX);
    let kept_length = u32::try_from(kept.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&seconds.to_le_bytes());
    out.extend_from_slice(&at.subsec_micros().to_le_bytes());
    out.extend_from_slice(&kept_length.to_le_bytes());
    out.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(kept);
}

fn be16(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]))
}

/// Whether a packet is TCP to or from the agent's API, over IPv4 or IPv6, in
/// VLANs or not. A capture without a filter leaves those out, or one that goes
/// out through the interface it captures would capture itself, and its own
/// packets again. IPv6 extension headers and fragments after the first aren't
/// looked into.
pub fn is_api_traffic(packet: &[u8], linktype: u32) -> bool {
    let (mut ethertype, mut at) = match linktype {
        LINKTYPE_ETHERNET => match be16(packet, 12) {
            Some(t) => (t, 14),
            None => return false,
        },
        _ => match packet.first().map(|b| b >> 4) {
            Some(4) => (0x0800, 0),
            Some(6) => (0x86dd, 0),
            _ => return false,
        },
    };
    // 802.1Q and 802.1ad.
    while ethertype == 0x8100 || ethertype == 0x88a8 {
        let Some(inner) = be16(packet, at + 2) else { return false };
        ethertype = inner;
        at += 4;
    }
    let (protocol, transport) = match ethertype {
        0x0800 => {
            let Some(&first) = packet.get(at) else { return false };
            let length = usize::from(first & 0x0f) * 4;
            let fragment = be16(packet, at + 6).unwrap_or(0) & 0x1fff;
            if length < 20 || fragment != 0 {
                return false;
            }
            (packet.get(at + 9).copied(), at + length)
        }
        0x86dd => (packet.get(at + 6).copied(), at + 40),
        _ => return false,
    };
    protocol == Some(6) && (be16(packet, transport) == Some(PORT) || be16(packet, transport + 2) == Some(PORT))
}

/// The pcap link type of an interface's packets, from its ARPHRD_ type.
fn linktype(interface: &str) -> Result<u32, Status> {
    let path = format!("/sys/class/net/{interface}/type");
    let kind = fs::read_to_string(&path).map_err(|e| io_status(Path::new(&path), &e))?;
    match kind.trim().parse::<u16>() {
        // Loopback's packets have an Ethernet header too.
        Ok(libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK) => Ok(LINKTYPE_ETHERNET),
        // WireGuard's and tun's.
        Ok(libc::ARPHRD_NONE) => Ok(LINKTYPE_RAW),
        _ => Err(Status::failed_precondition(format!(
            "{interface} is a link of type {}, which a capture can't read",
            kind.trim()
        ))),
    }
}

/// An AF_PACKET socket on one interface.
struct PacketSocket(OwnedFd);

/// The kernel's struct tpacket_stats.
#[repr(C)]
#[derive(Default)]
struct PacketStats {
    packets: u32,
    drops: u32,
}

const PACKET_STATISTICS: c_int = 6;
/// SIOCGSTAMP, as it was before 64-bit time on 32-bit machines: the same on
/// 64-bit ones.
const SIOCGSTAMP: u32 = 0x8906;
/// How often a capture notices the time is up or its caller went, when no
/// packets come.
const WAKE: Duration = Duration::from_millis(250);
/// How long a packet may wait to go to the caller, so that a live capture
/// shows packets as they come.
const FLUSH: Duration = Duration::from_millis(500);

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn set_option<T>(fd: &OwnedFd, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    let length =
        libc::socklen_t::try_from(mem::size_of::<T>()).map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
    // SAFETY: value points to a T of length bytes, which outlives the call.
    let done = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, std::ptr::from_ref(value).cast(), length) };
    if done < 0 { Err(last_error()) } else { Ok(()) }
}

impl PacketSocket {
    fn open(index: u32, bpf: &[(u16, u8, u8, u32)]) -> io::Result<Self> {
        // Protocol 0: it gets no packets until it's bound with one, to one
        // interface, so none of another's come first. The filter is attached
        // before as well.
        // SAFETY: a plain system call, with no pointers.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(last_error());
        }
        // SAFETY: raw is a socket just made, which nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if !bpf.is_empty() {
            let mut program: Vec<libc::sock_filter> =
                bpf.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
            let fprog = libc::sock_fprog {
                len: u16::try_from(program.len()).map_err(|_| io::Error::from(ErrorKind::InvalidInput))?,
                filter: program.as_mut_ptr(),
            };
            set_option(&fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fprog)?;
        }
        let wake = libc::timeval { tv_sec: 0, tv_usec: WAKE.subsec_micros().into() };
        set_option(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &wake)?;
        // SAFETY: sockaddr_ll is plain data, for which zeroes are valid.
        let mut address: libc::sockaddr_ll = unsafe { mem::zeroed() };
        address.sll_family = u16::try_from(libc::AF_PACKET).unwrap_or(0);
        address.sll_protocol = u16::try_from(libc::ETH_P_ALL).unwrap_or(0).to_be();
        address.sll_ifindex = c_int::try_from(index).map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
        let length = libc::socklen_t::try_from(mem::size_of::<libc::sockaddr_ll>()).unwrap_or(0);
        // SAFETY: address is a sockaddr_ll of length bytes.
        let bound = unsafe { libc::bind(fd.as_raw_fd(), std::ptr::from_ref(&address).cast(), length) };
        if bound < 0 {
            return Err(last_error());
        }
        Ok(Self(fd))
    }

    /// The next packet, as much of it as fits, and how long it was; None if
    /// none came in WAKE.
    fn recv(&self, into: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            // SAFETY: into is writable for its length. MSG_TRUNC makes it
            // return the packet's whole length, though it writes no more than
            // that.
            let n = unsafe { libc::recv(self.0.as_raw_fd(), into.as_mut_ptr().cast(), into.len(), libc::MSG_TRUNC) };
            if let Ok(n) = usize::try_from(n) {
                return Ok(Some(n));
            }
            let e = last_error();
            match e.kind() {
                ErrorKind::Interrupted => {}
                ErrorKind::WouldBlock => return Ok(None),
                _ => return Err(e),
            }
        }
    }

    /// When the last packet came, by the kernel's clock rather than when it
    /// was read.
    fn stamp(&self) -> Duration {
        let mut at = libc::timeval { tv_sec: 0, tv_usec: 0 };
        // SAFETY: SIOCGSTAMP writes one struct timeval.
        let done = unsafe { libc::ioctl(self.0.as_raw_fd(), SIOCGSTAMP as _, &raw mut at) };
        match (done, u64::try_from(at.tv_sec), u32::try_from(at.tv_usec)) {
            (0, Ok(seconds), Ok(micros)) => Duration::new(seconds, micros.saturating_mul(1000)),
            _ => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
        }
    }

    /// How many packets the kernel had for it, and dropped, since it last asked.
    fn stats(&self) -> PacketStats {
        let mut stats = PacketStats::default();
        let mut length = libc::socklen_t::try_from(mem::size_of::<PacketStats>()).unwrap_or(0);
        // SAFETY: stats is a struct tpacket_stats of length bytes.
        unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_STATISTICS,
                std::ptr::from_mut(&mut stats).cast::<c_void>(),
                &raw mut length,
            );
        }
        stats
    }
}

/// What a capture got.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Captured {
    pub packets: u32,
    /// The kernel's count of what it dropped because the capture couldn't
    /// keep up.
    pub dropped: u32,
}

/// Captures what an interface sends and receives, to `out` as a pcap file,
/// until the time is up, it has max_packets or MAX_CAPTURE_BYTES, or
/// `closed` says the caller went.
pub fn capture(c: &Capture, out: &mut dyn Write, closed: &dyn Fn() -> bool) -> Result<Captured, Status> {
    let name = CString::new(c.interface.as_str()).map_err(|_| Status::invalid_argument("a NUL in the name"))?;
    let index = nix::net::if_::if_nametoindex(name.as_c_str())
        .map_err(|_| Status::invalid_argument(format!("there's no interface {}", c.interface)))?;
    let linktype = linktype(&c.interface)?;
    let socket = PacketSocket::open(index, &c.bpf).map_err(|e| match e.raw_os_error() {
        Some(libc::EINVAL) if !c.bpf.is_empty() => Status::invalid_argument(format!("the kernel refused the BPF: {e}")),
        Some(libc::EPERM) => Status::permission_denied(format!("an AF_PACKET socket: {e}")),
        _ => Status::unavailable(format!("an AF_PACKET socket on {}: {e}", c.interface)),
    })?;
    let gone = |e: io::Error| Status::aborted(e.to_string());
    let deadline = Instant::now() + c.duration;
    let snaplen = c.snaplen as usize;
    let mut pending = pcap_header(c.snaplen, linktype).to_vec();
    let mut flushed = Instant::now();
    let mut sent = 0;
    let mut got = Captured::default();
    // Room for the headers is_api_traffic looks at, whatever the snaplen.
    let mut packet = vec![0; snaplen.max(256)];
    while got.packets < c.max_packets && sent + pending.len() < MAX_CAPTURE_BYTES {
        if Instant::now() >= deadline || closed() {
            break;
        }
        if let Some(length) = socket.recv(&mut packet).map_err(|e| Status::unavailable(e.to_string()))? {
            let read = &packet[..length.min(packet.len())];
            if c.bpf.is_empty() && is_api_traffic(read, linktype) {
                continue;
            }
            pcap_record(&mut pending, socket.stamp(), &read[..read.len().min(snaplen)], length);
            got.packets += 1;
        }
        if pending.len() >= CHUNK || flushed.elapsed() >= FLUSH {
            out.write_all(&pending).map_err(gone)?;
            sent += pending.len();
            pending.clear();
            flushed = Instant::now();
        }
    }
    out.write_all(&pending).map_err(gone)?;
    out.flush().map_err(gone)?;
    got.dropped = socket.stats().drops;
    Ok(got)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::UdpSocket;

    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn takes_only_clean_absolute_paths() {
        assert_eq!(clean_path("/etc/hosts").unwrap(), Path::new("/etc/hosts"));
        assert_eq!(clean_path("//proc///cmdline/").unwrap(), Path::new("/proc/cmdline"));
        assert_eq!(clean_path("/").unwrap(), Path::new("/"));
        for bad in ["", "etc/hosts", "/etc/../var/lib/crucible/agent.key", "/./etc", "/etc/..", "/a\0b"] {
            assert_eq!(clean_path(bad).unwrap_err().code(), tonic::Code::InvalidArgument, "{bad:?}");
        }
        // Names with dots in them are names.
        assert!(clean_path("/var/lib/.hidden/..x").is_ok());
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crucible-debug-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_regular_files_and_nothing_else() {
        let dir = scratch("read");
        let file = dir.join("f");
        fs::write(&file, b"0123456789").unwrap();
        let read = |path: &Path, offset, limit| {
            let mut out = Vec::new();
            read_file(path, offset, limit, &mut out).map(|()| out)
        };
        assert_eq!(read(&file, 0, 0).unwrap(), b"0123456789");
        assert_eq!(read(&file, 3, 4).unwrap(), b"3456");
        assert_eq!(read(&file, 20, 0).unwrap(), b"");
        assert_eq!(read(&file, 0, MAX_READ + 1).unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(read(&dir.join("none"), 0, 0).unwrap_err().code(), tonic::Code::NotFound);
        assert_eq!(read(&dir, 0, 0).unwrap_err().code(), tonic::Code::InvalidArgument);
        // A FIFO would block its reader, and a device could do anything.
        let fifo = dir.join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert_eq!(read(&fifo, 0, 0).unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(read(Path::new("/dev/null"), 0, 0).unwrap_err().code(), tonic::Code::InvalidArgument);
        // A link to a file is that file.
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        assert_eq!(read(&dir.join("link"), 0, 2).unwrap(), b"01");
        // /proc says its files are empty.
        assert!(!read(Path::new("/proc/self/status"), 0, 0).unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn says_what_a_file_has_past_the_most_it_sends() {
        let dir = scratch("big");
        let file = dir.join("big");
        let f = File::create(&file).unwrap();
        f.set_len(MAX_READ + 1).unwrap();
        let mut out = Vec::new();
        let e = read_file(&file, 0, 0, &mut out).unwrap_err();
        assert_eq!(e.code(), tonic::Code::OutOfRange);
        assert!(e.message().contains(&format!("offset {MAX_READ}")), "{}", e.message());
        assert_eq!(out.len() as u64, MAX_READ);
        out.clear();
        read_file(&file, MAX_READ, 0, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lists_a_directory() {
        let dir = scratch("list");
        fs::write(dir.join("b"), b"abc").unwrap();
        fs::create_dir(dir.join("a")).unwrap();
        std::os::unix::fs::symlink("b", dir.join("c")).unwrap();
        nix::unistd::mkfifo(&dir.join("d"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let listed = list_directory(&dir).unwrap();
        assert!(!listed.truncated);
        let names: Vec<_> = listed.entries.iter().map(|e| (e.name.as_str(), e.r#type(), e.target.as_str())).collect();
        assert_eq!(
            names,
            [
                ("a", pb::FileType::Directory, ""),
                ("b", pb::FileType::File, ""),
                ("c", pb::FileType::Symlink, "b"),
                ("d", pb::FileType::Other, "")
            ]
        );
        assert_eq!(listed.entries[1].size, 3);
        assert_eq!(listed.entries[3].mode, 0o700);
        assert_eq!(list_directory(&dir.join("b")).unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(list_directory(&dir.join("none")).unwrap_err().code(), tonic::Code::NotFound);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bundle_holds_no_keys() {
        for path in BUNDLE_FILES.iter().copied().chain(CGROUP_FILES.iter().copied()) {
            let p = path.to_ascii_lowercase();
            for secret in [
                ".key",
                "pki",
                "kubeconfig",
                "/etc/kubernetes",
                "machine.json",
                "boot-key",
                "restore-keys",
                "recovery",
                "kubeadm.yaml",
                "token",
                "secret",
                "backup",
                "/proc/self/environ",
                "/proc/kcore",
            ] {
                assert!(!p.contains(secret), "{path} looks like it holds a key ({secret})");
            }
        }
    }

    fn unpack(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut tar = tar::Archive::new(GzDecoder::new(Cursor::new(archive)));
        tar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().to_string_lossy().into_owned();
                let mut content = Vec::new();
                e.read_to_end(&mut content).unwrap();
                (name, content)
            })
            .collect()
    }

    #[test]
    fn writes_a_bundle_with_a_manifest() {
        let mut bundle = Bundle::new(Vec::new(), SystemTime::now());
        bundle.add("status.txt", Ok(b"hostname: w1\n".to_vec())).unwrap();
        bundle.add("logs/kubelet.log", Ok(vec![b'x'; 200_000])).unwrap();
        bundle.add("files/proc/mdstat", Err("No such file or directory".into())).unwrap();
        let name = "files/sys/fs/cgroup/crucible/a-service-with-a-very-long-name-indeed/and-a-file-with-a-long-one.too";
        bundle.add(name, Ok(b"1\n".to_vec())).unwrap();
        let entries = unpack(&bundle.finish().unwrap());
        let names: Vec<_> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "crucible-support/status.txt",
                "crucible-support/logs/kubelet.log",
                &format!("crucible-support/{name}"),
                "crucible-support/MANIFEST"
            ]
        );
        assert_eq!(entries[1].1.len(), 200_000);
        let manifest = String::from_utf8(entries[3].1.clone()).unwrap();
        assert!(manifest.contains("status.txt\t13 bytes\n"), "{manifest}");
        assert!(manifest.contains("files/proc/mdstat\tleft out: No such file or directory\n"), "{manifest}");
        assert_eq!(bundle_name(Path::new("/proc/cmdline")), "files/proc/cmdline");
        // What's missing from the node is noted, not an error.
        assert!(bundle_file(Path::new("/proc/no-such-file")).unwrap_err().contains("No such file"));
    }

    fn request(interface: &str, duration_seconds: u32) -> pb::PacketCaptureRequest {
        pb::PacketCaptureRequest { interface: interface.into(), duration_seconds, ..Default::default() }
    }

    #[test]
    fn keeps_a_capture_within_its_limits() {
        let c = Capture::new(request("eth0", 30)).unwrap();
        assert_eq!((c.max_packets, c.snaplen, c.duration), (DEFAULT_PACKETS, MAX_SNAPLEN, Duration::from_secs(30)));
        let refused = |r: pb::PacketCaptureRequest| Capture::new(r).unwrap_err().code() == tonic::Code::InvalidArgument;
        assert!(refused(request("eth0", 0)));
        assert!(refused(request("eth0", MAX_DURATION + 1)));
        assert!(
            refused(request("", 1)) && refused(request("../eth0", 1)) && refused(request("a-name-much-too-long", 1))
        );
        assert!(refused(pb::PacketCaptureRequest { max_packets: MAX_PACKETS + 1, ..request("eth0", 1) }));
        assert!(refused(pb::PacketCaptureRequest { snaplen: MAX_SNAPLEN + 1, ..request("eth0", 1) }));
        let jump = pb::BpfInstruction { code: 0x15, jt: 256, jf: 0, k: 0 };
        assert!(refused(pb::PacketCaptureRequest { bpf: vec![jump], ..request("eth0", 1) }));
        let ret = pb::BpfInstruction { code: 6, jt: 0, jf: 0, k: 262_144 };
        let c = Capture::new(pb::PacketCaptureRequest { bpf: vec![ret], snaplen: 96, ..request("eth0", 1) }).unwrap();
        assert_eq!((c.bpf, c.snaplen), (vec![(6, 0, 0, 262_144)], 96));
    }

    #[test]
    fn writes_pcap() {
        let header = pcap_header(65535, LINKTYPE_ETHERNET);
        assert_eq!(&header[..8], &[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        assert_eq!(&header[8..16], &[0; 8]);
        assert_eq!(&header[16..], &[0xff, 0xff, 0, 0, 1, 0, 0, 0]);
        let mut record = Vec::new();
        pcap_record(&mut record, Duration::new(1_700_000_000, 123_456_789), b"abc", 1500);
        assert_eq!(&record[..4], &1_700_000_000u32.to_le_bytes());
        assert_eq!(&record[4..8], &123_456u32.to_le_bytes());
        assert_eq!(&record[8..12], &3u32.to_le_bytes());
        assert_eq!(&record[12..16], &1500u32.to_le_bytes());
        assert_eq!(&record[16..], b"abc");
    }

    /// An Ethernet frame with an IPv4 or IPv6 TCP header, from port `from` to
    /// port `to`, in a VLAN if `vlan`.
    fn frame(v6: bool, vlan: bool, protocol: u8, from: u16, to: u16) -> Vec<u8> {
        let mut f = vec![0; 12];
        if vlan {
            f.extend_from_slice(&[0x81, 0x00, 0, 7]);
        }
        if v6 {
            f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 20, protocol, 64]);
            f.extend_from_slice(&[0; 32]);
        } else {
            f.extend_from_slice(&[0x08, 0x00, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, protocol, 0, 0]);
            f.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        }
        f.extend_from_slice(&from.to_be_bytes());
        f.extend_from_slice(&to.to_be_bytes());
        f.extend_from_slice(&[0; 16]);
        f
    }

    #[test]
    fn tells_the_apis_own_traffic() {
        for v6 in [false, true] {
            for vlan in [false, true] {
                assert!(is_api_traffic(&frame(v6, vlan, 6, 51000, PORT), LINKTYPE_ETHERNET));
                assert!(is_api_traffic(&frame(v6, vlan, 6, PORT, 51000), LINKTYPE_ETHERNET));
                assert!(!is_api_traffic(&frame(v6, vlan, 6, 51000, 443), LINKTYPE_ETHERNET));
                // UDP on that port isn't the API.
                assert!(!is_api_traffic(&frame(v6, vlan, 17, 51000, PORT), LINKTYPE_ETHERNET));
            }
            // Without a link header.
            let ip = frame(v6, false, 6, 51000, PORT)[14..].to_vec();
            assert!(is_api_traffic(&ip, LINKTYPE_RAW));
        }
        // An ARP, and frames cut short.
        let mut arp = vec![0; 12];
        arp.extend_from_slice(&[0x08, 0x06, 0, 1]);
        assert!(!is_api_traffic(&arp, LINKTYPE_ETHERNET));
        let tcp = frame(false, false, 6, 51000, PORT);
        for cut in 0..36 {
            assert!(!is_api_traffic(&tcp[..cut], LINKTYPE_ETHERNET), "{cut}");
        }
        assert!(!is_api_traffic(&[], LINKTYPE_RAW));
    }

    /// A packet from lo, if this may open an AF_PACKET socket: it needs
    /// CAP_NET_RAW.
    #[test]
    fn captures_from_loopback() {
        // SAFETY: a plain system call.
        let probe = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if probe < 0 {
            eprintln!("skipped: no AF_PACKET socket: {}", last_error());
            return;
        }
        // SAFETY: just made.
        drop(unsafe { OwnedFd::from_raw_fd(probe) });
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = receiver.local_addr().unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        let noise = other.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let c = Capture {
            interface: "lo".into(),
            duration: Duration::from_secs(5),
            max_packets: 2,
            snaplen: 60,
            // Only UDP to the receiver, as tcpdump -ddd 'udp dst port <port>'
            // would have it without fragments: lo can carry others' packets.
            bpf: vec![
                (0x28, 0, 0, 12),
                (0x15, 0, 5, 0x0800),
                (0x30, 0, 0, 23),
                (0x15, 0, 3, 17),
                (0x28, 0, 0, 36),
                (0x15, 0, 1, u32::from(to.port())),
                (0x06, 0, 0, 262_144),
                (0x06, 0, 0, 0),
            ],
        };
        let sending = std::thread::spawn(move || {
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(50));
                sender.send_to(&[1; 100], noise).unwrap();
                sender.send_to(&[9; 200], to).unwrap();
            }
        });
        let mut out = Vec::new();
        let got = capture(&c, &mut out, &|| false).unwrap();
        sending.join().unwrap();
        assert_eq!(got.packets, 2);
        assert_eq!(&out[..4], &0xa1b2_c3d4u32.to_le_bytes());
        assert_eq!(&out[16..24], &[60, 0, 0, 0, 1, 0, 0, 0]);
        // The first record: 60 bytes kept, of 14 + 20 + 8 + 200.
        assert_eq!(&out[32..36], &60u32.to_le_bytes());
        assert_eq!(&out[36..40], &242u32.to_le_bytes());
        assert_eq!(&out[112..116], &242u32.to_le_bytes());
        assert_eq!(out.len(), 24 + 2 * (16 + 60));

        let refused = capture(&Capture { interface: "nonesuch0".into(), ..c.clone() }, &mut Vec::new(), &|| false);
        assert_eq!(refused.unwrap_err().code(), tonic::Code::InvalidArgument);
        // A caller that went ends it at once.
        let started = Instant::now();
        capture(&Capture { duration: Duration::from_secs(60), ..c }, &mut Vec::new(), &|| true).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
