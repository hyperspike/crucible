//! Finds the machine's address and its boot server with DHCP. The two may
//! come from different servers: the site's own gives out addresses, and
//! crucible's adds only where to boot from (proxyDHCP).
//!
//! The firmware asked the same before it fetched this installer, but has no
//! way to pass the answer on. The address isn't renewed, because an install
//! is over long before a lease is.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use crucible_net::Nic;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, SockaddrIn, bind, setsockopt, socket, sockopt};

use crate::Result;

/// How long to collect offers for. The boot server's may be the later one.
const COLLECT: Duration = Duration::from_secs(3);
const SERVER: (Ipv4Addr, u16) = (Ipv4Addr::BROADCAST, 67);
/// The vendor class of UEFI HTTP Boot on x86_64, which the boot server
/// answers, and that architecture's number.
const CLASS: &[u8] = b"HTTPClient:Arch:00016:UNDI:003001";
const ARCH: [u8; 2] = [0, 16];

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    /// Where the firmware was told to get the installer from.
    pub url: String,
}

/// Asks on one network card. None if there's no address or no boot server
/// on it.
pub fn ask(nic: &Nic) -> Result<Option<Lease>> {
    // Replies to different machines are all broadcast, so this tells ours.
    let mut id = [0; 4];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut id)?;
    let socket = open(&nic.name)?;

    socket.send_to(&message(DISCOVER, &id, &nic.mac, None), SERVER)?;
    let (mut address, mut url) = (None, None);
    collect(&socket, &id, &nic.mac, |reply| {
        if reply.kind == OFFER {
            if address.is_none() && !reply.address.is_unspecified() {
                address = reply.server.map(|server| (reply.address, server));
            }
            url = url.take().or_else(|| reply.url.clone());
        }
        false
    })?;
    let (Some(offer), Some(url)) = (address, url) else { return Ok(None) };

    socket.send_to(&message(REQUEST, &id, &nic.mac, Some(offer)), SERVER)?;
    let mut lease = None;
    collect(&socket, &id, &nic.mac, |reply| {
        if reply.kind == ACK && reply.server == Some(offer.1) {
            lease =
                Some(Lease { address: reply.address, prefix: reply.prefix, gateway: reply.gateway, url: url.clone() });
        }
        lease.is_some()
    })?;
    Ok(lease)
}

/// A socket on one card, which works before the card has an address.
fn open(nic: &str) -> Result<UdpSocket> {
    let s = socket(AddressFamily::Inet, SockType::Datagram, SockFlag::SOCK_CLOEXEC, None)?;
    setsockopt(&s, sockopt::ReuseAddr, &true)?;
    setsockopt(&s, sockopt::Broadcast, &true)?;
    setsockopt(&s, sockopt::BindToDevice, &nic.into())?;
    bind(std::os::fd::AsRawFd::as_raw_fd(&s.as_fd()), &SockaddrIn::new(0, 0, 0, 0, 68))?;
    Ok(UdpSocket::from(s))
}

/// Hands over the replies to us until one is enough or the time is up.
fn collect(socket: &UdpSocket, id: &[u8; 4], mac: &[u8; 6], mut enough: impl FnMut(&Reply) -> bool) -> Result<()> {
    let deadline = Instant::now() + COLLECT;
    let mut packet = [0; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        socket.set_read_timeout(Some(left))?;
        match socket.recv(&mut packet) {
            Ok(n) => {
                if Reply::parse(&packet[..n], id, mac).is_some_and(|r| enough(&r)) {
                    return Ok(());
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

const COOKIE: [u8; 4] = [99, 130, 83, 99];

fn message(kind: u8, id: &[u8; 4], mac: &[u8; 6], offer: Option<(Ipv4Addr, Ipv4Addr)>) -> Vec<u8> {
    let mut m = vec![0; 236];
    m[..4].copy_from_slice(&[1, 1, 6, 0]);
    m[4..8].copy_from_slice(id);
    // Ask for broadcast replies: we have no address to send one to.
    m[10] = 0x80;
    m[28..34].copy_from_slice(mac);
    m.extend(COOKIE);
    let mut option = |code: u8, value: &[u8]| {
        m.extend([code, value.len() as u8]);
        m.extend(value);
    };
    option(53, &[kind]);
    // The subnet mask, the router, the vendor class and the boot file.
    option(55, &[1, 3, 60, 67]);
    option(60, CLASS);
    option(93, &ARCH);
    if let Some((address, server)) = offer {
        option(50, &address.octets());
        option(54, &server.octets());
    }
    m.push(255);
    // Some relays drop anything shorter than BOOTP's minimum.
    m.resize(m.len().max(300), 0);
    m
}

#[derive(Debug, PartialEq, Eq)]
struct Reply {
    kind: u8,
    address: Ipv4Addr,
    server: Option<Ipv4Addr>,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    url: Option<String>,
}

impl Reply {
    /// None if it isn't a well-formed reply to us.
    fn parse(m: &[u8], id: &[u8; 4], mac: &[u8; 6]) -> Option<Self> {
        if m.first()? != &2 || m.get(4..8)? != id || m.get(28..34)? != mac || m.get(236..240)? != COOKIE {
            return None;
        }
        let ip = |b: &[u8]| <[u8; 4]>::try_from(b.get(..4)?).ok().map(Ipv4Addr::from);
        let mut reply = Self { kind: 0, address: ip(&m[16..])?, server: None, prefix: 24, gateway: None, url: None };
        let (mut class, mut file) = (&[][..], None);
        let mut rest = &m[240..];
        while let [code, tail @ ..] = rest {
            match code {
                0 => {
                    rest = tail;
                    continue;
                }
                255 => break,
                _ => {}
            }
            let (length, tail) = tail.split_first()?;
            let value = tail.get(..usize::from(*length))?;
            rest = &tail[value.len()..];
            match code {
                1 => {
                    let mask = u32::from(ip(value)?);
                    if mask.leading_ones() + mask.trailing_zeros() != 32 {
                        return None;
                    }
                    reply.prefix = mask.leading_ones() as u8;
                }
                3 => reply.gateway = ip(value),
                53 => reply.kind = *value.first()?,
                54 => reply.server = ip(value),
                60 => class = value,
                67 => file = std::str::from_utf8(value).ok(),
                _ => {}
            }
        }
        // Without this class it's the boot file of some other PXE server.
        if class.starts_with(b"HTTPClient") {
            reply.url = file.map(|f| f.trim_end_matches('\0').to_string());
        }
        Some(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 4] = [1, 2, 3, 4];
    const MAC: [u8; 6] = [0x52, 0x54, 0, 9, 0, 1];

    fn reply(address: [u8; 4], options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut m = message(OFFER, &ID, &MAC, None);
        m.truncate(240);
        m[0] = 2;
        m[16..20].copy_from_slice(&address);
        for (code, value) in options {
            m.extend([*code, value.len() as u8]);
            m.extend(*value);
        }
        m.push(255);
        m
    }

    #[test]
    fn reads_an_address_and_a_boot_server() {
        let site = reply(
            [10, 9, 0, 50],
            &[(53, &[OFFER]), (54, &[10, 9, 0, 1]), (1, &[255, 255, 254, 0]), (3, &[10, 9, 0, 1])],
        );
        let site = Reply::parse(&site, &ID, &MAC).unwrap();
        assert_eq!((site.kind, site.prefix, site.url), (OFFER, 23, None));
        assert_eq!(site.address, Ipv4Addr::new(10, 9, 0, 50));
        assert_eq!(site.gateway, site.server);

        let boot = reply([0; 4], &[(53, &[OFFER]), (60, b"HTTPClient"), (0, &[]), (67, b"http://10.9.0.2/x")]);
        let boot = Reply::parse(&boot, &ID, &MAC);
        // A zero-length pad option above is two pad bytes.
        assert_eq!(boot.unwrap().url.as_deref(), Some("http://10.9.0.2/x"));
    }

    #[test]
    fn ignores_other_boot_servers_and_machines() {
        let pxe = reply([0; 4], &[(53, &[OFFER]), (60, b"PXEClient"), (67, b"pxelinux.0")]);
        assert_eq!(Reply::parse(&pxe, &ID, &MAC).unwrap().url, None);
        assert!(Reply::parse(&pxe, &[0; 4], &MAC).is_none());
        assert!(Reply::parse(&pxe, &ID, &[0; 6]).is_none());
        assert!(Reply::parse(&message(DISCOVER, &ID, &MAC, None), &ID, &MAC).is_none(), "another client's request");
    }

    #[test]
    fn refuses_malformed_replies() {
        let good = reply([10, 9, 0, 50], &[(53, &[OFFER]), (1, &[255, 255, 255, 0])]);
        for n in 0..good.len() - 1 {
            // Cut off between two options it's only a shorter message.
            let _ = Reply::parse(&good[..n], &ID, &MAC);
        }
        assert!(Reply::parse(&good[..good.len() - 2], &ID, &MAC).is_none());
        assert!(Reply::parse(&reply([0; 4], &[(1, &[255, 0, 255, 0])]), &ID, &MAC).is_none());
        assert!(Reply::parse(&reply([0; 4], &[(1, &[255])]), &ID, &MAC).is_none());
    }
}
