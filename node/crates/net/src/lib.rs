//! Names and configures the node's network interfaces over netlink.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::address::{AddressAttribute, AddressHeaderFlags, AddressMessage};
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};
use rtnetlink::packet_route::route::{RouteAttribute, RouteProtocol};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use crucible_config::{Interface, Network, Result};

/// How long a NIC may take to appear.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Linux's number for it.
const EADDRNOTAVAIL: i32 = 99;

/// Gives the network cards what the config says, and takes away what another
/// config gave them: a node may have to try more than one to open /var.
pub fn configure(network: &Network) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let lo = find(&handle, |l| name(l) == Some("lo")).await?.ok_or("no loopback interface")?;
        handle.link().set(LinkUnspec::new_with_index(lo.header.index).up().build()).execute().await?;
        let changed = remove_others(&handle, network).await?;
        for interface in &network.interfaces {
            configure_one(&handle, interface, &changed).await.map_err(|e| format!("{}: {e}", interface.name))?;
        }
        Ok(())
    })
}

/// A network card.
#[derive(Debug, Clone)]
pub struct Nic {
    pub name: String,
    pub mac: [u8; 6],
}

/// Brings every network card up, so it can be asked what it's connected to,
/// and returns them in the kernel's order.
pub fn bring_up() -> Result<Vec<Nic>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let mut links = handle.link().get().execute();
        let mut nics = Vec::new();
        while let Some(link) = links.try_next().await? {
            let mac = link.attributes.iter().find_map(|a| match a {
                LinkAttribute::PermAddress(m) => <[u8; 6]>::try_from(m.as_slice()).ok(),
                _ => None,
            });
            if let (Some(name), Some(mac)) = (name(&link), mac) {
                nics.push(Nic { name: name.into(), mac });
                let up = LinkUnspec::new_with_index(link.header.index).up().build();
                handle.link().set(up).execute().await?;
            }
        }
        Ok(nics)
    })
}

/// Removes the addresses that aren't in the config from every network card,
/// and returns the cards that had any. The links stay up: a switch can take
/// half a minute to let a port talk again.
async fn remove_others(handle: &Handle, network: &Network) -> Result<Vec<u32>> {
    let mut wanted = HashMap::new();
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await? {
        if link.attributes.iter().any(|a| matches!(a, LinkAttribute::PermAddress(_))) {
            let interface = network.interfaces.iter().find(|i| parse_mac(&i.mac).is_ok_and(|mac| has_mac(&link, &mac)));
            let addresses = interface.map(|i| i.addresses.as_slice()).unwrap_or_default();
            wanted.insert(link.header.index, addresses.iter().map(|a| (a.address, a.prefix)).collect::<Vec<_>>());
        }
    }
    let mut others = Vec::new();
    let mut addresses = handle.address().get().execute();
    while let Some(address) = addresses.try_next().await? {
        if wanted.get(&address.header.index).is_some_and(|wanted| is_left_over(&address, wanted)) {
            others.push(address);
        }
    }
    let mut changed = Vec::new();
    for address in others {
        changed.push(address.header.index);
        // One may have gone with another of its subnet.
        match handle.address().del(address).execute().await {
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -EADDRNOTAVAIL => {}
            result => result?,
        }
    }
    Ok(changed)
}

/// Whether some config gave a network card this address, and not this one.
/// The kernel makes the link-local ones, and those that a router announces
/// aren't permanent.
fn is_left_over(address: &AddressMessage, wanted: &[(IpAddr, u8)]) -> bool {
    let local = address.attributes.iter().find_map(|a| match a {
        AddressAttribute::Local(ip) => Some(*ip),
        _ => None,
    });
    let ip = local.or_else(|| {
        address.attributes.iter().find_map(|a| match a {
            AddressAttribute::Address(ip) => Some(*ip),
            _ => None,
        })
    });
    let Some(ip) = ip else { return false };
    address.header.flags.contains(AddressHeaderFlags::Permanent)
        && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
        && !wanted.contains(&(ip, address.header.prefix_len))
}

/// Removes the default routes that a config gave a network card.
async fn remove_gateways(handle: &Handle, index: u32) -> Result<()> {
    let all = [
        RouteMessageBuilder::<std::net::Ipv4Addr>::new().build(),
        RouteMessageBuilder::<std::net::Ipv6Addr>::new().build(),
    ];
    for family in all {
        let mut found = Vec::new();
        let mut routes = handle.route().get(family).execute();
        while let Some(route) = routes.try_next().await? {
            if route.header.destination_prefix_length == 0
                && route.header.protocol == RouteProtocol::Static
                && route.attributes.contains(&RouteAttribute::Oif(index))
            {
                found.push(route);
            }
        }
        for route in found {
            handle.route().del(route).execute().await?;
        }
    }
    Ok(())
}

async fn configure_one(handle: &Handle, want: &Interface, changed: &[u32]) -> Result<()> {
    let mac = parse_mac(&want.mac)?;
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let link = loop {
        // The permanent MAC, which only hardware has: a bond or a VLAN
        // takes on the current MAC of the NIC under it.
        if let Some(link) = find(handle, |l| has_mac(l, &mac)).await? {
            break link;
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!("no NIC has the MAC {}", want.mac).into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let index = link.header.index;
    if name(&link) != Some(&want.name) {
        // The kernel renames an interface only while it's down.
        handle.link().set(LinkUnspec::new_with_index(index).down().build()).execute().await?;
        handle.link().set(LinkUnspec::new_with_index(index).name(want.name.clone()).build()).execute().await?;
    }
    let changed = changed.contains(&index);
    if changed {
        remove_gateways(handle, index).await?;
    }
    // Ethernet's default, if another config may have set one.
    if let Some(mtu) = want.mtu.or(changed.then_some(1500)) {
        handle.link().set(LinkUnspec::new_with_index(index).mtu(mtu).build()).execute().await?;
    }
    handle.link().set(LinkUnspec::new_with_index(index).up().build()).execute().await?;
    for a in &want.addresses {
        // replace, so the agent can do this again after it restarts.
        handle.address().add(index, a.address, a.prefix).replace().execute().await?;
    }
    if let Some(gateway) = want.gateway {
        let route = match gateway {
            IpAddr::V4(g) => {
                RouteMessageBuilder::<std::net::Ipv4Addr>::new().gateway(g).output_interface(index).build()
            }
            IpAddr::V6(g) => {
                RouteMessageBuilder::<std::net::Ipv6Addr>::new().gateway(g).output_interface(index).build()
            }
        };
        handle.route().add(route).replace().execute().await?;
    }
    Ok(())
}

async fn find(handle: &Handle, matches: impl Fn(&LinkMessage) -> bool) -> Result<Option<LinkMessage>> {
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await? {
        if matches(&link) {
            return Ok(Some(link));
        }
    }
    Ok(None)
}

fn name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|a| match a {
        LinkAttribute::IfName(n) => Some(n.as_str()),
        _ => None,
    })
}

fn has_mac(link: &LinkMessage, mac: &[u8]) -> bool {
    link.attributes.iter().any(|a| matches!(a, LinkAttribute::PermAddress(m) if m == mac))
}

fn parse_mac(s: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = s
        .split(':')
        .map(|b| if b.len() == 2 { u8::from_str_radix(b, 16).ok() } else { None })
        .collect::<Option<_>>()
        .unwrap_or_default();
    if bytes.len() != 6 {
        return Err(format!("{s:?} isn't a MAC address").into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_a_config_gave_is_left_over() {
        let left = |ip: &str, permanent: bool| {
            let mut address = AddressMessage::default();
            address.header.prefix_len = 24;
            if permanent {
                address.header.flags = AddressHeaderFlags::Permanent;
            }
            address.attributes.push(AddressAttribute::Address(ip.parse().unwrap()));
            is_left_over(&address, &[("10.0.0.5".parse().unwrap(), 24), ("10.0.0.6".parse().unwrap(), 16)])
        };
        assert!(!left("10.0.0.5", true));
        assert!(left("10.0.0.6", true), "another prefix");
        assert!(left("10.0.0.7", true));
        assert!(left("fd00::1", true));
        assert!(!left("fe80::1", true));
        assert!(!left("2001:db8::1", false), "a router announced it");
    }

    #[test]
    fn macs() {
        assert_eq!(parse_mac("52:54:00:AB:cd:01").unwrap(), [0x52, 0x54, 0, 0xab, 0xcd, 1]);
        for bad in ["", "52:54:00:ab:cd", "52:54:00:ab:cd:01:02", "52:54:00:ab:cd:g1", "5:254:00:ab:cd:01"] {
            assert!(parse_mac(bad).is_err(), "{bad}");
        }
    }
}
