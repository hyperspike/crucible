//! Names and configures the node's network interfaces over netlink.

use std::net::IpAddr;
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use crucible_config::{Interface, Network, Result};

/// How long a NIC may take to appear.
const TIMEOUT: Duration = Duration::from_secs(60);

pub fn configure(network: &Network) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let lo = find(&handle, |l| name(l) == Some("lo")).await?.ok_or("no loopback interface")?;
        handle.link().set(LinkUnspec::new_with_index(lo.header.index).up().build()).execute().await?;
        for interface in &network.interfaces {
            configure_one(&handle, interface).await.map_err(|e| format!("{}: {e}", interface.name))?;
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

async fn configure_one(handle: &Handle, want: &Interface) -> Result<()> {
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
    if let Some(mtu) = want.mtu {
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
    fn macs() {
        assert_eq!(parse_mac("52:54:00:AB:cd:01").unwrap(), [0x52, 0x54, 0, 0xab, 0xcd, 1]);
        for bad in ["", "52:54:00:ab:cd", "52:54:00:ab:cd:01:02", "52:54:00:ab:cd:g1", "5:254:00:ab:cd:01"] {
            assert!(parse_mac(bad).is_err(), "{bad}");
        }
    }
}
