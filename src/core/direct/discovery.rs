//! Gather candidates on the same UDP sockets that subsequently carry QUIC.
//! Public STUN sees only a Binding request with a random transaction ID.
mod mapping;

use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

const SERVERS: [&str; 3] = ["stun.miwifi.com", "stun.chat.bilibili.com", "stun.hitv.com"];

pub(super) struct Discovery {
    pub(super) addresses: Vec<SocketAddr>,
    pub(super) symmetric: bool,
    _lease: Option<mapping::Lease>,
}

fn add(list: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !list.contains(&addr) {
        list.push(addr);
    }
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            (1..224).contains(&first)
                && !(first == 100 && (64..128).contains(&second))
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
        }
        IpAddr::V6(ip) => ip.segments()[0] >> 13 == 1,
    }
}

// Resolve independently and keep one endpoint per address family per provider.
async fn resolve() -> Vec<SocketAddr> {
    let mut lookups = JoinSet::new();
    for host in SERVERS {
        lookups.spawn(lookup_host((host, 3478)));
    }
    let mut servers = Vec::new();
    let _ = timeout(Duration::from_millis(500), async {
        while let Some(result) = lookups.join_next().await {
            let Ok(Ok(answers)) = result else { continue };
            let mut families = [false; 2];
            for addr in answers.filter(|a| public(a.ip())) {
                let have = &mut families[usize::from(addr.is_ipv6())];
                if !*have {
                    add(&mut servers, addr);
                    *have = true;
                }
            }
        }
    })
    .await;
    servers
}

fn interfaces() -> Vec<netdev::Interface> {
    let mut interfaces = netdev::get_interfaces();
    interfaces.retain(|i| i.is_up() && !i.is_loopback() && !i.is_tun());
    // A proxy may own the default route. Prefer the physical uplink before
    // the candidate limit can crowd it out with virtual adapters.
    interfaces.sort_by_cached_key(|i| (!i.is_physical(), i.gateway.is_none(), !i.default));
    interfaces
}

pub(super) async fn gather(
    public_stun: bool,
    v4: Option<&UdpSocket>,
    v6: Option<&UdpSocket>,
    cidr: Ipv4Net,
) -> Discovery {
    let (interfaces, (mut addresses, ipv6)) =
        tokio::join!(tokio::task::spawn_blocking(interfaces), async {
            if !public_stun {
                return (vec![], vec![]);
            }
            let servers = resolve().await;
            tokio::join!(probe(v4, &servers, false), probe(v6, &servers, true))
        });
    let interfaces = interfaces.unwrap_or_default();
    // One mapping does not prove a cone NAT. Distinct mappings require
    // additional time to learn the actual port from authenticated peer probes.
    let symmetric = addresses.len() > 1;
    let observed = addresses.first().map(SocketAddr::ip);
    addresses.extend(ipv6);
    let mut lease = None;
    if let Some(port) = v4.and_then(|s| s.local_addr().ok()).map(|a| a.port()) {
        for iface in &interfaces {
            for ip in iface.ipv4_addrs() {
                if (ip.is_private() || iface.global_ipv4_addrs().contains(&ip))
                    && !cidr.contains(&ip)
                {
                    add(&mut addresses, (ip, port).into());
                }
            }
        }
        if let Some(IpAddr::V4(public)) = observed {
            if let Some(router) = interfaces
                .iter()
                .filter(|i| i.default)
                .filter_map(|i| i.gateway.as_ref())
                .flat_map(|g| &g.ipv4)
                .find(|ip| ip.is_private() && !cidr.contains(*ip))
            {
                if let Some((external, guard)) = mapping::open(*router, port, public).await {
                    add(&mut addresses, (public, external).into());
                    lease = Some(guard);
                }
            }
        }
    }
    if let Some(port) = v6.and_then(|s| s.local_addr().ok()).map(|a| a.port()) {
        for ip in interfaces.iter().flat_map(|i| i.global_ipv6_addrs()) {
            add(&mut addresses, (ip, port).into());
        }
    }
    addresses.truncate(8);
    Discovery {
        addresses,
        symmetric,
        _lease: lease,
    }
}

async fn probe(socket: Option<&UdpSocket>, servers: &[SocketAddr], ipv6: bool) -> Vec<SocketAddr> {
    let Some(socket) = socket else { return vec![] };
    let mut targets = Vec::new();
    for &addr in servers.iter().filter(|addr| addr.is_ipv6() == ipv6) {
        let mut request = rand::random::<[u8; 20]>();
        request[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        targets.push((addr, request));
    }
    let mut found = Vec::new();
    let mut packet = [0u8; 1500];
    for wait in [180, 350] {
        for (addr, request) in &targets {
            let _ = socket.send_to(request, *addr).await;
        }
        let _ = timeout(Duration::from_millis(wait), async {
            while !targets.is_empty() {
                let Ok((n, from)) = socket.recv_from(&mut packet).await else {
                    break;
                };
                let Some(index) = targets.iter().position(|(addr, req)| {
                    *addr == from && n >= 20 && packet[4..20] == req[4..20]
                }) else {
                    continue;
                };
                if let Some(candidate) = decode(&packet[..n]) {
                    if candidate.is_ipv6() == ipv6 && public(candidate.ip()) {
                        targets.swap_remove(index);
                        add(&mut found, candidate);
                    }
                }
            }
        })
        .await;
        if targets.is_empty() {
            break;
        }
    }
    found
}

// RFC 8489 Binding Success. The transaction ID and cookie have already been
// matched against the request to the source endpoint. Attribute lengths omit
// padding, but the enclosing message length includes it.
fn decode(packet: &[u8]) -> Option<SocketAddr> {
    let mut attrs = packet.get(20..)?;
    if packet[..2] != [1, 1]
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != attrs.len()
    {
        return None;
    }
    let mut mapped = None;
    while !attrs.is_empty() {
        let header = attrs.get(..4)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let value = attrs.get(4..4 + len)?;
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
        if kind != 0x0020 {
            continue;
        }
        let width = match (value.get(1)?, len) {
            (1, 8) => 4,
            (2, 20) => 16,
            _ => return None,
        };
        let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
        if port == 0 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..width {
            bytes[i] = value[4 + i] ^ packet[4 + i];
        }
        let ip = if width == 4 {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            IpAddr::V6(bytes.into())
        };
        mapped.get_or_insert(SocketAddr::new(ip, port));
    }
    mapped
}
