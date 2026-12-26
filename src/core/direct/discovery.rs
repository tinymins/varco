//! Gather candidates on the same UDP sockets that subsequently carry QUIC.
//! No public directory or third-party STUN provider sees the session.
mod mapping;

use crate::credential::server_host;
use crate::proto::DirectAddress;
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::timeout;

pub(super) struct Discovery {
    pub(super) addresses: Vec<DirectAddress>,
    pub(super) symmetric: bool,
    _lease: Option<mapping::Lease>,
}

fn add(list: &mut Vec<DirectAddress>, addr: SocketAddr) {
    if !list.iter().any(|item| item.addr == addr) {
        list.push(DirectAddress {
            addr,
            proof: vec![],
        });
    }
}

pub(super) async fn gather(
    server: &str,
    v4: Option<&UdpSocket>,
    v6: Option<&UdpSocket>,
    cidr: Ipv4Net,
) -> Discovery {
    let host = server_host(server).unwrap_or("").trim_matches(['[', ']']);
    let (interfaces, resolved) = tokio::join!(
        tokio::task::spawn_blocking(netdev::get_interfaces),
        timeout(Duration::from_millis(700), lookup_host((host, 3478))),
    );
    let mut interfaces = interfaces.unwrap_or_default();
    interfaces.retain(|i| i.is_up() && !i.is_loopback() && !i.is_tun());
    interfaces.sort_by_key(|i| !i.default);
    let mut targets = Vec::new();
    if let Ok(Ok(answers)) = resolved {
        for addr in answers.filter(|a| !a.ip().is_unspecified() && !a.ip().is_multicast()) {
            if !targets.contains(&addr.ip()) {
                targets.push(addr.ip());
            }
        }
    }
    let (mut addresses, ipv6) =
        tokio::join!(probe(v4, &targets, false), probe(v6, &targets, true),);
    // Different observations prove that the mapping varies by destination.
    // One answer (or equal ports on a single host) does not prove a cone NAT.
    let symmetric = addresses.len() > 1;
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
        // Avoid changing the gateway for a local-only session or a host with
        // no public UDP observation. A private upstream address is not usable.
        if let Some(public) = addresses.iter().find_map(|c| match c.addr.ip() {
            IpAddr::V4(ip) if !ip.is_private() && !ip.is_loopback() && !c.proof.is_empty() => {
                Some(ip)
            }
            _ => None,
        }) {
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

async fn probe(socket: Option<&UdpSocket>, hosts: &[IpAddr], ipv6: bool) -> Vec<DirectAddress> {
    let Some(socket) = socket else { return vec![] };
    let mut targets = Vec::new();
    for &ip in hosts.iter().filter(|ip| ip.is_ipv6() == ipv6).take(2) {
        for port in [3478, 3479] {
            let mut request = rand::random::<[u8; 20]>();
            request[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
            targets.push((SocketAddr::new(ip, port), request));
        }
    }
    let mut found = Vec::new();
    let mut packet = [0u8; 512];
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
                    targets.swap_remove(index);
                    if !found
                        .iter()
                        .any(|c: &DirectAddress| c.addr == candidate.addr)
                    {
                        found.push(candidate);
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

// Binding Success from our relay (XOR-MAPPED-ADDRESS and address proof).
fn decode(packet: &[u8]) -> Option<DirectAddress> {
    let width = match packet.len() {
        60 => 4,
        72 => 16,
        _ => return None,
    };
    let end = 28 + width;
    if packet[..4] != [1, 1, 0, (packet.len() - 20) as u8]
        || packet[20..26]
            != [
                0,
                32,
                0,
                (4 + width) as u8,
                0,
                if width == 4 { 1 } else { 2 },
            ]
        || packet[end..end + 4] != [0xc0, 1, 0, 24]
    {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..width {
        bytes[i] = packet[28 + i] ^ packet[4 + i];
    }
    let ip = if width == 4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        IpAddr::V6(bytes.into())
    };
    Some(DirectAddress {
        addr: SocketAddr::new(ip, u16::from_be_bytes([packet[26], packet[27]]) ^ 0x2112),
        proof: packet[end + 4..].to_vec(),
    })
}
