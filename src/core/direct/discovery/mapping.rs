//! Short leases only. Dropping the last owner wakes the renewal task so a
//! normal shutdown releases the mapping, and crashes leave no permanent rule.
use igd_next::aio::tokio::{search_gateway, Tokio};
use igd_next::aio::Gateway;
use igd_next::{PortMappingProtocol::UDP, SearchOptions};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

const LIFETIME: u32 = 300;
pub(in crate::core::direct) struct Lease {
    _stop: oneshot::Sender<()>,
}

enum Mapping {
    Pmp(UdpSocket),
    Upnp(Box<Gateway<Tokio>>),
}

impl Mapping {
    async fn request(&self, local: SocketAddr, external: u16, lifetime: u32) -> Option<(u16, u32)> {
        match self {
            Self::Pmp(socket) => {
                let mut request = [0u8; 12];
                request[1] = 1;
                request[4..6].copy_from_slice(&local.port().to_be_bytes());
                if lifetime != 0 {
                    request[6..8].copy_from_slice(&external.to_be_bytes());
                }
                request[8..].copy_from_slice(&lifetime.to_be_bytes());
                let reply = pmp::<16>(socket, &request).await?;
                if reply[8..10] != request[4..6] {
                    return None;
                }
                Some((
                    u16::from_be_bytes([reply[10], reply[11]]),
                    u32::from_be_bytes(reply[12..].try_into().ok()?),
                ))
            }
            Self::Upnp(gateway) => {
                if lifetime == 0 {
                    gateway.remove_port(UDP, external).await.ok()?;
                } else {
                    gateway
                        .add_port(UDP, external, local, lifetime, "Varco")
                        .await
                        .ok()?;
                }
                Some((external, lifetime))
            }
        }
    }
}

// NAT-PMP (RFC 6886). A connected socket only accepts the selected gateway.
async fn pmp<const N: usize>(socket: &UdpSocket, request: &[u8]) -> Option<[u8; N]> {
    let mut reply = [0u8; N];
    socket.send(request).await.ok()?;
    let size = timeout(Duration::from_millis(240), socket.recv(&mut reply))
        .await
        .ok()?
        .ok()?;
    (size == N && reply[..4] == [0, request[1] | 128, 0, 0]).then_some(reply)
}

pub(super) async fn open(router: Ipv4Addr, port: u16, public: Ipv4Addr) -> Option<(u16, Lease)> {
    timeout(Duration::from_millis(1050), async {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        socket.connect((router, 5351)).await.ok()?;
        let mut local = socket.local_addr().ok()?;
        if local.ip() == public {
            return None;
        }
        local.set_port(port);
        let reply = pmp::<12>(&socket, &[0, 0]).await;
        if reply.is_some_and(|r| r[8..12] == public.octets()) {
            if let Some(lease) = start(Mapping::Pmp(socket), local).await {
                return Some(lease);
            }
        }
        let mut options = SearchOptions::default();
        options.bind_addr = (local.ip(), 0).into();
        let gateway = search_gateway(options).await.ok()?;
        if gateway.addr.ip() != router
            || gateway.get_external_ip().await.ok()? != IpAddr::V4(public)
        {
            return None;
        }
        start(Mapping::Upnp(Box::new(gateway)), local).await
    })
    .await
    .ok()?
}

async fn start(mapping: Mapping, local: SocketAddr) -> Option<(u16, Lease)> {
    let (external, mut lifetime) = mapping.request(local, local.port(), LIFETIME).await?;
    if external == 0 || lifetime == 0 {
        return None;
    }
    let (stop, mut stopped) = oneshot::channel();
    tokio::spawn(async move {
        let mut current = external;
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = sleep(Duration::from_secs(u64::from(lifetime.clamp(2,LIFETIME))/2)) => {}
            }
            match timeout(
                Duration::from_secs(3),
                mapping.request(local, current, LIFETIME),
            )
            .await
            {
                Ok(Some((next, seconds))) if seconds > 0 => {
                    current = next;
                    if current != external {
                        break;
                    }
                    lifetime = seconds;
                }
                _ => break,
            }
        }
        let _ = timeout(Duration::from_secs(2), mapping.request(local, current, 0)).await;
    });
    Some((external, Lease { _stop: stop }))
}
