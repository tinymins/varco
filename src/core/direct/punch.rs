//! Authenticated UDP checks and QUIC on the very same port. Only the
//! initiator nominates a path, so simultaneous IPv4/IPv6 successes agree.
use super::discovery::{self, Discovery};
use super::Candidates;
use crate::proto::Direct;
use crate::tls;
use ipnet::Ipv4Net;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, TransportConfig};
use ring::hmac;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

pub(super) struct Attempt {
    pub public_stun: bool,
    pub cidr: Ipv4Net,
    pub peer: Ipv4Addr,
    pub id: u64,
    pub initiator: bool,
    pub key: [u8; 32],
}

pub(super) struct Path {
    pub connection: Connection,
    _endpoint: Endpoint,
    _discovery: Discovery,
}

impl Attempt {
    pub(super) async fn open(
        self,
        signals: mpsc::Sender<Direct>,
        candidates: oneshot::Receiver<Candidates>,
    ) -> Result<Path, &'static str> {
        let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok();
        let v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
        if v4.is_none() && v6.is_none() {
            return Err("无法绑定 UDP 端口");
        }
        let mut discovery =
            discovery::gather(self.public_stun, v4.as_ref(), v6.as_ref(), self.cidr).await;
        let identity = tls::generate_identity().map_err(|_| "无法创建直连身份")?;
        signals
            .send(Direct::Candidates {
                peer: self.peer,
                id: self.id,
                addresses: std::mem::take(&mut discovery.addresses),
                pin: identity.pin,
            })
            .await
            .map_err(|_| "会话结束")?;
        let remote = candidates.await.map_err(|_| "未收到对端地址")?;
        let mut targets = remote.addresses;
        targets.retain(|a| {
            if a.is_ipv4() {
                v4.is_some()
            } else {
                v6.is_some()
            }
        });
        if targets.is_empty() {
            return Err("无可用候选地址");
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let probe = probe(
            v4.as_ref(),
            v6.as_ref(),
            &mut targets,
            &key,
            self.initiator,
            self.cidr,
        );
        let (wait, failed) = if discovery.symmetric {
            (6, "端口映射随目标变化，打洞超时")
        } else {
            (4, "UDP 探测超时")
        };
        let addr = tokio::time::timeout(Duration::from_secs(wait), probe)
            .await
            .map_err(|_| failed)?;
        let socket = if addr.is_ipv4() { v4 } else { v6 };
        let socket = socket.ok_or("UDP 地址族不可用")?;
        let (connection, endpoint) = tokio::time::timeout(
            Duration::from_secs(4),
            connect(socket, addr, self.initiator, identity, remote.pin, &key),
        )
        .await
        .map_err(|_| "QUIC 握手超时")?
        .map_err(|error| {
            tracing::debug!(%error,"QUIC authentication failed");
            "QUIC 身份认证失败"
        })?;
        Ok(Path {
            connection,
            _endpoint: endpoint,
            _discovery: discovery,
        })
    }
}

const CHECK: u8 = 1;
const ANSWER: u8 = 2;
const NOMINATE: u8 = 3;

fn message(key: &hmac::Key, role: bool, kind: u8) -> [u8; 34] {
    let mut msg = [0; 34];
    msg[0] = u8::from(role);
    msg[1] = kind;
    let tag = hmac::sign(key, &msg[..2]);
    msg[2..].copy_from_slice(tag.as_ref());
    msg
}

async fn receive(socket: Option<&UdpSocket>, buf: &mut [u8]) -> (usize, SocketAddr) {
    if let Some(socket) = socket {
        match socket.recv_from(buf).await {
            Ok(result) => return result,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    std::future::pending().await
}

fn routed_private(addr: SocketAddr, cidr: Ipv4Net) -> bool {
    matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private()
        && !cidr.contains(&ip) && ip.octets()[3] != 255 && addr.port() >= 32768)
}

async fn probe(
    v4: Option<&UdpSocket>,
    v6: Option<&UdpSocket>,
    targets: &mut Vec<SocketAddr>,
    key: &hmac::Key,
    initiator: bool,
    cidr: Ipv4Net,
) -> SocketAddr {
    // Every offer has an independent key. Checks from our own socket cannot
    // count as a response. A peer's observed port can differ from its STUN port.
    let check = message(key, initiator, CHECK);
    let ack = message(key, initiator, ANSWER);
    let nominate = message(key, initiator, NOMINATE);
    let allow_private_mapping = targets.iter().any(|&addr| routed_private(addr, cidr));
    let mut learned = None;
    let mut interval = tokio::time::interval(Duration::from_millis(50));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut round = 0;
    let mut buf4 = [0u8; 128];
    let mut buf6 = [0u8; 128];
    loop {
        let (n, addr, buf) = tokio::select! {
            _ = interval.tick() => {
                for &to in targets.iter() {
                    // Try routed LANs first. Space a few retries over 1.6 s
                    // in case the other side receives its candidates late.
                    let send = match to.ip() {
                        IpAddr::V4(ip) if ip.is_private() => matches!(round, 0 | 1 | 3 | 8 | 16 | 32),
                        IpAddr::V6(_) => round >= 1,
                        _ => round >= 2,
                    };
                    if send {
                        if let Some(socket) = if to.is_ipv4() {v4} else {v6} {
                            let _ = socket.send_to(&check,to).await;
                        }
                    }
                }
                round += 1;
                continue;
            },
            (n,from) = receive(v4,&mut buf4) => (n,from,&buf4),
            (n,from) = receive(v6,&mut buf6) => (n,from,&buf6),
        };
        if n != check.len()
            || buf[0] != u8::from(!initiator)
            || hmac::verify(key, &buf[..2], &buf[2..n]).is_err()
        {
            continue;
        }
        // A routed LAN can rewrite both IP and port. Only an authenticated
        // check can introduce one extra exact endpoint for this offer.
        let private = matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private());
        let new_mapping = private && !targets.contains(&addr);
        if new_mapping {
            if buf[1] != CHECK
                || !allow_private_mapping
                || learned.is_some()
                || !routed_private(addr, cidr)
                || targets.len() >= 16
            {
                continue;
            }
            learned = Some(addr);
        } else if !private && !targets.iter().any(|t| t.ip() == addr.ip()) {
            continue;
        }
        let Some(socket) = (if addr.is_ipv4() { v4 } else { v6 }) else {
            continue;
        };
        match buf[1] {
            CHECK => {
                // Either role may be behind a translating router. Probe the
                // observed endpoint once before replying, even on a late check.
                if new_mapping || (initiator && private && learned != Some(addr)) {
                    let _ = socket.send_to(&check, addr).await;
                }
                let _ = socket.send_to(&ack, addr).await;
                if !targets.contains(&addr) && targets.len() < 16 {
                    targets.push(addr);
                }
            }
            ANSWER if initiator => {
                for _ in 0..3 {
                    let _ = socket.send_to(&nominate, addr).await;
                }
                return addr;
            }
            NOMINATE if !initiator => return addr,
            _ => {}
        }
    }
}

async fn connect(
    socket: UdpSocket,
    addr: SocketAddr,
    initiator: bool,
    identity: tls::Identity,
    pin: [u8; 32],
    key: &hmac::Key,
) -> anyhow::Result<(Connection, Endpoint)> {
    let mut transport = TransportConfig::default();
    transport
        .keep_alive_interval(Some(Duration::from_millis(500)))
        .max_idle_timeout(Some(Duration::from_secs(2).try_into()?))
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into());
    let transport = Arc::new(transport);
    let server = if initiator {
        None
    } else {
        let crypto = QuicServerConfig::try_from(tls::server_config(&identity)?)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(transport.clone()).migration(false);
        Some(config)
    };
    let endpoint = Endpoint::new(
        Default::default(),
        server,
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let connection = if initiator {
        let crypto = QuicClientConfig::try_from(tls::client_config(pin)?)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport);
        endpoint.connect_with(config, addr, tls::TLS_NAME)?.await?
    } else {
        loop {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("endpoint closed"))?;
            if incoming.remote_address() == addr {
                break incoming.await?;
            }
            incoming.ignore();
        }
    };
    // The initiator already pinned the responder's fresh TLS identity via
    // the relay. Bind proof of the other role to this exact TLS handshake.
    let mut binding = [0u8; 32];
    connection
        .export_keying_material(&mut binding, b"EXPORTER-varco-direct-v3", b"")
        .map_err(|_| anyhow::anyhow!("no channel binding"))?;
    if initiator {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(hmac::sign(key, &binding).as_ref()).await?;
        send.finish()?;
        anyhow::ensure!(recv.read_to_end(1).await? == [1], "missing confirmation");
    } else {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let proof = recv.read_to_end(32).await?;
        hmac::verify(key, &binding, &proof).map_err(|_| anyhow::anyhow!("unverified initiator"))?;
        send.write_all(&[1]).await?;
        send.finish()?;
        anyhow::ensure!(send.stopped().await?.is_none(), "confirmation refused");
    }
    anyhow::ensure!(
        connection.max_datagram_size().is_some(),
        "missing datagram support"
    );
    Ok((connection, endpoint))
}
