//! Per-relay-session paths. A packet is sent on exactly one path. Discovery,
//! authentication and reads from a slow peer never block the relay writer.
mod discovery;
mod punch;

use super::engine::{Counters, Device, DirectPath, NetInfo, Status};
use crate::proto::{ipv4_endpoints, Direct, DirectStats, Member};
use bytes::Bytes;
use quinn::Connection;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinSet};

const CONTROL_LEASE: Duration = Duration::from_secs(6);
const RETRY: Duration = Duration::from_secs(10);

pub(super) enum Control {
    Signal(Direct),
    Members(Vec<Member>),
    Pong(Instant),
}

pub(super) struct Paths<D> {
    pub device: Arc<D>,
    pub net: NetInfo,
    pub counters: Arc<Counters>,
    pub status: watch::Sender<Status>,
    pub public_stun: bool,
    pub signals: mpsc::Sender<Direct>,
}

struct Candidates {
    addresses: Vec<SocketAddr>,
    pin: [u8; 32],
}

struct Pair {
    id: u64,
    candidates: Option<oneshot::Sender<Candidates>>,
    task: AbortHandle,
    connection: Option<Connection>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        if let Some(connection) = &self.connection {
            connection.close(0u32.into(), b"pair ended");
        }
        self.task.abort();
    }
}

struct Ready {
    peer: Ipv4Addr,
    id: u64,
    connection: Connection,
}

type End = (Ipv4Addr, u64, &'static str);

#[derive(Default)]
struct Table {
    pairs: HashMap<Ipv4Addr, Pair>,
    retry: HashMap<Ipv4Addr, Instant>,
    failures: HashMap<Ipv4Addr, &'static str>,
    tasks: JoinSet<End>,
    received: Arc<AtomicU64>,
    stats: DirectStats,
    reported: DirectStats,
    pending_close: HashMap<Ipv4Addr, u64>,
}

impl Table {
    fn remove(&mut self, peer: Ipv4Addr, id: u64, reason: Option<&'static str>) {
        if self.pairs.get(&peer).is_none_or(|pair| pair.id != id) {
            return;
        }
        let pair = self.pairs.remove(&peer).expect("active pair");
        let detail = reason.unwrap_or("打洞期间对端或中继关闭配对");
        if pair.connection.is_none() {
            self.stats.failed = self.stats.failed.saturating_add(1);
            self.stats.last_failure = Some(detail.to_owned());
            self.failures.insert(peer, detail);
        } else {
            self.failures.insert(peer, "直连中断");
        }
        if reason.is_some() {
            self.pending_close.insert(peer, id);
        }
        self.retry.insert(peer, Instant::now() + RETRY);
    }

    fn publish(&mut self, status: &watch::Sender<Status>, signals: &mpsc::Sender<Direct>) {
        let paths = self
            .pairs
            .iter()
            .map(|(&peer, pair)| {
                let path = match &pair.connection {
                    None => DirectPath::Probing,
                    Some(connection) => {
                        let ip = connection.remote_address().ip();
                        let lan = match ip {
                            std::net::IpAddr::V4(ip) => ip.is_private(),
                            std::net::IpAddr::V6(ip) => ip.is_unique_local(),
                        };
                        DirectPath::Connected {
                            lan,
                            ipv6: ip.is_ipv6(),
                            rtt_ms: connection.rtt().as_millis() as u64,
                        }
                    }
                };
                (peer, path)
            })
            .chain(
                self.failures
                    .iter()
                    .map(|(&peer, &detail)| (peer, DirectPath::Relayed(detail.to_owned()))),
            )
            .collect();
        status.send_if_modified(|s| {
            if s.direct == paths {
                return false;
            }
            s.direct = paths;
            true
        });
        // A saturated control writer must neither stall the NIC nor lose a
        // close. Retries are harmless because every signal names the pair ID.
        self.pending_close
            .retain(|&peer, id| signals.try_send(Direct::Close { peer, id: *id }).is_err());
        self.stats.rx_bytes = self.received.load(Ordering::Relaxed);
        if self.stats != self.reported
            && signals.try_send(Direct::Report(self.stats.clone())).is_ok()
        {
            self.reported = self.stats.clone();
        }
    }
}

impl<D: Device> Paths<D> {
    pub(super) async fn pump(
        self,
        mut control: mpsc::Receiver<Control>,
        relay: mpsc::Sender<Bytes>,
    ) -> io::Result<()> {
        let mut table = Table::default();
        table.stats.reported = true;
        let (ready, mut established) = mpsc::channel::<Ready>(32);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_pong = Instant::now();
        let cidr = self.net.cidr();
        let mut buf = [0u8; 2048];
        loop {
            // Do not cancel an in-progress NIC read when a signal arrives.
            let len = {
                let packet = self.device.recv(&mut buf);
                tokio::pin!(packet);
                loop {
                    tokio::select! {
                        len = &mut packet => break len?,
                        command = control.recv() => match command {
                            None => return Ok(()),
                            Some(Control::Pong(sent)) => { last_pong = last_pong.max(sent); continue; }
                            Some(Control::Signal(signal)) => self.signal(&mut table, signal, &ready),
                            Some(Control::Members(members)) => {
                                // Offers can precede the first sorted snapshot. Prune stale
                                // labels on membership changes, never gate the paths on it.
                                table.failures.retain(|peer, _| {
                                    members.binary_search_by_key(peer, |m| m.ip).is_ok()
                                });
                                self.status.send_modify(|s| s.members = members);
                            }
                        },
                        Some(path) = established.recv() => {
                            if let Some(pair) = table.pairs.get_mut(&path.peer).filter(|p| p.id == path.id) {
                                pair.connection = Some(path.connection);
                                table.stats.succeeded = table.stats.succeeded.saturating_add(1);
                            }
                        }
                        Some(result) = table.tasks.join_next(), if !table.tasks.is_empty() => {
                            if let Ok((peer, id, reason)) = result {
                                table.remove(peer, id, Some(reason));
                            }
                        }
                        _ = tick.tick() => {
                            if last_pong.elapsed() >= CONTROL_LEASE {
                                for (peer, pair) in table.pairs.drain() {
                                    table.failures.insert(peer, "控制心跳超时");
                                    table.pending_close.insert(peer, pair.id);
                                }
                            }
                        }
                    }
                    table.publish(&self.status, &self.signals);
                }
            };
            let Some((src, peer)) = ipv4_endpoints(&buf[..len]) else {
                continue;
            };
            if src != self.net.ip
                || !cidr.contains(&peer)
                || peer == self.net.ip
                || peer == cidr.broadcast()
            {
                continue;
            }
            let bytes = Bytes::copy_from_slice(&buf[..len]);
            if last_pong.elapsed() < CONTROL_LEASE {
                if let Some(pair) = table.pairs.get(&peer) {
                    // The QUIC path may have a smaller MTU than the virtual NIC.
                    if pair
                        .connection
                        .as_ref()
                        .is_some_and(|conn| conn.send_datagram(bytes.clone()).is_ok())
                    {
                        table.stats.tx_bytes += len as u64;
                        self.counters
                            .tx_bytes
                            .fetch_add(len as u64, Ordering::Relaxed);
                        continue;
                    }
                } else if table
                    .retry
                    .get(&peer)
                    .is_none_or(|at| Instant::now() >= *at)
                    && self.signals.try_send(Direct::Request { peer }).is_ok()
                {
                    table.retry.insert(peer, Instant::now() + RETRY);
                }
            }
            // The inner TCP stack deals with congestion. Never wait on a full queue.
            if relay.try_send(bytes).is_ok() {
                self.counters
                    .tx_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
        }
    }

    fn signal(&self, table: &mut Table, signal: Direct, ready: &mpsc::Sender<Ready>) {
        match signal {
            Direct::Offer {
                peer,
                id,
                initiator,
                key,
            } => {
                table.failures.remove(&peer);
                let (send, recv) = oneshot::channel();
                let public_stun = self.public_stun;
                let net = self.net.clone();
                let device = self.device.clone();
                let counters = self.counters.clone();
                let received = table.received.clone();
                let signals = self.signals.clone();
                let ready = ready.clone();
                let task = table.tasks.spawn(async move {
                    let attempt = punch::Attempt {
                        public_stun,
                        cidr: net.cidr(),
                        peer,
                        id,
                        initiator,
                        key,
                    };
                    let path = match tokio::time::timeout(
                        Duration::from_secs(12),
                        attempt.open(signals, recv),
                    )
                    .await
                    {
                        Ok(Ok(path)) => path,
                        Ok(Err(reason)) => return (peer, id, reason),
                        Err(_) => return (peer, id, "打洞超时"),
                    };
                    let connection = path.connection.clone();
                    if ready
                        .send(Ready {
                            peer,
                            id,
                            connection,
                        })
                        .await
                        .is_err()
                    {
                        return (peer, id, "会话结束");
                    }
                    while let Ok(packet) = path.connection.read_datagram().await {
                        if packet.len() > usize::from(net.mtu)
                            || ipv4_endpoints(&packet) != Some((peer, net.ip))
                        {
                            continue;
                        }
                        received.fetch_add(packet.len() as u64, Ordering::Relaxed);
                        counters
                            .rx_bytes
                            .fetch_add(packet.len() as u64, Ordering::Relaxed);
                        if let Err(error) = device.send(&packet).await {
                            tracing::debug!(%error,"device write failed");
                        }
                    }
                    (peer, id, "直连中断")
                });
                table.pairs.insert(
                    peer,
                    Pair {
                        id,
                        candidates: Some(send),
                        task,
                        connection: None,
                    },
                );
            }
            Direct::Candidates {
                peer,
                id,
                addresses,
                pin,
            } => {
                if let Some(send) = table
                    .pairs
                    .get_mut(&peer)
                    .filter(|pair| pair.id == id)
                    .and_then(|pair| pair.candidates.take())
                {
                    let _ = send.send(Candidates { addresses, pin });
                }
            }
            Direct::Close { peer, id } => {
                table.remove(peer, id, None);
            }
            Direct::Request { .. } | Direct::Report(_) => {}
        }
    }
}
