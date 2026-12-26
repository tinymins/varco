//! Direct-link signalling is scoped to a pair of live sessions. The address
//! lease can outlive a connection but its pairing never does.
use super::{Live, Network, State};
use crate::proto::{Direct, DirectAddress, Frame};
use crate::store::RelayRole;
use crate::stun;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

static NEXT_PAIR: AtomicU64 = AtomicU64::new(1);
const MAX_CANDIDATES: usize = 12;

impl Live {
    fn close_pair(&mut self, peer: Ipv4Addr, id: u64) {
        if self.pairs.get(&peer) != Some(&id) {
            return;
        }
        self.pairs.remove(&peer);
        // Never silently drop a revocation. If the stream cannot drain,
        // losing its authority must tear down all the client's paths.
        if let Some(tx) = &self.control {
            if tx
                .try_send(Frame::Direct(Direct::Close { peer, id }))
                .is_err()
            {
                self.kick.notify_one();
            }
        }
    }
}

impl State {
    fn live(&self, ip: Ipv4Addr) -> Option<&Live> {
        self.leases.get(self.by_ip.get(&ip)?)?.live.as_ref()
    }

    fn live_mut(&mut self, ip: Ipv4Addr) -> Option<&mut Live> {
        self.leases.get_mut(self.by_ip.get(&ip)?)?.live.as_mut()
    }

    fn peer_addr(&self, ip: Ipv4Addr) -> Option<IpAddr> {
        self.leases.get(self.by_ip.get(&ip)?)?.details.peer
    }

    pub(super) fn close_pairs(&mut self, ip: Ipv4Addr, old: Live) {
        for (peer, id) in old.pairs {
            if let Some(other) = self.live_mut(peer) {
                other.close_pair(ip, id);
            }
        }
    }
}

impl Network {
    /// The stream becomes eligible only after admission and connection audit.
    pub(crate) fn register_control(&self, ip: Ipv4Addr, session: u64, tx: mpsc::Sender<Frame>) {
        let mut state = self.state.lock().expect("hub lock poisoned");
        if let Some(live) = state.live_mut(ip).filter(|live| live.session_id == session) {
            live.control = Some(tx);
        }
    }

    pub(crate) fn direct(&self, ip: Ipv4Addr, session: u64, signal: Direct) {
        let mut state = self.state.lock().expect("hub lock poisoned");
        let peer = match &signal {
            Direct::Request { peer }
            | Direct::Candidates { peer, .. }
            | Direct::Close { peer, .. } => *peer,
            Direct::Report(_) | Direct::Offer { .. } => return,
        };
        let (Some(sender), Some(target)) = (state.live(ip), state.live(peer)) else {
            return;
        };
        if ip == peer || sender.session_id != session {
            return;
        }
        let (Some(local), Some(remote)) = (&sender.control, &target.control) else {
            return;
        };
        let current = sender.pairs.get(&peer).copied();
        match signal {
            Direct::Request { .. } if current.is_none() => {
                if !matches!(
                    (sender.role, target.role),
                    (RelayRole::Controller, RelayRole::Assistant)
                        | (RelayRole::Peer, RelayRole::Peer)
                ) {
                    return;
                }
                // Reserve both slots before publishing either side. Simultaneous
                // requests meet the same pair under the workspace lock.
                let (Ok(a), Ok(b)) = (
                    local.clone().try_reserve_owned(),
                    remote.clone().try_reserve_owned(),
                ) else {
                    return;
                };
                let key = rand::random();
                let id = NEXT_PAIR.fetch_add(1, Ordering::Relaxed);
                state.live_mut(ip).unwrap().pairs.insert(peer, id);
                state.live_mut(peer).unwrap().pairs.insert(ip, id);
                a.send(Frame::Direct(Direct::Offer {
                    peer,
                    id,
                    initiator: true,
                    key,
                }));
                b.send(Frame::Direct(Direct::Offer {
                    peer: ip,
                    id,
                    initiator: false,
                    key,
                }));
            }
            Direct::Candidates {
                id,
                mut addresses,
                pin,
                ..
            } if current == Some(id) => {
                let (Some(source), Some(dest)) = (state.peer_addr(ip), state.peer_addr(peer))
                else {
                    return;
                };
                addresses.truncate(MAX_CANDIDATES);
                addresses.retain_mut(|candidate| {
                    let valid = self.validate(candidate, source, dest);
                    candidate.proof.clear();
                    valid
                });
                let update = Direct::Candidates {
                    peer: ip,
                    id,
                    addresses,
                    pin,
                };
                if remote.try_send(Frame::Direct(update)).is_err() {
                    state.live_mut(ip).unwrap().close_pair(peer, id);
                    state.live_mut(peer).unwrap().close_pair(ip, id);
                }
            }
            Direct::Close { id, .. } if current == Some(id) => {
                state.live_mut(ip).unwrap().pairs.remove(&peer);
                state.live_mut(peer).unwrap().close_pair(ip, id);
            }
            _ => {}
        }
    }

    fn validate(&self, candidate: &DirectAddress, source: IpAddr, dest: IpAddr) -> bool {
        let addr = candidate.addr;
        if addr.port() < 1024 {
            return false;
        }
        let private = match addr.ip() {
            IpAddr::V4(ip)
                if !self.cidr.contains(&ip)
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && (1..224).contains(&ip.octets()[0])
                    && ip.octets()[3] != 255 =>
            {
                ip.is_private()
            }
            IpAddr::V6(ip) if ip.is_unique_local() => true,
            IpAddr::V6(ip) if ip.segments()[0] >> 13 == 1 => false, // global unicast 2000::/3
            _ => return false,
        };
        // A claimed LAN address is meaningful only behind a common exit.
        // An unrelated public IP needs a recent proof from that exact socket.
        addr.ip() == source || (private && source == dest) || stun::verified(addr, &candidate.proof)
    }
}
