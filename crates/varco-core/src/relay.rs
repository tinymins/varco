//! Inner TLS and relay sessions shared by all transport listeners.
use crate::credential::{decode_secret, encode_secret, Secret};
use crate::device;
use crate::embed::TicketId;
use crate::hub::{Details, Forward, Hub, Network, Session, Traffic};
use crate::proto::{
    read_frame, write_frame, Direct, Frame, Hello, ManagedKey, RedeemTicket, RejectReason,
    SshReply, TicketRedeemed, Welcome, MAX_CLIENT_FRAME, MTU, VERSION,
};
use crate::store::{
    unix_now, Admission, Client, DeviceOutcome, NewConnection, Refusal, RelayRole, RelayStore,
    TicketGrant, TicketRole, TicketUse, UseDetails,
};
use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{split, AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tracing::{debug, error, info, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Clients ping every 10 s, so this means several consecutive heartbeats were lost.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PENDING_HANDSHAKES: usize = 256;

/// Share one instance across listeners so all transports use the same
/// membership, policy, pinned TLS identity and pending handshake budget.
pub struct Relay<H> {
    hub: Arc<Hub>,
    store: Arc<H>,
    acceptor: TlsAcceptor,
    pending: Arc<Semaphore>,
}

impl<H: RelayStore> Relay<H> {
    pub fn new(hub: Arc<Hub>, store: Arc<H>, tls_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            hub,
            store,
            acceptor: TlsAcceptor::from(tls_config),
            pending: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
        }
    }

    /// Bind a route-scoped store while sharing membership, TLS identity
    /// and the handshake limit across all routes.
    pub fn with_store(&self, store: Arc<H>) -> Self {
        Self {
            hub: self.hub.clone(),
            store,
            acceptor: self.acceptor.clone(),
            pending: self.pending.clone(),
        }
    }

    /// Serve one untrusted byte stream. The caller supplies the actual
    /// peer address, even when the stream is wrapped by a host transport.
    pub async fn serve_stream<S>(&self, stream: S, peer: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if let Some(permit) = self.reserve(peer) {
            self.serve_reserved(stream, peer, permit).await;
        }
    }

    /// A listener can reject overload before spawning a task for the stream.
    pub fn try_serve_stream<S>(
        self: &Arc<Self>,
        stream: S,
        peer: IpAddr,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let permit = self.reserve(peer)?;
        let relay = self.clone();
        Some(async move { relay.serve_reserved(stream, peer, permit).await })
    }

    fn reserve(&self, peer: IpAddr) -> Option<OwnedSemaphorePermit> {
        self.pending
            .clone()
            .try_acquire_owned()
            .inspect_err(|_| debug!(%peer, "too many pending handshakes, dropping"))
            .ok()
    }

    async fn serve_reserved<S>(&self, stream: S, peer: IpAddr, permit: OwnedSemaphorePermit)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let admitted = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.admit(stream, peer)).await;
        drop(permit);
        match admitted {
            Ok(Ok(Some(joined))) => self.run_session(joined).await,
            Ok(Ok(None)) => {}
            Ok(Err(error)) => debug!(%peer, %error, "handshake failed"),
            Err(_) => debug!(%peer, "handshake timed out"),
        }
    }

    async fn admit<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: IpAddr,
    ) -> Result<Option<Joined<'_, TlsStream<S>, H::Reservation>>> {
        // Before TLS, so a banned address learns nothing.
        if self.store.banned_ip(peer).await? {
            debug!(%peer, "banned address, dropping");
            return Ok(None);
        }
        let tls_stream = self.acceptor.accept(stream).await?;
        let (mut reader, mut writer) = split(tls_stream);
        let hello = match read_frame(&mut reader, MAX_CLIENT_FRAME).await? {
            Frame::Hello(hello) => hello,
            Frame::RedeemTicket(req) => {
                let result = match ticket_id(&req) {
                    Ok(ticket) => {
                        self.store
                            .resolve_ticket(&ticket, TicketUse::Redeem(peer))
                            .await
                    }
                    Err(reason) => Err(reason),
                };
                match result {
                    Ok(grant) => write_frame(&mut writer, &ticket_frame(grant)).await?,
                    Err(refusal) => refuse(&mut writer, peer, refusal).await?,
                }
                return Ok(None);
            }
            Frame::DeviceRequest(request) => {
                let nonce = rand::random();
                write_frame(&mut writer, &Frame::DeviceChallenge(nonce)).await?;
                let Frame::DeviceProof(proof) = read_frame(&mut reader, MAX_CLIENT_FRAME).await?
                else {
                    anyhow::bail!("expected device proof");
                };
                let result = if request.verified(&nonce, &proof)? {
                    self.store.authenticate_device(&request, peer).await
                } else {
                    Err(RejectReason::InvalidCredential.into())
                };
                match result {
                    Ok(DeviceOutcome::Pending(pending)) => {
                        write_frame(&mut writer, &Frame::DevicePending(pending)).await?
                    }
                    Ok(DeviceOutcome::Granted(grant)) => {
                        write_frame(&mut writer, &ticket_frame(grant)).await?
                    }
                    Err(refusal) => refuse(&mut writer, peer, refusal).await?,
                }
                return Ok(None);
            }
            _ => anyhow::bail!("expected Hello, RedeemTicket or DeviceRequest"),
        };
        let client = Client {
            client_id: &hello.client_id,
            device: hello.device_id.as_deref().filter(|id| device::is_valid(id)),
            peer,
        };
        let (membership, authorized) = match self.join_member(&hello, client).await {
            Ok(joined) => joined,
            Err(refusal) => {
                refuse(&mut writer, peer, refusal).await?;
                return Ok(None);
            }
        };
        let session = &membership.session;
        let welcome = Welcome {
            network: session.network_name.clone(),
            ip: session.ip,
            prefix: session.prefix,
            mtu: MTU,
        };
        write_frame(&mut writer, &Frame::Welcome(welcome)).await?;
        Ok(Some(Joined {
            membership,
            reader,
            writer,
            reservation: authorized.reservation,
            peer,
            device: client.device.map(str::to_owned),
            client_id: hello.client_id,
            code_id: authorized.code_id,
        }))
    }

    async fn join_member(
        &self,
        hello: &Hello,
        client: Client<'_>,
    ) -> Result<(Membership<'_>, Admission<H::Reservation>), Refusal> {
        if hello.version != VERSION {
            return Err(RejectReason::UnsupportedVersion.into());
        }
        let secret = decode_secret(&hello.secret).ok_or(RejectReason::InvalidCredential)?;
        let authorized = self.store.authorize(&secret, client).await?;
        let role = self.store.role(&authorized.code_id);
        // Client-chosen IDs cannot replace a session of the other role.
        let lease_id = match role {
            RelayRole::Controller => format!("controller:{}", hello.client_id),
            RelayRole::Assistant => format!("assistant:{}", hello.client_id),
            RelayRole::Peer => hello.client_id.clone(),
        };
        let session = self.hub.join_inner(
            authorized.workspace,
            &lease_id,
            &hello.hostname,
            hello.prev_ip,
            Some((
                Details {
                    peer: Some(client.peer.to_canonical()),
                    device: client.device.map(str::to_owned),
                    code: Some(authorized.code_id.clone()),
                    since: unix_now(),
                },
                role,
            )),
            Instant::now(),
        )?;
        let membership = Membership {
            hub: &self.hub,
            secret,
            session,
        };
        // A revocation between authorization and joining found nobody to kick.
        if !self
            .store
            .still_allowed(authorized.workspace, &authorized.code_id, client)
            .await
            .map_err(Refusal::internal)?
        {
            return Err(RejectReason::Removed.into());
        }
        Ok((membership, authorized))
    }

    async fn run_session<S>(&self, joined: Joined<'_, S, H::Reservation>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Joined {
            mut membership,
            mut reader,
            writer,
            reservation,
            peer,
            device,
            client_id,
            code_id,
        } = joined;
        let session = &mut membership.session;
        let kick = session.kick.clone();
        // A client sends its first frame once its NIC is up. Until then a
        // failed connection must not cost a limited Code one of its uses.
        let first = if let Some(reservation) = reservation {
            let first = tokio::select! {
                frame = tokio::time::timeout(IDLE_TIMEOUT, read_frame(&mut reader, MAX_CLIENT_FRAME)) => frame,
                _ = kick.notified() => return,
            };
            let Ok(Ok(frame)) = first else {
                debug!(ip = %session.ip, "ended before first use");
                return;
            };
            let details = UseDetails {
                device: device.as_deref(),
                hostname: &session.hostname,
                peer,
            };
            if let Err(error) = self.store.confirm_use(reservation, details).await {
                warn!(%error, "first use of a Code not recorded, closing");
                return;
            }
            Some(frame)
        } else {
            None
        };
        info!(network = %session.network_name, hostname = %session.hostname, ip = %session.ip, "member online");
        let connection = NewConnection {
            workspace: session.network.id(),
            client: &client_id,
            hostname: &session.hostname,
            ip: session.ip,
            peer,
            device: device.as_deref(),
            code_id: Some(&code_id),
        };
        // Controller sessions must have a record for revocation and audit.
        let record = match self.store.connected(connection).await {
            Ok(id) => Some(id),
            Err(detail) => {
                warn!(%detail, "connection not recorded");
                if session.role == RelayRole::Controller {
                    return;
                }
                None
            }
        };
        let (reply_tx, reply_rx) = mpsc::channel(64);
        session
            .network
            .register_control(session.ip, session.session_id, reply_tx.clone());
        let (subscribe, subscription) = oneshot::channel();
        let packets = std::mem::replace(&mut session.rx, mpsc::channel(1).1);
        let traffic = session.traffic.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(read_loop(
            session.network.clone(),
            traffic.clone(),
            (session.ip, session.session_id, session.role),
            reader,
            (reply_tx.clone(), subscribe),
            first,
        ));
        // An assistant needs its own published hostname for the local UI,
        // but must never receive the workspace's device list.
        let members = if session.role == RelayRole::Assistant {
            tokio::sync::watch::channel(Arc::new(vec![crate::proto::Member {
                hostname: session.hostname.clone(),
                ip: session.ip,
            }]))
            .1
        } else {
            session.members.clone()
        };
        tasks.spawn(write_loop(
            writer,
            packets,
            members,
            reply_rx,
            session.network.clone(),
            traffic.clone(),
        ));
        let client = Client {
            client_id: &client_id,
            device: device.as_deref(),
            peer,
        };
        tokio::select! {
            _ = tasks.join_next() => {}
            _ = self.check_access(session, &code_id, client), if session.role == RelayRole::Controller => {}
            _ = self.push_keys(session, &code_id, membership.secret, subscription, reply_tx) => {}
            _ = kick.notified() => debug!(ip = %session.ip, "disconnected by a newer connection or the console"),
        }
        tasks.abort_all();
        info!(network = %session.network_name, hostname = %session.hostname, ip = %session.ip, "member offline");
        drop(membership);
        if let Some(id) = record {
            let direct = traffic.direct.lock().expect("stats lock poisoned").clone();
            if let Err(detail) = self
                .store
                .disconnected_with_direct(id, traffic.rx(), traffic.tx(), direct)
                .await
            {
                warn!(%detail, "connection end not recorded");
            }
        }
    }

    async fn check_access(&self, session: &Session, code_id: &str, client: Client<'_>) {
        loop {
            tokio::select! {
                _ = session.recheck.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            let check = self
                .store
                .still_allowed(session.network.id(), code_id, client);
            if !matches!(
                tokio::time::timeout(HANDSHAKE_TIMEOUT, check).await,
                Ok(Ok(true))
            ) {
                return;
            }
        }
    }

    /// The session already paid for its Code use. Re-read on subscribe
    /// (including reconnects) and on each rotation. Notify retains a permit
    /// when a rotation races the read.
    async fn push_keys(
        &self,
        session: &Session,
        code_id: &str,
        secret: Secret,
        subscription: oneshot::Receiver<TicketId>,
        replies: mpsc::Sender<Frame>,
    ) {
        let Ok(ticket) = subscription.await else {
            return;
        };
        loop {
            let Ok(mut grant) = self
                .store
                .resolve_ticket(&ticket, TicketUse::Refresh(code_id.to_owned()))
                .await
            else {
                return;
            };
            if grant.workspace != session.network.id()
                || grant.code_id != code_id
                || matches!(grant.role, TicketRole::Static { .. })
            {
                return;
            }
            match (&grant.role, session.role) {
                (TicketRole::Controller { .. }, RelayRole::Controller) => {
                    // The host stores only a digest of the per-session secret.
                    grant.secret = secret;
                }
                (TicketRole::Assistant { .. }, RelayRole::Assistant) | (_, RelayRole::Peer) => {}
                _ => return,
            }
            if replies.send(ticket_frame(grant)).await.is_err() {
                return;
            }
            session.key_changed.notified().await;
        }
    }
}

/// Ensure an async host timeout, cancelled stream, or failed Welcome always
/// releases the lease even if the session tasks have not started yet.
struct Membership<'a> {
    hub: &'a Hub,
    secret: Secret,
    session: Session,
}

impl Drop for Membership<'_> {
    fn drop(&mut self) {
        self.hub.leave(&self.session, Instant::now());
    }
}

struct Joined<'a, S, R> {
    membership: Membership<'a>,
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    reservation: Option<R>,
    peer: IpAddr,
    device: Option<String>,
    client_id: String,
    code_id: String,
}

async fn refuse(
    writer: &mut (impl AsyncWrite + Unpin),
    peer: IpAddr,
    refusal: Refusal,
) -> Result<()> {
    match refusal {
        Refusal::DeviceRequired => write_frame(writer, &Frame::DeviceRequired).await?,
        Refusal::Reject(reason) => {
            write_frame(writer, &Frame::Reject(reason)).await?;
            info!(%peer, "connection rejected");
        }
        Refusal::Internal(detail) => {
            error!(%detail, "cannot authorize connection");
            anyhow::bail!("authorization error");
        }
    }
    Ok(())
}

fn ticket_id(req: &RedeemTicket) -> Result<TicketId, Refusal> {
    if req.version != VERSION {
        return Err(RejectReason::UnsupportedVersion.into());
    }
    B64.decode(req.ticket.trim())
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or(RejectReason::InvalidCredential.into())
}

fn ticket_frame(grant: TicketGrant) -> Frame {
    let secret = encode_secret(&grant.secret);
    let (ssh_pubkey, ssh_private_key) = match grant.role {
        TicketRole::Static { ssh_pubkey } => {
            return Frame::TicketRedeemed(TicketRedeemed { secret, ssh_pubkey })
        }
        TicketRole::Controller { private_key } => (None, Some(private_key)),
        TicketRole::Assistant { public_key } => (Some(public_key), None),
    };
    Frame::ManagedKey(ManagedKey {
        secret,
        ssh_pubkey,
        ssh_private_key,
    })
}

async fn read_loop<R: AsyncRead + Unpin>(
    network: Arc<Network>,
    traffic: Arc<Traffic>,
    (ip, session_id, role): (std::net::Ipv4Addr, u64, RelayRole),
    mut reader: R,
    (replies, subscribe): (mpsc::Sender<Frame>, oneshot::Sender<TicketId>),
    mut first: Option<Frame>,
) {
    let mut subscribe = Some(subscribe);
    let mut window = Instant::now();
    let mut signals = 0;
    loop {
        let frame = if let Some(frame) = first.take() {
            frame
        } else {
            match tokio::time::timeout(IDLE_TIMEOUT, read_frame(&mut reader, MAX_CLIENT_FRAME))
                .await
            {
                Ok(Ok(frame)) => frame,
                Ok(Err(error)) => {
                    debug!(%ip, %error, "read ended");
                    return;
                }
                Err(_) => {
                    info!(%ip, "no heartbeat, closing");
                    return;
                }
            }
        };
        match frame {
            Frame::Packet(packet) => {
                traffic.add_rx(packet.len());
                network.traffic().add_rx(packet.len());
                match network.forward_from(ip, Some(session_id), packet) {
                    Forward::Sent | Forward::NoRoute | Forward::QueueFull | Forward::NotIpv4 => {}
                    Forward::SpoofedSource => debug!(%ip, "dropped packet with forged source"),
                }
            }
            Frame::Ping(nonce) => {
                // A full channel means pongs are not draining; the idle timer handles that.
                let _ = replies.try_send(Frame::Pong(nonce));
            }
            Frame::Direct(Direct::Report(mut stats)) => {
                // Never count client reports as traffic observed by the relay.
                stats.reported = true;
                stats.last_failure = stats.last_failure.map(|reason| {
                    reason
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(128)
                        .collect()
                });
                *traffic.direct.lock().expect("stats lock poisoned") = stats;
            }
            Frame::Direct(signal) => {
                // Close must get through even when new attempts are throttled.
                if !matches!(signal, Direct::Close { .. }) {
                    if window.elapsed() >= Duration::from_secs(1) {
                        window = Instant::now();
                        signals = 0;
                    }
                    if signals >= 32 {
                        continue;
                    }
                    signals += 1;
                }
                network.direct(ip, session_id, signal);
            }
            Frame::SshUpdate(ssh) => network.set_ssh(ip, session_id, ssh),
            Frame::RedeemTicket(req) => {
                let (Some(tx), Ok(ticket)) = (subscribe.take(), ticket_id(&req)) else {
                    return;
                };
                let _ = tx.send(ticket);
            }
            Frame::SshQuery(query) if role != RelayRole::Assistant => {
                let info = network.member_ssh(query.ip);
                let _ = replies.try_send(Frame::SshReply(SshReply { query, info }));
            }
            other => {
                debug!(%ip, ?other, "unexpected frame, closing");
                return;
            }
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut packets: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    mut members: tokio::sync::watch::Receiver<Arc<Vec<crate::proto::Member>>>,
    mut replies: tokio::sync::mpsc::Receiver<Frame>,
    network: Arc<Network>,
    traffic: Arc<Traffic>,
) {
    members.mark_changed();
    loop {
        let frame = tokio::select! {
            Some(packet) = packets.recv() => {
                traffic.add_tx(packet.len());
                network.traffic().add_tx(packet.len());
                Frame::Packet(packet)
            }
            Some(reply) = replies.recv() => reply,
            Ok(()) = members.changed() => Frame::Members((**members.borrow_and_update()).clone()),
            else => return,
        };
        match tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut writer, &frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                debug!(%error, "write ended");
                return;
            }
            Err(_) => {
                info!("peer not draining, closing");
                return;
            }
        }
    }
}
