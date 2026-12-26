//! Connect, keep alive and reconnect. The virtual NIC sits behind [`Device`] so
//! everything here can be tested over real TLS without root.
use super::direct::{self, Control};
use super::error::FailReason;
use super::ssh::{self, store as ssh_store, ListenSource, SshService, SshState};
use crate::credential::{
    decode_secret, encode_secret, server_host, wss_authority, Credential, Pin,
};
use crate::embed::TicketId;
use crate::proto::{
    read_frame, write_frame, Frame, Hello, ManagedKey, Member, MemberSsh, RedeemTicket,
    RejectReason, SshQuery, SshReply, Welcome, MAX_SERVER_FRAME, VERSION,
};
use crate::tls;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use bytes::Bytes;
use ipnet::Ipv4Net;
use rand::{Rng, RngCore};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{split, AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};
use tracing::{debug, info, warn};
use varco_core::ws::{BinaryStream, Incoming, MAX_MESSAGE};

pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BACKOFF_SECS: u64 = 30;
/// A session must last this long before the backoff starts over, so a server
/// that accepts and then immediately drops us is not hammered.
const STABLE_SESSION: Duration = Duration::from_secs(10);
const OUT_QUEUE: usize = 256;

pub trait Device: Send + Sync + 'static {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn send(&self, buf: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

pub trait DeviceFactory: Send + Sync + 'static {
    type Device: Device;
    fn create(&self, net: &NetInfo) -> Result<Self::Device, FailReason>;
    /// Where the SSH server takes connections from on the devices made here.
    fn ssh_source(&self) -> ListenSource {
        ListenSource::Os
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInfo {
    pub network: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub mtu: u16,
}

impl NetInfo {
    pub fn cidr(&self) -> Ipv4Net {
        Ipv4Net::new(self.ip, self.prefix)
            .expect("prefix validated on receipt")
            .trunc()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
        retry_in_secs: u64,
        last_error: String,
    },
    Failed(FailReason),
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectPath {
    Probing,
    Relayed(String),
    Connected { lan: bool, ipv6: bool, rtt_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub phase: Phase,
    /// Stays set while reconnecting, so the screen keeps showing the network.
    pub net: Option<NetInfo>,
    pub members: Vec<Member>,
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub direct: BTreeMap<Ipv4Addr, DirectPath>,
    pub(crate) member_ssh: bool,
    pub(crate) ssh_reply: Option<Box<SshReply>>,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            phase: Phase::Connecting,
            net: None,
            members: Vec::new(),
            rtt_ms: None,
            direct: BTreeMap::new(),
            member_ssh: false,
            ssh_reply: None,
        }
    }
}

/// The current listener survives a relay reconnect. Clipboard requests do not.
#[derive(Clone, Default)]
pub(crate) struct Directory {
    listener: watch::Sender<Option<Listener>>,
    query: watch::Sender<Option<SshQuery>>,
    ticket: watch::Sender<Option<TicketId>>,
    key: watch::Sender<Option<ManagedKey>>,
}

#[derive(Clone)]
struct Listener {
    authorized_key: String,
    host_fingerprint: String,
    state: watch::Receiver<SshState>,
}

impl Directory {
    pub(crate) fn advertise(&self, authorized_key: String, service: &SshService) {
        self.listener.send_replace(Some(Listener {
            authorized_key,
            host_fingerprint: service.host_fingerprint.clone(),
            state: service.state.clone(),
        }));
    }

    pub(crate) fn query(&self, query: SshQuery) {
        let _ = self.query.send(Some(query));
    }

    pub(crate) fn watch_key(&self, ticket: TicketId) -> watch::Receiver<Option<ManagedKey>> {
        let key = self.key.subscribe();
        self.ticket.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(ticket);
            true
        });
        key
    }

    fn subscribe(&self, ip: Ipv4Addr) -> DirectorySession {
        let mut listener = self.listener.subscribe();
        listener.mark_changed();
        let mut ticket = self.ticket.subscribe();
        ticket.mark_changed();
        DirectorySession {
            ip,
            ticket,
            listener,
            current: None,
            last: None,
            query: self.query.subscribe(),
        }
    }
}

struct DirectorySession {
    ip: Ipv4Addr,
    ticket: watch::Receiver<Option<TicketId>>,
    listener: watch::Receiver<Option<Listener>>,
    current: Option<Listener>,
    last: Option<MemberSsh>,
    query: watch::Receiver<Option<SshQuery>>,
}

impl DirectorySession {
    async fn next(&mut self) -> Frame {
        loop {
            tokio::select! {
                Ok(()) = self.ticket.changed() => {
                    if let Some(ticket) = *self.ticket.borrow_and_update() {
                        return Frame::RedeemTicket(RedeemTicket {
                            version: VERSION,
                            ticket: B64.encode(ticket),
                        });
                    }
                }
                Ok(()) = self.query.changed() => {
                    if let Some(query) = *self.query.borrow_and_update() {
                        return Frame::SshQuery(query);
                    }
                }
                Ok(()) = self.listener.changed() => {
                    self.current = self.listener.borrow_and_update().clone();
                }
                closed = async { self.current.as_mut().unwrap().state.changed().await },
                    if self.current.is_some() => {
                    if closed.is_err() {
                        self.current = None;
                    }
                }
                // The directory may be dropped before the writer is cancelled.
                else => return std::future::pending().await,
            }
            let info = self
                .current
                .as_mut()
                .and_then(|listener| {
                    let state = listener.state.borrow_and_update();
                    let SshState::Listening { ip, user, .. } = &*state else {
                        return None;
                    };
                    (*ip == self.ip).then(|| MemberSsh {
                        authorized_key: listener.authorized_key.clone(),
                        host_fingerprint: listener.host_fingerprint.clone(),
                        user: user.clone(),
                        port: ssh::PORT,
                    })
                })
                .filter(MemberSsh::valid);
            if self.last != info {
                self.last = info.clone();
                return Frame::SshUpdate(info);
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Counters {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

pub fn new_client_id() -> String {
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn set_phase(status: &watch::Sender<Status>, phase: Phase) {
    status.send_modify(|s| s.phase = phase);
}

fn backoff_secs(attempt: u32) -> u64 {
    let base = 1u64
        .checked_shl(attempt.min(16))
        .unwrap_or(u64::MAX)
        .min(MAX_BACKOFF_SECS);
    // Jitter stops every client retrying together after a server restart.
    let jittered = base as f64 * rand::rng().random_range(0.8..1.2);
    (jittered.round() as u64).clamp(1, MAX_BACKOFF_SECS)
}

#[derive(Debug, Clone)]
pub struct SessionResume {
    pub client_id: String,
    pub prev_ip: Option<Ipv4Addr>,
}

impl Default for SessionResume {
    fn default() -> Self {
        Self {
            client_id: new_client_id(),
            prev_ip: None,
        }
    }
}

/// Runs until stopped or a permanent failure; the outcome is left in `status`.
pub async fn run<F: DeviceFactory>(
    credential: Credential,
    hostname: String,
    factory: F,
    status: watch::Sender<Status>,
    counters: Arc<Counters>,
    stop: watch::Receiver<bool>,
) {
    run_with_resume(
        credential,
        hostname,
        factory,
        status,
        counters,
        stop,
        SessionResume::default(),
    )
    .await
}

pub async fn run_with_resume<F: DeviceFactory>(
    credential: Credential,
    hostname: String,
    factory: F,
    status: watch::Sender<Status>,
    counters: Arc<Counters>,
    stop: watch::Receiver<bool>,
    resume: SessionResume,
) {
    run_with_directory(
        credential,
        hostname,
        factory,
        status,
        counters,
        stop,
        Directory::default(),
        resume,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_with_directory<F: DeviceFactory>(
    credential: Credential,
    hostname: String,
    factory: F,
    status: watch::Sender<Status>,
    counters: Arc<Counters>,
    mut stop: watch::Receiver<bool>,
    directory: Directory,
    resume: SessionResume,
) {
    let client_id = resume.client_id;
    let mut remembered_ip = resume.prev_ip;
    let device_id = super::device::device_id();
    let mut device: Option<Arc<F::Device>> = None;
    let mut current: Option<NetInfo> = None;
    let mut attempt: u32 = 0;
    let mut joined_before = false;

    loop {
        let prev_ip = current.as_ref().map(|net| net.ip).or(remembered_ip);
        let connected = tokio::select! {
            result = connect(&credential, &client_id, device_id.as_deref(), &hostname, prev_ip) => result,
            _ = stop.changed() => break,
        };

        let error = match connected {
            Ok((stream, welcome, member_ssh)) => {
                let net = NetInfo {
                    network: welcome.network,
                    ip: welcome.ip,
                    prefix: welcome.prefix,
                    mtu: welcome.mtu,
                };
                if current.as_ref() != Some(&net) {
                    // Only happens if the address was lost while we were away.
                    device = None;
                }
                let dev = match &device {
                    Some(dev) => dev.clone(),
                    None => match factory.create(&net) {
                        Ok(dev) => {
                            let dev = Arc::new(dev);
                            device = Some(dev.clone());
                            dev
                        }
                        Err(reason) => {
                            set_phase(&status, Phase::Failed(reason));
                            return;
                        }
                    },
                };
                joined_before = true;
                remembered_ip = Some(net.ip);
                current = Some(net.clone());
                let queries = member_ssh.then(|| directory.subscribe(net.ip));
                info!(ip = %net.ip, network = %net.network, "joined");
                status.send_modify(|s| {
                    s.phase = Phase::Connected;
                    s.net = Some(net.clone());
                    s.member_ssh = member_ssh;
                });
                // A local relay should not expose the machine to external
                // discovery or request a mapping from its gateway.
                let public_stun = server_host(&credential.server).is_some_and(|host| {
                    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
                    !host.eq_ignore_ascii_case("localhost")
                        && !host
                            .parse::<IpAddr>()
                            .is_ok_and(|ip| ip.to_canonical().is_loopback())
                });
                let started = Instant::now();
                let ended = tokio::select! {
                    ended = run_session(stream, dev, &net, &status, &counters, queries, SessionConfig { key: directory.key.clone(), public_stun }) => ended,
                    _ = stop.changed() => break,
                };
                if started.elapsed() >= STABLE_SESSION {
                    attempt = 0;
                }
                if matches!(ended, SessionEnd::Device(_)) {
                    // Recreate the NIC on the next pass; adapters can vanish across sleep.
                    device = None;
                }
                status.send_modify(|s| {
                    s.rtt_ms = None;
                    s.direct.clear();
                    s.member_ssh = false;
                    s.ssh_reply = None;
                });
                let (SessionEnd::Network(detail) | SessionEnd::Device(detail)) = ended;
                warn!(%detail, "session ended");
                detail
            }
            Err(reason) => {
                if reason.is_permanent() || !joined_before {
                    set_phase(&status, Phase::Failed(reason));
                    return;
                }
                debug!(%reason, "reconnect failed");
                reason.to_string()
            }
        };

        attempt = attempt.saturating_add(1);
        let retry_in_secs = backoff_secs(attempt - 1);
        set_phase(
            &status,
            Phase::Reconnecting {
                attempt,
                retry_in_secs,
                last_error: error,
            },
        );
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(retry_in_secs)) => {}
            _ = stop.changed() => break,
        }
    }
    drop(device);
    status.send_modify(|s| {
        s.direct.clear();
        s.phase = Phase::Stopped;
    });
}

pub(super) trait RelayIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RelayIo for T {}
type ClientTls = tokio_rustls::client::TlsStream<Box<dyn RelayIo>>;

fn map_reject(reason: RejectReason) -> FailReason {
    match reason {
        RejectReason::InvalidCredential => FailReason::CredentialRejected,
        RejectReason::CodeUsed => FailReason::CodeUsed,
        RejectReason::CodeExpired => FailReason::CodeExpired,
        RejectReason::Removed => FailReason::Removed,
        RejectReason::NetworkFull => FailReason::NetworkFull,
        RejectReason::UnsupportedVersion => FailReason::VersionMismatch,
    }
}

async fn connect_transport(server: &str) -> Result<Box<dyn RelayIo>, FailReason> {
    if wss_authority(server).is_some() {
        // The outer handshake verifies the proxy's host against OS roots.
        // Never retry a failed upgrade or certificate check over plain TCP.
        let config = WebSocketConfig::default()
            .read_buffer_size(16 * 1024)
            .write_buffer_size(0)
            .max_write_buffer_size(2 * MAX_MESSAGE)
            .max_message_size(Some(MAX_MESSAGE))
            .max_frame_size(Some(MAX_MESSAGE));
        let (socket, _) = tokio_tungstenite::connect_async_with_config(server, Some(config), true)
            .await
            .map_err(|e| FailReason::ServerUnreachable(e.to_string()))?;
        return Ok(Box::new(BinaryStream::new(
            socket,
            |message| match message {
                Message::Binary(data) => Incoming::Binary(data),
                Message::Ping(_) | Message::Pong(_) => Incoming::Control,
                Message::Close(_) => Incoming::Close,
                Message::Text(_) | Message::Frame(_) => Incoming::Invalid,
            },
        )));
    }
    if server.contains("://") {
        return Err(FailReason::BadCredential);
    }
    let tcp = TcpStream::connect(server)
        .await
        .map_err(|e| FailReason::ServerUnreachable(e.to_string()))?;
    if let Err(error) = crate::server::configure_socket(&tcp) {
        debug!(%error, "socket options not applied");
    }
    Ok(Box::new(tcp))
}

pub(super) async fn connect_tls(server: &str, pin: Pin) -> Result<ClientTls, FailReason> {
    let unreachable = |detail: String| FailReason::ServerUnreachable(detail);
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect_transport(server))
        .await
        .map_err(|_| unreachable("连接超时".to_owned()))??;
    // Both transports must authenticate the relay before sending any secrets.
    let config = tls::client_config(pin).map_err(|e| FailReason::Protocol(e.to_string()))?;
    let name = ServerName::try_from(tls::TLS_NAME).expect("constant is a valid name");
    tokio::time::timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(config).connect(name, stream),
    )
    .await
    .map_err(|_| unreachable("加密握手超时".to_owned()))?
    .map_err(|e| {
        if tls::is_pin_failure(&e) {
            FailReason::PinMismatch
        } else {
            unreachable(e.to_string())
        }
    })
}

/// Exchanges a short filename ticket over the relay's pinned TLS port for the
/// underlying Code secret and optional SSH public key.
pub async fn redeem_ticket(
    server: &str,
    pin: Pin,
    ticket: &TicketId,
) -> Result<Credential, FailReason> {
    redeem_session(server, pin, ticket)
        .await
        .map(|(credential, _)| credential)
}

pub async fn redeem_session(
    server: &str,
    pin: Pin,
    ticket: &TicketId,
) -> Result<(Credential, Option<ManagedKey>), FailReason> {
    redeem_with_prompt(server, pin, ticket, |prompt| {
        eprintln!("请前往 {} 授权设备，确认码 {}", prompt.url, prompt.code);
    })
    .await
}

pub(super) async fn redeem_with_prompt(
    server: &str,
    pin: Pin,
    ticket: &TicketId,
    prompt: impl FnOnce(super::authorization::Prompt),
) -> Result<(Credential, Option<ManagedKey>), FailReason> {
    let mut stream = connect_tls(server, pin).await?;
    let req = RedeemTicket {
        version: VERSION,
        ticket: B64.encode(ticket),
    };
    let protocol = |e: io::Error| FailReason::Protocol(e.to_string());
    write_frame(&mut stream, &Frame::RedeemTicket(req))
        .await
        .map_err(protocol)?;
    let reply = tokio::time::timeout(CONNECT_TIMEOUT, read_frame(&mut stream, MAX_SERVER_FRAME))
        .await
        .map_err(|_| FailReason::Protocol("等待服务器响应超时".to_owned()))?
        .map_err(protocol)?;
    drop(stream);
    let reply = match reply {
        Frame::DeviceRequired => {
            super::authorization::authorize(server, pin, *ticket, prompt).await?
        }
        other => other,
    };
    let (secret, public_key, managed) = match reply {
        Frame::TicketRedeemed(redeemed) => (redeemed.secret, redeemed.ssh_pubkey, None),
        Frame::ManagedKey(key) if key.valid() => {
            (key.secret.clone(), key.ssh_pubkey.clone(), Some(key))
        }
        Frame::Reject(reason) => return Err(map_reject(reason)),
        _ => return Err(FailReason::Protocol("服务器响应不符合协议".to_owned())),
    };
    let secret = decode_secret(&secret)
        .ok_or_else(|| FailReason::Protocol("服务器下发的凭证无效".to_owned()))?;
    let ssh_pubkey = match public_key {
        Some(text) if !text.trim().is_empty() => Some(
            ssh_store::parse_public_key(&text)
                .map_err(|_| FailReason::Protocol("服务器下发的公钥无效".to_owned()))?,
        ),
        _ => None,
    };
    let mut credential = Credential {
        server: server.to_owned(),
        pin,
        secret,
        ssh_pubkey: None,
    };
    if let Some(key) = ssh_pubkey {
        credential = credential.with_ssh_pubkey(key);
    }
    Ok((credential, managed))
}

async fn connect(
    credential: &Credential,
    client_id: &str,
    device_id: Option<&str>,
    hostname: &str,
    prev_ip: Option<Ipv4Addr>,
) -> Result<(ClientTls, Welcome, bool), FailReason> {
    // The secret is only written after this has verified the pinned key.
    let mut stream = connect_tls(&credential.server, credential.pin).await?;

    let hello = Hello {
        version: VERSION,
        secret: encode_secret(&credential.secret),
        client_id: client_id.to_owned(),
        hostname: hostname.to_owned(),
        prev_ip,
        device_id: device_id.map(str::to_owned),
    };
    let protocol = |e: io::Error| FailReason::Protocol(e.to_string());
    write_frame(&mut stream, &Frame::Hello(hello))
        .await
        .map_err(protocol)?;
    let reply = tokio::time::timeout(CONNECT_TIMEOUT, read_frame(&mut stream, MAX_SERVER_FRAME))
        .await
        .map_err(|_| FailReason::Protocol("等待服务器响应超时".to_owned()))?
        .map_err(protocol)?;
    let member_ssh = matches!(reply, Frame::Welcome(_));
    match reply {
        Frame::Welcome(welcome) | Frame::LegacyWelcome(welcome) => {
            if Ipv4Net::new(welcome.ip, welcome.prefix).is_err() {
                return Err(FailReason::Protocol("服务器下发的网段无效".to_owned()));
            }
            Ok((stream, welcome, member_ssh))
        }
        Frame::Reject(reason) => Err(map_reject(reason)),
        _ => Err(FailReason::Protocol("服务器响应不符合协议".to_owned())),
    }
}

enum SessionEnd {
    Network(String),
    Device(String),
}

struct SessionConfig {
    key: watch::Sender<Option<ManagedKey>>,
    public_stun: bool,
}

async fn run_session<S, D>(
    stream: S,
    device: Arc<D>,
    net: &NetInfo,
    status: &watch::Sender<Status>,
    counters: &Arc<Counters>,
    queries: Option<DirectorySession>,
    config: SessionConfig,
) -> SessionEnd
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: Device,
{
    let (reader, writer) = split(stream);
    let (out_tx, out_rx) = mpsc::channel(OUT_QUEUE);
    let (signals, to_relay) = mpsc::channel(64);
    let (control, from_relay) = mpsc::channel(64);
    let origin = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    let paths = direct::Paths {
        device: device.clone(),
        net: net.clone(),
        counters: counters.clone(),
        status: status.clone(),
        public_stun: config.public_stun,
        signals,
    };
    tasks.spawn(async move {
        match paths.pump(from_relay, out_tx).await {
            Ok(()) => SessionEnd::Network("control channel closed".into()),
            Err(error) => SessionEnd::Device(error.to_string()),
        }
    });
    tasks.spawn(write_loop(writer, out_rx, origin, queries, to_relay));
    tasks.spawn(read_loop(
        reader,
        device,
        status.clone(),
        counters.clone(),
        origin,
        config.key,
        control,
    ));
    let ended = match tasks.join_next().await {
        Some(Ok(ended)) => ended,
        Some(Err(error)) => SessionEnd::Network(error.to_string()),
        None => SessionEnd::Network("session had no tasks".to_owned()),
    };
    // Waits for the tasks to finish, so nothing still holds the device afterwards.
    tasks.shutdown().await;
    ended
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut out: mpsc::Receiver<Bytes>,
    origin: Instant,
    mut queries: Option<DirectorySession>,
    mut signals: mpsc::Receiver<crate::proto::Direct>,
) -> SessionEnd {
    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    loop {
        let frame = tokio::select! {
            _ = heartbeat.tick() => Frame::Ping(origin.elapsed().as_millis() as u64),
            frame = async { queries.as_mut().unwrap().next().await }, if queries.is_some() => frame,
            Some(signal) = signals.recv() => Frame::Direct(signal),
            packet = out.recv() => match packet {
                Some(packet) => Frame::Packet(packet),
                None => return SessionEnd::Network("device pump stopped".to_owned()),
            },
        };
        match tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut writer, &frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return SessionEnd::Network(error.to_string()),
            Err(_) => return SessionEnd::Network("写入超时".to_owned()),
        }
    }
}

async fn read_loop<R: AsyncRead + Unpin, D: Device>(
    mut reader: R,
    device: Arc<D>,
    status: watch::Sender<Status>,
    counters: Arc<Counters>,
    origin: Instant,
    key: watch::Sender<Option<ManagedKey>>,
    control: mpsc::Sender<Control>,
) -> SessionEnd {
    loop {
        let frame =
            match tokio::time::timeout(READ_TIMEOUT, read_frame(&mut reader, MAX_SERVER_FRAME))
                .await
            {
                Ok(Ok(frame)) => frame,
                Ok(Err(error)) => return SessionEnd::Network(error.to_string()),
                Err(_) => return SessionEnd::Network("心跳超时".to_owned()),
            };
        match frame {
            Frame::Packet(packet) => {
                counters
                    .rx_bytes
                    .fetch_add(packet.len() as u64, Ordering::Relaxed);
                if let Err(error) = device.send(&packet).await {
                    // One undeliverable packet is not fatal; a dead NIC shows up in the pump.
                    debug!(%error, "device write failed");
                }
            }
            Frame::Direct(signal) => {
                if control.send(Control::Signal(signal)).await.is_err() {
                    return SessionEnd::Network("control channel closed".into());
                }
            }
            Frame::Pong(sent_at) => {
                let _ = control.try_send(Control::Pong(
                    origin
                        + Duration::from_millis(sent_at.min(origin.elapsed().as_millis() as u64)),
                ));
                let rtt = (origin.elapsed().as_millis() as u64).saturating_sub(sent_at);
                status.send_if_modified(|s| {
                    let changed = s.rtt_ms != Some(rtt);
                    s.rtt_ms = Some(rtt);
                    changed
                });
            }
            Frame::Members(members) => {
                if control.send(Control::Members(members)).await.is_err() {
                    return SessionEnd::Network("control channel closed".into());
                }
            }
            Frame::ManagedKey(update) if update.valid() => {
                key.send_replace(Some(update));
            }
            Frame::SshReply(mut reply) => {
                reply.info = reply.info.filter(MemberSsh::valid);
                status.send_modify(|s| s.ssh_reply = Some(Box::new(reply)));
            }
            other => return SessionEnd::Network(format!("unexpected frame: {other:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        for _ in 0..200 {
            assert!((1..=2).contains(&backoff_secs(0)));
            assert!((6..=10).contains(&backoff_secs(3)));
            assert!(backoff_secs(50) <= MAX_BACKOFF_SECS);
            assert!(backoff_secs(u32::MAX) <= MAX_BACKOFF_SECS);
        }
    }
}
