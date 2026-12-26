//! Persistence and admission boundary for a relay host.
use crate::credential::Secret;
use crate::device::{DevicePending, DeviceRequest};
use crate::embed::TicketId;
use crate::proto::RejectReason;
use anyhow::Result;
use ipnet::Ipv4Net;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub type WorkspaceId = i64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub name: String,
    pub cidr: String,
    pub created_at: u64,
}

impl Workspace {
    pub fn net(&self) -> Option<Ipv4Net> {
        self.cidr.parse().ok()
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Hash of anything that acts as a credential. Only this is stored or shown.
pub fn client_key(client_id: &str) -> String {
    format!("{:x}", Sha256::digest(client_id.as_bytes()))
}

pub struct UseDetails<'a> {
    pub device: Option<&'a str>,
    pub hostname: &'a str,
    pub peer: IpAddr,
}

pub struct NewConnection<'a> {
    pub workspace: WorkspaceId,
    pub client: &'a str,
    pub hostname: &'a str,
    pub ip: std::net::Ipv4Addr,
    pub peer: IpAddr,
    pub device: Option<&'a str>,
    pub code_id: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub client_id: &'a str,
    pub device: Option<&'a str>,
    pub peer: IpAddr,
}

pub struct Admission<R> {
    pub workspace: WorkspaceId,
    pub code_id: String,
    pub reservation: Option<R>,
}

/// Only explicit denials go on the wire. An unavailable store must not be
/// mistaken for revoked credentials.
#[derive(Debug)]
pub enum Refusal {
    DeviceRequired,
    Reject(RejectReason),
    Internal(anyhow::Error),
}

impl Refusal {
    pub fn internal(error: impl Into<anyhow::Error>) -> Self {
        Self::Internal(error.into())
    }
}

impl From<RejectReason> for Refusal {
    fn from(reason: RejectReason) -> Self {
        Self::Reject(reason)
    }
}

/// Only fresh redemptions check fresh-run limits. A subscription belongs
/// to a session that has already passed admission and confirmed its use.
pub enum TicketUse {
    Redeem(IpAddr),
    Refresh(String),
}

pub enum DeviceOutcome {
    Pending(DevicePending),
    Granted(TicketGrant),
}

/// The host derives this role from the admitted server-side Code, never
/// from the hostname, claimed device ID or a later subscription request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RelayRole {
    Peer,
    Controller,
    Assistant,
}

impl RelayRole {
    pub fn lease_id(self, client: &str) -> String {
        match self {
            Self::Controller => format!("controller:{client}"),
            Self::Assistant => format!("assistant:{client}"),
            Self::Peer => client.to_owned(),
        }
    }
}

pub struct TicketGrant {
    pub workspace: WorkspaceId,
    pub code_id: String,
    pub secret: Secret,
    pub role: TicketRole,
}

/// Only a controller ticket can supply private key material. No key fields
/// or ticket credentials should be logged by a host implementation.
pub enum TicketRole {
    Static { ssh_pubkey: Option<String> },
    Controller { private_key: String },
    Assistant { public_key: String },
}

/// Host policy and persistence. The relay owns TLS, framing, session
/// lifetimes, membership and forwarding. No storage lock crosses an await.
pub trait RelayStore: Send + Sync + 'static {
    /// Dropping an unconfirmed reservation must release the pending use.
    type Reservation: Send;
    type ConnectionId: Send;

    fn banned_ip(&self, peer: IpAddr) -> impl Future<Output = Result<bool>> + Send;

    fn authorize(
        self: &Arc<Self>,
        secret: &Secret,
        client: Client<'_>,
    ) -> impl Future<Output = Result<Admission<Self::Reservation>, Refusal>> + Send;

    /// Close the race between the initial policy check and joining the hub.
    fn still_allowed(
        &self,
        workspace: WorkspaceId,
        code_id: &str,
        client: Client<'_>,
    ) -> impl Future<Output = Result<bool>> + Send;

    fn confirm_use(
        &self,
        reservation: Self::Reservation,
        details: UseDetails<'_>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn resolve_ticket(
        &self,
        ticket: &TicketId,
        usage: TicketUse,
    ) -> impl Future<Output = Result<TicketGrant, Refusal>> + Send;

    fn authenticate_device(
        &self,
        _request: &DeviceRequest,
        _peer: IpAddr,
    ) -> impl Future<Output = Result<DeviceOutcome, Refusal>> + Send {
        std::future::ready(Err(RejectReason::InvalidCredential.into()))
    }

    fn role(&self, _code_id: &str) -> RelayRole {
        RelayRole::Peer
    }

    /// Hosts may bind a session to a more specific credential than the
    /// parent Code used to group members for rotation and revocation.
    fn member_code<'a>(&self, code_id: &'a str) -> &'a str {
        code_id
    }

    fn connected(
        &self,
        connection: NewConnection<'_>,
    ) -> impl Future<Output = Result<Self::ConnectionId>> + Send;

    fn disconnected(
        &self,
        id: Self::ConnectionId,
        rx_bytes: u64,
        tx_bytes: u64,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Hosts that account for direct traffic separately can persist both sets
    /// of counters at the same session boundary.
    fn disconnected_with_direct(
        &self,
        id: Self::ConnectionId,
        rx_bytes: u64,
        tx_bytes: u64,
        _direct: crate::proto::DirectStats,
    ) -> impl Future<Output = Result<()>> + Send {
        self.disconnected(id, rx_bytes, tx_bytes)
    }
}
