//! SQLite policy and accounting for the shared relay.
use super::devices::{assistant_code, controller_session};
use super::{unix_now, AdmitError, NewConnection, Reservation, Store, UseDetails, WorkspaceId};
use crate::credential::Secret;
use crate::embed::TicketId;
use crate::proto::RejectReason;
use anyhow::Result;
use std::net::IpAddr;
use std::sync::Arc;
use varco_core::device::DeviceRequest;
use varco_core::store::{
    Admission, Client, DeviceOutcome, Refusal, RelayRole, RelayStore, TicketGrant, TicketRole,
    TicketUse,
};

impl RelayStore for Store {
    type Reservation = Reservation;
    type ConnectionId = i64;

    async fn banned_ip(&self, peer: IpAddr) -> Result<bool> {
        Ok(self.globally_banned_ip(peer, unix_now()))
    }

    async fn authorize(
        self: &Arc<Self>,
        secret: &Secret,
        client: Client<'_>,
    ) -> Result<Admission<Reservation>, Refusal> {
        let now = unix_now();
        let (base, managed) = self
            .network_credential(secret, client, now)
            .map_err(Refusal::internal)?;
        let role = self.role(managed.as_deref().unwrap_or_default());
        let lease_id = role.lease_id(client.client_id);
        let blocked = |workspace| {
            self.blocked(workspace, &lease_id, client.device, client.peer, now)
                .map_err(Refusal::internal)
        };
        let admitted = match self.admit_member(&base, &lease_id, role, now) {
            Ok(Some(admitted)) => admitted,
            Ok(None) => return Err(RejectReason::InvalidCredential.into()),
            Err(AdmitError::Reject(reason)) => {
                // A ban takes precedence over a Code's exhausted use count.
                if let Some(workspace) = self
                    .lookup_code_workspace(&base)
                    .map_err(Refusal::internal)?
                {
                    if blocked(workspace)? {
                        return Err(RejectReason::Removed.into());
                    }
                }
                return Err(reason.into());
            }
            Err(AdmitError::Db(detail)) => return Err(Refusal::internal(detail)),
        };
        if blocked(admitted.workspace)? {
            return Err(RejectReason::Removed.into());
        }
        Ok(Admission {
            workspace: admitted.workspace,
            code_id: managed.unwrap_or(admitted.code_id),
            reservation: admitted.reservation,
        })
    }

    async fn still_allowed(
        &self,
        workspace: WorkspaceId,
        code_id: &str,
        client: Client<'_>,
    ) -> Result<bool> {
        let now = unix_now();
        let lease_id = self.role(code_id).lease_id(client.client_id);
        if self.blocked(workspace, &lease_id, client.device, client.peer, now)?
            || self.globally_banned_ip(client.peer, now)
        {
            return Ok(false);
        }
        if let Some(session) = controller_session(code_id) {
            return Ok(self.renew_controller(workspace, session, client, now)?);
        }
        Ok(self.code_is_live(self.member_code(code_id))?)
    }

    fn role(&self, code: &str) -> RelayRole {
        if controller_session(code).is_some() {
            RelayRole::Controller
        } else if code.ends_with(":assistant") {
            RelayRole::Assistant
        } else {
            RelayRole::Peer
        }
    }

    fn member_code<'a>(&self, code: &'a str) -> &'a str {
        code.split_once(':').map_or(code, |(id, _)| id)
    }

    async fn authenticate_device(
        &self,
        req: &DeviceRequest,
        peer: IpAddr,
    ) -> Result<DeviceOutcome, Refusal> {
        self.device(req, peer, unix_now())
            .map_err(|error| match error {
                AdmitError::Reject(reason) => Refusal::Reject(reason),
                AdmitError::Db(detail) => Refusal::internal(detail),
            })
    }

    async fn confirm_use(&self, reservation: Reservation, details: UseDetails<'_>) -> Result<()> {
        Ok(reservation.commit(&details, unix_now())?)
    }

    async fn resolve_ticket(
        &self,
        ticket: &TicketId,
        usage: TicketUse,
    ) -> Result<TicketGrant, Refusal> {
        let mut record = match usage {
            TicketUse::Redeem(peer) => {
                let now = unix_now();
                let blocked = |workspace| {
                    self.blocked(workspace, "", None, peer, now)
                        .map_err(Refusal::internal)
                };
                match self.redeem_assist_ticket(ticket, now) {
                    Ok(Some(record)) if blocked(record.workspace_id)? => {
                        return Err(RejectReason::Removed.into())
                    }
                    Ok(Some(record)) => record,
                    Ok(None) => return Err(RejectReason::InvalidCredential.into()),
                    Err(AdmitError::Reject(reason)) => {
                        if let Some(record) =
                            self.find_assist_ticket(ticket).map_err(Refusal::internal)?
                        {
                            if blocked(record.workspace_id)? {
                                return Err(RejectReason::Removed.into());
                            }
                        }
                        return Err(reason.into());
                    }
                    Err(AdmitError::Db(detail)) => return Err(Refusal::internal(detail)),
                }
            }
            TicketUse::Refresh(_) => self
                .find_assist_ticket(ticket)
                .map_err(Refusal::internal)?
                .ok_or(RejectReason::InvalidCredential)?,
        };
        let role = if !record.managed {
            TicketRole::Static {
                ssh_pubkey: record.ssh_pubkey,
            }
        } else if record.controller {
            let TicketUse::Refresh(code) = usage else {
                return Err(Refusal::DeviceRequired);
            };
            let session = controller_session(&code).ok_or(RejectReason::InvalidCredential)?;
            let private_key = self
                .refresh_controller(ticket, session, unix_now())
                .map_err(Refusal::internal)?
                .ok_or(RejectReason::InvalidCredential)?;
            record.code_id = code;
            // The relay retains the live secret, only its digest is stored.
            record.secret = [0; 32];
            TicketRole::Controller { private_key }
        } else {
            record.secret = self.assistant_secret(&record).map_err(Refusal::internal)?;
            record.code_id = assistant_code(&record.code_id);
            TicketRole::Assistant {
                public_key: record.ssh_pubkey.ok_or(RejectReason::InvalidCredential)?,
            }
        };
        Ok(TicketGrant {
            workspace: record.workspace_id,
            code_id: record.code_id,
            secret: record.secret,
            role,
        })
    }

    async fn connected(&self, connection: NewConnection<'_>) -> Result<i64> {
        let code = connection.code_id.unwrap_or_default();
        let lease_id = self.role(code).lease_id(connection.client);
        Ok(self.open_connection(
            &NewConnection {
                client: &lease_id,
                code_id: connection.code_id.map(|s| self.member_code(s)),
                ..connection
            },
            unix_now(),
        )?)
    }

    async fn disconnected(&self, id: i64, rx_bytes: u64, tx_bytes: u64) -> Result<()> {
        Ok(self.close_connection(id, rx_bytes, tx_bytes, unix_now())?)
    }
}
