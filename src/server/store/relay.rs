//! SQLite policy and accounting for the shared relay.
use super::{unix_now, AdmitError, NewConnection, Reservation, Store, UseDetails, WorkspaceId};
use crate::credential::Secret;
use crate::embed::TicketId;
use crate::proto::RejectReason;
use anyhow::Result;
use std::net::IpAddr;
use std::sync::Arc;
use varco_core::store::{
    Admission, Client, Refusal, RelayStore, TicketGrant, TicketRole, TicketUse,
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
        let blocked = |workspace| {
            self.blocked(workspace, client.client_id, client.device, client.peer, now)
                .map_err(Refusal::internal)
        };
        let admitted = match self.admit_code(secret, client.client_id, now) {
            Ok(Some(admitted)) => admitted,
            Ok(None) => return Err(RejectReason::InvalidCredential.into()),
            Err(AdmitError::Reject(reason)) => {
                // A ban takes precedence over a Code's exhausted use count.
                if let Some(workspace) = self
                    .lookup_code_workspace(secret)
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
            code_id: admitted.code_id,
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
        Ok(
            !self.blocked(workspace, client.client_id, client.device, client.peer, now)?
                && self.code_is_live(code_id)?
                && !self.globally_banned_ip(client.peer, now),
        )
    }

    async fn confirm_use(&self, reservation: Reservation, details: UseDetails<'_>) -> Result<()> {
        Ok(reservation.commit(&details, unix_now())?)
    }

    async fn resolve_ticket(
        &self,
        ticket: &TicketId,
        usage: TicketUse,
    ) -> Result<TicketGrant, Refusal> {
        let record = match usage {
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
            TicketRole::Controller {
                private_key: self
                    .controller_key(ticket)
                    .map_err(Refusal::internal)?
                    .ok_or(RejectReason::InvalidCredential)?,
            }
        } else {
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
        Ok(self.open_connection(&connection, unix_now())?)
    }

    async fn disconnected(&self, id: i64, rx_bytes: u64, tx_bytes: u64) -> Result<()> {
        Ok(self.close_connection(id, rx_bytes, tx_bytes, unix_now())?)
    }
}
