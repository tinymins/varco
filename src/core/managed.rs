//! A ticket's role is decided by the relay. Its SSH key can change while
//! the network session (and the machine's own SSH host key) stays the same.
use super::backend::Connection;
use super::engine;
use super::error::FailReason;
use super::ssh::{identity, store};
use crate::credential::Credential;
use crate::embed::TicketId;
use crate::launch::{Launch, ResolvedTicket};
use crate::proto::ManagedKey;
use anyhow::{ensure, Result};
use russh::keys::PublicKey;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub struct Access {
    pub credential: Credential,
    pub managed: Option<ManagedTicket>,
}

impl Access {
    pub fn direct(credential: Credential) -> Self {
        Self {
            credential,
            managed: None,
        }
    }

    pub async fn redeem(ticket: &ResolvedTicket) -> Result<Self, FailReason> {
        let (credential, key) =
            engine::redeem_session(&ticket.server, ticket.pin, &ticket.ticket).await?;
        Ok(Self::from_ticket(ticket, credential, key))
    }

    pub async fn redeem_with_prompt(
        ticket: &ResolvedTicket,
        prompt: impl FnOnce(super::authorization::Prompt),
    ) -> Result<Self, FailReason> {
        let (credential, key) =
            engine::redeem_with_prompt(&ticket.server, ticket.pin, &ticket.ticket, prompt).await?;
        Ok(Self::from_ticket(ticket, credential, key))
    }

    fn from_ticket(
        ticket: &ResolvedTicket,
        credential: Credential,
        key: Option<ManagedKey>,
    ) -> Self {
        Self {
            credential,
            managed: key.map(|key| ManagedTicket {
                id: ticket.ticket,
                key,
            }),
        }
    }

    /// A controller must join the network, never start a listener from a
    /// previously configured key. An assistant always uses its managed key.
    pub fn settings(&self, launch: &Launch) -> (bool, Option<String>) {
        if let Some(ticket) = &self.managed {
            return (
                ticket.key.ssh_pubkey.is_some(),
                ticket.key.ssh_pubkey.clone(),
            );
        }
        (
            launch.ssh_only_for(&self.credential),
            launch.granted_key(&self.credential),
        )
    }
}

#[derive(Serialize, Deserialize)]
pub struct ManagedTicket {
    id: TicketId,
    key: ManagedKey,
}

impl ManagedTicket {
    pub fn watch(self, connection: &Connection) -> Result<KeyWatch> {
        let identity = self
            .key
            .ssh_private_key
            .as_deref()
            .map(|key| identity::install(&self.id, key))
            .transpose()?;
        Ok(KeyWatch {
            updates: connection.watch_key(self.id),
            current: self,
            identity,
        })
    }
}

pub struct KeyWatch {
    updates: watch::Receiver<Option<ManagedKey>>,
    current: ManagedTicket,
    pub identity: Option<identity::Identity>,
}

impl KeyWatch {
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.updates.changed().await
    }

    /// Install a changed controller identity or return the new authorization
    /// for the local SSH listener. Reconnects can deliver the same key again.
    pub fn refresh(&mut self) -> Result<Option<PublicKey>> {
        let Some(key) = self
            .updates
            .borrow_and_update()
            .as_ref()
            .filter(|k| **k != self.current.key)
            .cloned()
        else {
            return Ok(None);
        };
        ensure!(key.secret == self.current.key.secret, "凭证不匹配");
        let allowed = match (
            &key.ssh_private_key,
            &key.ssh_pubkey,
            self.identity.is_some(),
        ) {
            (Some(private), None, true) => {
                self.identity = Some(identity::install(&self.current.id, private)?);
                None
            }
            (None, Some(public), false) => Some(store::parse_public_key(public)?),
            _ => anyhow::bail!("SSH 密钥类型不匹配"),
        };
        self.current.key = key;
        Ok(allowed)
    }
}
