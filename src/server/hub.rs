//! Management operations which persist policy changes before disconnecting clients.
use super::store::{Ban, BanTarget, ChangeError, Store, Workspace, WorkspaceId};
use std::sync::Arc;
use varco_core::hub::Hub as NetworkHub;
pub use varco_core::hub::{
    Details, Forward, MemberView, Network, NetworkStats, Session, Traffic, LEASE_HOLD,
    SESSION_QUEUE,
};

pub struct Hub {
    pub(super) networks: Arc<NetworkHub>,
    store: Option<Arc<Store>>,
}

impl std::ops::Deref for Hub {
    type Target = NetworkHub;

    fn deref(&self) -> &Self::Target {
        &self.networks
    }
}

impl Hub {
    pub fn new(workspaces: &[Workspace]) -> Self {
        Self {
            networks: Arc::new(NetworkHub::new(workspaces)),
            store: None,
        }
    }

    pub fn with_store(mut self, store: Arc<Store>) -> Self {
        self.store = Some(store);
        self
    }

    pub fn store(&self) -> Option<&Arc<Store>> {
        self.store.as_ref()
    }

    fn require_store(&self) -> Result<&Arc<Store>, ChangeError> {
        self.store.as_ref().ok_or(ChangeError::NotFound)
    }

    /// Ends this run of the client. Whether it can come back after being started
    /// again depends on its Code.
    pub fn kick_member(
        &self,
        workspace: WorkspaceId,
        id: &str,
        now: u64,
    ) -> Result<MemberView, ChangeError> {
        let member = self
            .members(workspace)
            .into_iter()
            .find(|member| member.id == id)
            .ok_or(ChangeError::NotFound)?;
        self.require_store()?
            .kick(workspace, id, &member.hostname, now)?;
        self.disconnect_where(Some(workspace), |member| member.id == id);
        Ok(member)
    }

    pub fn delete_code(&self, workspace: WorkspaceId, id: &str) -> Result<(), ChangeError> {
        self.require_store()?.delete_code(workspace, id)?;
        self.disconnect_where(Some(workspace), |member| member.code.as_deref() == Some(id));
        Ok(())
    }

    /// A workspace's ban touches only its own members; `None` reaches all of them.
    pub fn add_ban(
        &self,
        workspace: Option<WorkspaceId>,
        target: BanTarget,
        note: &str,
        expires_at: Option<u64>,
        now: u64,
    ) -> Result<Ban, ChangeError> {
        let ban = self
            .require_store()?
            .add_ban(workspace, target, note, expires_at, now)?;
        self.disconnect_where(workspace, |member| {
            member.peer.is_some_and(|peer| ban.target.covers_ip(peer))
                || ban.target.covers_device(member.device.as_deref())
        });
        Ok(ban)
    }
}
