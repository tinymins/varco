//! One way for front ends to start a connection, wherever the NIC ends up living:
//! in this process when it has the rights, otherwise in an elevated helper.
use super::engine::{self, Counters, DeviceFactory, Directory, Phase, Status};
use super::netstack::NetstackFactory;
use super::ssh::{ListenSource, SshService};
use super::tun::TunFactory;
use crate::credential::Credential;
use crate::proto::{MemberSsh, SshQuery};
use russh::keys::{PrivateKey, PublicKey};
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::watch;

pub struct Connection {
    pub status: watch::Receiver<Status>,
    pub counters: Arc<Counters>,
    pub stop: watch::Sender<bool>,
    pub(crate) ssh: SshHost,
}

/// Where the SSH server runs: next to the connection, wherever that is.
pub(crate) enum SshHost {
    InProcess(ListenSource, Directory),
    #[cfg(unix)]
    Helper(super::helper::SshLink),
}

impl Connection {
    /// Each click has a fresh ID so a late reply can never satisfy a later one.
    pub fn member_ssh(
        &self,
        ip: Ipv4Addr,
    ) -> impl Future<Output = Option<MemberSsh>> + Send + 'static {
        let mut status = self.status.clone();
        let query = SshQuery {
            ip,
            id: rand::random(),
        };
        let available = status.borrow().member_ssh;
        if available {
            self.query_ssh(query);
        }
        async move {
            if !available {
                return None;
            }
            let reply = tokio::time::timeout(
                Duration::from_secs(2),
                status.wait_for(|s| {
                    s.phase != Phase::Connected
                        || s.ssh_reply.as_ref().is_some_and(|r| r.query == query)
                }),
            )
            .await
            .ok()?
            .ok()?;
            if reply.phase != Phase::Connected {
                return None;
            }
            reply.ssh_reply.as_ref()?.info.clone()
        }
    }

    pub(crate) fn query_ssh(&self, query: SshQuery) {
        match &self.ssh {
            SshHost::InProcess(_, directory) => directory.query(query),
            #[cfg(unix)]
            SshHost::Helper(link) => link.query(query),
        }
    }

    /// Follows the mesh address until stopped.
    pub fn start_ssh(
        &self,
        runtime: &Handle,
        allowed: PublicKey,
        host_key: PrivateKey,
    ) -> SshService {
        match &self.ssh {
            SshHost::InProcess(source, directory) => {
                let mut allowed = allowed;
                allowed.set_comment("");
                let public_key = allowed.to_openssh().unwrap_or_default();
                let service = SshService::start(
                    runtime,
                    allowed,
                    host_key,
                    self.status.clone(),
                    source.clone(),
                );
                directory.advertise(public_key, &service);
                service
            }
            #[cfg(unix)]
            SshHost::Helper(link) => link.start(allowed, &host_key),
        }
    }
}

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

pub fn start_in_process(runtime: &Handle, credential: Credential) -> Connection {
    spawn_engine(runtime, credential, TunFactory).0
}

/// Joins without a virtual NIC, so no rights are needed and the system's network
/// configuration is never touched. The only service offered is the SSH server.
pub fn start_ssh_only(runtime: &Handle, credential: Credential) -> Connection {
    spawn_engine(runtime, credential, NetstackFactory::new().0).0
}

pub(super) fn spawn_engine(
    runtime: &Handle,
    credential: Credential,
    factory: impl DeviceFactory,
) -> (Connection, tokio::task::JoinHandle<()>) {
    let (status_tx, status) = watch::channel(Status::default());
    let (stop, stop_rx) = watch::channel(false);
    let counters = Arc::new(Counters::default());
    let directory = Directory::default();
    let ssh = SshHost::InProcess(factory.ssh_source(), directory.clone());
    let task = runtime.spawn(engine::run_with_directory(
        credential,
        hostname(),
        factory,
        status_tx,
        counters.clone(),
        stop_rx,
        directory,
    ));
    (
        Connection {
            status,
            counters,
            stop,
            ssh,
        },
        task,
    )
}

/// Used by the GUI, which on Unix runs as the ordinary user: the connection and
/// the SSH server then live in an elevated helper, so remote shells are root.
pub fn start(runtime: &Handle, credential: Credential, ssh_only: bool) -> Connection {
    #[cfg(unix)]
    if !super::helper::is_root() {
        return super::helper::start_elevated(runtime, credential, ssh_only);
    }
    if ssh_only {
        start_ssh_only(runtime, credential)
    } else {
        start_in_process(runtime, credential)
    }
}
