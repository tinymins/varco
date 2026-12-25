//! One way for front ends to start a connection, wherever the NIC ends up living:
//! in this process when it has the rights, otherwise in an elevated helper.
use super::engine::{self, Counters, DeviceFactory, Directory, Phase, SessionResume, Status};
use super::netstack::NetstackFactory;
use super::ssh::{ListenSource, SshService};
use super::tun::TunFactory;
use crate::credential::{generate_secret, Credential, Secret};
use crate::embed::TicketId;
use crate::proto::{ManagedKey, MemberSsh, SshQuery};
use russh::keys::{PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::watch;

/// Memory-only identity of one running client process. Toggling a connection off
/// and on in the same window reuses the derived `client_id` so the server replaces
/// any lingering socket in place and keeps the same IP, while restarting the
/// program produces a fresh identity for Code use counts and admin kicks.
pub struct ClientRun {
    seed: [u8; 32],
    last_ips: HashMap<(String, Secret), Ipv4Addr>,
}

impl Default for ClientRun {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientRun {
    pub fn new() -> Self {
        Self {
            seed: generate_secret(),
            last_ips: HashMap::new(),
        }
    }

    pub fn client_id(&self, credential: &Credential) -> String {
        let digest = Sha256::new()
            .chain_update("varco-client-run-v1:")
            .chain_update(self.seed)
            .chain_update(&credential.server)
            .chain_update([0])
            .chain_update(credential.pin)
            .chain_update(credential.secret)
            .finalize();
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn remember_ip(&mut self, credential: &Credential, ip: Ipv4Addr) {
        self.last_ips
            .insert((credential.server.clone(), credential.secret), ip);
    }

    pub fn resume(&self, credential: &Credential) -> SessionResume {
        SessionResume {
            client_id: self.client_id(credential),
            prev_ip: self
                .last_ips
                .get(&(credential.server.clone(), credential.secret))
                .copied(),
        }
    }
}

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
    /// Follow the managed ticket used to join this session, including reconnects.
    pub fn watch_key(&self, ticket: TicketId) -> watch::Receiver<Option<ManagedKey>> {
        match &self.ssh {
            SshHost::InProcess(_, directory) => directory.watch_key(ticket),
            #[cfg(unix)]
            SshHost::Helper(link) => link.watch_key(ticket),
        }
    }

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
    spawn_engine_with_resume(runtime, credential, factory, SessionResume::default())
}

pub(super) fn spawn_engine_with_resume(
    runtime: &Handle,
    credential: Credential,
    factory: impl DeviceFactory,
    resume: SessionResume,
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
        resume,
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
    start_with_resume(runtime, credential, ssh_only, SessionResume::default())
}

pub fn start_with_resume(
    runtime: &Handle,
    credential: Credential,
    ssh_only: bool,
    resume: SessionResume,
) -> Connection {
    #[cfg(unix)]
    if !super::helper::is_root() {
        return super::helper::start_elevated_with_resume(runtime, credential, ssh_only, resume);
    }
    if ssh_only {
        spawn_engine_with_resume(runtime, credential, NetstackFactory::new().0, resume).0
    } else {
        spawn_engine_with_resume(runtime, credential, TunFactory, resume).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(server: &str, secret_byte: u8) -> Credential {
        Credential {
            server: server.to_owned(),
            pin: [7; 32],
            secret: [secret_byte; 32],
            ssh_pubkey: None,
        }
    }

    #[test]
    fn client_run_reuses_id_per_credential_and_rotates_across_runs() {
        let mut run1 = ClientRun::new();
        let cred_a = sample("vpn.example.com:8443", 1);
        let cred_b = sample("vpn.example.com:8443", 2);
        assert_eq!(run1.client_id(&cred_a), run1.client_id(&cred_a));
        assert_eq!(run1.client_id(&cred_a).len(), 32);
        assert_ne!(run1.client_id(&cred_a), run1.client_id(&cred_b));

        let ip = Ipv4Addr::new(10, 77, 1, 9);
        run1.remember_ip(&cred_a, ip);
        assert_eq!(run1.resume(&cred_a).prev_ip, Some(ip));
        assert_eq!(run1.resume(&cred_b).prev_ip, None);

        let run2 = ClientRun::new();
        assert_ne!(run1.client_id(&cred_a), run2.client_id(&cred_a));
    }
}
