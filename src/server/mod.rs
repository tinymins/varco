//! TCP accept loop and per-connection tasks around the [`hub::Hub`].
pub mod admin;
pub mod hub;
pub mod store;

use crate::tls;
use anyhow::{Context, Result};
use hub::Hub;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use store::{unix_now, Store, SETTING_RELAY_LISTEN};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};
use varco_core::relay::Relay as CoreRelay;

const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:8444";

const DATABASE_FILE: &str = "varco.db";
const IDENTITY_FILE: &str = "varco-server.key";

pub fn default_data_dir() -> PathBuf {
    if cfg!(target_os = "linux") {
        return PathBuf::from("/var/lib/varco");
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("varco-server")
}

fn prepare_data_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing {}", dir.display()))?;
    }
    Ok(())
}

pub fn open_store(data_dir: &Path) -> Result<Store> {
    prepare_data_dir(data_dir)?;
    Store::open(&data_dir.join(DATABASE_FILE))
}

pub fn configure_socket(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Runs until the process exits. The relay starts once it has been given an address,
/// which on a new installation happens in the console.
pub async fn run(data_dir: &Path, admin_listen: &str) -> Result<()> {
    let store = Arc::new(open_store(data_dir)?);
    store.close_stale_connections(unix_now())?;
    let identity = tls::load_or_create_identity(&data_dir.join(IDENTITY_FILE))?;
    let hub = Arc::new(Hub::new(&store.workspaces()?).with_store(store.clone()));
    let relay = Arc::new(Relay::new(hub.clone(), tls::server_config(&identity)?));
    if let Some(listen) = store.setting(SETTING_RELAY_LISTEN)? {
        // Not fatal: the console is where this gets corrected.
        if let Err(detail) = relay.listen(&listen).await {
            error!(%listen, error = %format!("{detail:#}"), "relay not started");
        }
    }
    let console = admin::Console::new(hub, relay, identity.pin);
    admin::spawn(admin_listen, console).await?;
    info!(data_dir = %data_dir.display(), "server started");
    loop {
        tokio::time::sleep(PURGE_INTERVAL).await;
        if let Err(detail) = store.purge(unix_now()) {
            warn!(%detail, "old records not removed");
        }
    }
}

/// The relay's listening socket, which the console can move while members stay
/// connected: a connection's tasks do not depend on the task that accepted it.
pub struct Relay {
    core: Arc<CoreRelay<Store>>,
    running: tokio::sync::Mutex<Option<(String, tokio::task::JoinHandle<()>)>>,
}

impl Relay {
    pub fn new(hub: Arc<Hub>, tls_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            core: Arc::new(CoreRelay::new(
                hub.networks.clone(),
                hub.store().expect("the server always has a store").clone(),
                tls_config,
            )),
            running: tokio::sync::Mutex::new(None),
        }
    }

    /// The new socket is bound first, so a bad address leaves the old one working.
    pub async fn listen(&self, listen: &str) -> Result<()> {
        let mut running = self.running.lock().await;
        if running
            .as_ref()
            .is_some_and(|(current, _)| current == listen)
        {
            return Ok(());
        }
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding {listen}"))?;
        let core = self.core.clone();
        let task = tokio::spawn(async move {
            if let Err(detail) = accept_tcp(listener, core).await {
                error!(error = %format!("{detail:#}"), "relay stopped");
            }
        });
        if let Some((_, old)) = running.replace((listen.to_owned(), task)) {
            old.abort();
        }
        info!(%listen, "relay listening");
        Ok(())
    }

    pub async fn serve_stream<S>(&self, stream: S, peer: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.core.serve_stream(stream, peer).await;
    }

    pub async fn listening_on(&self) -> Option<String> {
        self.running
            .lock()
            .await
            .as_ref()
            .filter(|(_, task)| !task.is_finished())
            .map(|(listen, _)| listen.clone())
    }
}

pub async fn serve(
    listener: TcpListener,
    hub: Arc<Hub>,
    tls_config: Arc<rustls::ServerConfig>,
) -> Result<()> {
    accept_tcp(listener, Relay::new(hub, tls_config).core).await
}

async fn accept_tcp(listener: TcpListener, core: Arc<CoreRelay<Store>>) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // Running out of file descriptors and the like must not end the server.
            Err(error) => {
                warn!(%error, "accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        if let Err(error) = configure_socket(&stream) {
            debug!(%peer, %error, "socket options not applied");
        }
        if let Some(task) = core.try_serve_stream(stream, peer.ip()) {
            tokio::spawn(task);
        }
    }
}
