//! The window. Holds no connection logic: it starts a backend and shows its state.
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::{Cell, RefCell};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use varco::core::authorization::Prompt;
use varco::core::backend::{self, ClientRun, Connection};
use varco::core::engine::{DirectPath, Phase, Status};
use varco::core::error::FailReason;
use varco::core::managed::{Access, KeyWatch};
use varco::core::ssh::identity::Identity;
use varco::core::ssh::{self, store, SshService, SshState};
use varco::credential::{compose, Credential};
use varco::launch::{Launch, ResolvedTicket, Target};
use varco::proto::{Member, MemberSsh};

slint::include_modules!();

const REFRESH: Duration = Duration::from_millis(500);
const SHUTDOWN_WAIT: Duration = Duration::from_secs(3);

const GREEN: slint::Color = slint::Color::from_rgb_u8(0x1a, 0x7f, 0x37);
const RED: slint::Color = slint::Color::from_rgb_u8(0xb4, 0x23, 0x18);
const AMBER: slint::Color = slint::Color::from_rgb_u8(0xb5, 0x47, 0x08);

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn traffic_line(total: u64, previous: u64, elapsed: Duration, assist: bool) -> SharedString {
    let per_second = total.saturating_sub(previous) as f64 / elapsed.as_secs_f64().max(0.001);
    let rate = format!("{}/s", format_bytes(per_second as u64));
    if assist || cfg!(varco_custom_ui) {
        rate.into()
    } else {
        format!("{}   {rate}", format_bytes(total)).into()
    }
}

/// Reflects the key field. A key that fails here cannot be switched on.
fn show_key_validity(app: &App, text: &str) {
    match store::parse_public_key(text) {
        Ok(_) => {
            app.set_ssh_key_valid(true);
            app.set_ssh_key_error(SharedString::new());
        }
        Err(error) => {
            app.set_ssh_key_valid(false);
            // An empty field is the normal starting point, not a mistake.
            let show = error != store::KeyError::Empty;
            app.set_ssh_key_error(if show {
                error.to_string().into()
            } else {
                SharedString::new()
            });
        }
    }
}

fn show_ssh(app: &App, service: &SshService) {
    let state = service.state.borrow().clone();
    match state {
        SshState::Off | SshState::Starting => {
            app.set_ssh_status("启动中…".into());
            app.set_ssh_status_color(AMBER);
            app.set_ssh_command(SharedString::new());
        }
        SshState::Listening {
            ip,
            connections,
            user,
        } => {
            app.set_ssh_status(format!("● 已开启 · {connections} 个连接").into());
            app.set_ssh_status_color(GREEN);
            let command = format!("ssh -p {} {user}@{ip}", ssh::PORT);
            app.set_ssh_command(command.into());
        }
        SshState::Error(message) => {
            app.set_ssh_status(message.into());
            app.set_ssh_status_color(RED);
            app.set_ssh_command(SharedString::new());
        }
    }
}

fn turn_ssh_off(app: &App, runtime: &Handle, slot: &mut Option<SshService>) {
    if let Some(service) = slot.take() {
        runtime.spawn(service.stop());
    }
    app.set_ssh_on(false);
    app.set_ssh_status(SharedString::new());
    app.set_ssh_command(SharedString::new());
    app.set_ssh_authorized_key(SharedString::new());
    app.set_ssh_fingerprint(SharedString::new());
}

fn member_clipboard(
    ip: Ipv4Addr,
    hostname: &str,
    ssh: Option<MemberSsh>,
    identity: Option<&Identity>,
) -> SharedString {
    // Treat peer-provided names as untrusted even on comment lines: people
    // paste the entire block into terminals with different comment rules.
    let safe = |c: char| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.');
    let name = hostname.replace(|c| !safe(c), "_");
    let mut text = format!("# IP {ip}\n# 主机名 {name}");
    if let Some(info) = ssh {
        let user = info.user.trim();
        let target = if user.is_empty() || user.starts_with('-') || !user.chars().all(safe) {
            // Varco authenticates by public key and ignores the login name.
            ip.to_string()
        } else if user.contains(' ') {
            format!("\"{user}@{ip}\"")
        } else {
            format!("{user}@{ip}")
        };
        let option = identity
            .filter(|id| id.public_key == info.authorized_key)
            .map(|id| format!(" {}", id.ssh_option()))
            .unwrap_or_default();
        text.push_str(&format!(
            "\n# SSH 授权公钥 {}\n# SSH 主机指纹 {}\nssh{option} -p {} {target}",
            info.authorized_key, info.host_fingerprint, info.port
        ));
    }
    text.into()
}

struct Session {
    connection: Connection,
    credential: Credential,
    /// Keeps another window from opening a second connection to this same Code.
    _credential_guard: Option<instance::SlotGuard>,
    /// The key this connection was started with: used, and never remembered.
    package_key: Option<String>,
    key_watch: Option<KeyWatch>,
    stopping_ssh: Option<tokio::task::JoinHandle<()>>,
    last_tx: u64,
    last_rx: u64,
    last_tick: Instant,
}

impl Session {
    /// Keep processing GUI events while the previous listener and sessions
    /// release the address. Multiple rotations during shutdown use the last key.
    fn refresh_key(
        &mut self,
        app: &App,
        runtime: &Handle,
        service: &mut Option<SshService>,
    ) -> anyhow::Result<()> {
        let Some(watch) = &mut self.key_watch else {
            return Ok(());
        };
        if let Some(key) = watch.refresh()? {
            app.set_assist_ready(false);
            self.package_key = Some(key.to_openssh()?);
            if let Some(old) = service.take() {
                self.stopping_ssh = Some(runtime.spawn(old.stop()));
            }
        }
        if self
            .stopping_ssh
            .as_ref()
            .is_some_and(|task| task.is_finished())
        {
            self.stopping_ssh = None;
            let key = self.package_key.as_deref().expect("managed SSH public key");
            app.set_ssh_pubkey(key.into());
            *service = start_ssh(app, runtime, &self.connection, Some(key));
        }
        Ok(())
    }
}

fn install_member_copy(
    app: &App,
    session: Rc<RefCell<Option<Session>>>,
    ssh_service: Rc<RefCell<Option<SshService>>>,
    runtime: Handle,
) {
    let weak = app.as_weak();
    app.on_copy_member(move |member, request| {
        let session = session.borrow();
        let (Some(active), Ok(ip)) = (session.as_ref(), member.ip.parse::<Ipv4Addr>()) else {
            return;
        };
        let connection = &active.connection;
        if member.is_self {
            let Some(app) = weak.upgrade() else { return };
            let info =
                ssh_service
                    .borrow()
                    .as_ref()
                    .and_then(|service| match &*service.state.borrow() {
                        SshState::Listening {
                            ip: bound, user, ..
                        } if *bound == ip => Some(MemberSsh {
                            authorized_key: app.get_ssh_authorized_key().to_string(),
                            host_fingerprint: service.host_fingerprint.clone(),
                            user: user.clone(),
                            port: ssh::PORT,
                        }),
                        _ => None,
                    });
            app.invoke_member_copy_ready(
                request,
                member.ip,
                member_clipboard(ip, &member.hostname, info, None),
            );
            return;
        }

        let query = connection.member_ssh(ip);
        let identity = active
            .key_watch
            .as_ref()
            .and_then(|watch| watch.identity.clone());
        let status = connection.status.clone();
        let stop = connection.stop.clone();
        let hostname = member.hostname.to_string();
        let weak = weak.clone();
        runtime.spawn(async move {
            let info = query.await;
            let _ = weak.upgrade_in_event_loop(move |app| {
                let current = status.borrow();
                if !*stop.borrow()
                    && matches!(current.phase, Phase::Connected)
                    && current
                        .members
                        .iter()
                        .any(|m| m.ip == ip && m.hostname == hostname)
                {
                    app.invoke_member_copy_ready(
                        request,
                        ip.to_string().into(),
                        member_clipboard(ip, &hostname, info, identity.as_ref()),
                    );
                }
            });
        });
    });
}

#[derive(Clone)]
enum PendingRetry {
    Code(String),
    Ticket(ResolvedTicket),
}

fn show_assist_failure(app: &App, reason: &FailReason) {
    let (title, retry) = match reason {
        FailReason::CodeUsed
        | FailReason::CodeExpired
        | FailReason::CredentialRejected
        | FailReason::Removed => ("协助已结束或链接已失效", false),
        FailReason::VersionMismatch => ("协助程序需要更新", false),
        FailReason::NoPrivilege => ("需要系统授权", true),
        _ => ("连接失败", true),
    };
    set_assist_failure(app, title, retry);
}

fn set_assist_failure(app: &App, title: &str, can_retry: bool) {
    app.set_assist_error_title(title.into());
    app.set_assist_can_retry(can_retry);
}

fn member_row(member: &Member, local_ip: Ipv4Addr, status: &Status) -> MemberRow {
    let route = if member.ip == local_ip || status.phase != Phase::Connected {
        String::new()
    } else {
        match status.direct.get(&member.ip) {
            Some(DirectPath::Probing) => "中继 · 打洞中".into(),
            Some(DirectPath::Relayed(reason)) => {
                let detail = match reason.as_str() {
                    "端口映射随目标变化，打洞超时" => "端口映射变化",
                    "打洞期间对端或中继关闭配对" => "配对已关闭",
                    other => other,
                };
                format!("中继 · {detail}")
            }
            Some(DirectPath::Connected { lan, ipv6, rtt_ms }) => {
                let kind = if *lan {
                    "局域网"
                } else if *ipv6 {
                    "IPv6"
                } else {
                    "P2P"
                };
                format!("{kind}直连 · {rtt_ms} ms")
            }
            None => "中继".into(),
        }
    };
    MemberRow {
        route: route.into(),
        hostname: member.hostname.as_str().into(),
        ip: member.ip.to_string().into(),
        is_self: member.ip == local_ip,
    }
}

fn show_status(app: &App, status: &Status) {
    match &status.phase {
        Phase::Connected => {
            app.set_status_text("已连接".into());
            app.set_status_color(GREEN);
        }
        Phase::Reconnecting {
            attempt,
            retry_in_secs,
            last_error,
        } => {
            let text =
                format!("重连中（第 {attempt} 次，约 {retry_in_secs} 秒后重试）：{last_error}");
            app.set_status_text(text.into());
            app.set_status_color(AMBER);
        }
        _ => {}
    }
    if let Some(net) = &status.net {
        app.set_network(net.network.as_str().into());
        app.set_ip(net.ip.to_string().into());
        app.set_cidr(net.cidr().to_string().into());
        let rows = status.members.iter().map(|m| member_row(m, net.ip, status));
        #[cfg(varco_custom_ui)]
        let rows = {
            let query = app.get_search().trim().to_lowercase();
            rows.filter(move |row| {
                !row.is_self
                    && (query.is_empty()
                        || row.hostname.to_lowercase().contains(&query)
                        || row.ip.contains(&query))
            })
        };
        let rows: Vec<MemberRow> = rows.collect();
        // Keep the button under the pointer alive across a refresh mid-click.
        if !app.get_members().iter().eq(rows.iter().cloned()) {
            app.set_members(ModelRc::new(VecModel::from(rows)));
        }
    }
    app.set_latency(match status.rtt_ms {
        Some(ms) => format!("{ms} ms").into(),
        None => "—".into(),
    });
}

fn tick(
    app: &App,
    slot: &mut Option<Session>,
    ssh_service: Option<&SshService>,
    client_run: &RefCell<ClientRun>,
) {
    let Some(session) = slot.as_mut() else {
        return;
    };
    let status = session.connection.status.borrow().clone();
    if let Some(net) = &status.net {
        client_run
            .borrow_mut()
            .remember_ip(&session.credential, net.ip);
    }
    let elapsed = session.last_tick.elapsed();
    let counters = &session.connection.counters;
    let (tx, rx) = (
        counters.tx_bytes.load(Ordering::Relaxed),
        counters.rx_bytes.load(Ordering::Relaxed),
    );
    let assist = app.get_assist_mode();
    app.set_upload(traffic_line(tx, session.last_tx, elapsed, assist));
    app.set_download(traffic_line(rx, session.last_rx, elapsed, assist));
    session.last_tx = tx;
    session.last_rx = rx;
    session.last_tick = Instant::now();

    match &status.phase {
        Phase::Connecting => {}
        Phase::Connected | Phase::Reconnecting { .. } => {
            app.set_busy(false);
            if assist {
                let state = ssh_service.map(|s| s.state.borrow().clone());
                if session.stopping_ssh.is_none()
                    && matches!(state, Some(SshState::Error(_)) | None)
                {
                    // Without a working SSH server there is no assistance to offer.
                    let _ = session.connection.stop.send(true);
                    *slot = None;
                    app.set_joined(false);
                    set_assist_failure(app, "连接失败", true);
                    return;
                }
                let reconnecting = matches!(status.phase, Phase::Reconnecting { .. });
                let ready = !reconnecting
                    && matches!(state,
                    Some(SshState::Listening { ip, .. }) if status.net.as_ref().is_some_and(|n| n.ip == ip));
                // Use the hostname as published to the controller, including server sanitization.
                let local = status.net.as_ref().and_then(|net| {
                    status
                        .members
                        .iter()
                        .find(|m| m.ip == net.ip)
                        .map(|m| member_row(m, net.ip, &status))
                });
                app.set_assist_member(local.unwrap_or_default());
                app.set_assist_ready(ready);
                app.set_status_color(if ready { GREEN } else { AMBER });
                app.set_status_text(
                    if reconnecting {
                        "重连中…"
                    } else if ready {
                        "已连接"
                    } else {
                        "连接中…"
                    }
                    .into(),
                );
            } else {
                show_status(app, &status);
            }
            app.set_joined(true);
        }
        Phase::Failed(reason) => {
            if assist {
                show_assist_failure(app, reason);
            } else if session.key_watch.is_some()
                && matches!(
                    reason,
                    FailReason::Removed | FailReason::CredentialRejected | FailReason::CodeExpired
                )
            {
                select_role(app, true);
                set_assist_failure(app, "设备授权已失效", true);
            } else {
                app.set_error_text(reason.to_string().into());
            }
            app.set_busy(false);
            app.set_joined(false);
            *slot = None;
        }
        Phase::Stopped => {
            app.set_busy(false);
            app.set_joined(false);
            *slot = None;
        }
    }
}

fn show_code_effect(app: &App, settings: &Launch, ticked_for_key: &Cell<bool>, code: &str) {
    if settings.ssh_only_explicit {
        return;
    }
    let credential = settings.credential(code).ok();
    let wanted = credential
        .as_ref()
        .is_some_and(|credential| settings.ssh_only_for(credential));
    if wanted && !app.get_ssh_only() {
        app.set_ssh_only(true);
        ticked_for_key.set(true);
    } else if !wanted && ticked_for_key.replace(false) {
        app.set_ssh_only(false);
    }
}

fn show_compose_result(app: &App) {
    let code = app.get_compose_code();
    let key = app.get_compose_key();
    app.set_copied(false);
    if code.trim().is_empty() || key.trim().is_empty() {
        app.set_compose_result(SharedString::new());
        app.set_compose_info(SharedString::new());
        app.set_compose_error(SharedString::new());
        return;
    }
    match compose(&code, &key) {
        Ok(composed) => {
            let replaced = if composed.replaced_key {
                "，已替换原公钥"
            } else {
                ""
            };
            app.set_compose_result(composed.code.into());
            app.set_compose_info(
                format!(
                    "服务端 {} · 公钥 {}{replaced}",
                    composed.server, composed.key_fingerprint
                )
                .into(),
            );
            app.set_compose_error(SharedString::new());
        }
        Err(error) => {
            app.set_compose_result(SharedString::new());
            app.set_compose_info(SharedString::new());
            app.set_compose_error(error.to_string().into());
        }
    }
}

/// Where most people's key already is. Only a file that holds a valid public key
/// is offered, and nothing else in that folder is touched.
fn default_public_key() -> Option<String> {
    let path = dirs::home_dir()?.join(".ssh").join("id_ed25519.pub");
    let text = std::fs::read_to_string(path).ok()?;
    store::parse_public_key(&text).ok()?;
    Some(text.trim().to_owned())
}

/// Whether the key in the field came with the package rather than from this window.
fn is_configured_key(configured: Option<&str>, key: &str) -> bool {
    configured.is_some_and(|configured| configured.trim() == key.trim())
}

/// A key that came with the package is only used, never remembered, so deleting
/// the package's settings really does end its access.
fn start_ssh(
    app: &App,
    runtime: &Handle,
    connection: &Connection,
    configured: Option<&str>,
) -> Option<SshService> {
    let key = app.get_ssh_pubkey();
    let from_package = is_configured_key(configured, &key);
    let saved = if from_package {
        Ok(())
    } else {
        store::Store::open_default().and_then(|s| s.save_authorized_key(&key))
    };
    match saved.and_then(|()| ssh::prepare(&key)) {
        Ok((allowed, host_key)) => {
            let authorized_key = key
                .split_ascii_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            let started = connection.start_ssh(runtime, allowed, host_key);
            app.set_ssh_on(true);
            app.set_ssh_authorized_key(authorized_key.into());
            app.set_ssh_fingerprint(started.host_fingerprint.as_str().into());
            show_ssh(app, &started);
            Some(started)
        }
        Err(error) => {
            app.set_ssh_on(false);
            app.set_ssh_key_error(error.to_string().into());
            None
        }
    }
}

fn raise_window(app: &App) {
    use slint::winit_030::WinitWindowAccessor;
    app.window().set_minimized(false);
    let _ = app.show();
    app.window().with_winit_window(|window| {
        window.set_minimized(false);
        window.set_visible(true);
        window.focus_window();
    });
}

#[cfg(not(varco_custom_ui))]
fn install_appearance(app: &App) {
    app.set_version(env!("CARGO_PKG_VERSION").into());
    let Some(base) = dirs::config_dir() else {
        return;
    };
    let dir = base.join("varco");
    let path = dir.join("appearance");
    app.set_appearance(match std::fs::read_to_string(&path).as_deref() {
        Ok("dark") => Appearance::Dark,
        Ok("light") => Appearance::Light,
        _ => Appearance::System,
    });
    // A read-only profile must not prevent joining or changing this window.
    app.on_remember_appearance(move |appearance| {
        let name = match appearance {
            Appearance::Dark => "dark",
            Appearance::Light => "light",
            Appearance::System => "system",
        };
        if let Err(error) = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, name))
        {
            tracing::warn!(%error, "could not save appearance");
        }
    });
}

fn install_window_controls(app: &App) {
    use slint::winit_030::WinitWindowAccessor;

    #[cfg(windows)]
    caption::install(app.window());

    let weak = app.as_weak();
    app.on_drag_window(move || {
        if let Some(app) = weak.upgrade() {
            app.window().with_winit_window(|window| {
                let _ = window.drag_window();
            });
        }
    });
    let weak = app.as_weak();
    app.on_minimize_window(move || {
        if let Some(app) = weak.upgrade() {
            app.window().set_minimized(true);
        }
    });
    let weak = app.as_weak();
    app.on_toggle_maximize(move || {
        if let Some(app) = weak.upgrade() {
            app.window().set_maximized(!app.window().is_maximized());
        }
    });
    let weak = app.as_weak();
    app.on_close_window(move || {
        if let Some(app) = weak.upgrade() {
            // Use the same tray and exit policy as a native close request.
            app.window()
                .dispatch_event(slint::platform::WindowEvent::CloseRequested);
        }
    });
}

#[cfg(varco_custom_ui)]
fn install_member_refresh(app: &App, session: Rc<RefCell<Option<Session>>>) {
    let weak = app.as_weak();
    app.on_refresh_members(move || {
        let Some(app) = weak.upgrade() else { return };
        if !app.get_assist_mode() {
            if let Some(active) = session.borrow().as_ref() {
                show_status(&app, &active.connection.status.borrow());
            }
        }
    });
}

// Ticket redemption starts in the compact view. Only the resolved role
// determines which window to display, regardless of the filename prefix.
fn select_role(app: &App, assist: bool) {
    let changed = app.get_assist_mode() != assist;
    app.set_assist_mode(assist);
    if changed {
        app.window().set_maximized(false);
        app.window().set_size(slint::LogicalSize::new(
            app.get_initial_width(),
            app.get_initial_height(),
        ));
    }
}

/// Prevents duplicate local GUI runs of the same connection (or two blank windows)
/// when closing the window only hid it to the system tray. Locks are kernel-held
/// file descriptors so a crashed process never leaves a stale lock behind.
mod instance {
    use sha2::{Digest, Sha256};
    use std::fs::File;
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::runtime::Handle;
    use varco::core::engine;
    use varco::credential::Credential;
    use varco::launch::{Launch, ResolvedTicket, Target};

    pub const MANUAL_KEY: &str = "manual";

    fn hex16(bytes: &[u8]) -> String {
        bytes[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn credential_key(credential: &Credential) -> String {
        let digest = Sha256::new()
            .chain_update("varco-gui-cred-v1:")
            .chain_update(&credential.server)
            .chain_update([0])
            .chain_update(credential.pin)
            .chain_update(credential.secret)
            .finalize();
        format!("cred-{}", hex16(&digest))
    }

    pub fn ticket_key(ticket: &ResolvedTicket) -> String {
        let digest = Sha256::new()
            .chain_update("varco-gui-ticket-v1:")
            .chain_update(&ticket.server)
            .chain_update([0])
            .chain_update(ticket.pin)
            .chain_update(ticket.ticket)
            .finalize();
        format!("ticket-{}", hex16(&digest))
    }

    pub fn startup_key(settings: &Launch) -> String {
        if let Some(code) = &settings.code {
            return match settings.target(code) {
                Ok(Target::Direct(cred)) => credential_key(&cred),
                Ok(Target::Ticket(ticket)) => ticket_key(&ticket),
                Err(_) => {
                    let digest = Sha256::new()
                        .chain_update("varco-gui-raw-v1:")
                        .chain_update(code.trim())
                        .finalize();
                    format!("raw-{}", hex16(&digest))
                }
            };
        }
        if let Some(ticket) = &settings.ticket {
            return ticket_key(ticket);
        }
        MANUAL_KEY.to_owned()
    }

    #[derive(Clone)]
    pub struct Endpoint {
        addr: SocketAddr,
        token: String,
    }

    pub struct WakeListener {
        endpoint: Endpoint,
        listener: std::net::TcpListener,
    }

    impl WakeListener {
        pub fn bind() -> io::Result<Self> {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            Ok(Self {
                endpoint: Endpoint {
                    addr,
                    token: engine::new_client_id(),
                },
                listener,
            })
        }

        pub fn endpoint(&self) -> Endpoint {
            self.endpoint.clone()
        }

        pub fn spawn(self, runtime: &Handle, on_wake: impl Fn() + Send + Sync + 'static) {
            let token = self.endpoint.token;
            let std_listener = self.listener;
            let on_wake = Arc::new(on_wake);
            runtime.spawn(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                    return;
                };
                let expected = format!("show {token}");
                while let Ok((stream, _)) = listener.accept().await {
                    let expected = expected.clone();
                    let on_wake = on_wake.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(1), async move {
                            let (reader, mut writer) = tokio::io::split(stream);
                            let mut limited = BufReader::new(reader.take(256));
                            let mut line = String::new();
                            if limited.read_line(&mut line).await.is_ok() && line.trim() == expected
                            {
                                on_wake();
                                let _ = writer.write_all(b"ok\n").await;
                                let _ = writer.flush().await;
                            }
                        })
                        .await;
                    });
                }
            });
        }
    }

    /// Holds the lock until dropped. The file itself is never unlinked so two
    /// processes cannot race onto different inodes.
    pub struct SlotGuard(File);

    impl Drop for SlotGuard {
        fn drop(&mut self) {
            let _ = self.0.set_len(0);
        }
    }

    pub enum Acquire {
        Acquired(SlotGuard),
        AlreadyRunning,
        Unavailable,
    }

    #[derive(Clone)]
    pub struct Registry {
        dir: PathBuf,
    }

    impl Registry {
        pub fn open_default() -> Option<Self> {
            let base = dirs::runtime_dir()
                .or_else(dirs::data_local_dir)
                .unwrap_or_else(std::env::temp_dir);
            Self::at(base.join("varco").join("instances")).ok()
        }

        pub fn at(dir: PathBuf) -> io::Result<Self> {
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(Self { dir })
        }

        pub fn acquire(&self, key: &str, endpoint: &Endpoint) -> Acquire {
            let path = self.dir.join(format!("{key}.lock"));
            match try_lock_file(&path) {
                Ok(Ok(mut file)) => {
                    let _ = file.set_len(0);
                    let _ = file.seek(SeekFrom::Start(0));
                    let line = format!("{} {}\n", endpoint.addr, endpoint.token);
                    if file.write_all(line.as_bytes()).is_err() || file.flush().is_err() {
                        return Acquire::Unavailable;
                    }
                    Acquire::Acquired(SlotGuard(file))
                }
                Ok(Err(())) => {
                    wake_owner(&path);
                    Acquire::AlreadyRunning
                }
                Err(_) => Acquire::Unavailable,
            }
        }
    }

    fn parse_endpoint(text: &str) -> Option<Endpoint> {
        let mut parts = text.split_ascii_whitespace();
        let addr: SocketAddr = parts.next()?.parse().ok()?;
        let token = parts.next()?;
        if !addr.ip().is_loopback() || token.is_empty() {
            return None;
        }
        Some(Endpoint {
            addr,
            token: token.to_owned(),
        })
    }

    fn wake_owner(path: &Path) {
        for attempt in 0..15 {
            if let Some(endpoint) = read_lock_file(path).ok().and_then(|t| parse_endpoint(&t)) {
                if send_wake(&endpoint) {
                    return;
                }
            }
            if attempt < 14 {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn send_wake(endpoint: &Endpoint) -> bool {
        let timeout = Duration::from_millis(400);
        let Ok(mut stream) = std::net::TcpStream::connect_timeout(&endpoint.addr, timeout) else {
            return false;
        };
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_read_timeout(Some(timeout));
        let cmd = format!("show {}\n", endpoint.token);
        if stream.write_all(cmd.as_bytes()).is_err() || stream.flush().is_err() {
            return false;
        }
        let mut ack = [0u8; 3];
        let _ = stream.read(&mut ack);
        true
    }

    #[cfg(unix)]
    fn try_lock_file(path: &Path) -> io::Result<Result<File, ()>> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        // SAFETY: `file` is a valid open descriptor and LOCK_NB never blocks.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Ok(file));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EACCES) {
            Ok(Err(()))
        } else {
            Err(err)
        }
    }

    #[cfg(unix)]
    fn read_lock_file(path: &Path) -> io::Result<String> {
        let mut text = String::new();
        File::open(path)?.read_to_string(&mut text)?;
        Ok(text)
    }

    #[cfg(windows)]
    fn try_lock_file(path: &Path) -> io::Result<Result<File, ()>> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(FILE_SHARE_READ)
            .open(path)
        {
            Ok(file) => Ok(Ok(file)),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                ) =>
            {
                Ok(Err(()))
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(windows)]
    fn read_lock_file(path: &Path) -> io::Result<String> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(path)?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(text)
    }
}

#[derive(Clone)]
struct InstanceContext {
    startup_slot: String,
    registry: Option<instance::Registry>,
    endpoint: Option<instance::Endpoint>,
}

impl InstanceContext {
    fn acquire_credential(
        &self,
        credential: &Credential,
    ) -> Result<Option<instance::SlotGuard>, ()> {
        let key = instance::credential_key(credential);
        if key == self.startup_slot {
            return Ok(None);
        }
        let (Some(registry), Some(endpoint)) = (&self.registry, &self.endpoint) else {
            return Ok(None);
        };
        match registry.acquire(&key, endpoint) {
            instance::Acquire::Acquired(guard) => Ok(Some(guard)),
            instance::Acquire::AlreadyRunning => Err(()),
            instance::Acquire::Unavailable => Ok(None),
        }
    }
}

#[derive(Clone)]
struct SessionEnv {
    runtime: Handle,
    settings: Rc<Launch>,
    session: Rc<RefCell<Option<Session>>>,
    ssh_service: Rc<RefCell<Option<SshService>>>,
    client_run: Rc<RefCell<ClientRun>>,
    instances: InstanceContext,
}

impl SessionEnv {
    fn begin_credential(
        &self,
        app: &App,
        access: Access,
        use_checkbox_ssh_only: bool,
        quit_if_duplicate: bool,
    ) {
        let mut slot = self.session.borrow_mut();
        if slot.is_some() {
            return;
        }
        let (computed, package_key) = access.settings(&self.settings);
        let Access {
            credential,
            managed,
        } = access;
        let assist_mode = package_key.is_some();
        #[cfg(not(varco_custom_ui))]
        app.set_window_role(
            if assist_mode {
                "被控端"
            } else if managed.is_some() {
                "控制端"
            } else {
                "组网"
            }
            .into(),
        );
        select_role(app, assist_mode);
        let credential_guard = match self.instances.acquire_credential(&credential) {
            Ok(guard) => guard,
            Err(()) => {
                app.set_busy(false);
                app.set_joined(false);
                if quit_if_duplicate {
                    let _ = slint::quit_event_loop();
                } else if assist_mode {
                    set_assist_failure(app, "该连接已在运行，已唤起窗口", true);
                } else {
                    app.set_error_text("该连接已在另一个窗口中运行，已为你唤起".into());
                }
                return;
            }
        };
        let ssh_only = if use_checkbox_ssh_only {
            app.get_ssh_only()
        } else {
            app.set_ssh_only(computed);
            computed
        };
        app.set_error_text(SharedString::new());
        app.set_busy(true);
        let resume = self.client_run.borrow().resume(&credential);
        let connection =
            backend::start_with_resume(&self.runtime, credential.clone(), ssh_only, resume);
        let key_watch = match managed.map(|ticket| ticket.watch(&connection)).transpose() {
            Ok(watch) => watch,
            Err(_) => {
                let _ = connection.stop.send(true);
                app.set_busy(false);
                app.set_error_text("无法保存控制端 SSH 密钥".into());
                return;
            }
        };
        if let Some(key) = &package_key {
            show_key_validity(app, key);
            app.set_ssh_pubkey(key.as_str().into());
            *self.ssh_service.borrow_mut() = start_ssh(app, &self.runtime, &connection, Some(key));
        }
        *slot = Some(Session {
            connection,
            credential,
            _credential_guard: credential_guard,
            package_key,
            key_watch,
            stopping_ssh: None,
            last_tx: 0,
            last_rx: 0,
            last_tick: Instant::now(),
        });
    }
}

enum TicketEvent {
    Waiting(Prompt),
    Finished(Result<Access, FailReason>),
}

#[derive(Clone)]
struct TicketEvents {
    tx: std::sync::mpsc::Sender<(u64, TicketEvent)>,
    task: Rc<RefCell<Option<tokio::task::AbortHandle>>>,
}

fn update_countdown(app: &App, expires: Instant) {
    let remaining = expires.saturating_duration_since(Instant::now()).as_secs();
    app.set_auth_countdown(format!("{:02}:{:02}", remaining / 60, remaining % 60).into());
}

fn begin_ticket_session(
    app: &App,
    runtime: &Handle,
    attempt_gen: &Rc<Cell<u64>>,
    events: &TicketEvents,
    ticket: ResolvedTicket,
) {
    let gen = attempt_gen.get().wrapping_add(1);
    attempt_gen.set(gen);
    #[cfg(not(varco_custom_ui))]
    app.set_window_role(SharedString::new());
    select_role(app, true);
    app.set_auth_url(SharedString::new());
    app.set_error_text(SharedString::new());
    app.set_busy(true);

    let weak = app.as_weak();
    let tx = events.tx.clone();
    let task = runtime.spawn(async move {
        let send = |event| {
            let _ = tx.send((gen, event));
            let _ = weak.upgrade_in_event_loop(|app| app.invoke_ticket_resolved());
        };
        let outcome = Access::redeem_with_prompt(&ticket, |p| send(TicketEvent::Waiting(p))).await;
        send(TicketEvent::Finished(outcome));
    });
    *events.task.borrow_mut() = Some(task.abort_handle());
}

/// Winit extends the client area over the native title bar but keeps WS_CAPTION.
/// Windows 7 can then paint its caption buttons over the ones drawn by Slint.
#[cfg(windows)]
mod caption {
    use slint::winit_030::winit::{
        event::WindowEvent,
        raw_window_handle::{HasWindowHandle, RawWindowHandle},
    };
    use slint::winit_030::{EventResult, WinitWindowAccessor};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_STYLE, STYLESTRUCT, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WM_NCACTIVATE, WM_NCDESTROY,
        WM_NCPAINT, WM_STYLECHANGING, WS_CAPTION,
    };

    unsafe extern "system" fn filter_style(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        id: usize,
        _: usize,
    ) -> LRESULT {
        match msg {
            // Slint paints the whole frame. Keep winit's activation handling, but
            // tell DefWindowProc not to draw an active or inactive caption.
            WM_NCACTIVATE => return unsafe { DefSubclassProc(hwnd, msg, wparam, -1) },
            WM_NCPAINT => return 0,
            // Winit rewrites the style when restoring or showing the window again.
            WM_STYLECHANGING if wparam as i32 == GWL_STYLE => {
                // SAFETY: Windows supplies a writable STYLESTRUCT for this message.
                unsafe { (*(lparam as *mut STYLESTRUCT)).styleNew &= !WS_CAPTION };
            }
            WM_NCDESTROY => {
                // SAFETY: This is the final message for this subclassed HWND.
                unsafe { RemoveWindowSubclass(hwnd, Some(filter_style), id) };
            }
            _ => {}
        }
        // SAFETY: Continue the existing Slint and winit message chain.
        unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
    }

    fn remove_caption(w: &slint::winit_030::winit::window::Window) {
        let Ok(handle) = w.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(handle) = handle.as_raw() else {
            return;
        };
        let hwnd = handle.hwnd.get() as HWND;
        // SAFETY: The event runs on the owning thread with a live window handle.
        unsafe {
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            if style & WS_CAPTION == 0 {
                return;
            }
            if SetWindowSubclass(hwnd, Some(filter_style), 0, 0) == 0 {
                tracing::warn!("could not subclass the main window");
                return;
            }
            SetWindowLongW(hwnd, GWL_STYLE, (style & !WS_CAPTION) as i32);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER,
            );
        }
    }

    pub fn install(window: &slint::Window) {
        // Slint can defer HWND creation until the event loop or recreate it after hiding.
        window.on_winit_window_event(|window, event| {
            if matches!(
                event,
                WindowEvent::Focused(true) | WindowEvent::RedrawRequested
            ) {
                window.with_winit_window(remove_caption);
            }
            EventResult::Propagate
        });
    }
}

/// Windows can discard what a window showed, for example around a locked session,
/// and asks for it back with `WM_PAINT`. Slint's software renderer then presents only
/// what it knows has changed, usually nothing, and the rest stays empty.
#[cfg(windows)]
mod os_repaint {
    use super::App;
    use slint::winit_030::winit::{
        event_loop::EventLoop, platform::windows::EventLoopBuilderExtWindows,
    };
    use slint::winit_030::EventLoopBuilder;
    use slint::BackendSelector;
    use std::{cell::RefCell, ptr, rc::Rc};
    use windows_sys::Win32::Graphics::Gdi::GetUpdateRect;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MSG, WM_PAINT};

    /// The returned slot receives the window once it exists.
    pub fn install(selector: BackendSelector) -> (BackendSelector, Rc<RefCell<slint::Weak<App>>>) {
        let target: Rc<RefCell<slint::Weak<App>>> = Rc::default();
        let hook_target = target.clone();
        let mut event_loop: EventLoopBuilder = EventLoop::with_user_event();
        event_loop.with_msg_hook(move |message| {
            // SAFETY: winit passes a valid MSG, alive for the duration of this call.
            let message = unsafe { &*message.cast::<MSG>() };
            // Slint's own redraw requests carry no update region, so this cannot feed itself.
            let lost_pixels = message.message == WM_PAINT
                && unsafe { GetUpdateRect(message.hwnd, ptr::null_mut(), 0) } != 0;
            if lost_pixels {
                if let Some(app) = hook_target.borrow().upgrade() {
                    app.set_repaint_phase(!app.get_repaint_phase());
                }
            }
            false
        });
        // An opaque window shows an unpainted area as black, never the desktop behind it.
        let selector = selector
            .with_winit_event_loop_builder(event_loop)
            .with_winit_window_attributes_hook(|attributes| attributes.with_transparent(false));
        (selector, target)
    }
}

/// `Err` means no window could be created, and the caller falls back to the CLI.
pub fn run(runtime: Handle, launch: &Launch) -> Result<(), slint::PlatformError> {
    let settings = Rc::new(Launch {
        problem: None,
        ..launch.clone()
    });
    let startup_slot = instance::startup_key(&settings);
    let instance_registry = instance::Registry::open_default();
    let wake_listener = instance::WakeListener::bind().ok();
    let wake_endpoint = wake_listener.as_ref().map(instance::WakeListener::endpoint);
    let _startup_guard = match (&instance_registry, &wake_endpoint) {
        (Some(registry), Some(endpoint)) => match registry.acquire(&startup_slot, endpoint) {
            instance::Acquire::Acquired(guard) => Some(guard),
            instance::Acquire::AlreadyRunning => return Ok(()),
            instance::Acquire::Unavailable => None,
        },
        _ => None,
    };

    // The software renderer is used everywhere: it needs no GPU, so remote
    // desktops and bare virtual machines behave the same as anything else.
    let selector = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into());
    #[cfg(windows)]
    let (selector, repaint_target) = os_repaint::install(selector);
    selector.select()?;

    let app = App::new()?;
    install_window_controls(&app);
    #[cfg(not(varco_custom_ui))]
    install_appearance(&app);
    #[cfg(windows)]
    {
        *repaint_target.borrow_mut() = app.as_weak();
    }
    if let Some(listener) = wake_listener {
        let weak = app.as_weak();
        listener.spawn(&runtime, move || {
            let _ = weak.upgrade_in_event_loop(|app| raise_window(&app));
        });
    }
    let session: Rc<RefCell<Option<Session>>> = Rc::default();
    #[cfg(varco_custom_ui)]
    install_member_refresh(&app, session.clone());
    let ssh_service: Rc<RefCell<Option<SshService>>> = Rc::default();
    let client_run: Rc<RefCell<ClientRun>> = Rc::default();
    let last_retry: Rc<RefCell<Option<PendingRetry>>> = Rc::default();
    let attempt_gen: Rc<Cell<u64>> = Rc::new(Cell::new(0));
    let (tx, ticket_rx) = std::sync::mpsc::channel();
    let ticket_tx = TicketEvents {
        tx,
        task: Rc::default(),
    };
    let countdown = Timer::default();
    let weak = app.as_weak();
    app.on_authorize_device(move || {
        if let Some(app) = weak.upgrade() {
            let url = app.get_auth_url();
            if app.get_busy() && !url.is_empty() && webbrowser::open(url.as_str()).is_err() {
                app.set_error_text("无法打开浏览器，请检查默认浏览器设置".into());
            }
        }
    });
    let ticked_for_key = Rc::new(Cell::new(false));
    let session_env = SessionEnv {
        runtime: runtime.clone(),
        settings: settings.clone(),
        session: session.clone(),
        ssh_service: ssh_service.clone(),
        client_run: client_run.clone(),
        instances: InstanceContext {
            startup_slot,
            registry: instance_registry,
            endpoint: wake_endpoint,
        },
    };
    let auto_ticket_startup = Rc::new(Cell::new(
        launch.problem.is_none() && settings.code.is_none() && settings.ticket.is_some(),
    ));

    let weak = app.as_weak();
    let resolved_env = session_env.clone();
    let resolved_gen = attempt_gen.clone();
    let resolved_startup = auto_ticket_startup.clone();
    app.on_ticket_resolved(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        while let Ok((gen, outcome)) = ticket_rx.try_recv() {
            if resolved_gen.get() != gen {
                continue;
            }
            let result = match outcome {
                TicketEvent::Waiting(prompt) => {
                    app.set_auth_project(prompt.project.into());
                    app.set_auth_hostname(prompt.hostname.into());
                    let id = &prompt.device_id;
                    app.set_auth_device_label(
                        format!("{}-{}-{}", &id[..4], &id[4..8], &id[8..12])
                            .to_ascii_uppercase()
                            .into(),
                    );
                    app.set_auth_device_id(prompt.device_id.into());
                    app.set_auth_code(prompt.code.into());
                    app.set_auth_url(prompt.url.into());
                    let expires = prompt.expires;
                    update_countdown(&app, expires);
                    let weak = app.as_weak();
                    countdown.start(TimerMode::Repeated, Duration::from_secs(1), move || {
                        if let Some(app) = weak.upgrade() {
                            update_countdown(&app, expires);
                        }
                    });
                    continue;
                }
                TicketEvent::Finished(result) => result,
            };
            countdown.stop();
            let quit_if_duplicate = resolved_startup.replace(false);
            match result {
                Ok(access) => {
                    app.set_auth_url(SharedString::new());
                    resolved_env.begin_credential(&app, access, false, quit_if_duplicate);
                }
                Err(reason) => {
                    if app.get_auth_url().is_empty() {
                        show_assist_failure(&app, &reason);
                    } else {
                        let title = match reason {
                            FailReason::CodeExpired => "授权请求已过期",
                            FailReason::Removed => "授权请求已拒绝",
                            _ => "设备授权失败",
                        };
                        set_assist_failure(&app, title, true);
                    }
                    app.set_busy(false);
                    app.set_joined(false);
                }
            }
        }
    });

    let weak = app.as_weak();
    let edit_settings = settings.clone();
    let edit_ticked = ticked_for_key.clone();
    app.on_code_edited(move |code| {
        if let Some(app) = weak.upgrade() {
            show_code_effect(&app, &edit_settings, &edit_ticked, &code);
        }
    });

    let weak = app.as_weak();
    app.on_compose_opened(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if app.get_compose_code().is_empty() {
            app.set_compose_code(app.get_code());
        }
        if app.get_compose_key().is_empty() {
            let key = store::Store::open_default()
                .ok()
                .and_then(|s| s.load_authorized_key())
                .or_else(default_public_key);
            app.set_compose_key(key.unwrap_or_default().into());
        }
        show_compose_result(&app);
    });

    let weak = app.as_weak();
    app.on_compose_edited(move || {
        if let Some(app) = weak.upgrade() {
            show_compose_result(&app);
        }
    });

    let weak = app.as_weak();
    let confirm_env = session_env.clone();
    let confirm_retry = last_retry.clone();
    let confirm_gen = attempt_gen.clone();
    let confirm_tx = ticket_tx.clone();
    app.on_confirm(move |code| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if confirm_env.session.borrow().is_some() {
            return;
        }
        app.set_error_text(SharedString::new());
        let code_str = code.to_string();
        match confirm_env.settings.target(&code_str) {
            Ok(Target::Direct(credential)) => {
                *confirm_retry.borrow_mut() = Some(PendingRetry::Code(code_str));
                let gen = confirm_gen.get().wrapping_add(1);
                confirm_gen.set(gen);
                confirm_env.begin_credential(&app, Access::direct(credential), true, false);
            }
            Ok(Target::Ticket(ticket)) => {
                *confirm_retry.borrow_mut() = Some(PendingRetry::Ticket(ticket.clone()));
                begin_ticket_session(
                    &app,
                    &confirm_env.runtime,
                    &confirm_gen,
                    &confirm_tx,
                    ticket,
                );
            }
            Err(message) => {
                if app.get_assist_mode() {
                    set_assist_failure(&app, "连接失败", false);
                } else {
                    app.set_error_text(message.into());
                }
            }
        }
    });

    install_member_copy(&app, session.clone(), ssh_service.clone(), runtime.clone());

    let disconnect_session = session.clone();
    app.on_disconnect(move || {
        if let Some(active) = disconnect_session.borrow().as_ref() {
            let _ = active.connection.stop.send(true);
        }
    });

    let weak = app.as_weak();
    let cancel_session = session.clone();
    let cancel_service = ssh_service.clone();
    let cancel_runtime = runtime.clone();
    let cancel_gen = attempt_gen.clone();
    let cancel_task = ticket_tx.task.clone();
    app.on_cancel_assist(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        cancel_gen.set(cancel_gen.get().wrapping_add(1));
        if let Some(task) = cancel_task.borrow_mut().take() {
            task.abort();
        }
        app.set_auth_url(SharedString::new());
        turn_ssh_off(&app, &cancel_runtime, &mut cancel_service.borrow_mut());
        if let Some(active) = cancel_session.borrow_mut().take() {
            let _ = active.connection.stop.send(true);
        }
        app.set_busy(false);
        app.set_joined(false);
        set_assist_failure(&app, "连接已取消", true);
    });

    let weak = app.as_weak();
    let retry_session = session.clone();
    let retry_runtime = runtime.clone();
    let retry_target = last_retry.clone();
    let retry_gen = attempt_gen.clone();
    let retry_tx = ticket_tx.clone();
    app.on_retry_assist(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if retry_session.borrow().is_some() {
            return;
        }
        let target = retry_target.borrow().clone();
        match target {
            Some(PendingRetry::Code(code)) => app.invoke_confirm(code.into()),
            Some(PendingRetry::Ticket(ticket)) => {
                begin_ticket_session(&app, &retry_runtime, &retry_gen, &retry_tx, ticket);
            }
            None => {}
        }
    });

    let finish_gen = attempt_gen.clone();
    app.on_finish_assist(move || {
        finish_gen.set(finish_gen.get().wrapping_add(1));
        let _ = slint::quit_event_loop();
    });

    let weak = app.as_weak();
    let manual_gen = attempt_gen.clone();
    app.on_switch_to_manual(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        manual_gen.set(manual_gen.get().wrapping_add(1));
        select_role(&app, false);
        app.set_busy(false);
        app.set_error_text(SharedString::new());
    });

    // The key is remembered; whether the server was on deliberately is not.
    if let Some(key) = store::Store::open_default()
        .ok()
        .and_then(|s| s.load_authorized_key())
    {
        show_key_validity(&app, &key);
        app.set_ssh_pubkey(key.into());
    }
    if let Some(key) = &settings.ssh_pubkey {
        show_key_validity(&app, key);
        app.set_ssh_pubkey(key.as_str().into());
    }
    app.set_ssh_only(settings.ssh_only);

    let weak = app.as_weak();
    app.on_ssh_pubkey_edited(move |text| {
        if let Some(app) = weak.upgrade() {
            show_key_validity(&app, &text);
        }
    });

    let weak = app.as_weak();
    let toggle_session = session.clone();
    let toggle_service = ssh_service.clone();
    let toggle_runtime = runtime.clone();
    app.on_ssh_toggled(move |on| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let mut service = toggle_service.borrow_mut();
        if !on {
            turn_ssh_off(&app, &toggle_runtime, &mut service);
            return;
        }
        let session = toggle_session.borrow();
        let Some(active) = session.as_ref() else {
            app.set_ssh_on(false);
            return;
        };
        *service = start_ssh(
            &app,
            &toggle_runtime,
            &active.connection,
            active.package_key.as_deref(),
        );
    });

    let weak = app.as_weak();
    let tick_session = session.clone();
    let tick_service = ssh_service.clone();
    let tick_runtime = runtime.clone();
    let tick_run = client_run.clone();
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, REFRESH, move || {
        if let Some(app) = weak.upgrade() {
            let mut session = tick_session.borrow_mut();
            let mut service = tick_service.borrow_mut();
            if let Some(active) = session.as_mut() {
                if active
                    .refresh_key(&app, &tick_runtime, &mut service)
                    .is_err()
                {
                    let _ = active.connection.stop.send(true);
                    if app.get_assist_mode() {
                        set_assist_failure(&app, "更新 SSH 密钥失败", true);
                    } else {
                        app.set_error_text("更新 SSH 密钥失败".into());
                    }
                    app.set_joined(false);
                    app.set_busy(false);
                    *session = None;
                }
            }
            tick(&app, &mut session, service.as_ref(), &tick_run);
            // Leaving the network takes the server with it.
            if session.is_none() {
                turn_ssh_off(&app, &tick_runtime, &mut service);
            } else if let Some(service) = service.as_ref() {
                show_ssh(&app, service);
            }
        }
    });

    let startup_is_assist = settings.ticket.is_some()
        || settings.ssh_pubkey.is_some()
        || settings
            .code
            .as_deref()
            .and_then(|code| settings.target(code).ok())
            .is_some_and(|target| match target {
                Target::Ticket(_) => true,
                Target::Direct(cred) => settings.granted_key(&cred).is_some(),
            });

    if let Some(code) = &settings.code {
        show_code_effect(&app, &settings, &ticked_for_key, code);
        if !startup_is_assist {
            app.set_code(code.as_str().into());
        }
    }

    let key_is_usable = settings
        .ssh_pubkey
        .as_deref()
        .is_none_or(|key| store::parse_public_key(key).is_ok());

    if let Some(problem) = &launch.problem {
        if launch.preconfigured && (startup_is_assist || launch.ticket.is_some()) {
            select_role(&app, true);
            set_assist_failure(&app, "连接失败", false);
        } else {
            app.set_error_text(problem.as_str().into());
        }
    } else if !key_is_usable {
        if startup_is_assist {
            select_role(&app, true);
            set_assist_failure(&app, "连接失败", false);
        } else {
            app.set_error_text("启动配置里的 SSH 公钥无效".into());
        }
    } else if let Some(code) = &settings.code {
        if startup_is_assist {
            select_role(&app, true);
        }
        app.invoke_confirm(code.as_str().into());
    } else if let Some(ticket) = &settings.ticket {
        *last_retry.borrow_mut() = Some(PendingRetry::Ticket(ticket.clone()));
        begin_ticket_session(&app, &runtime, &attempt_gen, &ticket_tx, ticket.clone());
    }

    // Some Linux desktops have no tray, so the compact support window must
    // still offer a way to end assistance with its close button.
    let tray = Tray::new()?;
    let weak = app.as_weak();
    tray.on_show_window(move || {
        if let Some(app) = weak.upgrade() {
            raise_window(&app);
        }
    });
    tray.on_quit(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = app.as_weak();
    app.window().on_close_requested(move || {
        if let Some(app) = weak.upgrade() {
            if !app.get_auth_url().is_empty()
                || (cfg!(target_os = "linux") && app.get_assist_mode())
            {
                app.invoke_finish_assist();
            }
        }
        slint::CloseRequestResponse::HideWindow
    });
    app.show()?;
    tray.show()?;
    slint::run_event_loop_until_quit()?;

    // Sessions end first, while the network they run over still exists.
    if let Some(service) = ssh_service.borrow_mut().take() {
        runtime.block_on(async {
            let _ = tokio::time::timeout(SHUTDOWN_WAIT, service.stop()).await;
        });
    }
    // Quitting disconnects. Waiting lets the NIC go away cleanly.
    if let Some(mut active) = session.borrow_mut().take() {
        let _ = active.connection.stop.send(true);
        runtime.block_on(async {
            let finished = active
                .connection
                .status
                .wait_for(|s| matches!(s.phase, Phase::Stopped | Phase::Failed(_)));
            let _ = tokio::time::timeout(SHUTDOWN_WAIT, finished).await;
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_human_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(8 * 1024 * 1024), "8.0 MB");
    }

    #[test]
    fn duplicate_instance_wakes_existing_owner_while_other_workspaces_coexist() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("varco-gui-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let registry = instance::Registry::at(dir.clone()).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let woken_a = Arc::new(AtomicUsize::new(0));
        let listener_a = instance::WakeListener::bind().unwrap();
        let endpoint_a = listener_a.endpoint();
        let count_a = woken_a.clone();
        listener_a.spawn(rt.handle(), move || {
            count_a.fetch_add(1, Ordering::SeqCst);
        });

        let cred_a = Credential {
            server: "vpn.example.com:8443".into(),
            pin: [1; 32],
            secret: [2; 32],
            ssh_pubkey: None,
        };
        let cred_b = Credential {
            server: "vpn.example.com:8443".into(),
            pin: [1; 32],
            secret: [3; 32],
            ssh_pubkey: None,
        };
        let key_a = instance::credential_key(&cred_a);
        let key_b = instance::credential_key(&cred_b);
        assert_ne!(key_a, key_b);

        let guard_a = match registry.acquire(&key_a, &endpoint_a) {
            instance::Acquire::Acquired(guard) => guard,
            _ => panic!("first instance must acquire its slot"),
        };

        // Launching the same connection again wakes the existing window instead.
        let listener_dup = instance::WakeListener::bind().unwrap();
        let dup_outcome = registry.acquire(&key_a, &listener_dup.endpoint());
        assert!(matches!(dup_outcome, instance::Acquire::AlreadyRunning));
        assert_eq!(woken_a.load(Ordering::SeqCst), 1);

        // A different workspace's credential is independent and acquires its own slot.
        let listener_b = instance::WakeListener::bind().unwrap();
        let guard_b = match registry.acquire(&key_b, &listener_b.endpoint()) {
            instance::Acquire::Acquired(guard) => guard,
            _ => panic!("different workspace must not be blocked"),
        };
        drop(guard_b);

        // Once the first instance exits, the slot can be acquired cleanly again.
        drop(guard_a);
        let reopened = registry.acquire(&key_a, &listener_dup.endpoint());
        assert!(matches!(reopened, instance::Acquire::Acquired(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_keys_separate_manual_from_configured_targets() {
        let manual = Launch::default();
        assert_eq!(instance::startup_key(&manual), instance::MANUAL_KEY);

        let cred = Credential {
            server: "vpn.example.com:8443".into(),
            pin: [7; 32],
            secret: [9; 32],
            ssh_pubkey: None,
        };
        let configured = Launch {
            code: Some(cred.encode()),
            preconfigured: true,
            ..Launch::default()
        };
        assert_eq!(
            instance::startup_key(&configured),
            instance::credential_key(&cred)
        );
    }

    /// Renders the real window the way the winit backend does on Windows: into a
    /// buffer it reuses, presenting only the region the renderer returns.
    #[test]
    fn flipping_the_repaint_phase_redraws_the_whole_window() {
        use slint::platform::software_renderer::{
            MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
        };
        use slint::platform::{Platform, WindowAdapter};
        use slint::PhysicalSize;

        struct TestPlatform(Rc<MinimalSoftwareWindow>);
        impl Platform for TestPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(self.0.clone())
            }
        }

        const WIDTH: usize = 400;
        const HEIGHT: usize = 560;
        let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        slint::platform::set_platform(Box::new(TestPlatform(window.clone()))).unwrap();
        let app = App::new().unwrap();
        window.set_size(PhysicalSize::new(WIDTH as u32, HEIGHT as u32));
        app.show().unwrap();

        let mut pixels = vec![PremultipliedRgbaColor::default(); WIDTH * HEIGHT];
        let mut painted = |window: &MinimalSoftwareWindow| {
            let mut area = 0;
            window.draw_if_needed(|renderer| {
                let region = renderer.render(&mut pixels, WIDTH);
                area = region
                    .iter()
                    .map(|(_, size)| size.width as usize * size.height as usize)
                    .sum();
            });
            area
        };

        assert_eq!(painted(&window), WIDTH * HEIGHT, "the first frame");
        // What the OS gets when it asks for a repaint without this fix.
        window.request_redraw();
        assert_eq!(
            painted(&window),
            0,
            "nothing changed, so nothing is presented"
        );

        app.set_repaint_phase(true);
        assert_eq!(
            painted(&window),
            WIDTH * HEIGHT,
            "the whole window comes back"
        );
    }
}
