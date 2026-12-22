//! The window. Holds no connection logic: it starts a backend and shows its state.
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::{Cell, RefCell};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use varco::core::backend::{self, Connection};
use varco::core::engine::{self, Phase, Status};
use varco::core::error::FailReason;
use varco::core::ssh::{self, store, SshService, SshState};
use varco::credential::{compose, Credential};
use varco::launch::{Launch, ResolvedTicket, Target};
use varco::proto::MemberSsh;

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
    if assist {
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

fn member_clipboard(ip: Ipv4Addr, hostname: &str, ssh: Option<MemberSsh>) -> SharedString {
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
        text.push_str(&format!(
            "\n# SSH 授权公钥 {}\n# SSH 主机指纹 {}\nssh -p {} {target}",
            info.authorized_key, info.host_fingerprint, info.port
        ));
    }
    text.into()
}

struct Session {
    connection: Connection,
    /// The key this connection was started with: used, and never remembered.
    package_key: Option<String>,
    last_tx: u64,
    last_rx: u64,
    last_tick: Instant,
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
                member_clipboard(ip, &member.hostname, info),
            );
            return;
        }

        let query = connection.member_ssh(ip);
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
                        member_clipboard(ip, &hostname, info),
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
        let rows: Vec<MemberRow> = status
            .members
            .iter()
            .map(|m| MemberRow {
                hostname: m.hostname.as_str().into(),
                ip: m.ip.to_string().into(),
                is_self: m.ip == net.ip,
            })
            .collect();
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

fn tick(app: &App, slot: &mut Option<Session>, ssh_service: Option<&SshService>) {
    let Some(session) = slot.as_mut() else {
        return;
    };
    let status = session.connection.status.borrow().clone();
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
                if matches!(state, Some(SshState::Error(_)) | None) {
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

fn begin_credential_session(
    app: &App,
    runtime: &Handle,
    settings: &Launch,
    session_slot: &Rc<RefCell<Option<Session>>>,
    service_slot: &Rc<RefCell<Option<SshService>>>,
    credential: Credential,
    use_checkbox_ssh_only: bool,
) {
    let mut slot = session_slot.borrow_mut();
    if slot.is_some() {
        return;
    }
    let package_key = settings.granted_key(&credential);
    let ssh_only = if use_checkbox_ssh_only {
        app.get_ssh_only()
    } else {
        let computed = settings.ssh_only_for(&credential);
        app.set_ssh_only(computed);
        computed
    };
    app.set_assist_mode(package_key.is_some());
    app.set_error_text(SharedString::new());
    app.set_busy(true);
    let connection = backend::start(runtime, credential, ssh_only);
    if let Some(key) = &package_key {
        show_key_validity(app, key);
        app.set_ssh_pubkey(key.as_str().into());
        *service_slot.borrow_mut() = start_ssh(app, runtime, &connection, Some(key));
    }
    *slot = Some(Session {
        connection,
        package_key,
        last_tx: 0,
        last_rx: 0,
        last_tick: Instant::now(),
    });
}

fn begin_ticket_session(
    app: &App,
    runtime: &Handle,
    attempt_gen: &Rc<Cell<u64>>,
    ticket_tx: &std::sync::mpsc::Sender<(u64, Result<Credential, FailReason>)>,
    ticket: ResolvedTicket,
) {
    let gen = attempt_gen.get().wrapping_add(1);
    attempt_gen.set(gen);
    app.set_assist_mode(true);
    app.set_error_text(SharedString::new());
    app.set_busy(true);

    let weak = app.as_weak();
    let tx = ticket_tx.clone();
    runtime.spawn(async move {
        let outcome = engine::redeem_ticket(&ticket.server, ticket.pin, &ticket.ticket).await;
        let _ = tx.send((gen, outcome));
        let _ = weak.upgrade_in_event_loop(|app| app.invoke_ticket_resolved());
    });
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
    // The software renderer is used everywhere: it needs no GPU, so remote
    // desktops and bare virtual machines behave the same as anything else.
    let selector = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into());
    #[cfg(windows)]
    let (selector, repaint_target) = os_repaint::install(selector);
    selector.select()?;

    let app = App::new()?;
    #[cfg(windows)]
    {
        *repaint_target.borrow_mut() = app.as_weak();
    }
    let session: Rc<RefCell<Option<Session>>> = Rc::default();
    let ssh_service: Rc<RefCell<Option<SshService>>> = Rc::default();
    let last_retry: Rc<RefCell<Option<PendingRetry>>> = Rc::default();
    let attempt_gen: Rc<Cell<u64>> = Rc::new(Cell::new(0));
    let (ticket_tx, ticket_rx) =
        std::sync::mpsc::channel::<(u64, Result<Credential, FailReason>)>();
    let settings = Rc::new(Launch {
        problem: None,
        ..launch.clone()
    });
    let ticked_for_key = Rc::new(Cell::new(false));

    let weak = app.as_weak();
    let resolved_session = session.clone();
    let resolved_service = ssh_service.clone();
    let resolved_runtime = runtime.clone();
    let resolved_settings = settings.clone();
    let resolved_gen = attempt_gen.clone();
    app.on_ticket_resolved(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        while let Ok((gen, outcome)) = ticket_rx.try_recv() {
            if resolved_gen.get() != gen {
                continue;
            }
            match outcome {
                Ok(credential) => {
                    begin_credential_session(
                        &app,
                        &resolved_runtime,
                        &resolved_settings,
                        &resolved_session,
                        &resolved_service,
                        credential,
                        false,
                    );
                }
                Err(reason) => {
                    show_assist_failure(&app, &reason);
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
    let confirm_session = session.clone();
    let confirm_service = ssh_service.clone();
    let confirm_runtime = runtime.clone();
    let confirm_settings = settings.clone();
    let confirm_retry = last_retry.clone();
    let confirm_gen = attempt_gen.clone();
    let confirm_tx = ticket_tx.clone();
    app.on_confirm(move |code| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if confirm_session.borrow().is_some() {
            return;
        }
        app.set_error_text(SharedString::new());
        let code_str = code.to_string();
        match confirm_settings.target(&code_str) {
            Ok(Target::Direct(credential)) => {
                *confirm_retry.borrow_mut() = Some(PendingRetry::Code(code_str));
                let gen = confirm_gen.get().wrapping_add(1);
                confirm_gen.set(gen);
                begin_credential_session(
                    &app,
                    &confirm_runtime,
                    &confirm_settings,
                    &confirm_session,
                    &confirm_service,
                    credential,
                    true,
                );
            }
            Ok(Target::Ticket(ticket)) => {
                *confirm_retry.borrow_mut() = Some(PendingRetry::Ticket(ticket.clone()));
                begin_ticket_session(&app, &confirm_runtime, &confirm_gen, &confirm_tx, ticket);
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
    app.on_cancel_assist(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        cancel_gen.set(cancel_gen.get().wrapping_add(1));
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
        app.set_assist_mode(false);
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
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, REFRESH, move || {
        if let Some(app) = weak.upgrade() {
            {
                let service = tick_service.borrow();
                tick(&app, &mut tick_session.borrow_mut(), service.as_ref());
            }
            let mut service = tick_service.borrow_mut();
            // Leaving the network takes the server with it.
            if tick_session.borrow().is_none() {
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
            app.set_assist_mode(true);
            set_assist_failure(&app, "连接失败", false);
        } else {
            app.set_error_text(problem.as_str().into());
        }
    } else if !key_is_usable {
        if startup_is_assist {
            app.set_assist_mode(true);
            set_assist_failure(&app, "连接失败", false);
        } else {
            app.set_error_text("启动配置里的 SSH 公钥无效".into());
        }
    } else if let Some(code) = &settings.code {
        if startup_is_assist {
            app.set_assist_mode(true);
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
            let _ = app.show();
        }
    });
    tray.on_quit(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = app.as_weak();
    app.window().on_close_requested(move || {
        if cfg!(target_os = "linux") {
            if let Some(app) = weak.upgrade().filter(|app| app.get_assist_mode()) {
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
