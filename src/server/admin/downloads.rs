//! Client programs shipped in the server package, so someone who reaches the console
//! can get a client even when the website is out of reach—either blank, or pre-bound
//! to a Code for 1-click remote diagnostics.
use super::{internal, ApiError, ApiResult, Console};
use crate::core::ssh::store as ssh_store;
use crate::credential::{wss_authority, Credential, Pin};
use crate::embed::{self, Embedded, TicketId, SLOT_SIZE};
use crate::proto::RejectReason;
use crate::server::store::{unix_now, AdmitError, SETTING_PUBLIC_ADDR};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::io::SeekFrom;
use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

const SITE: &str = match option_env!("VARCO_SITE_URL") {
    Some(url) => url,
    None => "https://lab.vmins.com/varco/",
};

/// The only names ever served, so a request can never name a path of its own.
const CLIENTS: [(&str, &str, &str, &str, &str); 9] = [
    ("varco-windows-x64.exe", "windows", "Windows", "x64", "x64"),
    (
        "varco-windows-x86.exe",
        "windows",
        "Windows",
        "x86",
        "x86（32 位）",
    ),
    (
        "varco-windows-arm64.exe",
        "windows",
        "Windows",
        "arm64",
        "ARM64",
    ),
    (
        "varco-macos-arm64.zip",
        "macos",
        "macOS",
        "arm64",
        "Apple 芯片",
    ),
    ("varco-macos-x64.zip", "macos", "macOS", "x64", "Intel"),
    ("varco-linux-gui-x64", "linux", "Linux 桌面", "x64", "x64"),
    (
        "varco-linux-gui-arm64",
        "linux",
        "Linux 桌面",
        "arm64",
        "ARM64",
    ),
    ("varco-linux-x64", "linux-cli", "Linux 无界面", "x64", "x64"),
    (
        "varco-linux-arm64",
        "linux-cli",
        "Linux 无界面",
        "arm64",
        "ARM64",
    ),
];

#[derive(Clone)]
pub(super) struct TemplateMeta {
    mtime: Option<SystemTime>,
    size: u64,
    formal_signature: bool,
    slot_offset: Option<usize>,
    embedded: Option<Embedded>,
}

/// Beside the program when run from the unpacked package, and under `share` once
/// installed as /usr/local/bin/varco.
pub(super) fn default_dirs() -> Vec<PathBuf> {
    let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(FilePath::to_path_buf))
    else {
        return Vec::new();
    };
    vec![
        exe_dir.join("clients"),
        exe_dir.join("../share/varco/clients"),
    ]
}

async fn find(dirs: &[PathBuf], file: &str) -> Option<(PathBuf, std::fs::Metadata)> {
    for dir in dirs {
        let path = dir.join(file);
        if let Ok(metadata) = tokio::fs::metadata(&path).await {
            if metadata.is_file() {
                return Some((path, metadata));
            }
        }
    }
    None
}

#[derive(Serialize)]
pub struct Client {
    file: &'static str,
    os: &'static str,
    platform: &'static str,
    cpu: &'static str,
    arch: &'static str,
    size: u64,
}

#[derive(Serialize)]
pub struct Catalog {
    site: &'static str,
    version: &'static str,
    clients: Vec<Client>,
}

pub async fn catalog(State(console): State<Arc<Console>>) -> Json<Catalog> {
    let mut clients = Vec::new();
    for (file, os, platform, cpu, arch) in CLIENTS {
        if let Some((_, metadata)) = find(&console.client_dirs, file).await {
            clients.push(Client {
                file,
                os,
                platform,
                cpu,
                arch,
                size: metadata.len(),
            });
        }
    }
    Json(Catalog {
        site: SITE,
        version: env!("CARGO_PKG_VERSION"),
        clients,
    })
}

/// Streamed: these run to tens of megabytes and anyone may ask for them at once.
pub async fn download(
    State(console): State<Arc<Console>>,
    Path(file): Path<String>,
) -> ApiResult<Response> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "没有这个文件");
    let (name, ..) = CLIENTS
        .iter()
        .find(|(name, ..)| *name == file)
        .ok_or_else(not_found)?;
    let (path, metadata) = find(&console.client_dirs, name)
        .await
        .ok_or_else(not_found)?;
    let opened = tokio::fs::File::open(path).await.map_err(|_| not_found())?;
    Ok(stream_response(
        name,
        metadata.len(),
        Body::from_stream(ReaderStream::new(opened)),
    ))
}

#[derive(Deserialize)]
pub struct PrepareAssist {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
}

#[derive(Serialize)]
pub struct PreparedAssist {
    ticket: String,
    has_ssh_pubkey: bool,
}

fn map_ticket_admit_error(err: AdmitError) -> ApiError {
    match err {
        AdmitError::Reject(RejectReason::CodeUsed) => {
            ApiError::new(StatusCode::GONE, "此凭证已被使用，请联系管理员获取新链接")
        }
        AdmitError::Reject(RejectReason::CodeExpired) => {
            ApiError::new(StatusCode::GONE, "此凭证已过期，请联系管理员获取新链接")
        }
        AdmitError::Reject(_) => ApiError::new(StatusCode::FORBIDDEN, "此凭证不可用"),
        AdmitError::Db(detail) => internal(detail),
    }
}

/// Validates either a short assist ticket ID (`?id=<ticket>`) or a legacy `#varco://`
/// Code belonging to this server and returns its reusable short ticket ID, so subsequent
/// `<a href>` downloads stream natively without putting raw `varco://` secrets in URLs.
pub async fn prepare_assist(
    State(console): State<Arc<Console>>,
    Json(body): Json<PrepareAssist>,
) -> ApiResult<Json<PreparedAssist>> {
    if let Some(raw_ticket) = body
        .ticket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ticket_id: TicketId = B64
            .decode(raw_ticket)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(|| ApiError::bad_request("下载链接格式不正确，请检查链接是否完整"))?;
        let record = console
            .store()
            .redeem_assist_ticket(&ticket_id, unix_now())
            .map_err(map_ticket_admit_error)?
            .filter(|record| !record.controller)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "下载链接已失效，请联系管理员获取新链接",
                )
            })?;
        if record.server_override.is_none()
            && console.store().setting(SETTING_PUBLIC_ADDR)?.is_none()
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "服务还没有设置对外地址，请超管先完成服务设置",
            ));
        }
        return Ok(Json(PreparedAssist {
            ticket: B64.encode(ticket_id),
            has_ssh_pubkey: record.ssh_pubkey.is_some(),
        }));
    }

    let Some(raw_code) = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(ApiError::bad_request("请提供凭证或票据"));
    };
    let cred = Credential::parse(raw_code)
        .map_err(|_| ApiError::bad_request("凭证格式不正确，请检查链接是否完整"))?;
    if cred.pin != console.pin {
        return Err(ApiError::bad_request("此凭证不属于当前服务器"));
    }
    let default_addr = console
        .store()
        .setting(SETTING_PUBLIC_ADDR)?
        .unwrap_or_default();
    let server_override = (cred.server != default_addr).then_some(cred.server.as_str());
    let ssh_pubkey = cred.ssh_pubkey_text();
    let ticket = console
        .store()
        .ensure_assist_ticket(
            &cred.secret,
            ssh_pubkey.as_deref(),
            server_override,
            unix_now(),
        )
        .map_err(map_ticket_admit_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "下载链接已失效，请联系管理员获取新链接",
            )
        })?;
    Ok(Json(PreparedAssist {
        ticket: B64.encode(ticket),
        has_ssh_pubkey: ssh_pubkey.is_some(),
    }))
}

pub async fn download_assist(
    State(console): State<Arc<Console>>,
    Path((ticket_b64, file)): Path<(String, String)>,
) -> ApiResult<Response> {
    let ticket_id: TicketId = B64
        .decode(ticket_b64.trim())
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| ApiError::bad_request("下载票据格式不正确"))?;
    serve_ticket(&console, &file, ticket_id, false).await
}

/// Controller downloads come only through the scoped console endpoint, keeping
/// the credential that grants private-key access out of public download URLs.
pub(super) async fn serve_ticket(
    console: &Console,
    file: &str,
    ticket_id: TicketId,
    controller: bool,
) -> ApiResult<Response> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "没有这个文件");
    let (name, ..) = CLIENTS
        .iter()
        .find(|(name, ..)| *name == file)
        .ok_or_else(not_found)?;

    let record = console
        .store()
        .redeem_assist_ticket(&ticket_id, unix_now())
        .map_err(map_ticket_admit_error)?
        .filter(|record| record.controller == controller)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "下载链接已失效，请联系管理员获取新链接",
            )
        })?;

    let server = match record.server_override {
        Some(addr) => addr,
        None => console
            .store()
            .setting(SETTING_PUBLIC_ADDR)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "服务还没有设置对外地址，请超管先完成服务设置",
                )
            })?,
    };
    let mut credential = Credential {
        server: server.clone(),
        pin: console.pin,
        secret: record.secret,
        ssh_pubkey: None,
    };
    if let Some(key_text) = &record.ssh_pubkey {
        let key = ssh_store::parse_public_key(key_text).map_err(internal)?;
        credential = credential.with_ssh_pubkey(key);
    }

    let (path, metadata) = find(&console.client_dirs, name)
        .await
        .ok_or_else(not_found)?;

    // A managed key can change after download, even for unsigned templates.
    let prefix = if controller {
        embed::CONTROL_PREFIX
    } else if record.ssh_pubkey.is_some() {
        embed::ASSIST_PREFIX
    } else {
        embed::JOIN_PREFIX
    };
    if let Some(stem) = name.strip_suffix(".zip") {
        return serve_assist_zip(
            console,
            &path,
            stem,
            &credential,
            &ticket_id,
            prefix,
            record.managed,
        )
        .await;
    }

    let meta = load_template_meta(console, &path, &metadata).await?;
    if !record.managed && !meta.formal_signature {
        if let Some(offset) = meta.slot_offset {
            let embedded = build_embedded_for_slot(meta.embedded.as_ref(), &credential);
            let slot = embed::build_slot(&embedded).map_err(internal)?;
            let head = tokio::fs::File::open(&path)
                .await
                .map_err(|_| not_found())?;
            let mut tail = tokio::fs::File::open(&path)
                .await
                .map_err(|_| not_found())?;
            tail.seek(SeekFrom::Start((offset + SLOT_SIZE) as u64))
                .await
                .map_err(internal)?;
            let chained = head
                .take(offset as u64)
                .chain(std::io::Cursor::new(slot))
                .chain(tail);
            return Ok(stream_response(
                &static_name(name, prefix),
                metadata.len(),
                Body::from_stream(ReaderStream::new(chained)),
            ));
        }
    }

    // Formally signed binary (e.g. Windows EV Authenticode) or a slotless stub: keep
    // the file bytes 100% untouched and deliver the ticket in the download filename.
    let token = ticket_token_for(meta.embedded.as_ref(), &server, &console.pin, &ticket_id)?;
    let suffix = if name.ends_with(".exe") { ".exe" } else { "" };
    let download_name = format!("{prefix}{token}{suffix}");
    let opened = tokio::fs::File::open(&path)
        .await
        .map_err(|_| not_found())?;
    Ok(stream_response(
        &download_name,
        metadata.len(),
        Body::from_stream(ReaderStream::new(opened)),
    ))
}

async fn serve_assist_zip(
    console: &Console,
    path: &FilePath,
    stem: &str,
    credential: &Credential,
    ticket_id: &TicketId,
    prefix: &'static str,
    managed: bool,
) -> ApiResult<Response> {
    let _permit = console.zip_packs.acquire().await.map_err(internal)?;
    let zip_bytes = tokio::fs::read(path)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "没有这个文件"))?;
    let credential = credential.clone();
    let pin = console.pin;
    let ticket_id = *ticket_id;
    let base_stem = stem.to_owned();

    let (download_name, out_bytes) =
        tokio::task::spawn_blocking(move || -> ApiResult<(String, Vec<u8>)> {
            let info = embed::inspect_macos_zip(&zip_bytes).map_err(internal)?;
            let (stem, bytes) = if managed || info.formal_signature {
                let token =
                    ticket_token_for(info.embedded.as_ref(), &credential.server, &pin, &ticket_id)?;
                (format!("{prefix}{token}"), zip_bytes)
            } else {
                let embedded = build_embedded_for_slot(info.embedded.as_ref(), &credential);
                let out = embed::patch_macos_zip(&zip_bytes, &embedded).map_err(internal)?;
                (static_name(&base_stem, prefix), out)
            };
            let out = embed::rename_macos_zip_bundle(&bytes, &stem).map_err(internal)?;
            Ok((format!("{stem}.zip"), out))
        })
        .await
        .map_err(internal)??;

    Ok(stream_response(
        &download_name,
        out_bytes.len() as u64,
        Body::from(out_bytes),
    ))
}

async fn load_template_meta(
    console: &Console,
    path: &FilePath,
    metadata: &std::fs::Metadata,
) -> ApiResult<TemplateMeta> {
    let mtime = metadata.modified().ok();
    let size = metadata.len();
    {
        let cache = console
            .template_cache
            .lock()
            .expect("template cache poisoned");
        if let Some(hit) = cache.get(path) {
            if hit.mtime == mtime && hit.size == size {
                return Ok(hit.clone());
            }
        }
    }
    let bytes = tokio::fs::read(path).await.map_err(internal)?;
    let formal_signature = embed::has_formal_signature(&bytes);
    let slot_offset = embed::find_slot(&bytes).ok();
    let embedded = embed::inspect_binary_slot(&bytes).ok().flatten();
    let meta = TemplateMeta {
        mtime,
        size,
        formal_signature,
        slot_offset,
        embedded,
    };
    console
        .template_cache
        .lock()
        .expect("template cache poisoned")
        .insert(path.to_path_buf(), meta.clone());
    Ok(meta)
}

fn build_embedded_for_slot(existing: Option<&Embedded>, credential: &Credential) -> Embedded {
    Embedded {
        code: Some(credential.encode()),
        pinned_pin: existing.and_then(|e| e.pinned_pin.clone()),
        pinned_server: existing.and_then(|e| e.pinned_server.clone()),
        locked_host: existing.and_then(|e| e.locked_host.clone()),
        ..Embedded::default()
    }
}

fn ticket_token_for(
    embedded: Option<&Embedded>,
    server: &str,
    pin: &Pin,
    ticket_id: &TicketId,
) -> ApiResult<String> {
    let can_use_pinned_short = embedded
        .and_then(|e| e.pinned().ok().flatten())
        .is_some_and(|(pinned_srv, pinned_pin)| {
            &pinned_pin == pin && pinned_srv.as_deref() == Some(server)
        });
    if can_use_pinned_short && wss_authority(server).is_none() {
        Ok(embed::encode_pinned_ticket(ticket_id))
    } else {
        embed::encode_full_ticket(ticket_id, server, pin).map_err(internal)
    }
}

fn static_name(name: &str, prefix: &str) -> String {
    let rest = name.strip_prefix("varco-").unwrap_or(name);
    format!("{prefix}{rest}")
}

fn stream_response(filename: &str, size: u64, body: Body) -> Response {
    (
        [
            (CONTENT_TYPE, "application/octet-stream".to_owned()),
            (CONTENT_LENGTH, size.to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response()
}
