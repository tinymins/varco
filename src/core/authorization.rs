//! Browser approval is separate from the short-lived relay credential. The
//! device key is scoped to this OS user and never leaves the controller.
use super::backend::hostname;
use super::device::device_id;
use super::engine::{connect_tls, CONNECT_TIMEOUT};
use super::error::FailReason;
use crate::credential::Pin;
use crate::embed::TicketId;
use crate::proto::Frame;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::time::{Duration, Instant};
use url::Url;
use varco_core::device::{authenticate, DeviceRequest};
use zeroize::Zeroizing;

/// Safe to display. In particular, the browser never learns the polling token.
pub struct Prompt {
    pub project: String,
    pub url: String,
    pub code: String,
    pub hostname: String,
    pub device_id: String,
    pub expires: Instant,
}

fn signing_key(id: &str) -> Result<(Ed25519KeyPair, bool), FailReason> {
    let fresh = || Zeroizing::new(rand::random::<[u8; 32]>());
    let ephemeral = fresh();
    let mut saved = None;
    if let Ok(entry) = keyring::Entry::new("varco.device.ed25519", id) {
        match entry.get_secret() {
            Ok(bytes) => saved = Some(Zeroizing::new(bytes)),
            Err(keyring::Error::NoEntry) => {
                if entry.set_secret(ephemeral.as_ref()).is_ok() {
                    saved = Some(Zeroizing::new(ephemeral.to_vec()));
                }
            }
            // A locked or missing keychain can still support single use.
            Err(_) => {}
        }
    }
    let key = saved
        .as_ref()
        .and_then(|seed| Ed25519KeyPair::from_seed_unchecked(seed).ok());
    if let Some(key) = key {
        return Ok((key, true));
    }
    Ed25519KeyPair::from_seed_unchecked(ephemeral.as_ref())
        .map(|key| (key, false))
        .map_err(|_| FailReason::Protocol("无法创建设备密钥".into()))
}

fn browser_url(text: &str) -> Result<String, FailReason> {
    let url = Url::parse(text)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                || (url.scheme() == "http"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        })
        .ok_or_else(|| FailReason::Protocol("设备授权地址无效".into()))?;
    Ok(url.into())
}

pub(super) async fn authorize(
    server: &str,
    pin: Pin,
    ticket: TicketId,
    prompt: impl FnOnce(Prompt),
) -> Result<Frame, FailReason> {
    let (device_id, key, remember_supported) = tokio::task::spawn_blocking(|| {
        let id = device_id().ok_or_else(|| FailReason::Protocol("无法读取设备 ID".into()))?;
        let (key, remember) = signing_key(&id)?;
        Ok::<_, FailReason>((id, key, remember))
    })
    .await
    .map_err(|_| FailReason::Protocol("读取设备密钥失败".into()))??;
    let public_key = key
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 public key");
    let hostname = hostname();
    let platform = format!("{} · {}", std::env::consts::OS, std::env::consts::ARCH);
    let mut poll_token = None;
    let mut prompt = Some(prompt);
    let mut deadline = None;
    loop {
        let mut stream = connect_tls(server, pin).await?;
        let request = DeviceRequest {
            ticket,
            device_id: device_id.clone(),
            hostname: hostname.clone(),
            platform: platform.clone(),
            public_key,
            remember_supported,
            poll_token,
        };
        let reply = tokio::time::timeout(
            CONNECT_TIMEOUT,
            authenticate(&mut stream, request, |message| {
                key.sign(message).as_ref().to_vec()
            }),
        )
        .await
        .map_err(|_| FailReason::Protocol("等待设备认证超时".into()))?
        .map_err(|e| FailReason::Protocol(e.to_string()))?;
        drop(stream);
        match reply {
            Frame::DevicePending(pending) => {
                let expires = *deadline.get_or_insert_with(|| {
                    Instant::now() + Duration::from_secs(pending.expires_in.into())
                });
                if let Some(show) = prompt.take() {
                    show(Prompt {
                        project: pending.project,
                        url: browser_url(&pending.url)?,
                        code: pending.code,
                        hostname: hostname.clone(),
                        device_id: device_id.clone(),
                        expires,
                    });
                }
                poll_token = Some(pending.poll_token);
                tokio::time::sleep(
                    Duration::from_secs(2).min(expires.saturating_duration_since(Instant::now())),
                )
                .await;
                if Instant::now() >= expires {
                    return Err(FailReason::CodeExpired);
                }
            }
            Frame::ManagedKey(ref key) if key.ssh_private_key.is_some() => return Ok(reply),
            Frame::Reject(_) => return Ok(reply),
            _ => return Err(FailReason::Protocol("设备认证响应无效".into())),
        }
    }
}
