pub const HEX_LEN: usize = 64;

/// What the server accepts: clients choose this text, and it reaches the console.
pub fn is_valid(id: &str) -> bool {
    id.len() == HEX_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

use crate::embed::TicketId;
use crate::proto::{read_frame, write_frame, Frame, MAX_SERVER_FRAME};
use ring::signature;
use serde::{Deserialize, Serialize};
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncWrite};

/// A fresh request and each poll are independently signed on their own
/// pinned TLS connection. The poll token is never part of the browser URL.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRequest {
    pub ticket: TicketId,
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub public_key: [u8; 32],
    pub poll_token: Option<String>,
    pub remember_supported: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevicePending {
    pub project: String,
    pub url: String,
    pub code: String,
    pub poll_token: String,
    pub expires_in: u32,
}

impl fmt::Debug for DeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRequest").finish_non_exhaustive()
    }
}

impl fmt::Debug for DevicePending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePending").finish_non_exhaustive()
    }
}

impl DeviceRequest {
    fn message(&self, nonce: &[u8; 32]) -> io::Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "varco-device-authorization-v1",
            nonce,
            self,
        ))?)
    }

    pub(crate) fn verified(&self, nonce: &[u8; 32], proof: &[u8]) -> io::Result<bool> {
        let label = |text: &str, limit| {
            !text.trim().is_empty()
                && text.chars().count() <= limit
                && !text.chars().any(char::is_control)
        };
        Ok(is_valid(&self.device_id)
            && label(&self.hostname, 255)
            && label(&self.platform, 128)
            && signature::UnparsedPublicKey::new(&signature::ED25519, self.public_key)
                .verify(&self.message(nonce)?, proof)
                .is_ok())
    }
}

/// Returns DevicePending, ManagedKey or Reject. The caller bounds the entire
/// exchange by its connect timeout and keeps the signing key in local custody.
pub async fn authenticate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: DeviceRequest,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> io::Result<Frame> {
    write_frame(stream, &Frame::DeviceRequest(request.clone())).await?;
    let Frame::DeviceChallenge(nonce) = read_frame(stream, MAX_SERVER_FRAME).await? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected device challenge",
        ));
    };
    let proof = sign(&request.message(&nonce)?);
    write_frame(stream, &Frame::DeviceProof(proof)).await?;
    read_frame(stream, MAX_SERVER_FRAME).await
}
