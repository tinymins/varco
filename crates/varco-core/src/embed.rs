//! Filename tickets and server identity checks shared by clients and download services.
use crate::credential::{checksum, decode_address, server_host, wire_address, Pin, CHECKSUM_LEN};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use std::net::Ipv4Addr;
use std::path::Path;

pub const JOIN_PREFIX: &str = "varco-join-";
pub const ASSIST_PREFIX: &str = "varco-assist-";
pub const CONTROL_PREFIX: &str = "varco-control-";
const TICKET_PREFIXES: [&str; 3] = [JOIN_PREFIX, ASSIST_PREFIX, CONTROL_PREFIX];
pub type TicketId = [u8; 16];

const TICKET_PINNED: u8 = 1;
const TICKET_FULL: u8 = 2;

pub fn host_matches_lock(server: &str, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.is_empty() {
        return true;
    }
    let Some(host) = server_host(server) else {
        return false;
    };
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    allowed_hosts.iter().any(|allowed| allowed == &clean)
}

pub fn encode_pin(pin: &Pin) -> String {
    B64.encode(pin)
}

pub fn decode_pin(text: &str) -> Option<Pin> {
    let text = text.trim();
    if let Ok(raw) = B64.decode(text) {
        if let Ok(pin) = raw.try_into() {
            return Some(pin);
        }
    }
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut pin = [0u8; 32];
        for (i, slot) in pin.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(pin);
    }
    None
}

// ---- Short filename tickets for signed binaries ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTicket {
    /// Needs a `pinned_server` and `pinned_pin` already baked into the signed binary.
    Pinned { ticket: TicketId },
    /// Self-contained: works with any stock signed binary.
    Full {
        ticket: TicketId,
        server: String,
        pin: Pin,
    },
}

impl ParsedTicket {
    pub fn ticket_id(&self) -> &TicketId {
        match self {
            Self::Pinned { ticket } | Self::Full { ticket, .. } => ticket,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("协助票据编码无效")]
    Encoding,
    #[error("协助票据长度不正确")]
    Length,
    #[error("协助票据校验不匹配")]
    Checksum,
    #[error("协助票据中的服务器地址无效")]
    Server,
}

fn write_compact_address(out: &mut Vec<u8>, server: &str) -> Result<(), TicketError> {
    let (host, port) = wire_address(server).ok_or(TicketError::Server)?;
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        out.push(0);
        out.extend_from_slice(&ipv4.octets());
    } else {
        let len: u8 = host.len().try_into().map_err(|_| TicketError::Server)?;
        out.push(len);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn read_compact_address(raw: &[u8]) -> Result<String, TicketError> {
    if raw.len() < 3 {
        return Err(TicketError::Length);
    }
    match raw[0] {
        0 => {
            if raw.len() != 1 + 4 + 2 {
                return Err(TicketError::Length);
            }
            let ip = Ipv4Addr::new(raw[1], raw[2], raw[3], raw[4]);
            let port = u16::from_be_bytes([raw[5], raw[6]]);
            if port == 0 {
                return Err(TicketError::Server);
            }
            Ok(format!("{ip}:{port}"))
        }
        len => {
            let len = len as usize;
            if raw.len() != 1 + len + 2 {
                return Err(TicketError::Length);
            }
            let host = std::str::from_utf8(&raw[1..1 + len]).map_err(|_| TicketError::Server)?;
            let port = u16::from_be_bytes([raw[1 + len], raw[2 + len]]);
            if host.contains(char::is_whitespace) {
                return Err(TicketError::Server);
            }
            decode_address(host, port).ok_or(TicketError::Server)
        }
    }
}

pub fn encode_pinned_ticket(ticket: &TicketId) -> String {
    let mut body = Vec::with_capacity(1 + 16 + CHECKSUM_LEN);
    body.push(TICKET_PINNED);
    body.extend_from_slice(ticket);
    let sum = checksum(&body);
    body.extend_from_slice(&sum);
    B64.encode(body)
}

pub fn encode_full_ticket(
    ticket: &TicketId,
    server: &str,
    pin: &Pin,
) -> Result<String, TicketError> {
    let mut body = Vec::with_capacity(64 + server.len());
    body.push(TICKET_FULL);
    body.extend_from_slice(ticket);
    body.extend_from_slice(pin);
    write_compact_address(&mut body, server)?;
    let sum = checksum(&body);
    body.extend_from_slice(&sum);
    Ok(B64.encode(body))
}

pub fn parse_ticket_token(input: &str) -> Result<ParsedTicket, TicketError> {
    let trimmed = input.trim();
    let token = TICKET_PREFIXES
        .into_iter()
        .find_map(|prefix| {
            let (start, rest) = trimmed.split_at_checked(prefix.len())?;
            start.eq_ignore_ascii_case(prefix).then_some(rest)
        })
        .unwrap_or(trimmed);
    let raw = B64.decode(token).map_err(|_| TicketError::Encoding)?;
    if raw.len() < 1 + 16 + CHECKSUM_LEN {
        return Err(TicketError::Length);
    }
    let (body, sum) = raw.split_at(raw.len() - CHECKSUM_LEN);
    if checksum(body) != sum {
        return Err(TicketError::Checksum);
    }
    let ticket: TicketId = body[1..17].try_into().expect("checked length");
    match body[0] {
        TICKET_PINNED => {
            if body.len() != 17 {
                return Err(TicketError::Length);
            }
            Ok(ParsedTicket::Pinned { ticket })
        }
        TICKET_FULL => {
            if body.len() < 1 + 16 + 32 + 3 {
                return Err(TicketError::Length);
            }
            let pin: Pin = body[17..49].try_into().expect("checked length");
            let server = read_compact_address(&body[49..])?;
            Ok(ParsedTicket::Full {
                ticket,
                server,
                pin,
            })
        }
        _ => Err(TicketError::Encoding),
    }
}

/// The server determines the role from the ticket, never from the filename.
/// Extracts a ticket from a filename such as `varco-control-xxx.exe`, tolerating
/// browser and chat suffixes like ` (1)`, `(1)`, `（1）`, ` - 副本`, or `-1`.
pub fn extract_ticket_from_name(name: &str) -> Option<ParsedTicket> {
    let lower = name.to_ascii_lowercase();
    let start = TICKET_PREFIXES
        .into_iter()
        .find_map(|prefix| lower.find(prefix).map(|pos| pos + prefix.len()))?;
    let tail = &name[start..];
    let end = tail
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .unwrap_or(tail.len());
    let candidate = &tail[..end];
    if candidate.is_empty() {
        return None;
    }
    if let Ok(parsed) = parse_ticket_token(candidate) {
        return Some(parsed);
    }
    // Some downloaders append `-1` or `_2`, which are valid base64url characters.
    if let Some(pos) = candidate.rfind(['-', '_']) {
        let suffix = &candidate[pos + 1..];
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(parsed) = parse_ticket_token(&candidate[..pos]) {
                return Some(parsed);
            }
        }
    }
    None
}

/// Checks the executable's own filename and, on macOS, an enclosing `*.app` bundle.
pub fn extract_ticket_from_path(exe: &Path) -> Option<ParsedTicket> {
    if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
        if let Some(ticket) = extract_ticket_from_name(name) {
            return Some(ticket);
        }
    }
    // `.../varco-assist-xxx.app/Contents/MacOS/varco`
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_name = contents_dir.parent()?.file_name()?.to_str()?;
    if !app_name.to_ascii_lowercase().ends_with(".app") {
        return None;
    }
    extract_ticket_from_name(app_name)
}
