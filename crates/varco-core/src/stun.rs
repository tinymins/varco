//! Stateless STUN Binding for the punching socket (RFC 8489).
//! A short-lived proof lets the same relay process verify a public candidate
//! even when UDP and the authenticated stream use different egress addresses.
use crate::store::unix_now;
use ring::hmac;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;

const BINDING: [u8; 8] = [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
const PROOF_BYTES: usize = 24;
const LIFETIME: u64 = 120;
static KEY: LazyLock<hmac::Key> =
    LazyLock::new(|| hmac::Key::new(hmac::HMAC_SHA256, &rand::random::<[u8; 32]>()));

fn proof(addr: SocketAddr, issued: u64) -> [u8; PROOF_BYTES] {
    let mut mac = hmac::Context::with_key(&KEY);
    mac.update(&issued.to_be_bytes());
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => mac.update(&ip.octets()),
        IpAddr::V6(ip) => mac.update(&ip.octets()),
    }
    mac.update(&addr.port().to_be_bytes());
    let mut result = [0; PROOF_BYTES];
    result[..8].copy_from_slice(&issued.to_be_bytes());
    result[8..].copy_from_slice(&mac.sign().as_ref()[..16]);
    result
}

pub(crate) fn verified(addr: SocketAddr, token: &[u8]) -> bool {
    if token.len() != PROOF_BYTES {
        return false;
    }
    let issued = u64::from_be_bytes(token[..8].try_into().unwrap());
    (issued..=issued.saturating_add(LIFETIME)).contains(&unix_now())
        && bool::from(proof(addr, issued).ct_eq(token))
}

pub async fn serve(socket: UdpSocket) -> io::Result<()> {
    // Accept only bare requests with the cookie and no trailing bytes.
    // Bound reflection traffic even when the source addresses are forged.
    let mut packet = [0; 72];
    let mut interval = Instant::now();
    let mut answered = 0;
    loop {
        let (size, from) = socket.recv_from(&mut packet).await?;
        if size != 20 || packet[..8] != BINDING || from.port() < 1024 {
            continue;
        }
        if interval.elapsed() >= Duration::from_secs(1) {
            interval = Instant::now();
            answered = 0;
        }
        if answered >= 512 {
            continue;
        }
        answered += 1;
        let (family, width) = match from.ip().to_canonical() {
            IpAddr::V4(ip) => {
                packet[28..32].copy_from_slice(&ip.octets());
                (1, 4)
            }
            IpAddr::V6(ip) => {
                packet[28..44].copy_from_slice(&ip.octets());
                (2, 16)
            }
        };
        // Binding success, XOR-MAPPED-ADDRESS and a comprehension-optional
        // proof attribute. Keep the cookie and transaction ID as the XOR mask.
        let end = 28 + width;
        let len = end + 4 + PROOF_BYTES;
        packet[0] = 1;
        packet[3] = (len - 20) as u8;
        packet[20..26].copy_from_slice(&[0, 0x20, 0, 4 + width as u8, 0, family]);
        packet[26..28].copy_from_slice(&(from.port() ^ 0x2112).to_be_bytes());
        for i in 0..width {
            packet[28 + i] ^= packet[4 + i];
        }
        packet[end..end + 4].copy_from_slice(&[0xc0, 1, 0, PROOF_BYTES as u8]);
        packet[end + 4..len].copy_from_slice(&proof(from, unix_now()));
        let _ = socket.send_to(&packet[..len], from).await;
    }
}
