pub const HEX_LEN: usize = 64;

/// What the server accepts: clients choose this text, and it reaches the console.
pub fn is_valid(id: &str) -> bool {
    id.len() == HEX_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
