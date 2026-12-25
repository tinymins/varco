//! Shared public-key parsing and relay directory validation.
use crate::proto::MemberSsh;
use ssh_key::{HashAlg, PublicKey};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Empty,
    PrivateKey,
    Invalid,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "请填写公钥",
            Self::PrivateKey => {
                "这是私钥，不能填在这里。私钥请留在你自己手里，这里填 .pub 文件的内容"
            }
            Self::Invalid => "公钥格式不正确，应为一行 ssh-ed25519 AAAA… 这样的内容",
        })
    }
}

impl std::error::Error for KeyError {}

/// Exactly one key in OpenSSH one-line form.
pub fn parse_public_key(text: &str) -> Result<PublicKey, KeyError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(KeyError::Empty);
    }
    if text.contains("PRIVATE KEY") {
        return Err(KeyError::PrivateKey);
    }
    if text.lines().count() != 1 {
        return Err(KeyError::Invalid);
    }
    PublicKey::from_openssh(text).map_err(|_| KeyError::Invalid)
}

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

pub const PORT: u16 = 2222;

impl MemberSsh {
    /// Only canonical public data may be put into another member's clipboard.
    pub fn valid(&self) -> bool {
        use ssh_key::Fingerprint;

        // Bound even escaped JSON below MAX_CLIENT_FRAME (4 KiB).
        if self.port != PORT
            || self.user.is_empty()
            || self.user.len() > 256
            || self.user.chars().any(char::is_control)
            || self.authorized_key.len() > 3072
            || !self
                .authorized_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -_@.+/=".contains(&b))
            || !matches!(self.host_fingerprint.parse(), Ok(Fingerprint::Sha256(_)))
        {
            return false;
        }
        let Ok(mut key) = parse_public_key(&self.authorized_key) else {
            return false;
        };
        key.set_comment("");
        key.to_openssh()
            .is_ok_and(|text| text == self.authorized_key)
    }
}
