//! Pre-configured client binaries: either by writing launch settings into a fixed
//! 4 KiB slot in an unsigned (or ad-hoc signed macOS) binary, or—once a binary carries
//! an EV Authenticode / Apple Developer ID signature that must stay byte-for-byte
//! intact—by naming the download `varco-assist-<ticket>` and redeeming the ticket over
//! the relay's TLS port.
use crate::credential::Pin;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{Read, Write};
#[cfg(test)]
use std::path::Path;
pub use varco_core::embed::*;

pub const SLOT_SIZE: usize = 4096;
const MARKER_LEN: usize = 16;
const HEADER_META_LEN: usize = 2 + 4; // u16 length + 4-byte sha256 checksum
const MAX_PAYLOAD: usize = SLOT_SIZE - MARKER_LEN * 2 - HEADER_META_LEN;
const CHECKSUM_LEN: usize = 4;

/// Stored literally inside [`SLOT`] and nowhere else; search functions reconstruct
/// these bytes through [`std::hint::black_box`] so the binary never holds two copies.
const RAW_HEAD: [u8; MARKER_LEN] = [
    0x56, 0x41, 0x52, 0x43, 0x4f, 0x5f, 0x53, 0x4c, 0x4f, 0x54, 0x5f, 0x56, 0x31, 0xa7, 0x3c, 0x91,
];
const RAW_TAIL: [u8; MARKER_LEN] = [
    0x91, 0x3c, 0xa7, 0x45, 0x4e, 0x44, 0x5f, 0x56, 0x41, 0x52, 0x43, 0x4f, 0x5f, 0x56, 0x31, 0xfe,
];

const MASK: u8 = 0x5a;
const MASKED_HEAD: [u8; MARKER_LEN] = xor_array(RAW_HEAD, MASK);
const MASKED_TAIL: [u8; MARKER_LEN] = xor_array(RAW_TAIL, MASK);

const fn xor_array(mut bytes: [u8; MARKER_LEN], mask: u8) -> [u8; MARKER_LEN] {
    let mut i = 0;
    while i < MARKER_LEN {
        bytes[i] ^= mask;
        i += 1;
    }
    bytes
}

const fn empty_slot() -> [u8; SLOT_SIZE] {
    let mut buf = [0u8; SLOT_SIZE];
    let mut i = 0;
    while i < MARKER_LEN {
        buf[i] = RAW_HEAD[i];
        buf[SLOT_SIZE - MARKER_LEN + i] = RAW_TAIL[i];
        i += 1;
    }
    buf
}

#[repr(C, align(4096))]
struct AlignedSlot([u8; SLOT_SIZE]);

#[used]
static SLOT: AlignedSlot = AlignedSlot(empty_slot());

fn expected_head() -> [u8; MARKER_LEN] {
    let mask = std::hint::black_box(MASK);
    let mut out = [0u8; MARKER_LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = std::hint::black_box(MASKED_HEAD[i]) ^ mask;
    }
    out
}

fn expected_tail() -> [u8; MARKER_LEN] {
    let mask = std::hint::black_box(MASK);
    let mut out = [0u8; MARKER_LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = std::hint::black_box(MASKED_TAIL[i]) ^ mask;
    }
    out
}

/// Settings baked into the static slot of a client binary.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Embedded {
    pub code: Option<String>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub ssh_pubkey: Option<String>,
    pub ssh_only: Option<bool>,
    /// Locks this binary to one server's SPKI pin (set before EV signing).
    pub pinned_pin: Option<String>,
    /// Default server address paired with `pinned_pin` for a locked template.
    pub pinned_server: Option<String>,
    /// Comma-separated hostnames (e.g. `varco.example.com`) this binary is allowed to
    /// connect to, even before a server key pin is known at build time.
    pub locked_host: Option<String>,
}

impl fmt::Debug for Embedded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Embedded")
            .field("has_code", &self.code.is_some())
            .field("server", &self.server)
            .field("port", &self.port)
            .field("pinned_server", &self.pinned_server)
            .field("locked_host", &self.locked_host)
            .finish()
    }
}

impl Embedded {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn pinned(&self) -> Result<Option<(Option<String>, Pin)>, String> {
        let Some(pin_text) = self
            .pinned_pin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let pin = decode_pin(pin_text).ok_or_else(|| "内嵌服务端证书指纹无效".to_owned())?;
        let server = self
            .pinned_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(Some((server, pin)))
    }

    pub fn locked_hosts(&self) -> Vec<String> {
        self.locked_host
            .as_deref()
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(|h| {
                h.trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase()
            })
            .filter(|h| !h.is_empty())
            .collect()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PackError {
    #[error("目标文件不是有效的 varco 客户端二进制（未找到配置槽位）")]
    MissingSlot,
    #[error("目标文件包含多个配置槽位，无法安全写入")]
    AmbiguousSlot,
    #[error("内嵌配置超出 {MAX_PAYLOAD} 字节上限")]
    TooLarge,
    #[error("目标二进制带有正式代码签名，修改字节会破坏签名")]
    SignedBinary,
    #[error("内嵌配置格式损坏：{0}")]
    CorruptSlot(String),
    #[error("macOS 签名结构无效：{0}")]
    InvalidMacho(String),
    #[error("macOS 压缩包结构无效：{0}")]
    InvalidZip(String),
}

fn short_sum(data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::digest(data);
    [digest[0], digest[1], digest[2], digest[3]]
}

pub fn build_slot(embedded: &Embedded) -> Result<[u8; SLOT_SIZE], PackError> {
    let mut slot = [0u8; SLOT_SIZE];
    let head = expected_head();
    let tail = expected_tail();
    slot[..MARKER_LEN].copy_from_slice(&head);
    slot[SLOT_SIZE - MARKER_LEN..].copy_from_slice(&tail);
    if embedded.is_empty() {
        return Ok(slot);
    }
    let text = toml::to_string(embedded).map_err(|e| PackError::CorruptSlot(e.to_string()))?;
    let payload = text.as_bytes();
    if payload.len() > MAX_PAYLOAD {
        return Err(PackError::TooLarge);
    }
    let len = payload.len() as u16;
    slot[MARKER_LEN..MARKER_LEN + 2].copy_from_slice(&len.to_be_bytes());
    slot[MARKER_LEN + 2..MARKER_LEN + 6].copy_from_slice(&short_sum(payload));
    let start = MARKER_LEN + HEADER_META_LEN;
    slot[start..start + payload.len()].copy_from_slice(payload);
    Ok(slot)
}

pub fn parse_slot(slot: &[u8; SLOT_SIZE]) -> Result<Option<Embedded>, String> {
    let head = expected_head();
    let tail = expected_tail();
    if slot[..MARKER_LEN] != head || slot[SLOT_SIZE - MARKER_LEN..] != tail {
        return Err("程序内置配置区校验失败".to_owned());
    }
    let len = u16::from_be_bytes([slot[MARKER_LEN], slot[MARKER_LEN + 1]]) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_PAYLOAD {
        return Err("程序内置配置长度无效".to_owned());
    }
    let sum = &slot[MARKER_LEN + 2..MARKER_LEN + 6];
    let start = MARKER_LEN + HEADER_META_LEN;
    let payload = &slot[start..start + len];
    if short_sum(payload) != sum {
        return Err("程序内置配置校验不匹配".to_owned());
    }
    let text = std::str::from_utf8(payload).map_err(|_| "程序内置配置编码无效".to_owned())?;
    let parsed: Embedded =
        toml::from_str(text).map_err(|e| format!("程序内置配置有误：{}", e.message()))?;
    if parsed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parsed))
    }
}

/// Reads this process's own static slot using volatile loads so LTO never folds the
/// unpatched zeroes away at compile time.
pub fn read_embedded() -> Result<Option<Embedded>, String> {
    let mut raw = [0u8; SLOT_SIZE];
    let ptr = SLOT.0.as_ptr();
    for (i, out) in raw.iter_mut().enumerate() {
        // SAFETY: `i < SLOT_SIZE`, within `SLOT.0`.
        *out = unsafe { std::ptr::read_volatile(ptr.add(i)) };
    }
    parse_slot(&raw)
}

pub fn find_slot(binary: &[u8]) -> Result<usize, PackError> {
    if binary.len() < SLOT_SIZE {
        return Err(PackError::MissingSlot);
    }
    let head = expected_head();
    let tail = expected_tail();
    let mut found = None;
    let mut i = 0;
    let last = binary.len() - SLOT_SIZE;
    while i <= last {
        if binary[i..i + MARKER_LEN] == head {
            let tail_start = i + SLOT_SIZE - MARKER_LEN;
            if binary[tail_start..i + SLOT_SIZE] == tail {
                if found.is_some() {
                    return Err(PackError::AmbiguousSlot);
                }
                found = Some(i);
                i += SLOT_SIZE;
                continue;
            }
        }
        i += 1;
    }
    found.ok_or(PackError::MissingSlot)
}

pub fn inspect_binary_slot(binary: &[u8]) -> Result<Option<Embedded>, PackError> {
    let offset = find_slot(binary)?;
    let slot: &[u8; SLOT_SIZE] = binary[offset..offset + SLOT_SIZE]
        .try_into()
        .expect("slice length is SLOT_SIZE");
    parse_slot(slot).map_err(PackError::CorruptSlot)
}

// ---- Signature inspection & patching ----

/// Checks the PE Security Data Directory (`IMAGE_DIRECTORY_ENTRY_SECURITY`) for an
/// Authenticode certificate table.
pub fn has_pe_authenticode(binary: &[u8]) -> bool {
    let u16_le = |at: usize| {
        binary
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_le = |at: usize| {
        binary
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if binary.get(0..2) != Some(b"MZ") {
        return false;
    }
    let Some(pe) = u32_le(0x3c).map(|v| v as usize) else {
        return false;
    };
    if binary.get(pe..pe + 4) != Some(b"PE\0\0") {
        return false;
    }
    let opt = pe + 24;
    let Some(magic) = u16_le(opt) else {
        return false;
    };
    let (rva_count_off, security_dir_off) = match magic {
        0x10b => (opt + 92, opt + 96 + 4 * 8),   // PE32
        0x20b => (opt + 108, opt + 112 + 4 * 8), // PE32+
        _ => return false,
    };
    let Some(num_dirs) = u32_le(rva_count_off) else {
        return false;
    };
    if num_dirs <= 4 {
        return false;
    }
    let (Some(cert_off), Some(cert_len)) = (u32_le(security_dir_off), u32_le(security_dir_off + 4))
    else {
        return false;
    };
    cert_off != 0 && cert_len != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoSignature {
    None,
    /// `codesign --sign -`: only SHA-256 page hashes, safe to refresh in place.
    Adhoc,
    /// Carries a real certificate / CMS signature that must not be touched.
    Signed,
}

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_SIGNATURESLOT: u32 = 0x1_0000;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_HASHTYPE_SHA256: u8 = 2;

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let s = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    let s = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn find_macho_code_signature(binary: &[u8]) -> Option<(usize, usize)> {
    if u32_le(binary, 0)? != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32_le(binary, 16)? as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32_le(binary, off)?;
        let cmdsize = u32_le(binary, off + 4)? as usize;
        if cmdsize < 8 {
            return None;
        }
        if cmd == LC_CODE_SIGNATURE {
            let dataoff = u32_le(binary, off + 8)? as usize;
            let datasize = u32_le(binary, off + 12)? as usize;
            if dataoff.checked_add(datasize)? <= binary.len() {
                return Some((dataoff, datasize));
            }
            return None;
        }
        off = off.checked_add(cmdsize)?;
    }
    None
}

pub fn macho_signature(binary: &[u8]) -> MachoSignature {
    let Some((dataoff, _)) = find_macho_code_signature(binary) else {
        return MachoSignature::None;
    };
    if u32_be(binary, dataoff) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return MachoSignature::Signed;
    }
    let Some(count) = u32_be(binary, dataoff + 8).map(|v| v as usize) else {
        return MachoSignature::Signed;
    };
    let mut saw_adhoc_cd = false;
    for i in 0..count {
        let idx = dataoff + 12 + i * 8;
        let (Some(slot_type), Some(rel_off)) = (u32_be(binary, idx), u32_be(binary, idx + 4))
        else {
            return MachoSignature::Signed;
        };
        let blob = dataoff + rel_off as usize;
        let (Some(magic), Some(len)) = (u32_be(binary, blob), u32_be(binary, blob + 4)) else {
            return MachoSignature::Signed;
        };
        if slot_type == CSSLOT_CODEDIRECTORY && magic == CSMAGIC_CODEDIRECTORY {
            let Some(flags) = u32_be(binary, blob + 12) else {
                return MachoSignature::Signed;
            };
            if flags & CS_ADHOC == 0 {
                return MachoSignature::Signed;
            }
            saw_adhoc_cd = true;
        } else if slot_type == CSSLOT_SIGNATURESLOT && magic == CSMAGIC_BLOBWRAPPER && len > 8 {
            return MachoSignature::Signed;
        }
    }
    if saw_adhoc_cd {
        MachoSignature::Adhoc
    } else {
        MachoSignature::Signed
    }
}

fn update_macho_adhoc_hashes(
    binary: &mut [u8],
    modified_start: usize,
    modified_len: usize,
) -> Result<(), PackError> {
    let bad = |msg: &str| PackError::InvalidMacho(msg.to_owned());
    let (dataoff, _) =
        find_macho_code_signature(binary).ok_or_else(|| bad("缺少 LC_CODE_SIGNATURE"))?;
    let count = u32_be(binary, dataoff + 8).ok_or_else(|| bad("SuperBlob 头部截断"))? as usize;
    let mut updated = false;
    for i in 0..count {
        let idx = dataoff + 12 + i * 8;
        let slot_type = u32_be(binary, idx).ok_or_else(|| bad("Blob 索引损坏"))?;
        let rel_off = u32_be(binary, idx + 4).ok_or_else(|| bad("Blob 偏移损坏"))? as usize;
        if slot_type != CSSLOT_CODEDIRECTORY {
            continue;
        }
        let cd = dataoff + rel_off;
        if u32_be(binary, cd) != Some(CSMAGIC_CODEDIRECTORY) {
            return Err(bad("CodeDirectory 魔数不匹配"));
        }
        let hash_offset = u32_be(binary, cd + 16).ok_or_else(|| bad("hashOffset 缺失"))? as usize;
        let n_code_slots = u32_be(binary, cd + 28).ok_or_else(|| bad("nCodeSlots 缺失"))? as usize;
        let code_limit = u32_be(binary, cd + 32).ok_or_else(|| bad("codeLimit 缺失"))? as usize;
        let header_bytes = binary
            .get(cd + 36..cd + 40)
            .ok_or_else(|| bad("CodeDirectory 页参数缺失"))?;
        let (hash_size, hash_type, page_log2) =
            (header_bytes[0] as usize, header_bytes[1], header_bytes[3]);
        if hash_type != CS_HASHTYPE_SHA256 || hash_size != 32 || page_log2 == 0 || page_log2 > 20 {
            return Err(bad("仅支持 SHA-256 Ad-hoc CodeDirectory"));
        }
        let page_size = 1usize << page_log2;
        if modified_start >= code_limit {
            return Err(bad("配置槽位位于签名覆盖区之外"));
        }
        let first_page = modified_start / page_size;
        let last_page =
            (modified_start + modified_len.saturating_sub(1)).min(code_limit - 1) / page_size;
        for page in first_page..=last_page {
            if page >= n_code_slots {
                return Err(bad("页索引超出 nCodeSlots"));
            }
            let start = page * page_size;
            let end = (start + page_size).min(code_limit);
            let digest = Sha256::digest(&binary[start..end]);
            let dest = cd + hash_offset + page * hash_size;
            let slot = binary
                .get_mut(dest..dest + 32)
                .ok_or_else(|| bad("哈希表越界"))?;
            slot.copy_from_slice(&digest);
        }
        updated = true;
    }
    if updated {
        Ok(())
    } else {
        Err(bad("未找到 CodeDirectory"))
    }
}

pub fn has_formal_signature(binary: &[u8]) -> bool {
    has_pe_authenticode(binary) || macho_signature(binary) == MachoSignature::Signed
}

/// Overwrites the 4 KiB slot in an unsigned PE/ELF or ad-hoc signed Mach-O binary.
/// Refuses formally signed binaries so an EV / Developer ID signature is never broken.
pub fn patch_binary(binary: &mut [u8], embedded: &Embedded) -> Result<(), PackError> {
    if has_formal_signature(binary) {
        return Err(PackError::SignedBinary);
    }
    let offset = find_slot(binary)?;
    let slot = build_slot(embedded)?;
    binary[offset..offset + SLOT_SIZE].copy_from_slice(&slot);
    if macho_signature(binary) == MachoSignature::Adhoc {
        update_macho_adhoc_hashes(binary, offset, SLOT_SIZE)?;
    }
    Ok(())
}

// ---- Minimal ZIP handler for macOS `.app.zip` bundles ----

const ZIP_LOCAL_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_METHOD_STORE: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

pub fn is_zip(bytes: &[u8]) -> bool {
    bytes.get(0..4) == Some(&ZIP_LOCAL_SIG.to_le_bytes())
}

struct ZipEntry<'a> {
    version_made: u16,
    version_needed: u16,
    flags: u16,
    method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    uncompressed_size: u32,
    internal_attr: u16,
    external_attr: u32,
    name: &'a str,
    raw_compressed: &'a [u8],
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let s = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn parse_zip(bytes: &[u8]) -> Result<Vec<ZipEntry<'_>>, PackError> {
    let bad = |msg: &str| PackError::InvalidZip(msg.to_owned());
    if bytes.len() < 22 {
        return Err(bad("文件太短"));
    }
    let min_eocd = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    for pos in (min_eocd..=bytes.len() - 22).rev() {
        if u32_le(bytes, pos) == Some(ZIP_EOCD_SIG) {
            let comment_len = u16_le(bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| bad("找不到 EOCD 目录尾"))?;
    let total_entries = u16_le(bytes, eocd + 10).ok_or_else(|| bad("EOCD 损坏"))? as usize;
    let cd_offset = u32_le(bytes, eocd + 16).ok_or_else(|| bad("CD 偏移损坏"))? as usize;

    let mut entries = Vec::with_capacity(total_entries);
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if u32_le(bytes, cursor) != Some(ZIP_CENTRAL_SIG) {
            return Err(bad("中央目录签名不匹配"));
        }
        let version_made = u16_le(bytes, cursor + 4).ok_or_else(|| bad("CD 截断"))?;
        let version_needed = u16_le(bytes, cursor + 6).ok_or_else(|| bad("CD 截断"))?;
        let flags = u16_le(bytes, cursor + 8).ok_or_else(|| bad("CD 截断"))?;
        let method = u16_le(bytes, cursor + 10).ok_or_else(|| bad("CD 截断"))?;
        let mod_time = u16_le(bytes, cursor + 12).ok_or_else(|| bad("CD 截断"))?;
        let mod_date = u16_le(bytes, cursor + 14).ok_or_else(|| bad("CD 截断"))?;
        let crc32 = u32_le(bytes, cursor + 16).ok_or_else(|| bad("CD 截断"))?;
        let compressed_size = u32_le(bytes, cursor + 20).ok_or_else(|| bad("CD 截断"))? as usize;
        let uncompressed_size = u32_le(bytes, cursor + 24).ok_or_else(|| bad("CD 截断"))?;
        let name_len = u16_le(bytes, cursor + 28).ok_or_else(|| bad("CD 截断"))? as usize;
        let extra_len = u16_le(bytes, cursor + 30).ok_or_else(|| bad("CD 截断"))? as usize;
        let comment_len = u16_le(bytes, cursor + 32).ok_or_else(|| bad("CD 截断"))? as usize;
        let internal_attr = u16_le(bytes, cursor + 36).ok_or_else(|| bad("CD 截断"))?;
        let external_attr = u32_le(bytes, cursor + 38).ok_or_else(|| bad("CD 截断"))?;
        let local_off = u32_le(bytes, cursor + 42).ok_or_else(|| bad("CD 截断"))? as usize;

        let name_bytes = bytes
            .get(cursor + 46..cursor + 46 + name_len)
            .ok_or_else(|| bad("文件名越界"))?;
        let name = std::str::from_utf8(name_bytes).map_err(|_| bad("文件名不是 UTF-8"))?;

        if u32_le(bytes, local_off) != Some(ZIP_LOCAL_SIG) {
            return Err(bad("本地文件头签名不匹配"));
        }
        let local_name_len =
            u16_le(bytes, local_off + 26).ok_or_else(|| bad("本地文件头截断"))? as usize;
        let local_extra_len =
            u16_le(bytes, local_off + 28).ok_or_else(|| bad("本地文件头截断"))? as usize;
        let data_start = local_off
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| bad("数据偏移溢出"))?;
        let data_end = data_start
            .checked_add(compressed_size)
            .ok_or_else(|| bad("压缩长度溢出"))?;
        let raw_compressed = bytes
            .get(data_start..data_end)
            .ok_or_else(|| bad("压缩数据越界"))?;

        entries.push(ZipEntry {
            version_made,
            version_needed,
            flags,
            method,
            mod_time,
            mod_date,
            crc32,
            uncompressed_size,
            internal_attr,
            external_attr,
            name,
            raw_compressed,
        });
        cursor = cursor
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or_else(|| bad("CD 游标溢出"))?;
    }
    Ok(entries)
}

fn inflate_entry(entry: &ZipEntry<'_>) -> Result<Vec<u8>, PackError> {
    let bad = |msg: &str| PackError::InvalidZip(msg.to_owned());
    match entry.method {
        ZIP_METHOD_STORE => Ok(entry.raw_compressed.to_vec()),
        ZIP_METHOD_DEFLATE => {
            let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
            DeflateDecoder::new(entry.raw_compressed)
                .read_to_end(&mut out)
                .map_err(|_| bad("解压条目失败"))?;
            if crc32fast::hash(&out) != entry.crc32 {
                return Err(bad("解压后 CRC32 不匹配"));
            }
            Ok(out)
        }
        _ => Err(bad("不支持的压缩算法")),
    }
}

struct DeflatedEntry {
    crc32: u32,
    uncompressed_size: u32,
    compressed: Vec<u8>,
}

struct ZipOutput<'a> {
    name: String,
    orig: &'a ZipEntry<'a>,
    replacement: Option<DeflatedEntry>,
}

fn write_zip(entries: &[ZipOutput<'_>]) -> Result<Vec<u8>, PackError> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for item in entries {
        let (name, orig, replacement) = (&item.name, item.orig, &item.replacement);
        let local_offset = out.len() as u32;
        let (method, crc32, uncompressed_size, compressed): (u16, u32, u32, &[u8]) =
            match replacement {
                Some(rep) => (
                    ZIP_METHOD_DEFLATE,
                    rep.crc32,
                    rep.uncompressed_size,
                    &rep.compressed,
                ),
                None => (
                    orig.method,
                    orig.crc32,
                    orig.uncompressed_size,
                    orig.raw_compressed,
                ),
            };
        let compressed_size = compressed.len() as u32;
        // Sizes and CRC are written up front, so the streaming data-descriptor flag
        // from `ditto` archives must be cleared.
        let flags = orig.flags & !ZIP_FLAG_DATA_DESCRIPTOR;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;

        out.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
        out.extend_from_slice(&orig.version_needed.max(20).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&orig.mod_time.to_le_bytes());
        out.extend_from_slice(&orig.mod_date.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(compressed);

        central.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
        central.extend_from_slice(&orig.version_made.to_le_bytes());
        central.extend_from_slice(&orig.version_needed.max(20).to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&orig.mod_time.to_le_bytes());
        central.extend_from_slice(&orig.mod_date.to_le_bytes());
        central.extend_from_slice(&crc32.to_le_bytes());
        central.extend_from_slice(&compressed_size.to_le_bytes());
        central.extend_from_slice(&uncompressed_size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&orig.internal_attr.to_le_bytes());
        central.extend_from_slice(&orig.external_attr.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

fn is_macos_main_exe(entry_name: &str) -> bool {
    let mut parts = entry_name.split('/');
    let Some(app) = parts.next() else {
        return false;
    };
    app.ends_with(".app")
        && parts.next() == Some("Contents")
        && parts.next() == Some("MacOS")
        && parts.next() == Some("varco")
        && parts.next().is_none()
}

pub struct MacosZipInfo {
    pub formal_signature: bool,
    pub embedded: Option<Embedded>,
}

pub fn inspect_macos_zip(zip_bytes: &[u8]) -> Result<MacosZipInfo, PackError> {
    let entries = parse_zip(zip_bytes)?;
    let exe = entries
        .iter()
        .find(|e| is_macos_main_exe(e.name))
        .ok_or_else(|| PackError::InvalidZip("未找到 *.app/Contents/MacOS/varco".to_owned()))?;
    let raw = inflate_entry(exe)?;
    Ok(MacosZipInfo {
        formal_signature: has_formal_signature(&raw),
        embedded: inspect_binary_slot(&raw)?,
    })
}

/// Patches the `Contents/MacOS/varco` slot inside an ad-hoc signed macOS `.app.zip`,
/// keeping every other entry's compressed bytes and Unix permissions untouched.
pub fn patch_macos_zip(zip_bytes: &[u8], embedded: &Embedded) -> Result<Vec<u8>, PackError> {
    let entries = parse_zip(zip_bytes)?;
    let mut saw_exe = false;
    let mut out_entries = Vec::with_capacity(entries.len());
    for entry in &entries {
        if is_macos_main_exe(entry.name) {
            saw_exe = true;
            let mut raw = inflate_entry(entry)?;
            patch_binary(&mut raw, embedded)?;
            let crc = crc32fast::hash(&raw);
            let uncompressed_len = raw.len() as u32;
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&raw)
                .map_err(|e| PackError::InvalidZip(e.to_string()))?;
            let deflated = encoder
                .finish()
                .map_err(|e| PackError::InvalidZip(e.to_string()))?;
            out_entries.push(ZipOutput {
                name: entry.name.to_owned(),
                orig: entry,
                replacement: Some(DeflatedEntry {
                    crc32: crc,
                    uncompressed_size: uncompressed_len,
                    compressed: deflated,
                }),
            });
        } else {
            out_entries.push(ZipOutput {
                name: entry.name.to_owned(),
                orig: entry,
                replacement: None,
            });
        }
    }
    if !saw_exe {
        return Err(PackError::InvalidZip(
            "未找到 *.app/Contents/MacOS/varco".to_owned(),
        ));
    }
    write_zip(&out_entries)
}

/// Renames the outer `<Bundle>.app` folder inside a `.zip` without touching any file
/// content, preserving Apple Developer ID signatures and notarization.
pub fn rename_macos_zip_bundle(
    zip_bytes: &[u8],
    new_bundle_stem: &str,
) -> Result<Vec<u8>, PackError> {
    let entries = parse_zip(zip_bytes)?;
    let new_app = format!("{new_bundle_stem}.app");
    let mut out_entries = Vec::with_capacity(entries.len());
    let mut renamed_any = false;
    for entry in &entries {
        let renamed = match entry.name.split_once('/') {
            Some((first, rest)) if first.ends_with(".app") => {
                renamed_any = true;
                format!("{new_app}/{rest}")
            }
            None if entry.name.ends_with(".app") => {
                renamed_any = true;
                new_app.clone()
            }
            _ => entry.name.to_owned(),
        };
        out_entries.push(ZipOutput {
            name: renamed,
            orig: entry,
            replacement: None,
        });
    }
    if !renamed_any {
        return Err(PackError::InvalidZip("未找到 .app 目录".to_owned()));
    }
    write_zip(&out_entries)
}

/// Patches either a standalone binary (`.exe` / ELF / Mach-O) or a macOS `.app.zip`.
pub fn pack_artifact(bytes: &[u8], embedded: &Embedded) -> Result<Vec<u8>, PackError> {
    if is_zip(bytes) {
        return patch_macos_zip(bytes, embedded);
    }
    let mut out = bytes.to_vec();
    patch_binary(&mut out, embedded)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_embedded() -> Embedded {
        Embedded {
            code: Some("varco://sample_secret_code".into()),
            server: Some("vpn.example.com".into()),
            port: Some(8443),
            ssh_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI".into()),
            ssh_only: Some(true),
            pinned_pin: None,
            pinned_server: None,
            locked_host: None,
        }
    }

    #[test]
    fn runtime_slot_starts_empty() {
        assert_eq!(read_embedded().unwrap(), None);
    }

    #[test]
    fn slot_round_trips_and_detects_tampering() {
        let embedded = sample_embedded();
        let mut slot = build_slot(&embedded).unwrap();
        assert_eq!(parse_slot(&slot).unwrap(), Some(embedded));

        slot[30] ^= 1;
        assert!(parse_slot(&slot).is_err());
    }

    #[test]
    fn binary_patching_finds_unique_slot_and_is_idempotent() {
        let mut fake_bin = vec![0xaa; 1024];
        fake_bin.extend_from_slice(&empty_slot());
        fake_bin.extend_from_slice(&[0xbb; 2048]);

        assert_eq!(inspect_binary_slot(&fake_bin).unwrap(), None);
        let first = sample_embedded();
        patch_binary(&mut fake_bin, &first).unwrap();
        assert_eq!(inspect_binary_slot(&fake_bin).unwrap(), Some(first));

        let second = Embedded {
            code: Some("varco://second".into()),
            ..Embedded::default()
        };
        patch_binary(&mut fake_bin, &second).unwrap();
        assert_eq!(inspect_binary_slot(&fake_bin).unwrap(), Some(second));
    }

    #[test]
    fn duplicate_slots_are_refused() {
        let mut fake_bin = Vec::new();
        fake_bin.extend_from_slice(&empty_slot());
        fake_bin.extend_from_slice(&empty_slot());
        assert_eq!(find_slot(&fake_bin), Err(PackError::AmbiguousSlot));
    }

    #[test]
    fn pe_authenticode_detection_covers_pe32_and_pe32_plus() {
        let make_pe = |magic: u16, cert_off: u32, cert_len: u32| {
            let mut bin = vec![0u8; 512];
            bin[0..2].copy_from_slice(b"MZ");
            bin[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
            bin[128..132].copy_from_slice(b"PE\0\0");
            let opt = 128 + 24;
            bin[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
            let (rva_off, sec_off) = if magic == 0x10b {
                (opt + 92, opt + 96 + 32)
            } else {
                (opt + 108, opt + 112 + 32)
            };
            bin[rva_off..rva_off + 4].copy_from_slice(&16u32.to_le_bytes());
            bin[sec_off..sec_off + 4].copy_from_slice(&cert_off.to_le_bytes());
            bin[sec_off + 4..sec_off + 8].copy_from_slice(&cert_len.to_le_bytes());
            bin.extend_from_slice(&empty_slot());
            bin
        };

        let mut unsigned = make_pe(0x20b, 0, 0);
        assert!(!has_pe_authenticode(&unsigned));
        assert!(patch_binary(&mut unsigned, &sample_embedded()).is_ok());

        let mut signed64 = make_pe(0x20b, 4096, 1024);
        assert!(has_pe_authenticode(&signed64));
        assert_eq!(
            patch_binary(&mut signed64, &sample_embedded()),
            Err(PackError::SignedBinary)
        );

        let signed32 = make_pe(0x10b, 4096, 512);
        assert!(has_pe_authenticode(&signed32));
    }

    #[test]
    fn tickets_stay_short_and_tolerate_download_renames() {
        let id: TicketId = [7; 16];
        let pin: Pin = [9; 32];

        let pinned_tok = encode_pinned_ticket(&id);
        assert_eq!(pinned_tok.len(), 28);
        assert_eq!(
            parse_ticket_token(&pinned_tok).unwrap(),
            ParsedTicket::Pinned { ticket: id }
        );

        let full_tok = encode_full_ticket(&id, "203.0.113.7:8443", &pin).unwrap();
        assert!(full_tok.len() <= 84, "len was {}", full_tok.len());

        for name in [
            format!("varco-assist-{full_tok}.exe"),
            format!("VARCO-ASSIST-{full_tok} (1).exe"),
            format!("varco-assist-{full_tok}(2).exe"),
            format!("varco-assist-{full_tok}（1）.exe"),
            format!("varco-assist-{full_tok} - 副本.exe"),
            format!("varco-assist-{full_tok}-1.exe"),
            format!("prefix-varco-assist-{full_tok}.app"),
        ] {
            assert_eq!(
                extract_ticket_from_name(&name),
                Some(ParsedTicket::Full {
                    ticket: id,
                    server: "203.0.113.7:8443".into(),
                    pin,
                }),
                "{name}"
            );
        }

        let app_exe = Path::new("/Applications")
            .join(format!("varco-assist-{pinned_tok} 2.app"))
            .join("Contents/MacOS/varco");
        assert_eq!(
            extract_ticket_from_path(&app_exe),
            Some(ParsedTicket::Pinned { ticket: id })
        );
    }

    #[test]
    fn macos_zip_handles_ditto_data_descriptors_and_bundle_renaming() {
        let mut fake_macho = vec![0u8; 256];
        fake_macho.extend_from_slice(&empty_slot());
        let crc = crc32fast::hash(&fake_macho);
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&fake_macho).unwrap();
        let compressed = enc.finish().unwrap();

        // Build a `ditto`-style ZIP where the local header has flag 0x8 and zeroed sizes,
        // and the real sizes live only in the central directory.
        let name = b"varco.app/Contents/MacOS/varco";
        let mut ditto_zip = Vec::new();
        ditto_zip.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
        ditto_zip.extend_from_slice(&20u16.to_le_bytes());
        ditto_zip.extend_from_slice(&ZIP_FLAG_DATA_DESCRIPTOR.to_le_bytes());
        ditto_zip.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());
        ditto_zip.extend_from_slice(&0u32.to_le_bytes()); // crc=0 in local header
        ditto_zip.extend_from_slice(&0u32.to_le_bytes()); // csize=0 in local header
        ditto_zip.extend_from_slice(&0u32.to_le_bytes()); // usize=0 in local header
        ditto_zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());
        ditto_zip.extend_from_slice(name);
        ditto_zip.extend_from_slice(&compressed);
        // 16-byte optional data descriptor emitted by ditto
        ditto_zip.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        ditto_zip.extend_from_slice(&crc.to_le_bytes());
        ditto_zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        ditto_zip.extend_from_slice(&(fake_macho.len() as u32).to_le_bytes());

        let cd_off = ditto_zip.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
        cd.extend_from_slice(&0x031eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&ZIP_FLAG_DATA_DESCRIPTOR.to_le_bytes());
        cd.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(fake_macho.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x81ed_0000u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes()); // local offset
        cd.extend_from_slice(name);
        let cd_len = cd.len() as u32;
        ditto_zip.extend_from_slice(&cd);
        ditto_zip.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());
        ditto_zip.extend_from_slice(&1u16.to_le_bytes());
        ditto_zip.extend_from_slice(&1u16.to_le_bytes());
        ditto_zip.extend_from_slice(&cd_len.to_le_bytes());
        ditto_zip.extend_from_slice(&cd_off.to_le_bytes());
        ditto_zip.extend_from_slice(&0u16.to_le_bytes());

        let patched = patch_macos_zip(&ditto_zip, &sample_embedded()).unwrap();
        let info = inspect_macos_zip(&patched).unwrap();
        assert_eq!(info.embedded, Some(sample_embedded()));

        let renamed = rename_macos_zip_bundle(&patched, "varco-assist-tok").unwrap();
        let parsed = parse_zip(&renamed).unwrap();
        assert_eq!(parsed[0].name, "varco-assist-tok.app/Contents/MacOS/varco");
        assert_eq!(parsed[0].external_attr, 0x81ed_0000);
    }
}
