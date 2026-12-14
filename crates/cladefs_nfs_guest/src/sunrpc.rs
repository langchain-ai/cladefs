// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux `sunrpc` cache channel codec and single-root NFSv4 export policy (board 16074).
//!
//! Linux's in-kernel NFSv4 server (`knfsd`) resolves client domains, file-handle FSIDs, and
//! export entries via three text-based `sunrpc` cache channels under `/proc/net/rpc/`:
//!
//! 1. `auth.unix.ip/channel` — maps client IP addresses to client domain names (`*`).
//! 2. `nfsd.fh/channel` — maps `(domain, fsidtype, fsid)` to exported directory paths.
//! 3. `nfsd.export/channel` — maps `(domain, path)` to export flags, anon UID/GID, FSID, and
//!    `secinfo` flavors.
//!
//! All untrusted upcall lines are parsed with bounded lengths and checked arithmetic/indexing.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::fmt::Write as _;

/// Maximum bytes accepted for a single `sunrpc` upcall line.
pub const MAX_UPCALL_LINE_BYTES: usize = 8192;

/// Maximum tokens parsed from a single `sunrpc` upcall line.
pub const MAX_UPCALL_TOKENS: usize = 16;

/// Maximum decoded bytes for a single `qword` token.
pub const MAX_QWORD_BYTES: usize = 4096;

/// Maximum positive cache TTL in seconds (24 hours).
pub const DEFAULT_POSITIVE_TTL_SECS: u64 = 86_400;

/// Negative cache TTL in seconds (60 seconds).
pub const DEFAULT_NEGATIVE_TTL_SECS: u64 = 60;

/// Default anonymous UID/GID (`nobody`/`nogroup`).
pub const DEFAULT_ANON_ID: u32 = 65_534;

/// `FSID_NUM` (`fsidtype == 1` in Linux `fs/nfsd/export.c`): 32-bit explicit FSID.
pub const FSID_TYPE_NUM: u8 = 1;

/// `RPC_AUTH_NULL` security flavor (`include/linux/sunrpc/auth.h`).
pub const RPC_AUTH_NULL: u32 = 0;

/// `RPC_AUTH_UNIX` (`AUTH_SYS`) security flavor (`include/linux/sunrpc/auth.h`).
pub const RPC_AUTH_UNIX: u32 = 1;

/// Linux `include/uapi/linux/nfsd/export.h` export flag bitmasks.
pub mod exp_flags {
    /// Export is read-only.
    pub const NFSEXP_READONLY: u32 = 0x0001;
    /// Allow client connections from unprivileged ports (`>= 1024`). Required because
    /// `unkernel`'s `kwtty` loopback proxy connects from ephemeral ports.
    pub const NFSEXP_INSECURE_PORT: u32 = 0x0002;
    /// Squash UID 0 to `anonuid` (intentionally clear so tenant containers preserve root).
    pub const NFSEXP_ROOTSQUASH: u32 = 0x0004;
    /// Squash all UIDs to `anonuid`.
    pub const NFSEXP_ALLSQUASH: u32 = 0x0008;
    /// Asynchronous writes (intentionally clear so NFS `COMMIT`/`FILE_SYNC` flushes XFS ->
    /// `kwdax` -> `CladefsDaxDisk::commit()`).
    pub const NFSEXP_ASYNC: u32 = 0x0010;
    /// Disable subtree checking (required by XFS `EXPORT_OP_NOSUBTREECHK`).
    pub const NFSEXP_NOSUBTREECHECK: u32 = 0x0400;
    /// Trust NLM requests without legacy portmapper/authd callbacks.
    pub const NFSEXP_NOAUTHNLM: u32 = 0x0800;
    /// Export has an explicit numeric FSID (`fsid=0` makes `--root` the NFSv4 root).
    pub const NFSEXP_FSID: u32 = 0x2000;
}

/// Computes the `knfsd` export flag bitmask for `read_only`.
///
/// Always sets `NFSEXP_INSECURE_PORT | NFSEXP_NOSUBTREECHECK | NFSEXP_NOAUTHNLM | NFSEXP_FSID`,
/// leaves `NFSEXP_ASYNC` clear (synchronous commits to DAX), and adds `NFSEXP_READONLY` when
/// `read_only` is true.
pub const fn export_flags(read_only: bool) -> u32 {
    let base = exp_flags::NFSEXP_INSECURE_PORT
        | exp_flags::NFSEXP_NOSUBTREECHECK
        | exp_flags::NFSEXP_NOAUTHNLM
        | exp_flags::NFSEXP_FSID;
    if read_only { base | exp_flags::NFSEXP_READONLY } else { base }
}

/// Errors returned while decoding a `sunrpc` cache channel upcall line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    LineTooLong,
    TooManyTokens,
    TokenTooLong,
    InvalidEscape,
    InvalidHex,
}

/// Encodes `bytes` in Linux `sunrpc` `qword_add` format: printable ASCII bytes outside
/// whitespace and backslash are emitted verbatim; all other bytes (control chars, spaces,
/// backslash, `>= 0x7f`) are emitted as `\OOO` (3 octal digits).
pub fn qword_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b > b' ' && b < 0x7f && b != b'\\' {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\{:03o}", b);
        }
    }
    out
}

/// Encodes raw bytes as a `sunrpc` `\x...` hex qword (`qword_addhex` format).
pub fn qword_encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2).saturating_add(2));
    out.push_str("\\x");
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn octal_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'7' => b.checked_sub(b'0'),
        _ => None,
    }
}

/// Parses a single `sunrpc` cache channel line into decoded `qword` byte vectors.
///
/// Mirrors Linux `net/sunrpc/cache.c::qword_get`:
/// - Splits on ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
/// - Tokens starting with `\x` decode pairs of hex digits into raw bytes.
/// - Other tokens decode `\OOO` (3 octal digits) escapes into single bytes.
pub fn parse_qwords(line: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    if line.len() > MAX_UPCALL_LINE_BYTES {
        return Err(ParseError::LineTooLong);
    }

    let mut tokens = Vec::new();
    let mut idx: usize = 0;
    while idx < line.len() {
        while let Some(&b) = line.get(idx) {
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                idx = idx.saturating_add(1);
            } else {
                break;
            }
        }
        if idx >= line.len() {
            break;
        }
        if tokens.len() >= MAX_UPCALL_TOKENS {
            return Err(ParseError::TooManyTokens);
        }

        let start = idx;
        while let Some(&b) = line.get(idx) {
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                break;
            }
            idx = idx.saturating_add(1);
        }
        let raw = line.get(start..idx).unwrap_or(&[]);
        let decoded = decode_single_qword(raw)?;
        tokens.push(decoded);
    }
    Ok(tokens)
}

fn decode_single_qword(raw: &[u8]) -> Result<Vec<u8>, ParseError> {
    if raw.starts_with(b"\\x") {
        let hex = raw.get(2..).unwrap_or(&[]);
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err(ParseError::InvalidHex);
        }
        let out_len = hex.len() / 2;
        if out_len > MAX_QWORD_BYTES {
            return Err(ParseError::TokenTooLong);
        }
        let mut out = Vec::with_capacity(out_len);
        let mut i: usize = 0;
        while i < hex.len() {
            let hi = hex.get(i).copied().and_then(hex_nibble).ok_or(ParseError::InvalidHex)?;
            let lo = hex
                .get(i.saturating_add(1))
                .copied()
                .and_then(hex_nibble)
                .ok_or(ParseError::InvalidHex)?;
            out.push((hi << 4) | lo);
            i = i.saturating_add(2);
        }
        return Ok(out);
    }

    let mut out = Vec::with_capacity(raw.len().min(MAX_QWORD_BYTES));
    let mut i: usize = 0;
    while i < raw.len() {
        if out.len() >= MAX_QWORD_BYTES {
            return Err(ParseError::TokenTooLong);
        }
        let Some(&b) = raw.get(i) else {
            break;
        };
        if b == b'\\' {
            let d0 = raw
                .get(i.saturating_add(1))
                .copied()
                .and_then(octal_digit)
                .ok_or(ParseError::InvalidEscape)?;
            let d1 = raw
                .get(i.saturating_add(2))
                .copied()
                .and_then(octal_digit)
                .ok_or(ParseError::InvalidEscape)?;
            let d2 = raw
                .get(i.saturating_add(3))
                .copied()
                .and_then(octal_digit)
                .ok_or(ParseError::InvalidEscape)?;
            let val: u16 = u16::from(d0)
                .saturating_mul(64)
                .saturating_add(u16::from(d1).saturating_mul(8))
                .saturating_add(u16::from(d2));
            if val > u16::from(u8::MAX) {
                return Err(ParseError::InvalidEscape);
            }
            out.push(val as u8);
            i = i.saturating_add(4);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    Ok(out)
}

/// Returns `true` iff `ip` is a loopback address (`127.0.0.1`, `::1`, or IPv4-mapped loopback
/// `::ffff:127.0.0.1` / `::ffff:7f00:1`).
pub fn is_loopback_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        if v6.is_loopback() {
            return true;
        }
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return mapped.is_loopback();
        }
    }
    false
}

/// Strict single-root NFSv4 export policy for `knfsd`.
///
/// Exports exactly one canonicalized directory (`root_path`) as `fsid=0` (the NFSv4 root) to
/// loopback (`127.0.0.1`) clients under domain `*`. Every other IP, FSID, or path is explicitly
/// negative-cached so nothing outside `root_path` is ever reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPolicy {
    pub domain: String,
    pub root_path: String,
    pub read_only: bool,
    pub anon_uid: u32,
    pub anon_gid: u32,
    pub positive_ttl_secs: u64,
    pub negative_ttl_secs: u64,
}

impl ExportPolicy {
    /// Creates a new single-root NFSv4 export policy for `root_path`.
    pub fn new(root_path: impl Into<String>, read_only: bool) -> Self {
        Self {
            domain: "*".to_owned(),
            root_path: root_path.into(),
            read_only,
            anon_uid: DEFAULT_ANON_ID,
            anon_gid: DEFAULT_ANON_ID,
            positive_ttl_secs: DEFAULT_POSITIVE_TTL_SECS,
            negative_ttl_secs: DEFAULT_NEGATIVE_TTL_SECS,
        }
    }

    fn positive_expiry(&self, now_secs: u64) -> u64 {
        // Cap at i64::MAX so Linux `get_expiry()` (`time64_t`) never rejects overflowed values.
        now_secs.saturating_add(self.positive_ttl_secs).min(i64::MAX as u64)
    }

    fn negative_expiry(&self, now_secs: u64) -> u64 {
        now_secs.saturating_add(self.negative_ttl_secs).min(i64::MAX as u64)
    }

    /// Pre-seed lines written to `/proc/net/rpc/auth.unix.ip/channel` before `nfsd.fh` and
    /// `nfsd.export` so the kernel registers the `*` auth domain first.
    pub fn seed_ip_lines(&self, now_secs: u64) -> Vec<String> {
        let exp = self.positive_expiry(now_secs);
        let dom = qword_encode(self.domain.as_bytes());
        vec![format!("nfsd 127.0.0.1 {exp} {dom}\n")]
    }

    /// Pre-seed line written to `/proc/net/rpc/nfsd.fh/channel` binding `fsid=0` (`FSID_NUM`) to
    /// `root_path` (making `root_path` the NFSv4 root returned by `PUTROOTFH`).
    pub fn seed_fh_line(&self, now_secs: u64) -> String {
        let exp = self.positive_expiry(now_secs);
        let dom = qword_encode(self.domain.as_bytes());
        let fsid = qword_encode_hex(&0u32.to_ne_bytes());
        let root = qword_encode(self.root_path.as_bytes());
        format!("{dom} {FSID_TYPE_NUM} {fsid} {exp} {root}\n")
    }

    /// Pre-seed line written to `/proc/net/rpc/nfsd.export/channel` exporting `root_path` as
    /// `fsid=0` with `AUTH_UNIX` and `AUTH_NULL` security flavors.
    pub fn seed_export_line(&self, now_secs: u64) -> String {
        let exp = self.positive_expiry(now_secs);
        let dom = qword_encode(self.domain.as_bytes());
        let root = qword_encode(self.root_path.as_bytes());
        let flags = export_flags(self.read_only);
        format!(
            "{dom} {root} {exp} {flags} {} {} 0 secinfo 2 {RPC_AUTH_UNIX} {flags} {RPC_AUTH_NULL} {flags}\n",
            self.anon_uid, self.anon_gid
        )
    }

    /// Handles one upcall line from `/proc/net/rpc/auth.unix.ip/channel`.
    ///
    /// Kernel sends: `<class> <ip>\n`.
    /// Replies positive `<class> <ip> <expiry> <domain>\n` only for `nfsd` loopback peers, and
    /// negative `<class> <ip> <neg_expiry>\n` for any other valid peer.
    pub fn handle_ip_upcall(&self, line: &[u8], now_secs: u64) -> Option<String> {
        // Malformed upcalls get no export mapping.
        let tokens = parse_qwords(line).ok()?;
        let class_bytes = tokens.first()?;
        let ip_bytes = tokens.get(1)?;
        // Malformed upcalls get no export mapping.
        let class = std::str::from_utf8(class_bytes).ok()?;
        // Malformed upcalls get no export mapping.
        let ip = std::str::from_utf8(ip_bytes).ok()?;
        if class.is_empty() || ip.is_empty() {
            return None;
        }
        let enc_class = qword_encode(class_bytes);
        let enc_ip = qword_encode(ip_bytes);
        if class == "nfsd" && is_loopback_ip(ip) {
            let exp = self.positive_expiry(now_secs);
            let dom = qword_encode(self.domain.as_bytes());
            Some(format!("{enc_class} {enc_ip} {exp} {dom}\n"))
        } else {
            let exp = self.negative_expiry(now_secs);
            Some(format!("{enc_class} {enc_ip} {exp}\n"))
        }
    }

    /// Handles one upcall line from `/proc/net/rpc/nfsd.fh/channel`.
    ///
    /// Kernel sends: `<client> <fsidtype> \x<fsid>\n`.
    /// Only `(self.domain, FSID_TYPE_NUM, [0, 0, 0, 0])` resolves to `self.root_path`; every other
    /// request is explicitly negative-cached.
    pub fn handle_fh_upcall(&self, line: &[u8], now_secs: u64) -> Option<String> {
        // Malformed upcalls get no export mapping.
        let tokens = parse_qwords(line).ok()?;
        let client_bytes = tokens.first()?;
        let fsidtype_bytes = tokens.get(1)?;
        let fsid_bytes = tokens.get(2)?;
        // Malformed upcalls get no export mapping.
        let fsidtype_str = std::str::from_utf8(fsidtype_bytes).ok()?;
        // Malformed upcalls get no export mapping.
        let fsidtype: u8 = fsidtype_str.parse().ok()?;
        if client_bytes.is_empty() || fsid_bytes.is_empty() {
            return None;
        }

        let enc_client = qword_encode(client_bytes);
        let enc_fsid = qword_encode_hex(fsid_bytes);
        if client_bytes == self.domain.as_bytes()
            && fsidtype == FSID_TYPE_NUM
            && fsid_bytes.as_slice() == [0u8; 4]
        {
            let exp = self.positive_expiry(now_secs);
            let root = qword_encode(self.root_path.as_bytes());
            Some(format!("{enc_client} {fsidtype} {enc_fsid} {exp} {root}\n"))
        } else {
            let exp = self.negative_expiry(now_secs);
            Some(format!("{enc_client} {fsidtype} {enc_fsid} {exp}\n"))
        }
    }

    /// Handles one upcall line from `/proc/net/rpc/nfsd.export/channel`.
    ///
    /// Kernel sends: `<client> <path>\n`.
    /// Only `(self.domain, self.root_path)` receives a positive export entry; any other path
    /// (including `/`, `/etc`, or sibling directories) is explicitly negative-cached.
    pub fn handle_export_upcall(&self, line: &[u8], now_secs: u64) -> Option<String> {
        // Malformed upcalls get no export mapping.
        let tokens = parse_qwords(line).ok()?;
        let client_bytes = tokens.first()?;
        let path_bytes = tokens.get(1)?;
        if client_bytes.is_empty() || path_bytes.is_empty() {
            return None;
        }
        let enc_client = qword_encode(client_bytes);
        let enc_path = qword_encode(path_bytes);
        if client_bytes == self.domain.as_bytes() && path_bytes == self.root_path.as_bytes() {
            Some(self.seed_export_line(now_secs))
        } else {
            let exp = self.negative_expiry(now_secs);
            Some(format!("{enc_client} {enc_path} {exp}\n"))
        }
    }
}

#[test]
fn upcalls_reject_oversized_fields_and_partial_escapes() {
    let largest = vec![b'a'; MAX_QWORD_BYTES];
    assert_eq!(parse_qwords(&largest).unwrap(), [largest]);
    assert!(parse_qwords(&vec![b'a'; MAX_QWORD_BYTES + 1]).is_err());
    assert!(parse_qwords(&b"a ".repeat(MAX_UPCALL_TOKENS + 1)).is_err());
    for invalid in [r"\x", r"\x1", r"\xgg", r"\40", r"\400", r"\999"] {
        assert!(parse_qwords(invalid.as_bytes()).is_err(), "{invalid}");
    }
    assert_eq!(parse_qwords(br"\x00ff \377").unwrap(), [vec![0, 255], vec![255]]);
}
