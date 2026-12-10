// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Content-addressed on-disk cache for serialized V8 compiled Wasm modules (board 16974).
//!
//! Format (`CLDWASM1`, rebuildable diagnostic/accelerator cache — never a frozen storage format):
//! - `magic`: `8` bytes (`b"CLDWASM1"`)
//! - `wire_sha256`: `32` bytes (SHA-256 digest of the input `.wasm` wire bytes)
//! - `wire_len`: `u64` LE
//! - `v8_ver_len`: `u32` LE (`<= 256`) + UTF-8 bytes of `v8_wasm::v8_version()`
//! - `payload_sha256`: `32` bytes (SHA-256 digest of the serialized native-code payload)
//! - `payload_len`: `u32` LE (`<= MAX_CACHE_PAYLOAD_BYTES`) + raw `CompiledWasmModule::Serialize()` bytes
//!
//! Any missing, truncated, corrupt (including any single-bit flip in the native-code payload), or
//! mismatched cache file returns `None` so callers fall back cleanly to fresh compilation.

use sha2::{Digest as _, Sha256};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const CACHE_MAGIC: &[u8; 8] = b"CLDWASM1";
const MAX_V8_VERSION_BYTES: usize = 256;
const MAX_CACHE_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_CACHE_FILE_BYTES: u64 = (MAX_CACHE_PAYLOAD_BYTES + MAX_V8_VERSION_BYTES + 128) as u64;

// Process-wide temp-file suffix counter for atomic sibling renames (outside madsim).
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Content identity of a `.wasm` kernel image (40 bytes; avoids retaining raw wire bytes in RAM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WasmCacheKey {
    pub wire_sha256: [u8; 32],
    pub wire_len: u64,
}

impl WasmCacheKey {
    pub fn from_wire_bytes(wire_bytes: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(wire_bytes).into();
        Self { wire_sha256: digest, wire_len: wire_bytes.len() as u64 }
    }
}

/// Encodes a validated cache blob for `(key, v8_version, payload)`.
pub fn encode(key: WasmCacheKey, v8_version: &str, payload: &[u8]) -> io::Result<Vec<u8>> {
    let ver = v8_version.as_bytes();
    if ver.len() > MAX_V8_VERSION_BYTES || payload.len() > MAX_CACHE_PAYLOAD_BYTES {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let header_len = 8 + 32 + 8 + 4 + ver.len() + 32 + 4;
    let total = header_len
        .checked_add(payload.len())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
    let payload_sha256: [u8; 32] = Sha256::digest(payload).into();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&key.wire_sha256);
    out.extend_from_slice(&key.wire_len.to_le_bytes());
    out.extend_from_slice(&(ver.len() as u32).to_le_bytes());
    out.extend_from_slice(ver);
    out.extend_from_slice(&payload_sha256);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes and validates a cache blob against `(expected_key, expected_v8_version)`.
///
/// Verifies header metadata and the SHA-256 digest over the serialized native-code payload.
/// Returns `None` on any corruption, truncation, or version/hash mismatch.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode(
    bytes: &[u8],
    expected_key: WasmCacheKey,
    expected_v8_version: &str,
) -> Option<Vec<u8>> {
    let (magic, rest) = bytes.split_at_checked(8)?;
    if magic != CACHE_MAGIC {
        return None;
    }
    let (sha, rest) = rest.split_at_checked(32)?;
    if sha != expected_key.wire_sha256 {
        return None;
    }
    let (wire_len_b, rest) = rest.split_at_checked(8)?;
    let wire_len = u64::from_le_bytes(wire_len_b.try_into().ok()?);
    if wire_len != expected_key.wire_len {
        return None;
    }
    let (ver_len_b, rest) = rest.split_at_checked(4)?;
    let ver_len = usize::try_from(u32::from_le_bytes(ver_len_b.try_into().ok()?)).ok()?;
    if ver_len > MAX_V8_VERSION_BYTES {
        return None;
    }
    let (ver, rest) = rest.split_at_checked(ver_len)?;
    if ver != expected_v8_version.as_bytes() {
        return None;
    }
    let (payload_sha, rest) = rest.split_at_checked(32)?;
    let (payload_len_b, rest) = rest.split_at_checked(4)?;
    let payload_len = usize::try_from(u32::from_le_bytes(payload_len_b.try_into().ok()?)).ok()?;
    if payload_len > MAX_CACHE_PAYLOAD_BYTES || rest.len() != payload_len {
        return None;
    }
    let actual_payload_sha: [u8; 32] = Sha256::digest(rest).into();
    if payload_sha != actual_payload_sha {
        return None;
    }
    Some(rest.to_vec())
}

/// Loads and validates a cached V8 compiled module payload from `path`, returning `None` on miss
/// or mismatch.
pub fn load(path: &Path, expected_key: WasmCacheKey, expected_v8_version: &str) -> Option<Vec<u8>> {
    // Rebuildable host cache file; missing/unreadable/oversized simply falls back to compiling.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    decode(&bytes, expected_key, expected_v8_version)
}

/// Atomically writes a serialized V8 compiled module payload to `path` via sibling temp-file rename.
pub fn save(path: &Path, key: WasmCacheKey, v8_version: &str, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let encoded = encode(key, v8_version, payload)?;
    let parent =
        path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()
    })();
    if let Err(err) = write_res {
        // Best-effort cleanup of partial temp file before returning write/fsync error.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        // Best-effort cleanup of temp file before returning rename error.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects_mismatch_or_corruption() {
        let key = WasmCacheKey::from_wire_bytes(b"fake-unkernel-wasm-image");
        let other_key = WasmCacheKey::from_wire_bytes(b"different-unkernel-wasm");
        let payload = b"serialized-v8-native-code".to_vec();

        let encoded = encode(key, "13.4.0", &payload).unwrap();
        assert_eq!(decode(&encoded, key, "13.4.0").as_deref(), Some(payload.as_slice()));

        // Mismatched hash, V8 version, truncated bytes, trailing garbage, and flipped magic fail closed.
        assert!(decode(&encoded, other_key, "13.4.0").is_none());
        assert!(decode(&encoded, key, "13.5.0").is_none());
        assert!(decode(&encoded[..encoded.len() - 1], key, "13.4.0").is_none());

        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(decode(&with_trailing, key, "13.4.0").is_none());

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode(&bad_magic, key, "13.4.0").is_none());

        // Single-bit flip in the serialized native-code payload must fail closed.
        let mut bad_payload = encoded.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0x01;
        assert!(decode(&bad_payload, key, "13.4.0").is_none());
    }

    #[test]
    fn save_and_load_atomic_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "unkernel-wasm-cache-test-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("nested").join("unkernel.v8cache");
        let key = WasmCacheKey::from_wire_bytes(b"wire-bytes");
        save(&path, key, "13.4.0", b"compiled-payload").unwrap();
        assert_eq!(load(&path, key, "13.4.0").as_deref(), Some(b"compiled-payload".as_slice()));
        assert!(load(&path, key, "13.5.0").is_none());
        // Best-effort test cleanup.
        let _ = std::fs::remove_dir_all(&dir);
    }
}
