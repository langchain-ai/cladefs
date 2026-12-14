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
//!
//! **Concurrency (board 17010):** multiple `cladefs-gofer` processes (including ones in separate
//! Linux PID namespaces) may safely share a single `--wasm-cache` file path:
//! - Writers create a uniquely named sibling temp file using OS random entropy and `O_CREAT|O_EXCL`
//!   (`create_new(true)`, mode `0o644` on Unix so a permissive umask never creates a world-writable
//!   cache), write and `sync_all()` it, then atomically `rename()` it into place.
//! - Concurrent readers see either the previous complete inode or the newly renamed complete inode
//!   (never a partial write), and any corrupt/half-written file left externally is rejected by the
//!   header and SHA-256 payload digest and cleanly falls back to compilation.
//!
//! **Trust boundary:** the cache holds V8-serialized native machine code that every reader maps and
//! executes; the SHA-256 digest detects accidental corruption, not malicious tampering by another
//! writer. Do **not** share a writable `--wasm-cache` path across mutually untrusted gofers. On
//! multi-tenant hosts, pre-warm the cache file once from a trusted host process in a root-owned
//! directory and mount it read-only into per-sandbox gofers (or give each trust domain its own
//! cache path).

use sha2::{Digest as _, Sha256};
use std::collections::hash_map::RandomState;
// Compiled V8 artifacts live outside the simulation.
use std::fs::OpenOptions;
use std::hash::{BuildHasher as _, Hasher as _};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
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
    // An unreadable or invalid compiled artifact is not a usable cache entry.
    let wire_len = u64::from_le_bytes(wire_len_b.try_into().ok()?);
    if wire_len != expected_key.wire_len {
        return None;
    }
    let (ver_len_b, rest) = rest.split_at_checked(4)?;
    // An unreadable or invalid compiled artifact is not a usable cache entry.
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
    // An unreadable or invalid compiled artifact is not a usable cache entry.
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
    // Compiled V8 artifacts live outside the simulation.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    // An unreadable or invalid compiled artifact is not a usable cache entry.
    // Compiled V8 artifacts live outside the simulation.
    let bytes = std::fs::read(path).ok()?;
    decode(&bytes, expected_key, expected_v8_version)
}

/// Generates a 64-bit random nonce so sibling temp files never collide even across separate Linux
/// PID namespaces sharing one `--wasm-cache` directory (board 17010).
fn random_u64() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 8];
        // SAFETY: `buf` is a valid 8-byte writable buffer for `getrandom(2)`.
        let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n == buf.len() as isize {
            return u64::from_le_bytes(buf);
        }
    }
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(TMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    h.finish()
}

// Compiled V8 artifacts live outside the simulation.
fn create_unique_tmp(parent: &Path, file_name: &str) -> io::Result<(PathBuf, std::fs::File)> {
    const MAX_ATTEMPTS: usize = 32;
    let pid = std::process::id();
    for _ in 0..MAX_ATTEMPTS {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = random_u64();
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nonce:016x}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            // Compiled V8 artifacts live outside the simulation.
            use std::os::unix::fs::OpenOptionsExt as _;
            // Never create a world-writable native-code cache even when callers clear umask(0).
            opts.mode(0o644);
        }
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique wasm cache temp file after retries",
    ))
}

/// Atomically writes a serialized V8 compiled module payload to `path` via an exclusively created
/// (`O_CREAT | O_EXCL`) sibling temp file, `sync_all()`, and POSIX `rename()`.
///
/// Safe for concurrent `cladefs-gofer` processes (including across separate PID namespaces) sharing
/// the same `path`.
pub fn save(path: &Path, key: WasmCacheKey, v8_version: &str, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let encoded = encode(key, v8_version, payload)?;
    let parent =
        path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    // Compiled V8 artifacts live outside the simulation.
    std::fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let (tmp_path, mut f) = create_unique_tmp(parent, file_name)?;
    let write_res = (|| -> io::Result<()> {
        f.write_all(&encoded)?;
        f.sync_all()
    })();
    if let Err(err) = write_res {
        // Best-effort cleanup of partial temp file before returning write/fsync error.
        // Compiled V8 artifacts live outside the simulation.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(f);
    // Compiled V8 artifacts live outside the simulation.
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        // Best-effort cleanup of temp file before returning rename error.
        // Compiled V8 artifacts live outside the simulation.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn concurrent_shared_cache_save_and_load_never_corrupts() {
        let dir = std::env::temp_dir().join(format!(
            "unkernel_wasm_cache_conc_{}_{:016x}",
            std::process::id(),
            random_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = Arc::new(dir.join("unkernel.v8cache"));
        let key = WasmCacheKey::from_wire_bytes(b"fake-unkernel-wasm-wire-bytes");
        let ver = "14.3.127.18";
        let payload_a = Arc::new(vec![0xA5u8; 64 * 1024]);
        let payload_b = Arc::new(vec![0x5Au8; 96 * 1024]);

        let writers = 4;
        let readers = 4;
        let barrier = Arc::new(Barrier::new(writers + readers));
        let mut handles = Vec::new();

        for w in 0..writers {
            let path = Arc::clone(&cache_path);
            let b = Arc::clone(&barrier);
            let payload = if w % 2 == 0 { Arc::clone(&payload_a) } else { Arc::clone(&payload_b) };
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..16 {
                    save(&path, key, ver, &payload).unwrap();
                }
            }));
        }

        for _ in 0..readers {
            let path = Arc::clone(&cache_path);
            let b = Arc::clone(&barrier);
            let pa = Arc::clone(&payload_a);
            let pb = Arc::clone(&payload_b);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..64 {
                    if let Some(got) = load(&path, key, ver) {
                        assert!(
                            got == *pa || got == *pb,
                            "concurrent reader observed torn/unexpected cache payload (len={})",
                            got.len()
                        );
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        let final_got = load(&cache_path, key, ver).expect("final cache must be readable");
        assert!(final_got == *payload_a || final_got == *payload_b);

        // No leftover `.tmp.*` sibling files after clean writes.
        let leftover: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");

        // Half-written/corrupt file left externally is safely rejected as `None`.
        std::fs::write(&*cache_path, &encode(key, ver, &payload_a).unwrap()[..100]).unwrap();
        assert!(load(&cache_path, key, ver).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
