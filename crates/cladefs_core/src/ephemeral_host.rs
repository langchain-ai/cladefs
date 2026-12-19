// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: host incarnation identity for ephemeral cells (`CLADEFSD_EPHEMERAL`), plus the frozen
//! read-only `ephemeral host` format family decoder (doc-28, `formats/ephemeral-host/`).
//!
//! As of storage v11 (`bucket layout` v43), ephemeral cell ownership, promotion, and live
//! migration are fenced entirely in the bucket via `<C>head` (`Record::ephemeral_owner` /
//! `Record::promoting` / `Record::transfer`). The local directory only persists the host's
//! `incarnation` ID (and, until Delegate 2 removes it, `Readers`).

use crate::CellId;
use anyhow::{Context as _, Error, bail};
use bucket_cell::layout::Origin;
use host_fs::aio;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The host's ephemeral identity directory holding its persisted `incarnation` number.
pub struct Host {
    incarnation: u64,
}

/// Per-host state holding the opened ephemeral identity directory (board 10962) and a lazy
/// fallback incarnation for standalone ephemeral cells on hosts without `CLADEFSD_EPHEMERAL`.
pub struct State {
    host: Mutex<Option<Arc<Host>>>,
    standalone: AtomicU64,
}

impl State {
    pub fn new() -> Self {
        Self { host: Mutex::new(None), standalone: AtomicU64::new(0) }
    }
}

/// The frozen family of legacy ephemeral host files (doc-28, board 10048), whose first line is
/// [`HEADER`] and the version. Kept read-only for `formats/ephemeral-host/` corpus compatibility
/// and for reading/writing `incarnation`.
pub const FORMAT: formats::Format = formats::Format::new("ephemeral host", 2, 2);

/// What each file's first line says before its version.
const HEADER: &str = "cladefs ephemeral host ";

/// The error of a file whose first line names no version of [`FORMAT`]: refused (a version named,
/// but not read, is [`formats::Refused`]).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a file of no ephemeral host format, its first line {found:?}: refused")]
pub struct Format {
    /// Its first line, its first 64 characters.
    pub found: String,
}

/// Frozen read-only legacy journal entry schema (formats/ephemeral-host/2/).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub child: CellId,
    pub origin: Origin,
    pub path: PathBuf,
    pub bucket: String,
    pub epoch: u64,
    pub migrating: Option<Migrating>,
}

/// Frozen read-only legacy migration state schema (formats/ephemeral-host/2/).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Migrating {
    Receiving { id: u64, token: u64 },
    HandedOver { id: u64, peer: String },
}

/// Opens the host's ephemeral identity directory at `dir` on `host_ctx`, persisting a new odd
/// non-zero incarnation if not yet present.
pub async fn open_on(host_ctx: &crate::Host, dir: &Path) -> Result<Arc<Host>, Error> {
    aio::create_dir_all_durably(dir).await.with_context(|| format!("making {}", dir.display()))?;
    let path = dir.join(INCARNATION);
    let incarnation = match read_bounded(&path, MAX_FIXED_RECORD_BYTES).await? {
        Some(incarnation) => incarnation,
        None => {
            let incarnation = node_local::sim_random_u64().unwrap_or_else(rand::random) | 1;
            write_durably(&path, &encode_bounded(&incarnation, MAX_FIXED_RECORD_BYTES)?).await?;
            incarnation
        }
    };
    let mut root_dir = aio::read_dir(dir).await?;
    while let Some(found) = root_dir.next_entry().await? {
        let entry_path = found.path();
        if is_staged_incarnation(&entry_path)
            && let Err(err) = aio::remove_file(&entry_path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
    }
    let host = Arc::new(Host { incarnation });
    *host_ctx.ephemeral.host.lock().unwrap() = Some(host.clone());
    log::info!("{}", opened(dir, incarnation));
    Ok(host)
}

/// Opens the host's ephemeral identity directory on the process-default host context.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub async fn open(dir: &Path) -> Result<Arc<Host>, Error> {
    open_on(crate::Host::process(), dir).await
}

/// What the daemon logs as it opens the host's ephemeral directory at `dir` of `incarnation`.
pub fn opened(dir: &Path, incarnation: u64) -> String {
    format!("cladefsd: ephemeral cells at {}, incarnation {}", dir.display(), said(incarnation))
}

/// An incarnation printed in base 32 (board 8521, hotbed question 480).
pub fn said(incarnation: u64) -> base32_id::Short {
    base32_id::Short(incarnation)
}

/// `host_ctx`'s opened ephemeral identity, or `ENOTSUP` if `CLADEFSD_EPHEMERAL` is not configured.
pub fn host_on(host_ctx: &crate::Host) -> Result<Arc<Host>, crate::Errno> {
    host_ctx.ephemeral.host.lock().unwrap().clone().ok_or(crate::Errno::ENOTSUP)
}

/// Returns a guaranteed non-zero odd incarnation for `host_ctx`: the persisted incarnation if
/// [`open_on`] was called, or a lazily generated per-`Host` incarnation for standalone ephemeral
/// cells running without an explicit `CLADEFSD_EPHEMERAL` directory.
pub fn incarnation_on(host_ctx: &crate::Host) -> u64 {
    if let Ok(host) = host_on(host_ctx) {
        return host.incarnation();
    }
    let existing = host_ctx.ephemeral.standalone.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let fresh = node_local::sim_random_u64().unwrap_or_else(rand::random) | 1;
    match host_ctx.ephemeral.standalone.compare_exchange(
        0,
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => fresh,
        Err(other) => other,
    }
}

impl Host {
    /// Its incarnation, which its ephemeral cells' heads name.
    pub fn incarnation(&self) -> u64 {
        self.incarnation
    }
}

const INCARNATION: &str = "incarnation";
const MAX_FIXED_RECORD_BYTES: u64 = 64 << 10;
const MAX_HEADER_LINE_BYTES: u64 = 128;

/// Encodes `value` with the frozen [`FORMAT`] header line followed by JSON.
pub fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut bytes = format!("{HEADER}{}\n", FORMAT.current).into_bytes();
    serde_json::to_writer(&mut bytes, value)?;
    Ok(bytes)
}

fn encode_bounded(value: &impl Serialize, max_bytes: u64) -> Result<Vec<u8>, Error> {
    let bytes = encode(value)?;
    if bytes.len() as u64 > max_bytes {
        bail!(
            "encoded ephemeral host record of {} bytes exceeds {max_bytes} byte limit",
            bytes.len()
        );
    }
    Ok(bytes)
}

async fn read_bounded<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<T>, Error> {
    let meta = match aio::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::new(err).context(format!("reading {}", path.display()))),
    };
    if !meta.is_file() {
        bail!("reading {}: not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        bail!("reading {}: {} bytes exceeds {max_bytes} byte limit", path.display(), meta.len());
    }
    let mut opts = aio::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::new(err).context(format!("reading {}", path.display()))),
    };
    let fd_meta = file.metadata().await.with_context(|| format!("reading {}", path.display()))?;
    if !fd_meta.is_file() {
        bail!("reading {}: not a regular file", path.display());
    }
    if fd_meta.len() > max_bytes {
        bail!("reading {}: {} bytes exceeds {max_bytes} byte limit", path.display(), fd_meta.len());
    }
    let first_limit = MAX_HEADER_LINE_BYTES.min(max_bytes.saturating_add(1));
    let mut buf = Vec::with_capacity(fd_meta.len().min(first_limit) as usize);
    let n = file
        .read_to_end_bounded(&mut buf, first_limit)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    if n == 0 {
        return Err(Error::new(Format { found: String::new() })
            .context(format!("reading {}", path.display())));
    }
    let newline_pos = buf.iter().position(|&b| b == b'\n');
    let line = match newline_pos {
        Some(pos) => &buf[..pos],
        None => &buf[..],
    };
    let version =
        parse_header_version(line).with_context(|| format!("reading {}", path.display()))?;
    FORMAT.check(version).with_context(|| format!("reading {}", path.display()))?;
    let Some(pos) = newline_pos else {
        bail!("reading {}: truncated after header", path.display());
    };
    let header_end = pos + 1;
    if (n as u64) == first_limit && (buf.len() as u64) <= max_bytes {
        let remaining_limit = max_bytes.saturating_sub(buf.len() as u64);
        let more_cap = fd_meta.len().saturating_sub(buf.len() as u64).min(remaining_limit) as usize;
        buf.reserve(more_cap);
        file.read_to_end_bounded(&mut buf, remaining_limit.saturating_add(1))
            .await
            .with_context(|| format!("reading {}", path.display()))?;
    }
    if buf.len() as u64 > max_bytes {
        bail!("reading {}: grew past {max_bytes} byte limit", path.display());
    }
    Ok(Some(
        serde_json::from_slice(&buf[header_end..])
            .with_context(|| format!("reading {}", path.display()))?,
    ))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_header_version(found: &[u8]) -> Result<u32, Error> {
    let version = std::str::from_utf8(found)
        // Invalid UTF-8 and malformed digits both mean a malformed header.
        .ok()
        .and_then(|line| formats::header_version(line, HEADER));
    let Some(version) = version else {
        let found = String::from_utf8_lossy(found).chars().take(64).collect();
        return Err(Error::new(Format { found }));
    };
    Ok(version)
}

/// Decodes a frozen [`FORMAT`] record from untrusted bytes.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let mut lines = bytes.splitn(2, |&byte| byte == b'\n');
    let found = lines.next().unwrap_or_default();
    let version = parse_header_version(found)?;
    let json = lines.next().unwrap_or_default();
    FORMAT.check(version)?;
    Ok(serde_json::from_slice(json)?)
}

fn is_staged_incarnation(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if name == "incarnation.new" {
        return true;
    }
    name.strip_prefix("incarnation.new.").is_some_and(|hex| {
        hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn staged_path(path: &Path) -> Result<PathBuf, Error> {
    let mut name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no filename", path.display()))?
        .to_os_string();
    name.push(format!(".new.{:016x}", node_local::sim_random_u64().unwrap_or_else(rand::random)));
    Ok(path.with_file_name(name))
}

async fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use aio::WriteStep;
    let staged = staged_path(path)?;
    let res = aio::write_durably(
        &staged,
        path,
        bytes,
        aio::Staging::Sequential,
        || path.parent().ok_or_else(|| anyhow::anyhow!("{} has no directory", path.display())),
        |step, err| {
            let context = match step {
                WriteStep::Create => format!("creating staged file {}", staged.display()),
                WriteStep::Write => format!("writing staged file {}", staged.display()),
                WriteStep::SyncFile => format!("syncing staged file {}", staged.display()),
                WriteStep::Rename => format!("renaming {} to {}", staged.display(), path.display()),
                WriteStep::SyncDir(dir) => format!("syncing directory {}", dir.display()),
            };
            Error::new(err).context(context)
        },
    )
    .await;
    if res.is_err() {
        // Best-effort cleanup of an uncommitted temp file on error.
        let _ = aio::remove_file(&staged).await;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The family's golden corpus (doc-28): each kind of file, each kind of entry, as every
    /// version from 2 wrote them, read by this build.
    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<Files>(env!("CARGO_MANIFEST_DIR"));
    }

    struct Files;

    fn golden_entry(migrating: Option<Migrating>) -> Entry {
        Entry {
            child: CellId { tenant: 0x2f, id: 0x1_0000_0001 },
            origin: Origin { parent: CellId { tenant: 0x2f, id: 7 }, at: 12, epoch: 3 },
            path: "/var/lib/cladefs/cells/c1".into(),
            bucket: "gs://cladefs-golden/cells".into(),
            epoch: 5,
            migrating,
        }
    }

    impl formats::golden::Family for Files {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let receiving = Migrating::Receiving { id: 0x51, token: u64::MAX };
            let handed = Migrating::HandedOver { id: 0x52, peer: "10.0.0.7:7777".into() };
            fn encoded(value: &impl Serialize) -> Vec<u8> {
                encode(value).expect("encoding a corpus's file")
            }
            vec![
                ("incarnation", encoded(&0xfedc_ba98_7654_3211_u64)),
                ("cell", encoded(&golden_entry(None))),
                ("cell-receiving", encoded(&golden_entry(Some(receiving)))),
                ("cell-handed-over", encoded(&golden_entry(Some(handed)))),
                ("accepted", encoded(&CellId { tenant: 0x2f, id: 9 })),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 2 || !bytes.starts_with(format!("{HEADER}{version}\n").as_bytes()) {
                return Err(format!("not a file of version {version}"));
            }
            Self::read_as(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_as(case, bytes).map(drop)
        }
    }

    impl Files {
        fn read_as(case: &str, bytes: &[u8]) -> Result<String, String> {
            fn said<T: std::fmt::Debug>(decoded: Result<T, Error>) -> Result<String, String> {
                decoded.map(|value| format!("{value:#?}")).map_err(|err| format!("{err:#}"))
            }
            match case {
                "incarnation" => said(decode::<u64>(bytes)),
                "accepted" => said(decode::<CellId>(bytes)),
                _ if case.starts_with("cell") => said(decode::<Entry>(bytes)),
                _ => Err(format!("no file {case}")),
            }
        }
    }

    #[tokio::test]
    async fn hosts_keep_incarnation_and_refuse_corrupt_incarnation_files() {
        let dir = tempfile::tempdir().unwrap();
        let incarnation = open(dir.path()).await.unwrap().incarnation();
        assert_ne!(incarnation, 0);
        assert_eq!(incarnation & 1, 1);
        assert_eq!(open(dir.path()).await.unwrap().incarnation(), incarnation);

        let stale_inc = dir.path().join("incarnation.new.0000000000000003");
        aio::write(&stale_inc, b"stale").await.unwrap();
        let _reopened = open(dir.path()).await.unwrap();
        assert!(!aio::exists(&stale_inc).await.unwrap());

        let file = dir.path().join(INCARNATION);
        aio::write(&file, b"12345").await.unwrap();
        assert!(open(dir.path()).await.is_err());
        assert_eq!(aio::read(&file).await.unwrap(), b"12345");
    }
}
