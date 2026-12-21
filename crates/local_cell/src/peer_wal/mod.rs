// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Process-scoped NVMe Primary-Backup Peer WAL (`f = 1`, `storage` v12 / `bucket layout` v44,
//! `docs/design/peer-wal.md`, formally verified in `spec_models::peer_wal`).
//!
//! Each daemon process mints a fresh random RFC 9562 UUIDv7 [`PeerWalStore::incarnation`] at
//! startup and wipes `<disk>/peer-wal/` across its managed disks. Replica files are strictly
//! intra-process scratch storage:
//! - No frozen on-disk format family or persisted promise files.
//! - Every append writes a 4 KiB-aligned frame via `host_fs::Fs` + `O_DIRECT` (`bucket_cell::direct`)
//!   with **no `fdatasync`** (~50–150 µs NVMe write, zero OS page cache, ~0 host RAM held per
//!   replicated cell).
//! - Trimming unlinks acknowledged `<seg>.log` files in O(1) and releases `HostDisk::wal` charges.

pub mod recovery;
pub mod replicator;
pub use recovery::{fence_and_stage, preflight_peer, stage_recovered_records};
pub use replicator::{PeerWalReplicator, UrgeUpload, WalPeerHead};

use anyhow::{Context as _, Error, ensure};
use bucket_cell::direct::{self, DIRECT_BLOCK};
use bucket_cell::host_disk::HostDisk;
use bucket_cell::layout::{CellId, WalPeer, format_wal_uuid, new_wal_uuid_v7};
use event_listener::Event;
use futures::future::BoxFuture;
// sync host_fs: O_DIRECT aligned reads/writes run inside `host_fs::blocking_async`.
use host_fs::FileExt as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// Subdirectory inside each managed disk root holding process-scoped Peer WAL replica files.
/// Wiped cleanly on every daemon startup.
pub const PEER_WAL_SUBDIR: &str = "peer-wal";

/// 4-byte frame magic for intra-process NVMe Peer WAL append files.
const FRAME_MAGIC: [u8; 4] = *b"PWAL";
/// 12-byte frame header: `[magic: 4][payload_len: 4][crc32c: 4]`.
const FRAME_HEADER_LEN: usize = 12;
/// Maximum payload bytes accepted in one [`ReplicaRecord`] (64 MiB, matching peer wire limit).
pub const MAX_RECORD_BYTES: usize = 64 << 20;
/// Maximum own extents carried by a single commit record.
pub const MAX_OWN_EXTENTS: usize = 4096;
/// Maximum total records returned by a single `fence_and_read` recovery RPC (bounds memory on the
/// recovering host against a faulty or hostile peer; review #1540 #6494).
pub const MAX_RECOVERY_RECORDS: usize = 65_536;
/// Maximum total raw bytes read/buffered across a single `fence_and_read` recovery RPC (256 MiB).
pub const MAX_RECOVERY_BYTES: u64 = 256 << 20;

fn default_completes_commit() -> bool {
    true
}

/// Fast `bincode`-identical byte-slice serde helper (`serialize_bytes` / `deserialize_byte_buf`)
/// so `bincode` copies byte buffers in one `memcpy` instead of calling `serialize_u8` + `limit`
/// checks per byte (which was 4M iterations per 4 MiB own extent).
mod bincode_bytes {
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("byte buffer")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
        }
        d.deserialize_byte_buf(Visitor)
    }
}

/// Fast `bincode`-identical serde helper for `Vec<(u64, Vec<u8>)>` using [`bincode_bytes`] for
/// each extent's payload while keeping the exact wire format (`u64` len + `(u64, u64 len, bytes)`).
mod bincode_own_extents {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};

    #[derive(Serialize)]
    struct EntryRef<'a>(u64, #[serde(with = "super::bincode_bytes")] &'a [u8]);

    #[derive(Deserialize)]
    struct EntryOwned(u64, #[serde(with = "super::bincode_bytes")] Vec<u8>);

    pub(super) fn serialize<S: Serializer>(
        entries: &[(u64, Vec<u8>)],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(entries.len()))?;
        for (seq_num, bytes) in entries {
            seq.serialize_element(&EntryRef(*seq_num, bytes))?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(u64, Vec<u8>)>, D::Error> {
        let items = Vec::<EntryOwned>::deserialize(d)?;
        Ok(items.into_iter().map(|EntryOwned(seq, bytes)| (seq, bytes)).collect())
    }
}

/// One replicated flush payload shipped from writer `W` to backup peer `B1`.
///
/// All data bytes are already encrypted and MAC-authenticated under the cell's DEK; the backup
/// peer never needs KMS access or cell keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaRecord {
    /// Highest commit number covered by this flush.
    pub commit_seq: u64,
    /// Open segment number this record belongs to.
    pub segment: u64,
    /// Optional 4 KiB segment log header (`wal::LOG_RECORDS`), populated on the first record of a
    /// segment so a recovering taker can reconstruct `logs/<cell>/<seg>` from scratch.
    #[serde(with = "bincode_bytes")]
    pub log_header: Vec<u8>,
    /// Exact encrypted, salted, MAC-authenticated `wal::framed(&LogRecord { runs: Runs::Held(..) })`
    /// bytes.
    #[serde(with = "bincode_bytes")]
    pub framed_record: Vec<u8>,
    /// Any own-extent `(sequence, framed_bytes)` written by commits in this flush.
    #[serde(with = "bincode_own_extents")]
    pub own_extents: Vec<(u64, Vec<u8>)>,
    /// Whether this record completes `commit_seq` (`true` for normal commits and the final fragment
    /// of a commit spanning segments; `false` for non-final `continued` fragments so
    /// `durable_through` does not advance before the final fragment is ACKed).
    #[serde(default = "default_completes_commit")]
    pub completes_commit: bool,
}

impl ReplicaRecord {
    /// Total payload bytes carried by this record (`log_header + framed_record + own_extents`).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn payload_bytes(&self) -> u64 {
        let mut total =
            (self.log_header.len() as u64).saturating_add(self.framed_record.len() as u64);
        for (_, bytes) in &self.own_extents {
            total = total.saturating_add(bytes.len() as u64);
        }
        total
    }
    /// Validates structural bounds at the untrusted boundary before storing or replaying.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn check_bounds(&self) -> Result<(), PeerWalError> {
        if self.commit_seq == 0 {
            return Err(PeerWalError::Invalid("commit_seq must be non-zero".into()));
        }
        if !self.log_header.is_empty() && self.log_header.len() != crate::wal::LOG_RECORDS as usize
        {
            return Err(PeerWalError::Invalid(format!(
                "invalid log_header length {}",
                self.log_header.len()
            )));
        }
        if self.framed_record.is_empty() {
            return Err(PeerWalError::Invalid("empty framed_record".into()));
        }
        if self.own_extents.len() > MAX_OWN_EXTENTS {
            return Err(PeerWalError::Invalid(format!(
                "too many own_extents ({})",
                self.own_extents.len()
            )));
        }
        let mut total = self.log_header.len().saturating_add(self.framed_record.len());
        for (_, bytes) in &self.own_extents {
            total = total.saturating_add(bytes.len());
        }
        if total > MAX_RECORD_BYTES {
            return Err(PeerWalError::Invalid(format!(
                "replica record {total} bytes exceeds limit {MAX_RECORD_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Errors returned by [`PeerWalStore`] and [`PeerWalClient`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PeerWalError {
    #[error("backup peer is draining and refuses new sessions")]
    Draining,
    #[error("backup peer incarnation mismatch (peer restarted)")]
    WrongIncarnation,
    #[error("writer epoch {writer_epoch} fenced by promised epoch {promised_epoch}")]
    Fenced { writer_epoch: u64, promised_epoch: u64 },
    #[error("backup peer already holds an un-dropped replica of epoch {existing_epoch}")]
    EpochConflict { existing_epoch: u64 },
    #[error("no active replica session for {cell} epoch {writer_epoch}")]
    NotOpen { cell: CellId, writer_epoch: u64 },
    #[error("backup peer out of disk capacity")]
    ResourceExhausted,
    #[error("invalid peer WAL input: {0}")]
    Invalid(String),
    #[error("peer WAL unavailable: {0}")]
    Unavailable(String),
    #[error("peer WAL I/O error: {0}")]
    Io(String),
}

/// Encodes `record` into a 4 KiB-aligned `O_DIRECT` buffer:
/// `[FRAME_MAGIC: 4][payload_len: u32 LE][crc32c: u32 LE][bincode(record)][zero padding]`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn encode_frame(record: &ReplicaRecord) -> Result<direct::Buffer, PeerWalError> {
    record.check_bounds()?;
    let payload =
        bincode::serialize(record).map_err(|e| PeerWalError::Invalid(format!("encode: {e}")))?;
    if payload.len() > MAX_RECORD_BYTES {
        return Err(PeerWalError::Invalid(format!(
            "encoded record {} bytes exceeds limit {MAX_RECORD_BYTES}",
            payload.len()
        )));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| PeerWalError::Invalid("payload overflow".into()))?;
    let raw_len = FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| PeerWalError::Invalid("frame length overflow".into()))?;
    let block = DIRECT_BLOCK as usize;
    let aligned_len = raw_len
        .checked_next_multiple_of(block)
        .ok_or_else(|| PeerWalError::Invalid("aligned length overflow".into()))?;
    let crc = extent_frame::crc(&payload);

    let mut buf = direct::Buffer::new(aligned_len);
    let slice = buf.bytes_mut();
    slice.fill(0);
    slice
        .get_mut(0..4)
        .ok_or_else(|| PeerWalError::Invalid("short magic".into()))?
        .copy_from_slice(&FRAME_MAGIC);
    slice
        .get_mut(4..8)
        .ok_or_else(|| PeerWalError::Invalid("short len".into()))?
        .copy_from_slice(&payload_len.to_le_bytes());
    slice
        .get_mut(8..12)
        .ok_or_else(|| PeerWalError::Invalid("short crc".into()))?
        .copy_from_slice(&crc.to_le_bytes());
    slice
        .get_mut(FRAME_HEADER_LEN..raw_len)
        .ok_or_else(|| PeerWalError::Invalid("short payload".into()))?
        .copy_from_slice(&payload);
    Ok(buf)
}

/// Decodes all 4 KiB-aligned `PWAL` frames from `bytes` (read back from `<seg>.log` via `O_DIRECT`).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_frames(bytes: &[u8]) -> Result<Vec<ReplicaRecord>, PeerWalError> {
    let block = DIRECT_BLOCK as usize;
    if !bytes.len().is_multiple_of(block) {
        return Err(PeerWalError::Invalid(format!(
            "peer WAL file length {} not aligned to {block}",
            bytes.len()
        )));
    }
    let mut out = Vec::new();
    let mut pos: usize = 0;
    while pos < bytes.len() {
        let header = bytes
            .get(
                pos..pos
                    .checked_add(FRAME_HEADER_LEN)
                    .ok_or_else(|| PeerWalError::Invalid("frame header offset overflow".into()))?,
            )
            .ok_or_else(|| PeerWalError::Invalid("truncated frame header".into()))?;
        let magic = header.get(0..4).ok_or_else(|| PeerWalError::Invalid("short magic".into()))?;
        if magic != FRAME_MAGIC {
            return Err(PeerWalError::Invalid(format!(
                "corrupt peer WAL frame magic at offset {pos}"
            )));
        }
        let len_bytes: [u8; 4] = header
            .get(4..8)
            .ok_or_else(|| PeerWalError::Invalid("short len".into()))?
            .try_into()
            .map_err(|_| PeerWalError::Invalid("len slice".into()))?;
        let crc_bytes: [u8; 4] = header
            .get(8..12)
            .ok_or_else(|| PeerWalError::Invalid("short crc".into()))?
            .try_into()
            .map_err(|_| PeerWalError::Invalid("crc slice".into()))?;
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        if payload_len == 0 || payload_len > MAX_RECORD_BYTES {
            return Err(PeerWalError::Invalid(format!(
                "invalid frame payload length {payload_len} at offset {pos}"
            )));
        }
        let expected_crc = u32::from_le_bytes(crc_bytes);
        let payload_start = pos
            .checked_add(FRAME_HEADER_LEN)
            .ok_or_else(|| PeerWalError::Invalid("payload_start overflow".into()))?;
        let payload_end = payload_start
            .checked_add(payload_len)
            .ok_or_else(|| PeerWalError::Invalid("payload_end overflow".into()))?;
        let raw_len = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| PeerWalError::Invalid("raw_len overflow".into()))?;
        let aligned_len = raw_len
            .checked_next_multiple_of(block)
            .ok_or_else(|| PeerWalError::Invalid("aligned_len overflow".into()))?;
        let next_pos = pos
            .checked_add(aligned_len)
            .ok_or_else(|| PeerWalError::Invalid("next_pos overflow".into()))?;
        let payload = bytes
            .get(payload_start..payload_end)
            .ok_or_else(|| PeerWalError::Invalid("truncated frame payload".into()))?;
        if next_pos > bytes.len() {
            return Err(PeerWalError::Invalid("truncated frame padding".into()));
        }
        let actual_crc = extent_frame::crc(payload);
        if actual_crc != expected_crc {
            return Err(PeerWalError::Invalid(format!(
                "peer WAL frame crc mismatch at offset {pos}: expected {expected_crc:#x}, got {actual_crc:#x}"
            )));
        }
        let record: ReplicaRecord = bincode::deserialize(payload)
            .map_err(|e| PeerWalError::Invalid(format!("decode record at {pos}: {e}")))?;
        record.check_bounds()?;
        out.push(record);
        pos = next_pos;
    }
    Ok(out)
}

/// One managed disk available to [`PeerWalStore`] for process-scoped replica files.
#[derive(Clone, Debug)]
pub struct PeerWalDisk {
    pub root: PathBuf,
    pub host_disk: Arc<HostDisk>,
}

struct SegmentFile {
    path: PathBuf,
    /// Open `O_DIRECT` file handle (kept open while active, closed & unlinked on trim/drop).
    // sync host_fs: O_DIRECT handle accessed exclusively inside `host_fs::blocking_async`.
    file: Arc<host_fs::File>,
    /// Current 4 KiB-aligned append offset.
    offset: u64,
}

const DRAIN_OPEN: u8 = 0;
const DRAIN_REQUESTED: u8 = 1;
const DRAIN_CLOSED: u8 = 2;

#[derive(Debug)]
struct DrainState {
    state: AtomicU8,
    notify: Notify,
}

/// Sender half of a deterministic drain signal (avoids `tokio::sync::watch`'s `BigNotify`, which
/// hashes waiters onto shards with `thread_rng_n(8)` and breaks madsim determinism).
#[derive(Debug)]
pub struct DrainSender(Arc<DrainState>);

/// Receiver half of a deterministic drain signal.
#[derive(Clone, Debug)]
pub struct DrainReceiver(Arc<DrainState>);

/// Creates a deterministic drain signal pair.
pub fn drain_channel() -> (DrainSender, DrainReceiver) {
    let inner = Arc::new(DrainState { state: AtomicU8::new(DRAIN_OPEN), notify: Notify::new() });
    (DrainSender(Arc::clone(&inner)), DrainReceiver(inner))
}

impl DrainSender {
    /// Signals that controlled drain has started and wakes all waiters.
    pub fn trigger(&self) {
        if self.0.state.swap(DRAIN_REQUESTED, Ordering::AcqRel) != DRAIN_REQUESTED {
            self.0.notify.notify_waiters();
        }
    }

    /// Creates a new receiver subscribed to this signal.
    pub fn subscribe(&self) -> DrainReceiver {
        DrainReceiver(Arc::clone(&self.0))
    }
}

impl Drop for DrainSender {
    fn drop(&mut self) {
        if self
            .0
            .state
            .compare_exchange(DRAIN_OPEN, DRAIN_CLOSED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.0.notify.notify_waiters();
        }
    }
}

impl DrainReceiver {
    /// Returns `true` if drain has already been signalled.
    pub fn is_draining(&self) -> bool {
        self.0.state.load(Ordering::Acquire) == DRAIN_REQUESTED
    }

    /// Waits until drain is signalled (`true`) or the sender is dropped without draining (`false`).
    pub async fn wait_draining(&self) -> bool {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.0.state.load(Ordering::Acquire) {
                DRAIN_REQUESTED => return true,
                DRAIN_CLOSED => return false,
                _ => notified.await,
            }
        }
    }
}

struct ActiveReplica {
    writer_epoch: u64,
    end_commit: u64,
    disk_idx: usize,
    dir: PathBuf,
    segments: BTreeMap<u64, SegmentFile>,
    bytes_charged: u64,
    /// Stream currently connected? When `false`, `disconnected_at` records when it dropped so the
    /// orphan self-drainer can reclaim it after a grace period.
    stream_connected: bool,
    disconnected_at: Option<Instant>,
    /// Notifies the active writer stream when this backup enters controlled `SIGTERM` drain.
    drain_tx: DrainSender,
}

struct CellBackup {
    /// Highest epoch promised for this cell (`open_checks_epoch`, `fence_before_read`,
    /// `enforce_promise`). Strictly monotonic within this process; wiped on restart (new
    /// `incarnation`).
    promised_epoch: u64,
    active: Option<ActiveReplica>,
    /// Per-cell async I/O lock serializing `append` writes against `fence_and_read` so a fenced
    /// writer can never obtain `Ok(())` for a frame that recovery missed, nor expose unwritten
    /// zeroes on an existing segment (review #1540 #6485, #6493).
    io_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Default for CellBackup {
    fn default() -> Self {
        Self { promised_epoch: 0, active: None, io_lock: Arc::new(tokio::sync::Mutex::new(())) }
    }
}

/// Process-scoped NVMe backup store owned by a `cladefsd` instance.
pub struct PeerWalStore {
    incarnation: [u8; 16],
    disks: Vec<PeerWalDisk>,
    draining: AtomicBool,
    cells: Mutex<BTreeMap<CellId, CellBackup>>,
    empty_event: Event,
    drain_event: Event,
}

impl std::fmt::Debug for PeerWalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerWalStore")
            .field("incarnation", &format_wal_uuid(self.incarnation))
            .field("disks", &self.disks.len())
            .field("draining", &self.draining.load(Ordering::Acquire))
            .finish()
    }
}

impl PeerWalStore {
    /// Initializes a process-scoped Peer WAL store across `disks`, minting a fresh random UUIDv7
    /// `incarnation` and wiping any stale `<disk>/peer-wal/` scratch directories left by a prior
    /// process.
    pub async fn open(disks: Vec<PeerWalDisk>) -> Result<Arc<Self>, Error> {
        ensure!(!disks.is_empty(), "PeerWalStore requires at least one managed disk");
        for disk in &disks {
            let dir = disk.root.join(PEER_WAL_SUBDIR);
            if host_fs::aio::exists(&dir)
                .await
                .with_context(|| format!("checking stale peer-wal dir {}", dir.display()))?
            {
                host_fs::aio::remove_dir_all(&dir)
                    .await
                    .with_context(|| format!("wiping stale peer-wal dir {}", dir.display()))?;
            }
            host_fs::aio::create_dir_all(&dir)
                .await
                .with_context(|| format!("creating peer-wal dir {}", dir.display()))?;
            disk.host_disk.wal.set(0);
        }
        Ok(Arc::new(Self {
            incarnation: new_wal_uuid_v7(),
            disks,
            draining: AtomicBool::new(false),
            cells: Mutex::new(BTreeMap::new()),
            empty_event: Event::new(),
            drain_event: Event::new(),
        }))
    }

    /// This daemon process's random UUIDv7 incarnation.
    pub fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    /// Whether this backup peer is draining (`SIGTERM`) and rejecting new sessions.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Lightweight preflight (`PeerWalCheck`, rule `check_peer_before_take`): returns `true` iff
    /// `expected_inc` matches this process's live incarnation.
    pub fn check_incarnation(&self, expected_inc: [u8; 16]) -> bool {
        expected_inc == self.incarnation
    }

    /// Opens a backup session for `(cell, writer_epoch)` starting after `base_commit`.
    /// Enforces `open_checks_epoch` and returns a [`DrainReceiver`] that signals when
    /// [`Self::start_drain`] is called.
    pub async fn open_replica(
        &self,
        cell: CellId,
        writer_epoch: u64,
        base_commit: u64,
    ) -> Result<DrainReceiver, PeerWalError> {
        if writer_epoch == 0 {
            return Err(PeerWalError::Invalid("writer_epoch must be non-zero".into()));
        }
        if self.is_draining() {
            return Err(PeerWalError::Draining);
        }
        let disk_idx = self.pick_disk()?;
        let dir = replica_dir(&self.disks[disk_idx].root, cell, writer_epoch);

        // Check epoch / promise rules before touching disk.
        let drain_rx = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.is_draining() {
                return Err(PeerWalError::Draining);
            }
            let entry = cells.entry(cell).or_default();
            if writer_epoch < entry.promised_epoch {
                return Err(PeerWalError::Fenced {
                    writer_epoch,
                    promised_epoch: entry.promised_epoch,
                });
            }
            if let Some(active) = &mut entry.active {
                if active.writer_epoch != writer_epoch {
                    return Err(PeerWalError::EpochConflict {
                        existing_epoch: active.writer_epoch,
                    });
                }
                // Idempotent re-attach of the same writer epoch on reconnect.
                active.stream_connected = true;
                active.disconnected_at = None;
                return Ok(active.drain_tx.subscribe());
            }
            entry.promised_epoch = entry.promised_epoch.max(writer_epoch);
            let (drain_tx, drain_rx) = drain_channel();
            entry.active = Some(ActiveReplica {
                writer_epoch,
                end_commit: base_commit,
                disk_idx,
                dir: dir.clone(),
                segments: BTreeMap::new(),
                bytes_charged: 0,
                stream_connected: true,
                disconnected_at: None,
                drain_tx,
            });
            drain_rx
        };

        if let Err(err) = host_fs::aio::create_dir_all(&dir).await {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = cells.get_mut(&cell)
                && entry.active.as_ref().is_some_and(|a| a.writer_epoch == writer_epoch)
            {
                entry.active = None;
            }
            self.notify_if_empty(&cells);
            return Err(PeerWalError::Io(format!("creating {}: {err}", dir.display())));
        }
        Ok(drain_rx)
    }

    /// Appends one `ReplicaRecord` via 4 KiB-aligned `O_DIRECT` `pwrite` (no `fdatasync`).
    /// Enforces `check_incarnation` and `enforce_promise`, serialized per cell against
    /// [`Self::fence_and_read`] via `CellBackup::io_lock` so an append never races a fence or
    /// advances `seg.offset` before the `O_DIRECT` write succeeds (review #1540 #6485, #6493).
    pub async fn append(
        &self,
        cell: CellId,
        expected_inc: [u8; 16],
        writer_epoch: u64,
        record: &ReplicaRecord,
    ) -> Result<(), PeerWalError> {
        if expected_inc != self.incarnation {
            return Err(PeerWalError::WrongIncarnation);
        }
        let buf = encode_frame(record)?;
        let write_len = buf.bytes().len() as u64;

        let io_lock = {
            let cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = cells.get(&cell).ok_or(PeerWalError::NotOpen { cell, writer_epoch })?;
            if writer_epoch < entry.promised_epoch {
                return Err(PeerWalError::Fenced {
                    writer_epoch,
                    promised_epoch: entry.promised_epoch,
                });
            }
            Arc::clone(&entry.io_lock)
        };
        let _io_guard = io_lock.lock().await;

        // Validate session, reserve disk budget, and snapshot the current append offset WITHOUT
        // advancing `seg.offset` until after the `O_DIRECT` write succeeds.
        let (file, offset, disk_idx, seg_path, created_file) = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = cells.get_mut(&cell).ok_or(PeerWalError::NotOpen { cell, writer_epoch })?;
            if writer_epoch < entry.promised_epoch {
                return Err(PeerWalError::Fenced {
                    writer_epoch,
                    promised_epoch: entry.promised_epoch,
                });
            }
            let active =
                entry.active.as_mut().ok_or(PeerWalError::NotOpen { cell, writer_epoch })?;
            if active.writer_epoch != writer_epoch {
                return Err(PeerWalError::NotOpen { cell, writer_epoch });
            }
            let disk = &self.disks[active.disk_idx];
            if !self.admit_bytes(&disk.host_disk, write_len) {
                return Err(PeerWalError::ResourceExhausted);
            }
            disk.host_disk.wal.add(write_len);
            active.bytes_charged = active.bytes_charged.saturating_add(write_len);

            if let Some(seg) = active.segments.get(&record.segment) {
                (Some(Arc::clone(&seg.file)), seg.offset, active.disk_idx, seg.path.clone(), false)
            } else {
                let path = active.dir.join(format!("{:020}.log", record.segment));
                (None, 0, active.disk_idx, path, true)
            }
        };

        let write_result = host_fs::blocking_async({
            let seg_path = seg_path.clone();
            // sync host_fs: O_DIRECT open/write inside `host_fs::blocking_async`.
            move || -> io::Result<Arc<host_fs::File>> {
                let file = match file {
                    Some(f) => f,
                    None => {
                        // sync host_fs: `direct::bypass` requires a synchronous `host_fs::File`.
                        let f = host_fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&seg_path)?;
                        direct::bypass(&f, &seg_path)?;
                        Arc::new(f)
                    }
                };
                file.write_all_at(buf.bytes(), offset)?;
                Ok(file)
            }
        })
        .await;

        match write_result {
            Ok(opened_file) => {
                let mut cells =
                    self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(entry) = cells.get_mut(&cell) else {
                    self.disks[disk_idx].host_disk.wal.sub(write_len);
                    return Err(PeerWalError::NotOpen { cell, writer_epoch });
                };
                if writer_epoch < entry.promised_epoch {
                    if let Some(active) = entry.active.as_mut()
                        && active.writer_epoch == writer_epoch
                    {
                        active.bytes_charged = active.bytes_charged.saturating_sub(write_len);
                    }
                    self.disks[disk_idx].host_disk.wal.sub(write_len);
                    return Err(PeerWalError::Fenced {
                        writer_epoch,
                        promised_epoch: entry.promised_epoch,
                    });
                }
                let Some(active) = entry.active.as_mut() else {
                    self.disks[disk_idx].host_disk.wal.sub(write_len);
                    return Err(PeerWalError::NotOpen { cell, writer_epoch });
                };
                if active.writer_epoch != writer_epoch {
                    self.disks[disk_idx].host_disk.wal.sub(write_len);
                    return Err(PeerWalError::NotOpen { cell, writer_epoch });
                }
                if created_file {
                    active.segments.insert(
                        record.segment,
                        SegmentFile { path: seg_path, file: opened_file, offset: write_len },
                    );
                } else if let Some(seg) = active.segments.get_mut(&record.segment) {
                    seg.offset = seg.offset.saturating_add(write_len);
                } else {
                    // Segment was trimmed concurrently while this append ran; refund its charge.
                    active.bytes_charged = active.bytes_charged.saturating_sub(write_len);
                    self.disks[disk_idx].host_disk.wal.sub(write_len);
                }
                active.end_commit = active.end_commit.max(record.commit_seq);
                Ok(())
            }
            Err(err) => {
                // `seg.offset` was never advanced, so no zero-filled gap can be left behind.
                // Roll back the reserved disk charge on I/O error.
                let mut cells =
                    self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = cells.get_mut(&cell)
                    && let Some(active) = entry.active.as_mut()
                    && active.writer_epoch == writer_epoch
                {
                    active.bytes_charged = active.bytes_charged.saturating_sub(write_len);
                }
                self.disks[disk_idx].host_disk.wal.sub(write_len);
                Err(PeerWalError::Io(format!("writing {}: {err}", seg_path.display())))
            }
        }
    }

    /// Unlinks acknowledged segment files `<= through_segment` in O(1) and releases `HostDisk::wal`.
    pub async fn trim(
        &self,
        cell: CellId,
        expected_inc: [u8; 16],
        writer_epoch: u64,
        through_segment: u64,
    ) -> Result<(), PeerWalError> {
        if expected_inc != self.incarnation {
            return Err(PeerWalError::WrongIncarnation);
        }
        let (to_remove, disk_idx) = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = cells.get_mut(&cell) else { return Ok(()) };
            let Some(active) = entry.active.as_mut() else { return Ok(()) };
            if active.writer_epoch != writer_epoch {
                return Ok(());
            }
            let keys: Vec<u64> =
                active.segments.range(..=through_segment).map(|(&seg, _)| seg).collect();
            let mut paths = Vec::with_capacity(keys.len());
            let mut freed: u64 = 0;
            for seg in keys {
                if let Some(sf) = active.segments.remove(&seg) {
                    freed = freed.saturating_add(sf.offset);
                    paths.push(sf.path);
                }
            }
            active.bytes_charged = active.bytes_charged.saturating_sub(freed);
            self.disks[active.disk_idx].host_disk.wal.sub(freed);
            (paths, active.disk_idx)
        };
        let _ = disk_idx;
        for path in to_remove {
            // Best-effort unlink of trimmed scratch file; missing file is already gone.
            let _ = host_fs::aio::remove_file(&path).await;
        }
        Ok(())
    }

    /// Atomically fences `cell` at `new_epoch` (`fence_before_read`) and reads back every stored
    /// [`ReplicaRecord`] in segment/append order.
    ///
    /// Acquires the per-cell `io_lock` before raising `promised_epoch` and snapshotting segment
    /// offsets so no concurrent `append` can straddle the fence (review #1540 #6485).
    pub async fn fence_and_read(
        &self,
        cell: CellId,
        new_epoch: u64,
        expected_inc: [u8; 16],
    ) -> Result<Vec<ReplicaRecord>, PeerWalError> {
        if expected_inc != self.incarnation {
            return Err(PeerWalError::WrongIncarnation);
        }
        let io_lock = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&cells.entry(cell).or_default().io_lock)
        };
        let _io_guard = io_lock.lock().await;

        // sync host_fs: clones of `O_DIRECT` file handles read inside `host_fs::blocking_async`.
        let files_to_read: Vec<(u64, Arc<host_fs::File>, u64, PathBuf)> = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = cells.entry(cell).or_default();
            // Rule `fence_before_read`: raise promise BEFORE reading any bytes.
            if new_epoch > entry.promised_epoch {
                entry.promised_epoch = new_epoch;
            }
            match &entry.active {
                Some(active) => active
                    .segments
                    .iter()
                    .map(|(&seg, sf)| (seg, Arc::clone(&sf.file), sf.offset, sf.path.clone()))
                    .collect(),
                None => Vec::new(),
            }
        };

        let mut total_bytes: u64 = 0;
        let mut all_records = Vec::new();
        for (_seg, file, len, path) in files_to_read {
            if len == 0 {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(len)
                .ok_or_else(|| PeerWalError::Invalid("recovery byte count overflow".into()))?;
            if total_bytes > MAX_RECOVERY_BYTES {
                return Err(PeerWalError::Invalid(format!(
                    "recovery payload {total_bytes} bytes exceeds limit {MAX_RECOVERY_BYTES}"
                )));
            }
            let len_usize =
                usize::try_from(len).map_err(|_| PeerWalError::Invalid("file too large".into()))?;
            let records =
                host_fs::blocking_async(move || -> Result<Vec<ReplicaRecord>, PeerWalError> {
                    let mut buf = direct::Buffer::new(len_usize);
                    file.read_exact_at(buf.bytes_mut(), 0).map_err(|e| {
                        PeerWalError::Io(format!("reading {}: {e}", path.display()))
                    })?;
                    decode_frames(buf.bytes())
                })
                .await?;
            let next_count = all_records
                .len()
                .checked_add(records.len())
                .ok_or_else(|| PeerWalError::Invalid("recovery record count overflow".into()))?;
            if next_count > MAX_RECOVERY_RECORDS {
                return Err(PeerWalError::Invalid(format!(
                    "recovery record count {next_count} exceeds limit {MAX_RECOVERY_RECORDS}"
                )));
            }
            all_records.extend(records);
        }
        Ok(all_records)
    }

    /// Drops the replica for `(cell, writer_epoch)`, deleting its process-scoped NVMe directory
    /// and releasing all `HostDisk::wal` charges.
    pub async fn drop_replica(
        &self,
        cell: CellId,
        expected_inc: [u8; 16],
        writer_epoch: u64,
    ) -> Result<(), PeerWalError> {
        if expected_inc != self.incarnation {
            return Err(PeerWalError::WrongIncarnation);
        }
        let removed = {
            let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let removed = if let Some(entry) = cells.get_mut(&cell)
                && entry.active.as_ref().is_some_and(|a| a.writer_epoch == writer_epoch)
            {
                let active = entry.active.take().expect("checked active");
                self.disks[active.disk_idx].host_disk.wal.sub(active.bytes_charged);
                Some(active.dir)
            } else {
                None
            };
            self.notify_if_empty(&cells);
            removed
        };
        if let Some(dir) = removed {
            // Best-effort recursive removal of dropped scratch dir; wiped again on next boot.
            let _ = host_fs::aio::remove_dir_all(&dir).await;
        }
        Ok(())
    }

    /// Marks the active writer stream for `(cell, writer_epoch)` disconnected without `Drop`, so
    /// the orphan self-drainer can reclaim it if the writer died.
    pub fn mark_stream_disconnected(&self, cell: CellId, writer_epoch: u64) {
        let mut cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = cells.get_mut(&cell)
            && let Some(active) = entry.active.as_mut()
            && active.writer_epoch == writer_epoch
        {
            active.stream_connected = false;
            active.disconnected_at = Some(Instant::now());
        }
    }

    /// Enters controlled shutdown (`SIGTERM`) drain mode: refuses new `open_replica` calls while
    /// keeping existing streams serving at full speed and notifying every connected writer to
    /// perform a zero-pause `B1 -> B2` handoff.
    pub fn start_drain(&self) {
        self.draining.store(true, Ordering::Release);
        let cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in cells.values() {
            if let Some(active) = &entry.active {
                active.drain_tx.trigger();
            }
        }
        self.notify_if_empty(&cells);
        self.drain_event.notify(usize::MAX);
    }

    /// Returns an event listener notified when [`Self::start_drain`] is called.
    pub fn listen_drain(&self) -> event_listener::EventListener {
        self.drain_event.listen()
    }

    /// Number of active un-dropped replica sessions currently held on this host.
    pub fn active_count(&self) -> usize {
        let cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cells.values().filter(|e| e.active.is_some()).count()
    }

    /// Waits until every active replica session has been dropped (during controlled shutdown).
    pub async fn wait_empty(&self) {
        loop {
            let listener = self.empty_event.listen();
            if self.active_count() == 0 {
                return;
            }
            listener.await;
        }
    }

    /// Returns whether `(cell, writer_epoch)` is still an active, un-fenced replica whose writer
    /// stream is disconnected (re-checked by the orphan drainer right before taking `<C>head`).
    ///
    /// Skips replicas already fenced by a higher `promised_epoch` (`fence_and_read`), since a
    /// legitimate replacement writer is already uploading the recovered tail (review #1550 #6508).
    pub fn is_disconnected(&self, cell: CellId, writer_epoch: u64) -> bool {
        let cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cells.get(&cell).is_some_and(|e| {
            e.promised_epoch <= writer_epoch
                && e.active
                    .as_ref()
                    .is_some_and(|a| a.writer_epoch == writer_epoch && !a.stream_connected)
        })
    }

    /// Returns `(cell, writer_epoch)` pairs whose writer stream disconnected at least `min_age`
    /// ago without dropping the replica and without being fenced by a replacement writer
    /// (candidates for orphan self-drain; review #1550 #6508).
    pub fn orphaned_since(&self, min_age: Duration) -> Vec<(CellId, u64)> {
        let now = Instant::now();
        let cells = self.cells.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (&cell, entry) in &*cells {
            if let Some(active) = &entry.active
                && entry.promised_epoch <= active.writer_epoch
                && !active.stream_connected
                && active
                    .disconnected_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= min_age)
            {
                out.push((cell, active.writer_epoch));
            }
        }
        out
    }

    fn notify_if_empty(&self, cells: &BTreeMap<CellId, CellBackup>) {
        if cells.values().all(|e| e.active.is_none()) {
            self.empty_event.notify(usize::MAX);
        }
    }

    fn pick_disk(&self) -> Result<usize, PeerWalError> {
        let mut best: Option<(usize, u64)> = None;
        for (idx, disk) in self.disks.iter().enumerate() {
            let spare = disk_spare(&disk.host_disk);
            if best.is_none_or(|(_, best_spare)| spare > best_spare) {
                best = Some((idx, spare));
            }
        }
        best.map(|(idx, _)| idx).ok_or(PeerWalError::ResourceExhausted)
    }

    fn admit_bytes(&self, disk: &HostDisk, bytes: u64) -> bool {
        disk_spare(disk) >= bytes
    }
}

fn disk_spare(disk: &HostDisk) -> u64 {
    let allowance = disk.allowance();
    let effective = match disk.cap() {
        Some(cap) => allowance.min(cap),
        None => allowance,
    };
    effective.saturating_sub(disk.cells.charged()).saturating_sub(disk.wal.get())
}

fn replica_dir(root: &Path, cell: CellId, writer_epoch: u64) -> PathBuf {
    root.join(PEER_WAL_SUBDIR)
        .join(base32_id::Padded(cell.tenant).to_string())
        .join(base32_id::Padded(cell.id).to_string())
        .join(format!("{writer_epoch:020}"))
}

/// One live bidirectional replication stream from writer `W` to a backup peer `B`.
pub trait PeerWalStream: Send + Sync {
    /// The remote peer descriptor (`epoch`, `incarnation`, `addr`) bound when the stream opened.
    fn peer(&self) -> &WalPeer;
    /// Sends one [`ReplicaRecord`] and resolves once the backup peer has written it to NVMe and
    /// ACKed.
    fn append(&self, record: Arc<ReplicaRecord>) -> BoxFuture<'static, Result<(), PeerWalError>>;
    /// Best-effort notification that segments `<= through_segment` are acknowledged in S3.
    fn trim(&self, through_segment: u64);
    /// Resolves `true` once the backup peer signals controlled shutdown (`DrainRequested`), or
    /// `false` if the stream closed without a controlled drain signal (backup crash/disconnect).
    fn drain_requested(&self) -> BoxFuture<'static, bool>;
    /// Closes the stream, optionally sending `Drop` to delete the peer's replica files.
    fn close(&self, drop_replica: bool) -> BoxFuture<'static, ()>;
}

/// Transport-agnostic client interface used by `local_cell` writers and recovery to talk to
/// remote backup peers (backed by mTLS gRPC in `cladefsd::peers`, or in-memory mocks in tests).
pub trait PeerWalClient: Send + Sync {
    /// Picks a candidate backup peer address from the live peer list, excluding addresses in
    /// `exclude` and preferring a distinct `zone` / failure domain when configured.
    fn pick_peer(&self, exclude: &[String]) -> Option<String>;
    /// Preflight check (`PeerWalCheck`, rule `check_peer_before_take`): returns `Ok(true)` iff
    /// `peer.addr` is reachable and holds `peer.incarnation`.
    fn check_peer(
        &self,
        cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<bool, PeerWalError>>;
    /// Fences `peer` at `new_epoch` and reads back all stored [`ReplicaRecord`]s.
    fn fence_and_read(
        &self,
        cell: CellId,
        new_epoch: u64,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<Vec<ReplicaRecord>, PeerWalError>>;
    /// Opens a live replication stream to `addr` for `(cell, writer_epoch)` starting after
    /// `base_commit`.
    fn open_stream(
        &self,
        cell: CellId,
        writer_epoch: u64,
        base_commit: u64,
        addr: &str,
    ) -> BoxFuture<'static, Result<Arc<dyn PeerWalStream>, PeerWalError>>;
    /// Explicitly drops the replica on `peer` after clearing/replacing `<C>head.wal_peer`.
    fn drop_replica(
        &self,
        cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<(), PeerWalError>>;
}

impl std::fmt::Debug for dyn PeerWalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerWalClient")
    }
}

/// In-process [`PeerWalClient`] backed directly by a [`PeerWalStore`] (for benchmarks and
/// single-process tests).
pub struct InProcessPeerWalClient {
    addr: String,
    store: Arc<PeerWalStore>,
}

impl InProcessPeerWalClient {
    pub fn new(addr: impl Into<String>, store: Arc<PeerWalStore>) -> Arc<Self> {
        Arc::new(Self { addr: addr.into(), store })
    }
}

struct InProcessStream {
    cell: CellId,
    peer: WalPeer,
    store: Arc<PeerWalStore>,
    drain_rx: DrainReceiver,
}

impl PeerWalStream for InProcessStream {
    fn peer(&self) -> &WalPeer {
        &self.peer
    }

    fn append(&self, record: Arc<ReplicaRecord>) -> BoxFuture<'static, Result<(), PeerWalError>> {
        let store = Arc::clone(&self.store);
        let cell = self.cell;
        let inc = self.peer.incarnation;
        let epoch = self.peer.epoch;
        Box::pin(async move { store.append(cell, inc, epoch, &record).await })
    }

    fn trim(&self, through_segment: u64) {
        let store = Arc::clone(&self.store);
        let cell = self.cell;
        let inc = self.peer.incarnation;
        let epoch = self.peer.epoch;
        drop(tokio::spawn(async move {
            // Best-effort trim in-process; already dropped/fenced replicas are a no-op.
            let _ = store.trim(cell, inc, epoch, through_segment).await;
        }));
    }

    fn drain_requested(&self) -> BoxFuture<'static, bool> {
        let rx = self.drain_rx.clone();
        Box::pin(async move { rx.wait_draining().await })
    }

    fn close(&self, drop_replica: bool) -> BoxFuture<'static, ()> {
        let store = Arc::clone(&self.store);
        let cell = self.cell;
        let inc = self.peer.incarnation;
        let epoch = self.peer.epoch;
        Box::pin(async move {
            if drop_replica {
                // Best-effort drop on stream close; already dropped/fenced replicas are a no-op.
                let _ = store.drop_replica(cell, inc, epoch).await;
            } else {
                store.mark_stream_disconnected(cell, epoch);
            }
        })
    }
}

impl PeerWalClient for InProcessPeerWalClient {
    fn pick_peer(&self, exclude: &[String]) -> Option<String> {
        (!exclude.contains(&self.addr)).then(|| self.addr.clone())
    }

    fn check_peer(
        &self,
        _cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<bool, PeerWalError>> {
        let ok = self.store.check_incarnation(peer.incarnation);
        Box::pin(async move { Ok(ok) })
    }

    fn fence_and_read(
        &self,
        cell: CellId,
        new_epoch: u64,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<Vec<ReplicaRecord>, PeerWalError>> {
        let store = Arc::clone(&self.store);
        let inc = peer.incarnation;
        Box::pin(async move { store.fence_and_read(cell, new_epoch, inc).await })
    }

    fn open_stream(
        &self,
        cell: CellId,
        writer_epoch: u64,
        base_commit: u64,
        addr: &str,
    ) -> BoxFuture<'static, Result<Arc<dyn PeerWalStream>, PeerWalError>> {
        let store = Arc::clone(&self.store);
        let addr = addr.to_owned();
        Box::pin(async move {
            let drain_rx = store.open_replica(cell, writer_epoch, base_commit).await?;
            let peer = WalPeer { epoch: writer_epoch, incarnation: store.incarnation(), addr };
            Ok(Arc::new(InProcessStream { cell, peer, store, drain_rx }) as Arc<dyn PeerWalStream>)
        })
    }

    fn drop_replica(
        &self,
        cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<(), PeerWalError>> {
        let store = Arc::clone(&self.store);
        let inc = peer.incarnation;
        let epoch = peer.epoch;
        Box::pin(async move { store.drop_replica(cell, inc, epoch).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bucket_cell::host_disk::HostDisk;

    fn sample_record(commit_seq: u64, segment: u64) -> ReplicaRecord {
        ReplicaRecord {
            commit_seq,
            segment,
            log_header: vec![0x11; crate::wal::LOG_RECORDS as usize],
            framed_record: vec![0x22; 128],
            own_extents: vec![(7, vec![0x33; 64])],
            completes_commit: true,
        }
    }

    #[test]
    fn frame_encode_decode_roundtrip_and_hostile_bounds() {
        let rec = sample_record(1, 0);
        let buf = encode_frame(&rec).unwrap();
        assert_eq!(buf.bytes().len() % (DIRECT_BLOCK as usize), 0);
        let decoded = decode_frames(buf.bytes()).unwrap();
        assert_eq!(decoded, vec![rec.clone()]);

        // Unaligned bytes rejected.
        assert!(decode_frames(&buf.bytes()[..buf.bytes().len() - 1]).is_err());

        // Corrupt magic rejected.
        let mut bad_magic = buf.bytes().to_vec();
        bad_magic[0] ^= 0xff;
        assert!(decode_frames(&bad_magic).is_err());

        // Corrupt CRC rejected.
        let mut bad_crc = buf.bytes().to_vec();
        bad_crc[FRAME_HEADER_LEN] ^= 0x01;
        assert!(decode_frames(&bad_crc).is_err());

        // Invalid record bounds rejected.
        let mut zero_commit = rec.clone();
        zero_commit.commit_seq = 0;
        assert!(encode_frame(&zero_commit).is_err());

        let mut bad_hdr = rec.clone();
        bad_hdr.log_header = vec![1, 2, 3];
        assert!(encode_frame(&bad_hdr).is_err());

        let mut empty_rec = rec;
        empty_rec.framed_record.clear();
        assert!(encode_frame(&empty_rec).is_err());
    }

    #[test]
    fn store_enforces_incarnation_open_epoch_fence_trim_and_wipe_on_restart() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().to_path_buf();
            let host_disk = host_fs::blocking_async(move || HostDisk::of(&path)).await.unwrap();
            let disk = PeerWalDisk { root: tmp.path().to_path_buf(), host_disk: host_disk.clone() };
            let store = PeerWalStore::open(vec![disk.clone()]).await.unwrap();
            let inc1 = store.incarnation();
            let cell = CellId { tenant: 1, id: 42 };

            // Open epoch 2 and append two segments.
            let drain_rx = store.open_replica(cell, 2, 0).await.unwrap();
            assert!(!drain_rx.is_draining());
            let r1 = sample_record(1, 0);
            let r2 = sample_record(2, 1);
            store.append(cell, inc1, 2, &r1).await.unwrap();
            store.append(cell, inc1, 2, &r2).await.unwrap();
            assert!(host_disk.wal.get() >= 2 * DIRECT_BLOCK);

            // Rule `open_checks_epoch`: zombie epoch 1 refused and cannot clobber epoch 2!
            assert_eq!(
                store.open_replica(cell, 1, 0).await.unwrap_err(),
                PeerWalError::Fenced { writer_epoch: 1, promised_epoch: 2 }
            );
            // Wrong incarnation refused.
            let mut wrong_inc = inc1;
            wrong_inc[15] ^= 1;
            assert_eq!(
                store.append(cell, wrong_inc, 2, &r1).await.unwrap_err(),
                PeerWalError::WrongIncarnation
            );

            // Trim segment 0 frees its bytes.
            let before_trim = host_disk.wal.get();
            store.trim(cell, inc1, 2, 0).await.unwrap();
            assert!(host_disk.wal.get() < before_trim);

            // Controlled drain notifies active stream and rejects new opens.
            store.start_drain();
            assert!(drain_rx.wait_draining().await);
            assert!(drain_rx.is_draining());
            assert_eq!(
                store.open_replica(CellId { tenant: 1, id: 99 }, 1, 0).await.unwrap_err(),
                PeerWalError::Draining
            );

            // Fence & read at epoch 3 returns remaining segment 1 and fences zombie epoch 2!
            let recovered = store.fence_and_read(cell, 3, inc1).await.unwrap();
            assert_eq!(recovered, vec![r2]);
            assert_eq!(
                store.append(cell, inc1, 2, &sample_record(3, 1)).await.unwrap_err(),
                PeerWalError::Fenced { writer_epoch: 2, promised_epoch: 3 }
            );

            // Drop releases all disk charges.
            store.drop_replica(cell, inc1, 2).await.unwrap();
            assert_eq!(host_disk.wal.get(), 0);
            assert_eq!(store.active_count(), 0);

            // Process restart wipes peer-wal and mints a fresh incarnation.
            drop(store);
            let store2 = PeerWalStore::open(vec![disk]).await.unwrap();
            assert_ne!(store2.incarnation(), inc1);
            assert!(!store2.check_incarnation(inc1));
        });
    }

    #[test]
    fn concurrent_append_and_fence_is_linearizable() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().to_path_buf();
            let host_disk = host_fs::blocking_async(move || HostDisk::of(&path)).await.unwrap();
            let disk = PeerWalDisk { root: tmp.path().to_path_buf(), host_disk };
            let store = PeerWalStore::open(vec![disk]).await.unwrap();
            let inc = store.incarnation();

            for trial in 0..16u64 {
                let cell = CellId { tenant: 2, id: 100 + trial };
                let _rx = store.open_replica(cell, 1, 0).await.unwrap();
                // Pre-create segment 0 on even trials to test existing-segment race; leave empty on
                // odd trials to test new-segment race (review #1540 #6485).
                if trial % 2 == 0 {
                    store.append(cell, inc, 1, &sample_record(1, 0)).await.unwrap();
                }
                let r_race = sample_record(2, 0);
                let (app_res, rec_res) = tokio::join!(
                    store.append(cell, inc, 1, &r_race),
                    store.fence_and_read(cell, 2, inc),
                );
                let recovered = rec_res.expect("fence_and_read must never fail on unwritten zeros");
                if app_res.is_ok() {
                    assert!(
                        recovered.iter().any(|r| r.commit_seq == 2),
                        "trial {trial}: append returned Ok(()) yet fence_and_read missed commit 2"
                    );
                } else {
                    assert!(matches!(app_res, Err(PeerWalError::Fenced { .. })));
                }
            }
        });
    }

    #[test]
    fn orphaned_since_skips_fenced_replica() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().to_path_buf();
            let host_disk = host_fs::blocking_async(move || HostDisk::of(&path)).await.unwrap();
            let disk = PeerWalDisk { root: tmp.path().to_path_buf(), host_disk };
            let store = PeerWalStore::open(vec![disk]).await.unwrap();
            let inc = store.incarnation();
            let cell = CellId { tenant: 3, id: 77 };

            let _rx = store.open_replica(cell, 1, 0).await.unwrap();
            store.append(cell, inc, 1, &sample_record(1, 0)).await.unwrap();
            store.mark_stream_disconnected(cell, 1);

            assert!(store.is_disconnected(cell, 1));
            assert_eq!(store.orphaned_since(Duration::ZERO), vec![(cell, 1)]);

            // Once a replacement writer fences at epoch 2, the orphan drainer must skip this
            // replica so it never fences the recovering taker (review #1550 #6508).
            let _ = store.fence_and_read(cell, 2, inc).await.unwrap();
            assert!(!store.is_disconnected(cell, 1));
            assert!(store.orphaned_since(Duration::ZERO).is_empty());
        });
    }

    #[test]
    fn replica_record_bincode_bytes_matches_legacy_vec_wire_format() {
        #[derive(Serialize)]
        struct LegacyReplicaRecord {
            commit_seq: u64,
            segment: u64,
            log_header: Vec<u8>,
            framed_record: Vec<u8>,
            own_extents: Vec<(u64, Vec<u8>)>,
            completes_commit: bool,
        }
        let rec = sample_record(42, 3);
        let legacy = LegacyReplicaRecord {
            commit_seq: rec.commit_seq,
            segment: rec.segment,
            log_header: rec.log_header.clone(),
            framed_record: rec.framed_record.clone(),
            own_extents: rec.own_extents.clone(),
            completes_commit: rec.completes_commit,
        };
        let fast_bytes = bincode::serialize(&rec).unwrap();
        let legacy_bytes = bincode::serialize(&legacy).unwrap();
        assert_eq!(fast_bytes, legacy_bytes);
        let decoded: ReplicaRecord = bincode::deserialize(&legacy_bytes).unwrap();
        assert_eq!(decoded, rec);
    }
}
