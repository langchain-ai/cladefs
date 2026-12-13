// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-shared POSIX WAL engine (`Fsync::Wal`, board 16717).
//!
//! Multiplexes durable commits from all `Fsync::Wal` cells on a host into a single directory
//! (local NVMe or an attached zonal EBS / Hyperdisk / Kubernetes StatefulSet CSI PVC):
//! - Persistent RFC 9562 UUIDv7 identity in `wal.sb`, protected against concurrent opens by
//!   `wal.lock` (`flock`).
//! - RocksDB `WriteThread`-style leader-election group commit: concurrent cell commits enqueue
//!   their already-encrypted records while the current leader's single 4 KiB-aligned `pwrite` +
//!   `fdatasync` is in flight, then drain together in the very next batch.
//! - Automatic segment rolling with [`format::PredecessorInfo`] continuity, multi-part chunking
//!   for large commits, and FIFO segment reclamation once all cells in a closed segment are
//!   acknowledged in cold object storage.
//! - [`WalHeadController`]: race-free 4-state (`Detached / Attaching / Attached / Detaching`)
//!   per-cell controller coordinating `Writer::set_wal(Some(wal_id))` before acking WAL commits
//!   and clearing `Record::wal = None` as soon as cold uploads catch up or on clean close.

pub mod format;
pub mod io;

pub use format::{
    DEFAULT_SEGMENT_BYTES, FORMAT, FormatError, MAX_SEGMENT_BYTES, MIN_SEGMENT_BYTES,
    WalCommitPayload,
};
pub use io::{MemWalStore, OsWalStore, WalSegmentFile, WalStore};

use crate::untrusted::Cursor;
use bucket_cell::Bucket;
use bucket_cell::layout::{self, CellId, format_wal_uuid, new_wal_uuid_v7};
use bucket_cell::writer::Writer;
use event_listener::Event;
use extent_frame::Keys;
use extent_keys::{KeyId, Salt, Secret};
use format::{
    BATCH_HEADER_LEN, BatchHeader, ChunkKind, ENTRY_HEADER_LEN, EntryWire, MAX_BATCH_FRAME_BYTES,
    MAX_CHUNK_PLAINTEXT_BYTES, PredecessorInfo, SECTOR_SIZE, SegmentHeader, Superblock,
    align_up_sector, encode_batch_frame_aligned, open_entry_chunk, scan_batch_frame_meta,
    seal_entry_chunks_owned, seal_reset_entry, validate_segment_bytes,
};
use futures::channel::oneshot;
use futures::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Maximum single chunk plaintext size (1 MiB, clamped further to `MAX_CHUNK_PLAINTEXT_BYTES` and
/// segment size).
const MAX_CHUNK_BYTES: usize = 1 << 20;

/// Chunk size (1 MiB = 256 sectors) used when probing past the stopped tail of the final WAL
/// segment for interior frame corruption (review 916 #5363).
const TAIL_PROBE_CHUNK_BYTES: usize = 1 << 20;

/// Returns whether `err` represents an out-of-space filesystem error (`ENOSPC`, `EDQUOT`, or
/// `ErrorKind::StorageFull`), allowing a full WAL volume to boot into drain-only mode until
/// recovered segments are reclaimed (review 916 #5356).
fn is_space_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    matches!(err.raw_os_error(), Some(code) if code == libc::ENOSPC || code == libc::EDQUOT)
}

/// Configuration options for opening a [`PosixWal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalOptions {
    /// Fixed pre-extended size of each segment file (multiple of 4 KiB).
    pub segment_bytes: u64,
    /// Number of spare pre-allocated segment files maintained for fast rolls.
    pub preallocate_segments: usize,
    /// Optional soft cap on total bytes retained in the host-shared POSIX WAL (`>= segment_bytes`).
    /// When set, new WAL commits reserve space in [`PosixWal::reserve_budget`] and proactively nudge
    /// pinning cells' cold uploaders once live WAL usage reaches `max_bytes`.
    pub max_bytes: Option<u64>,
}

impl Default for WalOptions {
    fn default() -> Self {
        Self { segment_bytes: DEFAULT_SEGMENT_BYTES, preallocate_segments: 2, max_bytes: None }
    }
}

/// Errors returned by [`PosixWal`] operations.
#[derive(Clone, Debug, thiserror::Error)]
pub enum WalError {
    #[error("local wal I/O error: {0}")]
    Io(Arc<std::io::Error>),
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error("local wal is closed")]
    Closed,
    #[error("local wal sync failed: {0}")]
    Sync(String),
}

impl From<std::io::Error> for WalError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(Arc::new(err))
    }
}

impl WalError {
    /// Converts `self` into an `anyhow::Error` whose cause chain preserves the underlying
    /// `std::io::Error` (and its raw OS errno such as `ENOSPC`/`EDQUOT`/`EROFS`/`EIO`) across
    /// group-commit fanout for guest errno mapping (review 899 #5298).
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Io(arc) => {
                let io_err = match Arc::try_unwrap(arc) {
                    Ok(err) => err,
                    Err(shared) => match shared.raw_os_error() {
                        Some(code) => std::io::Error::from_raw_os_error(code),
                        None => std::io::Error::new(shared.kind(), shared.to_string()),
                    },
                };
                anyhow::Error::new(io_err).context("POSIX WAL append failed")
            }
            other => anyhow::Error::new(other),
        }
    }
}

/// On-disk byte location of one encrypted [`EntryWire`] part indexed during startup/reattach scan
/// or live append without retaining ciphertext payloads in RAM (review 899 #5294, review 916
/// #5348, #5351).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredPart {
    pub seg_seq: u64,
    pub entry_offset: u64,
    pub entry_len: usize,
    pub commit_seq: u64,
    pub kind: ChunkKind,
    pub part_idx: u32,
    pub key_id: KeyId,
    pub salt: Salt,
}

/// Lightweight index of one complete (single-part, multi-part, or streamed) encrypted WAL commit
/// recovered during startup/reattach scan. Payloads are read and decrypted on demand via
/// [`RecoveredReader`] so startup memory stays bounded regardless of WAL backlog size.
#[derive(Clone, Debug)]
pub struct RecoveredEntry {
    pub cell: CellId,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub key_id: KeyId,
    /// True when `parts` are individual [`ChunkKind::StreamPart`] (`ExtentSlice`) records followed
    /// by a final [`ChunkKind::StreamEnd`] (`CommitTail`) record (review 899 #5299).
    pub streamed: bool,
    pub parts: Vec<RecoveredPart>,
}

/// On-demand bounded reader for decrypting [`RecoveredEntry`] parts one segment at a time
/// (caching at most one open segment handle while replaying a cell; review 899 #5294).
pub struct RecoveredReader<'a> {
    wal: &'a PosixWal,
    cached_seg: Option<(u64, Arc<dyn WalSegmentFile>)>,
}

impl<'a> RecoveredReader<'a> {
    async fn segment(&mut self, seq: u64) -> Result<Arc<dyn WalSegmentFile>, WalError> {
        if let Some((cached_seq, seg)) = &self.cached_seg
            && *cached_seq == seq
        {
            return Ok(Arc::clone(seg));
        }
        let seg = self.wal.store.open_segment(seq, self.wal.segment_bytes).await?;
        self.cached_seg = Some((seq, Arc::clone(&seg)));
        Ok(seg)
    }

    async fn read_entry_wire(&mut self, part: &RecoveredPart) -> Result<EntryWire, WalError> {
        let seg = self.segment(part.seg_seq).await?;
        let raw = seg.read_range(part.entry_offset, part.entry_len).await?;
        let mut cur = Cursor::new(&raw);
        let entry = EntryWire::decode_from(&mut cur)?;
        if !cur.is_empty() {
            return Err(FormatError::Corrupt(format!(
                "trailing {} bytes reading WAL part at seg {} offset {}",
                cur.rest().len(),
                part.seg_seq,
                part.entry_offset
            ))
            .into());
        }
        Ok(entry)
    }

    /// Verifies the AES-256-GCM tag of a [`ChunkKind::Reset`] attachment boundary under `keys`.
    pub async fn verify_reset(
        &mut self,
        reset: &RecoveredPart,
        keys: &(dyn Keys + Sync),
    ) -> Result<(), WalError> {
        let entry = self.read_entry_wire(reset).await?;
        if entry.kind != ChunkKind::Reset {
            return Err(FormatError::Corrupt(format!(
                "expected Reset entry, found {:?}",
                entry.kind
            ))
            .into());
        }
        let dek = keys.dek(entry.key_id).ok_or_else(|| {
            FormatError::Unauthentic(format!(
                "missing DEK {:?} for cell {} WAL reset {}",
                entry.key_id, entry.cell, entry.commit_seq
            ))
        })?;
        let plain = open_entry_chunk(self.wal.wal_id, &entry, dek)?;
        if !plain.is_empty() {
            return Err(FormatError::Corrupt("non-empty decrypted Reset payload".into()).into());
        }
        Ok(())
    }

    /// Reads, decrypts, and deserializes a single [`ChunkKind::StreamPart`] or
    /// [`ChunkKind::StreamEnd`] record on demand.
    pub async fn decrypt_stream_part(
        &mut self,
        part: &RecoveredPart,
        keys: &(dyn Keys + Sync),
    ) -> Result<WalCommitPayload, WalError> {
        let entry = self.read_entry_wire(part).await?;
        let dek = keys.dek(entry.key_id).ok_or_else(|| {
            FormatError::Unauthentic(format!(
                "missing DEK {:?} for cell {} WAL stream commit {} part {}",
                entry.key_id, entry.cell, entry.commit_seq, entry.part_idx
            ))
        })?;
        let plain = open_entry_chunk(self.wal.wal_id, &entry, dek)?;
        Ok(WalCommitPayload::decode(&plain)?)
    }

    /// Reads, decrypts, reassembles, and deserializes a non-streamed (`Full` or `First..Last`)
    /// [`RecoveredEntry`].
    pub async fn decrypt_entry(
        &mut self,
        entry: &RecoveredEntry,
        keys: &(dyn Keys + Sync),
    ) -> Result<WalCommitPayload, WalError> {
        if entry.streamed {
            return Err(FormatError::Corrupt(format!(
                "cannot decrypt streamed WAL commit {} as monolithic entry",
                entry.commit_seq
            ))
            .into());
        }
        let dek = keys.dek(entry.key_id).ok_or_else(|| {
            FormatError::Unauthentic(format!(
                "missing DEK {:?} for cell {} WAL commit {}",
                entry.key_id, entry.cell, entry.commit_seq
            ))
        })?;
        let mut plaintext = Vec::new();
        for part in &entry.parts {
            let wire = self.read_entry_wire(part).await?;
            let chunk = open_entry_chunk(self.wal.wal_id, &wire, dek)?;
            plaintext.extend_from_slice(&chunk);
        }
        Ok(WalCommitPayload::decode(&plaintext)?)
    }
}

/// Type-erased async [`WalStore`] object so [`PosixWal`] has no generic parameter.
trait ErasedWalStore: Send + Sync {
    fn list_segments(&self) -> BoxFuture<'_, std::io::Result<Vec<u64>>>;
    fn open_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
    ) -> BoxFuture<'_, std::io::Result<Arc<dyn WalSegmentFile>>>;
    fn create_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        header: SegmentHeader,
    ) -> BoxFuture<'_, std::io::Result<Arc<dyn WalSegmentFile>>>;
    fn recycle_or_remove_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, std::io::Result<()>>;
    fn replenish_spares(
        &self,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, std::io::Result<()>>;
}

struct StoreAdapter<S: WalStore>(S);

impl<S: WalStore> ErasedWalStore for StoreAdapter<S> {
    fn list_segments(&self) -> BoxFuture<'_, std::io::Result<Vec<u64>>> {
        self.0.list_segments()
    }

    fn open_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
    ) -> BoxFuture<'_, std::io::Result<Arc<dyn WalSegmentFile>>> {
        Box::pin(async move {
            let seg = self.0.open_segment(seq, segment_bytes).await?;
            Ok(seg as Arc<dyn WalSegmentFile>)
        })
    }

    fn create_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        header: SegmentHeader,
    ) -> BoxFuture<'_, std::io::Result<Arc<dyn WalSegmentFile>>> {
        Box::pin(async move {
            let seg = self.0.create_segment(seq, segment_bytes, header).await?;
            Ok(seg as Arc<dyn WalSegmentFile>)
        })
    }

    fn recycle_or_remove_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, std::io::Result<()>> {
        self.0.recycle_or_remove_segment(seq, segment_bytes, target_spares)
    }

    fn replenish_spares(
        &self,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, std::io::Result<()>> {
        self.0.replenish_spares(segment_bytes, target_spares)
    }
}

/// One commit to append to [`PosixWal`], encrypted with the cell's DEK before queueing.
pub struct WalAppendItem<'a> {
    pub cell: CellId,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub dek: &'a Secret,
    pub key_id: KeyId,
    pub payload: &'a WalCommitPayload,
}

/// Default aggregate in-flight WAL payload memory cap across all submitting cells on one host
/// (16 MiB; review 1031 #5656).
pub const DEFAULT_MAX_INFLIGHT_MEM_BYTES: u64 = 16 << 20;

/// Admission permit bounding aggregate in-flight WAL payloads across submitting cells and charging
/// those bytes against the host's [`crate::hot_budget::HotBudget`] until the WAL write completes
/// or drops (review 1031 #5656).
pub(crate) struct WalMemPermit {
    sem: tokio::sync::OwnedSemaphorePermit,
    budget: crate::hot_budget::HotBudgetGuard,
}

impl WalMemPermit {
    pub(crate) fn merge(&mut self, other: Self) {
        self.sem.merge(other.sem);
        self.budget.merge(other.budget);
    }
}

struct PendingAppend {
    entries: Vec<EntryWire>,
    done: oneshot::Sender<Result<(), WalError>>,
    _mem: WalMemPermit,
}

struct QueueState {
    leader_active: bool,
    closed: bool,
    pending: Vec<PendingAppend>,
}

struct ClosedSegment {
    seq: u64,
    cells_max_commit: HashMap<CellId, u64>,
}

struct ActiveWriterState {
    active_seq: u64,
    /// Active segment handle; `None` only when opening a full volume with existing backlog deferred
    /// allocating `active_seq` until startup draining reclaims disk space (review 916 #5356).
    active_file: Option<Arc<dyn WalSegmentFile>>,
    /// Predecessor info used when lazily creating `active_seq` from deferred-active mode.
    pending_pred: PredecessorInfo,
    active_sector: u64,
    active_last_crc: u32,
    active_cells_max: HashMap<CellId, u64>,
    next_batch_seq: u64,
    /// Set if a previous `write_aligned`, `sync_data`, or `roll_segment` failed so the next batch
    /// rolls to a fresh segment instead of reusing a potentially dirty or already-sealed
    /// predecessor (RocksDB `seen_file_writer_error_`, review 916 #5346).
    roll_on_next: bool,
}

struct WalMetaState {
    active_seq: u64,
    /// True once `active_seq` has been durably published on disk (review 932 #5400). While false
    /// (startup before allocating `next_seq`, or deferred-active drain mode under ENOSPC),
    /// `reclaim_eligible_segments` preserves at least one closed segment as a durable on-disk
    /// sentinel so `next_seq` never resets to 1 across empty-directory crashes.
    has_active_segment: bool,
    /// Synced payload bytes written beyond sector 0 in the active segment (`(active_sector - 1) *
    /// SECTOR_SIZE`), used together with `closed_segments` for [`PosixWal::budget_used_bytes`].
    active_used_bytes: u64,
    closed_segments: VecDeque<ClosedSegment>,
    released_cells: HashMap<CellId, u64>,
    /// Per-cell recovered + live un-released commits indexed by `commit_seq` in $O(\log N)$
    /// ascending order (review 916 #5351, #5355).
    recovered: HashMap<CellId, BTreeMap<u64, RecoveredEntry>>,
    /// O(1)-maintained sum of `part.entry_len` across `recovered[cell]` for fair-share admission
    /// without linearly scanning `recovered` under `self.meta` (board 17272).
    cell_live_bytes: HashMap<CellId, u64>,
    recovered_resets: HashMap<CellId, RecoveredPart>,
    /// Live multi-part / streamed partials accumulated across synced batches before `Last` /
    /// `StreamEnd` (review 916 #5351).
    live_partials: BTreeMap<(CellId, u64, u64), PartialMulti>,
    /// Statistics for observability and tests.
    total_batches_synced: u64,
    total_entries_synced: u64,
    /// Bytes reserved by in-flight pre-append [`WalReservation`]s (board 17272).
    reserved_bytes: u64,
    /// Per-cell reserved bytes for fair-share admission under WAL pressure.
    cell_reserved: HashMap<CellId, u64>,
    /// Per-cell count of callers currently waiting in [`PosixWal::reserve_budget`], used so
    /// high-usage borrowers yield above the soft pressure watermark to waiting cells below their
    /// fair share.
    waiting_cells: HashMap<CellId, usize>,
}

/// Cancellation-safe RAII reservation of physical POSIX WAL bytes acquired before appending
/// (board 17272). Dropping the guard returns any reserved bytes and wakes waiting callers.
pub struct WalReservation {
    wal: Arc<PosixWal>,
    cell: CellId,
    bytes: u64,
}

impl WalReservation {
    /// Bytes reserved by this handle.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for WalReservation {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        {
            let mut meta = self.wal.meta.lock().unwrap();
            meta.reserved_bytes = meta.reserved_bytes.saturating_sub(self.bytes);
            if let Some(cell_res) = meta.cell_reserved.get_mut(&self.cell) {
                *cell_res = cell_res.saturating_sub(self.bytes);
                if *cell_res == 0 {
                    meta.cell_reserved.remove(&self.cell);
                }
            }
        }
        self.wal.space_notify.notify(usize::MAX);
    }
}

impl WalMetaState {
    fn budget_used_bytes(&self, segment_bytes: u64) -> u64 {
        (self.closed_segments.len() as u64)
            .saturating_mul(segment_bytes)
            .saturating_add(self.active_used_bytes)
    }

    fn effective_used_bytes(&self, segment_bytes: u64) -> u64 {
        self.budget_used_bytes(segment_bytes).saturating_add(self.reserved_bytes)
    }

    /// O(1) unreleased + reserved bytes attributed to `cell` for fair-share admission.
    fn cell_usage_bytes(&self, cell: CellId) -> u64 {
        let live = self.cell_live_bytes.get(&cell).copied().unwrap_or(0);
        let reserved = self.cell_reserved.get(&cell).copied().unwrap_or(0);
        live.saturating_add(reserved)
    }

    fn active_cell_count(&self) -> usize {
        let mut cells = BTreeSet::new();
        cells.extend(self.recovered.keys().copied());
        cells.extend(self.cell_reserved.keys().copied());
        cells.extend(self.waiting_cells.keys().copied());
        cells.len().max(1)
    }
}

type FlushWaker = Arc<dyn Fn() + Send + Sync>;

/// RAII handle unregistering a cell's cold-upload flush waker from [`PosixWal`] on drop.
pub struct WalFlushRegistration {
    wal: std::sync::Weak<PosixWal>,
    cell: CellId,
    id: u64,
}

impl Drop for WalFlushRegistration {
    fn drop(&mut self) {
        if let Some(wal) = self.wal.upgrade()
            && let Ok(mut wakers) = wal.flush_wakers.lock()
            && wakers.get(&self.cell).is_some_and(|(id, _)| *id == self.id)
        {
            wakers.remove(&self.cell);
        }
    }
}

/// Host-shared POSIX WAL multiplexing all `Fsync::Wal` cells into one volume.
pub struct PosixWal {
    wal_id: [u8; 16],
    segment_bytes: u64,
    preallocate_segments: usize,
    max_bytes: Option<u64>,
    max_chunk_bytes: usize,
    /// Highest segment sequence number scanned at open (`0` if fresh), bounding startup discard so
    /// delayed drainers never release live post-boot rolled segments (review 899 #5290).
    recovered_max_seg_seq: u64,
    store: Arc<dyn ErasedWalStore>,
    queue: Mutex<QueueState>,
    active: tokio::sync::Mutex<ActiveWriterState>,
    /// Serializes FIFO closed-segment reclamation so concurrent releases never unlink segments out
    /// of order or skip past a failed removal (review 899 #5286).
    reclaim_lock: tokio::sync::Mutex<()>,
    meta: Mutex<WalMetaState>,
    /// Per-cell cold-upload flush wakers invoked when the WAL approaches or reaches `max_bytes`.
    flush_wakers: Mutex<HashMap<CellId, (u64, FlushWaker)>>,
    next_waker_id: std::sync::atomic::AtomicU64,
    /// Wakes callers waiting in [`PosixWal::reserve_budget`] when segments reclaim, reservations
    /// drop, or WAL closes.
    space_notify: Event,
    /// Aggregate in-flight payload memory admission semaphore (in `SECTOR_SIZE` units) bounding
    /// queued WAL frames/entries across concurrent cells under disk stall (review 1031 #5656).
    inflight_mem: Arc<tokio::sync::Semaphore>,
    max_inflight_units: u32,
    /// Host memory budget charged while WAL frames/entries are built and queued in memory.
    hot_budget: Arc<crate::hot_budget::HotBudget>,
}

impl std::fmt::Debug for PosixWal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PosixWal")
            .field("wal_id", &format_wal_uuid(self.wal_id))
            .field("segment_bytes", &self.segment_bytes)
            .finish_non_exhaustive()
    }
}

impl PosixWal {
    /// Opens or initializes a real POSIX WAL directory at `dir` (acquiring `wal.lock`).
    pub async fn open(dir: impl AsRef<Path>, options: WalOptions) -> Result<Arc<Self>, WalError> {
        let store = OsWalStore::open(dir).await?;
        Self::open_with_store(store, options).await
    }

    /// Opens or initializes a real POSIX WAL directory at `dir`, charging in-flight queued frames
    /// and payloads against `host`'s memory budget (review 1031 #5656).
    pub async fn open_on(
        host: &crate::Host,
        dir: impl AsRef<Path>,
        options: WalOptions,
    ) -> Result<Arc<Self>, WalError> {
        let store = OsWalStore::open(dir).await?;
        Self::open_with_store_on(host, store, options).await
    }

    /// Opens or initializes a [`PosixWal`] over any async [`WalStore`] (e.g. [`MemWalStore`]).
    pub async fn open_with_store<S: WalStore + 'static>(
        store: S,
        options: WalOptions,
    ) -> Result<Arc<Self>, WalError> {
        #[cfg(not(madsim))]
        let budget = Arc::clone(&crate::Host::process().hot_budget);
        #[cfg(madsim)]
        let budget = crate::hot_budget::HotBudget::new();
        Self::open_with_store_budget(store, options, budget, DEFAULT_MAX_INFLIGHT_MEM_BYTES).await
    }

    /// Opens or initializes a [`PosixWal`] over `store`, charging in-flight queued frames and
    /// payloads against `host`'s memory budget (review 1031 #5656).
    pub async fn open_with_store_on<S: WalStore + 'static>(
        host: &crate::Host,
        store: S,
        options: WalOptions,
    ) -> Result<Arc<Self>, WalError> {
        Self::open_with_store_budget(
            store,
            options,
            Arc::clone(&host.hot_budget),
            DEFAULT_MAX_INFLIGHT_MEM_BYTES,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn open_with_store_on_cap<S: WalStore + 'static>(
        host: &crate::Host,
        store: S,
        options: WalOptions,
        max_inflight_mem_bytes: u64,
    ) -> Result<Arc<Self>, WalError> {
        Self::open_with_store_budget(
            store,
            options,
            Arc::clone(&host.hot_budget),
            max_inflight_mem_bytes,
        )
        .await
    }

    async fn open_with_store_budget<S: WalStore + 'static>(
        store: S,
        options: WalOptions,
        hot_budget: Arc<crate::hot_budget::HotBudget>,
        max_inflight_mem_bytes: u64,
    ) -> Result<Arc<Self>, WalError> {
        validate_segment_bytes(options.segment_bytes)?;
        let requested_seg_bytes = options.segment_bytes;
        let (sb, created_fresh) = store
            .load_or_create_superblock(Box::new(move || {
                Superblock::new(new_wal_uuid_v7(), requested_seg_bytes)
            }))
            .await?;
        let segment_bytes = sb.segment_bytes;
        if let Some(max_bytes) = options.max_bytes
            && max_bytes < segment_bytes
        {
            return Err(FormatError::Corrupt(format!(
                "WAL max_bytes {max_bytes} must be >= segment_bytes {segment_bytes}"
            ))
            .into());
        }
        let max_segments = options
            .max_bytes
            .map(|m| usize::try_from(m / segment_bytes).unwrap_or(usize::MAX).max(1));
        let preallocate_segments = match max_segments {
            Some(max_segs) => options.preallocate_segments.min(max_segs.saturating_sub(1)),
            None => options.preallocate_segments,
        };
        let max_single_payload = (segment_bytes as usize)
            .checked_sub(SECTOR_SIZE + BATCH_HEADER_LEN + ENTRY_HEADER_LEN)
            .ok_or_else(|| FormatError::Corrupt("segment_bytes too small for any entry".into()))?;
        let max_chunk_bytes =
            max_single_payload.min(MAX_CHUNK_BYTES).min(MAX_CHUNK_PLAINTEXT_BYTES);
        let store: Arc<dyn ErasedWalStore> = Arc::new(StoreAdapter(store));

        // Scan any pre-existing segments and validate predecessor continuity.
        let scanned = scan_segments(&*store, sb).await?;
        let has_existing_segments = scanned.is_some();
        let (
            recovered_max_seg_seq,
            next_seq,
            pred,
            next_batch_seq,
            closed_segments,
            recovered,
            recovered_resets,
        ) = match scanned {
            Some(s) => (
                s.last_seq,
                s.last_seq.saturating_add(1),
                PredecessorInfo {
                    seq: s.last_seq,
                    end_sector: s.last_end_sector,
                    last_crc: s.last_crc,
                },
                s.last_batch_seq.saturating_add(1),
                s.closed_segments,
                s.recovered,
                s.recovered_resets,
            ),
            None => (
                0,
                1,
                PredecessorInfo::default(),
                1,
                VecDeque::new(),
                HashMap::new(),
                HashMap::new(),
            ),
        };

        let recovered_cell_count =
            recovered.keys().chain(recovered_resets.keys()).copied().collect::<BTreeSet<_>>().len();
        let closed_count = closed_segments.len();

        let max_inflight_units =
            u32::try_from(max_inflight_mem_bytes.div_ceil(SECTOR_SIZE as u64).max(1))
                .unwrap_or(u32::MAX);
        let wal = Arc::new(Self {
            wal_id: sb.wal_id,
            segment_bytes,
            preallocate_segments,
            max_bytes: options.max_bytes,
            max_chunk_bytes,
            recovered_max_seg_seq,
            store,
            queue: Mutex::new(QueueState {
                leader_active: false,
                closed: false,
                pending: Vec::new(),
            }),
            active: tokio::sync::Mutex::new(ActiveWriterState {
                active_seq: next_seq,
                active_file: None,
                pending_pred: pred,
                active_sector: 1,
                active_last_crc: 0,
                active_cells_max: HashMap::new(),
                next_batch_seq,
                roll_on_next: false,
            }),
            reclaim_lock: tokio::sync::Mutex::new(()),
            meta: Mutex::new(WalMetaState {
                active_seq: next_seq,
                has_active_segment: false,
                active_used_bytes: 0,
                closed_segments,
                released_cells: HashMap::new(),
                cell_live_bytes: recovered
                    .iter()
                    .filter_map(|(&cell, entries)| {
                        let bytes = entries.values().fold(0u64, |acc, entry| {
                            acc.saturating_add(recovered_entry_bytes(entry))
                        });
                        (bytes > 0).then_some((cell, bytes))
                    })
                    .collect(),
                recovered,
                recovered_resets,
                live_partials: BTreeMap::new(),
                total_batches_synced: 0,
                total_entries_synced: 0,
                reserved_bytes: 0,
                cell_reserved: HashMap::new(),
                waiting_cells: HashMap::new(),
            }),
            flush_wakers: Mutex::new(HashMap::new()),
            next_waker_id: std::sync::atomic::AtomicU64::new(1),
            space_notify: Event::new(),
            inflight_mem: Arc::new(tokio::sync::Semaphore::new(max_inflight_units as usize)),
            max_inflight_units,
            hot_budget,
        });
        // Reclaim empty closed segments from prior idle boots BEFORE allocating a new active
        // segment so a full volume can free empty segments first (review 899 #5295, review 916
        // #5356), while preserving the newest segment as a durable sentinel until `next_seq` is
        // published (review 932 #5400).
        wal.reclaim_eligible_segments().await;

        let mut published_active = false;
        {
            let mut st = wal.active.lock().await;
            match wal.ensure_active_segment(&mut st).await {
                Ok(created) => published_active = created,
                Err(WalError::Io(ref io_err))
                    if has_existing_segments && is_space_error(io_err) =>
                {
                    // Full WAL volume with un-reclaimed recovery backlog: boot in deferred-active
                    // mode so the startup drainer can upload recovered cells and free closed
                    // segments before the first live append allocates `next_seq` (review 916 #5356).
                    log::warn!(
                        "cladefs: POSIX WAL {} volume full while allocating segment {next_seq} \
                         ({io_err}); deferring active segment creation until backlog drains",
                        format_wal_uuid(sb.wal_id)
                    );
                }
                Err(err) => return Err(err),
            }
        }
        if published_active {
            // Now that `next_seq` is durably published on disk, reclaim the old empty sentinel
            // segment from the prior boot (review 899 #5295, review 932 #5400).
            wal.reclaim_eligible_segments().await;
        }
        let spare_target = wal.effective_spare_target();
        if spare_target > 0
            && wal.active.lock().await.active_file.is_some()
            && let Err(err) = wal.store.replenish_spares(segment_bytes, spare_target).await
        {
            log::warn!("cladefs: preallocating spare POSIX WAL segments failed: {err}");
        }

        if !created_fresh {
            log::info!(
                "cladefs: opened POSIX WAL {} (recovered {} cell(s) across {} closed segment(s); \
                 active seg={})",
                format_wal_uuid(sb.wal_id),
                recovered_cell_count,
                closed_count,
                next_seq
            );
        } else {
            log::info!(
                "cladefs: initialized fresh POSIX WAL {} (segment_bytes={})",
                format_wal_uuid(sb.wal_id),
                segment_bytes
            );
        }

        Ok(wal)
    }

    /// Persistent RFC 9562 UUIDv7 identifying this WAL volume.
    pub fn id(&self) -> [u8; 16] {
        self.wal_id
    }

    /// Canonical hyphenated string form of [`Self::id`].
    pub fn id_string(&self) -> String {
        format_wal_uuid(self.wal_id)
    }

    /// Configured fixed segment file size in bytes.
    pub fn segment_bytes(&self) -> u64 {
        self.segment_bytes
    }

    /// Configured optional soft byte budget (`[wal].max_bytes`) for the host-shared WAL.
    pub fn max_bytes(&self) -> Option<u64> {
        self.max_bytes
    }

    /// Returns true when `[wal].max_bytes` is configured and either live plus reserved WAL usage
    /// has crossed 50% of budget or at least one caller is currently blocked waiting for WAL
    /// reservation space, signalling callers to skip idle detach delays and release segments
    /// promptly (board 17272).
    pub fn near_budget(&self) -> bool {
        let Some(max) = self.max_bytes else {
            return false;
        };
        let meta = self.meta.lock().unwrap();
        !meta.waiting_cells.is_empty() || meta.effective_used_bytes(self.segment_bytes) >= max / 2
    }

    /// Total pre-extended bytes currently allocated across live (closed + active) WAL segments.
    pub fn allocated_bytes(&self) -> u64 {
        let meta = self.meta.lock().unwrap();
        let live_segs =
            meta.closed_segments.len().saturating_add(usize::from(meta.has_active_segment));
        (live_segs as u64).saturating_mul(self.segment_bytes)
    }

    /// Bytes counted against [`Self::max_bytes`]: full closed segments plus synced payload bytes
    /// written into the active segment. Guaranteed `< max_bytes` whenever `closed_segments` is
    /// empty (since `max_bytes >= segment_bytes` and active payload `< segment_bytes`), so
    /// [`Self::reserve_budget`] can never stall without at least one closed segment to reclaim or
    /// active reservation to drop.
    pub fn budget_used_bytes(&self) -> u64 {
        let meta = self.meta.lock().unwrap();
        meta.budget_used_bytes(self.segment_bytes)
    }

    /// Bytes currently held by in-flight pre-append [`WalReservation`]s (board 17272).
    pub fn reserved_bytes(&self) -> u64 {
        self.meta.lock().unwrap().reserved_bytes
    }

    /// Synced WAL bytes plus active pre-append reservations counted against [`Self::max_bytes`].
    pub fn effective_used_bytes(&self) -> u64 {
        let meta = self.meta.lock().unwrap();
        meta.effective_used_bytes(self.segment_bytes)
    }

    /// Returns true when `[wal].max_bytes` (or the auto-local WAL budget) is configured and either
    /// live plus reserved WAL bytes have reached or exceeded that budget or at least one caller is
    /// currently blocked waiting for WAL reservation space (board 17272).
    pub fn is_pressured(&self) -> bool {
        let Some(max) = self.max_bytes else {
            return false;
        };
        let meta = self.meta.lock().unwrap();
        !meta.waiting_cells.is_empty() || meta.effective_used_bytes(self.segment_bytes) >= max
    }

    /// Effective spare-segment target respecting `max_bytes` so pre-allocated spares never push
    /// on-disk WAL files over the configured budget.
    fn effective_spare_target(&self) -> usize {
        if self.preallocate_segments == 0 {
            return 0;
        }
        let Some(max_bytes) = self.max_bytes else {
            return self.preallocate_segments;
        };
        let max_segs = usize::try_from(max_bytes / self.segment_bytes).unwrap_or(usize::MAX);
        let meta = self.meta.lock().unwrap();
        let live_segs =
            meta.closed_segments.len().saturating_add(usize::from(meta.has_active_segment));
        self.preallocate_segments.min(max_segs.saturating_sub(live_segs))
    }

    /// Cap on how many released closed segments [`Self::reclaim_eligible_segments`] recycles into
    /// the spare pool (zero-cost `rename` of already-materialized files) instead of unlinking and
    /// later paying 64 MiB of `O_DIRECT` zero writes in `replenish_spares`.
    fn effective_recycle_target(&self) -> usize {
        if self.preallocate_segments == 0 {
            return 0;
        }
        let desired = self.preallocate_segments.max(6);
        let Some(max_bytes) = self.max_bytes else {
            return desired;
        };
        let max_segs = usize::try_from(max_bytes / self.segment_bytes).unwrap_or(usize::MAX);
        let meta = self.meta.lock().unwrap();
        let live_segs =
            meta.closed_segments.len().saturating_add(usize::from(meta.has_active_segment));
        desired.min(max_segs.saturating_sub(live_segs))
    }

    /// Registers a per-cell cold-upload flush callback invoked whenever this WAL approaches or
    /// reaches [`Self::max_bytes`] and `cell` is pinning the oldest closed segment.
    pub fn register_flush_waker(
        self: &Arc<Self>,
        cell: CellId,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> WalFlushRegistration {
        let id = self.next_waker_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.flush_wakers.lock().unwrap().insert(cell, (id, Arc::new(wake)));
        WalFlushRegistration { wal: Arc::downgrade(self), cell, id }
    }

    /// Invokes the registered cold-upload flush wakers for every cell currently pinning the oldest
    /// closed segment (`closed_segments.front()`), returning how many cells were nudged.
    pub fn nudge_pinning_cells(&self) -> usize {
        let pinning: Vec<CellId> = {
            let meta = self.meta.lock().unwrap();
            let Some(oldest) = meta.closed_segments.front() else {
                return 0;
            };
            oldest
                .cells_max_commit
                .iter()
                .filter_map(|(&cell, &max_seq)| {
                    let released = meta.released_cells.get(&cell).copied().unwrap_or(0);
                    (released < max_seq).then_some(cell)
                })
                .collect()
        };
        if pinning.is_empty() {
            return 0;
        }
        let wakers: Vec<FlushWaker> = {
            let guard = self.flush_wakers.lock().unwrap();
            pinning.iter().filter_map(|cell| guard.get(cell).map(|(_, w)| Arc::clone(w))).collect()
        };
        for wake in &wakers {
            wake();
        }
        wakers.len()
    }

    /// Reserves `bytes` of physical POSIX WAL capacity for `cell` before appending (board 17272).
    ///
    /// Returns a cancellation-safe [`WalReservation`] that releases its reserved bytes on drop.
    /// When `[wal].max_bytes` is unset, returns immediately with a zero-byte reservation. Under
    /// pressure (effective occupancy >= 80% of `max_bytes`), a cell already above its equal share
    /// yields to any other waiting cell still below its share, while an otherwise idle WAL allows
    /// a single hot cell to burst up to the full budget.
    pub async fn reserve_budget(
        self: &Arc<Self>,
        cell: CellId,
        bytes: u64,
    ) -> Result<WalReservation, WalError> {
        let Some(max_bytes) = self.max_bytes else {
            return Ok(WalReservation { wal: Arc::clone(self), cell, bytes: 0 });
        };
        let charge = if bytes == 0 { 0 } else { bytes.max(SECTOR_SIZE as u64).min(max_bytes) };
        struct WaiterGuard<'a> {
            wal: &'a PosixWal,
            cell: CellId,
            registered: bool,
        }
        impl Drop for WaiterGuard<'_> {
            fn drop(&mut self) {
                if self.registered {
                    let mut meta = self.wal.meta.lock().unwrap();
                    if let Some(count) = meta.waiting_cells.get_mut(&self.cell) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            meta.waiting_cells.remove(&self.cell);
                        }
                    }
                    drop(meta);
                    self.wal.space_notify.notify(usize::MAX);
                }
            }
        }
        let mut waiter_guard = WaiterGuard { wal: self, cell, registered: false };
        let mut logged = false;
        loop {
            let listener = self.space_notify.listen();
            if self.queue.lock().unwrap().closed {
                return Err(WalError::Closed);
            }
            let try_admit = |meta: &mut WalMetaState| -> Option<WalReservation> {
                let effective = meta.effective_used_bytes(self.segment_bytes);
                let empty_idle = meta.closed_segments.is_empty() && meta.reserved_bytes == 0;
                let fits = empty_idle || effective.saturating_add(charge) <= max_bytes;
                if !fits {
                    return None;
                }
                // Above 80% occupancy, yield to any other waiting cell below its fair share so a
                // single hot borrower cannot starve sibling cells sharing the WAL volume.
                let soft_threshold = max_bytes.saturating_mul(4) / 5;
                if !empty_idle && effective >= soft_threshold {
                    let active = meta.active_cell_count() as u64;
                    if active > 1 {
                        let fair_share = (max_bytes / active).max(self.segment_bytes);
                        let my_usage = meta.cell_usage_bytes(cell);
                        if my_usage >= fair_share {
                            let deserving_other = meta.waiting_cells.keys().any(|&other| {
                                other != cell && meta.cell_usage_bytes(other) < fair_share
                            });
                            if deserving_other {
                                return None;
                            }
                        }
                    }
                }
                meta.reserved_bytes = meta.reserved_bytes.saturating_add(charge);
                if charge > 0 {
                    *meta.cell_reserved.entry(cell).or_insert(0) += charge;
                }
                Some(WalReservation { wal: Arc::clone(self), cell, bytes: charge })
            };

            {
                let mut meta = self.meta.lock().unwrap();
                if let Some(res) = try_admit(&mut meta) {
                    return Ok(res);
                }
                if !waiter_guard.registered {
                    *meta.waiting_cells.entry(cell).or_insert(0) += 1;
                    waiter_guard.registered = true;
                }
            }

            // Drain any already-released segments (e.g. if background reclamation has not run yet).
            self.reclaim_eligible_segments().await;
            {
                let mut meta = self.meta.lock().unwrap();
                if let Some(res) = try_admit(&mut meta) {
                    return Ok(res);
                }
            }
            let nudged = self.nudge_pinning_cells();
            if !logged {
                let used = self.effective_used_bytes();
                log::warn!(
                    "cladefs: POSIX WAL {} reached max_bytes budget ({used}/{max_bytes} bytes, \
                     requesting {charge} bytes for {cell}); nudged {nudged} pinning cell \
                     uploader(s) and waiting for cold uploads to catch up",
                    format_wal_uuid(self.wal_id)
                );
                logged = true;
            }
            listener.await;
        }
    }

    /// Maximum single encrypted chunk plaintext size supported by this WAL's segments.
    pub fn max_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes
    }

    /// Maximum single aligned batch frame byte size accepted by this WAL's segments.
    pub fn max_single_frame_bytes(&self) -> usize {
        usize::try_from(
            self.segment_bytes.saturating_sub(SECTOR_SIZE as u64).min(MAX_BATCH_FRAME_BYTES as u64),
        )
        .unwrap_or(MAX_BATCH_FRAME_BYTES)
    }

    /// Maximum extent slice data length for one [`ChunkKind::StreamPart`] record, leaving headroom
    /// for `WalCommitPayload::ExtentSlice` serialization metadata within one segment.
    pub fn max_stream_slice_bytes(&self) -> usize {
        self.max_chunk_bytes.saturating_sub(256)
    }

    /// Encrypts an owned encoded commit payload in place (when single-chunk) into [`EntryWire`]
    /// chunk(s) bound to this WAL's UUIDv7 and segment chunk limit.
    pub fn seal_commit_owned(
        &self,
        cell: CellId,
        head_epoch: u64,
        commit_seq: u64,
        (dek, key_id): (&Secret, KeyId),
        plaintext: Vec<u8>,
    ) -> Result<Vec<EntryWire>, FormatError> {
        seal_entry_chunks_owned(
            self.wal_id,
            cell,
            head_epoch,
            commit_seq,
            (dek, key_id),
            Salt::random(),
            plaintext,
            self.max_chunk_bytes,
        )
    }

    /// Seals one authenticated [`ChunkKind::Reset`] boundary record bound to this WAL's UUIDv7.
    pub fn seal_reset_entry(
        &self,
        cell: CellId,
        head_epoch: u64,
        commit_seq: u64,
        (dek, key_id): (&Secret, KeyId),
        salt: Salt,
    ) -> Result<EntryWire, FormatError> {
        seal_reset_entry(self.wal_id, cell, head_epoch, commit_seq, (dek, key_id), salt)
    }

    /// Seals one bounded [`ChunkKind::StreamPart`] or [`ChunkKind::StreamEnd`] record bound to
    /// this WAL's UUIDv7 and segment chunk size limit.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_stream_entry(
        &self,
        cell: CellId,
        head_epoch: u64,
        commit_seq: u64,
        (dek, key_id): (&Secret, KeyId),
        salt: Salt,
        kind: ChunkKind,
        part_idx: u32,
        payload: &WalCommitPayload,
    ) -> Result<EntryWire, FormatError> {
        let plain = payload.encode()?;
        format::seal_stream_entry_owned(
            self.wal_id,
            cell,
            head_epoch,
            commit_seq,
            (dek, key_id),
            salt,
            kind,
            part_idx,
            plain,
            self.max_chunk_bytes,
        )
    }

    /// Seals one already-encoded owned [`ChunkKind::StreamPart`] or [`ChunkKind::StreamEnd`]
    /// payload in place without copying.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_stream_entry_owned(
        &self,
        cell: CellId,
        head_epoch: u64,
        commit_seq: u64,
        (dek, key_id): (&Secret, KeyId),
        salt: Salt,
        kind: ChunkKind,
        part_idx: u32,
        plaintext: Vec<u8>,
    ) -> Result<EntryWire, FormatError> {
        format::seal_stream_entry_owned(
            self.wal_id,
            cell,
            head_epoch,
            commit_seq,
            (dek, key_id),
            salt,
            kind,
            part_idx,
            plaintext,
            self.max_chunk_bytes,
        )
    }

    /// Returns a bounded on-demand reader for decrypting recovered entries one part at a time.
    pub fn recovered_reader(&self) -> RecoveredReader<'_> {
        RecoveredReader { wal: self, cached_seg: None }
    }

    /// Convenience helper reading and decrypting one non-streamed [`RecoveredEntry`] on demand.
    pub async fn decrypt_recovered_entry(
        &self,
        entry: &RecoveredEntry,
        keys: &(dyn Keys + Sync),
    ) -> Result<WalCommitPayload, WalError> {
        let mut reader = self.recovered_reader();
        reader.decrypt_entry(entry, keys).await
    }

    /// Returns all cell IDs that have un-reclaimed startup-scanned entries or unverified reset
    /// records (`seg_seq <= recovered_max_seg_seq`) pending startup/reattach draining (review 916
    /// #5348, #5349).
    pub fn recovered_cells(&self) -> Vec<CellId> {
        let guard = self.meta.lock().unwrap();
        let cutoff = self.recovered_max_seg_seq;
        let mut cells = BTreeSet::new();
        for (&cell, entries) in &guard.recovered {
            if entries.values().any(|e| e.parts.iter().any(|p| p.seg_seq <= cutoff)) {
                cells.insert(cell);
            }
        }
        for (&cell, reset) in &guard.recovered_resets {
            if reset.seg_seq <= cutoff {
                cells.insert(cell);
            }
        }
        cells.into_iter().collect()
    }

    /// Returns whether `cell` currently has startup-recovered OR live un-released WAL entries or
    /// reset boundaries pending replay/drain (review 916 #5348, #5351).
    pub fn has_recovered(&self, cell: CellId) -> bool {
        let guard = self.meta.lock().unwrap();
        guard.recovered.contains_key(&cell) || guard.recovered_resets.contains_key(&cell)
    }

    /// Clones lightweight recovered (and live un-released) entry locators for `cell` in strictly
    /// ascending `commit_seq` order (review 916 #5351, #5355).
    pub fn recovered_entries(&self, cell: CellId) -> Vec<RecoveredEntry> {
        self.meta
            .lock()
            .unwrap()
            .recovered
            .get(&cell)
            .map(|entries| entries.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the most recent [`ChunkKind::Reset`] boundary locator recovered or written for
    /// `cell`, if any.
    pub fn recovered_reset(&self, cell: CellId) -> Option<RecoveredPart> {
        self.meta.lock().unwrap().recovered_resets.get(&cell).copied()
    }

    /// Discards startup-scanned entries and reset records for `cell` (`seg_seq <=
    /// recovered_max_seg_seq`) without disturbing live post-boot writes or `released_cells`
    /// (review 899 #5289, #5290; review 916 #5351).
    pub async fn discard_recovered_cell(&self, cell: CellId) {
        {
            let mut guard = self.meta.lock().unwrap();
            let cutoff = self.recovered_max_seg_seq;
            let mut dropped_bytes = 0u64;
            if let Some(entries) = guard.recovered.get_mut(&cell) {
                entries.retain(|_, e| {
                    let keep = e.parts.iter().any(|p| p.seg_seq > cutoff);
                    if !keep {
                        dropped_bytes = dropped_bytes.saturating_add(recovered_entry_bytes(e));
                    }
                    keep
                });
                if entries.is_empty() {
                    guard.recovered.remove(&cell);
                    guard.cell_live_bytes.remove(&cell);
                } else if dropped_bytes > 0
                    && let Some(live) = guard.cell_live_bytes.get_mut(&cell)
                {
                    *live = live.saturating_sub(dropped_bytes);
                    if *live == 0 {
                        guard.cell_live_bytes.remove(&cell);
                    }
                }
            }
            if guard.recovered_resets.get(&cell).is_some_and(|r| r.seg_seq <= cutoff) {
                guard.recovered_resets.remove(&cell);
            }
            for seg in &mut guard.closed_segments {
                if seg.seq <= cutoff {
                    seg.cells_max_commit.remove(&cell);
                }
            }
        }
        self.reclaim_eligible_segments().await;
    }

    /// Releases pre-reset segment pins for `cell` strictly AFTER [`RecoveredReader::verify_reset`]
    /// has authenticated `reset` under the cell's DEK, while keeping `reset.seg_seq` and any
    /// post-reset segments pinned until cold object storage catches up (review 916 #5348, #5349).
    pub async fn mark_reset_verified(&self, cell: CellId, reset: RecoveredPart) {
        {
            let mut guard = self.meta.lock().unwrap();
            let post_reset_in_reset_seg = guard
                .recovered
                .get(&cell)
                .map(|entries| {
                    entries
                        .values()
                        .filter(|e| e.parts.iter().any(|p| p.seg_seq == reset.seg_seq))
                        .map(|e| e.commit_seq)
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0)
                .max(reset.commit_seq.max(1));
            for seg in &mut guard.closed_segments {
                if seg.seq < reset.seg_seq {
                    seg.cells_max_commit.remove(&cell);
                } else if seg.seq == reset.seg_seq {
                    seg.cells_max_commit.insert(cell, post_reset_in_reset_seg);
                }
            }
        }
        self.reclaim_eligible_segments().await;
    }

    /// Discards ALL stale entries, resets, partials, and closed-segment pins for `cell` when an
    /// exclusive cell opening observes `<C>head.wal == None` (including live entries from an
    /// earlier opening in this same daemon before a remote `--force-drop-wal`; review 916 #5351).
    pub async fn discard_cell_on_open(&self, cell: CellId) {
        {
            let mut st = self.active.lock().await;
            st.active_cells_max.remove(&cell);
            let mut guard = self.meta.lock().unwrap();
            guard.recovered.remove(&cell);
            guard.cell_live_bytes.remove(&cell);
            guard.recovered_resets.remove(&cell);
            guard.live_partials.retain(|k, _| k.0 != cell);
            for seg in &mut guard.closed_segments {
                seg.cells_max_commit.remove(&cell);
            }
        }
        self.reclaim_eligible_segments().await;
    }

    /// Appends one or more commits for one cell into the host-shared group commit pipeline and
    /// awaits their `fdatasync`/`F_FULLFSYNC` durability.
    pub async fn append_commits(
        self: &Arc<Self>,
        items: &[WalAppendItem<'_>],
    ) -> Result<(), WalError> {
        self.append_commits_with_reset(items, false).await
    }

    /// Like [`Self::append_commits`], optionally prepending an authenticated [`ChunkKind::Reset`]
    /// attachment boundary record before the first item so stale/force-dropped entries for `cell`
    /// still pinned in older shared segments can never replay (review 899 #5289).
    pub async fn append_commits_with_reset(
        self: &Arc<Self>,
        items: &[WalAppendItem<'_>],
        reset_prior: bool,
    ) -> Result<(), WalError> {
        if items.is_empty() {
            return Ok(());
        }
        // Stream items in batches bounded by `max_inflight_mem_bytes()` and acquire permits BEFORE
        // encoding/encrypting so bulk appends never exceed the memory cap and never hold permits
        // while awaiting additional permits (review 1036 #5666, review 1038 #5676/#5677).
        let cap_bytes = self.max_inflight_mem_bytes();
        let mut entries: Vec<EntryWire> = Vec::new();
        let mut batch_mem: Option<WalMemPermit> = None;
        let mut batch_charged: u64 = 0;

        for (idx, item) in items.iter().enumerate() {
            let need_reset = reset_prior && idx == 0;
            let item_bytes = match item.payload {
                WalCommitPayload::Data { extents, frees, root, .. } => extents
                    .iter()
                    .fold(0u64, |a, (_, d)| a.saturating_add(24).saturating_add(d.len() as u64))
                    .saturating_add((frees.len() as u64).saturating_mul(16))
                    .saturating_add(root.as_ref().map_or(0, |r| r.len() as u64))
                    .saturating_add(256),
                WalCommitPayload::ExtentSlice { data, .. } => {
                    (data.len() as u64).saturating_add(128)
                }
                WalCommitPayload::FreeSlice { frees } => {
                    (frees.len() as u64).saturating_mul(16).saturating_add(128)
                }
                WalCommitPayload::CommitTail { frees, root, .. } => (frees.len() as u64)
                    .saturating_mul(16)
                    .saturating_add(root.as_ref().map_or(0, |r| r.len() as u64))
                    .saturating_add(256),
                WalCommitPayload::Version { .. } => 256,
            }
            .saturating_add(if need_reset { 256 } else { 0 });
            // Refuse any single unstreamed item larger than the WAL's aggregate in-flight memory
            // cap BEFORE reserving permits or allocating encoded buffers (review 1039 #5681).
            if item_bytes > cap_bytes {
                return Err(WalError::Format(FormatError::Corrupt(format!(
                    "single WAL append item ({item_bytes} bytes) exceeds in-flight memory cap \
                     ({cap_bytes} bytes); stream large commits instead"
                ))));
            }
            let charge = self.inflight_mem_charge(item_bytes);

            let permit = if !entries.is_empty() {
                if batch_charged.saturating_add(charge) <= cap_bytes {
                    if let Some(p) = self.try_reserve_inflight_mem(item_bytes)? {
                        p
                    } else {
                        let mem = batch_mem.take().expect("non-empty entries holds WalMemPermit");
                        self.append_sealed_entries_with_permit(std::mem::take(&mut entries), mem)
                            .await?;
                        batch_charged = 0;
                        self.reserve_inflight_mem(item_bytes).await?
                    }
                } else {
                    let mem = batch_mem.take().expect("non-empty entries holds WalMemPermit");
                    self.append_sealed_entries_with_permit(std::mem::take(&mut entries), mem)
                        .await?;
                    batch_charged = 0;
                    self.reserve_inflight_mem(item_bytes).await?
                }
            } else {
                self.reserve_inflight_mem(item_bytes).await?
            };

            if need_reset {
                entries.push(seal_reset_entry(
                    self.wal_id,
                    item.cell,
                    item.head_epoch,
                    item.commit_seq,
                    (item.dek, item.key_id),
                    Salt::random(),
                )?);
            }
            let plain = item.payload.encode()?;
            let chunks = seal_entry_chunks_owned(
                self.wal_id,
                item.cell,
                item.head_epoch,
                item.commit_seq,
                (item.dek, item.key_id),
                Salt::random(),
                plain,
                self.max_chunk_bytes,
            )?;
            entries.extend(chunks);
            match batch_mem.as_mut() {
                Some(m) => m.merge(permit),
                None => batch_mem = Some(permit),
            }
            batch_charged = batch_charged.saturating_add(charge);
            if batch_charged >= cap_bytes {
                let mem = batch_mem.take().expect("non-empty entries holds WalMemPermit");
                self.append_sealed_entries_with_permit(std::mem::take(&mut entries), mem).await?;
                batch_charged = 0;
            }
        }
        if !entries.is_empty() {
            let mem = batch_mem.take().expect("non-empty entries holds WalMemPermit");
            self.append_sealed_entries_with_permit(entries, mem).await?;
        }
        Ok(())
    }

    /// Configured aggregate in-flight payload memory cap in bytes (review 1036 #5666).
    pub(crate) fn max_inflight_mem_bytes(&self) -> u64 {
        u64::from(self.max_inflight_units).saturating_mul(SECTOR_SIZE as u64)
    }

    /// Exact sector-rounded charge in bytes that [`Self::reserve_inflight_mem`] consumes from the
    /// aggregate semaphore pool for `bytes` (review 1038 #5676).
    pub(crate) fn inflight_mem_charge(&self, bytes: u64) -> u64 {
        let charge = bytes.max(SECTOR_SIZE as u64);
        let units = u64::from(
            u32::try_from(charge.div_ceil(SECTOR_SIZE as u64).max(1))
                .unwrap_or(u32::MAX)
                .min(self.max_inflight_units),
        );
        units.saturating_mul(SECTOR_SIZE as u64)
    }

    /// Non-blocking variant of [`Self::reserve_inflight_mem`]: returns `Ok(None)` when acquiring
    /// more permits would wait, so callers already holding permits for an unflushed batch flush
    /// first instead of deadlocking (review 1038 #5676).
    pub(crate) fn try_reserve_inflight_mem(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<Option<WalMemPermit>, WalError> {
        let charge = bytes.max(SECTOR_SIZE as u64);
        let units = u32::try_from(charge.div_ceil(SECTOR_SIZE as u64).max(1))
            .unwrap_or(u32::MAX)
            .min(self.max_inflight_units);
        match self.inflight_mem.clone().try_acquire_many_owned(units) {
            Ok(sem) => {
                let budget = self.hot_budget.charge(charge);
                Ok(Some(WalMemPermit { sem, budget }))
            }
            Err(tokio::sync::TryAcquireError::NoPermits) => Ok(None),
            Err(tokio::sync::TryAcquireError::Closed) => Err(WalError::Closed),
        }
    }

    /// Reserves aggregate in-flight WAL payload memory before allocating a frame or queueing
    /// entries, charging those bytes against the host's [`crate::hot_budget::HotBudget`] until
    /// dropped (review 1031 #5656).
    pub(crate) async fn reserve_inflight_mem(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<WalMemPermit, WalError> {
        let charge = bytes.max(SECTOR_SIZE as u64);
        let units = u32::try_from(charge.div_ceil(SECTOR_SIZE as u64).max(1))
            .unwrap_or(u32::MAX)
            .min(self.max_inflight_units);
        let sem = self
            .inflight_mem
            .clone()
            .acquire_many_owned(units)
            .await
            .map_err(|_| WalError::Closed)?;
        let budget = self.hot_budget.charge(charge);
        Ok(WalMemPermit { sem, budget })
    }

    /// Enqueues already-encrypted [`EntryWire`] records (including bounded [`ChunkKind::StreamPart`]
    /// and [`ChunkKind::StreamEnd`] batches for large commits; review 899 #5299) into the
    /// local in-process group-commit writer and awaits durability.
    ///
    /// When uncontended, the caller writes and syncs its own entries inline without allocating a
    /// `oneshot` or spawning a task. Concurrent callers arriving while that write is in flight
    /// enqueue into `queue.pending`; once the inline write finishes (or if the inline writer is
    /// cancelled mid-await), leadership hands off once (`allow_handoff: false`) to a spawned
    /// `run_leader_loop` task on the active Tokio runtime (or inline outside Tokio).
    pub async fn append_sealed_entries(
        self: &Arc<Self>,
        entries: Vec<EntryWire>,
    ) -> Result<(), WalError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut total_mem_bytes: u64 = 0;
        for entry in &entries {
            total_mem_bytes = total_mem_bytes.saturating_add(entry.encoded_len()? as u64);
        }
        let mem = self.reserve_inflight_mem(total_mem_bytes).await?;
        self.append_sealed_entries_with_permit(entries, mem).await
    }

    /// Like [`Self::append_sealed_entries`], consuming a [`WalMemPermit`] already reserved BEFORE
    /// encoding and sealing `entries` (review 1036 #5666).
    pub(crate) async fn append_sealed_entries_with_permit(
        self: &Arc<Self>,
        entries: Vec<EntryWire>,
        mem: WalMemPermit,
    ) -> Result<(), WalError> {
        if entries.is_empty() {
            return Ok(());
        }
        // Validate BEFORE queueing that every individual entry fits inside a single empty segment
        // AND `MAX_BATCH_FRAME_BYTES` so an oversized entry can never spin rolling empty segments
        // (review 916 #5354, #5362).
        let max_single_frame =
            self.segment_bytes.saturating_sub(SECTOR_SIZE as u64).min(MAX_BATCH_FRAME_BYTES as u64);
        for entry in &entries {
            let entry_len = entry.encoded_len()?;
            let raw = BATCH_HEADER_LEN
                .checked_add(entry_len)
                .ok_or_else(|| FormatError::Corrupt("WAL entry frame length overflow".into()))?;
            let aligned = align_up_sector(raw)? as u64;
            if aligned > max_single_frame {
                return Err(FormatError::Corrupt(format!(
                    "WAL entry requires {aligned} aligned bytes, exceeding single-frame limit \
                     {max_single_frame}"
                ))
                .into());
            }
        }
        // Local in-process group commit: when no other writer is active (`!q.leader_active`), this
        // caller writes and syncs its own entries inline without allocating a `oneshot` or
        // spawning a task. Concurrent callers arriving while our write is in flight enqueue into
        // `q.pending` and wait on a `oneshot`; once our own write is durable, we hand off any
        // queued followers to `run_leader_loop` so this caller returns immediately and followers
        // flush in a cancellation-safe task. If this inline writer is cancelled mid-await while
        // followers wait, `LeaderGuard::drop` performs that handoff once (`allow_handoff: true`).
        enum Role {
            Writer(Vec<EntryWire>, WalMemPermit),
            Waiter(oneshot::Receiver<Result<(), WalError>>),
        }
        let role = {
            let mut q = self.queue.lock().unwrap();
            if q.closed {
                return Err(WalError::Closed);
            }
            if !q.leader_active {
                q.leader_active = true;
                Role::Writer(entries, mem)
            } else {
                let (tx, rx) = oneshot::channel();
                q.pending.push(PendingAppend { entries, done: tx, _mem: mem });
                Role::Waiter(rx)
            }
        };
        let (entries, _mem) = match role {
            Role::Writer(entries, mem) => (entries, mem),
            Role::Waiter(rx) => {
                return match rx.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(err)) => Err(err),
                    Err(oneshot::Canceled) => {
                        if self.queue.lock().unwrap().closed {
                            Err(WalError::Closed)
                        } else {
                            Err(WalError::Sync("WAL group-commit writer cancelled".into()))
                        }
                    }
                };
            }
        };
        let mut guard = LeaderGuard { wal: Arc::clone(self), armed: true, allow_handoff: true };
        let my_result = self.write_and_sync_entries(&entries).await;
        drop(_mem);
        let has_pending = {
            let mut q = self.queue.lock().unwrap();
            if q.pending.is_empty() {
                q.leader_active = false;
                guard.armed = false;
                false
            } else {
                true
            }
        };
        if has_pending {
            guard.armed = false;
            let handoff = LeaderGuard { wal: Arc::clone(self), armed: true, allow_handoff: false };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let wal = Arc::clone(self);
                rt.spawn(async move {
                    wal.run_leader_loop(handoff).await;
                });
            } else {
                Arc::clone(self).run_leader_loop(handoff).await;
            }
        }
        my_result
    }

    /// Cancellation-safe async leader drain loop: coalesces concurrent pending appends into
    /// batches while awaiting async `write_aligned` and `sync_data`, preserving typed [`WalError`]
    /// across fanout (review 899 #5298) and handing off leadership in a single queue transition
    /// (review 899 #5300, review 916 #5364).
    async fn run_leader_loop(self: Arc<Self>, mut guard: LeaderGuard) {
        loop {
            let batch = {
                let mut q = self.queue.lock().unwrap();
                if q.pending.is_empty() {
                    q.leader_active = false;
                    guard.armed = false;
                    return;
                }
                std::mem::take(&mut q.pending)
            };
            let result = self.write_and_sync_batch(&batch).await;
            for item in batch {
                // Caller may have dropped its future while awaiting group commit; ignore send error.
                let _ = item.done.send(result.clone());
            }
        }
    }

    /// Lazily allocates `st.active_seq` when the WAL booted in deferred-active mode on a full
    /// volume (review 916 #5356), returning `true` when it newly published `active_seq`.
    async fn ensure_active_segment(&self, st: &mut ActiveWriterState) -> Result<bool, WalError> {
        if st.active_file.is_some() {
            return Ok(false);
        }
        let header = SegmentHeader {
            version: FORMAT.current,
            sector_size: SECTOR_SIZE as u32,
            wal_id: self.wal_id,
            segment_seq: st.active_seq,
            segment_bytes: self.segment_bytes,
            predecessor: st.pending_pred,
            flags: 0,
        };
        let active_file = match self
            .store
            .create_segment(st.active_seq, self.segment_bytes, header.clone())
            .await
        {
            Ok(file) => file,
            Err(io_err) if is_space_error(&io_err) => {
                // Drain any eligible closed segments down to at most one sentinel; if at least
                // one segment was reclaimed (here or by a concurrent background reclaimer), retry
                // allocation before falling back to the 1-segment sentinel unlink.
                let closed_before = self.meta.lock().unwrap().closed_segments.len();
                self.reclaim_eligible_segments().await;
                let closed_after = self.meta.lock().unwrap().closed_segments.len();
                let mut space_err = io_err;
                let mut retried_file = None;
                if closed_after < closed_before {
                    match self
                        .store
                        .create_segment(st.active_seq, self.segment_bytes, header.clone())
                        .await
                    {
                        Ok(file) => retried_file = Some(file),
                        Err(err) if is_space_error(&err) => space_err = err,
                        Err(err) => return Err(err.into()),
                    }
                }
                if let Some(file) = retried_file {
                    file
                } else {
                    // Extreme 1-segment-total volume: if only a single already-released sentinel
                    // segment remains on disk, unlink it (never recycling into spares so its
                    // frames can never collide with a restarted `seq = 1`, review 932 #5400) and
                    // retry once.
                    let sentinel = {
                        let _reclaim = self.reclaim_lock.lock().await;
                        let candidate = {
                            let meta = self.meta.lock().unwrap();
                            if meta.closed_segments.len() == 1 {
                                meta.closed_segments.front().and_then(|seg| {
                                    let all_released =
                                        seg.cells_max_commit.iter().all(|(c, &max_seq)| {
                                            meta.released_cells.get(c).copied().unwrap_or(0)
                                                >= max_seq
                                        });
                                    all_released.then_some(seg.seq)
                                })
                            } else {
                                None
                            }
                        };
                        if let Some(seq) = candidate {
                            // `target_spares = 0` forces hard unlink (never recycling into spares).
                            if self
                                .store
                                .recycle_or_remove_segment(seq, self.segment_bytes, 0)
                                .await
                                .is_ok()
                            {
                                let mut meta = self.meta.lock().unwrap();
                                if meta.closed_segments.front().is_some_and(|s| s.seq == seq) {
                                    meta.closed_segments.pop_front();
                                }
                                Some(seq)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if sentinel.is_some() {
                        self.store.create_segment(st.active_seq, self.segment_bytes, header).await?
                    } else {
                        return Err(space_err.into());
                    }
                }
            }
            Err(err) => return Err(err.into()),
        };
        st.active_file = Some(active_file);
        st.active_sector = 1;
        st.active_last_crc = 0;
        st.roll_on_next = false;
        {
            let mut meta = self.meta.lock().unwrap();
            meta.has_active_segment = true;
            meta.active_used_bytes = 0;
        }
        Ok(true)
    }

    /// Appends one pre-encoded, pre-sealed [`format::PrebuiltFullFrame`] directly into the active
    /// WAL segment when uncontended (zero intermediate `Vec<u8>` allocations or payload copies),
    /// or extracts its [`EntryWire`] into the group-commit queue when another writer is active.
    pub(crate) async fn append_prebuilt_frame(
        self: &Arc<Self>,
        frame: format::PrebuiltFullFrame,
        mem: WalMemPermit,
    ) -> Result<(), WalError> {
        let aligned = frame.buf.bytes().len() as u64;
        let max_single_frame = self.max_single_frame_bytes() as u64;
        if aligned > max_single_frame {
            return Err(FormatError::Corrupt(format!(
                "WAL entry requires {aligned} aligned bytes, exceeding single-frame limit \
                 {max_single_frame}"
            ))
            .into());
        }
        enum Role {
            Writer(format::PrebuiltFullFrame, WalMemPermit),
            Waiter(oneshot::Receiver<Result<(), WalError>>),
        }
        let role = {
            let mut q = self.queue.lock().unwrap();
            if q.closed {
                return Err(WalError::Closed);
            }
            if !q.leader_active {
                q.leader_active = true;
                Role::Writer(frame, mem)
            } else {
                let wire = frame.into_entry_wire()?;
                let (tx, rx) = oneshot::channel();
                q.pending.push(PendingAppend { entries: vec![wire], done: tx, _mem: mem });
                Role::Waiter(rx)
            }
        };
        let (frame, _mem) = match role {
            Role::Writer(frame, mem) => (frame, mem),
            Role::Waiter(rx) => {
                return match rx.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(err)) => Err(err),
                    Err(oneshot::Canceled) => {
                        if self.queue.lock().unwrap().closed {
                            Err(WalError::Closed)
                        } else {
                            Err(WalError::Sync("WAL group-commit writer cancelled".into()))
                        }
                    }
                };
            }
        };
        let mut guard = LeaderGuard { wal: Arc::clone(self), armed: true, allow_handoff: true };
        let my_result = self.write_and_sync_prebuilt(frame).await;
        drop(_mem);
        let has_pending = {
            let mut q = self.queue.lock().unwrap();
            if q.pending.is_empty() {
                q.leader_active = false;
                guard.armed = false;
                false
            } else {
                true
            }
        };
        if has_pending {
            guard.armed = false;
            let handoff = LeaderGuard { wal: Arc::clone(self), armed: true, allow_handoff: false };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let wal = Arc::clone(self);
                rt.spawn(async move {
                    wal.run_leader_loop(handoff).await;
                });
            } else {
                Arc::clone(self).run_leader_loop(handoff).await;
            }
        }
        my_result
    }

    async fn write_and_sync_prebuilt(
        self: &Arc<Self>,
        mut frame: format::PrebuiltFullFrame,
    ) -> Result<(), WalError> {
        let mut rolled = false;
        let published_active;
        let frame_bytes = frame.buf.bytes().len() as u64;
        let frame_sectors = (frame.buf.bytes().len() / SECTOR_SIZE) as u64;
        {
            let mut st = self.active.lock().await;
            published_active = self.ensure_active_segment(&mut st).await?;
            if st.roll_on_next {
                self.roll_segment(&mut st).await?;
                rolled = true;
            }
            let remaining_bytes = self
                .segment_bytes
                .saturating_sub(st.active_sector.saturating_mul(SECTOR_SIZE as u64));
            if frame_bytes > remaining_bytes {
                if remaining_bytes >= self.segment_bytes.saturating_sub(SECTOR_SIZE as u64) {
                    return Err(FormatError::Corrupt(
                        "WAL entry exceeds empty segment capacity".into(),
                    )
                    .into());
                }
                self.roll_segment(&mut st).await?;
                rolled = true;
            }
            let batch_seq = st.next_batch_seq;
            let active_seq = st.active_seq;
            let header_crc = frame.stamp_batch_header(self.wal_id, active_seq, batch_seq)?;
            let write_offset = st.active_sector * SECTOR_SIZE as u64;
            let active_file = Arc::clone(
                st.active_file.as_ref().expect("ensure_active_segment initialized active_file"),
            );
            let format::PrebuiltFullFrame {
                buf,
                cell,
                head_epoch,
                commit_seq,
                key_id,
                salt,
                entry_len,
                ..
            } = frame;
            st.roll_on_next = true;
            active_file.write_aligned_and_sync(write_offset, buf).await?;
            st.roll_on_next = false;

            st.active_sector += frame_sectors;
            st.active_last_crc = header_crc;
            st.next_batch_seq = st.next_batch_seq.saturating_add(1);
            let slot = st.active_cells_max.entry(cell).or_insert(0);
            *slot = (*slot).max(commit_seq);

            let part = RecoveredPart {
                seg_seq: active_seq,
                entry_offset: write_offset + BATCH_HEADER_LEN as u64,
                entry_len,
                commit_seq,
                kind: ChunkKind::Full,
                part_idx: 0,
                key_id,
                salt,
            };
            {
                let mut meta = self.meta.lock().unwrap();
                let meta = &mut *meta;
                let _completed = index_wal_part(
                    cell,
                    head_epoch,
                    part,
                    &mut meta.live_partials,
                    &mut meta.recovered,
                    Some(&mut meta.cell_live_bytes),
                    false,
                );
                meta.active_used_bytes =
                    st.active_sector.saturating_sub(1).saturating_mul(SECTOR_SIZE as u64);
                meta.total_batches_synced = meta.total_batches_synced.saturating_add(1);
                meta.total_entries_synced = meta.total_entries_synced.saturating_add(1);
            }
        }
        self.finish_post_sync(published_active, false, rolled).await;
        Ok(())
    }

    async fn finish_post_sync(
        self: &Arc<Self>,
        published_active: bool,
        reset_any: bool,
        rolled: bool,
    ) {
        if reset_any || published_active {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let wal = Arc::clone(self);
                handle.spawn(async move {
                    wal.reclaim_eligible_segments().await;
                });
            } else {
                self.reclaim_eligible_segments().await;
            }
        }
        if rolled {
            if let Some(max_bytes) = self.max_bytes
                && self.budget_used_bytes() >= max_bytes / 2
            {
                let _nudged = self.nudge_pinning_cells();
            }
            // Only replenish up to 1 fresh spare via `prezero_file_sync` on a roll: steady-state
            // rolls rely on `reclaim_eligible_segments` recycling already-materialized closed
            // segments in 40 us via `rename` instead of writing 64 MiB/s of zeros against active
            // `RWF_DSYNC` commits.
            let target = self.effective_spare_target().min(1);
            if target > 0 {
                let store = self.store.clone();
                let seg_bytes = self.segment_bytes;
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        if let Err(err) = store.replenish_spares(seg_bytes, target).await {
                            log::warn!(
                                "cladefs: replenishing spare POSIX WAL segments failed: {err}"
                            );
                        }
                    });
                } else if let Err(err) = store.replenish_spares(seg_bytes, target).await {
                    log::warn!("cladefs: replenishing spare POSIX WAL segments failed: {err}");
                }
            }
        }
    }

    /// Writes a single uncontended caller's entries directly without allocating `PendingAppend`.
    async fn write_and_sync_entries(
        self: &Arc<Self>,
        entries: &[EntryWire],
    ) -> Result<(), WalError> {
        if entries.is_empty() {
            return Ok(());
        }
        let flat: Vec<&EntryWire> = entries.iter().collect();
        self.write_and_sync_flat(&flat).await
    }

    /// Writes all entries of `batch` into one or more 4 KiB-aligned batch frames (each bounded to
    /// `MAX_BATCH_FRAME_BYTES`), rolling segments automatically when full, and syncs data before
    /// returning.
    async fn write_and_sync_batch(
        self: &Arc<Self>,
        batch: &[PendingAppend],
    ) -> Result<(), WalError> {
        let total_entries: usize = batch.iter().map(|p| p.entries.len()).sum();
        if total_entries == 0 {
            return Ok(());
        }
        let mut flat: Vec<&EntryWire> = Vec::with_capacity(total_entries);
        for item in batch {
            for entry in &item.entries {
                flat.push(entry);
            }
        }
        self.write_and_sync_flat(&flat).await
    }

    async fn write_and_sync_flat(self: &Arc<Self>, flat: &[&EntryWire]) -> Result<(), WalError> {
        let mut rolled = false;
        let mut reset_any = false;
        let published_active;
        {
            let mut st = self.active.lock().await;
            published_active = self.ensure_active_segment(&mut st).await?;
            if st.roll_on_next {
                self.roll_segment(&mut st).await?;
                rolled = true;
            }
            let mut idx = 0;
            while idx < flat.len() {
                let remaining_bytes = self
                    .segment_bytes
                    .saturating_sub(st.active_sector.saturating_mul(SECTOR_SIZE as u64));
                // Cap every batch frame at `MAX_BATCH_FRAME_BYTES` (4 MiB) so neither group-commit
                // assembly nor startup scan ever allocates multi-hundred-MiB frames (review 916
                // #5354).
                let frame_budget = remaining_bytes.min(MAX_BATCH_FRAME_BYTES as u64);
                let mut group: Vec<&EntryWire> = Vec::new();
                let mut payload_bytes: usize = 0;
                while idx < flat.len() && group.len() < format::MAX_BATCH_RECORDS as usize {
                    let entry_len = flat[idx].encoded_len()?;
                    let candidate_raw = BATCH_HEADER_LEN
                        .checked_add(payload_bytes)
                        .and_then(|v| v.checked_add(entry_len))
                        .ok_or_else(|| FormatError::Corrupt("batch size overflow".into()))?;
                    let candidate_aligned = align_up_sector(candidate_raw)? as u64;
                    if candidate_aligned > frame_budget {
                        break;
                    }
                    payload_bytes += entry_len;
                    group.push(flat[idx]);
                    idx += 1;
                }

                if group.is_empty() {
                    if remaining_bytes >= self.segment_bytes.saturating_sub(SECTOR_SIZE as u64) {
                        return Err(FormatError::Corrupt(
                            "WAL entry exceeds empty segment capacity".into(),
                        )
                        .into());
                    }
                    // Active segment has no room for the next entry: close it and roll to
                    // `active_seq + 1` with predecessor continuity.
                    self.roll_segment(&mut st).await?;
                    rolled = true;
                    continue;
                }

                let batch_seq = st.next_batch_seq;
                let (frame, header_crc) =
                    encode_batch_frame_aligned(self.wal_id, st.active_seq, batch_seq, &group)?;
                let write_offset = st.active_sector * SECTOR_SIZE as u64;
                let frame_sectors = (frame.bytes().len() / SECTOR_SIZE) as u64;
                let active_file = Arc::clone(
                    st.active_file.as_ref().expect("ensure_active_segment initialized active_file"),
                );

                // Seal this segment BEFORE dispatching write/sync so if the worker future is
                // dropped/cancelled mid-I/O, the replacement worker sees `roll_on_next == true`
                // and rolls to a fresh segment instead of reusing `write_offset` (review 932
                // #5397). `WalSegmentFile::write_aligned_and_sync` fuses write+sync into one
                // `pwritev2(RWF_DSYNC)` on production Linux and uses the trait default's separate
                // `write_aligned` + `sync_data` under `madsim` / `MemWalStore` (review 992 #5571).
                st.roll_on_next = true;
                active_file.write_aligned_and_sync(write_offset, frame).await?;
                st.roll_on_next = false;

                let active_seq = st.active_seq;
                st.active_sector += frame_sectors;
                st.active_last_crc = header_crc;
                st.next_batch_seq = st.next_batch_seq.saturating_add(1);

                let mut rel_offset = BATCH_HEADER_LEN as u64;
                let mut synced_parts: Vec<(CellId, u64, RecoveredPart)> =
                    Vec::with_capacity(group.len());
                let mut reset_cells = Vec::new();
                for entry in &group {
                    let entry_len = entry.encoded_len()?;
                    let entry_offset = write_offset + rel_offset;
                    rel_offset += entry_len as u64;
                    let part = RecoveredPart {
                        seg_seq: active_seq,
                        entry_offset,
                        entry_len,
                        commit_seq: entry.commit_seq,
                        kind: entry.kind,
                        part_idx: entry.part_idx,
                        key_id: entry.key_id,
                        salt: entry.salt,
                    };
                    if entry.kind == ChunkKind::Reset {
                        st.active_cells_max.remove(&entry.cell);
                        st.active_cells_max.insert(entry.cell, entry.commit_seq.max(1));
                        reset_cells.push((entry.cell, part));
                    } else {
                        let slot = st.active_cells_max.entry(entry.cell).or_insert(0);
                        *slot = (*slot).max(entry.commit_seq);
                        synced_parts.push((entry.cell, entry.head_epoch, part));
                    }
                }
                {
                    let mut meta = self.meta.lock().unwrap();
                    if !reset_cells.is_empty() {
                        reset_any = true;
                        for (cell, reset_part) in reset_cells {
                            for seg in &mut meta.closed_segments {
                                seg.cells_max_commit.remove(&cell);
                            }
                            meta.released_cells.remove(&cell);
                            meta.recovered.remove(&cell);
                            meta.cell_live_bytes.remove(&cell);
                            meta.live_partials.retain(|k, _| k.0 != cell);
                            meta.recovered_resets.insert(cell, reset_part);
                        }
                    }
                    // Index live synced entries into `meta.recovered` so same-process recovery
                    // after a local disk failure can replay live un-uploaded WAL commits (review
                    // 916 #5351). The returned completed-parts list is only needed by
                    // `scan_segments` for closed-segment pinning; live writes already pin
                    // `active_cells_max_commit` above.
                    let meta = &mut *meta;
                    for (cell, head_epoch, part) in synced_parts {
                        let _completed = index_wal_part(
                            cell,
                            head_epoch,
                            part,
                            &mut meta.live_partials,
                            &mut meta.recovered,
                            Some(&mut meta.cell_live_bytes),
                            false,
                        );
                    }
                    meta.active_used_bytes =
                        st.active_sector.saturating_sub(1).saturating_mul(SECTOR_SIZE as u64);
                    meta.total_batches_synced = meta.total_batches_synced.saturating_add(1);
                    meta.total_entries_synced =
                        meta.total_entries_synced.saturating_add(group.len() as u64);
                }

                // Only roll when the remaining space in the active segment cannot fit the next
                // entry (NOT merely because we hit `MAX_BATCH_FRAME_BYTES` while room remains!).
                if idx < flat.len() {
                    let next_len = flat[idx].encoded_len()?;
                    let next_aligned = align_up_sector(
                        BATCH_HEADER_LEN
                            .checked_add(next_len)
                            .ok_or_else(|| FormatError::Corrupt("batch size overflow".into()))?,
                    )? as u64;
                    let rem_after = self
                        .segment_bytes
                        .saturating_sub(st.active_sector.saturating_mul(SECTOR_SIZE as u64));
                    if next_aligned > rem_after {
                        self.roll_segment(&mut st).await?;
                        rolled = true;
                    }
                }
            }
        }

        self.finish_post_sync(published_active, reset_any, rolled).await;
        Ok(())
    }

    async fn roll_segment(&self, st: &mut ActiveWriterState) -> Result<(), WalError> {
        if st.active_file.is_none() {
            let _created = self.ensure_active_segment(st).await?;
            return Ok(());
        }
        let old_seq = st.active_seq;
        let pred = PredecessorInfo {
            seq: old_seq,
            end_sector: st.active_sector,
            last_crc: st.active_last_crc,
        };
        let new_seq = old_seq
            .checked_add(1)
            .filter(|&s| s < u64::MAX)
            .ok_or_else(|| FormatError::Corrupt("WAL segment_seq exhausted".into()))?;
        let header = SegmentHeader {
            version: FORMAT.current,
            sector_size: SECTOR_SIZE as u32,
            wal_id: self.wal_id,
            segment_seq: new_seq,
            segment_bytes: self.segment_bytes,
            predecessor: pred,
            flags: 0,
        };
        // Seal `old_seq` BEFORE attempting `create_segment` so an ambiguous post-rename error
        // (where `seg-<new_seq>.wal` already names `pred.end_sector` on disk) can NEVER let a
        // later smaller append write past `pred.end_sector` into `old_seq` (review 916 #5346).
        st.roll_on_next = true;
        let new_file = match self
            .store
            .create_segment(new_seq, self.segment_bytes, header.clone())
            .await
        {
            Ok(file) => file,
            Err(io_err) if is_space_error(&io_err) => {
                // First drain any eligible closed segments (including any whose background
                // reclamation has not finished yet) and retry if anything was freed.
                let closed_before = self.meta.lock().unwrap().closed_segments.len();
                self.reclaim_eligible_segments().await;
                let closed_after = self.meta.lock().unwrap().closed_segments.len();
                let mut space_err = io_err;
                let mut retried_file = None;
                if closed_after < closed_before {
                    match self
                        .store
                        .create_segment(new_seq, self.segment_bytes, header.clone())
                        .await
                    {
                        Ok(file) => retried_file = Some(file),
                        Err(err) if is_space_error(&err) => space_err = err,
                        Err(err) => return Err(err.into()),
                    }
                }
                if let Some(file) = retried_file {
                    file
                } else {
                    // Steady-state 1-segment-capacity fallback: if no closed segments remain and
                    // every cell written to `old_seq` is already durably released to cold storage,
                    // close `st.active_file` (so POSIX frees its inode blocks on unlink),
                    // hard-unlink `old_seq` (never recycling into spares), and retry creating
                    // `new_seq` (PR #12 review).
                    let _reclaim = self.reclaim_lock.lock().await;
                    let can_reclaim_active = {
                        let meta = self.meta.lock().unwrap();
                        meta.closed_segments.is_empty()
                            && st.active_cells_max.iter().all(|(c, &max_seq)| {
                                meta.released_cells.get(c).copied().unwrap_or(0) >= max_seq
                            })
                    };
                    if !can_reclaim_active {
                        return Err(space_err.into());
                    }
                    // Transition to deferred-active state and drop the open fd BEFORE unlinking so
                    // POSIX reclaims the segment's disk blocks immediately.
                    st.active_file = None;
                    let old_cells = std::mem::take(&mut st.active_cells_max);
                    st.active_seq = new_seq;
                    st.pending_pred = pred;
                    st.active_sector = 1;
                    st.active_last_crc = 0;
                    st.roll_on_next = false;
                    {
                        let mut meta = self.meta.lock().unwrap();
                        meta.has_active_segment = false;
                        meta.active_used_bytes = 0;
                        meta.active_seq = new_seq;
                        meta.closed_segments
                            .push_back(ClosedSegment { seq: old_seq, cells_max_commit: old_cells });
                    }
                    // `target_spares = 0` forces hard unlink (never recycling into spares).
                    if let Err(rm_err) =
                        self.store.recycle_or_remove_segment(old_seq, self.segment_bytes, 0).await
                    {
                        log::warn!(
                            "cladefs: failed to unlink released active WAL segment {old_seq} \
                             during ENOSPC roll recovery: {rm_err}"
                        );
                        return Err(space_err.into());
                    }
                    {
                        let mut meta = self.meta.lock().unwrap();
                        if meta.closed_segments.front().is_some_and(|s| s.seq == old_seq) {
                            meta.closed_segments.pop_front();
                        }
                    }
                    self.space_notify.notify(usize::MAX);
                    let file =
                        self.store.create_segment(new_seq, self.segment_bytes, header).await?;
                    st.active_file = Some(file);
                    {
                        let mut meta = self.meta.lock().unwrap();
                        meta.has_active_segment = true;
                        meta.active_used_bytes = 0;
                    }
                    return Ok(());
                }
            }
            Err(err) => return Err(err.into()),
        };
        let old_cells = std::mem::take(&mut st.active_cells_max);
        st.active_seq = new_seq;
        st.active_file = Some(new_file);
        st.active_sector = 1;
        st.active_last_crc = 0;
        st.roll_on_next = false;
        {
            let mut meta = self.meta.lock().unwrap();
            meta.closed_segments
                .push_back(ClosedSegment { seq: old_seq, cells_max_commit: old_cells });
            meta.active_seq = new_seq;
            meta.active_used_bytes = 0;
        }
        Ok(())
    }

    /// Reclaims eligible closed segments strictly in FIFO prefix order under `reclaim_lock`,
    /// popping each segment ONLY after its disk unlink/recycle succeeds and halting immediately on
    /// error so no segment-number gap is ever introduced (review 899 #5286).
    async fn reclaim_eligible_segments(&self) {
        let _reclaim = self.reclaim_lock.lock().await;
        let mut reclaimed_any = false;
        loop {
            let next_seq = {
                let meta = self.meta.lock().unwrap();
                // Keep at least one published closed segment on disk as a durable high-water-mark
                // sentinel while no active segment has been published yet (matching TLA+
                // `ReclaimKeepsSentinel`, review 932 #5400).
                let min_closed_to_keep = if meta.has_active_segment { 0 } else { 1 };
                if meta.closed_segments.len() <= min_closed_to_keep {
                    break;
                }
                let Some(oldest) = meta.closed_segments.front() else {
                    break;
                };
                let all_released = oldest.cells_max_commit.iter().all(|(c, &max_seq)| {
                    meta.released_cells.get(c).copied().unwrap_or(0) >= max_seq
                });
                if !all_released {
                    break;
                }
                oldest.seq
            };
            let target_spares = self.effective_recycle_target();
            match self
                .store
                .recycle_or_remove_segment(next_seq, self.segment_bytes, target_spares)
                .await
            {
                Ok(()) => {
                    let mut meta = self.meta.lock().unwrap();
                    if meta.closed_segments.front().is_some_and(|s| s.seq == next_seq) {
                        meta.closed_segments.pop_front();
                        reclaimed_any = true;
                    }
                }
                Err(err) => {
                    log::warn!(
                        "cladefs: failed to reclaim WAL segment {next_seq}; stopping prefix \
                         reclamation to preserve continuity: {err}"
                    );
                    break;
                }
            }
        }
        if reclaimed_any {
            self.space_notify.notify(usize::MAX);
        }
    }

    /// Marks all commits for `cell` up through `through_commit` as durably acknowledged in cold
    /// object storage, dropping covered recovered entries and reclaiming any prefix of closed WAL
    /// segments whose cells are all released.
    pub async fn release_cell_through(&self, cell: CellId, through_commit: u64) {
        {
            let mut meta = self.meta.lock().unwrap();
            let slot = meta.released_cells.entry(cell).or_insert(0);
            *slot = (*slot).max(through_commit);

            let mut released_bytes = 0u64;
            if let Some(entries) = meta.recovered.get_mut(&cell) {
                entries.retain(|&seq, e| {
                    let keep = seq > through_commit;
                    if !keep {
                        released_bytes = released_bytes.saturating_add(recovered_entry_bytes(e));
                    }
                    keep
                });
                if entries.is_empty() {
                    meta.recovered.remove(&cell);
                    meta.cell_live_bytes.remove(&cell);
                } else if released_bytes > 0
                    && let Some(live) = meta.cell_live_bytes.get_mut(&cell)
                {
                    *live = live.saturating_sub(released_bytes);
                    if *live == 0 {
                        meta.cell_live_bytes.remove(&cell);
                    }
                }
            }
            // Retire any reset locator whose `commit_seq <= through_commit` even when newer
            // post-reset commits remain in `meta.recovered`: once cold storage covers the reset's
            // segment, FIFO reclamation may unlink that segment immediately, and any remaining
            // entries in `meta.recovered[cell]` are strictly post-reset (review 932 #5399).
            if meta.recovered_resets.get(&cell).is_some_and(|r| r.commit_seq <= through_commit) {
                meta.recovered_resets.remove(&cell);
            }
            meta.live_partials.retain(|k, _| !(k.0 == cell && k.2 <= through_commit));
        }
        self.reclaim_eligible_segments().await;
    }

    /// Returns `(total_batches_synced, total_entries_synced, active_seq, closed_segments_count)`.
    pub fn stats(&self) -> (u64, u64, u64, usize) {
        let meta = self.meta.lock().unwrap();
        (
            meta.total_batches_synced,
            meta.total_entries_synced,
            meta.active_seq,
            meta.closed_segments.len(),
        )
    }

    /// Closes this WAL cleanly (failing any future appends with [`WalError::Closed`]).
    pub fn close(&self) {
        {
            let mut q = self.queue.lock().unwrap();
            q.closed = true;
        }
        self.inflight_mem.close();
        self.space_notify.notify(usize::MAX);
    }
}

/// Owned RAII guard constructed BEFORE starting or spawning a group-commit flush so dropping the
/// task even before its first poll releases `leader_active` and fails queued waiters cleanly
/// without spawning recursively into a shutting-down runtime (review 899 #5300, review 916 #5364).
struct LeaderGuard {
    wal: Arc<PosixWal>,
    armed: bool,
    allow_handoff: bool,
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // If followers are waiting when an inline writer's future is cancelled, hand off draining
        // to a spawned `run_leader_loop` ONCE (`allow_handoff: false`) so no follower is stranded
        // and runtime shutdown never spawns recursively.
        if self.allow_handoff {
            let has_pending = {
                let q = self.wal.queue.lock().unwrap();
                !q.pending.is_empty() && !q.closed
            };
            if has_pending && let Ok(rt) = tokio::runtime::Handle::try_current() {
                let wal = Arc::clone(&self.wal);
                let handoff =
                    LeaderGuard { wal: Arc::clone(&wal), armed: true, allow_handoff: false };
                rt.spawn(async move {
                    wal.run_leader_loop(handoff).await;
                });
                return;
            }
        }
        let stranded = {
            let mut q = self.wal.queue.lock().unwrap();
            q.leader_active = false;
            std::mem::take(&mut q.pending)
        };
        for item in stranded {
            // Stranded waiter may already have dropped its future; ignore send error.
            let _ = item.done.send(Err(WalError::Sync(
                "WAL group-commit writer cancelled before flushing batch".into(),
            )));
        }
    }
}

struct ScannedWal {
    last_seq: u64,
    last_end_sector: u64,
    last_crc: u32,
    last_batch_seq: u64,
    closed_segments: VecDeque<ClosedSegment>,
    recovered: HashMap<CellId, BTreeMap<u64, RecoveredEntry>>,
    recovered_resets: HashMap<CellId, RecoveredPart>,
}

struct PartialMulti {
    streamed: bool,
    key_id: KeyId,
    salt: Salt,
    parts: Vec<RecoveredPart>,
}

fn recovered_entry_bytes(entry: &RecoveredEntry) -> u64 {
    entry.parts.iter().fold(0u64, |acc, part| acc.saturating_add(part.entry_len as u64))
}

fn insert_recovered_entry(
    recovered: &mut HashMap<CellId, BTreeMap<u64, RecoveredEntry>>,
    cell_live_bytes: Option<&mut HashMap<CellId, u64>>,
    cell: CellId,
    entry: RecoveredEntry,
) {
    let added = recovered_entry_bytes(&entry);
    let prev = recovered.entry(cell).or_default().insert(entry.commit_seq, entry);
    if let Some(live_map) = cell_live_bytes {
        let removed = prev.as_ref().map_or(0, recovered_entry_bytes);
        let slot = live_map.entry(cell).or_insert(0);
        *slot = slot.saturating_sub(removed).saturating_add(added);
        if *slot == 0 {
            live_map.remove(&cell);
        }
    }
}

/// Indexes one non-`Reset` [`RecoveredPart`] into `partials` and `recovered`, returning the
/// completed [`RecoveredEntry`]'s parts when this part completes a commit (`Full`, `Last`, or
/// `StreamEnd`) in $O(\log N)$ time (review 916 #5350, #5351, #5355).
#[allow(clippy::too_many_arguments)]
fn index_wal_part(
    cell: CellId,
    head_epoch: u64,
    part: RecoveredPart,
    partials: &mut BTreeMap<(CellId, u64, u64), PartialMulti>,
    recovered: &mut HashMap<CellId, BTreeMap<u64, RecoveredEntry>>,
    cell_live_bytes: Option<&mut HashMap<CellId, u64>>,
    collect_completed: bool,
) -> Option<Vec<RecoveredPart>> {
    let key = (cell, head_epoch, part.commit_seq);
    match part.kind {
        ChunkKind::Full => {
            partials.remove(&key);
            let parts = vec![part];
            let ret = if collect_completed { Some(parts.clone()) } else { None };
            insert_recovered_entry(
                recovered,
                cell_live_bytes,
                cell,
                RecoveredEntry {
                    cell,
                    head_epoch,
                    commit_seq: part.commit_seq,
                    key_id: part.key_id,
                    streamed: false,
                    parts,
                },
            );
            ret
        }
        ChunkKind::First => {
            partials.insert(
                key,
                PartialMulti {
                    streamed: false,
                    key_id: part.key_id,
                    salt: part.salt,
                    parts: vec![part],
                },
            );
            None
        }
        ChunkKind::Middle => {
            if let Some(acc) = partials.get_mut(&key) {
                let expected_idx = usize::try_from(part.part_idx);
                if !acc.streamed
                    && expected_idx == Ok(acc.parts.len())
                    && acc.key_id == part.key_id
                    && acc.salt == part.salt
                {
                    acc.parts.push(part);
                } else {
                    partials.remove(&key);
                }
            }
            None
        }
        ChunkKind::Last => {
            if let Some(mut acc) = partials.remove(&key) {
                let expected_idx = usize::try_from(part.part_idx);
                if !acc.streamed
                    && expected_idx == Ok(acc.parts.len())
                    && acc.key_id == part.key_id
                    && acc.salt == part.salt
                {
                    acc.parts.push(part);
                    let parts = acc.parts.clone();
                    insert_recovered_entry(
                        recovered,
                        cell_live_bytes,
                        cell,
                        RecoveredEntry {
                            cell,
                            head_epoch,
                            commit_seq: part.commit_seq,
                            key_id: acc.key_id,
                            streamed: false,
                            parts: acc.parts,
                        },
                    );
                    return Some(parts);
                }
            }
            None
        }
        ChunkKind::StreamPart => {
            if part.part_idx == 0 {
                partials.insert(
                    key,
                    PartialMulti {
                        streamed: true,
                        key_id: part.key_id,
                        salt: part.salt,
                        parts: vec![part],
                    },
                );
            } else if let Some(acc) = partials.get_mut(&key) {
                let expected_idx = usize::try_from(part.part_idx);
                if acc.streamed
                    && expected_idx == Ok(acc.parts.len())
                    && acc.key_id == part.key_id
                    && acc.salt == part.salt
                {
                    acc.parts.push(part);
                } else {
                    partials.remove(&key);
                }
            }
            None
        }
        ChunkKind::StreamEnd => {
            if part.part_idx == 0 {
                partials.remove(&key);
                let parts = vec![part];
                insert_recovered_entry(
                    recovered,
                    cell_live_bytes,
                    cell,
                    RecoveredEntry {
                        cell,
                        head_epoch,
                        commit_seq: part.commit_seq,
                        key_id: part.key_id,
                        streamed: true,
                        parts: parts.clone(),
                    },
                );
                Some(parts)
            } else if let Some(mut acc) = partials.remove(&key) {
                let expected_idx = usize::try_from(part.part_idx);
                if acc.streamed
                    && expected_idx == Ok(acc.parts.len())
                    && acc.key_id == part.key_id
                    && acc.salt == part.salt
                {
                    acc.parts.push(part);
                    let parts = acc.parts.clone();
                    insert_recovered_entry(
                        recovered,
                        cell_live_bytes,
                        cell,
                        RecoveredEntry {
                            cell,
                            head_epoch,
                            commit_seq: part.commit_seq,
                            key_id: acc.key_id,
                            streamed: true,
                            parts: acc.parts,
                        },
                    );
                    return Some(parts);
                }
                None
            } else {
                None
            }
        }
        ChunkKind::Reset => None,
    }
}

/// Pins every segment referenced by `parts` for `cell` at `commit_seq.max(1)` so only completed
/// commits and authenticated resets retain segments on startup (review 916 #5348, #5350).
fn pin_parts_in_segments(
    cell: CellId,
    commit_seq: u64,
    parts: &[RecoveredPart],
    closed_segments: &mut VecDeque<ClosedSegment>,
    current_seq: u64,
    current_cells_max: &mut HashMap<CellId, u64>,
) {
    let pin_seq = commit_seq.max(1);
    for part in parts {
        if part.seg_seq == current_seq {
            let slot = current_cells_max.entry(cell).or_insert(0);
            *slot = (*slot).max(pin_seq);
        } else if let Some(seg) = closed_segments.iter_mut().find(|s| s.seq == part.seg_seq) {
            let slot = seg.cells_max_commit.entry(cell).or_insert(0);
            *slot = (*slot).max(pin_seq);
        }
    }
}

/// Probes sectors `(stop_sector + 1)..max_sectors` of the final WAL segment in bounded 1 MiB
/// chunks and fails closed if any subsequent intact batch frame belongs to this same segment
/// incarnation `(wal_id, seq)` with `batch_seq > last_batch_seq` (proving interior damage rather
/// than an unwritten or torn tail; review 916 #5363).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn check_final_segment_no_interior_damage(
    seg_file: &dyn WalSegmentFile,
    wal_id: [u8; 16],
    seq: u64,
    stop_sector: u64,
    max_sectors: u64,
    last_batch_seq: u64,
) -> Result<(), WalError> {
    let Some(mut probe_sector) = stop_sector.checked_add(1) else {
        return Ok(());
    };
    let chunk_sectors = (TAIL_PROBE_CHUNK_BYTES / SECTOR_SIZE).max(1);
    while probe_sector < max_sectors {
        let remaining = max_sectors.saturating_sub(probe_sector);
        let batch_sectors = remaining.min(chunk_sectors as u64);
        let Ok(batch_sectors_usize) = usize::try_from(batch_sectors) else {
            return Err(FormatError::Corrupt(format!(
                "segment {seq} tail probe sector count {batch_sectors} overflows usize"
            ))
            .into());
        };
        let Some(offset_u64) = probe_sector.checked_mul(SECTOR_SIZE as u64) else {
            break;
        };
        let Some(read_bytes) = batch_sectors_usize.checked_mul(SECTOR_SIZE) else {
            break;
        };
        let chunk = seg_file.read_range(offset_u64, read_bytes).await?;
        let mut s: usize = 0;
        while s < batch_sectors_usize {
            let Some(local_off) = s.checked_mul(SECTOR_SIZE) else {
                break;
            };
            let Some(local_end) = local_off.checked_add(SECTOR_SIZE) else {
                break;
            };
            let Some(sec_bytes) = chunk.get(local_off..local_end) else {
                break;
            };
            if let Ok(hdr) = BatchHeader::decode(sec_bytes)
                && hdr.wal_id == wal_id
                && hdr.segment_seq == seq
                && hdr.batch_seq > last_batch_seq
                && let Ok(frame_bytes) = hdr.frame_bytes()
                && let Ok(frame_sectors) = hdr.frame_sectors()
                && let Some(cur_sector) = probe_sector.checked_add(s as u64)
                && let Some(end_sector) = cur_sector.checked_add(frame_sectors)
                && end_sector <= max_sectors
                && let Some(frame_off) = cur_sector.checked_mul(SECTOR_SIZE as u64)
            {
                let frame_buf = seg_file.read_range(frame_off, frame_bytes).await?;
                if scan_batch_frame_meta(&frame_buf).is_ok() {
                    return Err(FormatError::Corrupt(format!(
                        "interior corruption in final WAL segment {seq}: stopped at sector \
                         {stop_sector} but intact later frame (batch_seq={}) exists at sector \
                         {cur_sector}",
                        hdr.batch_seq
                    ))
                    .into());
                }
            }
            s = s.saturating_add(1);
        }
        probe_sector = probe_sector.saturating_add(batch_sectors);
    }
    Ok(())
}

/// Scans all surviving segment files in ascending order with bounded per-frame reads, verifying
/// superblock ownership, RocksDB-style [`PredecessorInfo`] continuity (capping each predecessor
/// segment at its successor's sealed `end_sector` so an un-acknowledged tail `pwrite` before a
/// failed `fdatasync` + roll never breaks recovery; review 899 #5285), per-frame CRCs and
/// monotonic `batch_seq`, [`ChunkKind::Reset`] attachment boundaries (#5289), and lightweight
/// locator indexing for both multi-part and streamed commits (#5294, #5299).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn scan_segments(
    store: &dyn ErasedWalStore,
    sb: Superblock,
) -> Result<Option<ScannedWal>, WalError> {
    let seqs = store.list_segments().await?;
    if seqs.is_empty() {
        return Ok(None);
    }

    let max_sectors = sb.segment_bytes.checked_div(SECTOR_SIZE as u64).unwrap_or(0);

    // Pass 1: read and validate every segment's 4 KiB header and contiguous sequence numbers.
    let mut seg_headers: Vec<(u64, SegmentHeader)> = Vec::with_capacity(seqs.len());
    for (idx, &seq) in seqs.iter().enumerate() {
        let seg_file = store.open_segment(seq, sb.segment_bytes).await?;
        let hdr_bytes = seg_file.read_range(0, SECTOR_SIZE).await?;
        let hdr = SegmentHeader::decode(&hdr_bytes)?;
        if hdr.wal_id != sb.wal_id {
            return Err(FormatError::Corrupt(format!(
                "segment {seq} wal_id {} != superblock {}",
                format_wal_uuid(hdr.wal_id),
                format_wal_uuid(sb.wal_id)
            ))
            .into());
        }
        if hdr.segment_seq != seq {
            return Err(FormatError::Corrupt(format!(
                "segment filename seq {seq} != header seq {}",
                hdr.segment_seq
            ))
            .into());
        }
        if hdr.segment_bytes != sb.segment_bytes {
            return Err(FormatError::Corrupt(format!(
                "segment {seq} size {} != superblock {}",
                hdr.segment_bytes, sb.segment_bytes
            ))
            .into());
        }
        if idx > 0 {
            let Some(&(prev_seq, _)) = idx.checked_sub(1).and_then(|p| seg_headers.get(p)) else {
                return Err(FormatError::Corrupt("segment header index underflow".into()).into());
            };
            let expected_seq = prev_seq.checked_add(1).ok_or_else(|| {
                FormatError::Corrupt(format!("segment_seq overflow after {prev_seq}"))
            })?;
            if seq != expected_seq || hdr.predecessor.seq != prev_seq {
                return Err(FormatError::Corrupt(format!(
                    "segment {seq} predecessor sequence mismatch: header {:?} vs previous {prev_seq}",
                    hdr.predecessor
                ))
                .into());
            }
            if hdr.predecessor.end_sector == 0 || hdr.predecessor.end_sector > max_sectors {
                return Err(FormatError::Corrupt(format!(
                    "segment {seq} predecessor end_sector {} out of bounds 1..={max_sectors}",
                    hdr.predecessor.end_sector
                ))
                .into());
            }
            if hdr.predecessor.end_sector == 1 && hdr.predecessor.last_crc != 0 {
                return Err(FormatError::Corrupt(format!(
                    "segment {seq} predecessor has empty end_sector=1 with non-zero crc {:#x}",
                    hdr.predecessor.last_crc
                ))
                .into());
            }
        }
        seg_headers.push((seq, hdr));
    }

    let mut closed_segments: VecDeque<ClosedSegment> = VecDeque::new();
    let mut recovered: HashMap<CellId, BTreeMap<u64, RecoveredEntry>> = HashMap::new();
    let mut recovered_resets: HashMap<CellId, RecoveredPart> = HashMap::new();
    let mut partials: BTreeMap<(CellId, u64, u64), PartialMulti> = BTreeMap::new();

    let mut prev: Option<(u64, u64, u32)> = None;
    let mut last_batch_seq: u64 = 0;

    // Pass 2: stream each segment one batch frame at a time, capped by its successor's sealed
    // `PredecessorInfo` boundary when a successor segment exists.
    for (idx, &(seq, _hdr)) in seg_headers.iter().enumerate() {
        let seg_file = store.open_segment(seq, sb.segment_bytes).await?;
        let successor = idx.checked_add(1).and_then(|n| seg_headers.get(n)).map(|(_, h)| h);
        let (cap_sector, expected_crc) = match successor {
            Some(next_hdr) => {
                (next_hdr.predecessor.end_sector, Some(next_hdr.predecessor.last_crc))
            }
            None => (max_sectors, None),
        };

        let mut sector: u64 = 1;
        let mut seg_last_crc: u32 = 0;
        let mut cells_max_commit: HashMap<CellId, u64> = HashMap::new();

        while sector < cap_sector {
            let Some(offset_u64) = sector.checked_mul(SECTOR_SIZE as u64) else {
                break;
            };
            let first_sector = seg_file.read_range(offset_u64, SECTOR_SIZE).await?;
            let frame_hdr = match BatchHeader::decode(&first_sector) {
                Ok(hdr) => hdr,
                Err(err) => {
                    if expected_crc.is_some() {
                        return Err(FormatError::Corrupt(format!(
                            "segment {seq} sector {sector} (before successor cap {cap_sector}): \
                             {err}"
                        ))
                        .into());
                    }
                    // Final segment: reached unwritten zeros or a torn tail sector.
                    break;
                }
            };
            if frame_hdr.wal_id != sb.wal_id || frame_hdr.segment_seq != seq {
                if expected_crc.is_some() {
                    return Err(FormatError::Corrupt(format!(
                        "segment {seq} sector {sector} stale frame before successor cap {cap_sector}"
                    ))
                    .into());
                }
                // Stale bytes from a recycled/different segment in the final segment: stop here.
                break;
            }
            if last_batch_seq > 0 {
                let Some(expected_batch) = last_batch_seq.checked_add(1) else {
                    break;
                };
                if frame_hdr.batch_seq != expected_batch {
                    if expected_crc.is_some() {
                        return Err(FormatError::Corrupt(format!(
                            "segment {seq} sector {sector} batch_seq {} != expected \
                             {expected_batch} before successor cap {cap_sector}",
                            frame_hdr.batch_seq
                        ))
                        .into());
                    }
                    break;
                }
            }
            let frame_bytes = match frame_hdr.frame_bytes() {
                Ok(b) => b,
                Err(err) => {
                    if expected_crc.is_some() {
                        return Err(err.into());
                    }
                    break;
                }
            };
            let frame_sectors = match frame_hdr.frame_sectors() {
                Ok(s) => s,
                Err(err) => {
                    if expected_crc.is_some() {
                        return Err(err.into());
                    }
                    break;
                }
            };
            let Some(next_sector) = sector.checked_add(frame_sectors) else {
                if expected_crc.is_some() {
                    return Err(FormatError::Corrupt("WAL sector overflow".into()).into());
                }
                break;
            };
            if next_sector > cap_sector {
                if expected_crc.is_some() {
                    return Err(FormatError::Corrupt(format!(
                        "segment {seq} frame at sector {sector} spans past successor cap \
                         {cap_sector}"
                    ))
                    .into());
                }
                break;
            }

            let frame_buf = if frame_bytes == SECTOR_SIZE {
                first_sector
            } else {
                seg_file.read_range(offset_u64, frame_bytes).await?
            };
            // Validate CRC + entry wire headers WITHOUT cloning ciphertext payloads (review 916 #5354).
            let (verified_hdr, entry_metas, _consumed) = match scan_batch_frame_meta(&frame_buf) {
                Ok(decoded) => decoded,
                Err(err) => {
                    if expected_crc.is_some() {
                        return Err(FormatError::Corrupt(format!(
                            "segment {seq} sector {sector} corrupt frame before successor cap \
                             {cap_sector}: {err}"
                        ))
                        .into());
                    }
                    // Single-fdatasync WAL tail-truncation boundary (RocksDB
                    // `kTolerateCorruptedTailRecords` / FoundationDB `host_fs::crash`): a power
                    // loss during an in-flight `O_DIRECT` `pwrite` before `fdatasync` returns can
                    // leave torn bytes at the tail of the final segment. We stop here and let
                    // `check_final_segment_no_interior_damage` fail closed if any intact later
                    // frame exists past this sector (review 916 #5363, review 932 #5401).
                    break;
                }
            };

            last_batch_seq = verified_hdr.batch_seq;
            seg_last_crc = verified_hdr.header_crc;
            sector = next_sector;

            for meta in entry_metas {
                let entry_offset = offset_u64
                    .checked_add(meta.rel_offset)
                    .ok_or_else(|| FormatError::Corrupt("WAL entry offset overflow".into()))?;
                let part = RecoveredPart {
                    seg_seq: seq,
                    entry_offset,
                    entry_len: meta.entry_len,
                    commit_seq: meta.commit_seq,
                    kind: meta.kind,
                    part_idx: meta.part_idx,
                    key_id: meta.key_id,
                    salt: meta.salt,
                };
                if meta.kind == ChunkKind::Reset {
                    // Record the attachment boundary and clear post-reset replay state, while
                    // pinning BOTH the reset segment AND all pre-reset segments until `opened()`
                    // authenticates the reset tag under the cell's DEK (review 916 #5348, #5349).
                    recovered.remove(&meta.cell);
                    partials.retain(|k, _| k.0 != meta.cell);
                    let slot = cells_max_commit.entry(meta.cell).or_insert(0);
                    *slot = (*slot).max(meta.commit_seq.max(1));
                    recovered_resets.insert(meta.cell, part);
                    continue;
                }

                // Pin segments ONLY once a commit completes (`Full`, `Last`, `StreamEnd`) so
                // interrupted partial multi-part/streamed commits never block FIFO reclamation on
                // startup (review 916 #5350).
                if let Some(completed_parts) = index_wal_part(
                    meta.cell,
                    meta.head_epoch,
                    part,
                    &mut partials,
                    &mut recovered,
                    None,
                    true,
                ) {
                    pin_parts_in_segments(
                        meta.cell,
                        meta.commit_seq,
                        &completed_parts,
                        &mut closed_segments,
                        seq,
                        &mut cells_max_commit,
                    );
                }
            }
        }

        if let Some(expected_crc) = expected_crc {
            if sector != cap_sector || seg_last_crc != expected_crc {
                return Err(FormatError::Corrupt(format!(
                    "segment {seq} predecessor mismatch against successor: scanned \
                     (end_sector={sector}, crc={seg_last_crc:#x}) != expected \
                     (end_sector={cap_sector}, crc={expected_crc:#x})"
                ))
                .into());
            }
        } else if sector < max_sectors {
            // Final segment stopped before EOF: verify no intact later frame of THIS segment
            // incarnation exists beyond `sector` (detecting interior corruption; review 916 #5363).
            check_final_segment_no_interior_damage(
                &*seg_file,
                sb.wal_id,
                seq,
                sector,
                max_sectors,
                last_batch_seq,
            )
            .await?;
        }

        closed_segments.push_back(ClosedSegment { seq, cells_max_commit });
        prev = Some((seq, sector, seg_last_crc));
    }

    let Some((last_seq, last_end_sector, last_crc)) = prev else {
        return Ok(None);
    };
    Ok(Some(ScannedWal {
        last_seq,
        last_end_sector,
        last_crc,
        last_batch_seq,
        closed_segments,
        recovered,
        recovered_resets,
    }))
}

/// 4-state per-cell state machine synchronizing `Record::wal` CAS attach and detach operations
/// against concurrent `Fsync::Wal` writes and cold-bucket upload acknowledgements (board 16717).
///
/// Safety invariants (modeled in `specs/wal/Wal.tla`):
/// 1. No `Fsync::Wal` commit is acknowledged until BOTH its WAL record is `fdatasync`ed AND
///    `<C>head.wal == Some(wal_id)` (or cold storage has already acknowledged that commit).
/// 2. `<C>head.wal` is never cleared to `None` while any WAL append is in flight (`in_flight > 0`)
///    or any WAL-backed commit remains un-acknowledged in cold storage (`cold_acked < max_wal`).
/// 3. At most one `Writer::set_wal` CAS is in flight at any time (`Attaching` / `Detaching`).
/// 4. Detach waits for `Bucket::rewritable` outside the lock and aborts cleanly with zero wasted
///    CAS if a new WAL write arrives during the pacing window.
#[derive(Debug)]
pub struct WalHeadController {
    inner: Mutex<WalHeadInner>,
    changed: Event,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachState {
    Detached,
    Attaching,
    Attached,
    Detaching,
    /// Previous `Writer::set_wal` CAS was dropped/cancelled or returned an ambiguous error; the
    /// remote head state is unknown until reconciled by the next `Writer::set_wal` (review 899
    /// #5288).
    Unknown,
}

#[derive(Debug)]
struct WalHeadInner {
    state: AttachState,
    attached_wal: Option<[u8; 16]>,
    max_wal_commit: u64,
    cold_acked: u64,
    in_flight: usize,
    /// True whenever the next WAL commit starts a fresh attachment (`head.wal == None` or after
    /// detach) and must prepend [`ChunkKind::Reset`] before its payload (review 899 #5289).
    needs_reset: bool,
    /// Set when `detach_on_close` begins shutdown so no new `begin_append` can enter concurrently
    /// (review 899 #5306).
    closing: bool,
}

/// RAII guard holding `in_flight` across one `Fsync::Wal` append + attach cycle so concurrent cold
/// upload acks never race to detach `Record::wal` while an append is in progress.
pub struct WalAppendGuard<'a> {
    ctrl: &'a WalHeadController,
}

impl Drop for WalAppendGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.ctrl.inner.lock().unwrap();
        inner.in_flight = inner.in_flight.saturating_sub(1);
        if inner.in_flight == 0 {
            self.ctrl.changed.notify(usize::MAX);
        }
    }
}

/// RAII guard returned while [`WalHeadController`] remains in `AttachState::Detaching` after
/// `writer.set_wal(None)` succeeded, keeping new WAL appends and reattachments blocked until
/// [`PosixWal::release_cell_through`] finishes for the detached attachment (review 1036 #5665).
pub struct DetachReleaseGuard {
    ctrl: Arc<WalHeadController>,
}

impl Drop for DetachReleaseGuard {
    fn drop(&mut self) {
        let mut inner = self.ctrl.inner.lock().unwrap();
        inner.state = AttachState::Detached;
        inner.attached_wal = None;
        inner.needs_reset = true;
        self.ctrl.changed.notify(usize::MAX);
    }
}

impl WalHeadController {
    /// Creates a new controller initialized from the cell's current bucket head (`initial_wal` is
    /// `head.wal`, e.g. `Some(wal_id)` on crash recovery / reattach) and initial cold-acknowledged
    /// commit epoch.
    pub fn new(initial_wal: Option<[u8; 16]>, cold_acked: u64, initial_max_wal: u64) -> Self {
        Self {
            inner: Mutex::new(WalHeadInner {
                state: if initial_wal.is_some() {
                    AttachState::Attached
                } else {
                    AttachState::Detached
                },
                attached_wal: initial_wal,
                max_wal_commit: initial_max_wal,
                cold_acked,
                in_flight: 0,
                needs_reset: initial_wal.is_none(),
                closing: false,
            }),
            changed: Event::new(),
        }
    }

    /// Records the highest commit epoch replayed from the WAL on startup/reattach before allowing
    /// cold-ack detach to clear `Record::wal`.
    pub fn note_replayed_through(&self, replay_end_epoch: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.max_wal_commit = inner.max_wal_commit.max(replay_end_epoch);
    }

    /// Advances the cold-acknowledged commit watermark.
    pub fn note_cold_acked(&self, cold_acked: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.cold_acked = inner.cold_acked.max(cold_acked);
    }

    /// Returns the highest commit epoch written to (or replayed from) the POSIX WAL for this cell.
    pub fn max_wal_commit(&self) -> u64 {
        self.inner.lock().unwrap().max_wal_commit
    }

    /// Returns whether the next WAL commit for this cell must prepend a [`ChunkKind::Reset`]
    /// attachment boundary record (review 899 #5289).
    pub fn needs_reset(&self) -> bool {
        self.inner.lock().unwrap().needs_reset
    }

    /// Clears `needs_reset` once a batch carrying [`ChunkKind::Reset`] has been durably synced to
    /// the WAL volume.
    pub fn note_reset_synced(&self) {
        self.inner.lock().unwrap().needs_reset = false;
    }

    /// Returns whether the cell's latest WAL commit must remain pinned on the WAL volume so a
    /// crash before confirmed `Detached` remains discoverable by the drainer (review 899 #5287,
    /// #5288).
    pub fn keeps_wal_pinned(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.state != AttachState::Detached || inner.in_flight > 0
    }

    /// Returns whether cold object storage has caught up with all WAL commits and no WAL append is
    /// currently in flight, so [`Self::maybe_detach`] can clear `Record::wal = None`.
    pub fn can_detach(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
        !inner.closing
            && matches!(inner.state, AttachState::Attached | AttachState::Unknown)
            && (!wait_in_flight || inner.in_flight == 0)
            && inner.cold_acked >= inner.max_wal_commit
    }

    /// Marks an `Fsync::Wal` append in flight, blocking `maybe_detach` and `detach_on_close` until
    /// the returned guard is dropped. Returns `None` once clean shutdown (`detach_on_close`) has
    /// begun (review 899 #5306).
    pub fn begin_append(&self) -> Option<WalAppendGuard<'_>> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closing {
            return None;
        }
        inner.in_flight = inner.in_flight.saturating_add(1);
        Some(WalAppendGuard { ctrl: self })
    }

    /// Returns true if a background `Detaching` bucket CAS is currently in flight.
    pub fn is_detaching(&self) -> bool {
        self.inner.lock().unwrap().state == AttachState::Detaching
    }

    /// Waits for any in-flight `Detaching` CAS to finish before an active append inspects
    /// [`Self::needs_reset`] and writes to `PosixWal`. Callers must hold a [`WalAppendGuard`] from
    /// [`Self::begin_append`] so no new detach can start after this returns.
    pub async fn wait_not_detaching(&self) {
        loop {
            let listener = {
                let inner = self.inner.lock().unwrap();
                if inner.state != AttachState::Detaching {
                    return;
                }
                self.changed.listen()
            };
            listener.await;
        }
    }

    /// Ensures `<C>head.wal == Some(wal_id)` after `commit_epoch` has been synced to the POSIX
    /// WAL, coalescing concurrent callers into a single `Writer::set_wal(Some(wal_id))` CAS.
    ///
    /// Returns immediately with zero bucket calls if already `Attached` to `wal_id`, or if cold
    /// storage has already acknowledged `commit_epoch` while `Detached`/`Unknown`. Never
    /// short-circuits on `Unknown` while `commit_epoch > cold_acked` (review 899 #5288).
    pub async fn ensure_attached<B: Bucket>(
        &self,
        writer: &Writer<B>,
        wal_id: [u8; 16],
        commit_epoch: u64,
    ) -> Result<(), bucket_cell::Error> {
        if !bucket_cell::rules().wal_cas_before_ack {
            let mut inner = self.inner.lock().unwrap();
            inner.max_wal_commit = inner.max_wal_commit.max(commit_epoch);
            return Ok(());
        }
        loop {
            let listener = {
                let mut inner = self.inner.lock().unwrap();
                inner.max_wal_commit = inner.max_wal_commit.max(commit_epoch);
                match inner.state {
                    AttachState::Attached if inner.attached_wal == Some(wal_id) => return Ok(()),
                    AttachState::Detached | AttachState::Unknown | AttachState::Attached => {
                        if inner.cold_acked >= commit_epoch {
                            return Ok(());
                        }
                        inner.state = AttachState::Attaching;
                        None
                    }
                    AttachState::Attaching | AttachState::Detaching => Some(self.changed.listen()),
                }
            };

            if let Some(listener) = listener {
                listener.await;
                continue;
            }

            // We own the `Attaching` transition; run `Writer::set_wal` outside the lock.
            // On drop/cancellation, transition to `Unknown` (NOT `Detached`) so neither cold-ack
            // reclamation nor subsequent attaches assume an unverified head state (review 899 #5288).
            struct AttachCancelGuard<'a> {
                ctrl: &'a WalHeadController,
                armed: bool,
            }
            impl Drop for AttachCancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let mut inner = self.ctrl.inner.lock().unwrap();
                        if inner.state == AttachState::Attaching {
                            inner.state = AttachState::Unknown;
                        }
                        self.ctrl.changed.notify(usize::MAX);
                    }
                }
            }
            let mut guard = AttachCancelGuard { ctrl: self, armed: true };
            let res = writer.set_wal(Some(wal_id)).await;
            guard.armed = false;
            let mut inner = self.inner.lock().unwrap();
            match res {
                Ok(_) => {
                    inner.state = AttachState::Attached;
                    inner.attached_wal = Some(wal_id);
                    self.changed.notify(usize::MAX);
                    return Ok(());
                }
                Err(err) => {
                    inner.state = AttachState::Unknown;
                    self.changed.notify(usize::MAX);
                    return Err(err);
                }
            }
        }
    }

    /// Updates cold-ack progress and immediately detaches `Record::wal = None` via CAS as soon as
    /// cold uploads have caught up (`cold_acked >= max_wal_commit`) and no WAL append is in
    /// flight. Respects `bucket.rewritable` outside the lock and aborts cleanly if a new WAL
    /// write arrives during the wait.
    pub async fn maybe_detach<B: Bucket>(
        &self,
        writer: &Writer<B>,
        bucket: &B,
        cold_acked: u64,
    ) -> Result<bool, bucket_cell::Error> {
        let should_wait = {
            let mut inner = self.inner.lock().unwrap();
            inner.cold_acked = inner.cold_acked.max(cold_acked);
            let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
            !inner.closing
                && matches!(inner.state, AttachState::Attached | AttachState::Unknown)
                && (!wait_in_flight || inner.in_flight == 0)
                && inner.cold_acked >= inner.max_wal_commit
        };
        if !should_wait {
            return Ok(false);
        }

        // Wait for bucket rewrite pacing (0ns on S3/local/memory, ~1s on GCS) WITHOUT holding the
        // lock so new `Fsync::Wal` appends proceed at full speed and abort this detach cleanly.
        bucket.rewritable(&layout::head(writer.cell())).await;

        {
            let mut inner = self.inner.lock().unwrap();
            let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
            if inner.closing
                || !matches!(inner.state, AttachState::Attached | AttachState::Unknown)
                || (wait_in_flight && inner.in_flight > 0)
                || inner.cold_acked < inner.max_wal_commit
            {
                return Ok(false);
            }
            inner.state = AttachState::Detaching;
        }

        struct DetachCancelGuard<'a> {
            ctrl: &'a WalHeadController,
            armed: bool,
        }
        impl Drop for DetachCancelGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut inner = self.ctrl.inner.lock().unwrap();
                    if inner.state == AttachState::Detaching {
                        inner.state = AttachState::Unknown;
                        inner.needs_reset = true;
                    }
                    self.ctrl.changed.notify(usize::MAX);
                }
            }
        }
        let mut guard = DetachCancelGuard { ctrl: self, armed: true };
        let res = writer.set_wal(None).await;
        guard.armed = false;
        let mut inner = self.inner.lock().unwrap();
        match res {
            Ok(swapped) => {
                inner.state = AttachState::Detached;
                inner.attached_wal = None;
                inner.needs_reset = true;
                self.changed.notify(usize::MAX);
                Ok(swapped)
            }
            Err(err) => {
                inner.state = AttachState::Unknown;
                inner.needs_reset = true;
                self.changed.notify(usize::MAX);
                Err(err)
            }
        }
    }

    /// Like [`Self::maybe_detach`], but keeps `AttachState::Detaching` held via the returned
    /// [`DetachReleaseGuard`] so the caller can run [`PosixWal::release_cell_through`] BEFORE
    /// publishing `AttachState::Detached` and waking new WAL appenders/reattachments
    /// (review 1036 #5665).
    pub async fn maybe_detach_guard<B: Bucket>(
        self: &Arc<Self>,
        writer: &Writer<B>,
        bucket: &B,
        cold_acked: u64,
    ) -> Result<Option<(bool, DetachReleaseGuard)>, bucket_cell::Error> {
        let should_wait = {
            let mut inner = self.inner.lock().unwrap();
            inner.cold_acked = inner.cold_acked.max(cold_acked);
            let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
            !inner.closing
                && matches!(inner.state, AttachState::Attached | AttachState::Unknown)
                && (!wait_in_flight || inner.in_flight == 0)
                && inner.cold_acked >= inner.max_wal_commit
        };
        if !should_wait {
            return Ok(None);
        }

        bucket.rewritable(&layout::head(writer.cell())).await;

        {
            let mut inner = self.inner.lock().unwrap();
            let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
            if inner.closing
                || !matches!(inner.state, AttachState::Attached | AttachState::Unknown)
                || (wait_in_flight && inner.in_flight > 0)
                || inner.cold_acked < inner.max_wal_commit
            {
                return Ok(None);
            }
            inner.state = AttachState::Detaching;
        }

        struct DetachCancelGuard<'a> {
            ctrl: &'a WalHeadController,
            armed: bool,
        }
        impl Drop for DetachCancelGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut inner = self.ctrl.inner.lock().unwrap();
                    if inner.state == AttachState::Detaching {
                        inner.state = AttachState::Unknown;
                        inner.needs_reset = true;
                    }
                    self.ctrl.changed.notify(usize::MAX);
                }
            }
        }
        let mut guard = DetachCancelGuard { ctrl: self, armed: true };
        let res = writer.set_wal(None).await;
        guard.armed = false;
        match res {
            Ok(swapped) => Ok(Some((swapped, DetachReleaseGuard { ctrl: Arc::clone(self) }))),
            Err(err) => {
                let mut inner = self.inner.lock().unwrap();
                inner.state = AttachState::Unknown;
                inner.needs_reset = true;
                self.changed.notify(usize::MAX);
                Err(err)
            }
        }
    }

    /// Synchronously clears `Record::wal = None` when an explicit durability barrier
    /// (`Uploader::uploaded` / `SyncCell`) completes and cold storage has already acknowledged
    /// every WAL commit, waiting for any in-flight attach/detach transition to settle first so
    /// another host can take the cell immediately without waiting for `Options::wal_detach_idle`
    /// (board 16921). Keeps `AttachState::Detaching` held via [`DetachReleaseGuard`] until the
    /// caller completes [`PosixWal::release_cell_through`] (review 1036 #5665).
    pub async fn detach_if_caught_up_guard<B: Bucket>(
        self: &Arc<Self>,
        writer: &Writer<B>,
        cold_acked: u64,
    ) -> Result<Option<(bool, DetachReleaseGuard)>, bucket_cell::Error> {
        loop {
            let listener = {
                let mut inner = self.inner.lock().unwrap();
                inner.cold_acked = inner.cold_acked.max(cold_acked);
                let wait_in_flight = bucket_cell::rules().wal_detach_waits_in_flight;
                if matches!(inner.state, AttachState::Attaching | AttachState::Detaching) {
                    Some(self.changed.listen())
                } else if inner.closing
                    || inner.state == AttachState::Detached
                    || (wait_in_flight && inner.in_flight > 0)
                    || inner.cold_acked < inner.max_wal_commit
                {
                    return Ok(None);
                } else {
                    inner.state = AttachState::Detaching;
                    None
                }
            };
            if let Some(listener) = listener {
                listener.await;
                continue;
            }
            struct DetachBarrierCancelGuard<'a> {
                ctrl: &'a WalHeadController,
                armed: bool,
            }
            impl Drop for DetachBarrierCancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let mut inner = self.ctrl.inner.lock().unwrap();
                        if inner.state == AttachState::Detaching {
                            inner.state = AttachState::Unknown;
                            inner.needs_reset = true;
                        }
                        self.ctrl.changed.notify(usize::MAX);
                    }
                }
            }
            let mut guard = DetachBarrierCancelGuard { ctrl: self, armed: true };
            let res = writer.set_wal(None).await;
            guard.armed = false;
            return match res {
                Ok(swapped) => Ok(Some((swapped, DetachReleaseGuard { ctrl: Arc::clone(self) }))),
                Err(err) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state = AttachState::Unknown;
                    inner.needs_reset = true;
                    self.changed.notify(usize::MAX);
                    Err(err)
                }
            };
        }
    }

    /// Blocks new appends, waits for every in-flight append and state transition to drain, and
    /// clears `Record::wal = None` on clean close once all WAL-backed commits are confirmed
    /// acknowledged in cold storage (review 899 #5288, #5306).
    pub async fn detach_on_close<B: Bucket>(
        &self,
        writer: &Writer<B>,
        cold_acked: u64,
    ) -> Result<bool, bucket_cell::Error> {
        loop {
            let listener = {
                let mut inner = self.inner.lock().unwrap();
                inner.closing = true;
                inner.cold_acked = inner.cold_acked.max(cold_acked);
                if inner.in_flight > 0
                    || matches!(inner.state, AttachState::Attaching | AttachState::Detaching)
                {
                    Some(self.changed.listen())
                } else {
                    match inner.state {
                        AttachState::Detached => return Ok(false),
                        AttachState::Attached | AttachState::Unknown => {
                            if inner.cold_acked < inner.max_wal_commit {
                                // Never clear `Record::wal` if cold uploads did not finish!
                                return Ok(false);
                            }
                            inner.state = AttachState::Detaching;
                            None
                        }
                        AttachState::Attaching | AttachState::Detaching => {
                            unreachable!("handled above")
                        }
                    }
                }
            };
            if let Some(listener) = listener {
                listener.await;
                continue;
            }
            struct DetachCloseCancelGuard<'a> {
                ctrl: &'a WalHeadController,
                armed: bool,
            }
            impl Drop for DetachCloseCancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let mut inner = self.ctrl.inner.lock().unwrap();
                        if inner.state == AttachState::Detaching {
                            inner.state = AttachState::Unknown;
                            inner.needs_reset = true;
                        }
                        self.ctrl.changed.notify(usize::MAX);
                    }
                }
            }
            let mut guard = DetachCloseCancelGuard { ctrl: self, armed: true };
            let res = writer.set_wal(None).await;
            guard.armed = false;
            let mut inner = self.inner.lock().unwrap();
            match res {
                Ok(swapped) => {
                    inner.state = AttachState::Detached;
                    inner.attached_wal = None;
                    inner.needs_reset = true;
                    self.changed.notify(usize::MAX);
                    return Ok(swapped);
                }
                Err(err) => {
                    inner.state = AttachState::Unknown;
                    inner.needs_reset = true;
                    self.changed.notify(usize::MAX);
                    return Err(err);
                }
            }
        }
    }

    /// Returns whether the controller currently believes `<C>head.wal` is (or may be) attached.
    pub fn is_attached(&self) -> bool {
        matches!(
            self.inner.lock().unwrap().state,
            AttachState::Attached | AttachState::Detaching | AttachState::Unknown
        )
    }

    /// Returns `true` if the bucket head is currently `Attached` to `wal_id` and no leading
    /// `Reset` entry is required before appending a new commit.
    pub fn is_ready_for_wal(&self, wal_id: [u8; 16]) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.state == AttachState::Attached
            && inner.attached_wal == Some(wal_id)
            && !inner.needs_reset
    }

    /// Advances `max_wal_commit` for an already-attached WAL commit (caller holds an
    /// `AppendGuard` and verified [`Self::is_ready_for_wal`]).
    pub fn note_attached_commit(&self, commit_epoch: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.max_wal_commit = inner.max_wal_commit.max(commit_epoch);
    }

    /// Returns the currently attached WAL UUIDv7 if `<C>head.wal` is (or may be) set.
    pub fn attached_wal(&self) -> Option<[u8; 16]> {
        let inner = self.inner.lock().unwrap();
        match inner.state {
            AttachState::Attached | AttachState::Detaching | AttachState::Unknown => {
                inner.attached_wal
            }
            AttachState::Detached | AttachState::Attaching => None,
        }
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    #[tokio::test]
    async fn reserve_budget_prevents_overshoot_and_releases_on_drop() {
        let store = MemWalStore::new();
        let wal = PosixWal::open_with_store(
            store,
            WalOptions {
                segment_bytes: 64 << 10,
                preallocate_segments: 1,
                max_bytes: Some(128 << 10),
            },
        )
        .await
        .unwrap();
        let cell_a = CellId { tenant: 1, id: 1 };
        let cell_b = CellId { tenant: 1, id: 2 };

        let r1 = wal.reserve_budget(cell_a, 96 << 10).await.unwrap();
        assert_eq!(wal.reserved_bytes(), 96 << 10);

        // Second reservation would overshoot 128 KiB and must block until `r1` drops.
        let wal2 = Arc::clone(&wal);
        let blocked = tokio::spawn(async move { wal2.reserve_budget(cell_b, 64 << 10).await });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished(), "second reservation must not overshoot max_bytes");

        drop(r1);
        let r2 = blocked.await.unwrap().unwrap();
        assert_eq!(wal.reserved_bytes(), 64 << 10);
        drop(r2);
        assert_eq!(wal.reserved_bytes(), 0);
    }

    #[tokio::test]
    async fn reserve_budget_yields_above_soft_threshold_to_fair_share_waiter() {
        let store = MemWalStore::new();
        let wal = PosixWal::open_with_store(
            store,
            WalOptions {
                segment_bytes: 64 << 10,
                preallocate_segments: 1,
                max_bytes: Some(256 << 10),
            },
        )
        .await
        .unwrap();
        let hog = CellId { tenant: 1, id: 10 };
        let sibling = CellId { tenant: 2, id: 20 };

        // Hog takes 224 KiB (> 80% of 256 KiB and > fair share 128 KiB).
        let hog_hold = wal.reserve_budget(hog, 224 << 10).await.unwrap();
        assert_eq!(wal.reserved_bytes(), 224 << 10);

        // Sibling requests 64 KiB (blocks on total capacity) and registers as waiting below share.
        let wal_s = Arc::clone(&wal);
        let sib_task = tokio::spawn(async move { wal_s.reserve_budget(sibling, 64 << 10).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!sib_task.is_finished());

        // Hog tries to grab another 16 KiB while sibling is waiting below fair share: must yield!
        let wal_h = Arc::clone(&wal);
        let hog_more = tokio::spawn(async move { wal_h.reserve_budget(hog, 16 << 10).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !hog_more.is_finished(),
            "borrower above fair share must yield above 80% occupancy when sibling is waiting"
        );

        drop(hog_hold);
        let r_sib = sib_task.await.unwrap().unwrap();
        let r_hog = hog_more.await.unwrap().unwrap();
        drop((r_sib, r_hog));
        assert_eq!(wal.reserved_bytes(), 0);
    }

    #[tokio::test]
    async fn blocked_waiter_below_half_budget_signals_near_budget_and_is_pressured() {
        let store = MemWalStore::new();
        let wal = PosixWal::open_with_store(
            store,
            WalOptions {
                segment_bytes: 64 << 10,
                preallocate_segments: 1,
                max_bytes: Some(512 << 10),
            },
        )
        .await
        .unwrap();
        let cell_a = CellId { tenant: 1, id: 100 };
        let cell_b = CellId { tenant: 1, id: 101 };

        // Hold 64 KiB (< 50% of 512 KiB): neither `near_budget` nor `is_pressured` yet.
        let hold = wal.reserve_budget(cell_a, 64 << 10).await.unwrap();
        assert!(!wal.near_budget());
        assert!(!wal.is_pressured());

        // A large reservation (512 KiB) cannot fit beside `hold`, so it registers a waiter and
        // MUST make both `near_budget()` and `is_pressured()` true so nudged uploaders detach or
        // frame locally instead of deadlocking (board 17272).
        let wal2 = Arc::clone(&wal);
        let waiter = tokio::spawn(async move { wal2.reserve_budget(cell_b, 512 << 10).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!waiter.is_finished());
        assert!(wal.near_budget(), "blocked waiter must signal near_budget()");
        assert!(wal.is_pressured(), "blocked waiter must signal is_pressured()");

        drop(hold);
        let r2 = waiter.await.unwrap().unwrap();
        drop(r2);
        assert!(!wal.near_budget());
        assert!(!wal.is_pressured());
    }
}
