// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The cell. See the crate's docs.

use crate::dir::{Dir, File, not_found, read_file};
use crate::durability::{Due, Durability, FileSyncs, Syncs};
use crate::extents::{Entry, Extents, Sparse};
use crate::footprint::{Footprint, Pledge};
use crate::framed::{Aligned, Framed, Located, Packed, Source, read_aligned};
use crate::framing::{self, Look, Seen};
use crate::held::{HeldParts, Hold};
use crate::kept::{self, Kept, KeptExtents};
use crate::layout::{
    CellFile, Change, DESCRIPTION, Data, Description, EXTENTS, Extent, FileKey, LOGS, OPEN_EXTENTS,
    Piece, Place, SEGMENTS, SegmentId, add_piece, cell_dir, create_cell_dirs, extent_path,
    files_of, list_numbers, log_path, numbered_path, open_extent_path, open_segment_path,
    segment_path, spare_path,
};
use crate::making::Making;
use crate::pool::spawn_or_return;
use crate::raw::{RawEncryption, RawFile};
use crate::seals;
use crate::segments::{
    self, Behind, LogInit, PreparedOpen, SECTOR, Segments, Unframed, Unsectored, footer_last,
};
use crate::shared::SharedLock;
use crate::state::{
    Framing, Gate, Granted, Holding, Job, Life, Locked, OwnFiles, Packing, Readable, Reader, Space,
    Standing, State, StateSnapshot, Uncommitted, Unreferenced, Writable,
};
use crate::sync::{AsyncMutex, AsyncMutexGuard, Event, Mutex, rules};
use crate::timings::{self, Flush, Waits, flush};
use crate::uploads::Closed;
use crate::wal::{
    LOG_HEADER, LogRecord, Queue, Queued, Recovered, Runs, SegmentLog, StartFile, log_salt,
};
use crate::written;
use anyhow::{Context as _, Error, anyhow, bail, ensure};
use base32_id::Short;
use bucket_cell::cache::Cache;
use bucket_cell::cell::Kind;
use bucket_cell::keys::Ring;
use bucket_cell::layout::Keys as _;
use bucket_cell::recovery::{Places, Seal};
use bucket_cell::trace;
use bucket_cell::wal::{Rebased, Wal};
use extent_device::{ExtentId, OtherCell, SealedExtent};
use extent_frame::segment::{CellId, Chain, Contents, Footer, Location, NewVersion, epoch_of};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) mod ephemeral;
pub use ephemeral::{
    EphemeralDelta, EphemeralOpening, LocalCheckpoint, PROMOTE_PREPARED_MARKER, PROMOTED_MARKER,
    PROMOTING_MARKER, Parent,
};

/// The error of a write the cell has no room for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the extent store is full")]
pub struct NoSpace;

/// cladefs: the error of a version cut of a cell that is not quiescent: changes since its last
/// commit, extents written or freed, which a version holds not, as its guest committed them not
/// (TASK-476, board 14745).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a version of a cell holding changes since its last commit")]
pub struct NotQuiescent;

/// The error of a capacity smaller than what the cell holds: its extents' bytes, and those that
/// writes in progress may add.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the extent store holds {held} bytes, more than {capacity}")]
pub struct TooSmall {
    pub capacity: u64,
    pub held: u64,
}

/// cladefs: the error of a write, or an opening, of an extent of the cell that the cell
/// sealed and freed (TASK-79.6): an extent's ID is its cell's to write once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} was written before: an extent's ID is written once")]
pub struct SpentExtent(pub ExtentId);

/// cladefs: the error of a read of an extent the cell holds whose data is in the bucket, at
/// `location` ([`LocalCell::adopt`]): what the cell's user reads it from.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{extent:?}'s data is in the bucket, at {location:?}")]
pub struct BucketData {
    pub extent: ExtentId,
    pub location: Location,
}

/// The error of I/O at an offset, or of a length, not a multiple of the block size, or empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unaligned I/O: {len} bytes at {offset}")]
pub struct Unaligned {
    pub offset: u64,
    pub len: u64,
}

/// The error of I/O whose end is past the most bytes an extent holds (`Options::max_extent`), or
/// past the largest offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{len} bytes at {offset}: past the most an extent holds")]
pub struct TooLong {
    pub offset: u64,
    pub len: u64,
}

/// cladefs: the error of a write of an extent of the last sequence, past which no cell's next
/// sequence is, nor a spent run's end (board 2762): refused, as no cell mints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0:?}: the last sequence, which no extent is of")]
pub struct LastSequence(pub ExtentId);

/// How a cell lays its extents out.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The most bytes an extent holds, doc-4's `max_extent`: no write or read ends past it. A
    /// sealed extent is read, framed and uploaded whole, so that this bounds what each takes of
    /// memory, whatever its writer asks (TASK-79.2).
    pub max_extent: u64,
    /// The size past which a segment takes no more extents: the next commit closes it, and starts
    /// another. cladefs: between commits it takes writes up to `max_extent` past it, then they go
    /// to another, so that no segment holds more than both together (TASK-79.2).
    pub segment_size: u64,
    /// The age past which a segment holding extents' data takes no more: the next commit closes it.
    pub segment_age: Duration,
    /// The size from which an extent is stored in a file of its own: one sealed at that length or
    /// more.
    pub large_extent: u64,
    /// How many segments' files the cell keeps open between reads. cladefs: and as many of its
    /// sealed extents' own files; and the most extents open in raw files of their own, each holding
    /// one open until its commit, past which an extent written large goes to segments
    /// (board 12555).
    pub open_files: usize,
    /// cladefs: the most bytes of runs a flush's commits seal for their records to hold them, and
    /// the flush to sync its logs alone (`wal::LogRecord`, TASK-301): what a guest's journal, or
    /// a database's transaction, commits at a time, not a bulk load's.
    pub held_most: u64,
}

impl Options {
    /// cladefs: the most bytes of data a segment holds: `segment_size`, and a write more, of
    /// `max_extent` at most, before writes go to another. A closed segment is read, framed and
    /// uploaded whole, so that this bounds what each takes of memory, however much is written
    /// between commits (TASK-79.2).
    pub fn segment_limit(&self) -> u64 {
        self.segment_size.saturating_add(self.max_extent)
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_extent: 64 << 20,
            segment_size: 32 << 20,
            segment_age: Duration::from_secs(60),
            large_extent: 4 << 20,
            open_files: 64,
            held_most: 256 << 10,
        }
    }
}

/// cladefs: the most bytes of runs a flush's commits seal for their records to check them with
/// `Runs::Checked` (reading them back and CRCing them so raw-file sync and log append run at once,
/// TASK-301); above this, reading gigabytes back from disk takes seconds to save one sequential
/// `fsync`, so the flush takes the `Runs::Synced` path instead (board 11380).
const CHECKED_MOST: u64 = 8 << 20;

/// What a cell holds, as doc-4's `INFO` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// The most bytes the cell's extents may hold.
    pub capacity: u64,
    /// The bytes its extents hold: each as long as its furthest write.
    pub used: u64,
    /// The bytes it can still take.
    pub available: u64,
    /// One more than the highest sequence number of the cell's extents, freed or not
    /// since it opened; and, as it opened, of those it held. cladefs: those freed before, the
    /// writer's floor is past, each opening's writer minting past its own (doc-7, The head).
    pub next_sequence: u64,
    /// cladefs: of the bytes its extents hold, those of the extents its cell wrote, rather than
    /// inherited from the cells it was forked from, which may share them still (TASK-49).
    pub own: u64,
    /// cladefs: those of the extents it inherited from the cells it was forked from.
    pub inherited: u64,
    /// cladefs: how many extents it holds that its cell wrote (TASK-454): counted as they come
    /// and go, as the bytes are, not by a walk of them.
    pub own_extents: u64,
    /// cladefs: how many it holds that it inherited from the cells it was forked from.
    pub inherited_extents: u64,
}

/// The space a cell's files take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// The segments, and how many there are.
    pub segments: u64,
    pub segment_bytes: u64,
    /// The bytes of extents' data in segments.
    pub live_bytes: u64,
    /// The bytes of the extents stored on their own.
    pub own_bytes: u64,
    /// The bytes the cell's segments' files and the extents' own files take: closed segments and
    /// sealed extents compressed (`extent_frame`).
    pub disk_bytes: u64,
    /// cladefs: the bytes of extents freed whose data stays, for the uploader.
    pub kept_bytes: u64,
}

/// cladefs: a cell directory, taken and claimed for its opening, until it closes.
type Opened<D> = Option<(Claim<D>, Arc<TakenDir<D>>)>;

/// An extent store, open. See the crate's docs.
pub struct LocalCell<D: Dir> {
    /// Its directory, which its framings share.
    dir: Arc<D>,
    /// cladefs: the keys its cell's epochs have in the bucket (doc-33, Keys), its writer's
    /// taking's: what its segments and extents stored on their own upload and are acknowledged
    /// at. Format 38's flat for an ephemeral cell's local keys, which are never the bucket's.
    paths: bucket_cell::layout::Paths,
    block_size: u32,
    cell: CellId,
    /// cladefs: its cell's kind, if its description names one (TASK-364, doc-20).
    kind: Option<Kind>,
    /// cladefs: the version of its cell it is at, if it is one (TASK-476).
    version: Option<u64>,
    /// cladefs: the versions its commits cut that its cell's head may not name yet, by the
    /// numbers of the commits cutting them: those of its write-ahead log, and those cut since it
    /// opened, until it learns their commits uploaded ([`LocalCell::local_versions`], TASK-476).
    cuts: Mutex<BTreeMap<u64, NewVersion>>,
    /// cladefs: the URL of the bucket its cell is kept in, if its description names one.
    bucket: Option<String>,
    /// Active storage ratchet version of this cell's owning bucket (board 15225), overriding
    /// `dir.host().bucket().ratchet().storage()` for routed member buckets.
    bucket_storage: Option<u32>,
    /// Its directory, taken for this process ([`Dir::take`]), and claimed for its opening
    /// ([`Dir::claim`]): closing it lets go of both, but of the taking what holds it still
    /// ([`LocalCell::hold_dir`]).
    opened: SharedLock<Mutex<Opened<D>>>,
    options: Options,
    /// cladefs: shared with the framings of its segments, each of which ends itself in it, on a
    /// thread of its own (TASK-153.8).
    state: Arc<SharedLock<Mutex<State<D::File>>>>,
    /// Lock-free mirror of `wal_bytes`, `granted` ceiling, and `failed` updated on every
    /// [`Locked`] drop so `/metrics` and lag checks never stall on `state` (board 7416).
    snapshot: Arc<StateSnapshot>,
    /// Held by a commit.
    committing: AsyncMutex<()>,
    /// When its commits are durable: those ordered that no flush has taken yet, oldest first, for
    /// [`LocalCell::flush`] to make durable, and the last that is.
    durability: SharedLock<Mutex<Durability<Pending<D::File>>>>,
    /// Set once this cell has recorded commits durable on the host-shared POSIX WAL, suppressing
    /// eager raw-segment write-behind so closed segments frame directly from `PageCache` RAM and
    /// unlink without flushing raw bytes to disk.
    wal_backed: std::sync::atomic::AtomicBool,
    /// Held by a flush: commits become durable in order. cladefs: and the logs flushes append
    /// records to, of the open segment, and of those closed since whose commits wait (TASK-165.9).
    flushing: AsyncMutex<Logs<D::File>>,
    /// cladefs: the start of its write-ahead log, written as segments are acknowledged, before
    /// their files leave (TASK-165.9).
    start: SharedLock<Mutex<StartFile>>,
    /// cladefs: the host's cache of the bucket's objects, if it has one: what the bucket
    /// acknowledged of the cell's goes into it (TASK-165.8).
    cache: Option<Arc<Cache>>,
    /// cladefs: what holds the parts of its segments packed as they fill, until their framings: the
    /// process's cells', or its own ([`Opening::held`], TASK-400).
    held: Arc<HeldParts>,
    /// Notified when the open segment has no write in progress, and when it closed: what
    /// [`LocalCell::close_now`] and the writes it holds up wait for; cladefs: and as each framing
    /// of a segment ends, which flushes, the uploader, forks and the cell's closing wait for.
    idle: Arc<Event>,
    /// Optional uploader wakeup notified whenever a closed segment finishes writing its framed
    /// file, so closed segments upload immediately without waiting for the open-segment interval.
    segment_written: Arc<std::sync::OnceLock<Arc<tokio::sync::Notify>>>,
    /// cladefs: its keys, which its segments and extents stored on their own are encrypted and
    /// read under (TASK-411.3).
    keys: Arc<Ring>,
    /// Set when the cell is closing or its uploader is stopping so background framing retries
    /// terminate instead of holding up shutdown (board 15015, review 245).
    stop_retries: Arc<std::sync::atomic::AtomicBool>,
    /// cladefs: of an ephemeral cell, its local checkpoint as it stands, and what its next
    /// checkpoint covers (doc-25, TASK-698.2): held by a checkpoint, one at a time.
    ephemeral: Option<std::sync::Mutex<ephemeral::Ephemeral>>,
    /// Ephemeral runs `(segment_number, offset, len)` already punched on disk by `give_back`
    /// since the last checkpoint reconciled them, so deferred punches stay in every subsequent
    /// `LocalCheckpoint::punch` until punched (board 5432).
    ephemeral_punched: std::sync::Mutex<BTreeSet<(u64, u64, u64)>>,
    /// Per-segment active read pins for ephemeral cells so `give_back` defers hole punches on
    /// segments with in-flight located reads (board 15828, review 460 #2930).
    punch_pins: Arc<PunchPins>,
    /// cladefs: the simulated host incarnation this cell was opened on, so dropping it as its
    /// host dies skips `close()` just as a killed process does (doc-24, board 16323).
    incarnation: node_local::Incarnation,
    /// Enabled on `Fsync::Wal` cells after startup WAL replay so subsequent commits capture
    /// metadata into [`Self::wal_captures`] for the host-shared POSIX WAL (board 16717).
    wal_capture: std::sync::atomic::AtomicBool,
    /// Ordered queue of commits pending write to the host-shared POSIX WAL (drained on
    /// `Uploader::make_wal_durable` and discarded as cold uploads acknowledge them).
    wal_captures: std::sync::Mutex<std::collections::VecDeque<WalCapture>>,
    /// cladefs: told as each commit is ordered ([`LocalCell::listen_ordered`]): what a daemon's
    /// flusher of an idle cell sleeps on, with no timer (board 16889).
    ordered: event_listener::Event,
}

/// Metadata captured by [`LocalCell`] for one commit when POSIX WAL capture is enabled
/// (board 16717). Extent bytes are read lazily from `read_kept` only if the commit is flushed to
/// the POSIX WAL before cold object storage acknowledges it.
#[derive(Clone, Debug)]
pub(crate) struct WalCapture {
    pub epoch: u64,
    pub kind: WalCaptureKind,
}

#[derive(Clone, Debug)]
pub(crate) enum WalCaptureKind {
    Data {
        extents: Vec<(ExtentId, u64)>,
        frees: Vec<ExtentId>,
        root: Option<Vec<u8>>,
        capacity: Option<u64>,
        next_sequence: u64,
    },
    Version {
        cut: NewVersion,
        capacity: Option<u64>,
        next_sequence: u64,
    },
}

/// Active read pins per ephemeral segment number, shared across all openings of a cell directory
/// so recovery after reopen never punches a segment still held by an outstanding reader or
/// [`LocatedParts`] (board 15828, review 477 #3012).
#[derive(Default)]
pub struct PunchPins {
    active: Mutex<BTreeMap<u64, usize>>,
}

impl PunchPins {
    pub(crate) fn is_pinned(&self, segment: u64) -> bool {
        self.active.lock().unwrap().get(&segment).copied().unwrap_or(0) > 0
    }

    fn pin(&self, segment: u64) {
        *self.active.lock().unwrap().entry(segment).or_default() += 1;
    }

    fn unpin(&self, segment: u64) {
        let mut active = self.active.lock().unwrap();
        if let Some(count) = active.get_mut(&segment) {
            *count -= 1;
            if *count == 0 {
                active.remove(&segment);
            }
        }
    }
}

/// RAII guard holding read pins acquired while locating ephemeral segment extents under
/// `LocalCell::state` until `read_parts` completes (board 15828).
struct ReadPins {
    pins: Arc<PunchPins>,
    segments: Vec<u64>,
}

impl ReadPins {
    fn new(pins: Arc<PunchPins>) -> Self {
        Self { pins, segments: Vec::new() }
    }

    fn pin(&mut self, segment: u64) {
        if !self.segments.contains(&segment) {
            self.pins.pin(segment);
            self.segments.push(segment);
        }
    }
}

impl Drop for ReadPins {
    fn drop(&mut self) {
        for &segment in &self.segments {
            self.pins.unpin(segment);
        }
    }
}

/// Located ranges of an extent returned by [`LocalCell::locate`], holding [`ReadPins`] for every
/// referenced ephemeral segment until dropped so concurrent hole punches cannot invalidate
/// in-flight reads through the returned ranges (board 15828, review 473 #2984).
pub struct LocatedParts<F> {
    parts: Vec<Located<F>>,
    _pins: ReadPins,
}

impl<F> std::ops::Deref for LocatedParts<F> {
    type Target = [Located<F>];

    fn deref(&self) -> &Self::Target {
        &self.parts
    }
}

impl<F> AsRef<[Located<F>]> for LocatedParts<F> {
    fn as_ref(&self) -> &[Located<F>] {
        &self.parts
    }
}

/// A cell directory, taken for this process ([`Dir::take`]): let go of once dropped.
struct TakenDir<D: Dir>(Arc<D>);

impl<D: Dir> Drop for TakenDir<D> {
    fn drop(&mut self) {
        self.0.let_go();
    }
}

/// cladefs: a cell directory, claimed for its opening in this process ([`Dir::claim`]): let go of
/// once dropped.
struct Claim<D: Dir>(Arc<D>);

impl<D: Dir> Drop for Claim<D> {
    fn drop(&mut self) {
        self.0.unclaim();
    }
}

/// cladefs: a hold of a cell directory, taken for this process until it is dropped
/// ([`LocalCell::hold_dir`]).
pub struct DirHold<D: Dir> {
    _taken: Arc<TakenDir<D>>,
}

/// RAII guard for purely in-memory quota headroom staged during an in-flight disk growth
/// ([`LocalCell::stage_capacity_growth`]). Dropping the guard before a root-bearing commit clears
/// the staged headroom without touching durable cell state (board 15661, hotbed review 428
/// #2675/#2676).
pub struct CapacityGrowth<D: Dir> {
    state: Arc<SharedLock<Mutex<State<D::File>>>>,
    id: u64,
}

impl<D: Dir> Drop for CapacityGrowth<D> {
    fn drop(&mut self) {
        self.state.with(Mutex::lock).space.clear_staged_capacity(Some(self.id));
    }
}

/// What a commit ordered but not yet durable leaves for the flush that makes it durable.
struct Pending<F> {
    /// The files whose data it refers to, and the directories whose entries changed, to sync.
    syncs: Syncs<F>,
    /// cladefs: its contents, the local segment whose log its record is to be appended to, and
    /// that segment's bucket segment number on the writer's chain (for fast WAL large-write
    /// pre-upload, doc-29).
    records: Vec<(SegmentId, u64, Contents)>,
    /// The files of the cell's alone it made unreferenced ([`Unreferenced::doomed`]): they go
    /// once it is durable.
    doomed: Vec<String>,
    /// cladefs: the files of the segments acknowledged in the bucket it let go of, with their keys
    /// there if they are the objects there: they leave for the host's cache with its flush
    /// (TASK-165.8).
    leaving: Vec<(String, Option<String>)>,
    /// cladefs: the segments opened whose raw files' and logs' entries its syncs make durable
    /// (`Segments::take_syncs`, TASK-369).
    entries: BTreeSet<SegmentId>,
}

/// cladefs: whether `err` is a transient host resource or I/O failure (`ENOSPC`, `EDQUOT`,
/// `EMFILE`, `ENFILE`, `ENOMEM`, `ENOBUFS`, `EAGAIN`, or `EIO`; board 15015, hotbed question 666)
/// that should be returned to the caller and retried on the next commit/flush/framing rather than
/// poisoning the open cell (`Standing::Failed`).
///
/// Safe for `EIO` too because `local_cell` opens files `O_DIRECT` and keeps dirty pages in its own
/// userspace `PageCache` (`crate::pages`), which leaves pages dirty on write-back failure instead
/// of discarding them like the Linux page cache.
pub(crate) fn is_transient_os_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(
            libc::ENOSPC
                | libc::EDQUOT
                | libc::EMFILE
                | libc::ENFILE
                | libc::ENOMEM
                | libc::ENOBUFS
                | libc::EAGAIN
                | libc::EIO
        )
    )
}

/// cladefs: whether any `io::Error` in `error`'s chain is a transient host resource or I/O
/// failure ([`is_transient_os_error`]; board 15015, hotbed question 666).
pub(crate) fn is_transient_io(error: &Error) -> bool {
    error.chain().filter_map(|cause| cause.downcast_ref::<io::Error>()).any(is_transient_os_error)
}

/// Whether any `io::Error` in `error`'s chain carries raw OS `EIO`.
fn is_eio_io(error: &Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|err| err.raw_os_error() == Some(libc::EIO))
}

/// How long background framing / durable-sync threads back off before retrying a transient OS
/// error (board 15015).
#[cfg(not(feature = "shuttle"))]
const FRAMING_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);

/// Backoff before retrying transient framing/sync errors or waiting on pending sync pressure.
/// Under Shuttle, yields to the deterministic scheduler instead of sleeping real wall-clock time
/// (board 14753).
fn framing_retry_backoff() {
    #[cfg(feature = "shuttle")]
    crate::sync::thread::yield_now();
    #[cfg(not(feature = "shuttle"))]
    std::thread::sleep(FRAMING_RETRY_BACKOFF);
}

/// Maximum consecutive transient `EIO` retries in background framing / durable-sync loops so
/// permanent disk failures terminate instead of looping forever (board 15015, review 245).
const MAX_FRAMING_EIO_RETRIES: u32 = 20;

/// cladefs: the bytes what a flush took sealed, its footprint's reserve covering what the flush
/// may hold of them in its log's records until it goes: the flush done, or failed permanently
/// (doc-22, board 14868). On a transient flush failure where the commits are put back in
/// `Durability`, [`Flushing::keep`] leaves the reserve charged until a retry finishes (board 15015).
struct Flushing<'a> {
    footprint: Option<&'a Arc<Footprint>>,
    sealed: u64,
}

impl<'a> Flushing<'a> {
    fn of<F>(footprint: Option<&'a Arc<Footprint>>, commits: &[Pending<F>]) -> Self {
        let sealed = commits.iter().map(|pending| sealed_bytes(&pending.records)).sum();
        Self { footprint, sealed }
    }

    /// Leaves the unflushed reserve charged because the commits were re-queued for retry.
    fn keep(mut self) {
        self.footprint = None;
    }
}

impl Drop for Flushing<'_> {
    fn drop(&mut self) {
        if let Some(footprint) = self.footprint {
            footprint.unflushed(self.sealed, false);
        }
    }
}

/// cladefs: the bytes of the runs a commit, recorded as `records`, sealed.
fn sealed_bytes(records: &[(SegmentId, u64, Contents)]) -> u64 {
    records.iter().map(|(_, _, contents)| LogRecord::run_bytes(contents)).sum()
}

/// cladefs: the logs a flush appends commits' records to, by their segments ([`LocalCell::flush`]).
/// cladefs: what flushes keep between them: the logs they append commits' records to, by their
/// segments, and the raw files a flush holding its commits' runs left unsynced, which the next
/// flush syncing data syncs too (TASK-301): a commit that seals nothing, as one setting the
/// capacity, takes a raw file's sync, which a later commit's data written to it needs.
struct Logs<F> {
    by_segment: BTreeMap<SegmentId, SegmentLog<F>>,
    unsynced: Syncs<F>,
    /// Segments whose log files were created by `ensure_logs` and whose `logs/` directory entry
    /// still awaits a successful `dir.barrier()` before `log_entries_synced` (board 15015).
    unsynced_log_entries: Vec<SegmentId>,
}

/// A write in progress (see [`LocalCell::begin_write`]): its data goes to its file, by
/// [`Write::write`], or by a caller's own I/O of what [`Write::stored`] gives. Dropping it before
/// it is finished abandons it. cladefs: no caller writes its file otherwise: an encrypted cell's
/// raw files are encrypted, a sector at a time, as they write them (TASK-411.5).
pub struct Write<'a, D: Dir> {
    cell: &'a LocalCell<D>,
    extent: ExtentId,
    /// The extent's opening it writes to ([`Uncommitted::open`]): one its free ends drops it.
    opening: u64,
    extent_offset: u64,
    len: u64,
    file: Arc<RawFile<D::File>>,
    offset: u64,
    /// The segment written to, if it isn't the extent's own file.
    segment: Option<SegmentId>,
    /// True when this write overwrites already-written sectors of an open `Packing::Own` extent
    /// via a segment overlay so abandoning it never corrupts the raw file (board 15552).
    own_overlay: bool,
    /// Overlay waste bytes reserved in `Uncommitted::in_flight_wasted` while this write is
    /// outstanding, released on finish or abandonment (review 394 #2394).
    reserved_wasted: u64,
    /// The bytes it reserved, which it may add to the cell.
    grows: u64,
    finished: bool,
    /// cladefs: what it holds of its cell's disk, admitted, until it lands (doc-22).
    pledge: Option<Pledge>,
}

impl<D: Dir> Write<'_, D> {
    /// Writes `data`, the write's bytes from `at` in it, to its file: encrypted, if the cell is,
    /// whole sectors then, as what the cell takes is (TASK-411.8). cladefs: refused past
    /// the write's end.
    pub fn write(&self, data: &[u8], at: u64) -> Result<(), Error> {
        let len = data.len() as u64;
        ensure!(at + len <= self.len, "{len} bytes at {at} of a write of {}", self.len);
        Ok(self.file.write_at(data, self.offset + at)?)
    }

    /// Encrypts `data` in place and writes it to its file at `at` without copying through a second
    /// aligned buffer.
    pub(crate) fn write_in_place(&self, data: &mut [u8], at: u64) -> Result<(), Error> {
        let len = data.len() as u64;
        ensure!(at + len <= self.len, "{len} bytes at {at} of a write of {}", self.len);
        Ok(self.file.write_at_in_place(data, self.offset + at)?)
    }

    /// Records the write, whose data is in the file: reads see it, and the next commit includes
    /// it.
    pub fn finish(mut self) {
        self.finished = true;
        // cladefs: counted (TASK-310).
        written::wrote(written::Kind::Raw, self.len as usize);
        // cladefs: what was written to the open segment, its writing back begun once a MiB or more
        // waits, and waited for once more than WRITTEN_BEHIND_MOST is begun: holding no lock
        // (TASK-221). Failing, it is the flush's sync that fails.
        if let Some(behind) = self.cell.finish_write(&mut self) {
            run_write_behind(behind);
        }
    }

    /// Records the write in memory under an already-held `state` lock without running any blocking
    /// write-behind I/O, so callers can seal and apply deferred frees in a single atomic critical
    /// section (review 1036 #5668/#5671).
    pub(crate) fn finish_in_state(mut self, state: &mut State<D::File>) -> Option<Behind<D::File>> {
        self.finished = true;
        written::wrote(written::Kind::Raw, self.len as usize);
        self.cell.finish_write_in(state, &mut self)
    }
}

fn run_write_behind<F: File>(Behind { raw, begin: (offset, len), wait }: Behind<F>) {
    if let Err(err) = raw.write_behind(offset, len) {
        log::warn!("extent store: writing back {len} bytes at {offset} of a segment: {err}");
    }
    if let Some((offset, len)) = wait
        && let Err(err) = raw.write_back(offset, len)
    {
        log::warn!("extent store: waiting for {len} bytes at {offset} of a segment: {err}");
    }
}

impl<D: Dir> Drop for Write<'_, D> {
    fn drop(&mut self) {
        if !self.finished {
            drop(self.pledge.take());
            self.cell.abandon_write(self);
        }
    }
}

/// Phase at which [`LocalCell::write_and_commit_ordered`] failed so callers can distinguish
/// write-side errors (such as [`SealedExtent`]) from commit-side errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteCommitPhase {
    Write,
    Commit,
}

/// Outcome of [`LocalCell::write_and_commit_ordered`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteCommitResult {
    /// Epoch of the commit just ordered.
    pub epoch: u64,
    /// True iff `extent` was not open before this call, was written exclusively from offset 0 with
    /// the caller's slices, and was sealed immediately in `epoch` with no concurrent writers.
    pub exact_plaintext: bool,
}

/// Outcome of [`LocalCell::write_and_commit_overlapped_wal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OverlappedWal {
    /// Commit was written to `LocalCell`, synced on `PosixWal`, and finalized at this epoch.
    Committed(u64),
    /// Fast-path preconditions were not met; caller falls back to the sequential path with zero
    /// state changes.
    Fallback,
}

fn copy_slices_at(slices: &[&[u8]], mut at: usize, mut dst: &mut [u8]) {
    for &slice in slices {
        if dst.is_empty() {
            break;
        }
        if at >= slice.len() {
            at -= slice.len();
            continue;
        }
        let avail = &slice[at..];
        let take = avail.len().min(dst.len());
        dst[..take].copy_from_slice(&avail[..take]);
        dst = &mut dst[take..];
        at = 0;
    }
    debug_assert!(dst.is_empty(), "short slice copy into write buffer");
}

/// Where `entry`'s data is.
fn place_of(entry: Entry<'_>) -> Place {
    let entry = match entry {
        Entry::Own(entry) => entry,
        Entry::Bucket(location) => return Place::Bucket(location.clone()),
    };
    match &entry.data {
        Data::Pieces(pieces) => match pieces[..] {
            [piece] if piece.extent_offset == 0 && piece.len == entry.len => Place::Run {
                cell: piece.segment.cell,
                number: piece.segment.number,
                offset: piece.offset,
            },
            _ => Place::Pieces,
        },
        Data::Own => Place::Own,
        Data::Bucket(location) => Place::Bucket(location.clone()),
    }
}

/// cladefs: ends the framing of segment `number`, `framed` saying how
/// ([`LocalCell::frame_behind`]), in `state`: the segment is read from its framed file from now on,
/// durable, its raw file going once the commits its footer names are durable; or its framing
/// failed, writing the framed file or making it durable, and the cell with it, as it is ahead of
/// its files.
fn framing_ended<F: File>(
    state: &mut State<F>,
    number: SegmentId,
    framed: Result<Arc<Framed<F>>, &Error>,
) {
    match framed {
        Ok(framed) => state.segments.framed(number, framed),
        Err(error) => {
            log::error!("extent store: framing segment {number:?}: {error:#}");
            let error = anyhow!("framing segment {number:?}: {error:#}");
            state.fail(&error);
            state.segments.framing_failed(number, format!("{error:#}"));
        }
    }
}

/// cladefs: a cell's writes held back ([`Gate`]) by a waiting commit, or closing between commits,
/// released as its waiting is dropped, should it be, as a cancelled future's is (board 2944).
struct HeldWrites<'a, D: Dir>(Option<&'a LocalCell<D>>);

impl<D: Dir> HeldWrites<'_, D> {
    /// Its waiting done, the hold its waiter's to release.
    fn kept(mut self) {
        self.0 = None;
    }
}

impl<D: Dir> Drop for HeldWrites<'_, D> {
    fn drop(&mut self) {
        if let Some(cell) = self.0 {
            cell.lock().gate.release();
            cell.idle.notify(usize::MAX);
        }
    }
}

/// Deferred mutations collected during `seal_open` so a transient failure on a later extent leaves
/// no stale `own_files` entry, no `Data::Pieces -> Data::Own` mismatch with `Packing::Segment`, no
/// renamed-away raw file, no framing tail bytes inside a writable extent, no prematurely unlinked
/// abandoned raw file, no unbounded staged FDs, and no premature `segment.sealed` entry
/// (board 15015, reviews 245 & 250).
enum StagedOwn<F> {
    /// Framed copy written to `path` from an open raw file (`Packing::Own`, plus any segment
    /// overlay pieces recorded for overwrites of already-written sectors; board 15552), already
    /// fallibly written back and closed so staged sealing holds at most one extra FD at a time and
    /// `OwnFiles` LRU eviction can never lose dirty pages (review 256 #1395/#1396).
    CopyFromRaw {
        extent: ExtentId,
        size: u64,
        old_pieces: Vec<Piece>,
        raw_path: String,
        path: String,
    },
    /// Deferred in-place seal of an open raw file (`Packing::Own`): tail write and hard-link run
    /// only in the final phase after all copies succeed (review 250 #1337/#1338).
    InPlaceFromRaw {
        extent: ExtentId,
        raw: Arc<RawFile<F>>,
        parts: extent_frame::Parts,
        tail: Vec<u8>,
        end: u64,
        raw_path: String,
        path: String,
    },
    /// Framed copy written to `path` from segment pieces (`Packing::Segment` grown >= `large_extent`),
    /// already fallibly written back and closed (review 256 #1395/#1396).
    FromPieces { extent: ExtentId, size: u64, old_pieces: Vec<Piece>, path: String },
}

/// Maximum pending unsynced/unframed segments allowed when framing or durable segment syncing is
/// backed up on a transient OS error before commit admission and the framing worker apply
/// backpressure (review 255 #1392, review 256 #1397/#1399).
const MAX_PENDING_DURABLE_SEGMENTS: usize = 4;

/// Result of `LocalCell::take_closed_or_pending`: distinguishes segments actively being framed on
/// a background thread from caller-thread framing work deferred after a transient OS error
/// (review 255 #1389).
pub(crate) struct ClosedForUpload<F> {
    pub closed: Vec<Closed<F>>,
    /// A background framer thread is running and will notify `segment_written` when done or failed.
    pub waiting_for_background_framer: bool,
    /// Caller-thread framing deferred a transient error with no background worker running; the
    /// uploader should schedule a retry timer even if a ready prefix was returned.
    pub deferred_retry: bool,
}

/// Phase-2 result for a `StagedOwn::InPlaceFromRaw` entry: either an open handle (reusing `raw`'s
/// FD after fallible write-back on hard-link) or an already written-back closed fallback copy
/// whose size is recorded (review 255 #1386/#1387, review 256 #1395/#1396).
enum FinalizedInPlace<F> {
    Open(Arc<Framed<F>>),
    Evicted(u64),
}

impl<F> StagedOwn<F> {
    /// Path created on disk during phase 1 (to unlink on rollback), if any.
    fn created_path(&self) -> Option<&str> {
        match self {
            Self::InPlaceFromRaw { .. } => None,
            Self::CopyFromRaw { path, .. } | Self::FromPieces { path, .. } => Some(path),
        }
    }
}

struct StagedSeal<F> {
    own: Vec<StagedOwn<F>>,
    to_place: Vec<ExtentId>,
    /// Open raw files of extents whose only write was abandoned; removed only after all seals in
    /// the batch succeed (review 250 #1339).
    abandoned_raw: Vec<String>,
}

impl<F> Default for StagedSeal<F> {
    fn default() -> Self {
        Self { own: Vec::new(), to_place: Vec::new(), abandoned_raw: Vec::new() }
    }
}

/// cladefs: what a cell's segments are framed with, behind what closed them
/// ([`LocalCell::frame_behind`]): its directory, its state, which each framing ends itself in, and
/// what is notified as one does. A framer frames the segments closed, one after another, in the
/// order they closed, each written as it goes (`Unframed::frame`), and hands it to be made durable;
/// another thread makes those framed meanwhile durable together (`segments::make_durable`), and
/// ends their framings: so that no framing waits for another's syncs, which on a disk VMs share
/// took seconds each (TASK-310). Each on a thread of its own, started as there is work for it, and
/// gone once there is none.
struct Framer<D: Dir> {
    dir: Arc<D>,
    cell: u64,
    state: Arc<SharedLock<Mutex<State<D::File>>>>,
    idle: Arc<Event>,
    segment_written: Arc<std::sync::OnceLock<Arc<tokio::sync::Notify>>>,
    held: Arc<HeldParts>,
    stop_retries: Arc<std::sync::atomic::AtomicBool>,
    bucket_storage: Option<u32>,
}

impl<D: Dir> Clone for Framer<D> {
    fn clone(&self) -> Self {
        let (dir, state, idle) = (self.dir.clone(), self.state.clone(), self.idle.clone());
        Self {
            dir,
            cell: self.cell,
            state,
            idle,
            segment_written: self.segment_written.clone(),
            held: self.held.clone(),
            stop_retries: self.stop_retries.clone(),
            bucket_storage: self.bucket_storage,
        }
    }
}

impl<D: Dir> Framer<D> {
    fn lock(&self) -> Locked<'_, D::File> {
        Locked::new(self.state.with(Mutex::lock))
    }

    fn retries_stopped(&self) -> bool {
        self.stop_retries.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The framer's thread: frames the segments queued, one after another, and looks ahead at the
    /// parts queued between, until none is.
    fn frame_queued(&self) {
        let mut state = self.lock();
        let mut eio_attempts: u32 = 0;
        loop {
            // Always bound queued + in-flight unsynced framed segments (even on the first sync
            // before any retry) so open `Framed` FDs cannot exhaust descriptors needed by
            // `sync_dir` (review 255 #1392, review 256 #1397, review 257 #1407).
            if matches!(state.framing.queue.front(), Some(Job::Frame(_)))
                && state.framing.pending_sync_len() >= MAX_PENDING_DURABLE_SEGMENTS
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
            {
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            }
            let Some(job) = state.framing.queue.pop_front() else {
                break;
            };
            let unframed = match job {
                Job::See(number, part) => {
                    state = self.see(state, number, part);
                    continue;
                }
                Job::Frame(unframed) => unframed,
            };
            // cladefs: none once the cell failed, a segment before it among what failed, saying so
            // (TASK-165.9).
            let whole = state.standing.whole();
            let number = unframed.number();
            let ahead = state.segments.take_seen(number);
            drop(state);
            let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
            let framed = whole.and_then(|()| unframed.frame_as(&*self.dir, ahead, bucket_format));
            state = self.lock();
            if framed.is_ok() {
                eio_attempts = 0;
                state.framing.clear_frame_requeued();
            } else if let Err(ref error) = framed
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
                && is_transient_io(error)
                && (!is_eio_io(error) || eio_attempts < MAX_FRAMING_EIO_RETRIES)
            {
                if is_eio_io(error) {
                    eio_attempts += 1;
                }
                log::warn!("extent store: framing segment {number:?}: {error:#}: trying again");
                state.framing.mark_frame_requeued(error);
                state.framing.queue.push_front(Job::Frame(unframed));
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            } else {
                state.framing.clear_frame_requeued();
            }
            if self.wrote(&mut state, number, framed) {
                // The host refused a thread to make it durable: on this one, as it would.
                drop(state);
                self.make_written_durable();
                state = self.lock();
            }
        }
        state.framing.running = false;
        self.idle.notify(usize::MAX);
    }

    /// cladefs: looks ahead at part `part` of segment `number`, written whole, holding no lock, as
    /// its segment fills, as [`Framer::see_here`] does (TASK-400).
    fn see<'a>(
        &'a self,
        mut state: Locked<'a, D::File>,
        number: SegmentId,
        part: u64,
    ) -> Locked<'a, D::File> {
        let Some((raw, look, raw_only)) = Self::to_see(&state, number) else { return state };
        state.framing.looking = true;
        drop(state);
        fail::fail_point!("cell::looking_ahead");
        let seen = self.look(&*raw, part, look, raw_only);
        let mut state = self.lock();
        Self::saw(&mut state, (number, part), seen);
        state.framing.looking = false;
        self.idle.notify(usize::MAX);
        state
    }

    /// cladefs: looks ahead at part `part` of segment `number`, written whole, holding `state`: for
    /// its framing, which reads it no more if it frames the segment in place, nor if it holds it
    /// packed, which this has it do if the segment looks as if it will be framed in a copy; unless
    /// its framing took its parts' looks already, or the cell failed, or closed (TASK-400).
    fn see_here(&self, state: &mut State<D::File>, number: SegmentId, part: u64) {
        if let Some((raw, look, raw_only)) = Self::to_see(state, number) {
            let seen = self.look(&*raw, part, look, raw_only);
            Self::saw(state, (number, part), seen);
        }
    }

    /// cladefs: segment `number`'s raw file, if a look ahead at a part of it is for anything
    /// ([`Framer::see_here`]), the look at its parts seen so far, and whether the cell is
    /// ephemeral (raw-only look-ahead, board 11365).
    fn to_see(
        state: &State<D::File>,
        number: SegmentId,
    ) -> Option<(Arc<RawFile<D::File>>, Look, bool)> {
        let open = state.standing.whole().is_ok() && !state.standing.is_closing();
        open.then(|| state.segments.see(number)).flatten()
    }

    /// cladefs: a look ahead at part `part` of a segment, in its raw file `raw`, whose parts seen
    /// before it look as `look` says ([`framing::look_ahead`]): what it saw, and the part held, if
    /// it is to be packed: by the threads packing ahead, at the host's lowest priority, held
    /// pending until then ([`framing::pack_ahead`]); here and now, on a directory whose I/O is its
    /// callers' alone, as the cell's tests' are, and in the Shuttle tests, whose schedule no thread
    /// of the cell's runs outside of. cladefs: of an encrypted raw file too, its part seen as
    /// stored and packed, and held, in the clear, in memory, until its framing encrypts it
    /// (TASK-411.23, TASK-421). Ephemeral segments (`raw_only`) skip decryption and compression
    /// sampling (board 11365).
    fn look(
        &self,
        raw: &RawFile<D::File>,
        part: u64,
        look: Look,
        raw_only: bool,
    ) -> io::Result<(Seen, Option<Hold>)> {
        if raw_only {
            return Ok((framing::see_raw(raw, part)?, None));
        }
        if !self.dir.concurrent() || cfg!(feature = "shuttle") {
            let (seen, packed) = framing::see(raw, part, look)?;
            return Ok((seen, packed.map(|packed| self.held.hold(packed))));
        }
        let (seen, data) = framing::look_ahead(raw, part, look)?;
        let held = data.map(|data| {
            let (held, pending) = self.held.pend();
            framing::pack_ahead(part, data, pending);
            held
        });
        Ok((seen, held))
    }

    /// cladefs: a look ahead at part `part` of segment `number` saw `seen`, holding the part, or
    /// to, if it is to be packed, or failed: its framing reads the part itself then, which fails as
    /// it may.
    fn saw(
        state: &mut State<D::File>,
        (number, part): (SegmentId, u64),
        seen: io::Result<(Seen, Option<Hold>)>,
    ) {
        match seen {
            Ok((seen, held)) => state.segments.saw(number, part, seen, held),
            Err(err) => log::warn!("extent store: looking at part {part} of {number:?}: {err}"),
        }
    }

    /// Segment `number`'s framing wrote its framed file, `framed`, in `state`: to be made durable
    /// with those framed meanwhile, on a thread that this starts if none runs. Or its writing
    /// failed, which ends its framing. Returns whether the host refused the thread, which the
    /// caller is to be then.
    fn wrote(
        &self,
        state: &mut State<D::File>,
        number: SegmentId,
        framed: Result<Arc<Framed<D::File>>, Error>,
    ) -> bool {
        let framed = match framed {
            Ok(framed) => framed,
            Err(error) => {
                framing_ended(state, number, Err(&error));
                self.idle.notify(usize::MAX);
                if let Some(wake) = self.segment_written.get() {
                    wake.notify_one();
                }
                return false;
            }
        };
        state.segments.written(number, framed.clone());
        state.framing.wrote(number, framed);
        // cladefs: the uploader, which takes it now (TASK-384).
        self.idle.notify(usize::MAX);
        if let Some(wake) = self.segment_written.get() {
            wake.notify_one();
        }
        if std::mem::replace(&mut state.framing.syncing, true) {
            return false;
        }
        let syncer = self.clone();
        spawn_or_return((), move |()| syncer.make_written_durable()).is_some()
    }

    /// The thread making the segments framed durable: those written since it last did, together,
    /// until none is left, each of whose framings it ends.
    fn make_written_durable(&self) {
        let mut state = self.lock();
        let mut eio_attempts: u32 = 0;
        while !state.framing.written.is_empty() {
            let (written, since) = state.framing.take_written();
            let entries =
                state.segments.unsynced_entries(written.iter().map(|(number, _)| *number));
            let logged: Vec<bool> =
                written.iter().map(|(number, _)| state.segments.has_durable_log(*number)).collect();
            let whole = state.standing.whole();
            drop(state);
            let durable =
                whole.and_then(|()| self.make_durable(&written, &entries, &logged, since));
            state = self.lock();
            if durable.is_ok() {
                eio_attempts = 0;
            } else if let Err(ref error) = durable
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
                && is_transient_io(error)
                && (!is_eio_io(error) || eio_attempts < MAX_FRAMING_EIO_RETRIES)
            {
                if is_eio_io(error) {
                    eio_attempts += 1;
                }
                log::warn!("extent store: making framed segments durable: {error:#}: trying again");
                state.framing.put_back_written(written, since, error);
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            }
            Self::made_durable(&mut state, written, &entries, &durable);
            let excess_raw = state.segments.excess_raw_handles();
            // Notify uploader on both success and failure so `acknowledge_pending` wakes promptly
            // without blocking its poll loop (review 255 #1391).
            if let Some(wake) = self.segment_written.get() {
                wake.notify_one();
            }
            if !excess_raw.is_empty() {
                drop(state);
                let mut flushed = Vec::new();
                for (number, handle) in excess_raw {
                    match handle.file().write_back(0, u64::MAX) {
                        Ok(()) => flushed.push((number, handle)),
                        Err(err) => {
                            log::warn!(
                                "extent store: keeping framed segment {number:?} raw handle open \
                                 after write-back error: {err}"
                            );
                            drop(handle);
                        }
                    }
                }
                state = self.lock();
                for (number, _) in &flushed {
                    state.segments.release_raw_handle(*number);
                }
                // Drop handles after releasing the lock so `Cached::drop` never runs under lock.
                drop(state);
                drop(flushed);
                state = self.lock();
            }
            self.idle.notify(usize::MAX);
        }
        state.framing.syncing = false;
        self.idle.notify(usize::MAX);
    }

    /// On the caller's thread, holding `state`, as before TASK-41, if the directory's I/O is its
    /// callers' alone, or the host refuses a thread to frame on: frames the segments queued, then
    /// makes them durable together, unless a thread does already, which takes them. No framer runs
    /// meanwhile. Transient OS errors leave the failed job queued without poisoning the cell
    /// (board 15015, review 245) and return the error so waiters can retry.
    fn frame_here(&self, state: &mut State<D::File>) -> Option<Error> {
        let mut deferred = None;
        loop {
            // Always bound queued + in-flight unsynced framed segments on the caller-thread path
            // too: flush the current batch before framing more so open `Framed` FDs stay capped
            // even on the first sync (review 256 #1397, review 257 #1407).
            if matches!(state.framing.queue.front(), Some(Job::Frame(_)))
                && state.framing.pending_sync_len() >= MAX_PENDING_DURABLE_SEGMENTS
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
            {
                if !state.framing.syncing && !state.framing.written.is_empty() {
                    if let Some(sync_err) = self.make_written_durable_here(state) {
                        deferred = Some(sync_err);
                        break;
                    }
                    continue;
                }
                deferred = state.framing.sync_error();
                break;
            }
            let Some(job) = state.framing.queue.pop_front() else {
                break;
            };
            let unframed = match job {
                Job::See(number, part) => {
                    self.see_here(state, number, part);
                    continue;
                }
                Job::Frame(unframed) => unframed,
            };
            let number = unframed.number();
            let ahead = state.segments.take_seen(number);
            let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
            match state
                .standing
                .whole()
                .and_then(|()| unframed.frame_as(&*self.dir, ahead, bucket_format))
            {
                Ok(framed) => {
                    state.framing.clear_frame_requeued();
                    state.segments.written(number, framed.clone());
                    state.framing.wrote(number, framed);
                    if let Some(wake) = self.segment_written.get() {
                        wake.notify_one();
                    }
                }
                Err(error)
                    if !self.retries_stopped()
                        && state.standing.whole().is_ok()
                        && !state.standing.is_closed()
                        && is_transient_io(&error) =>
                {
                    log::warn!(
                        "extent store: framing segment {number:?} on caller thread: {error:#}: \
                         deferring retry"
                    );
                    state.framing.mark_frame_requeued(&error);
                    state.framing.queue.push_front(Job::Frame(unframed));
                    // Drop speculative look-ahead jobs queued behind the deferred frame so
                    // `wait_looked_ahead` never stalls behind a deferred `Job::Frame`
                    // (review 255 #1390).
                    state.framing.queue.retain(|job| matches!(job, Job::Frame(_)));
                    deferred = Some(error);
                    break;
                }
                Err(error) => {
                    state.framing.clear_frame_requeued();
                    framing_ended(state, number, Err(&error));
                }
            }
        }
        state.framing.running = false;
        if !state.framing.syncing && !state.framing.written.is_empty() {
            let durable_err = self.make_written_durable_here(state);
            if deferred.is_none() {
                deferred = durable_err;
            }
        }
        self.idle.notify(usize::MAX);
        deferred
    }

    /// Makes framed segments durable on the caller's thread, holding `state`; transient OS errors
    /// requeue `written` without failing the cell unless retries are stopped (board 15015,
    /// review 245).
    fn make_written_durable_here(&self, state: &mut State<D::File>) -> Option<Error> {
        let (written, since) = state.framing.take_written();
        let entries = state.segments.unsynced_entries(written.iter().map(|(number, _)| *number));
        let logged: Vec<bool> =
            written.iter().map(|(number, _)| state.segments.has_durable_log(*number)).collect();
        let whole = state.standing.whole();
        let durable = whole.and_then(|()| self.make_durable(&written, &entries, &logged, since));
        match durable {
            Err(error)
                if !self.retries_stopped()
                    && state.standing.whole().is_ok()
                    && !state.standing.is_closed()
                    && is_transient_io(&error) =>
            {
                log::warn!(
                    "extent store: making framed segments durable on caller thread: {error:#}: \
                     deferring retry"
                );
                state.framing.put_back_written(written, since, &error);
                Some(error)
            }
            durable => {
                Self::made_durable(state, written, &entries, &durable);
                state.segments.evict_excess_raw_inline();
                if let Some(wake) = self.segment_written.get() {
                    wake.notify_one();
                }
                None
            }
        }
    }

    /// Makes `written`, segments framed, the first of them written at `since`, durable together;
    /// and the entries of `entries`, segments opened, too.
    fn make_durable(
        &self,
        written: &[(SegmentId, Arc<Framed<D::File>>)],
        entries: &BTreeSet<SegmentId>,
        logged: &[bool],
        since: Instant,
    ) -> Result<(), Error> {
        let entries = !entries.is_empty();
        // cladefs: in a span of its own, as the uploader's acknowledgement of these segments waits
        // for it: a disk that stalls a sync shows as what an upload's wait waited for (board 16616).
        let span = trace::Span::start("segment.durable");
        span.run(|| {
            let written = (written, entries, logged);
            segments::make_durable(&*self.dir, self.cell, written, since)
        })
    }

    /// `written`, segments framed, were made durable together, and the entries of `entries`, or
    /// not, as `durable` says: their framings end.
    fn made_durable(
        state: &mut State<D::File>,
        written: Vec<(SegmentId, Arc<Framed<D::File>>)>,
        entries: &BTreeSet<SegmentId>,
        durable: &Result<(), Error>,
    ) {
        state.framing.finish_sync(written.len());
        if durable.is_ok() {
            state.segments.entries_synced(entries);
        }
        for (number, framed) in written {
            framing_ended(state, number, durable.as_ref().map(|()| framed));
        }
    }
}

/// cladefs: the file a cell directory holds until its maker made it whole, which opening it refuses
/// ([`Unmade`]): written before its description, removed once whole ([`LocalCell::made`]), as an
/// import fills it, so that a maker dying part way leaves no cell that opens (TASK-196).
pub(crate) const UNMADE: &str = "unmade";

/// cladefs: the error of opening a cell whose maker never made it whole ([`UNMADE`], TASK-196).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the cell was never made whole: its maker stopped part way")]
pub struct Unmade;

/// cladefs: what the bucket holds of the cell it opens (doc-14, Opening a cell; TASK-165.9): its
/// state, as recovery found it once its writer took its head, what the writer found taking it
/// ([`bucket_cell::TakenCell`]), the head, which the cell's write-ahead log is put after, and its
/// writer's chain there, which stamps the cell's footers from then on; or, for a version, its state
/// alone, which nothing writes. And the host's cache of the bucket's objects, if it has one, which
/// what the bucket acknowledged of the cell's goes into. cladefs: and the cell's keys, its cell's
/// and its ancestors' DEKs, which its segments and extents stored on their own are encrypted and
/// read under (`bucket_cell::keys`, TASK-411.3): a writer's, which encrypts, but a version's. And
/// what holds the parts of its segments packed as they fill, which the process's cells share, so
/// that what governs the process's memory lets them go as it runs short (`crate::held`, TASK-400);
/// without, one of the cell's own, which nothing makes let go. An encrypted cell holds none
/// (TASK-411.5).
pub struct Opening {
    pub state: bucket_cell::State,
    /// cladefs: the decoded state `state` started from, if it did, whose map of the extents it
    /// shares ([`bucket_cell::Recovered::layer`]): held by the cell while it is open, so that
    /// the cells of its lineage opened after it find it decoded and share it too (TASK-453).
    pub layer: Option<Arc<bucket_cell::State>>,
    pub taken: Option<bucket_cell::TakenCell>,
    pub cache: Option<Arc<Cache>>,
    pub keys: Arc<Ring>,
    pub held: Option<Arc<HeldParts>>,
}

/// cladefs: the DEK cells kept in no bucket are encrypted under ([`Opening::new`], TASK-411.28):
/// the tests' (`bucket_cell::testing::dek`, of which a test's reader holds the ring), known to all,
/// so that tests, benches and simulations make and reopen them in any process. A host's cells are
/// all kept in a bucket, under DEKs their records keep; none is so.
#[cfg(any(test, feature = "unkept"))]
pub const UNKEPT_DEK: [u8; 32] = [0x7e; 32];

impl Opening {
    /// The opening of `cell`, which the bucket holds nothing of: no commit of it there, and a
    /// writer's chain from its first segment, of epoch 0. Its cell's write-ahead log
    /// follows only if it never had anything acknowledged ([`bucket_cell::Error::Diverged`]):
    /// a cell of the tests' own, of a bucket it never reaches. cladefs: encrypted under
    /// [`UNKEPT_DEK`]: every cell is encrypted (TASK-411.28), and one kept nowhere has no record to
    /// keep a DEK of its own; tests', benches' and simulations'.
    #[cfg(any(test, feature = "unkept"))]
    pub fn new(cell: CellId) -> Self {
        let chain = Chain::new(cell, 0, 0, 0);
        let state = bucket_cell::State::new(cell);
        let taken = bucket_cell::TakenCell::of(Default::default(), &state, chain);
        let keys = Ring::writing_under(cell, extent_frame::Secret::from_bytes(&UNKEPT_DEK));
        Self { state, layer: None, taken: Some(taken), cache: None, keys, held: None }
    }
}

/// cladefs: a cell directory, taken for this process and claimed for its opening, its write-ahead
/// log recovered from it ([`LocalCell::recover`]), to be opened as what the bucket holds of its
/// cell says ([`Recovering::open`]): its cell's writer takes the head meanwhile, and recovers it.
pub struct Recovering<D: Dir> {
    dir: Arc<D>,
    taken: Arc<TakenDir<D>>,
    claim: Claim<D>,
    file: CellFile,
    wal: Recovered,
    /// Owning bucket's active storage gate version, when known from `Bucket::storage_for`
    /// (board 15225).
    bucket_storage: Option<u32>,
}

impl<D: Dir> Recovering<D> {
    /// Sets the active storage gate version of this cell's owning bucket (board 15225).
    pub fn with_bucket_storage(&mut self, storage: u32) {
        self.bucket_storage = Some(storage);
    }

    /// The cell.
    pub fn cell(&self) -> CellId {
        self.file.cell
    }

    /// Its directory's host context, if backed by a host directory.
    pub(crate) fn host(&self) -> Option<&Arc<crate::Host>> {
        self.dir.host()
    }

    /// cladefs: the last commit its write-ahead log holds, if it holds any.
    pub fn last_commit_held(&self) -> Option<u64> {
        let segments = self.wal.segments.iter().map(|(footer, _)| &footer.contents);
        let closing = self.wal.closing.values().flatten();
        segments.chain(closing).filter_map(|contents| contents.commits.last().copied()).last()
    }

    /// cladefs: whether it recovered a write-ahead log: segments not yet in its cell's bucket.
    pub fn has_wal(&self) -> bool {
        !self.wal.segments.is_empty() || !self.wal.closing.is_empty()
    }

    /// The URL of the bucket its cell is kept in, if its description names one.
    pub fn bucket(&self) -> Option<&str> {
        self.file.bucket.as_deref()
    }

    /// The fencing token of its placement, if it was placed (TASK-39.7).
    pub fn token(&self) -> Option<u64> {
        self.file.token
    }

    /// cladefs: its cell's kind, if its description names one (TASK-364, doc-20).
    pub fn kind(&self) -> Option<Kind> {
        self.file.kind
    }

    /// cladefs: the version of its cell it is at, if its description names one: its
    /// cell's state at it, which nothing writes (doc-18, TASK-476).
    pub fn version(&self) -> Option<u64> {
        self.file.version
    }

    /// The cell's commit its write-ahead log goes on from: the last the bucket acknowledged of
    /// its commits, if it acknowledged any.
    pub fn start(&self) -> Option<u64> {
        self.wal.start
    }

    /// cladefs: whether `commit`, a cell's last, is its write-ahead log's start or one of its
    /// commits: a cell whose last commit is never moved on from the log, which then diverged
    /// not ([`bucket_cell::Error::Diverged`], TASK-345).
    pub fn holds_commit(&self, commit: Option<u64>) -> bool {
        let wal = self.wal();
        let mut commits = wal.segments().flat_map(|(footer, _)| &footer.contents.commits);
        commit == wal.start() || commit.is_some_and(|commit| commits.any(|&own| own == commit))
    }

    /// cladefs: whether its write-ahead log holds `commit`, a member's last (TASK-678's review): a
    /// commit of `commit`'s writer at or past its place, or its start. A writer makes one sequence,
    /// so a log holding a commit of its past `commit`'s place holds `commit` too. Its segments'
    /// footers name only some of their commits, each segment's last: a log holding `commit` may be
    /// found not to, which costs a take its seed, never its safety.
    pub fn holds_commits(&self, commit: Option<u64>) -> bool {
        use extent_frame::segment::{epoch_of, writer_of};
        let Some(commit) = commit else { return true };
        let segments = self.wal.segments.iter().map(|(footer, _)| &footer.contents);
        let closing = self.wal.closing.values().flatten();
        let mut commits = segments.chain(closing).flat_map(|contents| &contents.commits);
        let of =
            |own: u64| writer_of(own) == writer_of(commit) && epoch_of(own) >= epoch_of(commit);
        self.wal.start.is_some_and(of) || commits.any(|&own| of(own))
    }

    /// The write-ahead log, as its directory holds it: stamped as it was.
    fn wal(&self) -> Wal<u64> {
        Wal::of(self.wal.start, self.wal.segments.iter().cloned())
    }

    /// Whether its write-ahead log holds nothing.
    pub fn is_empty(&self) -> bool {
        self.wal.segments.is_empty()
    }

    /// Whether its write-ahead log follows the cell whose end a writer found as `taken` says:
    /// unless the cell moved on from it ([`bucket_cell::Error::Diverged`]). What a cell asks
    /// of the cell as recovery found it before taking its head, so that a cell plainly stale
    /// fences no writer.
    pub fn follows(&self, taken: &bucket_cell::TakenCell) -> bool {
        self.wal().rebase(taken).is_ok()
    }

    /// Drops its write-ahead log, the commits it holds never acknowledged lost: what `cladefsctl
    /// take` does of a cell whose log diverged (doc-14, Opening a cell). Its start goes with it:
    /// an empty log follows any cell. Durably, before the cell opens past it: a crash after
    /// brings none of it back, whose commits the cell moved on from, to upload after the cell's
    /// own since (TASK-295).
    pub fn drop_wal(&mut self) -> Result<(), Error> {
        // cladefs: its writer's copies, which it holds no more, said so first, durably: a crash
        // while the log goes, or while members' logs are restored into it, must not leave a log
        // that counts as one (TASK-683's review).
        if !self.file.writer_copies.is_empty() {
            self.file.writer_copies.clear();
            let text = self.file.text_for_storage(crate::layout::storage_for_dir(&*self.dir))?;
            self.dir.replace(DESCRIPTION, text.as_bytes())?;
            self.dir.sync_dir("")?;
        }
        let dir = &*self.dir;
        let cell = self.file.cell;
        // cladefs: those closed again, not framed, their raw files and logs going (TASK-411.9).
        self.wal.drop_closing(dir, cell)?;
        for (footer, number) in std::mem::take(&mut self.wal.segments) {
            let segment = SegmentId { cell: cell.id, number };
            self.remove_files([segment_path(segment)], &footer);
        }
        for kind in [SEGMENTS, EXTENTS] {
            dir.sync_dir(&cell_dir(kind, cell.id))?;
        }
        self.wal.start_file.write(dir, None)?;
        dir.barrier()?;
        self.wal.start = None;
        Ok(())
    }

    /// Removes the files at `paths`, and those of the extents stored on their own `footer` names.
    fn remove_files(&self, paths: impl IntoIterator<Item = String>, footer: &Footer) {
        let own = footer.own_extents().map(extent_path);
        for path in paths.into_iter().chain(own) {
            if let Err(err) = self.dir.remove(&path)
                && !not_found(&err)
            {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
    }

    /// Opens the cell as `opening` says the bucket holds its cell (doc-14, Opening a cell):
    /// its write-ahead log put after the cell's end, by its commits, those of its segments that
    /// landed acknowledged, their files into the host's cache, and the rest stamped anew on the
    /// writer's chain ([`Wal::rebase`]), its start written first; or refused, if the cell moved
    /// on from it ([`bucket_cell::Error::Diverged`]). The cell's state is the bucket's, its
    /// extents there, with the log's segments' footers applied over it, their extents here; and
    /// another segment opens, past them. A version's cell holds its state alone, and no log.
    pub fn open(self, options: Options, opening: Opening) -> Result<LocalCell<D>, Error> {
        ensure!(!self.file.ephemeral, "an ephemeral cell opens as one (open_ephemeral)");
        let Self { dir, taken, claim, file, wal: mut recovered, bucket_storage } = self;
        let CellFile { block_size, cell, bucket, capacity, kind, version, .. } = file;
        let Opening { state, layer, taken: found, cache, keys, held } = opening;
        ensure!(state.cell == cell, "cell {cell} opened as {}", state.cell);
        // cladefs: the keys its writer's taking gives its epochs (doc-33, Keys); a version's cell,
        // taken by none, holds no segment of its own to key.
        let paths =
            found.as_ref().map_or(bucket_cell::layout::Paths::FLAT, |found| found.head.paths);
        // cladefs: the segments its recovery closed again framed, first, under its keys, as nothing
        // before them is (TASK-411.9).
        recovered.close(&*dir, cell, &keys, false, bucket_storage)?;
        // cladefs: what the bucket acknowledged goes into the host's cache by a rename, which can't
        // cross filesystems: a cell elsewhere than any of the cache's JBOD disks is refused, not
        // left to read every segment back from the bucket (TASK-359).
        if let (Some(cache), Some(here)) = (&cache, dir.disk().and_then(|disk| disk.dev())) {
            ensure!(
                cache.has_disk(here),
                "the cell is on another filesystem than the host's cache at {}: the cell's \
                 segments go into the cache by renaming them",
                cache.dirs_display()
            );
        }
        // Stamped as the directory holds them: those the rebase stamps anew upload so.
        let stamped: BTreeMap<u64, Footer> =
            recovered.segments.iter().map(|(footer, number)| (*number, footer.clone())).collect();
        let mut wal = Wal::of(recovered.start, recovered.segments);
        let mut start_file = recovered.start_file;
        let (Rebased { landed }, chain) = match &found {
            Some(found) => {
                let rebased = wal.rebase(found)?;
                start_file.write(&*dir, wal.start())?;
                // Its footers from now on follow those stamped anew.
                let mut chain = found.chain;
                for (footer, _) in wal.segments() {
                    chain = chain.admit(footer).expect("a log rebased follows the writer's chain");
                }
                (rebased, chain)
            }
            None => {
                ensure!(wal.is_empty(), "the cell at version {cell} holds commits of its own");
                (Rebased { landed: Vec::new() }, Chain::new(cell, 0, 0, 0))
            }
        };
        // What the head names is the bucket's: into the host's cache, as an acknowledgement's
        // files go.
        let mut leaving = Vec::new();
        for (footer, number) in landed {
            let segment = SegmentId { cell: cell.id, number };
            let key = paths.segment(cell, footer.segment, footer.epoch);
            leaving.push((segment_path(segment), Some(key)));
            leaving.extend(
                (footer.own(paths))
                    .map(|(extent, at)| (extent_path(extent), Some(at.key.to_string()))),
            );
        }
        leave(&*dir, cache.as_deref(), leaving);

        // The cell: the bucket's state, the log's footers applied over it. cladefs: the bucket's
        // map of its extents its layer, shared, not copied, the log's its own over it (TASK-453).
        let mut replay = state.placed(|extents| Local {
            extents: Extents::over(extents, layer, cell),
            segments: HashMap::new(),
        });
        let mut named_own = BTreeSet::new();
        for (footer, number) in wal.segments() {
            let key = paths.segment(cell, footer.segment, footer.epoch);
            replay.extents.segments.insert(key, SegmentId { cell: cell.id, number: *number });
            replay.apply_contents(footer.segment, footer.epoch, &footer.contents, paths);
            named_own.extend(footer.own_extents());
        }
        // cladefs: a log ends with no commit unended (`wal::recover`, TASK-92.41).
        ensure!(replay.begun.is_none(), "cell {cell}'s log ends inside a commit");
        let head = wal.head().or(replay.last_commit);
        let epoch = head.map_or(0, epoch_of);
        let restate = replay.capacity.is_none() && found.is_some();
        let capacity = replay.capacity.unwrap_or(capacity);
        let bucket_cell::State { extents: Local { mut extents, .. }, root, spent, lengths, .. } =
            replay;
        // cladefs: the lengths of its segments' data the bucket's state knows: what their density
        // is measured against, with no request (doc-27).
        for (key, len) in &lengths {
            extents.sized(key, *len);
        }
        // Past every extent of its own the cell holds: fxfs looks for what a crash left below
        // it (`Allocator::open`). Not the footers' next sequence, which their writers stamped
        // past their own floors (`Chain::close`), the next floor being the uploader's to say.
        let own = extents.lens().filter(|(extent, _)| extent.cell == cell.id);
        // cladefs: the bucket's state is authenticated, and its extents a cell's, of no last
        // sequence ([`LastSequence`]): saturating all the same, as no arithmetic on what was read
        // wraps (board 2762).
        let next_sequence =
            own.map(|(extent, _)| extent.sequence.saturating_add(1)).max().unwrap_or(0);
        let root = root.unwrap_or_default();
        remove_unheld(&*dir, cell.id, &extents, &named_own)?;

        // The segments it holds extents' data in, with the bytes of it each holds, and its own
        // extents' files. They must be there.
        let mut tracked: BTreeMap<SegmentId, (u64, bool)> = BTreeMap::new();
        for (_, number) in wal.segments() {
            tracked.insert(SegmentId { cell: cell.id, number: *number }, (0, false));
        }
        let holding = Holding::try_of(cell.id, extents.lens())?;
        let mut own_sizes = HashMap::new();
        // What of their data is here is in its own layer: the bucket's layer's is in the bucket.
        for (extent, entry) in extents.own() {
            match &entry.data {
                Data::Pieces(pieces) => {
                    for piece in pieces {
                        let bytes = &mut tracked.entry(piece.segment).or_insert((0, false)).0;
                        *bytes = bytes.checked_add(piece.len).with_context(|| {
                            format!("segment {:?} tracked bytes overflow", piece.segment)
                        })?;
                    }
                }
                Data::Own => {
                    let path = extent_path(*extent);
                    let file = dir.open(&path, true);
                    let file = file.with_context(|| format!("extent {extent:?}'s file"))?;
                    own_sizes.insert(*extent, file.size()?);
                }
                Data::Bucket(_) => {}
            }
        }
        let opened = (epoch, recovered.next, chain);
        let files = (options.open_files, keys.clone());
        let mut segments = Segments::open(&*dir, (cell.id, tracked), opened, files, false)?;
        // cladefs: the sealed extents in each, read in the bucket once it is acknowledged there
        // (TASK-165.8).
        for (extent, entry) in extents.own() {
            segments.place(*extent, &entry.data);
        }
        let mut queued = Vec::new();
        let mut queued_total: u64 = 0;
        for (footer, number) in wal.segments() {
            let restamped = stamped.get(number) != Some(footer);
            let own = footer.contents.own.iter().try_fold(0u64, |acc, &(_, len)| {
                acc.checked_add(len)
                    .with_context(|| format!("segment {number} own extent bytes overflow"))
            })?;
            let bytes = segments
                .len(SegmentId { cell: cell.id, number: *number })
                .checked_add(own)
                .with_context(|| format!("segment {number} queued bytes overflow"))?;
            queued_total = queued_total
                .checked_add(bytes)
                .context("recovered WAL queued bytes total overflow")?;
            queued.push(Queued::new(*number, footer.clone(), restamped, bytes));
        }
        // cladefs: the versions its log's segments cut, which its cell's head names once their
        // segments are acknowledged (TASK-476).
        let cuts: BTreeMap<u64, NewVersion> = (wal.segments())
            .filter_map(|(footer, _)| {
                let last = footer.contents.commits.last()?;
                Some(footer.contents.versions.iter().map(move |cut| (epoch_of(*last), *cut)))
            })
            .flatten()
            .collect();
        let assembled = Assembled {
            options,
            extents,
            capacity,
            restate,
            holding,
            epoch,
            root,
            next_sequence,
            spent,
            segments,
            own_sizes,
            queue: Queue::new(wal.start(), queued),
            version: found.is_none(),
            cuts,
            start_file,
            cache,
            held,
            keys,
            ephemeral: None,
            checkpoint_bytes: 0,
            bucket_storage,
            paths,
        };
        Ok(LocalCell::assemble(
            (dir, taken, claim),
            (block_size, cell, bucket, kind, version),
            assembled,
        ))
    }
}

/// Metadata observed by strictly read-only inspection of a closed bucket-backed cell
/// (`upload::inspect_cancellable`, board 16190, review 724 #4459): carries only cell metadata and
/// durability counters, never constructing a `LocalCell`/`OpenCell` or exposing synthetic extent
/// coordinates to readers.
#[derive(Clone, Debug)]
pub struct InspectedMetadata {
    pub cell: CellId,
    pub kind: Option<Kind>,
    pub info: Info,
    pub root: Vec<u8>,
    pub committed: u64,
    pub durability: Option<crate::upload::InspectedDurability>,
    pub disk_bytes: u64,
    pub disk_charged: u64,
    pub granted: u64,
}

/// A closed bucket-backed cell directory claimed strictly read-only for metadata inspection: holds
/// `dir`, `taken`, `claim`, and its parsed `CellFile` without touching or parsing the local WAL
/// yet (board 16190, review 724 #4455). Local WAL recovery runs lazily only when the cold bucket
/// head establishes that no active Fast WAL owns the cell.
pub struct ClaimedReadOnly<D: Dir> {
    dir: Arc<D>,
    _taken: Arc<TakenDir<D>>,
    _claim: Claim<D>,
    file: CellFile,
}

impl<D: Dir> ClaimedReadOnly<D> {
    pub fn dir(&self) -> &D {
        &self.dir
    }

    pub fn cell(&self) -> CellId {
        self.file.cell
    }

    pub fn bucket(&self) -> Option<&str> {
        self.file.bucket.as_deref()
    }

    pub fn token(&self) -> Option<u64> {
        self.file.token
    }

    pub fn kind(&self) -> Option<Kind> {
        self.file.kind
    }

    pub fn version(&self) -> Option<u64> {
        self.file.version
    }

    /// Computes metadata strictly in memory from a remote state (version cell or active Fast WAL
    /// cell) without reading or mutating the local WAL (board 16190, review 724 #4455, #4459).
    pub fn inspect_remote(
        &self,
        state: bucket_cell::State,
        durability: Option<crate::upload::InspectedDurability>,
    ) -> Result<InspectedMetadata, Error> {
        ensure!(state.cell == self.file.cell, "cell {} opened as {}", self.file.cell, state.cell);
        let capacity = state.capacity.unwrap_or(self.file.capacity);
        let committed = state.last_commit.map_or(0, epoch_of);
        let info = inspected_info(self.file.cell, capacity, &state.extents)?;
        let root = state.root.unwrap_or_default();
        let (disk_bytes, disk_charged) =
            self.dir.footprint().map_or((0, 0), |fp| (fp.bytes(), fp.charged()));
        Ok(InspectedMetadata {
            cell: self.file.cell,
            kind: self.file.kind,
            info,
            root,
            committed,
            durability,
            disk_bytes,
            disk_charged,
            granted: 0,
        })
    }

    /// Recovers and authenticates the local WAL strictly read-only (zero disk writes, zero syncs,
    /// zero removes), rebases it in memory over `taken`, and returns metadata + pending upload
    /// bytes (board 16190, review 724 #4453, #4454, #4459, #4460).
    pub fn inspect_local(
        &self,
        mut state: bucket_cell::State,
        taken: &bucket_cell::TakenCell,
        keys: &Arc<Ring>,
        cold_uploaded: u64,
    ) -> Result<InspectedMetadata, crate::upload::Failure> {
        if state.cell != self.file.cell {
            return Err(crate::upload::Failure::msg(format!(
                "cell {} opened as {}",
                self.file.cell, state.cell
            )));
        }
        let recovered = crate::wal::recover_read_only(&*self.dir, self.file.cell, None, keys)?;
        // Collect verified data lengths (including `Runs::Held` bytes) and double-check every
        // retained segment under `keys` before rebasing or applying any commit (#4454, #4460,
        // review 730 #4471, board 16456).
        let segment_sizes = recovered.verify_read_only(&*self.dir, self.file.cell, keys)?;
        let mut wal = Wal::of(recovered.start, recovered.segments);
        if wal.rebase(taken).is_err() {
            return Err(bucket_cell::Error::Diverged.into());
        }
        let mut pending_bytes = 0u64;
        // cladefs: its objects at the keys its head's paths give its epochs (doc-33, Keys).
        let paths = taken.head.paths;
        for (footer, number) in wal.segments() {
            state.apply_contents(footer.segment, footer.epoch, &footer.contents, paths);
            let seg_bytes = *segment_sizes
                .get(number)
                .with_context(|| format!("segment {number} missing verified size"))?;
            let own_bytes = footer.contents.own.iter().try_fold(0u64, |acc, &(_, len)| {
                acc.checked_add(len)
                    .with_context(|| format!("segment {number} own extent bytes overflow"))
            })?;
            pending_bytes = pending_bytes
                .checked_add(seg_bytes)
                .and_then(|total| total.checked_add(own_bytes))
                .context("inspected WAL pending bytes overflow")?;
        }
        if state.begun.is_some() {
            return Err(crate::upload::Failure::msg(format!(
                "cell {}'s log ends inside a commit",
                self.file.cell
            )));
        }
        let head = wal.head().or(state.last_commit);
        let committed = head.map_or(0, epoch_of);
        let capacity = state.capacity.unwrap_or(self.file.capacity);
        let info = inspected_info(self.file.cell, capacity, &state.extents)?;
        let root = state.root.unwrap_or_default();
        let (disk_bytes, disk_charged) =
            self.dir.footprint().map_or((0, 0), |fp| (fp.bytes(), fp.charged()));
        let durability = crate::upload::InspectedDurability {
            uploaded: cold_uploaded,
            pending_bytes,
            fsync: taken.head.level.unwrap_or(bucket_cell::layout::Fsync::Ordered),
            wal: taken.head.wal,
        };
        Ok(InspectedMetadata {
            cell: self.file.cell,
            kind: self.file.kind,
            info,
            root,
            committed,
            durability: Some(durability),
            disk_bytes,
            disk_charged,
            granted: 0,
        })
    }
}

fn inspected_info(
    cell: CellId,
    capacity: u64,
    extents: &bucket_cell::recovery::Extents,
) -> Result<Info, Error> {
    let holding = Holding::try_of(cell.id, extents.iter().map(|(&id, loc)| (id, loc.len)))?;
    let next_sequence = extents
        .keys()
        .filter(|id| id.cell == cell.id)
        .map(|id| id.sequence.saturating_add(1))
        .max()
        .unwrap_or(0);
    Ok(Space::new(capacity, holding).info(next_sequence, 0))
}

/// cladefs: what an opening found of a cell, from which it is put together
/// ([`LocalCell::assemble`]): a cell kept in the bucket's ([`Recovering::open`]), or an ephemeral
/// cell's (`Recovering::open_ephemeral`, TASK-698.2).
struct Assembled<D: Dir> {
    options: Options,
    extents: Extents,
    capacity: u64,
    /// Whether the cell said no capacity, its cell's then, which its next commit sets in it.
    restate: bool,
    holding: Holding,
    epoch: u64,
    root: Vec<u8>,
    next_sequence: u64,
    spent: extent_frame::spent::Spent,
    segments: Segments<D::File>,
    own_sizes: HashMap<ExtentId, u64>,
    queue: Queue,
    version: bool,
    cuts: BTreeMap<u64, NewVersion>,
    start_file: StartFile,
    cache: Option<Arc<Cache>>,
    held: Option<Arc<HeldParts>>,
    keys: Arc<Ring>,
    ephemeral: Option<ephemeral::Ephemeral>,
    checkpoint_bytes: u64,
    bucket_storage: Option<u32>,
    /// cladefs: its cell's paths ([`LocalCell::paths`]).
    paths: bucket_cell::layout::Paths,
}

impl<D: Dir> LocalCell<D> {
    /// cladefs: the cell `assembled` says an opening found, in `dir`, taken and claimed, of `cell`
    /// described so (TASK-698.2's refactor of [`Recovering::open`]).
    fn assemble(
        (dir, taken, claim): (Arc<D>, Arc<TakenDir<D>>, Claim<D>),
        (block_size, cell, bucket, kind, version): (
            u32,
            CellId,
            Option<String>,
            Option<Kind>,
            Option<u64>,
        ),
        assembled: Assembled<D>,
    ) -> Self {
        let Assembled {
            options,
            extents,
            capacity,
            restate,
            holding,
            epoch,
            root,
            next_sequence,
            spent,
            segments,
            own_sizes,
            queue,
            version: at_version,
            cuts,
            start_file,
            cache,
            held,
            keys,
            ephemeral,
            checkpoint_bytes,
            bucket_storage,
            paths,
        } = assembled;
        // cladefs: its footprint reserves for its own work as it frames and seals: in place, if it
        // is ephemeral (doc-22, board 14868), plus its local checkpoint rewrite (board 14993).
        if let Some(footprint) = dir.footprint() {
            footprint.set_reserve(match ephemeral.is_some() {
                true => crate::footprint::Reserve::ephemeral(options.held_most),
                false => crate::footprint::Reserve::bucket(options.held_most),
            });
            if ephemeral.is_some() {
                let growth =
                    queue.checkpoint_growth().saturating_add(segments.pending_checkpoint_growth());
                footprint.set_checkpoint(bucket_cell::host_disk::counted(
                    checkpoint_bytes.saturating_add(growth),
                ));
            }
        }
        let mut uncommitted = Uncommitted::default();
        // cladefs: a cell saying no capacity has the cell's, which its next commit sets in it
        // (TASK-165.3).
        if restate {
            uncommitted.resize(capacity);
        }
        #[cfg(any(test, feature = "audit"))]
        let replay = {
            let lengths = extents.lens().collect();
            let mut replay = crate::state::Replay::of(cell, crate::state::Lengths(lengths));
            (replay.root, replay.spent) = (Some(root.clone()), spent.clone());
            replay.capacity = (!restate).then_some(capacity);
            replay
        };
        let punch_pins = dir.punch_pins();
        let snapshot = Arc::new(StateSnapshot::new(queue.bytes() + segments.open_bytes(), epoch));
        LocalCell {
            dir,
            paths,
            block_size,
            cell,
            bucket,
            bucket_storage,
            kind,
            version,
            cuts: Mutex::new(cuts),
            opened: SharedLock::new("store opening", Mutex::new(Some((claim, taken)))),
            options,
            state: Arc::new(SharedLock::new(
                "store state",
                Mutex::new(State {
                    extents,
                    space: Space::new(capacity, holding),
                    epoch,
                    root,
                    next_sequence,
                    spent,
                    uncommitted,
                    gate: Gate::default(),
                    segments,
                    own_files: OwnFiles::new(
                        cell.id,
                        own_sizes,
                        (options.open_files, keys.clone()),
                    ),
                    unreferenced: Unreferenced::default(),
                    wal: queue,
                    version: at_version,
                    kept: KeptExtents::default(),
                    standing: Standing::Open,
                    deferred: Vec::new(),
                    framing: Framing::default(),
                    granted: None,
                    checkpoint_bytes,
                    snapshot: Arc::clone(&snapshot),
                    wal_inflight: None,
                    #[cfg(any(test, feature = "audit"))]
                    replay,
                }),
            )),
            snapshot,
            committing: AsyncMutex::new("store commit", ()),
            durability: SharedLock::new("store durability", Mutex::new(Durability::new(epoch))),
            wal_backed: std::sync::atomic::AtomicBool::new(false),
            flushing: AsyncMutex::new(
                "store flush",
                Logs {
                    by_segment: BTreeMap::new(),
                    unsynced: Syncs::default(),
                    unsynced_log_entries: Vec::new(),
                },
            ),
            start: SharedLock::new("store log start", Mutex::new(start_file)),
            cache,
            held: held.unwrap_or_default(),
            idle: Arc::new(Event::new()),
            segment_written: Arc::new(std::sync::OnceLock::new()),
            keys,
            stop_retries: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ephemeral: ephemeral.map(std::sync::Mutex::new),
            ephemeral_punched: std::sync::Mutex::new(BTreeSet::new()),
            punch_pins,
            incarnation: node_local::Incarnation::now(),
            wal_capture: std::sync::atomic::AtomicBool::new(false),
            wal_captures: std::sync::Mutex::new(std::collections::VecDeque::new()),
            ordered: event_listener::Event::new(),
        }
    }
}

/// cladefs: a cell's extents as a replay of the footers of its write-ahead log places them over
/// the bucket's ([`Recovering::open`]): sealed in one run of a segment of the log, which
/// `segments` holds by its key in the bucket, or in files of their own. By the run's key, not the
/// segment applied: a commit spanning segments seals its runs in those before (TASK-92.41).
struct Local {
    extents: Extents,
    segments: HashMap<String, SegmentId>,
}

impl Places for Local {
    fn seal(&mut self, extent: ExtentId, seal: Seal) {
        let entry = match seal {
            Seal::Run(Location { key, offset, len }) => {
                let segment = self.segments[&*key];
                let piece = Piece { segment, offset, extent_offset: 0, len };
                Extent { len, data: Data::Pieces(vec![piece]) }
            }
            Seal::Own(location) => Extent { len: location.len, data: Data::Own },
        };
        self.extents.insert(extent, entry);
    }

    fn free(&mut self, extent: ExtentId) {
        self.extents.remove(&extent);
    }
}

/// cladefs: what a relocation did ([`LocalCell::relocate`]): the bytes it relocated, and the
/// commit that names them where they went, if it relocated any: one that changes nothing the
/// guest reads, its state the commit's before it but where they are (doc-27).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Relocated {
    pub bytes: u64,
    pub commit: Option<u64>,
}

/// cladefs: a relocation that failed after it relocated what it says ([`LocalCell::relocate`]),
/// committed: the context of its error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartlyRelocated(pub Relocated);

impl std::fmt::Display for PartlyRelocated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relocating, {} bytes relocated", self.0.bytes)
    }
}

/// cladefs: an extent of a cell's own segments in the bucket, read by its writer to relocate it
/// ([`LocalCell::relocate`], doc-27): where it was read, and its bytes, as the guest reads them.
#[derive(Clone, Debug)]
pub struct Relocating {
    pub extent: ExtentId,
    pub from: Location,
    pub data: bucket_cell::fetch::ReadChunks,
}

fn bucket_layout_format(host: Option<&Arc<crate::Host>>, storage: Option<u32>) -> u32 {
    let storage = storage
        .or_else(|| host.map(|h| h.bucket().ratchet().storage()))
        .unwrap_or(formats::gates::CURRENT_STORAGE);
    bucket_cell::layout::format_for_storage(storage)
}

/// cladefs: the footer of `extent`'s own file, the object it is in the bucket: it names the extent,
/// so that one copied to another's key is refused (`bucket_cell::layout::own_extent`,
/// TASK-411.3).
fn own_footer(extent: ExtentId, host: Option<&Arc<crate::Host>>, storage: Option<u32>) -> Vec<u8> {
    bucket_cell::layout::own_extent_footer_as(extent, bucket_layout_format(host, storage))
}

/// cladefs: the files at the paths of `leaving` leave a cell directory `dir`, the objects in the
/// bucket at their keys, if given: into the host's cache, `cache`, if it takes them, the file
/// renamed; or removed (TASK-165.8). What fails to leave is logged, and removed, the bucket
/// holding it.
fn leave<D: Dir>(dir: &D, cache: Option<&Cache>, leaving: Vec<(String, Option<String>)>) {
    for (path, key) in leaving {
        let adopted = match (cache, key) {
            (Some(cache), Some(key)) => {
                dir.give(&path, &mut |from| cache.adopt(&key, from)).unwrap_or_else(|err| {
                    log::warn!("extent store: {path} into the cache, as {key}: {err}");
                    false
                })
            }
            _ => false,
        };
        if !adopted
            && let Err(err) = dir.remove(&path)
            && !not_found(&err)
        {
            log::warn!("extent store: failed to remove {path}: {err}");
        }
    }
}

impl<D: Dir> LocalCell<D> {
    /// cladefs: makes a new cell directory in `dir`, which holds no cell, as `description`
    /// describes, its description naming `bucket`, the URL of the bucket its cell is kept in, if
    /// given ([`LocalCell::bucket`]), and `kind`, its cell's kind, if given ([`LocalCell::kind`],
    /// TASK-364); unmade until its maker says it is whole ([`LocalCell::made`]). The description is
    /// made last: until it is durable, the directory is no cell either. Its cell is the bucket's,
    /// which opening it takes ([`LocalCell::recover`]).
    pub fn make(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
    ) -> Result<(), Error> {
        Self::make_copy(dir, description, bucket, kind, None)
    }

    /// cladefs: makes a new cell's directory in `dir`, as [`LocalCell::make`] does, a copy of the
    /// version `version` of its cell, if given: its cell's state at the version, which nothing
    /// writes, as a cell at a version holds the version's (doc-18, TASK-476).
    pub fn make_copy(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
    ) -> Result<(), Error> {
        Self::make_with(dir, description, bucket, kind, version, |_| Ok(()))
    }

    /// cladefs: makes a new cell's directory in `dir` as [`LocalCell::make_copy`] does, `extra`
    /// writing what else it holds into its making first, before its description, made durable
    /// with it ([`Making`], board 7420).
    pub fn make_with(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        Self::make_described(dir, description, bucket, kind, (version, false, None), extra)
    }

    /// Like [`LocalCell::make_with`], writing `unmade_marker` into `UNMADE` through `dir` before
    /// syncing it (respecting [`crate::deferral`] with zero extra syncs; board 15718, review 437
    /// #2765, review 439 #2793) so abandoned unmade cleanup knows both that this directory owns a
    /// newly created/forked bucket child and which bucket head state it may retire.
    pub fn make_with_unmade_marker(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
        unmade_marker: &[u8],
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        Self::make_described(
            dir,
            description,
            bucket,
            kind,
            (version, false, Some(unmade_marker)),
            extra,
        )
    }

    /// cladefs: makes a new cell's directory in `dir`, as [`LocalCell::make_copy`] does, its
    /// description saying `version` and whether its cell is ephemeral, as `described` says;
    /// `extra` writes what else it holds first, before its description (TASK-698.2), into its
    /// making, which makes it durable with the description at once ([`Making`], board 7420).
    fn make_described(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        (version, ephemeral, unmade_marker): (Option<u64>, bool, Option<&[u8]>),
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Description { block_size, capacity, cell } = description;
        ensure!(
            block_size.is_power_of_two() && block_size as usize <= crate::framed::ALIGNMENT,
            "bad block size {block_size}"
        );
        ensure!(capacity >= block_size as u64, "the cell is smaller than a block");
        // cladefs: what a cell made takes, within its disk's allowance and its tenant's limits
        // (doc-22, TASK-539.8).
        let _pledge = dir.footprint().map(|footprint| footprint.admit_made()).transpose()?;
        dir.take().context("taking the cell directory")?;
        let made = || -> Result<(), Error> {
            create_cell_dirs(dir, cell.id)?;
            let unmade = dir.create(UNMADE, false)?;
            if let Some(marker) = unmade_marker {
                unmade.write_at(marker, 0)?;
            }
            unmade.sync()?;
            // Unmade from here on, durably: what follows is synced at once, its description too.
            let mut making = Making::new(dir);
            extra(&mut making)?;
            let file = dir.create(DESCRIPTION, false)?;
            let bucket = bucket.map(str::to_owned);
            let described = CellFile {
                block_size,
                cell,
                bucket,
                capacity,
                token: None,
                forced: None,
                forced_after: None,
                writer_copies: Vec::new(),
                kind,
                version,
                ephemeral,
            };
            let text = described.text_for_storage(crate::layout::storage_for_dir(dir))?;
            file.write_at(text.as_bytes(), 0)?;
            making.file(DESCRIPTION, file);
            making.dir_entries("");
            making.sync()?;
            dir.barrier()?;
            Ok(())
        };
        let made = made();
        dir.let_go();
        made
    }

    /// cladefs: the cell is whole, as its maker made it: the file saying it is not goes, durably
    /// ([`UNMADE`], TASK-196). Its next openings open it.
    pub fn made(&self) -> Result<(), Error> {
        match self.dir.remove(UNMADE) {
            Err(err) if !not_found(&err) => return Err(err.into()),
            _ => {}
        }
        self.dir.sync_dir("")?;
        Ok(self.dir.barrier()?)
    }

    /// cladefs: places this already-open cell at `token` through its held directory lock
    /// (review 869 finding 5100), returning the written [`crate::LiveCellMeta`].
    pub fn place_token(&self, token: u64, force: bool) -> Result<crate::LiveCellMeta, Error> {
        crate::host::place_meta(self.dir.as_ref(), token, force)
    }

    /// cladefs: makes a new cell in `dir` as [`LocalCell::make`] does, whole, kept nowhere, and
    /// opens it: one whose cell the bucket holds nothing of ([`Opening::new`]), as the cell's own
    /// tests' are.
    #[cfg(any(test, feature = "unkept"))]
    pub fn create(dir: D, description: Description, options: Options) -> Result<Self, Error> {
        Self::make(&dir, description, None, None)?;
        let cell = Self::recover_unmade(dir)?.open(options, Opening::new(description.cell))?;
        cell.made()?;
        Ok(cell)
    }

    /// cladefs: opens the cell in `dir`, whose cell the bucket holds nothing of
    /// ([`Opening::new`]), as the cell's own tests' is: refused if its write-ahead log had
    /// anything acknowledged.
    #[cfg(any(test, feature = "unkept"))]
    pub fn open(dir: D, options: Options) -> Result<Self, Error> {
        let recovering = Self::recover(dir)?;
        let cell = recovering.cell();
        recovering.open(options, Opening::new(cell))
    }

    /// Takes the cell in `dir` for this process ([`Dir::take`]), and claims it for an opening
    /// ([`Dir::claim`]), and recovers its write-ahead log ([`crate::wal`]), to be opened as the
    /// bucket holds its cell ([`Recovering::open`]). Fails while another process has it open, or
    /// this one; and with [`Unmade`] if its maker never made it whole (TASK-196).
    pub fn recover(dir: D) -> Result<Recovering<D>, Error> {
        match dir.open(UNMADE, false) {
            // cladefs: unmade on the disk, but whole here, its durability deferred (board 7420).
            Ok(_) if dir.made_deferred() => {}
            Ok(_) => return Err(Unmade.into()),
            Err(err) if not_found(&err) => {}
            Err(err) => return Err(err.into()),
        }
        Self::recover_unmade(dir)
    }

    /// Recovers the cell in `dir` as [`LocalCell::recover`] does, unmade or not: its maker's
    /// Reads only the cell's description file without claiming the directory or parsing its local
    /// WAL, returning its `(CellId, bucket_url)` (doc-29, Hotbed review 118).
    pub fn peek_bucket(dir: &D) -> Result<(CellId, Option<String>), Error> {
        let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
        let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
            .context("reading the description")?;
        let parsed = CellFile::parse(&text)?;
        Ok((parsed.cell, parsed.bucket))
    }

    /// Claims `dir` strictly read-only for metadata inspection, reading ONLY its description file
    /// without parsing or mutating the local WAL (board 16190, review 724 #4455). Fails with
    /// [`Unmade`] if its maker never made it whole, or if the cell is ephemeral.
    pub fn claim_read_only(dir: D) -> Result<ClaimedReadOnly<D>, Error> {
        match dir.open(UNMADE, false) {
            Ok(_) if dir.made_deferred() => {}
            Ok(_) => return Err(Unmade.into()),
            Err(err) if not_found(&err) => {}
            Err(err) => return Err(err.into()),
        }
        dir.take().context("taking the cell directory")?;
        let dir = Arc::new(dir);
        let taken = Arc::new(TakenDir(dir.clone()));
        dir.claim().context("taking the cell directory")?;
        let claim = Claim(dir.clone());
        let file = {
            let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
            let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
                .context("reading the description")?;
            CellFile::parse(&text)?
        };
        ensure!(
            !file.ephemeral,
            "ephemeral cells are opened via open_ephemeral, not read-only inspect"
        );
        Ok(ClaimedReadOnly { dir, _taken: taken, _claim: claim, file })
    }

    /// opening.
    pub fn recover_unmade(dir: D) -> Result<Recovering<D>, Error> {
        dir.take().context("taking the cell directory")?;
        let dir = Arc::new(dir);
        // Dropped, as an opening that fails drops them, they let the directory go.
        let taken = Arc::new(TakenDir(dir.clone()));
        dir.claim().context("taking the cell directory")?;
        let claim = Claim(dir.clone());
        let file = {
            let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
            let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
                .context("reading the description")?;
            CellFile::parse(&text)?
        };
        // cladefs: an ephemeral cell's checkpoint cut short finished first (TASK-698.2, board 6905).
        let ephemeral =
            if file.ephemeral { Some(ephemeral::settle(&*dir, file.cell)?) } else { None };
        let wal = crate::wal::recover(&*dir, file.cell, ephemeral)?;
        Ok(Recovering { dir, taken, claim, file, wal, bucket_storage: None })
    }

    /// cladefs: the sequence numbers of the cell's own extents it freed once sealed, which it
    /// writes no more ([`SpentExtent`], TASK-79.6).
    pub fn spent(&self) -> Result<extent_frame::spent::Spent, Error> {
        Ok(self.state()?.spent.clone())
    }

    /// Where `extent`'s data is, if the cell holds it.
    pub fn place(&self, extent: ExtentId) -> Result<Option<Place>, Error> {
        Ok(self.state()?.extents.get(&extent).map(place_of))
    }

    /// The extents the cell holds, with their lengths and where they are, in order.
    pub fn places(&self) -> Result<Vec<(ExtentId, u64, Place)>, Error> {
        let state = self.state()?;
        let mut extents: Vec<_> = state
            .extents
            .iter()
            .map(|(extent, entry)| (extent, entry.len(), place_of(entry)))
            .collect();
        extents.sort_by_key(|(extent, ..)| *extent);
        Ok(extents)
    }

    /// Returns the unique bucket segment object keys referenced by this cell's inherited
    /// (non-own-cell) in-memory extents, paired with the sum of uncompressed extent bytes each key
    /// holds, ordered by each key's earliest [`ExtentId`] (board 15562, review 372 #2225).
    /// Excludes private extents written by this child cell itself, performs zero disk I/O, and
    /// issues zero bucket `LIST`s.
    /// Returns `(segment_key, live_extent_bytes)` for every bucket segment referenced by this
    /// cell's inherited (parent/ancestor) extents, ordered by lowest extent ID (board 15562).
    pub fn inherited_bucket_segments(&self) -> Result<Vec<(String, u64)>, Error> {
        self.bucket_segments(false)
    }

    /// Returns `(segment_key, live_extent_bytes)` for every bucket segment referenced by this
    /// cell's extents (including the cell's own extents, for read-only version snapshots warmed
    /// ahead of forks via `WarmVersion`; board 15656).
    pub fn all_bucket_segments(&self) -> Result<Vec<(String, u64)>, Error> {
        self.bucket_segments(true)
    }

    fn bucket_segments(&self, include_own: bool) -> Result<Vec<(String, u64)>, Error> {
        let own_cell_id = self.description().cell.id;
        let state = self.state()?;
        let mut by_key: HashMap<String, (ExtentId, u64)> = HashMap::new();
        for (extent, entry) in state.extents.iter() {
            if !include_own && extent.cell == own_cell_id {
                continue;
            }
            if let Place::Bucket(location) = place_of(entry) {
                let len = entry.len();
                by_key
                    .entry(location.key.to_string())
                    .and_modify(|(first, bytes)| {
                        if extent < *first {
                            *first = extent;
                        }
                        *bytes = bytes.saturating_add(len);
                    })
                    .or_insert((extent, len));
            }
        }
        let mut ordered: Vec<(ExtentId, String, u64)> =
            by_key.into_iter().map(|(key, (first, bytes))| (first, key, bytes)).collect();
        ordered.sort_by_key(|(first, _, _)| *first);
        Ok(ordered.into_iter().map(|(_, key, bytes)| (key, bytes)).collect())
    }

    /// cladefs: the URL of the bucket its cell is kept in, as its description names it: every
    /// cell in a host's directory names one ([`crate::create_host`]); none, one of memory's
    /// (TASK-165.6).
    pub fn bucket(&self) -> Option<&str> {
        self.bucket.as_deref()
    }

    /// cladefs: its cell's kind, as its description names it (TASK-364, doc-20).
    pub fn kind(&self) -> Option<Kind> {
        self.kind
    }

    /// cladefs: active storage format ratchet version governing this cell's bucket (doc-28).
    pub fn storage_version(&self) -> u32 {
        if let Some(storage) = self.bucket_storage {
            return storage;
        }
        let opened = self.opened.with(Mutex::lock);
        match opened.as_ref() {
            Some((claim, _)) => claim
                .0
                .host()
                .map_or(formats::gates::CURRENT_STORAGE, |h| h.bucket().ratchet().storage()),
            None => formats::gates::OLDEST_STORAGE,
        }
    }

    /// cladefs: its keys, its cell's and its ancestors' DEKs, which it encrypts and reads under
    /// (TASK-411.3): every cell's encrypted (TASK-411.28).
    pub fn keys(&self) -> &Arc<Ring> {
        &self.keys
    }

    /// cladefs: holds the cell directory taken for this process until what it returns is dropped,
    /// as the cell open does: for what outlives the cell's closing and still writes in the
    /// directory, as its uploader does as it stops (TASK-129). Fails once it is closed.
    pub fn hold_dir(&self) -> Result<DirHold<D>, Error> {
        let opened = self.opened.with(Mutex::lock);
        let (_, taken) = opened.as_ref().ok_or_else(|| anyhow!("cell {} is closed", self.cell))?;
        Ok(DirHold { _taken: taken.clone() })
    }

    /// cladefs: commits, durably, a commit whose segment's footer names the version `cut` cut at
    /// its end, a name for the cell's state as of the guest's last commit, which the
    /// acknowledgement naming the segment names in the cell's head (doc-18, TASK-476). Its segment
    /// closes at the commit, which commits nothing of the guest's: what it has open stays open,
    /// unsealed, and what it changed since its last commit (frees, a root, a capacity) stays for
    /// its next, as a relocation's commit leaves them (boards 14745, 14746). If `quiescent`, the
    /// cell must be at rest, nothing changed since its last commit ([`LocalCell::at_rest`]), so
    /// that the version holds all its guest wrote, as a VM snapshot's must: refused otherwise
    /// ([`NotQuiescent`]), as is any while the guest filled a segment since its last commit, whose
    /// runs only its own commit records. Checked under the state's lock, which frees and writes
    /// take too: none lands between the check and the commit. Returns the commit's number: the
    /// version is local until the bucket acknowledges it ([`LocalCell::local_versions`]).
    pub async fn commit_version(&self, cut: NewVersion, quiescent: bool) -> Result<u64, Error> {
        self.commit_version_inner(cut, quiescent, None).await
    }

    async fn commit_version_inner(
        &self,
        cut: NewVersion,
        quiescent: bool,
        explicit_capacity: Option<u64>,
    ) -> Result<u64, Error> {
        let committing = self.acquire_committing().await?;
        let epoch = {
            let mut state = self.between_writes(&committing).await?;
            if quiescent && !state.uncommitted.is_quiet() {
                bail!(NotQuiescent);
            }
            if state.segments.has_full() {
                return Err(anyhow::Error::new(NotQuiescent)
                    .context("its guest filled a segment since its last commit"));
            }
            let cut_in =
                crate::upload::blocking(|| self.cut_in(&mut state, cut, explicit_capacity));
            if let Err(error) = &cut_in
                && !is_transient_io(error)
            {
                state.fail(error);
            }
            cut_in.context("committing the extent store's version")?;
            state.epoch
        };
        self.cuts.lock().unwrap().insert(epoch, cut);
        failpoint!("version::committed");
        self.flush().await?;
        Ok(epoch)
    }

    /// cladefs: the versions its commits cut whose commits are later than `uploaded`, the number of
    /// the last commit the bucket acknowledged, each by its commit's number: local, its cell's
    /// head naming them not yet (TASK-476). Those uploaded it forgets.
    pub fn local_versions(&self, uploaded: u64) -> Vec<(u64, NewVersion)> {
        let mut cuts = self.cuts.lock().unwrap();
        cuts.retain(|&commit, _| commit > uploaded);
        cuts.iter().map(|(&commit, &cut)| (commit, cut)).collect()
    }

    /// cladefs: forgets the local versions `ids` names: their commits stay, and the bucket's head
    /// names them as they are acknowledged, which their dropping then drops (TASK-476).
    pub fn forget_versions(&self, ids: &BTreeSet<u64>) {
        self.cuts.lock().unwrap().retain(|_, cut| !ids.contains(&cut.id));
    }

    /// cladefs: the version of its cell it is at, if it is one (TASK-476).
    pub fn version(&self) -> Option<u64> {
        self.version
    }

    /// The cell directory.
    pub fn dir(&self) -> &D {
        &self.dir
    }

    /// cladefs: what holds the parts of its segments packed as they fill ([`Opening::held`],
    /// TASK-400).
    pub fn held_parts(&self) -> &Arc<HeldParts> {
        &self.held
    }

    /// The cell's immutable ID, read without acquiring `LocalCell::state` (review 494 #3103).
    pub fn cell(&self) -> CellId {
        self.cell
    }

    /// Holds `LocalCell::state` for tests verifying lock-free metrics paths (review 494 #3103).
    #[cfg(any(test, feature = "testing"))]
    pub fn hold_state_for_test(&self) -> impl Drop + '_ {
        self.lock()
    }

    /// The cell, as its user sees it.
    pub fn description(&self) -> Description {
        Description {
            block_size: self.block_size,
            capacity: self.lock().space.capacity(),
            cell: self.cell,
        }
    }

    /// The state, locked, failed or not: audited as it is let go, in the builds of the tests
    /// ([`Locked`], TASK-160.16).
    fn lock(&self) -> Locked<'_, D::File> {
        Locked::new(self.state.with(Mutex::lock))
    }

    /// The state, to read: unless the cell failed ([`Readable`], TASK-160.19).
    fn state(&self) -> Result<Readable<'_, D::File>, Error> {
        Readable::check(self.lock(), self.cell)
    }

    /// The state, to change: unless the cell failed, or the cell is closed, or a version
    /// ([`Writable`]), checked again by its waits, which let it go meanwhile (TASK-83).
    fn writable(&self) -> Result<Writable<'_, D::File>, Error> {
        Writable::check(self.lock(), self.cell)
    }

    /// cladefs: the state, locked, once `ready` says so of it: waited for holding no thread, as
    /// what it waits for, done on another thread or task, says it changed (`idle`, board 2944).
    /// It listens before it looks, so that a change after its look wakes it.
    async fn lock_when(&self, ready: impl Fn(&State<D::File>) -> bool) -> Locked<'_, D::File> {
        loop {
            let changed = self.idle.listen();
            // In a scope of its own, which ends before the await: a guard dropped there, not
            // merely dropped, is held across no await, which the future's sending needs.
            {
                let state = self.lock();
                if ready(&state) {
                    return state;
                }
            }
            changed.await;
        }
    }

    /// cladefs: the state, locked, once `busy` says nothing of it, new writes held back meanwhile
    /// ([`Gate`]) by its caller, which held them, its own state let go: as a commit, or a closing
    /// between commits, waits for the writes in progress, waiting as [`LocalCell::lock_when`] does.
    /// Its waiting dropped, as a future cancelled is, the hold goes with it. Its caller then lets
    /// the writes go on. No guard given it, so that its future is the caller's to send.
    async fn lock_holding_writes(
        &self,
        busy: impl Fn(&State<D::File>) -> bool,
    ) -> Locked<'_, D::File> {
        let held = HeldWrites(Some(self));
        let state = self.lock_when(|state| !busy(state)).await;
        held.kept();
        state
    }

    /// Stops any in-progress transient framing retries so close or uploader stop never hangs
    /// behind a persistent host error (board 15015, review 245).
    pub(crate) fn stop_framing_retries(&self) {
        self.stop_retries.store(true, std::sync::atomic::Ordering::Release);
    }

    /// cladefs: says the cell is closing, as [`LocalCell::close`] does first, or what closes it
    /// before it, its uploader's last uploads (TASK-644): an opening of the cell in this process
    /// meanwhile waits for it, rather than fail as at a second opening (TASK-648), as does what
    /// waits for its close ([`crate::closed`]).
    pub fn closing(&self) {
        self.stop_framing_retries();
        if let Some((claim, _)) = self.opened.with(Mutex::lock).as_ref() {
            claim.0.closing();
        }
    }

    /// Closes the cell, once the commits only ordered are durable, those a flush in flight is
    /// making durable among them: another opening may follow, and this one reads what it holds, as
    /// caches of its extents may still, and changes nothing.
    pub async fn close(&self) -> Result<(), Error> {
        // Once closed and unclaimed, a repeat close (such as Drop on a reader handle kept alive
        // across reopen) must not replay stale flushes against the directory (review 245).
        if self.lock().standing.is_closed() {
            return Ok(());
        }
        self.closing();
        fail::fail_point!("cell::closing");
        // Fence new commit, write, and segment-rotation admission under `committing` BEFORE
        // flushing and draining framers so no concurrent `commit_ordered` or rotation can slip in
        // after the drain and before `standing.close()` (review 255 #1384). A commit in progress,
        // waiting for writes, goes on whole first (`close_waits_for_commits`).
        {
            let _committing = match rules().close_waits_for_commits {
                true => Some(self.committing.lock().await),
                false => None,
            };
            let mut state = self.lock();
            if state.standing.is_closed() {
                return Ok(());
            }
            state.standing.begin_closing();
        }
        // Kick any deferred caller-thread framing right away (now that `stop_retries` is set) so
        // ephemeral close-time checkpoints and `close_waits_for_framings` never stall behind a
        // deferred job (review 250 #1342).
        let _ = self.kick_deferred_framing();
        // After a flush in flight: its commits are durable, and the files they made unreferenced
        // gone, before the cell may be opened again.
        let mut flushing = match rules().close_waits_for_flushes {
            true => Some(self.flushing.lock().await),
            false => None,
        };
        let flushed = match &mut flushing {
            Some(_) if !self.flush_pending() => Ok(()),
            Some(flushing) => {
                host_fs::blocking_async(|| self.flush_locked(flushing, &mut Flush::default())).await
            }
            // With the rule off, as if the commits a flush in flight took were durable.
            None if !self.durability.with(Mutex::lock).queued() => Ok(()),
            None => self.flush().await,
        };
        // cladefs: its durability deferred, and no flush to make it durable, made durable as it
        // closes, whether or not its flush failed, as a fork's making would have: whole on the
        // disk for its next opening (board 7420).
        let settled = host_fs::blocking_async(|| self.dir.settle()).await;
        let mut flushed = match (flushed, settled) {
            (Ok(()), settled) => {
                settled.context("making the cell durable as it closes, its durability deferred")
            }
            (Err(error), Err(settled)) => {
                log::error!(
                    "extent store: making cell {} durable as it closes, its flush failed: {settled}",
                    self.cell
                );
                Err(error)
            }
            (flushed, Ok(())) => flushed,
        };
        // If final durability failed, poison this closing opening and discard its requeued batch
        // while STILL holding `flushing`: no concurrent `flush()` can sneak past the closed check
        // to write after ownership transfers, and any caller awaiting durability of an ordered
        // epoch sees the failure instead of false `Ok(())` (review 250 #1335/#1336).
        if let Err(error) = &flushed {
            self.lock().fail(error);
            if let Some(Due { commits, .. }) = self.durability.with(Mutex::lock).take() {
                drop(Flushing::of(self.dir.footprint(), &commits));
            }
        }
        drop(flushing);
        // cladefs: an ephemeral cell's closed segments covered, all of them, its local checkpoint
        // what its next opening starts from (TASK-698.2).
        if flushed.is_ok() && self.ephemeral.is_some() && !self.lock().standing.is_closed() {
            flushed = self.checkpoint(true).await.map(drop);
        }
        if !self.lock().standing.is_closed() {
            // Kick again in case a flush/checkpoint closed another segment on the caller-thread path.
            let _ = self.kick_deferred_framing();
            // cladefs: once no segment is being framed, whatever closed it, a commit no flush took
            // or one that failed among them, which another opening of the cell would frame
            // again meanwhile from its raw file (TASK-41.1, TASK-79.99): each framing ends itself,
            // and the segments say which are running (TASK-153.8). The opening keeps their framed
            // files, if whole, or frames their raw files anew.
            if rules().close_waits_for_framings {
                // Also wait for `!state.framing.syncing` so off-lock excess-raw writebacks finish
                // before `close()` releases the directory claim (review 949 #5462).
                drop(
                    self.lock_when(|state| {
                        state.segments.framings().is_empty() && !state.framing.syncing
                    })
                    .await,
                );
            }
            // Hold `flushing` across `standing.close()` and directory unclaim so no concurrent
            // flush can still be performing I/O against the directory after ownership transfers to
            // a subsequent opening (review 250 #1335).
            let mut final_flushing = match rules().close_waits_for_flushes {
                true => Some(self.flushing.lock().await),
                false => None,
            };
            if flushed.is_ok()
                && let Some(flushing) = &mut final_flushing
                && self.flush_pending()
                && let Err(error) =
                    host_fs::blocking_async(|| self.flush_locked(flushing, &mut Flush::default()))
                        .await
            {
                self.lock().fail(&error);
                if let Some(Due { commits, .. }) = self.durability.with(Mutex::lock).take() {
                    drop(Flushing::of(self.dir.footprint(), &commits));
                }
                flushed = Err(error);
            }
            {
                let mut state = self.lock();
                state.standing.close();
                // cladefs: release any active host grant pledge before dropping the directory
                // claim so a closed cell held by a stale Arc never leaks tenant or disk quota
                // (board 15063).
                state.granted = None;
            }
            // cladefs: and for a look ahead reading its part, holding no lock (TASK-400), which
            // read on after close returned, maybe once the raw files below were gone, while a cell
            // opened on the directory meanwhile counted its I/O as that cell's own (TASK-426).
            // Closed, the cell begins none of those queued ([`Framer::to_see`]). Their raw files,
            // of commits durable, go as a flush's would.
            let raw = {
                let mut state = self.lock_when(|state| !state.framing.looking).await;
                match state.standing.failed() {
                    false => state.segments.raw(self.durability.with(Mutex::lock).local()),
                    true => Vec::new(),
                }
            };
            host_fs::blocking_async(|| self.remove_raw(raw)).await;
            // cladefs: clear open reserve while still holding the directory claim so a closed
            // LocalCell kept alive by a reader never wipes a reopened store's reserve on drop
            // (board 5442).
            let mut opened = self.opened.with(Mutex::lock);
            if opened.is_some() {
                if let Some(footprint) = self.dir.footprint() {
                    footprint.set_open(0);
                }
                drop(opened.take());
            }
            drop(final_flushing);
        }
        flushed
    }

    /// Fails unless I/O of `len` bytes at `offset` in an extent is aligned to blocks, and ends
    /// within the most an extent holds.
    pub fn check_io(&self, offset: u64, len: u64) -> Result<(), Error> {
        let block_size = self.block_size as u64;
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) || len == 0 {
            bail!(Unaligned { offset, len });
        }
        if offset.checked_add(len).is_none_or(|end| end > self.options.max_extent) {
            bail!(TooLong { offset, len });
        }
        Ok(())
    }

    /// A segment's file, opened if it isn't: the open segment's raw, a closed one's framed.
    fn segment_file(
        &self,
        state: &mut State<D::File>,
        number: SegmentId,
    ) -> Result<Source<D::File>, Error> {
        state.segments.source(&*self.dir, number)
    }

    /// The file `extent`'s data is in, stored on its own: raw while it is open, framed once sealed.
    fn own_source(
        &self,
        state: &mut State<D::File>,
        extent: ExtentId,
    ) -> Result<Source<D::File>, Error> {
        match state.uncommitted.packing(extent) {
            Some(Packing::Own(file)) => Ok(Source::Raw(file.clone())),
            _ => Ok(Source::Framed(state.own_files.file(&*self.dir, extent)?)),
        }
    }

    /// Whether a commit, or a closing between commits, waits for the writes in progress, holding
    /// new ones back ([`LocalCell::begin_write`]).
    pub fn holding_writes(&self) -> bool {
        self.lock().gate.is_held()
    }

    /// Begins writing `len` bytes at `offset` in `extent`, which must be the cell's and
    /// open: not yet written, or written since the last commit. The caller writes the data to the
    /// returned write's file, and finishes it.
    pub async fn begin_write(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Write<'_, D>, Error> {
        // Not while a commit, or a closing between commits, waits for the writes in progress.
        loop {
            if let Some(write) =
                host_fs::blocking_async(|| self.try_begin_write(extent, offset, len)).await?
            {
                return Ok(write);
            }
            self.wait_until_write_ready(extent, offset, offset + len).await;
        }
    }

    /// cladefs: begins a write as [`LocalCell::begin_write`] does, or, while a commit, a closing
    /// between commits, or an overlapping in-flight `Packing::Own` write holds writes back,
    /// returns `None` at once: what `begin_write` awaits the end of
    /// ([`LocalCell::wait_until_writes_resume`]), holding no thread, as the writes in progress
    /// that the commit waits for may need the thread to end (board 820, 2944; review 353 #2076).
    pub fn try_begin_write(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<Write<'_, D>>, Error> {
        self.check_io(offset, len)?;
        if extent.cell != self.cell.id {
            bail!(OtherCell(extent));
        }
        if extent.sequence == u64::MAX {
            bail!(LastSequence(extent));
        }
        let state = self.writable()?;
        if state.gate.is_held()
            || state.uncommitted.has_overlapping_own_in_flight(extent, offset, offset + len)
        {
            return Ok(None);
        }
        self.begin_write_locked(state, extent, offset, len).map(Some)
    }

    /// cladefs: awaits, holding no thread, the time no commit, nor closing between commits, holds
    /// writes back ([`LocalCell::try_begin_write`]).
    pub async fn wait_until_writes_resume(&self) {
        drop(self.lock_when(|state| !(state.gate.is_held())).await);
    }

    /// Awaits until neither the write gate nor an overlapping in-flight `Packing::Own` write on
    /// `extent` blocks `offset..end` (review 353 #2076).
    async fn wait_until_write_ready(&self, extent: ExtentId, offset: u64, end: u64) {
        drop(
            self.lock_when(|state| {
                !state.gate.is_held()
                    && !state.uncommitted.has_overlapping_own_in_flight(extent, offset, end)
            })
            .await,
        );
    }

    /// cladefs: fails unless `extent`, the cell's, whose life in `state` is `life`, may be opened,
    /// as a write opens it: unless it is open, or never sealed by the cell, held or freed
    /// ([`SpentExtent`], TASK-79.6). One kept, freed, is spent if it was the cell's own.
    fn check_opens(state: &State<D::File>, life: &Life<'_>, extent: ExtentId) -> Result<(), Error> {
        match life {
            Life::Open(_) | Life::Unknown => Ok(()),
            Life::Held(_) => bail!(SealedExtent(extent)),
            Life::Spent => bail!(SpentExtent(extent)),
            Life::Kept(_) if state.spent.contains(extent.sequence) => bail!(SpentExtent(extent)),
            Life::Kept(_) => Ok(()),
        }
    }

    /// Begins a write, as [`LocalCell::begin_write`] says, with `state`, writable, held, and no
    /// commit holding writes back.
    fn begin_write_locked(
        &self,
        mut state: Writable<'_, D::File>,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Write<'_, D>, Error> {
        let end = offset + len;
        let (grows, to_segment, own_overlay, overwrites) = {
            let life = state.life(extent);
            Self::check_opens(&state, &life, extent)?;
            let current = life.held();
            let grows = end.saturating_sub(current.map_or(0, Entry::len));
            let own_overlay = matches!(state.uncommitted.packing(extent), Some(Packing::Own(_)))
                && state.uncommitted.needs_own_overlay(extent, offset, end);
            let to_segment = match state.uncommitted.packing(extent) {
                Some(Packing::Segment) => true,
                Some(Packing::Own(_)) => own_overlay,
                None => !self.opens_own(&state.uncommitted, end),
            };
            // cladefs: what it writes over, in a segment, takes room too (TASK-79.2), as the writes
            // that finished left the extent: not its holes (TASK-160.16). For `Packing::Own`
            // overwrite overlays (board 15552), all `len` bytes are staged in a segment on top of
            // the raw file until sealing.
            let overwrites = match current.and_then(Entry::own).map(|entry| &entry.data) {
                Some(Data::Pieces(pieces)) if to_segment => covered(pieces, offset, end),
                Some(Data::Own) if own_overlay => len,
                _ => 0,
            };
            (grows, to_segment, own_overlay, overwrites)
        };
        // cladefs: whole sectors, which the open segment takes, and its seal, copying it whole from
        // its start, appends there (TASK-411.8): refused before the extent opens. cladefs: and
        // which large extents' raw files take, encrypted a sector at a time (TASK-411.5).
        Unsectored::check(offset, len)?;
        state.check_room(grows, overwrites)?;
        // cladefs: within its disk's allowance and its tenant's limits, with room left for what the
        // cell's own work adds for it, which nothing refuses (doc-22, TASK-539.8); or within what
        // its guest was granted, transferring from its grant's already-admitted pledge so total
        // pledged bytes never exceed admission limits (board 14982, hotbed review 253).
        let wasted = state.uncommitted.wasted() + overwrites;
        let mut from_grant = false;
        let pledge = match self.dir.footprint() {
            Some(footprint) => {
                let write_cost = footprint.admitted(len, grows);
                let unavailable = state.space.unavailable(wasted);
                let split = (overwrites == 0 && len <= grows)
                    .then(|| {
                        let granted = state.granted.as_mut()?;
                        if unavailable + grows > granted.ceiling {
                            return None;
                        }
                        granted.pledge.as_mut()?.split(write_cost)
                    })
                    .flatten();
                match split {
                    Some(pledge) => {
                        from_grant = true;
                        Some(pledge)
                    }
                    None => Some(footprint.admit(len, grows)?),
                }
            }
            None => None,
        };
        let reserved = (|| -> Result<_, Error> {
            if to_segment {
                self.make_room(&mut state, len)?;
            }
            let (packing, opening) = match state.uncommitted.opening(extent) {
                Some(opened) => opened,
                None => {
                    let next_opening = state.uncommitted.next_opening();
                    let packing = if to_segment {
                        Packing::Segment
                    } else {
                        // Raw until it is sealed, when it is framed in its own file.
                        Packing::Own(Arc::new(self.create_raw(extent, next_opening)?))
                    };
                    let opening = state.uncommitted.open(extent, packing.clone());
                    debug_assert_eq!(opening, next_opening);
                    (packing, opening)
                }
            };
            let (file, file_offset, segment) = match packing {
                Packing::Own(_) if own_overlay => {
                    let (number, file, at) = state.segments.reserve(len)?;
                    state.uncommitted.begin_own_write(extent, offset, end, false);
                    (file, at, Some(number))
                }
                Packing::Own(file) => {
                    // If an aborted in-place seal wrote a framing tail past the extent's former
                    // end, overwrite it with encrypted zeros before any sparse extension can
                    // expose those bytes as guest data (board 15015, review 250 #1337).
                    if let Some((dirty_start, dirty_len)) = state.uncommitted.dirty_tail(extent)
                        && end > dirty_start
                    {
                        let dirty_end = dirty_start + dirty_len.next_multiple_of(SECTOR);
                        write_encrypted_zeros(&file, dirty_start, dirty_end)?;
                        state.uncommitted.clear_dirty_tail(extent);
                        state.uncommitted.mark_own_initialized(extent, dirty_start, dirty_end);
                    }
                    // Initialize any unwritten sparse gap sectors in `0..offset` (excluding
                    // concurrent in-flight writes) with encrypted zeros so XTS decryption reads
                    // back exact zeros instead of garbage from filesystem zero holes (board 15198).
                    for (gap_start, gap_end) in
                        state.uncommitted.own_uninitialized_gaps(extent, offset, true)
                    {
                        write_encrypted_zeros(&file, gap_start, gap_end)?;
                        state.uncommitted.mark_own_initialized(extent, gap_start, gap_end);
                    }
                    state.uncommitted.begin_own_write(extent, offset, end, true);
                    (file, offset, None)
                }
                Packing::Segment => {
                    let (number, file, at) = state.segments.reserve(len)?;
                    (file, at, Some(number))
                }
            };
            Ok((opening, file, file_offset, segment))
        })();
        let (opening, file, file_offset, segment) = match reserved {
            Ok(parts) => parts,
            Err(err) => {
                if from_grant
                    && let Some(pledge) = pledge
                    && let Some(Granted { pledge: Some(grant_pledge), .. }) = state.granted.as_mut()
                {
                    grant_pledge.join(pledge);
                }
                return Err(err);
            }
        };
        let reserved_wasted = if own_overlay { len } else { 0 };
        state.space.reserve(grows);
        if reserved_wasted > 0 {
            state.uncommitted.reserve_wasted(reserved_wasted);
        }
        Self::regrant(&mut state);
        state.gate.pass();
        Ok(Write {
            cell: self,
            extent,
            opening,
            extent_offset: offset,
            len,
            file,
            offset: file_offset,
            segment,
            own_overlay,
            reserved_wasted,
            grows,
            finished: false,
            pledge,
        })
    }

    /// Whether an extent opening, by a write ending at `end`, goes to a raw file of its own: if it
    /// reaches `large_extent`. cladefs: and fewer than `open_files` of those open, `uncommitted`'s,
    /// are, each holding a file open until its commit (board 12555, hotbed question 559): past
    /// them, it goes to segments, as one written there and grown large does, which its commit
    /// copies into its own file. Before, a VM process writing a block at the end of as many extents
    /// as it liked, never committing, held a file open for each, unbounded by the cell's options,
    /// and its daemon's limit of open files ran out under every other cell (`EMFILE`).
    fn opens_own(&self, uncommitted: &Uncommitted<D::File>, end: u64) -> bool {
        end >= self.options.large_extent && uncommitted.own() < self.options.open_files
    }

    /// The raw file of `extent`, not open, made for its writes until it is sealed. cladefs: one
    /// left at its path holds nothing the extent does, as no open extent's writes go to it: a
    /// free's, of the extent while it was open, which the next commit's flush removes. It makes
    /// way, so that the extent may be written anew before that flush (TASK-79.5). cladefs:
    /// encrypted under its cell's newest DEK, from a salt of its own kept in memory alone, as the
    /// file never outlives the process: an opening removes those left (TASK-411.5).
    fn create_raw(&self, extent: ExtentId, opening: u64) -> Result<RawFile<D::File>, Error> {
        let (dir, path) = (&*self.dir, open_extent_path(extent, opening));
        let created = match dir.create(&path, true) {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                dir.remove(&path).and_then(|()| dir.create(&path, true))
            }
            created => created,
        };
        let (dek, key) = self.keys.try_encrypting()?;
        let encryption = Arc::new(RawEncryption::new(&dek, key));
        Ok(RawFile::new(created.with_context(|| format!("creating {path}"))?, encryption))
    }

    /// cladefs: makes room in the open segment for a write of `len` bytes, if it has none: writes
    /// go to the next (TASK-79.2). The open segment, full, takes no more, and waits for the next
    /// commit, which seals in place what is one run in it and closes it (`Segments::fill`,
    /// TASK-92.41): holding the state alone, so that the write waits neither for a commit in
    /// progress, nor for the writes in the segment, which go on, nor for a framing. Before, it was
    /// closed then, holding commits, or set aside, and the next commit copied out of it every
    /// extent written since.
    fn make_room(&self, state: &mut State<D::File>, len: u64) -> Result<(), Error> {
        if state.segments.fits(len, self.options.segment_limit()) {
            return Ok(());
        }
        state.segments.fill(&*self.dir, state.epoch)?;
        Ok(())
    }

    /// cladefs: what frames the cell's segments off its commits ([`Framer`]).
    fn framer(&self) -> Framer<D> {
        let (dir, state, idle) = (self.dir.clone(), self.state.clone(), self.idle.clone());
        Framer {
            dir,
            cell: self.cell.id,
            state,
            idle,
            segment_written: self.segment_written.clone(),
            held: self.held.clone(),
            stop_retries: self.stop_retries.clone(),
            bucket_storage: self.bucket_storage,
        }
    }

    /// Registers an uploader wakeup notified whenever a closed segment finishes writing its
    /// framed file.
    pub(crate) fn wake_on_segment_written(&self, wake: Arc<tokio::sync::Notify>) {
        // Registered once when the cell's uploader opens it.
        let _ = self.segment_written.set(wake);
    }

    /// Records `write`, done; returns what of the open segment's raw file to write back, if
    /// anything ([`Segments::write_behind`]).
    fn finish_write(&self, write: &mut Write<'_, D>) -> Option<Behind<D::File>> {
        let mut state = self.lock();
        self.finish_write_in(&mut state, write)
    }

    /// Records `write` while already holding `state` lock (review 1036 #5668).
    fn finish_write_in(
        &self,
        state: &mut State<D::File>,
        write: &mut Write<'_, D>,
    ) -> Option<Behind<D::File>> {
        // A write to an extent freed since it began is dropped, as though it finished before the
        // free: the extent, if written again since, is another opening's, whose data may go
        // elsewhere, and which its bytes are no part of (TASK-79.1). A commit waits for the writes
        // in progress before it seals what they write to: a free, not a seal, ended the opening.
        if rules().drop_writes_to_freed_extents
            && !state.uncommitted.is_open_in(write.extent, write.opening)
        {
            drop(write.pledge.take());
            self.drop_write(state, write);
            return None;
        }
        state.space.unreserve(write.grows);
        if write.reserved_wasted > 0 {
            state.uncommitted.unreserve_wasted(write.reserved_wasted);
        }
        let extent = write.extent;
        let end = write.extent_offset + write.len;
        // A write's extent is its cell's.
        let entry = state.extents.written(extent, || {
            state.space.entered(true);
            Extent {
                len: 0,
                data: if write.segment.is_some() { Data::Pieces(Vec::new()) } else { Data::Own },
            }
        });
        let grew = end.saturating_sub(entry.len);
        if grew > 0 {
            state.space.grew(grew, true);
            entry.len = end;
            state.uncommitted.grew(grew);
        }
        match (write.segment, &mut entry.data) {
            (Some(number), Data::Pieces(pieces)) => {
                let piece = Piece {
                    segment: number,
                    offset: write.offset,
                    extent_offset: write.extent_offset,
                    len: write.len,
                };
                // cladefs: what the extent held of where it wrote: not its holes, which writes past
                // its end grew it by, and which it writes over nothing in (TASK-160.16).
                let over = covered(pieces, write.extent_offset, end);
                add_piece(pieces, piece);
                if state.segments.held(number, (write.offset, write.len)) {
                    self.idle.notify(usize::MAX);
                }
                state.uncommitted.wrote_over(extent, over);
                state.uncommitted.push(Change::Write { extent, piece });
            }
            // Overwrite of already-written `Packing::Own` sectors staged in a segment overlay
            // (board 15552): record the overlay piece infallibly and account its bytes as
            // overwritten until the commit frames the merged own-extent file.
            (Some(number), Data::Own) if write.own_overlay => {
                let piece = Piece {
                    segment: number,
                    offset: write.offset,
                    extent_offset: write.extent_offset,
                    len: write.len,
                };
                state.uncommitted.add_own_overlay(extent, piece);
                if state.segments.held(number, (write.offset, write.len)) {
                    self.idle.notify(usize::MAX);
                }
                state.uncommitted.wrote_over(extent, write.len);
                state.uncommitted.end_own_write(extent, write.extent_offset, end, true, false);
                state.uncommitted.push(Change::WriteOwn { extent, len: entry.len });
                self.idle.notify(usize::MAX);
            }
            // Its file is the cell's to claim once it is sealed, and framed.
            (None, Data::Own) => {
                state.uncommitted.end_own_write(extent, write.extent_offset, end, true, true);
                state.uncommitted.push(Change::WriteOwn { extent, len: entry.len });
                self.idle.notify(usize::MAX);
            }
            _ => unreachable!("an extent's data is in segments or its own file"),
        }
        // Not the last sequence, which writes refuse ([`LastSequence`]).
        state.next_sequence = state.next_sequence.max(extent.sequence.saturating_add(1));
        // Update open bytes first so `tally.reserve` already accounts for this write before its
        // pledge is released, then replenish the grant pledge without double-counting it.
        if let Some(footprint) = self.dir.footprint() {
            footprint.set_open(state.uncommitted.open_bytes());
        }
        drop(write.pledge.take());
        Self::regrant(state);
        self.written(state);
        self.see_ahead(state);
        let number = write.segment?;
        if self.wal_backed.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        state.segments.write_behind(number, write.offset + write.len)
    }

    /// cladefs: has its footprint count its extents open as `state` holds them, which its reserve
    /// covers the sealing of (doc-22, TASK-539.8); and its grant's pledge the rest of its grant on
    /// those counts (board 14982).
    fn count_open(&self, state: &mut State<D::File>) {
        if let Some(footprint) = self.dir.footprint() {
            footprint.set_open(state.uncommitted.open_bytes());
        }
        Self::regrant(state);
    }

    fn abandon_write(&self, write: &Write<'_, D>) {
        self.drop_write(&mut self.lock(), write);
    }

    /// `write` is done, and holds nothing: abandoned, or to an extent freed since it began. What it
    /// wrote to a segment, if anything, is dead space; cladefs: which its writer wasted, until the
    /// next commit (TASK-79.2).
    fn drop_write(&self, state: &mut State<D::File>, write: &Write<'_, D>) {
        state.space.unreserve(write.grows);
        if write.reserved_wasted > 0 {
            state.uncommitted.unreserve_wasted(write.reserved_wasted);
        }
        if (write.segment.is_none() || write.own_overlay)
            && state.uncommitted.is_open_in(write.extent, write.opening)
        {
            state.uncommitted.end_own_write(
                write.extent,
                write.extent_offset,
                write.extent_offset + write.len,
                false,
                !write.own_overlay,
            );
            self.idle.notify(usize::MAX);
        }
        if let Some(number) = write.segment {
            state.uncommitted.let_go(write.len);
            if state.segments.dropped(number, (write.offset, write.len)) {
                self.idle.notify(usize::MAX);
            }
        }
        Self::regrant(state);
        self.written(state);
        self.see_ahead(state);
    }

    /// A write in progress is done, finished or abandoned: a commit waiting for the last goes on.
    fn written(&self, state: &mut State<D::File>) {
        if state.gate.done() {
            self.idle.notify(usize::MAX);
        }
    }

    /// Where the `len` bytes at `offset` in `extent` are: in files, or zeros, where nothing was
    /// written, which is anything past the extent's end. Returns [`LocatedParts`], keeping every
    /// referenced ephemeral segment pinned against hole punching until dropped (board 15828,
    /// review 473 #2984).
    pub fn locate(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<LocatedParts<D::File>, Error> {
        let (parts, _pins) = self.locate_entry(extent, offset, len, Reader::Own)?;
        Ok(LocatedParts { parts, _pins })
    }

    /// Where the bytes are, as [`LocalCell::locate`] says, of an extent `reader` may read, along
    /// with a [`ReadPins`] guard that pins every referenced ephemeral segment against hole
    /// punching until the caller finishes reading (board 15828).
    fn locate_entry(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        reader: Reader,
    ) -> Result<(Vec<Located<D::File>>, ReadPins), Error> {
        self.check_io(offset, len)?;
        let mut state = self.state()?;
        let entry = state.entry_for(extent, reader)?;
        let mut pins = ReadPins::new(Arc::clone(&self.punch_pins));
        let parts = self.parts_locked(&mut state, extent, &entry, offset, len, &mut pins)?;
        Ok((parts, pins))
    }

    /// Where the `len` bytes at `offset` in `extent`, `entry` its entry, are, holding the state.
    fn parts_locked(
        &self,
        state: &mut State<D::File>,
        extent: ExtentId,
        entry: &Extent,
        offset: u64,
        len: u64,
        pins: &mut ReadPins,
    ) -> Result<Vec<Located<D::File>>, Error> {
        let end = offset + len;
        let held_end = end.min(entry.len).max(offset);
        let unpacked = crate::framed::unpacked_for(self.dir.host());
        let mut parts = Vec::new();
        match &entry.data {
            Data::Own => {
                if held_end > offset {
                    if let Some(Packing::Own(file)) = state.uncommitted.packing(extent).cloned() {
                        let overlays = state.uncommitted.own_overlays(extent);
                        if overlays.is_empty() {
                            for (seg_start, seg_end, is_init) in
                                state.uncommitted.own_read_ranges(extent, offset, held_end)
                            {
                                if is_init {
                                    Source::Raw(file.clone()).locate(
                                        seg_start,
                                        seg_end - seg_start,
                                        &unpacked,
                                        &mut parts,
                                    )?;
                                } else {
                                    parts.push(Located::Zeros(seg_end - seg_start));
                                }
                            }
                        } else {
                            for (start, end, source) in paint(&overlays, offset, held_end) {
                                match source {
                                    Some((number, at)) => {
                                        if self.ephemeral.is_some() {
                                            pins.pin(number.number);
                                        }
                                        let source = self.segment_file(state, number)?;
                                        source.locate(at, end - start, &unpacked, &mut parts)?;
                                    }
                                    None => {
                                        for (seg_start, seg_end, is_init) in
                                            state.uncommitted.own_read_ranges(extent, start, end)
                                        {
                                            if is_init {
                                                Source::Raw(file.clone()).locate(
                                                    seg_start,
                                                    seg_end - seg_start,
                                                    &unpacked,
                                                    &mut parts,
                                                )?;
                                            } else {
                                                parts.push(Located::Zeros(seg_end - seg_start));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        let source = self.own_source(state, extent)?;
                        source.locate(offset, held_end - offset, &unpacked, &mut parts)?;
                    }
                }
            }
            Data::Bucket(location) => bail!(BucketData { extent, location: location.clone() }),
            Data::Pieces(pieces) => {
                for (start, end, source) in paint(pieces, offset, held_end) {
                    match source {
                        None => parts.push(Located::Zeros(end - start)),
                        Some((number, at)) => {
                            if self.ephemeral.is_some() {
                                pins.pin(number.number);
                            }
                            let source = self.segment_file(state, number)?;
                            source.locate(at, end - start, &unpacked, &mut parts)?;
                        }
                    }
                }
            }
        }
        if end > held_end {
            parts.push(Located::Zeros(end - held_end));
        }
        Ok(parts)
    }

    /// Reads `parts` into `buf`, as long as they are.
    fn read_parts(&self, parts: &[Located<D::File>], buf: &mut [u8]) -> Result<(), Error> {
        let mut at = 0;
        for part in parts {
            let len = part.len() as usize;
            let out = &mut buf[at..at + len];
            match part {
                Located::Data { file, offset, len } => {
                    let len = *len as usize;
                    const MAX_READ_SCRATCH: usize = 256 << 10;
                    if len > MAX_READ_SCRATCH {
                        // Oversized direct read: use a scoped allocation so an `EIO` or panic
                        // never retains a multi-megabyte buffer in thread-local storage
                        // (review 1031 #5657).
                        let mut data = Aligned::new(len);
                        file.read_at(data.as_mut_slice(), *offset)?;
                        out.copy_from_slice(data.as_slice());
                    } else {
                        thread_local! {
                            // Per thread: a bounded spare direct-I/O read scratch buffer; no host's
                            // state (`file.read_at` overwrites `dst[..len]` completely on `Ok(())`,
                            // review 992 #5569).
                            static READ_SCRATCH: std::cell::RefCell<Aligned> =
                                const { std::cell::RefCell::new(Aligned::empty()) };
                        }
                        READ_SCRATCH.with(|slot| match slot.try_borrow_mut() {
                            Ok(mut aligned) => {
                                aligned.ensure_capacity_exact(len);
                                let dst = &mut aligned.as_mut_slice()[..len];
                                file.read_at(dst, *offset)?;
                                out.copy_from_slice(dst);
                                Ok::<(), Error>(())
                            }
                            // Borrowed already, by a nested read on this thread: a buffer of its own.
                            Err(_) => {
                                let mut data = Aligned::new(len);
                                file.read_at(data.as_mut_slice(), *offset)?;
                                out.copy_from_slice(data.as_slice());
                                Ok(())
                            }
                        })?;
                    }
                }
                Located::Packed { part, skip, .. } => {
                    let bytes = self.read_packed(part)?;
                    out.copy_from_slice(&bytes[*skip as usize..*skip as usize + len]);
                }
                Located::Unpacked { bytes, skip, .. } => {
                    out.copy_from_slice(&bytes[*skip as usize..*skip as usize + len]);
                }
                Located::Zeros(_) => out.fill(0),
            }
            at += len;
        }
        Ok(())
    }

    /// A part of a framed file, read, checked and unpacked.
    pub fn read_packed(
        &self,
        part: &Packed<D::File>,
    ) -> Result<bucket_cell::fetch::PartBytes, Error> {
        let stored = read_aligned(&*part.file, part.stored().offset, part.stored().len as usize)?;
        self.unpack(part, stored)
    }

    /// A part of a framed file, unpacked from `stored`, its stored bytes and any after them, read
    /// from its file, checked against its CRC; reads of it find it unpacked for a while.
    pub fn unpack(
        &self,
        part: &Packed<D::File>,
        stored: Aligned,
    ) -> Result<bucket_cell::fetch::PartBytes, Error> {
        let unpacked = crate::framed::unpacked_for(self.dir.host());
        part.unpack(stored, &unpacked)
    }

    /// cladefs: grants its guest `ceiling` bytes to hold (board 14982), as `INFO`'s `used` counts
    /// them, its own and inherited, with writes in progress: its footprint holds what the rest of
    /// it would charge its disk, filled with new extents ([`Reserve::admitted`]), admitted as a
    /// write is if more than it held, so that its writes within it are never refused for room
    /// after. Refused ([`DiskFull`]), the grant stays as it was. Past its capacity, its capacity;
    /// none, at 0. A cell no disk counts holds nothing for it, and refuses nothing anyway.
    ///
    /// [`Reserve::admitted`]: crate::footprint::Reserve::admitted
    /// [`DiskFull`]: crate::footprint::DiskFull
    pub fn grant(&self, ceiling: u64) -> Result<(), Error> {
        let mut state = self.writable()?;
        let state = &mut *state;
        let ceiling = ceiling.min(state.space.capacity());
        let footprint = match self.dir.footprint() {
            Some(footprint) if ceiling > 0 => footprint,
            _ => {
                state.granted = (ceiling > 0).then_some(Granted { ceiling, pledge: None });
                return Ok(());
            }
        };
        let wanted = Self::granted_rest(state, footprint, ceiling);
        let held = state.granted.as_ref().and_then(|granted| granted.pledge.as_ref());
        let more = wanted.saturating_sub(held.map_or(0, Pledge::bytes));
        // Refused, the grant stays as it was.
        let more = footprint.admit_held(more)?;
        let pledge = match state.granted.take().and_then(|granted| granted.pledge) {
            Some(mut pledge) => {
                pledge.join(more);
                pledge
            }
            None => more,
        };
        state.granted = Some(Granted { ceiling, pledge: Some(pledge) });
        Self::regrant(state);
        Ok(())
    }

    /// cladefs: what its guest was granted to hold, if anything (board 14982). Reads the lock-free
    /// snapshot updated on every state lock release so `/metrics` scrapes never block behind
    /// commits holding `LocalCell::state` (board 7416).
    pub fn granted(&self) -> Result<Option<u64>, Error> {
        let ceiling = self.snapshot.granted.load(std::sync::atomic::Ordering::Acquire);
        self.snapshot.check_whole()?;
        Ok((ceiling > 0).then_some(ceiling))
    }

    /// cladefs: what `footprint` holds for the rest of a grant of `ceiling` bytes, as `state`
    /// holds them: what that much more of new extents would charge it, on its counts as they are
    /// (board 14982).
    fn granted_rest(state: &State<D::File>, footprint: &Footprint, ceiling: u64) -> u64 {
        let rest = ceiling.saturating_sub(state.space.unavailable(state.uncommitted.wasted()));
        footprint.admitted(rest, rest)
    }

    /// cladefs: has its grant's pledge hold the rest of its grant, as `state` holds it now: shrinks
    /// unconditionally as writes consume it, and only grows back through [`Footprint::admit_held`]
    /// so freed extents still kept on disk cannot expand the pledge past doc-22 limits (board
    /// 14982, hotbed review 253).
    fn regrant(state: &mut State<D::File>) {
        let Some((ceiling, footprint, current)) = state.granted.as_ref().and_then(|granted| {
            let pledge = granted.pledge.as_ref()?;
            Some((granted.ceiling, pledge.footprint().clone(), pledge.bytes()))
        }) else {
            return;
        };
        let rest = Self::granted_rest(state, &footprint, ceiling);
        if rest <= current {
            if let Some(Granted { pledge: Some(pledge), .. }) = state.granted.as_mut() {
                pledge.shrink(rest);
            }
            return;
        }
        if let Ok(more) = footprint.admit_held(rest - current)
            && let Some(Granted { pledge: Some(pledge), .. }) = state.granted.as_mut()
        {
            pledge.join(more);
        }
    }

    /// Frees `extent`, which may be open, if the cell holds it.
    pub fn free(&self, extent: ExtentId) -> Result<(), Error> {
        let mut state = self.writable()?;
        let state = &mut *state;
        // If an overlapped WAL commit is currently staging/syncing `extent`, defer the free until
        // right after that commit seals `extent` in `LocalCell`, so `finish_write` never drops an
        // extent already sealed in the WAL frame (review 1031 #5651).
        if let Some((inflight, freed)) = &mut state.wal_inflight
            && *inflight == extent
        {
            *freed = true;
            return Ok(());
        }
        // Handle an open `Packing::Own` raw file BEFORE mutating `uncommitted`/`extents`:
        // - If no concurrent `Write` or reader holds the `Arc<RawFile>` (`strong_count == 1`),
        //   unlink its opening-specific raw file immediately and propagate non-`NotFound` errors
        //   so the caller sees the failure and state stays intact for retry (review 273 #1515).
        //   Unlinking before dropping `raw` also marks the cached file unlinked so dirty pages are
        //   discarded instead of written back on close.
        // - If another handle still pins the inode (`strong_count > 1`), keep the opening-specific
        //   path linked in `unreferenced.doomed` so `Footprint` keeps charging its allocated
        //   blocks until handles drain and `flush()` removes it without colliding with any later
        //   reopening of `extent` (board 15270, review 273 #1514).
        let mut defer_unlink: Option<String> = None;
        if let Some((Packing::Own(raw), opening)) = state.uncommitted.opening_ref(extent) {
            let path = open_extent_path(extent, opening);
            if Arc::strong_count(raw) == 1 {
                if let Err(err) = self.dir.remove(&path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    return Err(err).with_context(|| format!("removing freed open extent {path}"));
                }
            } else {
                defer_unlink = Some(path);
            }
        }
        let removed = state.uncommitted.remove(extent);
        let was_open = removed.is_some();
        let own_overlays = removed.map(|(_, overlays)| overlays).unwrap_or_default();
        if was_open {
            self.idle.notify(usize::MAX);
        }
        if let Some(path) = defer_unlink {
            state.unreferenced.doomed.push(path);
        }
        let Some(entry) = state.extents.remove(&extent) else {
            for piece in &own_overlays {
                state.segments.let_go(piece);
                state.uncommitted.let_go(piece.len);
            }
            return Ok(());
        };
        if was_open {
            state.uncommitted.shrank(entry.len);
            if let Some(footprint) = self.dir.footprint() {
                footprint.set_open(state.uncommitted.open_bytes());
            }
        }
        // cladefs: sealed, the cell's own is written no more (TASK-79.6).
        if !was_open && extent.cell == self.cell.id {
            state.spent.insert(extent.sequence);
        }
        state.space.removed(entry.len, extent.cell == self.cell.id);
        state.uncommitted.push(Change::Free(extent));
        // A sealed one's data stays until the uploader has what it needs of it. cladefs: an open
        // one's goes at once:
        // no commit held it, so that no reader needs it, and what it took of segments is dead
        // space, counted so (TASK-79.2). Of a file of its own it has none, which its seal would
        // have made, and its raw file was removed above: nothing else of it to let go of, which
        // would take the file the extent's next opening seals at that path (TASK-79.1). What it
        // took of either its writer wasted, until the next commit (TASK-79.2).
        if !was_open {
            state.segments.displace(extent, &entry.data);
            // cladefs: for the bucket, until the commit that frees it is acknowledged there, as the
            // segment holding its seal is by then (TASK-165.9).
            let uploader = rules().keep_frees;
            state.kept.insert(extent, Kept { entry, freed: kept::PENDING, uploader });
        } else {
            match &entry.data {
                Data::Pieces(pieces) => {
                    for piece in pieces {
                        state.segments.let_go(piece);
                        state.uncommitted.let_go(piece.len);
                    }
                }
                Data::Own => {
                    for piece in &own_overlays {
                        state.segments.let_go(piece);
                        state.uncommitted.let_go(piece.len);
                    }
                    state.uncommitted.let_go(entry.len);
                }
                Data::Bucket(_) => {
                    unreachable!("an open extent's data is in segments or a raw file")
                }
            }
        }
        Self::regrant(state);
        self.update_ephemeral_checkpoint_reserve(state);
        Ok(())
    }

    /// Infallible in-memory free for a `Packing::Segment` (open or sealed) extent while holding
    /// `state` lock, used to apply a [`LocalCell::free`] that arrived while an overlapped WAL
    /// commit was in flight for `extent` (review 1031 #5651).
    fn free_segment_extent_in(&self, state: &mut State<D::File>, extent: ExtentId) {
        debug_assert!(!matches!(state.uncommitted.opening_ref(extent), Some((Packing::Own(_), _))));
        let removed = state.uncommitted.remove(extent);
        let was_open = removed.is_some();
        if was_open {
            self.idle.notify(usize::MAX);
        }
        let Some(entry) = state.extents.remove(&extent) else {
            return;
        };
        if was_open {
            state.uncommitted.shrank(entry.len);
            if let Some(footprint) = self.dir.footprint() {
                footprint.set_open(state.uncommitted.open_bytes());
            }
        }
        if !was_open && extent.cell == self.cell.id {
            state.spent.insert(extent.sequence);
        }
        state.space.removed(entry.len, extent.cell == self.cell.id);
        state.uncommitted.push(Change::Free(extent));
        if !was_open {
            state.segments.displace(extent, &entry.data);
            let uploader = rules().keep_frees;
            state.kept.insert(extent, Kept { entry, freed: kept::PENDING, uploader });
        } else if let Data::Pieces(pieces) = &entry.data {
            for piece in pieces {
                state.segments.let_go(piece);
                state.uncommitted.let_go(piece.len);
            }
        }
        Self::regrant(state);
        self.update_ephemeral_checkpoint_reserve(state);
    }

    /// Updates an ephemeral cell's footprint reserve for its next `local-checkpoint` rewrite: the
    /// current on-disk checkpoint size (rewritten whole through `.new` alongside the old file) plus
    /// an upper bound on entries, frees, and keys from uncovered segments and pending commits
    /// (board 14993).
    pub(super) fn update_ephemeral_checkpoint_reserve(&self, state: &State<D::File>) {
        if self.ephemeral.is_none() {
            return;
        }
        if let Some(footprint) = self.dir.footprint() {
            let growth = state
                .wal
                .checkpoint_growth()
                .saturating_add(state.segments.pending_checkpoint_growth())
                .saturating_add(
                    (state.uncommitted.freed_count() as u64)
                        .saturating_mul(crate::wal::CHECKPOINT_FREE_BOUND),
                );
            let total =
                bucket_cell::host_disk::counted(state.checkpoint_bytes.saturating_add(growth));
            footprint.set_checkpoint(total);
        }
    }

    /// cladefs: reads `buf.len()` bytes at `offset` in `extent`, held, or freed and kept: for
    /// the bucket, until the commit that freed it is acknowledged there (TASK-165.9).
    pub fn read_kept(&self, extent: ExtentId, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        ensure!(!self.keys.is_revoked(), "cell keys revoked");
        self.read_into_entry(extent, offset, buf, Reader::Kept)
    }

    /// Commits what was written and freed since the last commit, and `root`, if given, as the
    /// cell's root, durably: a barrier, after which the cell recovers at least this. It seals
    /// the extents written before it.
    pub async fn commit(&self, root: Option<&[u8]>) -> Result<(), Error> {
        self.commit_ordered(root).await?;
        self.flush().await
    }

    /// cladefs: commits as [`LocalCell::commit`] does, but without waiting for durability: a
    /// barrier, which orders what came before it before what comes after, and seals the extents
    /// written before it. A crash keeps a prefix of the commits, which [`LocalCell::flush`] makes
    /// durable in order: doc-4's `COMMIT` without `COMMIT_UPLOADED`.
    pub async fn commit_ordered(&self, root: Option<&[u8]>) -> Result<(), Error> {
        let committing = self.acquire_committing().await?;
        self.commit_locked(&committing, root, None).await
    }

    /// Like [`LocalCell::commit_ordered`], atomically setting the cell's durable capacity to
    /// `capacity` in the same commit as `root` (board 15661, hotbed review 429 #2689). Only
    /// commits calling this method alter capacity; unrelated root commits never consume a staged
    /// headroom guard.
    pub async fn commit_ordered_with_capacity(
        &self,
        root: Option<&[u8]>,
        capacity: u64,
    ) -> Result<(), Error> {
        let committing = self.acquire_committing().await?;
        self.commit_locked(&committing, root, Some(capacity)).await
    }

    /// Writes `slices` at offset 0 of `extent` and immediately orders a commit setting `root`
    /// (and optional `capacity`), holding `committing` and the write gate across both steps so no
    /// concurrent writer can interleave on `extent`.
    ///
    /// When `extent` was not already open before this call (`exact_plaintext == true`), the bytes
    /// sealed into `extent` for `epoch` are guaranteed to match `slices` byte-for-byte, letting
    /// the caller feed `slices` directly into the host-shared POSIX WAL without reading and
    /// decrypting `extent` back from `LocalCell`.
    pub async fn write_and_commit_ordered(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<WriteCommitResult, (WriteCommitPhase, Error)> {
        const MAX_WRITE_PIECE: u64 = 2 << 20;
        let len: u64 = slices
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.len() as u64))
            .ok_or_else(|| (WriteCommitPhase::Write, anyhow!("write length overflow")))?;
        if !rules().commit_waits_for_writes {
            let fill = |at: u64, buf: &mut [u8]| copy_slices_at(slices, at as usize, buf);
            self.write_with(extent, 0, len, len.min(MAX_WRITE_PIECE) as usize, fill)
                .await
                .map_err(|err| (WriteCommitPhase::Write, err))?;
            let committing =
                self.acquire_committing().await.map_err(|err| (WriteCommitPhase::Commit, err))?;
            self.commit_locked(&committing, root, capacity)
                .await
                .map_err(|err| (WriteCommitPhase::Commit, err))?;
            let epoch = self.last_commit().map_err(|err| (WriteCommitPhase::Commit, err))?;
            return Ok(WriteCommitResult { epoch, exact_plaintext: false });
        }
        self.check_io(0, len).map_err(|err| (WriteCommitPhase::Write, err))?;
        if extent.cell != self.cell.id {
            return Err((WriteCommitPhase::Write, anyhow!(OtherCell(extent))));
        }
        if extent.sequence == u64::MAX {
            return Err((WriteCommitPhase::Write, anyhow!(LastSequence(extent))));
        }
        let committing =
            self.acquire_committing().await.map_err(|err| (WriteCommitPhase::Commit, err))?;
        let writing = {
            let mut locked =
                self.writable().map_err(|err| (WriteCommitPhase::Write, err))?.into_locked();
            locked.gate.hold();
            locked.gate.is_writing()
        };
        let held = HeldWrites(Some(self));
        if writing {
            drop(self.lock_when(|state| !state.gate.is_writing()).await);
        }
        let (was_open, write) =
            host_fs::blocking_async(|| -> Result<(bool, Write<'_, D>), Error> {
                let state = Writable::rechecked(self.lock(), self.cell)?;
                let was_open = state.uncommitted.is_open(extent);
                let write = self.begin_write_locked(state, extent, 0, len)?;
                Ok((was_open, write))
            })
            .await
            .map_err(|err| (WriteCommitPhase::Write, err))?;
        let piece = (len.min(MAX_WRITE_PIECE) / SECTOR).max(1) * SECTOR;
        let write_res = host_fs::blocking_async(|| -> Result<(), Error> {
            let need = len.min(piece) as usize;
            let mut run = |scratch: &mut [u8]| -> Result<(), Error> {
                let mut at = 0;
                while at < len {
                    let buf = &mut scratch[..(len - at).min(piece) as usize];
                    copy_slices_at(slices, at as usize, buf);
                    write.write_in_place(buf, at)?;
                    at += buf.len() as u64;
                }
                Ok(())
            };
            self.with_write_scratch(need, &mut run)
        })
        .await;
        if let Err(write_err) = write_res {
            // Drop `write` before locking `state` so `abandon_write` releases `gate.pass()` and
            // segment/space reservations without deadlocking, then remove an empty
            // `Packing::Segment` opening we just created so retries leave `uncommitted` clean
            // (review 1019 #5626).
            drop(write);
            let mut state = self.lock();
            if !was_open
                && state.extents.get(&extent).is_none()
                && matches!(state.uncommitted.packing(extent), Some(Packing::Segment))
            {
                let removed = state.uncommitted.remove(extent);
                debug_assert!(matches!(removed, Some((Packing::Segment, _))));
            }
            state.gate.release();
            held.kept();
            self.idle.notify(usize::MAX);
            drop(state);
            drop(committing);
            return Err((WriteCommitPhase::Write, write_err));
        }
        host_fs::blocking_async(|| write.finish()).await;
        let mut state = Writable::rechecked(self.lock(), self.cell)
            .map_err(|err| (WriteCommitPhase::Commit, err))?;
        let effective_capacity = match capacity {
            Some(target) => {
                let block_size = self.block_size as u64;
                if target < block_size {
                    return Err((
                        WriteCommitPhase::Commit,
                        anyhow!("a capacity of {target} is less than a block"),
                    ));
                }
                target
            }
            None => state.space.capacity(),
        };
        state
            .space
            .check_capacity(effective_capacity)
            .map_err(|err| (WriteCommitPhase::Commit, err.into()))?;
        let committed = crate::upload::blocking(|| self.commit_in(&mut state, root, capacity));
        if let Err(error) = &committed
            && !is_transient_io(error)
        {
            state.fail(error);
        }
        committed
            .context("committing the extent store")
            .map_err(|err| (WriteCommitPhase::Commit, err))?;
        let epoch = state.epoch;
        state.gate.release();
        held.kept();
        self.idle.notify(usize::MAX);
        drop(state);
        drop(committing);
        Ok(WriteCommitResult { epoch, exact_plaintext: !was_open })
    }

    /// WAL-first single-extent commit fast path: builds the sealed [`PrebuiltFullFrame`], runs
    /// `begin_write_locked` + `write_in_place` (so every fallible local disk/cache operation runs
    /// before touching the WAL and transient errors never fail the cell; review 1014 #5620), runs
    /// `wal.append_prebuilt_frame` (`pwritev2(RWF_DSYNC)`) inline on the calling thread, invokes
    /// `on_wal_synced(next_epoch)` immediately once the WAL write is crash-durable on disk (so a
    /// VM worker can wake the guest vCPU right away), and then completes `write.finish()` and
    /// `commit_in_with_capture` while still holding `committing` + `gate`.
    ///
    /// Commits strictly the `frees` snapshotted into the WAL frame so any concurrent
    /// [`LocalCell::free`] staged after the snapshot stays in `state.uncommitted` for the next
    /// commit (review 1014 #5619).
    ///
    /// Returns [`OverlappedWal::Fallback`] with zero state changes whenever any fast-path
    /// precondition does not hold (zero-length or `large_extent` payload, open extents, staged
    /// capacity change, prior unsynced commits, or payload exceeding one single-frame WAL entry).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_and_commit_overlapped_wal(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        wal: &Arc<crate::posix_wal::PosixWal>,
        cell_id: CellId,
        head_epoch: u64,
        key: (&extent_keys::Secret, extent_keys::KeyId),
        wal_synced_through: u64,
        max_commit_epoch: u64,
        max_wal_bytes: u64,
        mut on_wal_synced: impl FnMut(u64),
    ) -> Result<OverlappedWal, (WriteCommitPhase, Error)> {
        const MAX_WRITE_PIECE: u64 = 2 << 20;
        if !rules().commit_waits_for_writes {
            return Ok(OverlappedWal::Fallback);
        }
        let len: u64 = slices
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.len() as u64))
            .ok_or_else(|| (WriteCommitPhase::Write, anyhow!("write length overflow")))?;
        self.check_io(0, len).map_err(|err| (WriteCommitPhase::Write, err))?;
        if extent.cell != self.cell.id {
            return Err((WriteCommitPhase::Write, anyhow!(OtherCell(extent))));
        }
        if extent.sequence == u64::MAX {
            return Err((WriteCommitPhase::Write, anyhow!(LastSequence(extent))));
        }
        if len == 0 || len >= self.options.large_extent {
            return Ok(OverlappedWal::Fallback);
        }
        let committing =
            self.acquire_committing().await.map_err(|err| (WriteCommitPhase::Commit, err))?;
        let writing = {
            let mut locked =
                self.writable().map_err(|err| (WriteCommitPhase::Write, err))?.into_locked();
            locked.gate.hold();
            locked.gate.is_writing()
        };
        let held = HeldWrites(Some(self));
        if writing {
            drop(self.lock_when(|state| !state.gate.is_writing()).await);
        }

        // Check preconditions under `state` lock without mutating anything yet:
        // - no open extents, no staged capacity change, and no temporary staged capacity headroom
        //   (review 1031 #5652);
        // - `len` fits within durable `capacity` given strictly the snapshotted `frees` so WAL
        //   replay can never hit `ENOSPC` (review 1031 #5652);
        // - the resulting `next_epoch` and prospective `wal_bytes` stay within upload lag bounds
        //   (review 1031 #5654).
        let prep = {
            let state = Writable::rechecked(self.lock(), self.cell)
                .map_err(|err| (WriteCommitPhase::Write, err))?;
            let next_epoch = state.epoch + 1;
            // Use `max_close_wal_bytes()` so even if `close_if_due` rotates the open segment
            // (charging its full raw length including abandoned/freed bytes), post-commit
            // `wal_bytes()` stays within `max_wal_bytes` (review 1036 #5667).
            let prospective_wal_bytes = state
                .wal
                .bytes()
                .saturating_add(state.segments.max_close_wal_bytes())
                .saturating_add(len);
            if !state.uncommitted.only_frees()
                || state.epoch > wal_synced_through
                || state.space.has_staged_capacity()
                || state.space.check_durable(len, state.uncommitted.wasted()).is_err()
                || next_epoch > max_commit_epoch
                || prospective_wal_bytes > max_wal_bytes
            {
                None
            } else {
                let frees: Vec<ExtentId> = state.uncommitted.frees().collect();
                let meta_bytes = (frees.len() as u64)
                    .saturating_mul(16)
                    .saturating_add(root.map_or(0, |r| r.len() as u64))
                    .saturating_add(256);
                let block_size = usize::try_from(self.block_size.max(1)).unwrap_or(4096);
                let slice_max = (wal.max_stream_slice_bytes() / block_size).max(1) * block_size;
                let est_bytes = len.saturating_add(meta_bytes);
                if est_bytes > slice_max as u64 {
                    None
                } else {
                    let next_sequence = state.next_sequence.max(extent.sequence.saturating_add(1));
                    Some((frees, next_epoch, next_sequence, est_bytes))
                }
            }
        };
        let Some((frees, next_epoch, next_sequence, est_bytes)) = prep else {
            let mut state = self.lock();
            state.gate.release();
            held.kept();
            self.idle.notify(usize::MAX);
            drop(state);
            drop(committing);
            return Ok(OverlappedWal::Fallback);
        };

        // Reserve aggregate host WAL memory BEFORE allocating the prebuilt frame (review 1031 #5656).
        let wal_mem = match wal.reserve_inflight_mem(est_bytes).await {
            Ok(permit) => permit,
            Err(wal_err) => {
                let mut state = self.lock();
                state.gate.release();
                held.kept();
                self.idle.notify(usize::MAX);
                drop(state);
                drop(committing);
                return Err((WriteCommitPhase::Commit, wal_err.into_anyhow()));
            }
        };

        // Build the sealed WAL frame BEFORE `begin_write_locked` so any frame-size fallback
        // leaves `LocalCell` completely untouched.
        let salt = extent_keys::Salt::random();
        let max_chunk = wal.max_chunk_bytes();
        let max_frame = wal.max_single_frame_bytes();
        let extents_meta = [(extent, len)];
        let frame = match crate::posix_wal::format::PrebuiltFullFrame::build_data::<anyhow::Error>(
            wal.id(),
            cell_id,
            head_epoch,
            next_epoch,
            key,
            salt,
            max_chunk,
            max_frame,
            &extents_meta,
            &frees,
            root,
            None,
            next_sequence,
            |_ext, dst| {
                let mut off = 0usize;
                for &s in slices {
                    dst[off..off + s.len()].copy_from_slice(s);
                    off += s.len();
                }
                debug_assert_eq!(off, dst.len());
                Ok(())
            },
        ) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                drop(wal_mem);
                let mut state = self.lock();
                state.gate.release();
                held.kept();
                self.idle.notify(usize::MAX);
                drop(state);
                drop(committing);
                return Ok(OverlappedWal::Fallback);
            }
            Err(err) => {
                drop(wal_mem);
                let mut state = self.lock();
                state.gate.release();
                held.kept();
                self.idle.notify(usize::MAX);
                drop(state);
                drop(committing);
                let err = match err {
                    crate::posix_wal::format::DirectEncodeError::Format(e) => {
                        anyhow!("building WAL frame: {e}")
                    }
                    crate::posix_wal::format::DirectEncodeError::Read(e) => e,
                };
                return Err((WriteCommitPhase::Commit, err));
            }
        };

        // RAII guard returned alongside `write` INSIDE `host_fs::blocking_async` so even if
        // MadSim cancels the future during simulated post-I/O latency before `.await` returns,
        // `write` drops (`abandon_write`) and then `WalInflightGuard` clears `wal_inflight` and
        // removes the empty opening (review 1036 #5669).
        struct WalInflightGuard<'a, D: Dir> {
            cell: &'a LocalCell<D>,
            extent: ExtentId,
            armed: bool,
            fail_on_cancel: bool,
        }
        impl<D: Dir> Drop for WalInflightGuard<'_, D> {
            fn drop(&mut self) {
                if self.armed {
                    let mut state = self.cell.lock();
                    state.wal_inflight = None;
                    if self.fail_on_cancel {
                        state.fail(&anyhow!("overlapped WAL append cancelled in flight"));
                    } else if state.extents.get(&self.extent).is_none() {
                        // Empty `Packing::Segment` opening cleanup on drop; `None` only if already
                        // removed.
                        let _ = state.uncommitted.remove(self.extent);
                    }
                }
            }
        }

        // Allocate the local segment slot and register `wal_inflight` under the SAME state lock so
        // any concurrent `LocalCell::free(extent)` is deferred until after epoch `next_epoch` seals
        // `extent` (review 1031 #5651), and stage the encrypted payload into the page cache BEFORE
        // touching the WAL (review 1014 #5620).
        let (write, mut inflight_guard) = host_fs::blocking_async(
            || -> Result<(Write<'_, D>, WalInflightGuard<'_, D>), Error> {
                let mut state = Writable::rechecked(self.lock(), self.cell)?;
                state.wal_inflight = Some((extent, false));
                match self.begin_write_locked(state, extent, 0, len) {
                    Ok(write) => Ok((
                        write,
                        WalInflightGuard { cell: self, extent, armed: true, fail_on_cancel: false },
                    )),
                    Err(err) => {
                        self.lock().wal_inflight = None;
                        Err(err)
                    }
                }
            },
        )
        .await
        .map_err(|err| (WriteCommitPhase::Write, err))?;

        let piece = (len.min(MAX_WRITE_PIECE) / SECTOR).max(1) * SECTOR;
        let write_res = host_fs::blocking_async(|| -> Result<(), Error> {
            let need = len.min(piece) as usize;
            let mut run = |scratch: &mut [u8]| -> Result<(), Error> {
                let mut at = 0;
                while at < len {
                    let buf = &mut scratch[..(len - at).min(piece) as usize];
                    copy_slices_at(slices, at as usize, buf);
                    write.write_in_place(buf, at)?;
                    at += buf.len() as u64;
                }
                Ok(())
            };
            self.with_write_scratch(need, &mut run)
        })
        .await;
        if let Err(write_err) = write_res {
            inflight_guard.armed = false;
            drop(wal_mem);
            // Drop `write` before locking `state` so `abandon_write` releases `gate.pass()` and
            // segment/space reservations without deadlocking, then remove the empty
            // `Packing::Segment` opening we just created so retries remain eligible for the
            // overlapped WAL fast path.
            drop(write);
            let mut state = self.lock();
            state.wal_inflight = None;
            if state.extents.get(&extent).is_none() {
                let removed = state.uncommitted.remove(extent);
                debug_assert!(matches!(removed, Some((Packing::Segment, _))));
            }
            if !is_transient_io(&write_err) {
                state.fail(&write_err);
            }
            state.gate.release();
            held.kept();
            self.idle.notify(usize::MAX);
            drop(state);
            drop(committing);
            return Err((WriteCommitPhase::Write, write_err));
        }

        // Sync to the POSIX WAL inline on this thread (zero cross-thread wakeup latency).
        inflight_guard.fail_on_cancel = true;
        let wal_res = wal.append_prebuilt_frame(frame, wal_mem).await;
        inflight_guard.armed = false;
        if let Err(wal_err) = wal_res {
            // WAL append failed: complete the local write + commit with `capture_wal = true` and
            // apply any deferred free of `extent` inside ONE atomic `state` lock acquisition and
            // blocking scope so a freed extent is never visible to concurrent readers and framing
            // never runs outside `may_block` (review 1036 #5668/#5671).
            let (committed, behind) = crate::upload::blocking(|| {
                let rechecked = Writable::rechecked(self.lock(), self.cell);
                match rechecked {
                    Ok(mut state) => {
                        let behind = write.finish_in_state(&mut state);
                        let committed = self.commit_in(&mut state, root, None);
                        let deferred_free =
                            state.wal_inflight.take().is_some_and(|(_, freed)| freed);
                        if deferred_free {
                            self.free_segment_extent_in(&mut state, extent);
                        }
                        if let Err(error) = &committed
                            && !is_transient_io(error)
                        {
                            state.fail(error);
                        }
                        state.gate.release();
                        held.kept();
                        self.idle.notify(usize::MAX);
                        (committed.context("committing the extent store"), behind)
                    }
                    Err(err) => {
                        drop(write);
                        let mut state = self.lock();
                        state.wal_inflight = None;
                        state.gate.release();
                        held.kept();
                        self.idle.notify(usize::MAX);
                        (Err(err), None)
                    }
                }
            });
            drop(committing);
            if let Some(behind) = behind {
                host_fs::blocking_async(|| run_write_behind(behind)).await;
            }
            committed.map_err(|err| (WriteCommitPhase::Commit, err))?;
            return Err((WriteCommitPhase::Commit, wal_err.into_anyhow()));
        }

        // RAII guard completing the in-memory `LocalCell` write+commit+deferred-free synchronously
        // in ONE `state` lock acquisition and `upload::blocking` scope even if `on_wal_synced`
        // panics/unwinds, so `LocalCell` never lags `wal_durable_through`, a freed extent is never
        // briefly visible to readers, and fallback framing stays inside `may_block`
        // (review 1031 #5653, review 1036 #5668/#5671).
        struct PostWalCommit<'a, D: Dir> {
            cell: &'a LocalCell<D>,
            write: Option<Write<'a, D>>,
            extent: ExtentId,
            root: Option<&'a [u8]>,
            frees: Vec<ExtentId>,
            next_epoch: u64,
            held: Option<HeldWrites<'a, D>>,
            committing: Option<AsyncMutexGuard<'a, ()>>,
            applied: bool,
        }
        impl<D: Dir> PostWalCommit<'_, D> {
            fn apply(
                &mut self,
            ) -> (Result<u64, (WriteCommitPhase, Error)>, Option<Behind<D::File>>) {
                self.applied = true;
                crate::upload::blocking(|| {
                    let mut state = match Writable::rechecked(self.cell.lock(), self.cell.cell) {
                        Ok(state) => state,
                        Err(err) => {
                            drop(self.write.take());
                            let mut state = self.cell.lock();
                            state.wal_inflight = None;
                            state.fail(&err);
                            state.gate.release();
                            if let Some(held) = self.held.take() {
                                held.kept();
                            }
                            self.cell.idle.notify(usize::MAX);
                            drop(state);
                            drop(self.committing.take());
                            return (Err((WriteCommitPhase::Commit, err)), None);
                        }
                    };
                    let behind = self.write.take().and_then(|w| w.finish_in_state(&mut state));
                    let committed = self.cell.commit_in_with_capture(
                        &mut state,
                        self.root,
                        None,
                        false,
                        Some(&self.frees),
                    );
                    let deferred_free = state.wal_inflight.take().is_some_and(|(_, freed)| freed);
                    match &committed {
                        Ok(()) => {
                            if deferred_free {
                                self.cell.free_segment_extent_in(&mut state, self.extent);
                            }
                            self.cell.discard_wal_captures_through(self.next_epoch);
                        }
                        Err(error) => {
                            // Transient local I/O errors cannot reach here (`write_in_place`
                            // already completed, `seal_open` is pure in-memory for
                            // `< large_extent`, and `close_if_due` defers transient rotation
                            // errors). Fail the cell so reopening replays `next_epoch` from the
                            // WAL rather than diverging.
                            state.fail(error);
                        }
                    }
                    let epoch = state.epoch;
                    state.gate.release();
                    if let Some(held) = self.held.take() {
                        held.kept();
                    }
                    self.cell.idle.notify(usize::MAX);
                    drop(state);
                    drop(self.committing.take());
                    let res = committed
                        .context("committing the extent store")
                        .map(|()| epoch)
                        .map_err(|err| (WriteCommitPhase::Commit, err));
                    (res, behind)
                })
            }
        }
        impl<D: Dir> Drop for PostWalCommit<'_, D> {
            fn drop(&mut self) {
                if !self.applied {
                    // Unwinding from `on_wal_synced`: `apply()` already fails `state` on error and
                    // `Drop` cannot return a `Result`.
                    let _ = self.apply();
                }
            }
        }

        let mut post_wal = PostWalCommit {
            cell: self,
            write: Some(write),
            extent,
            root,
            frees,
            next_epoch,
            held: Some(held),
            committing: Some(committing),
            applied: false,
        };

        // The commit is now 100% crash-durable on disk in the POSIX WAL: notify the caller
        // immediately so guest fsync replies while `LocalCell` finish/commit and tree apply run.
        on_wal_synced(next_epoch);

        let (res, behind) = post_wal.apply();
        drop(post_wal);
        if let Some(behind) = behind {
            host_fs::blocking_async(|| run_write_behind(behind)).await;
        }
        let epoch = res?;
        debug_assert_eq!(epoch, next_epoch);
        Ok(OverlappedWal::Committed(epoch))
    }

    /// Flushes any requeued WAL backlog, acquires `committing`, re-verifies that no intervening
    /// commit requeued the WAL, and checks framing/durable-sync backpressure while holding
    /// `committing` so queued waiters cannot bypass backpressure limits
    /// (board 15015, review 245, review 255 #1392, review 256 #1398/#1399).
    async fn acquire_committing(&self) -> Result<AsyncMutexGuard<'_, ()>, Error> {
        loop {
            if self.durability.with(Mutex::lock).requeued() {
                self.flush().await?;
            }
            let committing = self.committing.lock().await;
            if self.durability.with(Mutex::lock).requeued() {
                drop(committing);
                continue;
            }
            host_fs::blocking_async(|| self.check_framing_backpressure()).await?;
            return Ok(committing);
        }
    }

    /// Rejects new commits with the underlying transient OS error when framing or durable segment
    /// syncing is backed up past `MAX_PENDING_DURABLE_SEGMENTS`, bounding queued raw/framed FDs
    /// and memory (review 255 #1392, review 256 #1397/#1399).
    fn check_framing_backpressure(&self) -> Result<(), Error> {
        let mut state = self.lock();
        if state.framing.has_retry_backlog()
            && state.segments.framings().len() >= MAX_PENDING_DURABLE_SEGMENTS
        {
            // Deferred error is already captured in `frame_requeued` / `sync_requeued` and
            // surfaced below if still backed up.
            let _ = self.kick_framing(&mut state);
            if state.framing.has_retry_backlog()
                && state.segments.framings().len() >= MAX_PENDING_DURABLE_SEGMENTS
                && let Some(err) = state.framing.retry_error()
            {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Commits, as [`LocalCell::commit_ordered`] does, holding `committing`.
    async fn commit_locked(
        &self,
        committing: &AsyncMutexGuard<'_, ()>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), Error> {
        let mut state = self.between_writes(committing).await?;
        let effective_capacity = match capacity {
            Some(target) => {
                let block_size = self.block_size as u64;
                ensure!(target >= block_size, "a capacity of {target} is less than a block");
                target
            }
            None => state.space.capacity(),
        };
        // Refuse any commit (including an unrelated commit while `stage_capacity_growth` holds
        // temporary in-memory headroom) that would durably persist extents exceeding the commit's
        // durable capacity (hotbed review 432 #2702).
        state.space.check_capacity(effective_capacity)?;
        // Transient host I/O/resource failures in `commit_in` leave `state` consistent and
        // retryable (board 15015, hotbed question 666); non-transient failures fail the cell.
        let committed = crate::upload::blocking(|| self.commit_in(&mut state, root, capacity));
        if let Err(error) = &committed
            && !is_transient_io(error)
        {
            state.fail(error);
        }
        committed.context("committing the extent store")
    }

    /// The state, to change, for a commit, holding `_committing`, once the writes in progress are
    /// done: a commit includes them, which may be to extents it seals, what they write in them,
    /// not after; and it closes the segments filled since the last commit, which they may write
    /// to. New ones wait for it, checked again after (TASK-83).
    async fn between_writes(
        &self,
        committing: &AsyncMutexGuard<'_, ()>,
    ) -> Result<Writable<'_, D::File>, Error> {
        self.between_writes_if(committing, |_| true).await
    }

    /// The state, to change, as [`LocalCell::between_writes`] gives it, but waiting for the writes
    /// in progress only if `waits` says so of the state, looked at with new writes held back:
    /// otherwise with those in progress going on (`LocalCell::set_capacity`, board 14725).
    async fn between_writes_if(
        &self,
        _committing: &AsyncMutexGuard<'_, ()>,
        waits: impl Fn(&State<D::File>) -> bool,
    ) -> Result<Writable<'_, D::File>, Error> {
        Ok(match rules().commit_waits_for_writes {
            true => {
                // Held, then let go of before any await: a future holding the state is no task's
                // to send. New writes wait on the gate meanwhile, and no other commit runs.
                let writing = {
                    let mut locked = self.writable()?.into_locked();
                    locked.gate.hold();
                    locked.gate.is_writing() && waits(&locked)
                };
                let mut locked = match writing {
                    true => self.lock_holding_writes(|state| state.gate.is_writing()).await,
                    false => self.lock(),
                };
                locked.gate.release();
                self.idle.notify(usize::MAX);
                Writable::rechecked(locked, self.cell)?
            }
            false => self.writable()?,
        })
    }

    /// cladefs: relocates `relocating`, extents its writer read from the cell's own segments in
    /// the bucket, sparse, into its open segment, in a commit of its own (doc-27, Writers
    /// compact): a relocation, which the uploader uploads, and the bucket acknowledges, as any
    /// commit. The guest asks for nothing and sees nothing: no root set, nothing freed, no
    /// sequence number minted, and the extents it has open stay open, its frees since its last
    /// commit for its next, which a relocation's commit neither seals nor makes (a seal would
    /// refuse its next write to them). Those of `relocating` the cell holds no more where they
    /// were read, freed or relocated since, are passed over. Durable once it returns, as a commit
    /// ([`LocalCell::commit`]) is. Returns the bytes it relocated: none, and no commit, if it
    /// relocated none.
    ///
    /// A relocation is optional (doc-27): it changes nothing of the guest's segments' life, and
    /// nothing it fails at fails the cell. It fills no segment, relocating only what the open one
    /// has room for, and closes none, so that the guest's next commit seals in place what the
    /// guest wrote in one run (TASK-92.41): while the guest has filled one since its last commit,
    /// or a run of an extent it has open ends where the copy would go, which the guest's next
    /// write to it goes on with, it relocates nothing. A copy that fails is dead space, as a write dropped is; what it
    /// copied before is committed, and it fails, saying so.
    /// Refused, the cell unchanged, unless each one's bytes are as many as where it was read holds.
    pub async fn relocate(&self, relocating: Vec<Relocating>) -> Result<Relocated, Error> {
        for Relocating { extent, from, data } in &relocating {
            let read = data.len() as u64;
            ensure!(read == from.len, "{extent:?} relocated with {read} bytes of {}", from.len);
        }
        // cladefs: within its disk's allowance and its tenant's limits, as a guest's write is,
        // room left for what the cell's own work adds for it (doc-22; Codex's review of
        // fa1912379): refused, it relocates nothing, held until its copies land.
        let bytes = relocating.iter().map(|relocating| relocating.from.len).sum();
        let _pledge =
            self.dir.footprint().map(|footprint| footprint.admit(bytes, 0)).transpose()?;
        let (relocated, failed) = {
            let committing = self.acquire_committing().await?;
            let mut state = self.between_writes(&committing).await?;
            // Its commit's record on, the state runs ahead of the files, as a commit's does.
            let relocated = crate::upload::blocking(|| {
                state.failing(|state| self.relocate_in(state, relocating))
            });
            relocated.context("relocating the extent store's extents")?
        };
        // Durable, as the uploader takes only what is.
        if relocated.commit.is_some() {
            self.flush().await?;
        }
        match failed {
            Some(failed) => Err(failed.context(PartlyRelocated(relocated))),
            None => Ok(relocated),
        }
    }

    /// cladefs: the steps of a relocation's commit ([`LocalCell::relocate`]): each extent the cell
    /// holds still where it was read, copied into one run of the open segment, then the commit,
    /// which names them there, its root unchanged.
    fn relocate_in(
        &self,
        state: &mut State<D::File>,
        relocating: Vec<Relocating>,
    ) -> Result<(Relocated, Option<Error>), Error> {
        if state.segments.has_full() || self.run_goes_on(state) {
            return Ok((Relocated::default(), None));
        }
        let (mut changes, mut relocated, mut failed) = (Vec::new(), 0, None);
        for Relocating { extent, from, data } in relocating {
            let held = match state.life(extent) {
                Life::Held(entry) => entry.into_cow().data == Data::Bucket(from.clone()),
                Life::Open(_) | Life::Kept(_) | Life::Spent | Life::Unknown => false,
            };
            if !held {
                continue;
            }
            if !state.segments.fits(from.len, self.options.segment_limit()) {
                break;
            }
            let mut aligned = Aligned::new(data.len());
            let copied = data.copy_into(aligned.as_mut_slice());
            debug_assert_eq!(copied, data.len());
            let piece = match self.copy_relocated(state, &aligned) {
                Ok(piece) => piece,
                Err(error) => {
                    failed = Some(error.context(format!("relocating {extent:?}")));
                    break;
                }
            };
            changes.push(Change::Move { extent, pieces: vec![piece] });
            let data = Data::Pieces(vec![piece]);
            state.segments.place(extent, &data);
            state.extents.place(&extent, data);
            relocated += from.len;
        }
        if changes.is_empty() {
            return Ok((Relocated::default(), failed));
        }
        let epoch = state.epoch + 1;
        state.trim_kept(epoch);
        let next_sequence = state.next_sequence;
        let records = state.segments.record_moves(
            epoch,
            &changes,
            &state.extents,
            next_sequence,
            relocated,
        )?;
        let bucket_seg = state.segments.next_bucket_segment();
        let records =
            records.into_iter().map(|(seg, contents)| (seg, bucket_seg, contents)).collect();
        // Record a lightweight empty capture on relocation when WAL capture is active so local
        // commit epochs stay strictly 1:1 with `PosixWal` `commit_seq` across crash-mid-recovery
        // (review 916 #5352).
        if self.wal_capture.load(std::sync::atomic::Ordering::Acquire) {
            self.wal_captures.lock().unwrap().push_back(WalCapture {
                epoch,
                kind: WalCaptureKind::Data {
                    extents: Vec::new(),
                    frees: Vec::new(),
                    root: None,
                    capacity: None,
                    next_sequence,
                },
            });
        }
        self.queue_flush(state, epoch, records, Vec::new());
        Ok((Relocated { bytes: relocated, commit: Some(epoch) }, failed))
    }

    /// cladefs: whether an extent the guest has open ends its run at the open segment's end, where
    /// its next write goes on with it, joining it (`Piece::joined`, TASK-92.1): a relocation's
    /// copy there would split it, and the guest's next commit copy the extent out (the verifying
    /// review of 8cf431e95). A relocation yields to it, as it is optional.
    fn run_goes_on(&self, state: &State<D::File>) -> bool {
        let open = state.segments.open_segment();
        let end = state.segments.len(open);
        let ends_there = |extent: ExtentId| match state.extents.get(&extent).and_then(Entry::own) {
            Some(Extent { data: Data::Pieces(pieces), .. }) => {
                pieces.iter().any(|piece| piece.segment == open && piece.offset + piece.len == end)
            }
            _ => false,
        };
        state.uncommitted.open_extents().into_iter().any(ends_there)
    }

    /// cladefs: copies `data`, an extent's whole, a relocation's, into one run of the open
    /// segment, which has room for it ([`LocalCell::relocate`]): returns the run. A write that
    /// fails leaves dead space where it went, as a write dropped does, which the cell's writer
    /// wasted until the next commit (TASK-79.2).
    fn copy_relocated(&self, state: &mut State<D::File>, data: &Aligned) -> Result<Piece, Error> {
        let len = data.as_slice().len() as u64;
        let open = state.segments.open_segment();
        let (file, at) = state.segments.append(len)?;
        let piece = Piece { segment: open, offset: at, extent_offset: 0, len };
        // A test's: the copy's write failing, as a disk's would.
        let write = || -> Result<(), Error> {
            failpoint!("relocate::write");
            Ok(file.write_at(data.as_slice(), at)?)
        };
        if let Err(error) = write() {
            state.segments.let_go(&piece);
            state.uncommitted.let_go(len);
            return Err(error.into());
        }
        state.segments.appended(open, at, len);
        written::wrote(written::Kind::Relocated, data.as_slice().len());
        self.see_ahead(state);
        Ok(piece)
    }

    /// The steps of the next commit, which sets `root`, if any, in their order: each takes what
    /// those before it leave.
    /// cladefs: its seal, and what it writes of it, each in a span of its own, `commit.seal` and
    /// `commit.write` (`bucket_cell::trace`, TASK-258).
    /// cladefs: the steps of a version's commit ([`LocalCell::commit_version`]): one recording the
    /// version `cut` and nothing of the guest's, which closes the open segment, the version at its
    /// end; what the guest has open written in it is copied out by the commit that seals it, as
    /// after any closing between commits.
    fn cut_in(
        &self,
        state: &mut State<D::File>,
        cut: NewVersion,
        explicit_capacity: Option<u64>,
    ) -> Result<(), Error> {
        if let Some(target) = explicit_capacity {
            let block_size = self.block_size as u64;
            ensure!(target >= block_size, "a capacity of {target} is less than a block");
            state.space.check_capacity(target)?;
        }
        // Reserve the next open segment on disk BEFORE mutating any cut/window/capacity state so
        // a transient OS error creating it leaves the cell completely untouched (review 245).
        let prepared = state.segments.prepare_next(&*self.dir)?;
        let epoch = state.epoch + 1;
        state.trim_kept(epoch);
        state.segments.close_for_version(cut);
        let next_sequence = state.next_sequence;
        // A capacity set since the last commit, or explicitly replayed in the same version commit
        // (review 899 #5304).
        let mut capacity = state.uncommitted.take_capacity();
        if let Some(target) = explicit_capacity {
            state.space.set_capacity(target);
            if let Some(granted) = state.granted.as_mut() {
                granted.ceiling = granted.ceiling.min(target);
            }
            Self::regrant(state);
            state.space.clear_staged_capacity(None);
            capacity = Some(target);
        }
        let records = state.segments.record_cut(epoch, capacity, &state.extents, next_sequence)?;
        self.committed(state, epoch, records, Some(prepared))
    }

    fn commit_in(
        &self,
        state: &mut State<D::File>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), Error> {
        self.commit_in_with_capture(state, root, capacity, true, None)
    }

    fn commit_in_with_capture(
        &self,
        state: &mut State<D::File>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
        capture_wal: bool,
        wal_frees: Option<&[ExtentId]>,
    ) -> Result<(), Error> {
        let epoch = state.epoch + 1;
        let seal = trace::Span::start("commit.seal");
        seal.run(|| self.seal_open(state, &seal))?;
        drop(seal);
        let write = trace::Span::start("commit.write");
        write.set_count(trace::COMMIT, epoch);
        write.run(|| {
            self.write_commit_with_capture(state, epoch, root, capacity, capture_wal, wal_frees)
        })
    }

    /// Writes commit `epoch`, which sets `root`, if any, its open extents sealed: lets go of the
    /// frees the uploader needs no more, records it in the open segment, and queues its flush.
    /// When `wal_frees` is `Some(expected)`, commits strictly those snapshotted frees and leaves
    /// any concurrently-staged `LocalCell::free` calls in `state.uncommitted` for the next epoch
    /// so the local commit matches the already-synced WAL frame identically (review 1014 #5619).
    fn write_commit_with_capture(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        root: Option<&[u8]>,
        explicit_capacity: Option<u64>,
        capture_wal: bool,
        wal_frees: Option<&[ExtentId]>,
    ) -> Result<(), Error> {
        if let Some(target) = explicit_capacity {
            state.space.check_capacity(target)?;
        }
        let (changes, mut capacity) = match wal_frees {
            Some(expected) => {
                let changes = state.uncommitted.take_with_free_limit(expected.len());
                debug_assert!(
                    changes
                        .iter()
                        .filter_map(|change| match *change {
                            Change::Free(extent) => Some(extent),
                            _ => None,
                        })
                        .eq(expected.iter().copied()),
                    "overlapped WAL commit frees diverged from snapshotted WAL frame"
                );
                (changes, state.uncommitted.take_capacity())
            }
            None => (state.uncommitted.take(), state.uncommitted.take_capacity()),
        };
        // cladefs: the frees it makes are its, by its number, from now on: kept as freed by a
        // commit to come until one makes them, whichever commits come between (a relocation's,
        // doc-27).
        for change in &changes {
            if let Change::Free(extent) = *change {
                state.kept.freed_by(extent, epoch);
            }
        }
        state.trim_kept(epoch);
        if let Some(target) = explicit_capacity {
            capacity = Some(target);
        }
        self.count_open(state);
        // The open segment's footer records them, before the segment closes; cladefs: and its log,
        // unless it closes with them (TASK-165.9).
        let changed = (root, capacity);
        let records =
            state.segments.record(epoch, &changes, changed, &state.extents, state.next_sequence)?;
        if let Some(root) = root {
            state.root = root.to_vec();
        }
        if let Some(target) = explicit_capacity {
            state.space.set_capacity(target);
            if let Some(granted) = state.granted.as_mut() {
                granted.ceiling = granted.ceiling.min(target);
            }
            Self::regrant(state);
            state.space.clear_staged_capacity(None);
        }
        self.committed_with_capture(state, epoch, records, None, capture_wal)
    }

    fn committed(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        records: Vec<(SegmentId, Contents)>,
        prepared: Option<PreparedOpen<D::File>>,
    ) -> Result<(), Error> {
        self.committed_with_capture(state, epoch, records, prepared, true)
    }

    /// cladefs: what follows commit `epoch`, whose contents are `records`, by the segments it
    /// spans, in the state: the segments filled since the last commit closed and framed, which it
    /// sealed in, the open segment closed if it is due, the segments it let go of, and what its
    /// flush makes durable, queued. When `prepared` is `Some` (version cuts), closing uses that
    /// already-prepared successor infallibly; otherwise a transient OS error creating the next
    /// open segment defers rotation (`want_close`) rather than failing the commit or cell
    /// (board 15015, review 245).
    fn committed_with_capture(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        records: Vec<(SegmentId, Contents)>,
        prepared: Option<PreparedOpen<D::File>>,
        capture_wal: bool,
    ) -> Result<(), Error> {
        // cladefs: with the rule off, the segments the last commit closed are framed only now, by a
        // commit that may never come (TASK-150.2).
        let mut closed = std::mem::take(&mut state.deferred);
        let mut closed_bucket_segs: Vec<(SegmentId, u64)> = Vec::new();
        // cladefs: those filled since the last commit, in the order they filled, before the open
        // one, as the chain stamps them (TASK-92.41).
        for unframed in state.segments.close_full(epoch, state.next_sequence) {
            closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
            self.enqueue(state, &unframed);
            match rules().framings_end_themselves {
                true => closed.push(unframed),
                false => state.deferred.push(unframed),
            }
        }
        // cladefs: framed together, made durable together once framed (TASK-310), whether or not
        // the open segment's closing fails.
        let due = match prepared {
            Some(prepared) => {
                let unframed =
                    state.segments.close_with_prepared(prepared, epoch, state.next_sequence);
                self.enqueue(state, &unframed);
                closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
                closed.push(unframed);
                Ok(())
            }
            None => match self.close_if_due(state, epoch) {
                Ok(Some(unframed)) => {
                    closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
                    closed.push(unframed);
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(err) if is_transient_io(&err) => {
                    // `Segments::close` changed nothing on error; keep the open segment open for
                    // this commit and retry closing it on the next commit (board 15015).
                    log::warn!(
                        "extent store: deferring segment close after commit {epoch}: {err:#}"
                    );
                    state.segments.want_close();
                    Ok(())
                }
                Err(err) => Err(err),
            },
        };
        let open_bucket_seg = state.segments.next_bucket_segment();
        let records: Vec<(SegmentId, u64, Contents)> = records
            .into_iter()
            .map(|(seg, contents)| {
                let bucket_seg = closed_bucket_segs
                    .iter()
                    .find(|&&(id, _)| id == seg)
                    .map_or(open_bucket_seg, |&(_, bs)| bs);
                (seg, bucket_seg, contents)
            })
            .collect();
        self.frame_behind(state, closed);
        due?;
        if capture_wal && self.wal_capture.load(std::sync::atomic::Ordering::Acquire) {
            self.record_wal_capture(epoch, &records);
        }
        let Unreferenced { doomed } = state.unreferenced.take();
        self.queue_flush(state, epoch, records, doomed);
        if !capture_wal {
            self.note_wal_durable(epoch);
        }
        Ok(())
    }

    /// Enables capturing subsequent commits into the in-memory POSIX WAL queue (called by
    /// `Uploader` after any startup WAL replay has completed, board 16717).
    pub(crate) fn enable_wal_capture(&self) {
        self.wal_capture.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Captures the commit metadata from `records` into `self.wal_captures` (called under
    /// `state` lock right before `queue_flush` so commits enter the queue in strict epoch order).
    fn record_wal_capture(&self, epoch: u64, records: &[(SegmentId, u64, Contents)]) {
        let mut extents: Vec<(ExtentId, u64)> = Vec::new();
        let mut frees: Vec<ExtentId> = Vec::new();
        let mut root: Option<Vec<u8>> = None;
        let mut capacity: Option<u64> = None;
        let mut next_sequence: u64 = 0;
        let mut version: Option<NewVersion> = None;
        for (_, _, contents) in records {
            // Visit both top-level runs AND `contents.continued.extents` so multi-segment commits
            // capture every extent written into earlier full segments (review 899 #5284).
            for &(extent, _offset, len) in contents.runs() {
                extents.push((extent, len));
            }
            for &(sequence, len) in &contents.own {
                extents.push((ExtentId::new(self.cell.id, sequence), len));
            }
            frees.extend_from_slice(&contents.frees);
            if contents.root.is_some() {
                root.clone_from(&contents.root);
            }
            if contents.capacity.is_some() {
                capacity = contents.capacity;
            }
            next_sequence = next_sequence.max(contents.next_sequence);
            if let Some(&cut) = contents.versions.last() {
                version = Some(cut);
            }
        }
        let kind = match version {
            Some(cut) if extents.is_empty() && frees.is_empty() && root.is_none() => {
                WalCaptureKind::Version { cut, capacity, next_sequence }
            }
            _ => WalCaptureKind::Data { extents, frees, root, capacity, next_sequence },
        };
        self.wal_captures.lock().unwrap().push_back(WalCapture { epoch, kind });
    }

    /// Estimates the serialized byte footprint (extents + frees + root + overhead) of one
    /// [`WalCapture`] for bounded batch pagination (review 916 #5359).
    fn wal_capture_estimated_bytes(cap: &WalCapture) -> usize {
        match &cap.kind {
            WalCaptureKind::Data { extents, frees, root, .. } => {
                let ext_bytes: usize = extents.iter().fold(0usize, |acc, &(_, l)| {
                    acc.saturating_add(usize::try_from(l).unwrap_or(usize::MAX))
                });
                let free_bytes = frees.len().saturating_mul(16);
                let root_bytes = root.as_ref().map_or(0, Vec::len);
                ext_bytes.saturating_add(free_bytes).saturating_add(root_bytes).saturating_add(128)
            }
            WalCaptureKind::Version { .. } => 128,
        }
    }

    /// Returns a bounded page of captured commits with `after_epoch < epoch <= through` in
    /// ascending epoch order WITHOUT removing them from the queue (always returning at least one
    /// capture when available so forward progress is guaranteed; review 899 #5283, review 916
    /// #5359).
    pub(crate) fn peek_wal_captures_batch(
        &self,
        after_epoch: u64,
        through: u64,
        max_bytes: usize,
    ) -> Vec<WalCapture> {
        let q = self.wal_captures.lock().unwrap();
        let mut out = Vec::new();
        let mut total_bytes: usize = 0;
        for cap in q.iter() {
            if cap.epoch <= after_epoch {
                continue;
            }
            if cap.epoch > through {
                break;
            }
            let est = Self::wal_capture_estimated_bytes(cap);
            if !out.is_empty() && total_bytes.saturating_add(est) > max_bytes {
                break;
            }
            total_bytes = total_bytes.saturating_add(est);
            out.push(cap.clone());
        }
        out
    }

    /// Discards captured commits already confirmed durable in the POSIX WAL or cold object storage.
    pub(crate) fn discard_wal_captures_through(&self, through: u64) {
        let mut q = self.wal_captures.lock().unwrap();
        while q.front().is_some_and(|c| c.epoch <= through) {
            q.pop_front();
        }
    }

    /// Stages in-memory capacity headroom before replaying a streamed WAL commit whose `CommitTail`
    /// grows capacity (review 899 #5299).
    pub(crate) fn replay_wal_stage_capacity(
        &self,
        capacity: Option<u64>,
    ) -> Result<Option<CapacityGrowth<D>>, Error> {
        match capacity {
            Some(cap) if cap > self.description().capacity => self.stage_capacity_growth(cap),
            _ => Ok(None),
        }
    }

    /// Stages freed extents BEFORE replaying replacement writes so a full cell at quota can free
    /// old extents and write equal-sized replacements within the same atomic commit (review 916
    /// #5347).
    pub(crate) fn replay_wal_stage_frees(&self, frees: &[ExtentId]) -> Result<(), Error> {
        for &extent in frees {
            self.free(extent)?;
        }
        Ok(())
    }

    /// Replays one bounded extent slice of a streamed WAL commit (review 899 #5299).
    pub(crate) async fn replay_wal_extent_slice(
        &self,
        extent: ExtentId,
        offset: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        if !data.is_empty() {
            self.write(extent, offset, data).await?;
        }
        Ok(())
    }

    /// Atomically commits frees, root, and optional capacity at the end of a streamed WAL commit
    /// (review 899 #5299, review 916 #5347) and returns the resulting local commit epoch.
    pub(crate) async fn replay_wal_commit_tail(
        &self,
        frees: &[ExtentId],
        root: Option<&[u8]>,
        capacity: Option<u64>,
        had_extents_or_frees: bool,
    ) -> Result<u64, Error> {
        if !had_extents_or_frees
            && frees.is_empty()
            && root.is_none()
            && let Some(cap) = capacity
        {
            self.set_capacity(cap).await?;
            return self.last_commit();
        }
        self.replay_wal_stage_frees(frees)?;
        match capacity {
            Some(cap) => self.commit_ordered_with_capacity(root, cap).await?,
            None => self.commit_ordered(root).await?,
        }
        self.last_commit()
    }

    /// Replays one decrypted [`crate::posix_wal::WalCommitPayload`] onto this cell during
    /// startup/reattach recovery (before enabling live WAL capture) and returns the resulting
    /// local commit epoch.
    pub(crate) async fn replay_wal_commit(
        &self,
        payload: &crate::posix_wal::WalCommitPayload,
    ) -> Result<u64, Error> {
        match payload {
            crate::posix_wal::WalCommitPayload::Data {
                extents,
                frees,
                root,
                capacity,
                next_sequence: _,
            } => {
                if extents.is_empty()
                    && frees.is_empty()
                    && root.is_none()
                    && let Some(cap) = *capacity
                {
                    self.set_capacity(cap).await?;
                    return self.last_commit();
                }
                let _growth = self.replay_wal_stage_capacity(*capacity)?;
                // Apply frees BEFORE replacement writes so a full cell at quota never fails with
                // `ENOSPC` during WAL replay (review 916 #5347).
                self.replay_wal_stage_frees(frees)?;
                for (extent, data) in extents {
                    if !data.is_empty() {
                        self.write(*extent, 0, data).await?;
                    }
                }
                self.replay_wal_commit_tail(
                    &[],
                    root.as_deref(),
                    *capacity,
                    !extents.is_empty() || !frees.is_empty(),
                )
                .await
            }
            crate::posix_wal::WalCommitPayload::Version { cut, capacity, next_sequence: _ } => {
                // Apply both the version cut and any accompanying capacity change in ONE atomic
                // local commit epoch so replay epochs stay 1:1 with WAL commits (review 899 #5304).
                self.commit_version_inner(*cut, false, *capacity).await
            }
            crate::posix_wal::WalCommitPayload::ExtentSlice { .. }
            | crate::posix_wal::WalCommitPayload::FreeSlice { .. }
            | crate::posix_wal::WalCommitPayload::CommitTail { .. } => {
                bail!("streamed WAL commit payload must be replayed through streaming replay")
            }
        }
    }

    /// cladefs: commit `epoch`, whose contents are `records`, by the segments it spans, is the
    /// cell's from now on, its flush queued, which makes it durable, then removes `doomed`, the
    /// files it makes unreferenced ([`LocalCell::committed`]).
    fn queue_flush(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        records: Vec<(SegmentId, u64, Contents)>,
        doomed: Vec<String>,
    ) {
        // What its flush syncs, after the closing, whose directories its flush must sync: the
        // next segment's raw file's and log's entries durable before a commit made in it.
        let mut syncs = Syncs::default();
        state.own_files.take_syncs(&mut syncs);
        let entries = state.segments.take_syncs(&mut syncs);
        // The segments none of its extents' data is in any more, acknowledged in the bucket: their
        // files go into the host's cache once it is durable (TASK-165.8).
        let leaving = (state.segments.reap().into_iter())
            .map(|(number, key)| (segment_path(number), key))
            .collect();
        state.epoch = epoch;
        // cladefs: what it sealed, which its flush may hold in its log's records: its footprint's
        // reserve covers it until then (doc-22, board 14868).
        if let Some(footprint) = self.dir.footprint() {
            footprint.unflushed(sealed_bytes(&records), true);
        }
        self.update_ephemeral_checkpoint_reserve(state);
        // Queued while the state is locked, so that commits queue in their order.
        let pending = Pending { syncs, records, doomed, leaving, entries };
        self.durability.with(Mutex::lock).push(epoch, pending);
        self.ordered.notify(usize::MAX);
    }

    /// Seals the extents open, as a commit does, each in one run, or a file of its own if large
    /// (doc-7, Segments); cladefs: saying on `span` how many, and the bytes it copied.
    ///
    /// Own-extent seals and `segment.sealed` placements are staged and only committed into `state`
    /// once every open extent in the batch succeeds, so a transient failure on a later extent
    /// leaves earlier extents cleanly writable and re-framable on retry (board 15015, review 245).
    fn seal_open(&self, state: &mut State<D::File>, span: &trace::Span) -> Result<(), Error> {
        let sealing = state.uncommitted.open_extents();
        // cladefs: what sealing copied, which the commit's flush syncs: said once past 8 MiB, which
        // the flush of cladefsd's turn writes at once (TASK-221).
        let (mut copies, mut copied, mut largest) = (0, 0, 0);
        // cladefs: why it copies what it copies, with CLADEFS_SEAL_STATS set (TASK-92.41).
        let mut why = seals::enabled().then(seals::Sealing::default);
        let mut staged = StagedSeal::default();
        for &extent in &sealing {
            if let Some(why) = &mut why
                && let Some((sealed, len, pieces)) = self.why_sealed(state, extent)
            {
                why.sealed(sealed, len, pieces);
            }
            let bytes = match self.seal(state, extent, &mut staged) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.abort_staged_seal(staged);
                    return Err(err);
                }
            };
            copies += u64::from(bytes > 0);
            copied += bytes;
            largest = largest.max(bytes);
        }
        // Phase 2: finalize deferred in-place seals (hard-link first, then write framing tail and
        // fallibly write back dirty pages; if `Dir::link` is unsupported, fall back to a copy that
        // writes back and closes immediately so `raw_path` stays intact on failure and at most one
        // extra FD is open at a time; review 250 #1337/#1338, review 256 #1395/#1396).
        let mut finalized_in_place: Vec<Option<FinalizedInPlace<D::File>>> =
            std::iter::repeat_with(|| None).take(staged.own.len()).collect();
        let mut linked_in_place: Vec<String> = Vec::new();
        let mut tail_touched: Vec<(ExtentId, u64, u64)> = Vec::new();
        for (i, item) in staged.own.iter().enumerate() {
            let StagedOwn::InPlaceFromRaw { extent, raw, parts, tail, end, raw_path, path } = item
            else {
                continue;
            };
            let result = match self.link_fresh_own(raw_path, path) {
                Ok(()) => {
                    linked_in_place.push(path.clone());
                    let file = raw.file().clone();
                    tail_touched.push((*extent, *end, tail.len() as u64));
                    file.write_at(tail, *end)
                        .and_then(|()| file.write_back(0, *end + tail.len() as u64))
                        .map_err(Error::new)
                        .map(|()| {
                            written::wrote(written::Kind::Own, tail.len());
                            // Reuses `raw`'s already-open FD: zero new descriptors opened, and all
                            // dirty pages are already written back fallibly so `OwnFiles` LRU
                            // eviction in phase 3 cannot lose data (review 256 #1395).
                            FinalizedInPlace::Open(Arc::new(Framed::new(
                                file,
                                parts.clone(),
                                crate::framed::unpacked_for(self.dir.host()),
                            )))
                        })
                }
                Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                    // Directory does not support hard-linking: copy into a fresh framed file,
                    // write back fallibly, and close immediately so `raw_path` remains intact on
                    // any failure and peak extra FDs stay <= 1 (review 250 #1338, review 256
                    // #1395/#1396).
                    self.write_own_framed(*extent, *end, |at, buf| {
                        raw.read_at(buf, at).map_err(Error::from)
                    })
                    .map(|size| {
                        linked_in_place.push(path.clone());
                        FinalizedInPlace::Evicted(size)
                    })
                }
                Err(err) => Err(Error::new(err).context(format!("linking {raw_path} {path}"))),
            };
            match result {
                Ok(finalized) => finalized_in_place[i] = Some(finalized),
                Err(err) => {
                    for (ext, offset, len) in tail_touched {
                        state.uncommitted.mark_tail_dirty(ext, offset, len);
                    }
                    for path in linked_in_place {
                        // Best-effort cleanup; create/link helpers handle leftovers on retry.
                        let _ = self.dir.remove(&path);
                    }
                    self.abort_staged_seal(staged);
                    return Err(err);
                }
            }
        }
        // Phase 3: infallibly apply all staged own-extent seals, abandoned raw cleanups, and
        // segment placements.
        for (item, in_place_framed) in staged.own.into_iter().zip(finalized_in_place) {
            match item {
                StagedOwn::CopyFromRaw { extent, size, old_pieces, raw_path, .. } => {
                    for piece in &old_pieces {
                        state.segments.let_go(piece);
                    }
                    state.own_files.sealed_evicted(extent, size);
                    state.unreferenced.doomed.push(raw_path);
                }
                StagedOwn::InPlaceFromRaw { extent, raw_path, .. } => {
                    match in_place_framed.expect("in-place seal finalized in phase 2") {
                        FinalizedInPlace::Open(framed) => state.own_files.sealed(extent, framed),
                        FinalizedInPlace::Evicted(size) => {
                            state.own_files.sealed_evicted(extent, size)
                        }
                    }
                    state.unreferenced.doomed.push(raw_path);
                }
                StagedOwn::FromPieces { extent, size, old_pieces, .. } => {
                    for piece in &old_pieces {
                        state.segments.let_go(piece);
                    }
                    state.extents.place(&extent, Data::Own);
                    state.own_files.sealed_evicted(extent, size);
                    state.uncommitted.push(Change::MoveOwn { extent });
                }
            }
        }
        for path in staged.abandoned_raw {
            if let Err(err) = self.dir.remove(&path) {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
        for extent in staged.to_place {
            if let Some(entry) = state.extents.get(&extent).and_then(Entry::own) {
                let data = entry.data.clone();
                state.segments.place(extent, &data);
            }
        }
        if copied > 8 << 20 {
            log::warn!(
                "extent store: cell {}'s commit sealed {} extents, copying {copies} of them, \
                 {} KiB, the largest {} KiB",
                self.cell,
                sealing.len(),
                copied >> 10,
                largest >> 10
            );
        }
        if let Some(why) = why {
            why.log(self.cell.id, state.epoch);
        }
        span.set_count(trace::EXTENTS, sealing.len() as u64);
        span.set_count(trace::BYTES, copied);
        Ok(())
    }

    /// Removes newly created own-extent files from a partially completed `seal_open`.
    fn abort_staged_seal(&self, staged: StagedSeal<D::File>) {
        for item in staged.own {
            if let Some(path) = item.created_path() {
                // Best-effort cleanup; `create_fresh_own` / `link_fresh_own` handle leftovers.
                let _ = self.dir.remove(path);
            }
        }
    }

    /// cladefs: why sealing `extent` copies it, or not, its length and how many pieces it is in;
    /// none if sealing does nothing with it (TASK-92.41).
    fn why_sealed(
        &self,
        state: &State<D::File>,
        extent: ExtentId,
    ) -> Option<(seals::Why, u64, usize)> {
        let entry = state.extents.get(&extent)?.own()?;
        match (&entry.data, state.uncommitted.packing(extent)) {
            (Data::Own, Some(Packing::Own(_))) => Some((seals::Why::Own, entry.len, 1)),
            (Data::Pieces(pieces), _) => {
                let large = entry.len >= self.options.large_extent;
                let standing = |segment| state.segments.standing(segment);
                let why = seals::Why::of_pieces(pieces, entry.len, standing, large);
                Some((why, entry.len, pieces.len()))
            }
            _ => None,
        }
    }

    /// Closes the open segment after commit `epoch`, once no write is in progress in it, if it is
    /// due: full, old, wanted closed, or at a fork; writes go to a new one. Returns it, to be
    /// framed off the commit ([`LocalCell::frame_behind`]).
    fn close_if_due(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
    ) -> Result<Option<Unframed<D::File>>, Error> {
        if !state.segments.due(&self.options) {
            return Ok(None);
        }
        self.close_open_segment(state, epoch).map(Some)
    }

    /// Seals `extent`, which a commit seals, in one run in the open segment, or in a file of its
    /// own, framed, if it is large, copying its data there unless it is. cladefs: or where it is,
    /// if one run of a segment filled since the last commit, which the commit goes on with
    /// (`Segments::fill`, TASK-92.41); a copy past the open segment's room filling it, and going in
    /// the next. Returns the bytes it copied, if it copied them.
    fn seal(
        &self,
        state: &mut State<D::File>,
        extent: ExtentId,
        staged: &mut StagedSeal<D::File>,
    ) -> Result<u64, Error> {
        let Some(entry) = state.extents.get(&extent) else {
            // cladefs: opened by a write abandoned, none since: defer removing its raw file until
            // the whole `seal_open` batch succeeds so a partial-seal abort never leaves an
            // unlinked open inode behind (TASK-79.5, review 250 #1339).
            if let Some((Packing::Own(_), opening)) = state.uncommitted.opening_ref(extent) {
                staged.abandoned_raw.push(open_extent_path(extent, opening));
            }
            return Ok(0);
        };
        // In the bucket: encrypted there.
        let Some(entry) = entry.own().cloned() else { return Ok(0) };
        let large = entry.len >= self.options.large_extent;
        match (&entry.data, state.uncommitted.opening(extent)) {
            (Data::Bucket(_), _) => return Ok(0),
            // Written to a raw file of its own, which it is framed from, or in.
            (Data::Own, Some((Packing::Own(raw), opening))) => {
                let overlays = state.uncommitted.own_overlays(extent);
                if !overlays.is_empty() {
                    let size = self.write_own_framed(extent, entry.len, |at, buf| {
                        let mut pins = ReadPins::new(Arc::clone(&self.punch_pins));
                        let parts = self.parts_locked(
                            state,
                            extent,
                            &entry,
                            at,
                            buf.len() as u64,
                            &mut pins,
                        )?;
                        self.read_parts(&parts, buf)
                    })?;
                    staged.own.push(StagedOwn::CopyFromRaw {
                        extent,
                        size,
                        old_pieces: overlays,
                        raw_path: open_extent_path(extent, opening),
                        path: extent_path(extent),
                    });
                    return Ok(entry.len);
                }
                // Fill any remaining uninitialized sectors in `0..entry.len` (e.g. from an
                // abandoned concurrent write before commit) with encrypted zeros before framing
                // (board 15198).
                for (gap_start, gap_end) in
                    state.uncommitted.own_uninitialized_gaps(extent, entry.len, false)
                {
                    write_encrypted_zeros(&raw, gap_start, gap_end)?;
                    state.uncommitted.mark_own_initialized(extent, gap_start, gap_end);
                }
                let (copied, item) = self.seal_own(extent, opening, raw, entry.len)?;
                staged.own.push(item);
                return Ok(copied);
            }
            (Data::Pieces(pieces), _) if !large => {
                let one_run = matches!(pieces[..], [piece] if state.segments.seals_in(piece.segment)
                    && piece.extent_offset == 0
                    && piece.len == entry.len);
                if one_run {
                    staged.to_place.push(extent);
                    return Ok(0);
                }
            }
            _ => {}
        }
        let Data::Pieces(pieces) = &entry.data else {
            bail!("{extent:?}, open, is in neither segments nor a file of its own")
        };
        let mut data = Aligned::new(entry.len as usize);
        {
            let mut pins = ReadPins::new(Arc::clone(&self.punch_pins));
            let parts = self.parts_locked(state, extent, &entry, 0, entry.len, &mut pins)?;
            self.read_parts(&parts, data.as_mut_slice())?;
        }
        if large {
            let data = data.as_slice();
            let size = self.write_own_framed(extent, entry.len, |at, buf| {
                buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
                Ok(())
            })?;
            staged.own.push(StagedOwn::FromPieces {
                extent,
                size,
                old_pieces: pieces.clone(),
                path: extent_path(extent),
            });
            return Ok(entry.len);
        }
        let new_pieces = vec![self.copy_to_segment(state, &data, written::Kind::Copied)?];
        state.uncommitted.push(Change::Move { extent, pieces: new_pieces.clone() });
        // Its old places go only once the new copy succeeded, so a transient write/create error
        // leaves the extent readable and retryable (board 15015). Reset `open.overwritten` as the
        // pieces consolidate into one run so wasted-space accounting stays exact (review 250 #1341).
        let mut old_bytes = 0u64;
        for piece in pieces {
            state.segments.let_go(piece);
            old_bytes += piece.len;
        }
        state.uncommitted.consolidated(extent, old_bytes);
        state.extents.place(&extent, Data::Pieces(new_pieces));
        staged.to_place.push(extent);
        Ok(entry.len)
    }

    /// Copies `data`, an extent's whole, into one run of the open segment, written as `kind`:
    /// cladefs: in the next, the open one full, which the commit goes on with past it
    /// (TASK-92.41). Returns the run.
    fn copy_to_segment(
        &self,
        state: &mut State<D::File>,
        data: &Aligned,
        kind: written::Kind,
    ) -> Result<Piece, Error> {
        let len = data.as_slice().len() as u64;
        if !state.segments.fits(len, self.options.segment_limit()) {
            state.segments.fill(&*self.dir, state.epoch)?;
        }
        let open = state.segments.open_segment();
        let (file, at) = state.segments.append(len)?;
        let piece = Piece { segment: open, offset: at, extent_offset: 0, len };
        if let Err(err) = file.write_at(data.as_slice(), at) {
            state.segments.let_go(&piece);
            state.uncommitted.let_go(len);
            return Err(err.into());
        }
        written::wrote(kind, data.as_slice().len());
        state.segments.appended(open, at, len);
        self.see_ahead(state);
        Ok(piece)
    }

    /// cladefs: seals `extent`, open in `raw`, a raw file of its own, of its `len` bytes, in its
    /// own file, framed: in place, if none of its parts compresses, as an object of such parts
    /// holds them as they are, where they are (`extent_frame::Packer::in_place`), its tail write
    /// and hard-link deferred until phase 2 of `seal_open` so an aborted batch never leaves a
    /// framing tail inside a writable extent (review 250 #1337/#1338); or else in a file of its
    /// own, as [`LocalCell::write_own_framed`] frames one, the parts before the first that
    /// compresses copied there. A large extent's data was written twice, in its raw file, which
    /// the host's disk wrote back as its guest wrote it, and in the framed file: as much again as
    /// its guest wrote, its framings and the disk's other writers waiting behind it (TASK-310). In
    /// place, its bytes don't change, which a read of the raw file in progress reads. Returns the
    /// bytes it copied (none in place) and the staged seal. cladefs: an encrypted cell's in place
    /// too, its raw file's XTS sectors the object's parts, each tagged as it is read, stored, then
    /// decrypted to be packed (TASK-411.23); its parts before the first that compresses are not
    /// its copy's, encrypted with AES-GCM: framed anew, whole, in a copy then.
    fn seal_own(
        &self,
        extent: ExtentId,
        opening: u64,
        raw: Arc<RawFile<D::File>>,
        len: u64,
    ) -> Result<(u64, StagedOwn<D::File>), Error> {
        let (raw_path, path) = (open_extent_path(extent, opening), extent_path(extent));
        let (dek, key) = self.keys.try_encrypting()?;
        let mut packer = extent_frame::Packer::new((&dek, key));
        let sectors = raw.sectors();
        // cladefs: in place, whole sectors of its raw file, under the raw file's key (TASK-411.23).
        // Require the raw file to have no bytes past `len` (e.g. from an aborted in-place seal
        // trailer or a dropped extending write); otherwise seal by copy so the framed trailer sits
        // at exact EOF (review 255 #1385).
        let in_place = len.is_multiple_of(SECTOR) && raw.file().size()? <= len;
        let mut raw_parts = Vec::new();
        let mut data = Aligned::new(len.min(OWN_CHUNK) as usize);
        // The framed file, once a part compresses.
        let mut framed: Option<D::File> = None;
        for at in (0..len).step_by(OWN_CHUNK as usize) {
            let buf = &mut data.as_mut_slice()[..(len - at).min(OWN_CHUNK) as usize];
            if in_place && framed.is_none() {
                raw.file().read_at(buf, at)?;
                let parts =
                    (buf.chunks(extent_frame::PART as usize).zip(at / extent_frame::PART..))
                        .map(|(part, index)| extent_frame::RawPart::of(index, part, sectors));
                raw_parts.extend(parts);
                raw.decrypt(at, buf);
            } else {
                raw.read_at(buf, at)?;
            }
            let end = packer.end();
            let concurrent = self.dir.concurrent();
            let packed = packer.push_with(buf, |first, parts, key| {
                crate::framing::pack_parts(first, parts, key, concurrent)
            });
            // As they are, where they are, as those before.
            if framed.is_none() && in_place && packer.stored_raw() {
                continue;
            }
            let file = match &mut framed {
                Some(file) => file,
                // Its raw parts before are no parts of a cell at a version's, encrypted with
                // AES-GCM: framed anew, whole.
                None if end > 0 => {
                    let size = self.write_own_framed(extent, len, |at, buf| {
                        raw.read_at(buf, at).map_err(Error::from)
                    })?;
                    return Ok((
                        len,
                        StagedOwn::CopyFromRaw {
                            extent,
                            size,
                            old_pieces: Vec::new(),
                            raw_path,
                            path,
                        },
                    ));
                }
                None => {
                    let file =
                        self.create_fresh_own(&path).with_context(|| format!("creating {path}"))?;
                    framed.insert(file)
                }
            };
            if let Err(err) = file.write_at(&packed, end) {
                // Best-effort cleanup of partial file; `create_fresh_own` handles leftovers.
                let _ = self.dir.remove(&path);
                return Err(err.into());
            }
            written::wrote(written::Kind::Own, packed.len());
        }
        match framed {
            Some(file) => {
                let end = packer.end();
                let (tail, _parts) =
                    packer.finish_parts(&own_footer(extent, self.dir.host(), self.bucket_storage));
                let size = end + tail.len() as u64;
                if let Err(err) = file.write_at(&tail, end).and_then(|()| file.write_back(0, size))
                {
                    // Best-effort cleanup of partial file; `create_fresh_own` handles leftovers.
                    let _ = self.dir.remove(&path);
                    return Err(err.into());
                }
                written::wrote(written::Kind::Own, tail.len());
                Ok((
                    len,
                    StagedOwn::CopyFromRaw { extent, size, old_pieces: Vec::new(), raw_path, path },
                ))
            }
            None => {
                let mut in_place = extent_frame::Packer::in_place(raw.sectors().clone());
                in_place.push_raw_parts(raw_parts);
                let end = in_place.end();
                let (tail, parts) = in_place.finish_parts(&own_footer(
                    extent,
                    self.dir.host(),
                    self.bucket_storage,
                ));
                Ok((0, StagedOwn::InPlaceFromRaw { extent, raw, parts, tail, end, raw_path, path }))
            }
        }
    }

    /// Creates an own-extent framed file at `path`, removing any partial leftover from an earlier
    /// transient failure so retries never fail with `EEXIST` (board 15015).
    fn create_fresh_own(&self, path: &str) -> io::Result<D::File> {
        match self.dir.create(path, true) {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                self.dir.remove(path)?;
                self.dir.create(path, true)
            }
            Err(err) => Err(err),
        }
    }

    /// Hard-links `raw_path` to own-extent framed `path`, removing any stale leftover at `path`
    /// on `AlreadyExists` (board 15015, review 245).
    fn link_fresh_own(&self, raw_path: &str, path: &str) -> io::Result<()> {
        match self.dir.link(raw_path, path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                self.dir.remove(path)?;
                self.dir.link(raw_path, path)
            }
            Err(err) => Err(err),
        }
    }

    /// Writes `extent`'s own file, framed, of its `len` bytes, which `read` reads, by ranges, into
    /// buffers: so many parts at a time. Fallibly writes back all dirty pages and closes the file
    /// before returning its byte size so staged sealing holds at most one extra FD at a time and
    /// `OwnFiles` LRU eviction can never lose dirty data (review 256 #1395/#1396).
    fn write_own_framed(
        &self,
        extent: ExtentId,
        len: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let path = extent_path(extent);
        let file = self.create_fresh_own(&path).with_context(|| format!("creating {path}"))?;
        let written = (|| -> Result<u64, Error> {
            let (dek, key) = self.keys.try_encrypting()?;
            let mut packer = extent_frame::Packer::new((&dek, key));
            let mut data = Aligned::new(len.min(OWN_CHUNK) as usize);
            for at in (0..len).step_by(OWN_CHUNK as usize) {
                let buf = &mut data.as_mut_slice()[..(len - at).min(OWN_CHUNK) as usize];
                read(at, buf)?;
                let end = packer.end();
                let concurrent = self.dir.concurrent();
                let packed = packer.push_with(buf, |first, parts, key| {
                    crate::framing::pack_parts(first, parts, key, concurrent)
                });
                file.write_at(&packed, end)?;
                written::wrote(written::Kind::Own, packed.len());
            }
            let end = packer.end();
            let (tail, _parts) =
                packer.finish_parts(&own_footer(extent, self.dir.host(), self.bucket_storage));
            let size = end + tail.len() as u64;
            file.write_at(&tail, end)?;
            written::wrote(written::Kind::Own, tail.len());
            file.write_back(0, size)?;
            Ok(size)
        })();
        match written {
            Ok(size) => Ok(size),
            Err(err) => {
                // Remove partial own-extent file so retry starts cleanly (board 15015).
                let _ = self.dir.remove(&path);
                Err(err)
            }
        }
    }

    /// Closes the open segment, after commit `epoch`: its footer, of what the commits since it
    /// opened changed, stamped by the chain of the uploader's writer, if any, after its data, which
    /// is to be framed in a file of its own, as object storage keeps segments; and opens another.
    fn close_open_segment(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
    ) -> Result<Unframed<D::File>, Error> {
        let unframed = state.segments.close(&*self.dir, epoch, state.next_sequence)?;
        self.enqueue(state, &unframed);
        Ok(unframed)
    }

    /// cladefs: `unframed`, a segment just closed, is a segment of the write-ahead log from now on,
    /// until acknowledged (TASK-165.9), holding the bytes of its data framed, and of the extents
    /// stored on their own its footer names.
    fn enqueue(&self, state: &mut State<D::File>, unframed: &Unframed<D::File>) {
        #[cfg(any(test, feature = "audit"))]
        state.closed(&unframed.footer, self.paths);
        let own: u64 = unframed.footer.contents.own.iter().map(|(_, len)| len).sum();
        let bytes = unframed.len() + own;
        state.wal.push(unframed.number().number, unframed.footer.clone(), bytes);
        self.update_ephemeral_checkpoint_reserve(state);
    }

    /// Has the next commit close the open segment, whatever it holds: for its data to be uploaded
    /// with its footer.
    pub fn close_segment(&self) -> Result<(), Error> {
        self.writable()?.segments.want_close();
        Ok(())
    }

    /// cladefs: closes the open segment now, between commits, once no write is in progress in it,
    /// if commits made since it opened, or forks: for its uploader to upload what the commits made
    /// so far without waiting for the next. Writes wait for the closing alone: it is framed, and
    /// made durable, by a framing that ends itself, as a commit's closing is
    /// ([`LocalCell::frame_behind`]), waited for holding no lock, so that the cell serves its
    /// writes, reads and commits meanwhile, which read the segment from its raw file (TASK-41.1).
    /// Its framed file is durable when this returns; its raw file goes once the commits its footer
    /// names are durable, as a commit's closing's does: so that opening the cell reads no segment
    /// whose raw file is gone (TASK-92.16). Returns whether it closed.
    pub async fn close_now(&self) -> Result<bool, Error> {
        self.close_now_unless(false).await
    }

    /// cladefs: closes as [`LocalCell::close_now`] does, unless the guest is filling the segment it
    /// would close (`Segments::filling`): its next commit seals in place what is one run in it,
    /// where closed now that commit copies all it wrote since out of it (TASK-92.41). What an
    /// uploader's interval does; a commit waiting for its upload closes it whatever it holds.
    /// Returns whether it closed.
    pub async fn close_now_unless_filling(&self) -> Result<bool, Error> {
        self.close_now_unless(true).await
    }

    /// cladefs: closes as [`LocalCell::close_now`] does, `unless_filling` as
    /// [`LocalCell::close_now_unless_filling`] does, for the uploader: until its framing wrote its
    /// framed file, which it uploads, not until the framing made it durable, which its raw file
    /// and log stand for meanwhile, until the commits its footer names are (TASK-384). A durable
    /// commit waited, one after another, for the segment's framed file synced, the directory of
    /// framed files after it, each a commit of the host's journal, before its upload began.
    /// Returns whether it closed.
    pub async fn close_for_upload(&self, unless_filling: bool) -> Result<bool, Error> {
        let closed = self.close_between_commits(unless_filling).await?;
        let Some(number) = closed else { return Ok(false) };
        self.wait_for_writings([number]).await.context("closing the open segment")?;
        Ok(true)
    }

    /// Starts closing the open segment between commits for the uploader without waiting for
    /// background framing to finish, so the uploader can keep polling in-flight uploads and
    /// acknowledgements while framing retries transient disk errors (review 250 #1343).
    pub(crate) async fn start_close_for_upload(&self, unless_filling: bool) -> Result<bool, Error> {
        Ok(self.close_between_commits(unless_filling).await?.is_some())
    }

    /// cladefs: [`LocalCell::close_now`], unless `filling` and the guest is filling the segment.
    async fn close_now_unless(&self, filling: bool) -> Result<bool, Error> {
        let Some(number) = self.close_between_commits(filling).await? else { return Ok(false) };
        loop {
            enum Step<W> {
                Done(Option<String>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if !state.segments.is_framing(number) {
                    return Step::Done(state.segments.framing_failure(number).map(str::to_owned));
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err
                        .unwrap_or_else(|| anyhow!("deferred framing for segment {number:?}"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(Some(error)) => bail!("closing the open segment: framing it: {error}"),
                Step::Done(None) => return Ok(true),
                Step::Err(err) => return Err(err.context("closing the open segment: framing it")),
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: closes the open segment, between commits, as [`LocalCell::close_now`] does, framing
    /// it behind, and returns it: none if no commit came since it opened, nor fork, or the cell is
    /// closed. cladefs: or the first segment filled since the last commit, holding commits, which
    /// would wait for the next otherwise (`Segments::fill`, TASK-92.41).
    async fn close_between_commits(
        &self,
        unless_filling: bool,
    ) -> Result<Option<SegmentId>, Error> {
        let _committing = self.committing.lock().await;
        let busy = |state: &State<D::File>| {
            rules().close_waits_for_writers && state.segments.closing_writers() > 0
        };
        // The state looked at, and new writes held back, as a commit holds them
        // (`LocalCell::commit_locked`), then let go of before any await.
        let waiting = {
            let state = self.state()?;
            // Closing/closed, it changes nothing: its last segment closes when it is next opened
            // (review 255 #1384).
            if state.standing.is_closing() || !state.segments.has_commits(state.epoch) {
                return Ok(None);
            }
            if unless_filling && state.segments.filling() {
                return Ok(None);
            }
            let mut locked = state.into_locked();
            locked.gate.hold();
            busy(&locked)
        };
        let mut locked = match waiting {
            true => self.lock_holding_writes(busy).await,
            false => self.lock(),
        };
        locked.gate.release();
        self.idle.notify(usize::MAX);
        let mut state = Readable::rechecked(locked, self.cell)?;
        // cladefs: and closed while it waited, as before (TASK-83, review 255 #1384).
        if state.standing.is_closing() {
            return Ok(None);
        }
        let epoch = state.epoch;
        let unframed = crate::upload::blocking(|| {
            let state: &mut State<D::File> = &mut state;
            let closed = match state.segments.has_full() {
                true => {
                    let unframed = state.segments.close_first_full(epoch, state.next_sequence);
                    self.enqueue(state, &unframed);
                    Ok(unframed)
                }
                false => self.close_open_segment(state, epoch),
            };
            // `Segments::close` changes nothing on failure; transient OS errors stay retryable
            // without poisoning the cell (board 15015).
            if let Err(error) = &closed
                && !is_transient_io(error)
            {
                state.fail(error);
            }
            closed
        });
        let unframed = unframed.context("closing the open segment")?;
        let number = unframed.number();
        crate::upload::blocking(|| self.frame_behind(&mut state, [unframed]));
        Ok(Some(number))
    }

    /// cladefs: frames `closed`, segments just closed, which `state` holds, off what closed them:
    /// a commit, a write finding no room, a closing between commits or a fork's commit, alike. Its
    /// framing writes it ([`Unframed::frame`]) and makes it durable, with the segments framed
    /// meanwhile (`segments::make_durable`, TASK-310), then ends itself, holding the state: the
    /// segment read from its framed file from now on, its raw file going once the commits its
    /// footer names are durable ([`Segments::framed`]); or the cell failed. Whatever comes next,
    /// or never does, only waits for that, as the flush of the commit that closed it, a fork, the
    /// cell's closing and [`LocalCell::close_now`] do (TASK-153.8): it ends whether or not a commit
    /// comes after (TASK-150.2), and a closing waits for every one, being counted
    /// ([`Segments::framings`], TASK-79.99). On a thread of its own, which would otherwise hold up
    /// every write and commit behind it for as long as reading, compressing, writing and syncing a
    /// segment takes (TASK-41: 67 ms under pgbench, the cell's commits' time); on the caller's,
    /// holding them up as before TASK-41, if the directory's I/O is its callers' alone
    /// ([`Dir::concurrent`], TASK-79.79), or if the host refuses a thread, rather than panic
    /// through the cell's locks, which the caller holds (TASK-79.80).
    fn frame_behind(
        &self,
        state: &mut State<D::File>,
        closed: impl IntoIterator<Item = Unframed<D::File>>,
    ) {
        // cladefs: one framer at a time, in the order the segments closed (`wal`'s docs,
        // TASK-165.9); each segment made durable once framed, with those framed meanwhile, by
        // another thread ([`Framer`], TASK-310).
        for unframed in closed {
            state.segments.framing_begun(unframed.number());
            state.framing.queue.push_back(Job::Frame(unframed));
        }
        // Deferred caller-thread framing errors remain queued and are retried by `flush` /
        // `wait_for_writings` / `close`.
        let _ = self.kick_framing(state);
    }

    /// cladefs: has the framer look ahead at the parts of segments written whole since it last did,
    /// as they fill, behind the framings queued before them, as it frames them
    /// ([`LocalCell::frame_behind`]): its framings in place read them no more (TASK-400). A
    /// segment's framing read all of its data back as it closed, seconds after its guest wrote it,
    /// from the host's disk once the host had let its pages go, its 16 GiB at its limit in the long
    /// mode, 0.7-5.7 s with eight VMs and their bucket keeping the disk busy.
    fn see_ahead(&self, state: &mut State<D::File>) {
        let seeing = state.segments.take_seeing();
        if seeing.is_empty() {
            return;
        }
        let jobs = seeing.into_iter().map(|(number, part)| Job::See(number, part));
        state.framing.queue.extend(jobs);
        // Deferred caller-thread framing errors remain queued for the next kick.
        let _ = self.run_framer(state);
    }

    /// cladefs: runs the framer, if none runs and it has work queued ([`LocalCell::frame_behind`]).
    fn run_framer(&self, state: &mut State<D::File>) -> Option<Error> {
        if state.framing.queue.is_empty() || std::mem::replace(&mut state.framing.running, true) {
            return None;
        }
        let framer = self.framer();
        if self.dir.concurrent() {
            let thread = framer.clone();
            if spawn_or_return((), move |()| thread.frame_queued()).is_none() {
                return None;
            }
        }
        framer.frame_here(state)
    }

    /// Kicks any queued framing or deferred durable-sync work (for example after a transient
    /// caller-thread framing failure), returning a transient error if the caller-thread path still
    /// deferred work (board 15015, review 245).
    fn kick_framing(&self, state: &mut State<D::File>) -> Option<Error> {
        let mut deferred = self.run_framer(state);
        if !state.framing.written.is_empty() && !std::mem::replace(&mut state.framing.syncing, true)
        {
            let framer = self.framer();
            if self.dir.concurrent() {
                let thread = framer.clone();
                if spawn_or_return((), move |()| thread.make_written_durable()).is_none() {
                    return deferred;
                }
            }
            let sync_err = framer.make_written_durable_here(state);
            state.framing.syncing = false;
            self.idle.notify(usize::MAX);
            if deferred.is_none() {
                deferred = sync_err;
            }
        }
        deferred
    }

    /// cladefs: removes the files at `paths`, as nothing refers to them: logging what it can't,
    /// which opening the cell removes.
    fn remove(&self, paths: impl IntoIterator<Item = String>) {
        for path in paths {
            if let Err(err) = self.dir.remove(&path)
                && !not_found(&err)
            {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
    }

    /// cladefs: the numbers of the cell's segments being framed behind what closed them
    /// ([`LocalCell::frame_behind`]): their framed files, in the cell directory already, are whole
    /// only once their framings end, their raw files holding their data meanwhile. What reads the
    /// directory beside the cell, as a test does, reads no other framed file (TASK-189).
    pub fn framing(&self) -> Vec<u64> {
        let state = self.lock();
        let framing = state.segments.framings().iter();
        let ours = framing.filter(|segment| segment.cell == self.cell.id);
        ours.map(|segment| segment.number).collect()
    }

    /// cladefs: the last commit whose segments the uploader may take: the last durable. A segment
    /// of commits a crash may lose here, acknowledged in the bucket, would leave the cell past the
    /// write-ahead log the cell opens with, which its opening reads as diverged (`ESTALE`), the
    /// commits its own (TASK-165.9). The uploader flushes before it takes them, but for commits
    /// made between.
    fn uploadable(&self) -> u64 {
        self.durability.with(Mutex::lock).local()
    }

    /// Kicks any deferred caller-thread framing or durable-sync work on a blocking thread,
    /// returning the transient error if the caller-thread path still deferred work (review 250).
    fn kick_deferred_framing(&self) -> Option<Error> {
        crate::upload::blocking(|| {
            let mut state = self.lock();
            self.kick_framing(&mut state)
        })
    }

    /// cladefs: waits, holding no lock, for the framings of segment `number` and those before it to
    /// end, their framed files durable, which the uploader waits for no more before it uploads
    /// them (TASK-384): fails if one failed.
    async fn wait_framed_through(&self, number: u64) -> Result<(), Error> {
        let framing =
            |segment: &SegmentId| segment.cell == self.cell.id && segment.number <= number;
        loop {
            enum Step<W> {
                Done(Option<String>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if !state.segments.framings().iter().any(framing) {
                    let segment = SegmentId { cell: self.cell.id, number };
                    return Step::Done(state.segments.framing_failure(segment).map(str::to_owned));
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err.unwrap_or_else(|| {
                        anyhow!("deferred framing for segment {}", Short(number))
                    });
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(Some(error)) => bail!("framing segment {}: {error}", Short(number)),
                Step::Done(None) => return Ok(()),
                Step::Err(err) => {
                    return Err(err.context(format!("framing segment {}", Short(number))));
                }
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, for every framing running to end, its framed file durable,
    /// or failed, which it fails then: what reads the directory beside the cell, as a test does,
    /// finds the segments framed then named their own, their raw files and logs going with the next
    /// flush, if their commits are durable. The uploader waits for no more than their framed files
    /// written (`LocalCell::closed`, TASK-384).
    pub async fn wait_framed(&self) -> Result<(), Error> {
        // Snapshot target segments BEFORE kicking under the same state lock so a permanent
        // caller-thread framing failure during the kick is still observed in `framing_failure`
        // and `standing.whole()` (review 255 #1390, review 256 #1402).
        let framing = {
            let mut state = self.state()?;
            let framing = state.segments.framings().clone();
            let deferred_err = crate::upload::blocking(|| self.kick_framing(&mut state));
            if let Some(error) =
                framing.iter().find_map(|&number| state.segments.framing_failure(number))
            {
                bail!("framing a segment: {error}");
            }
            state.standing.whole()?;
            let still_framing = framing.iter().any(|&number| state.segments.is_framing(number));
            if still_framing && !state.framing.running && !state.framing.syncing {
                let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                return Err(err.context("framing a segment"));
            }
            framing
        };
        // Wait for all snapshotted segments and the syncer thread to finish, kicking under the
        // same lock on each iteration so a deferred caller-thread job never stalls forever.
        loop {
            enum Step<W> {
                Done(Result<(), Error>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                let still_framing = framing.iter().any(|&number| state.segments.is_framing(number));
                if !still_framing && !state.framing.syncing {
                    let failed = framing
                        .iter()
                        .find_map(|&number| state.segments.framing_failure(number))
                        .map(|error| anyhow!("framing a segment: {error}"));
                    let res = match failed {
                        Some(err) => Err(err),
                        None => state.standing.whole(),
                    };
                    return Step::Done(res);
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(res) => return res,
                Step::Err(err) => return Err(err.context("framing a segment")),
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, until no look ahead at a part written whole is queued or
    /// reading it ([`LocalCell::see_ahead`]): the framer reads each, as its segment fills, beside
    /// what wrote it and after, whatever comes next (TASK-400). What measures the directory's I/O
    /// across an operation, as a test does, counts the operation's alone then, for none is queued
    /// but by writes (TASK-423). Packing a part looked at ahead, on the threads packing ahead,
    /// reads no file, and may run on.
    pub async fn wait_looked_ahead(&self) {
        loop {
            let wait = crate::upload::blocking(|| {
                let mut state = self.lock();
                // Any deferred framing error remains queued for the next commit/flush; look-ahead
                // cleanup below handles `Job::See` entries behind a deferred frame.
                let _ = self.kick_framing(&mut state);
                if !state.framing.looks_ahead() {
                    return None;
                }
                if !state.framing.running && !state.framing.looking {
                    // Drop any speculative look-ahead jobs stuck behind a deferred frame
                    // (review 255 #1390).
                    state.framing.queue.retain(|job| matches!(job, Job::Frame(_)));
                    return None;
                }
                Some(self.idle.listen())
            });
            match wait {
                None => return,
                Some(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, until the cell does nothing to its directory off its
    /// callers' threads: no segment is being framed, nor made durable, its framed file renamed its
    /// own (`segments::make_durable`); and no look ahead is queued or reading
    /// ([`LocalCell::wait_looked_ahead`]). What reads the directory beside the cell, as a test
    /// does, finds then every file it lists still there under the name listed, as after
    /// [`LocalCell::close`], until its callers, or its uploader, do something more (TASK-463).
    /// Fails if the cell failed.
    pub async fn wait_idle(&self) -> Result<(), Error> {
        let idle = |state: &State<D::File>| {
            state.segments.framings().is_empty()
                && !state.framing.syncing
                && !state.framing.looks_ahead()
        };
        loop {
            enum Step<W> {
                Done(Result<(), Error>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if idle(&state) {
                    return Step::Done(state.standing.whole());
                }
                if !state.framing.running && !state.framing.syncing && !state.framing.looking {
                    let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(res) => return res,
                Step::Err(err) => return Err(err.context("waiting for cell idle")),
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: the segments of the write-ahead log not yet taken, oldest first, `limit` of them at
    /// most, for the uploader, which has them until it says they are acknowledged
    /// ([`LocalCell::acknowledged`]): the rest it takes later, their files not opened meanwhile.
    /// Only those whose commits are durable ([`LocalCell::uploadable`]). Those being framed it
    /// waits for, holding no lock: each framing ends itself, whatever comes next, which may be
    /// nothing, as after a write that closed one for want of room (TASK-150.2, TASK-153.8).
    /// cladefs: until it wrote their framed files, not until it made them durable, which their raw
    /// files and logs stand for meanwhile, until the commits their footers name are (TASK-384).
    pub async fn closed(&self, limit: usize) -> Result<Vec<Closed<D::File>>, Error> {
        let to_wait: Vec<SegmentId> = {
            let state = self.state()?;
            let durable = self.uploadable();
            let segments = &state.segments;
            let deferred = &state.deferred;
            state
                .wal
                .pending_writing_with(
                    durable,
                    durable,
                    limit,
                    |number| {
                        // When Shuttle tests turn `framings_end_themselves` off (board 13424),
                        // segments in `state.deferred` have not started framing yet; waiting on
                        // them would deadlock instead of surfacing the missing segment to the
                        // caller.
                        let segment = SegmentId { cell: self.cell.id, number };
                        segments.is_writing(segment)
                            && !deferred.iter().any(|u| u.number() == segment)
                    },
                    |_| false,
                )
                .into_iter()
                .map(|number| SegmentId { cell: self.cell.id, number })
                .collect()
        };
        if !to_wait.is_empty() {
            self.wait_for_writings(to_wait).await?;
        }
        self.take_closed(limit)
    }

    /// Atomically takes up to `limit` ready durable WAL segments and reports whether an untaken
    /// durable segment is still being framed in the background or deferred on the caller-thread
    /// path (review 250 #1343, review 255 #1389).
    ///
    /// Checking `pending_writing` under the same `state` lock as `wal.take` eliminates any wakeup
    /// race with `Framer::wrote` notifying `segment_written`: if `waiting_for_background_framer`
    /// is `true`, a background framer thread is running and will notify `segment_written` when it
    /// finishes (or fails). If caller-thread framing deferred an error, `deferred_retry` is set so
    /// the uploader schedules a retry timer independently of admitting any ready prefix.
    pub(crate) async fn take_closed_or_pending(
        &self,
        limit: usize,
    ) -> Result<ClosedForUpload<D::File>, Error> {
        crate::upload::blocking(|| {
            let mut state = self.state()?;
            let state = &mut *state;
            let deferred_err = self.kick_framing(state);
            let durable = self.uploadable();
            let segments = &state.segments;
            let writing = |number| segments.is_writing(SegmentId { cell: self.cell.id, number });
            let taken: Vec<(u64, Footer, bool, u64)> = (state.wal.take(durable, writing, limit))
                .into_iter()
                .map(|queued| {
                    (queued.number, queued.footer.clone(), queued.restamped, queued.data_len())
                })
                .collect();
            let taken_numbers: Vec<u64> = taken.iter().map(|(number, ..)| *number).collect();
            let mut closed = Vec::with_capacity(taken.len());
            let mut open_deferred = false;
            for (i, (number, footer, restamped, data_len)) in taken.into_iter().enumerate() {
                let opened_one = (|| -> Result<Closed<D::File>, Error> {
                    let segment = SegmentId { cell: self.cell.id, number };
                    let file = state.segments.framed_file(&*self.dir, segment)?.file.clone();
                    let mut own = Vec::with_capacity(footer.contents.own.len());
                    for (extent, location) in footer.own(self.paths) {
                        let path = extent_path(extent);
                        let size = match state.own_files.size(extent) {
                            Some(size) => size,
                            None => state.own_files.file(&*self.dir, extent)?.size(),
                        };
                        let dir = self.dir.clone();
                        own.push(crate::uploads::ClosedOwn::new(
                            location.key.to_string(),
                            size,
                            move || {
                                let file = dir.open(&path, true)?;
                                crate::framed::read_object_exact(&file, size)
                            },
                        ));
                    }
                    let keys = self.keys.clone();
                    let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
                    Ok(Closed {
                        number,
                        footer,
                        file,
                        own,
                        restamped,
                        keys,
                        data_len,
                        bucket_format,
                    })
                })();
                match opened_one {
                    Ok(item) => closed.push(item),
                    Err(err) if !closed.is_empty() && is_transient_io(&err) => {
                        // Keep the already-opened prefix and untake only the unopened suffix so
                        // descriptor exhaustion on a later segment cannot prevent uploading and
                        // releasing earlier segments (review 257 #1406).
                        log::warn!(
                            "extent store: opening WAL segment {} failed transiently ({err:#}); \
                             uploading {} already-opened segment(s) first",
                            Short(number),
                            closed.len()
                        );
                        state.wal.untake(&taken_numbers[i..]);
                        open_deferred = true;
                        break;
                    }
                    Err(err) => {
                        state.wal.untake(&taken_numbers);
                        return Err(err);
                    }
                }
            }
            if open_deferred {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: false,
                    deferred_retry: true,
                });
            }
            let remaining = limit.saturating_sub(closed.len());
            let has_pending_writing = if remaining > 0 {
                let segments = &state.segments;
                let deferred = &state.deferred;
                let wal_durable = self.durability.with(Mutex::lock).wal_durable();
                !state
                    .wal
                    .pending_writing_with(
                        durable,
                        wal_durable,
                        remaining,
                        |number| {
                            let segment = SegmentId { cell: self.cell.id, number };
                            segments.is_writing(segment)
                                && !deferred.iter().any(|u| u.number() == segment)
                        },
                        |number| {
                            let segment = SegmentId { cell: self.cell.id, number };
                            segments.is_framing(segment)
                                && !deferred.iter().any(|u| u.number() == segment)
                        },
                    )
                    .is_empty()
            } else {
                false
            };
            if !has_pending_writing {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: false,
                    deferred_retry: false,
                });
            }
            if state.framing.running || state.framing.syncing {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: true,
                    deferred_retry: false,
                });
            }
            // No background framer is running: caller-thread framing deferred a transient error.
            if closed.is_empty()
                && let Some(err) = deferred_err
            {
                return Err(err);
            }
            Ok(ClosedForUpload {
                closed,
                waiting_for_background_framer: false,
                deferred_retry: true,
            })
        })
    }

    fn take_closed(&self, limit: usize) -> Result<Vec<Closed<D::File>>, Error> {
        crate::upload::blocking(|| {
            let mut state = self.state()?;
            let state = &mut *state;
            // cladefs: and framed: its framed file is what is uploaded.
            let segments = &state.segments;
            let writing = |number| segments.is_writing(SegmentId { cell: self.cell.id, number });
            let taken: Vec<(u64, Footer, bool, u64)> =
                (state.wal.take(self.uploadable(), writing, limit))
                    .into_iter()
                    .map(|queued| {
                        (queued.number, queued.footer.clone(), queued.restamped, queued.data_len())
                    })
                    .collect();
            let taken_numbers: Vec<u64> = taken.iter().map(|(number, ..)| *number).collect();
            let opened = (|| -> Result<Vec<Closed<D::File>>, Error> {
                let mut closed = Vec::with_capacity(taken.len());
                for (number, footer, restamped, data_len) in taken {
                    let segment = SegmentId { cell: self.cell.id, number };
                    let file = state.segments.framed_file(&*self.dir, segment)?.file.clone();
                    let mut own = Vec::with_capacity(footer.contents.own.len());
                    for (extent, location) in footer.own(self.paths) {
                        let path = extent_path(extent);
                        let size = match state.own_files.size(extent) {
                            Some(size) => size,
                            None => state.own_files.file(&*self.dir, extent)?.size(),
                        };
                        let dir = self.dir.clone();
                        own.push(crate::uploads::ClosedOwn::new(
                            location.key.to_string(),
                            size,
                            move || {
                                let file = dir.open(&path, true)?;
                                crate::framed::read_object_exact(&file, size)
                            },
                        ));
                    }
                    let keys = self.keys.clone();
                    let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
                    closed.push(Closed {
                        number,
                        footer,
                        file,
                        own,
                        restamped,
                        keys,
                        data_len,
                        bucket_format,
                    });
                }
                Ok(closed)
            })();
            if opened.is_err() {
                // Restore `taken` flags if opening any framed or own-extent file failed
                // transiently so the next gather does not skip these WAL segments (review 245).
                state.wal.untake(&taken_numbers);
            }
            opened
        })
    }

    /// Restores WAL segments in `numbers` to untaken when `upload::Shared::gather` fails before
    /// handing them to the bucket writer (board 15015, review 245).
    pub(crate) fn untake_closed(&self, numbers: &[u64]) {
        if !numbers.is_empty() {
            self.lock().wal.untake(numbers);
        }
    }

    /// cladefs: segment `number`, which [`LocalCell::closed`] gave, the first of the write-ahead
    /// log, is acknowledged in the bucket: the extents sealed in it, and those stored on their own
    /// its footer names, are read there from now on ([`BucketData`]), and their files leave the
    /// cell for the host's cache, or go: the extents' own files, and the segment's, once no
    /// extent's data is in it here (TASK-165.8). The frees of its commits are the bucket's to keep.
    /// The log's start, its last commit from now on, is durable first, so that the cell opened
    /// again puts what is left of the log after the cell (TASK-165.9).
    ///
    /// cladefs: once its framing ended, its framed file durable, which its upload waited for no
    /// more, but for its framed file written (TASK-384): its upload and the syncs making it
    /// durable here go on at once, the bucket's round trip mostly the longer; and once it is
    /// acknowledged, its files leave as before, its framed file named its own, into the host's
    /// cache, where reads of its extents in the bucket find it, and its raw file and log go.
    pub async fn acknowledged(&self, number: u64) -> Result<(), Error> {
        self.acknowledged_batch(&[number]).await
    }

    /// Acknowledges a contiguous prefix `numbers` of the write-ahead log with a single durable
    /// WAL start-file update instead of one `fsync` per segment.
    pub async fn acknowledged_batch(&self, numbers: &[u64]) -> Result<(), Error> {
        let Some(&last) = numbers.last() else {
            return Ok(());
        };
        self.wait_framed_through(last).await?;
        self.finish_acknowledged_batch(numbers).await
    }

    /// Non-blocking variant of [`LocalCell::acknowledged_batch`] for the uploader: locally
    /// acknowledges the longest contiguous prefix of `numbers` whose segments are already locally
    /// durable and end at a complete commit boundary, returning `(acknowledged_count,
    /// background_worker_running)`. When `acknowledged_count < numbers.len()`, the boolean
    /// distinguishes a running background framer/syncer (which will notify `segment_written`)
    /// from caller-thread deferral with no worker (which requires a timer retry)
    /// (review 255 #1391, review 256 #1403, review 257 #1408).
    pub(crate) async fn try_acknowledged_batch(
        &self,
        numbers: &[u64],
    ) -> Result<(usize, bool), Error> {
        if numbers.is_empty() {
            return Ok((0, false));
        }
        let (ready_prefix, worker_running) =
            crate::upload::blocking(|| -> Result<(usize, bool), Error> {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                for &number in numbers {
                    let segment = SegmentId { cell: self.cell.id, number };
                    if let Some(error) = state.segments.framing_failure(segment) {
                        bail!("framing segment {}: {error}", Short(number));
                    }
                }
                let mut ready_len = 0usize;
                for (i, &number) in numbers.iter().enumerate() {
                    if state
                        .segments
                        .framings()
                        .iter()
                        .any(|s| s.cell == self.cell.id && s.number <= number)
                    {
                        break;
                    }
                    ready_len = i + 1;
                }
                let prefix = if ready_len == numbers.len() {
                    ready_len
                } else {
                    state.wal.complete_prefix(ready_len)
                };
                let worker_running = state.framing.running || state.framing.syncing;
                if prefix == 0 && !worker_running {
                    let last = *numbers.last().expect("non-empty");
                    let err = deferred_err
                        .unwrap_or_else(|| anyhow!("deferred framing for segment {}", Short(last)));
                    return Err(err.context(format!("framing segment {}", Short(last))));
                }
                Ok((prefix, worker_running))
            })?;
        if ready_prefix == 0 {
            return Ok((0, worker_running));
        }
        self.finish_acknowledged_batch(&numbers[..ready_prefix]).await?;
        Ok((ready_prefix, worker_running))
    }

    /// Writes and syncs the WAL start file for `numbers` (whose framings are already durable) and
    /// releases their raw files, logs, and acknowledged segments into the cache.
    async fn finish_acknowledged_batch(&self, numbers: &[u64]) -> Result<(), Error> {
        // cladefs: writes and syncs the WAL start once for the batch, removes raw files and logs,
        // and moves acknowledged segments to the part cache off the bucket runtime's workers
        // (board 10824).
        crate::upload::blocking(|| {
            let mut start = self.start.with(Mutex::lock);
            let after = {
                let state = self.state()?;
                match state.wal.start_after(numbers) {
                    Some(after) => after,
                    None => bail!(
                        "segment {} is not the next of the write-ahead log",
                        Short(numbers[0])
                    ),
                }
            };
            // cladefs: failing, it leaves the record before it whole, which the cell goes on with:
            // the uploader tries again (TASK-539.12). Before, a full disk failed the cell here.
            // cladefs: in a span of its own, as a commit's upload waits for it (board 16616).
            let span = trace::Span::start("wal.start");
            span.run(|| start.write(&*self.dir, after).context("recording an acknowledgement"))?;
            let (leaving, raw) = {
                let mut state = self.state()?;
                let state = &mut *state;
                let mut leaving = Vec::new();
                for &number in numbers {
                    // cladefs: those whose acknowledgements are whole, of a commit spanning
                    // segments all once its last is acknowledged (`Queue::acknowledge`, TASK-338).
                    let whole = state.wal.acknowledge(number).expect("the first, as found");
                    for queued in &whole {
                        state.release_kept(footer_last(&queued.footer));
                    }
                    for queued in whole {
                        let footer = &queued.footer;
                        let key = self.paths.segment(self.cell, footer.segment, footer.epoch);
                        let own: Vec<_> = footer.own(self.paths).collect();
                        let segment = SegmentId { cell: self.cell.id, number: queued.number };
                        let at = (key.as_str(), !queued.restamped);
                        leaving.extend(state.acknowledge(segment, at, &own, queued.data_len()));
                    }
                }
                state.trim_kept(state.epoch);
                // Those no extent's data is in here any more leave now.
                let reaped = state.segments.reap().into_iter();
                leaving.extend(reaped.map(|(number, key)| (segment_path(number), key)));
                // cladefs: and the raw files and logs of the segments framed whose commits are
                // durable, as those acknowledged are, which no flush may come to remove
                // (TASK-165.9).
                let raw = state.segments.raw(self.durability.with(Mutex::lock).local());
                (leaving, raw)
            };
            self.remove_raw(raw);
            leave(&*self.dir, self.cache.as_deref(), leaving);
            Ok::<_, Error>(())
        })?;
        // cladefs: the logs that went let go of at once, as no flush may follow (board 14305).
        self.let_logs_go(&mut *self.flushing.lock().await);
        Ok(())
    }

    /// cladefs: lets go of the logs `logs` appends to of segments whose logs went (`Segments::raw`,
    /// a spare's or removed): kept until the next flush before, which an idle cell never makes,
    /// the last spare it renamed held open for good (board 14305). Its caller holds the flush's
    /// lock, which is taken before the cell's state lock.
    fn let_logs_go(&self, logs: &mut Logs<D::File>) {
        let state = self.lock();
        logs.by_segment.retain(|segment, _| state.segments.has_log(*segment));
    }

    /// cladefs: makes the commits ordered so far durable, in order, as few syncs as they need
    /// together: their data, then their records in the logs of the segments they were made in,
    /// then the files they made unreferenced go; and the raw files and logs of the segments framed
    /// whose commits are durable. It waits for no framing (TASK-165.9).
    ///
    /// cladefs: in a span of its own, `store.flush` (`bucket_cell::trace`, TASK-258): a durable
    /// commit's, or of the commits ordered before, which a daemon's turn makes durable.
    pub async fn flush(&self) -> Result<(), Error> {
        let span = trace::Span::start("store.flush");
        span.set_cell(self.cell);
        span.run_async(async {
            // cladefs: timed, phase by phase (TASK-165.9).
            let asked = Instant::now();
            // cladefs: and its waits to run (TASK-336).
            let waits = Waits::start();
            let mut logs = self.flushing.lock().await;
            // Bound concurrent disk syncs across all cells on this host so hundreds of uploaders
            // or background flushers waking together don't explode runtime blocking threads.
            let _turn = match self.dir.host() {
                Some(host) => Some(host.flush_turns.acquire().await.expect("never closed")),
                None => None,
            };
            let mut timed = Flush::default();
            timed.phases.took(flush::WAIT, asked);
            // Its syncs on the disk, holding the thread: handed its other tasks meanwhile.
            let flushed =
                host_fs::blocking_async(|| self.flush_locked(&mut logs, &mut timed)).await;
            drop(_turn);
            drop(logs);
            timed.phases.runnable_us = waits.us();
            timings::flushed(self.cell.id, &timed);
            span.set_count(trace::COMMITS, timed.commits as u64);
            flushed?;
            // cladefs: an ephemeral cell's closed segments covered as they add up, and what they
            // let go of given back (TASK-698.2).
            if self.ephemeral.is_some() {
                self.checkpoint(false).await?;
                let punches = self.state()?.segments.take_punches();
                let deferred = self.give_back(punches);
                if !deferred.is_empty() {
                    self.lock().segments.requeue_punches(deferred);
                }
            }
            Ok(())
        })
        .await
    }

    /// [`LocalCell::flush`], holding `flushing`, and so `logs`, those of the open segment and of
    /// the segments closed since that the last flush left; timing it in `timed`.
    fn flush_locked(&self, logs: &mut Logs<D::File>, timed: &mut Flush) -> Result<(), Error> {
        // A cell that failed or closed makes nothing more durable: once closed, its directory
        // claim has been released and another opening may own the directory (review 245).
        {
            let mut state = self.state()?;
            if state.standing.is_closed() || self.opened.with(Mutex::lock).is_none() {
                return Ok(());
            }
            // Retry any framing or durable-sync work deferred on the caller-thread path.
            let _ = self.kick_framing(&mut state);
        }
        // cladefs: its durability deferred, all of it made durable first, before anything of the
        // flush: no commit is durable before its cell is (board 7420). Transient OS errors stay
        // retryable without poisoning the cell (board 15015) and mark `durability` requeued so
        // callers flush before ordering more epochs (review 250 #1344); other failures fail the
        // cell.
        if let Err(err) = self.dir.settle() {
            let transient = is_transient_os_error(&err);
            let error = Error::new(err).context("making the cell durable, its durability deferred");
            if transient {
                self.durability.with(Mutex::lock).mark_requeued();
            } else {
                self.lock().fail(&error);
            }
            return Err(error);
        }
        let batch = self.durability.with(Mutex::lock).take();
        let durable = match batch {
            None => {
                let mut durability = self.durability.with(Mutex::lock);
                durability.clear_requeued();
                durability.local()
            }
            Some(Due { last, mut commits }) => {
                let flushing = Flushing::of(self.dir.footprint(), &commits);
                let records = match self.make_durable(logs, &mut commits, timed) {
                    Ok(records) => records,
                    Err(error) => {
                        let error = error.context("committing the extent store");
                        if is_transient_io(&error) {
                            flushing.keep();
                            self.durability.with(Mutex::lock).put_back(commits);
                        } else {
                            self.lock().fail(&error);
                        }
                        return Err(error);
                    }
                };
                self.durability.with(Mutex::lock).finish(last, self.dir.host().map(Arc::as_ref));
                drop(flushing);
                drop(records);
                // cladefs: the entries of the segments opened its syncs made durable: no making of
                // them durable syncs them again (TASK-369).
                let entries =
                    commits.iter().flat_map(|pending| &pending.entries).copied().collect();
                self.lock().segments.entries_synced(&entries);
                // The files the commits let go of go, once they are durable; cladefs: those of the
                // bucket's, into the host's cache (TASK-165.8).
                let started = Instant::now();
                let mut leaving = Vec::new();
                for pending in commits {
                    self.remove(pending.doomed);
                    leaving.extend(pending.leaving);
                }
                leave(&*self.dir, self.cache.as_deref(), leaving);
                timed.phases.took(flush::GONE, started);
                last
            }
        };
        // cladefs: and the raw files and logs of the segments framed, whose footers name commits
        // durable now (TASK-153.8).
        let started = Instant::now();
        let raw = self.state()?.segments.raw(durable);
        self.remove_raw(raw);
        self.let_logs_go(logs);
        timed.phases.took(flush::RAW, started);
        Ok(())
    }

    /// cladefs: removes the raw files and logs of `raw`, segments framed, whose framed files, and
    /// their entries, an opening reads their commits from now: their framings made them durable
    /// before they ended (`segments::make_durable`), so that it syncs nothing, a flush's syncs
    /// waiting behind the host's disk enough (TASK-310). A log the cell wants as a spare is
    /// renamed one, rather than removed ([`spare_path`], TASK-301): the log of a segment to come,
    /// written in place, its blocks there.
    fn remove_raw(&self, raw: Vec<(SegmentId, Option<Arc<RawFile<D::File>>>)>) {
        // Unlink each raw segment before dropping its cached handle so `Shared::closed` marks it
        // unlinked (unless still hard-linked by an in-place framed segment) and neither discards
        // needed dirty pages early nor wastes writeback I/O on a retired raw file (board 16815).
        self.remove(raw.iter().map(|(segment, _)| open_segment_path(*segment)));
        for (segment, handle) in raw {
            drop(handle);
            self.recycle_or_remove_log(segment);
        }
    }

    /// cladefs: keeps `segment`'s log as a spare if wanted, else removes it.
    fn recycle_or_remove_log(&self, segment: SegmentId) {
        let (log, spare) = (log_path(segment), spare_path(segment));
        // A log without a header of its own holds records no salt tells from a later one's.
        if self.lock().segments.wants_spare()
            && let Ok(file) = self.dir.open(&log, false)
            && let mut header = [0; LOG_HEADER]
            && file.read_at(&mut header, 0).is_ok()
            && log_salt(&header, segment).is_some()
        {
            match self.dir.rename(&log, &spare) {
                Ok(()) => {
                    self.lock().segments.spare(segment);
                    return;
                }
                Err(err) => log::warn!("extent store: keeping {log} as a spare: {err}"),
            }
        }
        self.remove([log]);
    }

    /// cladefs: creates lazily, off the cell's state lock, the log files for any segments named
    /// by `commits` not yet in `logs.by_segment` (board 11709, board 1770). Adds `LOGS` to `syncs`
    /// when any log file was created and returns those segments so [`Self::make_durable`] marks
    /// their directory entries durable after `dir.barrier()`.
    fn ensure_logs(
        &self,
        logs: &mut Logs<D::File>,
        commits: &[Pending<D::File>],
        syncs: &mut Syncs<D::File>,
    ) -> Result<(), Error> {
        for &(segment, _, _) in commits.iter().flat_map(|pending| &pending.records) {
            if logs.by_segment.contains_key(&segment) {
                continue;
            }
            let dir_format = crate::layout::format_for_dir(&*self.dir);
            let init = self.lock().segments.take_log_init(segment);
            match init {
                LogInit::Existing(log) => {
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(log.file, log.salt, log.encryption, dir_format),
                    );
                }
                LogInit::Reopen { salt, encryption } => {
                    let file = Arc::new(self.dir.open(&log_path(segment), false)?);
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(file, salt, encryption, dir_format),
                    );
                }
                LogInit::Create { salt, encryption, spare } => {
                    let file =
                        segments::create_log_file(&*self.dir, segment, salt, &encryption, spare)?;
                    self.lock().segments.install_log(segment, Arc::clone(&file));
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(file, salt, encryption, dir_format),
                    );
                    logs.unsynced_log_entries.push(segment);
                }
                LogInit::Missing => {
                    let log = self.lock().segments.log_file(&*self.dir, segment)?;
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(log.file, log.salt, log.encryption, dir_format),
                    );
                }
            }
        }
        if !logs.unsynced_log_entries.is_empty() {
            syncs.dir(cell_dir(LOGS, self.cell.id));
        }
        Ok(())
    }

    /// Makes `commits`, a flush's, durable, in order: their data, and their records in the logs of
    /// the segments they were made in, open, or closed since; but for the files they made
    /// unreferenced. cladefs: it waits for no framing, those of segments the uploader closes
    /// between commits among them, which held up the turns a daemon makes its guests' commits
    /// durable in (TASK-165.9): an opening closes a segment whose framed file isn't whole again
    /// from its log. cladefs: in one sync's time, not two (TASK-301, [`LogRecord`]): commits that
    /// sealed little (`Options::held_most`) hold their runs in their records, and only the logs are
    /// synced, as a database's write-ahead log is; others' records check their runs, synced at once
    /// with them. Data first, then records, if the commits stored extents on their own, which no
    /// record checks. At once, the records go first in a directory that does one thing at a time,
    /// as crash tests' do: a crash between keeps records whose data it lost.
    fn make_durable(
        &self,
        logs: &mut Logs<D::File>,
        commits: &mut [Pending<D::File>],
        timed: &mut Flush,
    ) -> Result<Vec<(SegmentId, LogRecord)>, Error> {
        let started = Instant::now();
        timed.commits = commits.len();
        let mut syncs = Syncs::default();
        for pending in commits.iter_mut() {
            syncs.extend(std::mem::take(&mut pending.syncs));
        }
        if let Err(err) =
            self.ensure_logs(logs, commits, &mut syncs).context("appending commits' records")
        {
            commits[0].syncs.extend(syncs);
            return Err(err);
        }
        let saved_ends: Vec<(SegmentId, u64)> =
            logs.by_segment.iter().map(|(&segment, log)| (segment, log.end())).collect();
        let sealed: u64 = commits
            .iter()
            .flat_map(|pending| &pending.records)
            .map(|(_, _, contents)| LogRecord::run_bytes(contents))
            .sum();
        let result = (|| -> Result<Vec<(SegmentId, LogRecord)>, Error> {
            let records = if syncs.holds_own() || sealed > CHECKED_MOST.max(self.options.held_most)
            {
                syncs.extend(std::mem::take(&mut logs.unsynced));
                timed.synced = syncs.sync_files(&*self.dir)?;
                let synced = timed.phases.took(flush::DATA, started);
                syncs.sync_dirs(&*self.dir)?;
                let synced = timed.phases.took(flush::DIRS, synced);
                let records = self.records(commits, Runs::Synced)?;
                self.append_records(logs, &records)?;
                self.dir.barrier()?;
                timed.phases.took(flush::LOGS, synced);
                records
            } else {
                let hold = sealed <= self.options.held_most;
                // The raw files it leaves unsynced, the next flush syncing data syncs.
                match hold {
                    true => logs.unsynced.carry(syncs.take_cached()),
                    false => syncs.extend(std::mem::take(&mut logs.unsynced)),
                }
                let runs =
                    if hold { Runs::Held(Default::default()) } else { Runs::Checked(Vec::new()) };
                let records =
                    self.records(commits, runs).context("reading back the runs commits sealed")?;
                let recorded = timed.phases.took(flush::DATA, started);
                // What is synced beside the records: the directories alone, if they hold the runs.
                let sync_data = || -> Result<FileSyncs, Error> {
                    let synced =
                        if hold { FileSyncs::default() } else { syncs.sync_files(&*self.dir)? };
                    syncs.sync_dirs(&*self.dir)?;
                    Ok(synced)
                };
                // Nothing beside the records, as a commit's when the segment holds the runs: no
                // thread.
                timed.synced = match syncs.holds_any(!hold) {
                    true => self.at_once(|| self.append_records(logs, &records), sync_data)?,
                    false => self.append_records(logs, &records).map(|()| FileSyncs::default())?,
                };
                self.dir.barrier()?;
                timed.phases.took(flush::LOGS, recorded);
                records
            };
            Ok(records)
        })();
        let records = match result {
            Ok(records) => records,
            Err(err) => {
                // Restore all pending syncs and segment log offsets so a retry on a transient
                // failure syncs everything and rewrites records from the exact pre-batch offsets
                // (board 15015).
                commits[0].syncs.extend(syncs);
                for (segment, end) in saved_ends {
                    if let Some(log) = logs.by_segment.get_mut(&segment) {
                        log.rewind(end);
                    }
                }
                return Err(err);
            }
        };
        // cladefs: the logs of segments whose logs went: no commit made in them is still to come.
        // Those of segments closed since stay, with where their records end, which their files'
        // sizes don't say of spares (TASK-301): a flush may yet append commits made in them before
        // they closed, as one taking those ordered as the uploader closed the segment does.
        let mut state = self.lock();
        let created_logs = std::mem::take(&mut logs.unsynced_log_entries);
        if !created_logs.is_empty() {
            state.segments.log_entries_synced(&created_logs);
        }
        logs.by_segment.retain(|segment, _| state.segments.has_log(*segment));
        Ok(records)
    }

    /// cladefs: runs `first`, and `then`, at once, `then` on a thread of the pool's, if one is
    /// free, as one of the helpers every flush of the process shares (`durability::HELPERS`); or in
    /// turn, on this thread, if none is, or the directory does one thing at a time.
    fn at_once<T: Send + 'static>(
        &self,
        first: impl FnOnce() -> Result<(), Error>,
        then: impl Fn() -> Result<T, Error> + Sync,
    ) -> Result<T, Error> {
        let helper = crate::durability::Helpers::take(1);
        if !self.dir.concurrent() || helper.count() == 0 {
            first()?;
            return then();
        }
        // `then`, run once: by the helper, if it begins first, or after `first`.
        let taken = std::sync::atomic::AtomicBool::new(false);
        let once = || (!taken.swap(true, std::sync::atomic::Ordering::AcqRel)).then(&then);
        let ((done, mine), theirs) = crate::pool::help(1, &once, || (first(), once()));
        let other = mine.or(theirs.into_iter().flatten().next()).expect("`then`, run once");
        done.and(other)
    }

    /// cladefs: the records of `commits`, a flush's, by the segments they were made in, in order:
    /// each the commit's contents, and what `runs` says of the runs it sealed ([`LogRecord`]);
    /// cladefs: of a commit spanning segments, one in each, in their order (TASK-92.41).
    fn records(
        &self,
        commits: &[Pending<D::File>],
        runs: Runs,
    ) -> Result<Vec<(SegmentId, LogRecord)>, Error> {
        let mut raw: Option<(SegmentId, Arc<D::File>)> = None;
        let mut scratch = Vec::new();
        let mut records = Vec::with_capacity(commits.len());
        let spanned = commits.iter().flat_map(|pending| &pending.records);
        for (segment, _, contents) in spanned {
            let record = match runs {
                Runs::Synced => LogRecord { contents: contents.clone(), runs: Runs::Synced },
                Runs::Checked(_) | Runs::Held(_) => {
                    let file = match &raw {
                        Some((at, file)) if at == segment => file.clone(),
                        _ => {
                            let file = self.lock().segments.raw_file(&*self.dir, *segment)?;
                            raw = Some((*segment, file.clone()));
                            file
                        }
                    };
                    LogRecord::of_with_scratch(
                        contents.clone(),
                        &*file,
                        matches!(runs, Runs::Held(_)),
                        &mut scratch,
                    )?
                }
            };
            records.push((*segment, record));
        }
        Ok(records)
    }

    /// cladefs: appends `records` to the logs of their segments, each segment's at once, and syncs
    /// them.
    fn append_records(
        &self,
        logs: &mut Logs<D::File>,
        records: &[(SegmentId, LogRecord)],
    ) -> Result<(), Error> {
        let mut at = 0;
        while at < records.len() {
            let segment = records[at].0;
            let run = records[at..].iter().take_while(|(of, _)| *of == segment).count();
            let log = match logs.by_segment.entry(segment) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let log = self.lock().segments.log_file(&*self.dir, segment)?;
                    let dir_format = crate::layout::format_for_dir(&*self.dir);
                    entry.insert(SegmentLog::new_with_format(
                        log.file,
                        log.salt,
                        log.encryption,
                        dir_format,
                    ))
                }
            };
            // Salted as its log's (`wal::LOG_MAGIC`); cladefs: MACed (TASK-411.5).
            let appended = records[at..at + run].iter().map(|(_, record)| record);
            log.append(appended).context("appending commits' records")?;
            at += run;
        }
        Ok(())
    }

    /// cladefs: waits, holding no lock, for the framings of `segments` to write their framed files,
    /// or end, each of which ends itself ([`LocalCell::frame_behind`]): fails if one failed. Not
    /// for them to make the framed files durable, which the uploader waits for no more (TASK-384).
    async fn wait_for_writings(
        &self,
        segments: impl IntoIterator<Item = SegmentId>,
    ) -> Result<(), Error> {
        let segments: Vec<SegmentId> = segments.into_iter().collect();
        // Kick any caller-thread framing work deferred by a prior transient failure; if it still
        // fails transiently with no background thread running, surface that error to the caller so
        // it can back off and retry instead of hanging on `idle` (board 15015, review 245).
        let deferred_err = crate::upload::blocking(|| {
            let mut state = self.lock();
            self.kick_framing(&mut state)
        });
        if let Some(err) = deferred_err
            && segments.iter().any(|&number| self.lock().segments.is_writing(number))
        {
            return Err(err);
        }
        let state = self
            .lock_when(|state| !(segments.iter().any(|&number| state.segments.is_writing(number))))
            .await;
        match segments.iter().find_map(|&number| state.segments.framing_failure(number)) {
            Some(error) => bail!("framing a segment: {error}"),
            None => Ok(()),
        }
    }

    /// cladefs: whether commits ordered are not durable yet, which [`LocalCell::flush`] makes
    /// durable: waiting for a flush to take them, or taken by one in flight, which a flush waits
    /// for. Those taken counted not, a daemon's turn finding none took commits for durable that
    /// weren't, a flush of the uploader's in flight (TASK-165.9).
    pub fn flush_pending(&self) -> bool {
        self.durability.with(Mutex::lock).pending()
    }

    /// cladefs: a listener told once a commit is ordered after it was made: listened for before
    /// looking at [`LocalCell::flush_pending`], it misses none ordered after the look.
    pub fn listen_ordered(&self) -> event_listener::EventListener {
        self.ordered.listen()
    }

    /// Whether commits ordered are not yet durable on either local disk or the host-shared POSIX
    /// WAL.
    pub fn durable_pending(&self) -> bool {
        self.durability.with(Mutex::lock).durable_pending()
    }

    /// Notes that commits up through `epoch` are already durable on the host-shared POSIX WAL,
    /// recording their durability lag once and suppressing redundant periodic local-segment
    /// `fdatasync`s while the open segment is still filling.
    pub fn note_wal_durable(&self, epoch: u64) {
        self.wal_backed.store(true, std::sync::atomic::Ordering::Relaxed);
        self.durability.with(Mutex::lock).note_wal_durable(epoch, self.dir.host().map(|h| &**h));
    }

    /// Whether periodic background local flushing (`flush_behind`) still has work for a WAL-backed
    /// cell: either a prior flush failed transiently (`requeued`) or an un-WAL-synced ordered commit
    /// has waited at least `grace`.
    pub fn background_flush_pending_wal(&self, grace: std::time::Duration) -> bool {
        self.durability.with(Mutex::lock).background_pending_wal(grace)
    }

    /// Whether a previous local flush failed transiently and requeued commits for retry.
    pub fn flush_requeued(&self) -> bool {
        self.durability.with(Mutex::lock).requeued()
    }

    /// Whether any untaken closed WAL segment holds commits past the local durable watermark and
    /// needs a local flush before it can be uploaded to object storage.
    pub fn has_unflushed_closed_wal(&self) -> bool {
        let durable = self.uploadable();
        self.lock().wal.has_unflushed(durable)
    }

    /// Whether any untaken closed WAL segment holds commits not yet durable on the POSIX WAL
    /// (requiring a traditional raw-segment/log `flush()`).
    pub(crate) fn has_unflushed_unprotected_closed_wal(&self) -> bool {
        let wal_durable = self.durability.with(Mutex::lock).wal_durable();
        self.lock().wal.has_unflushed(wal_durable)
    }

    /// Whether at least one contiguous closed WAL segment past `durability.local()` is already
    /// durable on both the POSIX WAL and its framed segment file (`segments/seg-N`), ready for
    /// zero-raw-I/O retirement via [`LocalCell::flush_framed`].
    pub(crate) fn has_unflushed_framed_wal(&self) -> bool {
        let (durable, wal_durable) = {
            let d = self.durability.with(Mutex::lock);
            (d.local(), d.wal_durable())
        };
        let state = self.lock();
        let cell_id = self.cell.id;
        let segments = &state.segments;
        state
            .wal
            .framed_durable_prefix(durable, wal_durable, |number| {
                segments.is_framed_durable(SegmentId { cell: cell_id, number })
            })
            .0
            > durable
    }

    /// Drains commits covered by segments already durable on both the POSIX WAL and their framed
    /// segment files (`Phase::Closed`), advancing `durability.local()` and unlinking their raw
    /// segment files without ever writing or syncing raw segments or per-segment logs.
    pub(crate) async fn flush_framed(&self) -> Result<bool, Error> {
        let mut logs = self.flushing.lock().await;
        let _turn = match self.dir.host() {
            Some(host) => Some(host.flush_turns.acquire().await.expect("never closed")),
            None => None,
        };
        let res = host_fs::blocking_async(|| self.flush_framed_locked(&mut logs)).await;
        drop(_turn);
        drop(logs);
        res
    }

    fn flush_framed_locked(&self, logs: &mut Logs<D::File>) -> Result<bool, Error> {
        if self.durability.with(Mutex::lock).requeued() {
            return Ok(false);
        }
        let (max_epoch, framed_segments) = {
            let mut state = self.state()?;
            if state.standing.is_closed() || self.opened.with(Mutex::lock).is_none() {
                return Ok(false);
            }
            // Retry any framing or durable-sync work deferred on the caller-thread path; any
            // deferred error surfaces through `take_closed_or_pending`.
            let _ = self.kick_framing(&mut state);
            let (durable, wal_durable) = {
                let d = self.durability.with(Mutex::lock);
                (d.local(), d.wal_durable())
            };
            let cell_id = self.cell.id;
            let segments = &state.segments;
            let (max_epoch, numbers) =
                state.wal.framed_durable_prefix(durable, wal_durable, |number| {
                    segments.is_framed_durable(SegmentId { cell: cell_id, number })
                });
            if max_epoch <= durable {
                return Ok(false);
            }
            let framed_segments: BTreeSet<SegmentId> =
                numbers.into_iter().map(|number| SegmentId { cell: cell_id, number }).collect();
            (max_epoch, framed_segments)
        };
        if let Err(err) = self.dir.settle() {
            let transient = is_transient_os_error(&err);
            let error = Error::new(err).context("making the cell durable, its durability deferred");
            if transient {
                self.durability.with(Mutex::lock).mark_requeued();
            } else {
                self.lock().fail(&error);
            }
            return Err(error);
        }
        let Some(Due { last, mut commits }) =
            self.durability.with(Mutex::lock).take_through(max_epoch)
        else {
            let durable = self.durability.with(Mutex::lock).local();
            let raw = self.state()?.segments.raw(durable);
            self.remove_raw(raw);
            self.let_logs_go(logs);
            return Ok(false);
        };
        let all_framed = commits
            .iter()
            .all(|pending| pending.records.iter().all(|(seg, _, _)| framed_segments.contains(seg)));
        if !all_framed {
            self.durability.with(Mutex::lock).put_back_unrequeued(commits);
            return Ok(false);
        }
        let flushing = Flushing::of(self.dir.footprint(), &commits);
        let mut own_syncs = Syncs::default();
        for pending in &mut commits {
            own_syncs.extend(pending.syncs.take_own());
        }
        if own_syncs.holds_own() {
            let synced = (|| -> Result<(), Error> {
                own_syncs.sync_files(&*self.dir)?;
                own_syncs.sync_dirs(&*self.dir)?;
                self.dir.barrier()?;
                Ok(())
            })();
            if let Err(error) = synced {
                let error = error.context("committing the extent store");
                commits[0].syncs.extend(own_syncs);
                if is_transient_io(&error) {
                    flushing.keep();
                    self.durability.with(Mutex::lock).put_back(commits);
                } else {
                    self.lock().fail(&error);
                }
                return Err(error);
            }
        }
        self.durability.with(Mutex::lock).finish(last, self.dir.host().map(Arc::as_ref));
        drop(flushing);
        let mut leaving = Vec::new();
        for pending in &mut commits {
            self.remove(std::mem::take(&mut pending.doomed));
            leaving.extend(std::mem::take(&mut pending.leaving));
        }
        leave(&*self.dir, self.cache.as_deref(), leaving);
        // Unlink retired raw segment files BEFORE dropping `commits` (whose `pending.syncs.cached`
        // may still hold `Arc<F>` references to those raw files) so `Shared::closed` sees
        // `unlinked == true` and discards dirty `PageCache` pages without writing them to disk
        // (board 16815).
        let raw = self.state()?.segments.raw(last);
        self.remove_raw(raw);
        drop(commits);
        self.let_logs_go(logs);
        Ok(true)
    }

    /// cladefs: whether this local cell has entered a permanent failed state (`state.fail()`,
    /// review 288 finding 1655).
    pub fn is_failed(&self) -> bool {
        self.lock().standing.failed()
    }

    /// Reads `buf.len()` bytes at `offset` in `extent`, as `locate` finds them.
    fn read_into(&self, extent: ExtentId, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.read_into_entry(extent, offset, buf, Reader::Own)
    }

    fn read_into_entry(
        &self,
        extent: ExtentId,
        offset: u64,
        buf: &mut [u8],
        reader: Reader,
    ) -> Result<(), Error> {
        #[cfg(any(test, feature = "testing"))]
        let _active_read = test_hooks::ActiveReadGuard::enter();
        let (parts, _pins) = self.locate_entry(extent, offset, buf.len() as u64, reader)?;
        #[cfg(any(test, feature = "testing"))]
        if let Some((started_tx, release_rx)) = test_hooks::take_read_gate(extent) {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        }
        self.read_parts(&parts, buf)
    }

    /// Reads `buf.len()` bytes at `offset` in `extent`. Bytes never written read as zeros.
    pub fn read(&self, extent: ExtentId, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        ensure!(!self.keys.is_revoked(), "cell keys revoked");
        self.read_into(extent, offset, buf)
    }

    /// Writes `data` at `offset` in `extent` (see `begin_write`).
    pub async fn write(&self, extent: ExtentId, offset: u64, data: &[u8]) -> Result<(), Error> {
        let fill = |at: u64, buf: &mut [u8]| buf.copy_from_slice(&data[at as usize..][..buf.len()]);
        self.write_with(extent, offset, data.len() as u64, data.len(), fill).await
    }

    /// cladefs: writes `len` bytes at `offset` in `extent`, as [`LocalCell::write`] does, one
    /// write, but `piece` bytes at a time at most, each of which `fill(at, buf)` fills with the
    /// bytes at `at` of them: so that what a write holds of memory is a piece, whatever its length,
    /// which a VM process names (TASK-149.17). Its pieces are whole sectors, one at least, as what
    /// reaches the open segment is ([`SECTOR`], TASK-411.8).
    fn with_write_scratch(
        &self,
        need: usize,
        run: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        thread_local! {
            // Per thread: a spare buffer, zeroed whenever its cell changes; no host's state.
            static WRITE_SCRATCH: std::cell::RefCell<(Option<u64>, Aligned)> =
                const { std::cell::RefCell::new((None, Aligned::empty())) };
        }
        const MAX_SCRATCH_CAP: usize = (2 << 20) + crate::framed::ALIGNMENT;
        let cell_id = self.cell.id;
        WRITE_SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut entry) => {
                let (last_cell, aligned) = &mut *entry;
                // Zero the entire backing buffer whenever switching cells (before any resize
                // that might shift `align_offset`) so no `fill` callback can ever inspect
                // bytes left behind by a different cell on the same thread (reviews 299, 302).
                if *last_cell != Some(cell_id) {
                    aligned.clear();
                    *last_cell = Some(cell_id);
                }
                aligned.ensure_capacity(need);
                let res = run(&mut aligned.as_mut_slice()[..need]);
                aligned.shrink_if_over(MAX_SCRATCH_CAP);
                res
            }
            // Borrowed already, by a write within this one's: a buffer of its own.
            Err(_) => {
                let mut aligned = Aligned::new(need);
                run(aligned.as_mut_slice())
            }
        })
    }

    pub async fn write_with(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        piece: usize,
        mut fill: impl FnMut(u64, &mut [u8]),
    ) -> Result<(), Error> {
        let write = self.begin_write(extent, offset, len).await?;
        let piece = (piece as u64 / SECTOR).max(1) * SECTOR;
        host_fs::blocking_async(|| -> Result<(), Error> {
            let need = len.min(piece) as usize;
            let mut run = |scratch: &mut [u8]| -> Result<(), Error> {
                let mut at = 0;
                while at < len {
                    let buf = &mut scratch[..(len - at).min(piece) as usize];
                    fill(at, buf);
                    write.write_in_place(buf, at)?;
                    at += buf.len() as u64;
                }
                Ok(())
            };
            self.with_write_scratch(need, &mut run)?;
            write.finish();
            Ok(())
        })
        .await
    }

    /// Stages purely in-memory quota headroom up to `capacity` for an in-flight disk growth, so
    /// copy-on-write metadata and dirty-page writes during the growth never hit `ENOSPC` under the
    /// old quota while the next root-bearing commit atomically persists both the new root and the
    /// new capacity together (board 15661, hotbed review 428 #2675/#2676). Dropping the returned
    /// guard without a root commit reverts the in-memory headroom cleanly without touching disk.
    pub fn stage_capacity_growth(&self, capacity: u64) -> Result<Option<CapacityGrowth<D>>, Error> {
        let mut state = self.writable()?;
        let block_size = self.block_size as u64;
        ensure!(capacity >= block_size, "a capacity of {capacity} is less than a block");
        state.space.check_capacity(capacity)?;
        let Some(id) = state.space.stage_capacity_growth(capacity)? else {
            return Ok(None);
        };
        Ok(Some(CapacityGrowth { state: Arc::clone(&self.state), id }))
    }

    /// Sets the most bytes the cell's extents may hold, durably: cladefs: a commit of its own,
    /// which seals nothing, and takes none of what changed since the last commit, the next's, so
    /// that the extents a guest has open stay open (TASK-165.9); ordered with the others, as its
    /// segment's footer says (TASK-165.3). It may grow it, or shrink it no lower than what the
    /// extents hold, with what writes in progress may add ([`TooSmall`]). Its commit closes the
    /// segments filled since the last: while a write is in progress in one, it waits for the writes
    /// in progress, as every commit does ([`LocalCell::between_writes`]), as a segment framed
    /// before its write lands is read without the write's bytes (board 14725); otherwise it takes
    /// what writes are in progress as they are, closing none they write to.
    pub async fn set_capacity(&self, capacity: u64) -> Result<(), Error> {
        let committing = self.acquire_committing().await?;
        {
            let full_written_to = |state: &State<D::File>| state.segments.full_written_to();
            let mut state = self.between_writes_if(&committing, full_written_to).await?;
            let block_size = self.block_size as u64;
            ensure!(capacity >= block_size, "a capacity of {capacity} is less than a block");
            state.space.check_capacity(capacity)?;
            let committed = crate::upload::blocking(|| {
                state.failing(|state| {
                    state.space.set_capacity(capacity);
                    // cladefs: clamp any active grant ceiling to the shrunk capacity and release
                    // excess grant pledge immediately (board 14982, hotbed review 253).
                    if let Some(granted) = state.granted.as_mut() {
                        granted.ceiling = granted.ceiling.min(capacity);
                    }
                    Self::regrant(state);
                    state.uncommitted.take_capacity();
                    let epoch = state.epoch + 1;
                    state.trim_kept(epoch);
                    let (changed, next_sequence) = ((None, Some(capacity)), state.next_sequence);
                    let records = state.segments.record(
                        epoch,
                        &[],
                        changed,
                        &state.extents,
                        next_sequence,
                    )?;
                    self.committed(state, epoch, records, None)
                })
            });
            committed.context("committing the capacity")?;
        }
        drop(committing);
        self.flush().await
    }

    /// cladefs: the bytes of its write-ahead log not yet acknowledged in the bucket, those the open
    /// segment's commits sealed included: what the uploader's lag bounds (TASK-165.9). Reads the
    /// lock-free snapshot updated on every state lock release so `/metrics` scrapes and lag checks
    /// never block behind commits holding `LocalCell::state` (board 7416).
    pub fn wal_bytes(&self) -> Result<u64, Error> {
        let bytes = self.snapshot.wal_bytes.load(std::sync::atomic::Ordering::Acquire);
        self.snapshot.check_whole()?;
        Ok(bytes)
    }

    /// The root as of the last commit: empty if none set one.
    pub fn root(&self) -> Result<Vec<u8>, Error> {
        Ok(self.state()?.root.clone())
    }

    pub fn info(&self) -> Result<Info, Error> {
        Ok(self.state()?.info())
    }

    /// cladefs: the cell's own segments in the bucket that are sparse, but those `pinned` says a
    /// kept state reads, most dead bytes first: what its writer relocates out of (doc-27,
    /// Choosing what to relocate).
    /// Their live bytes counted the first time it is asked, walking every extent the cell holds.
    pub fn sparse(&self, pinned: impl Fn(&str) -> bool) -> Result<Vec<Sparse>, Error> {
        Ok(self.state()?.extents.sparse(pinned))
    }

    /// cladefs: the cell's small non-sparse own segments eligible for coalescing once more than
    /// `SMALL_SEGMENT_THRESHOLD` unpinned small segments have accumulated (board 16875).
    pub fn coalescable_small(&self, pinned: impl Fn(&str) -> bool) -> Result<Vec<Sparse>, Error> {
        Ok(self.state()?.extents.coalescable_small(pinned))
    }

    /// cladefs: how many bytes a relocation now would take ([`LocalCell::relocate`]): what the open
    /// segment has room for, none while the guest has filled a segment since its last commit or a
    /// run of an extent it has open ends where a copy would go, as a relocation then relocates
    /// nothing: what a round reads no more than (the verifying review of d33a6c360).
    pub fn relocation_room(&self) -> Result<u64, Error> {
        let state = self.state()?;
        if state.segments.has_full() || self.run_goes_on(&state) {
            return Ok(0);
        }
        let open = state.segments.len(state.segments.open_segment());
        Ok(self.options.segment_limit().saturating_sub(open))
    }

    /// cladefs: the extents the cell holds in each of its segments in the bucket `keys` names,
    /// where they are, by offset: what its writer reads to relocate out of them (doc-27).
    pub fn held_in(
        &self,
        keys: &HashSet<String>,
    ) -> Result<HashMap<String, Vec<(ExtentId, Location)>>, Error> {
        Ok(self.state()?.extents.held_in(keys))
    }

    pub fn usage(&self) -> Result<Usage, Error> {
        let state = self.state()?;
        let segments = state.segments.usage();
        Ok(Usage {
            own_bytes: (state.extents.own())
                .filter(|(_, entry)| entry.data == Data::Own)
                .map(|(_, entry)| entry.len)
                .sum(),
            disk_bytes: segments.disk_bytes + state.own_files.bytes(),
            kept_bytes: state.kept.bytes(),
            ..segments
        })
    }

    /// `extent`'s length, and whether it is open (written since the last commit), if the cell
    /// holds it.
    pub fn extent(&self, extent: ExtentId) -> Result<Option<(u64, bool)>, Error> {
        let state = self.state()?;
        let life = state.life(extent);
        let open = matches!(life, Life::Open(_));
        Ok(life.held().map(|entry| (entry.len(), open)))
    }

    /// cladefs: whether an extent is open: written since the last commit, which seals it.
    pub fn has_open(&self) -> Result<bool, Error> {
        Ok(self.state()?.uncommitted.has_open())
    }

    /// cladefs: whether it is at rest: its guest changed nothing since its last commit, no extent
    /// open, nor a free uncommitted, which a version of it at rest would leave out (board 14745).
    pub fn at_rest(&self) -> Result<bool, Error> {
        Ok(self.state()?.uncommitted.is_quiet())
    }

    /// cladefs: whether its map of the extents the bucket holds of its cell, its bucket's layer, is
    /// `other`'s, shared, one map, not two alike (TASK-453).
    #[cfg(feature = "testing")]
    pub fn shares_extents_with<E: Dir>(&self, other: &LocalCell<E>) -> Result<bool, Error> {
        Ok(self.state()?.extents.shares_bucket_with(&other.state()?.extents))
    }

    /// The extents the cell holds, with their lengths, in order.
    pub fn extents(&self) -> Result<Vec<(ExtentId, u64)>, Error> {
        let state = self.state()?;
        let mut extents: Vec<_> = state.extents.lens().collect();
        extents.sort();
        Ok(extents)
    }

    /// All live extents of this cell with sequence number `>= since` (review 541 #3504, review 550
    /// #3554).
    pub fn live_extents_since(&self, since: u64) -> Result<Vec<ExtentId>, Error> {
        Ok(self.state()?.extents.live_since(since))
    }

    /// Up to `limit` sorted sequence numbers of live extents owned by this cell with
    /// `sequence >= since` (review 550 #3555).
    pub fn live_extents_since_page(&self, since: u64, limit: usize) -> Result<Vec<u64>, Error> {
        Ok(self.state()?.extents.live_since_page(since, limit))
    }

    /// Up to `max_segments` newest live remote segment keys of this cell whose live data ends
    /// within `max_segment_bytes` (capped by `max_total_bytes`), for cold-open hydration
    /// (board 16874).
    pub fn small_remote_segments(
        &self,
        max_segment_bytes: u64,
        max_segments: usize,
        max_total_bytes: u64,
    ) -> Result<Vec<(String, bool)>, Error> {
        Ok(self.state()?.extents.small_remote_segments(
            max_segment_bytes,
            max_segments,
            max_total_bytes,
        ))
    }

    /// The number of the last commit, read from the lock-free snapshot (board 7416, review 494
    /// #3103/#3104).
    pub fn last_commit(&self) -> Result<u64, Error> {
        let epoch = self.snapshot.epoch.load(std::sync::atomic::Ordering::Acquire);
        self.snapshot.check_whole()?;
        Ok(epoch)
    }
}

/// The bytes of an extent's data framed at once in its own file ([`LocalCell::write_own`],
/// [`LocalCell::seal_own`]).
pub(crate) const OWN_CHUNK: u64 = 16 * extent_frame::PART;

/// Removes the files of extents stored on their own of `cell`'s in `dir` that neither `extents`
/// holds nor a footer of its write-ahead log names, `named`: what commits that weren't durable
/// wrote, or that were to go once the commits that let them go were; and the raw files of extents
/// open, which no commit made durable refers to, and which are framed once sealed. Its write-ahead
/// log's recovery removed what of segments it holds not ([`crate::wal::recover`]).
fn remove_unheld<D: Dir>(
    dir: &D,
    cell: u64,
    extents: &Extents,
    named: &BTreeSet<ExtentId>,
) -> Result<(), Error> {
    let held = files_of(extents.own());
    for number in list_numbers(dir, &cell_dir(EXTENTS, cell))? {
        let extent = ExtentId::new(cell, number);
        if held.contains(&FileKey::Own(extent)) || named.contains(&extent) {
            continue;
        }
        let path = numbered_path(EXTENTS, cell, number);
        dir.remove(&path).with_context(|| format!("removing {path}"))?;
    }
    // Open-extent raw files carry an opening suffix (`<seq>-<opening>`) and never survive crash
    // recovery, so remove every entry in `open-extents/<cell>/` regardless of naming scheme.
    let open_dir = cell_dir(OPEN_EXTENTS, cell);
    for name in dir.list(&open_dir)? {
        let path = format!("{open_dir}/{name}");
        dir.remove(&path).with_context(|| format!("removing {path}"))?;
    }
    dir.barrier()?;
    Ok(())
}

// cladefs: commits only ordered are made durable before the cell goes, which would otherwise
// lose them though nothing crashed.
impl<D: Dir> Drop for LocalCell<D> {
    fn drop(&mut self) {
        // cladefs: its host dying, killed, as a simulated host is, nothing closes or waits: a
        // killed process drops its cells without flushing or running `close()` (doc-24,
        // board 16323). Matches `Uploader::drop` and `OpenCell::drop`.
        if self.incarnation.is_gone() {
            return;
        }
        // cladefs: dropped unclosed, closed here: at once, as a close that waits for nothing goes,
        // as one does where the cell's work runs on its caller's thread (madsim's); or waiting on
        // the dropping thread for what it waits on, an outermost entry's (board 2944).
        let mut closing = std::pin::pin!(self.close());
        let waker = std::task::Waker::noop();
        let closed = match closing.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
            std::task::Poll::Ready(closed) => closed,
            std::task::Poll::Pending => {
                crate::blocks!("a cell dropped unclosed, its close waiting");
                crate::sync::block_on(closing)
            }
        };
        if let Err(err) = closed {
            log::error!("extent store: making the last commits durable: {err:#}");
        }
        // cladefs: what it had open, uncommitted, no commit will seal (doc-22); clear only if
        // this cell still holds its directory claim so a closed cell dropped after reopen never
        // zeroes the reopened cell's open reserve (board 5442).
        let opened = self.opened.with(Mutex::lock);
        if opened.is_some()
            && let Some(footprint) = self.dir.footprint()
        {
            footprint.set_open(0);
        }
    }
}

/// cladefs: the bytes of `start..end` of an extent that `pieces` hold: what a write there writes
/// over, in segments (TASK-79.2, TASK-160.16).
pub(crate) fn covered(pieces: &[Piece], start: u64, end: u64) -> u64 {
    let spans = paint(pieces, start, end).into_iter();
    spans.filter(|(_, _, source)| source.is_some()).map(|(start, end, _)| end - start).sum()
}

/// A part of an extent: its start and end, and the segment and offset of its data, or `None` where
/// nothing was written.
type Span = (u64, u64, Option<(SegmentId, u64)>);

/// The parts of `start..end` of an extent that `pieces` hold, later pieces over earlier ones.
fn paint(pieces: &[Piece], start: u64, end: u64) -> Vec<Span> {
    let mut parts = if start < end { vec![(start, end, None)] } else { Vec::new() };
    for piece in pieces {
        let (from, to) =
            (piece.extent_offset.max(start), (piece.extent_offset + piece.len).min(end));
        if from >= to {
            continue;
        }
        let mut painted = Vec::with_capacity(parts.len() + 2);
        for (a, b, source) in parts {
            if b <= from || a >= to {
                painted.push((a, b, source));
                continue;
            }
            if a < from {
                painted.push((a, from, source));
            }
            let (s, e) = (a.max(from), b.min(to));
            painted.push((s, e, Some((piece.segment, piece.offset + (s - piece.extent_offset)))));
            if b > to {
                painted.push((to, b, source.map(|(number, at)| (number, at + (to - a)))));
            }
        }
        parts = painted;
    }
    // Neighbours whose data is contiguous are one part.
    let mut merged: Vec<Span> = Vec::with_capacity(parts.len());
    for (start, end, source) in parts {
        if let Some((last_start, last_end, last_source)) = merged.last_mut() {
            let contiguous = match (*last_source, source) {
                (None, None) => true,
                (Some((number, at)), Some(next)) => {
                    next == (number, at + (*last_end - *last_start))
                }
                _ => false,
            };
            if contiguous {
                *last_end = end;
                continue;
            }
        }
        merged.push((start, end, source));
    }
    merged
}

/// Writes encrypted zeros across whole-sector range `start..end` of an open `Packing::Own`
/// [`RawFile`] in bounded chunks so sparse gaps decrypt to exact zeros rather than ciphertext
/// garbage (board 15198).
fn write_encrypted_zeros<F: File>(file: &RawFile<F>, start: u64, end: u64) -> io::Result<()> {
    const ZERO_CHUNK: u64 = 256 * 1024;
    if start >= end {
        return Ok(());
    }
    let mut buf = Aligned::new((end - start).min(ZERO_CHUNK) as usize);
    let mut pos = start;
    while pos < end {
        let chunk = (end - pos).min(ZERO_CHUNK) as usize;
        let slice = &mut buf.as_mut_slice()[..chunk];
        slice.fill(0);
        file.write_at_in_place(slice, pos)?;
        pos += chunk as u64;
    }
    Ok(())
}

/// Test-only gates observing in-progress backing reads inside [`LocalCell::read_into_entry`]
/// (after `locate_entry` submission and before `read_parts` completion; review 393 finding 2376).
#[cfg(any(test, feature = "testing"))]
pub mod test_hooks {
    use super::ExtentId;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{LazyLock, Mutex, mpsc};

    type ReadGate = (mpsc::Sender<()>, mpsc::Receiver<()>);

    static READ_GATES: LazyLock<Mutex<HashMap<ExtentId, ReadGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static ACTIVE_READS: AtomicUsize = AtomicUsize::new(0);

    pub(super) struct ActiveReadGuard;
    impl ActiveReadGuard {
        pub(super) fn enter() -> Self {
            ACTIVE_READS.fetch_add(1, Ordering::AcqRel);
            Self
        }
    }
    impl Drop for ActiveReadGuard {
        fn drop(&mut self) {
            ACTIVE_READS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn active_reads() -> usize {
        ACTIVE_READS.load(Ordering::Acquire)
    }

    pub struct ClearReadGate(ExtentId);
    impl Drop for ClearReadGate {
        fn drop(&mut self) {
            READ_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub fn on_read(extent: ExtentId) -> (mpsc::Receiver<()>, mpsc::Sender<()>, ClearReadGate) {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        READ_GATES.lock().unwrap().insert(extent, (started_tx, release_rx));
        (started_rx, release_tx, ClearReadGate(extent))
    }

    pub(super) fn take_read_gate(extent: ExtentId) -> Option<ReadGate> {
        READ_GATES.lock().unwrap().remove(&extent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "shuttle"))]
    #[test]
    fn failed_relocation_does_not_complete_a_part_for_looking_ahead() {
        let _scenario = fail::FailScenario::setup();
        let description = Description {
            block_size: 4096,
            capacity: 2 * extent_frame::PART,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell =
            LocalCell::create(crate::MemDir::new(), description, Options::default()).unwrap();
        let mut state = cell.lock();
        fail::cfg("relocate::write", "1*return").unwrap();
        let error = cell
            .copy_relocated(&mut state, &Aligned::new(extent_frame::PART as usize))
            .unwrap_err();
        assert_eq!(error.to_string(), "failpoint relocate::write");
        assert!(state.segments.take_seeing().is_empty());
    }

    /// The cell's own tests under Shuttle (the `shuttle` feature), which only they can run:
    /// `cargo nextest run -p local_cell --features shuttle --lib shuttle_tests::`.
    #[cfg(feature = "shuttle")]
    mod shuttle_tests {
        use super::*;

        /// cladefs: a segment a commit closes while the host refuses threads is framed on the
        /// committing thread, rather than panic, as `thread::spawn` does, through the locks the
        /// commit holds, which every later call would find poisoned: the commit goes on, and its
        /// flush, which syncs on its own thread too, and the cell's next commits; and the cell,
        /// opened again, holds what they committed (TASK-79.80). Under Shuttle, the only build in
        /// which a test can have the host refuse threads (`refuse_threads`), on random schedules:
        /// Shuttle's PCT scheduler fails a test that exercises no concurrency, as this one, its
        /// segment framed on the committing thread, does not.
        #[test]
        fn a_host_refusing_threads_frames_on_the_committing_thread() {
            let mut config = shuttle::Config::new();
            config.stack_size = 4 << 20;
            let scheduler = shuttle::scheduler::RandomScheduler::new(10);
            shuttle::Runner::new(scheduler, config).run(|| {
                let dir = crate::MemDir::new();
                let description = Description {
                    block_size: 4096,
                    capacity: 1 << 20,
                    cell: bucket_cell::layout::test_cell(1),
                };
                let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
                let extent = |sequence| ExtentId::new(1, sequence);
                shuttle::future::block_on(cell.write(extent(0), 0, &[1; 4096])).unwrap();
                cell.close_segment().unwrap();
                crate::sync::refuse_threads(true);
                let committed = shuttle::future::block_on(cell.commit(None));
                crate::sync::refuse_threads(false);
                committed.unwrap();
                let framed = dir.list(&cell_dir(crate::layout::SEGMENTS, 1)).unwrap();
                assert_eq!(framed, ["0000000000000"]);
                shuttle::future::block_on(cell.write(extent(1), 0, &[2; 4096])).unwrap();
                shuttle::future::block_on(cell.commit(None)).unwrap();
                drop(cell);

                let cell = LocalCell::open(dir, Options::default()).unwrap();
                let mut data = [0; 4096];
                for (sequence, byte) in [(0, 1), (1, 2)] {
                    cell.read(extent(sequence), 0, &mut data).unwrap();
                    assert_eq!(data, [byte; 4096], "extent {sequence}");
                }
            });
        }
    }

    /// cladefs: the cell's futures are `Send`, as the daemon's tasks awaiting them are, which tokio
    /// moves between its threads (board 2944): a guard of the cell's lock held across an await
    /// makes one not, as `close`'s and `wait_framed`'s were. Made, never polled.
    #[test]
    fn the_cells_futures_are_send() {
        fn send<T: Send>(_: T) {}
        let description = Description {
            block_size: 4096,
            capacity: 1 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell =
            LocalCell::create(crate::MemDir::new(), description, Options::default()).unwrap();
        let extent = ExtentId::new(1, 1);
        send(cell.begin_write(extent, 0, 4096));
        send(cell.write(extent, 0, &[1; 4096]));
        send(cell.write_with(extent, 0, 4096, 4096, |_, _| {}));
        send(cell.wait_until_writes_resume());
        send(cell.commit(None));
        send(cell.commit_ordered(None));
        send(cell.commit_version(NewVersion { id: 1, keep_last: None }, true));
        send(cell.set_capacity(2 << 20));
        send(cell.flush());
        send(cell.close_now());
        send(cell.close_now_unless_filling());
        send(cell.close_for_upload(true));
        send(cell.wait_framed());
        send(cell.wait_looked_ahead());
        send(cell.wait_idle());
        send(cell.closed(1));
        send(cell.acknowledged(0));
        send(cell.checkpoint(true));
        send(cell.close());
    }

    /// cladefs: a count drifted from what it counts, as a change that missed it leaves it, is found
    /// as the state is next let go, by any call: here the bytes its extents hold (TASK-160.16).
    #[tokio::test(flavor = "multi_thread")]
    #[should_panic(expected = "the bytes the extents hold")]
    async fn audits_find_counts_drifted() {
        let description = Description {
            block_size: 4096,
            capacity: 1 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell =
            LocalCell::create(crate::MemDir::new(), description, Options::default()).unwrap();
        cell.write(ExtentId::new(1, 1), 0, &[1; 4096]).await.unwrap();
        cell.state.with(Mutex::lock).space.grew(4096, true);
        cell.last_commit().unwrap();
    }

    /// cladefs: and here how many extents it holds: one counted that no map holds (TASK-454).
    #[tokio::test(flavor = "multi_thread")]
    #[should_panic(expected = "their counts")]
    async fn audits_find_extent_counts_drifted() {
        let description = Description {
            block_size: 4096,
            capacity: 1 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell =
            LocalCell::create(crate::MemDir::new(), description, Options::default()).unwrap();
        cell.write(ExtentId::new(1, 1), 0, &[1; 4096]).await.unwrap();
        cell.state.with(Mutex::lock).space.entered(true);
        cell.last_commit().unwrap();
    }

    #[test]
    fn painting() {
        let piece = |segment, offset, extent_offset, len| Piece {
            segment: SegmentId { cell: 1, number: segment },
            offset,
            extent_offset,
            len,
        };
        let at = |segment, offset| Some((SegmentId { cell: 1, number: segment }, offset));
        // Nothing written.
        assert_eq!(paint(&[], 0, 8), vec![(0, 8, None)]);
        // A piece in the middle, and one over its end.
        let pieces = [piece(1, 100, 2, 4), piece(2, 200, 5, 2)];
        assert_eq!(
            paint(&pieces, 0, 8),
            vec![(0, 2, None), (2, 5, at(1, 100)), (5, 7, at(2, 200)), (7, 8, None)]
        );
        // A later piece within an earlier one splits it.
        let pieces = [piece(1, 100, 0, 8), piece(2, 200, 3, 2)];
        assert_eq!(
            paint(&pieces, 1, 7),
            vec![(1, 3, at(1, 101)), (3, 5, at(2, 200)), (5, 7, at(1, 105))]
        );
    }

    /// Minimal `Dir` wrapper for injecting transient OS errors on specific operations in unit
    /// tests (board 15015, review 245).
    #[cfg(not(feature = "shuttle"))]
    #[derive(Clone)]
    struct TransientDir {
        inner: crate::MemDir,
        fail_create: Arc<std::sync::Mutex<Option<(String, i32)>>>,
        fail_link: Arc<std::sync::Mutex<Option<(String, i32)>>>,
        fail_sync_dir: Arc<std::sync::atomic::AtomicI32>,
    }

    #[cfg(not(feature = "shuttle"))]
    impl TransientDir {
        fn new(inner: crate::MemDir) -> Self {
            Self {
                inner,
                fail_create: Arc::new(std::sync::Mutex::new(None)),
                fail_link: Arc::new(std::sync::Mutex::new(None)),
                fail_sync_dir: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            }
        }
    }

    #[cfg(not(feature = "shuttle"))]
    impl Dir for TransientDir {
        type File = crate::MemFile;

        fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
            if let Some((needle, code)) = self.fail_create.lock().unwrap().as_ref()
                && path.contains(needle.as_str())
            {
                return Err(io::Error::from_raw_os_error(*code));
            }
            self.inner.create(path, data)
        }

        fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
            self.inner.open(path, data)
        }

        fn remove(&self, path: &str) -> io::Result<()> {
            self.inner.remove(path)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            if let Some((needle, code)) = self.fail_create.lock().unwrap().as_ref()
                && to.contains(needle.as_str())
            {
                return Err(io::Error::from_raw_os_error(*code));
            }
            self.inner.rename(from, to)
        }

        fn link(&self, from: &str, to: &str) -> io::Result<()> {
            if let Some((needle, code)) = self.fail_link.lock().unwrap().as_ref()
                && to.contains(needle.as_str())
            {
                return Err(io::Error::from_raw_os_error(*code));
            }
            self.inner.link(from, to)
        }

        fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
            self.inner.replace(path, bytes)
        }

        fn create_dir(&self, path: &str) -> io::Result<()> {
            self.inner.create_dir(path)
        }

        fn list(&self, path: &str) -> io::Result<Vec<String>> {
            self.inner.list(path)
        }

        fn sync_dir(&self, path: &str) -> io::Result<()> {
            let code = self.fail_sync_dir.load(std::sync::atomic::Ordering::Acquire);
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code));
            }
            self.inner.sync_dir(path)
        }

        fn barrier(&self) -> io::Result<()> {
            self.inner.barrier()
        }
    }

    /// Review 245 (finding 1302): failing `seal_open` on a second large extent after sealing the
    /// first leaves the first cleanly re-framable when overwritten before the retry commits.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn partial_seal_reframes_overwritten_large_extent() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 16 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let options = Options { large_extent: 8192, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext_a = ExtentId::new(1, 1);
        let ext_b = ExtentId::new(1, 2);

        // Pseudo-random incompressible bytes so `seal_own` exercises the in-place path.
        let random_bytes = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = vec![0u8; len];
            for byte in &mut out {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            out
        };
        let data_a = random_bytes(0x1234_5678_9abc_def0, 8192);
        let data_b = random_bytes(0xfedc_ba98_7654_3211, 8192);
        cell.write(ext_a, 0, &data_a).await.unwrap();
        cell.write(ext_b, 0, &data_b).await.unwrap();

        // Fail sealing extent B via transient ENOSPC on link (in-place) and create (copy).
        *dir.fail_link.lock().unwrap() = Some((extent_path(ext_b), libc::ENOSPC));
        *dir.fail_create.lock().unwrap() = Some((extent_path(ext_b), libc::ENOSPC));
        assert!(cell.commit(None).await.is_err());

        // Overwrite extent A with new incompressible bytes before retrying.
        let data_a2 = random_bytes(0xdead_beef_cafe_babe, 8192);
        cell.write(ext_a, 0, &data_a2).await.unwrap();

        // Clear fault, retry commit, close and reopen: reopened cell must validate and return A2.
        *dir.fail_link.lock().unwrap() = None;
        *dir.fail_create.lock().unwrap() = None;
        cell.commit(None).await.unwrap();
        cell.close().await.unwrap();

        let reopened = LocalCell::open(dir.inner, options).unwrap();
        let mut got_a = vec![0u8; 8192];
        let mut got_b = vec![0u8; 8192];
        reopened.read(ext_a, 0, &mut got_a).unwrap();
        reopened.read(ext_b, 0, &mut got_b).unwrap();
        assert_eq!(got_a, data_a2);
        assert_eq!(got_b, data_b);
    }

    /// Review 245 (finding 1303): a closed cell whose final flush failed transiently must not
    /// replay the stale batch when dropped after the directory is reopened.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn failed_close_does_not_replay_flush_on_drop_after_reopen() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 4 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
        cell.write(ExtentId::new(1, 1), 0, &[1; 4096]).await.unwrap();
        // Close segment 0 with commit 1 so commit 2 goes into segment 1 (whose log is uncreated).
        cell.close_segment().unwrap();
        cell.commit(Some(b"committed-1")).await.unwrap();

        // Order a second commit on segment 1, then fail creating its log on close transiently.
        cell.write(ExtentId::new(1, 2), 0, &[2; 4096]).await.unwrap();
        cell.commit_ordered(Some(b"lost-on-close")).await.unwrap();
        let next_log = log_path(SegmentId { cell: 1, number: 1 });
        *dir.fail_create.lock().unwrap() = Some((next_log, libc::ENOSPC));
        assert!(cell.close().await.is_err());

        // Clear fault, reopen the directory, write a fresh commit, then drop the old closed cell.
        *dir.fail_create.lock().unwrap() = None;
        let reopened = LocalCell::open(dir.clone(), Options::default()).unwrap();
        assert_eq!(reopened.root().unwrap(), b"committed-1");
        reopened.write(ExtentId::new(1, 3), 0, &[3; 4096]).await.unwrap();
        reopened.commit(Some(b"reopened-2")).await.unwrap();
        drop(cell);
        reopened.close().await.unwrap();

        // Reopen again and confirm the old cell's Drop did not clobber the reopened cell's WAL.
        let verified = LocalCell::open(dir.inner, Options::default()).unwrap();
        assert_eq!(verified.root().unwrap(), b"reopened-2");
        let mut buf = [0u8; 4096];
        verified.read(ExtentId::new(1, 3), 0, &mut buf).unwrap();
        assert_eq!(buf, [3; 4096]);
    }

    /// Review 245 (finding 1316): prolonged flush errors bound `durability`'s backlog instead of
    /// ordering unbounded epochs on repeated commits.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn commit_bounds_flush_backlog_during_prolonged_enospc() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 4 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
        dir.fail_sync_dir.store(libc::ENOSPC, std::sync::atomic::Ordering::Release);

        cell.write(ExtentId::new(1, 1), 0, &[7; 4096]).await.unwrap();
        assert!(cell.commit(Some(b"first")).await.is_err());
        let first_epoch = cell.last_commit().unwrap();
        for _ in 0..5 {
            assert!(cell.commit(Some(b"later")).await.is_err());
        }
        // No additional epochs were ordered while the failed batch awaited retry.
        assert_eq!(cell.last_commit().unwrap(), first_epoch);

        dir.fail_sync_dir.store(0, std::sync::atomic::Ordering::Release);
        cell.commit(Some(b"recovered")).await.unwrap();
        assert_eq!(cell.root().unwrap(), b"recovered");
        cell.close().await.unwrap();
    }

    /// Review 245 (finding 1310): a transient rotation error creating the next raw segment during
    /// `commit_version` leaves the cell untouched and healthy.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn version_cut_recovers_from_transient_rotation_error() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 4 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
        cell.write(ExtentId::new(1, 1), 0, &[9; 4096]).await.unwrap();
        cell.commit(Some(b"v1")).await.unwrap();

        let next_open = open_segment_path(SegmentId { cell: 1, number: 1 });
        *dir.fail_create.lock().unwrap() = Some((next_open, libc::EMFILE));
        assert!(cell.commit_version(NewVersion { id: 1, keep_last: None }, true).await.is_err());

        // Clear fault: both ordinary commits and the version cut succeed on the same cell.
        *dir.fail_create.lock().unwrap() = None;
        cell.commit_version(NewVersion { id: 1, keep_last: None }, true).await.unwrap();
        cell.write(ExtentId::new(1, 2), 0, &[4; 4096]).await.unwrap();
        cell.commit(Some(b"v2")).await.unwrap();
        cell.close().await.unwrap();
    }

    /// Review 250 (finding 1336): after a failed close discards an undurable batch, a later
    /// `flush()` must return `Err` rather than false `Ok(())`.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn flush_after_failed_close_returns_error() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 4 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
        cell.write(ExtentId::new(1, 1), 0, &[1; 4096]).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit(Some(b"c1")).await.unwrap();

        cell.write(ExtentId::new(1, 2), 0, &[2; 4096]).await.unwrap();
        cell.commit_ordered(Some(b"c2-lost")).await.unwrap();
        let next_log = log_path(SegmentId { cell: 1, number: 1 });
        *dir.fail_create.lock().unwrap() = Some((next_log, libc::ENOSPC));
        assert!(cell.close().await.is_err());

        *dir.fail_create.lock().unwrap() = None;
        assert!(cell.flush().await.is_err());
    }

    /// Review 250 (finding 1337): an aborted in-place seal followed by a sparse extension of the
    /// first extent must not expose framing tail bytes in the sparse gap.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn partial_seal_sparse_extension_does_not_expose_framing_tail() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 16 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let options = Options { large_extent: 8192, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext_a = ExtentId::new(1, 1);
        let ext_b = ExtentId::new(1, 2);

        let random_bytes = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = vec![0u8; len];
            for byte in &mut out {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            out
        };
        let data_a = random_bytes(0x1111_2222_3333_4444, 8192);
        let data_b = random_bytes(0x5555_6666_7777_8888, 8192);
        cell.write(ext_a, 0, &data_a).await.unwrap();
        cell.write(ext_b, 0, &data_b).await.unwrap();

        // Fail sealing extent B in phase 2 (after extent A's tail was written and linked).
        *dir.fail_link.lock().unwrap() = Some((extent_path(ext_b), libc::ENOSPC));
        assert!(cell.commit(None).await.is_err());

        // Clear fault and sparsely extend extent A starting one block past its former end (8192).
        *dir.fail_link.lock().unwrap() = None;
        let tail_block = random_bytes(0x9999_aaaa_bbbb_cccc, 4096);
        cell.write(ext_a, 12288, &tail_block).await.unwrap();
        cell.commit(None).await.unwrap();
        cell.close().await.unwrap();

        let reopened = LocalCell::open(dir.inner, options).unwrap();
        let mut gap = vec![0xffu8; 4096];
        reopened.read(ext_a, 8192, &mut gap).unwrap();
        assert_eq!(gap, vec![0u8; 4096], "sparse gap must contain zeros, not old framing tail");
        let mut got_tail = vec![0u8; 4096];
        reopened.read(ext_a, 12288, &mut got_tail).unwrap();
        assert_eq!(got_tail, tail_block);
    }

    /// Review 250 (finding 1341): consolidating a small extent with overwritten blocks before a
    /// later extent fails sealing preserves `Uncommitted` overwrite accounting and `State::audit`.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn partial_seal_piece_consolidation_keeps_overwrite_audit_valid() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 16 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let options = Options { large_extent: 8192, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let small = ExtentId::new(1, 1);
        let large = ExtentId::new(1, 2);

        // Two writes to the same block of `small` create `open.overwritten == 4096`.
        cell.write(small, 0, &[1u8; 4096]).await.unwrap();
        cell.write(small, 0, &[2u8; 4096]).await.unwrap();
        cell.write(large, 0, &[3u8; 8192]).await.unwrap();

        *dir.fail_create.lock().unwrap() = Some((extent_path(large), libc::ENOSPC));
        *dir.fail_link.lock().unwrap() = Some((extent_path(large), libc::ENOSPC));
        // Must not panic in `State::audit` when `seal_open` fails after consolidating `small`.
        assert!(cell.commit(None).await.is_err());

        *dir.fail_create.lock().unwrap() = None;
        *dir.fail_link.lock().unwrap() = None;
        cell.commit(None).await.unwrap();
        let mut buf = [0u8; 4096];
        cell.read(small, 0, &mut buf).unwrap();
        assert_eq!(buf, [2u8; 4096]);
        cell.close().await.unwrap();
    }

    /// Review 255 (finding 1385): after an aborted phase-2 in-place seal, starting an extending
    /// write (which writes encrypted zeros over the dirty tail) and dropping it leaves the raw
    /// inode longer than `entry.len`; retrying the commit at the original length must seal by copy
    /// so the framing trailer sits at exact EOF and passes `read_object` / reopen validation.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn aborted_in_place_seal_followed_by_dropped_extension_seals_cleanly() {
        let dir = TransientDir::new(crate::MemDir::new());
        let description = Description {
            block_size: 4096,
            capacity: 16 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let options = Options { large_extent: 8192, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext_a = ExtentId::new(1, 1);
        let ext_b = ExtentId::new(1, 2);

        let random_bytes = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = vec![0u8; len];
            for byte in &mut out {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            out
        };
        let data_a = random_bytes(0xaaaa_bbbb_cccc_dddd, 8192);
        let data_b = random_bytes(0x1234_5678_9abc_def0, 8192);
        cell.write(ext_a, 0, &data_a).await.unwrap();
        cell.write(ext_b, 0, &data_b).await.unwrap();

        *dir.fail_link.lock().unwrap() = Some((extent_path(ext_b), libc::ENOSPC));
        assert!(cell.commit(None).await.is_err());
        *dir.fail_link.lock().unwrap() = None;

        // Begin an extending write (which zeroes the dirty tail past 8192) and drop it without
        // finishing, leaving `ext_a` at length 8192 but its raw inode at 12288.
        let dropped = cell.begin_write(ext_a, 12288, 4096).await.unwrap();
        drop(dropped);

        // Retry commit at original length 8192: must produce a valid framed file with exact EOF.
        cell.commit(None).await.unwrap();
        let file = dir.inner.open(&extent_path(ext_a), true).unwrap();
        crate::framed::read_object(&file).expect("framed file must pass trailer/CRC validation");
        cell.close().await.unwrap();

        let reopened = LocalCell::open(dir.inner, options).unwrap();
        let mut got = vec![0u8; 8192];
        reopened.read(ext_a, 0, &mut got).unwrap();
        assert_eq!(got, data_a);
    }

    /// Freeing an open large `Packing::Own` extent pushes its fixed `open_extent_path(extent)`
    /// into `state.unreferenced.doomed`. Because the extent was never sealed, it is not marked
    /// spent, so reopening the same `ExtentId` before that `doomed` entry is flushed calls
    /// `create_raw` at the exact same path without cancelling the pending unlink. When the prior
    /// commit's `flush()` runs, `self.remove(pending.doomed)` unlinks the live reopened raw file
    /// out from under the open extent, causing the subsequent `commit()` (`seal_own` ->
    /// `link_fresh_own`) to fail with non-transient `ENOENT` and permanently fail the cell.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn flush_of_prior_free_must_not_unlink_reopened_own_extent_raw_file() {
        let dir = crate::MemDir::new();
        let description = Description {
            block_size: 4096,
            capacity: 16 << 20,
            cell: bucket_cell::layout::test_cell(1),
        };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext = ExtentId::new(1, 1);

        let random_bytes = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = vec![0u8; len];
            for byte in &mut out {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            out
        };
        let data1 = random_bytes(0x1122_3344_5566_7788, 8192);
        let data2 = random_bytes(0x99aa_bbcc_ddee_ff01, 8192);

        // 1. Open `ext` as a large `Packing::Own` raw file at `open_extent_path(ext)`.
        cell.write(ext, 0, &data1).await.unwrap();
        // 2. Free the unsealed extent -> queues `open_extent_path(ext)` in `unreferenced.doomed`.
        cell.free(ext).unwrap();
        // 3. Ordered commit moves `doomed` into `self.durability` (not yet flushed).
        cell.commit_ordered(None).await.unwrap();
        // 4. Reopen the same `ExtentId` as a large `Packing::Own` raw file -> `create_raw`
        //    unlinks the old file and creates a brand-new live file at `open_extent_path(ext)`.
        cell.write(ext, 0, &data2).await.unwrap();
        // 5. Flushing commit 1 executes `self.remove(pending.doomed)` and unlinks the NEW live
        //    `open_extent_path(ext)`!
        cell.flush().await.unwrap();
        // 6. Committing the reopened extent must succeed (and not poison the cell with ENOENT).
        cell.commit(None).await.expect(
            "commit of reopened Packing::Own extent must succeed after flushing prior free",
        );

        let mut got = vec![0u8; data2.len()];
        cell.read(ext, 0, &mut got).unwrap();
        assert_eq!(got, data2);
        cell.close().await.unwrap();
    }

    /// Board 15198: sparse writes to an open `Packing::Own` `RawFile` must initialize unwritten
    /// gap sectors with encrypted zeros so reads return exact zeros both before and after sealing
    /// and reopening.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn sparse_packing_own_unwritten_gaps_read_as_zeros_before_and_after_seal() {
        let dir = crate::MemDir::new();
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext = ExtentId::new(cell_id.id, 1);

        // 1. First write opens `Packing::Own` sparsely at offset 8192 (leaving 0..8192 unwritten).
        let first = vec![0xA5u8; 4096];
        cell.write(ext, 8192, &first).await.unwrap();
        // 2. Second write extends sparsely at offset 24576 (leaving 12288..24576 unwritten).
        let second = vec![0x5Au8; 4096];
        cell.write(ext, 24576, &second).await.unwrap();

        let mut expected = vec![0u8; 28672];
        expected[8192..12288].copy_from_slice(&first);
        expected[24576..28672].copy_from_slice(&second);

        // Pre-seal read must see exact zeros across every unwritten gap sector.
        let mut pre_seal = vec![0xFFu8; expected.len()];
        cell.read(ext, 0, &mut pre_seal).unwrap();
        assert_eq!(pre_seal, expected, "pre-seal read of sparse Packing::Own extent");

        // Post-seal read must also see exact zeros across every unwritten gap sector.
        cell.commit(None).await.unwrap();
        let mut post_seal = vec![0xFFu8; expected.len()];
        cell.read(ext, 0, &mut post_seal).unwrap();
        assert_eq!(post_seal, expected, "post-seal read of sparse Packing::Own extent");
        cell.close().await.unwrap();

        // Reopen from disk and verify framed own-extent still reads exact zeros in all gaps.
        let reopened = LocalCell::open(dir, options).unwrap();
        let mut after_reopen = vec![0xFFu8; expected.len()];
        reopened.read(ext, 0, &mut after_reopen).unwrap();
        assert_eq!(after_reopen, expected, "post-reopen read of sparse Packing::Own extent");
        reopened.close().await.unwrap();
    }

    /// Review 352 #2070: abandoning a `Write` that wrote nonzero bytes into a sparse hole of an
    /// open `Packing::Own` extent must not expose those bytes before commit, after commit, or
    /// after reopen.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn abandoned_write_into_sparse_own_hole_reads_as_zeros_before_and_after_seal() {
        let dir = crate::MemDir::new();
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();
        let ext = ExtentId::new(cell_id.id, 1);

        // 1. Finish a sparse own-extent write at offset 8192 (creating an 8192-byte sparse hole).
        let tail = vec![0xA5u8; 4096];
        cell.write(ext, 8192, &tail).await.unwrap();

        // 2. Start a write covering `0..8192`, write nonzero bytes into the first sector, then
        //    drop the `Write` handle without calling `finish` (abandoned write).
        {
            let write = cell.begin_write(ext, 0, 8192).await.unwrap();
            let abandoned = vec![0xCCu8; 4096];
            write.file.write_at(&abandoned, write.offset).unwrap();
            drop(write);
        }

        let mut expected = vec![0u8; 12288];
        expected[8192..12288].copy_from_slice(&tail);

        // Pre-seal read must see exact zeros across `0..8192`.
        let mut pre_seal = vec![0xFFu8; expected.len()];
        cell.read(ext, 0, &mut pre_seal).unwrap();
        assert_eq!(pre_seal, expected, "pre-seal read exposed abandoned bytes in sparse hole");

        // Post-seal and post-reopen reads must also see exact zeros across `0..8192`.
        cell.commit(None).await.unwrap();
        let mut post_seal = vec![0xFFu8; expected.len()];
        cell.read(ext, 0, &mut post_seal).unwrap();
        assert_eq!(post_seal, expected, "post-seal read exposed abandoned bytes in sparse hole");
        cell.close().await.unwrap();

        let reopened = LocalCell::open(dir, options).unwrap();
        let mut after_reopen = vec![0xFFu8; expected.len()];
        reopened.read(ext, 0, &mut after_reopen).unwrap();
        assert_eq!(
            after_reopen, expected,
            "post-reopen read exposed abandoned bytes in sparse hole"
        );
        reopened.close().await.unwrap();
    }

    /// Review 353 #2075: locating a read over an encrypted-zero sparse hole of an open
    /// `Packing::Own` extent must emit `Located::Zeros` (backed by logical `written` coverage) so
    /// a read that pauses between `locate` and `read_parts` cannot observe bytes written and
    /// abandoned into that hole in the meantime.
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn pending_sparse_read_ignores_concurrent_abandoned_write_into_hole() {
        let dir = crate::MemDir::new();
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = LocalCell::create(dir, description, options).unwrap();
        let ext = ExtentId::new(cell_id.id, 1);

        let tail = vec![0xA5u8; 4096];
        cell.write(ext, 8192, &tail).await.unwrap();

        // Locate the read covering the hole + tail and pause before `read_parts`.
        let parts = cell.locate(ext, 0, 12288).unwrap();
        assert!(
            matches!(parts.first(), Some(Located::Zeros(8192))),
            "logical sparse hole must locate as Located::Zeros"
        );

        // Concurrently write nonzero bytes into the hole and abandon the write.
        {
            let write = cell.begin_write(ext, 0, 8192).await.unwrap();
            write.file.write_at(&vec![0xCCu8; 4096], write.offset).unwrap();
        }

        // Resuming the paused read must still return zeros across `0..8192`.
        let mut expected = vec![0u8; 12288];
        expected[8192..12288].copy_from_slice(&tail);
        let mut out = vec![0xFFu8; expected.len()];
        cell.read_parts(&parts, &mut out).unwrap();
        assert_eq!(out, expected, "paused sparse read observed abandoned bytes");
        cell.close().await.unwrap();
    }

    /// Review 353 #2076: concurrent overlapping writes to the same range of an open `Packing::Own`
    /// extent serialize while disjoint ranges continue in parallel (sequential overwrite-and-abandon
    /// on already-written `Packing::Own` sectors is tracked in board 15552).
    #[cfg(not(feature = "shuttle"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn overlapping_own_writes_serialize_until_first_completes() {
        let dir = crate::MemDir::new();
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = Arc::new(LocalCell::create(dir, description, options).unwrap());
        let ext = ExtentId::new(cell_id.id, 1);

        // Open `ext` as `Packing::Own` with a sparse hole `0..8192`.
        cell.write(ext, 8192, &vec![0xA5u8; 4096]).await.unwrap();

        let first = cell.begin_write(ext, 0, 4096).await.unwrap();
        // Overlapping write into `0..4096` must be held back, while disjoint `4096..8192` proceeds.
        assert!(
            cell.try_begin_write(ext, 0, 4096).unwrap().is_none(),
            "overlapping in-flight own write must serialize"
        );
        let disjoint = cell.try_begin_write(ext, 4096, 4096).unwrap();
        assert!(disjoint.is_some(), "disjoint in-flight own write must not block");

        let cell2 = Arc::clone(&cell);
        let waiter = tokio::spawn(async move {
            let second = cell2.begin_write(ext, 0, 4096).await.unwrap();
            second.write(&vec![0xBBu8; 4096], 0).unwrap();
            second.finish();
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "second overlapping writer must wait for first");

        first.write(&vec![0xAAu8; 4096], 0).unwrap();
        first.finish();
        // `waiter` wakes promptly even while `disjoint` is still in flight.
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("overlapping writer timed out after first finished")
            .unwrap();
        drop(disjoint);

        let mut got = vec![0u8; 4096];
        cell.read(ext, 0, &mut got).unwrap();
        assert_eq!(got, vec![0xBBu8; 4096]);
        cell.close().await.unwrap();
    }

    /// Review 388 #2347, review 390 #2370: `Recovering::open` rejects both per-segment queued byte
    /// overflow (`segments.len(seg) + own > u64::MAX`) and aggregate WAL queue byte overflow across
    /// individually representable segments, even when `Contents::validate()` and `Holding::try_of()`
    /// both succeed.
    #[test]
    fn recovering_open_rejects_per_segment_and_aggregate_wal_queue_byte_overflow() {
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let encrypting = bucket_cell::testing::encrypting(cell_id);

        // 1. Per-segment charge overflow: frame `data_len` (4096 unreferenced bytes) + `own`
        //    (`u64::MAX`) overflows `u64`, while `Contents::validate()` sees `u64::MAX` and
        //    `Holding::try_of()` sees 0 live extents (extent 1 is freed in the same footer).
        {
            let dir = crate::MemDir::new();
            let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
            drop(cell);
            let seg0 = SegmentId { cell: cell_id.id, number: 0 };
            let footer = bucket_cell::layout::Footer {
                cell: cell_id,
                segment: 0,
                epoch: 1,
                contents: bucket_cell::layout::Contents {
                    commits: vec![bucket_cell::layout::tag(1, 1)],
                    own: vec![(1, u64::MAX)],
                    frees: vec![ExtentId::new(cell_id.id, 1)],
                    ..bucket_cell::layout::Contents::default()
                },
            };
            let framed =
                bucket_cell::layout::Segment { data: vec![0u8; 4096], footer }.encode(encrypting);
            let file = dir.create(&segment_path(seg0), true).unwrap();
            file.write_at(&framed, 0).unwrap();

            let err = LocalCell::open(dir, Options::default())
                .err()
                .expect("per-segment queued bytes overflow must fail Recovering::open");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("queued bytes overflow"),
                "expected per-segment queued bytes overflow error, got: {msg}"
            );
        }

        // 2. Aggregate queue byte overflow: two segments whose own charges individually fit
        //    (`u64::MAX / 2 + 1` each, freed in-place so `Holding::try_of()` sees 0 live extents)
        //    overflow `queued_total` across the WAL queue.
        {
            let dir = crate::MemDir::new();
            let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();
            drop(cell);
            let half_plus = (u64::MAX / 2) + 1;
            for (seg_num, seq, commit_epoch) in [(0u64, 1u64, 1u64), (1u64, 2u64, 2u64)] {
                let seg = SegmentId { cell: cell_id.id, number: seg_num };
                let footer = bucket_cell::layout::Footer {
                    cell: cell_id,
                    segment: seg_num,
                    epoch: 1,
                    contents: bucket_cell::layout::Contents {
                        commits: vec![bucket_cell::layout::tag(1, commit_epoch)],
                        own: vec![(seq, half_plus)],
                        frees: vec![ExtentId::new(cell_id.id, seq)],
                        ..bucket_cell::layout::Contents::default()
                    },
                };
                let framed =
                    bucket_cell::layout::Segment { data: Vec::new(), footer }.encode(encrypting);
                let file = dir.create(&segment_path(seg), true).unwrap();
                file.write_at(&framed, 0).unwrap();
            }

            let err = LocalCell::open(dir, Options::default())
                .err()
                .expect("aggregate WAL queue bytes overflow must fail Recovering::open");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("queued bytes total overflow"),
                "expected aggregate queued bytes total overflow error, got: {msg}"
            );
        }
    }

    /// Board 15552: abandoning an overwrite of an already-written `Packing::Own` sector must
    /// leave the previously finished bytes intact before commit, after commit, and after reopen.
    /// Finished overwrites (including partial overlap and extension) merge cleanly at commit and
    /// freeing an open `Packing::Own` extent with overlays releases its overlay pieces cleanly.
    #[tokio::test]
    async fn abandoned_overwrite_of_open_own_extent_preserves_finished_bytes() {
        let dir = crate::MemDir::new();
        let cell_id = bucket_cell::layout::test_cell(1);
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 4096, ..Options::default() };
        let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();

        // 1. Write A to an open `Packing::Own` extent, then start overwrite B, write B's bytes,
        //    and drop B without calling `finish()`. A must survive before commit, after commit,
        //    and after reopen.
        let ext_a = ExtentId::new(cell_id.id, 1);
        let data_a = vec![0xA1u8; 8192];
        cell.write(ext_a, 0, &data_a).await.unwrap();
        {
            let abandoned = cell.begin_write(ext_a, 0, 4096).await.unwrap();
            abandoned.write(&vec![0xB2u8; 4096], 0).unwrap();
            drop(abandoned);
        }
        // Also abandon an overlapping write that would have extended `ext_a`.
        {
            let abandoned_ext = cell.begin_write(ext_a, 4096, 8192).await.unwrap();
            abandoned_ext.write(&vec![0xC3u8; 8192], 0).unwrap();
            drop(abandoned_ext);
        }
        let mut got = vec![0u8; 8192];
        cell.read(ext_a, 0, &mut got).unwrap();
        assert_eq!(got, data_a, "abandoned overwrite must not corrupt open Packing::Own data");

        // 2. Partial overwrite + extension that finishes, followed by another abandoned overwrite
        //    on the same range and a disjoint raw write past a hole.
        let ext_b = ExtentId::new(cell_id.id, 2);
        let base_b = vec![0x11u8; 8192];
        cell.write(ext_b, 0, &base_b).await.unwrap();
        let overlay_b = vec![0x22u8; 8192];
        cell.write(ext_b, 4096, &overlay_b).await.unwrap();
        {
            let abandoned = cell.begin_write(ext_b, 4096, 4096).await.unwrap();
            abandoned.write(&vec![0xFFu8; 4096], 0).unwrap();
            drop(abandoned);
        }
        let tail_b = vec![0x33u8; 4096];
        cell.write(ext_b, 16384, &tail_b).await.unwrap();
        let mut expected_b = vec![0u8; 20480];
        expected_b[0..4096].fill(0x11);
        expected_b[4096..12288].fill(0x22);
        // 12288..16384 is a sparse zero hole.
        expected_b[16384..20480].fill(0x33);
        let mut got_b = vec![0xEEu8; expected_b.len()];
        cell.read(ext_b, 0, &mut got_b).unwrap();
        assert_eq!(got_b, expected_b, "merged open Packing::Own + overlay read before commit");

        // 3. Open `Packing::Own` extent with finished overlays freed before commit.
        let ext_c = ExtentId::new(cell_id.id, 3);
        cell.write(ext_c, 0, &vec![0x44u8; 4096]).await.unwrap();
        cell.write(ext_c, 0, &vec![0x55u8; 4096]).await.unwrap();
        cell.free(ext_c).unwrap();

        cell.commit(None).await.unwrap();

        let mut got_a_sealed = vec![0u8; 8192];
        cell.read(ext_a, 0, &mut got_a_sealed).unwrap();
        assert_eq!(got_a_sealed, data_a, "sealed Packing::Own data after abandoned overwrite");
        let mut got_b_sealed = vec![0u8; expected_b.len()];
        cell.read(ext_b, 0, &mut got_b_sealed).unwrap();
        assert_eq!(got_b_sealed, expected_b, "sealed merged Packing::Own + overlay data");
        cell.close().await.unwrap();

        // Reopen and re-verify both sealed own extents from disk.
        let reopened = LocalCell::open(dir, options).unwrap();
        let mut got_a_reopen = vec![0u8; 8192];
        reopened.read(ext_a, 0, &mut got_a_reopen).unwrap();
        assert_eq!(got_a_reopen, data_a, "reopened Packing::Own data after abandoned overwrite");
        let mut got_b_reopen = vec![0u8; expected_b.len()];
        reopened.read(ext_b, 0, &mut got_b_reopen).unwrap();
        assert_eq!(got_b_reopen, expected_b, "reopened merged Packing::Own + overlay data");
        reopened.close().await.unwrap();

        // 4. Review 394 #2394: concurrent disjoint overlays must reserve their waste at admission
        //    so two in-flight overlays cannot both spend the same remaining capacity allowance.
        {
            let dir = crate::MemDir::new();
            let capacity = 3 * 4096;
            let description = Description { block_size: 4096, capacity, cell: cell_id };
            let options = Options { large_extent: 4096, ..Options::default() };
            let cell = LocalCell::create(dir, description, options).unwrap();
            let ext = ExtentId::new(cell_id.id, 10);
            // Fill the full 3-sector capacity, then spend 2 sectors of overlay waste.
            cell.write(ext, 0, &vec![0x11u8; 3 * 4096]).await.unwrap();
            cell.write(ext, 0, &vec![0x22u8; 2 * 4096]).await.unwrap();
            // Only 1 sector of waste budget remains (2x capacity = 6 sectors; 3 held + 2 wasted).
            let w1 = cell.begin_write(ext, 0, 4096).await.unwrap();
            // Starting a second concurrent 1-sector disjoint overlay must be refused with NoSpace!
            let w2 = cell.begin_write(ext, 4096, 4096).await;
            assert!(
                w2.as_ref().is_err_and(|err| err.downcast_ref::<NoSpace>().is_some()),
                "review 394 #2394: second concurrent overlay must fail with NoSpace, got {:?}",
                w2.err()
            );
            w1.write(&vec![0x33u8; 4096], 0).unwrap();
            w1.finish();
            cell.close().await.unwrap();
        }

        // 5. Review 394 #2395: after an extending overlay on `Packing::Own`, a subsequent append
        //    must stay in segments rather than zero-filling the raw file across the overlay range
        //    past its admitted growth pledge.
        {
            let dir = crate::MemDir::new();
            let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
            let options = Options { large_extent: 4096, ..Options::default() };
            let cell = LocalCell::create(dir.clone(), description, options).unwrap();
            let ext = ExtentId::new(cell_id.id, 11);
            cell.write(ext, 0, &vec![0xAAu8; 4096]).await.unwrap();
            let raw_len = || dir.open(&open_extent_path(ext, 1), false).unwrap().size().unwrap();
            assert_eq!(raw_len(), 4096);
            // Extending overlay 0..64 KiB leaves raw file at 4 KiB.
            cell.write(ext, 0, &vec![0xBBu8; 64 * 1024]).await.unwrap();
            assert_eq!(raw_len(), 4096);
            // Appending 4 KiB at 64 KiB must NOT grow/zero-fill the raw file from 4 KiB to 68 KiB.
            cell.write(ext, 64 * 1024, &vec![0xCCu8; 4096]).await.unwrap();
            assert_eq!(
                raw_len(),
                4096,
                "review 394 #2395: append after extending overlay must not grow raw file"
            );
            let mut got = vec![0u8; 68 * 1024];
            cell.read(ext, 0, &mut got).unwrap();
            assert!(got[..64 * 1024].iter().all(|&b| b == 0xBB));
            assert!(got[64 * 1024..].iter().all(|&b| b == 0xCC));
            cell.commit(None).await.unwrap();
            let mut got_after = vec![0u8; 68 * 1024];
            cell.read(ext, 0, &mut got_after).unwrap();
            assert_eq!(got_after, got);
            cell.close().await.unwrap();
        }
    }

    /// Board 15661, hotbed review 428 #2675/#2676: `stage_capacity_growth` gives in-memory quota
    /// headroom so a full cell can write growth metadata/dirty data without prematurely persisting
    /// the new capacity, reverts cleanly on drop without a root commit, and atomically persists
    /// both the new root and new capacity in a single commit when a root-bearing commit runs.
    #[tokio::test]
    async fn staged_capacity_growth_provides_headroom_and_commits_atomically_with_root() {
        let cell_id = CellId { tenant: 7, id: 77 };
        let initial_cap = 3 * 4096u64;
        let grown_cap = 6 * 4096u64;
        let dir = crate::MemDir::new();
        let description = Description { block_size: 4096, capacity: initial_cap, cell: cell_id };
        let cell = LocalCell::create(dir.clone(), description, Options::default()).unwrap();

        let ext1 = ExtentId::new(cell_id.id, 1);
        let ext2 = ExtentId::new(cell_id.id, 2);
        cell.write(ext1, 0, &vec![0x11u8; initial_cap as usize]).await.unwrap();
        cell.commit(Some(b"root-v1")).await.unwrap();

        // Cell is 100% full: writing another block fails with NoSpace.
        let err = cell.write(ext2, 0, &vec![0x22u8; 4096]).await.unwrap_err();
        assert!(err.downcast_ref::<NoSpace>().is_some(), "expected NoSpace, got {err:#}");

        // Staging headroom allows writing past `initial_cap` while keeping `info().capacity` at
        // `initial_cap`, and dropping without a root commit reverts the headroom cleanly.
        let growth = cell.stage_capacity_growth(grown_cap).unwrap().expect("growth staged");
        assert_eq!(cell.info().unwrap().capacity, initial_cap);
        assert!(
            cell.stage_capacity_growth(grown_cap).is_err(),
            "concurrent staged growth must be rejected"
        );
        drop(growth);
        let err = cell.write(ext2, 0, &vec![0x22u8; 4096]).await.unwrap_err();
        assert!(err.downcast_ref::<NoSpace>().is_some(), "headroom must revert on drop");

        // Now stage growth, write a new extent past `initial_cap`, and verify an unrelated
        // `commit(Some(..))` is refused (hotbed review 429 #2689, review 432 #2702) so it can
        // neither publish `grown_cap` nor durably persist 16 KiB under a 12 KiB quota, while
        // `commit_ordered_with_capacity` + `flush` atomically persists both `root-v2` and
        // `grown_cap`.
        let growth = cell.stage_capacity_growth(grown_cap).unwrap().expect("growth staged");
        cell.write(ext2, 0, &vec![0x33u8; 4096]).await.unwrap();
        assert_eq!(cell.info().unwrap().capacity, initial_cap);
        let unrelated = cell.commit(Some(b"root-v1-unrelated")).await.unwrap_err();
        assert!(
            unrelated.downcast_ref::<TooSmall>().is_some(),
            "unrelated commit exceeding durable quota must fail with TooSmall, got {unrelated:#}"
        );
        assert_eq!(cell.info().unwrap().capacity, initial_cap);
        assert_eq!(cell.root().unwrap(), b"root-v1");
        cell.commit_ordered_with_capacity(Some(b"root-v2"), grown_cap).await.unwrap();
        cell.flush().await.unwrap();
        drop(growth);
        assert_eq!(cell.info().unwrap().capacity, grown_cap);
        assert_eq!(cell.root().unwrap(), b"root-v2");
        cell.close().await.unwrap();

        // Reopen and confirm both `root-v2` and `grown_cap` survived durably together.
        let reopened = LocalCell::open(dir, Options::default()).unwrap();
        assert_eq!(reopened.info().unwrap().capacity, grown_cap);
        assert_eq!(reopened.root().unwrap(), b"root-v2");
        reopened.close().await.unwrap();
    }

    /// Board 7416 (review 494 #3103/#3104): `cell()`, `wal_bytes()`, `granted()`, and
    /// `last_commit()` (scraped by `cladefsd` `/metrics` and `Uploader::status`) read lock-free
    /// fields/snapshots updated on every `Locked` release so scrapes never block while a commit
    /// holds `LocalCell::state` across slow disk I/O — including after a permanent cell failure.
    #[tokio::test]
    async fn wal_bytes_and_granted_do_not_block_on_state_lock() {
        let cell_id = CellId { tenant: 7, id: 7416 };
        let dir = crate::MemDir::new();
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let cell = LocalCell::create(dir, description, Options::default()).unwrap();

        let ext = ExtentId::new(cell_id.id, 1);
        cell.write(ext, 0, &vec![0xab; 8192]).await.unwrap();
        cell.commit(None).await.unwrap();
        cell.grant(64 * 1024).unwrap();
        assert_eq!(cell.cell(), cell_id);
        assert_eq!(cell.wal_bytes().unwrap(), 8192);
        assert_eq!(cell.granted().unwrap(), Some(64 * 1024));
        assert_eq!(cell.last_commit().unwrap(), 1);

        // Hold `LocalCell::state` on the current thread: if any of these attempted to lock
        // `self.state`, `SharedLock` would immediately panic/deadlock.
        let _guard = cell.lock();
        assert_eq!(cell.cell(), cell_id);
        assert_eq!(cell.wal_bytes().unwrap(), 8192);
        assert_eq!(cell.granted().unwrap(), Some(64 * 1024));
        assert_eq!(cell.last_commit().unwrap(), 1);
        drop(_guard);

        cell.grant(0).unwrap();
        assert_eq!(cell.granted().unwrap(), None);

        // After a permanent failure, readers still return the failure cause without locking state.
        {
            let mut state = cell.lock();
            state.fail(&anyhow::anyhow!("injected disk failure"));
        }
        let _guard = cell.lock();
        for err in [
            cell.wal_bytes().unwrap_err(),
            cell.granted().unwrap_err(),
            cell.last_commit().unwrap_err(),
        ] {
            let msg = format!("{err:#}");
            assert!(msg.contains("the extent store failed: injected disk failure"), "{msg}");
        }
        drop(_guard);
        cell.close().await.unwrap();
    }

    /// Review 899 #5283, #5284, #5304; Review 916 #5359: `record_wal_capture` captures extents
    /// across continued local segments, `peek_wal_captures_batch` is non-destructive until
    /// `discard_wal_captures_through`, and replaying `WalCommitPayload::Version` with a capacity
    /// change creates exactly one epoch.
    #[tokio::test]
    async fn wal_capture_includes_continued_segments_and_version_capacity_replays_one_epoch() {
        let cell_id = CellId { tenant: 7, id: 8990 };
        let dir = crate::MemDir::new();
        let description = Description { block_size: 4096, capacity: 4 << 20, cell: cell_id };
        // Small segment limit (`segment_size + max_extent = 64 KiB`, `large_extent = 64 KiB`) so
        // one multi-extent commit fills segment 1 before closing and places earlier runs in
        // `Contents::continued.extents`!
        let opts = Options {
            segment_size: 32 * 1024,
            max_extent: 32 * 1024,
            large_extent: 64 * 1024,
            ..Options::default()
        };
        let cell = LocalCell::create(dir, description, opts).unwrap();
        cell.enable_wal_capture();

        let ext1 = ExtentId::new(cell_id.id, 1);
        let ext2 = ExtentId::new(cell_id.id, 2);
        let ext3 = ExtentId::new(cell_id.id, 3);
        let ext4 = ExtentId::new(cell_id.id, 4);
        // Four 24 KiB extents (96 KiB > 64 KiB segment_limit) in one commit span 2 local segments!
        cell.write(ext1, 0, &vec![0x11; 24 * 1024]).await.unwrap();
        cell.write(ext2, 0, &vec![0x22; 24 * 1024]).await.unwrap();
        cell.write(ext3, 0, &vec![0x33; 24 * 1024]).await.unwrap();
        cell.write(ext4, 0, &vec![0x44; 24 * 1024]).await.unwrap();
        cell.commit(Some(b"multi-seg-root")).await.unwrap();

        let peek1 = cell.peek_wal_captures_batch(0, 1, 2 << 20);
        let peek2 = cell.peek_wal_captures_batch(0, 1, 2 << 20);
        assert_eq!(peek1.len(), 1, "peek_wal_captures_batch must be non-destructive");
        assert_eq!(peek2.len(), 1);
        let WalCaptureKind::Data { ref extents, .. } = peek1[0].kind else {
            panic!("expected Data capture, got {:?}", peek1[0].kind);
        };
        let captured_ids: Vec<ExtentId> = extents.iter().map(|&(id, _)| id).collect();
        for ext in [ext1, ext2, ext3, ext4] {
            assert!(
                captured_ids.contains(&ext),
                "continued/final segment extent {ext:?} missing: {captured_ids:?}"
            );
        }
        cell.discard_wal_captures_through(1);
        assert!(cell.peek_wal_captures_batch(0, 1, 2 << 20).is_empty());

        // Replay a Version payload carrying a capacity resize: must advance by EXACTLY one epoch!
        let before_epoch = cell.last_commit().unwrap();
        let after_epoch = cell
            .replay_wal_commit(&crate::posix_wal::WalCommitPayload::Version {
                cut: NewVersion { id: 77, keep_last: Some(2) },
                capacity: Some(8 << 20),
                next_sequence: 10,
            })
            .await
            .unwrap();
        assert_eq!(
            after_epoch,
            before_epoch + 1,
            "Version + capacity replay must commit in a single epoch"
        );
        assert_eq!(cell.description().capacity, 8 << 20);
        cell.close().await.unwrap();
    }

    /// Review 916 #5347: replaying a commit that frees an extent and writes an equal-sized
    /// replacement on a full cell at quota must apply frees before replacement writes.
    #[tokio::test]
    async fn wal_replay_applies_frees_before_replacement_writes_on_full_cell() {
        let cell_id = CellId { tenant: 7, id: 5347 };
        let dir = crate::MemDir::new();
        let capacity = 16 * 1024;
        let description = Description { block_size: 4096, capacity, cell: cell_id };
        let cell = LocalCell::create(dir, description, Options::default()).unwrap();

        let ext1 = ExtentId::new(cell_id.id, 1);
        let ext2 = ExtentId::new(cell_id.id, 2);
        // Fill the entire 16 KiB cell quota with ext1.
        cell.write(ext1, 0, &vec![0xAA; capacity as usize]).await.unwrap();
        cell.commit(Some(b"full-1")).await.unwrap();

        // Replay a Data commit that frees ext1 and replaces it with full-capacity ext2.
        let epoch = cell
            .replay_wal_commit(&crate::posix_wal::WalCommitPayload::Data {
                root: Some(b"full-2".to_vec()),
                extents: vec![(ext2, vec![0xBB; capacity as usize])],
                frees: vec![ext1],
                capacity: None,
                next_sequence: 3,
            })
            .await
            .expect("frees must be applied before replacement writes on a full cell");
        assert_eq!(epoch, 2);
        let mut got = vec![0u8; capacity as usize];
        cell.read(ext2, 0, &mut got).unwrap();
        assert_eq!(got, vec![0xBB; capacity as usize]);
        cell.close().await.unwrap();
    }

    /// Review 1019 #5626: direct coverage of `LocalCell::write_and_commit_ordered` across fresh
    /// multi-slice commits (`exact_plaintext == true`), already-open extents (`exact_plaintext ==
    /// false`), atomic capacity updates, transient `ENOSPC` write failure cleanup + retry, and
    /// concurrent writes (including `Packing::Own`) racing against the fused commit gate.
    #[tokio::test]
    async fn write_and_commit_ordered_handles_fresh_open_capacity_and_transient_errors() {
        use std::sync::atomic::{AtomicI32, Ordering};

        struct WriteFaultFile {
            inner: <crate::MemDir as Dir>::File,
            fail_write_at: Arc<AtomicI32>,
        }

        impl File for WriteFaultFile {
            fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
                self.inner.read_at(buf, offset)
            }
            fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
                let code = self.fail_write_at.load(Ordering::Acquire);
                if code != 0 {
                    return Err(io::Error::from_raw_os_error(code));
                }
                self.inner.write_at(buf, offset)
            }
            fn write_back(&self, offset: u64, len: u64) -> io::Result<()> {
                self.inner.write_back(offset, len)
            }
            fn write_behind(&self, offset: u64, len: u64) -> io::Result<()> {
                self.inner.write_behind(offset, len)
            }
            fn size(&self) -> io::Result<u64> {
                self.inner.size()
            }
            fn sync(&self) -> io::Result<()> {
                self.inner.sync()
            }
            fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
                self.inner.punch(offset, len)
            }
            fn truncate(&self, len: u64) -> io::Result<()> {
                self.inner.truncate(len)
            }
            fn allocated(&self) -> io::Result<u64> {
                self.inner.allocated()
            }
        }

        #[derive(Clone)]
        struct WriteFaultDir {
            inner: crate::MemDir,
            fail_write_at: Arc<AtomicI32>,
        }

        impl Dir for WriteFaultDir {
            type File = WriteFaultFile;

            fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
                Ok(WriteFaultFile {
                    inner: self.inner.create(path, data)?,
                    fail_write_at: Arc::clone(&self.fail_write_at),
                })
            }
            fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
                Ok(WriteFaultFile {
                    inner: self.inner.open(path, data)?,
                    fail_write_at: Arc::clone(&self.fail_write_at),
                })
            }
            fn remove(&self, path: &str) -> io::Result<()> {
                self.inner.remove(path)
            }
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                self.inner.rename(from, to)
            }
            fn link(&self, from: &str, to: &str) -> io::Result<()> {
                self.inner.link(from, to)
            }
            fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
                self.inner.replace(path, bytes)
            }
            fn create_dir(&self, path: &str) -> io::Result<()> {
                self.inner.create_dir(path)
            }
            fn list(&self, path: &str) -> io::Result<Vec<String>> {
                self.inner.list(path)
            }
            fn sync_dir(&self, path: &str) -> io::Result<()> {
                self.inner.sync_dir(path)
            }
            fn barrier(&self) -> io::Result<()> {
                self.inner.barrier()
            }
        }

        let cell_id = CellId { tenant: 9, id: 5626 };
        let fail_write_at = Arc::new(AtomicI32::new(0));
        let dir = WriteFaultDir {
            inner: crate::MemDir::new(),
            fail_write_at: Arc::clone(&fail_write_at),
        };
        let description = Description { block_size: 4096, capacity: 1 << 20, cell: cell_id };
        let options = Options { large_extent: 8192, ..Options::default() };
        let cell = Arc::new(LocalCell::create(dir, description, options).unwrap());

        // 1. Fresh multi-slice write + commit reports `exact_plaintext == true`.
        let e1 = ExtentId::new(cell_id.id, 1);
        let a = vec![0x11u8; 4096];
        let b = vec![0x22u8; 4096];
        let res1 = cell.write_and_commit_ordered(e1, &[&a, &b], Some(b"r1"), None).await.unwrap();
        assert_eq!(res1.epoch, 1);
        assert!(res1.exact_plaintext);
        let mut got = vec![0u8; 8192];
        cell.read(e1, 0, &mut got).unwrap();
        assert_eq!(&got[..4096], &a[..]);
        assert_eq!(&got[4096..], &b[..]);
        assert_eq!(cell.root().unwrap(), b"r1");

        // 2. Writing to an already-open extent reports `exact_plaintext == false` and seals both
        //    the prior write and the fused overwrite.
        let e2 = ExtentId::new(cell_id.id, 2);
        cell.write(e2, 4096, &vec![0x33u8; 4096]).await.unwrap();
        let c = vec![0x44u8; 4096];
        let res2 =
            cell.write_and_commit_ordered(e2, &[&c], Some(b"r2"), Some(2 << 20)).await.unwrap();
        assert_eq!(res2.epoch, 2);
        assert!(!res2.exact_plaintext);
        assert_eq!(cell.description().capacity, 2 << 20);
        cell.read(e2, 0, &mut got).unwrap();
        assert_eq!(&got[..4096], &c[..]);
        assert_eq!(&got[4096..], &vec![0x33u8; 4096][..]);

        // 3. Transient ENOSPC in `write_in_place` abandons the write, cleans up the empty
        //    `Packing::Segment` opening, leaves the cell healthy, and allows immediate retry.
        let e3 = ExtentId::new(cell_id.id, 3);
        let d = vec![0x55u8; 4096];
        fail_write_at.store(libc::ENOSPC, Ordering::Release);
        let (phase, err) = cell
            .write_and_commit_ordered(e3, &[&d], Some(b"r3"), None)
            .await
            .expect_err("injected ENOSPC must fail write_and_commit_ordered");
        assert_eq!(phase, WriteCommitPhase::Write);
        assert!(
            err.chain().any(|cause| cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.raw_os_error() == Some(libc::ENOSPC))),
            "expected ENOSPC, got {err:#}"
        );
        assert!(!cell.has_open().unwrap(), "abandoned fresh segment opening must be removed");
        assert_eq!(cell.last_commit().unwrap(), 2);

        fail_write_at.store(0, Ordering::Release);
        let res3 = cell.write_and_commit_ordered(e3, &[&d], Some(b"r3"), None).await.unwrap();
        assert_eq!(res3.epoch, 3);
        assert!(res3.exact_plaintext);
        let mut got4 = vec![0u8; 4096];
        cell.read(e3, 0, &mut got4).unwrap();
        assert_eq!(got4, d);

        // 4. Concurrent `Packing::Own` write + `free` racing with `write_and_commit_ordered`
        //    must serialize cleanly without deadlocking `gate` or `committing`.
        let e_own = ExtentId::new(cell_id.id, 4);
        let e_fused = ExtentId::new(cell_id.id, 5);
        let own_bytes = vec![0x66u8; 16384];
        let fused_bytes = vec![0x77u8; 4096];
        let c1 = Arc::clone(&cell);
        let c2 = Arc::clone(&cell);
        let own_copy = own_bytes.clone();
        let fused_copy = fused_bytes.clone();
        let (r_own, r_fused) = tokio::join!(
            async move {
                c1.write(e_own, 0, &own_copy).await.unwrap();
                c1.free(e1).unwrap();
            },
            async move {
                c2.write_and_commit_ordered(e_fused, &[&fused_copy], Some(b"r4"), None)
                    .await
                    .unwrap()
            }
        );
        let _ = r_own;
        assert!(r_fused.epoch >= 4);
        // Commit any remaining write/free from the concurrent task and verify integrity.
        cell.commit(Some(b"r5")).await.unwrap();
        let mut got_own = vec![0u8; 16384];
        cell.read(e_own, 0, &mut got_own).unwrap();
        assert_eq!(got_own, own_bytes);
        cell.read(e_fused, 0, &mut got4).unwrap();
        assert_eq!(got4, fused_bytes);
        assert_eq!(cell.extent(e1).unwrap(), None);

        cell.close().await.unwrap();
    }
}
