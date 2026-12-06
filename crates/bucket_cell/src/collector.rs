// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The collector (`cladefs-gc`): the only thing that deletes.
//!
//! cladefs: it collects a cell at a time (doc-7, Garbage collection; TASK-395): a pass over a cell
//! takes the cell's collector lease, lists the cell's prefix, and reads and deletes what is there
//! alone, beside passes over other cells, which it neither fences nor waits for. Everything it
//! decides by is under the cell's prefix: its cells' objects, its lease, and the references of
//! forks of its cells in other cells ([`layout::reference`]). What its cells inherited from other
//! cells it reads there, and never deletes: those cells keep it, by the references of the forks
//! that inherited it. A sweep over every cell is a pass over each: one after another
//! ([`Collector::collect`]), or many at once, by processes any number of them ([`crate::sweep`]);
//! the cells are found by delimiter listings, a page at a time, listing none of their objects
//! ([`crate::cell::listed`]).
//!
//! cladefs: a pass holds its cell by the cell's lease (`<C>gc/lease`, [`passed::CollectorLease`],
//! TASK-395.5) for as long as its collector's [`Holding`] says, renewing it as it goes and letting
//! it go as it ends: another pass, of this process or another, finds the cell held and leaves it,
//! as it leaves one whose last pass ended since its sweep began, without waiting ([`Error::Left`]).
//! A pass of a process gone holds its cell until its lease expires: the next sweep after that
//! takes it, fencing it. The lease's time only spreads the work: a pass that takes a cell another
//! still works on fences it as before, and the one fenced deletes nothing.
//!
//! A pass takes its cell's lease, lists every object of the cell, and only then reads what
//! cells need. An object written after the listing is no candidate, which is what makes reading
//! the cells' states after it safe: what a state names was either listed, and is seen as
//! needed, or not, and is left.
//!
//! The live cells are those whose records are not deleted, and the children of forks in live
//! cells' states, of the cell, which get their records only once their forks are acknowledged.
//! What they need is what recovering them reads, the objects holding the extents their states
//! name, and each one's segments past its end, which may
//! be uploaded and not yet in it. Segments go only once a checkpoint covers them, so that a reader
//! that finds one missing knows, from the checkpoints, whether it is the cell's end.
//!
//! cladefs: a fork of the cell to a child in another cell is kept by the origin: the
//! parent's whole state at the end of the segment it was forked at, the objects holding the
//! extents it names, and what recovering it reads
//! (TASK-395.4). It is kept while a reference names it, whatever the child frees of it since: the
//! collector is conservative, reclaiming late rather than reading other cells to find what their
//! cells still hold. An origin shared by many references, a version cloned many times, is
//! recovered once. The references are listed after the states, by their origins' prefixes
//! ([`referenced`]). Forks in the live
//! cells' states to other cells keep their origins too, as a fork's child may lack its
//! reference yet. A cell with no live cell and no reference is reclaimed whole, but its records
//! and its object; and its pass retires the references of its deleted children under their
//! parents' cells, computing them from the records' origins, never listing them: the one delete a
//! pass makes outside its cell. cladefs: its records and object go too, with its head and lease,
//! if every record of it is a deleted root's or clone's made, of an ID an allocator gave, which
//! no recorder makes again; and a clone's reference retires unmarked ([`Pass::removal`],
//! TASK-455).
//!
//! A fork of a version is its child's record alone (doc-20): its child names what the version
//! names, and a pass that read the version dropped lists the records after that, and so finds
//! every child whose fork can succeed ([`lifecycle::fork_version`]). A child still being made of a
//! version dropped the pass gives up on, first ([`abandon`]): nothing relies on it, and it may name
//! what is gone, which would stop this pass and every other.
//!
//! A state read names no fork deleted before it, a writer's checkpoint dropping those, and the
//! fork's record and its children's may have come after the pass listed the records. So it lists
//! them again after it read the states, and recovers what it finds, again while a state it read
//! may have dropped a fork: while it recovers a cell with a checkpoint of its own. A record made
//! after that names what the pass kept, or what it never listed: what a fork after a state read
//! inherited, that state holds, or a later object; and a fork before it that state names.
//!
//! cladefs: it compacts nothing, and holds no key (doc-27): writers relocate out of their cells'
//! sparse segments themselves, in commits of their own, and what a pass keeps and deletes it
//! decides by metadata alone, authenticated, not encrypted.
//!
//! A pass reads records and recovers cells many at once, and deletes objects in batches where the
//! backend deletes so (TASK-395.5); what forks inherited together, their parent's state where they
//! were forked, it reads once and takes once for them all; and a pass reads a record again only
//! once it changed ([`Collector`], TASK-92.7).
//!
//! cladefs: a pass records in its cell's lease, as it ends, what the next pass goes by
//! ([`crate::passed`], TASK-395.6, TASK-395.8): the digest of its listing of the cell, and what the
//! cell takes, by kind. A pass whose listing is the one recorded decides what the recorded pass
//! did, everything it decides by being under the cell's prefix: it recovers nothing, and deletes
//! nothing ([`Collector::collect_cell`]). An idle cell costs a pass its lease's read and one
//! listing, a look that writes nothing (TASK-455).
//!
//! cladefs: a cell holding the moves the collector made in formats before 28 is refused
//! ([`Error::Format`], [`Kind::Former`]): nothing of this format reads them.
//!
//! cladefs: a dry run deletes nothing (TASK-264): it ([`Collector::dry_run_cell`]) writes nothing
//! at all, the lease neither, and says what a pass would delete, and what references it would
//! retire. The mark-only passes that wrote what they would delete to the bucket, which every
//! reader of a cell watched, went pre-production (board 10545): a dry run's logs say as much,
//! touching neither the bucket nor its readers' path.

use crate::bucket::{self, Bucket, Meta};
use crate::gc_metrics::{CellSample, ObjectSample, Observer};
use crate::layout::Head;
use crate::layout::{self, CellId, Kind, Origin};
use crate::passed::{self, CollectorLease, LeaseTaking, Listed, Passed, Usage};
use crate::record::Made;
use crate::recovery::{self, Checkpoints};
use crate::{Error, Left, lifecycle, rules};
use futures::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How many cells a pass recovers at once, and how many origins' states.
#[cfg(not(target_arch = "wasm32"))]
const RECOVERIES_AT_ONCE: usize = 16;
#[cfg(target_arch = "wasm32")]
const RECOVERIES_AT_ONCE: usize = 1;

/// cladefs: how a collector's passes hold their cells (TASK-395.5): the default holds none, its
/// passes taking their cells whatever another holds, but a pass holding it for a time, as the
/// tests' and the simulation's race, the later fencing the earlier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// How long a pass holds its cell, in milliseconds by the backend's clock, from when it takes
    /// the lease or last renews it, which it does between its steps; 0: not at all (its lease's
    /// `until` 0), a pass after it taking the cell at once. Long enough for the longest step of a
    /// pass over the largest cell: one that takes longer is taken from, fenced, and deletes
    /// nothing.
    pub lease: u64,
    /// When its sweep began, by the backend's clock, if it is a sweep's: a pass leaves its cell to
    /// another's that ended since ([`crate::Left::Swept`]), so that processes sweeping at once
    /// split the cells rather than go over each other's again.
    pub since: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The objects of the cell it deleted.
    pub deleted: usize,
    /// cladefs: the references of the cell's deleted children it retired, under their parents'
    /// cells (TASK-395.4), once, whether there or not, as it can't tell without listing other
    /// cells; and those of its own it deleted, marked, written again since their retirements
    /// (TASK-395.13).
    pub retired: usize,
    /// cladefs: the bytes of what it deleted, as listed (TASK-395.5).
    pub deleted_bytes: u64,
    /// cladefs: the passes that skipped their cells, each unchanged since its last pass
    /// (TASK-395.6).
    pub skipped: usize,
    /// cladefs: the cells it removed whole, dead, their objects counted in `deleted` (TASK-455).
    pub removed: usize,
    /// cladefs: the cells it left as a take of them was mid-way, the record's epoch past the newest
    /// state's (doc-33, rule `states_trusted`), deleting nothing of them: a late state of the writer
    /// taken over may be newer than what its taker carries. Their listings recorded, a pass skips
    /// them until they change: the taker's first state lands, or another take.
    pub taking: usize,
}

impl std::ops::AddAssign for Report {
    fn add_assign(&mut self, other: Self) {
        self.deleted += other.deleted;
        self.retired += other.retired;
        self.deleted_bytes += other.deleted_bytes;
        self.skipped += other.skipped;
        self.removed += other.removed;
        self.taking += other.taking;
    }
}

/// cladefs: what a sweep's passes may delete together (board 8529): so many objects, and so many
/// bytes of them as listed, each bounded or not. A pass takes from it what it is about to delete,
/// all of it or none, before it deletes any of it ([`Collector::budget`]): the objects of its cell
/// and their bytes, its dead cell's head if it removes it, and the references it retires, of no
/// bytes; not its own lease, nor what moves rather than goes: the references a mirror it resumes
/// copies to another bucket before it retires them, and the copies elsewhere of those it retires
/// (`mirror::Here::retire`), counted once as the references they are. Once one take is refused, every take after it is, so that what a sweep
/// deletes stays within its bounds whatever its passes find doomed: a bug, a bucket listing short.
/// A pass refused deletes nothing, as one fenced deletes nothing, and records nothing new: late,
/// never wrong, the next sweep's pass decides anew.
#[derive(Debug)]
pub struct Budget {
    left: std::sync::Mutex<Spending>,
}

/// What a [`Budget`] has left, and the takes it refused.
#[derive(Debug)]
struct Spending {
    objects: Option<u64>,
    bytes: Option<u64>,
    refused: usize,
}

impl Budget {
    /// One of `objects` objects and `bytes` bytes at most, each unbounded if none.
    pub fn new(objects: Option<u64>, bytes: Option<u64>) -> Self {
        Self { left: std::sync::Mutex::new(Spending { objects, bytes, refused: 0 }) }
    }

    /// Takes `objects` objects of `bytes` bytes, if it has them left and refused no take before:
    /// whether it did. Nothing it always gives.
    fn take(&self, objects: u64, bytes: u64) -> bool {
        if objects == 0 && bytes == 0 {
            return true;
        }
        let mut left = self.left.lock().unwrap();
        let fits = |left: Option<u64>, wanted: u64| left.is_none_or(|left| wanted <= left);
        if left.refused == 0 && fits(left.objects, objects) && fits(left.bytes, bytes) {
            left.objects = left.objects.map(|left| left - objects);
            left.bytes = left.bytes.map(|left| left - bytes);
            return true;
        }
        left.refused += 1;
        false
    }

    /// The takes it refused: the passes that left what they would delete to a later sweep.
    pub fn refused(&self) -> usize {
        self.left.lock().unwrap().refused
    }
}

/// cladefs: the format of a host-shared fast WAL stream, as its objects' magic says (board 16490):
/// `fast wal` v2 (`CFWAL002`, the streams of buckets at `storage` 5) or v3 (`CFWAL003`, at 6,
/// every record MAC'd under the stream's key K, doc-33). The collector holds no stream's key, so
/// that what tells them apart, and every field it reads of either, is unauthenticated: it picks
/// how a stream is swept, never whether a stream some cell needs may go (see
/// [`Collector::sweep_shared_fast_wal`]).
#[cfg(feature = "full")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharedFormat {
    V2,
    V3,
}

#[cfg(feature = "full")]
impl SharedFormat {
    /// Its segments' header: magic, version, and length (v3's ending in a MAC, unread here). Both
    /// put magic, version, incarnation, stream epoch, segment and flags at the same offsets.
    const fn header(self) -> (&'static [u8; 8], u32, u64) {
        match self {
            Self::V2 => (b"CFWAL002", 2, 40),
            Self::V3 => (b"CFWAL003", 3, 56),
        }
    }

    /// The length of its tombstones (`CFTX`, `CFTT`): each shorter than its header, so that no
    /// writer's append lands on one.
    const fn tombstone_len(self) -> u64 {
        match self {
            Self::V2 => 24,
            Self::V3 => 48,
        }
    }

    /// The length of its fence record (`CFWX`), magic included.
    const fn fence_len(self) -> u64 {
        match self {
            Self::V2 => 48,
            Self::V3 => 44,
        }
    }

    /// The length of its rolled marker (`CFWS`), magic included.
    const fn rolled_len(self) -> u64 {
        match self {
            Self::V2 => 36,
            Self::V3 => 28,
        }
    }
}

/// Inspection result of the highest segment of a shared fast WAL stream (review 649 `#4056`,
/// `#4057`; review 658 `#4147`, `#4148`, `#4154`; board 16490), of either format.
#[cfg(feature = "full")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharedWalTail {
    /// Already a `CFTX` empty-fence tombstone (24 bytes of v2, 48 of v3), retained to block late
    /// `offset=0` appends.
    EmptyFence,
    /// A data segment ending in a terminal `CFWX` fence record. Of v2, it may be compacted in place
    /// to a 24-byte `CFTX` once no live cold head names the stream; of v3, whose `CFTX` the
    /// collector cannot MAC, it stays as it is, the stream's barrier.
    FencedData { by_epoch: u64 },
    /// A closed rolled segment (`CFWS` footer or `CFTT` tombstone). Of v2, if unreferenced, GC can
    /// non-destructively fence the stream by creating `CFTX` at `max_seg + 1` (`#4147`).
    Rolled,
    /// An open data segment. Of v2, if unreferenced, GC can non-destructively fence it by appending
    /// an offset-checked 48-byte `CFWX` at `meta.size`, then re-verifying cold heads (`#4147`,
    /// `#4154`).
    Open,
    /// Corrupt, unrecognized, or oversized: leave untouched.
    Invalid,
}

#[cfg(feature = "full")]
struct SharedStreamCandidate {
    host_incarnation: u64,
    stream_epoch: u64,
    stream_prefix: String,
    max_seg: u64,
    tail_meta: Meta,
    seg_count: usize,
    format: SharedFormat,
    tail: SharedWalTail,
    /// Whether a newer stream epoch of its host incarnation was listed before the cells' states
    /// were read: its host's driver moved on from it for good (board 16490).
    superseded: bool,
}

#[cfg(feature = "full")]
impl SharedStreamCandidate {
    /// How a sweep may reclaim it, if no trusted state names it (board 16490): v2's by its own
    /// fence (`#4147`), v3's, whose records the collector cannot write, by what already bars its
    /// host from it, observed before the states are read.
    fn sweep(&self) -> Option<SharedSweep> {
        match (self.format, self.tail) {
            (_, SharedWalTail::Invalid) => None,
            (SharedFormat::V2, SharedWalTail::EmptyFence) if self.seg_count <= 1 => None,
            (SharedFormat::V2, _) => Some(SharedSweep::Fenced),
            (SharedFormat::V3, _) if self.superseded => Some(SharedSweep::Whole),
            (SharedFormat::V3, SharedWalTail::EmptyFence | SharedWalTail::FencedData { .. })
                if self.seg_count > 1 =>
            {
                Some(SharedSweep::BelowFence)
            }
            (SharedFormat::V3, _) => None,
        }
    }
}

/// How a sweep reclaims a shared stream no trusted state names (board 16490).
#[cfg(feature = "full")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharedSweep {
    /// v2: fenced by the collector if it is not yet (`#4147`), the segments before its tail
    /// deleted and a fenced data tail compacted to a 24-byte `CFTX` (`#4056`).
    Fenced,
    /// v3, superseded: every segment deleted, its host appending to it no more (TLA+:
    /// `sweepSupersededWhole`).
    Whole,
    /// v3, its host's newest stream, its tail a fence: the segments before the tail deleted, the
    /// tail kept, the barrier against its host's appending to it or creating it (TLA+:
    /// `sweepKeepsFence`).
    BelowFence,
}

/// The host-shared fast WAL streams of a fast bucket (`hosts/<incarnation>/wal/<stream>/`), a
/// stream at a time, each inspected by its highest segment ([`Collector::inspect_shared_wal_tail`])
/// and marked superseded once a newer stream epoch of its host incarnation is listed after it
/// (board 16490): the keys' fixed-width numbers list in their order, and a stream listed out of it
/// is marked superseded by none, which only keeps it. Bounded memory: a page of host prefixes, a
/// page of stream prefixes, and one stream held back until the next of its host shows.
#[cfg(feature = "full")]
struct SharedStreams<'a, F> {
    fast: &'a F,
    /// The current page of host prefixes, reversed, and where the next starts (`None` once none
    /// is left, `Some(None)` before the first).
    hosts: Vec<String>,
    host_after: Option<Option<String>>,
    /// The current host's `wal/` prefix, its current page of stream prefixes, reversed, and where
    /// the next starts, as for hosts.
    wal_prefix: Option<String>,
    streams: Vec<String>,
    stream_after: Option<Option<String>>,
    /// The current host's last stream listed, not yet given: whether it is superseded waits on
    /// the next.
    held: Option<SharedStreamCandidate>,
}

#[cfg(feature = "full")]
impl<'a, F: Bucket> SharedStreams<'a, F> {
    const PAGE_SIZE: usize = 256;

    fn new(fast: &'a F) -> Self {
        Self {
            fast,
            hosts: Vec::new(),
            host_after: Some(None),
            wal_prefix: None,
            streams: Vec::new(),
            stream_after: None,
            held: None,
        }
    }

    /// The next stream, if any is left.
    async fn next(&mut self) -> Result<Option<SharedStreamCandidate>, Error> {
        loop {
            match self.next_stream_prefix().await? {
                Some(prefix) => {
                    let Some(found) = self.stream(&prefix).await? else { continue };
                    let Some(mut held) = self.held.replace(found) else { continue };
                    if let Some(found) = &self.held
                        && found.host_incarnation == held.host_incarnation
                        && found.stream_epoch > held.stream_epoch
                    {
                        held.superseded = true;
                    }
                    return Ok(Some(held));
                }
                None => {
                    if let Some(held) = self.held.take() {
                        return Ok(Some(held));
                    }
                    if !self.next_host().await? {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Moves on to the next host prefix: false once none is left.
    async fn next_host(&mut self) -> Result<bool, Error> {
        loop {
            if let Some(host) = self.hosts.pop() {
                self.wal_prefix = Some(format!("{host}wal/"));
                self.streams.clear();
                self.stream_after = Some(None);
                return Ok(true);
            }
            let Some(after) = self.host_after.take() else { return Ok(false) };
            let page = bucket::list_delimited_page(
                self.fast,
                layout::SHARED_WAL_HOSTS_PREFIX,
                bucket::Page { after: after.as_deref(), max: Self::PAGE_SIZE },
            )
            .await?;
            self.hosts = page.prefixes.into_iter().rev().collect();
            self.host_after = page.next.map(Some);
        }
    }

    /// The current host's next stream prefix: none once its streams are done.
    async fn next_stream_prefix(&mut self) -> Result<Option<String>, Error> {
        loop {
            if let Some(stream) = self.streams.pop() {
                return Ok(Some(stream));
            }
            let (Some(wal_prefix), Some(after)) = (&self.wal_prefix, self.stream_after.take())
            else {
                return Ok(None);
            };
            let page = bucket::list_delimited_page(
                self.fast,
                wal_prefix,
                bucket::Page { after: after.as_deref(), max: Self::PAGE_SIZE },
            )
            .await?;
            self.streams = page.prefixes.into_iter().rev().collect();
            self.stream_after = page.next.map(Some);
        }
    }

    /// The stream under `stream_prefix`, by its segments listed and its highest inspected: none
    /// if it holds no shared WAL segment's key.
    async fn stream(&self, stream_prefix: &str) -> Result<Option<SharedStreamCandidate>, Error> {
        let mut seg_after: Option<String> = None;
        let mut stream_id: Option<(u64, u64)> = None;
        let mut max_seg: Option<(u64, Meta)> = None;
        let mut seg_count = 0usize;
        loop {
            let seg_page = bucket::list_delimited_page(
                self.fast,
                stream_prefix,
                bucket::Page { after: seg_after.as_deref(), max: Self::PAGE_SIZE },
            )
            .await?;
            for meta in seg_page.objects {
                if let Kind::SharedWal { host_incarnation, stream_epoch, segment } =
                    layout::kind(&meta.key)
                {
                    stream_id = Some((host_incarnation, stream_epoch));
                    seg_count = seg_count.saturating_add(1);
                    if max_seg.as_ref().is_none_or(|(best, _)| segment > *best) {
                        max_seg = Some((segment, meta));
                    }
                }
            }
            match seg_page.next {
                Some(next) => seg_after = Some(next),
                None => break,
            }
        }
        let (Some((host_incarnation, stream_epoch)), Some((tail_seg, tail_meta))) =
            (stream_id, max_seg)
        else {
            return Ok(None);
        };
        let (format, tail) = Collector::inspect_shared_wal_tail(
            self.fast,
            host_incarnation,
            stream_epoch,
            tail_seg,
            &tail_meta,
        )
        .await?;
        Ok(Some(SharedStreamCandidate {
            host_incarnation,
            stream_epoch,
            stream_prefix: stream_prefix.to_owned(),
            max_seg: tail_seg,
            tail_meta,
            seg_count,
            format,
            tail,
            superseded: false,
        }))
    }
}

/// The little-endian `u32` at `at` of `bytes`, if they hold one there.
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk::<4>().copied().map(u32::from_le_bytes)
}

/// The little-endian `u64` at `at` of `bytes`, if they hold one there.
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..)?.first_chunk::<8>().copied().map(u64::from_le_bytes)
}

/// Encodes a 24-byte v2 `CFTX` empty-fence tombstone matching `local_cell::fast_wal_shared`. Of v2
/// streams alone: a v3 stream's records are MAC'd under its key, and a v2 record in one would fail
/// every take of it as corruption (board 16490).
#[cfg(feature = "full")]
fn encode_shared_empty_fence(host_incarnation: u64, by_epoch: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(b"CFTX");
    out[4..8].copy_from_slice(&2u32.to_le_bytes());
    out[8..16].copy_from_slice(&host_incarnation.to_le_bytes());
    out[16..24].copy_from_slice(&by_epoch.max(1).to_le_bytes());
    out
}

/// Encodes a 48-byte non-destructive GC `CFWX` fence marker (`by_cell = (0, u64::MAX)`,
/// `by_epoch = 1`, `key_gen = 0`, `tag = [0; 16]`) appended at `meta.size` of an unreferenced open
/// v2 shared WAL segment to establish irreversible retirement without overwriting any data
/// (`#4147`). Because `identity::NONE` (`u64::MAX`) is never allocated to any real cell, v2
/// `decode_shared_segment` preserves every commit before the fence and recognizes
/// `ended_by_fence = true`. Of v2 streams alone, as [`encode_shared_empty_fence`].
#[cfg(feature = "full")]
fn encode_gc_shared_fence() -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..4].copy_from_slice(b"CFWX");
    out[4..12].copy_from_slice(&0u64.to_le_bytes()); // tenant = 0
    out[12..20].copy_from_slice(&u64::MAX.to_le_bytes()); // id = NONE
    out[20..28].copy_from_slice(&1u64.to_le_bytes()); // by_epoch = 1
    out[28..32].copy_from_slice(&0u32.to_le_bytes()); // key_gen = 0
    out
}

/// Validates a shared WAL segment header of `format` strictly without unchecked
/// indexing/arithmetic: magic, version, coordinates and flags (v3's MAC unread: no key).
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn validate_shared_wal_header(
    bytes: &[u8],
    format: SharedFormat,
    expected_host: u64,
    expected_stream: u64,
    expected_seg: u64,
) -> bool {
    let (magic, version, len) = format.header();
    if expected_host == 0 || expected_stream == 0 || (bytes.len() as u64) < len {
        return false;
    }
    bytes.get(0..8) == Some(magic.as_slice())
        && le_u32(bytes, 8) == Some(version)
        && le_u64(bytes, 12) == Some(expected_host)
        && le_u64(bytes, 20) == Some(expected_stream)
        && le_u64(bytes, 28) == Some(expected_seg)
        && le_u32(bytes, 36) == Some(0)
}

/// Parses a shared WAL tombstone of `format` strictly without unchecked indexing/arithmetic: of
/// v2 `magic, version, incarnation, value`; of v3 `magic, version, incarnation, stream epoch,
/// value, MAC` (the MAC unread: no key).
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_shared_wal_tombstone(
    bytes: &[u8],
    format: SharedFormat,
    expected_host: u64,
    expected_stream: u64,
    expected_seg: u64,
) -> SharedWalTail {
    let (_, version, _) = format.header();
    if expected_host == 0 || bytes.len() as u64 != format.tombstone_len() {
        return SharedWalTail::Invalid;
    }
    let (stream, value) = match format {
        SharedFormat::V2 => (Some(expected_stream), le_u64(bytes, 16)),
        SharedFormat::V3 => (le_u64(bytes, 16), le_u64(bytes, 24)),
    };
    let (Some(magic), Some(value)) = (bytes.get(0..4), value) else {
        return SharedWalTail::Invalid;
    };
    if le_u32(bytes, 4) != Some(version)
        || le_u64(bytes, 8) != Some(expected_host)
        || stream != Some(expected_stream)
    {
        return SharedWalTail::Invalid;
    }
    if magic == b"CFTX" && value != 0 {
        SharedWalTail::EmptyFence
    } else if magic == b"CFTT" && value == expected_seg {
        SharedWalTail::Rolled
    } else {
        SharedWalTail::Invalid
    }
}

/// Walks the outer framing of a shared WAL segment of `format` up to `SHARED_MAX_INSPECT_BYTES`
/// using a bounded 64 KiB read window, skipping entry ciphertexts without downloading them
/// (`#4148`, `#4154`): records end where their framing says, a terminal one (`CFWX`, `CFWS`) at the
/// object's end. No MAC is checked (no key): what it finds is what the bytes say, which a writer of
/// the stream, framing them so, never says otherwise of (a writer writes no `CFWX`, and after a
/// `CFWS` nothing).
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn walk_shared_wal_framing<F: Bucket>(
    fast: &F,
    key: &str,
    total_size: u64,
    format: SharedFormat,
    expected_host: u64,
    expected_stream: u64,
    expected_seg: u64,
) -> Result<SharedWalTail, Error> {
    const WINDOW_BYTES: u64 = 64 * 1024;
    const MAX_BATCH_ENTRIES: usize = 256;
    const MAX_RECORD_PAYLOAD: u64 = 256 << 20;
    /// v2: an entry's header before its ciphertext, and its tag after.
    const V2_ENTRY_HEADER_LEN: u64 = 64;
    const V2_TAG_LEN: u64 = 16;
    /// v3: a batch's directory entry (`tenant, cell, cell epoch, offset, length, tag`), the MAC
    /// after the directory, and an entry's bytes before its ciphertext (`generation, salt`).
    const V3_DIRECTORY_ENTRY_LEN: usize = 52;
    const V3_MAC_LEN: u64 = 16;
    const V3_ENTRY_PREFIX_LEN: u64 = 36;

    async fn read_window<F: Bucket>(
        fast: &F,
        key: &str,
        total_size: u64,
        win: &mut Vec<u8>,
        win_start: &mut u64,
        pos: u64,
        need: usize,
    ) -> Result<Option<Vec<u8>>, Error> {
        // A need past u64 is past the object's end, as one past `total_size` is: none.
        let Some(need_u64) = u64::try_from(need).ok() else { return Ok(None) };
        let Some(end) = pos.checked_add(need_u64) else { return Ok(None) };
        if end > total_size {
            return Ok(None);
        }
        let win_end = (*win_start).checked_add(win.len() as u64).unwrap_or(0);
        if pos < *win_start || end > win_end {
            let span = WINDOW_BYTES.max(need_u64);
            let fetch_end = pos.checked_add(span).unwrap_or(total_size).min(total_size);
            let fetched = match bucket::get_range(
                fast,
                key,
                bucket::ByteRange::Bounded(pos..fetch_end),
            )
            .await
            {
                Ok(Some(bytes)) => bytes,
                Ok(None) | Err(bucket::Unread::Past(_)) => return Ok(None),
                Err(bucket::Unread::Refused(refused)) => return Err(refused.into()),
            };
            *win_start = pos;
            *win = fetched;
        }
        let Some(local_u64) = pos.checked_sub(*win_start) else { return Ok(None) };
        let Ok(local) = usize::try_from(local_u64) else { return Ok(None) };
        let Some(local_end) = local.checked_add(need) else { return Ok(None) };
        Ok(win.get(local..local_end).map(|s| s.to_vec()))
    }

    let mut win: Vec<u8> = Vec::new();
    let mut win_start: u64 = 0;
    // Whatever is read past here, a field missing, a length overflowing or a record past the
    // object's end, is no segment a writer framed: `Invalid`.
    macro_rules! read {
        ($pos:expr, $need:expr) => {
            match read_window(fast, key, total_size, &mut win, &mut win_start, $pos, $need).await? {
                Some(bytes) => bytes,
                None => return Ok(SharedWalTail::Invalid),
            }
        };
    }
    macro_rules! or_invalid {
        ($value:expr) => {
            match $value {
                Some(value) => value,
                None => return Ok(SharedWalTail::Invalid),
            }
        };
    }

    let (_, _, header_len) = format.header();
    // Each format's lengths are a few dozen bytes: in a usize whatever the target.
    let hdr = read!(0, header_len as usize);
    if !validate_shared_wal_header(&hdr, format, expected_host, expected_stream, expected_seg) {
        return Ok(SharedWalTail::Invalid);
    }

    let mut pos: u64 = header_len;
    while pos < total_size {
        let rec_offset = pos;
        let magic = read!(pos, 4);
        pos = or_invalid!(pos.checked_add(4));

        if magic.as_slice() == b"CFWX" {
            let body_len = or_invalid!(format.fence_len().checked_sub(4));
            let body = read!(pos, body_len as usize);
            // Of both formats: `tenant(8), cell(8), by_epoch(8)` first.
            let by_epoch = or_invalid!(le_u64(&body, 16));
            let end = or_invalid!(pos.checked_add(body_len));
            if by_epoch != 0 && end == total_size {
                return Ok(SharedWalTail::FencedData { by_epoch });
            }
            return Ok(SharedWalTail::Invalid);
        }
        if magic.as_slice() == b"CFWS" {
            let body_len = or_invalid!(format.rolled_len().checked_sub(4));
            let body = read!(pos, body_len as usize);
            let expected_next = or_invalid!(expected_seg.checked_add(1));
            let end = or_invalid!(pos.checked_add(body_len));
            let names = match format {
                // `host, stream, seg, next`.
                SharedFormat::V2 => {
                    le_u64(&body, 0) == Some(expected_host)
                        && le_u64(&body, 8) == Some(expected_stream)
                        && le_u64(&body, 16) == Some(expected_seg)
                        && le_u64(&body, 24) == Some(expected_next)
                }
                // `next, MAC`.
                SharedFormat::V3 => le_u64(&body, 0) == Some(expected_next),
            };
            if names && end == total_size {
                return Ok(SharedWalTail::Rolled);
            }
            return Ok(SharedWalTail::Invalid);
        }
        if magic.as_slice() == b"CFWB" {
            let count = or_invalid!(le_u32(&read!(pos, 4), 0));
            // A u32 in a usize: cladefs runs on 64-bit hosts, the Worker on wasm32.
            let entry_count = count as usize;
            if entry_count == 0 || entry_count > MAX_BATCH_ENTRIES {
                return Ok(SharedWalTail::Invalid);
            }
            pos = or_invalid!(pos.checked_add(4));
            match format {
                // Each entry its 64-byte header, its ciphertext, its 16-byte tag.
                SharedFormat::V2 => {
                    for _ in 0..entry_count {
                        let entry_hdr = read!(pos, 64);
                        let ct_len = u64::from(or_invalid!(le_u32(&entry_hdr, 60)));
                        if ct_len > MAX_RECORD_PAYLOAD {
                            return Ok(SharedWalTail::Invalid);
                        }
                        let entry_total = or_invalid!(
                            V2_ENTRY_HEADER_LEN
                                .checked_add(ct_len)
                                .and_then(|n| n.checked_add(V2_TAG_LEN))
                        );
                        pos = or_invalid!(pos.checked_add(entry_total));
                        if pos > total_size {
                            return Ok(SharedWalTail::Invalid);
                        }
                    }
                }
                // Its directory, its MAC, then each entry where the directory puts it, one after
                // another.
                SharedFormat::V3 => {
                    let directory_len =
                        or_invalid!(entry_count.checked_mul(V3_DIRECTORY_ENTRY_LEN));
                    let directory = read!(pos, directory_len);
                    let mut next = or_invalid!(
                        pos.checked_add(directory_len as u64)
                            .and_then(|n| n.checked_add(V3_MAC_LEN))
                    );
                    for index in 0..entry_count {
                        let at = or_invalid!(index.checked_mul(V3_DIRECTORY_ENTRY_LEN));
                        let offset =
                            or_invalid!(at.checked_add(24).and_then(|o| le_u64(&directory, o)));
                        let length =
                            or_invalid!(at.checked_add(32).and_then(|o| le_u32(&directory, o)));
                        let ct_len = u64::from(length).checked_sub(V3_ENTRY_PREFIX_LEN);
                        if offset != next || ct_len.is_none_or(|ct_len| ct_len > MAX_RECORD_PAYLOAD)
                        {
                            return Ok(SharedWalTail::Invalid);
                        }
                        next = or_invalid!(next.checked_add(u64::from(length)));
                    }
                    if next > total_size || next <= rec_offset {
                        return Ok(SharedWalTail::Invalid);
                    }
                    pos = next;
                }
            }
            continue;
        }
        return Ok(SharedWalTail::Invalid);
    }
    Ok(SharedWalTail::Open)
}

/// cladefs: what a dry run over a cell found ([`Collector::dry_run_cell`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRun {
    /// What a pass would delete, as listed, in the order of their keys.
    pub doomed: Vec<Meta>,
    /// Fast WAL objects `(bucket_url, meta)` a pass would delete for a dead cell or retired shared
    /// stream (board 14460, review 483 #3044).
    pub fast_wal: Vec<(String, Meta)>,
    /// Shared fast WAL tail objects `(bucket_url, meta, retained_bytes)` that a pass would compact
    /// in-place to a retained 24-byte `CFTX` fence rather than deleting (review 658 `#4152`).
    pub fast_wal_compacted: Vec<(String, Meta, u64)>,
    /// The references, under other cells, a pass would retire, which may be gone already.
    pub retired: Vec<String>,
    /// Whether a pass took the cell's collector lease while it ran: what it read may be older than
    /// what that pass, deleting since, read, and what it found is no more than a guess.
    pub fenced: bool,
}

/// One pass of the collector over every cell, one after another, as `holder`, which must differ
/// from every other pass's: of a collector of its own, which remembers nothing of it
/// ([`Collector`]).
#[cfg(any(test, feature = "testing"))]
pub async fn collect(bucket: &impl Bucket, holder: u64) -> Result<Report, Error> {
    Collector::new().collect(bucket, holder).await
}

/// cladefs: [`collect`], of a bucket whose own bucket is `own` (TASK-633.8): its copies of other
/// buckets' cells passed over as such ([`Collector::collect_with_own`]).
#[cfg(any(test, feature = "testing"))]
pub async fn collect_with_own(
    bucket: &impl Bucket,
    own: &impl Bucket,
    holder: u64,
) -> Result<Report, Error> {
    Collector::new().collect_with_own(bucket, Some(own), holder).await
}

// The process's count, every simulated host's together, as a process's metrics are.
static FORKING_PASSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the passes of this process's collectors that, holding their cell's lease, read its head
/// as a fork's child being made, live (`Made::Forking`): what tells a simulation its passes met
/// cells being made (board 14567, the madsim world's
/// `one_cell_passes_needs_one_over_a_cell_being_made`).
pub fn forking_passes() -> u64 {
    FORKING_PASSES.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: one pass of the collector over `cell`, as `holder`, which must differ from every other
/// pass's over the cell: of a collector of its own, which remembers nothing of it; tests', as
/// [`collect`] is.
#[cfg(any(test, feature = "testing"))]
pub async fn collect_cell(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
) -> Result<Report, Error> {
    Collector::new().collect_cell(bucket, cell, holder).await
}

/// Opens a fast WAL bucket by its URL for dead-cell WAL cleanup ([`Collector::fast_wal_opener`],
/// board 14460).
#[cfg(feature = "full")]
pub type FastWalOpener = Arc<
    dyn Fn(
            &str,
        )
            -> futures::future::BoxFuture<'static, Result<Arc<crate::any_bucket::AnyBucket>, String>>
        + Send
        + Sync,
>;

/// Fast WAL deletion candidates gathered for a dead cell before budget approval (board 14460,
/// review 483 #3041, #3043, #3044).
#[cfg(feature = "full")]
struct FastWalCandidates {
    /// `(bucket_url, bucket, wal_objects)` to delete.
    buckets: Vec<(String, Arc<crate::any_bucket::AnyBucket>, Vec<Meta>)>,
    /// `false` when the dead head names an active fast WAL bucket URL that this collector is not
    /// configured to reach, in which case the pass retains the final head and leaves `listing`
    /// unrecorded so a later configured pass can still clean it.
    active_reachable: bool,
}

#[cfg(feature = "full")]
impl Default for FastWalCandidates {
    fn default() -> Self {
        Self { buckets: Vec::new(), active_reachable: true }
    }
}

/// Result of a controlled fast-bucket orphan sweep ([`Collector::sweep_fast_bucket_controlled`],
/// review 484 #3058).
#[cfg(feature = "full")]
#[derive(Default)]
pub(crate) struct FastSweepOutcome {
    pub report: Report,
    pub refused_in_a_row: usize,
    pub failed_count: usize,
    pub failed: Option<Error>,
    pub unlisted: Option<bucket::Refused>,
}

/// The collector. cladefs: it remembers nothing from one pass to the next (TASK-395.4): what a pass
/// read of its cell goes with it, so that a sweep over millions of cells holds no more than the
/// cells it is passing over. A pass reads a record again only once it changed, as it lists the
/// records again (TASK-92.7). What is worth keeping across passes is under the cell's prefix, in
/// its lease, which any collector process reads (TASK-395.6, [`crate::passed`]).
pub struct Collector {
    /// cladefs: how its passes hold their cells (TASK-395.5).
    holding: Holding,
    /// cladefs: what its passes may delete, shared with the other passes of their sweep, if
    /// bounded (board 8529).
    budget: Option<Arc<Budget>>,
    /// cladefs: tenants known to be shredded (from `events`), whose live cells are ended and whose
    /// read evidence and orphaned ephemeral references are reclaimed.
    shredded: Arc<BTreeSet<u64>>,
    /// Optional streaming metrics observer notified once per completed cell pass (zero extra I/O).
    observer: Option<Arc<dyn Observer>>,
    /// Fast WAL buckets (keyed by bucket URL) whose `<cell>wal/` objects are reclaimed once their
    /// owning cell is deleted (board 14460).
    #[cfg(feature = "full")]
    fast_buckets: Vec<(String, Arc<crate::any_bucket::AnyBucket>)>,
    /// Optional opener for fast WAL bucket URLs named in a deleted cell's `head.fast_wal.active`
    /// that are not already in `fast_buckets` (board 14460).
    #[cfg(feature = "full")]
    fast_wal_opener: Option<FastWalOpener>,
    /// Whether `fast_buckets` belong exclusively to this cold bucket, allowing absent cold heads
    /// of unnumbered (`layout::routed_to == None`) cells to authorize fast WAL deletion (review
    /// 484 #3052). Default `false` so shared fast buckets never delete another bucket's live
    /// unnumbered cell's WAL without positive deletion evidence (`Head::FINAL`).
    #[cfg(feature = "full")]
    exclusive_fast_buckets: bool,
    /// cladefs: how old, by its zonal bucket's clock, in milliseconds, a zonal made record is before
    /// its sweep completes its cell's making ([`MADE_AGE`], board 16393).
    #[cfg(feature = "full")]
    made_age: u64,
}

/// cladefs: how old a zonal made record is, by its bucket's clock, before a sweep of its zonal
/// bucket completes its cell's making (doc-33, board 16393; [`lifecycle::complete_made`]): well
/// past what a live maker's making takes, its cold record and first state written in the
/// background as the cell opens, so that the sweep fences no maker that lives. Safety needs no
/// bound: a maker the sweep beats is fenced, as by a take.
#[cfg(feature = "full")]
pub const MADE_AGE: u64 = 15 * 60 * 1000;

impl Default for Collector {
    fn default() -> Self {
        Self {
            holding: Holding::default(),
            budget: None,
            shredded: Arc::new(BTreeSet::new()),
            observer: None,
            #[cfg(feature = "full")]
            fast_buckets: Vec::new(),
            #[cfg(feature = "full")]
            fast_wal_opener: None,
            #[cfg(feature = "full")]
            exclusive_fast_buckets: false,
            #[cfg(feature = "full")]
            made_age: MADE_AGE,
        }
    }
}

/// cladefs: what a pass over a cell keeps as it reads it, and drops with it.
#[derive(Default)]
struct Remembered {
    /// The heads read, each with the version it was read at, by key.
    heads: BTreeMap<String, (String, Head)>,
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    /// cladefs: one whose passes hold their cells as `holding` says (TASK-395.5).
    pub fn holding(self, holding: Holding) -> Self {
        Self { holding, ..self }
    }

    /// cladefs: one whose passes take what they delete from `budget`, if given, and delete
    /// nothing past it (board 8529).
    pub fn budget(self, budget: Option<Arc<Budget>>) -> Self {
        Self { budget, ..self }
    }

    /// cladefs: one whose passes treat `shredded` tenants as shredded, ending their live cells and
    /// reclaiming their read evidence (board 2940) and orphaned ephemeral references.
    pub fn shredded(self, shredded: Arc<BTreeSet<u64>>) -> Self {
        Self { shredded, ..self }
    }

    /// Attaches an [`Observer`] notified once per completed cell pass with [`CellSample`] metadata
    /// gathered from the pass's existing listings and reads (zero extra bucket requests).
    pub fn observer(self, observer: Option<Arc<dyn Observer>>) -> Self {
        Self { observer, ..self }
    }

    /// Configures fast WAL buckets `(url, bucket)` whose `<cell>wal/` objects are reclaimed for
    /// deleted cells (board 14460).
    #[cfg(feature = "full")]
    pub fn fast_buckets(
        self,
        fast_buckets: Vec<(String, Arc<crate::any_bucket::AnyBucket>)>,
    ) -> Self {
        Self { fast_buckets, ..self }
    }

    /// Configures an opener for fast WAL bucket URLs named in a deleted cell's `head.fast_wal`
    /// that are not already in [`Self::fast_buckets`] (board 14460).
    #[cfg(feature = "full")]
    pub fn fast_wal_opener(self, opener: FastWalOpener) -> Self {
        Self { fast_wal_opener: Some(opener), ..self }
    }

    /// Configures an optional opener for fast WAL bucket URLs (board 14460).
    #[cfg(feature = "full")]
    pub fn fast_wal_opener_opt(self, fast_wal_opener: Option<FastWalOpener>) -> Self {
        Self { fast_wal_opener, ..self }
    }

    /// Certifies whether `fast_buckets` belong exclusively to this cold bucket (review 484 #3052).
    #[cfg(feature = "full")]
    pub fn exclusive_fast_buckets(self, exclusive_fast_buckets: bool) -> Self {
        Self { exclusive_fast_buckets, ..self }
    }

    /// cladefs: one whose sweeps of its fast buckets complete the making of a cell whose zonal made
    /// record is `made_age` milliseconds old ([`MADE_AGE`] by default, board 16393).
    #[cfg(feature = "full")]
    pub fn made_age(self, made_age: u64) -> Self {
        Self { made_age, ..self }
    }

    /// cladefs: whether a pass may delete `objects` objects of `bytes` bytes, as its budget says,
    /// taking them from it if so (board 8529): always, without one.
    fn may_delete(&self, objects: usize, bytes: u64) -> bool {
        self.budget.as_ref().is_none_or(|budget| budget.take(objects as u64, bytes))
    }

    /// cladefs: a pass over every cell of `bucket`, one after another, as `holder`, which must
    /// differ from every other pass's over each ([`Collector::collect_cell`]): the cells found by
    /// delimiter listings, a page at a time ([`crate::cell::listed`]). A pass that fails stops none
    /// of the others; the first error is returned once all ran, what they did then unsaid. A cell
    /// another pass holds it leaves ([`Error::Left`]), as no failure.
    pub async fn collect<B: Bucket>(&mut self, bucket: &B, holder: u64) -> Result<Report, Error> {
        self.collect_with_own_counted(bucket, None::<&B>, holder).await.map(|(report, _)| report)
    }

    /// Like [`Collector::collect`], also returning how many cells returned [`Error::Left`]
    /// (board 16472) so test helpers like `collect_until_quiet` do not mistake a sweep that left
    /// a busy cell for a quiet bucket.
    pub async fn collect_with_left<B: Bucket>(
        &mut self,
        bucket: &B,
        holder: u64,
    ) -> Result<(Report, usize), Error> {
        self.collect_with_own_counted(bucket, None::<&B>, holder).await
    }

    /// cladefs: as [`Collector::collect`], `bucket` routed, `own` its own bucket, unrouted, if
    /// given (TASK-633.8): a cell listed here of another bucket, by its ID, is a copy of that
    /// cell's mirrored versions, passed over as such ([`Collector::collect_copy`]).
    pub async fn collect_with_own<B: Bucket, O: Bucket>(
        &mut self,
        bucket: &B,
        own: Option<&O>,
        holder: u64,
    ) -> Result<Report, Error> {
        self.collect_with_own_counted(bucket, own, holder).await.map(|(report, _)| report)
    }

    async fn collect_with_own_counted<B: Bucket, O: Bucket>(
        &mut self,
        bucket: &B,
        own: Option<&O>,
        holder: u64,
    ) -> Result<(Report, usize), Error> {
        #[cfg(feature = "full")]
        let number = match own {
            Some(own) => crate::identity::get(own).await?.map(|identity| identity.number),
            None => None,
        };
        #[cfg(not(feature = "full"))]
        let _ = own;
        if let Some(log) = crate::events::get_authoritative(bucket).await? {
            let mut merged = (*self.shredded).clone();
            merged.extend(log.shredded_set());
            self.shredded = Arc::new(merged);
        }
        let mut cells = std::pin::pin!(crate::cell::listed(bucket));
        let mut report = Report::default();
        let mut left = 0usize;
        let mut failed = None;
        while let Some(cell) = cells.next().await {
            // cladefs: the listing refused, the sweep stops, failed (board 5861).
            let cell = match cell {
                Ok(cell) => cell,
                Err(refused) => {
                    failed = failed.or(Some(refused.into()));
                    break;
                }
            };
            #[cfg(feature = "full")]
            if let (Some(own), Some(number)) = (own, number)
                && layout::routed_to(&cell.prefix()).is_some_and(|of| of != number)
            {
                match self.collect_copy(bucket, own, number, cell).await {
                    Ok(done) => report += done,
                    Err(error) => drop(failed.get_or_insert(error)),
                }
                continue;
            }
            match self.collect_cell(bucket, cell, holder).await {
                Ok(done) => report += done,
                Err(Error::Left(_)) => left += 1,
                Err(error) => drop(failed.get_or_insert(error)),
            }
        }
        #[cfg(feature = "full")]
        if self.exclusive_fast_buckets {
            for (url, fast) in &self.fast_buckets {
                match self.sweep_fast_bucket(bucket, own.is_some(), number, url, &**fast).await {
                    Ok(done) => report += done,
                    Err(error) => drop(failed.get_or_insert(error)),
                }
            }
        }
        failed.map_or(Ok((report, left)), Err)
    }

    /// Gathers `<cell>wal/` deletion candidates in configured fast buckets (plus each of
    /// `active_urls`, named by the dead cell's head, cladefs: or its states (doc-33), and
    /// openable via `self.fast_wal_opener`) without deleting anything (board 14460, review 483
    /// #3041, #3043, #3044). cladefs: with `made`, of a cell its record says is deleted, its zonal
    /// made record too, which goes before its record does ([`Collector::list_cell_wal_in`]).
    #[cfg(feature = "full")]
    async fn gather_cell_fast_wal(
        &self,
        cell: CellId,
        active_urls: &BTreeSet<String>,
        made: bool,
    ) -> Result<FastWalCandidates, Error> {
        let mut active_reachable = true;
        let mut extra: Vec<(String, Arc<crate::any_bucket::AnyBucket>)> = Vec::new();
        for url in active_urls {
            if self.fast_buckets.iter().any(|(known, _)| known == url) {
                continue;
            }
            if let Some(opener) = &self.fast_wal_opener {
                let opened = opener(url)
                    .await
                    .map_err(|err| Error::Read(format!("opening fast WAL bucket {url}: {err}")))?;
                extra.push((url.clone(), opened));
            } else {
                active_reachable = false;
                log::warn!(
                    "collector: cell {cell} names fast WAL bucket {url}, which is not configured \
                     on this collector; retaining final head"
                );
            }
        }
        let mut buckets = Vec::new();
        for (url, fast) in self.fast_buckets.iter().cloned().chain(extra) {
            let wal = Self::list_cell_wal_in(&*fast, cell, made).await?;
            if !wal.is_empty() {
                buckets.push((url, fast, wal));
            }
        }
        Ok(FastWalCandidates { buckets, active_reachable })
    }

    /// Lists `Kind::Wal` objects of `cell` in `fast` (board 14460), at either format's keys
    /// ([`layout::wal_prefixes`], doc-33). cladefs: with `made`, of a cell its record says is
    /// deleted, its zonal made record too, if there ([`layout::made`]): deleted before the record
    /// goes, so that no taker going by it, nor a sweep completing its making, finds no record and
    /// makes the cell again (board 16492; specs/fast-wal's `ForgetMade`). Never of a cell with no
    /// record, whose zonal made record is the cell, its making not done.
    #[cfg(feature = "full")]
    async fn list_cell_wal_in(
        fast: &impl Bucket,
        cell: CellId,
        made: bool,
    ) -> Result<Vec<Meta>, Error> {
        let mut wal = Vec::new();
        for prefix in layout::wal_prefixes(cell) {
            let listed = bucket::list(fast, &prefix).await?;
            wal.extend(listed.into_iter().filter(
                |meta| matches!(layout::kind(&meta.key), Kind::Wal { cell: of, .. } if of == cell),
            ));
        }
        if made {
            wal.extend(bucket::head(fast, &layout::made(cell)).await?);
        }
        Ok(wal)
    }

    /// Deletes a pre-listed set `wal` of `Kind::Wal` objects in `fast`, respecting `self.budget`
    /// (board 14460).
    #[cfg(feature = "full")]
    async fn delete_listed_wal_in(
        &self,
        fast: &impl Bucket,
        wal: &[Meta],
    ) -> Result<(usize, u64, bool), Error> {
        if wal.is_empty() {
            return Ok((0, 0, true));
        }
        let bytes: u64 = wal.iter().map(|meta| meta.size).sum();
        if !self.may_delete(wal.len(), bytes) {
            return Ok((0, 0, false));
        }
        let keys: Vec<&str> = wal.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(fast, &keys).await?;
        Ok((keys.len(), bytes, true))
    }

    /// Resolves `own_number` for fast-bucket ownership verification (review 483 #3042).
    #[cfg(feature = "full")]
    async fn fast_sweep_own_number<B: Bucket>(
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
    ) -> Result<Option<u16>, Error> {
        match (scoped_to_own, own_number) {
            (true, number) => Ok(number),
            (false, Some(number)) => Ok(Some(number)),
            (false, None) if cold.mirrors().is_none() => {
                Ok(crate::identity::get(cold).await?.map(|id| id.number))
            }
            (false, None) => Ok(None),
        }
    }

    /// Whether `cold` owns `cell` within its own bucket registry (review 483 #3042, review 484
    /// #3051). Combined with `self.exclusive_fast_buckets` (review 484 #3052, review 485 #3062)
    /// before an absent head may authorize fast WAL deletion.
    #[cfg(feature = "full")]
    fn fast_sweep_bucket_owned<B: Bucket>(
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        cell: CellId,
    ) -> bool {
        match (layout::routed_to(&cell.prefix()), own_number) {
            (Some(of), Some(ours)) => of == ours,
            (Some(_), None) => !scoped_to_own && cold.mirrors().is_some(),
            (None, _) => true,
        }
    }

    /// Whether `cold` is authoritative for deciding that an **absent** head (`Ok(None)`) proves
    /// `cell` is dead when deleting from `self.fast_buckets` (review 483 #3042, review 484 #3051,
    /// #3052, review 485 #3062).
    ///
    /// A bucket number identifies a member only within its own registry (two independently
    /// formatted roots both have number 1), so absent-head deletion ALWAYS requires explicit
    /// `exclusive_fast_buckets` AND verified bucket ownership.
    #[cfg(feature = "full")]
    fn fast_sweep_absent_head_authoritative<B: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        cell: CellId,
    ) -> bool {
        self.exclusive_fast_buckets
            && Self::fast_sweep_bucket_owned(cold, scoped_to_own, own_number, cell)
    }

    /// Whether `cell` is a numbered cell known not to belong to `cold` and therefore skipped
    /// before even querying `cold` (review 483 #3042, review 484 #3051).
    #[cfg(feature = "full")]
    fn fast_sweep_foreign_numbered<B: Bucket>(
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        cell: CellId,
    ) -> bool {
        match (layout::routed_to(&cell.prefix()), own_number) {
            (Some(of), Some(ours)) => of != ours,
            (Some(_), None) => scoped_to_own || cold.mirrors().is_none(),
            (None, _) => false,
        }
    }

    /// Gathers dead-cell fast WAL candidates for a cell pass (`collect_held` or `dry_run_cell`).
    ///
    /// Fast WAL keys contain no cold-bucket root identity, so whole-prefix `<cell>wal/` deletion
    /// from any fast bucket ALWAYS requires explicit namespace exclusivity
    /// (`self.exclusive_fast_buckets`, review 485 #3062/#3063, review 486 #3067). Without it,
    /// nothing is deleted from fast buckets and any final head still naming an active fast WAL
    /// bucket is retained. When `self.exclusive_fast_buckets` is set and an absent head authorizes
    /// deletion, fast WAL objects are listed FIRST and the authoritative cold head is rechecked
    /// AFTER listing (review 485 #3064).
    ///
    /// cladefs: by `pass`'s cell's head and every state of it the pass listed ([`Pass::left_wals`],
    /// doc-33), read before any of them goes.
    #[cfg(feature = "full")]
    async fn gather_pass_fast_wal<B: Bucket>(
        &self,
        cold: &B,
        cell: CellId,
        pass: &Pass,
    ) -> Result<FastWalCandidates, Error> {
        let Some(active_urls) = pass.left_wals() else {
            return Ok(FastWalCandidates::default());
        };
        // cladefs: a deleted cell made at a fast WAL level with no state ever: its zonal made record
        // may be in one of its zonal buckets still, which no state names, for a taker to go by,
        // its record gone, making the cell again (board 16492). Its record stays while this
        // collector can't look for it there, in its fast buckets, exclusively its bucket's.
        let unstated = pass.record.as_ref().is_some_and(|record| record.unstated_level().is_some());
        if !self.exclusive_fast_buckets {
            let has_active = !active_urls.is_empty() || unstated;
            if has_active {
                log::warn!(
                    "collector: cell {cell} names an active fast WAL bucket, but \
                     exclusive_fast_buckets is not set; retaining final head"
                );
            }
            return Ok(FastWalCandidates { buckets: Vec::new(), active_reachable: !has_active });
        }
        match pass.record {
            Some(_) => {
                if !active_urls.is_empty() || !self.fast_buckets.is_empty() {
                    self.gather_cell_fast_wal(cell, &active_urls, true).await
                } else {
                    Ok(FastWalCandidates { buckets: Vec::new(), active_reachable: !unstated })
                }
            }
            None => {
                if self.fast_buckets.is_empty() && active_urls.is_empty() {
                    return Ok(FastWalCandidates::default());
                }
                let own_number = Self::fast_sweep_own_number(cold, false, None).await?;
                if !self.fast_sweep_absent_head_authoritative(cold, false, own_number, cell) {
                    return Ok(FastWalCandidates::default());
                }
                // List fast WAL candidates FIRST, then recheck the authoritative cold head so a
                // cell created and committed concurrently after the first cold listing is never
                // deleted (review 485 #3064).
                let mut candidates = self.gather_cell_fast_wal(cell, &active_urls, false).await?;
                if !candidates.buckets.is_empty()
                    && crate::head::get(cold, cell).await?.is_some_and(|head| !head.deleted())
                {
                    candidates.buckets.clear();
                }
                Ok(candidates)
            }
        }
    }

    /// Processes a single cell during a fast-bucket orphan sweep, updating nothing if
    /// `exclusive_fast_buckets` is unset or the cell is live or not authorized for deletion, and
    /// rechecking the authoritative head AFTER listing fast WAL whenever absence authorizes
    /// deletion (review 485 #3062, #3063, #3064, #3065; review 486 #3067). cladefs: a cell whose
    /// zonal made record is in `fast`, at `url`, swept as [`Collector::sweep_made`] says.
    #[cfg(feature = "full")]
    async fn sweep_one_fast_cell<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        (url, fast): (&str, &F),
        cell: CellId,
    ) -> Result<(usize, u64, bool), Error> {
        if !self.exclusive_fast_buckets {
            return Ok((0, 0, true));
        }
        if let Some(made) = bucket::head(fast, &layout::made(cell)).await? {
            let owned =
                self.fast_sweep_absent_head_authoritative(cold, scoped_to_own, own_number, cell);
            return self.sweep_made(cold, (url, fast), cell, &made, owned).await;
        }
        match crate::head::get(cold, cell).await? {
            Some(head) => {
                if !head.deleted() {
                    return Ok((0, 0, true));
                }
                let wal = Self::list_cell_wal_in(fast, cell, true).await?;
                self.delete_listed_wal_in(fast, &wal).await
            }
            None => {
                if !self.fast_sweep_absent_head_authoritative(cold, scoped_to_own, own_number, cell)
                {
                    return Ok((0, 0, true));
                }
                // List fast WAL candidates FIRST, then recheck the authoritative cold head before
                // deleting that fixed set (review 485 #3064).
                let wal = Self::list_cell_wal_in(fast, cell, false).await?;
                if wal.is_empty() {
                    return Ok((0, 0, true));
                }
                if crate::head::get(cold, cell).await?.is_some_and(|head| !head.deleted()) {
                    return Ok((0, 0, true));
                }
                self.delete_listed_wal_in(fast, &wal).await
            }
        }
    }

    /// cladefs: sweeps `cell`'s zonal made record `made`, listed in `fast`, the zonal bucket at
    /// `url` (doc-33, "Collector and readers"; the user's decision, 2026-12-06; board 16393): once
    /// its cell's making is complete, a state of the cell existing or its record deleted, it goes
    /// (`madeKeptForState`), with the WAL of a deleted cell; before, once it is
    /// [`Collector::made_age`] old by `fast`'s clock, the sweep completes the making as its maker
    /// would ([`lifecycle::complete_made`]: the cold record of its bytes, create-if-absent, then the
    /// maker's first state naming its WAL), then it goes. A cell with no cold record is completed
    /// only if `owned`, `cold` being authoritative for it ([`Self::fast_sweep_absent_head_authoritative`]):
    /// a record created in a bucket not its own would be another bucket's cell, made again here.
    #[cfg(feature = "full")]
    async fn sweep_made<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        (url, fast): (&str, &F),
        cell: CellId,
        made: &Meta,
        owned: bool,
    ) -> Result<(usize, u64, bool), Error> {
        let head = crate::head::get(cold, cell).await?;
        let deleted = head.as_ref().is_some_and(Head::deleted);
        let complete = head.as_ref().is_some_and(|head| head.state.is_some() || head.deleted());
        let aged = fast.now().saturating_sub(made.modified) >= self.made_age;
        let gone = match complete {
            true => true,
            false if aged && (head.is_some() || owned) => {
                // Gone since it was listed: its maker's, or a taker's, once its state exists.
                let Some(object) = bucket::get(fast, &made.key).await? else {
                    return Ok((0, 0, true));
                };
                lifecycle::complete_made(cold, cell, &object.bytes, url).await?
            }
            false => false,
        };
        if !gone {
            return Ok((0, 0, true));
        }
        // A deleted cell's WAL with it; of a live cell, its zonal made record alone.
        let wal = match deleted {
            true => Self::list_cell_wal_in(fast, cell, true).await?,
            false => vec![made.clone()],
        };
        self.delete_listed_wal_in(fast, &wal).await
    }

    /// Sweeps a fast WAL bucket `fast`, removing `<cell>wal/` objects for any cell whose cold head
    /// in `cold` is deleted (`Head::FINAL` with fast WAL evidence) or, when
    /// `exclusive_fast_buckets` is set and `cold` owns `cell`, already removed (board 14460).
    #[cfg(feature = "full")]
    pub async fn sweep_fast_bucket<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        url: &str,
        fast: &F,
    ) -> Result<Report, Error> {
        let out = self
            .sweep_fast_bucket_controlled(cold, scoped_to_own, own_number, (url, fast), 0, |_| {
                false
            })
            .await?;
        if let Some(refused) = out.unlisted {
            return Err(refused.into());
        }
        out.failed.map_or(Ok(out.report), Err)
    }

    /// Sweeps a fast WAL bucket `fast` while consulting `halted(refused_in_a_row)` between cells
    /// so `SIGTERM`/`SIGINT` (`Stop`) and `--max-refused-passes` stop promptly inside a large fast
    /// bucket (review 484 #3058, review 485 #3065).
    #[cfg(feature = "full")]
    pub(crate) async fn sweep_fast_bucket_controlled<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        (url, fast): (&str, &F),
        mut refused_in_a_row: usize,
        mut halted: impl FnMut(usize) -> bool,
    ) -> Result<FastSweepOutcome, Error> {
        // Without explicit namespace exclusivity, fast WAL keys carry no root identity and cannot
        // be deleted safely during a sweep (review 486 #3067).
        if !self.exclusive_fast_buckets {
            return Ok(FastSweepOutcome { refused_in_a_row, ..FastSweepOutcome::default() });
        }
        let own_number = Self::fast_sweep_own_number(cold, scoped_to_own, own_number).await?;
        let mut cells = std::pin::pin!(crate::cell::listed(fast));
        let mut report = Report::default();
        let mut failed: Option<Error> = None;
        let mut unlisted: Option<bucket::Refused> = None;
        let mut failed_count = 0usize;
        while !halted(refused_in_a_row) {
            let Some(cell) = cells.next().await else { break };
            let cell = match cell {
                Ok(cell) => cell,
                Err(refused) => {
                    unlisted = Some(refused);
                    break;
                }
            };
            if Self::fast_sweep_foreign_numbered(cold, scoped_to_own, own_number, cell) {
                continue;
            }
            let swept =
                self.sweep_one_fast_cell(cold, scoped_to_own, own_number, (url, fast), cell);
            match swept.await {
                Ok((deleted, deleted_bytes, within_budget)) => {
                    refused_in_a_row = 0;
                    report.deleted += deleted;
                    report.deleted_bytes += deleted_bytes;
                    if !within_budget {
                        break;
                    }
                }
                Err(err) => {
                    if matches!(err, Error::Refused(_)) {
                        refused_in_a_row += 1;
                    } else {
                        refused_in_a_row = 0;
                    }
                    failed_count += 1;
                    // The first failure is the one returned; `failed_count` counts the rest.
                    let _ = failed.get_or_insert(err);
                }
            }
        }
        // Sweep orphaned host-shared fast WAL streams (`hosts/<incarnation>/wal/<stream>/<seg>`,
        // board 16165, review 624 #3940, review 649 #4056/#4057/#4058/#4070): only when `cold` has
        // authoritative visibility over the whole registry, and only for streams observed
        // irreversibly fenced BEFORE scanning cold heads, retaining the terminal 24-byte `CFTX`.
        if unlisted.is_none() && !halted(refused_in_a_row) {
            match self
                .sweep_shared_fast_wal(
                    cold,
                    scoped_to_own,
                    own_number,
                    fast,
                    &mut halted,
                    &mut refused_in_a_row,
                )
                .await
            {
                Ok((deleted, deleted_bytes)) => {
                    report.deleted += deleted;
                    report.deleted_bytes += deleted_bytes;
                }
                Err(err) => {
                    if matches!(err, Error::Refused(_)) {
                        refused_in_a_row += 1;
                    }
                    failed_count += 1;
                    failed = failed.or(Some(err));
                }
            }
        }
        Ok(FastSweepOutcome { report, refused_in_a_row, failed_count, failed, unlisted })
    }

    /// Whether `cold` has authoritative visibility over EVERY cell that can reference a shared
    /// fast WAL stream in `self.fast_buckets` (review 649 `#4058`).
    ///
    /// Shared WAL keys carry no cold-bucket number, and `crate::cell::listed(cold)` lists only
    /// `cold`'s own home bucket. Reclaiming shared streams is therefore safe ONLY when
    /// `exclusive_fast_buckets` is set and `cold` is proven to be the sole bucket in its registry
    /// (either a single-member root registry with `buckets.len() == 1` — including production
    /// `Sweep::run_limited` passing `Some(&own)` for that sole root — or an unformatted
    /// single-bucket store with no `own_number` scope). Any multi-bucket registry or non-root
    /// member skips shared WAL reclamation.
    #[cfg(feature = "full")]
    async fn shared_fast_wal_sweep_authoritative<B: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
    ) -> Result<bool, Error> {
        if !self.exclusive_fast_buckets {
            return Ok(false);
        }
        if own_number.is_some_and(|n| n != crate::identity::ROOT) {
            return Ok(false);
        }
        let id = crate::identity::get(cold).await?;
        if let Some(id) = id
            && id.number != crate::identity::ROOT
        {
            return Ok(false);
        }
        match crate::identity::registry(cold).await? {
            Some(reg) => Ok(reg.buckets.len() == 1
                && reg.buckets[0].number == crate::identity::ROOT
                && id.is_none_or(|me| reg.buckets[0].id == me.id)),
            None => Ok(id.is_none() && !(scoped_to_own && own_number.is_some())),
        }
    }

    /// Inspects the highest segment of a shared fast WAL stream, of either format, without
    /// downloading open data tails (`#4154`): reads a tombstone's bytes (24 of v2, 48 of v3), or at
    /// most a 56-byte header and a 48-byte suffix for ordinary open tails, and reserves the 64 KiB
    /// windowed framing walker (supporting the writer's full 256 MiB entry limit, `#4148`) for
    /// potential `CFWX`/`CFWS` tails. The format is the tail's magic's (board 16490).
    #[cfg(feature = "full")]
    async fn inspect_shared_wal_tail<F: Bucket>(
        fast: &F,
        host_incarnation: u64,
        stream_epoch: u64,
        segment: u64,
        meta: &Meta,
    ) -> Result<(SharedFormat, SharedWalTail), Error> {
        const SHARED_MAX_INSPECT_BYTES: u64 = (256 << 20) + 4096 + 128;
        const INVALID: (SharedFormat, SharedWalTail) = (SharedFormat::V2, SharedWalTail::Invalid);
        async fn range<F: Bucket>(
            fast: &F,
            key: &str,
            range: std::ops::Range<u64>,
        ) -> Result<Option<Vec<u8>>, Error> {
            match bucket::get_range(fast, key, bucket::ByteRange::Bounded(range)).await {
                Ok(bytes) => Ok(bytes),
                Err(bucket::Unread::Past(_)) => Ok(None),
                Err(bucket::Unread::Refused(refused)) => Err(refused.into()),
            }
        }
        if meta.size == 0 || meta.size > SHARED_MAX_INSPECT_BYTES {
            return Ok(INVALID);
        }
        // Tombstones are shorter than either format's header, and of lengths of their own.
        let tombstone = [SharedFormat::V2, SharedFormat::V3]
            .into_iter()
            .find(|format| format.tombstone_len() == meta.size);
        if let Some(format) = tombstone {
            let Some(bytes) = range(fast, &meta.key, 0..meta.size).await? else {
                return Ok(INVALID);
            };
            let Some(after) = bucket::head(fast, &meta.key).await? else {
                return Ok(INVALID);
            };
            if after.version != meta.version
                || after.size != meta.size
                || bytes.len() as u64 != meta.size
            {
                return Ok(INVALID);
            }
            let tail =
                parse_shared_wal_tombstone(&bytes, format, host_incarnation, stream_epoch, segment);
            return Ok((format, tail));
        }
        let (_, _, v3_header_len) = SharedFormat::V3.header();
        let Some(hdr) = range(fast, &meta.key, 0..meta.size.min(v3_header_len)).await? else {
            return Ok(INVALID);
        };
        let format = match hdr.get(0..8) {
            Some(magic) if magic == SharedFormat::V2.header().0 => SharedFormat::V2,
            Some(magic) if magic == SharedFormat::V3.header().0 => SharedFormat::V3,
            _ => return Ok(INVALID),
        };
        if !validate_shared_wal_header(&hdr, format, host_incarnation, stream_epoch, segment) {
            return Ok(INVALID);
        }
        // Fast 48-byte suffix pre-check (`#4154`): ordinary active open tails end in an AEAD tag,
        // not `CFWX` or `CFWS`, so we never download multi-MiB live streams.
        let Some(suffix) = range(fast, &meta.key, meta.size.saturating_sub(48)..meta.size).await?
        else {
            return Ok(INVALID);
        };
        let ends_in = |magic: &[u8; 4], len: u64| {
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            suffix.len().checked_sub(len).and_then(|at| suffix.get(at..at + 4))
                == Some(magic.as_slice())
        };
        let tail = if ends_in(b"CFWX", format.fence_len()) || ends_in(b"CFWS", format.rolled_len())
        {
            walk_shared_wal_framing(
                fast,
                &meta.key,
                meta.size,
                format,
                host_incarnation,
                stream_epoch,
                segment,
            )
            .await?
        } else {
            SharedWalTail::Open
        };
        let Some(after) = bucket::head(fast, &meta.key).await? else {
            return Ok(INVALID);
        };
        if after.version != meta.version || after.size != meta.size {
            return Ok(INVALID);
        }
        Ok((format, tail))
    }

    /// Scans `cold` fail-closed, removing any stream in `remaining` that a live cell's cold head
    /// still names as active. Retains ONLY the `<= BATCH_STREAMS` candidate keys in memory and
    /// short-circuits as soon as all candidates are proven live (`#4150`).
    #[cfg(feature = "full")]
    async fn filter_unreferenced_shared_batch<B: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        batch: Vec<SharedStreamCandidate>,
        halted: &mut impl FnMut(usize) -> bool,
        refused_in_a_row: &mut usize,
    ) -> Result<Vec<SharedStreamCandidate>, Error> {
        if batch.is_empty() || halted(*refused_in_a_row) {
            return Ok(Vec::new());
        }
        // Revalidate single-bucket authoritative coverage AFTER observing candidate fences/states
        // so a concurrent registry expansion can never expose a new member's live WAL (`#4145`).
        if !self.shared_fast_wal_sweep_authoritative(cold, scoped_to_own, own_number).await? {
            return Ok(Vec::new());
        }
        let mut remaining: BTreeSet<(u64, u64)> =
            batch.iter().map(|c| (c.host_incarnation, c.stream_epoch)).collect();
        let mut cold_cells = std::pin::pin!(crate::cell::listed(cold));
        while let Some(cell) = cold_cells.next().await {
            if halted(*refused_in_a_row) {
                return Ok(Vec::new());
            }
            let cell = cell?;
            // Each cell's head as a reader acting on its states reads it (doc-33, Trusting a
            // state). A take mid-way may carry a state before the newest, which a superseded
            // writer's late state, never counted, moved off a stream the take still recovers
            // from: nothing is swept then, the next sweep asks again (rule `trusted_cleanup`;
            // TLA+: `sweepTrustedStates`, board 16490).
            let head = crate::states::trusted(cold, cell).await?;
            if rules().trusted_cleanup && head.as_ref().is_some_and(|head| !head.trusted()) {
                return Ok(Vec::new());
            }
            if let Some(head) = head
                && !head.deleted()
                && let Some(shared) =
                    head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()).and_then(|a| a.shared)
            {
                remaining.remove(&(shared.host_incarnation, shared.stream_epoch));
                if remaining.is_empty() {
                    return Ok(Vec::new());
                }
            }
        }
        Ok(batch
            .into_iter()
            .filter(|c| remaining.contains(&(c.host_incarnation, c.stream_epoch)))
            .collect())
    }

    /// Reclaims one batch of dead shared streams, each barred from its host already and found
    /// named by no trusted state after that (board 16490): of v2, fenced and post-fence-verified,
    /// it deletes earlier segments (`seg < max_seg`) in bounded pages and compacts fenced data
    /// tails (`CFW2 ... CFWX`) in-place to 24-byte `CFTX`, NEVER deleting a `CFTX` fence
    /// (`#4056`); of v3, it deletes a superseded stream's every segment, or its host's newest
    /// stream's segments before its fenced tail, which stays as it is ([`SharedSweep`]).
    #[cfg(feature = "full")]
    async fn reclaim_dead_streams<F: Bucket>(
        &self,
        fast: &F,
        streams: Vec<SharedStreamCandidate>,
        halted: &mut impl FnMut(usize) -> bool,
        refused_in_a_row: &mut usize,
    ) -> Result<(usize, u64, bool), Error> {
        const PAGE_SIZE: usize = 256;
        let mut total_deleted = 0usize;
        let mut total_bytes = 0u64;
        for stream in streams {
            if halted(*refused_in_a_row) {
                return Ok((total_deleted, total_bytes, false));
            }
            // The last segment it deletes, if any, and the epoch of a v2 fenced tail it compacts.
            let (delete_through, compact_tail_by_epoch) = match (stream.sweep(), stream.tail) {
                (Some(SharedSweep::Fenced), SharedWalTail::EmptyFence) => {
                    (stream.max_seg.checked_sub(1), None)
                }
                (Some(SharedSweep::Fenced), SharedWalTail::FencedData { by_epoch }) => {
                    (stream.max_seg.checked_sub(1), Some(by_epoch))
                }
                (Some(SharedSweep::BelowFence), _) => (stream.max_seg.checked_sub(1), None),
                (Some(SharedSweep::Whole), _) => (Some(stream.max_seg), None),
                _ => continue,
            };
            // An open tail goes only if its framing is whole, a malformed one kept as evidence
            // (`#4216`).
            if stream.tail == SharedWalTail::Open
                && walk_shared_wal_framing(
                    fast,
                    &stream.tail_meta.key,
                    stream.tail_meta.size,
                    stream.format,
                    stream.host_incarnation,
                    stream.stream_epoch,
                    stream.max_seg,
                )
                .await?
                    != SharedWalTail::Open
            {
                continue;
            }
            let mut seg_after: Option<String> = None;
            let mut budget_hit = false;
            let mut unexpected_newer = false;
            while let Some(delete_through) = delete_through {
                if halted(*refused_in_a_row) {
                    return Ok((total_deleted, total_bytes, false));
                }
                let seg_page = bucket::list_delimited_page(
                    fast,
                    &stream.stream_prefix,
                    bucket::Page { after: seg_after.as_deref(), max: PAGE_SIZE },
                )
                .await?;
                let mut earlier = Vec::new();
                for meta in seg_page.objects {
                    if let Kind::SharedWal { host_incarnation, stream_epoch, segment } =
                        layout::kind(&meta.key)
                        && host_incarnation == stream.host_incarnation
                        && stream_epoch == stream.stream_epoch
                    {
                        if segment > stream.max_seg {
                            unexpected_newer = true;
                            break;
                        }
                        if segment <= delete_through {
                            earlier.push(meta);
                        }
                    }
                }
                if unexpected_newer {
                    break;
                }
                if !earlier.is_empty() {
                    let (deleted, bytes, within_budget) =
                        self.delete_listed_wal_in(fast, &earlier).await?;
                    *refused_in_a_row = 0;
                    total_deleted += deleted;
                    total_bytes += bytes;
                    if !within_budget {
                        budget_hit = true;
                        break;
                    }
                }
                match seg_page.next {
                    Some(next) => seg_after = Some(next),
                    None => break,
                }
            }
            if unexpected_newer {
                continue;
            }
            if budget_hit {
                return Ok((total_deleted, total_bytes, false));
            }
            if let Some(by_epoch) = compact_tail_by_epoch {
                let Some(now) = bucket::head(fast, &stream.tail_meta.key).await? else {
                    continue;
                };
                if now.version != stream.tail_meta.version || now.size != stream.tail_meta.size {
                    continue;
                }
                let reclaimed = now.size.saturating_sub(24);
                if !self.may_delete(1, reclaimed) {
                    return Ok((total_deleted, total_bytes, false));
                }
                let cftx = encode_shared_empty_fence(stream.host_incarnation, by_epoch);
                bucket::overwrite(fast, &stream.tail_meta.key, crate::Bytes::from(cftx.to_vec()))
                    .await?;
                *refused_in_a_row = 0;
                total_deleted += 1;
                total_bytes += reclaimed;
            }
        }
        Ok((total_deleted, total_bytes, true))
    }

    /// Processes one bounded batch of shared WAL candidates: filters out live streams (`#4145`,
    /// `#4150`), reclaims already-fenced dead streams immediately, and for any unreferenced open or
    /// rolled streams (crash-then-delete, `#4147`) non-destructively fences them with offset-checked
    /// `CFWX`/`CFTX`, re-validates authoritative coverage & cold heads AFTER fencing (`#4057`,
    /// `#4145`), and reclaims those still unreferenced.
    #[cfg(feature = "full")]
    #[allow(clippy::too_many_arguments)]
    async fn process_shared_wal_sweep_batch<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        fast: &F,
        batch: Vec<SharedStreamCandidate>,
        append_probed: &mut bool,
        halted: &mut impl FnMut(usize) -> bool,
        refused_in_a_row: &mut usize,
    ) -> Result<(usize, u64, bool), Error> {
        let dead = self
            .filter_unreferenced_shared_batch(
                cold,
                scoped_to_own,
                own_number,
                batch,
                halted,
                refused_in_a_row,
            )
            .await?;
        if dead.is_empty() {
            return Ok((0, 0, true));
        }
        // Barred from their hosts already: v2's fenced streams, and v3's, superseded or fenced,
        // their barrier observed as they were listed, before `filter_unreferenced_shared_batch`
        // read the states (TLA+: `sweepBarrierFirst`). v2's unfenced streams the collector fences
        // itself first; never v3's, whose records it cannot MAC (board 16490).
        let mut already_fenced = Vec::new();
        let mut unfenced = Vec::new();
        for c in dead {
            match (c.sweep(), c.tail) {
                (None, _) => {}
                (Some(SharedSweep::Fenced), SharedWalTail::Open | SharedWalTail::Rolled) => {
                    unfenced.push(c);
                }
                (Some(_), _) => already_fenced.push(c),
            }
        }
        let (mut total_deleted, mut total_bytes, mut keep_going) =
            self.reclaim_dead_streams(fast, already_fenced, halted, refused_in_a_row).await?;
        if !keep_going || unfenced.is_empty() || halted(*refused_in_a_row) {
            return Ok((total_deleted, total_bytes, keep_going));
        }

        // Verify that `fast` actually enforces offset-checked appends before issuing any
        // provisional retirement fence (review 668 `#4214`, `#4215`).
        if !*append_probed {
            bucket::probe_append(fast, fast.random_u64())
                .await
                .map_err(|why| Error::Read(format!("probing fast WAL append semantics: {why}")))?;
            *append_probed = true;
        }

        // Two-phase non-destructive retirement for crash-then-delete unfenced streams (`#4147`):
        // verify complete outer framing & unchanged version for Open candidates (`#4216`), append
        // an offset-checked fence (`CFWX` at `tail_meta.size` for Open, or `CFTX` at `max_seg + 1`
        // offset 0 for Rolled) via retrying `bucket::append` (`#4214`), then re-verify
        // authoritative coverage & cold heads AFTER the fence lands (`#4057`, `#4145`).
        let mut newly_fenced = Vec::new();
        for stream in unfenced {
            if halted(*refused_in_a_row) {
                keep_going = false;
                break;
            }
            // The records below are v2's: never written into a v3 stream (board 16490).
            if stream.format != SharedFormat::V2 {
                continue;
            }
            match stream.tail {
                SharedWalTail::Open => {
                    // Validate full outer framing (bounded 64 KiB window) & version BEFORE fencing
                    // so a truncated or malformed tail is never fenced or deleted (`#4216`).
                    let walked = walk_shared_wal_framing(
                        fast,
                        &stream.tail_meta.key,
                        stream.tail_meta.size,
                        stream.format,
                        stream.host_incarnation,
                        stream.stream_epoch,
                        stream.max_seg,
                    )
                    .await?;
                    if walked != SharedWalTail::Open {
                        continue;
                    }
                    let Some(before) = bucket::head(fast, &stream.tail_meta.key).await? else {
                        continue;
                    };
                    if before.version != stream.tail_meta.version
                        || before.size != stream.tail_meta.size
                    {
                        continue;
                    }
                    let cfwx = encode_gc_shared_fence();
                    match bucket::append(
                        fast,
                        &stream.tail_meta.key,
                        stream.tail_meta.size,
                        crate::Bytes::from(cfwx.to_vec()),
                    )
                    .await?
                    {
                        bucket::Appended::Appended(new_len)
                            if new_len == stream.tail_meta.size.saturating_add(48) =>
                        {
                            if let Some(fenced_meta) =
                                bucket::head(fast, &stream.tail_meta.key).await?
                                && fenced_meta.size == new_len
                            {
                                newly_fenced.push(SharedStreamCandidate {
                                    tail_meta: fenced_meta,
                                    tail: SharedWalTail::FencedData { by_epoch: 1 },
                                    ..stream
                                });
                            }
                        }
                        bucket::Appended::Appended(_) | bucket::Appended::Precondition => {}
                    }
                }
                SharedWalTail::Rolled => {
                    let Some(next_seg) = stream.max_seg.checked_add(1) else { continue };
                    let next_key =
                        layout::shared_wal(stream.host_incarnation, stream.stream_epoch, next_seg);
                    let cftx = encode_shared_empty_fence(stream.host_incarnation, 1);
                    match bucket::append(fast, &next_key, 0, crate::Bytes::from(cftx.to_vec()))
                        .await?
                    {
                        bucket::Appended::Appended(24) => {
                            if let Some(fenced_meta) = bucket::head(fast, &next_key).await?
                                && fenced_meta.size == 24
                            {
                                newly_fenced.push(SharedStreamCandidate {
                                    max_seg: next_seg,
                                    tail_meta: fenced_meta,
                                    seg_count: stream.seg_count.saturating_add(1),
                                    tail: SharedWalTail::EmptyFence,
                                    ..stream
                                });
                            }
                        }
                        bucket::Appended::Appended(_) | bucket::Appended::Precondition => {}
                    }
                }
                _ => {}
            }
        }
        if !newly_fenced.is_empty() && keep_going && !halted(*refused_in_a_row) {
            let confirmed_dead = self
                .filter_unreferenced_shared_batch(
                    cold,
                    scoped_to_own,
                    own_number,
                    newly_fenced,
                    halted,
                    refused_in_a_row,
                )
                .await?;
            let (d, b, kg) =
                self.reclaim_dead_streams(fast, confirmed_dead, halted, refused_in_a_row).await?;
            total_deleted += d;
            total_bytes += b;
            keep_going = kg;
        }
        Ok((total_deleted, total_bytes, keep_going))
    }

    /// Sweeps orphaned `hosts/<incarnation>/wal/<stream_epoch>/<segment>` streams in `fast` across
    /// successive bounded 512-stream batches covering the ENTIRE `hosts/` namespace (`#4149`),
    /// revalidating single-bucket registry authority after fence observation (`#4145`), keeping
    /// cold-scan memory bounded to `<= 512` candidate keys (`#4150`), and retaining 24-byte `CFTX`
    /// fences (`#4056`).
    ///
    /// Each stream goes only once a barrier keeps its host from landing anything more in it, and
    /// no cell's trusted state, read after that barrier was observed, names it: every cell with a
    /// commit there acknowledged and not yet cold names the stream from before its first append
    /// until it moves off with them covered (`reactivateAfterCover`, a take's recovery). v2's
    /// barrier is the collector's own fence (`#4147`, `#4057`). A v3 stream's records are MAC'd
    /// under its key, which the collector lacks (board 16490), so it writes none, and goes by what
    /// already bars its host (specs/shared-fast-wal, the `sweep*` rules):
    ///
    /// - a newer stream epoch of its host listed: the host's driver, one per incarnation, appends to
    ///   a stream epoch once it began a newer one never, nor activates a cell on it; it is deleted
    ///   whole (`sweepSupersededWhole`). Its host may be alive: a cell activating on it after the
    ///   states were read was degraded as it registered, its stream epoch stale, and appended
    ///   nothing.
    /// - else, its host's newest stream, whose last segment is a fence, a taker's `CFWX` at its end
    ///   or a `CFTX` in place of it: its host's appends there, and its creating it, fail on that
    ///   object's length whatever it says, and nothing follows a fenced segment; the segments
    ///   before it are deleted, and it stays, the barrier (`sweepKeepsFence`), as v2's `CFTX` does.
    ///   Without it, a live host creates the fenced segment for a cell activated on the rolled one
    ///   before, whose taker walks from a segment gone.
    /// - else (its host's newest stream, unfenced) nothing: no barrier the collector can observe
    ///   keeps a live host from it; deleting it races a cell activating on it after the states were
    ///   read (`NoSweepSupersededWhole`).
    #[cfg(feature = "full")]
    async fn sweep_shared_fast_wal<B: Bucket, F: Bucket>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        fast: &F,
        halted: &mut impl FnMut(usize) -> bool,
        refused_in_a_row: &mut usize,
    ) -> Result<(usize, u64), Error> {
        const BATCH_STREAMS: usize = 512;

        if !self.shared_fast_wal_sweep_authoritative(cold, scoped_to_own, own_number).await? {
            return Ok((0, 0));
        }

        let mut total_deleted = 0usize;
        let mut total_bytes = 0u64;
        let mut append_probed = false;
        let mut batch: Vec<SharedStreamCandidate> = Vec::new();
        let mut streams = SharedStreams::new(fast);
        while !halted(*refused_in_a_row) {
            let Some(stream) = streams.next().await? else { break };
            // Skip single-object `CFTX` streams (already minimal, `#4056`), invalid tails, and v3
            // streams nothing bars their hosts from.
            if stream.sweep().is_none() {
                continue;
            }
            batch.push(stream);
            if batch.len() >= BATCH_STREAMS {
                let (d, b, keep_going) = self
                    .process_shared_wal_sweep_batch(
                        cold,
                        scoped_to_own,
                        own_number,
                        fast,
                        std::mem::take(&mut batch),
                        &mut append_probed,
                        halted,
                        refused_in_a_row,
                    )
                    .await?;
                total_deleted += d;
                total_bytes += b;
                if !keep_going {
                    return Ok((total_deleted, total_bytes));
                }
            }
        }

        if !batch.is_empty() && !halted(*refused_in_a_row) {
            let (d, b, _) = self
                .process_shared_wal_sweep_batch(
                    cold,
                    scoped_to_own,
                    own_number,
                    fast,
                    batch,
                    &mut append_probed,
                    halted,
                    refused_in_a_row,
                )
                .await?;
            total_deleted += d;
            total_bytes += b;
        }
        Ok((total_deleted, total_bytes))
    }

    /// Streams read-only previews of `<cell>wal/` and orphaned shared fast WAL objects in `fast`
    /// that [`Self::sweep_fast_bucket`] would delete or compact in-place, reporting deletions in
    /// [`DryRun::fast_wal`] and 24-byte `CFTX` tail compactions distinctly in
    /// [`DryRun::fast_wal_compacted`] (board 14460, review 483 #3044, review 658 `#4149`, `#4152`).
    #[cfg(feature = "full")]
    pub async fn dry_run_fast_bucket<B: Bucket, F: Bucket, E>(
        &self,
        cold: &B,
        scoped_to_own: bool,
        own_number: Option<u16>,
        fast_url: &str,
        fast: &F,
        mut on_batch: impl FnMut(&DryRun) -> Result<(), E>,
    ) -> Result<Result<(), E>, Error> {
        if !self.exclusive_fast_buckets {
            return Ok(Ok(()));
        }
        let own_number = Self::fast_sweep_own_number(cold, scoped_to_own, own_number).await?;
        let mut cells = std::pin::pin!(crate::cell::listed(fast));
        while let Some(cell) = cells.next().await {
            let cell = cell?;
            if !self.fast_sweep_absent_head_authoritative(cold, scoped_to_own, own_number, cell) {
                continue;
            }
            if crate::head::get(cold, cell).await?.is_some() {
                continue;
            }
            let cold_page = bucket::list_delimited_page(
                cold,
                &cell.prefix(),
                bucket::Page { after: None, max: 1 },
            )
            .await?;
            if !cold_page.objects.is_empty() || !cold_page.prefixes.is_empty() {
                continue;
            }
            // cladefs: a cell made at a fast WAL level with no cold record yet, which the sweep
            // completes the making of rather than delete anything (board 16393).
            if bucket::head(fast, &layout::made(cell)).await?.is_some() {
                continue;
            }
            let cell_wal: Vec<(String, Meta)> = Self::list_cell_wal_in(fast, cell, false)
                .await?
                .into_iter()
                .map(|meta| (fast_url.to_owned(), meta))
                .collect();
            if !cell_wal.is_empty()
                && crate::head::get(cold, cell).await?.is_none_or(|head| head.deleted())
            {
                let extra = DryRun { fast_wal: cell_wal, ..DryRun::default() };
                if let Err(err) = on_batch(&extra) {
                    return Ok(Err(err));
                }
            }
        }
        // Preview orphaned shared fast WAL streams across successive bounded batches using the
        // exact same authoritative filtering as `sweep_shared_fast_wal` (`#4068`, `#4149`, `#4152`).
        if !self.shared_fast_wal_sweep_authoritative(cold, scoped_to_own, own_number).await? {
            return Ok(Ok(()));
        }
        const BATCH_STREAMS: usize = 512;
        async fn emit_shared_dry_batch<F: Bucket, E>(
            dead: Vec<SharedStreamCandidate>,
            fast: &F,
            fast_url: &str,
            on_batch: &mut impl FnMut(&DryRun) -> Result<(), E>,
        ) -> Result<Result<(), E>, Error> {
            const PAGE_SIZE: usize = 256;
            for stream in dead {
                let Some(sweep) = stream.sweep() else { continue };
                if stream.tail == SharedWalTail::Open {
                    let walked = walk_shared_wal_framing(
                        fast,
                        &stream.tail_meta.key,
                        stream.tail_meta.size,
                        stream.format,
                        stream.host_incarnation,
                        stream.stream_epoch,
                        stream.max_seg,
                    )
                    .await?;
                    if walked != SharedWalTail::Open {
                        continue;
                    }
                }
                let (delete_up_to_inclusive, compact_tail) = match (sweep, stream.tail) {
                    (SharedSweep::Whole, _) => (Some(stream.max_seg), false),
                    (SharedSweep::BelowFence, _) => (stream.max_seg.checked_sub(1), false),
                    (SharedSweep::Fenced, SharedWalTail::EmptyFence) => {
                        (stream.max_seg.checked_sub(1), false)
                    }
                    (
                        SharedSweep::Fenced,
                        SharedWalTail::FencedData { .. } | SharedWalTail::Open,
                    ) => (stream.max_seg.checked_sub(1), true),
                    (SharedSweep::Fenced, SharedWalTail::Rolled) => (Some(stream.max_seg), false),
                    (SharedSweep::Fenced, SharedWalTail::Invalid) => continue,
                };
                if let Some(limit_seg) = delete_up_to_inclusive {
                    let mut seg_after: Option<String> = None;
                    let mut deleted: Vec<(String, Meta)> = Vec::new();
                    let mut unexpected_newer = false;
                    loop {
                        let seg_page = bucket::list_delimited_page(
                            fast,
                            &stream.stream_prefix,
                            bucket::Page { after: seg_after.as_deref(), max: PAGE_SIZE },
                        )
                        .await?;
                        for meta in seg_page.objects {
                            if let Kind::SharedWal { host_incarnation, stream_epoch, segment } =
                                layout::kind(&meta.key)
                                && host_incarnation == stream.host_incarnation
                                && stream_epoch == stream.stream_epoch
                            {
                                if segment > stream.max_seg {
                                    unexpected_newer = true;
                                    break;
                                }
                                if segment <= limit_seg {
                                    deleted.push((fast_url.to_owned(), meta));
                                }
                            }
                        }
                        if unexpected_newer {
                            break;
                        }
                        if !deleted.is_empty() {
                            let extra = DryRun {
                                fast_wal: std::mem::take(&mut deleted),
                                ..DryRun::default()
                            };
                            if let Err(err) = on_batch(&extra) {
                                return Ok(Err(err));
                            }
                        }
                        match seg_page.next {
                            Some(next) => seg_after = Some(next),
                            None => break,
                        }
                    }
                    if unexpected_newer {
                        continue;
                    }
                }
                if compact_tail {
                    let extra = DryRun {
                        fast_wal_compacted: vec![(fast_url.to_owned(), stream.tail_meta, 24)],
                        ..DryRun::default()
                    };
                    if let Err(err) = on_batch(&extra) {
                        return Ok(Err(err));
                    }
                }
            }
            Ok(Ok(()))
        }

        let mut batch: Vec<SharedStreamCandidate> = Vec::new();
        let mut streams = SharedStreams::new(fast);
        loop {
            let last = match streams.next().await? {
                Some(stream) => {
                    if stream.sweep().is_some() {
                        batch.push(stream);
                    }
                    false
                }
                None => true,
            };
            if batch.is_empty() || (!last && batch.len() < BATCH_STREAMS) {
                if last {
                    break;
                }
                continue;
            }
            let mut refused = 0usize;
            let dead = self
                .filter_unreferenced_shared_batch(
                    cold,
                    scoped_to_own,
                    own_number,
                    std::mem::take(&mut batch),
                    &mut |_| false,
                    &mut refused,
                )
                .await?;
            if let Err(err) = emit_shared_dry_batch(dead, fast, fast_url, &mut on_batch).await? {
                return Ok(Err(err));
            }
            if last {
                break;
            }
        }
        Ok(Ok(()))
    }

    /// cladefs: a pass over the copy of `cell`, a cell of another bucket, in this one, `own`, its
    /// own bucket, numbered `number` (doc-23, Mirrors; TASK-633.8): what mirrors of `cell`'s
    /// versions copied here, their pins and markers, and the references of children of this
    /// bucket that refer here. `bucket`, routed, reads `cell`'s head in its own bucket and the
    /// children's heads here.
    ///
    /// It reads `cell`'s head first, then lists the copy (`copyRelists`), so that a mirror or fork
    /// it races either shows in the listing or reads the head this read. A reference whose child
    /// has no head, one naming another origin, or one deleted and holding no references of its own
    /// (`copyChecksDead`, board 10446) is retired here; one of a deleted child that still holds
    /// its own children's references stands until those are gone (rule `references_held`). The
    /// copy is kept whole while `cell` lives (`copiesKeptWhileAlive`), a mirror is under way (a
    /// pin), or a child refers here: a live cell cuts versions after this read, whose mirrors take
    /// the objects they share with the copy as copied, and once the cell is deleted it cuts none.
    /// Else its mirrors' holds in `cell`'s bucket go first, then its markers (`markerGoesFirst`),
    /// so that no read is sent here for a version whose objects go, then its objects, then the
    /// marks of references retired here: the cell's prefix here left empty. No digest is recorded:
    /// what it keeps turns on `cell`'s head, in another bucket. A head not to be read deletes
    /// nothing.
    ///
    /// A pin unrefreshed for [`crate::mirror::PIN_STALE`], its mirror's host dead, keeps nothing:
    /// its mirror is begun again here, taking it over, and the copy kept this pass whatever that
    /// mirror came to.
    #[cfg(feature = "full")]
    pub async fn collect_copy(
        &self,
        bucket: &impl Bucket,
        own: &impl Bucket,
        number: u16,
        cell: CellId,
    ) -> Result<Report, Error> {
        let mut report = Report::default();
        let alive = crate::head::get(bucket, cell).await?.is_some_and(|head| !head.deleted());
        let listed = bucket::list(own, &cell.prefix()).await?;
        let (mut pinned, mut referring) = (false, Vec::new());
        // Stale pins grouped by version `at`, each carrying its key (v33 per-run or legacy
        // v31/v32) so the pass resumes the mirror once per version and then reaps the stale pins.
        let mut stale: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
        // The versions of the copy, by what is listed of them: whose mirrors' holds go with it.
        let mut ats = BTreeSet::new();
        let marks: BTreeSet<&str> = (listed.iter())
            .filter(|meta| matches!(layout::kind(&meta.key), Kind::Retired { .. }))
            .map(|meta| meta.key.as_str())
            .collect();
        for meta in &listed {
            match layout::kind(&meta.key) {
                Kind::Mirror { at, .. }
                | Kind::Pin { at, .. }
                | Kind::Reference { at, .. }
                | Kind::Retired { at, .. }
                | Kind::Checkpoint { segment: at, .. } => drop(ats.insert(at)),
                _ => {}
            }
            match layout::kind(&meta.key) {
                // cladefs: keys of formats before this one, refused as a pass over the cell does.
                Kind::Former { cell, format } => return Err(Error::Format { cell, format }),
                Kind::Pin { at, .. } if crate::mirror::stale(own, meta) => {
                    stale.entry(at).or_default().push(meta.key.as_str());
                }
                Kind::Pin { .. } => pinned = true,
                Kind::Reference { at, child, .. } => referring.push((at, child, meta.key.as_str())),
                _ => {}
            }
        }
        let mut standing = false;
        let mut gone = Vec::new();
        for (at, child, key) in referring {
            let marked = layout::retired_of(key).is_some_and(|mark| marks.contains(mark.as_str()));
            let lives = !marked
                && match crate::head::get(bucket, child).await? {
                    Some(head) if head.origin().is_some_and(|o| (o.parent, o.at) == (cell, at)) => {
                        !head.deleted()
                            || (rules().references_held && has_references(bucket, child).await?)
                    }
                    _ => false,
                };
            match lives {
                true => standing = true,
                false => gone.push(key),
            }
        }
        // Nothing of it needed, it goes whole: all holds in A for this bucket of every version of
        // the copy (found via prefix LIST, covering both v33 per-run holds and legacy v31/v32
        // single-key holds, board 11699) go first, then its markers here, then what they named,
        // then the marks.
        let whole = !(alive || pinned || !stale.is_empty() || standing);
        let mut holds = Vec::new();
        if whole {
            for &at in &ats {
                if let Some(meta) =
                    bucket::head(bucket, &layout::legacy_hold(cell, at, number)).await?
                {
                    holds.push(meta.key);
                }
                for meta in bucket::list(bucket, &layout::holds(cell, at, number)).await? {
                    if matches!(
                        layout::kind(&meta.key),
                        Kind::Hold { parent, at: held_at, bucket: of }
                            if parent == cell && held_at == at && of == number
                    ) {
                        holds.push(meta.key);
                    }
                }
            }
        }
        let holds: Vec<&str> = holds.iter().map(String::as_str).collect();
        let of = |kind: fn(&Kind) -> bool| -> Vec<&Meta> {
            listed.iter().filter(|meta| kind(&layout::kind(&meta.key))).collect()
        };
        let markers = of(|kind| matches!(kind, Kind::Mirror { .. }));
        let copied = of(|kind| {
            matches!(
                kind,
                Kind::Segment { .. }
                    | Kind::Extent { .. }
                    | Kind::Checkpoint { .. }
                    // cladefs: a fork's read evidence written here, routed nowhere else
                    // (TASK-702.2).
                    | Kind::Evidence { .. }
                    // cladefs: the cell's head, which mirrors before board 16402's copied with a
                    // version recovered from no checkpoint, and nothing reads here.
                    | Kind::Head { .. }
            )
        });
        let written: Vec<String> = gone.iter().filter_map(|key| layout::retired_of(key)).collect();
        let marks: BTreeSet<&str> =
            marks.into_iter().chain(written.iter().map(String::as_str)).collect();
        // cladefs: all it deletes taken from its sweep's budget at once, or nothing deleted (board
        // 8529): the references gone, and, if it goes whole, the rest. Not what a mirror it
        // resumes moves here, which copies each reference here before it retires it there.
        let (objects, bytes) = match whole {
            true => (
                gone.len() + holds.len() + markers.len() + copied.len() + marks.len(),
                markers.iter().chain(&copied).map(|meta| meta.size).sum(),
            ),
            false => (gone.len(), 0),
        };
        if !self.may_delete(objects, bytes) {
            return Ok(report);
        }
        if !gone.is_empty() {
            lifecycle::retire(own, &gone).await?;
            report.retired += gone.len();
        }
        for (&at, stale_pins) in &stale {
            let resumed = crate::mirror::mirror(bucket, own, number, cell, at).await?;
            log::info!("collector: {cell}'s mirror at {at:x}, its pin stale, again: {resumed:?}");
            // Reap stale per-run (and legacy) pins once resumed (board 11699): when the version
            // is marked, leave matching holds in A for GcUnhold; when unmarked, delete each stale
            // pin's matching hold in A first, then the stale pin in B so a crash between leaves
            // the pin for the next pass.
            let reap_holds = match resumed {
                crate::mirror::Mirrored::UnderWay => continue,
                crate::mirror::Mirrored::Done { retired, .. } => {
                    report.retired += retired;
                    false
                }
                crate::mirror::Mirrored::Unnamed => true,
                crate::mirror::Mirrored::GaveUp(_) => {
                    match bucket::get(own, &layout::mirror(cell, at)).await? {
                        Some(object) => !layout::Mirror::decode(&object.bytes)?.is_marked(),
                        None => true,
                    }
                }
            };
            if reap_holds {
                let stale_holds: Vec<String> =
                    stale_pins.iter().filter_map(|key| layout::hold_of_pin(key, number)).collect();
                let stale_holds: Vec<&str> = stale_holds.iter().map(String::as_str).collect();
                bucket::delete_all(bucket, &stale_holds).await?;
            }
            bucket::delete_all(own, stale_pins).await?;
        }
        if !whole {
            self.observe_copy(own, cell, &listed, false, &[]);
            return Ok(report);
        }
        bucket::delete_all(bucket, &holds).await?;
        for metas in [&markers, &copied] {
            let keys: Vec<&str> = metas.iter().map(|meta| meta.key.as_str()).collect();
            bucket::delete_all(own, &keys).await?;
        }
        bucket::delete_all(own, &marks.into_iter().collect::<Vec<_>>()).await?;
        // What it deleted of the copy, not the marks, its own, which a pass over a child here may
        // have written as this one ran.
        let mut deleted_metas = Vec::new();
        for metas in [markers, copied] {
            report.deleted += metas.len();
            report.deleted_bytes += metas.iter().map(|meta| meta.size).sum::<u64>();
            if self.observer.is_some() {
                deleted_metas.extend(metas);
            }
        }
        self.observe_copy(own, cell, &listed, true, &deleted_metas);
        Ok(report)
    }

    /// cladefs: returns `true` when `bucket` is a single-bucket handle (not routing across
    /// buckets) whose `identity` shows `cell` belongs to a different bucket (a mirrored copy,
    /// board 15134). Such copies belong to [`Collector::collect_copy`] and must never be collected
    /// by a single-bucket `collect_cell` or `dry_run_cell` pass.
    async fn is_foreign_in_single_bucket(
        bucket: &impl Bucket,
        cell: CellId,
    ) -> Result<bool, Error> {
        if bucket.mirrors().is_some() {
            return Ok(false);
        }
        let Some(of) = layout::routed_to(&cell.prefix()) else {
            return Ok(false);
        };
        let own = crate::identity::get(bucket).await?.map(|id| id.number);
        Ok(own.is_some_and(|number| number != of))
    }

    /// cladefs: one pass over `cell`, as `holder`, which must differ from every other pass's over
    /// the cell: [`Error::Left`] if it leaves the cell to another, as its lease says.
    ///
    /// It takes the cell's lease, reading what the last pass to end recorded there, and lists the
    /// cell. A listing of the digest recorded is decided as it was: the pass deletes nothing,
    /// recovering nothing (TASK-395.6). Otherwise it passes in full. It records what it found as
    /// it lets the lease go, in the one write ([`Collector::release`]).
    pub async fn collect_cell(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
    ) -> Result<Report, Error> {
        if Self::is_foreign_in_single_bucket(bucket, cell).await? {
            return Ok(Report { skipped: 1, ..Report::default() });
        }
        if cell.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&cell.tenant) {
            lifecycle::delete_existing(bucket, cell, holder, u64::MAX).await?;
        }
        let found = passed::found(bucket, cell).await?;
        let looked = match &found {
            Some(object) => match self.look(bucket, cell, holder, object).await? {
                Looked::Unchanged(report) => return Ok(report),
                Looked::Changed(listed, epoch, ephemeral) => Some((listed, epoch, ephemeral)),
                Looked::Unrecorded => None,
            },
            None => None,
        };
        let Some(mut taken) = self.take(bucket, cell, holder, found).await? else {
            return Ok(Report::default());
        };
        // The look's listing is this pass's if its taking came next, no other between: as if it
        // listed once it took, the passes before it fenced alike, those deleting since their
        // checks doing so either way (TASK-455). Else it lists anew.
        let (listed, ephemeral) = match looked {
            Some((listed, epoch, ephemeral)) if taken.epoch == epoch + 1 => {
                (Some(listed), ephemeral)
            }
            _ => (first_listing(bucket, cell).await?, EphemeralCheck::Unchecked),
        };
        let recorded = taken.passed.take();
        let collected = self.collect_held(bucket, cell, &taken, recorded, listed, ephemeral).await;
        let ended = match &collected {
            Ok((_, passed)) => PassEnd::Through(passed.clone()),
            // The pass's failure, its caller's below: its lease says it ended.
            Err(_) => PassEnd::Failed,
        };
        self.release(bucket, cell, &taken, ended).await?;
        collected.map(|(report, _)| report)
    }

    /// cladefs: a look at `cell`, whose collector lease is `found`, for a pass of `holder`, before
    /// it takes the lease (TASK-455): the cell left to another pass, as the lease says
    /// ([`Error::Left`]); or, its listing of the digest the last pass in full recorded, the pass
    /// that skips it, which writes nothing and deletes nothing but the read evidence past each
    /// tenant's newest of each version, which nothing relies on ([`Collector::trim_evidence`], TASK-702.2): no
    /// other pass need be fenced, and it costs the lease's read and the listing. None: the pass
    /// goes on, taking the lease, with the look's listing and the lease's epoch it read.
    async fn look(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
        found: &bucket::Object,
    ) -> Result<Looked, Error> {
        let lease = CollectorLease::decode(cell, &found.bytes)?;
        if let Some(left) = lease.leaves(holder, self.holding, bucket.now()) {
            return Err(Error::Left(left));
        }
        let epoch = lease.epoch;
        let Some(passed) = lease.passed.filter(|passed| passed.listing.is_some()) else {
            return Ok(Looked::Unrecorded);
        };
        let Some(listed) = first_listing(bucket, cell).await? else {
            return Ok(Looked::Unrecorded);
        };
        if !passed.holds_for(&listed) {
            return Ok(Looked::Changed(listed, epoch, EphemeralCheck::Unchecked));
        }
        if let Some(decommissioned) =
            self.check_retired_ephemeral(bucket, cell, &listed.objects).await?
        {
            return Ok(Looked::Changed(listed, epoch, EphemeralCheck::Retired(decommissioned)));
        }
        let skipped = Report { skipped: 1, ..Report::default() };
        Ok(Looked::Unchanged(
            self.trim_evidence(bucket, cell, Some(lease.format), &listed, skipped).await?,
        ))
    }

    /// cladefs: checks whether `objects` holds any ephemeral reference under `cell` that should
    /// now be retired because its child's tenant was shredded or its host's incarnation has a
    /// decommissioned tombstone in `cell`'s bucket (board 9968, hotbed question 544): both live
    /// outside `cell`'s prefix, so an unchanged cell listing digest must not skip retiring them.
    /// Returns `Some(decommissioned)` (the subset of non-shredded incarnations under `cell` that
    /// have tombstones, reused by `collect_held` without repeating bucket lookups; hotbed review
    /// 120 finding 455) when at least one ephemeral reference must be retired, or `None` if all
    /// ephemeral references under `cell` remain live.
    async fn check_retired_ephemeral(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        objects: &BTreeMap<String, Meta>,
    ) -> Result<Option<BTreeSet<u64>>, bucket::Refused> {
        let mut any_shredded = false;
        let mut check_incarnations = BTreeSet::new();
        for key in objects.keys() {
            if let Kind::Ephemeral { parent, incarnation, child, .. } = layout::kind(key)
                && parent == cell
            {
                if child.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&child.tenant) {
                    any_shredded = true;
                } else {
                    check_incarnations.insert(incarnation);
                }
            }
        }
        let decommissioned = decommissioned_incarnations(bucket, cell, &check_incarnations).await?;
        if any_shredded || !decommissioned.is_empty() { Ok(Some(decommissioned)) } else { Ok(None) }
    }

    /// cladefs: orphaned ephemeral references under `cell` whose child belongs to a tenant in
    /// `self.shredded` or whose host incarnation has a decommissioned tombstone in `cell`'s bucket
    /// (board 9968, hotbed question 544), paired with their ephemeral index keys. Reuses
    /// `prechecked` from `look()` when present (hotbed review 120 finding 455); otherwise makes
    /// zero requests when `objects` holds no ephemeral references, one HEAD for a single distinct
    /// incarnation, or one delimited listing of `ephemeral/<bucket>/` for multiple incarnations.
    async fn retired_ephemeral<'a>(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        objects: &'a BTreeMap<String, Meta>,
        prechecked: Option<&BTreeSet<u64>>,
    ) -> Result<Vec<(&'a str, String)>, bucket::Refused> {
        let mut ephemeral = Vec::new();
        let mut check_incarnations = BTreeSet::new();
        for key in objects.keys() {
            if let Kind::Ephemeral { parent, at, incarnation, child } = layout::kind(key)
                && parent == cell
            {
                let shredded =
                    child.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&child.tenant);
                if !shredded && prechecked.is_none() {
                    check_incarnations.insert(incarnation);
                }
                ephemeral.push((key.as_str(), at, incarnation, child, shredded));
            }
        }
        if ephemeral.is_empty() {
            return Ok(Vec::new());
        }
        let fetched;
        let decommissioned = match prechecked {
            Some(known) => known,
            None => {
                fetched = decommissioned_incarnations(bucket, cell, &check_incarnations).await?;
                &fetched
            }
        };
        Ok(ephemeral
            .into_iter()
            .filter(|(_, _, incarnation, _, shredded)| {
                *shredded || decommissioned.contains(incarnation)
            })
            .map(|(ref_key, at, incarnation, child, _)| {
                (ref_key, layout::ephemeral_index(incarnation, cell, at, child))
            })
            .collect())
    }

    /// cladefs: a pass over `cell`, which holds its lease as `taken` says, and what the last pass
    /// to end recorded, `recorded`: what it did, and what it records, if anything. Its listing the
    /// one that pass decided by, it decides as that one did, everything a pass decides by being
    /// under the cell's prefix (doc-7, Passes that skip; TASK-395.6), whatever process that pass
    /// was of: it recovers nothing, deletes nothing but read evidence nothing relies on
    /// ([`trim_evidence`]), and records nothing new. It retires no reference again: that pass's
    /// retirements were marked (TASK-395.14). An unchanged dead cell costs a pass its lease and its
    /// listing.
    async fn collect_held(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
        recorded: Option<Passed>,
        listed: Option<Listed>,
        ephemeral: EphemeralCheck,
    ) -> Result<(Report, Option<Passed>), Error> {
        let prechecked = match ephemeral {
            EphemeralCheck::Retired(decommissioned) => Some(decommissioned),
            EphemeralCheck::Unchecked => {
                if let Some(listed) = &listed
                    && recorded.as_ref().is_some_and(|passed| passed.holds_for(listed))
                {
                    match self.check_retired_ephemeral(bucket, cell, &listed.objects).await? {
                        None => {
                            let skipped = Report { skipped: 1, ..Report::default() };
                            let lease_format =
                                layout::format_for_storage(bucket.storage_for(cell).await?);
                            return Ok((
                                self.trim_evidence(
                                    bucket,
                                    cell,
                                    Some(lease_format),
                                    listed,
                                    skipped,
                                )
                                .await?,
                                None,
                            ));
                        }
                        Some(decommissioned) => Some(decommissioned),
                    }
                } else {
                    None
                }
            }
        };
        let mut remembered = Remembered::default();
        let survey = remembered.survey(bucket, cell, taken.epoch, Writes::Some, listed, false);
        let Some(pass) = survey.await? else {
            return Ok((Report::default(), None));
        };
        if pass.is_mirrored_copy() {
            return Ok((Report { skipped: 1, ..Report::default() }, None));
        }
        // cladefs: a take of the cell mid-way (doc-33): nothing deleted, its listing recorded, which
        // a pass decides by as this one did while it holds.
        if pass.taking() {
            let Recording { digest, usage, .. } = &pass.recording;
            let passed = Passed { listing: *digest, usage: usage.clone() };
            return Ok((Report { taking: 1, ..Report::default() }, Some(passed)));
        }
        let mut report = Report::default();
        if !self.renew(bucket, cell, taken).await? {
            return Ok((report, None));
        }
        let mut doomed = pass.fates(bucket, &self.shredded)?;
        let retired_ephemeral =
            self.retired_ephemeral(bucket, cell, &pass.objects, prechecked.as_ref()).await?;
        // cladefs: gather dead-cell fast WAL candidates before fencing check and before the
        // single budget reservation so a pass either approves all cold + fast deletions together
        // or mutates nothing, retains the final head when the named fast WAL bucket is not
        // reachable by this collector (including keyless/wasm builds, review 484 #3053), and
        // requires authoritative ownership for headless prefixes (board 14460, review 483 #3041,
        // #3043, review 484 #3051, #3052).
        #[cfg(feature = "full")]
        let fast_wal = self.gather_pass_fast_wal(bucket, cell, &pass).await?;
        #[cfg(feature = "full")]
        let active_reachable = fast_wal.active_reachable;
        #[cfg(not(feature = "full"))]
        let active_reachable = pass.left_wals().is_none_or(|wals| wals.is_empty());
        // A pass a later one took the lease from stops.
        if !self.holds(bucket, cell, taken).await? {
            return Ok((report, None));
        }
        let retired = pass.retired();
        let mut removal = pass.removal(&doomed);
        if !active_reachable {
            removal = None;
            withhold_states(&mut doomed);
        }
        #[cfg(feature = "full")]
        let (fast_wal_objects, fast_wal_bytes): (usize, u64) = (
            fast_wal.buckets.iter().map(|(_, _, wal)| wal.len()).sum(),
            fast_wal.buckets.iter().flat_map(|(_, _, wal)| wal.iter()).map(|meta| meta.size).sum(),
        );
        #[cfg(not(feature = "full"))]
        let (fast_wal_objects, fast_wal_bytes): (usize, u64) = (0, 0);
        // cladefs: past its sweep's budget, it deletes nothing, as one fenced, and records nothing
        // new, so that the next pass decides anew (board 8529): what it would delete, the head of
        // its cell if it goes whole, any fast WAL objects, and the references it would retire.
        let head = removal.as_ref().and_then(|removal| removal.head);
        let objects = doomed.len()
            + usize::from(head.is_some())
            + retired.len()
            + retired_ephemeral.len()
            + pass.recording.stale.len()
            + fast_wal_objects;
        let bytes =
            doomed.iter().copied().chain(head).map(|meta| meta.size).sum::<u64>() + fast_wal_bytes;
        if !self.may_delete(objects, bytes) {
            return Ok((report, None));
        }
        // Many at once, in batches where the backend deletes so, in any order: none of it is what a
        // live cell needs, whatever else goes (TASK-395.5). cladefs: a dead cell's states last,
        // after the fast WAL objects they may alone name, so that a pass stopping between leaves
        // the next one them to find the WALs by (doc-33).
        let late = |meta: &&Meta| pass.left_wals().is_some() && is_state(meta);
        let (states, first): (Vec<&Meta>, Vec<&Meta>) = doomed.iter().copied().partition(late);
        let keys: Vec<&str> = first.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(bucket, &keys).await?;
        report.deleted += doomed.len();
        report.deleted_bytes += doomed.iter().map(|meta| meta.size).sum::<u64>();
        // Retired for good, marked first, once: its cell, dead, changes no more, and its next
        // passes skip it (TASK-395.14); a clone's made unmarked, its one writer done with it
        // (TASK-455). The cell's own references listed marked, written again since their
        // retirements, deleted (TASK-395.13).
        let (marked, unmarked): (Vec<_>, Vec<_>) = retired.into_iter().partition(|r| r.1);
        let keys = |retired: &[(String, bool)]| -> Vec<String> {
            retired.iter().map(|(key, _)| key.clone()).collect()
        };
        let (marked, unmarked) = (keys(&marked), keys(&unmarked));
        lifecycle::retire(bucket, &marked.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        bucket::delete_all(bucket, &unmarked.iter().map(String::as_str).collect::<Vec<_>>())
            .await?;
        // cladefs: and here, under cells of other buckets, where a mirror moved them, or forks
        // wrote them, those cells' versions mirrored here (TASK-633.8): the copy's pass keeps a
        // reference of a child deleted standing, until this one, its cell dead, retires it, counted
        // apart from its original there.
        if let Some(here) = bucket.mirrors() {
            let all: Vec<&str> = marked.iter().chain(&unmarked).map(String::as_str).collect();
            report.retired += here.retire(&all).await?;
        }
        let stale: Vec<&str> = pass.recording.stale.iter().map(String::as_str).collect();
        bucket::delete_all(bucket, &stale).await?;
        if !retired_ephemeral.is_empty() {
            let ref_keys: Vec<&str> =
                retired_ephemeral.iter().map(|(ref_key, _)| *ref_key).collect();
            let idx_keys: Vec<&str> =
                retired_ephemeral.iter().map(|(_, idx_key)| idx_key.as_str()).collect();
            bucket::delete_all(bucket, &ref_keys).await?;
            bucket::delete_all(bucket, &idx_keys).await?;
        }
        report.retired += marked.len() + unmarked.len() + stale.len() + retired_ephemeral.len();
        // cladefs: once a cell's head is deleted (`Head::FINAL`) or absent, no writer can ever
        // take it again; reclaim its fast WAL objects before removing the final head so a crash
        // mid-pass cannot orphan fast WAL objects (board 14460).
        #[cfg(feature = "full")]
        for (_, fast, wal) in &fast_wal.buckets {
            let keys: Vec<&str> = wal.iter().map(|meta| meta.key.as_str()).collect();
            bucket::delete_all(&**fast, &keys).await?;
            report.deleted += keys.len();
            report.deleted_bytes += wal.iter().map(|meta| meta.size).sum::<u64>();
        }
        let keys: Vec<&str> = states.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(bucket, &keys).await?;
        // cladefs: a dead cell nothing will need again goes whole, its retirements made: its head,
        // then its lease (TASK-455), the collector's own, which the report counts not, as it counts
        // not its taking. It records nothing: nothing is left to record it in.
        if let Some(removal) = removal {
            let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?);
            report.removed += removal.remove(bucket).await?;
            report.deleted += usize::from(removal.head.is_some());
            report.deleted_bytes += removal.head.map_or(0, |meta| meta.size);
            self.observe_pass(
                bucket,
                cell,
                Some(lease_format),
                &pass,
                &doomed,
                &retired_ephemeral,
                Some(&removal),
            );
            return Ok((report, None));
        }
        let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?);
        self.observe_pass(
            bucket,
            cell,
            Some(lease_format),
            &pass,
            &doomed,
            &retired_ephemeral,
            None,
        );
        // What the cell takes now: as listed, less what went.
        let mut usage = pass.recording.usage.clone();
        doomed.iter().for_each(|meta| usage.remove(&meta.key, meta.size));
        for &(ref_key, _) in &retired_ephemeral {
            if let Some(meta) = pass.objects.get(ref_key) {
                usage.remove(&meta.key, meta.size);
            }
        }
        let record_listing = retired_ephemeral.is_empty() && active_reachable;
        let listing = if record_listing { pass.recorded_listing(&doomed) } else { None };
        Ok((report, Some(Passed { listing, usage })))
    }

    /// cladefs: takes `cell`'s lease for a pass of `holder`, holding it as the collector's
    /// [`Holding`] says, at the epoch after the last pass's, fencing that pass, if the cell has
    /// anything a pass goes by ([`passable`]): asked only where it has no lease yet, as a pass of
    /// this format that took one asked it then, and the format of a cell's objects never changes
    /// (AGENTS.md: no migrations). A lease of another format, [`Error::Format`]. Unless another
    /// holds it, unexpired ([`crate::Left::Held`]), or one ended since the sweep began
    /// ([`crate::Left::Swept`]): then it leaves the cell to that pass, writing nothing.
    async fn take(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
        found: Option<bucket::Object>,
    ) -> Result<Option<LeaseTaking>, Error> {
        if found.is_none() && !passable(bucket, cell).await? {
            return Ok(None);
        }
        passed::take(bucket, cell, found, holder, self.holding).await.map(Some)
    }

    /// cladefs: whether the pass that took `cell`'s lease as `taken` says holds it still, renewing
    /// it for as long again as a pass holds it, if it does: what a pass checks before it deletes.
    async fn holds(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
    ) -> Result<bool, Error> {
        match self.holding.lease {
            0 => Ok(!fenced(bucket, cell, taken.epoch).await?),
            _ => self.renew(bucket, cell, taken).await,
        }
    }

    /// cladefs: renews `cell`'s lease for the pass that took it as `taken` says, for as long again
    /// as a pass holds it, if it holds it still: whether it does. A collector holding cells for no
    /// time writes nothing, and goes on: it checks before it deletes ([`Collector::holds`]).
    async fn renew(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
    ) -> Result<bool, Error> {
        if self.holding.lease == 0 {
            return Ok(true);
        }
        let until = bucket.now().saturating_add(self.holding.lease);
        passed::change(bucket, cell, taken, |found| CollectorLease { until, ..found }).await
    }

    /// cladefs: lets `cell`'s lease go, which the pass that took it as `taken` says holds, if it
    /// does, as the pass `ended`: recording what it went through to, if anything, in the same
    /// write. Other passes take the cell at once after it, and a sweep that began before a pass
    /// went through leaves the cell to it. A collector holding cells for no time writes only what a
    /// pass records: its passes hold nothing.
    async fn release(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
        ended: PassEnd,
    ) -> Result<(), Error> {
        let holds = self.holding.lease != 0;
        let (went_through, passed) = match ended {
            PassEnd::Through(passed) => (true, passed),
            PassEnd::Failed => (false, None),
        };
        if !holds && passed.is_none() {
            return Ok(());
        }
        let now = bucket.now();
        let release = |found: CollectorLease| {
            let ended = if holds && went_through { now } else { found.ended };
            let until = if holds { 0 } else { found.until };
            let passed = passed.clone().or(found.passed);
            CollectorLease { until, ended, passed, ..found }
        };
        passed::change(bucket, cell, taken, release).await.map(drop)
    }

    /// cladefs: what a pass over `cell` would delete, writing nothing (TASK-264): not taking the
    /// cell's collector lease, which would fence a pass that deletes, running meanwhile, out of its
    /// deletes; and what references it would retire ([`DryRun::retired`]). It goes by the lease's
    /// epoch as it starts, as a pass by the epoch it takes, to tell whether a pass that deletes ran
    /// meanwhile ([`DryRun::fenced`]). Where a pass would give up on a fork of a version deleted,
    /// writing its record, it takes the fork as given up on, as a pass mostly finds it. It goes
    /// over the cell in full, whatever the last pass recorded.
    pub async fn dry_run_cell(&self, bucket: &impl Bucket, cell: CellId) -> Result<DryRun, Error> {
        if Self::is_foreign_in_single_bucket(bucket, cell).await? {
            return Ok(DryRun::default());
        }
        // Match `Collector::take`'s passability precondition (review 484 #3056, review 485 #3066):
        // a cell with neither a collector lease nor any cold object/subprefix (including
        // reference-only/hold-only prefixes that `passed::list` separates out) is skipped by
        // `collect_cell` and therefore also yields an empty dry run.
        let found_lease = passed::found(bucket, cell).await?;
        if found_lease.is_none() && !passable(bucket, cell).await? {
            return Ok(DryRun::default());
        }
        let epoch = match &found_lease {
            Some(object) => CollectorLease::decode(cell, &object.bytes)?.epoch,
            None => 0,
        };
        let listed = first_listing(bucket, cell).await?;
        let mut remembered = Remembered::default();
        let shredded_cell =
            cell.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&cell.tenant);
        let surveyed = remembered.survey(bucket, cell, epoch, Writes::None, listed, shredded_cell);
        let pass = match surveyed.await {
            Ok(Some(pass)) => pass,
            Ok(None) => return Ok(DryRun { fenced: true, ..DryRun::default() }),
            // cladefs: the record changing as it read it (doc-33): a pass would delete nothing.
            Err(Error::Left(Left::Reread)) => return Ok(DryRun::default()),
            Err(error) => return Err(error),
        };
        // cladefs: nor of a cell whose take is mid-way.
        if pass.is_mirrored_copy() || pass.taking() {
            return Ok(DryRun::default());
        }
        // cladefs: a shredded tenant's cell the survey read as deleted, as a pass deletes it
        // first ([`Collector::collect_cell`]).
        #[cfg(feature = "full")]
        let candidates = self.gather_pass_fast_wal(bucket, cell, &pass).await?;
        #[cfg(feature = "full")]
        let active_reachable = candidates.active_reachable;
        #[cfg(not(feature = "full"))]
        let active_reachable = pass.left_wals().is_none_or(|wals| wals.is_empty());
        let doomed_refs = pass.doomed(bucket, &self.shredded, active_reachable)?;
        self.observe_pass(bucket, cell, None, &pass, &doomed_refs, &[], None);
        let doomed = doomed_refs.into_iter().cloned().collect();
        #[cfg_attr(not(feature = "full"), allow(unused_mut))]
        let mut fast_wal = Vec::new();
        #[cfg(feature = "full")]
        for (url, _, metas) in candidates.buckets {
            for meta in metas {
                fast_wal.push((url.clone(), meta));
            }
        }
        let mut retired: Vec<String> = pass.retired().into_iter().map(|(key, _)| key).collect();
        retired.extend(pass.recording.stale.iter().cloned());
        retired.extend(
            self.retired_ephemeral(bucket, cell, &pass.objects, None)
                .await?
                .into_iter()
                .map(|(ref_key, _)| ref_key.to_owned()),
        );
        Ok(DryRun {
            doomed,
            fast_wal,
            fast_wal_compacted: Vec::new(),
            retired,
            fenced: fenced(bucket, cell, epoch).await?,
        })
    }
}

/// cladefs: the subset of `incarnations` that have a decommissioned tombstone in `cell`'s bucket
/// (board 9968, hotbed review 120 finding 455): zero requests when empty, one HEAD for a single
/// incarnation, or one delimited listing of `ephemeral/<bucket>/` for multiple incarnations so a
/// cell forked by many hosts never pays serial per-host HEADs.
async fn decommissioned_incarnations(
    bucket: &impl Bucket,
    cell: CellId,
    incarnations: &BTreeSet<u64>,
) -> Result<BTreeSet<u64>, bucket::Refused> {
    let mut found = BTreeSet::new();
    match incarnations.len() {
        0 => {}
        1 => {
            let &incarnation = incarnations.iter().next().expect("len == 1");
            if lifecycle::decommissioned(bucket, incarnation, cell).await? {
                found.insert(incarnation);
            }
        }
        _ => {
            let number = layout::ephemeral_bucket(cell);
            let listed = bucket::list_delimited(bucket, &layout::ephemeral_hosts(number)).await?;
            for meta in &listed.objects {
                if let Some((of, incarnation)) = layout::decommissioned_of(&meta.key)
                    && of == number
                    && incarnations.contains(&incarnation)
                {
                    found.insert(incarnation);
                }
            }
        }
    }
    Ok(found)
}

/// cladefs: whether `Collector::look` already ran the out-of-cell ephemeral retirement check for
/// its listing (hotbed review 120 finding 455).
enum EphemeralCheck {
    /// `look()` did not run an ephemeral retirement check for this listing.
    Unchecked,
    /// `look()` found at least one ephemeral reference to retire and already resolved which of
    /// the cell's non-shredded incarnations are decommissioned.
    Retired(BTreeSet<u64>),
}

/// cladefs: what a look at a cell found, before its pass took the lease ([`Collector::look`]).
enum Looked {
    /// The cell as the last pass in full recorded it: the pass that skips it, writing nothing.
    Unchanged(Report),
    /// Changed: its listing, the lease's epoch the look read, and any prechecked decommissioned
    /// incarnations from `look()`.
    Changed(Listed, u64, EphemeralCheck),
    /// The last pass recorded no listing: nothing to look at.
    Unrecorded,
}

/// cladefs: how a pass over a cell ended, which its letting go of the cell's lease writes
/// ([`Collector::release`]).
enum PassEnd {
    /// It went through, deleting what it found to, recording this, if anything.
    Through(Option<Passed>),
    /// It failed: the next pass decides anew.
    Failed,
}

impl Remembered {
    /// What a pass over `cell` of the cell's collector lease's `epoch` finds: every object of the
    /// cell `listed` before it read anything else ([`first_listing`]), and what the live cells
    /// and the origins referred to need of them; none if a later pass took the lease from it as
    /// it found what a live cell needs lost (TASK-180). It writes what giving up on forks needs,
    /// if `writes` says so.
    async fn survey(
        &mut self,
        bucket: &impl Bucket,
        cell: CellId,
        epoch: u64,
        writes: Writes,
        listed: Option<Listed>,
        shredded_cell: bool,
    ) -> Result<Option<Pass>, Error> {
        let early = listed.is_some();
        // Without the rule that they are listed after the states, with the candidates, and never
        // again, as a test shows it needed.
        let listed_first = match rules().references_relisted {
            true => None,
            false => Some(referenced(bucket, cell).await?),
        };
        // What the listing of the cell holds serves the first listing of the records, and of each
        // cell's checkpoints, that the pass makes (TASK-395.16).
        let objects = listed.as_ref().map(|listed| &listed.objects);
        let checkpoints = Checkpoints::new(bucket, 0).listed(objects);
        let mut record = self.record(bucket, cell, objects).await?;
        if shredded_cell
            && let Some(head) = &mut record
            && !head.deleted()
        {
            head.epoch = Head::FINAL;
            head.token = u64::MAX;
            head.versions.clear();
        }
        let mut live = Live::default();
        let read = self.read(bucket, &checkpoints, cell, &mut record, &mut live, writes);
        let read = match read.await {
            // cladefs: a take mid-way: no origin read, the cell left whole ([`Pass::taking`]).
            Ok(()) if live.mid_take && rules().states_trusted => Ok(BTreeSet::new()),
            Ok(()) => {
                let referenced = match listed_first {
                    Some(listed) => listed,
                    None => referenced(bucket, cell).await?,
                };
                let by = KeptBy::Referred;
                let view = record.as_ref().filter(|record| record.of_states());
                keep_origins(bucket, (&checkpoints, view), &mut live, &referenced, by)
                    .await
                    .map(|()| referenced)
            }
            Err(error) => Err(error),
        };
        let referenced = match read {
            Ok(referenced) => referenced,
            // Fenced, it read what the pass that fenced it, deleting since, may have found no live
            // cell needs: a version deleted, read live before, and its fork being made, read after
            // (TASK-180). It stops, as it would before deleting.
            Err(Error::Lost(_)) if fenced(bucket, cell, epoch).await? => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        drop(checkpoints);
        // What a pass listing the cell as it did decides as it did, unless it went by more than the
        // cell: a version of another cell's record, a version's cell's head read for a clone being
        // made, or a host decommissioned tombstone for an unpromoted ephemeral-promotion head
        // (board 15005, review 236 findings 1218-1219).
        let forking_elsewhere = record.as_ref().is_some_and(|record| {
            !record.deleted()
                && (forked_from(record).is_some_and(|from| from != cell)
                    || record.promoting.is_some())
        });
        let settled = early && !live.unsettled && !forking_elsewhere;
        let listed = match listed {
            Some(listed) => listed,
            None => passed::list(bucket, cell).await?,
        };
        let Listed { objects, digest, usage, stale, references } = listed;
        // cladefs: a dead cell's fast WALs, as every state of it listed names them (doc-33), read
        // before any of them goes.
        let state_wals = match record.as_ref().is_none_or(Head::deleted) {
            true => state_wals(bucket, cell, &objects).await?,
            false => BTreeSet::new(),
        };
        let recording = Recording { digest: settled.then_some(digest), usage, stale, references };
        let found = (objects, record, live, referenced, recording);
        Ok(Some(Pass::new(cell, found, state_wals)))
    }

    /// Reads the state of `cell`, its head `record`, live, into `live`, and those of its versions.
    /// A pass fenced as it found what a live cell needs lost stops, where its caller sees it.
    async fn read(
        &mut self,
        bucket: &impl Bucket,
        checkpoints: &Checkpoints<'_, impl Bucket>,
        cell: CellId,
        record: &mut Option<Head>,
        live: &mut Live,
        writes: Writes,
    ) -> Result<(), Error> {
        // A pass holding its cell's lease, as only one that writes does: no dry run (hotbed review
        // 777).
        if matches!(writes, Writes::Some)
            && record.as_ref().is_some_and(|head| {
                !head.deleted() && matches!(head.made, crate::record::Made::Forking { .. })
            })
        {
            FORKING_PASSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if rules().collector_abandons {
            abandon(bucket, cell, record, writes).await?;
        }
        // cladefs: a take mid-way (doc-33, rule `states_trusted`): nothing of the cell read further
        // nor deleted ([`Pass::taking`]), its states trusted by none. Record transitions run
        // before: a staged promotion given up on is a terminal cell's. Without the rule, the pass
        // goes on by the newest state, keeping the cell's extents of their own alone, by rule
        // `trusted_cleanup`.
        if record.as_ref().is_some_and(Head::mid_take) {
            live.mid_take = true;
            if rules().states_trusted {
                return Ok(());
            }
        }
        let origins =
            recover_live(bucket, checkpoints, cell, record.as_ref(), live, writes).await?;
        let view = record.as_ref().filter(|record| record.of_states());
        keep_origins(bucket, (checkpoints, view), live, &origins, KeptBy::Version).await
    }

    /// `cell`'s record, if it has one, read: as the pass's listing of the whole cell, `listed`,
    /// has it, if it has one, taken before it read anything (TASK-395.16), a read less where it
    /// lists the version read before; or read now.
    async fn record(
        &mut self,
        bucket: &impl Bucket,
        cell: CellId,
        listed: Option<&BTreeMap<String, Meta>>,
    ) -> Result<Option<Head>, Error> {
        // cladefs: its head, as listed, read unless it is the version read before.
        let read = match listed {
            Some(objects) => {
                let key = layout::head(cell);
                match objects.get(&key) {
                    None => None,
                    Some(meta) => {
                        let known = self.heads.get(&key);
                        let read = read_record(bucket, known, cell, meta).await?;
                        match read {
                            Some((Some(version), head)) => {
                                self.heads.insert(key, (version, head.clone()));
                                Some(head)
                            }
                            Some((None, head)) => {
                                self.heads.remove(&key);
                                Some(head)
                            }
                            None => None,
                        }
                    }
                }
            }
            None => match bucket::get(bucket, &layout::head(cell)).await? {
                None => None,
                Some(object) if crate::states::format_of(&object.bytes) >= Some(39) => {
                    Some(trusted_record(bucket, cell, object).await?)
                }
                Some(object) => Some(Head::decode(cell, &object.bytes)?),
            },
        };
        Ok(read)
    }
}

/// cladefs: whether a pass over `cell` has anything to go by, checked before it takes the cell's
/// lease, which would be the cell's one object otherwise: the format of the cell's object, a GET,
/// which a pass of another format refuses ([`Error::Format`]) before writing anything. A cell with
/// none, its cells made without one, its first record's format; and, holding no record, whether
/// it holds anything (a reference, what a dead cell left).
async fn passable(bucket: &impl Bucket, cell: CellId) -> Result<bool, Error> {
    // cladefs: its head, which a cell has from its making on, until its removal: a GET.
    if let Some(object) = bucket::get(bucket, &layout::head(cell)).await? {
        // cladefs: a taking record of 39 (doc-33), or a head of an older format.
        match crate::states::format_of(&object.bytes) >= Some(39) {
            true => drop(crate::layout::Record::decode(cell, &object.bytes)?),
            false => drop(Head::decode(cell, &object.bytes)?),
        }
        return Ok(true);
    }
    let listing = bucket::list_delimited(bucket, &cell.prefix()).await?;
    Ok(!listing.objects.is_empty() || !listing.prefixes.is_empty())
}

/// cladefs: every object of `cell`, listed before a pass reads anything else of it, its candidates
/// (rule `candidates_first`). Without the rule, as specs/bucket's NoCandidatesFirst shows it
/// needed, none: the pass lists the cell after the states, and no pass skips by a listing ([`Collector::collect_cell`]).
async fn first_listing(bucket: &impl Bucket, cell: CellId) -> Result<Option<Listed>, Error> {
    Ok(match rules().candidates_first {
        true => Some(passed::list(bucket, cell).await?),
        false => None,
    })
}

impl Collector {
    /// cladefs: `report`, of a pass over `cell` that skips it, its listing `listed`, with the read
    /// evidence it deletes counted: all but each tenant's newest of each version
    /// ([`crate::evidence::doomed`], TASK-702.2), which a cell's listing leaves out of its digest,
    /// so that forks' hosts writing it as they open the cell's versions leave it skipped. It needs
    /// no lease, nothing relying on evidence. Past its sweep's budget, it deletes none (board
    /// 8529): the next pass that skips the cell does.
    async fn trim_evidence(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        listed: &Listed,
        report: Report,
    ) -> Result<Report, Error> {
        let evidence = layout::evidence_of_cell(cell);
        let under = bucket::under(&listed.objects, &evidence);
        let doomed = crate::evidence::doomed(cell, &under, None, &self.shredded, bucket.now());
        let deleted_bytes = doomed.iter().map(|meta| meta.size).sum::<u64>();
        if !self.may_delete(doomed.len(), deleted_bytes) {
            self.observe_skipped(bucket, cell, lease_format, listed, &[]);
            return Ok(report);
        }
        let keys: Vec<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(bucket, &keys).await?;
        self.observe_skipped(bucket, cell, lease_format, listed, &doomed);
        Ok(Report {
            deleted: report.deleted + keys.len(),
            deleted_bytes: report.deleted_bytes + deleted_bytes,
            ..report
        })
    }

    fn observe_skipped(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        listed: &Listed,
        trimmed: &[&Meta],
    ) {
        let Some(observer) = &self.observer else { return };
        let (kept, deleted) = split_samples(listed.objects.values(), trimmed, false);
        observer.observe(&CellSample {
            cell,
            foreign_copy: false,
            skipped: true,
            removed: false,
            now: bucket.now(),
            head_format: None,
            lease_format,
            live: None,
            versions: None,
            is_fork: None,
            replicated: None,
            references: listed.references as u64,
            kept: &kept,
            deleted: &deleted,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_pass(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        pass: &Pass,
        doomed: &[&Meta],
        retired_ephemeral: &[(&str, String)],
        removal: Option<&Removal<'_>>,
    ) {
        let Some(observer) = &self.observer else { return };
        let mut deleted_keys: BTreeSet<&str> = doomed.iter().map(|m| m.key.as_str()).collect();
        for &(ref_key, _) in retired_ephemeral {
            deleted_keys.insert(ref_key);
        }
        if let Some(rem) = removal {
            if let Some(head) = rem.head {
                deleted_keys.insert(head.key.as_str());
            }
            if let Some(lease) = rem.lease {
                deleted_keys.insert(lease.key.as_str());
            }
        }
        let kept: Vec<ObjectSample> = if removal.is_some() {
            Vec::new()
        } else {
            pass.objects
                .values()
                .filter(|m| !deleted_keys.contains(m.key.as_str()))
                .map(object_sample)
                .collect()
        };
        let mut deleted: Vec<ObjectSample> = doomed.iter().copied().map(object_sample).collect();
        for &(ref_key, _) in retired_ephemeral {
            if let Some(meta) = pass.objects.get(ref_key) {
                deleted.push(object_sample(meta));
            }
        }
        if let Some(rem) = removal
            && let Some(head) = rem.head
        {
            deleted.push(object_sample(head));
        }
        let head = pass.record.as_ref();
        observer.observe(&CellSample {
            cell,
            foreign_copy: false,
            skipped: false,
            removed: removal.is_some(),
            now: bucket.now(),
            head_format: head.map(|h| h.format),
            lease_format,
            live: head.map(|h| !h.deleted()),
            versions: head.map(|h| h.versions.len() as u64),
            is_fork: head.map(|h| h.origin().is_some()),
            replicated: head.map(|h| h.replication.is_some()),
            references: pass.recording.references as u64,
            kept: &kept,
            deleted: &deleted,
        });
    }

    #[cfg(feature = "full")]
    fn observe_copy(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        listed: &[Meta],
        removed: bool,
        deleted_metas: &[&Meta],
    ) {
        let Some(observer) = &self.observer else { return };
        let (kept, deleted) = split_samples(listed.iter(), deleted_metas, removed);
        observer.observe(&CellSample {
            cell,
            foreign_copy: true,
            skipped: false,
            removed,
            now: bucket.now(),
            head_format: None,
            lease_format: None,
            live: None,
            versions: None,
            is_fork: None,
            replicated: None,
            references: 0,
            kept: &kept,
            deleted: &deleted,
        });
    }
}

fn split_samples<'a>(
    all: impl IntoIterator<Item = &'a Meta>,
    deleted_metas: &[&Meta],
    removed: bool,
) -> (Vec<ObjectSample>, Vec<ObjectSample>) {
    let deleted_keys: BTreeSet<&str> = deleted_metas.iter().map(|m| m.key.as_str()).collect();
    let kept = if removed {
        Vec::new()
    } else {
        all.into_iter()
            .filter(|m| !deleted_keys.contains(m.key.as_str()))
            .map(object_sample)
            .collect()
    };
    let deleted = deleted_metas.iter().copied().map(object_sample).collect();
    (kept, deleted)
}

fn object_sample(meta: &Meta) -> ObjectSample {
    ObjectSample { kind: layout::kind(&meta.key).name(), size: meta.size, modified: meta.modified }
}

/// cladefs: whether a pass writes to the bucket what giving up on forks needs: a dry run writes
/// nothing (TASK-264).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writes {
    Some,
    None,
}

/// Whether a later pass over `cell` took the cell's collector lease from the pass that took it at
/// `epoch`.
async fn fenced(bucket: &impl Bucket, cell: CellId, epoch: u64) -> Result<bool, Error> {
    Ok(passed::epoch(bucket, cell).await? != epoch)
}

/// Gives up on `cell`, its head `record`, if it is:
/// - an unpromoted ephemeral-promotion head (`head.promoting == Some(incarnation)`) whose host
///   incarnation has a decommissioned tombstone (board 15005, review 236 findings 1217-1219): ended
///   via [`lifecycle::abandon_promotion`] (which leaves the head untouched if cutover already
///   cleared `promoting` or another host took over after migration); or
/// - a fork being made of a version that is gone, which it says is deleted then, or made, if that
///   came first ([`lifecycle::abandon`]); without `writes`, takes it as deleted, writing nothing
///   (TASK-476).
async fn abandon(
    bucket: &impl Bucket,
    cell: CellId,
    record: &mut Option<Head>,
    writes: Writes,
) -> Result<(), Error> {
    let Some(head) = record.as_ref().filter(|head| !head.deleted()) else { return Ok(()) };
    if let Some(incarnation) = head.promoting {
        // Defense-in-depth alongside `Head::decode`: never abandon a non-empty head (board 15048,
        // review 241 finding 1258), and skip decommission lookup for standalone `incarnation == 0`
        // (review 241 finding 1247).
        if head.end != 0 || incarnation == 0 {
            return Ok(());
        }
        let mut gone = lifecycle::decommissioned(bucket, incarnation, cell).await?;
        if !gone
            && let Some(origin) = head.origin()
            && layout::ephemeral_bucket(origin.parent) != layout::ephemeral_bucket(cell)
        {
            gone = lifecycle::decommissioned(bucket, incarnation, origin.parent).await?;
        }
        if !gone {
            return Ok(());
        }
        // For a forked ephemeral cell, verify no OTHER non-decommissioned host incarnation still
        // holds a live ephemeral reference for `cell` under `origin.parent` before abandoning the
        // staged head (protects a live migrated fork even against delayed create-only Head PUTs
        // from a crashed pre-migration host; board 15163, review 246 findings 1318-1319).
        if let Some(origin) = head.origin() {
            let prefix = layout::origin(origin.parent, origin.at);
            for meta in bucket::list(bucket, &prefix).await? {
                if let Kind::Ephemeral { parent, at, incarnation: live_inc, child } =
                    layout::kind(&meta.key)
                    && (parent, at, child) == (origin.parent, origin.at, cell)
                    && live_inc != incarnation
                    && !lifecycle::decommissioned(bucket, live_inc, origin.parent).await?
                {
                    return Ok(());
                }
            }
        }
        let abandoned = match writes {
            Writes::Some => lifecycle::abandon_promotion(bucket, cell, incarnation).await?.0,
            Writes::None => {
                let made = match head.made {
                    crate::record::Made::Clone(origin) => {
                        crate::record::Made::Forking { origin, version: 0 }
                    }
                    other => other,
                };
                Head { epoch: Head::FINAL, promoting: None, made, ..head.clone() }
            }
        };
        *record = Some(abandoned);
        return Ok(());
    }
    let (Some(origin), Some(id)) = (head.origin(), head.forking()) else { return Ok(()) };
    if !version_gone(bucket, origin, id).await? {
        return Ok(());
    }
    let abandoned = match writes {
        Writes::Some => lifecycle::abandon(bucket, cell).await?,
        Writes::None => Head { epoch: Head::FINAL, ..head.clone() },
    };
    *record = Some(abandoned);
    Ok(())
}

/// cladefs: whether the version `id` of the cell `origin` names, at the segment it names, is gone:
/// that cell's head names it no more, dropped by its writer or ended by a deletion (TASK-476).
/// cladefs: read trusted (doc-33, rule `states_trusted`): a version is not gone while its cell is
/// mid-take, a late state of the writer taken over perhaps dropping one its taker carries.
async fn version_gone(bucket: &impl Bucket, origin: Origin, id: u64) -> Result<bool, Error> {
    let head = crate::states::trusted(bucket, origin.parent).await?;
    if head.as_ref().is_some_and(|head| !head.trusted()) {
        return Ok(false);
    }
    let named = head.as_ref().and_then(|head| head.version(id));
    Ok(named.is_none_or(|version| version.at != origin.at))
}

/// cladefs: the cell whose head a fork being made reads as it is made, `record`'s: its version's.
fn forked_from(record: &Head) -> Option<CellId> {
    record.forking()?;
    Some(record.origin()?.parent)
}

/// The record of `cell` at the key of `meta`, which a listing gave, if there is one, and the
/// version read: as `known` has it, if it read it at the version listed; or read now, unless it is
/// of another format ([`Error::Format`]), which stops the pass: what that cell needs, it can't
/// read. cladefs: a record of 39 is read trusted ([`trusted_record`]), and never kept: its states
/// change with no write of it.
async fn read_record(
    bucket: &impl Bucket,
    known: Option<&(String, Head)>,
    cell: CellId,
    meta: &Meta,
) -> Result<Option<(Option<String>, Head)>, Error> {
    if let Some(listed) = &meta.version.e_tag
        && let Some((version, record)) = known
        && version == listed
    {
        return Ok(Some((Some(version.clone()), record.clone())));
    }
    let Some(object) = bucket::get(bucket, &meta.key).await? else { return Ok(None) };
    if crate::states::format_of(&object.bytes).is_some_and(|format| format >= 39) {
        return Ok(Some((None, trusted_record(bucket, cell, object).await?)));
    }
    Ok(Some((object.meta.version.e_tag, Head::decode(cell, &object.bytes)?)))
}

/// cladefs: `cell`'s head as a pass acts on it, its record of 39 read as `object` (doc-33,
/// Collector; the spec's `GcStart` and `GcRecover`): its newest state, then the record read again,
/// a live GET, never one of [`Remembered`]'s, the pass giving up on the cell if it changed
/// ([`Left::Reread`], rule `collector_reread`): a take landing between, then a late state of the
/// writer taken over, would read as the cell's. Its progress the newest state's, to its end (rule
/// `collector_to_state_end`).
async fn trusted_record(
    bucket: &impl Bucket,
    cell: CellId,
    object: bucket::Object,
) -> Result<Head, Error> {
    let record = crate::layout::Record::decode(cell, &object.bytes)?;
    let read = crate::states::trusted_after(bucket, cell, (&object.meta.version, record));
    read.await?.ok_or(Error::Left(Left::Reread))
}

/// cladefs: whether `head` is a terminal cell's, as a pass treats it (doc-33, Collector): deleted;
/// or, of a record of 39, shredded, its writers fenced and no epoch opening after, so that nothing
/// of it is live but what references' origins read. A shredded head of 38 is recovered as live,
/// as before.
fn terminal(head: &Head) -> bool {
    head.deleted() || (head.of_states() && head.shredded)
}

/// cladefs: whether `child`'s cell holds any reference of its own under [`layout::references`]
/// (children, ephemeral cells, mirror pins or holds): delimited pages, read after `child`'s head
/// was read deleted (`forksReferFirst`, `mirrorHolds`, `copyChecksDead`, board 10446), stopping at
/// the first non-empty page and following `next` across any empty page a cloud store returns
/// (hotbed review 94). None: `child` is dead, and its reference in a mirror's copy is retired here
/// even if its own pass already ran and this copy's marks were deleted before a late write of the
/// reference landed.
#[cfg(feature = "full")]
async fn has_references(bucket: &impl Bucket, child: CellId) -> Result<bool, bucket::Refused> {
    let prefix = layout::references(child);
    let mut after = None;
    loop {
        let page = bucket::Page { after: after.as_deref(), ..bucket::Page::FIRST };
        let listing = bucket::list_delimited_page(bucket, &prefix, page).await?;
        if !listing.prefixes.is_empty() || !listing.objects.is_empty() {
            return Ok(true);
        }
        let Some(next) = listing.next else { return Ok(false) };
        after = Some(next);
    }
}

/// cladefs: the origins the references under `cell` name, by a delimiter listing: its origins,
/// none of their children (doc-7, The layout). What a listing shows is an origin's prefix, not a
/// reference, and a clone's reference and its version's own share it, `<C>refs/<at>/`, the clone's
/// written before the version's is retired; so the prefix holds a key all along, and a listing
/// reaching it at any time shows it (a listing of the references whole would not: the clone's
/// behind its cursor, the version's ahead, retired).
async fn referenced(bucket: &impl Bucket, cell: CellId) -> Result<BTreeSet<(CellId, u64)>, Error> {
    let listed = bucket::list_delimited(bucket, &layout::references(cell)).await?.prefixes;
    let ats = listed.iter().filter_map(|at| layout::referenced_at(cell, at));
    Ok(ats.map(|at| (cell, at)).collect())
}

/// cladefs: what keeps an origin a pass keeps ([`keep_origins`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeptBy {
    /// A version a live cell's head names: its state lost is what the head needs lost, which
    /// stops the pass.
    Version,
    /// A reference: its state lost stops the pass if a child named under it lives, its record, read
    /// then, naming the origin as its origin; else nothing was lost, the children deleted,
    /// being made of a version deleted, claims, or having no record.
    Referred,
}

/// cladefs: keeps in `live` the states of the origins `origins` it keeps none of yet, each
/// recovered once, however many forks name it, several at once: the objects holding the extents
/// each names, and what recovering it read (doc-7, A pass over a cell, step 5). Those of other
/// cells are read there. A cell's are recovered in one walk where they share a checkpoint, each
/// footer read once for them all (`recovery::keys_at`, TASK-476): a cell's versions are up to 256
/// states of one history. A walk finding one lost, each is recovered alone, to tell which.
///
/// cladefs: every origin a pass keeps is of its cell; of a record of 39, read by `view`, the head
/// the pass read trusted (doc-33), as the cell's own recovery is ([`recover_live`]).
async fn keep_origins(
    bucket: &impl Bucket,
    (checkpoints, view): (&Checkpoints<'_, impl Bucket>, Option<&Head>),
    live: &mut Live,
    origins: &BTreeSet<(CellId, u64)>,
    by: KeptBy,
) -> Result<(), Error> {
    let mut unkept: BTreeMap<CellId, BTreeSet<u64>> = BTreeMap::new();
    for &(parent, at) in origins.iter().filter(|&origin| live.origins.insert(*origin)) {
        unkept.entry(parent).or_default().insert(at);
    }
    let walks = futures::stream::iter(unkept)
        .map(|(parent, ats)| async move {
            let walked = recovery::keys_at(checkpoints, parent, &ats, view).await;
            (parent, ats, walked)
        })
        .buffer_unordered(RECOVERIES_AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    for (parent, ats, walked) in walks {
        match walked {
            Ok((named, touched)) => live.keep(named, touched),
            Err(Error::Lost(_)) if by == KeptBy::Referred => {
                for at in ats {
                    keep_referred(bucket, (checkpoints, view), live, (parent, at)).await?;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// cladefs: keeps in `live` the state of the origin `(parent, at)` a reference names, recovered
/// alone: if it is lost, a child named under it living on it stops the pass; with none, nothing
/// was lost, the children deleted, being made of a version deleted, claims, or having no record.
async fn keep_referred(
    bucket: &impl Bucket,
    (checkpoints, view): (&Checkpoints<'_, impl Bucket>, Option<&Head>),
    live: &mut Live,
    (parent, at): (CellId, u64),
) -> Result<(), Error> {
    let ats = BTreeSet::from([at]);
    match recovery::keys_at(checkpoints, parent, &ats, view).await {
        Ok((named, touched)) => live.keep(named, touched),
        Err(Error::Lost(_)) => {
            let Some(child) = needing(bucket, (parent, at)).await? else {
                // Decided by its children's records, in other cells.
                live.unsettled = true;
                return Ok(());
            };
            // Recovered again, after the child's record was read: its fork checkpointed the
            // state at its version before it wrote its reference and the record
            // (`lifecycle::record_fork`), so this finds it, listing anew. What the first found
            // lost may be another fork at the same segment number, a writer's that a
            // takeover's dropped, the takeover's writer forking the child there since, after
            // the first read the head (TASK-462): references name an origin by its segment
            // number alone.
            match recovery::keys_at(checkpoints, parent, &ats, view).await {
                Ok((named, touched)) => live.keep(named, touched),
                Err(Error::Lost(lost)) => {
                    return Err(Error::Lost(format!("{lost}, which {child} lives on")));
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

/// cladefs: a child the references of the origin `(parent, at)` name that lives on it: its record
/// not deleted, a fork's, naming `(parent, at)` as its origin. Its references listed, and their
/// children's records read, in their cells: asked only of an origin whose state is lost.
async fn needing(
    bucket: &impl Bucket,
    (parent, at): (CellId, u64),
) -> Result<Option<CellId>, Error> {
    let listed = bucket::list(bucket, &layout::origin(parent, at)).await?;
    for meta in listed {
        let Kind::Reference { child, .. } = layout::kind(&meta.key) else { continue };
        let Some(record) = crate::head::get(bucket, child).await? else { continue };
        let lives =
            matches!(record.made, Made::Clone(from) if (from.parent, from.at) == (parent, at));
        if lives && !record.deleted() {
            return Ok(Some(child));
        }
    }
    Ok(None)
}

/// Recovers `cell`, its head `record`, live, keys-only ([`recovery::recover_keys`]), folding it
/// into `live`. Returns the origins of its versions, whose states the pass keeps (rule
/// `versions_kept`, TASK-476). A fork of a version still being made, its version deleted, whose
/// recovery finds what it names lost, it gives up on, writing its record so if `writes` says so
/// (TASK-395.4): what the pass read of it before, the version live, may be older than what
/// recovering it read.
async fn recover_live(
    bucket: &impl Bucket,
    checkpoints: &Checkpoints<'_, impl Bucket>,
    cell: CellId,
    record: Option<&Head>,
    live: &mut Live,
    writes: Writes,
) -> Result<BTreeSet<(CellId, u64)>, Error> {
    let mut origins = BTreeSet::new();
    let Some(record) = record.filter(|record| !terminal(record)) else { return Ok(origins) };
    // Recovered from its head, read after the listing: what its writer may name ([`behind`]), and
    // what it may yet name ([`Ended::ahead`]). cladefs: of a record of 39, from the head the pass
    // read trusted, to its newest state's end (doc-33, `collectorToStateEnd`).
    let view = record.of_states().then_some(record);
    let recovered = match recovery::recover_keys(checkpoints, cell, record.origin(), view).await {
        Ok(recovered) => recovered,
        // cladefs: or, of a record of 39, what its view names gone and its head changed since: as
        // lost, if its record says nothing was ([`crate::Left::Reread`] else).
        Err(error @ (Error::Lost(_) | Error::Left(Left::Reread))) => {
            match lost_is_ok(bucket, cell, record, writes).await? {
                // Decided by what it read again, a version's record in another cell among it.
                true => {
                    live.unsettled = true;
                    return Ok(origins);
                }
                false => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    if rules().versions_kept
        && let Some(head) = &recovered.head
    {
        origins.extend(head.versions.iter().map(|version| (cell, version.at)));
    }
    live.add(cell, recovered);
    Ok(origins)
}

/// Whether recovering `cell` finding what it needs lost lost nothing, as its record, read again,
/// says: deleted since it was read, what it needed may be gone; cladefs: a fork of a version still
/// being made, its version deleted, given up on (TASK-395.4), unless it was made first, as
/// [`abandon`] would have (rule `collector_abandons`): writing its record so, if `writes` says
/// so. cladefs: a fork being made as the pass read it, `read`, made since: what the pass read is
/// stale, its version checkpointed at its origin before it was made (TASK-653); decided again by
/// the next pass, as one still being made is. It held nothing of its own when listed.
async fn lost_is_ok(
    bucket: &impl Bucket,
    cell: CellId,
    read: &Head,
    writes: Writes,
) -> Result<bool, Error> {
    let Some(record) = crate::head::get(bucket, cell).await? else { return Ok(true) };
    if record.deleted() {
        return Ok(true);
    }
    let made_since = |head: &Head| read.forking().is_some() && head.forking().is_none();
    if made_since(&record) {
        return Ok(true);
    }
    let Some(id) = record.forking().filter(|_| rules().collector_abandons) else {
        return Ok(false);
    };
    let Some(origin) = record.origin() else { return Ok(false) };
    let gone = version_gone(bucket, origin, id).await?;
    // cladefs: a restore of a version into another cell, being made, recovers through its version's
    // cell's checkpoint at the version, by its key, which the restore writes after its reference,
    // before it makes the restore (`lifecycle::fork_version`): none there yet, it holds nothing,
    // nothing relies on it, and its reference keeps what it would inherit in that cell. Lost
    // nothing; decided again by the next pass (TASK-476).
    if !gone {
        return Ok(true);
    }
    match writes {
        // cladefs: made since, its version checkpointed at its origin before (TASK-653): what this
        // pass read of it, a fork being made, is stale; decided again by the next pass, as one
        // still being made is. It held nothing of its own when listed.
        Writes::Some => {
            let head = lifecycle::abandon(bucket, cell).await?;
            Ok(head.deleted() || made_since(&head))
        }
        Writes::None => Ok(true),
    }
}

/// What a pass needs of the live cells' states, folded in as they are recovered.
#[derive(Default)]
struct Live {
    /// Where each recovery of each ended.
    cells: BTreeMap<CellId, Vec<Ended>>,
    /// What recovering them read.
    touched: BTreeSet<String>,
    /// The objects the extents they name are in: each once, however many of them name extents
    /// there (TASK-395.12: a pass over a cell forked at many versions, each a state of every extent
    /// of it, looks each extent's key up, cloning it once).
    named: rustc_hash::FxHashSet<String>,
    /// cladefs: the origins whose states it keeps, each once ([`Live::keep_origin`]).
    origins: BTreeSet<(CellId, u64)>,
    /// cladefs: whether what it found went by more than the cell holds, which may change with
    /// nothing of the cell's changing: a recovery that found what it needs lost, and then nothing
    /// lost; a origin found lost, its children's records read (TASK-395.6).
    unsettled: bool,
    /// cladefs: whether the cell's take is mid-way, which a pass goes over only without rule
    /// `states_trusted` ([`Remembered::read`]): its extents of their own then stay, by rule
    /// `trusted_cleanup`.
    mid_take: bool,
}

/// What deciding what goes needs of a live cell's state, its extents but: its head, as its
/// recovery read it after the listing (TASK-407).
struct Ended {
    /// The number of segments it names.
    end: u64,
    /// Its epoch: of the writer holding it, or none's.
    epoch: u64,
    /// Its newest checkpoint, by its number and its writer's epoch.
    checkpoint: Option<(u64, u64)>,
    /// cladefs: the active fast WAL epoch named in `head.fast_wal.active` (doc-29): large own
    /// extents of this epoch at or past `end` stay protected until the taker flushes the fast WAL
    /// and switches `active` (rule `protect_wal_epoch`).
    wal_epoch: Option<u64>,
}

impl Ended {
    /// Whether the head may yet name the object of `kind`, which it names not (rule
    /// `collector_epochs`): of its epoch, or a later one, a segment or an extent of its own at or
    /// past its end, or a checkpoint newer than its own. An object of an earlier epoch, its
    /// writer's swaps all fail: no head ever names it, except large own extents of the active
    /// fast WAL epoch (`protect_wal_epoch`, doc-29).
    fn ahead(&self, kind: Kind) -> bool {
        rules().collector_epochs
            && match kind {
                Kind::Segment { segment, epoch, .. } => epoch >= self.epoch && segment >= self.end,
                Kind::Extent { segment, epoch, .. } => {
                    (epoch >= self.epoch
                        || (rules().protect_wal_epoch && Some(epoch) == self.wal_epoch))
                        && segment >= self.end
                }
                Kind::Checkpoint { segment, epoch, .. } => {
                    epoch >= self.epoch && self.checkpoint.is_none_or(|at| (segment, epoch) > at)
                }
                _ => false,
            }
    }
}

impl Live {
    fn active_wal_epoch(head: Option<&Head>) -> Option<u64> {
        head.and_then(|head| head.fast_wal.as_ref())
            .and_then(|fast_wal| fast_wal.active.as_ref())
            .map(|active| active.epoch)
    }

    /// Folds in `recovered`, a live cell's: where its recovery ended, what it read, and the
    /// objects its extents are in.
    fn add(&mut self, cell: CellId, recovered: recovery::RecoveredKeys) {
        let ended = Ended {
            end: recovered.end(),
            epoch: recovered.epoch(),
            checkpoint: recovered.checkpoint(),
            wal_epoch: Self::active_wal_epoch(recovered.head.as_ref()),
        };
        self.touched.extend(recovered.touched);
        self.named.extend(recovered.named);
        self.cells.entry(cell).or_default().push(ended);
    }

    /// cladefs: keeps an origin's state, for the forks of it to other cells, which `touched` was
    /// read to recover (TASK-395.4): the objects `named`, holding the extents it names, as a child
    /// with no checkpoint of its own names them where it read them; and what recovering it read,
    /// through which such a child recovers, unless the rule that it is kept is off, as a test
    /// shows it needed. What its forks freed of it since is no matter: the collector is
    /// conservative.
    fn keep(&mut self, named: rustc_hash::FxHashSet<String>, touched: BTreeSet<String>) {
        self.keep_read(touched);
        self.named.extend(named);
    }

    /// cladefs: keeps `touched`, what recovering origins' states read, unless the rule that it
    /// is kept is off, as a test shows it needed.
    fn keep_read(&mut self, touched: BTreeSet<String>) {
        if rules().origins_kept {
            self.touched.extend(touched);
        }
    }
}

/// What becomes of an object a pass listed ([`Pass::fates`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Stays,
    Goes,
}

impl Fate {
    fn of(goes: bool) -> Self {
        if goes { Self::Goes } else { Self::Stays }
    }
}

/// What a pass over a cell found: every object of the cell listed, and what the live cells and
/// the origins it keeps need of them.
struct Pass {
    cell: CellId,
    objects: BTreeMap<String, Meta>,
    /// cladefs: the cell's head, if it has one (doc-20: a cell is one vdisk, its head its one
    /// record).
    record: Option<Head>,
    /// Where each recovery of each live cell ended.
    cells: BTreeMap<CellId, Vec<Ended>>,
    /// What recovering the live cells and the origins read.
    touched: BTreeSet<String>,
    /// The objects holding the extents the live cells and the origins name.
    named: rustc_hash::FxHashSet<String>,
    /// cladefs: the origins the references under the cell name, as listed after the states.
    referenced: BTreeSet<(CellId, u64)>,
    /// cladefs: what it records of its listing (TASK-395.6, TASK-395.8).
    recording: Recording,
    /// cladefs: whether its cell's take is mid-way ([`Live::mid_take`]).
    mid_take: bool,
    /// cladefs: the buckets of the active fast WALs every state it listed of a cell deleted, or of
    /// no record, names (doc-33): a late state, never counted, may have switched or cleared the
    /// newest's ([`state_wals`]).
    state_wals: BTreeSet<String>,
}

/// cladefs: what a pass records of its listing of its cell, as it ends ([`Passed`]).
struct Recording {
    /// The listing's digest, if what the pass decides goes by the cell alone, and the listing came
    /// before what it read ([`Passed::listing`]).
    digest: Option<[u8; 32]>,
    /// What the cell took, as listed.
    usage: Usage,
    /// The cell's own references listed marked ([`Listed::stale`]).
    stale: Vec<String>,
    /// How many references it listed ([`Listed::references`]).
    references: usize,
}

impl Pass {
    /// The pass over `cell`, which listed `objects`, and found its head `record`, what the live cells and
    /// the origins need (`live`), the origins `referenced`, and what it records as it ends.
    /// cladefs: and the buckets of the fast WALs its states name, `state_wals`.
    fn new(
        cell: CellId,
        found: (BTreeMap<String, Meta>, Option<Head>, Live, BTreeSet<(CellId, u64)>, Recording),
        state_wals: BTreeSet<String>,
    ) -> Self {
        let (objects, record, live, referenced, recording) = found;
        let Live { cells, touched, named, mid_take, .. } = live;
        Self {
            cell,
            objects,
            record,
            cells,
            touched,
            named,
            referenced,
            recording,
            mid_take,
            state_wals,
        }
    }

    /// cladefs: whether it leaves its cell whole, a take of it mid-way (doc-33, rule
    /// `states_trusted`): it read nothing of it past its record and newest state, and deletes
    /// nothing of it.
    fn taking(&self) -> bool {
        self.mid_take && rules().states_trusted
    }

    /// cladefs: the buckets of the fast WALs the cell may have left, if it is dead to its writers
    /// (deleted, or of no record), which a pass deletes with it (board 14460): its head's active
    /// one, and every one its states name (doc-33). None for a live cell, whose writer reclaims
    /// its own.
    fn left_wals(&self) -> Option<BTreeSet<String>> {
        if self.record.as_ref().is_some_and(|record| !record.deleted()) {
            return None;
        }
        let active = (self.record.as_ref())
            .and_then(|record| record.fast_wal.as_ref())
            .and_then(|fast_wal| fast_wal.active.as_ref())
            .map(|active| active.bucket.clone());
        Some(self.state_wals.iter().cloned().chain(active).collect())
    }

    /// cladefs: whether the object of `kind`, which no live state names, a live cell's head may yet
    /// name, by what its key declares ([`Ended::ahead`], TASK-407): by any of the cell's
    /// recoveries, of several origins (TASK-173).
    fn ahead(&self, kind: Kind) -> bool {
        let cell = match kind {
            Kind::Segment { cell, .. }
            | Kind::Extent { cell, .. }
            | Kind::Checkpoint { cell, .. } => cell,
            _ => return false,
        };
        self.cells.get(&cell).into_iter().flatten().any(|ended| ended.ahead(kind))
    }

    /// What goes: everything listed that the live cells and the origins kept do not need, in
    /// the order of its keys ([`Pass::fates`]).
    /// cladefs: the cell's removal too, if it goes whole and `allow_removal` is true
    /// ([`Pass::removal`], TASK-455, review 484 #3055).
    fn doomed(
        &self,
        bucket: &impl Bucket,
        shredded: &BTreeSet<u64>,
        allow_removal: bool,
    ) -> Result<Vec<&Meta>, Error> {
        let mut doomed = self.fates(bucket, shredded)?;
        if allow_removal && let Some(removal) = self.removal(&doomed) {
            doomed.extend(removal.head.iter().chain(&removal.lease).copied());
            doomed.sort_by(|a, b| a.key.cmp(&b.key));
        }
        if !allow_removal {
            withhold_states(&mut doomed);
        }
        Ok(doomed)
    }

    /// Returns `true` if this prefix has no local `Head` and holds mirror markers/pins (a
    /// foreign-bucket mirrored copy that only [`Collector::collect_copy`] may decide, board
    /// 15134).
    fn is_mirrored_copy(&self) -> bool {
        self.record.is_none()
            && self
                .objects
                .keys()
                .any(|key| matches!(layout::kind(key), Kind::Mirror { .. } | Kind::Pin { .. }))
    }

    /// What goes, as [`Pass::doomed`] says, in the order of its keys. cladefs: a cell with no live
    /// cell and no reference, all of it but its records and its object, and the collector's own,
    /// goes. A cell holding moves, of formats before 28, is refused ([`Error::Format`]).
    fn fates(&self, bucket: &impl Bucket, shredded: &BTreeSet<u64>) -> Result<Vec<&Meta>, Error> {
        if self.is_mirrored_copy() {
            return Ok(Vec::new());
        }
        let now = bucket.now();
        let goes = Fate::of;
        // cladefs: the read evidence that goes (TASK-702.2): of versions the head names no more,
        // all of a dead cell's, all of shredded tenants' (board 2940), and all but each tenant's
        // newest of each.
        let named: BTreeSet<u64> = (self.record.as_ref().filter(|head| !head.deleted()))
            .map(|head| head.versions.iter().map(|version| version.at).collect())
            .unwrap_or_default();
        let evidence = bucket::under(&self.objects, &layout::evidence_of_cell(self.cell));
        let evidence: BTreeSet<String> =
            (crate::evidence::doomed(self.cell, &evidence, Some(&named), shredded, now)
                .into_iter())
            .map(|meta| meta.key.clone())
            .collect();
        let mut doomed = Vec::new();
        for (key, meta) in &self.objects {
            let named = self.named.contains(key);
            let kind = layout::kind(key);
            let fate = match kind {
                Kind::Checkpoint { .. } => goes(!self.touched.contains(key) && !self.ahead(kind)),
                // Once a checkpoint covers it, if its extents are dead, or relocated by its cell's
                // writer (doc-27); but one its head may yet name ([`Pass::ahead`]).
                Kind::Segment { .. } => {
                    goes(!named && !self.touched.contains(key) && !self.ahead(kind))
                }
                // Once no segment will name it. cladefs: none of a cell whose take is mid-way (rule
                // `trusted_cleanup`): a superseded taker's state, the newest, names its own WAL,
                // not the one whose extents the live taker replays.
                Kind::Extent { .. } => {
                    let trusted = !self.mid_take || !rules().trusted_cleanup;
                    goes(trusted && !named && !self.ahead(kind))
                }
                // cladefs: a writer's per-epoch state (doc-33), as [`Pass::state_goes`] says.
                Kind::State { epoch, n, .. } => goes(self.state_goes(epoch, n)),
                // cladefs: the head slots of formats before 29, which nothing of this one reads.
                Kind::Former { cell, format } => return Err(Error::Format { cell, format }),
                // A head stays, a deleted cell's too, final, fencing its writers, which no swap of
                // theirs passes (TASK-174); but with a dead cell that goes whole
                // ([`Pass::removal`], TASK-455). The collector's own: its lease; and references, which the passes of their children's cells retire (TASK-395.4), and
                // their marks, kept for good (TASK-395.13). cladefs: a block of object IDs taken
                // for good (TASK-364), and the bucket's identity (TASK-633.9); a tenant's KEK
                // object, no cell's, which no pass lists, for good too (TASK-411.27).
                Kind::Head { .. }
                | Kind::CollectorLease { .. }
                | Kind::Reference { .. }
                | Kind::Retired { .. }
                // cladefs: a mirror's pin and marker, under another bucket's cell's prefix, which a
                // pass over that cell's copy decides ([`Collector::collect_copy`], TASK-633.8); and
                // its hold, under the cell's here, which that pass deletes.
                | Kind::Pin { .. }
                | Kind::Hold { .. }
                // cladefs: an ephemeral cell's reference, and its index entry: its host's to delete
                // (doc-25, TASK-698.3), or retired by `Collector::retired_ephemeral` when its
                // child's tenant is shredded or its host's incarnation is decommissioned (board
                // 9968, hotbed question 544); and a host's tombstone, kept for good (board 8519).
                | Kind::Ephemeral { .. }
                | Kind::EphemeralIndex { .. }
                | Kind::Decommissioned { .. }
                | Kind::Mirror { .. }
                | Kind::ObjectIds { .. }
                | Kind::Identity
                | Kind::Buckets
                | Kind::Kek { .. }
                | Kind::Wal { .. }
                | Kind::SharedWal { .. }
                // cladefs: a zonal made record (doc-33): in a zonal bucket, its maker's or its
                // taker's to delete once the cell's cold record names its WAL.
                | Kind::Made { .. }
                | Kind::Unknown => Fate::Stays,
                Kind::Evidence { .. } => goes(evidence.contains(key)),
            };
            if fate == Fate::Goes {
                doomed.push(meta);
            }
        }
        Ok(doomed)
    }

    /// cladefs: whether the state `n` of the cell's writer of `epoch`, listed, goes (doc-33,
    /// Collector; the spec's `stateAhead`). Of a live cell, the newest the pass read and any after
    /// it (an in-flight writer's), and every later epoch's (a taker's first, before its open),
    /// stay; older ones go, the pass trusting what it read (rule `collector_epochs`, as segments).
    /// Of a deleted cell, or one of no record, all go once it is dead, its fast WALs gathered
    /// first ([`Pass::left_wals`]); before, the one its references' origins read and any after
    /// it stay. A shredded cell's stay until it is deleted, whose pass gathers its WALs by them.
    fn state_goes(&self, epoch: u64, n: u64) -> bool {
        let newest = self.record.as_ref().and_then(|record| record.state);
        match self.record.as_ref() {
            Some(record) if !record.deleted() && terminal(record) => false,
            Some(record) if !record.deleted() => {
                newest.is_some_and(|newest| !rules().collector_epochs || (epoch, n) < newest)
            }
            _ => self.dead() || newest.is_some_and(|newest| (epoch, n) < newest),
        }
    }

    /// cladefs: the references the pass retires, under other cells (doc-7, References; TASK-395.4):
    /// once its cell holds no live cell and no reference of its own, its own, its head deleted, of
    /// an origin in another cell, at the key its head's origin gives, never listed.
    /// Nothing anywhere then inherits from them: a fork of one of them in the cell would have a
    /// record there, and one in another cell a reference there. Without the rule that the cell's
    /// references hold them, as a test shows it needed, once each child is deleted. cladefs: each
    /// with whether it is marked first: but a clone's made, of an ID an allocator gave
    /// ([`Record::retires_unmarked`], TASK-455).
    fn retired(&self) -> Vec<(String, bool)> {
        if rules().references_held && !self.dead() {
            return Vec::new();
        }
        let Some(record) = self.record.as_ref().filter(|record| record.deleted()) else {
            return Vec::new();
        };
        let Some(origin) = record.origin().filter(|origin| origin.parent != self.cell) else {
            return Vec::new();
        };
        let marked = !record.retires_unmarked();
        vec![(layout::reference(origin.parent, origin.at, self.cell), marked)]
    }

    /// cladefs: whether its cell holds no live cell and no reference of its own.
    fn dead(&self) -> bool {
        self.record.as_ref().is_none_or(|record| record.deleted())
            && self.cells.is_empty()
            && self.referenced.is_empty()
    }

    /// cladefs: whether every reference it listed is one it deletes, stale ([`Listed::stale`]).
    fn references_all_stale(&self) -> bool {
        self.recording.references == self.recording.stale.len()
    }

    /// cladefs: what removes the cell whole, if it goes (TASK-455): dead, its listed references
    /// all stale, and every object it listed that `doomed` leaves one of a cell
    /// nothing will need again: its head, [`Head::removable`] (a root's or a clone's made,
    /// deleted, of an ID an allocator gave), and its lease. A mark under it (of a reference
    /// retired, which a writer may write again), and anything else keep it. A cell of no head loses its lease alone, once
    /// nothing but its lease is left: one whose removal stopped before its end.
    fn removal<'a>(&'a self, doomed: &[&Meta]) -> Option<Removal<'a>> {
        if !self.dead() || !self.references_all_stale() {
            return None;
        }
        let doomed: BTreeSet<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        let mut removal = Removal::default();
        for (key, meta) in &self.objects {
            if doomed.contains(key.as_str()) {
                continue;
            }
            match layout::kind(key) {
                Kind::Head { cell } => {
                    let own = |record: &&Head| cell == self.cell && record.removable();
                    self.record.as_ref().filter(own)?;
                    removal.head = Some(meta);
                }
                Kind::CollectorLease { .. } => removal.lease = Some(meta),
                _ => return None,
            }
        }
        Some(removal)
    }

    /// cladefs: the listing's digest it records, if any ([`Passed::listing`]): of what its listing
    /// leaves once its deletes land, if its cell is dead, as a pass in full over that finds nothing
    /// more to do (TASK-455): so that a dead cell it does not remove is not passed over in full
    /// twice, the second for the first's deletes, retiring its references again. What it leaves
    /// must be what a dead cell keeps, its head, lease and marks of retired references. Else of its
    /// listing.
    fn recorded_listing(&self, doomed: &[&Meta]) -> Option<[u8; 32]> {
        let digest = self.recording.digest?;
        if !self.dead() || !self.references_all_stale() {
            return Some(digest);
        }
        let doomed: BTreeSet<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        let left: Vec<&Meta> =
            self.objects.values().filter(|meta| !doomed.contains(meta.key.as_str())).collect();
        let kept = left.iter().all(|meta| {
            matches!(
                layout::kind(&meta.key),
                Kind::Head { .. } | Kind::CollectorLease { .. } | Kind::Retired { .. }
            )
        });
        Some(if kept { passed::digest(self.cell, left) } else { digest })
    }
}

/// cladefs: `doomed` but the states among it, which a pass deletes only once it reached every fast
/// WAL bucket they may name (doc-33): they stay, as the head of the cell does, with one out of
/// reach.
fn withhold_states(doomed: &mut Vec<&Meta>) {
    doomed.retain(|meta| !is_state(meta));
}

/// cladefs: whether `meta` is of a per-epoch state (doc-33).
fn is_state(meta: &Meta) -> bool {
    matches!(layout::kind(&meta.key), Kind::State { .. })
}

/// cladefs: the buckets of the active fast WALs the states of `cell` that `objects` lists name
/// (doc-33, Collector): every one read, a late one never counted among them, which may have
/// switched or cleared the newest's; one gone since it was listed, deleted, names none.
async fn state_wals(
    bucket: &impl Bucket,
    cell: CellId,
    objects: &BTreeMap<String, Meta>,
) -> Result<BTreeSet<String>, Error> {
    let listed: Vec<(u64, u64)> = (objects.keys())
        .filter_map(|key| match layout::kind(key) {
            Kind::State { cell: of, epoch, n } if of == cell => Some((epoch, n)),
            _ => None,
        })
        .collect();
    let read = futures::stream::iter(listed)
        .map(|(epoch, n)| async move {
            match bucket::get(bucket, &layout::state(cell, epoch, n)).await? {
                Some(object) => {
                    crate::layout::EpochState::decode(cell, epoch, n, &object.bytes).map(Some)
                }
                None => Ok(None),
            }
        })
        .buffer_unordered(RECOVERIES_AT_ONCE)
        .collect::<Vec<Result<_, Error>>>()
        .await;
    let mut wals = BTreeSet::new();
    for state in read {
        let active = state?.and_then(|state| state.fast_wal).and_then(|fast_wal| fast_wal.active);
        wals.extend(active.map(|active| active.bucket));
    }
    Ok(wals)
}

/// cladefs: what a pass removing its cell whole deletes ([`Pass::removal`], TASK-455).
#[derive(Default)]
struct Removal<'a> {
    head: Option<&'a Meta>,
    lease: Option<&'a Meta>,
}

impl Removal<'_> {
    /// Deletes it: the head, then the lease last, so that a pass stopping between finds the
    /// cell's lease and what is left, which it removes. Returns the cells it removed: 1, or 0 if it
    /// removed only the lease of a cell of no head. A pass that took the lease meanwhile finds it
    /// gone, fenced, and deletes nothing more: what is left, the next removes.
    async fn remove(&self, bucket: &impl Bucket) -> Result<usize, bucket::Refused> {
        for meta in self.head.iter().chain(&self.lease) {
            bucket::delete(bucket, &meta.key).await?;
        }
        Ok(usize::from(self.head.is_some()))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::batch::{Commit, SegmentBuilder};
    use crate::bucket::{ByteRange, Created, Error as BucketError, Object, PutMode, Version};
    use crate::layout::Child;
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::object_bucket::{ObjectBucket, Request};
    use crate::testing::{Direct, SimBucket};
    use crate::writer::Writer;
    use futures::FutureExt as _;
    use futures::TryStreamExt as _;
    use futures::executor::block_on;
    use object_store::memory::InMemory;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use storage_device::ExtentId;

    fn memory_bucket() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    /// `commit` in a segment of its own, uploaded and acknowledged. cladefs: of layout 39 (doc-33),
    /// named by no state until its writer writes one (a checkpoint, a version, or
    /// [`Writer::state_now`]): a pass keeps all past its newest state's end.
    async fn commit<B: Bucket>(writer: &Writer<B>, commit: Commit) {
        let objects = SegmentBuilder::from(commit)
            .close(&mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing());
        let segment = writer.add_segment(objects).unwrap();
        writer.upload(segment).await.unwrap();
        writer.acknowledge().await.unwrap();
    }

    /// cladefs: the keys of `cell`'s states but its newest (layout 39, doc-33): superseded, which a
    /// pass deletes beside what a test counts; none of a cell of 38.
    async fn superseded(bucket: &impl Bucket, cell: CellId) -> Vec<String> {
        let mut listed = crate::testing::states(bucket, cell).await;
        listed.pop();
        listed.into_iter().map(|meta| meta.key).collect()
    }

    /// cladefs: whether `bucket`'s cells are of layout 39 (doc-33): its ratchet past storage 6, as
    /// `CLADEFS_TEST_STORAGE` may leave it not ([`crate::object_bucket::default_ratchet`]).
    fn of_states(bucket: &impl Bucket) -> bool {
        bucket.ratchet().storage() >= layout::STORAGE_EPOCH_STATES
    }

    /// The keys of every object of the bucket but the collector's leases.
    async fn keys(bucket: &impl Bucket) -> Vec<String> {
        (bucket::list(bucket, "").await.unwrap().into_iter())
            .map(|meta| meta.key)
            .filter(|key| !matches!(layout::kind(key), Kind::CollectorLease { .. }))
            .collect()
    }

    /// The extents a writer stored on their own and freed go; one uploaded ahead of the segment
    /// that will name it stays, as do those its state names, and its head.
    #[test]
    fn extents_minted_and_freed_go_and_those_ahead_of_their_segments_stay() {
        block_on(async {
            let bucket = memory_bucket();
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let first = writer.chain().next_sequence();
            let (freed, kept) = (ExtentId::new(1, first), ExtentId::new(1, first + 1));
            let own = vec![(freed.sequence, b"freed".to_vec()), (kept.sequence, b"kept".to_vec())];
            commit(&writer, Commit { tag: 1, own, ..Commit::default() }).await;
            let gone = writer.location(freed).unwrap().key;
            commit(&writer, Commit { tag: 2, frees: vec![freed], ..Commit::default() }).await;
            let (segment, next) = (writer.chain().next_segment(), writer.chain().next_sequence());
            let ahead = writer.paths().extent(
                layout::TEST_CELL,
                writer.epoch(),
                segment,
                ExtentId::new(1, next),
            );
            let bytes = layout::with_footer(
                b"ahead",
                &(),
                crate::testing::encrypting(layout::test_cell(1)),
            );
            let created = bucket::create(&*bucket, &ahead, bytes).await.unwrap();
            assert!(matches!(created, Created::Created(_)));

            // cladefs: what it acknowledged named by a state (layout 39, doc-33).
            writer.state_now().await.unwrap();
            let before = keys(&*bucket).await;
            let report = collect(&*bucket, 1).await.unwrap();
            assert_eq!(report, Report { deleted: 1, retired: 0, ..report });
            let left: Vec<_> = before.into_iter().filter(|key| key.as_str() != &*gone).collect();
            assert_eq!(keys(&*bucket).await, left);
            assert!(left.contains(&ahead) && left.contains(&layout::head(test_cell(1))));
        });
    }

    /// An extent stored on its own, uploaded ahead of the segment that names it, stays, though
    /// the cell's segments landed say its next sequence number is past it: as when the guest
    /// commits extents out of the order it minted them, or the cell closes a segment between
    /// commits while extents are open (TASK-79.3): of the head's epoch, its segment at or past the
    /// head's end, the head may yet name it (TASK-407). Its segment acknowledged, the cell reads
    /// it.
    #[test]
    fn extents_ahead_of_their_segments_stay_past_the_next_sequence_number() {
        assert_eq!(block_on(extent_ahead_of_its_segment_read()), Ok(b"late".to_vec()));
    }

    /// What reading an extent stored on its own gives, uploaded ahead of the segment naming it,
    /// committed after one past it in sequence, once a pass ran and then the segment landed.
    async fn extent_ahead_of_its_segment_read() -> Result<Vec<u8>, Error> {
        let bucket = memory_bucket();
        lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
        let first = writer.chain().next_sequence();
        let (late, early) = (ExtentId::new(1, first), ExtentId::new(1, first + 1));
        let extents = vec![(early, b"early".to_vec())];
        commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
        assert_eq!(writer.chain().next_sequence(), first + 2);
        // The writer's next segment, which names `late`, its object uploaded first.
        let own = vec![(late.sequence, b"late".to_vec())];
        let objects = SegmentBuilder::from(Commit { tag: 2, own, ..Commit::default() })
            .close(&mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing());
        let [(key, bytes)] = &objects.own[..] else { panic!("{} objects", objects.own.len()) };
        let created = bucket::create(&*bucket, key, bytes.read().unwrap()).await.unwrap();
        assert!(matches!(created, Created::Created(_)));

        collect(&*bucket, 1).await.unwrap();
        let segment = writer.add_segment(objects).unwrap();
        writer.upload(segment).await.unwrap();
        writer.acknowledge().await.unwrap();
        let recovered = recovery::recover(&*bucket, test_cell(1), None).await.unwrap();
        let location = &recovered.state.extents[&late];
        crate::testing::read(&bucket, late, location).await
    }

    /// TASK-407: a writer taken over, whose head another taking swapped since, acknowledges
    /// nothing: its swap fails, though its segment landed and its successor committed and
    /// checkpointed. The cell holds the successor's commit; the writer's segment, which no head
    /// names, nor ever will, a pass deletes.
    #[test]
    fn writers_taken_over_acknowledge_nothing() {
        let (acknowledged, last, kept) = block_on(acknowledge_once_taken_over(0));
        assert_eq!((acknowledged, last, kept), (Err(Error::Fenced), Some(2), false));
    }

    /// The head written whatever is there: the writer taken over writes it over its successor's,
    /// and the cell holds its commits, not the successor's, acknowledged (specs/bucket's
    /// NoHeadSwap). cladefs: its swaps after its acknowledgement too, three, its checkpoint's swap
    /// among them. cladefs: of layout 39 (doc-33), no GET counts its writes: told acknowledged,
    /// they are none of the cell's, which holds its successor's, the takeover's freeze before them.
    #[test]
    fn writers_taken_over_acknowledging_nothing_need_head_swap() {
        crate::set_rules(crate::Rules { head_swap: false, ..crate::Rules::ALL });
        let (acknowledged, last, _) = block_on(acknowledge_once_taken_over(3));
        crate::set_rules(crate::Rules::ALL);
        let last_told = match of_states(&*memory_bucket()) {
            true => Some(2),
            false => Some(5),
        };
        assert_eq!((acknowledged, last), (Ok(Some(0)), last_told));
    }

    /// What a writer taken over gets of the acknowledgement of its commit 1, its segment uploaded
    /// before its successor took the cell, committed 2 and checkpointed; the cell's last
    /// commit, after a pass; and whether the pass kept the writer's segment.
    /// cladefs: and `more` commits of the writer taken over after, each acknowledged.
    async fn acknowledge_once_taken_over(
        more: u64,
    ) -> (Result<Option<u64>, Error>, Option<u64>, bool) {
        let bucket = memory_bucket();
        lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
        let taken = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
        let objects = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() })
            .close(&mut taken.chain())
            .frame_as(taken.keys().encrypting(), taken.framing());
        let segment = taken.add_segment(objects).unwrap();
        taken.upload(segment).await.unwrap();
        let successor = Writer::open(bucket.clone(), test_cell(1), 11, 0).await.unwrap();
        commit(&successor, Commit { tag: 2, ..Commit::default() }).await;
        successor.checkpoint().await.unwrap();
        let acknowledged = taken.acknowledge().await;
        for tag in 3..3 + more {
            commit(&taken, Commit { tag, ..Commit::default() }).await;
        }
        collect(&*bucket, 1).await.unwrap();
        let key = taken.paths().segment(test_cell(1), segment, taken.epoch());
        let kept = keys(&*bucket).await.contains(&key);
        let recovered = recovery::recover(&*bucket, test_cell(1), None).await;
        (acknowledged, recovered.ok().and_then(|recovered| recovered.state.last_commit), kept)
    }

    /// TASK-407: a pass between a writer's upload of its segment and its acknowledgement keeps the
    /// segment, no state naming it: of the head's epoch, at its end, the head may yet name it.
    #[test]
    fn segments_uploaded_not_yet_acknowledged_are_kept() {
        assert_eq!(block_on(acknowledge_past_a_pass()), Some(1));
    }

    /// The collector deleting what no head names yet: the writer's swap names a segment gone, and
    /// the cell is lost (specs/bucket's NoCollectorEpochs).
    #[test]
    fn segments_kept_until_acknowledged_need_collector_epochs() {
        crate::set_rules(crate::Rules { collector_epochs: false, ..crate::Rules::ALL });
        let last = block_on(acknowledge_past_a_pass());
        crate::set_rules(crate::Rules::ALL);
        assert_eq!(last, None);
    }

    /// The last commit of cell 1, whose writer acknowledged its commit 1 after a pass ran
    /// between its upload and its acknowledgement: none if the cell is lost.
    async fn acknowledge_past_a_pass() -> Option<u64> {
        let bucket = memory_bucket();
        lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
        let objects = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() })
            .close(&mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing());
        let segment = writer.add_segment(objects).unwrap();
        writer.upload(segment).await.unwrap();
        collect(&*bucket, 1).await.unwrap();
        writer.acknowledge().await.unwrap();
        let recovered = recovery::recover(&*bucket, test_cell(1), None).await;
        recovered.ok().and_then(|recovered| recovered.state.last_commit)
    }

    /// TASK-407: two writers' segments of one number land at two keys, each naming its writer's
    /// epoch: the one taken over lands its segment, never acknowledged, and its successor's, of the
    /// same number, lands beside it, acknowledged.
    #[test]
    fn writers_segments_of_one_number_land_at_their_own_keys() {
        let uploaded = block_on(upload_where_a_writer_taken_over_did(memory_bucket()));
        assert_eq!(uploaded, (Ok(()), Some(2)));
    }

    /// Keys naming no epoch: the successor's segment finds the one taken over's at its key, and
    /// its writer stops, a key written twice (specs/bucket's NoEpochKeys, whose writers overwrite).
    /// cladefs: of layout 38's heads: of 39's, a take's freeze walks the segment the writer taken
    /// over uploaded before the claim, and its successor's goes after it (board 16346).
    #[test]
    fn writers_segments_of_one_number_landing_apart_need_epoch_keys() {
        crate::set_rules(crate::Rules { epoch_keys: false, ..crate::Rules::ALL });
        let bucket = ObjectBucket::new(Arc::new(InMemory::new()), "");
        let bucket = Arc::new(bucket.with_ratchet(crate::testing::ratchet_at(5)));
        let (uploaded, last) = block_on(upload_where_a_writer_taken_over_did(bucket));
        // Their one key, of no epoch, at its bucket's gate's flat keys.
        let key = layout::flat::segment(test_cell(1), 0, 2);
        crate::set_rules(crate::Rules::ALL);
        let corrupt = Error::Corrupt(format!("{key} holds another segment"));
        assert_eq!((uploaded, last), (Err(corrupt), None));
    }

    /// What the successor of a writer taken over gets of the upload of its commit 2 at segment 0,
    /// where the writer taken over uploaded its commit 1, never acknowledged; and the cell's last
    /// commit, once it acknowledged what it could.
    async fn upload_where_a_writer_taken_over_did(
        bucket: Arc<ObjectBucket>,
    ) -> (Result<(), Error>, Option<u64>) {
        lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
        let taken = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
        let objects = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() })
            .close(&mut taken.chain())
            .frame_as(taken.keys().encrypting(), taken.framing());
        let segment = taken.add_segment(objects).unwrap();
        taken.upload(segment).await.unwrap();
        let successor = Writer::open(bucket.clone(), test_cell(1), 11, 0).await.unwrap();
        let objects = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() })
            .close(&mut successor.chain())
            .frame_as(successor.keys().encrypting(), successor.framing());
        let segment = successor.add_segment(objects).unwrap();
        let uploaded = successor.upload(segment).await;
        let _ = successor.acknowledge().await;
        let recovered = recovery::recover(&*bucket, test_cell(1), None).await;
        (uploaded, recovered.ok().and_then(|recovered| recovered.state.last_commit))
    }

    /// TASK-455's AC #3: a base's cell keeps nothing of the clones of its version made and gone,
    /// of IDs an allocator gave: each clone's reference retired unmarked, and its cell removed
    /// whole, so that the base's cell holds no reference, as before any, and its pass lists as much
    /// whatever the clones were. Before, a mark a clone, for good.
    #[test]
    fn bases_keep_nothing_of_clones_made_and_gone() {
        let (few, report) = block_on(base_after_clones(3));
        assert_eq!((report.removed, report.retired), (3, 3));
        let (many, report) = block_on(base_after_clones(30));
        assert_eq!((report.removed, report.retired), (30, 30));
        assert_eq!(few, many);
        let kinds: Vec<&str> = few.iter().map(|key| layout::kind(key).name()).collect();
        assert_eq!(kinds.iter().filter(|kind| **kind == "reference").count(), 0, "{few:#?}");
        assert!(!kinds.contains(&"retired"), "{few:#?}");
    }

    /// The objects under the base's cell once `clones` clones of a version of it, of IDs an
    /// allocator gave, each a cell of its own, were made and deleted and passes ran until quiet,
    /// and what those did; nothing left of the clones' cells.
    async fn base_after_clones(clones: u64) -> (Vec<String>, Report) {
        use crate::layout::Origin;
        use crate::testing::{VERSION, fork_version, versioned_by};
        let bucket = Arc::new(Direct(SimBucket::new()));
        let base = test_cell(1);
        lifecycle::create(&*bucket, base, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), base, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        let at = versioned_by(&writer, vec![(extent, vec![1; 64])], VERSION).await;
        writer.checkpoint().await.unwrap();
        let origin = Origin { parent: base, at, epoch: writer.epoch() };
        let ids = crate::objectid::Allocator::new();
        let mut cells = Vec::new();
        for n in 0..clones {
            let clone = CellId { tenant: 1, id: ids.next(&*bucket).await.unwrap() };
            fork_version(&*bucket, clone, VERSION, origin, 0x40 + n).await.unwrap();
            lifecycle::delete(&*bucket, clone, 20, u64::MAX).await.unwrap();
            cells.push(clone);
        }
        let report = crate::testing::collect_until_quiet(&*bucket).await.unwrap();
        for cell in cells {
            assert_eq!(bucket::list(&*bucket, &cell.prefix()).await.unwrap(), Vec::new(), "{cell}");
        }
        assert_eq!(crate::testing::uncollected(&*bucket).await, Vec::<String>::new());
        let listed = bucket::list(&*bucket, &base.prefix()).await.unwrap();
        (listed.into_iter().map(|meta| meta.key).collect(), report)
    }

    /// A bucket that runs `then` once, at the request its hook names, counted from when `then` was
    /// set.
    struct Hooked {
        bucket: Arc<Direct>,
        hook: Hook,
        then: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        /// How many gets of [`Hook::Getting`]'s key it answered with `then` set.
        asked: Mutex<usize>,
        /// The key whose put, once sent, is the last request it answers: its client dies then,
        /// every request after it never answered.
        dies_after: Mutex<Option<String>>,
        dead: AtomicBool,
    }

    /// Where [`Hooked`] runs what it runs.
    enum Hook {
        /// Before the get of the object at this key of this number, from 1.
        Getting(String, usize),
        /// Before the put of a key under this prefix of this number, from 1.
        Putting(String, usize),
    }

    impl Hooked {
        fn new(bucket: Arc<Direct>, hook: Hook) -> Self {
            Self {
                bucket,
                hook,
                then: Mutex::default(),
                asked: Mutex::default(),
                dies_after: Mutex::default(),
                dead: AtomicBool::new(false),
            }
        }

        /// `request`, answered unless its client died ([`Hooked::dies_after`]).
        fn answered<T>(
            &self,
            request: impl Future<Output = T> + Send,
        ) -> impl Future<Output = T> + Send {
            let dead = self.dead.load(Ordering::SeqCst);
            async move {
                if dead {
                    futures::future::pending::<()>().await;
                }
                request.await
            }
        }

        /// What it runs, if `now` and it has yet to.
        fn then(&self, now: bool) -> Option<Box<dyn FnOnce() + Send>> {
            now.then(|| self.then.lock().unwrap().take()).flatten()
        }

        /// What it runs, if this request, one of those it counts, is the `nth` with `then` set.
        fn nth(&self, counted: bool, nth: usize) -> Option<Box<dyn FnOnce() + Send>> {
            if !counted || self.then.lock().unwrap().is_none() {
                return None;
            }
            let mut asked = self.asked.lock().unwrap();
            *asked += 1;
            let now = *asked == nth;
            drop(asked);
            self.then(now)
        }
    }

    impl Bucket for Hooked {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            if let Hook::Getting(at, nth) = &self.hook
                && let Some(then) = self.nth(at == key, *nth)
            {
                then();
            }
            self.answered(self.bucket.get(key))
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
            self.answered(self.bucket.get_range(key, range))
        }

        fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
            self.answered(self.bucket.head(key))
        }

        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
            self.answered(self.bucket.list(prefix))
        }

        fn list_delimited(
            &self,
            prefix: &str,
            page: crate::bucket::Page<'_>,
        ) -> impl Future<Output = Result<crate::bucket::Listing, crate::bucket::Error>> + Send
        {
            self.answered(self.bucket.list_delimited(prefix, page))
        }

        fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, BucketError>> + Send {
            if let Hook::Putting(at, nth) = &self.hook
                && let Some(then) = self.nth(key.starts_with(at.as_str()), *nth)
            {
                then();
            }
            let put = self.answered(self.bucket.put(key, bytes, mode));
            if self.dies_after.lock().unwrap().as_deref() == Some(key) {
                self.dead.store(true, Ordering::SeqCst);
            }
            put
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
            self.answered(self.bucket.delete(key))
        }

        fn now(&self) -> u64 {
            self.bucket.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.bucket.ratchet()
        }
    }

    /// TASK-395.5: over S3, a pass deletes what goes in one DeleteObjects, no DELETE: the server
    /// and the bucket count one batch, of the segments a cell freed and checkpointed past.
    #[test]
    fn passes_delete_in_batches_over_s3() {
        use crate::s3_server::{BUCKET, S3Server};
        const SEGMENTS: u64 = 5;
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let server = S3Server::start(None);
            let url = format!("s3://{BUCKET}/collector");
            let client = &crate::client::Client::DEFAULT;
            let (objects, prefix) =
                crate::object_bucket::object_store_with(&url, server.options(), client).unwrap();
            let bucket = Arc::new(ObjectBucket::new(objects, &prefix));
            // Segments each holding an extent, then one freeing them all, checkpointed past: each
            // a pass deletes.
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let first = writer.chain().next_sequence();
            let mut freed = Vec::new();
            for n in 0..SEGMENTS {
                let extent = ExtentId::new(1, first + n);
                let extents = vec![(extent, vec![n as u8; 100])];
                commit(&writer, Commit { tag: n + 1, extents, ..Commit::default() }).await;
                freed.push(extent);
            }
            let segments: Vec<String> = freed
                .iter()
                .map(|&extent| writer.location(extent).unwrap().key.to_string())
                .collect();
            let frees = Commit { tag: SEGMENTS + 1, frees: freed, ..Commit::default() };
            commit(&writer, frees).await;
            writer.checkpoint().await.unwrap();

            let (served, stats) = (server.requests(), bucket.stats());
            let report = collect(&*bucket, 1).await.unwrap();
            assert_eq!(report, Report { deleted: SEGMENTS as usize + 1, retired: 0, ..report });
            let (served_after, stats_after) = (server.requests(), bucket.stats());
            let served =
                |kind| served_after.get(kind).unwrap_or(&0) - served.get(kind).unwrap_or(&0);
            let counted = |request| stats_after.requests(request) - stats.requests(request);
            assert_eq!((served("delete-objects"), served("delete")), (1, 0));
            assert_eq!((counted(Request::DeleteBatch), counted(Request::Delete)), (1, 0));
            let left = keys(&*bucket).await;
            assert_eq!(segments.iter().filter(|segment| left.contains(segment)).count(), 0);
        });
    }

    /// TASK-79.85: a fork no host holds any more, as one whose host left neither its handle nor
    /// its deletion, is a live cell to the collector, which keeps what it inherited for it. An
    /// operator finds it among the live cells, and deletes it, whatever placement last took
    /// it: the next pass frees what only it held.
    #[test]
    fn cells_no_host_holds_keep_what_they_inherited_until_deleted() {
        let bucket = memory_bucket();
        let (extent, held_in) = block_on(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let base = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let extent = ExtentId::new(1, base.chain().next_sequence());
            let held_in = base.chain().next_segment();
            let own = vec![(extent.sequence, b"held".to_vec())];
            commit(&base, Commit { tag: 1, own, ..Commit::default() }).await;
            let at = commit_and_fork(&base, Vec::new(), forked(test_cell(2))).await;
            assert_eq!(base.checkpoint().await, Ok(Some(at)));
            commit(&base, Commit { tag: 2, frees: vec![extent], ..Commit::default() }).await;
            base.checkpoint().await.unwrap();
            // Its host took it, at a placement later than any since, and went.
            crate::testing::take(&*bucket, test_cell(2), 11, 7).await.unwrap();
            (extent, held_in)
        });
        let kept = || {
            block_on(keys(&*bucket)).contains(&crate::testing::paths().extent(
                layout::TEST_CELL,
                1,
                held_in,
                extent,
            ))
        };
        block_on(collect(&*bucket, 1)).unwrap();
        assert!(kept(), "what the fork inherited went while it is live");

        let live = |cell| block_on(crate::head::live(&*bucket, cell)).unwrap().is_some();
        assert_eq!((live(test_cell(1)), live(test_cell(2))), (true, true));
        block_on(lifecycle::delete(&*bucket, test_cell(2), 12, u64::MAX)).unwrap();
        // The pass over the child's cell retires its reference; the next over its parent's frees.
        block_on(collect(&*bucket, 2)).unwrap();
        block_on(collect(&*bucket, 3)).unwrap();
        assert!(!kept(), "what the fork inherited stayed once it was deleted");
        assert_eq!((live(test_cell(1)), live(test_cell(2))), (true, false));
    }

    /// A bucket that marks cell `child`'s record deleted just before the first read of `key`.
    struct DeletedAt {
        bucket: Direct,
        key: String,
        child: CellId,
        done: AtomicBool,
    }

    impl DeletedAt {
        /// Deletes the child, the first time `key` is read, whole or by a range of it.
        fn reading(&self, key: &str) {
            if key == self.key && !self.done.swap(true, Ordering::Relaxed) {
                // cladefs: as a deletion writes it.
                let record = Head { epoch: Head::FINAL, ..Head::of(Made::Own, 0) };
                let key = layout::head(self.child);
                let bytes = layout::encode_head(&record);
                self.bucket
                    .put(&key, bytes.into(), PutMode::Overwrite)
                    .now_or_never()
                    .unwrap()
                    .unwrap();
            }
        }
    }

    impl Bucket for DeletedAt {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            self.reading(key);
            self.bucket.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
            self.reading(key);
            self.bucket.get_range(key, range)
        }

        crate::bucket::delegate_bucket_methods!(except_reads bucket);
    }

    /// A bucket that runs `meanwhile` once, as a pass first reads the head of `cell`: having
    /// listed the records, as it starts to read that cell's state.
    struct Meanwhile<F> {
        bucket: Arc<Direct>,
        cell: CellId,
        meanwhile: std::sync::Mutex<Option<F>>,
    }

    impl<F: FnOnce() + Send + 'static> Bucket for Meanwhile<F> {
        /// Of the cell's head, read by its recovery: `meanwhile` first, the first time.
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            if key == layout::head(self.cell)
                && let Some(meanwhile) = self.meanwhile.lock().unwrap().take()
            {
                meanwhile();
            }
            self.bucket.get(key)
        }

        crate::bucket::delegate_bucket_methods!(except_get bucket);
    }

    /// TASK-158: everything between a pass's listing the records and its reading a cell's state:
    /// a version of it, a restore of that, the version dropped, what it held freed, and a
    /// checkpoint. The state the pass reads names none of it, and it
    /// listed neither record: only listing them again finds the restored cell, which keeps what
    /// it inherited. Found by the simulation, seed 5310 of its `restores`.
    #[test]
    fn forks_of_versions_made_and_gone_within_a_pass_keep_what_they_hold() {
        assert_eq!(
            read_what_a_fork_of_a_version_made_and_gone_within_a_pass_holds(),
            Ok(b"held".to_vec())
        );
    }

    /// What the restored cell of
    /// [`forks_of_versions_made_and_gone_within_a_pass_keep_what_they_hold`] reads of the extent it
    /// inherited, once the pass is done.
    fn read_what_a_fork_of_a_version_made_and_gone_within_a_pass_holds() -> Result<Vec<u8>, Error> {
        let sim = SimBucket::new();
        let direct = Arc::new(Direct(sim.clone()));
        const RESTORED: u64 = 3;
        let writer = block_on(async {
            lifecycle::create(&*direct, test_cell(1), 0).await.unwrap();
            Arc::new(Writer::open(direct.clone(), test_cell(1), 10, 0).await.unwrap())
        });
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        let extents = vec![(extent, b"held".to_vec())];
        block_on(async {
            let batch = SegmentBuilder::from(Commit { tag: 1, extents, ..Commit::default() });
            let segment = writer
                .add_segment(
                    batch
                        .close(&mut writer.chain())
                        .frame_as(writer.keys().encrypting(), writer.framing()),
                )
                .unwrap();
            writer.upload(segment).await.unwrap();
            writer.acknowledge().await.unwrap();
            writer.checkpoint().await.unwrap();
        });
        let meanwhile = {
            let (direct, writer) = (direct.clone(), writer.clone());
            move || {
                let work = async {
                    let version = crate::testing::VERSION;
                    let segment = crate::testing::versioned_by(&writer, Vec::new(), version).await;
                    let origin =
                        Origin { parent: test_cell(1), at: segment, epoch: writer.epoch() };
                    crate::testing::fork_version(&*direct, test_cell(RESTORED), version, origin, 0)
                        .await
                        .unwrap();
                    writer.drop_versions(&BTreeSet::from([version])).await.unwrap();
                    let frees = vec![extent];
                    let batch = SegmentBuilder::from(Commit { tag: 3, frees, ..Commit::default() });
                    let segment = writer
                        .add_segment(
                            batch
                                .close(&mut writer.chain())
                                .frame_as(writer.keys().encrypting(), writer.framing()),
                        )
                        .unwrap();
                    writer.upload(segment).await.unwrap();
                    writer.acknowledge().await.unwrap();
                    writer.checkpoint().await.unwrap();
                };
                work.now_or_never().expect("a direct bucket answers at once");
            }
        };
        let during = Meanwhile {
            bucket: direct.clone(),
            cell: test_cell(1),
            meanwhile: std::sync::Mutex::new(Some(meanwhile)),
        };
        block_on(collect(&during, 1)).unwrap();
        block_on(async {
            let record = crate::head::get(&*direct, test_cell(RESTORED)).await.unwrap();
            let recovered =
                recovery::recover(&*direct, test_cell(RESTORED), record.unwrap().origin()).await?;
            crate::testing::read(&direct, extent, &recovered.state.extents[&extent]).await
        })
    }

    /// A live cell whose recovery finds what it needs gone, here its parent's segment, which no
    /// head names, fails the pass, which deletes nothing; one deleted meanwhile is live no longer,
    /// and the pass goes on.
    #[test]
    fn cells_lost_fail_the_pass_unless_deleted() {
        // CellId 2, forked from 1, which has no record; and a segment of no cell.
        let origin = Origin { parent: test_cell(1), at: 0, epoch: 1 };
        let stray = crate::testing::paths().segment(test_cell(2), 0, 1);
        let sim = SimBucket::new();
        let direct = Direct(sim.clone());
        block_on(async {
            let forked = Head::of(Made::Clone(origin), 0);
            crate::testing::make_head(&direct, test_cell(2), forked).await.unwrap();
            let bytes =
                layout::with_footer(b"", &(), crate::testing::encrypting(layout::test_cell(1)));
            assert!(matches!(
                bucket::create(&direct, &stray, bytes).await.unwrap(),
                Created::Created(_)
            ));
        });
        let before = block_on(keys(&direct));
        // At the keys its child's record names its origin's (doc-33, Keys): of 38's, as `Head::of`
        // made it; its parent's record, none, not read again.
        let checkpoint = layout::flat::checkpoint(origin.parent, origin.at, origin.epoch);
        let lost = Error::Lost(checkpoint.clone());
        assert_eq!(block_on(collect(&direct, 1)), Err(lost));
        assert_eq!(block_on(keys(&direct)), before);

        let deleting = DeletedAt {
            bucket: Direct(sim),
            key: checkpoint,
            child: test_cell(2),
            done: AtomicBool::new(false),
        };
        let report = block_on(collect(&deleting, 2)).unwrap();
        assert_eq!(report, Report { deleted: 1, retired: 0, ..report });
        assert!(!block_on(keys(&deleting)).contains(&stray));
    }

    /// TASK-264: a dry run a pass ran during, which took the collector's lease and deleted, says it
    /// was fenced.
    #[test]
    fn dry_runs_a_pass_ran_during_say_so() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            lifecycle::create(&*direct, test_cell(1), 0).await.unwrap();
            // As the dry run reads the lease again, at its end.
            let during = Hooked::new(
                direct.clone(),
                Hook::Getting(layout::collector_lease(layout::TEST_CELL), 2),
            );
            let passing = direct.clone();
            *during.then.lock().unwrap() = Some(Box::new(move || {
                let pass = collect(&*passing, 9).now_or_never();
                assert_eq!(pass, Some(Ok(Report::default())));
            }));
            let dry = Collector::new().dry_run_cell(&during, layout::TEST_CELL).await.unwrap();
            assert_eq!(dry, DryRun { fenced: true, ..DryRun::default() });
        });
    }

    // cladefs: the collector per cell, and fork references (TASK-395.2, .3, .4).

    /// The child of a fork to `cell`, its owner its ID.
    fn forked(cell: CellId) -> Child {
        Child { cell, owner: 0x100 | cell.id }
    }

    /// Has `writer` commit `extents` in a segment, then a version in the next, uploaded and
    /// acknowledged, forked to `child`, and dropped: the version's segment, the child's origin.
    async fn commit_and_fork<B: Bucket + 'static>(
        writer: &Writer<B>,
        extents: Vec<(ExtentId, Vec<u8>)>,
        child: Child,
    ) -> u64 {
        commit(writer, Commit { tag: 1, extents, ..Commit::default() }).await;
        let id = 0x100 + child.cell.id;
        let at = crate::testing::versioned_by(writer, Vec::new(), id).await;
        let origin = Origin { parent: writer.cell(), at, epoch: writer.epoch() };
        crate::testing::fork_version(writer.bucket(), child.cell, id, origin, child.owner)
            .await
            .unwrap();
        writer.drop_versions(&BTreeSet::from([id])).await.unwrap();
        at
    }

    /// The position in `asked`, requests as [`SimBucket::served`] gives them, of the first that is
    /// `request`.
    fn position(asked: &[String], request: &str) -> usize {
        asked
            .iter()
            .position(|asked| asked == request)
            .unwrap_or_else(|| panic!("{request}: {asked:#?}"))
    }

    /// TASK-395.3, TASK-395.10: a clone of a version writes its reference, under the cell of the
    /// version's origin, after its record and before it reads the version's; whatever its cell, the
    /// origin's own too.
    #[test]
    fn clones_refer_between_their_records_and_their_versions_read() {
        assert_eq!(clones_requests(), ["record", "reference", "read"]);
    }

    /// Without the rule, the reference comes first, as before TASK-395.10.
    #[test]
    fn clones_refer_before_their_records_without_clones_record_first() {
        crate::set_rules(crate::Rules { clones_record_first: false, ..crate::Rules::ALL });
        let asked = clones_requests();
        crate::set_rules(crate::Rules::ALL);
        assert_eq!(asked, ["reference", "record", "read"]);
    }

    /// The order of a clone's first requests: its record's create, its reference's, the read of
    /// its version's cell's head; the same for a clone in another cell than its origin's and in
    /// that one.
    fn clones_requests() -> Vec<&'static str> {
        use crate::layout::{Head, Origin, Version};
        use crate::testing::{VERSION, fork_version};
        let bucket = SimBucket::new();
        let origin = Origin { parent: test_cell(1), at: 3, epoch: 1 };
        // The head naming the version, of a cell no bucket here has otherwise: what the clones
        // read of it. A clone into another cell finds its checkpoint missing, and gives up.
        let version = Version { id: VERSION, at: origin.at, epoch: origin.epoch, shared: false };
        let head = Head {
            epoch: 1,
            holder: 1,
            end: origin.at + 1,
            runs: vec![(0, 1)],
            versions: vec![version],
            ..Head::of(Made::Root, 1)
        };
        let key = layout::head(origin.parent);
        bucket.served(bucket::create(&*bucket, &key, layout::encode_head(&head))).0.unwrap();
        let mut orders = Vec::new();
        for clone in [test_cell(4), test_cell(3)] {
            let (_, asked) = bucket.served(fork_version(&*bucket, clone, VERSION, origin, 0x33));
            let reference = layout::reference(origin.parent, origin.at, clone);
            let mut steps = [
                (position(&asked, &format!("put {reference}")), "reference"),
                (position(&asked, &format!("put {}", layout::head(clone))), "record"),
                (position(&asked, &format!("get {key}")), "read"),
            ];
            steps.sort();
            orders.push(steps.map(|(_, step)| step).to_vec());
            let bytes = bucket.served(bucket::get(&*bucket, &reference)).0.unwrap().unwrap().bytes;
            // cladefs: of the layout the bucket's storage gate writes (doc-28).
            let format = layout::format_for_storage(bucket.ratchet().storage());
            assert_eq!(bytes, layout::encode(&layout::Reference::of_format(0x33, format)));
        }
        assert_eq!(orders[0], orders[1]);
        orders.swap_remove(0)
    }

    /// What reading `extent` gives `cell`, recovered from its record's origin.
    async fn read_inherited<B: Bucket>(
        bucket: &Arc<B>,
        cell: CellId,
        extent: ExtentId,
    ) -> Result<Vec<u8>, Error> {
        let record = crate::head::get(&**bucket, cell).await?.ok_or(Error::NoCell)?;
        let recovered = recovery::recover(&**bucket, cell, record.origin()).await?;
        let location = recovered.state.extents.get(&extent).cloned();
        let location = location.ok_or_else(|| Error::Lost(format!("{extent:?} of {cell}")))?;
        crate::testing::read(bucket, extent, &location).await
    }

    /// Sweeps over every cell, deleting what is free at once, until two in a row delete nothing:
    /// failing as a pass finds what a live cell needs lost.
    async fn sweep(bucket: &impl Bucket) -> Result<(), Error> {
        crate::testing::collect_until_quiet(bucket).await.map(drop)
    }

    /// TASK-395.4: a fork to another cell keeps its parent's state at the origin in the
    /// parent's cell, by its reference, the parent deleted and having freed what the child
    /// inherited, its checkpoint covering the segments the child, with no checkpoint of its own,
    /// recovers through.
    #[test]
    fn fork_versions_keep_what_children_in_other_cells_inherit() {
        assert_eq!(block_on(read_forked_from_a_deleted_parent()), Ok(b"held".to_vec()));
    }

    /// Without references, the parent's cell's pass reclaims what the child inherited: it reads its
    /// parent deleted, and lists nothing of the child's cell.
    #[test]
    fn fork_versions_kept_for_children_in_other_cells_need_references() {
        crate::set_rules(crate::Rules { references: false, ..crate::Rules::ALL });
        let read = block_on(read_forked_from_a_deleted_parent());
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    /// Keeping the extents of an origin's state alone, not what recovering it reads: the child,
    /// with no checkpoint of its own, recovers through the parent's segments, which the parent's
    /// checkpoint covers, gone.
    #[test]
    fn fork_versions_kept_for_children_in_other_cells_need_what_recovering_them_reads() {
        crate::set_rules(crate::Rules { origins_kept: false, ..crate::Rules::ALL });
        let read = block_on(read_forked_from_a_deleted_parent());
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    /// TASK-476: a version keeps its cell's state at it, which its cell freed since and
    /// checkpointed past, the checkpoint covering the segments recovering the version reads; once
    /// its writer drops it, the next sweep reclaims it.
    #[test]
    fn versions_keep_what_they_name_until_dropped() {
        assert_eq!(block_on(read_a_version(Dropped::No)), Ok(b"held".to_vec()));
        let read = block_on(read_a_version(Dropped::Yes));
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    /// Without the rule `versions_kept`, a pass keeps the cell's state alone, and reclaims what
    /// its version names.
    #[test]
    fn versions_keeping_what_they_name_need_versions_kept() {
        crate::set_rules(crate::Rules { versions_kept: false, ..crate::Rules::ALL });
        let read = block_on(read_a_version(Dropped::No));
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Dropped {
        No,
        Yes,
    }

    /// cladefs: an ephemeral cell's reference keeps its version's state, its cell having dropped
    /// the version, freed what it named and checkpointed past it, as a child's reference does
    /// (doc-25, TASK-698.3); deleted by its host, or by its host's decommissioning, the next sweep
    /// reclaims it. Its index entry goes with it.
    #[test]
    fn ephemeral_references_keep_their_versions_until_their_hosts_let_go() {
        for (gone, read) in [
            (Unreferred::No, Ok(b"held".to_vec())),
            (Unreferred::ByItsHost, Err(())),
            (Unreferred::Decommissioned, Err(())),
        ] {
            let (found, indexes) = block_on(read_a_version_ephemerally(gone));
            assert_eq!(found.map_err(drop), read, "{gone:?}");
            assert_eq!(indexes, usize::from(gone == Unreferred::No), "{gone:?}");
        }
    }

    /// A shredded cell's versions can never be forked into new cells, even on a host never told
    /// of the shred (TASK-545, board 2486, board 2704): `fork_version_keyed` and `finish_fork`
    /// refuse a head `shredded`, but `lifecycle::fork_ephemeral` checks only that the version is
    /// named (and shared, across tenants), and the shred keeps the versions in the head
    /// (`keys::shred`: `keks` emptied, `shredded` set). A host holding the version's keys still (it
    /// has the version open, its events poller not yet caught up, ~20 s) forks an ephemeral cell
    /// of it, which takes the shredded cell's DEKs, rewrapped under its own KEK, for good: the
    /// host's later `forget(Scope::Cell)` revokes only the shredded cell's own rings.
    #[test]
    fn ephemeral_forks_of_a_shredded_cells_versions_are_refused() {
        block_on(async {
            let objects: Arc<InMemory> = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(extent, b"held".to_vec())], ..Commit::default() },
            )
            .await;
            let cut = layout::NewVersion { id: 0xa, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
            let at = writer
                .add_segment(
                    cutting
                        .cut(cut, &mut writer.chain())
                        .frame_as(writer.keys().encrypting(), writer.framing()),
                )
                .unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            let origin = Origin { parent: cell, at, epoch: writer.epoch() };
            let keys = crate::keys::Parents::Held(writer.keys());
            let first =
                lifecycle::fork_ephemeral(&*bucket, test_cell(9), 0xa, origin, (0x2a, keys));
            first.await.unwrap();
            crate::keys::shred(&*bucket, cell).await.unwrap();
            // A host that holds the version's keys still, not yet told of the shred.
            let keys = crate::keys::Parents::Held(writer.keys());
            let forked =
                lifecycle::fork_ephemeral(&*bucket, test_cell(8), 0xa, origin, (0x2a, keys));
            assert_eq!(forked.await, Err(crate::keys::shredded(cell)));
            // And the ephemeral reference written before checking the head was undone.
            let ref_key = layout::ephemeral_reference(cell, at, 0x2a, test_cell(8));
            assert!(
                bucket::get(&*bucket, &ref_key).await.unwrap().is_none(),
                "ephemeral reference for refused shredded fork must be undone"
            );
        });
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Unreferred {
        No,
        ByItsHost,
        Decommissioned,
    }

    /// What a version of a cell reads, as [`read_a_version`] reads it, an ephemeral cell forked
    /// from it, the version dropped, then its reference deleted as `gone` says; and how many index
    /// entries of the ephemeral cells' host are left.
    async fn read_a_version_ephemerally(gone: Unreferred) -> (Result<Vec<u8>, Error>, usize) {
        let objects: Arc<InMemory> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
        let cell = test_cell(1);
        lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        commit(
            &writer,
            Commit { tag: 1, extents: vec![(extent, b"held".to_vec())], ..Commit::default() },
        )
        .await;
        let cut = layout::NewVersion { id: 0xa, keep_last: None };
        let cutting = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
        let at = writer
            .add_segment(
                cutting
                    .cut(cut, &mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing()),
            )
            .unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        let (origin, child, incarnation) =
            (Origin { parent: cell, at, epoch: writer.epoch() }, test_cell(9), 0x2a);
        let keys = crate::keys::Parents::Held(writer.keys());
        lifecycle::fork_ephemeral(&*bucket, child, 0xa, origin, (incarnation, keys)).await.unwrap();
        // The cell's checkpoint at the version, which its openings start from (TASK-698.8).
        let checkpoints = crate::testing::objects(&*bucket, cell, "checkpoint").await;
        let at_version = |meta: &crate::bucket::Meta| matches!(layout::kind(&meta.key), layout::Kind::Checkpoint { segment, .. } if segment == at);
        assert!(checkpoints.iter().any(at_version), "no checkpoint at the version");
        commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
        // A fork of the version dropped is refused, and leaves no reference.
        let keys = crate::keys::Parents::Held(writer.keys());
        let refused =
            lifecycle::fork_ephemeral(&*bucket, test_cell(8), 0xa, origin, (incarnation, keys));
        assert_eq!(refused.await, Err(Error::Deleted));
        match gone {
            Unreferred::No => {}
            Unreferred::ByItsHost => {
                lifecycle::unrefer_ephemeral(&*bucket, origin, incarnation, child).await.unwrap()
            }
            Unreferred::Decommissioned => {
                let buckets = lifecycle::ephemeral_buckets(&*bucket).await.unwrap();
                let decommissioned = lifecycle::decommission(&*bucket, &buckets, incarnation, 10);
                let decommissioned = decommissioned.await.unwrap();
                assert_eq!(decommissioned, lifecycle::Decommissioned { retired: 1, left: 0 });
            }
        }
        let buckets = lifecycle::ephemeral_buckets(&*bucket).await.unwrap();
        let indexes = lifecycle::ephemeral_references(&*bucket, &buckets, incarnation);
        let indexes = indexes.await.unwrap().len();
        if let Err(error) = sweep(&*bucket).await {
            return (Err(error), indexes);
        }
        let reader = Arc::new(ObjectBucket::new(objects, ""));
        let checkpoints = Checkpoints::new(&*reader, 0);
        let read = async {
            let (state, _) = recovery::recover_at(&checkpoints, cell, at).await?;
            let location = state.extents.get(&extent).cloned();
            let location = location.ok_or_else(|| Error::Lost(format!("{extent:?} of {cell}")))?;
            crate::testing::read(&reader, extent, &location).await
        };
        (read.await, indexes)
    }

    /// What a version of a cell reads of an extent the cell sealed before it and freed after,
    /// the cell checkpointed past it, sweeps having run until they did nothing more, the version
    /// dropped first if `dropped` says so: read by a reader of another host's.
    async fn read_a_version(dropped: Dropped) -> Result<Vec<u8>, Error> {
        let objects: Arc<InMemory> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
        let cell = test_cell(1);
        lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        commit(
            &writer,
            Commit { tag: 1, extents: vec![(extent, b"held".to_vec())], ..Commit::default() },
        )
        .await;
        let cut = layout::NewVersion { id: 0xa, keep_last: None };
        let cutting = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
        let at = writer
            .add_segment(
                cutting
                    .cut(cut, &mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing()),
            )
            .unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        if dropped == Dropped::Yes {
            writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
        }
        sweep(&*bucket).await?;
        let reader = Arc::new(ObjectBucket::new(objects, ""));
        let checkpoints = Checkpoints::new(&*reader, 0);
        let (state, _) = recovery::recover_at(&checkpoints, cell, at).await?;
        let location = state.extents.get(&extent).cloned();
        let location = location.ok_or_else(|| Error::Lost(format!("{extent:?} of {cell}")))?;
        crate::testing::read(&reader, extent, &location).await
    }

    /// TASK-702.2: a version's read evidence is kept to each tenant's newest
    /// [`crate::evidence::KEPT`], by every pass, one that skips the cell too, its writes changing
    /// no listing's digest; and goes whole with the version.
    #[test]
    fn versions_evidence_goes_past_each_tenants_newest_and_with_them() {
        block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let cut = layout::NewVersion { id: 0xa, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() });
            let at = writer
                .add_segment(
                    cutting
                        .cut(cut, &mut writer.chain())
                        .frame_as(writer.keys().encrypting(), writer.framing()),
                )
                .unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            let epoch = writer.epoch();
            let of =
                |tenant| crate::evidence::Of { origin: Origin { parent: cell, at, epoch }, tenant };
            let write = |tenant, count| {
                let (bucket, writer) = (bucket.clone(), &writer);
                async move {
                    for _ in 0..count {
                        let encrypting = writer.keys().encrypting_as(cell.id).unwrap();
                        crate::evidence::write(&*bucket, of(tenant), &[], encrypting)
                            .await
                            .unwrap();
                    }
                }
            };
            let count = |tenant| {
                let bucket = bucket.clone();
                async move { crate::bucket::list(&*bucket, &of(tenant).prefix()).await.unwrap().len() }
            };
            let kept = crate::evidence::KEPT;
            let mut collector = Collector::new();
            let mut sweep = 0;
            let mut collect = async || {
                sweep += 1;
                collector.collect(&*bucket, sweep).await.unwrap()
            };
            collect().await;
            assert_eq!(collect().await.skipped, 1);
            write(5, kept + 2).await;
            write(6, 1).await;
            let report = collect().await;
            assert_eq!((report.skipped, report.deleted), (1, 2), "{report:?}");
            assert_eq!((count(5).await, count(6).await), (kept, 1));
            assert_eq!(collect().await.skipped, 1);
            writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
            // cladefs: and the state the drop superseded (layout 39, doc-33).
            let older = superseded(&*bucket, cell).await.len();
            let report = collect().await;
            assert_eq!((report.skipped, report.deleted), (0, kept + 1 + older), "{report:?}");
            assert_eq!((count(5).await, count(6).await), (0, 0));
        });
    }

    /// TASK-476: a pass over a cell of many versions reads each segment's footer twice at most,
    /// once for the cell's state and once for all its versions' states, walked to at once
    /// (`recovery::keys_at`), not once a version; and each version's checkpoint at its key, by its
    /// tail, a ranged GET, which none has. 16 versions cut after a commit each, no checkpoint: 33 segments, whose
    /// footers a pass recovering each version alone read 321 times, in 52 GETs besides
    /// (`versions-pass-bench` shows how that grew).
    #[test]
    fn passes_read_a_cells_footers_once_for_all_its_versions() {
        let (segments, ranged, gets) = block_on(pass_over_versions(16));
        assert_eq!(segments, 33);
        // cladefs: its two of the lease, and four of the cell's head: `passable`'s, which a cell
        // with no lease is checked by before a pass, as `Collector::take` checks it (review 485
        // #3066), and the pass's three, read after its listing, never reusing `passable`'s: a
        // listing of pages may show a version made since that read (TASK-395.16; board 16114,
        // review 642 #4037). The walk to its versions reads none again, going by the one its
        // recovery read (board 8543).
        // Of layout 39 (doc-33): the record's two and its newest state's, none for its recovery.
        assert_eq!((ranged, gets), (2 * segments + 16, 6));
    }

    /// A pass over a cell with `versions` versions, each cut after a commit of an
    /// extent: how many segments it has, and the ranged GETs, which read footers, and the GETs the
    /// pass made.
    async fn pass_over_versions(versions: u64) -> (u64, u64, u64) {
        let bucket = memory_bucket();
        // Formatted, as a host's bucket is.
        crate::identity::format(&*bucket, &Default::default()).await.unwrap();
        let cell = test_cell(1);
        lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
        let first = writer.chain().next_sequence();
        let extent = |n| ExtentId::new(cell.id, first + n);
        commit(
            &writer,
            Commit { tag: 1, extents: vec![(extent(0), vec![1])], ..Commit::default() },
        )
        .await;
        for version in 0..versions {
            let (tag, written) = (2 + 2 * version, extent(1 + version));
            let frees = vec![extent(version)];
            let extents = vec![(written, vec![1])];
            commit(&writer, Commit { tag, extents, frees, ..Commit::default() }).await;
            let cut = layout::NewVersion { id: 1 + version, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag: tag + 1, ..Commit::default() });
            let objects = cutting
                .cut(cut, &mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(objects).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
        }
        assert_eq!(writer.versions().await.len() as u64, versions);
        let segments = writer.chain().next_segment();
        let before = bucket.stats().requests;
        let dry = Collector::new().dry_run_cell(&*bucket, cell).await.unwrap();
        assert!(!dry.fenced);
        let after = bucket.stats().requests;
        let made = |request: Request| after[request as usize] - before[request as usize];
        (segments, made(Request::GetRange), made(Request::Get))
    }

    /// TASK-476: of a cell's versions, walked to at once, a later one keeps what the cell
    /// sealed after the first and freed after it, as the first keeps what it names: what a walk
    /// names of the states after its first is what changed since (`recovery::walk_keys`).
    #[test]
    fn later_versions_keep_what_changed_since_the_first() {
        assert_eq!(block_on(read_the_second_version()), Ok(b"later".to_vec()));
    }

    /// What the second of two versions of a cell reads of an extent the cell sealed on its own
    /// between them and freed after both, the cell checkpointed past them, sweeps having run until
    /// they did nothing more: read by a reader of another host's.
    async fn read_the_second_version() -> Result<Vec<u8>, Error> {
        let objects: Arc<InMemory> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
        let cell = test_cell(1);
        lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
        let first = writer.chain().next_sequence();
        let (held, later) = (ExtentId::new(1, first), ExtentId::new(1, first + 1));
        let cut = async |tag, id| {
            let cut = layout::NewVersion { id, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag, ..Commit::default() });
            let objects = cutting
                .cut(cut, &mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(objects).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            at
        };
        let extents = vec![(held, b"held".to_vec())];
        commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
        cut(2, 0xa).await;
        // On its own, in an object no recovery reads: kept only by the states naming it.
        let own = vec![(later.sequence, b"later".to_vec())];
        commit(&writer, Commit { tag: 3, own, ..Commit::default() }).await;
        let at = cut(4, 0xb).await;
        commit(&writer, Commit { tag: 5, frees: vec![held, later], ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        sweep(&*bucket).await?;
        let reader = Arc::new(ObjectBucket::new(objects, ""));
        let checkpoints = Checkpoints::new(&*reader, 0);
        let (state, _) = recovery::recover_at(&checkpoints, cell, at).await?;
        let location = state.extents.get(&later).cloned();
        let location = location.ok_or_else(|| Error::Lost(format!("{later:?} of {cell}")))?;
        crate::testing::read(&reader, later, &location).await
    }

    /// TASK-476: a pass gives up on a restore of a version being made, its host dead, once the
    /// version's cell's head names it no more: its record deleted, it keeps nothing, and the
    /// pass, recovering it, fails not.
    #[test]
    fn restores_being_made_of_versions_dropped_are_given_up_on() {
        let (report, record) = block_on(sweep_past_a_restore_of_a_dropped_version());
        assert_eq!(report.map(drop), Ok(()));
        assert!(record.deleted(), "{record:?}: given up");
    }

    /// Without the rule `collector_abandons`, the pass recovers that restore, through what a pass
    /// before reclaimed of the version's cell, and fails.
    #[test]
    fn restores_being_made_of_versions_dropped_given_up_on_need_collector_abandons() {
        crate::set_rules(crate::Rules { collector_abandons: false, ..crate::Rules::ALL });
        let (report, record) = block_on(sweep_past_a_restore_of_a_dropped_version());
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(report, Err(Error::Lost(_))), "{report:?}");
        assert!(!record.deleted(), "{record:?}");
    }

    /// A restore of a version left being made, its host dead before its reference, the version then
    /// dropped and its cell checkpointed past it, swept: what the sweeps reported, and the
    /// restore's record after.
    async fn sweep_past_a_restore_of_a_dropped_version() -> (Result<(), Error>, Head) {
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
        let (cell, clone) = (test_cell(1), test_cell(2));
        lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
        let cut = layout::NewVersion { id: 0xa, keep_last: None };
        let cutting = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() });
        let at = writer
            .add_segment(
                cutting
                    .cut(cut, &mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing()),
            )
            .unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        let origin = Origin { parent: cell, at, epoch: writer.epoch() };
        let forking = Head::of(Made::Forking { origin, version: 0xa }, 0x33);
        crate::testing::make_head(&*bucket, clone, forking).await.unwrap();
        writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
        commit(&writer, Commit { tag: 2, ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        let swept = sweep(&*bucket).await;
        let record = crate::head::get(&*bucket, clone).await.unwrap().unwrap();
        (swept, record)
    }

    /// What a fork to another cell reads of what it inherited, its parent having freed it,
    /// checkpointed and been deleted, sweeps having run until they did nothing more: read by a
    /// reader of another host's, whose bucket kept none of what it read decoded (TASK-407).
    async fn read_forked_from_a_deleted_parent() -> Result<Vec<u8>, Error> {
        let objects: Arc<InMemory> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
        let (parent, child) = (test_cell(1), test_cell(2));
        lifecycle::create(&*bucket, parent, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        commit_and_fork(&writer, vec![(extent, b"held".to_vec())], forked(child)).await;
        commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        drop(writer);
        lifecycle::delete(&*bucket, parent, 20, 0).await.unwrap();
        sweep(&*bucket).await?;
        read_inherited(&Arc::new(ObjectBucket::new(objects, "")), child, extent).await
    }

    /// TASK-395.3, TASK-395.4: a chain of forks across cells, a root's, its child's, its
    /// grandchild's: the child deleted, its cell keeps its own state at the grandchild's fork
    /// version, and its reference under the root's cell stays, the child's cell holding the
    /// grandchild's; the root frees and checkpoints, and the grandchild, with no checkpoint, reads
    /// what it inherited through both. The grandchild deleted too, the passes retire the
    /// references down the chain, and the cells of the dead are reclaimed whole but their heads and
    /// the retired markers of their references (TASK-395.13): no reference is left, and the
    /// root's cell holds its own alone.
    #[test]
    fn references_hold_while_their_childrens_cells_hold_references() {
        let (read, bucket) = block_on(read_through_a_deleted_child());
        assert_eq!(read, Ok(b"held".to_vec()));
        block_on(async {
            let grandchild = test_cell(3);
            lifecycle::delete(&*bucket, grandchild, 22, 0).await.unwrap();
            sweep(&*bucket).await.unwrap();
        });
        let left = block_on(keys(&*bucket));
        let references: Vec<&String> = left.iter().filter(|key| key.contains("/refs/")).collect();
        assert_eq!(references, Vec::<&String>::new());
        for cell in [2, 3] {
            let prefix = layout::CellId { tenant: 1, id: cell }.prefix();
            let kept: Vec<&String> = (left.iter())
                .filter(|key| key.starts_with(&prefix))
                .filter(|key| {
                    !matches!(layout::kind(key), Kind::Head { .. } | Kind::Retired { .. })
                })
                .collect();
            assert_eq!(kept, Vec::<&String>::new(), "cell {cell}, dead, reclaimed whole");
        }
    }

    /// The child's reference retired once the child is deleted, though its cell holds the
    /// grandchild's: the root's cell's pass reclaims what the grandchild inherited through it.
    #[test]
    fn references_held_by_their_childrens_cells_need_references_held() {
        crate::set_rules(crate::Rules { references_held: false, ..crate::Rules::ALL });
        let (read, _) = block_on(read_through_a_deleted_child());
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    /// What a grandchild, forked to cell 3 from a child forked to cell 2 from a root in cell 1,
    /// reads of what it inherited from the root: the child deleted, the root having freed it and
    /// checkpointed, sweeps having run until they did nothing more. With the bucket.
    async fn read_through_a_deleted_child() -> (Result<Vec<u8>, Error>, Arc<ObjectBucket>) {
        let bucket = memory_bucket();
        let (root, child, grandchild) = (test_cell(1), test_cell(2), test_cell(3));
        lifecycle::create(&*bucket, root, 0).await.unwrap();
        let writer = Writer::open(bucket.clone(), root, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        commit_and_fork(&writer, vec![(extent, b"held".to_vec())], forked(child)).await;
        let forking = Writer::open(bucket.clone(), child, 11, 0).await.unwrap();
        commit_and_fork(&forking, Vec::new(), forked(grandchild)).await;
        drop(forking);
        lifecycle::delete(&*bucket, child, 21, 0).await.unwrap();
        sweep(&*bucket).await.unwrap();
        commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() }).await;
        writer.checkpoint().await.unwrap();
        let read = match sweep(&*bucket).await {
            Ok(()) => read_inherited(&bucket, grandchild, extent).await,
            Err(error) => Err(error),
        };
        (read, bucket)
    }

    /// TASK-395.3: a clone writes its reference before it reads its version's cell's head: a
    /// clone that read the version live, its cell deleted and swept away as it finishes, keeps
    /// what it inherited, by its reference.
    #[test]
    fn clones_keep_what_they_inherit_as_their_versions_go() {
        assert_eq!(block_on(read_as_a_version_goes_under_a_clone()), Ok(b"held".to_vec()));
    }

    /// The clone's reference written once it is made, as specs/bucket's NoForksReferFirst has
    /// it: the sweeps between find neither the version nor a reference.
    #[test]
    fn clones_keeping_what_they_inherit_as_their_versions_go_need_clones_refer_first() {
        crate::set_rules(crate::Rules { clones_refer_first: false, ..crate::Rules::ALL });
        let read = block_on(read_as_a_version_goes_under_a_clone());
        crate::set_rules(crate::Rules::ALL);
        assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
    }

    /// What a clone in cell 3 of a version of a cell in cell 1 reads of what it inherited, the
    /// cell deleted, and a pass run over its cell, as the clone makes its record made, having
    /// read the version live. Not the clone's: its pass would give the clone up, its version gone,
    /// which loses nothing.
    async fn read_as_a_version_goes_under_a_clone() -> Result<Vec<u8>, Error> {
        use crate::layout::Origin;
        let direct = Arc::new(Direct(SimBucket::new()));
        use crate::testing::{VERSION, fork_version, versioned_by};
        let (origin_cell, clone) = (test_cell(1), test_cell(3));
        lifecycle::create(&*direct, origin_cell, 0).await.unwrap();
        let writer = Writer::open(direct.clone(), origin_cell, 10, 0).await.unwrap();
        let extent = ExtentId::new(1, writer.chain().next_sequence());
        let at = versioned_by(&writer, vec![(extent, b"held".to_vec())], VERSION).await;
        let epoch = writer.epoch();
        drop(writer);
        let origin = Origin { parent: origin_cell, at, epoch };
        // Before the update that makes the fork, its record's second put.
        let bucket = Hooked::new(direct.clone(), Hook::Putting(layout::head(clone), 2));
        let sweeping = direct.clone();
        *bucket.then.lock().unwrap() = Some(Box::new(move || {
            let deleted = async {
                lifecycle::delete(&*sweeping, origin_cell, 21, 0).await.unwrap();
                collect_cell(&*sweeping, origin_cell, 1).await.unwrap();
            };
            deleted.now_or_never().unwrap();
        }));
        fork_version(&bucket, clone, VERSION, origin, 0x33).await?;
        assert!(bucket.then.lock().unwrap().is_none(), "the sweep ran");
        sweep(&*direct).await?;
        read_inherited(&direct, clone, extent).await
    }

    /// Cells numbered from 0x100, `count` of them, each a cell of its own, `garbage` freed in it
    /// and checkpointed past: what a pass over each deletes.
    async fn garbage_cells(bucket: &Arc<SimBucket>, count: u64) {
        for cell in 0x100..0x100 + count {
            let cell = test_cell(cell);
            lifecycle::create(&**bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(cell.id, writer.chain().next_sequence());
            let extents = vec![(extent, b"garbage".to_vec())];
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            commit(&writer, Commit { tag: 2, frees: vec![extent], ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
        }
    }

    /// TASK-395.4: a pass over a cell, its one cell a fork of a cell in another cell, deleted,
    /// in a bucket of `others` cells more: the requests it makes, and the objects it deleted.
    fn pass_over_a_dead_fork(others: u64) -> (Vec<String>, Report, CellId, CellId, u64) {
        let bucket = SimBucket::new();
        let (parent, child) = (test_cell(1), test_cell(2));
        let at = bucket
            .served(async {
                garbage_cells(&bucket, others).await;
                lifecycle::create(&*bucket, parent, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
                let extent = ExtentId::new(1, writer.chain().next_sequence());
                let at = commit_and_fork(&writer, vec![(extent, vec![1; 64])], forked(child)).await;
                let forking = Writer::open(bucket.clone(), child, 11, 0).await.unwrap();
                let own = ExtentId::new(2, forking.chain().next_sequence());
                commit(
                    &forking,
                    Commit { tag: 3, extents: vec![(own, vec![2; 64])], ..Commit::default() },
                )
                .await;
                forking.checkpoint().await.unwrap();
                drop(forking);
                lifecycle::delete(&*bucket, child, 21, 0).await.unwrap();
                at
            })
            .0;
        let (report, asked) = bucket.served(collect_cell(&*bucket, child, 7));
        (asked, report.unwrap(), parent, child, at)
    }

    /// TASK-395.4's AC #1: a pass over a cell lists nothing outside the cell's prefix, writes and
    /// deletes nothing outside it but the one reference it retires, of its deleted child's fork
    /// across cells, and its mark (TASK-395.13); and what it asks is the same in a bucket of many
    /// more cells: it grows with the cell, not the bucket.
    #[test]
    fn passes_over_a_cell_list_and_delete_within_it_alone() {
        let (asked, report, parent, child, at) = pass_over_a_dead_fork(3);
        let prefix = child.prefix();
        let retired = layout::reference(parent, at, child);
        let mark = layout::retired(parent, at, child);
        for request in &asked {
            let (verb, key) = request.split_once(' ').unwrap();
            let key = key.split(' ').next().unwrap();
            match verb {
                "list" | "list-delimited" => assert!(key.starts_with(&prefix), "{request}"),
                "put" => assert!(key.starts_with(&prefix) || key == mark, "{request}"),
                "delete" => assert!(key.starts_with(&prefix) || key == retired, "{request}"),
                _ => {}
            }
        }
        let lists = asked.iter().filter(|asked| asked.starts_with("list")).count();
        assert!(lists > 0, "{asked:#?}");
        assert!(asked.contains(&format!("delete {retired}")), "{asked:#?}");
        assert_eq!(report.retired, 1);
        assert!(report.deleted > 0, "{report:?}");
        let (many, many_report, ..) = pass_over_a_dead_fork(30);
        assert_eq!(many_report, report);
        assert_eq!(many.len(), asked.len(), "{asked:#?}\n{many:#?}");
    }

    /// TASK-395.16: the LISTs of a pass in full over a cell, as doc-7 accounts for them (A pass
    /// over a cell, The LISTs a pass makes): the cell once, whose listing serves the first of the
    /// records; the records once more after reading them (until none new); the records after the
    /// states (`records_relisted`); the references by delimiter last (`references_relisted`). A
    /// cell's recovery lists nothing: its head names its checkpoint and its segments (TASK-407).
    /// Before: 7 LISTs a cell, the records listed twice more and each cell's checkpoints once
    /// more. The passes counted are the second over each cell, in full as the first deleted,
    /// holding its lease, so that what the first asks before taking the lease, finding none
    /// (`passable`), is no part of them.
    #[test]
    fn passes_list_their_cell_once_and_what_the_spec_relists() {
        let bucket = SimBucket::new();
        let (one, three) = (test_cell(0x100), test_cell(0x201));
        bucket.served(async {
            garbage_cells(&bucket, 1).await;
            for id in 0x201..=0x203 {
                let cell = test_cell(id);
                lifecycle::create(&*bucket, cell, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
                let extent = ExtentId::new(id, writer.chain().next_sequence());
                let extents = vec![(extent, b"garbage".to_vec())];
                commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
                commit(&writer, Commit { tag: 2, frees: vec![extent], ..Commit::default() }).await;
                writer.checkpoint().await.unwrap();
            }
        });
        let lists = |cell: CellId| -> Vec<String> {
            let (first, _) = bucket.served(collect_cell(&*bucket, cell, 1));
            assert!(first.unwrap().deleted > 0, "the first pass deletes, changing the cell");
            let (second, asked) = bucket.served(collect_cell(&*bucket, cell, 2));
            assert_eq!(second.unwrap().skipped, 0, "{asked:#?}");
            asked.into_iter().filter(|asked| asked.starts_with("list")).collect()
        };
        // cladefs: and of layout 39, its states, a trusted read of its record's (doc-33): its
        // epochs' paths by delimiter, then the states of the newest, its writer's, 1.
        let states = of_states(&*bucket);
        let listed = |cell: CellId| -> Vec<String> {
            let states = states.then(|| {
                let epochs = format!("list-delimited {}", layout::Paths::epochs(cell));
                [epochs, format!("list {}", layout::states_of(cell, 1))]
            });
            let prefix = format!("list {}", cell.prefix());
            let references = format!("list-delimited {}", layout::references(cell));
            std::iter::once(prefix)
                .chain(states.into_iter().flatten())
                .chain([references])
                .collect()
        };
        assert_eq!(lists(one), listed(one));
        // However many cells: their recoveries list nothing.
        assert_eq!(lists(three), listed(three));
    }

    /// TASK-395.4's AC #2: an origin many references name, a version cloned many times, is
    /// recovered once a pass: the pass over its cell asks the same, its references listed by
    /// delimiter, however many clones there are.
    #[test]
    fn fork_versions_shared_by_many_references_are_recovered_once() {
        use crate::layout::Origin;
        let asked = |clones: u64| {
            let bucket = SimBucket::new();
            use crate::testing::{VERSION, fork_version, versioned_by};
            let origin_cell = test_cell(1);
            let at = bucket
                .served(async {
                    lifecycle::create(&*bucket, origin_cell, 0).await.unwrap();
                    let writer = Writer::open(bucket.clone(), origin_cell, 10, 0).await.unwrap();
                    let extent = ExtentId::new(1, writer.chain().next_sequence());
                    let at = versioned_by(&writer, vec![(extent, vec![1; 64])], VERSION).await;
                    commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() })
                        .await;
                    writer.checkpoint().await.unwrap();
                    let origin = Origin { parent: origin_cell, at, epoch: writer.epoch() };
                    for clone in 0..clones {
                        let clone = test_cell(0x10 + clone);
                        fork_version(&*bucket, clone, VERSION, origin, clone.id).await.unwrap();
                    }
                    at
                })
                .0;
            let (report, asked) = bucket.served(collect_cell(&*bucket, origin_cell, 7));
            report.unwrap();
            // The origin's state, the checkpoint at it the first clone into another cell wrote:
            // by its tail, never whole.
            let checkpoint = crate::testing::paths().checkpoint(origin_cell, at, 1);
            let whole = format!("get {checkpoint}");
            assert!(!asked.contains(&whole), "{asked:#?}");
            let tail = format!("get {checkpoint} last {}", crate::object::TAIL);
            let read = asked.iter().filter(|asked| **asked == tail).count();
            (asked.len(), read)
        };
        let (one, read) = asked(1);
        assert_eq!(read, 1, "the origin's checkpoint's tail");
        assert_eq!(asked(8), (one, read));
    }

    /// TASK-395.12: a pass over a cell whose cell was forked at many versions to other cells, a VM
    /// snapshotted many times, lists none of the cell's checkpoints: its recovery reads what its
    /// head names (TASK-407), and the listing of the cell serves each origin's; and it reads each
    /// origin's checkpoint, which the restore into another cell wrote, once. Before, it listed them
    /// once after the cell's segments (`newest_checkpoint`), and before that once more a fork
    /// version.
    #[test]
    fn passes_list_a_cells_checkpoints_once_however_many_versions_it_was_forked_at() {
        let parent = test_cell(1);
        let asked = |versions: u64| {
            let bucket = SimBucket::new();
            let (ats, _) = bucket.served(async {
                lifecycle::create(&*bucket, parent, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
                let mut ats = Vec::new();
                for n in 0..versions {
                    let extent = ExtentId::new(1, writer.chain().next_sequence());
                    let id = 0x10 + n;
                    let at = crate::testing::versioned_by(&writer, vec![(extent, vec![1; 64])], id)
                        .await;
                    let origin = layout::Origin { parent, at, epoch: writer.epoch() };
                    crate::testing::fork_version(&*bucket, test_cell(id), id, origin, 0x22)
                        .await
                        .unwrap();
                    ats.push(at);
                }
                // Written on, its own checkpoint past the last origin's.
                commit(&writer, Commit { tag: 3, ..Commit::default() }).await;
                writer.checkpoint().await.unwrap();
                ats
            });
            let (report, asked) = bucket.served(collect_cell(&*bucket, parent, 7));
            report.unwrap();
            let count = |request: String| asked.iter().filter(|asked| **asked == request).count();
            let listed = count(format!("list {}", layout::flat::checkpoints(parent)));
            // By its tail, never whole.
            let read = |&at: &u64| {
                let checkpoint = crate::testing::paths().checkpoint(parent, at, 1);
                assert_eq!(count(format!("get {checkpoint}")), 0, "{asked:#?}");
                count(format!("get {checkpoint} last {}", crate::object::TAIL))
            };
            let read: Vec<usize> = ats.iter().map(read).collect();
            (listed, read)
        };
        assert_eq!(asked(1), (0, vec![1]));
        assert_eq!(asked(6), (0, vec![1; 6]));
    }

    /// TASK-407: the checkpoint at an origin to another cell, which the fork's child reads by
    /// its key alone, of the epoch of the fork's segment, stands through passes over the parent's
    /// cell, though a later writer checkpointed at the same segment, at its own key, which the
    /// pass's recovery of the origin reads instead. Before, the pass kept the later writer's
    /// alone, deleting the child's, which then failed to open (the simulation's `everything`).
    #[test]
    fn fork_versions_to_other_cells_keep_their_checkpoints_past_later_writers() {
        use crate::layout::Origin;
        let bucket = memory_bucket();
        let (parent, child) = (test_cell(1), test_cell(2));
        let at = block_on(async {
            lifecycle::create(&*bucket, parent, 0).await.unwrap();
            let first = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, first.chain().next_sequence());
            let at = commit_and_fork(&first, vec![(extent, vec![1; 64])], forked(child)).await;
            // A later writer checkpoints at the fork's segment, at a key of its epoch.
            let second = Writer::open(bucket.clone(), parent, 11, 0).await.unwrap();
            assert_eq!(second.checkpoint().await.unwrap(), Some(at));
            at
        });
        let held = block_on(keys(&*bucket));
        let (forks, later) = (
            crate::testing::paths().checkpoint(parent, at, 1),
            crate::testing::paths().checkpoint(parent, at, 2),
        );
        assert!(held.contains(&forks) && held.contains(&later), "{held:#?}");
        for pass in 1..=2 {
            block_on(collect_cell(&*bucket, parent, pass)).unwrap();
        }
        assert!(block_on(keys(&*bucket)).contains(&forks));
        let origin = Some(Origin { parent, at, epoch: 1 });
        assert!(block_on(recovery::recover(&*bucket, child, origin)).is_ok());
    }

    /// TASK-395.4: a dry run over a dead cell says what reference a pass would retire, deleting it
    /// not; a pass does.
    #[test]
    fn dry_runs_retire_nothing() {
        let bucket = memory_bucket();
        let (parent, child) = (test_cell(1), test_cell(2));
        let at = block_on(async {
            lifecycle::create(&*bucket, parent, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
            let at = commit_and_fork(&writer, Vec::new(), forked(child)).await;
            lifecycle::delete(&*bucket, child, 21, 0).await.unwrap();
            at
        });
        let reference = layout::reference(parent, at, child);
        let collector = Collector::new();
        let dry = block_on(collector.dry_run_cell(&*bucket, child)).unwrap();
        assert_eq!(dry.retired, std::slice::from_ref(&reference));
        assert!(block_on(keys(&*bucket)).contains(&reference));
        let report = block_on(collector.collect_cell(&*bucket, child, 2)).unwrap();
        assert_eq!(report.retired, 1);
        assert!(!block_on(keys(&*bucket)).contains(&reference));
    }

    /// TASK-395.4's AC #1, a live fork's cell (TASK-395.4's review): a pass over the cell of a
    /// fork of a cell in another cell, the fork live with no checkpoint of its own, lists nothing
    /// outside its cell, reading its parent's state by the checkpoint at the origin alone,
    /// which recording the fork wrote; whether the parent had a checkpoint before the fork, or
    /// none. The fork reads what it inherited.
    #[test]
    fn passes_over_a_live_forks_cell_list_nothing_of_its_parents() {
        for checkpointed in [true, false] {
            let bucket = SimBucket::new();
            let (parent, child) = (test_cell(1), test_cell(2));
            let ((extent, at, epoch), _) = bucket.served(async {
                lifecycle::create(&*bucket, parent, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
                let extent = ExtentId::new(1, writer.chain().next_sequence());
                if checkpointed {
                    commit(&writer, Commit { tag: 9, ..Commit::default() }).await;
                    writer.checkpoint().await.unwrap();
                }
                let held = vec![(extent, b"held".to_vec())];
                (extent, commit_and_fork(&writer, held, forked(child)).await, writer.epoch())
            });
            let (report, asked) = bucket.served(collect_cell(&*bucket, child, 7));
            report.unwrap();
            let prefix = child.prefix();
            let outside: Vec<&String> = (asked.iter())
                .filter(|asked| asked.starts_with("list"))
                .filter(|asked| !asked.split(' ').nth(1).unwrap().starts_with(&prefix))
                .collect();
            assert_eq!(outside, Vec::<&String>::new(), "checkpointed {checkpointed}");
            let checkpoint = crate::testing::paths().checkpoint(parent, at, epoch);
            let tail = format!("get {checkpoint} last {}", crate::object::TAIL);
            assert!(asked.contains(&tail), "{asked:#?}");
            let direct = Arc::new(Direct(bucket.clone()));
            assert_eq!(block_on(read_inherited(&direct, child, extent)), Ok(b"held".to_vec()));
        }
    }

    /// TASK-395.10: a clone refused by a record of its child's ID there before, of another origin,
    /// deleted with none, or of its own origin, writes no reference, as it writes it after its own
    /// record. Each another's, its ID taken: a deleted one too, which is no version deleted
    /// (TASK-449: no look at the record comes first any more, which refused it so).
    #[test]
    fn clones_refused_by_records_there_write_no_references() {
        assert_eq!(references_left_by_refused_clones(), [false, false, false]);
    }

    /// TASK-395.4's review: without the rule, the reference written first, a clone so refused
    /// takes it back, which no record's origin names; one refused by a record of its own origin
    /// leaves it, that record's to retire. Its host dying first left it (TASK-395.10).
    #[test]
    fn clones_refused_by_records_there_take_their_references_back_without_clones_record_first() {
        crate::set_rules(crate::Rules { clones_record_first: false, ..crate::Rules::ALL });
        let left = references_left_by_refused_clones();
        crate::set_rules(crate::Rules::ALL);
        assert_eq!(left, [false, false, true]);
    }

    /// Whether a clone refused by each of three records of its child's ID there before, of
    /// another origin, deleted with none, and of the clone's own origin, leaves its reference.
    fn references_left_by_refused_clones() -> [bool; 3] {
        use crate::layout::Origin;
        use crate::testing::{VERSION, fork_version};
        let bucket = Direct(SimBucket::new());
        let origin = Origin { parent: test_cell(1), at: 3, epoch: 1 };
        let other = Origin { parent: test_cell(1), at: 4, epoch: 1 };
        let found = |made: Head| made;
        let cases = [
            (test_cell(3), found(Head::of(Made::Clone(other), 0x44)), Error::IdTaken(test_cell(3))),
            (
                test_cell(4),
                found(Head { epoch: Head::FINAL, ..Head::of(Made::Own, 0x45) }),
                Error::IdTaken(test_cell(4)),
            ),
            (
                test_cell(5),
                found(Head::of(Made::Clone(origin), 0x46)),
                Error::IdTaken(test_cell(5)),
            ),
        ];
        cases.map(|(clone, there, refused)| {
            block_on(crate::testing::make_head(&bucket, clone, there)).unwrap();
            let forked = block_on(fork_version(&bucket, clone, VERSION, origin, 0x33));
            assert_eq!(forked, Err(refused), "{clone}");
            let reference = layout::reference(origin.parent, origin.at, clone);
            block_on(bucket::get(&bucket, &reference)).unwrap().is_some()
        })
    }

    /// TASK-395.4's review: a pass over a cell holding nothing takes no lease there, which would be
    /// its one object; one over a cell of another format's head refuses before taking it.
    #[test]
    fn passes_take_no_lease_of_cells_empty_or_of_other_formats() {
        let bucket = Direct(SimBucket::new());
        let (empty, older) =
            (layout::CellId { tenant: 1, id: 7 }, layout::CellId { tenant: 1, id: 8 });
        assert_eq!(block_on(collect_cell(&bucket, empty, 1)), Ok(Report::default()));
        let cell = older;
        let mut format8 = 8u32.to_le_bytes().to_vec();
        format8.extend_from_slice(b"what format 8 held");
        block_on(bucket::create(&bucket, &layout::head(cell), format8)).unwrap();
        let refused = block_on(collect_cell(&bucket, older, 1));
        assert_eq!(refused, Err(Error::Format { cell, format: 8 }));
        let leases: Vec<String> = (bucket.0.keys().into_iter())
            .filter(|key| matches!(layout::kind(key), Kind::CollectorLease { .. }))
            .collect();
        assert_eq!(leases, Vec::<String>::new());
    }

    /// doc-27: a cell holding the head slots of format 28, which nothing of this format
    /// reads, is refused, and nothing of it deleted.
    #[test]
    fn cells_holding_head_slots_of_format_28_are_refused() {
        let bucket = memory_bucket();
        let cell = test_cell(1);
        block_on(async {
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let extents = vec![(extent, b"held".to_vec())];
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            let slot = format!("{}head/0000000000003", cell.prefix());
            assert_eq!(layout::kind(&slot), Kind::Former { cell, format: 28 });
            let created = bucket::create(&*bucket, &slot, b"format 28's head slot".to_vec());
            assert!(matches!(created.await.unwrap(), Created::Created(_)));
        });
        let before = block_on(keys(&*bucket));
        assert_eq!(block_on(collect(&*bucket, 1)), Err(Error::Format { cell, format: 28 }));
        assert_eq!(block_on(keys(&*bucket)), before);
    }

    /// TASK-395.10: a clone's host dying at each step of the clone, before its reference, before
    /// its read of the version, before it makes its record made, its directory then deleted
    /// knowing nothing of the child, as a host's left unmade does: once the version and its origin
    /// are deleted and passes ran, nothing is left of either, nor of the clone but its record,
    /// deleted, which names the origin its reference was retired by.
    #[test]
    fn clones_whose_hosts_die_leave_nothing_once_their_versions_go() {
        for (step, nth) in [("reference", 1), ("read", 1), ("record", 2)] {
            let (left, references) = left_by_a_clone_dying_before(step, nth);
            assert_eq!((left, references), (Vec::<String>::new(), 0), "before its {step}");
        }
    }

    /// Without the rule, a host dying between the reference and the record leaves the reference,
    /// which no record names, for ever, with what it keeps: specs/bucket's NoForksRecordFirst.
    #[test]
    fn clones_whose_hosts_die_need_clones_record_first() {
        crate::set_rules(crate::Rules { clones_record_first: false, ..crate::Rules::ALL });
        let (left, references) = left_by_a_clone_dying_before("record", 1);
        crate::set_rules(crate::Rules::ALL);
        assert_eq!(references, 1, "{left:#?}");
        assert!(left.iter().any(|left| left.contains("/refs/")), "{left:#?}");
    }

    /// What [`crate::testing::uncollected`] finds left, and how many references, of a clone of a
    /// version whose host died before the `nth` request of its `step` (its record's put, its
    /// reference's, the read of its version's cell's head), that cell then deleted and passes
    /// run.
    fn left_by_a_clone_dying_before(step: &str, nth: usize) -> (Vec<String>, usize) {
        use crate::layout::Origin;
        let bucket = SimBucket::new();
        use crate::testing::{VERSION, fork_version, versioned_by};
        let (origin_cell, clone) = (test_cell(1), test_cell(3));
        let origin = bucket
            .served(async {
                lifecycle::create(&*bucket, origin_cell, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), origin_cell, 10, 0).await.unwrap();
                let extent = ExtentId::new(1, writer.chain().next_sequence());
                let at = versioned_by(&writer, vec![(extent, b"held".to_vec())], VERSION).await;
                Origin { parent: origin_cell, at, epoch: writer.epoch() }
            })
            .0;
        let request = match step {
            "reference" => format!("put {}", layout::reference(origin.parent, origin.at, clone)),
            "read" => format!("get {}", layout::head(origin_cell)),
            _ => format!("put {}", layout::head(clone)),
        };
        let forking = fork_version(&*bucket, clone, VERSION, origin, 0x33);
        let (asked, died) = bucket.died_before(forking, (&request, nth));
        assert!(died, "{step} {nth}: {asked:#?}");
        let direct = Direct(bucket.clone());
        block_on(async {
            lifecycle::delete(&direct, origin_cell, 21, 0).await.unwrap();
            sweep(&direct).await.unwrap();
            let left = crate::testing::uncollected(&direct).await;
            let references =
                keys(&direct).await.iter().filter(|key| key.contains("/refs/")).count();
            (left, references)
        })
    }

    /// TASK-395.7: a clone of a shared version into another tenant's cell writes its reference
    /// under the cell of the version's cell, its tenant's, as any clone does; that cell deleted,
    /// passes keep what the clones inherited, which they read; once the clones go, their references
    /// are retired, and nothing of any is left but heads.
    #[test]
    fn clones_of_shared_versions_in_other_tenants_keep_what_they_inherit_by_references() {
        use crate::testing::{VERSION, fork_version, versioned_by};
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let origin_cell = test_cell(1);
            let theirs = |id| CellId { tenant: 2, id };
            lifecycle::create(&*direct, origin_cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), origin_cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let at = versioned_by(&writer, vec![(extent, b"held".to_vec())], VERSION).await;
            writer.share_version(VERSION, true).await.unwrap();
            let origin = Origin { parent: origin_cell, at, epoch: writer.epoch() };
            drop(writer);
            let clones = [theirs(3), theirs(4)];
            for clone in clones {
                fork_version(&*direct, clone, VERSION, origin, clone.id).await.unwrap();
                let reference = layout::reference(origin_cell, at, clone);
                assert!(reference.starts_with(&origin_cell.prefix()), "{reference}");
                assert!(keys(&*direct).await.contains(&reference), "{reference}");
            }
            lifecycle::delete(&*direct, origin_cell, 21, 0).await.unwrap();
            for _ in 0..2 {
                sweep(&*direct).await.unwrap();
                for clone in clones {
                    let read = read_inherited(&direct, clone, extent).await;
                    assert_eq!(read, Ok(b"held".to_vec()), "{clone}");
                }
            }
            for clone in clones {
                lifecycle::delete(&*direct, clone, 30, u64::MAX).await.unwrap();
            }
            sweep(&*direct).await.unwrap();
            let left = keys(&*direct).await;
            assert!(!left.iter().any(|key| key.contains("/refs/")), "{left:#?}");
            assert_eq!(crate::testing::uncollected(&*direct).await, Vec::<String>::new());
        });
    }

    // cladefs: passes that skip cells unchanged since the last pass, and what passes record of the
    // cells (TASK-395.6, TASK-395.8).

    /// The requests of a sweep, `asked`, as [`SimBucket::served`] gives them, by the cell of their
    /// keys; those of no cell's (the listings finding the cells) left out.
    fn by_cell(asked: &[String]) -> BTreeMap<CellId, Vec<String>> {
        let mut cells: BTreeMap<CellId, Vec<String>> = BTreeMap::new();
        for request in asked {
            let key = request.split(' ').nth(1).unwrap();
            if let Some(cell) = layout::cell_of(key) {
                cells.entry(cell).or_default().push(request.clone());
            }
        }
        cells
    }

    /// What a pass over `cell` asks that skips it, deleting nothing: its lease, read, and a listing
    /// of the cell; it writes nothing, taking no lease (TASK-455).
    fn idle(cell: CellId) -> Vec<String> {
        let lease = layout::collector_lease(cell);
        vec![format!("get {lease}"), format!("list {}", cell.prefix())]
    }

    /// TASK-395.6's AC #1 and #3: a sweep over cells unchanged since their last passes asks of each
    /// its lease and one listing, nothing more; a write to any of them, a segment, a reference, a
    /// head a writer takes over (an object written again at its key), a cell deleted,
    /// makes the next pass over it go over it in full, recovering it, and the one after skip it
    /// again once it changes it no more, the other cells skipped all along.
    #[test]
    fn idle_cells_cost_a_listing_until_written() {
        let bucket = SimBucket::new();
        let (parent, child) = (test_cell(1), test_cell(2));
        let writer = bucket
            .served(async {
                garbage_cells(&bucket, 4).await;
                lifecycle::create(&*bucket, parent, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
                let extent = ExtentId::new(1, writer.chain().next_sequence());
                commit_and_fork(&writer, vec![(extent, vec![1; 64])], forked(child)).await;
                writer.checkpoint().await.unwrap();
                writer
            })
            .0;
        bucket.served(crate::testing::collect_until_quiet(&*bucket)).0.unwrap();
        let cells: Vec<CellId> =
            bucket.served(crate::cell::listed(&*bucket).try_collect()).0.unwrap();
        assert_eq!(cells.len(), 6, "{cells:?}");
        let mut collector = Collector::new();
        let mut holder = 0x10;
        let mut sweep = |collector: &mut Collector| {
            holder += 1;
            let (report, asked) = bucket.served(collector.collect(&*bucket, holder));
            report.unwrap();
            by_cell(&asked)
        };
        let all_idle: BTreeMap<CellId, Vec<String>> =
            cells.iter().map(|&cell| (cell, idle(cell))).collect();
        assert_eq!(sweep(&mut collector), all_idle);

        // Each write, the cell it is in, and what the pass over it in full asks that a pass
        // skipping it never does.
        let garbage = |cell: u64| test_cell(cell);
        // At the garbage cell's checkpoint, its state there whole: an origin found lost would
        // have its pass read its children's records, in other cells, and skip it never.
        let at = (bucket.keys().iter())
            .find_map(|key| match layout::kind(key) {
                Kind::Checkpoint { cell, segment, .. } if cell == garbage(0x100) => Some(segment),
                _ => None,
            })
            .unwrap();
        let reference = layout::reference(garbage(0x100), at, test_cell(0x200));
        let taken = garbage(0x103);
        let writes: [(&str, CellId, String); 4] = [
            ("segment", parent, format!("get {}", layout::head(parent))),
            (
                "reference",
                garbage(0x100),
                format!("list-delimited {}", layout::references(garbage(0x100))),
            ),
            ("takeover", taken, format!("get {}", layout::head(taken))),
            ("deletion", garbage(0x102), format!("get {}", layout::head(garbage(0x102)))),
        ];
        for (write, cell, recovered) in writes {
            match write {
                "segment" => {
                    bucket.served(commit(&writer, Commit { tag: 7, ..Commit::default() }));
                }
                // A clone's first step, its host dying after it (TASK-395.10).
                "reference" => {
                    let bytes = layout::encode(&layout::Reference::of(0x200));
                    bucket.served(bucket::create(&*bucket, &reference, bytes)).0.unwrap();
                }
                // A writer's first step taking the cell over: its head, of the epoch after.
                "takeover" => {
                    bucket.served(crate::testing::take(&*bucket, taken, 0x77, 0)).0.unwrap();
                }
                _ => {
                    bucket.served(lifecycle::delete(&*bucket, garbage(0x102), 20, 0)).0.unwrap();
                }
            }
            let asked = sweep(&mut collector);
            assert!(asked[&cell].contains(&recovered), "{write}: {:#?}", asked[&cell]);
            let others = |cells: &BTreeMap<CellId, Vec<String>>| {
                let mut cells = cells.clone();
                cells.remove(&cell);
                cells
            };
            assert_eq!(others(&asked), others(&all_idle), "{write}");
            // Until it changes the cell no more; a deletion's pass removes the dead cell whole
            // (TASK-455).
            let quiet = match write {
                "deletion" => others(&all_idle),
                _ => all_idle.clone(),
            };
            assert_eq!(sweep(&mut collector), quiet, "{write}");
        }
        // The origin the reference names, its cell's pass keeps (TASK-395.10's space).
        let kept = bucket.keys();
        assert!(
            kept.contains(&reference)
                && kept.contains(&crate::testing::paths().checkpoint(garbage(0x100), at, 1))
        );
    }

    /// TASK-395.6: a pass skips nothing it went by more than the cell for. A clone being made in
    /// the cell, of a version in another, its pass reads the version's record for: deleted then,
    /// with nothing of the cell's changed, the next pass gives the clone up, as a pass in full
    /// does. The cell dead, the pass in full retires the clone's reference, marking it, and passes
    /// that skip the cell after ask its lease and listing alone (TASK-395.14): the reference
    /// written again, by a writer whose read came before, the pass over the parent's cell deletes,
    /// by its mark. Another collector, which remembers nothing, skips it too, by what the cell's
    /// lease recorded.
    #[test]
    fn passes_skip_only_what_the_cell_alone_decides() {
        use crate::layout::Origin;
        let bucket = SimBucket::new();
        use crate::testing::{VERSION, versioned_by};
        let (origin_cell, clone) = (test_cell(1), test_cell(3));
        let (at, writer) = bucket
            .served(async {
                lifecycle::create(&*bucket, origin_cell, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), origin_cell, 10, 0).await.unwrap();
                let extent = ExtentId::new(1, writer.chain().next_sequence());
                (versioned_by(&writer, vec![(extent, vec![1; 64])], VERSION).await, writer)
            })
            .0;
        let origin = Origin { parent: origin_cell, at, epoch: writer.epoch() };
        // The clone's record, being made: its host died before it was.
        let forking = Head::of(Made::Forking { origin, version: VERSION }, 0x33);
        let reference = layout::reference(origin_cell, at, clone);
        bucket.served(async {
            let bytes = layout::encode(&layout::Reference::of(0x33));
            bucket::create(&*bucket, &reference, bytes).await.unwrap();
            crate::testing::make_head(&*bucket, clone, forking).await.unwrap();
        });
        let mut collector = Collector::new();
        let pass = |collector: &mut Collector, holder| {
            let (report, asked) = bucket.served(collector.collect_cell(&*bucket, clone, holder));
            (report.unwrap(), asked)
        };
        for holder in 1..=2 {
            let (_, asked) = pass(&mut collector, holder);
            let read = format!("get {}", layout::head(origin_cell));
            assert!(asked.contains(&read), "{holder}: {asked:#?}");
        }
        bucket.served(writer.drop_versions(&BTreeSet::from([VERSION]))).0.unwrap();
        pass(&mut collector, 3);
        let record = bucket.served(crate::head::get(&*bucket, clone)).0.unwrap().unwrap();
        assert!(record.deleted(), "{record:?}");

        // Settled: the clone given up on, the cell dead, a pass in full retires the clone's
        // reference, marked; the passes after skip the cell, asking nothing more of it.
        let (report, _) = pass(&mut collector, 4);
        assert_eq!(report.retired, 1);
        let mark = layout::retired(origin_cell, at, clone);
        assert!(!bucket.keys().contains(&reference));
        assert!(bucket.keys().contains(&mark));
        let skipped = Report { skipped: 1, ..Report::default() };
        let (report, asked) = pass(&mut collector, 5);
        assert_eq!((report, asked), (skipped, idle(clone)));
        // Written again, as a writer whose read came before writes it (the simulation's restores,
        // seed 53): the dead cell's passes skip it still; its parent's cell's pass deletes it.
        bucket.served(async {
            let bytes = layout::encode(&layout::Reference::of(0x33));
            bucket::create(&*bucket, &reference, bytes).await.unwrap();
        });
        let (report, asked) = pass(&mut collector, 6);
        assert_eq!((report, asked), (skipped, idle(clone)));
        assert!(bucket.keys().contains(&reference));
        let (report, _) = bucket.served(collector.collect_cell(&*bucket, origin_cell, 9));
        assert_eq!(report.unwrap().retired, 1);
        assert!(!bucket.keys().contains(&reference));
        assert!(bucket.keys().contains(&mark));
        let other = Collector::new();
        let (report, asked) = bucket.served(other.collect_cell(&*bucket, clone, 7));
        assert_eq!((report.unwrap(), asked), (skipped, idle(clone)));
    }

    /// Collector reaps a shredded tenant's live cells, read evidence (board 2940), and orphaned
    /// ephemeral references once `TenantShredded` is published to `events`, while preserving
    /// cross-tenant forks, `tenants/<T>/kek` tombstones, and `events` itself.
    #[test]
    fn collector_reaps_shredded_tenant_while_preserving_cross_tenant_forks() {
        let bucket = memory_bucket();
        block_on(async {
            // Tenant 5 creates a shared base cell with one version, and an unshared cell.
            let shared = CellId { tenant: 5, id: (1 << 48) | 1 };
            let unshared = CellId { tenant: 5, id: (1 << 48) | 2 };
            // Tenant 6 creates a base cell (whose read evidence & ephemeral ref tenant 5 holds)
            // and a cross-tenant fork of tenant 5's shared version.
            let other_base = CellId { tenant: 6, id: (1 << 48) | 3 };
            let cross_fork = CellId { tenant: 6, id: (1 << 48) | 4 };

            for cell in [shared, unshared, other_base] {
                lifecycle::create(&*bucket, cell, 1).await.unwrap();
            }

            let w_shared = Writer::open(bucket.clone(), shared, 10, 1).await.unwrap();
            let batch = SegmentBuilder::from(Commit {
                tag: 1,
                extents: vec![(ExtentId::new(shared.id, 1), b"shared-data".to_vec())],
                ..Commit::default()
            });
            let cut = layout::NewVersion { id: 0xaa, keep_last: None };
            let at = w_shared
                .add_segment(
                    batch
                        .cut(cut, &mut w_shared.chain())
                        .frame_as(w_shared.keys().encrypting(), w_shared.framing()),
                )
                .unwrap();
            w_shared.upload(at).await.unwrap();
            w_shared.acknowledge().await.unwrap();
            w_shared.share_version(0xaa, true).await.unwrap();
            let shared_origin = Origin { parent: shared, at, epoch: w_shared.epoch() };

            // Cross-tenant fork into tenant 6 from tenant 5's shared version.
            let kms = crate::keys::testing::host_kms();
            lifecycle::fork_version(
                &*bucket,
                cross_fork,
                0xaa,
                shared_origin,
                cross_fork.id,
                crate::keys::Parents::Kms(&kms, None),
            )
            .await
            .unwrap();

            // Unshared cell owned by tenant 5 with data.
            let w_unshared = Writer::open(bucket.clone(), unshared, 11, 1).await.unwrap();
            commit(
                &w_unshared,
                Commit {
                    tag: 1,
                    extents: vec![(ExtentId::new(unshared.id, 1), b"victim-data".to_vec())],
                    ..Commit::default()
                },
            )
            .await;

            // Other tenant's base cell with read evidence written by tenant 5 and an ephemeral
            // reference owned by tenant 5.
            let w_other = Writer::open(bucket.clone(), other_base, 12, 1).await.unwrap();
            let other_at = {
                let batch = SegmentBuilder::from(Commit {
                    tag: 1,
                    extents: vec![(ExtentId::new(other_base.id, 1), b"other-data".to_vec())],
                    ..Commit::default()
                });
                let cut = layout::NewVersion { id: 0xbb, keep_last: None };
                let seg = w_other
                    .add_segment(
                        batch
                            .cut(cut, &mut w_other.chain())
                            .frame_as(w_other.keys().encrypting(), w_other.framing()),
                    )
                    .unwrap();
                w_other.upload(seg).await.unwrap();
                w_other.acknowledge().await.unwrap();
                seg
            };
            let other_origin = Origin { parent: other_base, at: other_at, epoch: w_other.epoch() };
            let ev_key = crate::evidence::write(
                &*bucket,
                crate::evidence::Of { origin: other_origin, tenant: 5 },
                &[crate::evidence::Unit {
                    extent: ExtentId::new(other_base.id, 1),
                    mib: 0,
                    first: 0,
                }],
                w_other.keys().encrypting(),
            )
            .await
            .unwrap();
            let eph_child = CellId { tenant: 5, id: (1 << 48) | 99 };
            lifecycle::refer_ephemeral(&*bucket, other_origin, 0x77, eph_child).await.unwrap();

            // Shred tenant 5: tombstone KEK and publish TenantShredded to events.
            crate::bucket_kms::destroy(&*bucket, 5).await.unwrap();
            crate::events::publish(&*bucket, crate::events::Publish::TenantShredded(5))
                .await
                .unwrap();

            // Run collector: should end tenant 5's cells, remove unshared cell whole, delete
            // tenant 5's evidence under other_base, retire tenant 5's ephemeral ref, keep
            // cross_fork readable, and preserve both `tenants/<5>/kek` and `events`.
            let mut collector = Collector::new();
            let report = collector.collect(&*bucket, 1).await.unwrap();
            assert!(report.deleted > 0, "{report:?}");
            assert!(report.removed >= 1, "unshared cell removed: {report:?}");
            assert!(report.retired >= 1, "ephemeral ref retired: {report:?}");

            let all_keys = keys(&*bucket).await;
            assert!(all_keys.contains(&layout::kek(5)), "tombstone must remain");
            assert!(all_keys.contains(&layout::EVENTS.to_owned()), "events must remain");
            assert!(!all_keys.contains(&ev_key), "shredded tenant evidence deleted");
            assert!(
                !all_keys.iter().any(|k| k.starts_with(&unshared.prefix())),
                "unshared cell completely removed"
            );
            assert!(
                !all_keys
                    .contains(&layout::ephemeral_reference(other_base, other_at, 0x77, eph_child)),
                "shredded tenant ephemeral ref deleted"
            );

            // Tenant 5's shared cell head is ended, yet tenant 6's cross-tenant fork still
            // recovers and reads its inherited extent cleanly!
            let shared_head = crate::head::get(&*bucket, shared).await.unwrap().unwrap();
            assert!(shared_head.deleted());
            let state = crate::recovery::recover(&*bucket, cross_fork, Some(shared_origin))
                .await
                .unwrap()
                .state;
            assert!(state.extents.contains_key(&ExtentId::new(shared.id, 1)));
        });
    }

    /// cladefs: a pass over a cell whose head names a checkpoint and nothing after it reads the
    /// checkpoint's tail alone, never the checkpoint whole, and deletes what no state names: a
    /// stray segment.
    #[test]
    fn passes_read_a_checkpoint_nothing_since_shadows_by_its_tail_alone() {
        block_on(async {
            let sim = SimBucket::new();
            let direct = Arc::new(Direct(sim.clone()));
            let cell = test_cell(1);
            lifecycle::create(&*direct, cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), cell, 10, 0).await.unwrap();
            let mut extents = Vec::new();
            for seq in 1..=64u64 {
                extents.push((ExtentId::new(1, seq), vec![seq as u8; 64]));
            }
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            let cp_seg = writer.checkpoint().await.unwrap().unwrap();
            let cp_key = writer.paths().checkpoint(cell, cp_seg, writer.epoch());
            let live = writer.location(ExtentId::new(1, 1)).unwrap().key;

            // Of epoch 0, before any writer's (the writer's is 1): no head names it, ever.
            assert_eq!(writer.epoch(), 1);
            let stray = crate::testing::paths().segment(cell, 999, 0);
            let bytes =
                layout::with_footer(b"", &(), crate::testing::encrypting(layout::test_cell(1)));
            direct.put(&stray, bytes.into(), PutMode::Overwrite).await.unwrap();

            let (report, asked) = sim.served(Collector::new().collect_cell(&*direct, cell, 1));
            assert_eq!(report.unwrap().deleted, 1);
            let left = keys(&*direct).await;
            assert!(!left.contains(&stray), "{left:?}");
            assert!(
                left.iter().any(|k| k.as_str() == &*live) && left.contains(&cp_key),
                "{left:?}"
            );
            assert!(
                !asked.iter().any(|req| req == &format!("get {cp_key}")),
                "a pass GETs the checkpoint {cp_key} whole: {asked:?}"
            );
        });
    }

    /// cladefs: a pass over a cell whose checkpoint spans several 1 MiB parts
    /// (`extent_frame::PART`), its 64 KiB table blocks straddling their seams, and whose segment
    /// after it frees every extent of an older segment, deletes that segment and keeps the rest.
    #[test]
    fn passes_reclaim_what_segments_free_of_multipart_checkpoints() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let cell = test_cell(1);
            lifecycle::create(&*direct, cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), cell, 10, 0).await.unwrap();

            // Segment 1: extents that will ALL be freed after the checkpoint.
            let freed_extents: Vec<ExtentId> =
                (1..=16u64).map(|seq| ExtentId::new(1, seq)).collect();
            let seg1_extents: Vec<_> =
                freed_extents.iter().map(|&id| (id, vec![0xAA; 16])).collect();
            commit(&writer, Commit { tag: 1, extents: seg1_extents, ..Commit::default() }).await;
            let freed_seg_key = writer.location(freed_extents[0]).unwrap().key;

            // Segment 2: enough extents (~45,000, ~2.1 MiB table uncompressed) so the checkpoint
            // spans multiple 1 MiB `extent_frame::PART`s and table blocks straddle part seams.
            let mut kept_extents = Vec::with_capacity(45_000);
            for seq in 17..=45_016u64 {
                kept_extents.push((ExtentId::new(1, seq), vec![(seq & 0xff) as u8; 1]));
            }
            commit(&writer, Commit { tag: 2, extents: kept_extents, ..Commit::default() }).await;
            let kept_seg_key = writer.location(ExtentId::new(1, 17)).unwrap().key;

            let cp_seg = writer.checkpoint().await.unwrap().unwrap();
            let cp_key = writer.paths().checkpoint(cell, cp_seg, writer.epoch());
            let cp_obj = bucket::get(&*direct, &cp_key).await.unwrap().unwrap();
            let cp_parts = extent_frame::Parts::of(&cp_obj.bytes, &extent_frame::NoKeys).unwrap();
            assert!(
                cp_parts.frame.data_len > extent_frame::PART,
                "expected multi-part checkpoint (>1 MiB), got {} bytes",
                cp_parts.frame.data_len
            );

            // Tail segment frees every extent of segment 1 while leaving segment 2 alive.
            commit(&writer, Commit { tag: 3, frees: freed_extents, ..Commit::default() }).await;
            writer.state_now().await.unwrap();

            Collector::new().collect_cell(&*direct, cell, 1).await.unwrap();
            let left = keys(&*direct).await;
            assert!(
                !left.iter().any(|k| k.as_str() == &*freed_seg_key),
                "freed segment should be reclaimed"
            );
            assert!(left.iter().any(|k| k.as_str() == &*kept_seg_key), "live segment must remain");
            assert!(left.contains(&cp_key), "the head's checkpoint must remain");
        });
    }

    /// cladefs: a pass over a cell of versions, one of them dropped with a fork of it into another
    /// cell, which has no checkpoint of its own, keeps what each state still named needs: as a full
    /// recovery of each, after the pass, finds every extent it names in an object still there.
    #[test]
    fn passes_keep_what_versions_and_forks_of_dropped_versions_name() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let parent = test_cell(1);
            let child = test_cell(2);
            lifecycle::create(&*direct, parent, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), parent, 10, 0).await.unwrap();

            let ext_v1 = ExtentId::new(1, 1);
            let ext_v2 = ExtentId::new(1, 2);
            let ext_live = ExtentId::new(1, 3);
            commit(
                &writer,
                Commit {
                    tag: 1,
                    extents: vec![(ext_v1, b"v1".to_vec()), (ext_live, b"live".to_vec())],
                    ..Commit::default()
                },
            )
            .await;
            let v1_at = crate::testing::versioned_by(&writer, Vec::new(), 0x10).await;
            writer.checkpoint().await.unwrap();

            // Fork child from v1, then drop v1, free ext_v1, add ext_v2 and cut v2.
            let origin = Origin { parent, at: v1_at, epoch: writer.epoch() };
            crate::testing::fork_version(&*direct, child, 0x10, origin, 0x200).await.unwrap();
            writer.drop_versions(&BTreeSet::from([0x10])).await.unwrap();

            commit(
                &writer,
                Commit {
                    tag: 2,
                    extents: vec![(ext_v2, b"v2".to_vec())],
                    frees: vec![ext_v1],
                    ..Commit::default()
                },
            )
            .await;
            let v2_at = crate::testing::versioned_by(&writer, Vec::new(), 0x20).await;
            writer.checkpoint().await.unwrap();
            commit(&writer, Commit { tag: 3, frees: vec![ext_v2], ..Commit::default() }).await;

            Collector::new().collect(&*direct, 1).await.unwrap();
            let left = keys(&*direct).await;
            let forked = recovery::recover(&*direct, child, Some(origin)).await.unwrap().state;
            let live = recovery::recover(&*direct, parent, None).await.unwrap().state;
            let checkpoints = Checkpoints::new(&*direct, 0);
            let (v2, _) = recovery::recover_at(&checkpoints, parent, v2_at).await.unwrap();
            let named = [(&forked, ext_v1), (&forked, ext_live), (&live, ext_live), (&*v2, ext_v2)];
            for (state, extent) in named {
                let location = state.extents.get(&extent).expect("the state names it");
                assert!(
                    left.iter().any(|k| k.as_str() == &*location.key),
                    "{extent:?} at {location:?} gone: {left:?}"
                );
            }
        });
    }

    /// cladefs: a pass over a cell of two versions after a checkpoint, an extent the checkpoint
    /// names live at the first and freed before the second, the cell checkpointed past both, keeps
    /// the extent's object for the first: one walk to both versions from the older checkpoint
    /// subtracts what segments shadow up to the first version alone (hotbed review 184).
    #[test]
    fn passes_keep_what_a_version_names_that_a_later_one_freed() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let cell = test_cell(1);
            lifecycle::create(&*direct, cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), cell, 10, 0).await.unwrap();
            let held = ExtentId::new(1, writer.chain().next_sequence());
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(held, b"held".to_vec())], ..Commit::default() },
            )
            .await;
            let object = writer.location(held).unwrap().key;
            writer.checkpoint().await.unwrap();
            let first = crate::testing::versioned_by(&writer, Vec::new(), 0x10).await;
            commit(&writer, Commit { tag: 3, frees: vec![held], ..Commit::default() }).await;
            crate::testing::versioned_by(&writer, Vec::new(), 0x20).await;
            commit(&writer, Commit { tag: 5, ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();

            Collector::new().collect_cell(&*direct, cell, 1).await.unwrap();
            assert!(
                keys(&*direct).await.iter().any(|k| k.as_str() == &*object),
                "the first version's extent went"
            );
            let checkpoints = Checkpoints::new(&*direct, 0);
            let (state, _) = recovery::recover_at(&checkpoints, cell, first).await.unwrap();
            let location = state.extents.get(&held).expect("the first version names it");
            let read = crate::testing::read(&direct, held, location).await;
            assert_eq!(read, Ok(b"held".to_vec()));
        });
    }

    /// cladefs: a pass over a cell whose head names the cell itself as its origin, with no
    /// checkpoint of its own, refuses it as corrupt, deleting nothing (board 14525): no writer
    /// makes such a head, and recovering what it inherits would recurse without end.
    #[test]
    fn passes_refuse_heads_naming_their_own_cell_as_origin() {
        block_on(async {
            let direct = Direct(SimBucket::new());
            let cell = test_cell(1);
            let origin = Origin { parent: cell, at: 0, epoch: 0 };
            crate::testing::make_head(&direct, cell, Head::of(Made::Clone(origin), 0)).await;
            let stray = crate::testing::paths().segment(cell, 999, 999);
            let bytes = layout::with_footer(b"", &(), crate::testing::encrypting(cell));
            direct.put(&stray, bytes.into(), PutMode::Overwrite).await.unwrap();

            let refused = Collector::new().collect_cell(&direct, cell, 1).await;
            let said = match of_states(&direct) {
                true => format!("{cell}'s record: names the cell itself as its origin"),
                false => format!("{cell}'s head names the cell itself as its origin"),
            };
            assert_eq!(refused, Err(Error::Corrupt(said)));
            assert!(keys(&direct).await.contains(&stray), "a refused pass deleted");
        });
    }

    /// cladefs: a pass reading a checkpoint's parts, as a segment since frees an extent it names,
    /// checks each block's CRC and refuses corrupt data rather than trusting the footer's keys.
    #[test]
    fn passes_refuse_corrupt_checkpoint_blocks() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let cell = test_cell(1);
            lifecycle::create(&*direct, cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), cell, 10, 0).await.unwrap();
            let e1 = ExtentId::new(1, 1);
            let e2 = ExtentId::new(1, 2);
            commit(
                &writer,
                Commit {
                    tag: 1,
                    extents: vec![(e1, b"one".to_vec()), (e2, b"two".to_vec())],
                    ..Commit::default()
                },
            )
            .await;
            let cp_seg = writer.checkpoint().await.unwrap().unwrap();
            commit(&writer, Commit { tag: 2, frees: vec![e1], ..Commit::default() }).await;
            writer.state_now().await.unwrap();

            // Corrupt the first byte of the checkpoint's part 0 so its CRC fails.
            let cp_key = writer.paths().checkpoint(cell, cp_seg, writer.epoch());
            let mut bytes = bucket::get(&*direct, &cp_key).await.unwrap().unwrap().bytes;
            bytes[0] ^= 0xff;
            direct.put(&cp_key, bytes.into(), PutMode::Overwrite).await.unwrap();

            let err = Collector::new().collect_cell(&*direct, cell, 1).await.unwrap_err();
            assert!(matches!(err, Error::Corrupt(_)), "expected Corrupt, got {err:?}");
        });
    }

    /// Board 9968 (hotbed question 544): an in-flight `ephemeral.<incarnation>...` reference PUT
    /// from a lost host that lands *after* `lifecycle::decommission` deleted its index entry is
    /// retired by the collector using the incarnation's tombstone in that bucket, unpinning the
    /// parent's dropped version, while leaving non-decommissioned hosts' ephemeral references and
    /// their pinned versions intact.
    #[test]
    fn late_ephemeral_reference_put_after_decommission_is_retired_by_collector() {
        use crate::testing::Fault;
        use std::task::{Context, Poll};

        let sim = SimBucket::new();
        let direct = Arc::new(Direct(sim.clone()));
        let parent = test_cell(1);
        let lost_inc = 0x1b;
        let live_inc = 0x1d;

        let (origin_lost, origin_live, ext_lost, ext_live) = block_on(async {
            lifecycle::create(&*direct, parent, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), parent, 10, 0).await.unwrap();
            let first = writer.chain().next_sequence();
            let ext_lost = ExtentId::new(1, first);
            let ext_live = ExtentId::new(1, first + 1);

            // Version 0xa (will be pinned only by the late ref from `lost_inc`).
            commit(
                &writer,
                Commit {
                    tag: 1,
                    extents: vec![(ext_lost, b"lost-host-version".to_vec())],
                    ..Commit::default()
                },
            )
            .await;
            let at_lost = crate::testing::versioned_by(&writer, Vec::new(), 0xa).await;
            recovery::checkpoint_at(
                &*direct,
                parent,
                at_lost,
                crate::keys::Parents::Held(writer.keys()),
            )
            .await
            .unwrap();

            // Version 0xb (pinned by live non-decommissioned host `live_inc`).
            commit(
                &writer,
                Commit {
                    tag: 2,
                    extents: vec![(ext_live, b"live-host-version".to_vec())],
                    frees: vec![ext_lost],
                    ..Commit::default()
                },
            )
            .await;
            let at_live = crate::testing::versioned_by(&writer, Vec::new(), 0xb).await;
            recovery::checkpoint_at(
                &*direct,
                parent,
                at_live,
                crate::keys::Parents::Held(writer.keys()),
            )
            .await
            .unwrap();

            commit(&writer, Commit { tag: 3, frees: vec![ext_live], ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
            writer.drop_versions(&BTreeSet::from([0xa, 0xb])).await.unwrap();

            let origin_lost = Origin { parent, at: at_lost, epoch: writer.epoch() };
            let origin_live = Origin { parent, at: at_live, epoch: writer.epoch() };
            lifecycle::refer_ephemeral(&*direct, origin_live, live_inc, test_cell(20))
                .await
                .unwrap();
            (origin_lost, origin_live, ext_lost, ext_live)
        });

        let lost_child = test_cell(10);
        let lost_ref =
            layout::ephemeral_reference(origin_lost.parent, origin_lost.at, lost_inc, lost_child);
        let live_ref = layout::ephemeral_reference(
            origin_live.parent,
            origin_live.at,
            live_inc,
            test_cell(20),
        );

        // Start `refer_ephemeral` for `lost_inc`, let its index PUT land, hold its reference PUT
        // in flight in `sim`'s queue, and drop the future (host lost its disk).
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        {
            let mut refer =
                Box::pin(lifecycle::refer_ephemeral(&*sim, origin_lost, lost_inc, lost_child));
            assert!(refer.as_mut().poll(&mut cx).is_pending());
            assert_eq!(sim.waiting(), 1, "index entry PUT queued");
            sim.complete(0, Fault::None);
            assert!(refer.as_mut().poll(&mut cx).is_pending());
            assert_eq!(sim.waiting(), 1, "reference PUT queued");
            assert!(sim.describe(0).contains(&lost_ref), "{}", sim.describe(0));
            // Drop `refer`: the host died while the reference PUT stayed in flight.
        }

        // Decommission `lost_inc` while keeping the in-flight reference PUT held in `sim`'s queue.
        let buckets = BTreeSet::from([crate::identity::NAMED]);
        let mut dec = Box::pin(lifecycle::decommission(&*sim, &buckets, lost_inc, 100));
        let dec_result = loop {
            if let Poll::Ready(res) = dec.as_mut().poll(&mut cx) {
                break res.unwrap();
            }
            let next = (0..sim.waiting())
                .find(|&i| !sim.describe(i).contains(&format!("put {lost_ref}")))
                .expect("decommission should progress while reference PUT is held");
            sim.complete(next, Fault::None);
        };
        assert_eq!(dec_result, lifecycle::Decommissioned { retired: 1, left: 0 });

        // Now the delayed reference PUT lands with no index entry left.
        assert_eq!(sim.waiting(), 1);
        assert!(sim.describe(0).contains(&format!("put {lost_ref}")));
        sim.complete(0, Fault::None);

        // Confirm the orphaned reference stands and a second `decommission` cannot find it.
        block_on(async {
            assert_eq!(
                lifecycle::decommission(&*direct, &buckets, lost_inc, 100).await.unwrap(),
                lifecycle::Decommissioned { retired: 0, left: 0 }
            );
            let all_keys = keys(&*direct).await;
            assert!(all_keys.contains(&lost_ref), "orphaned ref present before collector pass");
            assert!(all_keys.contains(&live_ref), "live host ref present");

            // Dry run reports the orphaned decommissioned ref and does not touch the bucket or
            // the live host's ref.
            let dry = Collector::new().dry_run_cell(&*direct, parent).await.unwrap();
            assert!(dry.retired.contains(&lost_ref), "dry_run reports orphaned ref: {dry:?}");
            assert!(!dry.retired.contains(&live_ref), "dry_run keeps live ref: {dry:?}");
            assert!(keys(&*direct).await.contains(&lost_ref), "dry_run writes nothing");

            // First collector pass retires the orphaned reference (recording no skip digest so the
            // next pass reclaims the now-unpinned version).
            let pass1 = Collector::new().collect_cell(&*direct, parent, 1).await.unwrap();
            assert_eq!(pass1.retired, 1, "first pass retires orphaned ref: {pass1:?}");
            let after1 = keys(&*direct).await;
            assert!(!after1.contains(&lost_ref), "orphaned ref retired");
            assert!(after1.contains(&live_ref), "live host ref kept");

            // Second pass reclaims the dropped version `origin_lost` that only `lost_ref` pinned.
            let pass2 = Collector::new().collect_cell(&*direct, parent, 2).await.unwrap();
            assert!(pass2.deleted > 0, "second pass reclaims unpinned version: {pass2:?}");

            // `origin_lost` is now reclaimed; `origin_live` remains readable.
            let checkpoints = Checkpoints::new(&*direct, 0);
            let lost_read = recovery::recover_at(&checkpoints, parent, origin_lost.at).await;
            let lost_missing = match lost_read {
                Err(Error::Lost(_)) => true,
                Ok((state, _)) => match state.extents.get(&ext_lost) {
                    Some(loc) => crate::testing::read(&direct, ext_lost, loc).await.is_err(),
                    None => true,
                },
                Err(other) => panic!("unexpected error reading lost version: {other:?}"),
            };
            assert!(lost_missing, "unpinned version's extent should be reclaimed");

            let (live_state, _) =
                recovery::recover_at(&checkpoints, parent, origin_live.at).await.unwrap();
            let live_loc = live_state.extents.get(&ext_live).expect("live extent kept");
            assert_eq!(
                crate::testing::read(&direct, ext_live, live_loc).await.unwrap(),
                b"live-host-version"
            );
        });
    }

    /// Board 9968 blind-spot regression: a cell whose collector lease already recorded a matching
    /// listing digest before a host incarnation was decommissioned must NOT be skipped by `look()`
    /// or `collect_held()` once that incarnation's tombstone appears outside the cell's prefix.
    #[test]
    fn unchanged_cell_digest_does_not_skip_decommissioned_ephemeral_reference() {
        let direct = Arc::new(Direct(SimBucket::new()));
        let parent = test_cell(1);
        let inc = 0x2f;

        block_on(async {
            lifecycle::create(&*direct, parent, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), parent, 10, 0).await.unwrap();
            let ext = ExtentId::new(1, writer.chain().next_sequence());
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(ext, b"pinned".to_vec())], ..Commit::default() },
            )
            .await;
            let at = crate::testing::versioned_by(&writer, Vec::new(), 0xc).await;
            recovery::checkpoint_at(
                &*direct,
                parent,
                at,
                crate::keys::Parents::Held(writer.keys()),
            )
            .await
            .unwrap();
            commit(&writer, Commit { tag: 2, frees: vec![ext], ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
            writer.drop_versions(&BTreeSet::from([0xc])).await.unwrap();

            let child = test_cell(30);
            let ref_key = layout::ephemeral_reference(parent, at, inc, child);
            // Write only the reference (as after a late PUT) BEFORE any tombstone exists.
            bucket::create(&*direct, &ref_key, Vec::new()).await.unwrap();

            // Settle any garbage unrelated to the pinned version so the lease records the clean
            // digest, then verify the next pass skips while the host is still live.
            let mut holder = 1;
            loop {
                let report = Collector::new().collect_cell(&*direct, parent, holder).await.unwrap();
                holder += 1;
                assert_eq!(report.retired, 0);
                if report.deleted == 0 {
                    break;
                }
            }
            let skipped = Collector::new().collect_cell(&*direct, parent, holder).await.unwrap();
            holder += 1;
            assert_eq!((skipped.skipped, skipped.retired), (1, 0), "skipped while host live");

            // Decommission `inc` (tombstone lives outside `parent`'s prefix; cell listing digest
            // is completely unchanged).
            let buckets = BTreeSet::from([crate::identity::NAMED]);
            lifecycle::decommission(&*direct, &buckets, inc, 100).await.unwrap();

            // Next pass must NOT skip: it detects the tombstone and retires the orphaned reference.
            let retired = Collector::new().collect_cell(&*direct, parent, holder).await.unwrap();
            holder += 1;
            assert_eq!(
                (retired.skipped, retired.retired),
                (0, 1),
                "retired despite unchanged digest"
            );
            assert!(!keys(&*direct).await.contains(&ref_key), "orphaned ref deleted");

            // Following pass reclaims the now-unpinned dropped version.
            let reclaimed = Collector::new().collect_cell(&*direct, parent, holder).await.unwrap();
            assert!(reclaimed.deleted > 0, "unpinned version reclaimed: {reclaimed:?}");
        });
    }

    /// Hotbed review 120 finding 455: a cell holding ephemeral references from many distinct host
    /// incarnations checks tombstones with a single delimited listing of `ephemeral/<bucket>/`
    /// (zero serial HEADs), and reuses `look()`'s result in `collect_held()` instead of querying
    /// tombstones twice.
    #[test]
    fn skipped_pass_over_many_ephemeral_incarnations_uses_one_delimited_listing() {
        let bucket = memory_bucket();
        let parent = test_cell(1);
        const HOSTS: u64 = 25;

        block_on(async {
            lifecycle::create(&*bucket, parent, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
            let ext = ExtentId::new(1, writer.chain().next_sequence());
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(ext, b"shared".to_vec())], ..Commit::default() },
            )
            .await;
            let at = crate::testing::versioned_by(&writer, Vec::new(), 0xd).await;
            recovery::checkpoint_at(
                &*bucket,
                parent,
                at,
                crate::keys::Parents::Held(writer.keys()),
            )
            .await
            .unwrap();
            let origin = Origin { parent, at, epoch: writer.epoch() };

            for i in 0..HOSTS {
                let inc = 0x101 + 2 * i;
                lifecycle::refer_ephemeral(&*bucket, origin, inc, test_cell(100 + i))
                    .await
                    .unwrap();
            }

            // Settle the cell so the collector lease holds the clean digest.
            let mut holder = 1;
            loop {
                let report = Collector::new().collect_cell(&*bucket, parent, holder).await.unwrap();
                holder += 1;
                if report.deleted == 0 {
                    break;
                }
            }

            // A skipped pass over 25 distinct incarnations uses 0 HEADs and 1 delimited listing.
            let before = bucket.stats();
            let skipped = Collector::new().collect_cell(&*bucket, parent, holder).await.unwrap();
            holder += 1;
            let after = bucket.stats();
            assert_eq!((skipped.skipped, skipped.retired), (1, 0));
            assert_eq!(
                after.requests(Request::Head) - before.requests(Request::Head),
                0,
                "no serial per-incarnation HEADs on skip"
            );
            assert_eq!(
                after.requests(Request::ListDelimited) - before.requests(Request::ListDelimited),
                1,
                "one delimited listing of ephemeral/<bucket>/"
            );

            // Decommission one incarnation (leaving its ref behind as after a late PUT), then run
            // a pass: `look()` does 1 delimited listing and `collect_held()` reuses it without a
            // second tombstone query (only `referenced()` adds 1 delimited listing of `refs/`).
            let doomed_inc = 0x101;
            let doomed_ref = layout::ephemeral_reference(parent, at, doomed_inc, test_cell(100));
            let buckets = BTreeSet::from([crate::identity::NAMED]);
            lifecycle::decommission(&*bucket, &buckets, doomed_inc, 100).await.unwrap();
            bucket::create(&*bucket, &doomed_ref, Vec::new()).await.unwrap();

            let before = bucket.stats();
            let retired = Collector::new().collect_cell(&*bucket, parent, holder).await.unwrap();
            let after = bucket.stats();
            assert_eq!((retired.skipped, retired.retired), (0, 1));
            assert_eq!(
                after.requests(Request::Head) - before.requests(Request::Head),
                0,
                "no serial HEADs when retiring"
            );
            assert_eq!(
                after.requests(Request::ListDelimited) - before.requests(Request::ListDelimited),
                2 + u64::from(of_states(&*bucket)),
                "1 delimited listing for tombstones in look() (reused) + 1 for refs/; of layout 39, \
                 1 of its epochs' paths, its trusted read's (doc-33, Keys)"
            );
            assert!(!keys(&*bucket).await.contains(&doomed_ref));
        });
    }

    /// A pass over a mirror's copy reads the heads of the children referring to it many at once,
    /// as the module says of every pass ("A pass reads records and recovers cells many at once",
    /// TASK-395.5): an ordinary pass reads its origins' states [`RECOVERIES_AT_ONCE`] at a time
    /// ([`keep_origins`]), and an unchanged cell costs it its lease's read and one listing
    /// (TASK-455). [`Collector::collect_copy`] records no digest, so every sweep reads every
    /// referring child's head again, and it reads them one after another: with 64 live forks of
    /// a version mirrored here, a pass with nothing changed since the last is 66 round trips (the
    /// parent's head, the copy's listing, then 64 heads, one per round), where reading the heads
    /// `RECOVERIES_AT_ONCE` at a time is 6 (1, 1, then 4 rounds of 16). The parent's head stays
    /// read before the listing (`copyRelists`).
    #[test]
    #[ignore = "board 14776: collect_copy reads referring children's heads one at a time every sweep"]
    fn copies_read_their_referring_childrens_heads_many_at_once() {
        use crate::layout::{Head, Mirror, Origin};
        use crate::record::Made;
        const PARENT: CellId = CellId { tenant: 1, id: 2 << 48 | 5 };
        const CHILDREN: u64 = 64;
        let sim = SimBucket::new();
        let (bucket, own) = (sim.at(1), sim.at(1).own());
        let put = |at: &Arc<SimBucket>, key: &str, bytes: Vec<u8>| {
            block_on(Direct(at.clone()).put(key, bytes.into(), PutMode::Create)).unwrap();
        };
        // The parent, live in its own bucket, 2; its version at 3 mirrored here, in bucket 1.
        put(&sim.at(2), &layout::head(PARENT), layout::encode_head(&Head::of(Made::Root, 4)));
        put(&own, &layout::mirror(PARENT, 3), layout::encode(&Mirror::NOW));
        put(&own, &crate::testing::paths().segment(PARENT, 1, 1), b"copied".to_vec());
        let origin = Origin { parent: PARENT, at: 3, epoch: 1 };
        for n in 0..CHILDREN {
            let child = CellId { tenant: 1, id: 1 << 48 | (0x100 + n) };
            put(&own, &layout::reference(PARENT, 3, child), b"ref".to_vec());
            let head = Head::of(Made::Clone(origin), 4);
            put(&sim.at(1), &layout::head(child), layout::encode_head(&head));
        }
        let collector = Collector::new();
        let pass = || collector.collect_copy(&*bucket, &*own, 1, PARENT);
        let (first, _) = sim.served(pass());
        assert_eq!(first.unwrap(), Report::default(), "the first pass keeps it all");
        // Nothing changed since.
        let (second, rounds) = sim.served_in_rounds(pass());
        assert_eq!(second.unwrap(), Report::default(), "the second pass keeps it all");
        let per_round: Vec<usize> = rounds.iter().map(Vec::len).collect();
        let heads = (CHILDREN as usize).div_ceil(RECOVERIES_AT_ONCE);
        let mut expected = vec![1, 1];
        expected.extend(std::iter::repeat_n(RECOVERIES_AT_ONCE, heads));
        assert_eq!(
            per_round,
            expected,
            "requests per round trip; first rounds: {:?}",
            &rounds[..3]
        );
    }

    /// Reproducer: when an aborted promotion attempt (epoch 1) leaves an unacknowledged checkpoint
    /// `checkpoints/1.1` before being fenced on `head::swap`, and attempt 2 (epoch 2) completes in
    /// segment 0 (`checkpoints/0.2`), writes live segment 1 with version 1, then advances to
    /// segment 2 freeing segment 1's extent and checkpointing at segment 2, `Collector::collect_cell`
    /// (`keys_at` -> `newest_to`) selects aborted `checkpoints/1.1` instead of replaying live
    /// segment `1.2`, permanently deleting live version 1's segment `1.2`!
    #[test]
    fn unacknowledged_earlier_epoch_checkpoint_does_not_cause_gc_to_delete_live_version_segment() {
        use crate::cell::Kind as CellKind;
        use crate::keys::testing as test_keys;
        use crate::layout::NewVersion;
        use crate::lifecycle::PromoteKeys;
        use extent_frame::spent::Spent;

        block_on(async {
            let bucket = memory_bucket();
            let cell = test_cell(8);
            let kms = test_keys::host_kms();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, cell).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                cell,
                1,
                &extent_frame::Secret::random(),
            );
            let pkeys =
                PromoteKeys { owner: 0xcafe, kek: Some(kek), deks: vec![dek], inherited: vec![] };
            lifecycle::promote_ephemeral(&*bucket, cell, CellKind::RemovedFxfs, None, 1, &pkeys)
                .await
                .unwrap();

            // Attempt 1 (epoch 1): 2 segments -> writes unacknowledged `checkpoints/1.1`, fenced.
            let w1 = Writer::open_for_promotion(bucket.clone(), cell, 10).await.unwrap();
            let mut chain1 = w1.chain();
            let tag1 = chain1.tag(1);
            let ext_aborted = ExtentId::new(cell.id, 1 << crate::EPOCH_SHIFT);
            let s0 = w1
                .add_segment(
                    SegmentBuilder::continued(
                        tag1,
                        vec![(ext_aborted, b"aborted-ep1".to_vec())],
                        &mut chain1,
                    )
                    .frame_as(w1.keys().encrypting(), w1.framing()),
                )
                .unwrap();
            let s1 = w1
                .add_segment(
                    SegmentBuilder::from(Commit {
                        tag: tag1,
                        root: Some(b"aborted-root".to_vec()),
                        capacity: Some(1 << 20),
                        next_sequence: (1 << crate::EPOCH_SHIFT) + 1,
                        ..Commit::default()
                    })
                    .close(&mut chain1)
                    .frame_as(w1.keys().encrypting(), w1.framing()),
                )
                .unwrap();
            w1.upload(s0).await.unwrap();
            w1.upload(s1).await.unwrap();

            let w2 = Writer::open_for_promotion(bucket.clone(), cell, 20).await.unwrap();
            assert_eq!(
                w1.acknowledge_with_checkpoint(&Spent::default(), 100).await,
                Err(Error::Fenced)
            );

            // Attempt 2 (epoch 2): packs into segment 0 and completes cutover.
            let mut chain2 = w2.chain();
            let ext_base = ExtentId::new(cell.id, 2 << crate::EPOCH_SHIFT);
            let s0_ep2 = w2
                .add_segment(
                    SegmentBuilder::from(Commit {
                        tag: chain2.tag(1),
                        extents: vec![(ext_base, b"base-ep2".to_vec())],
                        root: Some(b"root-0".to_vec()),
                        capacity: Some(1 << 20),
                        next_sequence: (2 << crate::EPOCH_SHIFT) + 1,
                        ..Commit::default()
                    })
                    .close(&mut chain2)
                    .frame_as(w2.keys().encrypting(), w2.framing()),
                )
                .unwrap();
            w2.upload(s0_ep2).await.unwrap();
            w2.acknowledge_with_checkpoint(&Spent::default(), 100).await.unwrap();

            // Live segment 1 (epoch 2) seals `ext_live` and cuts version 1.
            let ext_live = ExtentId::new(cell.id, (2 << crate::EPOCH_SHIFT) + 1);
            let mut batch1 = SegmentBuilder::default();
            batch1.commit(Commit {
                tag: chain2.tag(2),
                extents: vec![(ext_live, b"live-version-1-data".to_vec())],
                root: Some(b"root-1".to_vec()),
                next_sequence: (2 << crate::EPOCH_SHIFT) + 2,
                ..Commit::default()
            });
            let s1_ep2 = w2
                .add_segment(
                    batch1
                        .cut(NewVersion { id: 1, keep_last: None }, &mut chain2)
                        .frame_as(w2.keys().encrypting(), w2.framing()),
                )
                .unwrap();
            assert_eq!(s1_ep2, 1);
            w2.upload(s1_ep2).await.unwrap();
            w2.acknowledge().await.unwrap();
            let live_seg1_key = w2.paths().segment(cell, 1, w2.epoch());

            // Live segment 2 (epoch 2) frees `ext_live` and checkpoints at segment 2, so segment
            // 1.2 is now kept alive ONLY by live version 1.
            let s2_ep2 = w2
                .add_segment(
                    SegmentBuilder::from(Commit {
                        tag: chain2.tag(3),
                        frees: vec![ext_live],
                        root: Some(b"root-2".to_vec()),
                        next_sequence: (2 << crate::EPOCH_SHIFT) + 2,
                        ..Commit::default()
                    })
                    .close(&mut chain2)
                    .frame_as(w2.keys().encrypting(), w2.framing()),
                )
                .unwrap();
            w2.upload(s2_ep2).await.unwrap();
            w2.acknowledge().await.unwrap();
            assert_eq!(w2.checkpoint().await.unwrap(), Some(2));

            // Run GC: live version 1 STILL needs `live_seg1_key` (segments/1.2).
            Collector::new().collect_cell(&*bucket, cell, 99).await.unwrap();

            assert!(
                bucket::head(&*bucket, &live_seg1_key).await.unwrap().is_some(),
                "GC must not delete live version 1's segment {live_seg1_key}"
            );
        });
    }

    #[cfg(feature = "full")]
    #[test]
    fn collect_cell_must_not_delete_live_foreign_bucket_mirrored_copy() {
        use crate::batch::{Commit, SegmentBuilder};
        use crate::object_bucket::ObjectBucket;
        use crate::routed::{Resolve, RoutedBucket};
        use object_store::memory::InMemory;
        use storage_device::ExtentId;

        struct MapResolver(BTreeMap<u16, Arc<ObjectBucket>>);
        impl Resolve<ObjectBucket> for MapResolver {
            fn open<'a>(
                &'a self,
                _: &'a ObjectBucket,
                number: u16,
            ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, Error>> {
                let found = self.0.get(&number).cloned().ok_or(Error::NoBucket(number));
                Box::pin(std::future::ready(found))
            }
        }

        block_on(async {
            let bucket_a = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let bucket_b = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let details_a = crate::identity::Details {
                url: Some("memory:///bucket-a".into()),
                ..Default::default()
            };
            let details_b = crate::identity::Details {
                url: Some("memory:///bucket-b".into()),
                ..Default::default()
            };
            let id_a = crate::identity::format(&*bucket_a, &details_a).await.unwrap();
            let (id_b, registry) =
                crate::identity::add(&*bucket_a, &details_a, &*bucket_b, details_b).await.unwrap();
            crate::identity::spread(&registry, &*bucket_b).await.unwrap();

            let members =
                BTreeMap::from([(id_a.number, bucket_a.clone()), (id_b.number, bucket_b.clone())]);
            let resolver = Arc::new(MapResolver(members));
            let routed_a = Arc::new(RoutedBucket::new(bucket_a.clone(), resolver.clone()));
            let routed_b = Arc::new(RoutedBucket::new(bucket_b.clone(), resolver));

            // Create live parent cell in bucket A and cut version 1.
            let parent = CellId { tenant: 0, id: (u64::from(id_a.number) << 48) | 1 };
            lifecycle::create(&*routed_a, parent, 1).await.unwrap();
            let writer = Writer::open(routed_a.clone(), parent, 1, 0).await.unwrap();
            let mut chain = writer.chain();
            let ext = ExtentId::new(parent.id, 1);
            let seg = SegmentBuilder::from(Commit {
                tag: chain.tag(1),
                extents: vec![(ext, b"mirrored-version-data".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(seg).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            writer.checkpoint().await.unwrap();

            // Mirror (parent, at) into bucket B.
            let mirrored = crate::mirror::mirror(&*routed_b, &*bucket_b, id_b.number, parent, at)
                .await
                .unwrap();
            assert!(matches!(mirrored, crate::mirror::Mirrored::Done { .. }));

            let before = bucket::list(&*bucket_b, &parent.prefix()).await.unwrap();
            let data_before: Vec<String> = before
                .iter()
                .filter(|m| {
                    matches!(
                        layout::kind(&m.key),
                        Kind::Segment { .. } | Kind::Checkpoint { .. } | Kind::Extent { .. }
                    )
                })
                .map(|m| m.key.clone())
                .collect();
            assert!(
                !data_before.is_empty(),
                "expected mirrored segments/checkpoints under parent prefix in bucket B"
            );

            // Call Collector::collect_cell directly on bucket B (exactly as gc_wasm::collect_cell
            // and workers/cladefs-gc POST /cell/:tenant/:cell do, without foreign-bucket guard).
            let report = Collector::new().collect_cell(&*bucket_b, parent, 99).await;

            let after = bucket::list(&*bucket_b, &parent.prefix()).await.unwrap();
            let mirror_still_present =
                after.iter().any(|m| matches!(layout::kind(&m.key), Kind::Mirror { .. }));
            let data_after: Vec<String> = after
                .iter()
                .filter(|m| {
                    matches!(
                        layout::kind(&m.key),
                        Kind::Segment { .. } | Kind::Checkpoint { .. } | Kind::Extent { .. }
                    )
                })
                .map(|m| m.key.clone())
                .collect();

            assert!(
                data_after == data_before,
                "collect_cell deleted live mirrored data objects in bucket B \
                 (report={report:?}, mirror_marker_left_behind={mirror_still_present}, \
                  before={data_before:?}, after={data_after:?})"
            );

            // Also verify dry_run_cell reports nothing doomed on bucket B's mirrored copy, and
            // that Pass::fates / collect_held also protect an unformatted bucket (no `identity`)
            // holding `Kind::Mirror` + copied data.
            let dry = Collector::new().dry_run_cell(&*bucket_b, parent).await.unwrap();
            assert!(dry.doomed.is_empty(), "dry_run_cell must not doom mirrored copy: {dry:?}");

            // Remove `identity` from bucket B to exercise the `Pass::is_mirrored_copy` fallback.
            bucket_b.delete(layout::IDENTITY).await.unwrap();
            let report2 = Collector::new().collect_cell(&*bucket_b, parent, 100).await.unwrap();
            assert_eq!(report2.deleted, 0, "unformatted mirrored copy must not be deleted");
            let dry2 = Collector::new().dry_run_cell(&*bucket_b, parent).await.unwrap();
            assert!(
                dry2.doomed.is_empty(),
                "dry_run_cell on unformatted mirrored copy must not doom objects"
            );
            let after2: Vec<String> = bucket::list(&*bucket_b, &parent.prefix())
                .await
                .unwrap()
                .into_iter()
                .filter(|m| {
                    matches!(
                        layout::kind(&m.key),
                        Kind::Segment { .. } | Kind::Checkpoint { .. } | Kind::Extent { .. }
                    )
                })
                .map(|m| m.key)
                .collect();
            assert_eq!(after2, data_before, "unformatted mirrored copy data must stay intact");
        });
    }

    /// board 14460: deleting a fast WAL cell preserves `head.fast_wal` on the ended head and
    /// collector passes reclaim its `<cell>wal/` objects from both the active fast bucket named in
    /// the head and earlier zones' fast buckets (as well as late zombie objects landing after the
    /// cold head was removed), while leaving live cells' fast WAL objects untouched.
    #[test]
    fn deleted_fast_wal_cell_reclaims_fast_wal_objects_across_buckets() {
        use crate::any_bucket::AnyBucket;
        use crate::object_bucket::ObjectBucket;
        use object_store::memory::InMemory;

        block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_zone0 = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));
            let fast_zone1 = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));
            let kms = crate::keys::testing::host_kms();
            let live_cell = test_cell(144601);
            let dead_cell = test_cell(144602);
            for cell in [live_cell, dead_cell] {
                assert!(crate::keys::make(&*cold, &kms, cell, 1).await.unwrap());
                let read = crate::head::read(&*cold, cell).await.unwrap();
                let (held, keys) = crate::keys::taking(
                    &*cold,
                    &kms,
                    cell,
                    read,
                    crate::head::Taking {
                        holder: 1,
                        token: 1,
                        fast_wal: Some(Some(layout::Fsync::FastWal)),
                        ..crate::head::Taking::default()
                    },
                )
                .await
                .unwrap();
                let ring = crate::keys::ring(&*cold, &keys, cell, &held.head, true).await.unwrap();
                let writer = crate::writer::Writer::holding(
                    cold.clone(),
                    cell,
                    held,
                    None,
                    ring,
                    crate::writer::Open::Eager,
                )
                .await
                .unwrap();
                writer
                    .activate_fast_wal(Some(layout::FastWal {
                        fsync: layout::Fsync::FastWal,
                        active: Some(layout::ActiveWal {
                            epoch: writer.epoch(),
                            bucket: "fast://zone1".to_owned(),
                            shared: None,
                        }),
                    }))
                    .await
                    .unwrap();
            }

            // Populate WAL objects in BOTH zone0 (earlier zone) and zone1 (active zone).
            let live_z1 = crate::testing::paths().wal(live_cell, 1, 0);
            let dead_z0 = crate::testing::paths().wal(dead_cell, 1, 0);
            let dead_z1 = crate::testing::paths().wal(dead_cell, 2, 0);
            bucket::create(&*fast_zone1, &live_z1, vec![0xAA; 64]).await.unwrap();
            bucket::create(&*fast_zone0, &dead_z0, vec![0xBB; 36]).await.unwrap();
            bucket::create(&*fast_zone1, &dead_z1, vec![0xCC; 128]).await.unwrap();

            let opener: FastWalOpener = {
                let z1 = fast_zone1.clone();
                Arc::new(move |url: &str| {
                    let z1 = z1.clone();
                    let url = url.to_owned();
                    Box::pin(async move {
                        if url == "fast://zone1" {
                            Ok(z1)
                        } else {
                            Err(format!("unknown fast bucket {url}"))
                        }
                    })
                })
            };

            // While dead_cell is still live, collecting deletes no fast WAL objects.
            let before_delete = Collector::new()
                .fast_buckets(vec![
                    ("fast://zone0".to_owned(), fast_zone0.clone()),
                    ("fast://zone1".to_owned(), fast_zone1.clone()),
                ])
                .collect(&*cold, 10)
                .await
                .unwrap();
            assert_eq!(before_delete.deleted, 0);
            assert!(bucket::head(&*fast_zone0, &dead_z0).await.unwrap().is_some());
            assert!(bucket::head(&*fast_zone1, &dead_z1).await.unwrap().is_some());

            // Delete dead_cell: ended head must preserve fast_wal so collect_cell can reach zone1
            // even via opener alone.
            lifecycle::delete(&*cold, dead_cell, 2, 1).await.unwrap();
            let ended_head = crate::head::get(&*cold, dead_cell).await.unwrap().unwrap();
            assert!(ended_head.deleted());
            assert_eq!(
                ended_head
                    .fast_wal
                    .as_ref()
                    .and_then(|fw| fw.active.as_ref())
                    .map(|a| a.bucket.as_str()),
                Some("fast://zone1"),
            );

            // Per-cell pass with opener removes zone1's WAL object named by the ended head once
            // exclusive ownership is certified.
            let cell_pass = Collector::new()
                .fast_wal_opener(opener)
                .exclusive_fast_buckets(true)
                .collect_cell(&*cold, dead_cell, 11)
                .await
                .unwrap();
            assert!(cell_pass.deleted >= 1);
            assert!(bucket::head(&*fast_zone1, &dead_z1).await.unwrap().is_none());

            // Full sweep with configured fast buckets removes zone0's earlier WAL object and
            // leaves live_cell's WAL object untouched.
            let sweep_pass = Collector::new()
                .fast_buckets(vec![
                    ("fast://zone0".to_owned(), fast_zone0.clone()),
                    ("fast://zone1".to_owned(), fast_zone1.clone()),
                ])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 12)
                .await
                .unwrap();
            assert_eq!(sweep_pass.deleted, 1);
            assert_eq!(sweep_pass.deleted_bytes, 36);
            assert!(bucket::head(&*fast_zone0, &dead_z0).await.unwrap().is_none());
            assert!(bucket::head(&*fast_zone1, &live_z1).await.unwrap().is_some());

            // A late zombie WAL object landing after deletion is also swept on the next pass.
            let zombie = crate::testing::paths().wal(dead_cell, 1, 9);
            bucket::create(&*fast_zone0, &zombie, vec![0xDD; 48]).await.unwrap();
            let zombie_pass = Collector::new()
                .fast_buckets(vec![
                    ("fast://zone0".to_owned(), fast_zone0.clone()),
                    ("fast://zone1".to_owned(), fast_zone1.clone()),
                ])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 13)
                .await
                .unwrap();
            assert_eq!(zombie_pass.deleted, 1);
            assert_eq!(zombie_pass.deleted_bytes, 48);
            assert!(bucket::head(&*fast_zone0, &zombie).await.unwrap().is_none());
            assert!(bucket::head(&*fast_zone1, &live_z1).await.unwrap().is_some());
        });
    }

    /// Review 483 #3041, #3043, #3044 & Review 484 #3055, #3056:
    /// - An unconfigured collector retains a deleted fast WAL cell's final head (and does not
    ///   record a skip digest) so a later configured pass still cleans the WAL and removes the
    ///   head; its dry run also omits the retained head (#3055).
    /// - `dry_run_cell` lists the exact fast WAL objects that a configured `collect_cell` deletes,
    ///   and returns empty once the cold prefix is gone matching `collect_cell` (#3056).
    /// - A deletion `Budget` covering cold objects + final head but excluding the fast WAL object
    ///   refuses the entire pass without mutating cold OR fast objects.
    #[test]
    fn fast_wal_unconfigured_retains_head_dry_run_and_atomic_budget() {
        use crate::any_bucket::AnyBucket;
        use crate::object_bucket::ObjectBucket;
        use object_store::memory::InMemory;

        block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));
            let kms = crate::keys::testing::host_kms();
            let cell = test_cell(144610);
            assert!(crate::keys::make(&*cold, &kms, cell, 1).await.unwrap());
            let read = crate::head::read(&*cold, cell).await.unwrap();
            let (held, keys) = crate::keys::taking(
                &*cold,
                &kms,
                cell,
                read,
                crate::head::Taking {
                    holder: 1,
                    token: 1,
                    fast_wal: Some(Some(layout::Fsync::FastWal)),
                    ..crate::head::Taking::default()
                },
            )
            .await
            .unwrap();
            let ring = crate::keys::ring(&*cold, &keys, cell, &held.head, true).await.unwrap();
            let writer = crate::writer::Writer::holding(
                cold.clone(),
                cell,
                held,
                None,
                ring,
                crate::writer::Open::Eager,
            )
            .await
            .unwrap();
            writer
                .activate_fast_wal(Some(layout::FastWal {
                    fsync: layout::Fsync::FastWal,
                    active: Some(layout::ActiveWal {
                        epoch: writer.epoch(),
                        bucket: "fast://zone1".to_owned(),
                        shared: None,
                    }),
                }))
                .await
                .unwrap();
            let wal_key = writer.paths().wal(cell, writer.epoch(), 0);
            bucket::create(&*fast, &wal_key, vec![0xAA; 200]).await.unwrap();
            // Add a cold garbage segment so we can verify atomic budget refusal leaves cold
            // garbage intact too.
            let seg_key = writer.paths().segment(cell, 1, writer.epoch());
            bucket::create(&*cold, &seg_key, vec![0xBB; 100]).await.unwrap();
            lifecycle::delete(&*cold, cell, 2, 1).await.unwrap();

            // 0. Unconfigured dry run (#3055) must NOT list the final head that the real pass
            //    retains.
            let unconfigured_dry = Collector::new().dry_run_cell(&*cold, cell).await.unwrap();
            assert!(
                !unconfigured_dry.doomed.iter().any(|m| m.key == layout::head(cell)),
                "unconfigured dry run must not list retained final head: {unconfigured_dry:?}"
            );
            assert!(unconfigured_dry.doomed.iter().any(|m| m.key == seg_key));

            // 1. Unconfigured collector (#3041): cleans cold garbage, retains final head, and does
            //    not record a skip digest.
            let unconfigured = Collector::new().collect_cell(&*cold, cell, 10).await.unwrap();
            assert_eq!(
                unconfigured.removed, 0,
                "final head must be retained when fast WAL bucket is unreachable"
            );
            assert!(crate::head::get(&*cold, cell).await.unwrap().is_some());
            assert!(bucket::head(&*fast, &wal_key).await.unwrap().is_some());

            // Put back a cold garbage segment to test #3043 atomic budget + #3044 dry-run.
            bucket::create(&*cold, &seg_key, vec![0xBB; 100]).await.unwrap();

            // Without exclusive_fast_buckets, even configured fast buckets must NOT delete fast
            // WAL or drop the final head (review 486 #3067).
            let shared_only =
                Collector::new().fast_buckets(vec![("fast://zone1".to_owned(), fast.clone())]);
            let shared_dry = shared_only.dry_run_cell(&*cold, cell).await.unwrap();
            assert!(shared_dry.fast_wal.is_empty());
            assert!(!shared_dry.doomed.iter().any(|m| m.key == layout::head(cell)));
            let shared_pass = shared_only.collect_cell(&*cold, cell, 100).await.unwrap();
            assert_eq!(shared_pass.removed, 0);
            assert!(crate::head::get(&*cold, cell).await.unwrap().is_some());
            assert!(bucket::head(&*fast, &wal_key).await.unwrap().is_some());
            bucket::create(&*cold, &seg_key, vec![0xBB; 100]).await.unwrap();

            let configured = Collector::new()
                .fast_buckets(vec![("fast://zone1".to_owned(), fast.clone())])
                .exclusive_fast_buckets(true);

            // 2. Dry run (#3044) must report the fast WAL candidate alongside cold doomed objects
            //    and the removable final head.
            let dry = configured.dry_run_cell(&*cold, cell).await.unwrap();
            assert!(dry.doomed.iter().any(|m| m.key == layout::head(cell)));
            assert_eq!(dry.fast_wal.len(), 1);
            assert_eq!(dry.fast_wal[0].0, "fast://zone1");
            assert_eq!(dry.fast_wal[0].1.key, wal_key);
            assert_eq!(dry.fast_wal[0].1.size, 200);

            // 3. Budget covering cold segment + head (2 objects) but excluding the fast WAL object
            //    (needs 3 objects total) must refuse the ENTIRE pass (#3043).
            let head_size =
                crate::bucket::head(&*cold, &layout::head(cell)).await.unwrap().unwrap().size;
            let tight_budget = Arc::new(Budget::new(Some(2), Some(100 + head_size)));
            let capped = Collector::new()
                .budget(Some(tight_budget.clone()))
                .fast_buckets(vec![("fast://zone1".to_owned(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect_cell(&*cold, cell, 11)
                .await
                .unwrap();
            assert_eq!(capped.deleted, 0, "tight budget must delete nothing at all");
            assert_eq!(tight_budget.refused(), 1);
            assert!(bucket::head(&*cold, &seg_key).await.unwrap().is_some());
            assert!(crate::head::get(&*cold, cell).await.unwrap().is_some());
            assert!(bucket::head(&*fast, &wal_key).await.unwrap().is_some());

            // 4. Configured pass with sufficient budget runs in full (not skipped by earlier
            //    unconfigured pass), deletes cold garbage + fast WAL, and removes the final head.
            let full = configured.collect_cell(&*cold, cell, 12).await.unwrap();
            assert_eq!(full.skipped, 0);
            assert_eq!(full.removed, 1);
            assert!(bucket::head(&*cold, &seg_key).await.unwrap().is_none());
            assert!(bucket::head(&*fast, &wal_key).await.unwrap().is_none());
            assert!(crate::head::get(&*cold, cell).await.unwrap().is_none());

            // 5. Named dry_run_cell on a cell whose cold prefix is completely gone must match
            //    collect_cell by reporting nothing even if a late orphan WAL exists (#3056).
            let late_wal = writer.paths().wal(cell, writer.epoch(), 9);
            bucket::create(&*fast, &late_wal, vec![0xCC; 40]).await.unwrap();
            let configured_excl = configured.exclusive_fast_buckets(true);
            let named_dry = configured_excl.dry_run_cell(&*cold, cell).await.unwrap();
            assert!(named_dry.fast_wal.is_empty(), "named dry run must match collect_cell");
            let named_real = configured_excl.collect_cell(&*cold, cell, 13).await.unwrap();
            assert_eq!(named_real.deleted, 0);
            assert!(bucket::head(&*fast, &late_wal).await.unwrap().is_some());
            // Full fast-bucket scan with exclusive_fast_buckets streams the orphan.
            let mut streamed = Vec::new();
            configured_excl
                .dry_run_fast_bucket(&*cold, false, None, "fast://zone1", &*fast, |dry| {
                    streamed.extend_from_slice(&dry.fast_wal);
                    Ok::<_, ()>(())
                })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(streamed.len(), 1);
            assert_eq!(streamed[0].1.key, late_wal);
        });
    }

    /// Review 483 #3042 & Review 484 #3051, #3052:
    /// - Sweeping a shared fast WAL bucket against an unformatted cold bucket or non-root
    ///   formatted bucket never treats an absent head as permission to delete a numbered cell's
    ///   WAL OR an unnumbered cell's WAL without explicit `exclusive_fast_buckets`.
    /// - A headless cold prefix in an unformatted bucket (e.g. a leftover segment under a numbered
    ///   cell's prefix) entering `collect_held` never deletes another cold bucket's live WAL
    ///   (#3051).
    #[test]
    fn fast_bucket_sweep_does_not_delete_foreign_live_wal_without_verified_ownership() {
        use crate::any_bucket::AnyBucket;
        use crate::object_bucket::ObjectBucket;
        use object_store::memory::InMemory;

        block_on(async {
            let cold_unformatted = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cold_bucket1 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cold_bucket2 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let details_1 = crate::identity::Details {
                url: Some("memory:///bucket-1".into()),
                ..Default::default()
            };
            let details_2 = crate::identity::Details {
                url: Some("memory:///bucket-2".into()),
                ..Default::default()
            };
            let id_1 = crate::identity::format(&*cold_bucket1, &details_1).await.unwrap();
            let (id_2, _) =
                crate::identity::add(&*cold_bucket1, &details_1, &*cold_bucket2, details_2)
                    .await
                    .unwrap();
            assert_eq!((id_1.number, id_2.number), (1, 2));
            let fast = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));

            // Numbered cell belonging to bucket 1 (live in bucket 1, absent in cold_unformatted
            // and cold_bucket2).
            let bucket1_cell = CellId { tenant: 1, id: (u64::from(id_1.number) << 48) | 0x42 };
            let bucket1_wal = crate::testing::paths().wal(bucket1_cell, 1, 0);
            bucket::create(&*fast, &bucket1_wal, vec![0xAA; 64]).await.unwrap();

            // Unnumbered cell belonging to root bucket 1 (absent in cold_unformatted and
            // cold_bucket2).
            let unnumbered_cell = CellId { tenant: 1, id: 0x99 };
            let unnumbered_wal = crate::testing::paths().wal(unnumbered_cell, 1, 0);
            bucket::create(&*fast, &unnumbered_wal, vec![0xBB; 64]).await.unwrap();

            // 1. Default (non-exclusive) unformatted cold bucket must delete NEITHER bucket 1's
            //    numbered cell WAL NOR the unnumbered cell WAL (#3042, #3052).
            let report_unformatted = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), fast.clone())])
                .collect(&*cold_unformatted, 20)
                .await
                .unwrap();
            assert_eq!(report_unformatted.deleted, 0);
            assert!(bucket::head(&*fast, &bucket1_wal).await.unwrap().is_some());
            assert!(bucket::head(&*fast, &unnumbered_wal).await.unwrap().is_some());

            // 2. Headless leftover segment under bucket1_cell's prefix in unformatted bucket B
            //    enters `collect_held` directly; it must NOT delete bucket 1's live WAL (#3051).
            let stray_seg = crate::testing::paths().segment(bucket1_cell, 1, 1);
            bucket::create(&*cold_unformatted, &stray_seg, vec![0xCC; 32]).await.unwrap();
            let stray_dry = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), fast.clone())])
                .dry_run_cell(&*cold_unformatted, bucket1_cell)
                .await
                .unwrap();
            assert!(
                stray_dry.fast_wal.is_empty(),
                "headless unverified prefix dry run must not report foreign WAL"
            );
            let _ = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), fast.clone())])
                .collect_cell(&*cold_unformatted, bucket1_cell, 22)
                .await
                .unwrap();
            assert!(
                bucket::head(&*fast, &bucket1_wal).await.unwrap().is_some(),
                "headless unverified collect_held must not delete foreign live WAL"
            );

            // 3. Bucket 2 (non-root formatted bucket) deletes NEITHER bucket 1's numbered WAL NOR
            //    the unnumbered WAL.
            let report_bucket2 = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), fast.clone())])
                .collect(&*cold_bucket2, 21)
                .await
                .unwrap();
            assert_eq!(report_bucket2.deleted, 0);
            assert!(bucket::head(&*fast, &bucket1_wal).await.unwrap().is_some());
            assert!(bucket::head(&*fast, &unnumbered_wal).await.unwrap().is_some());

            // 4. With explicit `exclusive_fast_buckets(true)`, absent-head unnumbered orphan WAL
            //    IS cleaned while numbered foreign WAL still remains protected.
            let report_excl = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect(&*cold_unformatted, 23)
                .await
                .unwrap();
            assert_eq!(report_excl.deleted, 1);
            assert!(bucket::head(&*fast, &unnumbered_wal).await.unwrap().is_none());
            assert!(bucket::head(&*fast, &bucket1_wal).await.unwrap().is_some());
        });
    }

    /// Review 485 #3062, #3063, #3064, #3066:
    /// - #3062: Two independently formatted root buckets (both number 1) sharing a fast bucket do
    ///   not delete each other's WAL on a missing head without explicit `exclusive_fast_buckets`.
    /// - #3063: A synthetic `Head::FINAL` written by `force_delete` for a missing unnumbered cell
    ///   (`fast_wal: None`) does not delete another bucket's WAL from a shared fast bucket.
    /// - #3064: When absent head authorizes deletion (exclusive fast bucket), listing fast WAL
    ///   happens BEFORE rechecking the cold head, so a cell that becomes live concurrently never
    ///   loses its newly committed WAL.
    /// - #3066: A reference/hold-only cold prefix (no head, empty `passed::list` `objects` map)
    ///   is still passable, so `dry_run_cell` reports its eligible fast WAL matching
    ///   `collect_cell`.
    #[test]
    fn fast_wal_shared_root_synthetic_head_live_race_and_hold_only_dry_run() {
        use crate::any_bucket::AnyBucket;
        use crate::bucket::{ByteRange, Listing, Object, Page, PutMode, Version};
        use crate::object_bucket::ObjectBucket;
        use object_store::memory::InMemory;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// Wrapper around a fast bucket that creates `cell`'s live head in `cold` the first time
        /// a prefix under `wal_prefix`, the cell's, is listed, reproducing the #3064
        /// absent-head-to-live race.
        struct RaceOnFastList {
            fast: Arc<ObjectBucket>,
            cold: Arc<ObjectBucket>,
            cell: CellId,
            wal_prefix: String,
            fired: AtomicBool,
        }

        impl Bucket for RaceOnFastList {
            fn get(
                &self,
                key: &str,
            ) -> impl std::future::Future<Output = Result<Object, bucket::Error>> + Send
            {
                self.fast.get(key)
            }
            fn get_range(
                &self,
                key: &str,
                range: ByteRange,
            ) -> impl std::future::Future<Output = Result<Vec<u8>, bucket::Error>> + Send
            {
                self.fast.get_range(key, range)
            }
            fn head(
                &self,
                key: &str,
            ) -> impl std::future::Future<Output = Result<Meta, bucket::Error>> + Send {
                self.fast.head(key)
            }
            fn list(
                &self,
                prefix: &str,
            ) -> impl std::future::Future<Output = Result<Vec<Meta>, bucket::Error>> + Send
            {
                // The first listing of the cell's WAL, of whichever of its prefixes: a sweep lists
                // format 38's `<C>wal/` and 39's `<C>e/` (doc-33, Keys; `layout::wal_prefixes`).
                let trigger = prefix.starts_with(&self.wal_prefix)
                    && !self.fired.swap(true, Ordering::AcqRel);
                let cold = self.cold.clone();
                let cell = self.cell;
                let fast = self.fast.clone();
                let prefix = prefix.to_owned();
                async move {
                    if trigger {
                        lifecycle::create(&*cold, cell, 1).await.unwrap();
                    }
                    fast.list(&prefix).await
                }
            }
            fn list_delimited(
                &self,
                prefix: &str,
                page: Page<'_>,
            ) -> impl std::future::Future<Output = Result<Listing, bucket::Error>> + Send
            {
                let prefix = prefix.to_owned();
                let after = page.after.map(str::to_owned);
                let max = page.max;
                let fast = self.fast.clone();
                async move { fast.list_delimited(&prefix, Page { after: after.as_deref(), max }).await }
            }
            fn put(
                &self,
                key: &str,
                bytes: crate::Bytes,
                mode: PutMode,
            ) -> impl std::future::Future<Output = Result<Version, bucket::Error>> + Send
            {
                self.fast.put(key, bytes, mode)
            }
            fn delete(
                &self,
                key: &str,
            ) -> impl std::future::Future<Output = Result<(), bucket::Error>> + Send {
                self.fast.delete(key)
            }
            fn now(&self) -> u64 {
                self.fast.now()
            }
            fn ratchet(&self) -> &formats::Ratchet {
                self.fast.ratchet()
            }
        }

        block_on(async {
            // #3062: Two independent root buckets (both bucket number 1) sharing a fast bucket.
            let root_a = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let root_b = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let details_a = crate::identity::Details {
                url: Some("memory:///root-a".into()),
                ..Default::default()
            };
            let details_b = crate::identity::Details {
                url: Some("memory:///root-b".into()),
                ..Default::default()
            };
            let id_a = crate::identity::format(&*root_a, &details_a).await.unwrap();
            let id_b = crate::identity::format(&*root_b, &details_b).await.unwrap();
            assert_eq!((id_a.number, id_b.number), (1, 1));
            assert_ne!(id_a.id, id_b.id);

            let shared_fast = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));
            let cell_a = CellId { tenant: 1, id: (1u64 << 48) | 0x77 };
            let wal_a = crate::testing::paths().wal(cell_a, 1, 0);
            bucket::create(&*shared_fast, &wal_a, vec![0xAA; 64]).await.unwrap();

            let report_b = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), shared_fast.clone())])
                .collect(&*root_b, 30)
                .await
                .unwrap();
            assert_eq!(report_b.deleted, 0);
            assert!(
                bucket::head(&*shared_fast, &wal_a).await.unwrap().is_some(),
                "independent root B must not delete root A's live numbered WAL on missing head"
            );

            // #3063: Synthetic `Head::FINAL` (`force_delete` on a missing unnumbered cell in B)
            // carries `fast_wal: None` and must not delete A's live WAL in shared fast storage.
            let unnumbered = CellId { tenant: 1, id: 0x88 };
            let wal_u = crate::testing::paths().wal(unnumbered, 1, 0);
            bucket::create(&*shared_fast, &wal_u, vec![0xBB; 64]).await.unwrap();
            lifecycle::force_delete(&*root_b, unnumbered, 99).await.unwrap();
            let report_syn = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), shared_fast.clone())])
                .collect(&*root_b, 31)
                .await
                .unwrap();
            assert_eq!(report_syn.deleted, 0);
            assert!(
                bucket::head(&*shared_fast, &wal_u).await.unwrap().is_some(),
                "synthetic force_delete final head must not delete live WAL from shared fast bucket"
            );

            // #3067: Even a REAL `Head::FINAL` with `fast_wal: Some(...)` (both `active: None` and
            // `active: Some(shared_fast)`) in root B must NOT delete root A's live WAL for the
            // colliding cell ID in a shared fast bucket when `exclusive_fast_buckets` is false.
            let kms_b = crate::keys::testing::host_kms();
            // Case 3067a: B enables fast WAL (`active: None`), then deletes before activation.
            assert!(crate::keys::make(&*root_b, &kms_b, cell_a, 1).await.unwrap());
            let read_b = crate::head::read(&*root_b, cell_a).await.unwrap();
            let (_held_b, _) = crate::keys::taking(
                &*root_b,
                &kms_b,
                cell_a,
                read_b,
                crate::head::Taking {
                    holder: 1,
                    token: 1,
                    fast_wal: Some(Some(layout::Fsync::FastWal)),
                    ..crate::head::Taking::default()
                },
            )
            .await
            .unwrap();
            lifecycle::delete(&*root_b, cell_a, 2, 1).await.unwrap();
            let head_b_inactive = crate::head::get(&*root_b, cell_a).await.unwrap().unwrap();
            assert!(head_b_inactive.deleted());
            // cladefs: of layout 39, the claim alone names no fast WAL: a state of its writer's
            // would, which never opened (doc-33).
            let inactive = |fw: &layout::FastWal| fw.active.is_none();
            match of_states(&*root_b) {
                true => assert!(head_b_inactive.fast_wal.as_ref().is_none_or(inactive)),
                false => assert!(head_b_inactive.fast_wal.as_ref().is_some_and(inactive)),
            }
            let mut non_excl = Collector::new()
                .fast_buckets(vec![("fast://shared".to_owned(), shared_fast.clone())]);
            assert!(non_excl.dry_run_cell(&*root_b, cell_a).await.unwrap().fast_wal.is_empty());
            let _ = non_excl.collect_cell(&*root_b, cell_a, 34).await.unwrap();
            assert!(
                bucket::head(&*shared_fast, &wal_a).await.unwrap().is_some(),
                "final head with fast_wal active:None must not delete another root's WAL"
            );
            let _ = non_excl.collect(&*root_b, 35).await.unwrap();
            assert!(
                bucket::head(&*shared_fast, &wal_a).await.unwrap().is_some(),
                "non-exclusive fast sweep must not delete another root's WAL"
            );

            // Case 3067b: B activates fast WAL pointing at the shared bucket, then deletes; without
            // `exclusive_fast_buckets`, neither cold pass nor fast sweep deletes A's WAL, and B's
            // final head is retained.
            let cell_a2 = CellId { tenant: 1, id: (1u64 << 48) | 0x78 };
            let wal_a2 = crate::testing::paths().wal(cell_a2, 1, 0);
            bucket::create(&*shared_fast, &wal_a2, vec![0xAB; 64]).await.unwrap();
            assert!(crate::keys::make(&*root_b, &kms_b, cell_a2, 1).await.unwrap());
            let read_b2 = crate::head::read(&*root_b, cell_a2).await.unwrap();
            let (held_b2, keys_b2) = crate::keys::taking(
                &*root_b,
                &kms_b,
                cell_a2,
                read_b2,
                crate::head::Taking {
                    holder: 1,
                    token: 1,
                    fast_wal: Some(Some(layout::Fsync::FastWal)),
                    ..crate::head::Taking::default()
                },
            )
            .await
            .unwrap();
            let ring_b2 =
                crate::keys::ring(&*root_b, &keys_b2, cell_a2, &held_b2.head, true).await.unwrap();
            let writer_b2 = crate::writer::Writer::holding(
                root_b.clone(),
                cell_a2,
                held_b2,
                None,
                ring_b2,
                crate::writer::Open::Eager,
            )
            .await
            .unwrap();
            writer_b2
                .activate_fast_wal(Some(layout::FastWal {
                    fsync: layout::Fsync::FastWal,
                    active: Some(layout::ActiveWal {
                        epoch: writer_b2.epoch(),
                        bucket: "fast://shared".to_owned(),
                        shared: None,
                    }),
                }))
                .await
                .unwrap();
            lifecycle::delete(&*root_b, cell_a2, 2, 1).await.unwrap();
            let dry_b2 = non_excl.dry_run_cell(&*root_b, cell_a2).await.unwrap();
            assert!(dry_b2.fast_wal.is_empty());
            assert!(!dry_b2.doomed.iter().any(|m| m.key == layout::head(cell_a2)));
            let pass_b2 = non_excl.collect_cell(&*root_b, cell_a2, 36).await.unwrap();
            assert_eq!(pass_b2.removed, 0, "final head must be retained without exclusivity");
            assert!(crate::head::get(&*root_b, cell_a2).await.unwrap().is_some());
            assert!(
                bucket::head(&*shared_fast, &wal_a2).await.unwrap().is_some(),
                "final head with active fast_wal must not delete another root's WAL without exclusivity"
            );
            let _ = non_excl.collect(&*root_b, 37).await.unwrap();
            assert!(
                bucket::head(&*shared_fast, &wal_a2).await.unwrap().is_some(),
                "non-exclusive sweep must leave colliding root A's WAL untouched"
            );

            // #3064: Absent-head race (cell becomes live right as fast WAL is listed) must NOT
            // delete the newly live cell's WAL in either `sweep_fast_bucket` or `collect_cell`.
            let cold_race = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_raw = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let race_cell = test_cell(144640);
            let race_wal = crate::testing::paths().wal(race_cell, 1, 0);
            bucket::create(&*fast_raw, &race_wal, vec![0xCC; 64]).await.unwrap();
            let racing_fast = Arc::new(AnyBucket::new(Arc::new(RaceOnFastList {
                fast: fast_raw.clone(),
                cold: cold_race.clone(),
                cell: race_cell,
                wal_prefix: race_cell.prefix(),
                fired: AtomicBool::new(false),
            })));
            let report_race = Collector::new()
                .fast_buckets(vec![("fast://race".to_owned(), racing_fast)])
                .exclusive_fast_buckets(true)
                .collect(&*cold_race, 32)
                .await
                .unwrap();
            assert_eq!(report_race.deleted, 0);
            assert!(
                bucket::head(&*fast_raw, &race_wal).await.unwrap().is_some(),
                "post-list head recheck must protect WAL of cell that became live concurrently"
            );

            // Also verify the #3064 race inside `collect_cell` on a headless cold prefix.
            let cold_race2 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_raw2 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let race_cell2 = test_cell(144641);
            let race_wal2 = crate::testing::paths().wal(race_cell2, 1, 0);
            bucket::create(&*cold_race2, &layout::legacy_hold(race_cell2, 1, 1), vec![1])
                .await
                .unwrap();
            bucket::create(&*fast_raw2, &race_wal2, vec![0xDD; 64]).await.unwrap();
            let racing_fast2 = Arc::new(AnyBucket::new(Arc::new(RaceOnFastList {
                fast: fast_raw2.clone(),
                cold: cold_race2.clone(),
                cell: race_cell2,
                wal_prefix: race_cell2.prefix(),
                fired: AtomicBool::new(false),
            })));
            let _ = Collector::new()
                .fast_buckets(vec![("fast://race2".to_owned(), racing_fast2)])
                .exclusive_fast_buckets(true)
                .collect_cell(&*cold_race2, race_cell2, 33)
                .await
                .unwrap();
            assert!(
                bucket::head(&*fast_raw2, &race_wal2).await.unwrap().is_some(),
                "collect_cell must recheck cold head after listing fast WAL on headless prefix"
            );

            // #3066: Hold-only headless prefix (empty `passed::list` `objects` map) is still
            // passable, so `dry_run_cell` reports its eligible fast WAL matching `collect_cell`.
            let cold_hold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_hold = Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(
                Arc::new(InMemory::new()),
                "",
            ))));
            let hold_cell = test_cell(144642);
            let hold_wal = crate::testing::paths().wal(hold_cell, 1, 0);
            bucket::create(&*cold_hold, &layout::legacy_hold(hold_cell, 1, 1), vec![1])
                .await
                .unwrap();
            bucket::create(&*fast_hold, &hold_wal, vec![0xEE; 56]).await.unwrap();
            let dry_hold = Collector::new()
                .fast_buckets(vec![("fast://hold".to_owned(), fast_hold.clone())])
                .exclusive_fast_buckets(true)
                .dry_run_cell(&*cold_hold, hold_cell)
                .await
                .unwrap();
            assert_eq!(dry_hold.fast_wal.len(), 1, "hold-only prefix dry run must list fast WAL");
            assert_eq!(dry_hold.fast_wal[0].1.key, hold_wal);
        });
    }

    /// Board 16165 / review 624 `#3940` / review 649 `#4056`, `#4057`, `#4058`, `#4068`:
    /// - Reclaims ONLY already-fenced orphaned shared WAL streams: deletes earlier segments
    ///   (`seg < max_seg`), compacts a fenced data tail (`CFW2 ... CFWX`) in-place to a 24-byte
    ///   `CFTX` fence, and NEVER deletes `CFTX` (so a late `append(offset=0)` still fails).
    /// - Never touches live streams or unfenced (open) streams (`#4057`).
    /// - Skips shared WAL when `scoped_to_own` or in a multi-bucket registry (`#4058`).
    /// - `dry_run_fast_bucket` previews the exact same reclaimable objects (`#4068`).
    #[cfg(feature = "full")]
    #[test]
    fn fast_bucket_sweep_deletes_orphaned_shared_wal_streams_and_keeps_live_ones() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_raw = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast = Arc::new(crate::any_bucket::AnyBucket::new(fast_raw.clone()));

            // Helper to synthesize a valid v2 CFWAL002 segment optionally terminated by CFWX.
            let make_v2_segment = |host: u64, stream: u64, seg: u64, fenced_epoch: Option<u64>| {
                let mut out = Vec::new();
                out.extend_from_slice(b"CFWAL002");
                out.extend_from_slice(&2u32.to_le_bytes());
                out.extend_from_slice(&host.to_le_bytes());
                out.extend_from_slice(&stream.to_le_bytes());
                out.extend_from_slice(&seg.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                // One CFWB batch with 1 entry of 16 bytes ciphertext + 16 bytes tag.
                out.extend_from_slice(b"CFWB");
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes()); // tenant
                out.extend_from_slice(&1u64.to_le_bytes()); // id
                out.extend_from_slice(&1u64.to_le_bytes()); // cell_epoch
                out.extend_from_slice(&1u32.to_le_bytes()); // key_gen
                out.extend_from_slice(&[0x11; 32]); // salt
                out.extend_from_slice(&16u32.to_le_bytes()); // ct_len
                out.extend_from_slice(&[0x22; 16]); // ct
                out.extend_from_slice(&[0x33; 16]); // tag
                if let Some(by_epoch) = fenced_epoch {
                    out.extend_from_slice(b"CFWX");
                    out.extend_from_slice(&0u64.to_le_bytes()); // tenant
                    out.extend_from_slice(&1u64.to_le_bytes()); // id
                    out.extend_from_slice(&by_epoch.to_le_bytes());
                    out.extend_from_slice(&1u32.to_le_bytes()); // key_gen
                    out.extend_from_slice(&[0x44; 16]); // tag
                }
                out
            };

            // Live cell pointing at incarnation 2, stream 1.
            let live_cell = test_cell(161650);
            crate::lifecycle::create(&*cold, live_cell, 1).await.unwrap();
            let writer = crate::Writer::open(cold.clone(), live_cell, 10, 1).await.unwrap();
            writer
                .activate_fast_wal(Some(layout::FastWal {
                    fsync: layout::Fsync::FastWal,
                    active: Some(layout::ActiveWal {
                        epoch: writer.epoch(),
                        bucket: "fast://zone0".into(),
                        shared: Some(layout::SharedWal {
                            host_incarnation: 2,
                            stream_epoch: 1,
                            start_seg: 0,
                            key: None,
                        }),
                    }),
                }))
                .await
                .unwrap();

            // Orphaned stream (1, 1): seg 0 rolled data + seg 1 fenced data (CFW2...CFWX).
            let old_seg0 = layout::shared_wal(1, 1, 0);
            let old_seg1 = layout::shared_wal(1, 1, 1);
            // Orphaned stream (1, 2): seg 0 data + seg 1 already CFTX.
            let old_cftx_seg0 = layout::shared_wal(1, 2, 0);
            let old_cftx_seg1 = layout::shared_wal(1, 2, 1);
            // Orphaned UNFENCED stream (3, 1): MUST NOT be deleted (`#4057`).
            let unfenced_seg0 = layout::shared_wal(3, 1, 0);
            // Live stream (2, 1): MUST NOT be deleted even if fenced.
            let live_seg0 = layout::shared_wal(2, 1, 0);

            bucket::create(&*fast_raw, &old_seg0, make_v2_segment(1, 1, 0, None)).await.unwrap();
            bucket::create(&*fast_raw, &old_seg1, make_v2_segment(1, 1, 1, Some(7))).await.unwrap();
            bucket::create(&*fast_raw, &old_cftx_seg0, make_v2_segment(1, 2, 0, None))
                .await
                .unwrap();
            bucket::create(&*fast_raw, &old_cftx_seg1, encode_shared_empty_fence(1, 9).to_vec())
                .await
                .unwrap();
            bucket::create(&*fast_raw, &unfenced_seg0, make_v2_segment(3, 1, 0, None))
                .await
                .unwrap();
            bucket::create(&*fast_raw, &live_seg0, make_v2_segment(2, 1, 0, Some(5)))
                .await
                .unwrap();

            // 1. Without `exclusive_fast_buckets`, nothing is reclaimed.
            let r0 = Collector::new()
                .fast_buckets(vec![("fast://zone0".into(), fast.clone())])
                .collect(&*cold, 1)
                .await
                .unwrap();
            assert_eq!(r0.deleted, 0);

            // 2. With `scoped_to_own = true`, shared WAL sweep is skipped (`#4058`).
            let scoped_r = Collector::new()
                .exclusive_fast_buckets(true)
                .sweep_fast_bucket(&*cold, true, Some(crate::identity::ROOT), "fast://az1", &*fast)
                .await
                .unwrap();
            assert_eq!(scoped_r.deleted, 0, "scoped_to_own sweep must skip shared WAL");

            // 3. `dry_run_fast_bucket` reports deleted earlier segments separately from 24-byte
            // `CFTX` tail compactions (`#4068`, `#4152`).
            let mut preview_deleted: Vec<String> = Vec::new();
            let mut preview_compacted: Vec<(String, u64)> = Vec::new();
            Collector::new()
                .exclusive_fast_buckets(true)
                .dry_run_fast_bucket(
                    &*cold,
                    false,
                    None,
                    "fast://zone0",
                    &*fast,
                    |dry| -> Result<(), ()> {
                        preview_deleted.extend(dry.fast_wal.iter().map(|(_, m)| m.key.clone()));
                        preview_compacted.extend(
                            dry.fast_wal_compacted.iter().map(|(_, m, ret)| (m.key.clone(), *ret)),
                        );
                        Ok(())
                    },
                )
                .await
                .unwrap()
                .unwrap();
            preview_deleted.sort();
            preview_compacted.sort();
            let mut expected_deleted = vec![old_seg0.clone(), old_cftx_seg0.clone()];
            expected_deleted.sort();
            let mut expected_compacted = vec![(old_seg1.clone(), 24), (unfenced_seg0.clone(), 24)];
            expected_compacted.sort();
            assert_eq!(
                preview_deleted, expected_deleted,
                "dry_run_fast_bucket must report deleted earlier segments distinctly"
            );
            assert_eq!(
                preview_compacted, expected_compacted,
                "dry_run_fast_bucket must report compacted tails distinctly with 24 retained bytes"
            );

            // 4. Real sweep deletes earlier segments, compacts fenced data tails to 24-byte CFTX,
            // non-destructively fences then compacts crash-then-delete open streams (`#4147`),
            // retains CFTX fences (`#4056`), and preserves live streams.
            let r1 = Collector::new()
                .fast_buckets(vec![("fast://zone0".into(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 2)
                .await
                .unwrap();
            assert_eq!(r1.deleted, 4, "expected 2 deleted + 2 compacted tails: {r1:?}");
            assert!(
                bucket::head(&*fast_raw, &old_seg0).await.unwrap().is_none(),
                "earlier segment of fenced stream (1,1) must be deleted"
            );
            let compacted = bucket::get(&*fast_raw, &old_seg1).await.unwrap().unwrap();
            assert_eq!(
                compacted.bytes.len(),
                24,
                "fenced data tail must be compacted in-place to 24-byte CFTX"
            );
            assert_eq!(&compacted.bytes[..4], b"CFTX");
            assert!(
                bucket::head(&*fast_raw, &old_cftx_seg0).await.unwrap().is_none(),
                "earlier segment of CFTX-fenced stream (1,2) must be deleted"
            );
            let retained = bucket::get(&*fast_raw, &old_cftx_seg1).await.unwrap().unwrap();
            assert_eq!(retained.bytes.len(), 24, "CFTX fence must be retained (`#4056`)");
            // Late writer's offset-0 append to the retained CFTX MUST still fail!
            assert!(
                matches!(
                    fast_raw.append(&old_cftx_seg1, 0, crate::Bytes::from_static(b"late")).await,
                    Err(bucket::Error::Precondition | bucket::Error::AlreadyExists)
                ),
                "retained CFTX must continue blocking late offset-0 appends"
            );
            // Crash-then-delete open stream (3,1) must be non-destructively fenced and compacted
            // to a retained 24-byte CFTX (`#4147`).
            let retired_open = bucket::get(&*fast_raw, &unfenced_seg0).await.unwrap().unwrap();
            assert_eq!(
                retired_open.bytes.len(),
                24,
                "unreferenced open stream must be fenced and compacted to 24-byte CFTX (`#4147`)"
            );
            assert_eq!(&retired_open.bytes[..4], b"CFTX");
            assert!(
                bucket::head(&*fast_raw, &live_seg0).await.unwrap().is_some(),
                "live stream must be preserved"
            );

            // 5. Second pass quiesces (0 deletions; retained CFTX objects are not re-reclaimed).
            let r2 = Collector::new()
                .fast_buckets(vec![("fast://zone0".into(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 3)
                .await
                .unwrap();
            assert_eq!(r2.deleted, 0, "second sweep must quiesce with retained CFTX fences");

            // 6. Multi-bucket registry skips shared WAL reclamation (`#4058`).
            let root_mem = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let member_mem = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            crate::identity::format(&*root_mem, &crate::identity::Details::default())
                .await
                .unwrap();
            let (_id2, reg) = crate::identity::add(
                &*root_mem,
                &crate::identity::Details::default(),
                &*member_mem,
                crate::identity::Details::default(),
            )
            .await
            .unwrap();
            assert_eq!(reg.buckets.len(), 2);
            let multi_seg0 = layout::shared_wal(9, 1, 0);
            let multi_seg1 = layout::shared_wal(9, 1, 1);
            bucket::create(&*fast_raw, &multi_seg0, make_v2_segment(9, 1, 0, None)).await.unwrap();
            bucket::create(&*fast_raw, &multi_seg1, encode_shared_empty_fence(9, 3).to_vec())
                .await
                .unwrap();
            let r_multi = Collector::new()
                .exclusive_fast_buckets(true)
                .sweep_fast_bucket(&*root_mem, false, None, "fast://az1", &*fast)
                .await
                .unwrap();
            assert_eq!(
                r_multi.deleted, 0,
                "multi-bucket registry must skip shared WAL sweep without full-registry scan"
            );
            assert!(bucket::head(&*fast_raw, &multi_seg0).await.unwrap().is_some());

            // 7. Truncated/malformed `CFWB` batch with a valid 40-byte `CFWAL002` header must NOT
            // be fenced or deleted (`#4216`), while a valid open orphan IS retired through the
            // production `Sweep::run_limited` (`Counted<AnyBucket>`) entry point (`#4214`, `#4215`).
            let trunc_seg0 = layout::shared_wal(11, 1, 0);
            let trunc_seg1 = layout::shared_wal(11, 1, 1);
            let mut truncated = make_v2_segment(11, 1, 1, None);
            truncated.truncate(truncated.len() - 5); // cuts inside the AEAD tag of the batch
            bucket::create(&*fast_raw, &trunc_seg0, make_v2_segment(11, 1, 0, None)).await.unwrap();
            bucket::create(&*fast_raw, &trunc_seg1, truncated.clone()).await.unwrap();

            let prod_open_seg0 = layout::shared_wal(12, 1, 0);
            let prod_open_seg1 = layout::shared_wal(12, 1, 1);
            bucket::create(&*fast_raw, &prod_open_seg0, make_v2_segment(12, 1, 0, None))
                .await
                .unwrap();
            bucket::create(&*fast_raw, &prod_open_seg1, make_v2_segment(12, 1, 1, None))
                .await
                .unwrap();

            let limits = crate::sweep::Limits {
                fast_buckets: vec![("fast://zone0".into(), fast.clone())],
                exclusive_fast_buckets: true,
                ..crate::sweep::Limits::default()
            };
            let swept = crate::sweep::Sweep {
                mode: crate::sweep::Mode::Delete,
                at_once: 2,
                lease: 0,
                slowest: 0,
                spawned: false,
            }
            .run_limited(&cold, Some(&cold), None, &limits, |_| {})
            .await;
            assert!(swept.complete(), "production Sweep must succeed: {swept:?}");
            // Truncated stream 11 must remain untouched (`#4216`).
            assert!(
                bucket::head(&*fast_raw, &trunc_seg0).await.unwrap().is_some(),
                "earlier segment of truncated stream must not be deleted (`#4216`)"
            );
            let trunc_after = bucket::get(&*fast_raw, &trunc_seg1).await.unwrap().unwrap();
            assert_eq!(
                trunc_after.bytes, truncated,
                "truncated tail must not be fenced or overwritten (`#4216`)"
            );
            // Valid open stream 12 must be retired via production `Sweep` (`Counted::append`, `#4214`).
            assert!(
                bucket::head(&*fast_raw, &prod_open_seg0).await.unwrap().is_none(),
                "production Sweep must delete earlier segment of valid open orphan (`#4214`)"
            );
            let prod_tail = bucket::get(&*fast_raw, &prod_open_seg1).await.unwrap().unwrap();
            assert_eq!(prod_tail.bytes.len(), 24);
            assert_eq!(&prod_tail.bytes[..4], b"CFTX");
        });
    }

    /// Board 16490: v3 shared streams (`CFWAL003`, every record MAC'd under the stream's key,
    /// which the collector lacks), swept by what already bars their hosts, never by a record of
    /// the collector's: a superseded stream (a newer stream epoch of its host listed) goes whole;
    /// its host's newest stream loses the segments before a fenced tail (`CFWX` at its end, or a
    /// v3 `CFTX`), the tail kept byte for byte; an unfenced newest stream, a stream a live cell
    /// names, and a malformed one stay. Nothing is written into a v3 stream, and the dry run
    /// previews the same deletions, compacting nothing. TLA+: specs/shared-fast-wal's `sweep*`.
    #[cfg(feature = "full")]
    #[test]
    fn fast_bucket_sweep_reclaims_v3_shared_streams_by_their_barriers() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast_raw = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast = Arc::new(crate::any_bucket::AnyBucket::new(fast_raw.clone()));

            /// How a synthesized v3 segment ends, after its one batch.
            #[derive(Clone, Copy)]
            enum End {
                Open,
                Rolled,
                Fenced(u64),
            }
            // A v3 segment as `local_cell::fast_wal_shared::v3` frames one, its MACs and
            // ciphertext arbitrary bytes: a 56-byte header, one batch of one entry, then `end`.
            let v3_segment = |host: u64, stream: u64, seg: u64, end: End| {
                let mut out = Vec::new();
                out.extend_from_slice(b"CFWAL003");
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&host.to_le_bytes());
                out.extend_from_slice(&stream.to_le_bytes());
                out.extend_from_slice(&seg.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&[0xAA; 16]); // MAC
                let rec_offset = out.len() as u64;
                out.extend_from_slice(b"CFWB");
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes()); // tenant
                out.extend_from_slice(&1u64.to_le_bytes()); // cell
                out.extend_from_slice(&1u64.to_le_bytes()); // cell epoch
                out.extend_from_slice(&(rec_offset + 8 + 52 + 16).to_le_bytes()); // offset
                out.extend_from_slice(&(36u32 + 16).to_le_bytes()); // length
                out.extend_from_slice(&[0x33; 16]); // AEAD tag
                out.extend_from_slice(&[0x55; 16]); // directory's MAC
                out.extend_from_slice(&1u32.to_le_bytes()); // DEK generation
                out.extend_from_slice(&[0x11; 32]); // salt
                out.extend_from_slice(&[0x22; 16]); // ciphertext
                match end {
                    End::Open => {}
                    End::Rolled => {
                        out.extend_from_slice(b"CFWS");
                        out.extend_from_slice(&(seg + 1).to_le_bytes());
                        out.extend_from_slice(&[0x66; 16]);
                    }
                    End::Fenced(by_epoch) => {
                        out.extend_from_slice(b"CFWX");
                        out.extend_from_slice(&0u64.to_le_bytes());
                        out.extend_from_slice(&1u64.to_le_bytes());
                        out.extend_from_slice(&by_epoch.to_le_bytes());
                        out.extend_from_slice(&[0x44; 16]);
                    }
                }
                out
            };
            let v3_cftx = |host: u64, stream: u64, by_epoch: u64| {
                let mut out = Vec::new();
                out.extend_from_slice(b"CFTX");
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&host.to_le_bytes());
                out.extend_from_slice(&stream.to_le_bytes());
                out.extend_from_slice(&by_epoch.to_le_bytes());
                out.extend_from_slice(&[0x77; 16]);
                out
            };

            // A live cell on stream (25, 1), which a newer stream of its host supersedes.
            let live_cell = test_cell(164900);
            crate::lifecycle::create(&*cold, live_cell, 1).await.unwrap();
            let writer = crate::Writer::open(cold.clone(), live_cell, 10, 1).await.unwrap();
            writer
                .activate_fast_wal(Some(layout::FastWal {
                    fsync: layout::Fsync::FastWal,
                    active: Some(layout::ActiveWal {
                        epoch: writer.epoch(),
                        bucket: "fast://zone0".into(),
                        shared: Some(layout::SharedWal {
                            host_incarnation: 25,
                            stream_epoch: 1,
                            start_seg: 0,
                            key: None,
                        }),
                    }),
                }))
                .await
                .unwrap();

            let objects = [
                // Superseded by (21, 2): goes whole, its tail open.
                (layout::shared_wal(21, 1, 0), v3_segment(21, 1, 0, End::Rolled)),
                (layout::shared_wal(21, 1, 1), v3_segment(21, 1, 1, End::Open)),
                // Host 21's newest, its tail fenced: seg 0 goes, the tail stays.
                (layout::shared_wal(21, 2, 0), v3_segment(21, 2, 0, End::Rolled)),
                (layout::shared_wal(21, 2, 1), v3_segment(21, 2, 1, End::Fenced(7))),
                // Host 22's newest, unfenced: stays.
                (layout::shared_wal(22, 1, 0), v3_segment(22, 1, 0, End::Rolled)),
                (layout::shared_wal(22, 1, 1), v3_segment(22, 1, 1, End::Open)),
                // Host 23's newest, rolled with no next segment: unfenced, stays.
                (layout::shared_wal(23, 1, 0), v3_segment(23, 1, 0, End::Rolled)),
                // Host 24's newest, its tail a v3 `CFTX`: seg 0 goes, the `CFTX` stays.
                (layout::shared_wal(24, 1, 0), v3_segment(24, 1, 0, End::Rolled)),
                (layout::shared_wal(24, 1, 1), v3_cftx(24, 1, 9)),
                // Host 25: (25, 1) superseded but named by the live cell, stays; (25, 2) its
                // newest, a lone fenced segment, nothing before it: stays.
                (layout::shared_wal(25, 1, 0), v3_segment(25, 1, 0, End::Open)),
                (layout::shared_wal(25, 2, 0), v3_segment(25, 2, 0, End::Fenced(3))),
                // Host 26: (26, 1) superseded, its tail malformed (cut inside its batch): stays.
                (layout::shared_wal(26, 1, 0), {
                    let mut cut = v3_segment(26, 1, 0, End::Open);
                    cut.truncate(cut.len() - 5);
                    cut
                }),
                (layout::shared_wal(26, 2, 0), v3_segment(26, 2, 0, End::Open)),
            ];
            for (key, bytes) in &objects {
                bucket::create(&*fast_raw, key, bytes.clone()).await.unwrap();
            }
            let gone = [
                layout::shared_wal(21, 1, 0),
                layout::shared_wal(21, 1, 1),
                layout::shared_wal(21, 2, 0),
                layout::shared_wal(24, 1, 0),
            ];

            let mut preview_deleted: Vec<String> = Vec::new();
            let mut preview_compacted = 0usize;
            Collector::new()
                .exclusive_fast_buckets(true)
                .dry_run_fast_bucket(
                    &*cold,
                    false,
                    None,
                    "fast://zone0",
                    &*fast,
                    |dry| -> Result<(), ()> {
                        preview_deleted.extend(dry.fast_wal.iter().map(|(_, m)| m.key.clone()));
                        preview_compacted += dry.fast_wal_compacted.len();
                        Ok(())
                    },
                )
                .await
                .unwrap()
                .unwrap();
            preview_deleted.sort();
            let mut expected = gone.to_vec();
            expected.sort();
            assert_eq!(preview_deleted, expected, "the dry run previews the v3 deletions");
            assert_eq!(preview_compacted, 0, "no v3 tail is compacted");

            let swept = Collector::new()
                .fast_buckets(vec![("fast://zone0".into(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 2)
                .await
                .unwrap();
            assert_eq!(swept.deleted, gone.len(), "{swept:?}");
            for (key, bytes) in &objects {
                let now = bucket::get(&*fast_raw, key).await.unwrap();
                if gone.contains(key) {
                    assert!(now.is_none(), "{key} must be swept");
                } else {
                    let now = now.unwrap_or_else(|| panic!("{key} must stay"));
                    assert_eq!(&now.bytes, bytes, "{key} must stay as it was: nothing written");
                }
            }
            let listed = bucket::list(&*fast_raw, layout::SHARED_WAL_HOSTS_PREFIX).await.unwrap();
            assert_eq!(listed.len(), objects.len() - gone.len(), "no object added: {listed:?}");

            let again = Collector::new()
                .fast_buckets(vec![("fast://zone0".into(), fast.clone())])
                .exclusive_fast_buckets(true)
                .collect(&*cold, 3)
                .await
                .unwrap();
            assert_eq!(again.deleted, 0, "a second sweep finds nothing more");
        });
    }

    /// cladefs: passes over cells of layout 39 (doc-33, Collector; board 16342): a pass acts on a
    /// cell's states only as it read them trusted, deletes nothing of a cell whose take is mid-way,
    /// recovers a cell to its newest state's end, and gathers a dead cell's fast WALs over every
    /// state of it before its states go. Each rule's test fails without it.
    mod epoch_states {
        use super::*;
        use crate::Rules;
        use crate::layout::{ActiveWal, Continued, EpochState, FastWal, Fsync};

        const CELL: CellId = layout::test_cell(1);

        /// A bucket over `objects` ratcheted to layout 39 (storage 6), whatever
        /// `CLADEFS_TEST_STORAGE` says: these are tests of its states (board 16382). Listing as a
        /// directory bucket does (doc-33, Keys; [`ObjectBucket::as_directory`]).
        fn ratcheted(objects: Arc<InMemory>) -> Arc<ObjectBucket> {
            let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            Arc::new(ObjectBucket::new(objects, "").with_ratchet(ratchet).as_directory())
        }

        /// What `run` gives under `rules`, every rule back on after.
        fn under<T>(rules: Rules, run: impl FnOnce() -> T) -> T {
            crate::set_rules(rules);
            let ran = run();
            crate::set_rules(Rules::ALL);
            ran
        }

        /// A claim of the cell by `holder`, a take's first step alone: its taker opens nothing, a
        /// take mid-way.
        async fn claim(bucket: &ObjectBucket, holder: u64) {
            let read = crate::head::read(bucket, CELL).await.unwrap();
            let taking = crate::head::Taking { holder, ..crate::head::Taking::default() };
            crate::head::take(bucket, CELL, read, &taking).await.unwrap();
        }

        /// The cell made and its writer open, which commits an extent, cuts version 0xa after it,
        /// then frees the extent and checkpoints past it: the writer, the version's segment and
        /// the extent, which the version alone needs.
        async fn versioned(bucket: &Arc<ObjectBucket>) -> (Writer<ObjectBucket>, u64, ExtentId) {
            lifecycle::create(&**bucket, CELL, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let extents = vec![(extent, b"held".to_vec())];
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            let cut = layout::NewVersion { id: 0xa, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
            let cutting = cutting
                .cut(cut, &mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(cutting).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            commit(&writer, Commit { tag: 3, frees: vec![extent], ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
            (writer, at, extent)
        }

        /// What the cell's state at segment `at` reads of `extent`, read by a reader of another
        /// host's, once sweeps ran until they did nothing more.
        async fn read_at(
            objects: Arc<InMemory>,
            at: u64,
            extent: ExtentId,
        ) -> Result<Vec<u8>, Error> {
            let reader = ratcheted(objects);
            sweep(&*reader).await?;
            let checkpoints = Checkpoints::new(&*reader, 0);
            let (state, _) = recovery::recover_at(&checkpoints, CELL, at).await?;
            let location = state.extents.get(&extent).cloned();
            let location = location.ok_or_else(|| Error::Lost(format!("{extent:?} of {CELL}")))?;
            crate::testing::read(&reader, extent, &location).await
        }

        /// What version 0xa reads, a take of its cell mid-way, the writer taken over having
        /// dropped it since, its state landed, never counted: the taker carries the version.
        async fn read_past_a_late_drop() -> Result<Vec<u8>, Error> {
            let objects = Arc::new(InMemory::new());
            let bucket = ratcheted(objects.clone());
            let (writer, at, extent) = versioned(&bucket).await;
            claim(&bucket, 11).await;
            let dropped = writer.drop_versions(&BTreeSet::from([0xa])).await;
            assert_eq!(dropped, Err(Error::Fenced));
            read_at(objects, at, extent).await
        }

        /// Rule `states_trusted`: a pass deletes nothing of a cell whose take is mid-way, the
        /// record's epoch past its newest state's. Without it, the pass goes by that state, a late
        /// drop never counted, and deletes what the version its taker carries reads.
        #[test]
        fn passes_delete_nothing_of_a_cell_mid_take() {
            let reads = |rules| under(rules, || block_on(read_past_a_late_drop()));
            assert_eq!(reads(Rules::ALL), Ok(b"held".to_vec()));
            let read = reads(Rules { states_trusted: false, ..Rules::ALL });
            assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
        }

        /// What version 0xa reads, a take of its cell landing as the first pass read the record,
        /// before it read the states, and a late drop of the version by the writer taken over
        /// after it.
        async fn read_past_a_take_as_a_pass_reads() -> Result<Vec<u8>, Error> {
            let objects = Arc::new(InMemory::new());
            let bucket = ratcheted(objects.clone());
            let (writer, at, extent) = versioned(&bucket).await;
            let (late, raced, once) = (Arc::new(writer), bucket.clone(), AtomicBool::new(false));
            fail::cfg_callback("states::record_read", move || {
                if once.swap(true, Ordering::SeqCst) {
                    return;
                }
                let (late, bucket) = (late.clone(), raced.clone());
                std::thread::spawn(move || {
                    block_on(async {
                        claim(&bucket, 11).await;
                        let dropped = late.drop_versions(&BTreeSet::from([0xa])).await;
                        assert_eq!(dropped, Err(Error::Fenced));
                    })
                })
                .join()
                .unwrap();
            })
            .unwrap();
            let read = read_at(objects, at, extent).await;
            fail::remove("states::record_read");
            read
        }

        /// Rule `collector_reread`: a pass reads the record again after the states, a live GET,
        /// and gives up on the cell if it changed. Without it, a take landing between, then a late
        /// drop of the writer taken over, read as the cell's: the pass deletes what the version
        /// its taker carries reads.
        #[test]
        fn passes_read_the_record_again_after_the_states() {
            let reads = |rules| under(rules, || block_on(read_past_a_take_as_a_pass_reads()));
            assert_eq!(reads(Rules::ALL), Ok(b"held".to_vec()));
            let read = reads(Rules { collector_reread: false, ..Rules::ALL });
            assert!(matches!(read, Err(Error::Lost(_))), "{read:?}");
        }

        /// What the cell reads of an extent its writer committed and checkpointed, then sealed
        /// again in a segment landed past its state's end, never acknowledged: a segment that ends
        /// a commit and begins the next, which never ends, so that no take counts it.
        async fn read_past_a_relocation_never_counted() -> Result<Vec<u8>, Error> {
            let objects = Arc::new(InMemory::new());
            let bucket = ratcheted(objects.clone());
            lifecycle::create(&*bucket, CELL, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let extents = vec![(extent, b"held".to_vec())];
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
            let extents = vec![(extent, b"moved".to_vec())];
            let relocating = SegmentBuilder::from(Commit { tag: 2, extents, ..Commit::default() });
            let mut relocating = relocating.close(&mut writer.chain());
            relocating.footer.contents.continued = Some(Continued { commit: 3, extents: vec![] });
            let segment = writer
                .add_segment(relocating.frame_as(writer.keys().encrypting(), writer.framing()))
                .unwrap();
            writer.upload(segment).await.unwrap();
            let reader = ratcheted(objects);
            sweep(&*reader).await?;
            let recovered = recovery::recover(&*reader, CELL, None).await?;
            let location = recovered.state.extents.get(&extent).cloned();
            let location = location.ok_or_else(|| Error::Lost(format!("{extent:?} of {CELL}")))?;
            crate::testing::read(&reader, extent, &location).await
        }

        /// Rule `collector_to_state_end`: a pass recovers a live cell to its newest state's end.
        /// Without it, it takes a segment landed past it, never acknowledged, sealing an extent
        /// again, for the cell's, and deletes the segment the cell still reads the extent from
        /// (specs/bucket's NoCollectorToStateEnd).
        #[test]
        fn passes_recover_cells_to_their_newest_states_end() {
            let reads = |rules| under(rules, || block_on(read_past_a_relocation_never_counted()));
            assert_eq!(reads(Rules::ALL), Ok(b"held".to_vec()));
            let read = reads(Rules { collector_to_state_end: false, ..Rules::ALL });
            assert!(read.is_err(), "{read:?}");
        }

        /// Whether an extent of its own of the cell's writer of epoch 1 is there, past its end,
        /// once sweeps ran, a take mid-way: the first taker's state landed, naming its own fast
        /// WAL, a second claim superseding it before its open, whose replay of epoch 1's WAL reads
        /// the extent.
        async fn kept_past_a_superseded_taker() -> bool {
            let bucket = ratcheted(Arc::new(InMemory::new()));
            lifecycle::create(&*bucket, CELL, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
            commit(&writer, Commit { tag: 1, ..Commit::default() }).await;
            writer.checkpoint().await.unwrap();
            let end = writer.chain().next_segment();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let large = writer.paths().extent(CELL, writer.epoch(), end, extent);
            let bytes = layout::with_footer(b"large", &(), crate::testing::encrypting(CELL));
            bucket::create(&*bucket, &large, bytes).await.unwrap();
            claim(&bucket, 11).await;
            let mut state =
                EpochState::of(&crate::head::get(&*bucket, CELL).await.unwrap().unwrap(), 2, 0);
            let active = ActiveWal { epoch: 2, bucket: "fast://zone".to_owned(), shared: None };
            state.fast_wal = Some(FastWal { fsync: Fsync::FastWal, active: Some(active) });
            crate::states::create(&*bucket, CELL, &state).await.unwrap();
            claim(&bucket, 12).await;
            crate::testing::collect_until_quiet(&*bucket).await.unwrap();
            bucket::get(&*bucket, &large).await.unwrap().is_some()
        }

        /// Rule `trusted_cleanup`: nothing of a cell is cleaned up mid-take, where the newest
        /// state may be a superseded taker's, naming its own WAL (FastWal.tla's `GcCold`). A pass
        /// stops whole mid-take by rule `states_trusted`; without that one, this one keeps the
        /// cell's extents of their own, which a pass without either deletes.
        #[test]
        fn passes_mid_take_keep_extents_of_their_own() {
            let kept = |rules| under(rules, || block_on(kept_past_a_superseded_taker()));
            assert!(kept(Rules::ALL));
            let untrusting = Rules { states_trusted: false, ..Rules::ALL };
            assert!(kept(untrusting));
            assert!(!kept(Rules { trusted_cleanup: false, ..untrusting }));
        }

        /// A deleted cell's fast WAL objects are found by every state of it, a state after the
        /// one that activated it naming none: its pass reaches the bucket an earlier state names,
        /// deletes its WAL there, then the states, and the cell whole.
        #[test]
        fn dead_cells_fast_wals_are_found_by_every_state() {
            use crate::any_bucket::AnyBucket;
            block_on(async {
                let cold = ratcheted(Arc::new(InMemory::new()));
                let zone = Arc::new(AnyBucket::new(ratcheted(Arc::new(InMemory::new()))));
                lifecycle::create(&*cold, CELL, 0).await.unwrap();
                let writer = Writer::open(cold.clone(), CELL, 10, 0).await.unwrap();
                let active = ActiveWal { epoch: 1, bucket: "fast://zone".to_owned(), shared: None };
                let fast_wal = FastWal { fsync: Fsync::FastWal, active: Some(active) };
                writer.activate_fast_wal(Some(fast_wal)).await.unwrap();
                let wal = crate::testing::paths().wal(CELL, 1, 0);
                bucket::create(&*zone, &wal, vec![0xbb; 36]).await.unwrap();
                // A late state of its writer's, its active WAL cleared.
                let head = crate::head::get(&*cold, CELL).await.unwrap().unwrap();
                let (epoch, n) = head.state.unwrap();
                let mut late = EpochState::of(&head, epoch, n + 1);
                late.fast_wal = None;
                crate::states::create(&*cold, CELL, &late).await.unwrap();
                lifecycle::delete(&*cold, CELL, 20, u64::MAX).await.unwrap();
                let opener: FastWalOpener = {
                    let zone = zone.clone();
                    Arc::new(move |url: &str| {
                        let (zone, url) = (zone.clone(), url.to_owned());
                        Box::pin(async move {
                            match url == "fast://zone" {
                                true => Ok(zone),
                                false => Err(format!("unknown fast bucket {url}")),
                            }
                        })
                    })
                };
                let collector =
                    Collector::new().fast_wal_opener(opener).exclusive_fast_buckets(true);
                collector.collect_cell(&*cold, CELL, 11).await.unwrap();
                assert!(bucket::get(&*zone, &wal).await.unwrap().is_none(), "its WAL left");
                let states = crate::testing::states(&*cold, CELL).await;
                assert_eq!(states, Vec::new(), "its states left");
            });
        }
    }

    /// Board 16472: `Collector::collect_with_left` must count cells that returned `Error::Left`
    /// (such as a cell whose collector lease is held by another pass) so `collect_until_quiet`
    /// never mistakes a skipped busy cell for a quiet bucket.
    #[test]
    fn collect_with_left_counts_left_cells() {
        block_on(async {
            let bucket = memory_bucket();
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let holder = Collector::new().holding(Holding { lease: 60_000, since: None });
            let taken = holder.take(&*bucket, cell, 1, None).await.unwrap().unwrap();

            let mut other = Collector::new();
            let (report, left) = other.collect_with_left(&*bucket, 2).await.unwrap();
            assert_eq!(report.deleted, 0);
            assert_eq!(left, 1, "held cell must be counted in left");

            holder.release(&*bucket, cell, &taken, PassEnd::Failed).await.unwrap();
            let (_report, left) = other.collect_with_left(&*bucket, 3).await.unwrap();
            assert_eq!(left, 0, "released cell must not be counted in left");
        });
    }
}
