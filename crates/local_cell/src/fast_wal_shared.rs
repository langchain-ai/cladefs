// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-shared multi-cell fast WAL group commit (`fast wal` v2, `bucket layout` v38, `storage` v5;
//! `fast wal` v3, `bucket layout` v39, `storage` v6: [`v3`], every record authenticated under the
//! stream's key).
//!
//! Multiplexes durable commits from all active fast-WAL cells on a compute host into a single
//! sequential appendable stream `hosts/<host_incarnation>/wal/<stream_epoch>/<segment>` so N
//! concurrent VMs amortize S3 Express One Zone's per-request fee (`$1.13 / 1M` appends) into one
//! `AppendObject` call per adaptive group-commit cycle while preserving strict per-cell DEK
//! encryption (`doc-16`) and independent per-cell takeover recovery (`doc-29`).

use crate::fast_wal::{
    AdaptiveBatcher, FENCE_REFUSALS, FastWalCommit, FastWalSink, MAX_BATCH_BYTES,
    MAX_BATCH_COMMITS, MAX_RECORD_PAYLOAD, MAX_RECOVERY_WAL_OBJECT_BYTES, StagedCommit,
    StagedLargeData, put_large,
};
use crate::hot_budget::{Holding, HotBudget};
use crate::upload::{Clock, Failure};
use bucket_cell::any_bucket::AnyBucket;
use bucket_cell::bucket::{self, Bucket, ByteRange, PutMode};
use bucket_cell::fetch::{Budget, Priority};
use bucket_cell::keys::Ring;
use bucket_cell::layout::{self, CellId, Fsync, SharedWal, SharedWalKey};
use bucket_cell::{Bytes, Writer, rules};
use futures::StreamExt as _;
use futures::future::{BoxFuture, FutureExt as _};
use futures::stream::FuturesUnordered;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use storage_device::ExtentId;

pub(crate) mod v3;

/// Format version written in `CFWAL002` shared headers and tombstones.
pub const FORMAT_V2: u32 = 2;

/// Magic bytes starting every host-shared v2 fast WAL segment header.
pub const SHARED_HEADER_MAGIC: [u8; 8] = *b"CFWAL002";

/// Exact byte length of a v2 host-shared fast WAL segment header:
/// `magic(8) + version(4) + host_incarnation(8) + stream_epoch(8) + segment(8) + flags(4)`.
pub const SHARED_HEADER_LEN: usize = 40;

/// The magic and length of a v3 host-shared segment's header, what a host writes for the cells of
/// buckets at storage 6 (doc-33, Fast WAL v3: Gating).
pub use v3::{HEADER_LEN as SHARED_V3_HEADER_LEN, HEADER_MAGIC as SHARED_V3_HEADER_MAGIC};

/// Exact byte length of a v2 host-shared tombstone (`0 < 24 < SHARED_HEADER_LEN`, permanently
/// blocking delayed writer appends at offset 0 or `>= SHARED_HEADER_LEN`):
/// `magic(4) + version(4) + host_incarnation(8) + value(8)`.
pub const SHARED_TOMBSTONE_LEN: usize = 24;

/// Maximum per-cell sub-records packed into a single `CFWB` shared batch record.
pub const MAX_SHARED_BATCH_ENTRIES: usize = 256;

/// Reserve bytes below `MAX_RECOVERY_WAL_OBJECT_BYTES` so every appended segment still has room
/// for its header and a terminal `CFWS` roll or `CFWX` fence without ever exceeding the takeover
/// recovery size limit (Hotbed review 624 #3938): v2's 40-byte header and 36-byte roll or 48-byte
/// fence, v3's 56-byte header and 28-byte roll or 44-byte fence.
const SHARED_SEGMENT_OVERHEAD: u64 = 128;
const _: () = assert!(SHARED_HEADER_LEN + 48 <= SHARED_SEGMENT_OVERHEAD as usize);
const _: () = assert!(v3::HEADER_LEN + v3::FENCE_LEN <= SHARED_SEGMENT_OVERHEAD as usize);
const _: () = assert!(v3::ROLLED_LEN <= v3::FENCE_LEN);

const SHARED_BATCH_MAGIC: [u8; 4] = *b"CFWB";
const SHARED_ROLLED_MAGIC: [u8; 4] = *b"CFWS";
const SHARED_FENCE_MAGIC: [u8; 4] = *b"CFWX";
const SHARED_EMPTY_FENCE_MAGIC: [u8; 4] = *b"CFTX";
const SHARED_ROLLED_TOMBSTONE_MAGIC: [u8; 4] = *b"CFTT";

/// Decoded 40-byte v2 host-shared fast WAL segment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedWalHeader {
    pub host_incarnation: u64,
    pub stream_epoch: u64,
    pub segment: u64,
}

/// Decoded 24-byte v2 host-shared fast WAL tombstone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedTombstone {
    /// Segment did not exist at takeover; fenced at offset 0 by a taker at `by_epoch`.
    EmptyFence { host_incarnation: u64, by_epoch: u64 },
    /// Rolled shared segment reclaimed after every referenced cell's cold head caught up.
    Rolled { host_incarnation: u64, segment: u64 },
}

/// Decoded summary of a v2 host-shared segment filtered for one target `(cell, epoch)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSharedSegment {
    pub header: SharedWalHeader,
    pub commits: Vec<FastWalCommit>,
    pub ended_by_roll: bool,
    pub ended_by_fence: bool,
}

impl SharedWalHeader {
    /// The key of the segment it names.
    pub fn key(&self) -> String {
        layout::shared_wal(self.host_incarnation, self.stream_epoch, self.segment)
    }
}

/// One cell's unencrypted commits ready to be sealed into a shared `CFWB` batch record.
pub(crate) struct SharedBatchInput<'a> {
    pub(crate) cell: CellId,
    pub(crate) cell_epoch: u64,
    pub(crate) keys: &'a Ring,
    pub(crate) salt: extent_keys::Salt,
    pub(crate) commits: &'a [FastWalCommit],
}

/// Structural inspection of a shared WAL segment for `Precondition` reconciliation (`#3937`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SegmentInspection {
    pub batch_count: u32,
    pub ended_by_roll: bool,
    pub ended_by_fence: bool,
    pub matches_at_offset: bool,
}

/// Whether `payload` lies at `start_offset` of `bytes`: an offset past `usize` is past `bytes`.
fn lies_at(bytes: &[u8], start_offset: u64, payload: &[u8]) -> bool {
    // An offset past `usize` is past `bytes`: the payload doesn't lie there.
    usize::try_from(start_offset)
        .ok()
        .and_then(|start| start.checked_add(payload.len()).map(|end| (start, end)))
        .and_then(|(start, end)| bytes.get(start..end))
        .is_some_and(|slice| slice == payload)
}

/// cladefs: the format of a host's shared streams (doc-33, board 16189): `fast wal` v2 for cells of
/// buckets whose `storage` ratchet is at 5, v3, authenticated under each stream's key, for those at
/// 6 or later. A host runs a hub of each, each its own incarnation's streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVersion {
    V2,
    V3,
}

impl StreamVersion {
    /// The version a cell of a bucket whose `storage` ratchet is at `storage` names its stream of:
    /// none below 5, which names none.
    pub fn for_storage(storage: u32) -> Option<Self> {
        if storage >= bucket_cell::layout::STORAGE_EPOCH_STATES {
            Some(Self::V3)
        } else if storage >= bucket_cell::layout::STORAGE_SHARED_FAST_WAL {
            Some(Self::V2)
        } else {
            None
        }
    }
}

/// cladefs: how one stream's records are written and read: by `fast wal` v2's wire, or by v3's
/// under the stream's key K ([`v3::StreamKey`]).
#[derive(Clone, Debug)]
pub(crate) enum StreamCodec {
    V2,
    V3(Arc<v3::StreamKey>),
}

impl StreamCodec {
    /// A new stream's codec: of v3, under a key drawn for it.
    fn new(version: StreamVersion) -> Self {
        match version {
            StreamVersion::V2 => Self::V2,
            StreamVersion::V3 => Self::V3(Arc::new(v3::StreamKey::random())),
        }
    }

    /// The stream's key as the cell whose keys `keys` are names it in its state: of v3, K wrapped
    /// under its encrypting DEK; of v2, none.
    fn key_for(&self, keys: &Ring) -> Result<Option<SharedWalKey>, bucket_cell::Error> {
        match self {
            Self::V2 => Ok(None),
            Self::V3(key) => key.wrap(keys).map(Some),
        }
    }

    /// The codec of the stream `shared` names, as `cell`'s state names it: v3, its key unwrapped
    /// under the cell's DEK, if it names a key; else v2.
    pub(crate) fn of(
        shared: &SharedWal,
        cell: CellId,
        keys: &Ring,
    ) -> Result<Self, bucket_cell::Error> {
        match &shared.key {
            Some(key) => Ok(Self::V3(Arc::new(v3::StreamKey::unwrap(key, cell, keys)?))),
            None => Ok(Self::V2),
        }
    }

    pub(crate) fn header_len(&self) -> usize {
        match self {
            Self::V2 => SHARED_HEADER_LEN,
            Self::V3(_) => v3::HEADER_LEN,
        }
    }

    pub(crate) fn tombstone_len(&self) -> usize {
        match self {
            Self::V2 => SHARED_TOMBSTONE_LEN,
            Self::V3(_) => v3::TOMBSTONE_LEN,
        }
    }

    /// The tombstone `tombstone` of segment `segment` of stream `stream_epoch`.
    pub(crate) fn encode_tombstone(
        &self,
        tombstone: SharedTombstone,
        stream_epoch: u64,
        segment: u64,
    ) -> Vec<u8> {
        match self {
            Self::V2 => wire::encode_shared_tombstone(tombstone).to_vec(),
            Self::V3(key) => v3::encode_tombstone(tombstone, stream_epoch, segment, key).to_vec(),
        }
    }

    /// The tombstone `bytes` hold, of the segment `at` names, if they are a tombstone's length
    /// (shorter than a header, which no segment is): none else.
    pub(crate) fn as_tombstone(
        &self,
        bytes: &[u8],
        at: &SharedWalHeader,
    ) -> Option<Result<SharedTombstone, bucket_cell::Error>> {
        (bytes.len() == self.tombstone_len()).then(|| self.decode_tombstone(bytes, at))
    }

    /// The tombstone `bytes` hold, of the segment `at` names.
    pub(crate) fn decode_tombstone(
        &self,
        bytes: &[u8],
        at: &SharedWalHeader,
    ) -> Result<SharedTombstone, bucket_cell::Error> {
        match self {
            Self::V2 => wire::decode_shared_tombstone(bytes, at.host_incarnation, at.segment),
            Self::V3(key) => v3::decode_tombstone(bytes, at, key),
        }
    }

    /// The segment `bytes` hold, of the segment `at` names, its commits of `target` decrypted
    /// under `target_keys`: read by the format its header's magic says, which must be this
    /// stream's (a stream named with a key is v3's, and no v2 segment is read for one).
    pub(crate) fn decode_segment(
        &self,
        bytes: &[u8],
        at: &SharedWalHeader,
        target: (CellId, u64),
        target_keys: &Ring,
    ) -> Result<DecodedSharedSegment, bucket_cell::Error> {
        let magic = bytes.get(..8);
        match self {
            Self::V2 if magic == Some(&SHARED_HEADER_MAGIC[..]) => wire::decode_shared_segment(
                bytes,
                at.host_incarnation,
                at.stream_epoch,
                at.segment,
                target.0,
                target.1,
                target_keys,
            ),
            Self::V3(key) if magic == Some(&v3::HEADER_MAGIC[..]) => {
                v3::decode_segment(bytes, at, target, target_keys, key)
            }
            _ => Err(bucket_cell::Error::Corrupt(format!(
                "shared fast WAL segment {at:?} begins {magic:?}, not a {} header",
                match self {
                    Self::V2 => "v2",
                    Self::V3(_) => "v3",
                }
            ))),
        }
    }

    /// The segment `bytes` hold, of the segment `at` names, walked by a writer reconciling a
    /// refused append: its records' framing (of v3, their MACs) checked, no entry decrypted, and
    /// whether `expected_payload` lies at `start_offset`.
    pub(crate) fn inspect_segment(
        &self,
        bytes: &[u8],
        at: &SharedWalHeader,
        start_offset: u64,
        expected_payload: &[u8],
    ) -> Result<SegmentInspection, bucket_cell::Error> {
        match self {
            Self::V2 => wire::inspect_shared_segment(bytes, at, start_offset, expected_payload),
            Self::V3(key) => v3::inspect_segment(bytes, at, start_offset, expected_payload, key),
        }
    }

    /// The exact length [`Self::encode_batch`] gives a batch whose entries' commits serialize to
    /// `payload_lens` bytes, its header before it when `include_header` (`#3938`).
    pub(crate) fn batch_len(&self, include_header: bool, payload_lens: &[u64]) -> Option<u64> {
        match self {
            Self::V2 => wire::shared_batch_encoded_len(include_header, payload_lens),
            Self::V3(_) => v3::batch_len(include_header, payload_lens),
        }
    }

    /// A batch record at `start_offset` of the segment `header` names, its header before it when
    /// `start_offset` is 0.
    pub(crate) fn encode_batch(
        &self,
        header: &SharedWalHeader,
        start_offset: u64,
        entries: &[SharedBatchInput<'_>],
    ) -> Result<Vec<u8>, bucket_cell::Error> {
        match self {
            Self::V2 => wire::encode_shared_batch(header, start_offset, entries),
            Self::V3(key) => v3::encode_batch(header, start_offset, entries, key),
        }
    }

    /// The marker at `offset` ending the segment `header` names, rolled to the next.
    pub(crate) fn encode_rolled(
        &self,
        header: &SharedWalHeader,
        offset: u64,
    ) -> Result<Vec<u8>, bucket_cell::Error> {
        match self {
            Self::V2 => wire::encode_shared_rolled(header),
            Self::V3(key) => v3::encode_rolled(header, offset, key),
        }
    }

    /// The fence at `offset` of the segment `header` names, by `by_cell`'s taker at `by_epoch`.
    pub(crate) fn encode_fence(
        &self,
        header: &SharedWalHeader,
        offset: u64,
        (by_cell, by_epoch): (CellId, u64),
        keys: &Ring,
    ) -> Result<Vec<u8>, bucket_cell::Error> {
        match self {
            Self::V2 => wire::encode_shared_fence(header, offset, by_cell, by_epoch, keys),
            Self::V3(key) => Ok(v3::encode_fence(header, offset, by_cell, by_epoch, key)),
        }
    }
}

/// Type-erased per-cell cold-bucket backend for `StagedLargeExtent` uploads (`largeBeforeWal`),
/// authoritative cold-head reclamation checks (board 16164, review 624 #3941), and post-fence
/// stream re-activation (board 16170).
pub trait SharedLargeUploader: Send + Sync + 'static {
    /// cladefs: the keys of its cell's epochs (doc-33, Keys), its large extents' among them.
    fn paths(&self) -> layout::Paths;

    fn upload_large(
        &self,
        uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
    ) -> BoxFuture<'static, Result<(), Failure>>;

    /// Queries the cell's authoritative cold head to determine whether this cell no longer needs
    /// `(host_incarnation, stream_epoch)` (deleted, removed, or `head.fast_wal.active` moved away
    /// after takeover/reactivation). Used when the cell's local sink has stopped or failed.
    fn cold_released_segment(
        &self,
        _host_incarnation: u64,
        _stream_epoch: u64,
        _max_commit_epoch: u64,
    ) -> BoxFuture<'static, Result<bool, Failure>> {
        async { Ok(false) }.boxed()
    }

    /// Swaps this cell's cold `head.fast_wal.active.shared` to `target` once all commits written to
    /// the previous shared stream have been acknowledged in the cold head (board 16170).
    /// Returns `Ok(true)` if activated, `Ok(false)` if this backend does not support reactivation,
    /// or `Err(Failure)` on fence/deletion/error.
    fn reactivate_shared_stream(
        &self,
        _target: SharedWal,
    ) -> BoxFuture<'static, Result<bool, Failure>> {
        async { Ok(false) }.boxed()
    }

    /// Optional upload [`Budget`] for charging bounded conflict-reconciliation reads (`#4063`).
    fn upload_budget(&self) -> Option<Arc<Budget>> {
        None
    }

    /// Returns `true` if the backing cold [`Writer`] is permanently stopped (so retrying
    /// reactivation would only return the cached terminal error, `#4075`).
    fn is_writer_stopped(&self) -> bool {
        false
    }
}

/// Wraps an `Arc<Writer<C>>` and its cold bucket to upload large extents, verify cold-head
/// release of retired/rolled shared segments, and re-activate surviving cells onto a new shared
/// stream after a fence.
pub struct WriterLargeUploader<C: Bucket> {
    pub writer: Arc<Writer<C>>,
    pub cold_bucket: Arc<C>,
    pub fsync: Fsync,
    pub fast_wal_bucket_url: String,
}

impl<C: Bucket> WriterLargeUploader<C> {
    pub fn new(
        writer: Arc<Writer<C>>,
        cold_bucket: Arc<C>,
        fsync: Fsync,
        fast_wal_bucket_url: String,
    ) -> Self {
        Self { writer, cold_bucket, fsync, fast_wal_bucket_url }
    }
}

impl<C: Bucket> SharedLargeUploader for WriterLargeUploader<C> {
    fn paths(&self) -> layout::Paths {
        self.writer.paths()
    }

    fn upload_large(
        &self,
        uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
    ) -> BoxFuture<'static, Result<(), Failure>> {
        let writer = self.writer.clone();
        async move { put_large(&writer, uploads).await }.boxed()
    }

    fn cold_released_segment(
        &self,
        host_incarnation: u64,
        stream_epoch: u64,
        _max_commit_epoch: u64,
    ) -> BoxFuture<'static, Result<bool, Failure>> {
        let cold_bucket = self.cold_bucket.clone();
        let cell = self.writer.cell();
        let wal_epoch = self.writer.epoch();
        async move {
            // The cell's head as a reader acting on its states reads it (doc-33, Trusting a
            // state): of 38 a head object, of 39 a taking record with its newest state, which raw
            // `Head::decode` refuses. While a take is mid-way, a superseded writer's late state
            // may be the newest, naming another WAL: nothing is released then (rule
            // `trusted_cleanup`, as `fast_wal::sweep_superseded`), asked again later.
            let head = bucket_cell::states::trusted(&*cold_bucket, cell)
                .await
                .map_err(|err| Failure::msg(format!("reading cold head for {cell}: {err}")))?;
            let Some(head) = head else { return Ok(true) };
            if rules().trusted_cleanup && !head.trusted() {
                return Ok(false);
            }
            if head.deleted() {
                return Ok(true);
            }
            let still_pointing =
                head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()).is_some_and(|a| {
                    a.epoch == wal_epoch
                        && a.shared.is_some_and(|s| {
                            s.host_incarnation == host_incarnation && s.stream_epoch == stream_epoch
                        })
                });
            Ok(!still_pointing)
        }
        .boxed()
    }

    fn reactivate_shared_stream(
        &self,
        target: SharedWal,
    ) -> BoxFuture<'static, Result<bool, Failure>> {
        let writer = self.writer.clone();
        let fsync = self.fsync;
        let bucket_url = self.fast_wal_bucket_url.clone();
        async move {
            let fw = layout::FastWal {
                fsync,
                active: Some(layout::ActiveWal {
                    epoch: writer.epoch(),
                    bucket: bucket_url,
                    shared: Some(target),
                }),
            };
            writer.activate_fast_wal(Some(fw)).await.map_err(Failure::from)?;
            Ok(true)
        }
        .boxed()
    }

    fn upload_budget(&self) -> Option<Arc<Budget>> {
        Some(self.writer.budget().clone())
    }

    fn is_writer_stopped(&self) -> bool {
        self.writer.stopped().is_some()
    }
}

/// Untrusted wire encoding and decoding for v2 host-shared fast WAL objects.
/// Enforces `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]` per AGENTS.md.
pub(crate) mod wire {
    #![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

    use super::{
        DecodedSharedSegment, FORMAT_V2, MAX_SHARED_BATCH_ENTRIES, SHARED_BATCH_MAGIC,
        SHARED_EMPTY_FENCE_MAGIC, SHARED_FENCE_MAGIC, SHARED_HEADER_LEN, SHARED_HEADER_MAGIC,
        SHARED_ROLLED_MAGIC, SHARED_ROLLED_TOMBSTONE_MAGIC, SHARED_TOMBSTONE_LEN,
        SegmentInspection, SharedBatchInput, SharedTombstone, SharedWalHeader,
    };
    use crate::fast_wal::{FORMAT, FastWalCommit, MAX_RECORD_PAYLOAD};
    use crate::untrusted::Cursor;
    use bincode::Options as _;
    use bucket_cell::Error;
    use bucket_cell::keys::Ring;
    use bucket_cell::layout::CellId;
    use extent_frame::Keys as _;
    use extent_keys::{Aead, KeyId, Salt, TAG_LEN};

    pub(crate) fn encode_shared_header(header: &SharedWalHeader) -> [u8; SHARED_HEADER_LEN] {
        let mut out = Vec::with_capacity(SHARED_HEADER_LEN);
        out.extend_from_slice(&SHARED_HEADER_MAGIC);
        out.extend_from_slice(&FORMAT_V2.to_le_bytes());
        out.extend_from_slice(&header.host_incarnation.to_le_bytes());
        out.extend_from_slice(&header.stream_epoch.to_le_bytes());
        out.extend_from_slice(&header.segment.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.try_into().expect("shared fast WAL header is exactly SHARED_HEADER_LEN bytes")
    }

    pub(crate) fn decode_shared_header(
        bytes: &[u8],
        expected_host: u64,
        expected_stream: u64,
        expected_seg: u64,
    ) -> Result<SharedWalHeader, Error> {
        let mut cursor = Cursor::new(bytes);
        let raw = cursor
            .array::<SHARED_HEADER_LEN>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL shorter than header".into()))?;
        let mut hdr = Cursor::new(&raw);
        let magic = hdr
            .array::<8>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL header magic".into()))?;
        if magic != SHARED_HEADER_MAGIC {
            return Err(Error::Corrupt("shared fast WAL bad header magic".into()));
        }
        let version =
            hdr.u32().ok_or_else(|| Error::Corrupt("shared fast WAL header version".into()))?;
        FORMAT
            .check(version)
            .map_err(|err| Error::Corrupt(format!("shared fast WAL header: {err}")))?;
        if version != FORMAT_V2 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL header version {version}, expected {FORMAT_V2}"
            )));
        }
        let host_incarnation =
            hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL host_incarnation".into()))?;
        let stream_epoch =
            hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL stream_epoch".into()))?;
        let segment = hdr.u64().ok_or_else(|| Error::Corrupt("shared fast WAL segment".into()))?;
        let flags = hdr.u32().ok_or_else(|| Error::Corrupt("shared fast WAL flags".into()))?;
        if flags != 0 {
            return Err(Error::Corrupt(format!("shared fast WAL unknown header flags {flags:#x}")));
        }
        if host_incarnation == 0 || stream_epoch == 0 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL invalid zero host/stream ({host_incarnation}, {stream_epoch})"
            )));
        }
        if host_incarnation != expected_host
            || stream_epoch != expected_stream
            || segment != expected_seg
        {
            return Err(Error::Corrupt(format!(
                "shared fast WAL header mismatch: got (host={host_incarnation}, stream={stream_epoch}, seg={segment}), \
                 expected (host={expected_host}, stream={expected_stream}, seg={expected_seg})"
            )));
        }
        Ok(SharedWalHeader { host_incarnation, stream_epoch, segment })
    }

    pub(crate) fn encode_shared_tombstone(
        tombstone: SharedTombstone,
    ) -> [u8; SHARED_TOMBSTONE_LEN] {
        let (magic, host_incarnation, value) = match tombstone {
            SharedTombstone::EmptyFence { host_incarnation, by_epoch } => {
                (SHARED_EMPTY_FENCE_MAGIC, host_incarnation, by_epoch)
            }
            SharedTombstone::Rolled { host_incarnation, segment } => {
                (SHARED_ROLLED_TOMBSTONE_MAGIC, host_incarnation, segment)
            }
        };
        let mut out = Vec::with_capacity(SHARED_TOMBSTONE_LEN);
        out.extend_from_slice(&magic);
        out.extend_from_slice(&FORMAT_V2.to_le_bytes());
        out.extend_from_slice(&host_incarnation.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.try_into().expect("shared fast WAL tombstone is exactly SHARED_TOMBSTONE_LEN bytes")
    }

    pub(crate) fn decode_shared_tombstone(
        bytes: &[u8],
        expected_host: u64,
        expected_seg: u64,
    ) -> Result<SharedTombstone, Error> {
        if bytes.len() != SHARED_TOMBSTONE_LEN {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone length {}, expected {SHARED_TOMBSTONE_LEN}",
                bytes.len()
            )));
        }
        let mut cursor = Cursor::new(bytes);
        let magic = cursor
            .array::<4>()
            .ok_or_else(|| Error::Corrupt("shared fast WAL tombstone magic".into()))?;
        let version = cursor
            .u32()
            .ok_or_else(|| Error::Corrupt("shared fast WAL tombstone version".into()))?;
        FORMAT
            .check(version)
            .map_err(|err| Error::Corrupt(format!("shared fast WAL tombstone: {err}")))?;
        if version != FORMAT_V2 {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone version {version}, expected {FORMAT_V2}"
            )));
        }
        let host_incarnation =
            cursor.u64().ok_or_else(|| Error::Corrupt("shared fast WAL tombstone host".into()))?;
        let value =
            cursor.u64().ok_or_else(|| Error::Corrupt("shared fast WAL tombstone value".into()))?;
        if host_incarnation == 0 || host_incarnation != expected_host {
            return Err(Error::Corrupt(format!(
                "shared fast WAL tombstone host mismatch: got {host_incarnation}, expected {expected_host}"
            )));
        }
        match magic {
            SHARED_EMPTY_FENCE_MAGIC => {
                if value == 0 {
                    return Err(Error::Corrupt(
                        "shared fast WAL empty fence tombstone has zero epoch".into(),
                    ));
                }
                Ok(SharedTombstone::EmptyFence { host_incarnation, by_epoch: value })
            }
            SHARED_ROLLED_TOMBSTONE_MAGIC => {
                if value != expected_seg {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL rolled tombstone segment mismatch: got {value}, expected {expected_seg}"
                    )));
                }
                Ok(SharedTombstone::Rolled { host_incarnation, segment: value })
            }
            _ => Err(Error::Corrupt("shared fast WAL bad tombstone magic".into())),
        }
    }

    fn derive_cell_entry_aead(
        header: &SharedWalHeader,
        cell: CellId,
        cell_epoch: u64,
        key_generation: u32,
        salt: &Salt,
        keys: &Ring,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: cell.id, generation: key_generation };
        let cell_keys = keys.of(cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let subkey = dek.derive(
            salt,
            &[
                b"cladefs-fast-wal-shared-v2".as_slice(),
                &header.host_incarnation.to_le_bytes(),
                &header.stream_epoch.to_le_bytes(),
                &header.segment.to_le_bytes(),
                &cell.tenant.to_le_bytes(),
                &cell.id.to_le_bytes(),
                &cell_epoch.to_le_bytes(),
            ],
        );
        Ok(Aead::new(&subkey))
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_aad(
        header: &SharedWalHeader,
        cell: CellId,
        cell_epoch: u64,
        key_generation: u32,
        salt: &Salt,
        entry_offset: u64,
        ct_len: u32,
    ) -> [u8; 104] {
        let mut aad = Vec::with_capacity(104);
        aad.extend_from_slice(&SHARED_BATCH_MAGIC);
        aad.extend_from_slice(&FORMAT_V2.to_le_bytes());
        aad.extend_from_slice(&header.host_incarnation.to_le_bytes());
        aad.extend_from_slice(&header.stream_epoch.to_le_bytes());
        aad.extend_from_slice(&header.segment.to_le_bytes());
        aad.extend_from_slice(&cell.tenant.to_le_bytes());
        aad.extend_from_slice(&cell.id.to_le_bytes());
        aad.extend_from_slice(&cell_epoch.to_le_bytes());
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.extend_from_slice(&salt.0);
        aad.extend_from_slice(&entry_offset.to_le_bytes());
        aad.extend_from_slice(&ct_len.to_le_bytes());
        aad.try_into().expect("shared fast WAL entry AAD is 104 bytes")
    }

    fn derive_shared_fence_aead(
        header: &SharedWalHeader,
        by_cell: CellId,
        by_epoch: u64,
        key_generation: u32,
        keys: &Ring,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: by_cell.id, generation: key_generation };
        let cell_keys = keys.of(by_cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&header.host_incarnation.to_le_bytes());
        salt[8..16].copy_from_slice(&header.stream_epoch.to_le_bytes());
        salt[16..24].copy_from_slice(&header.segment.to_le_bytes());
        salt[24..32].copy_from_slice(&by_epoch.to_le_bytes());
        let subkey = dek.derive(
            &Salt(salt),
            &[
                b"cladefs-fast-wal-shared-fence-v2".as_slice(),
                &by_cell.tenant.to_le_bytes(),
                &by_cell.id.to_le_bytes(),
            ],
        );
        Ok(Aead::new(&subkey))
    }

    fn shared_fence_aad(
        header: &SharedWalHeader,
        rec_offset: u64,
        by_cell: CellId,
        by_epoch: u64,
        key_generation: u32,
    ) -> [u8; 68] {
        let mut aad = Vec::with_capacity(68);
        aad.extend_from_slice(&SHARED_FENCE_MAGIC);
        aad.extend_from_slice(&FORMAT_V2.to_le_bytes());
        aad.extend_from_slice(&header.host_incarnation.to_le_bytes());
        aad.extend_from_slice(&header.stream_epoch.to_le_bytes());
        aad.extend_from_slice(&header.segment.to_le_bytes());
        aad.extend_from_slice(&rec_offset.to_le_bytes());
        aad.extend_from_slice(&by_cell.tenant.to_le_bytes());
        aad.extend_from_slice(&by_cell.id.to_le_bytes());
        aad.extend_from_slice(&by_epoch.to_le_bytes());
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.try_into().expect("shared fast WAL fence AAD is 68 bytes")
    }

    /// Encodes a `CFWB` multi-cell batch record (optionally prepended with the 40-byte `CFWAL002`
    /// header when `start_offset == 0`), encrypting each cell's commits under its own DEK bound to
    /// its exact byte offset inside the shared segment.
    pub(crate) fn encode_shared_batch(
        header: &SharedWalHeader,
        start_offset: u64,
        entries: &[SharedBatchInput<'_>],
    ) -> Result<Vec<u8>, Error> {
        if entries.is_empty() || entries.len() > MAX_SHARED_BATCH_ENTRIES {
            return Err(Error::Corrupt(format!(
                "shared fast WAL batch entry count {} out of bounds (1..={MAX_SHARED_BATCH_ENTRIES})",
                entries.len()
            )));
        }
        let prepend_header = start_offset == 0;
        let mut exact_sizes: Vec<usize> = Vec::with_capacity(entries.len());
        let mut exact_sizes_u64: Vec<u64> = Vec::with_capacity(entries.len());
        for input in entries {
            let exact = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialized_size(input.commits)
                .map_err(|err| Error::Corrupt(format!("shared fast WAL size: {err}")))?;
            let exact_usize = usize::try_from(exact).map_err(|_| {
                Error::Corrupt(format!("shared fast WAL entry exceeds limit: {exact} bytes"))
            })?;
            if exact_usize > MAX_RECORD_PAYLOAD {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL entry exceeds limit: {exact} bytes"
                )));
            }
            exact_sizes.push(exact_usize);
            exact_sizes_u64.push(exact);
        }
        let exact_total = shared_batch_encoded_len(prepend_header, &exact_sizes_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| Error::Corrupt("shared fast WAL batch total length overflow".into()))?;
        let mut out = Vec::with_capacity(exact_total);
        if prepend_header {
            out.extend_from_slice(&encode_shared_header(header));
        }
        let entry_count = u32::try_from(entries.len())
            .map_err(|_| Error::Corrupt("shared fast WAL entry count overflow".into()))?;
        out.extend_from_slice(&SHARED_BATCH_MAGIC);
        out.extend_from_slice(&entry_count.to_le_bytes());

        for (input, exact) in entries.iter().zip(exact_sizes) {
            let entry_offset = start_offset
                .checked_add(out.len() as u64)
                .ok_or_else(|| Error::Corrupt("shared fast WAL entry offset overflow".into()))?;
            let (_, key_id) = input.keys.try_encrypting()?;
            let aead = derive_cell_entry_aead(
                header,
                input.cell,
                input.cell_epoch,
                key_id.generation,
                &input.salt,
                input.keys,
            )?;
            let ct_len = u32::try_from(exact).map_err(|_| {
                Error::Corrupt(format!("shared fast WAL entry exceeds limit: {exact} bytes"))
            })?;
            out.extend_from_slice(&input.cell.tenant.to_le_bytes());
            out.extend_from_slice(&input.cell.id.to_le_bytes());
            out.extend_from_slice(&input.cell_epoch.to_le_bytes());
            out.extend_from_slice(&key_id.generation.to_le_bytes());
            out.extend_from_slice(&input.salt.0);
            out.extend_from_slice(&ct_len.to_le_bytes());
            let body_start = out.len();
            bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialize_into(&mut out, input.commits)
                .map_err(|err| Error::Corrupt(format!("shared fast WAL serialize: {err}")))?;
            let written = out
                .len()
                .checked_sub(body_start)
                .ok_or_else(|| Error::Corrupt("shared fast WAL body underflow".into()))?;
            if written != exact {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL serialized length {written} != predicted {exact}"
                )));
            }
            let aad = entry_aad(
                header,
                input.cell,
                input.cell_epoch,
                key_id.generation,
                &input.salt,
                entry_offset,
                ct_len,
            );
            let body = out
                .get_mut(body_start..)
                .ok_or_else(|| Error::Corrupt("shared fast WAL body slice out of bounds".into()))?;
            let tag = aead.seal(entry_offset, &aad, body);
            out.extend_from_slice(&tag);
        }
        Ok(out)
    }

    /// Encodes a 36-byte terminal `CFWS` rollover marker for `header`.
    pub(crate) fn encode_shared_rolled(header: &SharedWalHeader) -> Result<Vec<u8>, Error> {
        let next_seg = header
            .segment
            .checked_add(1)
            .ok_or_else(|| Error::Corrupt("shared fast WAL segment counter overflow".into()))?;
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&SHARED_ROLLED_MAGIC);
        out.extend_from_slice(&header.host_incarnation.to_le_bytes());
        out.extend_from_slice(&header.stream_epoch.to_le_bytes());
        out.extend_from_slice(&header.segment.to_le_bytes());
        out.extend_from_slice(&next_seg.to_le_bytes());
        Ok(out)
    }

    /// Encodes a 48-byte terminal `CFWX` fence marker at `rec_offset`, authenticated under
    /// `by_cell`'s DEK.
    pub(crate) fn encode_shared_fence(
        header: &SharedWalHeader,
        rec_offset: u64,
        by_cell: CellId,
        by_epoch: u64,
        keys: &Ring,
    ) -> Result<Vec<u8>, Error> {
        let (_, key_id) = keys.try_encrypting()?;
        let aead = derive_shared_fence_aead(header, by_cell, by_epoch, key_id.generation, keys)?;
        let aad = shared_fence_aad(header, rec_offset, by_cell, by_epoch, key_id.generation);
        let mut empty = [];
        let tag = aead.seal(rec_offset, &aad, &mut empty);
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&SHARED_FENCE_MAGIC);
        out.extend_from_slice(&by_cell.tenant.to_le_bytes());
        out.extend_from_slice(&by_cell.id.to_le_bytes());
        out.extend_from_slice(&by_epoch.to_le_bytes());
        out.extend_from_slice(&key_id.generation.to_le_bytes());
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decodes a v2 host-shared fast WAL segment, filtering and decrypting ONLY entries belonging
    /// to `(target_cell, target_cell_epoch)` under `target_keys` while validating outer framing
    /// and terminal markers (`CFWS` rolled / `CFWX` fence).
    pub(crate) fn decode_shared_segment(
        bytes: &[u8],
        expected_host: u64,
        expected_stream: u64,
        expected_seg: u64,
        target_cell: CellId,
        target_cell_epoch: u64,
        target_keys: &Ring,
    ) -> Result<DecodedSharedSegment, Error> {
        let header = decode_shared_header(bytes, expected_host, expected_stream, expected_seg)?;
        let rest = bytes
            .get(SHARED_HEADER_LEN..)
            .ok_or_else(|| Error::Corrupt("shared fast WAL missing body".into()))?;
        let mut cursor = Cursor::new(rest);
        let mut consumed = SHARED_HEADER_LEN as u64;
        let mut commits = Vec::new();
        let mut ended_by_roll = false;
        let mut ended_by_fence = false;

        while let Some(magic) = cursor.array::<4>() {
            let rec_offset = consumed;
            if magic == SHARED_ROLLED_MAGIC {
                let host = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll host".into()))?;
                let stream = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated roll stream".into())
                })?;
                let seg = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll seg".into()))?;
                let next_seg = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll next".into()))?;
                let expected_next = header
                    .segment
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL roll seg overflow".into()))?;
                if host != header.host_incarnation
                    || stream != header.stream_epoch
                    || seg != header.segment
                    || next_seg != expected_next
                {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL rolled marker mismatch: ({host}, {stream}, {seg}->{next_seg})"
                    )));
                }
                ended_by_roll = true;
                break;
            }
            if magic == SHARED_FENCE_MAGIC {
                let tenant = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence tenant".into())
                })?;
                let id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence cell".into()))?;
                let by_epoch = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence epoch".into())
                })?;
                let key_gen = cursor.u32().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence key_gen".into())
                })?;
                let tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence tag".into()))?;
                let by_cell = CellId { tenant, id };
                if by_epoch == 0 {
                    return Err(Error::Corrupt(
                        "shared fast WAL fence record has zero epoch".into(),
                    ));
                }
                if by_cell == target_cell {
                    if by_epoch <= target_cell_epoch {
                        return Err(Error::Corrupt(format!(
                            "shared fast WAL fence epoch {by_epoch} <= target epoch {target_cell_epoch}"
                        )));
                    }
                    let fence_aead =
                        derive_shared_fence_aead(&header, by_cell, by_epoch, key_gen, target_keys)?;
                    let aad = shared_fence_aad(&header, rec_offset, by_cell, by_epoch, key_gen);
                    let mut empty = [];
                    fence_aead
                        .open(rec_offset, &aad, &mut empty, &tag)
                        .map_err(|err| Error::Corrupt(format!("shared fast WAL fence: {err}")))?;
                }
                ended_by_fence = true;
                break;
            }
            if magic != SHARED_BATCH_MAGIC {
                return Err(Error::Corrupt("shared fast WAL bad record magic".into()));
            }
            let entry_count = cursor
                .u32()
                .ok_or_else(|| Error::Corrupt("shared fast WAL truncated entry count".into()))?
                as usize;
            if entry_count == 0 || entry_count > MAX_SHARED_BATCH_ENTRIES {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL entry count {entry_count} out of bounds"
                )));
            }
            consumed = consumed
                .checked_add(8)
                .ok_or_else(|| Error::Corrupt("shared fast WAL batch offset overflow".into()))?;

            for _ in 0..entry_count {
                let entry_offset = consumed;
                let tenant = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tenant".into()))?;
                let id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell id".into()))?;
                let cell_epoch = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell epoch".into()))?;
                let key_gen = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated key_gen".into()))?;
                let salt = Salt(
                    cursor
                        .array::<32>()
                        .ok_or_else(|| Error::Corrupt("shared fast WAL truncated salt".into()))?,
                );
                let ct_len = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ct_len".into()))?;
                if (ct_len as usize) > MAX_RECORD_PAYLOAD {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL entry too large: {ct_len}"
                    )));
                }
                let ciphertext = cursor
                    .take(ct_len as usize)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ciphertext".into()))?;
                let tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tag".into()))?;

                let entry_cell = CellId { tenant, id };
                if entry_cell == target_cell && cell_epoch == target_cell_epoch {
                    let aead = derive_cell_entry_aead(
                        &header,
                        entry_cell,
                        cell_epoch,
                        key_gen,
                        &salt,
                        target_keys,
                    )?;
                    let aad = entry_aad(
                        &header,
                        entry_cell,
                        cell_epoch,
                        key_gen,
                        &salt,
                        entry_offset,
                        ct_len,
                    );
                    let mut plaintext = ciphertext.to_vec();
                    aead.open(entry_offset, &aad, &mut plaintext, &tag).map_err(|err| {
                        Error::Corrupt(format!("shared fast WAL entry auth: {err}"))
                    })?;
                    let decoded: Vec<FastWalCommit> = bincode::DefaultOptions::new()
                        .with_fixint_encoding()
                        .with_limit(MAX_RECORD_PAYLOAD as u64)
                        .reject_trailing_bytes()
                        .deserialize(&plaintext)
                        .map_err(|err| {
                            Error::Corrupt(format!("shared fast WAL decode commits: {err}"))
                        })?;
                    commits.extend(decoded);
                }

                // 8+8+8+4+32+4 = 64 fixed bytes before ciphertext, plus ct_len + TAG_LEN.
                let entry_total = 64u64
                    .checked_add(u64::from(ct_len))
                    .and_then(|n| n.checked_add(TAG_LEN as u64))
                    .ok_or_else(|| Error::Corrupt("shared fast WAL entry size overflow".into()))?;
                consumed = consumed.checked_add(entry_total).ok_or_else(|| {
                    Error::Corrupt("shared fast WAL segment offset overflow".into())
                })?;
            }
        }
        if cursor.take(1).is_some() {
            return Err(Error::Corrupt(
                "shared fast WAL trailing bytes after terminal record".into(),
            ));
        }
        Ok(DecodedSharedSegment { header, commits, ended_by_roll, ended_by_fence })
    }

    /// Exact encoded byte length of a `CFWB` shared batch record (plus optional 40-byte
    /// `CFWAL002` header when `include_header` is true) given each cell's bincode-serialized
    /// `Vec<FastWalCommit>` payload length (`#3938`).
    pub(crate) fn shared_batch_encoded_len(
        include_header: bool,
        payload_lens: &[u64],
    ) -> Option<u64> {
        let mut total: u64 = if include_header { SHARED_HEADER_LEN as u64 } else { 0 };
        total = total.checked_add(8)?;
        for &ct_len in payload_lens {
            let entry = 64u64.checked_add(ct_len)?.checked_add(TAG_LEN as u64)?;
            total = total.checked_add(entry)?;
        }
        Some(total)
    }

    /// Walks the framing of a v2 shared segment without needing every cell's DEK, verifying header
    /// coordinates, counting `CFWB` batches, detecting terminal `CFWS`/`CFWX` records, and checking
    /// whether `expected_payload` already landed verbatim at `start_offset` (lost-reply retry).
    pub(crate) fn inspect_shared_segment(
        bytes: &[u8],
        expected: &SharedWalHeader,
        start_offset: u64,
        expected_payload: &[u8],
    ) -> Result<SegmentInspection, Error> {
        let header = decode_shared_header(
            bytes,
            expected.host_incarnation,
            expected.stream_epoch,
            expected.segment,
        )?;
        let _ = header;
        let matches_at_offset = super::lies_at(bytes, start_offset, expected_payload);

        let rest = bytes
            .get(SHARED_HEADER_LEN..)
            .ok_or_else(|| Error::Corrupt("shared fast WAL truncated header".into()))?;
        let mut cursor = Cursor::new(rest);
        let mut batch_count: u32 = 0;
        let mut ended_by_roll = false;
        let mut ended_by_fence = false;

        while let Some(magic) = cursor.array::<4>() {
            if magic == SHARED_ROLLED_MAGIC {
                let host = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll host".into()))?;
                let stream = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated roll stream".into())
                })?;
                let seg = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll seg".into()))?;
                let next_segment = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated roll next".into()))?;
                let expected_next = expected
                    .segment
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL segment overflow".into()))?;
                if host != expected.host_incarnation
                    || stream != expected.stream_epoch
                    || seg != expected.segment
                    || next_segment != expected_next
                {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL roll marker mismatch: ({host}, {stream}, {seg}->{next_segment})"
                    )));
                }
                ended_by_roll = true;
                break;
            }
            if magic == SHARED_FENCE_MAGIC {
                let _tenant = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence tenant".into())
                })?;
                let _id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence cell".into()))?;
                let by_epoch = cursor.u64().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence epoch".into())
                })?;
                let _key_gen = cursor.u32().ok_or_else(|| {
                    Error::Corrupt("shared fast WAL truncated fence key_gen".into())
                })?;
                let _tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated fence tag".into()))?;
                if by_epoch == 0 {
                    return Err(Error::Corrupt(
                        "shared fast WAL fence record has zero epoch".into(),
                    ));
                }
                ended_by_fence = true;
                break;
            }
            if magic != SHARED_BATCH_MAGIC {
                return Err(Error::Corrupt("shared fast WAL bad record magic".into()));
            }
            let entry_count = cursor
                .u32()
                .ok_or_else(|| Error::Corrupt("shared fast WAL truncated entry count".into()))?
                as usize;
            if entry_count == 0 || entry_count > MAX_SHARED_BATCH_ENTRIES {
                return Err(Error::Corrupt(format!(
                    "shared fast WAL entry count {entry_count} out of bounds"
                )));
            }
            for _ in 0..entry_count {
                let _tenant = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tenant".into()))?;
                let _id = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell id".into()))?;
                let _cell_epoch = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated cell epoch".into()))?;
                let _key_gen = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated key_gen".into()))?;
                let _salt = cursor
                    .array::<32>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated salt".into()))?;
                let ct_len = cursor
                    .u32()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ct_len".into()))?;
                if (ct_len as usize) > MAX_RECORD_PAYLOAD {
                    return Err(Error::Corrupt(format!(
                        "shared fast WAL entry too large: {ct_len}"
                    )));
                }
                let _ct = cursor
                    .take(ct_len as usize)
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated ciphertext".into()))?;
                let _tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("shared fast WAL truncated tag".into()))?;
            }
            batch_count = batch_count.saturating_add(1);
        }
        if cursor.take(1).is_some() {
            return Err(Error::Corrupt(
                "shared fast WAL trailing bytes after terminal record".into(),
            ));
        }
        Ok(SegmentInspection { batch_count, ended_by_roll, ended_by_fence, matches_at_offset })
    }
}

struct RegisteredCell {
    cell: CellId,
    wal_epoch: u64,
    stream_epoch: u64,
    keys: Arc<Ring>,
    sink: Arc<FastWalSink>,
    large_uploader: Arc<dyn SharedLargeUploader>,
    /// Highest commit epoch ever appended to the current (or previous) shared WAL stream by this
    /// registration. Re-activating onto a newer `stream_epoch` after a fence MUST wait until
    /// `sink.head_acked() >= last_appended_epoch` so no durable commit on the old stream is
    /// orphaned before swapping `head.fast_wal.active.shared` (board 16170).
    last_appended_epoch: u64,
    /// Per-cell durability barrier (`#3931`): when an uncovered batch through `ep` is dropped on
    /// upload/oversize/encode failure, no later commit for this registration may be appended to the
    /// shared WAL until `sink.head_acked() >= halted_until` (unless `!rules().wal_contiguous`).
    halted_until: u64,
    /// True while a non-blocking cold large-extent upload for this cell is running (`#3948`).
    large_in_flight: bool,
    /// Dropping cancels the in-flight large-extent upload on unregister or stream rotation
    /// (`#4064`).
    large_cancel: Option<tokio::sync::oneshot::Sender<()>>,
    /// Commits whose large extents have finished uploading to cold and are ready for the next
    /// shared WAL batch, paired with their `Holding` budget guards (`#3939`, `#3948`).
    ready_large: Option<(Vec<StagedCommit>, Vec<Holding>)>,
    /// True while a non-blocking `reactivate_shared_stream` head swap is in flight (board 16170).
    reactivating: bool,
    /// True while waiting on a driver `retry_timers` reactivation backoff (`#4069`).
    reactivate_waiting: bool,
    /// True when the backend reported reactivation unsupported (`Ok(false)`).
    reactivate_unsupported: bool,
}

struct HubState {
    stream_epoch: u64,
    /// The codec of `stream_epoch`'s stream: of v3, its key, drawn as the stream epoch began.
    codec: StreamCodec,
    cur_seg: u64,
    /// Whether any segment has been opened or written on `stream_epoch` (so unregistering the last
    /// cell on a written stream rotates `stream_epoch` cleanly and prevents collector deletion
    /// races with future cells).
    stream_written: bool,
    next_reg_id: u64,
    cells: BTreeMap<u64, RegisteredCell>,
    stopped: bool,
}

/// Host-wide coordinator multiplexing commits from multiple fast-WAL cells into one sequential
/// appendable stream (`hosts/<host_incarnation>/wal/<stream_epoch>/<segment>`).
pub struct SharedFastWalHub {
    host_incarnation: u64,
    version: StreamVersion,
    bucket_url: String,
    max_writer_appends: u32,
    max_segment_bytes: u64,
    wake_writer: Arc<tokio::sync::Notify>,
    state: Mutex<HubState>,
}

impl std::fmt::Debug for SharedFastWalHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFastWalHub")
            .field("host_incarnation", &self.host_incarnation)
            .field("bucket_url", &self.bucket_url)
            .finish_non_exhaustive()
    }
}

/// RAII handle keeping a cell registered with [`SharedFastWalHub`]; dropping unregisters the cell
/// and wakes the hub driver.
pub struct SharedCellRegistration {
    hub: Arc<SharedFastWalHub>,
    reg_id: u64,
}

impl Drop for SharedCellRegistration {
    fn drop(&mut self) {
        self.hub.unregister_cell(self.reg_id);
    }
}

impl HubState {
    /// Moves on to stream epoch `stream_epoch`, its first segment, and, of v3, a key of its own: a
    /// stream's key never outlives its stream epoch, nor is an epoch begun twice, whose cells
    /// would hold another key than its segments' (`stream_epoch` exhausted at `u64::MAX`: the
    /// stream stays as it is).
    fn begin(&mut self, stream_epoch: u64, version: StreamVersion) {
        if stream_epoch <= self.stream_epoch {
            log::error!(
                "cladefs: shared fast WAL stream epoch {stream_epoch} not past {}: exhausted; \
                 keeping the current stream",
                self.stream_epoch
            );
            return;
        }
        self.stream_epoch = stream_epoch;
        self.cur_seg = 0;
        self.stream_written = false;
        self.codec = StreamCodec::new(version);
    }

    /// The current stream, as a cell attaching to it records it.
    fn current(&self, host_incarnation: u64) -> CurrentStream {
        CurrentStream {
            host_incarnation,
            stream_epoch: self.stream_epoch,
            start_seg: self.cur_seg,
            codec: self.codec.clone(),
        }
    }
}

/// A hub's current stream, taken under its lock, for cells to record after.
struct CurrentStream {
    host_incarnation: u64,
    stream_epoch: u64,
    start_seg: u64,
    codec: StreamCodec,
}

impl CurrentStream {
    /// Its coordinates as the cell whose keys `keys` are records them in its state: of v3, with
    /// the stream's key wrapped under its DEK (doc-33, board 16189).
    fn shared_wal(&self, keys: &Ring) -> Result<SharedWal, bucket_cell::Error> {
        Ok(SharedWal {
            host_incarnation: self.host_incarnation,
            stream_epoch: self.stream_epoch,
            start_seg: self.start_seg,
            key: self.codec.key_for(keys)?,
        })
    }
}

impl SharedFastWalHub {
    /// Creates a new host-shared fast WAL hub and its single background [`SharedFastWalDriver`],
    /// writing streams of `version`. `host_incarnation` must be non-zero.
    pub fn new(
        host_incarnation: u64,
        version: StreamVersion,
        bucket_url: String,
        fast_bucket: Arc<AnyBucket>,
        max_writer_appends: u32,
        max_segment_bytes: u64,
        clock: Clock,
    ) -> (Arc<Self>, SharedFastWalDriver) {
        assert!(host_incarnation != 0, "shared fast WAL host_incarnation must be non-zero");
        let hard_cap = MAX_RECOVERY_WAL_OBJECT_BYTES.saturating_sub(SHARED_SEGMENT_OVERHEAD);
        let wake_writer = Arc::new(tokio::sync::Notify::new());
        let codec = StreamCodec::new(version);
        let header_len = codec.header_len() as u64;
        let bounded_segment = max_segment_bytes.min(hard_cap).max(header_len + 4096);
        let hub = Arc::new(Self {
            host_incarnation,
            version,
            bucket_url,
            max_writer_appends: max_writer_appends.max(1),
            max_segment_bytes: bounded_segment,
            wake_writer: wake_writer.clone(),
            state: Mutex::new(HubState {
                stream_epoch: 1,
                codec: codec.clone(),
                cur_seg: 0,
                stream_written: false,
                next_reg_id: 1,
                cells: BTreeMap::new(),
                stopped: false,
            }),
        });
        let driver = SharedFastWalDriver {
            hub: hub.clone(),
            fast_bucket,
            active_stream_epoch: 1,
            codec,
            open: None,
            next_segment: 0,
            rolled: Vec::new(),
            cold_check_state: BTreeMap::new(),
            large_uploads: FuturesUnordered::new(),
            reactivations: FuturesUnordered::new(),
            cold_checks: FuturesUnordered::new(),
            retry_timers: FuturesUnordered::new(),
            batcher: AdaptiveBatcher::new(),
            clock,
            rr_cursor: 0,
        };
        (hub, driver)
    }

    /// Returns this host's unique non-zero incarnation ID.
    pub fn host_incarnation(&self) -> u64 {
        self.host_incarnation
    }

    /// The format of the streams it writes.
    pub fn version(&self) -> StreamVersion {
        self.version
    }

    /// Returns the shared stream coordinates to record in a cell's `fast_wal.active` before
    /// attaching the cell to this hub: of v3, the stream's key wrapped under the cell's DEK, which
    /// `keys` holds (doc-33, board 16189).
    pub fn current_stream(&self, keys: &Ring) -> Result<SharedWal, bucket_cell::Error> {
        let current = self.state.lock().unwrap().current(self.host_incarnation);
        current.shared_wal(keys)
    }

    /// Advances the hub past `fenced_stream_epoch` before same-host takeover/reopen fences that
    /// stream in `fence_and_recover`, so the reopened cell records a fresh unfenced `stream_epoch`
    /// in its cold head and never self-fences on its first append. Any surviving cells still
    /// attached to `<= fenced_stream_epoch` degrade safely to cold upload (and automatically
    /// re-activate onto the new stream once their old-stream commits are cold-acknowledged,
    /// board 16170) unless `wal_shared_degrade_on_fence` is disabled for fault injection.
    ///
    /// Refused when no stream epoch is past `fenced_stream_epoch` (exhausted at `u64::MAX`): the
    /// cell would record the very stream it fences, which its next opening refuses (review 751
    /// `#4550`).
    pub fn advance_past_fenced(&self, fenced_stream_epoch: u64) -> Result<(), Failure> {
        let degrade = rules().wal_shared_degrade_on_fence;
        let to_urge: Vec<Arc<FastWalSink>> = {
            let mut s = self.state.lock().unwrap();
            if s.stream_epoch > fenced_stream_epoch {
                return Ok(());
            }
            let Some(next_stream) = fenced_stream_epoch.checked_add(1) else {
                return Err(Failure::msg(format!(
                    "shared fast WAL stream epoch {fenced_stream_epoch} of host {} exhausted: no \
                     stream past the one fenced",
                    self.host_incarnation
                )));
            };
            s.begin(next_stream, self.version);
            let mut urge = Vec::new();
            for reg in s.cells.values_mut() {
                if reg.stream_epoch <= fenced_stream_epoch {
                    if degrade {
                        // Cancel any in-flight large upload on the outgoing stream (`#4064`) and
                        // drain any stale `ready_large` while recording its prefix barrier so it
                        // never permanently blocks reactivation (`#4061`).
                        let _ = reg.large_cancel.take();
                        let mut dropped_uncovered = false;
                        if let Some((commits, _holdings)) = reg.ready_large.take() {
                            let last_ep = commits.last().map_or(0, |c| c.epoch);
                            if last_ep > reg.sink.head_acked() {
                                reg.halted_until = reg.halted_until.max(last_ep);
                                dropped_uncovered = true;
                            }
                        }
                        // Set atomic degraded flag WHILE holding `hub.state` lock so an in-flight
                        // append on the outgoing stream cannot clear it afterward (#3935).
                        if !reg.sink.set_degraded_flag(true) || dropped_uncovered {
                            urge.push(reg.sink.clone());
                        }
                    } else {
                        // Fault-injection mode (`!wal_shared_degrade_on_fence`, board 16171):
                        // move surviving cells onto `next_stream` without degrading or swapping
                        // their cold heads first.
                        reg.stream_epoch = next_stream;
                    }
                }
            }
            urge
        };
        for sink in to_urge {
            sink.urge_cold_now();
        }
        self.wake_writer.notify_one();
        Ok(())
    }

    /// Returns the shared wakeup handle so each cell's [`FastWalSink`] wakes this hub directly
    /// whenever commits are staged or cold heads advance.
    pub fn wake_handle(&self) -> Arc<tokio::sync::Notify> {
        self.wake_writer.clone()
    }

    /// Registers an active cell on `stream_epoch` to multiplex its staged commits through this hub.
    /// If the hub already rotated past `stream_epoch` while the cell was opening asynchronously,
    /// immediately marks the sink degraded (urging cold upload) and queues it for safe
    /// re-activation onto the current stream epoch (`#3934`, board 16170).
    pub fn register_cell(
        self: &Arc<Self>,
        cell: CellId,
        wal_epoch: u64,
        stream_epoch: u64,
        keys: Arc<Ring>,
        sink: Arc<FastWalSink>,
        large_uploader: Arc<dyn SharedLargeUploader>,
    ) -> SharedCellRegistration {
        let (reg_id, urge_now) = {
            let mut s = self.state.lock().unwrap();
            let id = s.next_reg_id;
            s.next_reg_id = s.next_reg_id.wrapping_add(1);
            let stale = stream_epoch < s.stream_epoch;
            let effective_stream = if stale && !rules().wal_shared_degrade_on_fence {
                s.stream_epoch
            } else {
                stream_epoch
            };
            let mut urge_now = false;
            if stale && rules().wal_shared_degrade_on_fence {
                sink.set_degraded_flag(true);
                urge_now = true;
            }
            s.cells.insert(
                id,
                RegisteredCell {
                    cell,
                    wal_epoch,
                    stream_epoch: effective_stream,
                    keys,
                    sink: sink.clone(),
                    large_uploader,
                    last_appended_epoch: 0,
                    halted_until: 0,
                    large_in_flight: false,
                    large_cancel: None,
                    ready_large: None,
                    reactivating: false,
                    reactivate_waiting: false,
                    reactivate_unsupported: false,
                },
            );
            (id, urge_now)
        };
        if urge_now {
            sink.urge_cold_now();
        }
        self.wake_writer.notify_one();
        SharedCellRegistration { hub: self.clone(), reg_id }
    }

    fn unregister_cell(&self, reg_id: u64) {
        let mut s = self.state.lock().unwrap();
        if let Some(removed) = s.cells.remove(&reg_id) {
            // If the last cell on a written active stream unregisters cleanly, rotate to a fresh
            // `stream_epoch` so future cells never reuse a stream that the collector may sweep once
            // no live cold head references it (board 16165, review 624 #3940).
            if removed.stream_epoch == s.stream_epoch
                && s.stream_written
                && !s.cells.values().any(|r| r.stream_epoch == s.stream_epoch)
            {
                let next = s.stream_epoch.saturating_add(1);
                s.begin(next, self.version);
            }
        }
        drop(s);
        self.wake_writer.notify_one();
    }

    /// Stops the background [`SharedFastWalDriver`] cleanly.
    pub fn stop(&self) {
        self.state.lock().unwrap().stopped = true;
        self.wake_writer.notify_one();
    }
}

struct RolledDep {
    cell: CellId,
    wal_epoch: u64,
    max_commit_epoch: u64,
    sink: Arc<FastWalSink>,
    cold: Arc<dyn SharedLargeUploader>,
}

struct OpenSharedSegment {
    header: SharedWalHeader,
    /// Its stream's codec, which every record of it is written by: of v3, under the key of the
    /// stream it began on, whatever stream the driver has since moved on to.
    codec: StreamCodec,
    offset: u64,
    appends: u32,
    /// Per-cell highest commit epoch appended into this shared segment, paired with its sink and
    /// cold-head verifier so rolled/retired segments are reclaimed only after EVERY referenced
    /// cell's cold head catches up or moves off the stream (`sharedReclaimAllCells`, board 16164).
    cell_max_epochs: BTreeMap<CellId, RolledDep>,
}

struct RolledSharedSegment {
    stream_epoch: u64,
    codec: StreamCodec,
    segment: u64,
    /// `true` when closed cleanly by `CFWS` roll (reclaimed with `CFTT` Rolled tombstone so later
    /// recovery walks to `segment + 1`); `false` when retired/fenced as a terminal segment
    /// (reclaimed with `CFTX` EmptyFence once all dependent cells have moved past it, `#3940`).
    was_rolled: bool,
    /// Tracks whether at least one dependent cell in this segment has cold-acknowledged (preserved
    /// across `deps.retain(...)` pruning so `!rules().wal_shared_reclaim_all_cells` triggers
    /// immediately on the first cell's ack, board 16171).
    any_dep_acked: bool,
    deps: Vec<RolledDep>,
    /// Per-segment transient reclaim failure count (`#4073`).
    reclaim_failures: u32,
    /// True while this segment is waiting on its per-segment `retry_timers` backoff (`#4073`).
    reclaim_waiting: bool,
}

impl RolledSharedSegment {
    /// `closed`, rolled when `was_rolled`, else retired, waiting on its cells' cold heads.
    fn of(closed: OpenSharedSegment, was_rolled: bool) -> Self {
        Self {
            stream_epoch: closed.header.stream_epoch,
            codec: closed.codec,
            segment: closed.header.segment,
            was_rolled,
            any_dep_acked: false,
            deps: closed.cell_max_epochs.into_values().collect(),
            reclaim_failures: 0,
            reclaim_waiting: false,
        }
    }
}

#[derive(Default)]
struct ColdCheckState {
    in_flight: bool,
    waiting: bool,
    failures: u32,
}

enum RetryWake {
    Reactivate(u64),
    ColdCheck(CellId, u64, u64),
    Reclaim(u64, u64),
}

enum ReconcileReadError {
    Bucket(bucket::Error),
    Oversize(u64),
    Changed,
}

struct CellBatch {
    reg_id: u64,
    cell: CellId,
    wal_epoch: u64,
    keys: Arc<Ring>,
    sink: Arc<FastWalSink>,
    cold: Arc<dyn SharedLargeUploader>,
    commits: Vec<StagedCommit>,
    holdings: Vec<Holding>,
}

struct EncodedCell {
    reg_id: u64,
    cell: CellId,
    wal_epoch: u64,
    keys: Arc<Ring>,
    sink: Arc<FastWalSink>,
    cold: Arc<dyn SharedLargeUploader>,
    last_ep: u64,
    wire_commits: Vec<FastWalCommit>,
    payload_len: u64,
    _holdings: Vec<Holding>,
}

/// A sub-batch's encoded bytes, held against the hot budget while they live (`#4066`).
struct Payload {
    bytes: Bytes,
    _holding: Holding,
}

impl Payload {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
}

struct LargeUploadOutcome {
    reg_id: u64,
    cell: CellId,
    stream_epoch: u64,
    sink: Arc<FastWalSink>,
    commits: Vec<StagedCommit>,
    holdings: Vec<Holding>,
    /// `None` if cancelled on unregister or stream rotation (`#4064`).
    result: Option<Result<(), Failure>>,
}

struct ReactivationOutcome {
    reg_id: u64,
    cell: CellId,
    target_stream: u64,
    sink: Arc<FastWalSink>,
    cold: Arc<dyn SharedLargeUploader>,
    result: Result<bool, Failure>,
}

struct ColdCheckOutcome {
    stream_epoch: u64,
    cell: CellId,
    wal_epoch: u64,
    released: Result<bool, Failure>,
}

/// Single background writer task driving one host's [`SharedFastWalHub`].
pub struct SharedFastWalDriver {
    hub: Arc<SharedFastWalHub>,
    fast_bucket: Arc<AnyBucket>,
    active_stream_epoch: u64,
    /// The codec of `active_stream_epoch`'s stream, as the hub began it.
    codec: StreamCodec,
    open: Option<OpenSharedSegment>,
    next_segment: u64,
    rolled: Vec<RolledSharedSegment>,
    /// Deduplicated per-`(cell, wal_epoch, stream_epoch)` stopped-sink cold-head check backoff
    /// state (`#4065`).
    cold_check_state: BTreeMap<(CellId, u64, u64), ColdCheckState>,
    large_uploads: FuturesUnordered<BoxFuture<'static, LargeUploadOutcome>>,
    reactivations: FuturesUnordered<BoxFuture<'static, ReactivationOutcome>>,
    cold_checks: FuturesUnordered<BoxFuture<'static, ColdCheckOutcome>>,
    /// Clock-injected wakeup timers for reactivation, cold-head check, and per-segment reclaim
    /// backoff so an idle driver always wakes deterministically (`#4065`, `#4069`, `#4073`).
    retry_timers: FuturesUnordered<BoxFuture<'static, RetryWake>>,
    batcher: AdaptiveBatcher,
    clock: Clock,
    rr_cursor: u64,
}

impl SharedFastWalDriver {
    /// Runs the shared fast WAL writer loop until [`SharedFastWalHub::stop`] is called.
    pub async fn run(mut self) {
        loop {
            self.drain_background_completions();
            self.sync_stream_epoch();
            self.schedule_reactivations();
            self.reclaim_rolled().await;
            let (batches, stopped) = Box::pin(self.take_batch()).await;
            if batches.is_empty() {
                if stopped {
                    break;
                }
                continue;
            }
            Box::pin(self.flush_batches(batches)).await;
        }
        self.drain_background_completions();
        self.reclaim_rolled().await;
    }

    fn schedule_retry_timer(&mut self, delay: Duration, wake: RetryWake) {
        let sleep = (self.clock)(delay);
        self.retry_timers.push(
            async move {
                sleep.await;
                wake
            }
            .boxed(),
        );
    }

    fn handle_retry_wake(&mut self, wake: RetryWake) {
        match wake {
            RetryWake::Reactivate(reg_id) => {
                let mut s = self.hub.state.lock().unwrap();
                if let Some(reg) = s.cells.get_mut(&reg_id) {
                    reg.reactivate_waiting = false;
                }
            }
            RetryWake::ColdCheck(cell, wal_epoch, stream_epoch) => {
                if let Some(st) = self.cold_check_state.get_mut(&(cell, wal_epoch, stream_epoch)) {
                    st.waiting = false;
                }
            }
            RetryWake::Reclaim(stream_epoch, segment) => {
                for seg in &mut self.rolled {
                    if seg.stream_epoch == stream_epoch && seg.segment == segment {
                        seg.reclaim_waiting = false;
                    }
                }
            }
        }
    }

    fn drain_background_completions(&mut self) {
        while let Some(Some(outcome)) = self.large_uploads.next().now_or_never() {
            self.finish_large_upload(outcome);
        }
        while let Some(Some(outcome)) = self.reactivations.next().now_or_never() {
            self.finish_reactivation(outcome);
        }
        while let Some(Some(outcome)) = self.cold_checks.next().now_or_never() {
            self.finish_cold_check(outcome);
        }
        while let Some(Some(wake)) = self.retry_timers.next().now_or_never() {
            self.handle_retry_wake(wake);
        }
    }

    fn finish_large_upload(&mut self, outcome: LargeUploadOutcome) {
        let mut urge = false;
        {
            let mut s = self.hub.state.lock().unwrap();
            let cur_stream = s.stream_epoch;
            if let Some(reg) = s.cells.get_mut(&outcome.reg_id) {
                reg.large_in_flight = false;
                reg.large_cancel = None;
                match outcome.result {
                    Some(Ok(())) => {
                        if reg.stream_epoch == outcome.stream_epoch
                            && cur_stream == outcome.stream_epoch
                            && !reg.sink.is_stopped()
                        {
                            let acked = reg.sink.head_acked();
                            let mut commits = outcome.commits;
                            let mut holdings = outcome.holdings;
                            let mut kept_commits = Vec::with_capacity(commits.len());
                            let mut kept_holdings = Vec::with_capacity(holdings.len());
                            for (c, h) in commits.drain(..).zip(holdings.drain(..)) {
                                if c.epoch > acked {
                                    kept_commits.push(c);
                                    kept_holdings.push(h);
                                }
                            }
                            if !kept_commits.is_empty() {
                                reg.ready_large = Some((kept_commits, kept_holdings));
                            }
                        } else if !reg.sink.is_stopped() {
                            // Stream rotated while this large upload was in flight (`#4059`):
                            // record the uncovered prefix barrier before discarding so a later
                            // reactivation + append can NEVER acknowledge across the gap!
                            let last_ep = outcome.commits.last().map_or(0, |c| c.epoch);
                            if last_ep > reg.sink.head_acked() {
                                reg.halted_until = reg.halted_until.max(last_ep);
                                reg.sink.set_degraded_flag(true);
                                urge = true;
                            }
                        }
                    }
                    None => {
                        // Cancelled on stream rotation (`#4064`): record prefix barrier for any
                        // uncovered commits that were popped before cancellation.
                        if !reg.sink.is_stopped() {
                            let last_ep = outcome.commits.last().map_or(0, |c| c.epoch);
                            if last_ep > reg.sink.head_acked() {
                                reg.halted_until = reg.halted_until.max(last_ep);
                                reg.sink.set_degraded_flag(true);
                                urge = true;
                            }
                        }
                    }
                    Some(Err(err)) => {
                        let last_ep = outcome.commits.last().map_or(0, |c| c.epoch);
                        log::warn!(
                            "cladefs: shared fast WAL large extent upload failed for {}: {err}; \
                             degrading cell to cold upload",
                            outcome.cell
                        );
                        if last_ep > reg.sink.head_acked() {
                            reg.halted_until = reg.halted_until.max(last_ep);
                        }
                        reg.sink.set_degraded_flag(true);
                        urge = true;
                    }
                }
            }
        }
        if urge {
            outcome.sink.urge_cold_now();
        }
    }

    fn schedule_reactivations(&mut self) {
        if !rules().wal_shared_degrade_on_fence {
            return;
        }
        type Ready = (u64, CellId, Arc<Ring>, Arc<FastWalSink>, Arc<dyn SharedLargeUploader>);
        let mut ready: Vec<Ready> = Vec::new();
        let mut to_urge: Vec<Arc<FastWalSink>> = Vec::new();
        let target = {
            let mut s = self.hub.state.lock().unwrap();
            if s.stopped {
                return;
            }
            let cur_stream = s.stream_epoch;
            for (&reg_id, reg) in s.cells.iter_mut() {
                if reg.stream_epoch >= cur_stream || reg.sink.is_stopped() {
                    continue;
                }
                // Drain any stale `ready_large` left over on an old stream epoch while preserving
                // its prefix barrier (`#4061`) so it never permanently blocks reactivation.
                if let Some((commits, _holdings)) = reg.ready_large.take() {
                    let last_ep = commits.last().map_or(0, |c| c.epoch);
                    if last_ep > reg.sink.head_acked() {
                        reg.halted_until = reg.halted_until.max(last_ep);
                        reg.sink.set_degraded_flag(true);
                        to_urge.push(reg.sink.clone());
                    }
                }
                if reg.reactivating
                    || reg.reactivate_waiting
                    || reg.reactivate_unsupported
                    || reg.large_in_flight
                {
                    continue;
                }
                // Safety invariant (board 16170, `#3931`): NEVER switch `head.fast_wal.active.shared`
                // to the new stream until the cold head has acknowledged both every commit ever
                // appended to the previous stream AND any uncovered batch dropped on fence/error!
                let required_cold = if rules().wal_contiguous {
                    reg.last_appended_epoch.max(reg.halted_until)
                } else {
                    reg.last_appended_epoch
                };
                if reg.sink.head_acked() < required_cold {
                    continue;
                }
                reg.reactivating = true;
                let (sink, cold) = (reg.sink.clone(), reg.large_uploader.clone());
                ready.push((reg_id, reg.cell, reg.keys.clone(), sink, cold));
            }
            s.current(self.hub.host_incarnation)
        };
        for sink in to_urge {
            sink.urge_cold_now();
        }
        for (reg_id, cell, keys, sink, cold) in ready {
            // The stream it moves to, as its state names it: of v3, the key wrapped under the
            // cell's own DEK (board 16189); wrapped for none, the cell can move to none.
            let target = match target.shared_wal(&keys) {
                Ok(target) => target,
                Err(err) => {
                    log::error!(
                        "cladefs: shared fast WAL reactivation for {cell}: wrapping the stream's \
                         key ({err}); stopping sink"
                    );
                    if let Some(reg) = self.hub.state.lock().unwrap().cells.get_mut(&reg_id) {
                        reg.reactivating = false;
                    }
                    sink.fail(Failure::from(err));
                    continue;
                }
            };
            let cold_for_outcome = cold.clone();
            let fut = async move {
                let result = cold.reactivate_shared_stream(target).await;
                ReactivationOutcome {
                    reg_id,
                    cell,
                    target_stream: target.stream_epoch,
                    sink,
                    cold: cold_for_outcome,
                    result,
                }
            }
            .boxed();
            self.reactivations.push(fut);
        }
    }

    fn finish_reactivation(&mut self, outcome: ReactivationOutcome) {
        match outcome.result {
            Ok(true) => {
                let mut s = self.hub.state.lock().unwrap();
                let cur_stream = s.stream_epoch;
                if let Some(reg) = s.cells.get_mut(&outcome.reg_id) {
                    reg.reactivating = false;
                    reg.reactivate_waiting = false;
                    reg.stream_epoch = outcome.target_stream;
                    // Only clear `degraded` if the hub is still on `target_stream` and no uncovered
                    // drop barrier is active (`#3931`, `#3935`).
                    if cur_stream == outcome.target_stream
                        && (reg.sink.head_acked() >= reg.halted_until || !rules().wal_contiguous)
                    {
                        reg.sink.set_degraded_flag(false);
                    }
                }
            }
            Ok(false) => {
                // Backend does not support stream reactivation (e.g. unit-test stub): leave
                // degraded and don't spin retrying.
                let mut s = self.hub.state.lock().unwrap();
                if let Some(reg) = s.cells.get_mut(&outcome.reg_id) {
                    reg.reactivating = false;
                    reg.reactivate_unsupported = true;
                }
            }
            Err(err) => {
                // `Writer::activate_fast_wal` stops the writer permanently on ANY error (`head::swap`
                // already retries transient bucket errors internally). Never spin retrying a
                // permanently stopped writer or permanent bucket error (`#4075`).
                let terminal = outcome.cold.is_writer_stopped()
                    || matches!(
                        err,
                        Failure::Bucket(
                            bucket_cell::Error::Stale
                                | bucket_cell::Error::Fenced
                                | bucket_cell::Error::Deleted
                                | bucket_cell::Error::Refused(_)
                                | bucket_cell::Error::FormatGated { .. }
                                | bucket_cell::Error::Corrupt(_)
                        )
                    );
                let mut schedule_retry = false;
                {
                    let mut s = self.hub.state.lock().unwrap();
                    if let Some(reg) = s.cells.get_mut(&outcome.reg_id) {
                        reg.reactivating = false;
                        if !terminal {
                            reg.reactivate_waiting = true;
                            schedule_retry = true;
                        }
                    }
                }
                if terminal {
                    log::info!(
                        "cladefs: shared fast WAL reactivation for {} terminal ({err}); \
                         stopping sink",
                        outcome.cell
                    );
                    outcome.sink.fail(err);
                } else {
                    log::warn!(
                        "cladefs: shared fast WAL reactivation for {} failed ({err}); retrying",
                        outcome.cell
                    );
                    if schedule_retry {
                        self.schedule_retry_timer(
                            Duration::from_millis(250),
                            RetryWake::Reactivate(outcome.reg_id),
                        );
                    }
                }
            }
        }
    }

    fn finish_cold_check(&mut self, outcome: ColdCheckOutcome) {
        let key = (outcome.cell, outcome.wal_epoch, outcome.stream_epoch);
        match outcome.released {
            Ok(true) => {
                for seg in &mut self.rolled {
                    if seg.stream_epoch == outcome.stream_epoch {
                        seg.deps.retain(|d| {
                            !(d.cell == outcome.cell && d.wal_epoch == outcome.wal_epoch)
                        });
                    }
                }
                self.cold_check_state.remove(&key);
            }
            Ok(false) => {
                let st = self.cold_check_state.entry(key).or_default();
                st.in_flight = false;
                st.failures = 0;
                st.waiting = true;
                self.schedule_retry_timer(
                    Duration::from_millis(250),
                    RetryWake::ColdCheck(outcome.cell, outcome.wal_epoch, outcome.stream_epoch),
                );
            }
            Err(ref err) => {
                log::debug!(
                    "cladefs: cold-head release check for {} (stream {}) failed: {err}",
                    outcome.cell,
                    outcome.stream_epoch,
                );
                let st = self.cold_check_state.entry(key).or_default();
                st.in_flight = false;
                st.failures = st.failures.saturating_add(1);
                let delay = Duration::from_millis((50u64 << st.failures.min(7)).min(5_000));
                st.waiting = true;
                self.schedule_retry_timer(
                    delay,
                    RetryWake::ColdCheck(outcome.cell, outcome.wal_epoch, outcome.stream_epoch),
                );
            }
        }
    }

    fn dep_satisfied(dep: &RolledDep) -> bool {
        dep.sink.head_acked() >= dep.max_commit_epoch
    }

    fn segment_ready(seg: &RolledSharedSegment) -> bool {
        if !rules().wal_reclaims_after_ack {
            return true;
        }
        if seg.deps.is_empty() {
            return true;
        }
        if !rules().wal_shared_reclaim_all_cells {
            return seg.any_dep_acked || seg.deps.iter().any(Self::dep_satisfied);
        }
        seg.deps.iter().all(Self::dep_satisfied)
    }

    fn segment_reclaimable(seg: &RolledSharedSegment) -> bool {
        Self::segment_ready(seg) && !seg.reclaim_waiting
    }

    fn has_reclaimable_rolled(&self) -> bool {
        self.rolled.iter().any(Self::segment_reclaimable)
    }

    /// Prunes cold-acknowledged deps across all rolled/retired segments and spawns deduplicated,
    /// backoff-governed cold-head release checks for any `(cell, wal_epoch, stream_epoch)` whose
    /// local sink has stopped or failed (board 16164, review 624 #3941, review 649 #4065).
    fn poll_stopped_rolled_deps(&mut self) {
        let host_incarnation = self.hub.host_incarnation;
        let mut needed: BTreeSet<(CellId, u64, u64)> = BTreeSet::new();
        let mut to_spawn: Vec<(CellId, u64, u64, u64, Arc<dyn SharedLargeUploader>)> = Vec::new();
        for seg in &mut self.rolled {
            let before = seg.deps.len();
            seg.deps.retain(|d| !Self::dep_satisfied(d));
            if seg.deps.len() < before {
                seg.any_dep_acked = true;
            }
            for dep in &seg.deps {
                if !dep.sink.is_stopped() {
                    continue;
                }
                let key = (dep.cell, dep.wal_epoch, seg.stream_epoch);
                if needed.insert(key) {
                    let st = self.cold_check_state.entry(key).or_default();
                    if !st.in_flight && !st.waiting {
                        st.in_flight = true;
                        to_spawn.push((
                            dep.cell,
                            dep.wal_epoch,
                            seg.stream_epoch,
                            dep.max_commit_epoch,
                            dep.cold.clone(),
                        ));
                    }
                }
            }
        }
        self.cold_check_state.retain(|k, st| st.in_flight || needed.contains(k));
        for (cell, wal_epoch, stream_epoch, max_commit_epoch, cold) in to_spawn {
            self.cold_checks.push(
                async move {
                    let released = cold
                        .cold_released_segment(host_incarnation, stream_epoch, max_commit_epoch)
                        .await;
                    ColdCheckOutcome { stream_epoch, cell, wal_epoch, released }
                }
                .boxed(),
            );
        }
    }

    async fn reclaim_rolled(&mut self) {
        self.poll_stopped_rolled_deps();
        while let Some(idx) = self.rolled.iter().position(Self::segment_reclaimable) {
            let stream_epoch = self.rolled[idx].stream_epoch;
            let segment = self.rolled[idx].segment;
            let was_rolled = self.rolled[idx].was_rolled;
            let key = layout::shared_wal(self.hub.host_incarnation, stream_epoch, segment);
            let outcome = if was_rolled && !rules().wal_rolled_tombstones {
                // Fault-injection mode (`!wal_rolled_tombstones`): delete instead of tombstoning.
                self.fast_bucket.delete(&key).await.map(|_| ())
            } else {
                let codec = &self.rolled[idx].codec;
                let tomb = if was_rolled {
                    codec.encode_tombstone(
                        SharedTombstone::Rolled {
                            host_incarnation: self.hub.host_incarnation,
                            segment,
                        },
                        stream_epoch,
                        segment,
                    )
                } else {
                    // Retired/fenced terminal segment: overwrite with EmptyFence (`CFTX`) so any
                    // late reader stops immediately without following to `seg + 1` (`#3940`).
                    codec.encode_tombstone(
                        SharedTombstone::EmptyFence {
                            host_incarnation: self.hub.host_incarnation,
                            by_epoch: stream_epoch.saturating_add(1),
                        },
                        stream_epoch,
                        segment,
                    )
                };
                self.fast_bucket.put(&key, Bytes::from(tomb), PutMode::Overwrite).await.map(|_| ())
            };
            match outcome {
                Ok(()) => {
                    self.rolled.remove(idx);
                }
                Err(bucket::Error::Refused(refusal)) => {
                    log::error!(
                        "cladefs: reclaiming rolled shared fast WAL {key} permanently refused \
                         ({refusal:?}); dropping segment so later segments continue"
                    );
                    self.rolled.remove(idx);
                }
                Err(bucket::Error::Unsupported) => {
                    log::error!(
                        "cladefs: reclaiming rolled shared fast WAL {key} unsupported; dropping \
                         segment so later segments continue"
                    );
                    self.rolled.remove(idx);
                }
                Err(err) => {
                    let seg = &mut self.rolled[idx];
                    seg.reclaim_failures = seg.reclaim_failures.saturating_add(1);
                    let delay =
                        Duration::from_millis((50u64 << seg.reclaim_failures.min(7)).min(5_000));
                    seg.reclaim_waiting = true;
                    log::warn!(
                        "cladefs: reclaiming rolled shared fast WAL {key} failed ({err}); \
                         retrying after {delay:?}"
                    );
                    self.schedule_retry_timer(delay, RetryWake::Reclaim(stream_epoch, segment));
                }
            }
        }
    }

    fn retire_open_segment(&mut self) {
        if let Some(closed) = self.open.take() {
            if closed.offset == 0 && closed.cell_max_epochs.is_empty() {
                return;
            }
            self.rolled.push(RolledSharedSegment::of(closed, false));
        }
    }

    fn sync_stream_epoch(&mut self) {
        let (cur, codec) = {
            let state = self.hub.state.lock().unwrap();
            (state.stream_epoch, state.codec.clone())
        };
        if cur > self.active_stream_epoch {
            self.retire_open_segment();
            self.active_stream_epoch = cur;
            self.codec = codec;
            self.next_segment = 0;
        }
    }

    fn cell_eligible(reg: &RegisteredCell, active_stream: u64) -> bool {
        if reg.stream_epoch != active_stream || reg.large_in_flight || reg.sink.is_stopped() {
            return false;
        }
        if rules().wal_contiguous && reg.sink.head_acked() < reg.halted_until {
            return false;
        }
        true
    }

    fn scan_ready_totals(&mut self) -> (usize, usize, usize, usize, bool) {
        self.sync_stream_epoch();
        let state = self.hub.state.lock().unwrap();
        let mut total_commits = 0usize;
        let mut total_bytes = 0usize;
        let mut ready_cells = 0usize;
        let mut active_cells = 0usize;
        for reg in state.cells.values() {
            if !Self::cell_eligible(reg, self.active_stream_epoch) {
                continue;
            }
            active_cells = active_cells.saturating_add(1);
            let (mut c, mut b) = reg.sink.drain_covered_and_count();
            if let Some((ready, _)) = &reg.ready_large {
                let acked = reg.sink.head_acked();
                let rc = ready.iter().filter(|x| x.epoch > acked).count();
                let rb: usize = ready
                    .iter()
                    .filter(|x| x.epoch > acked)
                    .map(StagedCommit::estimated_wal_bytes)
                    .sum();
                c = c.saturating_add(rc);
                b = b.saturating_add(rb);
            }
            if c > 0 {
                ready_cells = ready_cells.saturating_add(1);
            }
            total_commits = total_commits.saturating_add(c);
            total_bytes = total_bytes.saturating_add(b);
        }
        (total_commits, total_bytes, ready_cells, active_cells, state.stopped)
    }

    /// Waits for `wake_writer`, any background `large_uploads` / `reactivations` / `cold_checks`
    /// completion, or an optional timer, polling all active futures concurrently so no cell stalls
    /// waiting for unrelated background work (`#3936`, `#3941`, `#3948`, board 16170).
    async fn wait_for_event(&mut self, timer: Option<&mut BoxFuture<'static, ()>>) -> bool {
        let hub = self.hub.clone();
        let notified = hub.wake_writer.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let large_fut = async {
            if self.large_uploads.is_empty() {
                std::future::pending().await
            } else {
                self.large_uploads.next().await
            }
        };
        let react_fut = async {
            if self.reactivations.is_empty() {
                std::future::pending().await
            } else {
                self.reactivations.next().await
            }
        };
        let check_fut = async {
            if self.cold_checks.is_empty() {
                std::future::pending().await
            } else {
                self.cold_checks.next().await
            }
        };
        let retry_fut = async {
            if self.retry_timers.is_empty() {
                std::future::pending().await
            } else {
                self.retry_timers.next().await
            }
        };
        let timer_fut = async {
            match timer {
                Some(t) => t.as_mut().await,
                None => std::future::pending().await,
            }
        };
        // Deterministic branch polling (`biased;`) so madsim determinism checks never draw from
        // tokio's non-seeded `select!` PRNG (board 16322). Poll `timer_fut` first so an expired
        // linger timer breaks immediately, then background completions, then `notified`.
        tokio::select! {
            biased;
            _ = timer_fut => true,
            Some(outcome) = large_fut => {
                self.finish_large_upload(outcome);
                false
            }
            Some(outcome) = react_fut => {
                self.finish_reactivation(outcome);
                false
            }
            Some(outcome) = check_fut => {
                self.finish_cold_check(outcome);
                false
            }
            Some(wake) = retry_fut => {
                self.handle_retry_wake(wake);
                false
            }
            _ = notified => false,
        }
    }

    async fn take_batch(&mut self) -> (Vec<CellBatch>, bool) {
        loop {
            self.drain_background_completions();
            self.sync_stream_epoch();
            self.schedule_reactivations();
            self.poll_stopped_rolled_deps();

            let (count, bytes, ready_cells, active_cells, stopped) = self.scan_ready_totals();
            if count == 0 {
                if stopped {
                    return (Vec::new(), true);
                }
                if self.has_reclaimable_rolled() {
                    return (Vec::new(), false);
                }
                self.wait_for_event(None).await;
                continue;
            }
            self.batcher.note_queued(count);
            let all_cells_ready = active_cells >= 2 && ready_cells >= active_cells;
            let linger = if stopped || all_cells_ready {
                Duration::ZERO
            } else {
                self.batcher.linger(count, bytes)
            };
            if !linger.is_zero() {
                let mut sleep = (self.clock)(linger);
                loop {
                    let (cur_c, cur_b, cur_ready, cur_active, cur_stopped) =
                        self.scan_ready_totals();
                    if cur_stopped
                        || cur_c >= MAX_BATCH_COMMITS
                        || cur_b >= MAX_BATCH_BYTES
                        || (cur_active >= 2 && cur_ready >= cur_active)
                    {
                        break;
                    }
                    if self.wait_for_event(Some(&mut sleep)).await {
                        break;
                    }
                }
            }

            // Pop commits fairly across all eligible cells on `active_stream_epoch`.
            // Cells whose next commit carries large extents (`largeBeforeWal`) launch a
            // non-blocking upload on `self.large_uploads` so inline-only cells proceed without
            // waiting (`#3948`).
            let max_single_batch_bytes = usize::try_from(
                self.hub
                    .max_segment_bytes
                    .saturating_sub(self.codec.header_len() as u64 + SHARED_SEGMENT_OVERHEAD),
            )
            .unwrap_or(MAX_BATCH_BYTES);
            let batch_byte_cap = MAX_BATCH_BYTES.min(max_single_batch_bytes);
            let active_stream = self.active_stream_epoch;
            let need_large_upload = rules().wal_after_large;

            let mut out = Vec::new();
            let mut started_large = false;
            let mut batch_commits = 0usize;
            let mut batch_bytes = 0usize;
            let mut last_id = self.rr_cursor;
            {
                let mut s = self.hub.state.lock().unwrap();
                let mut reg_ids: Vec<u64> = s
                    .cells
                    .iter()
                    .filter(|(_, reg)| Self::cell_eligible(reg, active_stream))
                    .map(|(&id, _)| id)
                    .collect();
                if !reg_ids.is_empty() {
                    let pos = reg_ids.partition_point(|id| *id <= self.rr_cursor);
                    let mid = pos % reg_ids.len();
                    reg_ids.rotate_left(mid);
                }
                for reg_id in reg_ids {
                    if batch_commits >= MAX_BATCH_COMMITS
                        || (batch_commits > 0 && batch_bytes >= batch_byte_cap)
                    {
                        break;
                    }
                    let Some(reg) = s.cells.get_mut(&reg_id) else { continue };
                    // First, drain any pre-uploaded large-extent batch for this cell in order.
                    if let Some((mut commits, mut holdings)) = reg.ready_large.take() {
                        let acked = reg.sink.head_acked();
                        let mut kept_c = Vec::with_capacity(commits.len());
                        let mut kept_h = Vec::with_capacity(holdings.len());
                        for (c, h) in commits.drain(..).zip(holdings.drain(..)) {
                            if c.epoch > acked {
                                kept_c.push(c);
                                kept_h.push(h);
                            }
                        }
                        if !kept_c.is_empty() {
                            let used: usize =
                                kept_c.iter().map(StagedCommit::estimated_wal_bytes).sum();
                            batch_commits = batch_commits.saturating_add(kept_c.len());
                            batch_bytes = batch_bytes.saturating_add(used);
                            last_id = reg_id;
                            out.push(CellBatch {
                                reg_id,
                                cell: reg.cell,
                                wal_epoch: reg.wal_epoch,
                                keys: reg.keys.clone(),
                                sink: reg.sink.clone(),
                                cold: reg.large_uploader.clone(),
                                commits: kept_c,
                                holdings: kept_h,
                            });
                            continue;
                        }
                    }
                    let rem_commits = MAX_BATCH_COMMITS.saturating_sub(batch_commits);
                    let rem_bytes = if batch_commits == 0 {
                        batch_byte_cap
                    } else {
                        batch_byte_cap.saturating_sub(batch_bytes)
                    };
                    let allow_first_oversize = batch_commits == 0;
                    let (popped, used_bytes, has_large) = reg.sink.pop_up_to_split(
                        rem_commits,
                        rem_bytes,
                        allow_first_oversize,
                        need_large_upload,
                    );
                    if popped.is_empty() {
                        continue;
                    }
                    let (mut commits, holdings): (Vec<_>, Vec<_>) = popped.into_iter().unzip();
                    if has_large && need_large_upload {
                        let mut uploads = Vec::new();
                        for commit in &mut commits {
                            for large in &mut commit.large_extents {
                                let key = reg.large_uploader.paths().extent(
                                    reg.cell,
                                    reg.wal_epoch,
                                    large.bucket_segment,
                                    ExtentId::new(reg.cell.id, large.sequence),
                                );
                                let data = std::mem::replace(
                                    &mut large.data,
                                    StagedLargeData::Bytes(Vec::new()),
                                );
                                uploads.push((key, large.bucket_segment, data.into_body()));
                            }
                        }
                        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                        reg.large_in_flight = true;
                        reg.large_cancel = Some(cancel_tx);
                        started_large = true;
                        let cell = reg.cell;
                        let sink = reg.sink.clone();
                        let uploader = reg.large_uploader.clone();
                        self.large_uploads.push(
                            async move {
                                let result = if uploads.is_empty() {
                                    Some(Ok(()))
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = cancel_rx => None,
                                        res = uploader.upload_large(uploads) => Some(res),
                                    }
                                };
                                LargeUploadOutcome {
                                    reg_id,
                                    cell,
                                    stream_epoch: active_stream,
                                    sink,
                                    commits,
                                    holdings,
                                    result,
                                }
                            }
                            .boxed(),
                        );
                        continue;
                    }
                    batch_commits = batch_commits.saturating_add(commits.len());
                    batch_bytes = batch_bytes.saturating_add(used_bytes);
                    last_id = reg_id;
                    out.push(CellBatch {
                        reg_id,
                        cell: reg.cell,
                        wal_epoch: reg.wal_epoch,
                        keys: reg.keys.clone(),
                        sink: reg.sink.clone(),
                        cold: reg.large_uploader.clone(),
                        commits,
                        holdings,
                    });
                }
            }
            self.rr_cursor = last_id;
            if out.is_empty() && started_large {
                // Only large-extent uploads were started on this pass; loop to await their
                // completion or new inline commits from other cells.
                continue;
            }
            let stopped_now = self.hub.state.lock().unwrap().stopped;
            return (out, stopped_now);
        }
    }

    fn halt_cell_on_drop(&self, reg_id: u64, sink: &FastWalSink, last_ep: u64) {
        let mut urge = false;
        {
            let mut s = self.hub.state.lock().unwrap();
            if let Some(reg) = s.cells.get_mut(&reg_id) {
                if last_ep > sink.head_acked() {
                    reg.halted_until = reg.halted_until.max(last_ep);
                }
                sink.set_degraded_flag(true);
                urge = true;
            }
        }
        if urge {
            sink.urge_cold_now();
        }
    }

    fn halt_uncovered_cells(&self, encoded_cells: &[EncodedCell]) {
        for ec in encoded_cells {
            if ec.sink.head_acked() < ec.last_ep {
                self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
            }
        }
    }

    fn degrade_active_stream_cells(&self, stream_epoch: u64) {
        let to_urge: Vec<Arc<FastWalSink>> = {
            let s = self.hub.state.lock().unwrap();
            s.cells
                .values()
                .filter(|r| r.stream_epoch == stream_epoch)
                .filter_map(|r| (!r.sink.set_degraded_flag(true)).then(|| r.sink.clone()))
                .collect()
        };
        for sink in to_urge {
            sink.urge_cold_now();
        }
    }

    async fn flush_batches(&mut self, mut batches: Vec<CellBatch>) {
        // Drop any commits already covered by cold heads while keeping remaining `Holding` guards.
        batches.retain_mut(|cb| {
            let acked = cb.sink.head_acked();
            let mut kept_c = Vec::with_capacity(cb.commits.len());
            let mut kept_h = Vec::with_capacity(cb.holdings.len());
            for (c, h) in cb.commits.drain(..).zip(cb.holdings.drain(..)) {
                if c.epoch > acked {
                    kept_c.push(c);
                    kept_h.push(h);
                }
            }
            cb.commits = kept_c;
            cb.holdings = kept_h;
            !cb.commits.is_empty()
        });
        if batches.is_empty() {
            return;
        }

        let hard_limit = self
            .hub
            .max_segment_bytes
            .min(MAX_RECOVERY_WAL_OBJECT_BYTES.saturating_sub(SHARED_SEGMENT_OVERHEAD));
        let mut encoded_cells: Vec<EncodedCell> = Vec::with_capacity(batches.len());
        for cb in batches {
            let last_ep = cb.commits.last().map_or(0, |c| c.epoch);
            let wire_commits: Vec<FastWalCommit> =
                cb.commits.into_iter().map(StagedCommit::into_wire_commit).collect();
            let sz = bincode::serialized_size(&wire_commits).unwrap_or(u64::MAX);
            let single_len = self.codec.batch_len(true, &[sz]).unwrap_or(u64::MAX);
            if sz > MAX_RECORD_PAYLOAD as u64 || single_len > hard_limit {
                log::warn!(
                    "cladefs: shared fast WAL batch for {} ({sz} bytes, encoded {single_len}) \
                     exceeds recovery limit {hard_limit}; halting cell until cold head catches up",
                    cb.cell
                );
                self.halt_cell_on_drop(cb.reg_id, &cb.sink, last_ep);
                continue;
            }
            encoded_cells.push(EncodedCell {
                reg_id: cb.reg_id,
                cell: cb.cell,
                wal_epoch: cb.wal_epoch,
                keys: cb.keys,
                sink: cb.sink,
                cold: cb.cold,
                last_ep,
                wire_commits,
                payload_len: sz,
                _holdings: cb.holdings,
            });
        }
        if encoded_cells.is_empty() {
            return;
        }

        // Partition `encoded_cells` into sub-batches that each fit strictly within `hard_limit`
        // even on a fresh segment (its stream's header included; `hard_limit` leaves room for a
        // terminal marker, `#3938`).
        let mut sub_batches: Vec<Vec<EncodedCell>> = Vec::new();
        let mut cur: Vec<EncodedCell> = Vec::new();
        let mut cur_lens: Vec<u64> = Vec::new();
        for item in encoded_cells {
            cur_lens.push(item.payload_len);
            let would_len = self.codec.batch_len(true, &cur_lens).unwrap_or(u64::MAX);
            if !cur.is_empty() && (cur.len() >= MAX_SHARED_BATCH_ENTRIES || would_len > hard_limit)
            {
                cur_lens.pop();
                sub_batches.push(std::mem::take(&mut cur));
                cur_lens.clear();
                cur_lens.push(item.payload_len);
            }
            cur.push(item);
        }
        if !cur.is_empty() {
            sub_batches.push(cur);
        }

        let mut sub_iter = sub_batches.into_iter();
        while let Some(sub) = sub_iter.next() {
            if !self.flush_sub_batch(sub, hard_limit).await {
                // Halt any remaining unprocessed sub-batches so a later append can never
                // acknowledge across a dropped commit gap (`#4060`).
                for remaining in sub_iter {
                    self.halt_uncovered_cells(&remaining);
                }
                return;
            }
        }
    }

    /// Acquires an upload [`Budget`] slot while continuing to poll driver-owned background futures
    /// (`large_uploads`, `reactivations`, `cold_checks`, `retry_timers`) so reconciliation can
    /// NEVER self-deadlock on a slot held by an in-flight large upload (`#4146`).
    async fn hold_upload_budget_polling(
        &mut self,
        budget: &Arc<Budget>,
        bytes: u64,
    ) -> bucket_cell::fetch::Slot {
        let hold = budget.hold(Priority::Demand, bytes);
        tokio::pin!(hold);
        loop {
            let large_fut = async {
                if self.large_uploads.is_empty() {
                    std::future::pending().await
                } else {
                    self.large_uploads.next().await
                }
            };
            let react_fut = async {
                if self.reactivations.is_empty() {
                    std::future::pending().await
                } else {
                    self.reactivations.next().await
                }
            };
            let check_fut = async {
                if self.cold_checks.is_empty() {
                    std::future::pending().await
                } else {
                    self.cold_checks.next().await
                }
            };
            let retry_fut = async {
                if self.retry_timers.is_empty() {
                    std::future::pending().await
                } else {
                    self.retry_timers.next().await
                }
            };
            tokio::select! {
                biased;
                permit = &mut hold => return permit,
                Some(outcome) = large_fut => self.finish_large_upload(outcome),
                Some(outcome) = react_fut => self.finish_reactivation(outcome),
                Some(outcome) = check_fut => self.finish_cold_check(outcome),
                Some(wake) = retry_fut => self.handle_retry_wake(wake),
            }
        }
    }

    /// Bounded, memory-budgeted raw read of a fast WAL segment for `Precondition` reconciliation
    /// (`#4063`, `#4146`), preserving raw `bucket::Error` visibility for the driver and polling
    /// background `large_uploads` while waiting for any upload-budget grant so the driver never
    /// deadlocks itself.
    async fn read_segment_for_reconcile(
        &mut self,
        key: &str,
        hot_budget: Option<Arc<HotBudget>>,
        upload_budget: Option<Arc<Budget>>,
    ) -> Result<(Vec<u8>, Holding), ReconcileReadError> {
        let fast = self.fast_bucket.clone();
        let meta = fast.head(key).await.map_err(ReconcileReadError::Bucket)?;
        if meta.size > MAX_RECOVERY_WAL_OBJECT_BYTES {
            return Err(ReconcileReadError::Oversize(meta.size));
        }
        let _upload_slot = match upload_budget {
            Some(ref b) => Some(self.hold_upload_budget_polling(b, meta.size).await),
            None => None,
        };
        let mut holding = Holding::on(hot_budget);
        holding.hold(meta.size);
        let bytes = if meta.size == 0 {
            Vec::new()
        } else {
            fast.get_range(key, ByteRange::Bounded(0..meta.size))
                .await
                .map_err(ReconcileReadError::Bucket)?
        };
        let after = fast.head(key).await.map_err(ReconcileReadError::Bucket)?;
        if after.version != meta.version
            || after.size != meta.size
            || bytes.len() as u64 != meta.size
        {
            return Err(ReconcileReadError::Changed);
        }
        Ok((bytes, holding))
    }

    /// Interruptible credential-refresh probe on `bucket::Error::Expired` (`#4074`): sends cheap
    /// `HEAD` probes until credentials recover rather than resending a multi-MiB encrypted batch.
    /// Returns `Ok(true)` once ready to resend, `Ok(false)` if interrupted (covered/stopped/rotated),
    /// or `Err(bucket::Error)` on permanent refusal.
    async fn probe_expired_interruptible(
        &mut self,
        key: &str,
        encoded_cells: &[EncodedCell],
        batch_stream_epoch: u64,
    ) -> Result<bool, bucket::Error> {
        self.degrade_active_stream_cells(batch_stream_epoch);
        let mut checks = 0u32;
        loop {
            if Self::all_cells_covered(encoded_cells) {
                return Ok(false);
            }
            checks = checks.saturating_add(1);
            let delay = Duration::from_millis((50u64 << checks.min(7)).min(5_000));
            if !self.sleep_interruptible(delay, encoded_cells, batch_stream_epoch).await {
                return Ok(false);
            }
            match self.fast_bucket.head(key).await {
                Ok(_) | Err(bucket::Error::NotFound) => return Ok(true),
                Err(err @ (bucket::Error::Refused(_) | bucket::Error::Unsupported)) => {
                    return Err(err);
                }
                // Any other answer, credentials still expired among them: probe again.
                Err(_) => {}
            }
        }
    }

    /// Appends one bounded sub-batch while holding both its staged plaintext `Holding` guards
    /// (`#3939`) and an explicit `Holding` for the encoded wire buffer (`#4066`).
    /// Returns `true` if more sub-batches may proceed, `false` if the stream rotated/stopped.
    async fn flush_sub_batch(&mut self, encoded_cells: Vec<EncodedCell>, hard_limit: u64) -> bool {
        let total_commits: usize = encoded_cells.iter().map(|ec| ec.wire_commits.len()).sum();
        let payload_lens: Vec<u64> = encoded_cells.iter().map(|ec| ec.payload_len).collect();
        let hot_budget = encoded_cells.iter().find_map(|ec| ec.sink.hot_budget());
        let upload_budget = encoded_cells.iter().find_map(|ec| ec.cold.upload_budget());

        if self.hub.state.lock().unwrap().stream_epoch > self.active_stream_epoch {
            self.halt_uncovered_cells(&encoded_cells);
            self.sync_stream_epoch();
            return false;
        }

        // Step 2: proactive segment rollover (`rollBeforeLimit`, `rollBeforeNext`, `#3938`).
        if let Some(open) = &self.open {
            let exact_append_len =
                open.codec.batch_len(open.offset == 0, &payload_lens).unwrap_or(u64::MAX);
            let hit_parts =
                rules().wal_rolls_before_limit && open.appends >= self.hub.max_writer_appends;
            let hit_bytes =
                open.offset > 0 && open.offset.saturating_add(exact_append_len) > hard_limit;
            if hit_parts || hit_bytes {
                if !self.roll_current_segment(&encoded_cells).await {
                    self.halt_uncovered_cells(&encoded_cells);
                    return false;
                }
            }
        }

        if self.open.is_none() {
            self.open_next_segment();
        }

        let batch_stream_epoch = self.active_stream_epoch;
        let salts: Vec<extent_keys::Salt> =
            (0..encoded_cells.len()).map(|_| extent_keys::Salt::random()).collect();
        // The segment appended to, and its stream's codec, which sizes, encodes and inspects
        // every record of it.
        let (mut header, mut codec, mut start_offset) = {
            let open = self.open.as_ref().expect("open shared segment");
            (open.header, open.codec.clone(), open.offset)
        };
        let encode = |codec: &StreamCodec, header: &SharedWalHeader, start_offset: u64| {
            Self::encode_payload(codec, header, start_offset, &encoded_cells, &salts, &hot_budget)
        };
        let mut payload = match encode(&codec, &header, start_offset) {
            Ok(encoded) => encoded,
            Err(err) => {
                log::error!("cladefs: encoding shared fast WAL batch failed: {err}");
                for ec in &encoded_cells {
                    self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
                }
                return true;
            }
        };
        debug_assert!(
            start_offset.saturating_add(payload.len()) <= hard_limit,
            "shared WAL segment would exceed recovery limit"
        );
        let mut key = header.key();

        let started = Instant::now();
        let mut transient_failures = 0u32;
        let mut in_progress = 0u32;
        loop {
            fail::fail_point!("fast_wal::shared_append");
            match self.fast_bucket.append(&key, start_offset, payload.bytes.clone()).await {
                Ok(new_len) => {
                    let rtt = started.elapsed();
                    self.record_append_success(&encoded_cells, batch_stream_epoch, new_len, None);
                    self.batcher.observe(total_commits, rtt);
                    return true;
                }
                Err(bucket::Error::Precondition | bucket::Error::AlreadyExists)
                    if !rules().wal_offset_checked =>
                {
                    let new_offset = match self.fast_bucket.head(&key).await {
                        Ok(meta) => meta.size,
                        Err(bucket::Error::NotFound) => 0,
                        Err(err) => {
                            self.abort_stream_on(&key, &err);
                            return false;
                        }
                    };
                    start_offset = new_offset;
                    match encode(&codec, &header, start_offset) {
                        Ok(encoded) => payload = encoded,
                        Err(err) => {
                            self.abort_stream_on(&key, &err);
                            return false;
                        }
                    }
                }
                Err(bucket::Error::Precondition | bucket::Error::AlreadyExists) => {
                    // Reconcile lost-reply retry, transient 409 write-in-progress, or late
                    // timed-out batch before assuming a takeover fence (`#3937`, `#4063`, `#4067`).
                    match self
                        .read_segment_for_reconcile(&key, hot_budget.clone(), upload_budget.clone())
                        .await
                    {
                        Ok((bytes, _read_holding)) => {
                            if let Some(tombstone) = codec.as_tombstone(&bytes, &header) {
                                match tombstone {
                                    Ok(SharedTombstone::EmptyFence { .. }) => {
                                        if !rules().wal_shared_degrade_on_fence {
                                            // Fault-injection mode (board 16171): rotate without
                                            // degrading and append directly to the new stream.
                                            (header, codec) = self.reopen_after_fence();
                                            key = header.key();
                                            start_offset = 0;
                                            match encode(&codec, &header, start_offset) {
                                                Ok(encoded) => {
                                                    payload = encoded;
                                                    continue;
                                                }
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefs: shared fast WAL {key}: encoding its batch: {err}"
                                                    );
                                                    return false;
                                                }
                                            }
                                        }
                                        self.halt_uncovered_cells(&encoded_cells);
                                        self.handle_stream_fenced();
                                        return false;
                                    }
                                    Ok(SharedTombstone::Rolled { .. }) => {
                                        log::error!(
                                            "cladefs: shared fast WAL {key} unexpectedly holds \
                                             CFTT rolled tombstone at offset {start_offset}; \
                                             rotating without overwriting"
                                        );
                                        self.halt_uncovered_cells(&encoded_cells);
                                        self.abort_stream_without_overwrite();
                                        return false;
                                    }
                                    Err(err) => {
                                        log::error!(
                                            "cladefs: shared fast WAL {key} holds an invalid \
                                             tombstone ({err}); rotating without overwriting"
                                        );
                                        self.halt_uncovered_cells(&encoded_cells);
                                        self.abort_stream_without_overwrite();
                                        return false;
                                    }
                                }
                            }
                            match codec.inspect_segment(
                                &bytes,
                                &header,
                                start_offset,
                                &payload.bytes,
                            ) {
                                Ok(insp) if insp.matches_at_offset => {
                                    // Our exact batch already landed (lost-reply retry)!
                                    let rtt = started.elapsed();
                                    let landed_end = start_offset.saturating_add(payload.len());
                                    let cur_len = bytes.len() as u64;
                                    self.record_append_success(
                                        &encoded_cells,
                                        batch_stream_epoch,
                                        cur_len,
                                        Some(insp.batch_count),
                                    );
                                    self.batcher.observe(total_commits, rtt);
                                    if insp.ended_by_fence {
                                        self.handle_stream_fenced();
                                        return false;
                                    }
                                    if insp.ended_by_roll || cur_len > landed_end {
                                        self.abort_stream_without_overwrite();
                                        return false;
                                    }
                                    return true;
                                }
                                Ok(insp)
                                    if !insp.ended_by_fence
                                        && !insp.ended_by_roll
                                        && bytes.len() as u64 == start_offset
                                        && in_progress + 1 < FENCE_REFUSALS =>
                                {
                                    // Unchanged at `start_offset` and unfenced: S3 409 write in
                                    // progress. Pause interruptibly and retry.
                                    in_progress = in_progress.saturating_add(1);
                                    let delay = Duration::from_millis(
                                        (50u64 << in_progress.min(7)).min(5_000),
                                    );
                                    if !self
                                        .sleep_interruptible(
                                            delay,
                                            &encoded_cells,
                                            batch_stream_epoch,
                                        )
                                        .await
                                    {
                                        return false;
                                    }
                                }
                                Ok(insp)
                                    if !insp.ended_by_fence
                                        && !insp.ended_by_roll
                                        && (bytes.len() as u64) > start_offset =>
                                {
                                    // An earlier timed-out batch of our own stream landed late.
                                    // Advance cursor and re-encode (rolling first if needed).
                                    let cur_len = bytes.len() as u64;
                                    if let Some(open) = self.open.as_mut() {
                                        open.offset = cur_len;
                                        open.appends = open.appends.max(insp.batch_count);
                                    }
                                    let next_append_len =
                                        codec.batch_len(false, &payload_lens).unwrap_or(u64::MAX);
                                    if cur_len.saturating_add(next_append_len) > hard_limit
                                        || (rules().wal_rolls_before_limit
                                            && insp.batch_count >= self.hub.max_writer_appends)
                                    {
                                        if !self.roll_current_segment(&encoded_cells).await {
                                            self.halt_uncovered_cells(&encoded_cells);
                                            return false;
                                        }
                                        let open = self.open_next_segment();
                                        (header, codec) = (open.header, open.codec.clone());
                                        key = header.key();
                                        start_offset = 0;
                                    } else {
                                        start_offset = cur_len;
                                    }
                                    match encode(&codec, &header, start_offset) {
                                        Ok(encoded) => payload = encoded,
                                        Err(err) => {
                                            log::error!(
                                                "cladefs: shared fast WAL {key}: encoding its batch: {err}"
                                            );
                                            for ec in &encoded_cells {
                                                self.halt_cell_on_drop(
                                                    ec.reg_id, &ec.sink, ec.last_ep,
                                                );
                                            }
                                            return true;
                                        }
                                    }
                                }
                                Ok(insp) if insp.ended_by_fence => {
                                    // Verified takeover fence (`CFWX`, `#4067`)!
                                    log::warn!(
                                        "cladefs: shared fast WAL {key} fenced at offset \
                                         {start_offset}; rotating host stream epoch"
                                    );
                                    if !rules().wal_shared_degrade_on_fence {
                                        // Fault-injection mode (board 16171): rotate to the next
                                        // stream epoch WITHOUT degrading or waiting for cold-head
                                        // reactivation and append `encoded_cells` directly there.
                                        (header, codec) = self.reopen_after_fence();
                                        key = header.key();
                                        start_offset = 0;
                                        match encode(&codec, &header, start_offset) {
                                            Ok(encoded) => {
                                                payload = encoded;
                                                continue;
                                            }
                                            Err(err) => {
                                                log::error!(
                                                    "cladefs: shared fast WAL {key}: encoding its batch: {err}"
                                                );
                                                return false;
                                            }
                                        }
                                    }
                                    self.halt_uncovered_cells(&encoded_cells);
                                    self.handle_stream_fenced();
                                    return false;
                                }
                                Ok(insp) => {
                                    // Unfenced persistent conflict (exhausted 409 retries or
                                    // unexpected roll): NOT a verified fence (`#4067`). Rotate
                                    // without overwriting the segment with `CFTX`.
                                    log::error!(
                                        "cladefs: shared fast WAL {key} persistent conflict at \
                                         offset {start_offset} (insp={insp:?}, retries={in_progress}); \
                                         rotating without overwriting"
                                    );
                                    self.halt_uncovered_cells(&encoded_cells);
                                    self.abort_stream_without_overwrite();
                                    return false;
                                }
                                Err(err) => {
                                    // Corrupt segment framing: NEVER overwrite evidence with `CFTX`
                                    // (`#4067`).
                                    log::error!(
                                        "cladefs: shared fast WAL {key} corrupt framing during \
                                         reconcile ({err}); rotating without overwriting"
                                    );
                                    self.halt_uncovered_cells(&encoded_cells);
                                    self.abort_stream_without_overwrite();
                                    return false;
                                }
                            }
                        }
                        Err(ReconcileReadError::Changed) => {
                            // Object changed between HEAD and post-read HEAD: retry loop cleanly.
                            continue;
                        }
                        Err(ReconcileReadError::Oversize(size)) => {
                            log::error!(
                                "cladefs: shared fast WAL {key} size {size} exceeds recovery \
                                 limit {MAX_RECOVERY_WAL_OBJECT_BYTES}; rotating without overwriting"
                            );
                            self.halt_uncovered_cells(&encoded_cells);
                            self.abort_stream_without_overwrite();
                            return false;
                        }
                        Err(ReconcileReadError::Bucket(bucket::Error::NotFound))
                            if start_offset == 0 && in_progress + 1 < FENCE_REFUSALS =>
                        {
                            in_progress = in_progress.saturating_add(1);
                            let delay =
                                Duration::from_millis((50u64 << in_progress.min(7)).min(5_000));
                            if !self
                                .sleep_interruptible(delay, &encoded_cells, batch_stream_epoch)
                                .await
                            {
                                return false;
                            }
                        }
                        Err(ReconcileReadError::Bucket(bucket::Error::NotFound)) => {
                            log::error!(
                                "cladefs: shared fast WAL {key} missing during reconcile at \
                                 offset {start_offset}; rotating without overwriting"
                            );
                            self.halt_uncovered_cells(&encoded_cells);
                            self.abort_stream_without_overwrite();
                            return false;
                        }
                        Err(ReconcileReadError::Bucket(bucket::Error::Expired)) => {
                            match self
                                .probe_expired_interruptible(
                                    &key,
                                    &encoded_cells,
                                    batch_stream_epoch,
                                )
                                .await
                            {
                                Ok(true) => continue,
                                Ok(false) => return false,
                                Err(err) => {
                                    log::error!(
                                        "cladefs: shared fast WAL {key} expired-probe refused \
                                         ({err}); halting uncovered cells"
                                    );
                                    self.halt_uncovered_cells(&encoded_cells);
                                    return false;
                                }
                            }
                        }
                        Err(ReconcileReadError::Bucket(bucket::Error::Unavailable)) => {
                            self.degrade_active_stream_cells(batch_stream_epoch);
                            if !self
                                .handle_transient_append_error(
                                    &key,
                                    &encoded_cells,
                                    batch_stream_epoch,
                                    &mut transient_failures,
                                    "reconcile get unavailable",
                                )
                                .await
                            {
                                return false;
                            }
                        }
                        Err(ReconcileReadError::Bucket(err)) => {
                            log::error!(
                                "cladefs: shared fast WAL {key} reconcile refused ({err}); \
                                 halting uncovered cells until cold catches up"
                            );
                            for ec in &encoded_cells {
                                self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
                            }
                            return false;
                        }
                    }
                }
                Err(bucket::Error::Unsupported | bucket::Error::Refused(_)) => {
                    log::error!(
                        "cladefs: shared fast WAL append {key} permanently refused; \
                         halting uncovered cells until cold catches up"
                    );
                    for ec in &encoded_cells {
                        self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
                    }
                    return false;
                }
                Err(bucket::Error::Expired) => {
                    // Probe credential refresh via cheap HEAD before resending payload (`#4074`).
                    match self
                        .probe_expired_interruptible(&key, &encoded_cells, batch_stream_epoch)
                        .await
                    {
                        Ok(true) => continue,
                        Ok(false) => return false,
                        Err(err) => {
                            log::error!(
                                "cladefs: shared fast WAL {key} expired-probe refused ({err}); \
                                 halting uncovered cells until cold catches up"
                            );
                            self.halt_uncovered_cells(&encoded_cells);
                            return false;
                        }
                    }
                }
                Err(bucket::Error::Unavailable | bucket::Error::NotFound) => {
                    self.degrade_active_stream_cells(batch_stream_epoch);
                    if !self
                        .handle_transient_append_error(
                            &key,
                            &encoded_cells,
                            batch_stream_epoch,
                            &mut transient_failures,
                            "append transient failure",
                        )
                        .await
                    {
                        return false;
                    }
                }
            }
        }
    }

    /// Opens the next segment of the active stream for appends, under the stream's codec.
    fn open_next_segment(&mut self) -> &OpenSharedSegment {
        let seg = self.next_segment;
        self.next_segment = self.next_segment.saturating_add(1);
        {
            let mut s = self.hub.state.lock().unwrap();
            if s.stream_epoch == self.active_stream_epoch {
                s.cur_seg = seg;
                s.stream_written = true;
            }
        }
        self.open.insert(OpenSharedSegment {
            header: SharedWalHeader {
                host_incarnation: self.hub.host_incarnation,
                stream_epoch: self.active_stream_epoch,
                segment: seg,
            },
            codec: self.codec.clone(),
            offset: 0,
            appends: 0,
            cell_max_epochs: BTreeMap::new(),
        })
    }

    /// Fault-injection mode (`!wal_shared_degrade_on_fence`, board 16171): moves past the fenced
    /// stream without degrading its cells and opens the next stream's first segment, whose header
    /// and codec it gives.
    fn reopen_after_fence(&mut self) -> (SharedWalHeader, StreamCodec) {
        self.handle_stream_fenced();
        let open = self.open_next_segment();
        (open.header, open.codec.clone())
    }

    /// `encoded_cells`' batch at `start_offset` of the segment `header` names, by `codec`, its
    /// bytes held against `hot_budget` while they live (`#4066`).
    fn encode_payload(
        codec: &StreamCodec,
        header: &SharedWalHeader,
        start_offset: u64,
        encoded_cells: &[EncodedCell],
        salts: &[extent_keys::Salt],
        hot_budget: &Option<Arc<HotBudget>>,
    ) -> Result<Payload, bucket_cell::Error> {
        let inputs: Vec<SharedBatchInput<'_>> = encoded_cells
            .iter()
            .zip(salts)
            .map(|(ec, salt)| SharedBatchInput {
                cell: ec.cell,
                cell_epoch: ec.wal_epoch,
                keys: &ec.keys,
                salt: *salt,
                commits: &ec.wire_commits,
            })
            .collect();
        let buf = codec.encode_batch(header, start_offset, &inputs)?;
        let mut holding = Holding::on(hot_budget.clone());
        holding.hold(buf.capacity() as u64);
        Ok(Payload { bytes: Bytes::from(buf), _holding: holding })
    }

    fn record_append_success(
        &mut self,
        encoded_cells: &[EncodedCell],
        batch_stream_epoch: u64,
        new_len: u64,
        reconciled_appends: Option<u32>,
    ) {
        let open = self.open.as_mut().expect("open shared segment");
        open.offset = new_len;
        open.appends = match reconciled_appends {
            Some(n) => open.appends.max(n),
            None => open.appends.saturating_add(1),
        };
        for ec in encoded_cells {
            open.cell_max_epochs
                .entry(ec.cell)
                .and_modify(|dep| {
                    if ec.last_ep > dep.max_commit_epoch {
                        dep.max_commit_epoch = ec.last_ep;
                    }
                })
                .or_insert_with(|| RolledDep {
                    cell: ec.cell,
                    wal_epoch: ec.wal_epoch,
                    max_commit_epoch: ec.last_ep,
                    sink: ec.sink.clone(),
                    cold: ec.cold.clone(),
                });
        }
        // Linearize `degraded = false` under `hub.state` lock so an in-flight append on an
        // outgoing stream can NEVER clear `degraded = true` set by `advance_past_fenced` (`#3935`).
        {
            let mut s = self.hub.state.lock().unwrap();
            let stream_still_active = s.stream_epoch == batch_stream_epoch;
            for ec in encoded_cells {
                if let Some(reg) = s.cells.get_mut(&ec.reg_id) {
                    reg.last_appended_epoch = reg.last_appended_epoch.max(ec.last_ep);
                    if stream_still_active
                        && reg.stream_epoch == batch_stream_epoch
                        && (ec.sink.head_acked() >= reg.halted_until || !rules().wal_contiguous)
                    {
                        ec.sink.set_degraded_flag(false);
                    }
                }
            }
        }
        for ec in encoded_cells {
            ec.sink.mark_durable(ec.last_ep);
        }
    }

    fn all_cells_covered(encoded_cells: &[EncodedCell]) -> bool {
        if !rules().wal_contiguous {
            return true;
        }
        encoded_cells.iter().all(|ec| ec.sink.head_acked() >= ec.last_ep)
    }

    async fn sleep_interruptible(
        &mut self,
        delay: Duration,
        encoded_cells: &[EncodedCell],
        batch_stream_epoch: u64,
    ) -> bool {
        let mut sleep = (self.clock)(delay);
        loop {
            if Self::all_cells_covered(encoded_cells) {
                return false;
            }
            let (stopped, rotated) = {
                let s = self.hub.state.lock().unwrap();
                (s.stopped, s.stream_epoch > batch_stream_epoch)
            };
            if stopped || rotated {
                for ec in encoded_cells {
                    if ec.sink.head_acked() < ec.last_ep {
                        self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
                    }
                }
                if rotated {
                    self.sync_stream_epoch();
                }
                return false;
            }
            if self.wait_for_event(Some(&mut sleep)).await {
                return true;
            }
        }
    }

    async fn handle_transient_append_error(
        &mut self,
        key: &str,
        encoded_cells: &[EncodedCell],
        batch_stream_epoch: u64,
        transient_failures: &mut u32,
        reason: &str,
    ) -> bool {
        if Self::all_cells_covered(encoded_cells) {
            return false;
        }
        let (stopped, rotated) = {
            let s = self.hub.state.lock().unwrap();
            (s.stopped, s.stream_epoch > batch_stream_epoch)
        };
        if stopped || rotated {
            for ec in encoded_cells {
                if ec.sink.head_acked() < ec.last_ep {
                    self.halt_cell_on_drop(ec.reg_id, &ec.sink, ec.last_ep);
                }
            }
            if rotated {
                self.sync_stream_epoch();
            }
            return false;
        }
        *transient_failures = transient_failures.saturating_add(1);
        let delay = Duration::from_millis((50u64 << (*transient_failures).min(7)).min(5_000));
        log::warn!("cladefs: shared fast WAL {key} {reason}; retrying after {delay:?}");
        self.sleep_interruptible(delay, encoded_cells, batch_stream_epoch).await
    }

    async fn roll_current_segment(&mut self, pending_cells: &[EncodedCell]) -> bool {
        let Some(open) = self.open.as_ref() else { return true };
        // The roll is the segment's own stream's record, under its codec.
        let (header, codec, offset) = (open.header, open.codec.clone(), open.offset);
        let batch_stream_epoch = header.stream_epoch;
        let key = header.key();
        let hot_budget = pending_cells.iter().find_map(|ec| ec.sink.hot_budget());
        let upload_budget = pending_cells.iter().find_map(|ec| ec.cold.upload_budget());
        let rolled_bytes = match codec.encode_rolled(&header, offset) {
            Ok(b) => Bytes::from(b),
            Err(err) => {
                log::error!("cladefs: encoding shared fast WAL roll failed: {err}");
                self.abort_stream_without_overwrite();
                return false;
            }
        };
        if rules().wal_rolls_before_next {
            let mut failures = 0u32;
            let mut in_progress = 0u32;
            loop {
                match self.fast_bucket.append(&key, offset, rolled_bytes.clone()).await {
                    Ok(_) => break,
                    Err(bucket::Error::Precondition | bucket::Error::AlreadyExists) => {
                        // Reconcile whether our `CFWS` roll already landed (lost reply) or a
                        // transient 409 write-in-progress occurred before assuming fence
                        // (`#3937`, `#4062`, `#4063`, `#4067`).
                        match self
                            .read_segment_for_reconcile(
                                &key,
                                hot_budget.clone(),
                                upload_budget.clone(),
                            )
                            .await
                        {
                            Ok((bytes, _read_holding)) => {
                                if let Some(tombstone) = codec.as_tombstone(&bytes, &header) {
                                    match tombstone {
                                        Ok(SharedTombstone::Rolled { .. }) => break,
                                        Ok(SharedTombstone::EmptyFence { .. }) => {
                                            self.handle_stream_fenced();
                                            return false;
                                        }
                                        Err(err) => {
                                            log::error!(
                                                "cladefs: shared fast WAL roll {key} invalid \
                                                 tombstone ({err}); rotating without overwriting"
                                            );
                                            self.abort_stream_without_overwrite();
                                            return false;
                                        }
                                    }
                                }
                                match codec.inspect_segment(&bytes, &header, offset, &rolled_bytes)
                                {
                                    Ok(insp) if insp.ended_by_roll => break,
                                    Ok(insp) if insp.ended_by_fence => {
                                        self.handle_stream_fenced();
                                        return false;
                                    }
                                    Ok(_)
                                        if bytes.len() as u64 == offset
                                            && in_progress + 1 < FENCE_REFUSALS =>
                                    {
                                        in_progress = in_progress.saturating_add(1);
                                        let delay = Duration::from_millis(
                                            (50u64 << in_progress.min(7)).min(5_000),
                                        );
                                        if !self
                                            .sleep_interruptible(
                                                delay,
                                                pending_cells,
                                                batch_stream_epoch,
                                            )
                                            .await
                                        {
                                            return false;
                                        }
                                    }
                                    Ok(insp) => {
                                        log::error!(
                                            "cladefs: shared fast WAL roll {key} persistent \
                                             conflict (insp={insp:?}, retries={in_progress}); \
                                             rotating without overwriting"
                                        );
                                        self.abort_stream_without_overwrite();
                                        return false;
                                    }
                                    Err(err) => {
                                        log::error!(
                                            "cladefs: shared fast WAL roll {key} corrupt framing \
                                             ({err}); rotating without overwriting"
                                        );
                                        self.abort_stream_without_overwrite();
                                        return false;
                                    }
                                }
                            }
                            Err(ReconcileReadError::Changed) => continue,
                            Err(ReconcileReadError::Oversize(size)) => {
                                log::error!(
                                    "cladefs: shared fast WAL roll {key} size {size} exceeds \
                                     recovery limit; rotating without overwriting"
                                );
                                self.abort_stream_without_overwrite();
                                return false;
                            }
                            Err(ReconcileReadError::Bucket(bucket::Error::Expired)) => {
                                match self
                                    .probe_expired_interruptible(
                                        &key,
                                        pending_cells,
                                        batch_stream_epoch,
                                    )
                                    .await
                                {
                                    Ok(true) => continue,
                                    Ok(false) => return false,
                                    Err(err) => {
                                        self.abort_stream_on(&key, &err);
                                        return false;
                                    }
                                }
                            }
                            Err(ReconcileReadError::Bucket(bucket::Error::Unavailable)) => {
                                self.degrade_active_stream_cells(batch_stream_epoch);
                                if !self
                                    .handle_transient_append_error(
                                        &key,
                                        pending_cells,
                                        batch_stream_epoch,
                                        &mut failures,
                                        "roll reconcile unavailable",
                                    )
                                    .await
                                {
                                    return false;
                                }
                            }
                            Err(ReconcileReadError::Bucket(_)) => {
                                self.abort_stream_without_overwrite();
                                return false;
                            }
                        }
                    }
                    Err(bucket::Error::Unsupported | bucket::Error::Refused(_)) => {
                        self.abort_stream_without_overwrite();
                        return false;
                    }
                    Err(bucket::Error::Expired) => {
                        match self
                            .probe_expired_interruptible(&key, pending_cells, batch_stream_epoch)
                            .await
                        {
                            Ok(true) => continue,
                            Ok(false) => return false,
                            Err(err) => {
                                self.abort_stream_on(&key, &err);
                                return false;
                            }
                        }
                    }
                    Err(bucket::Error::Unavailable | bucket::Error::NotFound) => {
                        self.degrade_active_stream_cells(batch_stream_epoch);
                        if !self
                            .handle_transient_append_error(
                                &key,
                                pending_cells,
                                batch_stream_epoch,
                                &mut failures,
                                "roll transient failure",
                            )
                            .await
                        {
                            // Keep `self.open` intact if we aborted because pending cells were
                            // cold-covered so we never open `seg + 1` without a roll marker.
                            return false;
                        }
                    }
                }
            }
        }
        let closed = self.open.take().expect("open segment checked above");
        self.rolled.push(RolledSharedSegment::of(closed, true));
        true
    }

    fn rotate_stream_on_driver(&mut self, degrade: bool, retire_open: bool) {
        let old_stream = self.active_stream_epoch;
        let next_stream = old_stream.saturating_add(1);
        let (target_stream, to_urge): (u64, Vec<Arc<FastWalSink>>) = {
            let mut s = self.hub.state.lock().unwrap();
            let target = s.stream_epoch.max(next_stream);
            if target > s.stream_epoch {
                s.begin(target, self.hub.version);
            }
            self.codec = s.codec.clone();
            let mut urge = Vec::new();
            for reg in s.cells.values_mut() {
                if reg.stream_epoch <= old_stream {
                    if degrade {
                        // Cancel any in-flight large upload on the outgoing stream (`#4064`).
                        let _ = reg.large_cancel.take();
                        let mut dropped_uncovered = false;
                        if let Some((commits, _holdings)) = reg.ready_large.take() {
                            let last_ep = commits.last().map_or(0, |c| c.epoch);
                            if last_ep > reg.sink.head_acked() {
                                reg.halted_until = reg.halted_until.max(last_ep);
                                dropped_uncovered = true;
                            }
                        }
                        if !reg.sink.set_degraded_flag(true) || dropped_uncovered {
                            urge.push(reg.sink.clone());
                        }
                    } else {
                        // Fault-injection mode (`!wal_shared_degrade_on_fence`, board 16171).
                        reg.stream_epoch = target;
                    }
                }
            }
            (target, urge)
        };
        for sink in to_urge {
            sink.urge_cold_now();
        }
        if retire_open {
            self.retire_open_segment();
        } else {
            self.open = None;
        }
        self.active_stream_epoch = target_stream;
        self.next_segment = 0;
    }

    fn handle_stream_fenced(&mut self) {
        self.rotate_stream_on_driver(rules().wal_shared_degrade_on_fence, true);
    }

    /// Rotates past an unverified corruption or persistent conflict WITHOUT queueing `self.open`
    /// for `CFTX` overwrite so evidence is preserved (`#4067`).
    fn abort_stream_without_overwrite(&mut self) {
        self.rotate_stream_on_driver(true, false);
    }

    /// Ends the stream on `err`, said in the log, rotating without overwriting.
    fn abort_stream_on(&mut self, key: &str, err: &dyn std::fmt::Display) {
        log::warn!("cladefs: shared fast WAL {key}: {err}; rotating without overwriting");
        self.abort_stream_without_overwrite();
    }
}

/// Helper invoked from `FastWalSink` to drop covered commits and inspect queue depth.
impl FastWalSink {
    pub(crate) fn drain_covered_and_count(&self) -> (usize, usize) {
        let acked = self.head_acked.load(Ordering::Acquire);
        let mut state = self.state.lock().unwrap();
        while state.queue.front().is_some_and(|(c, _)| c.epoch <= acked) {
            if let Some((dropped, _slot)) = state.queue.pop_front() {
                state.queued_bytes =
                    state.queued_bytes.saturating_sub(dropped.estimated_wal_bytes());
            }
        }
        (state.queue.len(), state.queued_bytes)
    }

    /// Pops up to `max_commits` / `max_bytes` commits from this sink, splitting inline-only
    /// prefixes from commits carrying large extents when `split_large` is true so one cell's cold
    /// large-extent upload never stalls inline-only cells (`#3948`). Only allows the first commit
    /// to exceed `max_bytes` when `allow_first_oversize` is true (`#3938`).
    pub(crate) fn pop_up_to_split(
        &self,
        max_commits: usize,
        max_bytes: usize,
        allow_first_oversize: bool,
        split_large: bool,
    ) -> (Vec<(StagedCommit, Holding)>, usize, bool) {
        let acked = self.head_acked.load(Ordering::Acquire);
        let mut state = self.state.lock().unwrap();
        while state.queue.front().is_some_and(|(c, _)| c.epoch <= acked) {
            if let Some((dropped, _slot)) = state.queue.pop_front() {
                state.queued_bytes =
                    state.queued_bytes.saturating_sub(dropped.estimated_wal_bytes());
            }
        }
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut has_large = false;
        while out.len() < max_commits
            && let Some((front, _)) = state.queue.front()
        {
            let front_has_large = split_large && !front.large_extents.is_empty();
            // Keep inline prefix separate from large-extent commits so inline commits flush
            // immediately without waiting for cold large uploads (`#3948`).
            if !out.is_empty() && front_has_large != has_large {
                break;
            }
            let est = front.estimated_wal_bytes();
            let exceeds = bytes.saturating_add(est) > max_bytes;
            if exceeds && (!out.is_empty() || !allow_first_oversize) {
                break;
            }
            if out.is_empty() {
                has_large = front_has_large;
            }
            let item = state.queue.pop_front().unwrap();
            state.queued_bytes = state.queued_bytes.saturating_sub(est);
            bytes = bytes.saturating_add(est);
            out.push(item);
        }
        (out, bytes, has_large)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_wal::{
        FastWalCommit, FastWalConfig, FastWalOpener, FastWalWriter, fence_and_recover,
    };
    use bucket_cell::layout::{ActiveWal, FastWal, Fsync};
    use bucket_cell::lifecycle;
    use bucket_cell::object_bucket::ObjectBucket;
    use event_listener::Event;
    use extent_keys::Salt;
    use object_store::memory::InMemory;

    fn mem_bucket() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    /// Writes a real commit segment into `writer`'s cold bucket and swaps the cold head before
    /// acknowledging the sink (`#3944`, `#4072`).
    async fn cold_upload_commit(
        writer: &Writer<ObjectBucket>,
        cell: CellId,
        seq: u64,
        payload: &[u8],
    ) {
        let mut chain = writer.chain();
        let encrypting = writer.keys().try_encrypting().unwrap();
        let mut builder = bucket_cell::batch::SegmentBuilder::default();
        let ext = ExtentId::new(cell.id, seq);
        builder.commit(bucket_cell::batch::Commit {
            tag: layout::tag(writer.epoch(), seq),
            extents: vec![(ext, payload.to_vec())],
            own: Vec::new(),
            own_preframed: Vec::new(),
            frees: Vec::new(),
            root: Some(format!("root-{}-{seq}", cell.id).into_bytes()),
            capacity: None,
            next_sequence: seq + 1,
        });
        let objects = builder.close(&mut chain).frame_as(&encrypting, writer.framing());
        let seg_num = writer.add_segment(objects).unwrap();
        writer.upload(seg_num).await.unwrap();
        writer.acknowledge().await.unwrap();
    }

    fn test_clock() -> Clock {
        Arc::new(|d| Box::pin(tokio::time::sleep(d)))
    }

    struct UnusedOpener;
    impl FastWalOpener for UnusedOpener {
        fn open(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
            let msg = format!("unexpected cross-bucket open for {url}");
            async move { Err(msg) }.boxed()
        }
    }

    fn make_commit(cell: CellId, wal_epoch: u64, seq: u64, payload: &[u8]) -> StagedCommit {
        StagedCommit {
            epoch: seq,
            tag: layout::tag(wal_epoch, seq),
            inline_extents: vec![(ExtentId::new(cell.id, seq), payload.to_vec())],
            large_extents: Vec::new(),
            frees: Vec::new(),
            root: Some(format!("root-{}-{}", cell.id, seq).into_bytes()),
            capacity: None,
            next_sequence: seq + 1,
            versions: Vec::new(),
        }
    }

    async fn wait_durable(sink: &FastWalSink, changed: &Event, target: u64) {
        loop {
            let listener = changed.listen();
            if sink.durable() >= target {
                return;
            }
            assert!(sink.failed().is_none(), "fast WAL sink failed: {:?}", sink.failed());
            listener.await;
        }
    }

    #[test]
    fn shared_fast_wal_multiplexes_cells_and_recovers_independently_on_crash() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            multiplexes_cells_and_recovers_independently_on_crash(version);
        }
    }

    fn multiplexes_cells_and_recovers_independently_on_crash(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0x77u64;

            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                version,
                "memory:///fast".into(),
                fast.clone(),
                64,
                32 << 20,
                test_clock(),
            );
            let driver_task = tokio::spawn(driver.run());

            let cells: Vec<CellId> =
                (1u64..=4).map(|i| CellId { tenant: i * 10, id: (1 << 48) | i }).collect();
            let mut active_wals = Vec::new();
            let mut writers = Vec::new();
            let mut sinks = Vec::new();
            let mut events = Vec::new();
            let mut regs = Vec::new();

            for &cell in &cells {
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                let shared_coords = hub.current_stream(w.keys()).unwrap();
                assert_eq!(shared_coords.key.is_some(), version == StreamVersion::V3);
                let active = ActiveWal {
                    epoch: w.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: Some(shared_coords),
                };
                w.activate_fast_wal(Some(FastWal {
                    fsync: Fsync::FastWal,
                    active: Some(active.clone()),
                }))
                .await
                .unwrap();
                let changed = Arc::new(Event::new());
                let sink = FastWalSink::new_with_wake(
                    "memory:///fast".into(),
                    0,
                    changed.clone(),
                    Arc::new(|| {}),
                    None,
                    hub.wake_handle(),
                );
                let reg = hub.register_cell(
                    cell,
                    w.epoch(),
                    shared_coords.stream_epoch,
                    w.keys().clone(),
                    sink.clone(),
                    Arc::new(WriterLargeUploader::new(
                        w.clone(),
                        cold.clone(),
                        Fsync::FastWal,
                        "memory:///fast".into(),
                    )),
                );
                active_wals.push(active);
                writers.push(w);
                sinks.push(sink);
                events.push(changed);
                regs.push(reg);
            }

            // Stage commits across all 4 cells concurrently before waiting, exercising multi-cell
            // multiplexing into one shared append.
            for (idx, &cell) in cells.iter().enumerate() {
                for seq in 1u64..=3 {
                    let payload = format!("cell-{idx}-commit-{seq}");
                    sinks[idx].push(
                        vec![make_commit(cell, writers[idx].epoch(), seq, payload.as_bytes())],
                        seq,
                    );
                }
            }
            for idx in 0..cells.len() {
                wait_durable(&sinks[idx], &events[idx], 3).await;
            }

            // Simulate host crash: stop hub without cold-uploading any cell!
            drop(regs);
            hub.stop();
            driver_task.await.unwrap();

            // Verify shared objects live under `hosts/<incarnation>/wal/...`.
            let listed = bucket::list(&*fast_raw, &layout::shared_wal_prefix(host_incarnation, 1))
                .await
                .unwrap();
            assert!(!listed.is_empty(), "expected shared WAL objects under hosts/ prefix");

            // Independently take over and recover each cell using ONLY its own DEK.
            for (idx, &cell) in cells.iter().enumerate() {
                let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
                let target = Some(FastWal {
                    fsync: Fsync::FastWal,
                    active: Some(ActiveWal {
                        epoch: w2.epoch(),
                        bucket: "memory:///fast".into(),
                        shared: None,
                    }),
                });
                let recovered =
                    fence_and_recover(&w2, &cold, &fast, &active_wals[idx], target).await.unwrap();
                assert_eq!(recovered, 3, "cell {idx} must recover all 3 commits");
                let state = w2.state();
                assert_eq!(
                    state.root.as_deref(),
                    Some(format!("root-{}-3", cell.id).as_bytes()),
                    "cell {idx} recovered root mismatch"
                );
                assert!(state.next_sequence >= 4);
            }
        });
    }

    #[test]
    fn shared_fast_wal_rolled_segment_reclaimed_only_after_all_cells_ack() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            rolled_segment_reclaimed_only_after_all_cells_ack(version);
        }
    }

    fn rolled_segment_reclaimed_only_after_all_cells_ack(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0x88u64;

            // Roll after 1 append so segment 0 holds both cells' batch 1 and segment 1 holds batch 2.
            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                version,
                "memory:///fast".into(),
                fast.clone(),
                1,
                32 << 20,
                test_clock(),
            );
            let driver_task = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 10 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 20 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            let (coords, coords2) =
                (hub.current_stream(w1.keys()).unwrap(), hub.current_stream(w2.keys()).unwrap());
            let codec = StreamCodec::of(&coords2, c2, w2.keys()).unwrap();
            let tombstone_len = codec.tombstone_len();
            let active1 = ActiveWal {
                epoch: w1.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            let active2 = ActiveWal {
                epoch: w2.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords2),
            };
            w1.activate_fast_wal(Some(FastWal { fsync: Fsync::FastWal, active: Some(active1) }))
                .await
                .unwrap();
            w2.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active2.clone()),
            }))
            .await
            .unwrap();

            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let _r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(WriterLargeUploader::new(
                    w1.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader::new(
                    w2.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            // Batch 1 lands both c1 and c2 in seg 0.
            s1.push(vec![make_commit(c1, w1.epoch(), 1, b"c1-1")], 1);
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-1")], 1);
            wait_durable(&s1, &ev1, 1).await;
            wait_durable(&s2, &ev2, 1).await;

            // Batch 2 forces seg 0 to roll (`CFWS`) and opens seg 1.
            s2.push(vec![make_commit(c2, w2.epoch(), 2, b"c2-2")], 2);
            wait_durable(&s2, &ev2, 2).await;

            let seg0_key = layout::shared_wal(host_incarnation, 1, 0);
            let before_ack = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
            assert!(before_ack.bytes.len() > tombstone_len);

            // Upload and acknowledge ONLY c1's cold head through commit 1: seg 0 MUST NOT be
            // reclaimed yet (`sharedReclaimAllCells`).
            cold_upload_commit(&w1, c1, 1, b"c1-1").await;
            s1.head_acknowledged(1);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let after_c1_only = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
            assert!(
                after_c1_only.bytes.len() > tombstone_len,
                "rolled shared segment must not be reclaimed while c2 is still unacked"
            );

            // Upload and acknowledge c2's real cold head through commit 1: seg 0 MUST now become a
            // `CFTT` tombstone of its stream's format!
            cold_upload_commit(&w2, c2, 1, b"c2-1").await;
            s2.head_acknowledged(1);
            let mut reclaimed = false;
            let seg0 = SharedWalHeader { host_incarnation, stream_epoch: 1, segment: 0 };
            for _ in 0..50 {
                let obj = bucket::get(&*fast_raw, &seg0_key).await.unwrap().unwrap();
                if obj.bytes.len() == tombstone_len {
                    let tomb = codec.decode_tombstone(&obj.bytes, &seg0).unwrap();
                    assert_eq!(tomb, SharedTombstone::Rolled { host_incarnation, segment: 0 });
                    reclaimed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(reclaimed, "rolled shared segment must be reclaimed once all cells ack");

            drop(_r1);
            drop(_r2);
            hub.stop();
            driver_task.await.unwrap();

            // Takeover of c2 starting from seg 0 must walk past `CFTT`, preserve commit 1 from its
            // real cold head, AND recover commit 2 from seg 1 — complete history & extent contents!
            let w2_next = Arc::new(Writer::open(cold.clone(), c2, 20, 2).await.unwrap());
            let recovered =
                fence_and_recover(&w2_next, &cold, &fast, &active2, None).await.unwrap();
            assert_eq!(recovered, 1, "expected exactly commit 2 recovered from seg 1");
            let state2 = w2_next.state();
            assert_eq!(
                state2.root.as_deref(),
                Some(format!("root-{}-2", c2.id).as_bytes()),
                "final root must match commit 2"
            );
            assert!(
                state2.extents.contains_key(&ExtentId::new(c2.id, 1)),
                "commit 1 extent must remain present in cold state"
            );
            assert!(
                state2.extents.contains_key(&ExtentId::new(c2.id, 2)),
                "commit 2 extent must be recovered from seg 1"
            );
            let ext1_id = ExtentId::new(c2.id, 1);
            let ext2_id = ExtentId::new(c2.id, 2);
            let ext1 = bucket_cell::read(&cold, w2_next.keys(), ext1_id, &state2.extents[&ext1_id])
                .await
                .unwrap();
            let ext2 = bucket_cell::read(&cold, w2_next.keys(), ext2_id, &state2.extents[&ext2_id])
                .await
                .unwrap();
            assert_eq!(&ext1[..], b"c2-1");
            assert_eq!(&ext2[..], b"c2-2");

            // Negative check (`#3944`): inconsistent `CFTT` tombstone (wrong segment coordinate) must
            // fail takeover recovery with a corruption error.
            let bad_tomb = codec.encode_tombstone(
                SharedTombstone::Rolled { host_incarnation, segment: 99 },
                1,
                0,
            );
            bucket::overwrite(&*fast_raw, &seg0_key, Bytes::from(bad_tomb)).await.unwrap();
            let w2_bad = Arc::new(Writer::open(cold.clone(), c2, 30, 3).await.unwrap());
            assert!(
                fence_and_recover(&w2_bad, &cold, &fast, &active2, None).await.is_err(),
                "mismatched CFTT segment coordinate must fail recovery"
            );
        });
    }

    /// A v3 stream of two cells' (doc-33, board 16189): what its tests flip and move.
    struct V3Stream {
        key: v3::StreamKey,
        ring: Arc<Ring>,
        a: CellId,
        b: CellId,
        hdr: SharedWalHeader,
        /// The header and a batch of both cells', then a second batch of `a`'s alone, where `b`'s
        /// entry of the first lies.
        body: Vec<u8>,
        b_entry: std::ops::Range<usize>,
    }

    fn v3_commit(cell: CellId, seq: u64) -> FastWalCommit {
        make_commit(cell, 2, seq, format!("data-{seq}").as_bytes()).into_wire_commit()
    }

    fn v3_stream() -> V3Stream {
        let key = v3::StreamKey::of(extent_keys::Secret::from_bytes(&[0x5a; 32]));
        let (a, b) =
            (CellId { tenant: 7, id: (1 << 48) | 9 }, CellId { tenant: 8, id: (1 << 48) | 10 });
        let ring = bucket_cell::testing::ring([a, b]);
        let hdr = SharedWalHeader { host_incarnation: 42, stream_epoch: 3, segment: 1 };
        let commits = [[v3_commit(a, 1)], [v3_commit(b, 1)], [v3_commit(a, 2)]];
        let inputs =
            |of: &[(CellId, &[FastWalCommit], u8)]| -> Vec<(CellId, Vec<FastWalCommit>, u8)> {
                of.iter().map(|(cell, commits, salt)| (*cell, commits.to_vec(), *salt)).collect()
            };
        let sealed = |offset: u64, of: Vec<(CellId, Vec<FastWalCommit>, u8)>| {
            let batch: Vec<SharedBatchInput<'_>> = of
                .iter()
                .map(|(cell, commits, salt)| SharedBatchInput {
                    cell: *cell,
                    cell_epoch: 2,
                    keys: &ring,
                    salt: Salt([*salt; 32]),
                    commits,
                })
                .collect();
            v3::encode_batch(&hdr, offset, &batch, &key).unwrap()
        };
        let mut body = sealed(0, inputs(&[(a, &commits[0], 1), (b, &commits[1], 2)]));
        // `b`'s entry: the batch's last bytes.
        use bincode::Options as _;
        let b_len = 36
            + bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialized_size(&[v3_commit(b, 1)][..])
                .unwrap() as usize;
        let b_entry = body.len() - b_len..body.len();
        let second = sealed(body.len() as u64, inputs(&[(a, &commits[2], 3)]));
        body.extend_from_slice(&second);
        V3Stream { key, ring, a, b, hdr, body, b_entry }
    }

    impl V3Stream {
        fn decode(
            &self,
            bytes: &[u8],
            cell: CellId,
        ) -> Result<DecodedSharedSegment, bucket_cell::Error> {
            v3::decode_segment(bytes, &self.hdr, (cell, 2), &self.ring, &self.key)
        }

        /// Its body ended by `terminal`, a roll's or a fence's.
        fn ended(&self, terminal: &[u8]) -> Vec<u8> {
            let mut bytes = self.body.clone();
            bytes.extend_from_slice(terminal);
            bytes
        }
    }

    /// Board 16189 (review 624 #3932, #3933): a bit flipped anywhere in a v3 segment, in its header,
    /// a batch's directory or MAC, an entry, a roll or a fence (another cell's taker's among them),
    /// fails its recovery as corruption: never a commit skipped nor the stream taken as ended. A bit
    /// of another cell's entry fails that cell's recovery, whose DEK it is under; a tombstone's, the
    /// tombstone's.
    #[test]
    fn v3_a_flipped_bit_in_each_record_kind_fails_recovery() {
        let stream = v3_stream();
        let (a, b) = (stream.a, stream.b);
        let at = stream.body.len() as u64;
        let roll = v3::encode_rolled(&stream.hdr, at, &stream.key).unwrap();
        let fence = v3::encode_fence(&stream.hdr, at, b, 3, &stream.key);
        for terminal in [&[][..], &roll, &fence] {
            let bytes = stream.ended(terminal);
            let whole = stream.decode(&bytes, a).unwrap();
            assert_eq!(whole.commits, vec![v3_commit(a, 1), v3_commit(a, 2)]);
            assert_eq!(stream.decode(&bytes, b).unwrap().commits, vec![v3_commit(b, 1)]);
            assert_eq!(
                (whole.ended_by_roll, whole.ended_by_fence),
                (terminal == roll, terminal == fence)
            );
            for byte in 0..bytes.len() {
                for bit in [0x01, 0x80] {
                    let mut flipped = bytes.clone();
                    flipped[byte] ^= bit;
                    // Corrupt, or, of an entry's DEK generation flipped, no such key: refused.
                    let fails = |cell| stream.decode(&flipped, cell).is_err();
                    let owner = if stream.b_entry.contains(&byte) { b } else { a };
                    assert!(fails(owner), "byte {byte} ^ {bit:#x} of {} recovered", bytes.len());
                }
            }
        }
        for tombstone in [
            SharedTombstone::EmptyFence { host_incarnation: 42, by_epoch: 3 },
            SharedTombstone::Rolled { host_incarnation: 42, segment: 1 },
        ] {
            let bytes = v3::encode_tombstone(tombstone, 3, 1, &stream.key);
            assert_eq!(v3::decode_tombstone(&bytes, &stream.hdr, &stream.key).unwrap(), tombstone);
            for byte in 0..bytes.len() {
                let mut flipped = bytes;
                flipped[byte] ^= 0x01;
                assert!(
                    v3::decode_tombstone(&flipped, &stream.hdr, &stream.key).is_err(),
                    "byte {byte}"
                );
            }
        }
    }

    /// Board 16189: a v3 record copied to another offset, segment or stream fails, its MAC binding
    /// where it was written; and under another stream's key.
    #[test]
    fn v3_a_record_replayed_elsewhere_fails() {
        let stream = v3_stream();
        let a = stream.a;
        let at = stream.body.len() as u64;
        let fence = v3::encode_fence(&stream.hdr, at, stream.b, 3, &stream.key);
        let roll = v3::encode_rolled(&stream.hdr, at, &stream.key).unwrap();
        // Elsewhere in the same segment: the second batch, or a terminal, written twice.
        let second = stream.body[v3::HEADER_LEN..].to_vec();
        for again in [&second[..], &fence[..], &roll[..]] {
            let mut moved = stream.body.clone();
            moved.extend_from_slice(again);
            moved.extend_from_slice(&fence);
            assert!(stream.decode(&moved, a).is_err());
        }
        // The whole segment, read as another segment's, or another stream's, or another host's.
        let bytes = stream.ended(&fence);
        for other in [
            SharedWalHeader { segment: 2, ..stream.hdr },
            SharedWalHeader { stream_epoch: 4, ..stream.hdr },
            SharedWalHeader { host_incarnation: 43, ..stream.hdr },
        ] {
            let read = v3::decode_segment(&bytes, &other, (a, 2), &stream.ring, &stream.key);
            assert!(matches!(read, Err(bucket_cell::Error::Corrupt(_))), "{other:?}");
            // Its records under that segment's own header: each MAC names where it was.
            let mut spliced = v3::encode_header(&other, &stream.key).to_vec();
            spliced.extend_from_slice(&bytes[v3::HEADER_LEN..]);
            let read = v3::decode_segment(&spliced, &other, (a, 2), &stream.ring, &stream.key);
            assert!(matches!(read, Err(bucket_cell::Error::Corrupt(_))), "{other:?} spliced");
        }
        // A tombstone of another segment or stream.
        let tomb = v3::encode_tombstone(
            SharedTombstone::EmptyFence { host_incarnation: 42, by_epoch: 3 },
            3,
            1,
            &stream.key,
        );
        for other in [
            SharedWalHeader { segment: 2, ..stream.hdr },
            SharedWalHeader { stream_epoch: 4, ..stream.hdr },
        ] {
            assert!(v3::decode_tombstone(&tomb, &other, &stream.key).is_err());
        }
        // Another stream's key.
        let other_key = v3::StreamKey::of(extent_keys::Secret::from_bytes(&[0xa5; 32]));
        assert!(v3::decode_segment(&bytes, &stream.hdr, (a, 2), &stream.ring, &other_key).is_err());
        assert!(v3::decode_tombstone(&tomb, &stream.hdr, &other_key).is_err());
    }

    /// Board 16189: a stream named with a key is read as v3 alone, one named without as v2 alone,
    /// dispatched on the header's magic: no v2 segment stands in for a v3 stream's. The key, wrapped
    /// under a cell's DEK, unwraps under that DEK alone.
    #[test]
    fn v3_streams_dispatch_on_their_magic_and_keys_unwrap_under_their_dek() {
        let stream = v3_stream();
        let (a, b) = (stream.a, stream.b);
        let wrapped = stream.key.wrap(&stream.ring).unwrap();
        let shared =
            SharedWal { host_incarnation: 42, stream_epoch: 3, start_seg: 1, key: Some(wrapped) };
        let keyed = StreamCodec::of(&shared, a, &stream.ring).unwrap();
        let v3_bytes = stream.ended(&[]);
        assert!(keyed.decode_segment(&v3_bytes, &stream.hdr, (a, 2), &stream.ring).is_ok());
        let v2_bytes = wire::encode_shared_batch(
            &stream.hdr,
            0,
            &[SharedBatchInput {
                cell: a,
                cell_epoch: 2,
                keys: &stream.ring,
                salt: Salt([1; 32]),
                commits: &[v3_commit(a, 1)],
            }],
        )
        .unwrap();
        assert!(keyed.decode_segment(&v2_bytes, &stream.hdr, (a, 2), &stream.ring).is_err());
        let unkeyed = StreamCodec::of(&SharedWal { key: None, ..shared }, a, &stream.ring).unwrap();
        assert!(unkeyed.decode_segment(&v2_bytes, &stream.hdr, (a, 2), &stream.ring).is_ok());
        assert!(unkeyed.decode_segment(&v3_bytes, &stream.hdr, (a, 2), &stream.ring).is_err());
        // Under a DEK of a generation the cell has not: no key; tampered: refused.
        let unknown =
            SharedWal { key: Some(SharedWalKey { dek_generation: 99, ..wrapped }), ..shared };
        assert!(matches!(
            StreamCodec::of(&unknown, a, &stream.ring),
            Err(bucket_cell::Error::NoKey(_))
        ));
        let _ = b;
        let mut tampered = wrapped;
        tampered.wrapped[0] ^= 1;
        let tampered = SharedWal { key: Some(tampered), ..shared };
        assert!(StreamCodec::of(&tampered, a, &stream.ring).is_err());
    }

    /// Board 16189: a v3 stream's take of a cell fails loudly on a bit flipped in what the take
    /// reads, rather than recovering less: the take's error, never its success with a commit lost.
    #[test]
    fn v3_a_take_over_a_flipped_bit_fails() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let (hub, driver) = SharedFastWalHub::new(
                0x99,
                StreamVersion::V3,
                "memory:///fast".into(),
                fast.clone(),
                64,
                32 << 20,
                test_clock(),
            );
            let driver_task = tokio::spawn(driver.run());
            let cell = CellId { tenant: 5, id: (1 << 48) | 5 };
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let coords = hub.current_stream(w.keys()).unwrap();
            let active = ActiveWal {
                epoch: w.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            w.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active.clone()),
            }))
            .await
            .unwrap();
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                changed.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let reg = hub.register_cell(
                cell,
                w.epoch(),
                coords.stream_epoch,
                w.keys().clone(),
                sink.clone(),
                Arc::new(WriterLargeUploader::new(
                    w.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );
            sink.push(vec![make_commit(cell, w.epoch(), 1, b"durable")], 1);
            wait_durable(&sink, &changed, 1).await;
            drop(reg);
            hub.stop();
            driver_task.await.unwrap();

            let key = layout::shared_wal(0x99, coords.stream_epoch, coords.start_seg);
            let written = bucket::get(&*fast_raw, &key).await.unwrap().unwrap().bytes.to_vec();
            // A bit of the header, of the batch's directory, of its entry.
            for byte in [3, v3::HEADER_LEN + 10, written.len() - 1] {
                let mut flipped = written.clone();
                flipped[byte] ^= 0x10;
                bucket::overwrite(&*fast_raw, &key, Bytes::from(flipped)).await.unwrap();
                let taker = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
                let taken = fence_and_recover(&taker, &cold, &fast, &active, None).await;
                assert!(taken.is_err(), "byte {byte} flipped: the take recovered {taken:?}");
            }
            bucket::overwrite(&*fast_raw, &key, Bytes::from(written)).await.unwrap();
            let taker = Arc::new(Writer::open(cold.clone(), cell, 30, 3).await.unwrap());
            assert_eq!(fence_and_recover(&taker, &cold, &fast, &active, None).await.unwrap(), 1);
        });
    }

    #[test]
    fn shared_fast_wal_rejects_corrupt_and_hostile_wire_inputs() {
        let cell = CellId { tenant: 7, id: (1 << 48) | 9 };
        let ring = bucket_cell::testing::ring([cell]);
        let hdr = SharedWalHeader { host_incarnation: 42, stream_epoch: 3, segment: 1 };
        let commit = FastWalCommit {
            epoch: 1,
            tag: layout::tag(2, 1),
            inline_extents: vec![(ExtentId::new(cell.id, 1), b"data".to_vec())],
            large_refs: Vec::new(),
            frees: Vec::new(),
            root: Some(b"r".to_vec()),
            capacity: None,
            next_sequence: 2,
            versions: Vec::new(),
        };

        // Valid header & batch.
        let raw_hdr = wire::encode_shared_header(&hdr);
        assert_eq!(wire::decode_shared_header(&raw_hdr, 42, 3, 1).unwrap(), hdr);

        // Bad magic, bad version, non-zero flags, mismatched host/stream/seg.
        let mut bad = raw_hdr;
        bad[0] ^= 0xff;
        assert!(wire::decode_shared_header(&bad, 42, 3, 1).is_err());

        let mut bad_ver = raw_hdr;
        bad_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(wire::decode_shared_header(&bad_ver, 42, 3, 1).is_err());

        let mut bad_flags = raw_hdr;
        bad_flags[36..40].copy_from_slice(&1u32.to_le_bytes());
        assert!(wire::decode_shared_header(&bad_flags, 42, 3, 1).is_err());

        assert!(wire::decode_shared_header(&raw_hdr, 99, 3, 1).is_err());
        assert!(wire::decode_shared_header(&raw_hdr, 42, 4, 1).is_err());
        assert!(wire::decode_shared_header(&raw_hdr, 42, 3, 2).is_err());

        // Tampered ciphertext byte must fail AEAD auth.
        let mut seg = wire::encode_shared_batch(
            &hdr,
            0,
            &[SharedBatchInput {
                cell,
                cell_epoch: 2,
                keys: &ring,
                salt: Salt([0x33; 32]),
                commits: &[commit],
            }],
        )
        .unwrap();
        let last = seg.len() - 1;
        seg[last] ^= 0x01;
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).is_err());
        seg[last] ^= 0x01;

        // Trailing byte after `CFWS` rolled marker must be rejected.
        let rolled = wire::encode_shared_rolled(&hdr).unwrap();
        seg.extend_from_slice(&rolled);
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).unwrap().ended_by_roll);
        seg.push(0x00);
        assert!(wire::decode_shared_segment(&seg, 42, 3, 1, cell, 2, &ring).is_err());

        // Tombstone validation.
        let t_empty = wire::encode_shared_tombstone(SharedTombstone::EmptyFence {
            host_incarnation: 42,
            by_epoch: 5,
        });
        assert!(wire::decode_shared_tombstone(&t_empty, 42, 1).is_ok());
        assert!(wire::decode_shared_tombstone(&t_empty, 99, 1).is_err());
        let t_rolled = wire::encode_shared_tombstone(SharedTombstone::Rolled {
            host_incarnation: 42,
            segment: 1,
        });
        assert!(wire::decode_shared_tombstone(&t_rolled, 42, 1).is_ok());
        assert!(wire::decode_shared_tombstone(&t_rolled, 42, 2).is_err());
    }

    /// doc-28's upgrade boundary (board 16189): a cell committing through a stream of `fast wal`
    /// v2 on a bucket at `storage` 5, its host lost, the bucket ratcheted to 6 since; its taker,
    /// on the ratcheted bucket, recovers every commit told durable from the v2 stream (its 38 head's,
    /// carried as its record's legacy state), then moves the cell to a stream of v3, keyed.
    #[test]
    fn shared_fast_wal_v2_stream_is_taken_over_after_the_ratchet_to_v6() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let host = upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            let objects = Arc::new(InMemory::new());
            let at = |storage| {
                let gates =
                    formats::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
                let ratchet = Arc::new(formats::Ratchet::from_gates(gates).unwrap());
                Arc::new(
                    ObjectBucket::new(objects.clone(), "cold").with_ratchet(ratchet).unrouted(),
                )
            };
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let hubs = |v2, v3| {
                let url = || "memory:///fast".to_owned();
                let (hub2, drv2) = SharedFastWalHub::new(
                    v2,
                    StreamVersion::V2,
                    url(),
                    fast.clone(),
                    64,
                    32 << 20,
                    test_clock(),
                );
                let (hub3, drv3) = SharedFastWalHub::new(
                    v3,
                    StreamVersion::V3,
                    url(),
                    fast.clone(),
                    64,
                    32 << 20,
                    test_clock(),
                );
                let drivers = [tokio::spawn(drv2.run()), tokio::spawn(drv3.run())];
                let config = FastWalConfig::new(url(), fast.clone(), Arc::new(UnusedOpener))
                    .with_shared(hub2.clone())
                    .with_shared(hub3.clone());
                (config, [hub2, hub3], drivers)
            };
            let cell = layout::test_cell(0x5_6);
            let cold5 = at(5);
            lifecycle::create(&*cold5, cell, 1).await.unwrap();
            let desc = Description { block_size: 4096, capacity: 1 << 30, cell };
            let open = |cold: Arc<_>, (holder, token), config| {
                let dir = MemDir::new();
                LocalCell::make(
                    &dir,
                    desc,
                    Some("memory:///cold"),
                    Some(bucket_cell::cell::Kind::Disk),
                )
                .unwrap();
                let opts = upload::Options {
                    interval: Duration::MAX,
                    upload_closed: false,
                    token,
                    fast_wal: Some(Some(Fsync::FastWal)),
                    fast_wal_config: Some(config),
                    ..upload::Options::default()
                };
                let recovering = LocalCell::recover_unmade(dir).unwrap();
                upload::open(recovering, crate::Options::default(), cold, (holder, opts), &host)
            };

            // At storage 5: a stream of v2, the first host's.
            let (config, hubs5, drivers5) = hubs(0x51, 0x52);
            let (made, up) = open(cold5.clone(), (10, 1), config).await.unwrap();
            made.made().unwrap();
            let named = bucket_cell::head::get(&*cold5, cell).await.unwrap().unwrap();
            let shared = named.fast_wal.and_then(|fw| fw.active).and_then(|active| active.shared);
            assert_eq!(
                shared.map(|shared| (shared.host_incarnation, shared.key.is_some())),
                Some((0x51, false))
            );
            let extent = ExtentId::new(cell.id, up.next_sequence());
            made.write(extent, 0, &[0x77; 4096]).await.unwrap();
            made.commit_ordered(Some(b"v2-root")).await.unwrap();
            made.flush().await.unwrap();
            up.fast_wal(made.last_commit().unwrap()).await.unwrap();
            assert_eq!(up.last_uploaded(), 0, "durable in the v2 stream alone");
            // Its host lost.
            up.cut_short()();
            drop(made);
            up.close().await;
            for hub in hubs5 {
                hub.stop();
            }
            for driver in drivers5 {
                driver.await.unwrap();
            }

            // The bucket ratcheted to 6; another host takes the cell.
            let cold6 = at(6);
            let (config, hubs6, drivers6) = hubs(0x61, 0x62);
            let (taken, up2) = open(cold6.clone(), (20, 2), config).await.unwrap();
            taken.made().unwrap();
            assert_eq!(taken.root().unwrap(), b"v2-root");
            let head = bucket_cell::head::get(&*cold6, cell).await.unwrap().unwrap();
            assert_eq!((head.format, head.epoch), (layout::FORMAT.current, 2));
            let shared = head.fast_wal.and_then(|fw| fw.active).and_then(|active| active.shared);
            assert_eq!(
                shared.map(|shared| (shared.host_incarnation, shared.key.is_some())),
                Some((0x62, true))
            );
            up2.close().await;
            for hub in hubs6 {
                hub.stop();
            }
            for driver in drivers6 {
                driver.await.unwrap();
            }
        });
    }

    #[test]
    fn shared_fast_wal_mixed_version_storage_v4_stays_per_cell() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let host = upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            for (storage, expect_shared) in [(4u32, None), (5u32, Some(false)), (6u32, Some(true))]
            {
                let ratchet = Arc::new(
                    formats::Ratchet::from_gates(formats::Gates {
                        storage,
                        removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                    })
                    .unwrap(),
                );
                let cold = Arc::new(
                    ObjectBucket::new(Arc::new(InMemory::new()), "cold")
                        .with_ratchet(ratchet)
                        .unrouted(),
                );
                let fast = Arc::new(AnyBucket::new(mem_bucket()));
                let hub = |incarnation, version| {
                    let url = "memory:///fast".into();
                    let made = SharedFastWalHub::new(
                        incarnation,
                        version,
                        url,
                        fast.clone(),
                        64,
                        32 << 20,
                        test_clock(),
                    );
                    (made.0, tokio::spawn(made.1.run()))
                };
                let (hub2, drv2) = hub(0x55, StreamVersion::V2);
                let (hub3, drv3) = hub(0x56, StreamVersion::V3);
                let cfg = FastWalConfig::new(
                    "memory:///fast".into(),
                    fast.clone(),
                    Arc::new(UnusedOpener),
                )
                .with_shared(hub2.clone())
                .with_shared(hub3.clone());

                let cell = layout::test_cell(50 + storage as u64);
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let desc = Description { block_size: 4096, capacity: 1 << 30, cell };
                let dir = MemDir::new();
                LocalCell::make(
                    &dir,
                    desc,
                    Some("memory:///cold"),
                    Some(bucket_cell::cell::Kind::Disk),
                )
                .unwrap();
                let opts = upload::Options {
                    interval: Duration::MAX,
                    upload_closed: false,
                    token: 1,
                    fast_wal: Some(Some(Fsync::FastWal)),
                    fast_wal_config: Some(cfg),
                    ..upload::Options::default()
                };
                let (_open_cell, up) = upload::open(
                    LocalCell::recover_unmade(dir).unwrap(),
                    crate::Options::default(),
                    cold.clone(),
                    (10, opts),
                    &host,
                )
                .await
                .unwrap();
                let head = bucket_cell::head::get(&*cold, cell).await.unwrap().unwrap();
                let active = head.fast_wal.unwrap().active.unwrap();
                // A stream of v3, by its key, for a bucket at 6; of v2 at 5, the v2 hub's; none
                // below.
                assert_eq!(
                    active.shared.map(|shared| shared.key.is_some()),
                    expect_shared,
                    "storage={storage} expected keyed={expect_shared:?}"
                );
                let incarnation = active.shared.map(|shared| shared.host_incarnation);
                assert_eq!(incarnation, expect_shared.map(|keyed| if keyed { 0x56 } else { 0x55 }));
                assert_eq!(
                    head.format,
                    layout::format_for_storage(storage),
                    "storage={storage} wrote wrong head format"
                );
                up.stop().await;
                hub2.stop();
                hub3.stop();
                drv2.await.unwrap();
                drv3.await.unwrap();
            }
        });
    }

    #[test]
    fn shared_fast_wal_reopen_same_host_advances_stream_without_self_fencing() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "cold").unrouted());
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let (hub, driver) = SharedFastWalHub::new(
                0x55AA,
                StreamVersion::V3,
                "memory:///fast".to_owned(),
                fast.clone(),
                64,
                1 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let cell = layout::test_cell(0x42);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let cfg = FastWalConfig::new(
                "memory:///fast".to_owned(),
                fast.clone(),
                Arc::new(UnusedOpener),
            )
            .with_shared(hub.clone());
            let host = upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            let desc = Description { block_size: 4096, capacity: 1 << 30, cell };

            // 1. First open (e.g. `create_cell`) records `stream_epoch = 1` on `head`, then closes
            //    without appending to the shared WAL.
            let dir1 = MemDir::new();
            LocalCell::make(
                &dir1,
                desc,
                Some("memory:///cold"),
                Some(bucket_cell::cell::Kind::Disk),
            )
            .unwrap();
            let opts1 = upload::Options {
                interval: Duration::MAX,
                upload_closed: false,
                token: 1,
                fast_wal: Some(Some(Fsync::FastWal)),
                fast_wal_config: Some(cfg.clone()),
                ..upload::Options::default()
            };
            let (c1, up1) = upload::open(
                LocalCell::recover_unmade(dir1).unwrap(),
                crate::Options::default(),
                cold.clone(),
                (10, opts1),
                &host,
            )
            .await
            .unwrap();
            c1.made().unwrap();
            drop(c1);
            up1.close().await;

            // 2. Reopen on the SAME host/hub (e.g. VM `embed_at`): `fence_and_recover` fences
            //    stream 1, so the hub must advance to stream 2 BEFORE registering the cell.
            let dir2 = MemDir::new();
            LocalCell::make(
                &dir2,
                desc,
                Some("memory:///cold"),
                Some(bucket_cell::cell::Kind::Disk),
            )
            .unwrap();
            let opts2 = upload::Options {
                interval: Duration::MAX,
                upload_closed: false,
                token: 2,
                fast_wal: Some(Some(Fsync::FastWal)),
                fast_wal_config: Some(cfg),
                ..upload::Options::default()
            };
            let (c2, up2) = upload::open(
                LocalCell::recover_unmade(dir2).unwrap(),
                crate::Options::default(),
                cold.clone(),
                (10, opts2),
                &host,
            )
            .await
            .unwrap();
            c2.made().unwrap();
            let head = bucket_cell::head::get(&*cold, cell).await.unwrap().unwrap();
            assert_eq!(head.fast_wal.unwrap().active.unwrap().shared.unwrap().stream_epoch, 2);

            // Committing on the reopened cell must land cleanly in stream 2 without degrading.
            let ext = ExtentId::new(cell.id, up2.next_sequence());
            c2.write(ext, 0, &vec![0x5Au8; 4096]).await.unwrap();
            c2.commit_ordered(Some(b"root-2")).await.unwrap();
            c2.flush().await.unwrap();
            let ep = c2.last_commit().unwrap();
            up2.fast_wal(ep).await.unwrap();
            assert_eq!(up2.status().unwrap().fast_wal.as_ref().map(|fw| fw.degraded), Some(false));

            drop(c2);
            up2.close().await;
            hub.stop();
            drv.await.unwrap();
        });
    }

    /// Multi-cell Amazon S3 Express One Zone benchmark (`2 ms` RTT + `100 MB/s` single-stream cap):
    /// compares N concurrent independent cells doing sequential `4 KiB` commit+fsync loops over
    /// Per-Cell Fast WAL (v1, N independent append streams) vs Host-Shared Fast WAL (v2, 1
    /// multiplexed append stream).
    #[cfg(not(madsim))]
    #[test]
    fn shared_fast_wal_multicell_s3_express_benchmark() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            const PAYLOAD_BYTES: usize = 4096;
            const COMMITS_PER_CELL: u64 = 25;
            const WAL_RTT: Duration = Duration::from_millis(2);
            const WAL_BPS: u64 = 100_000_000; // 100 MB/s S3 Express single-stream cap

            async fn run_mode(
                num_cells: usize,
                use_shared: bool,
            ) -> (Duration, u64, u64, u64, Duration, Duration) {
                let server = bucket_cell::s3_server::S3Server::start(None);
                server.set_prefix_network("fast-wal/", WAL_RTT, Some(WAL_BPS));
                let fast_url = "s3://cladefs/fast-wal".to_owned();
                let fast_obj = server.bucket("fast-wal");
                let fast = Arc::new(AnyBucket::new(fast_obj));
                let cold = mem_bucket();

                let (hub_opt, drv_opt) = if use_shared {
                    let (h, d) = SharedFastWalHub::new(
                        0x9001,
                        StreamVersion::V3,
                        fast_url.clone(),
                        fast.clone(),
                        5_000,
                        32 << 20,
                        test_clock(),
                    );
                    let handle = tokio::spawn(d.run());
                    (Some(h), Some(handle))
                } else {
                    (None, None)
                };

                let mut handles = Vec::with_capacity(num_cells);
                let mut per_cell_drivers = Vec::new();
                let mut regs = Vec::new();
                let mut sinks_to_stop = Vec::new();
                let barrier = Arc::new(tokio::sync::Barrier::new(num_cells));

                for i in 0..num_cells {
                    let cell = CellId { tenant: (i as u64) + 1, id: (1 << 48) | ((i as u64) + 1) };
                    lifecycle::create(&*cold, cell, 1).await.unwrap();
                    let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                    let changed = Arc::new(Event::new());
                    let sink = if let Some(ref hub) = hub_opt {
                        let coords = hub.current_stream(w.keys()).unwrap();
                        let s = FastWalSink::new_with_wake(
                            fast_url.clone(),
                            0,
                            changed.clone(),
                            Arc::new(|| {}),
                            None,
                            hub.wake_handle(),
                        );
                        let reg = hub.register_cell(
                            cell,
                            w.epoch(),
                            coords.stream_epoch,
                            w.keys().clone(),
                            s.clone(),
                            Arc::new(WriterLargeUploader::new(
                                w.clone(),
                                cold.clone(),
                                Fsync::FastWal,
                                fast_url.clone(),
                            )),
                        );
                        regs.push(reg);
                        s
                    } else {
                        let s = FastWalSink::new(
                            fast_url.clone(),
                            0,
                            changed.clone(),
                            Arc::new(|| {}),
                            None,
                        );
                        let fw = FastWalWriter::new(
                            w.clone(),
                            fast.clone(),
                            s.clone(),
                            5_000,
                            32 << 20,
                            test_clock(),
                        );
                        per_cell_drivers.push(tokio::spawn(fw.run()));
                        s
                    };
                    sinks_to_stop.push(sink.clone());

                    let bar = barrier.clone();
                    let wal_epoch = w.epoch();
                    handles.push(tokio::spawn(async move {
                        let payload = vec![(i as u8).wrapping_add(1); PAYLOAD_BYTES];
                        bar.wait().await;
                        let mut lats = Vec::with_capacity(COMMITS_PER_CELL as usize);
                        for seq in 1..=COMMITS_PER_CELL {
                            let t0 = Instant::now();
                            sink.push(vec![make_commit(cell, wal_epoch, seq, &payload)], seq);
                            wait_durable(&sink, &changed, seq).await;
                            lats.push(t0.elapsed());
                        }
                        lats
                    }));
                }

                let t_all = Instant::now();
                let mut all_lats = Vec::with_capacity(num_cells * COMMITS_PER_CELL as usize);
                for h in handles {
                    all_lats.extend(h.await.unwrap());
                }
                let elapsed = t_all.elapsed();
                all_lats.sort_unstable();
                let p50 = all_lats[all_lats.len() / 2];
                let p99 = all_lats[(all_lats.len() * 99) / 100];

                for s in sinks_to_stop {
                    s.stop();
                }
                drop(regs);
                for d in per_cell_drivers {
                    d.await.unwrap();
                }
                if let Some(hub) = hub_opt {
                    hub.stop();
                }
                if let Some(drv) = drv_opt {
                    drv.await.unwrap();
                }

                let reqs = server.requests();
                let bytes = server.request_bytes();
                let write_reqs = reqs.get("put").copied().unwrap_or(0)
                    + reqs.get("append").copied().unwrap_or(0);
                let write_bytes = bytes.get("put").copied().unwrap_or(0)
                    + bytes.get("append").copied().unwrap_or(0);
                let total_commits = (num_cells as u64) * COMMITS_PER_CELL;
                (elapsed, total_commits, write_reqs, write_bytes, p50, p99)
            }

            for num_cells in [8usize, 16usize] {
                let (t_pc, commits, req_pc, bytes_pc, p50_pc, p99_pc) =
                    run_mode(num_cells, false).await;
                let (t_sh, _, req_sh, bytes_sh, p50_sh, p99_sh) =
                    run_mode(num_cells, true).await;

                let cost_1m = |reqs: u64, bytes: u64, commits: u64| -> f64 {
                    let r = (reqs as f64 / 1000.0) * 0.00113;
                    let b = (bytes as f64 / (1024.0 * 1024.0 * 1024.0)) * 0.0032;
                    (r + b) / (commits as f64) * 1_000_000.0
                };
                let c_pc = cost_1m(req_pc, bytes_pc, commits);
                let c_sh = cost_1m(req_sh, bytes_sh, commits);
                let ratio = req_pc as f64 / req_sh.max(1) as f64;
                eprintln!(
                    "S3-EXPRESS MULTICELL N={num_cells:2} (2ms + 100MB/s, {commits} commits):\n  \
                     per-cell: reqs={req_pc:4} bytes={bytes_pc:8} ({:.1} commits/s) p50={:.2}ms p99={:.2}ms $/1M=${c_pc:.3}\n  \
                     shared:   reqs={req_sh:4} bytes={bytes_sh:8} ({:.1} commits/s) p50={:.2}ms p99={:.2}ms $/1M=${c_sh:.3} ({ratio:.2}x fewer reqs, {:.1}x cheaper)",
                    commits as f64 / t_pc.as_secs_f64(),
                    p50_pc.as_secs_f64() * 1e3,
                    p99_pc.as_secs_f64() * 1e3,
                    commits as f64 / t_sh.as_secs_f64(),
                    p50_sh.as_secs_f64() * 1e3,
                    p99_sh.as_secs_f64() * 1e3,
                    c_pc / c_sh.max(1e-9),
                );
                assert!(
                    req_sh * 3 <= req_pc,
                    "N={num_cells}: expected host-shared fast WAL to cut S3 Express write requests by >= 3x \
                     (per-cell={req_pc}, shared={req_sh})"
                );
            }
        });
    }

    /// Review 624 `#3931`: when a cell's large-extent upload fails, the dropped commit MUST halt
    /// that cell on the shared hub until its cold head acknowledges past the dropped epoch so a
    /// later small commit can never advance `durable` over a missing hole.
    #[test]
    fn shared_fast_wal_dropped_batch_halts_cell_until_cold_ack() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            dropped_batch_halts_cell_until_cold_ack(version);
        }
    }

    fn dropped_batch_halts_cell_until_cold_ack(version: StreamVersion) {
        struct FailOnceUploader(std::sync::atomic::AtomicBool);
        impl SharedLargeUploader for FailOnceUploader {
            fn paths(&self) -> layout::Paths {
                layout::Paths::FLAT
            }

            fn upload_large(
                &self,
                _uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
            ) -> BoxFuture<'static, Result<(), Failure>> {
                if self.0.swap(true, Ordering::AcqRel) {
                    async { Ok(()) }.boxed()
                } else {
                    async { Err(Failure::msg("injected large extent failure")) }.boxed()
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let (hub, driver) = SharedFastWalHub::new(
                0xA1,
                version,
                "memory:///fast".into(),
                fast,
                64,
                32 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 101 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 102 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            let coords = hub.current_stream(w1.keys()).unwrap();
            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let _r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(FailOnceUploader(std::sync::atomic::AtomicBool::new(false))),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader::new(
                    w2.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            // Commit 1 for c1 carries a large extent whose upload fails; commit 2 is inline.
            let mut large_commit = make_commit(c1, w1.epoch(), 1, b"c1-1");
            large_commit.large_extents.push(crate::fast_wal::StagedLargeExtent {
                sequence: 10,
                logical_len: 4096,
                bucket_segment: 0,
                data: StagedLargeData::Bytes(vec![7u8; 4096]),
            });
            s1.push(vec![large_commit], 1);
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(s1.degraded(), "c1 must degrade after large upload failure");
            assert_eq!(s1.durable(), 0, "failed commit 1 must not be marked durable");

            // Push inline commit 2 on c1 AND commit 1 on c2: c2 must advance, c1 MUST stay at 0!
            s1.push(vec![make_commit(c1, w1.epoch(), 2, b"c1-2")], 2);
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-1")], 1);
            wait_durable(&s2, &ev2, 1).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(
                s1.durable(),
                0,
                "c1 commit 2 must NOT advance durable past dropped uncovered commit 1"
            );

            // Once c1's cold head covers commit 1, commit 2 may proceed on the fast WAL.
            s1.head_acknowledged(1);
            wait_durable(&s1, &ev1, 2).await;

            drop(_r1);
            drop(_r2);
            hub.stop();
            drv.await.unwrap();
        });
    }

    /// Review 624 `#3948`: a stalled cold large-extent upload on cell A MUST NOT stall an inline
    /// commit on unrelated cell B sharing the same hub.
    #[test]
    fn shared_fast_wal_isolated_large_upload_does_not_stall_inline_cell() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            isolated_large_upload_does_not_stall_inline_cell(version);
        }
    }

    fn isolated_large_upload_does_not_stall_inline_cell(version: StreamVersion) {
        struct GatedUploader(Arc<tokio::sync::Notify>);
        impl SharedLargeUploader for GatedUploader {
            fn paths(&self) -> layout::Paths {
                layout::Paths::FLAT
            }

            fn upload_large(
                &self,
                _uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
            ) -> BoxFuture<'static, Result<(), Failure>> {
                let gate = self.0.clone();
                async move {
                    gate.notified().await;
                    Ok(())
                }
                .boxed()
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let (hub, driver) = SharedFastWalHub::new(
                0xA2,
                version,
                "memory:///fast".into(),
                fast,
                64,
                32 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 111 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 112 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            let coords = hub.current_stream(w1.keys()).unwrap();
            let gate = Arc::new(tokio::sync::Notify::new());
            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let _r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(GatedUploader(gate.clone())),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader::new(
                    w2.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            let mut large_c1 = make_commit(c1, w1.epoch(), 1, b"c1-large");
            large_c1.large_extents.push(crate::fast_wal::StagedLargeExtent {
                sequence: 20,
                logical_len: 4096,
                bucket_segment: 0,
                data: StagedLargeData::Bytes(vec![9u8; 4096]),
            });
            s1.push(vec![large_c1], 1);
            // Push inline commit on c2 while c1's large upload is blocked on `gate`.
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-inline")], 1);
            tokio::time::timeout(Duration::from_secs(2), wait_durable(&s2, &ev2, 1))
                .await
                .expect("inline cell c2 must not stall behind c1's cold large upload");
            assert_eq!(s1.durable(), 0, "c1 must still wait for its large upload");

            gate.notify_one();
            tokio::time::timeout(Duration::from_secs(2), wait_durable(&s1, &ev1, 1))
                .await
                .expect("c1 must finish once its large upload completes");

            drop(_r1);
            drop(_r2);
            hub.stop();
            drv.await.unwrap();
        });
    }

    /// Review 624 `#3934`: registering a cell with a stale `stream_epoch` sampled before
    /// `advance_past_fenced` MUST mark its sink degraded immediately and urge cold upload.
    #[test]
    fn shared_fast_wal_stale_registration_marks_degraded_and_urges_cold() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            stale_registration_marks_degraded_and_urges_cold(version);
        }
    }

    fn stale_registration_marks_degraded_and_urges_cold(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast = Arc::new(AnyBucket::new(mem_bucket()));
            let (hub, _driver) = SharedFastWalHub::new(
                0xA3,
                version,
                "memory:///fast".into(),
                fast,
                64,
                32 << 20,
                test_clock(),
            );
            let c = CellId { tenant: 1, id: (1 << 48) | 121 };
            lifecycle::create(&*cold, c, 1).await.unwrap();
            let w = Arc::new(Writer::open(cold.clone(), c, 10, 1).await.unwrap());
            let stale_coords = hub.current_stream(w.keys()).unwrap();
            hub.advance_past_fenced(stale_coords.stream_epoch).unwrap();
            let urged = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let u = urged.clone();
            let sink = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                Arc::new(Event::new()),
                Arc::new(move || u.store(true, Ordering::Release)),
                None,
                hub.wake_handle(),
            );
            let _reg = hub.register_cell(
                c,
                w.epoch(),
                stale_coords.stream_epoch,
                w.keys().clone(),
                sink.clone(),
                Arc::new(WriterLargeUploader::new(
                    w.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );
            assert!(sink.degraded(), "stale stream_epoch registration must start degraded");
            assert!(urged.load(Ordering::Acquire), "stale registration must urge cold upload");
        });
    }

    /// Board 16164 / review 624 `#3941`: taking over cell A stops its original sink, but rolled
    /// shared segments MUST still be reclaimed once cell A's cold head moves off the stream and
    /// surviving cell B acknowledges cold.
    #[test]
    fn shared_fast_wal_reclaims_rolled_segments_after_cell_takeover() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            reclaims_rolled_segments_after_cell_takeover(version);
        }
    }

    fn reclaims_rolled_segments_after_cell_takeover(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0xA4u64;

            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                version,
                "memory:///fast".into(),
                fast.clone(),
                1,
                32 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 131 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 132 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            // Each cell's coordinates of the stream: of v3, its key wrapped under that cell's DEK.
            let coords = hub.current_stream(w1.keys()).unwrap();
            let coords2 = hub.current_stream(w2.keys()).unwrap();
            let active1 = ActiveWal {
                epoch: w1.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            let active2 = ActiveWal {
                epoch: w2.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords2),
            };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();
            w2.activate_fast_wal(Some(FastWal { fsync: Fsync::FastWal, active: Some(active2) }))
                .await
                .unwrap();

            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(WriterLargeUploader::new(
                    w1.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader::new(
                    w2.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            // Seg 0 gets both c1 and c2; seg 1 rolls seg 0 with c2's commit 2.
            s1.push(vec![make_commit(c1, w1.epoch(), 1, b"c1-1")], 1);
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-1")], 1);
            wait_durable(&s1, &ev1, 1).await;
            wait_durable(&s2, &ev2, 1).await;
            s2.push(vec![make_commit(c2, w2.epoch(), 2, b"c2-2")], 2);
            wait_durable(&s2, &ev2, 2).await;

            // Another host takes over c1 (moving c1's cold head off stream 1) and c1's old sink
            // stops without ever advancing `s1.head_acked()`!
            let w1_taker = Arc::new(Writer::open(cold.clone(), c1, 20, 2).await.unwrap());
            let taker_target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w1_taker.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            fence_and_recover(&w1_taker, &cold, &fast, &active1, taker_target).await.unwrap();
            s1.fail(Failure::Bucket(bucket_cell::Error::Stale));
            drop(r1);

            // Now c2 uploads and acknowledges its real cold commits through epoch 2 (`#4072`):
            // seg 0 MUST be reclaimed even though `s1.head_acked() == 0`, and recovering c2 must
            // read back both extents intact!
            cold_upload_commit(&w2, c2, 1, b"c2-1").await;
            cold_upload_commit(&w2, c2, 2, b"c2-2").await;
            s2.head_acknowledged(2);
            let seg0 = SharedWalHeader { host_incarnation, stream_epoch: 1, segment: 0 };
            let codec = StreamCodec::of(&coords2, c2, w2.keys()).unwrap();
            let mut reclaimed = false;
            for _ in 0..80 {
                if let Some(obj) = bucket::get(&*fast_raw, &seg0.key()).await.unwrap()
                    && let Some(tombstone) = codec.as_tombstone(&obj.bytes, &seg0)
                {
                    assert_eq!(
                        tombstone.unwrap(),
                        SharedTombstone::Rolled { host_incarnation, segment: 0 }
                    );
                    reclaimed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                reclaimed,
                "rolled seg 0 must reclaim after c1 is taken over and c2 acknowledges cold"
            );

            drop(_r2);
            hub.stop();
            drv.await.unwrap();

            // Verify c2 recovers cleanly with both extents readable after seg 0 reclamation.
            let w2_after = Arc::new(Writer::open(cold.clone(), c2, 20, 2).await.unwrap());
            let head2 = bucket_cell::head::get(&*cold, c2).await.unwrap().unwrap();
            let active2_cur = head2.fast_wal.unwrap().active.unwrap();
            fence_and_recover(&w2_after, &cold, &fast, &active2_cur, None).await.unwrap();
            let st2 = w2_after.state();
            for (seq, want) in [(1u64, b"c2-1".as_slice()), (2u64, b"c2-2".as_slice())] {
                let ext = ExtentId::new(c2.id, seq);
                let got = bucket_cell::read(&cold, w2_after.keys(), ext, &st2.extents[&ext])
                    .await
                    .unwrap();
                assert_eq!(&got[..], want, "c2 extent {seq} must read back intact");
            }
        });
    }

    /// Board 16170: after another host fences stream 1 (taking over cell A), surviving cell B on
    /// this host degrades, acknowledges its stream-1 commit to cold, automatically re-activates
    /// its cold head onto stream 2, and serves its next commit on stream 2 with `degraded == false`.
    #[test]
    fn shared_fast_wal_surviving_cell_reactivates_on_new_stream_after_fence() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            surviving_cell_reactivates_on_new_stream_after_fence(version);
        }
    }

    fn surviving_cell_reactivates_on_new_stream_after_fence(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let host_incarnation = 0xA5u64;

            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                version,
                "memory:///fast".into(),
                fast.clone(),
                64,
                32 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let c1 = CellId { tenant: 1, id: (1 << 48) | 141 };
            let c2 = CellId { tenant: 2, id: (1 << 48) | 142 };
            lifecycle::create(&*cold, c1, 1).await.unwrap();
            lifecycle::create(&*cold, c2, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), c1, 10, 1).await.unwrap());
            let w2 = Arc::new(Writer::open(cold.clone(), c2, 10, 1).await.unwrap());
            // Each cell's coordinates of the stream: of v3, its key wrapped under that cell's DEK.
            let coords = hub.current_stream(w1.keys()).unwrap();
            let coords2 = hub.current_stream(w2.keys()).unwrap();
            let active1 = ActiveWal {
                epoch: w1.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            let active2 = ActiveWal {
                epoch: w2.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords2),
            };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();
            w2.activate_fast_wal(Some(FastWal { fsync: Fsync::FastWal, active: Some(active2) }))
                .await
                .unwrap();

            let ev1 = Arc::new(Event::new());
            let ev2 = Arc::new(Event::new());
            let s1 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev1.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s2 = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev2.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let r1 = hub.register_cell(
                c1,
                w1.epoch(),
                coords.stream_epoch,
                w1.keys().clone(),
                s1.clone(),
                Arc::new(WriterLargeUploader::new(
                    w1.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );
            let _r2 = hub.register_cell(
                c2,
                w2.epoch(),
                coords.stream_epoch,
                w2.keys().clone(),
                s2.clone(),
                Arc::new(WriterLargeUploader::new(
                    w2.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            // Commit 1 on both cells lands in stream 1.
            s1.push(vec![make_commit(c1, w1.epoch(), 1, b"c1-1")], 1);
            s2.push(vec![make_commit(c2, w2.epoch(), 1, b"c2-1")], 1);
            wait_durable(&s1, &ev1, 1).await;
            wait_durable(&s2, &ev2, 1).await;

            // External takeover of c1 fences stream 1!
            let w1_taker = Arc::new(Writer::open(cold.clone(), c1, 20, 2).await.unwrap());
            fence_and_recover(&w1_taker, &cold, &fast, &active1, None).await.unwrap();
            drop(r1);

            // Trigger driver to notice fence via a commit on c2, then ack c2's stream-1 commit.
            s2.push(vec![make_commit(c2, w2.epoch(), 2, b"c2-2")], 2);
            for _ in 0..50 {
                if s2.degraded() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(s2.degraded(), "c2 must degrade when stream 1 is fenced");

            // Cold uploader writes and acknowledges c2's real cold commits through epoch 2
            // (covering both stream-1's commit 1 and commit 2 that observed the fence, `#4072`):
            // driver must automatically re-activate c2's cold head onto stream 2 and clear
            // `degraded`, so commit 3 is served directly on stream 2 at fast-WAL latency!
            cold_upload_commit(&w2, c2, 1, b"c2-1").await;
            cold_upload_commit(&w2, c2, 2, b"c2-2").await;
            s2.head_acknowledged(2);
            for _ in 0..80 {
                if !s2.degraded() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(!s2.degraded(), "c2 must recover out of degraded mode on stream 2");

            s2.push(vec![make_commit(c2, w2.epoch(), 3, b"c2-3")], 3);
            tokio::time::timeout(Duration::from_secs(2), wait_durable(&s2, &ev2, 3))
                .await
                .expect("c2 commit 3 must become durable on stream 2 after automatic reactivation");
            assert!(!s2.degraded(), "c2 must remain healthy on stream 2");

            let head2 = bucket_cell::head::get(&*cold, c2).await.unwrap().unwrap();
            let active2_stream2 = head2.fast_wal.unwrap().active.unwrap();
            let shared2 = active2_stream2.shared.unwrap();
            assert_eq!(shared2.stream_epoch, 2, "c2 cold head must point to stream_epoch=2");
            let stream2_objs =
                bucket::list(&*fast_raw, &layout::shared_wal_prefix(host_incarnation, 2))
                    .await
                    .unwrap();
            assert!(!stream2_objs.is_empty(), "commit 3 must be written to stream 2");

            drop(_r2);
            hub.stop();
            drv.await.unwrap();

            // Takeover of c2 after reactivation must recover commit 3 from stream 2 and preserve
            // commits 1 & 2 from cold with every extent byte-identical (`#4072`).
            let w2_taker = Arc::new(Writer::open(cold.clone(), c2, 20, 2).await.unwrap());
            let recovered =
                fence_and_recover(&w2_taker, &cold, &fast, &active2_stream2, None).await.unwrap();
            assert_eq!(recovered, 1, "expected commit 3 recovered from stream 2");
            let st2 = w2_taker.state();
            for (seq, want) in
                [(1u64, b"c2-1".as_slice()), (2u64, b"c2-2".as_slice()), (3u64, b"c2-3".as_slice())]
            {
                let ext = ExtentId::new(c2.id, seq);
                let got = bucket_cell::read(&cold, w2_taker.keys(), ext, &st2.extents[&ext])
                    .await
                    .unwrap();
                assert_eq!(&got[..], want, "c2 extent {seq} must read back intact after takeover");
            }
        });
    }

    /// Review 649 `#4062`: `wire::inspect_shared_segment` must accept the writer's own 36-byte
    /// `CFWS` rollover marker (with all 4 coordinates: host, stream, seg, next_seg) and reject
    /// mismatched coordinates or trailing bytes.
    #[test]
    fn inspect_shared_segment_validates_four_coordinate_cfws_roll_marker() {
        let header = SharedWalHeader { host_incarnation: 0x1234, stream_epoch: 5, segment: 7 };
        let mut bytes = wire::encode_shared_header(&header).to_vec();
        let roll = wire::encode_shared_rolled(&header).unwrap();
        let roll_offset = bytes.len() as u64;
        bytes.extend_from_slice(&roll);

        let insp = wire::inspect_shared_segment(&bytes, &header, roll_offset, &roll)
            .expect("valid CFWS roll marker must pass inspection");
        assert!(insp.ended_by_roll);
        assert!(!insp.ended_by_fence);
        assert!(insp.matches_at_offset);

        // Trailing garbage after CFWS must be rejected.
        let mut with_trailing = bytes.clone();
        with_trailing.push(0xFF);
        assert!(
            wire::inspect_shared_segment(&with_trailing, &header, roll_offset, &roll).is_err(),
            "trailing bytes after CFWS must be rejected"
        );

        // Wrong host coordinate inside CFWS must be rejected.
        let wrong_header =
            SharedWalHeader { host_incarnation: 0x9999, stream_epoch: 5, segment: 7 };
        let wrong_roll = wire::encode_shared_rolled(&wrong_header).unwrap();
        let mut bad_bytes = wire::encode_shared_header(&header).to_vec();
        bad_bytes.extend_from_slice(&wrong_roll);
        assert!(
            wire::inspect_shared_segment(&bad_bytes, &header, roll_offset, &wrong_roll).is_err(),
            "CFWS with mismatched host coordinate must be rejected"
        );
    }

    /// Review 649 `#4069` & `#4075`:
    /// - A transient reactivation failure wakes an idle driver via `retry_timers` (using the
    ///   injected clock) and succeeds on retry.
    /// - A terminal `Refused` reactivation failure immediately fails the sink without retrying.
    #[test]
    fn reactivation_retries_transient_while_idle_and_fails_fast_on_terminal_refused() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            reactivation_retries_transient_and_fails_fast_on_terminal(version);
        }
    }

    fn reactivation_retries_transient_and_fails_fast_on_terminal(version: StreamVersion) {
        struct FlakyReactivator {
            attempts: Arc<std::sync::atomic::AtomicUsize>,
            stopped: Arc<std::sync::atomic::AtomicBool>,
            fail_terminal: bool,
        }
        impl SharedLargeUploader for FlakyReactivator {
            fn paths(&self) -> layout::Paths {
                layout::Paths::FLAT
            }

            fn upload_large(
                &self,
                _uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
            ) -> BoxFuture<'static, Result<(), Failure>> {
                async { Ok(()) }.boxed()
            }
            fn reactivate_shared_stream(
                &self,
                _target: SharedWal,
            ) -> BoxFuture<'static, Result<bool, Failure>> {
                let n = self.attempts.fetch_add(1, Ordering::SeqCst);
                let terminal = self.fail_terminal;
                let stopped = self.stopped.clone();
                async move {
                    if terminal {
                        // Mimic `Writer::activate_fast_wal` stopping the writer on any error
                        // (such as `Error::Refused`, `#4075`).
                        stopped.store(true, Ordering::SeqCst);
                        Err(Failure::msg("permanently refused"))
                    } else if n == 0 {
                        Err(Failure::msg("transient network glitch"))
                    } else {
                        Ok(true)
                    }
                }
                .boxed()
            }
            fn is_writer_stopped(&self) -> bool {
                self.stopped.load(Ordering::SeqCst)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let fast_raw = mem_bucket();
            let fast = Arc::new(AnyBucket::new(fast_raw.clone()));
            let fast_clock: Clock =
                Arc::new(|_| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            let (hub, driver) = SharedFastWalHub::new(
                0xC1,
                version,
                "memory:///fast".into(),
                fast,
                64,
                32 << 20,
                fast_clock,
            );
            let drv = tokio::spawn(driver.run());

            let c_retry = CellId { tenant: 1, id: (1 << 48) | 201 };
            let c_term = CellId { tenant: 1, id: (1 << 48) | 202 };
            let ev_retry = Arc::new(Event::new());
            let ev_term = Arc::new(Event::new());
            let s_retry = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev_retry,
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let s_term = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                ev_term,
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let retry_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let term_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            // A cell whose ring encrypts nothing: of v3, the stream's key can't be wrapped for it,
            // which stops its sink at once rather than retrying (board 16189).
            let c_keyless = CellId { tenant: 1, id: (1 << 48) | 203 };
            let s_keyless = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                Arc::new(Event::new()),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let keyless_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));

            // Advance stream to 2 BEFORE registering both cells at stale stream 1 so the driver is
            // otherwise completely idle (`count == 0`).
            hub.advance_past_fenced(1).unwrap();
            let _r1 = hub.register_cell(
                c_retry,
                1,
                1,
                bucket_cell::testing::ring([c_retry]),
                s_retry.clone(),
                Arc::new(FlakyReactivator {
                    attempts: retry_attempts.clone(),
                    stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    fail_terminal: false,
                }),
            );
            let _r2 = hub.register_cell(
                c_term,
                1,
                1,
                bucket_cell::testing::ring([c_term]),
                s_term.clone(),
                Arc::new(FlakyReactivator {
                    attempts: term_attempts.clone(),
                    stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    fail_terminal: true,
                }),
            );
            let _r3 = hub.register_cell(
                c_keyless,
                1,
                1,
                Ring::keyless(),
                s_keyless.clone(),
                Arc::new(FlakyReactivator {
                    attempts: keyless_attempts.clone(),
                    stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    fail_terminal: false,
                }),
            );

            // Idle driver must wake via `retry_timers` and recover `s_retry` (`#4069`), while
            // failing `s_term` once with zero retries (`#4075`).
            let keyless_settled = || match version {
                StreamVersion::V2 => !s_keyless.degraded(),
                StreamVersion::V3 => s_keyless.is_stopped(),
            };
            for _ in 0..80 {
                if !s_retry.degraded() && s_term.is_stopped() && keyless_settled() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                !s_retry.degraded(),
                "idle driver must wake for reactivation backoff and succeed on retry"
            );
            assert!(
                retry_attempts.load(Ordering::SeqCst) >= 2,
                "transient failure must have retried via retry_timers"
            );
            assert!(s_term.is_stopped(), "terminal Refused reactivation must stop the sink");
            assert_eq!(
                term_attempts.load(Ordering::SeqCst),
                1,
                "terminal Refused reactivation must not retry"
            );
            assert!(keyless_settled(), "{version:?}: the keyless cell's reactivation");
            if version == StreamVersion::V3 {
                assert_eq!(
                    keyless_attempts.load(Ordering::SeqCst),
                    0,
                    "no stream to move to without its key: never tried"
                );
            }

            drop(_r1);
            drop(_r2);
            drop(_r3);
            hub.stop();
            drv.await.unwrap();
        });
    }

    /// Both formats' codecs, v3's under the key `v3_stream` writes with.
    fn both_codecs() -> [StreamCodec; 2] {
        let key = v3::StreamKey::of(extent_keys::Secret::from_bytes(&[0x5a; 32]));
        [StreamCodec::V2, StreamCodec::V3(Arc::new(key))]
    }

    /// The bytes `[v3_commit(cell, seq)]` serializes to, as a batch entry's commits.
    fn commits_len(cell: CellId, seq: u64) -> u64 {
        use bincode::Options as _;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialized_size(&[v3_commit(cell, seq)][..])
            .unwrap()
    }

    /// Hotbed review 624 `#3938`, board 16189: each format's batch length, which the driver sizes
    /// its batches and segments by, is its encoder's, byte for byte, with its header and without,
    /// for one entry and for many.
    #[test]
    fn shared_codec_batch_len_is_its_encoders_byte_for_byte() {
        let stream = v3_stream();
        let cells = [stream.a, stream.b];
        for codec in both_codecs() {
            for count in [1usize, 2, 7] {
                let commits: Vec<Vec<FastWalCommit>> = (0..count)
                    .map(|i| (1..=i as u64 + 1).map(|seq| v3_commit(cells[i % 2], seq)).collect())
                    .collect();
                let inputs: Vec<SharedBatchInput<'_>> = commits
                    .iter()
                    .enumerate()
                    .map(|(i, commits)| SharedBatchInput {
                        cell: cells[i % 2],
                        cell_epoch: 2,
                        keys: &stream.ring,
                        salt: Salt([i as u8; 32]),
                        commits,
                    })
                    .collect();
                use bincode::Options as _;
                let lens: Vec<u64> = commits
                    .iter()
                    .map(|commits| {
                        bincode::DefaultOptions::new()
                            .with_fixint_encoding()
                            .serialized_size(commits)
                            .unwrap()
                    })
                    .collect();
                for start in [0u64, codec.header_len() as u64 + 100] {
                    let encoded = codec.encode_batch(&stream.hdr, start, &inputs).unwrap();
                    assert_eq!(
                        codec.batch_len(start == 0, &lens),
                        Some(encoded.len() as u64),
                        "{codec:?}, {count} entries at {start}"
                    );
                }
            }
            assert_eq!(codec.batch_len(true, &[u64::MAX]), None, "{codec:?}: overflow");
        }
    }

    /// Hotbed review 624 `#3937`, board 16189: a writer reconciling a refused append walks a
    /// segment of its stream's format, batches and a terminal roll or fence, and finds what it
    /// sent where it landed; it refuses bytes past the terminal record and the other format's
    /// segment; of v3, a bit flipped in anything its MACs cover (the header, a batch's directory
    /// and MAC, a roll, a fence), as the takes that read after it would.
    #[test]
    fn shared_codec_inspection_walks_its_formats_segments() {
        let stream = v3_stream();
        let (a, b) = (stream.a, stream.b);
        let hdr = stream.hdr;
        let codecs = both_codecs();
        for (which, codec) in codecs.iter().enumerate() {
            let other = &codecs[1 - which];
            let batch = |offset: u64, cell: CellId, seq: u64| {
                let commits = [v3_commit(cell, seq)];
                let input = SharedBatchInput {
                    cell,
                    cell_epoch: 2,
                    keys: &stream.ring,
                    salt: Salt([seq as u8; 32]),
                    commits: &commits,
                };
                codec.encode_batch(&hdr, offset, &[input]).unwrap()
            };
            let mut body = batch(0, a, 1);
            let second_at = body.len();
            let second = batch(second_at as u64, b, 2);
            body.extend_from_slice(&second);
            let end = body.len() as u64;
            let roll = codec.encode_rolled(&hdr, end).unwrap();
            let fence = codec.encode_fence(&hdr, end, (b, 3), &stream.ring).unwrap();
            for terminal in [&[][..], &roll, &fence] {
                let mut bytes = body.clone();
                bytes.extend_from_slice(terminal);
                let insp = codec.inspect_segment(&bytes, &hdr, second_at as u64, &second).unwrap();
                assert_eq!(
                    insp,
                    SegmentInspection {
                        batch_count: 2,
                        ended_by_roll: terminal == roll,
                        ended_by_fence: terminal == fence,
                        matches_at_offset: true,
                    },
                    "{codec:?}"
                );
                let landed = codec.inspect_segment(&bytes, &hdr, end, terminal).unwrap();
                assert!(landed.matches_at_offset, "{codec:?}: its terminal where it landed");
                let elsewhere = codec.inspect_segment(&bytes, &hdr, end + 1, &second).unwrap();
                assert!(!elsewhere.matches_at_offset, "{codec:?}: not where it is not");
                assert!(other.inspect_segment(&bytes, &hdr, end, terminal).is_err(), "{codec:?}");
                if !terminal.is_empty() {
                    let mut trailing = bytes.clone();
                    trailing.push(0);
                    assert!(codec.inspect_segment(&trailing, &hdr, end, terminal).is_err());
                }
                let StreamCodec::V3(_) = codec else { continue };
                // The entries' bytes are their cells' DEKs' to vouch for, which a writer
                // reconciling holds not: each the last of its batch.
                let entry_of = |batch_end: u64, cell, seq| {
                    batch_end - (36 + commits_len(cell, seq))..batch_end
                };
                let entries = [entry_of(second_at as u64, a, 1), entry_of(end, b, 2)];
                for byte in 0..bytes.len() as u64 {
                    if entries.iter().any(|entry| entry.contains(&byte)) {
                        continue;
                    }
                    let mut flipped = bytes.clone();
                    flipped[byte as usize] ^= 0x01;
                    assert!(
                        codec.inspect_segment(&flipped, &hdr, end, terminal).is_err(),
                        "byte {byte} of {} flipped",
                        bytes.len()
                    );
                }
            }
        }
    }

    /// The fast bucket, losing the reply of each of the next appends it is told to after making
    /// it: it lands, and the writer hears `Unavailable`.
    struct LosingBucket {
        inner: Arc<ObjectBucket>,
        lose: Arc<std::sync::atomic::AtomicU32>,
    }

    impl Bucket for LosingBucket {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<bucket::Object, bucket::Error>> + Send {
            self.inner.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, bucket::Error>> + Send {
            self.inner.get_range(key, range)
        }

        fn head(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<bucket::Meta, bucket::Error>> + Send {
            self.inner.head(key)
        }

        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<bucket::Meta>, bucket::Error>> + Send {
            self.inner.list(prefix)
        }

        fn list_delimited(
            &self,
            prefix: &str,
            page: bucket::Page<'_>,
        ) -> impl Future<Output = Result<bucket::Listing, bucket::Error>> + Send {
            self.inner.list_delimited(prefix, page)
        }

        fn put(
            &self,
            key: &str,
            bytes: Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<bucket::Version, bucket::Error>> + Send {
            self.inner.put(key, bytes, mode)
        }

        async fn append(&self, key: &str, offset: u64, bytes: Bytes) -> Result<u64, bucket::Error> {
            let landed = self.inner.append(key, offset, bytes).await?;
            let lost = self
                .lose
                .try_update(Ordering::AcqRel, Ordering::Acquire, |left| left.checked_sub(1));
            match lost {
                Ok(_) => Err(bucket::Error::Unavailable),
                Err(_) => Ok(landed),
            }
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), bucket::Error>> + Send {
            self.inner.delete(key)
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
            self.inner.pause(failures)
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    /// Hotbed review 624 `#3937`, board 16189: a batch's append, and then a roll's, landing with
    /// their replies lost, are each found where they landed by the writer reconciling the refusal
    /// of its retry, in its stream's format: the commits durable, the cell not left degraded, the
    /// stream not abandoned, and a take recovering every commit.
    #[test]
    fn shared_fast_wal_lost_append_replies_reconcile() {
        for version in [StreamVersion::V2, StreamVersion::V3] {
            lost_append_replies_reconcile(version);
        }
    }

    fn lost_append_replies_reconcile(version: StreamVersion) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = mem_bucket();
            let fast_raw = mem_bucket();
            let lose = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let fast = Arc::new(AnyBucket::new(Arc::new(LosingBucket {
                inner: fast_raw.clone(),
                lose: lose.clone(),
            })));
            let host_incarnation = 0xB1u64;
            // A roll after every append: the second batch rolls the first's segment.
            let (hub, driver) = SharedFastWalHub::new(
                host_incarnation,
                version,
                "memory:///fast".into(),
                fast.clone(),
                1,
                32 << 20,
                test_clock(),
            );
            let drv = tokio::spawn(driver.run());

            let cell = CellId { tenant: 3, id: (1 << 48) | 151 };
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let coords = hub.current_stream(w.keys()).unwrap();
            let active = ActiveWal {
                epoch: w.epoch(),
                bucket: "memory:///fast".into(),
                shared: Some(coords),
            };
            w.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active.clone()),
            }))
            .await
            .unwrap();
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new_with_wake(
                "memory:///fast".into(),
                0,
                changed.clone(),
                Arc::new(|| {}),
                None,
                hub.wake_handle(),
            );
            let reg = hub.register_cell(
                cell,
                w.epoch(),
                coords.stream_epoch,
                w.keys().clone(),
                sink.clone(),
                Arc::new(WriterLargeUploader::new(
                    w.clone(),
                    cold.clone(),
                    Fsync::FastWal,
                    "memory:///fast".into(),
                )),
            );

            // The first batch's reply lost; then the roll's, the second batch's first append.
            for seq in 1..=2u64 {
                lose.store(1, Ordering::Release);
                sink.push(vec![make_commit(cell, w.epoch(), seq, b"lost-reply")], seq);
                tokio::time::timeout(Duration::from_secs(5), wait_durable(&sink, &changed, seq))
                    .await
                    .unwrap_or_else(|_| panic!("{version:?}: commit {seq} reconciled"));
                assert_eq!(lose.load(Ordering::Acquire), 0, "{version:?}: a reply lost");
            }
            assert!(!sink.degraded(), "{version:?}: the cell left degraded");
            assert_eq!(
                hub.current_stream(w.keys()).unwrap().stream_epoch,
                coords.stream_epoch,
                "{version:?}: the stream abandoned"
            );
            let codec = StreamCodec::of(&coords, cell, w.keys()).unwrap();
            let seg0 = SharedWalHeader { host_incarnation, stream_epoch: 1, segment: 0 };
            let rolled = bucket::get(&*fast_raw, &seg0.key()).await.unwrap().unwrap();
            let insp = codec.inspect_segment(&rolled.bytes, &seg0, 0, &[]).unwrap();
            assert_eq!((insp.batch_count, insp.ended_by_roll), (1, true), "{version:?}");

            drop(reg);
            hub.stop();
            drv.await.unwrap();
            let taker = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let recovered = fence_and_recover(&taker, &cold, &fast, &active, None).await.unwrap();
            assert_eq!(recovered, 2, "{version:?}: every commit recovered");
        });
    }

    /// Hotbed reviews 748 `#4540`, 751 `#4550`: a stream epoch is begun once, under one key.
    /// Exhausted at `u64::MAX`, a fence past it is refused, so that no opening records the stream
    /// it fences, and a rotation past it keeps the stream and its key, so that no cell records a
    /// key other than the one its segments are written under.
    #[test]
    fn shared_fast_wal_exhausted_stream_epoch_keeps_its_key() {
        let fast = Arc::new(AnyBucket::new(mem_bucket()));
        let (hub, _driver) = SharedFastWalHub::new(
            0xB2,
            StreamVersion::V3,
            "memory:///fast".into(),
            fast,
            64,
            32 << 20,
            test_clock(),
        );
        let key = |hub: &SharedFastWalHub| match &hub.state.lock().unwrap().codec {
            StreamCodec::V3(key) => key.clone(),
            StreamCodec::V2 => unreachable!("a hub of v3"),
        };
        hub.advance_past_fenced(u64::MAX - 1).unwrap();
        let ring = bucket_cell::testing::ring([CellId { tenant: 1, id: (1 << 48) | 1 }]);
        assert_eq!(hub.current_stream(&ring).unwrap().stream_epoch, u64::MAX);
        let before = key(&hub);
        assert!(hub.advance_past_fenced(u64::MAX).is_err(), "no stream past the exhausted one");
        hub.state.lock().unwrap().begin(u64::MAX, StreamVersion::V3);
        assert_eq!(hub.current_stream(&ring).unwrap().stream_epoch, u64::MAX);
        assert!(Arc::ptr_eq(&before, &key(&hub)), "the exhausted epoch re-keyed");
    }
}
