// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: Fast WAL commit mode backed by appendable zonal object storage (Amazon S3 Express One
//! Zone implemented via `PutObject` + `x-amz-write-offset-bytes`; GCS Rapid Storage via gRPC
//! `BidiWriteObject` is planned; doc-29; formally verified by `specs/fast-wal/FastWal.tla`).
//!
//! Compute nodes stay stateless cache-only on the commit path: commits are staged in memory with
//! zero local disk `fsync`s on the critical path, batched adaptively by [`AdaptiveBatcher`], and
//! appended via offset-checked appends (`Bucket::append`) to
//! `tenants/<T>/cells/<C>/wal/<epoch>/<segment>`. Large extents (`>= DEFAULT_LARGE_EXTENT`,
//! 256 KiB) are uploaded directly to the cold regional bucket before referencing them
//! metadata-only in the fast WAL (`largeBeforeWal`), eliminating double upload when the background
//! cold uploader closes and uploads segments.
//!
//! Safety invariants proved by `specs/fast-wal/FastWal.tla`:
//! - `HEADER_LEN = 80`: every writer WAL object starts with an 80-byte authenticated header, so
//!   writer appends only occur at `offset == 0` or `offset >= 80`.
//! - Authenticated tombstones (`CFTF`, `CFTR`, `CFTS`) are 36 bytes (`0 < 36 < 80`), bound under
//!   the cell's DEK to `(cell, epoch, segment, value)`, so overwriting superseded or reclaimed WAL
//!   objects permanently rejects delayed zombie appends while preventing forged or premature
//!   tombstones from skipping durable commits.
//! - Taker fences (`CFWF`) derive a domain-separated AEAD key per taker epoch and use the exact
//!   byte offset as the nonce, eliminating any AES-GCM nonce reuse with a concurrent old writer.
//! - Segment rollover appends `WalRecord::Rolled` strictly below `MaxParts` (`rollBeforeLimit`)
//!   before creating `seg + 1` (`rollBeforeNext`).
//! - A writer stopped cleanly ends its open segment with `WalRecord::Rolled` (`rollOnClose`), so
//!   that the next opening of the cell on its host, going on from the taking its close kept, every
//!   commit acknowledged cold (`keepAfterAck`), appends at the segment after, fencing nothing, and a
//!   later taker's walk passes all both wrote ([`WalLeft`], board 16392).
//! - Takeover preserves `head.fast_wal.active` (`keepOldWalInHead`), validates the active bucket
//!   URL against `CLADEFSD_FAST_WAL_ALLOWED_BUCKETS`, fences and recovers the old epoch's WAL
//!   segments across rollovers (`fenceFollowsRoll`), flushes recovered commits to cold segments,
//!   and atomically switches `head.fast_wal` in the same head CAS (`activateAfterFlush`).

use crate::hot_budget::{Holding, HotBudget};
use crate::upload::{Clock, Failure};
use bucket_cell::any_bucket::AnyBucket;
use bucket_cell::batch::{Commit, SegmentBuilder};
use bucket_cell::bucket::{self, Appended, Bucket};
use bucket_cell::fetch::Priority;
use bucket_cell::keys::Ring;
use bucket_cell::layout::{
    self, ActiveWal, CellId, FastWal, Keys as _, Kind, NewVersion, epoch_of,
};
use bucket_cell::{Bytes, Writer, rules};
use event_listener::Event;
use extent_keys::{Aead, Salt};
use fprint::TypeFingerprint;
use futures::StreamExt as _;
use futures::future::{BoxFuture, Either, FutureExt as _};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use storage_device::ExtentId;

/// Frozen fast WAL segment and tombstone format family (doc-28, doc-29, board 12297):
/// 1: 80-byte per-cell segment header (`CFWAL001`), authenticated `CFWR` writer records (`Batch`,
/// `Rolled`), domain-separated `CFWF` taker fence records, and 36-byte authenticated tombstones
/// (`CFTF` empty-segment fence, `CFTR` rolled-reclaimed with `max_commit_epoch`, `CFTS`
/// superseded-sweep).
/// 2 (`storage` v5): 40-byte host-shared multi-cell segment header (`CFWAL002`), per-cell DEK
/// encrypted `CFWB` multi-cell batch records, `CFWS` rollover, `CFWX` taker fence, and 24-byte
/// `CFTX`/`CFTT` tombstones.
/// 3 (`storage` v6, doc-33 "Fast WAL v3", board 16189): the host-shared stream authenticated under
/// its key ([`crate::fast_wal_shared::v3`]): a 56-byte `CFWAL003` header, a `CFWB` batch's MAC'd
/// directory before its entries, `CFWS`/`CFWX` with MACs, and 48-byte `CFTX`/`CFTT` tombstones with
/// their stream epoch and MAC. v1's per-cell segments are unchanged.
pub const FORMAT: formats::Format = formats::Format::new("fast wal", 1, 3);

/// Format version written in v1 per-cell `CFWAL001` headers and tombstones.
const FORMAT_V1: u32 = 1;

/// Magic bytes starting every fast WAL segment header.
pub const HEADER_MAGIC: [u8; 8] = *b"CFWAL001";

/// Exact byte length of a fast WAL segment header:
/// `magic(8) + version(4) + key_gen(4) + tenant(8) + cell_id(8) + epoch(8) + seg(8) + salt(32)`.
/// Writer appends only occur at `offset == 0` or `offset >= HEADER_LEN`.
pub const HEADER_LEN: usize = 80;

/// Exact byte length of an authenticated fast WAL tombstone (`0 < 36 < HEADER_LEN`, permanently
/// rejecting delayed zombie appends at offset 0 or `offset >= HEADER_LEN`, board 12299):
/// `magic(4) + version(4) + key_gen(4) + value(8) + tag(16)`.
pub const TOMBSTONE_LEN: usize = 36;

/// Magic bytes for an authenticated empty-segment fence tombstone (`append(offset=0)` only).
const EMPTY_FENCE_MAGIC: [u8; 4] = *b"CFTF";

/// Magic bytes for an authenticated rolled-and-reclaimed tombstone (`overwrite` after cold head ack;
/// carries `max_commit_epoch` verified `<= last_seen_epoch` during takeover recovery).
const ROLLED_TOMBSTONE_MAGIC: [u8; 4] = *b"CFTR";

/// Magic bytes for an authenticated superseded-epoch sweep tombstone (`overwrite` only after
/// `head.fast_wal.active` has moved past this epoch; refused if ever seen on an active epoch).
const SWEPT_TOMBSTONE_MAGIC: [u8; 4] = *b"CFTS";

/// Authenticated 36-byte tombstone kinds stored at a fast WAL segment key (board 12299).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tombstone {
    /// Segment did not exist at takeover; fenced at offset 0 by `by_epoch > wal_epoch`.
    EmptyFence { by_epoch: u64 },
    /// Rolled segment reclaimed after cold head acknowledged through `max_commit_epoch`.
    Rolled { max_commit_epoch: u64 },
    /// Superseded epoch swept after head moved to `head_epoch > wal_epoch`.
    Swept { head_epoch: u64 },
}

/// Maximum fast WAL segment object size accepted before downloading during recovery (bounds
/// takeover memory before `GET`, Hotbed review 118).
pub(crate) const MAX_RECOVERY_WAL_OBJECT_BYTES: u64 =
    (MAX_RECORD_PAYLOAD as u64) + (HEADER_LEN as u64) + 4096;

/// Maximum cold own-extent object size accepted before downloading during recovery.
const MAX_RECOVERY_OWN_EXTENT_BYTES: u64 = (MAX_RECORD_PAYLOAD as u64) + 65_536;

/// Default large-write threshold (256 KiB): extents at or above this size are uploaded directly to
/// the cold regional bucket before referencing them metadata-only in the fast WAL.
pub const DEFAULT_LARGE_EXTENT: u64 = 256 << 10;

/// Default maximum writer appends per fast WAL segment before proactively rolling (`rollBeforeLimit`,
/// leaving headroom below S3 Express One Zone's 10,000-part limit for `Rolled` or taker `Fence`).
pub const DEFAULT_MAX_WRITER_APPENDS: u32 = 5_000;

/// Default maximum fast WAL segment size before proactively rolling (32 MiB).
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 32 << 20;

/// Maximum serialized payload bytes accumulated in one adaptive group-commit batch.
pub const MAX_BATCH_BYTES: usize = 512 << 10;

/// Maximum commits accumulated in one adaptive group-commit batch.
pub const MAX_BATCH_COMMITS: usize = 64;

/// Minimum adaptive linger window under concurrent load.
pub const MIN_LINGER: Duration = Duration::from_micros(250);

/// Maximum adaptive linger window under concurrent load.
pub const MAX_LINGER: Duration = Duration::from_millis(2);

/// Maximum size of a single decoded fast WAL record payload (256 MiB).
pub(crate) const MAX_RECORD_PAYLOAD: usize = 256 << 20;

/// Maximum size of a cold recovery segment before cutting a new segment during takeover flush.
const RECOVERY_SEGMENT_BYTES: usize = 32 << 20;

/// Writer record prefix magic bytes (`Batch`, `Rolled`).
const RECORD_MAGIC: [u8; 4] = *b"CFWR";

/// Taker fence record prefix magic bytes (domain-separated AEAD key + offset nonce, zero nonce
/// reuse with concurrent writer appends).
const FENCE_MAGIC: [u8; 4] = *b"CFWF";

/// How many times in a row a write to a segment may be refused at its end, the segment unchanged
/// and nobody else appending, before it is taken for lasting: a take's fence ([`fence_and_recover`]),
/// which gives up on the segment as at its appends' limit, and a writer's own append
/// ([`FastWalWriter`], board 14712), which takes it for a fence. An object store's backoff between
/// them (50 ms doubling to 5 s on `ObjectBucket`) outlasts any write in progress that S3 refuses a
/// conflicting one for (409, `Precondition`): one of the writer's own that timed out on the client
/// while the service still ran it, among them.
pub(crate) const FENCE_REFUSALS: u32 = 8;

/// Concurrent cold-bucket PUTs for large extents within one batch.
const LARGE_PUTS_AT_ONCE: usize = 16;

/// Opens a fast WAL bucket by its URL (for both the daemon's local zonal bucket and cross-AZ
/// takeover recovery of another zone's bucket).
pub trait FastWalOpener: Send + Sync + 'static {
    /// Checks whether `url` is permitted by this host's allowlist before taking a cell's cold head
    /// (doc-29). Implementations with an explicit allowlist override this so untrusted URLs fail
    /// hard without advancing the cell's placement token.
    fn is_allowed(&self, _url: &str) -> Result<(), String> {
        Ok(())
    }

    /// cladefs: the buckets its allowlist names, where a cell made on another host at the Fast WAL
    /// level may have its zonal made record (doc-33, board 16305): none by default, for an opener
    /// allowing what it is asked of, which lists nothing.
    fn allowed(&self) -> Vec<String> {
        Vec::new()
    }

    fn open(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>>;

    /// Opens `url` read-only for metadata inspection without issuing write/append probes (board
    /// 16190, review 724 #4457). Production URL openers override this to skip `probed_append`
    /// while preserving `is_allowed` validation.
    fn open_read_only(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
        self.open(url)
    }
}

/// Configuration passed into `upload::Options` for fast WAL cells.
#[derive(Clone)]
pub struct FastWalConfig {
    /// URL of this daemon's local appendable zonal bucket (`CLADEFSD_FAST_WAL_BUCKET`).
    pub bucket_url: String,
    /// Already-opened and append-probed local fast WAL bucket: an object store's in production,
    /// the simulation's in its world (board 14433).
    pub bucket: Arc<AnyBucket>,
    /// Opener for cross-AZ fast WAL buckets named in a previous epoch's `head.fast_wal.active`.
    pub opener: Arc<dyn FastWalOpener>,
    /// Maximum writer appends per WAL segment before rolling (defaults to
    /// [`DEFAULT_MAX_WRITER_APPENDS`]).
    pub max_writer_appends: u32,
    /// Maximum bytes per WAL segment before rolling (defaults to [`DEFAULT_MAX_SEGMENT_BYTES`]).
    pub max_segment_bytes: u64,
    /// Optional host-shared multi-cell fast WAL hub (`storage` v5, `fast wal` v2). When set and
    /// the cell's bucket ratchet is at `storage` 5, commits multiplex through this hub instead of
    /// writing a per-cell fast WAL stream.
    pub shared: Option<Arc<crate::fast_wal_shared::SharedFastWalHub>>,
    /// cladefs: the hub of `fast wal` v3's streams (`storage` v6, doc-33, board 16189), for the
    /// cells of buckets ratcheted to 6 or later.
    pub shared_v3: Option<Arc<crate::fast_wal_shared::SharedFastWalHub>>,
}

impl std::fmt::Debug for FastWalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastWalConfig")
            .field("bucket_url", &self.bucket_url)
            .field("max_writer_appends", &self.max_writer_appends)
            .field("max_segment_bytes", &self.max_segment_bytes)
            .field("shared", &self.shared.is_some())
            .field("shared_v3", &self.shared_v3.is_some())
            .finish_non_exhaustive()
    }
}

impl FastWalConfig {
    /// Creates a config with default rollover limits and the standard URL opener.
    pub fn new(bucket_url: String, bucket: Arc<AnyBucket>, opener: Arc<dyn FastWalOpener>) -> Self {
        Self {
            bucket_url,
            bucket,
            opener,
            max_writer_appends: DEFAULT_MAX_WRITER_APPENDS,
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            shared: None,
            shared_v3: None,
        }
    }

    /// Attaches a host-shared multi-cell fast WAL hub to this configuration, as the hub of its
    /// streams' version.
    pub fn with_shared(mut self, shared: Arc<crate::fast_wal_shared::SharedFastWalHub>) -> Self {
        match shared.version() {
            crate::fast_wal_shared::StreamVersion::V2 => self.shared = Some(shared),
            crate::fast_wal_shared::StreamVersion::V3 => self.shared_v3 = Some(shared),
        }
        self
    }

    /// cladefs: the hub a cell of a bucket whose `storage` ratchet is at `storage` names its stream
    /// of: v3's from 6, v2's at 5, none below (doc-33, board 16189).
    pub fn shared_for(
        &self,
        storage: u32,
    ) -> Option<&Arc<crate::fast_wal_shared::SharedFastWalHub>> {
        use crate::fast_wal_shared::StreamVersion;
        match StreamVersion::for_storage(storage)? {
            StreamVersion::V2 => self.shared.as_ref(),
            StreamVersion::V3 => self.shared_v3.as_ref(),
        }
    }

    /// cladefs: this host's hub of `host_incarnation`'s streams, if it has one.
    pub fn shared_of(
        &self,
        host_incarnation: u64,
    ) -> Option<&Arc<crate::fast_wal_shared::SharedFastWalHub>> {
        self.hubs().find(|hub| hub.host_incarnation() == host_incarnation)
    }

    /// cladefs: every hub this host runs, one of each stream format it has (doc-33, Fast WAL v3):
    /// what its daemon stops, each hub's driver, when it stops its fast WAL.
    pub fn hubs(&self) -> impl Iterator<Item = &Arc<crate::fast_wal_shared::SharedFastWalHub>> {
        [&self.shared, &self.shared_v3].into_iter().flatten()
    }
}

/// Live fast WAL status reported via `UploadStatus` and `StatCell`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastWalStatus {
    pub bucket: String,
    pub degraded: bool,
    pub durable: u64,
}

/// Framed payload of a [`StagedLargeExtent`]: either held in memory (unit tests) or read lazily
/// from the cell's directory when `FastWalWriter::flush_batch` uploads it under `Writer::budget`
/// so staging holds zero large-extent heap bytes and `LocalCell::flush_locked` never reads whole
/// large extents under the flush lock (board 14444).
#[derive(Clone)]
pub enum StagedLargeData {
    Bytes(Vec<u8>),
    Deferred(bucket_cell::writer::Body),
}

impl std::fmt::Debug for StagedLargeData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes(bytes) => f.debug_tuple("Bytes").field(&bytes.len()).finish(),
            Self::Deferred(_) => f.write_str("Deferred(..)"),
        }
    }
}

impl StagedLargeData {
    fn staged_heap_bytes(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Deferred(_) => 0,
        }
    }

    pub(crate) fn into_body(self) -> bucket_cell::writer::Body {
        match self {
            Self::Bytes(bytes) => bucket_cell::writer::Body::from(bytes),
            Self::Deferred(body) => body,
        }
    }
}

/// A large own-extent staged by `LocalCell::flush_locked` for direct cold-bucket upload before
/// writing a metadata-only [`LargeRef`] to the fast WAL.
#[derive(Clone, Debug)]
pub struct StagedLargeExtent {
    pub sequence: u64,
    pub logical_len: u64,
    pub bucket_segment: u64,
    pub data: StagedLargeData,
}

/// A single committed transaction staged by `LocalCell::flush_locked` for the fast WAL writer.
#[derive(Clone, Debug)]
pub struct StagedCommit {
    pub epoch: u64,
    pub tag: u64,
    pub inline_extents: Vec<(ExtentId, Vec<u8>)>,
    pub large_extents: Vec<StagedLargeExtent>,
    pub frees: Vec<ExtentId>,
    pub root: Option<Vec<u8>>,
    pub capacity: Option<u64>,
    pub next_sequence: u64,
    pub versions: Vec<NewVersion>,
}

impl StagedCommit {
    pub(crate) fn estimated_wal_bytes(&self) -> usize {
        let inline: usize = self.inline_extents.iter().map(|(_, b)| b.len() + 24).sum();
        let large = self.large_extents.len() * 32;
        let frees = self.frees.len() * 16;
        let root = self.root.as_ref().map_or(0, Vec::len);
        inline + large + frees + root + 64
    }

    /// Total heap bytes held by this staged commit (inline extents + any eager large extents),
    /// charged against the host's [`HotBudget`] until flushed (Hotbed review 118, board 14444).
    fn staged_heap_bytes(&self) -> u64 {
        let large: usize = self.large_extents.iter().map(|l| l.data.staged_heap_bytes()).sum();
        self.estimated_wal_bytes().saturating_add(large) as u64
    }

    pub(crate) fn into_wire_commit(self) -> FastWalCommit {
        FastWalCommit {
            epoch: self.epoch,
            tag: self.tag,
            inline_extents: self.inline_extents,
            large_refs: self
                .large_extents
                .into_iter()
                .map(|l| LargeRef {
                    sequence: l.sequence,
                    logical_len: l.logical_len,
                    bucket_segment: l.bucket_segment,
                })
                .collect(),
            frees: self.frees,
            root: self.root,
            capacity: self.capacity,
            next_sequence: self.next_sequence,
            versions: self.versions,
        }
    }
}

/// Metadata-only reference to a large own-extent already uploaded to the cold regional bucket at
/// `layout::extent(cell, wal_epoch, bucket_segment, ExtentId::new(cell.id, sequence))`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct LargeRef {
    pub sequence: u64,
    pub logical_len: u64,
    pub bucket_segment: u64,
}

/// One commit recorded inside a [`WalRecord::Batch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct FastWalCommit {
    pub epoch: u64,
    pub tag: u64,
    pub inline_extents: Vec<(ExtentId, Vec<u8>)>,
    pub large_refs: Vec<LargeRef>,
    pub frees: Vec<ExtentId>,
    pub root: Option<Vec<u8>>,
    pub capacity: Option<u64>,
    pub next_sequence: u64,
    pub versions: Vec<NewVersion>,
}

/// Record stored inside an encrypted, authenticated fast WAL segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub enum WalRecord {
    Batch(Vec<FastWalCommit>),
    Rolled,
    Fence { by_epoch: u64 },
}

/// Decoded 80-byte fast WAL segment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalHeader {
    pub key_generation: u32,
    pub cell: CellId,
    pub epoch: u64,
    pub segment: u64,
    pub salt: Salt,
}

/// Untrusted wire parsing and serialization for fast WAL objects.
/// Enforces `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]` per AGENTS.md.
mod wire {
    #![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

    use super::{
        EMPTY_FENCE_MAGIC, FENCE_MAGIC, FORMAT, FORMAT_V1, HEADER_LEN, HEADER_MAGIC,
        MAX_RECORD_PAYLOAD, RECORD_MAGIC, ROLLED_TOMBSTONE_MAGIC, SWEPT_TOMBSTONE_MAGIC,
        TOMBSTONE_LEN, Tombstone, WalHeader, WalRecord,
    };
    use crate::untrusted::Cursor;
    use bincode::Options as _;
    use bucket_cell::Error;
    use bucket_cell::keys::Ring;
    use bucket_cell::layout::CellId;
    use extent_frame::Keys as _;
    use extent_keys::{Aead, KeyId, Salt, TAG_LEN};

    pub(super) fn encode_header(header: &WalHeader) -> [u8; HEADER_LEN] {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(&HEADER_MAGIC);
        out.extend_from_slice(&FORMAT_V1.to_le_bytes());
        out.extend_from_slice(&header.key_generation.to_le_bytes());
        out.extend_from_slice(&header.cell.tenant.to_le_bytes());
        out.extend_from_slice(&header.cell.id.to_le_bytes());
        out.extend_from_slice(&header.epoch.to_le_bytes());
        out.extend_from_slice(&header.segment.to_le_bytes());
        out.extend_from_slice(&header.salt.0);
        out.try_into().expect("fast WAL header is exactly HEADER_LEN bytes")
    }

    fn tombstone_parts(tombstone: Tombstone) -> ([u8; 4], u64) {
        match tombstone {
            Tombstone::EmptyFence { by_epoch } => (EMPTY_FENCE_MAGIC, by_epoch),
            Tombstone::Rolled { max_commit_epoch } => (ROLLED_TOMBSTONE_MAGIC, max_commit_epoch),
            Tombstone::Swept { head_epoch } => (SWEPT_TOMBSTONE_MAGIC, head_epoch),
        }
    }

    fn derive_tombstone_aead(
        cell: CellId,
        epoch: u64,
        segment: u64,
        keys: &Ring,
        key_generation: u32,
        magic: [u8; 4],
        value: u64,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: cell.id, generation: key_generation };
        let cell_keys = keys.of(cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&cell.tenant.to_le_bytes());
        salt[8..16].copy_from_slice(&cell.id.to_le_bytes());
        salt[16..24].copy_from_slice(&epoch.to_le_bytes());
        salt[24..32].copy_from_slice(&segment.to_le_bytes());
        let subkey = dek.derive(
            &Salt(salt),
            &[b"cladefs-fast-wal-tombstone".as_slice(), &magic, &value.to_le_bytes()],
        );
        Ok(Aead::new(&subkey))
    }

    fn tombstone_aad(
        magic: [u8; 4],
        version: u32,
        key_generation: u32,
        cell: CellId,
        epoch: u64,
        segment: u64,
        value: u64,
    ) -> [u8; 52] {
        let mut aad = Vec::with_capacity(52);
        aad.extend_from_slice(&magic);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.extend_from_slice(&cell.tenant.to_le_bytes());
        aad.extend_from_slice(&cell.id.to_le_bytes());
        aad.extend_from_slice(&epoch.to_le_bytes());
        aad.extend_from_slice(&segment.to_le_bytes());
        aad.extend_from_slice(&value.to_le_bytes());
        aad.try_into().expect("tombstone AAD is 52 bytes")
    }

    /// Encodes a 36-byte authenticated tombstone bound to `(cell, epoch, segment, tombstone)`
    /// under the cell's encrypting DEK (board 12299).
    pub(super) fn encode_tombstone(
        cell: CellId,
        epoch: u64,
        segment: u64,
        keys: &Ring,
        tombstone: Tombstone,
    ) -> Result<[u8; TOMBSTONE_LEN], Error> {
        let (_, key_id) = keys.try_encrypting()?;
        let (magic, value) = tombstone_parts(tombstone);
        let version = FORMAT_V1;
        let aead =
            derive_tombstone_aead(cell, epoch, segment, keys, key_id.generation, magic, value)?;
        let aad = tombstone_aad(magic, version, key_id.generation, cell, epoch, segment, value);
        let mut empty = [];
        let tag = aead.seal(0, &aad, &mut empty);
        let mut out = Vec::with_capacity(TOMBSTONE_LEN);
        out.extend_from_slice(&magic);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&key_id.generation.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&tag);
        Ok(out.try_into().expect("fast WAL tombstone is exactly TOMBSTONE_LEN bytes"))
    }

    /// Decodes and cryptographically authenticates a 36-byte tombstone for `(cell, epoch, segment)`
    /// (board 12299). Refuses any forged, corrupted, replayed, or unsupported-version tombstone.
    pub(super) fn decode_tombstone(
        bytes: &[u8],
        expected_cell: CellId,
        expected_epoch: u64,
        expected_segment: u64,
        keys: &Ring,
    ) -> Result<Tombstone, Error> {
        if bytes.len() != TOMBSTONE_LEN {
            return Err(Error::Corrupt(format!(
                "fast WAL tombstone length {}, expected {TOMBSTONE_LEN}",
                bytes.len()
            )));
        }
        let mut cursor = Cursor::new(bytes);
        let magic =
            cursor.array::<4>().ok_or_else(|| Error::Corrupt("fast WAL tombstone magic".into()))?;
        let version =
            cursor.u32().ok_or_else(|| Error::Corrupt("fast WAL tombstone version".into()))?;
        FORMAT
            .check(version)
            .map_err(|err| Error::Corrupt(format!("fast WAL tombstone: {err}")))?;
        if version != FORMAT_V1 {
            return Err(Error::Corrupt(format!(
                "fast WAL v1 tombstone version {version}, expected {FORMAT_V1}"
            )));
        }
        let key_generation =
            cursor.u32().ok_or_else(|| Error::Corrupt("fast WAL tombstone key_gen".into()))?;
        let value =
            cursor.u64().ok_or_else(|| Error::Corrupt("fast WAL tombstone value".into()))?;
        let tag = cursor
            .array::<TAG_LEN>()
            .ok_or_else(|| Error::Corrupt("fast WAL tombstone tag".into()))?;
        let tombstone = match magic {
            EMPTY_FENCE_MAGIC => Tombstone::EmptyFence { by_epoch: value },
            ROLLED_TOMBSTONE_MAGIC => Tombstone::Rolled { max_commit_epoch: value },
            SWEPT_TOMBSTONE_MAGIC => Tombstone::Swept { head_epoch: value },
            _ => return Err(Error::Corrupt("fast WAL bad tombstone magic".into())),
        };
        let aead = derive_tombstone_aead(
            expected_cell,
            expected_epoch,
            expected_segment,
            keys,
            key_generation,
            magic,
            value,
        )?;
        let aad = tombstone_aad(
            magic,
            version,
            key_generation,
            expected_cell,
            expected_epoch,
            expected_segment,
            value,
        );
        let mut empty = [];
        aead.open(0, &aad, &mut empty, &tag)
            .map_err(|err| Error::Corrupt(format!("fast WAL tombstone auth: {err}")))?;
        Ok(tombstone)
    }

    fn derive_aead_with(
        header: &WalHeader,
        keys: &Ring,
        label: &[u8],
        extra: Option<&[u8]>,
    ) -> Result<Aead, Error> {
        let key_id = KeyId { cell: header.cell.id, generation: header.key_generation };
        let cell_keys = keys.of(header.cell.id);
        let dek = cell_keys.dek(key_id).ok_or(Error::NoKey(key_id))?;
        let tenant = header.cell.tenant.to_le_bytes();
        let cell_id = header.cell.id.to_le_bytes();
        let epoch = header.epoch.to_le_bytes();
        let segment = header.segment.to_le_bytes();
        let subkey = match extra {
            Some(extra) => {
                dek.derive(&header.salt, &[label, &tenant, &cell_id, &epoch, &segment, extra])
            }
            None => dek.derive(&header.salt, &[label, &tenant, &cell_id, &epoch, &segment]),
        };
        Ok(Aead::new(&subkey))
    }

    pub(super) fn derive_aead(header: &WalHeader, keys: &Ring) -> Result<Aead, Error> {
        derive_aead_with(header, keys, b"cladefs-fast-wal", None)
    }

    /// Derives a domain-separated AEAD key for a taker's `Fence` record at `by_epoch`, guaranteeing
    /// zero AES-GCM nonce reuse with concurrent writer records or other takers.
    pub(super) fn derive_fence_aead(
        header: &WalHeader,
        keys: &Ring,
        by_epoch: u64,
    ) -> Result<Aead, Error> {
        let by = by_epoch.to_le_bytes();
        derive_aead_with(header, keys, b"cladefs-fast-wal-fence", Some(&by))
    }

    fn record_aad(header_bytes: &[u8; HEADER_LEN], seq: u64, payload_len: u32) -> [u8; 92] {
        let mut aad = Vec::with_capacity(92);
        aad.extend_from_slice(header_bytes);
        aad.extend_from_slice(&seq.to_le_bytes());
        aad.extend_from_slice(&payload_len.to_le_bytes());
        aad.try_into().expect("record AAD is 92 bytes")
    }

    fn fence_aad(header_bytes: &[u8; HEADER_LEN], rec_offset: u64, by_epoch: u64) -> [u8; 96] {
        let mut aad = Vec::with_capacity(96);
        aad.extend_from_slice(header_bytes);
        aad.extend_from_slice(&rec_offset.to_le_bytes());
        aad.extend_from_slice(&by_epoch.to_le_bytes());
        aad.try_into().expect("fence AAD is 96 bytes")
    }

    /// Encodes an authenticated `CFWF` fence record at exact segment byte offset `rec_offset`.
    pub(super) fn encode_fence(
        header: &WalHeader,
        header_bytes: &[u8; HEADER_LEN],
        keys: &Ring,
        rec_offset: u64,
        by_epoch: u64,
    ) -> Result<Vec<u8>, Error> {
        let aead = derive_fence_aead(header, keys, by_epoch)?;
        let aad = fence_aad(header_bytes, rec_offset, by_epoch);
        let mut empty = [];
        let tag = aead.seal(rec_offset, &aad, &mut empty);
        let total = 4usize
            .checked_add(8)
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or_else(|| Error::Corrupt("fast WAL fence size overflow".into()))?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&FENCE_MAGIC);
        out.extend_from_slice(&by_epoch.to_le_bytes());
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub(super) fn encode_record(
        header_bytes: &[u8; HEADER_LEN],
        aead: &Aead,
        seq: u64,
        record: &WalRecord,
    ) -> Result<Vec<u8>, Error> {
        encode_record_with_prefix(header_bytes, aead, seq, record, false)
    }

    pub(super) fn encode_record_with_prefix(
        header_bytes: &[u8; HEADER_LEN],
        aead: &Aead,
        seq: u64,
        record: &WalRecord,
        prepend_header: bool,
    ) -> Result<Vec<u8>, Error> {
        if matches!(record, WalRecord::Fence { .. }) {
            return Err(Error::Corrupt("fence records must use encode_fence".into()));
        }
        let prefix_len = if prepend_header { HEADER_LEN } else { 0 };
        let body_start = prefix_len
            .checked_add(16)
            .ok_or_else(|| Error::Corrupt("fast WAL record header overflow".into()))?;
        let exact_payload = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialized_size(record)
            .map_err(|err| Error::Corrupt(format!("fast WAL size: {err}")))?;
        let exact_payload = usize::try_from(exact_payload).map_err(|_| {
            Error::Corrupt(format!("fast WAL record exceeds limit: {exact_payload} bytes"))
        })?;
        if exact_payload > MAX_RECORD_PAYLOAD {
            return Err(Error::Corrupt(format!(
                "fast WAL record exceeds limit: {exact_payload} bytes"
            )));
        }
        let total = body_start
            .checked_add(exact_payload)
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or_else(|| Error::Corrupt("fast WAL record size overflow".into()))?;
        let mut out = Vec::with_capacity(total);
        if prepend_header {
            out.extend_from_slice(header_bytes);
        }
        out.extend_from_slice(&[0u8; 16]);
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize_into(&mut out, record)
            .map_err(|err| Error::Corrupt(format!("fast WAL serialize: {err}")))?;
        let payload_len = out
            .len()
            .checked_sub(body_start)
            .ok_or_else(|| Error::Corrupt("fast WAL record header underflow".into()))?;
        if payload_len > MAX_RECORD_PAYLOAD {
            return Err(Error::Corrupt(format!(
                "fast WAL record exceeds limit: {payload_len} bytes"
            )));
        }
        let len = u32::try_from(payload_len).map_err(|_| {
            Error::Corrupt(format!("fast WAL record exceeds limit: {payload_len} bytes"))
        })?;
        let aad = record_aad(header_bytes, seq, len);
        let body = out
            .get_mut(body_start..)
            .ok_or_else(|| Error::Corrupt("fast WAL record body slice out of bounds".into()))?;
        let tag = aead.seal(seq, &aad, body);
        let mut rec_hdr = [0u8; 16];
        rec_hdr[..4].copy_from_slice(&RECORD_MAGIC);
        rec_hdr[4..12].copy_from_slice(&seq.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&len.to_le_bytes());
        let hdr_slot = out
            .get_mut(prefix_len..body_start)
            .ok_or_else(|| Error::Corrupt("fast WAL record header slice out of bounds".into()))?;
        hdr_slot.copy_from_slice(&rec_hdr);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub(super) fn decode_header(
        bytes: &[u8],
        expected_cell: CellId,
        expected_epoch: u64,
        expected_segment: u64,
    ) -> Result<(WalHeader, [u8; HEADER_LEN]), Error> {
        let mut cursor = Cursor::new(bytes);
        let raw_header = cursor
            .array::<HEADER_LEN>()
            .ok_or_else(|| Error::Corrupt("fast WAL segment shorter than header".into()))?;
        let mut hdr = Cursor::new(&raw_header);
        let magic =
            hdr.array::<8>().ok_or_else(|| Error::Corrupt("fast WAL header magic".into()))?;
        if magic != HEADER_MAGIC {
            return Err(Error::Corrupt("fast WAL bad header magic".into()));
        }
        let version = hdr.u32().ok_or_else(|| Error::Corrupt("fast WAL version".into()))?;
        FORMAT.check(version).map_err(|err| Error::Corrupt(format!("fast WAL header: {err}")))?;
        if version != FORMAT_V1 {
            return Err(Error::Corrupt(format!(
                "fast WAL v1 header version {version}, expected {FORMAT_V1}"
            )));
        }
        let key_generation = hdr.u32().ok_or_else(|| Error::Corrupt("fast WAL key_gen".into()))?;
        let tenant = hdr.u64().ok_or_else(|| Error::Corrupt("fast WAL tenant".into()))?;
        let id = hdr.u64().ok_or_else(|| Error::Corrupt("fast WAL cell id".into()))?;
        let epoch = hdr.u64().ok_or_else(|| Error::Corrupt("fast WAL epoch".into()))?;
        let segment = hdr.u64().ok_or_else(|| Error::Corrupt("fast WAL segment".into()))?;
        let salt = Salt(hdr.array::<32>().ok_or_else(|| Error::Corrupt("fast WAL salt".into()))?);
        let cell = CellId { tenant, id };
        if cell != expected_cell || epoch != expected_epoch || segment != expected_segment {
            return Err(Error::Corrupt(format!(
                "fast WAL header mismatch: got ({cell}, ep={epoch}, seg={segment}), \
                 expected ({expected_cell}, ep={expected_epoch}, seg={expected_segment})"
            )));
        }
        Ok((WalHeader { key_generation, cell, epoch, segment, salt }, raw_header))
    }

    pub(super) type DecodedSegment = (WalHeader, [u8; HEADER_LEN], Vec<(u64, WalRecord)>);

    pub(super) fn decode_segment(
        bytes: &[u8],
        expected_cell: CellId,
        expected_epoch: u64,
        expected_segment: u64,
        keys: &Ring,
    ) -> Result<DecodedSegment, Error> {
        let (header, header_bytes) =
            decode_header(bytes, expected_cell, expected_epoch, expected_segment)?;
        let aead = derive_aead(&header, keys)?;
        let rest = bytes
            .get(HEADER_LEN..)
            .ok_or_else(|| Error::Corrupt("fast WAL missing body".into()))?;
        let mut cursor = Cursor::new(rest);
        let mut records = Vec::new();
        let mut min_next_seq = 0u64;
        let mut consumed = HEADER_LEN as u64;
        while let Some(magic) = cursor.array::<4>() {
            let rec_offset = consumed;
            if magic == FENCE_MAGIC {
                let by_epoch = cursor
                    .u64()
                    .ok_or_else(|| Error::Corrupt("fast WAL truncated fence epoch".into()))?;
                if by_epoch <= header.epoch {
                    return Err(Error::Corrupt(format!(
                        "fast WAL fence epoch {by_epoch} <= segment epoch {}",
                        header.epoch
                    )));
                }
                let tag = cursor
                    .array::<TAG_LEN>()
                    .ok_or_else(|| Error::Corrupt("fast WAL truncated fence tag".into()))?;
                let fence_aead = derive_fence_aead(&header, keys, by_epoch)?;
                let aad = fence_aad(&header_bytes, rec_offset, by_epoch);
                let mut empty = [];
                fence_aead
                    .open(rec_offset, &aad, &mut empty, &tag)
                    .map_err(|err| Error::Corrupt(format!("fast WAL fence: {err}")))?;
                records.push((u64::MAX, WalRecord::Fence { by_epoch }));
                break;
            }
            if magic != RECORD_MAGIC {
                return Err(Error::Corrupt("fast WAL bad record magic".into()));
            }
            let seq =
                cursor.u64().ok_or_else(|| Error::Corrupt("fast WAL truncated seq".into()))?;
            if seq < min_next_seq {
                return Err(Error::Corrupt(format!(
                    "fast WAL non-monotonic record seq {seq}, expected >= {min_next_seq}"
                )));
            }
            let len =
                cursor.u32().ok_or_else(|| Error::Corrupt("fast WAL truncated len".into()))?;
            if (len as usize) > MAX_RECORD_PAYLOAD {
                return Err(Error::Corrupt(format!("fast WAL record too large: {len}")));
            }
            let ciphertext = cursor
                .take(len as usize)
                .ok_or_else(|| Error::Corrupt("fast WAL truncated ciphertext".into()))?;
            let tag = cursor
                .array::<TAG_LEN>()
                .ok_or_else(|| Error::Corrupt("fast WAL truncated tag".into()))?;
            let aad = record_aad(&header_bytes, seq, len);
            let mut plaintext = ciphertext.to_vec();
            aead.open(seq, &aad, &mut plaintext, &tag)
                .map_err(|err| Error::Corrupt(format!("fast WAL record {seq}: {err}")))?;
            let record: WalRecord = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .with_limit(MAX_RECORD_PAYLOAD as u64)
                .reject_trailing_bytes()
                .deserialize(&plaintext)
                .map_err(|err| Error::Corrupt(format!("fast WAL decode record {seq}: {err}")))?;
            if matches!(record, WalRecord::Fence { .. }) {
                return Err(Error::Corrupt("fast WAL unexpected fence in writer record".into()));
            }
            let rec_len = 4u64
                .checked_add(8)
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(u64::from(len)))
                .and_then(|n| n.checked_add(TAG_LEN as u64))
                .ok_or_else(|| Error::Corrupt("fast WAL record offset overflow".into()))?;
            consumed = consumed
                .checked_add(rec_len)
                .ok_or_else(|| Error::Corrupt("fast WAL segment offset overflow".into()))?;
            records.push((seq, record));
            min_next_seq = seq
                .checked_add(1)
                .ok_or_else(|| Error::Corrupt("fast WAL sequence overflow".into()))?;
        }
        if cursor.take(1).is_some() {
            return Err(Error::Corrupt("fast WAL trailing bytes after last record".into()));
        }
        Ok((header, header_bytes, records))
    }
}

/// Adaptive group-commit batching policy (doc-29):
/// - 0 ms linger when serial/idle (queue empty and no recent concurrency).
/// - Natural coalescing while an append is in flight.
/// - Short EWMA-RTT adaptive linger (`(rtt / 4).clamp(250µs, 2ms)`) when concurrent commits are
///   arriving, immediately returning to 0 ms as soon as concurrency subsides.
#[derive(Clone, Debug)]
pub struct AdaptiveBatcher {
    ewma_rtt_us: u64,
    recent_concurrency: bool,
}

impl Default for AdaptiveBatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveBatcher {
    pub fn new() -> Self {
        Self { ewma_rtt_us: 2_000, recent_concurrency: false }
    }

    /// Computes how long to linger when `queued_commits` commits totaling `queued_bytes` are ready
    /// to send right now.
    pub fn linger(&self, queued_commits: usize, queued_bytes: usize) -> Duration {
        if queued_commits == 0
            || queued_commits >= MAX_BATCH_COMMITS
            || queued_bytes >= MAX_BATCH_BYTES
        {
            return Duration::ZERO;
        }
        if !self.recent_concurrency {
            return Duration::ZERO;
        }
        let target_us = (self.ewma_rtt_us / 4)
            .clamp(MIN_LINGER.as_micros() as u64, MAX_LINGER.as_micros() as u64);
        Duration::from_micros(target_us)
    }

    /// Updates state after a batch of `batch_commits` completes with round-trip `rtt`.
    pub fn observe(&mut self, batch_commits: usize, rtt: Duration) {
        let sample_us = (rtt.as_micros() as u64).max(100);
        // EWMA with alpha = 1/4.
        self.ewma_rtt_us = (self.ewma_rtt_us * 3 + sample_us) / 4;
        self.recent_concurrency = batch_commits > 1;
    }

    /// Marks whether concurrency was observed (e.g. multiple commits queued while an append was in
    /// flight).
    pub fn note_queued(&mut self, queued_commits: usize) {
        if queued_commits > 1 {
            self.recent_concurrency = true;
        }
    }
}

pub(crate) struct SinkState {
    pub(crate) queue: VecDeque<(StagedCommit, Holding)>,
    pub(crate) queued_bytes: usize,
    pub(crate) failed: Option<Failure>,
    pub(crate) stopped: bool,
}

/// Shared handle connecting `LocalCell::flush_locked` (producer), `Uploader::fast_wal` (waiter),
/// `Shared::acknowledge_pending` (head-ack notifier), and the background [`FastWalWriter`] or
/// host-shared [`crate::fast_wal_shared::SharedFastWalHub`] task.
pub struct FastWalSink {
    bucket_url: String,
    durable: AtomicU64,
    pub(crate) head_acked: AtomicU64,
    degraded: AtomicBool,
    pub(crate) state: Mutex<SinkState>,
    /// Wakes the background fast WAL writer (per-cell or host-shared hub).
    wake_writer: Arc<tokio::sync::Notify>,
    /// Shared with `upload::Shared::changed` so `Uploader::fast_wal` waiters wake immediately.
    changed: Arc<Event>,
    /// Urges the cold uploader when the fast bucket is degraded.
    urge_cold: Arc<dyn Fn() + Send + Sync>,
    /// Host governor memory accounting (`HotBudget`, board 12331): reports every staged commit's
    /// heap bytes to the daemon governor without holding request slots on `Writer`'s upload
    /// `Budget` semaphore (which would deadlock `put_large_extent` / cold uploads).
    hot_budget: Option<Arc<HotBudget>>,
}

impl FastWalSink {
    pub(crate) fn new(
        bucket_url: String,
        initial_epoch: u64,
        changed: Arc<Event>,
        urge_cold: Arc<dyn Fn() + Send + Sync>,
        hot_budget: Option<Arc<HotBudget>>,
    ) -> Arc<Self> {
        Self::new_with_wake(
            bucket_url,
            initial_epoch,
            changed,
            urge_cold,
            hot_budget,
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    pub(crate) fn new_with_wake(
        bucket_url: String,
        initial_epoch: u64,
        changed: Arc<Event>,
        urge_cold: Arc<dyn Fn() + Send + Sync>,
        hot_budget: Option<Arc<HotBudget>>,
        wake_writer: Arc<tokio::sync::Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            bucket_url,
            durable: AtomicU64::new(initial_epoch),
            head_acked: AtomicU64::new(initial_epoch),
            degraded: AtomicBool::new(false),
            state: Mutex::new(SinkState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                failed: None,
                stopped: false,
            }),
            wake_writer,
            changed,
            urge_cold,
            hot_budget,
        })
    }

    /// Stages commits in strict commit order from `LocalCell::flush_locked` (zero disk fsync),
    /// reporting their heap bytes to the host memory governor via [`Holding`].
    pub fn push(&self, commits: Vec<StagedCommit>, _last: u64) {
        if commits.is_empty() {
            return;
        }
        let mut pushed = false;
        let mut skipped = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            let acked = self.head_acked.load(Ordering::Acquire);
            for commit in commits {
                if commit.epoch <= acked {
                    skipped.push(commit);
                    continue;
                }
                let mut holding = Holding::on(self.hot_budget.clone());
                holding.hold(commit.staged_heap_bytes());
                state.queued_bytes =
                    state.queued_bytes.saturating_add(commit.estimated_wal_bytes());
                state.queue.push_back((commit, holding));
                pushed = true;
            }
        }
        drop(skipped);
        if pushed {
            if self.degraded.load(Ordering::Acquire) {
                (self.urge_cold)();
            }
            self.wake_writer.notify_one();
        }
    }

    /// Last commit epoch acknowledged as durable in the fast WAL (or head-acknowledged in cold).
    pub fn durable(&self) -> u64 {
        self.durable.load(Ordering::Acquire)
    }

    /// Whether the fast WAL bucket is currently degraded and commits are falling back to cold
    /// regional upload.
    pub fn degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    /// Bucket URL of this sink's active fast WAL.
    pub fn bucket_url(&self) -> &str {
        &self.bucket_url
    }

    /// Current live status for `StatCell`.
    pub fn status(&self) -> FastWalStatus {
        FastWalStatus {
            bucket: self.bucket_url.clone(),
            degraded: self.degraded(),
            durable: self.durable(),
        }
    }

    /// Terminal failure of the fast WAL writer (e.g., fenced by takeover), if any.
    pub fn failed(&self) -> Option<Failure> {
        self.state.lock().unwrap().failed.clone()
    }

    /// Highest commit epoch acknowledged in the cold regional bucket head.
    pub fn head_acked(&self) -> u64 {
        self.head_acked.load(Ordering::Acquire)
    }

    /// Host memory governor budget for charging driver-allocated buffers (`#4063`, `#4066`).
    pub(crate) fn hot_budget(&self) -> Option<Arc<HotBudget>> {
        self.hot_budget.clone()
    }

    /// Notified by the cold uploader whenever the cold bucket head advances to `epoch`.
    /// Lets the fast WAL writer reclaim rolled WAL segments (`rolledTombstoneOnDelete`) and drops
    /// queued commits already covered by the cold head immediately (even while the writer task is
    /// blocked retrying a degraded fast bucket, board 15094).
    pub fn head_acknowledged(&self, epoch: u64) {
        let prev = self.head_acked.fetch_max(epoch, Ordering::AcqRel);
        let mut dropped = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            let acked = self.head_acked.load(Ordering::Acquire);
            while let Some((front, _)) = state.queue.front() {
                if front.epoch <= acked {
                    if let Some((commit, holding)) = state.queue.pop_front() {
                        state.queued_bytes =
                            state.queued_bytes.saturating_sub(commit.estimated_wal_bytes());
                        dropped.push((commit, holding));
                    }
                } else {
                    break;
                }
            }
        }
        drop(dropped);
        if epoch > prev {
            self.durable.fetch_max(epoch, Ordering::AcqRel);
            self.wake_writer.notify_one();
            self.changed.notify(usize::MAX);
        }
    }

    /// Stops the background fast WAL writer task.
    pub fn stop(&self) {
        self.state.lock().unwrap().stopped = true;
        self.wake_writer.notify_one();
        self.changed.notify(usize::MAX);
    }

    /// Whether this sink has been stopped or fatally failed.
    pub(crate) fn is_stopped(&self) -> bool {
        self.state.lock().unwrap().stopped
    }

    pub(crate) fn mark_durable(&self, epoch: u64) {
        self.durable.fetch_max(epoch, Ordering::AcqRel);
        self.changed.notify(usize::MAX);
    }

    /// Updates only the atomic `degraded` flag and returns its previous value, without invoking
    /// `urge_cold` (so callers holding another lock can linearize flag transitions and trigger
    /// [`Self::urge_cold_now`] after dropping the lock, Hotbed review 624 #3935).
    pub(crate) fn set_degraded_flag(&self, degraded: bool) -> bool {
        let prev = self.degraded.swap(degraded, Ordering::AcqRel);
        if degraded && !prev {
            log::warn!(
                "cladefs: fast WAL bucket {} degraded; urging cold regional bucket uploads",
                self.bucket_url
            );
        } else if !degraded && prev {
            log::info!("cladefs: fast WAL bucket {} recovered", self.bucket_url);
        }
        prev
    }

    /// Requests an urgent cold regional upload for this cell.
    pub(crate) fn urge_cold_now(&self) {
        (self.urge_cold)();
    }

    pub(crate) fn set_degraded(&self, degraded: bool) {
        let prev = self.set_degraded_flag(degraded);
        if degraded && !prev {
            (self.urge_cold)();
        }
    }

    pub(crate) fn fail(&self, failure: Failure) {
        {
            let mut state = self.state.lock().unwrap();
            state.failed.get_or_insert(failure);
            state.stopped = true;
        }
        self.changed.notify(usize::MAX);
    }
}

/// Active fast WAL segment cursor maintained by [`FastWalWriter`].
struct OpenSegment {
    segment: u64,
    offset: u64,
    appends: u32,
    next_record_seq: u64,
    max_commit_epoch: u64,
    /// Sequence number minted for an in-flight `WalRecord::Rolled` append that was abandoned on a
    /// transient error after cold-head acknowledgement; reused on the next roll attempt so a
    /// lost-reply landed `Rolled` marker reconciles instead of falsely fencing the writer
    /// (review 318 #1837).
    pending_roll_seq: Option<u64>,
    header_bytes: [u8; HEADER_LEN],
    aead: Aead,
}

impl OpenSegment {
    fn new(
        cell: CellId,
        epoch: u64,
        segment: u64,
        keys: &Ring,
    ) -> Result<Self, bucket_cell::Error> {
        let (_, key_id) = keys.try_encrypting()?;
        let header = WalHeader {
            key_generation: key_id.generation,
            cell,
            epoch,
            segment,
            salt: Salt::random(),
        };
        let header_bytes = wire::encode_header(&header);
        let aead = wire::derive_aead(&header, keys)?;
        Ok(Self {
            segment,
            offset: 0,
            appends: 0,
            next_record_seq: 0,
            max_commit_epoch: 0,
            pending_roll_seq: None,
            header_bytes,
            aead,
        })
    }
}

/// cladefs: where a clean close left its epoch's fast WAL, for its host's next opening of the cell,
/// going on from the taking it kept at the same epoch, to go on with (board 16392, doc-33 "Cells
/// made off the bucket path"; specs/fast-wal's `Close` and `Resume`).
#[derive(Debug)]
pub(crate) enum WalLeft {
    /// Its per-cell WAL, its open segment ended with `Rolled` (`rollOnClose`), so that a taker's
    /// walk passes all it wrote: the segment the next opening's writer begins, and its segments
    /// rolled but not reclaimed yet, which that writer reclaims. A host with a shared stream for
    /// the cell's bucket moves the cell to it by a state instead, as a take would.
    Cell { next_segment: u64, rolled: VecDeque<(u64, u64)> },
    /// The host's shared stream its head names, its registration gone: the next opening registers
    /// on it again, or, the hub having moved on from it, degrades and moves to the hub's stream by
    /// a state once what it holds is acknowledged cold
    /// ([`crate::fast_wal_shared::SharedFastWalHub::register_cell`]).
    Stream,
}

/// Background fast WAL writer task owning append sequencing, adaptive batching, large-extent
/// pre-upload, proactive rollover, and rolled-segment tombstone reclamation.
pub struct FastWalWriter<C: Bucket, F: Bucket> {
    cell: CellId,
    epoch: u64,
    cold_writer: Arc<Writer<C>>,
    fast_bucket: Arc<F>,
    sink: Arc<FastWalSink>,
    max_writer_appends: u32,
    max_segment_bytes: u64,
    batcher: AdaptiveBatcher,
    open: Option<OpenSegment>,
    next_segment: u64,
    /// Rolled segments awaiting `head_acked >= max_commit_epoch` before overwriting with
    /// `ROLLED_TOMBSTONE` (`noDeleteBeforeAck`, `rolledTombstoneOnDelete`).
    rolled: VecDeque<(u64, u64)>,
    /// Consecutive failures reclaiming a rolled segment, used for exponential retry backoff.
    reclaim_failures: u32,
    /// The back-off after a failed reclaim, while it runs: no reclaim is tried until it ends.
    reclaim_wait: Option<BoxFuture<'static, ()>>,
    /// What lingers and back-offs wait on: the uploader's clock, the host runtime's sleep in
    /// production and the world's in the simulation (board 14433).
    clock: Clock,
    /// Whether it dropped a batch the cold head doesn't cover, its sink stopped: it appends nothing
    /// after, which a take would replay over the gap, nor tells anything after durable
    /// (`walContiguous`, specs/fast-wal's `NoGaps`; board 14710). The cold drain covers the rest.
    halted: bool,
}

impl<C: Bucket, F: Bucket> FastWalWriter<C, F> {
    pub(crate) fn new(
        cold_writer: Arc<Writer<C>>,
        fast_bucket: Arc<F>,
        sink: Arc<FastWalSink>,
        max_writer_appends: u32,
        max_segment_bytes: u64,
        clock: Clock,
    ) -> Self {
        let cell = cold_writer.cell();
        let epoch = cold_writer.epoch();
        Self {
            cell,
            epoch,
            cold_writer,
            fast_bucket,
            sink,
            max_writer_appends: max_writer_appends.max(1),
            max_segment_bytes: max_segment_bytes.max(HEADER_LEN as u64 + 4096),
            batcher: AdaptiveBatcher::new(),
            open: None,
            next_segment: 0,
            rolled: VecDeque::new(),
            reclaim_failures: 0,
            reclaim_wait: None,
            clock,
            halted: false,
        }
    }

    /// cladefs: the writer going on with its epoch's WAL where a clean close of the cell's last
    /// opening on this host left it, `next_segment` and its segments rolled not reclaimed,
    /// `rolled` ([`WalLeft::Cell`], board 16392): never at a segment that opening wrote.
    pub(crate) fn resumed(mut self, next_segment: u64, rolled: VecDeque<(u64, u64)>) -> Self {
        self.next_segment = next_segment;
        self.rolled = rolled;
        self
    }

    /// Runs the writer loop until stopped or fenced. Stopped cleanly, it ends its open segment with
    /// `Rolled` (`rollOnClose`, board 16392) and returns where it left its WAL, for the next
    /// opening of the cell here to go on with; none if it was fenced, failed or halted, or its
    /// `Rolled` landed not.
    pub(crate) async fn run(mut self) -> Option<WalLeft> {
        let stopped = loop {
            self.reclaim_rolled().await;
            let (batch, stopped) = self.take_batch().await;
            if batch.is_empty() {
                if stopped {
                    break true;
                }
                continue;
            }
            if let Err(err) = self.flush_batch(batch).await {
                self.sink.fail(err);
                break false;
            }
            if self.halted {
                break false;
            }
        };
        let ended = stopped && self.sink.failed().is_none() && self.end_segment().await;
        self.reclaim_rolled().await;
        let Self { next_segment, rolled, .. } = self;
        ended.then_some(WalLeft::Cell { next_segment, rolled })
    }

    /// cladefs: ends its open segment, if it has one, with `Rolled`, its sink stopped
    /// (`rollOnClose`, board 16392): a later taker walks past all it wrote to the segment the next
    /// writer of its epoch here begins. Whether it ended: not if the `Rolled` landed not, its
    /// bucket refusing it or out (the sink stopped, it gives up on a transient failure).
    async fn end_segment(&mut self) -> bool {
        let Some(open) = &self.open else { return true };
        let covered = open.max_commit_epoch;
        match self.roll_current_segment(covered).await {
            Ok(rolled) => rolled && !self.halted,
            Err(err) => {
                log::warn!("cladefs: ending cell {}'s fast WAL segment: {err}", self.cell);
                false
            }
        }
    }

    fn rolled_ready(&self) -> bool {
        let acked = self.sink.head_acked.load(Ordering::Acquire);
        self.rolled.front().is_some_and(|&(_, max_epoch)| reclaimable(max_epoch, acked))
    }

    /// Whether a back-off after a failed reclaim still runs, dropping it once it ended.
    fn reclaim_backing_off(&mut self) -> bool {
        let Some(wait) = self.reclaim_wait.as_mut() else { return false };
        if wait.as_mut().now_or_never().is_none() {
            return true;
        }
        self.reclaim_wait = None;
        false
    }

    fn has_reclaimable_rolled(&mut self) -> bool {
        self.rolled_ready() && !self.reclaim_backing_off()
    }

    /// Waits for staged commits and applies [`AdaptiveBatcher`]'s linger window.
    async fn take_batch(&mut self) -> (Vec<(StagedCommit, Holding)>, bool) {
        loop {
            // Register wake listener before inspecting state so no push is missed.
            let sink = self.sink.clone();
            let notified = sink.wake_writer.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let head_acked = self.sink.head_acked.load(Ordering::Acquire);
            let (count, bytes, stopped) = {
                let mut state = self.sink.state.lock().unwrap();
                // Drop leading commits already acknowledged in the cold bucket head
                // (maintains `walContiguous`: never skips an unacked commit).
                while state.queue.front().is_some_and(|(c, _)| c.epoch <= head_acked) {
                    if let Some((dropped, _slot)) = state.queue.pop_front() {
                        state.queued_bytes =
                            state.queued_bytes.saturating_sub(dropped.estimated_wal_bytes());
                    }
                }
                (state.queue.len(), state.queued_bytes, state.stopped)
            };
            if count == 0 {
                if stopped {
                    return (Vec::new(), true);
                }
                // Reclaim rolled segments immediately when cold acknowledgement wakes an idle writer,
                // respecting backoff if a previous reclaim overwrite failed.
                if self.has_reclaimable_rolled() {
                    return (Vec::new(), false);
                }
                if self.rolled_ready()
                    && let Some(wait) = self.reclaim_wait.as_mut()
                {
                    // Either a new wakeup or the back-off ended; the loop checks again.
                    if let Either::Right(_) = futures::future::select(notified, wait.as_mut()).await
                    {
                        self.reclaim_wait = None;
                    }
                    continue;
                }
                notified.await;
                continue;
            }
            self.batcher.note_queued(count);
            let linger = if stopped { Duration::ZERO } else { self.batcher.linger(count, bytes) };
            if !linger.is_zero() {
                let mut sleep = (self.clock)(linger);
                loop {
                    let wake = self.sink.wake_writer.notified();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    let ready = {
                        let state = self.sink.state.lock().unwrap();
                        state.stopped
                            || state.queue.len() >= MAX_BATCH_COMMITS
                            || state.queued_bytes >= MAX_BATCH_BYTES
                    };
                    if ready {
                        break;
                    }
                    match futures::future::select(wake, sleep.as_mut()).await {
                        Either::Left(_) => continue,
                        Either::Right(_) => break,
                    }
                }
            }
            let mut state = self.sink.state.lock().unwrap();
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            while let Some((front, _)) = state.queue.front() {
                let est = front.estimated_wal_bytes();
                if !batch.is_empty()
                    && (batch.len() >= MAX_BATCH_COMMITS || batch_bytes + est > MAX_BATCH_BYTES)
                {
                    break;
                }
                let item = state.queue.pop_front().unwrap();
                state.queued_bytes = state.queued_bytes.saturating_sub(est);
                batch_bytes = batch_bytes.saturating_add(est);
                batch.push(item);
            }
            return (batch, state.stopped);
        }
    }

    async fn flush_batch(&mut self, batch: Vec<(StagedCommit, Holding)>) -> Result<(), Failure> {
        let (mut commits, _holdings): (Vec<StagedCommit>, Vec<Holding>) = batch.into_iter().unzip();
        let acked = self.sink.head_acked.load(Ordering::Acquire);
        commits.retain(|c| c.epoch > acked);
        if commits.is_empty() {
            return Ok(());
        }
        let batch_len = commits.len();
        let last_epoch = commits.last().map_or(0, |c| c.epoch);

        // Step 1 (`largeBeforeWal`): hand deferred/eager large own-extents straight to the cold
        // regional bucket (read lazily under `Writer::budget`, board 14444) before writing their
        // metadata-only `LargeRef`s to the fast WAL.
        let mut large_uploads = Vec::new();
        for commit in &mut commits {
            for large in &mut commit.large_extents {
                let key = self.cold_writer.paths().extent(
                    self.cell,
                    self.epoch,
                    large.bucket_segment,
                    ExtentId::new(self.cell.id, large.sequence),
                );
                let data = std::mem::replace(&mut large.data, StagedLargeData::Bytes(Vec::new()));
                large_uploads.push((key, large.bucket_segment, data.into_body()));
            }
        }
        if !large_uploads.is_empty() {
            bucket_cell::buggify::probe("fast_wal_large_extent");
        }
        if rules().wal_after_large {
            put_large(&self.cold_writer, std::mem::take(&mut large_uploads)).await?;
            if self.sink.head_acked.load(Ordering::Acquire) >= last_epoch {
                return Ok(());
            }
        }

        let wire_commits: Vec<FastWalCommit> =
            commits.into_iter().map(StagedCommit::into_wire_commit).collect();
        let record = WalRecord::Batch(wire_commits);

        // If a single valid commit exceeds MAX_RECORD_PAYLOAD in inline extents, spill it cleanly
        // through the cold regional bucket uploader rather than failing the fast WAL writer.
        let approx_record_len = bincode::serialized_size(&record).unwrap_or(u64::MAX);
        if approx_record_len > MAX_RECORD_PAYLOAD as u64 {
            log::warn!(
                "cladefs: cell {} commit batch ({approx_record_len} bytes) exceeds fast WAL record \
                 limit; urging cold bucket upload",
                self.cell
            );
            (self.sink.urge_cold)();
            loop {
                let notified = self.sink.wake_writer.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.sink.head_acked.load(Ordering::Acquire) >= last_epoch {
                    return Ok(());
                }
                if self.sink.state.lock().unwrap().stopped {
                    // Dropped, uncovered: nothing after it goes (board 14710).
                    self.halted = true;
                    return Ok(());
                }
                notified.await;
            }
        }

        // Step 2: check if the current WAL segment must proactively roll (`rollBeforeLimit`), or
        // finish/reconcile an earlier abandoned roll whose reply may have been lost (review 318
        // #1837).
        if let Some(open) = &self.open {
            let hit_parts =
                rules().wal_rolls_before_limit && open.appends >= self.max_writer_appends;
            let hit_bytes = open.offset > 0
                && open.offset.saturating_add(approx_record_len).saturating_add(64)
                    > self.max_segment_bytes;
            let hit_pending_roll = open.pending_roll_seq.is_some();
            if hit_parts || hit_bytes || hit_pending_roll {
                if !self.roll_current_segment(last_epoch).await? || self.halted {
                    // Cold head already acknowledged `last_epoch` (or writer halted) before the
                    // roll landed: drop this covered batch and its `Holding`s without opening the
                    // next segment (`rollBeforeNext`, board 15094).
                    return Ok(());
                }
            }
        }

        // Step 3: ensure an open segment exists, encode record, and append at exact offset.
        if self.open.is_none() {
            let seg = OpenSegment::new(
                self.cell,
                self.epoch,
                self.next_segment,
                self.cold_writer.keys(),
            )?;
            self.next_segment += 1;
            self.open = Some(seg);
        }

        let started = Instant::now();
        let landed = self.append_record(&record, last_epoch).await?;
        put_large(&self.cold_writer, large_uploads).await?;
        if landed {
            let rtt = started.elapsed();
            self.batcher.observe(batch_len, rtt);
            self.sink.set_degraded(false);
            self.sink.mark_durable(last_epoch);
        }
        Ok(())
    }

    /// Appends `WalRecord::Rolled` to the active segment (`rollBeforeNext`), then queues it for
    /// tombstone reclamation once the cold bucket head acknowledges `max_commit_epoch`.
    /// Returns `Ok(true)` if the segment was rolled, or `Ok(false)` if the cold bucket already
    /// acknowledged `batch_last_epoch` (or the sink stopped) during a fast-bucket outage so the
    /// caller can drop its covered batch without opening the next segment (board 15094).
    async fn roll_current_segment(&mut self, batch_last_epoch: u64) -> Result<bool, Failure> {
        let Some(open) = &self.open else { return Ok(true) };
        let seg_num = open.segment;
        let max_epoch = open.max_commit_epoch;
        let rolled = match rules().wal_rolls_before_next {
            true => self.append_record(&WalRecord::Rolled, batch_last_epoch).await?,
            false => true,
        };
        if rolled {
            bucket_cell::buggify::probe("fast_wal_rolled");
            self.open = None;
            self.rolled.push_back((seg_num, max_epoch));
        }
        Ok(rolled)
    }

    /// Appends `record` to `self.open`, retrying transient fast-bucket failures while urging the
    /// cold uploader (degraded mode). Returns `Ok(true)` once appended, `Ok(false)` if the cold
    /// head already acknowledged past `last_epoch` while degraded, or `Err(Fenced)` if fenced.
    async fn append_record(
        &mut self,
        record: &WalRecord,
        last_epoch: u64,
    ) -> Result<bool, Failure> {
        let open = self.open.as_mut().expect("open segment");
        let key = self.cold_writer.paths().wal(self.cell, self.epoch, open.segment);
        let mut transient_failures = 0u32;
        // Refusals in a row at the segment's end, unchanged and unfenced: a write in progress.
        let mut in_progress = 0u32;

        // Mint a strictly monotonic `seq` BEFORE sealing so a timed-out append abandoned after
        // cold-head acknowledgement can NEVER share an AES-GCM nonce or sequence with a later
        // batch. For `WalRecord::Rolled`, reuse `pending_roll_seq` if an earlier roll attempt was
        // abandoned after a lost reply (same deterministic `(seq, WalRecord::Rolled)` ciphertext)
        // so reconciliation recognizes our own landed marker instead of falsely fencing the writer
        // (review 318 #1837).
        let is_roll = matches!(record, WalRecord::Rolled);
        let mut seq = if is_roll {
            if let Some(prev) = open.pending_roll_seq {
                prev
            } else {
                let s = open.next_record_seq;
                open.next_record_seq = open.next_record_seq.saturating_add(1);
                open.pending_roll_seq = Some(s);
                s
            }
        } else {
            let s = open.next_record_seq;
            open.next_record_seq = open.next_record_seq.saturating_add(1);
            s
        };
        let mut offset = open.offset;
        let mut payload = Bytes::from(wire::encode_record_with_prefix(
            &open.header_bytes,
            &open.aead,
            seq,
            record,
            offset == 0,
        )?);

        loop {
            match self.fast_bucket.append(&key, offset, payload.clone()).await {
                Ok(new_len) => {
                    bucket_cell::buggify::probe("fast_wal_append_ok");
                    open.offset = new_len;
                    open.appends = open.appends.saturating_add(1);
                    if is_roll {
                        open.pending_roll_seq = None;
                    } else {
                        open.max_commit_epoch = open.max_commit_epoch.max(last_epoch);
                    }
                    return Ok(true);
                }
                Err(bucket::Error::Precondition | bucket::Error::AlreadyExists)
                    if !rules().wal_offset_checked =>
                {
                    // Re-reads where the object ends, and appends there, or creates it again.
                    let encoded = wire::encode_record(&open.header_bytes, &open.aead, seq, record)?;
                    (offset, payload) = match bucket::head(&*self.fast_bucket, &key).await? {
                        Some(meta) => (meta.size, Bytes::from(encoded)),
                        None => (0, Bytes::from([&open.header_bytes[..], &encoded].concat())),
                    };
                }
                Err(bucket::Error::Precondition | bucket::Error::AlreadyExists) => {
                    bucket_cell::buggify::probe("fast_wal_precondition");
                    // Either:
                    // (a) a taker fenced this segment (tombstone or `Fence`),
                    // (b) a previous retry of THIS exact record already landed and lost its reply,
                    // or (c) an earlier timed-out batch (dropped after cold-head ack while
                    // degraded) landed late and advanced the server offset.
                    match bucket::get(&*self.fast_bucket, &key).await {
                        Ok(Some(obj)) => {
                            if obj.bytes.len() == TOMBSTONE_LEN {
                                return Err(bucket_cell::Error::Fenced.into());
                            }
                            if let Ok((_, _, recs)) = wire::decode_segment(
                                &obj.bytes,
                                self.cell,
                                self.epoch,
                                open.segment,
                                self.cold_writer.keys(),
                            ) {
                                if recs.iter().any(|(_, r)| matches!(r, WalRecord::Fence { .. })) {
                                    return Err(bucket_cell::Error::Fenced.into());
                                }
                                // Verify BOTH sequence AND exact record contents so a late
                                // earlier batch can never falsely acknowledge a newer batch!
                                if recs.iter().any(|(r_seq, r)| *r_seq == seq && r == record) {
                                    open.offset = obj.bytes.len() as u64;
                                    open.appends = open.appends.max(recs.len() as u32);
                                    if is_roll {
                                        open.pending_roll_seq = None;
                                    } else {
                                        open.max_commit_epoch =
                                            open.max_commit_epoch.max(last_epoch);
                                    }
                                    return Ok(true);
                                }
                                let rolled =
                                    recs.iter().any(|(_, r)| matches!(r, WalRecord::Rolled));
                                // Unchanged at the offset appended at, unfenced: a write in
                                // progress refused it (S3's 409), an earlier timed-out attempt of
                                // this one's perhaps, which ends: tried again, backing off, as a
                                // take's fence is (board 14712).
                                if !rolled && obj.bytes.len() as u64 == offset {
                                    in_progress += 1;
                                    if in_progress < FENCE_REFUSALS {
                                        self.fast_bucket.pause(in_progress).await;
                                        continue;
                                    }
                                }
                                // If the segment is not rolled (and not fenced), an earlier
                                // timed-out batch of our own epoch landed late. Reconcile our
                                // cursor and retry with a fresh monotonic sequence number!
                                if !rolled && (obj.bytes.len() as u64) > offset {
                                    open.offset = obj.bytes.len() as u64;
                                    open.appends = open.appends.max(recs.len() as u32);
                                    let max_seen = recs.iter().map(|(s, _)| *s).max().unwrap_or(0);
                                    open.next_record_seq =
                                        open.next_record_seq.max(max_seen.saturating_add(1));
                                    seq = open.next_record_seq;
                                    open.next_record_seq = open.next_record_seq.saturating_add(1);
                                    if is_roll {
                                        open.pending_roll_seq = Some(seq);
                                    }
                                    offset = open.offset;
                                    payload = Bytes::from(wire::encode_record(
                                        &open.header_bytes,
                                        &open.aead,
                                        seq,
                                        record,
                                    )?);
                                    continue;
                                }
                            }
                            return Err(bucket_cell::Error::Fenced.into());
                        }
                        // Its making refused, a making in progress (S3's 409) as above.
                        Ok(None) if offset == 0 && in_progress + 1 < FENCE_REFUSALS => {
                            in_progress += 1;
                            self.fast_bucket.pause(in_progress).await;
                        }
                        Ok(None) => return Err(bucket_cell::Error::Fenced.into()),
                        Err(refused) => return Err(refused.into()),
                    }
                }
                Err(bucket::Error::Unsupported) => {
                    return Err(bucket::Refused { key, refusal: bucket::Refusal::Request }.into());
                }
                Err(bucket::Error::Refused(refusal)) => {
                    return Err(bucket::Refused { key, refusal }.into());
                }
                Err(
                    bucket::Error::Unavailable | bucket::Error::Expired | bucket::Error::NotFound,
                ) => {
                    transient_failures = transient_failures.saturating_add(1);
                    self.sink.set_degraded(true);
                    (self.sink.urge_cold)();
                    // If the cold bucket already acknowledged through `last_epoch`, stop waiting
                    // on the degraded fast bucket (`walContiguous`: drop the batch only if
                    // covered; for `WalRecord::Rolled`, `roll_current_segment` abandons the
                    // covered batch without opening the next segment, board 15094).
                    let covered = || {
                        let acked = self.sink.head_acked.load(Ordering::Acquire) >= last_epoch;
                        if matches!(record, WalRecord::Rolled) {
                            acked
                        } else {
                            !rules().wal_contiguous || acked
                        }
                    };
                    if covered() {
                        return Ok(false);
                    }
                    if self.sink.state.lock().unwrap().stopped {
                        // Dropped, uncovered: nothing after it goes (board 14710).
                        self.halted = true;
                        return Ok(false);
                    }
                    let mut pause = std::pin::pin!(self.fast_bucket.pause(transient_failures));
                    loop {
                        let wake = self.sink.wake_writer.notified();
                        tokio::pin!(wake);
                        wake.as_mut().enable();
                        if covered() {
                            return Ok(false);
                        }
                        if self.sink.state.lock().unwrap().stopped {
                            self.halted = true;
                            return Ok(false);
                        }
                        match futures::future::select(wake, pause.as_mut()).await {
                            Either::Left(_) => continue,
                            Either::Right(_) => break,
                        }
                    }
                }
            }
        }
    }

    /// Overwrites rolled segments whose commits are fully acknowledged in the cold bucket head
    /// with an authenticated 36-byte `CFTR` rolled tombstone carrying `max_commit_epoch`
    /// (`noDeleteBeforeAck`, `rolledTombstoneOnDelete`, board 12299).
    async fn reclaim_rolled(&mut self) {
        if self.reclaim_backing_off() {
            return;
        }
        let acked = self.sink.head_acked.load(Ordering::Acquire);
        while let Some(&(seg, max_epoch)) = self.rolled.front() {
            if !reclaimable(max_epoch, acked) {
                break;
            }
            let key = self.cold_writer.paths().wal(self.cell, self.epoch, seg);
            let tombstone = match wire::encode_tombstone(
                self.cell,
                self.epoch,
                seg,
                self.cold_writer.keys(),
                Tombstone::Rolled { max_commit_epoch: max_epoch },
            ) {
                Ok(bytes) => Bytes::from(bytes.to_vec()),
                Err(err) => {
                    log::warn!("cladefs: encoding rolled tombstone for {key}: {err}");
                    break;
                }
            };
            let reclaimed = match rules().wal_rolled_tombstones {
                true => self.fast_bucket.put(&key, tombstone, bucket::PutMode::Overwrite).await,
                false => self.fast_bucket.delete(&key).await.map(|()| bucket::Version::default()),
            };
            match reclaimed {
                Ok(_) => {
                    self.rolled.pop_front();
                    self.reclaim_failures = 0;
                }
                Err(err) => {
                    self.reclaim_failures = self.reclaim_failures.saturating_add(1);
                    let backoff = Duration::from_millis(100u64 << self.reclaim_failures.min(8));
                    self.reclaim_wait = Some((self.clock)(backoff));
                    log::warn!(
                        "cladefs: reclaiming rolled fast WAL segment {key}: {err} (retry in \
                         {backoff:?})"
                    );
                    break;
                }
            }
        }
    }
}

/// Uploads `uploads`, large own-extents framed under their keys, to the cold bucket by `writer`,
/// reading each lazily under `writer`'s upload [`Budget`] (board 14444).
pub(crate) async fn put_large<C: Bucket>(
    writer: &Arc<Writer<C>>,
    uploads: Vec<(String, u64, bucket_cell::writer::Body)>,
) -> Result<(), Failure> {
    let results: Vec<Result<(), bucket_cell::Error>> = futures::stream::iter(uploads)
        .map(|(key, segment, body)| async move {
            writer.put_large_extent_for_segment(&key, segment, body).await
        })
        .buffer_unordered(LARGE_PUTS_AT_ONCE)
        .collect()
        .await;
    for result in results {
        result?;
    }
    Ok(())
}

/// Whether a rolled segment whose commits reach `max_epoch` may be reclaimed, the cold bucket's
/// head having acknowledged through `acked` (`deleteWalAfterAck`).
fn reclaimable(max_epoch: u64, acked: u64) -> bool {
    max_epoch <= acked || !rules().wal_reclaims_after_ack
}

/// Result of a non-fencing read-only Fast WAL scan (`inspect_read_only`, board 16190, review 724
/// #4456, #4458, #4460).
pub(crate) enum InspectWalOutcome {
    /// Scan reached the current WAL tail cleanly; `pending_bytes` is the total committed extent
    /// payload bytes above the cold snapshot frontier.
    Complete { pending_bytes: u64 },
    /// The WAL moved concurrently (swept or segment mutated in flight); caller should re-read the
    /// cold head and retry.
    Stale,
    /// A per-cell `Rolled` tombstone advertised a commit epoch beyond `last_seen_epoch`: either
    /// the cold head advanced concurrently (detectable by post-scan cold-head recheck) or the
    /// tombstone is genuinely corrupt.
    RolledAhead { key: String, max_commit_epoch: u64, last_seen_epoch: u64 },
}

/// Reads an active Fast WAL strictly read-only (zero writes, zero fencing) and applies every
/// committed record newer than `state.last_commit` onto `state` in memory (board 16190, review
/// 719 #4429, review 724 #4456, #4458, #4460). Acquires a demand slot from `budgets` before
/// downloading each segment and holds it while its bytes remain in memory. Callers MUST recheck
/// the cold head afterwards so concurrent cold upload + WAL reclamation cannot hide an
/// acknowledged resize.
pub(crate) async fn inspect_read_only<F: Bucket>(
    fast_bucket: &Arc<F>,
    (cell, paths): (CellId, layout::Paths),
    old_active: &ActiveWal,
    keys: &Arc<Ring>,
    state: &mut bucket_cell::State,
    budgets: Option<&bucket_cell::fetch::Budgets>,
    fallback_budget: &Arc<bucket_cell::fetch::Budget>,
) -> Result<InspectWalOutcome, Failure> {
    const MAX_STABLE_READS: usize = 4;
    let old_epoch = old_active.epoch;
    let mut last_seen_epoch = state.last_commit.map_or(0, epoch_of);
    let mut pending_bytes = 0u64;
    let mut seg = old_active.shared.map_or(0, |s| s.start_seg);
    let mut unstable_retries = 0usize;
    // A shared stream's records read by its format, v3's under the stream's key (board 16189).
    let codec = match &old_active.shared {
        Some(shared) => Some(crate::fast_wal_shared::StreamCodec::of(shared, cell, keys)?),
        None => None,
    };

    loop {
        let key = match old_active.shared {
            Some(shared) => layout::shared_wal(shared.host_incarnation, shared.stream_epoch, seg),
            None => paths.wal(cell, old_epoch, seg),
        };
        let head_meta = bucket::head(&**fast_bucket, &key).await?;
        let (obj_opt, _seg_slot) = match head_meta {
            None => (None, None),
            Some(meta) => {
                if meta.size > MAX_RECOVERY_WAL_OBJECT_BYTES {
                    return Err(bucket_cell::Error::Corrupt(format!(
                        "fast WAL segment {key} size {} exceeds recovery limit \
                         {MAX_RECOVERY_WAL_OBJECT_BYTES}",
                        meta.size
                    ))
                    .into());
                }
                let budget = budgets.map_or_else(|| Arc::clone(fallback_budget), |b| b.of(&key));
                let slot = budget.hold(Priority::Demand, meta.size).await;
                let range = bucket::ByteRange::Bounded(0..meta.size);
                let bytes = match bucket::get_range(&**fast_bucket, &key, range).await {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(bucket::Unread::Past(_)) => {
                        unstable_retries += 1;
                        if unstable_retries >= MAX_STABLE_READS {
                            return Ok(InspectWalOutcome::Stale);
                        }
                        continue;
                    }
                    Err(bucket::Unread::Refused(refused)) => return Err(refused.into()),
                };
                match bucket::head(&**fast_bucket, &key).await? {
                    Some(after)
                        if after.version == meta.version
                            && after.size == meta.size
                            && bytes.len() as u64 == meta.size =>
                    {
                        (Some(bucket::Object { meta: after, bytes }), Some(slot))
                    }
                    _ => {
                        unstable_retries += 1;
                        if unstable_retries >= MAX_STABLE_READS {
                            return Ok(InspectWalOutcome::Stale);
                        }
                        continue;
                    }
                }
            }
        };
        unstable_retries = 0;

        let (seg_commits, done) = if let (Some(shared), Some(codec)) = (old_active.shared, &codec) {
            use crate::fast_wal_shared::{SharedTombstone, SharedWalHeader};
            let at = SharedWalHeader {
                host_incarnation: shared.host_incarnation,
                stream_epoch: shared.stream_epoch,
                segment: seg,
            };
            match obj_opt {
                None => (Vec::new(), true),
                Some(obj) if obj.bytes.len() == codec.tombstone_len() => {
                    match codec.decode_tombstone(&obj.bytes, &at)? {
                        SharedTombstone::EmptyFence { .. } => (Vec::new(), true),
                        SharedTombstone::Rolled { .. } => {
                            seg = seg.checked_add(1).ok_or_else(|| {
                                bucket_cell::Error::Corrupt(
                                    "shared fast WAL segment counter overflow".into(),
                                )
                            })?;
                            continue;
                        }
                    }
                }
                Some(obj) => {
                    let decoded = codec.decode_segment(&obj.bytes, &at, (cell, old_epoch), keys)?;
                    (decoded.commits, !decoded.ended_by_roll)
                }
            }
        } else {
            match obj_opt {
                None => (Vec::new(), true),
                Some(obj) if obj.bytes.len() == TOMBSTONE_LEN => {
                    match wire::decode_tombstone(&obj.bytes, cell, old_epoch, seg, keys)? {
                        Tombstone::EmptyFence { .. } => (Vec::new(), true),
                        Tombstone::Rolled { max_commit_epoch } => {
                            if max_commit_epoch > last_seen_epoch {
                                return Ok(InspectWalOutcome::RolledAhead {
                                    key,
                                    max_commit_epoch,
                                    last_seen_epoch,
                                });
                            }
                            seg = seg.checked_add(1).ok_or_else(|| {
                                bucket_cell::Error::Corrupt(
                                    "fast WAL segment counter overflow".into(),
                                )
                            })?;
                            continue;
                        }
                        Tombstone::Swept { .. } => return Ok(InspectWalOutcome::Stale),
                    }
                }
                Some(obj) => {
                    let (_, _, records) =
                        wire::decode_segment(&obj.bytes, cell, old_epoch, seg, keys)?;
                    let mut seg_commits = Vec::new();
                    let mut ended_by_roll = false;
                    let mut ended_by_fence = false;
                    for (_, rec) in records {
                        match rec {
                            WalRecord::Batch(commits) => seg_commits.extend(commits),
                            WalRecord::Rolled => ended_by_roll = true,
                            WalRecord::Fence { .. } => ended_by_fence = true,
                        }
                    }
                    (seg_commits, ended_by_fence || !ended_by_roll)
                }
            }
        };

        for commit in seg_commits {
            if commit.epoch <= last_seen_epoch {
                continue;
            }
            last_seen_epoch = commit.epoch;
            let inline_bytes = commit
                .inline_extents
                .iter()
                .fold(0u64, |acc, (_, bytes)| acc.saturating_add(bytes.len() as u64));
            let large_bytes =
                commit.large_refs.iter().fold(0u64, |acc, lr| acc.saturating_add(lr.logical_len));
            pending_bytes = pending_bytes.saturating_add(inline_bytes).saturating_add(large_bytes);
            let contents = extent_frame::segment::Contents {
                commits: vec![commit.tag],
                extents: commit
                    .inline_extents
                    .iter()
                    .map(|(id, bytes)| (*id, 0, bytes.len() as u64))
                    .collect(),
                own: commit.large_refs.iter().map(|lr| (lr.sequence, lr.logical_len)).collect(),
                frees: commit.frees,
                root: commit.root,
                next_sequence: commit.next_sequence,
                capacity: commit.capacity,
                continued: None,
                versions: commit.versions,
            };
            state.apply_contents(seg, old_epoch, &contents, paths);
        }

        if done {
            return Ok(InspectWalOutcome::Complete { pending_bytes });
        }
        seg = seg.checked_add(1).ok_or_else(|| {
            bucket_cell::Error::Corrupt("fast WAL segment counter overflow".into())
        })?;
    }
}

/// Fences every WAL segment of `old_active.epoch` in `old_active.bucket`, recovers all commits
/// past `writer.state().last_commit`, fetches & verifies any `LargeRef` own-extents from the cold
/// regional bucket, streams recovered cold segment(s) in bounded memory, and atomically switches
/// `head.fast_wal` to `target_fast_wal` in the same head CAS (`activateAfterFlush`,
/// `fenceFollowsRoll`).
pub async fn fence_and_recover<C: Bucket, F: Bucket>(
    writer: &Arc<Writer<C>>,
    cold_bucket: &Arc<C>,
    fast_bucket: &Arc<F>,
    old_active: &ActiveWal,
    target_fast_wal: Option<FastWal>,
) -> Result<usize, Failure> {
    let cell = writer.cell();
    let new_epoch = writer.epoch();
    let old_epoch = old_active.epoch;
    let keys = writer.keys();
    let encrypting = keys.try_encrypting()?;
    let mut chain = writer.chain();
    let mut builder = SegmentBuilder::default();
    let mut builder_bytes = 0usize;
    let mut last_uploaded_seg: Option<u64> = None;
    let mut last_seen_epoch = writer.state().last_commit.map_or(0, epoch_of);
    let mut recovered_count = 0usize;
    let mut seg = old_active.shared.map_or(0, |s| s.start_seg);
    // cladefs: a stream's records read by its format, v3's under the stream's key, unwrapped under
    // the cell's DEK (doc-33, board 16189).
    let codec = match &old_active.shared {
        Some(shared) => Some(crate::fast_wal_shared::StreamCodec::of(shared, cell, keys)?),
        None => None,
    };
    // The segment and length at which a fence was last refused, and how many times in a row: a
    // refusal there with nobody appending meanwhile is a write in progress (S3's 409), which ends,
    // or the segment at its appends' limit, which lasts; refused `FENCE_REFUSALS` times, backing off
    // between, the take fails rather than try for ever (board 14433).
    let mut refused: Option<(u64, u64, u32)> = None;
    if !rules().wal_activates_after_flush {
        writer.activate_fast_wal(target_fast_wal.clone()).await?;
    }

    loop {
        let key = match old_active.shared {
            Some(shared) => layout::shared_wal(shared.host_incarnation, shared.stream_epoch, seg),
            None => writer.paths().wal(cell, old_epoch, seg),
        };
        // Check object existence and size BEFORE downloading so an oversized object cannot
        // exhaust daemon memory (Hotbed review 118), bound the download to the observed `meta.size`
        // via `get_range`, and confirm via a post-read `HEAD` that the object version/size did not
        // change in flight (Hotbed review 624 #3947).
        let head_meta = bucket::head(&**fast_bucket, &key).await?;
        let (obj_opt, _seg_slot) = match head_meta {
            None => (None, None),
            Some(meta) => {
                if meta.size > MAX_RECOVERY_WAL_OBJECT_BYTES {
                    return Err(bucket_cell::Error::Corrupt(format!(
                        "fast WAL segment {key} size {} exceeds recovery limit \
                         {MAX_RECOVERY_WAL_OBJECT_BYTES}",
                        meta.size
                    ))
                    .into());
                }
                let slot = writer.budget().hold(Priority::Demand, meta.size).await;
                let range = bucket::ByteRange::Bounded(0..meta.size);
                let bytes = match bucket::get_range(&**fast_bucket, &key, range).await {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => continue,
                    Err(bucket::Unread::Past(_)) => continue,
                    Err(bucket::Unread::Refused(refused)) => return Err(refused.into()),
                };
                match bucket::head(&**fast_bucket, &key).await? {
                    Some(after)
                        if after.version == meta.version
                            && after.size == meta.size
                            && bytes.len() as u64 == meta.size =>
                    {
                        (Some(bucket::Object { meta: after, bytes }), Some(slot))
                    }
                    _ => continue,
                }
            }
        };
        let (seg_commits, done) = if let (Some(shared), Some(codec)) = (old_active.shared, &codec) {
            use crate::fast_wal_shared::{SharedTombstone, SharedWalHeader};
            let at = SharedWalHeader {
                host_incarnation: shared.host_incarnation,
                stream_epoch: shared.stream_epoch,
                segment: seg,
            };
            match obj_opt {
                None if !rules().wal_fences => (Vec::new(), true),
                None => {
                    let tomb = codec.encode_tombstone(
                        SharedTombstone::EmptyFence {
                            host_incarnation: shared.host_incarnation,
                            by_epoch: new_epoch,
                        },
                        shared.stream_epoch,
                        seg,
                    );
                    match bucket::append(&**fast_bucket, &key, 0, Bytes::from(tomb)).await? {
                        Appended::Appended(_) => (Vec::new(), true),
                        Appended::Precondition => continue,
                    }
                }
                Some(obj) if obj.bytes.len() == codec.tombstone_len() => {
                    match codec.decode_tombstone(&obj.bytes, &at)? {
                        SharedTombstone::EmptyFence { .. } => (Vec::new(), true),
                        SharedTombstone::Rolled { .. } => {
                            if !rules().wal_fence_follows_roll {
                                (Vec::new(), true)
                            } else {
                                seg = seg.checked_add(1).ok_or_else(|| {
                                    bucket_cell::Error::Corrupt(
                                        "shared fast WAL segment counter overflow".into(),
                                    )
                                })?;
                                continue;
                            }
                        }
                    }
                }
                Some(obj) => {
                    let decoded = codec.decode_segment(&obj.bytes, &at, (cell, old_epoch), keys)?;
                    if decoded.ended_by_fence || !rules().wal_fences {
                        (decoded.commits, true)
                    } else if decoded.ended_by_roll {
                        (decoded.commits, !rules().wal_fence_follows_roll)
                    } else {
                        let rec_offset = obj.bytes.len() as u64;
                        let fence_bytes = codec.encode_fence(
                            &decoded.header,
                            rec_offset,
                            (cell, new_epoch),
                            keys,
                        )?;
                        match bucket::append(
                            &**fast_bucket,
                            &key,
                            rec_offset,
                            Bytes::from(fence_bytes),
                        )
                        .await?
                        {
                            Appended::Appended(_) => {
                                bucket_cell::buggify::probe("fast_wal_fenced");
                                (decoded.commits, true)
                            }
                            Appended::Precondition => {
                                let times = match refused {
                                    Some((at, end, times)) if (at, end) == (seg, rec_offset) => {
                                        times + 1
                                    }
                                    _ => 1,
                                };
                                if times >= FENCE_REFUSALS {
                                    return Err(Failure::msg(format!(
                                        "shared fast WAL segment {key} refused a fence at its \
                                         end, {rec_offset}, {times} times, nobody appending: its \
                                         appends' limit reached, it can be fenced never"
                                    )));
                                }
                                refused = Some((seg, rec_offset, times));
                                fast_bucket.pause(times).await;
                                continue;
                            }
                        }
                    }
                }
            }
        } else {
            match obj_opt {
                None if !rules().wal_fences => (Vec::new(), true),
                None => {
                    // Segment does not exist yet: fence it at offset 0 with an authenticated
                    // 36-byte empty-segment fence tombstone (`CFTF`). If the old writer raced and
                    // created it, re-read this segment.
                    let tomb = wire::encode_tombstone(
                        cell,
                        old_epoch,
                        seg,
                        keys,
                        Tombstone::EmptyFence { by_epoch: new_epoch },
                    )?;
                    match bucket::append(&**fast_bucket, &key, 0, Bytes::from(tomb.to_vec()))
                        .await?
                    {
                        Appended::Appended(_) => (Vec::new(), true),
                        Appended::Precondition => continue,
                    }
                }
                Some(obj) if obj.bytes.len() == TOMBSTONE_LEN => {
                    // Authenticate every tombstone before acting on it (board 12299).
                    match wire::decode_tombstone(&obj.bytes, cell, old_epoch, seg, keys)? {
                        Tombstone::EmptyFence { by_epoch } => {
                            if by_epoch <= old_epoch {
                                return Err(bucket_cell::Error::Corrupt(format!(
                                    "fast WAL empty fence tombstone on {key} has invalid epoch \
                                     {by_epoch} (old={old_epoch}, new={new_epoch})"
                                ))
                                .into());
                            }
                            if by_epoch > new_epoch {
                                // A strictly newer opener already took ownership of the cell and
                                // fenced `old_epoch`'s WAL segment while we were racing to recover
                                // (board 16016).
                                return Err(bucket_cell::Error::Fenced.into());
                            }
                            (Vec::new(), true)
                        }
                        Tombstone::Rolled { max_commit_epoch } => {
                            if max_commit_epoch > last_seen_epoch {
                                return Err(bucket_cell::Error::Corrupt(format!(
                                    "fast WAL rolled tombstone on {key} covers commit epoch \
                                     {max_commit_epoch}, past recovered epoch {last_seen_epoch}"
                                ))
                                .into());
                            }
                            if !rules().wal_fence_follows_roll {
                                (Vec::new(), true)
                            } else {
                                seg += 1;
                                continue;
                            }
                        }
                        Tombstone::Swept { head_epoch } => {
                            if head_epoch > new_epoch {
                                // A strictly newer opener already recovered `old_epoch`, switched
                                // `head.fast_wal.active` away from it, and swept this segment
                                // (board 16016).
                                return Err(bucket_cell::Error::Fenced.into());
                            }
                            return Err(bucket_cell::Error::Corrupt(format!(
                                "fast WAL active segment {key} holds superseded sweep tombstone \
                                 (head_epoch={head_epoch})"
                            ))
                            .into());
                        }
                    }
                }
                Some(obj) => {
                    let (header, header_bytes, records) =
                        wire::decode_segment(&obj.bytes, cell, old_epoch, seg, keys)?;
                    let mut seg_commits = Vec::new();
                    let mut ended_by_roll = false;
                    let mut ended_by_fence = false;
                    for (_, rec) in records {
                        match rec {
                            WalRecord::Batch(commits) => seg_commits.extend(commits),
                            WalRecord::Rolled => ended_by_roll = true,
                            WalRecord::Fence { by_epoch } => {
                                if by_epoch <= old_epoch {
                                    return Err(bucket_cell::Error::Corrupt(format!(
                                        "fast WAL fence record on {key} has invalid epoch \
                                         {by_epoch} (old={old_epoch}, new={new_epoch})"
                                    ))
                                    .into());
                                }
                                if by_epoch > new_epoch {
                                    return Err(bucket_cell::Error::Fenced.into());
                                }
                                ended_by_fence = true;
                            }
                        }
                    }
                    if ended_by_fence || !rules().wal_fences {
                        (seg_commits, true)
                    } else if ended_by_roll {
                        (seg_commits, !rules().wal_fence_follows_roll)
                    } else {
                        // Segment is still open: append domain-separated authenticated `CFWF`
                        // fence record at exact end offset (zero nonce reuse with concurrent
                        // writer).
                        let rec_offset = obj.bytes.len() as u64;
                        let fence_bytes = wire::encode_fence(
                            &header,
                            &header_bytes,
                            keys,
                            rec_offset,
                            new_epoch,
                        )?;
                        match bucket::append(
                            &**fast_bucket,
                            &key,
                            rec_offset,
                            Bytes::from(fence_bytes),
                        )
                        .await?
                        {
                            Appended::Appended(_) => {
                                bucket_cell::buggify::probe("fast_wal_fenced");
                                (seg_commits, true)
                            }
                            // Old writer appended another batch or `Rolled`, or a write of its is in
                            // progress: re-read this segment.
                            Appended::Precondition => {
                                let times = match refused {
                                    Some((at, end, times)) if (at, end) == (seg, rec_offset) => {
                                        times + 1
                                    }
                                    _ => 1,
                                };
                                if times >= FENCE_REFUSALS {
                                    return Err(Failure::msg(format!(
                                        "fast WAL segment {key} refused a fence at its end, \
                                         {rec_offset}, {times} times, nobody appending: its \
                                         appends' limit reached, it can be fenced never"
                                    )));
                                }
                                refused = Some((seg, rec_offset, times));
                                fast_bucket.pause(times).await;
                                continue;
                            }
                        }
                    }
                }
            }
        };

        // Release the WAL segment's raw-object budget slot now that `obj_opt` is consumed.
        drop(_seg_slot);

        // Stream this segment's missing commits into cold segments in bounded memory (board 12183):
        // inline extents are bounded by `RECOVERY_SEGMENT_BYTES`, and each `LargeRef` own-extent
        // is verified and streamed directly to `new_epoch`'s key ONE AT A TIME under `writer.budget()`
        // so recovery never accumulates multiple large extents in RAM.
        for commit in seg_commits {
            if commit.epoch <= last_seen_epoch {
                continue;
            }
            last_seen_epoch = commit.epoch;
            recovered_count += 1;

            let inline_bytes: usize = commit
                .inline_extents
                .iter()
                .map(|(_, b)| b.len())
                .sum::<usize>()
                .saturating_add(256);
            if !builder.is_empty() && builder_bytes + inline_bytes > RECOVERY_SEGMENT_BYTES {
                let objects = builder.close(&mut chain).frame_as(&encrypting, writer.framing());
                let seg_num = writer.add_segment(objects)?;
                writer.upload(seg_num).await?;
                last_uploaded_seg = Some(seg_num);
                builder = SegmentBuilder::default();
                builder_bytes = 0;
            }

            // `target_seg` is the exact cold segment number `builder.close(&mut chain)` will stamp
            // for this commit (we only cut segments before starting a commit, never mid-commit).
            let target_seg = chain.next_segment();
            let mut own_preframed = Vec::with_capacity(commit.large_refs.len());
            for lr in &commit.large_refs {
                let extent = ExtentId::new(cell.id, lr.sequence);
                let old_key = writer.paths().extent(cell, old_epoch, lr.bucket_segment, extent);
                let meta = bucket::head(&**cold_bucket, &old_key).await?.ok_or_else(|| {
                    bucket_cell::Error::Lost(format!(
                        "fast WAL large extent {old_key} missing during recovery"
                    ))
                })?;
                if meta.size > MAX_RECOVERY_OWN_EXTENT_BYTES {
                    return Err(bucket_cell::Error::Corrupt(format!(
                        "fast WAL large extent {old_key} size {} exceeds recovery limit \
                         {MAX_RECOVERY_OWN_EXTENT_BYTES}",
                        meta.size
                    ))
                    .into());
                }
                let frame_bytes = {
                    let _slot = writer.budget().hold(Priority::Demand, meta.size).await;
                    let obj = bucket::get(&**cold_bucket, &old_key).await?.ok_or_else(|| {
                        bucket_cell::Error::Lost(format!(
                            "fast WAL large extent {old_key} missing during recovery"
                        ))
                    })?;
                    // Verify full frame structure, every part's stored CRC, and footer identity
                    // under the cell's keys before republishing (board 12295).
                    extent_frame::check(&obj.bytes).map_err(|err| {
                        bucket_cell::Error::Corrupt(format!(
                            "fast WAL large extent {old_key} failed frame check: {err}"
                        ))
                    })?;
                    let cell_keys = keys.of(cell.id);
                    let footer_bytes = extent_frame::footer(&obj.bytes, &cell_keys)
                        .map_err(bucket_cell::Error::from)?;
                    let verified = layout::decode_own_extent_footer(footer_bytes)?;
                    if verified != extent {
                        return Err(bucket_cell::Error::Corrupt(format!(
                            "fast WAL large extent {old_key} footer names {verified:?}, expected \
                             {extent:?}"
                        ))
                        .into());
                    }
                    obj.bytes
                };
                // Stream directly to `new_epoch`'s cold own-extent key under `writer.budget()`,
                // leaving 0 bytes buffered in `own_preframed` (`writer.upload` skips keys already
                // recorded in `preuploaded_own`).
                let new_key = writer.paths().extent(cell, new_epoch, target_seg, extent);
                writer.put_large_extent(&new_key, frame_bytes).await?;
                own_preframed.push((lr.sequence, lr.logical_len, Vec::new()));
            }

            let versions = commit.versions;
            builder.commit(Commit {
                tag: commit.tag,
                extents: commit.inline_extents,
                own: Vec::new(),
                own_preframed,
                frees: commit.frees,
                root: commit.root,
                capacity: commit.capacity,
                next_sequence: commit.next_sequence,
            });
            builder_bytes += inline_bytes;

            if !versions.is_empty() {
                let objects = builder
                    .close_with_versions(&mut chain, versions)
                    .frame_as(&encrypting, writer.framing());
                let seg_num = writer.add_segment(objects)?;
                writer.upload(seg_num).await?;
                last_uploaded_seg = Some(seg_num);
                builder = SegmentBuilder::default();
                builder_bytes = 0;
            }
        }

        if done {
            break;
        }
        seg += 1;
    }

    if !builder.is_empty() {
        let objects = builder.close(&mut chain).frame_as(&encrypting, writer.framing());
        let seg_num = writer.add_segment(objects)?;
        writer.upload(seg_num).await?;
        last_uploaded_seg = Some(seg_num);
    }

    // Atomically acknowledge all recovered segments AND switch `head.fast_wal` in ONE head CAS
    // (`activateAfterFlush`).
    if let Some(last_seg) = last_uploaded_seg {
        writer.activate_fast_wal_past(last_seg, target_fast_wal);
        writer.acknowledge().await?;
    } else {
        writer.activate_fast_wal(target_fast_wal).await?;
    }
    if recovered_count > 0 {
        bucket_cell::buggify::probe("fast_wal_recovered");
    }
    Ok(recovered_count)
}

/// Sweeps superseded fast WAL segments of `cell` in `fast_bucket`, overwriting each segment of an
/// epoch strictly older than `head.epoch` and not equal to `head.fast_wal.active.epoch` with an
/// authenticated 36-byte `CFTS` swept tombstone (`tombstoneOnSweep`, `sweepChecksActive`,
/// `sweepKeepsFence`, board 12299). cladefs: none while a take of the cell is mid-way, as a
/// trusted read of `cold`, the cell's cold bucket, finds it (rule `trusted_cleanup`, doc-33): a
/// superseded taker's state may be the newest then, naming its own WAL.
pub async fn sweep_superseded<F: Bucket>(
    fast_bucket: &Arc<F>,
    cold: &impl bucket_cell::Bucket,
    cell: CellId,
    head_epoch: u64,
    active_wal_epoch: Option<u64>,
    keys: &Ring,
) -> Result<usize, Failure> {
    if rules().trusted_cleanup {
        let head = bucket_cell::states::trusted(cold, cell).await?;
        if head.as_ref().is_none_or(|head| !head.trusted()) {
            return Ok(0);
        }
    }
    // cladefs: at either format's keys (doc-33, Layout: Keys), in whatever order listed.
    let mut listed = Vec::new();
    for prefix in layout::wal_prefixes(cell) {
        listed.extend(bucket::list(&**fast_bucket, &prefix).await?);
    }
    let mut swept = 0usize;
    for meta in listed {
        let Kind::Wal { cell: of, epoch, segment } = layout::kind(&meta.key) else { continue };
        if of != cell || epoch >= head_epoch || Some(epoch) == active_wal_epoch {
            continue;
        }
        // Already a 36-byte tombstone: skip to avoid redundant writes (`sweepKeepsFence`).
        if meta.size == TOMBSTONE_LEN as u64 {
            continue;
        }
        let tomb =
            wire::encode_tombstone(cell, epoch, segment, keys, Tombstone::Swept { head_epoch })?;
        if rules().wal_sweep_tombstones {
            bucket::overwrite(&**fast_bucket, &meta.key, Bytes::from(tomb.to_vec())).await?;
        } else if let Err(error) = fast_bucket.delete(&meta.key).await {
            // Left as it was, for the next sweep, as a failed overwrite is.
            log::warn!("cladefs: deleting superseded fast WAL segment {}: {error}", meta.key);
            continue;
        }
        swept += 1;
    }
    if swept > 0 {
        bucket_cell::buggify::probe("fast_wal_swept");
    }
    Ok(swept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bucket_cell::layout::Fsync;
    #[allow(unused_imports)]
    use bucket_cell::layout::Keys as _;
    use bucket_cell::lifecycle;
    use bucket_cell::object_bucket::ObjectBucket;
    use object_store::memory::InMemory;
    use std::future::Future;

    /// The host runtime's sleep, as the uploader's clock is in production.
    fn tokio_clock() -> Clock {
        Arc::new(|interval| tokio::time::sleep(interval).boxed())
    }

    fn memory_bucket() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    #[test]
    fn adaptive_batcher_zero_linger_when_serial_and_adapts_under_concurrency() {
        let mut batcher = AdaptiveBatcher::new();
        // Serial idle workload: 0 ms linger!
        assert_eq!(batcher.linger(1, 4096), Duration::ZERO);
        // Observe single-commit batch with 2 ms RTT: still serial -> 0 ms linger.
        batcher.observe(1, Duration::from_millis(2));
        assert_eq!(batcher.linger(1, 4096), Duration::ZERO);
        // Observe concurrent multi-commit batch with 4 ms RTT -> adaptive linger activates.
        batcher.observe(3, Duration::from_millis(4));
        let linger = batcher.linger(1, 4096);
        assert!(linger >= MIN_LINGER && linger <= MAX_LINGER, "linger={linger:?}");
        // Batch at size or commit cap flushes immediately even under concurrency.
        assert_eq!(batcher.linger(MAX_BATCH_COMMITS, 4096), Duration::ZERO);
        assert_eq!(batcher.linger(2, MAX_BATCH_BYTES), Duration::ZERO);
        // Returns to 0 ms linger once a batch has only 1 commit again.
        batcher.observe(1, Duration::from_millis(2));
        assert_eq!(batcher.linger(1, 4096), Duration::ZERO);
    }

    #[test]
    fn wire_decode_rejects_corrupted_headers_and_records() {
        let cell = layout::test_cell(5);
        let ring = bucket_cell::testing::ring([cell]);
        let (_, key_id) = ring.try_encrypting().unwrap();
        let header = WalHeader {
            key_generation: key_id.generation,
            cell,
            epoch: 2,
            segment: 0,
            salt: Salt::random(),
        };
        let header_bytes = wire::encode_header(&header);
        let aead = wire::derive_aead(&header, &ring).unwrap();
        let rec = wire::encode_record(&header_bytes, &aead, 0, &WalRecord::Rolled).unwrap();
        let mut valid = header_bytes.to_vec();
        valid.extend_from_slice(&rec);

        // Valid decode passes.
        let (_, _, decoded) = wire::decode_segment(&valid, cell, 2, 0, &ring).unwrap();
        assert_eq!(decoded, vec![(0, WalRecord::Rolled)]);

        // Wrong epoch or segment rejected.
        assert!(wire::decode_segment(&valid, cell, 3, 0, &ring).is_err());
        assert!(wire::decode_segment(&valid, cell, 2, 1, &ring).is_err());

        // Truncated header or body rejected.
        assert!(wire::decode_segment(&valid[..HEADER_LEN - 1], cell, 2, 0, &ring).is_err());
        assert!(wire::decode_segment(&valid[..valid.len() - 1], cell, 2, 0, &ring).is_err());

        // Flipped bit in header or tag rejected.
        let mut bad_hdr = valid.clone();
        bad_hdr[10] ^= 1;
        assert!(wire::decode_segment(&bad_hdr, cell, 2, 0, &ring).is_err());
        let mut bad_tag = valid.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        assert!(wire::decode_segment(&bad_tag, cell, 2, 0, &ring).is_err());

        // Trailing garbage rejected.
        let mut trailing = valid.clone();
        trailing.push(0xff);
        assert!(wire::decode_segment(&trailing, cell, 2, 0, &ring).is_err());
    }

    #[test]
    fn takeover_fences_recovers_large_extents_and_rejects_zombie_after_sweep() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(9);
            lifecycle::create(&*cold, cell, 1).await.unwrap();

            // Writer 1 takes cell and activates fast WAL.
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();

            // Stage two commits with a small max_writer_appends=2 so rollover triggers, plus a
            // large own-extent in commit 2.
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new(
                "memory:///fast".into(),
                0,
                changed.clone(),
                Arc::new(|| {}),
                None,
            );
            let writer_task = tokio::spawn(
                FastWalWriter::new(
                    w1.clone(),
                    fast.clone(),
                    sink.clone(),
                    1,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                )
                .run(),
            );

            let e1 = ExtentId::new(cell.id, w1.chain().next_sequence());
            let e2_seq = w1.chain().next_sequence() + 1;
            let e2 = ExtentId::new(cell.id, e2_seq);
            let large_data = vec![0x5a_u8; 8192];
            let large_framed =
                layout::own_extent(e2, &large_data, w1.keys().try_encrypting().unwrap());

            sink.push(
                vec![StagedCommit {
                    epoch: 1,
                    tag: layout::tag(w1.epoch(), 1),
                    inline_extents: vec![(e1, b"small-extent".to_vec())],
                    large_extents: Vec::new(),
                    frees: Vec::new(),
                    root: Some(b"root1".to_vec()),
                    capacity: Some(1 << 20),
                    next_sequence: e1.sequence + 1,
                    versions: Vec::new(),
                }],
                1,
            );
            while sink.durable() < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            sink.push(
                vec![StagedCommit {
                    epoch: 2,
                    tag: layout::tag(w1.epoch(), 2),
                    inline_extents: Vec::new(),
                    large_extents: vec![StagedLargeExtent {
                        sequence: e2_seq,
                        logical_len: large_data.len() as u64,
                        bucket_segment: 0,
                        data: StagedLargeData::Bytes(large_framed),
                    }],
                    frees: Vec::new(),
                    root: Some(b"root2".to_vec()),
                    capacity: None,
                    next_sequence: e2_seq + 1,
                    versions: Vec::new(),
                }],
                2,
            );
            while sink.durable() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Note: max_writer_appends = 1 rolled seg 0 -> seg 1 before commit 2!
            assert!(fast.head(&w1.paths().wal(cell, w1.epoch(), 0)).await.is_ok());
            assert!(fast.head(&w1.paths().wal(cell, w1.epoch(), 1)).await.is_ok());

            // Simulate writer 1 crash without cold upload: cold bucket head still has end == 0.
            sink.stop();
            let _ = writer_task.await;
            assert_eq!(w1.head().await.end, 0);

            // Verify collector protects epoch 1's large own-extent while head.fast_wal.active == ep 1!
            // Of layout 39, it deletes epoch 1's states alone, w2's first state naming epoch 1's WAL
            // still (doc-33, Collector: "states of earlier epochs deleted"; `protectWalEpoch`); of
            // 38, nothing.
            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            assert_eq!(w2.head().await.fast_wal.as_ref().unwrap().active, Some(active1.clone()));
            let collector = bucket_cell::collector::Collector::new();
            let doomed = collector.dry_run_cell(&*cold, cell).await.unwrap().doomed;
            let superseded = |meta: &bucket_cell::bucket::Meta| {
                matches!(layout::kind(&meta.key), layout::Kind::State { epoch, .. } if epoch < w2.epoch())
            };
            assert!(doomed.iter().all(superseded), "{doomed:?}");
            let gc_report = bucket_cell::collector::collect(&*cold, 99).await.unwrap();
            assert_eq!(
                gc_report.deleted,
                doomed.len(),
                "GC must protect active fast WAL large extents"
            );

            // Writer 2 fences and recovers epoch 1 across seg 0 (Rolled) and seg 1 (open).
            let target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let recovered =
                fence_and_recover(&w2, &cold, &fast, &active1, target.clone()).await.unwrap();
            assert_eq!(recovered, 2);
            assert_eq!(w2.state().root, Some(b"root2".to_vec()));
            assert!(w2.state().extents.contains_key(&e1));
            assert!(w2.state().extents.contains_key(&e2));
            assert_eq!(w2.head().await.fast_wal, target);

            // Verify large extent is readable from cold bucket at w2's key!
            let loc = w2.state().extents.get(&e2).unwrap().clone();
            let read_back = bucket_cell::fetch::read(&cold, w2.keys(), e2, &loc).await.unwrap();
            assert_eq!(read_back, large_data);

            // Sweep superseded epoch 1 -> overwrites with 36-byte authenticated `CFTS` tombstone.
            let swept =
                sweep_superseded(&fast, &*cold, cell, w2.epoch(), Some(w2.epoch()), w2.keys())
                    .await
                    .unwrap();
            assert_eq!(swept, 2);
            let tomb = fast.get(&w1.paths().wal(cell, w1.epoch(), 1)).await.unwrap();
            assert_eq!(tomb.bytes.len(), TOMBSTONE_LEN);
            assert_eq!(
                wire::decode_tombstone(&tomb.bytes, cell, w1.epoch(), 1, w2.keys()).unwrap(),
                Tombstone::Swept { head_epoch: w2.epoch() }
            );
            // Delayed zombie append at offset 0 or offset >= HEADER_LEN is rejected forever!
            assert_eq!(
                fast.append(&w1.paths().wal(cell, w1.epoch(), 1), 0, Bytes::from_static(b"z"))
                    .await,
                Err(bucket::Error::Precondition)
            );
            assert_eq!(
                fast.append(
                    &w1.paths().wal(cell, w1.epoch(), 1),
                    HEADER_LEN as u64,
                    Bytes::from_static(b"z"),
                )
                .await,
                Err(bucket::Error::Precondition)
            );
        });
    }

    /// `tombstoneOnSweep` (rule `wal_sweep_tombstones`, `SweepDeletesFence.cfg`): a writer taken
    /// over tries its create of a segment again, the first having landed with its answer lost, and
    /// the retry lands only after the take fenced the segment, recovered it and swept it. Swept to
    /// a tombstone, the retry is refused; deleted, it recreates the segment without its fence, and
    /// the writer appends on, a commit told durable that the take never recovered. The simulation
    /// reaches this only by luck (board 14433): a retry in flight across a whole take and its sweep,
    /// its writer alive through them; no seed of 5,000 of its zombie profile did.
    #[test]
    fn sweeps_need_tombstones() {
        /// Whether writer 1's commit after its retried create lands is told durable.
        fn told_after_sweep(rules: bucket_cell::Rules) -> bool {
            bucket_cell::set_rules(rules);
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let told = rt.block_on(async {
                let (cold, fast) = (memory_bucket(), memory_bucket());
                let cell = layout::test_cell(12);
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                let active1 =
                    ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
                let fast_wal =
                    |active| Some(FastWal { fsync: Fsync::FastWal, active: Some(active) });
                w1.activate_fast_wal(fast_wal(active1.clone())).await.unwrap();
                let sink = FastWalSink::new(
                    "memory:///fast".into(),
                    0,
                    Arc::new(Event::new()),
                    Arc::new(|| {}),
                    None,
                );
                let mut writer = FastWalWriter::new(
                    w1.clone(),
                    fast.clone(),
                    sink,
                    DEFAULT_MAX_WRITER_APPENDS,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                );
                writer.open = Some(OpenSegment::new(cell, w1.epoch(), 0, w1.keys()).unwrap());
                let sequence = w1.chain().next_sequence();
                let batch = |epoch: u64| {
                    WalRecord::Batch(vec![FastWalCommit {
                        epoch,
                        tag: layout::tag(w1.epoch(), epoch),
                        inline_extents: vec![(ExtentId::new(cell.id, sequence + epoch), vec![7])],
                        large_refs: Vec::new(),
                        frees: Vec::new(),
                        root: None,
                        capacity: Some(1 << 20),
                        next_sequence: sequence + epoch + 1,
                        versions: Vec::new(),
                    }])
                };
                // Writer 1's create of segment 0, which lands: its bytes, tried again later.
                assert!(writer.append_record(&batch(1), 1).await.unwrap());
                let key = w1.paths().wal(cell, w1.epoch(), 0);
                let create = fast.get(&key).await.unwrap().bytes;

                // Writer 2 takes the cell, fences and recovers segment 0, and sweeps it.
                let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
                let active2 =
                    ActiveWal { epoch: w2.epoch(), bucket: "memory:///fast".into(), shared: None };
                let recovered =
                    fence_and_recover(&w2, &cold, &fast, &active1, fast_wal(active2)).await;
                assert_eq!(recovered.unwrap(), 1);
                sweep_superseded(&fast, &*cold, cell, w2.epoch(), Some(w2.epoch()), w2.keys())
                    .await
                    .unwrap();

                // Writer 1's retry of its create lands now, or is refused; then its next commit.
                match fast.append(&key, 0, Bytes::from(create)).await {
                    Ok(_) => writer.append_record(&batch(2), 2).await.unwrap(),
                    Err(error) => {
                        assert_eq!(error, bucket::Error::Precondition);
                        false
                    }
                }
            });
            bucket_cell::set_rules(bucket_cell::Rules::ALL);
            told
        }

        assert!(!told_after_sweep(bucket_cell::Rules::ALL));
        let deleting =
            bucket_cell::Rules { wal_sweep_tombstones: false, ..bucket_cell::Rules::ALL };
        assert!(told_after_sweep(deleting));
    }

    /// A bucket that refuses its first `refusals` fence records (`CFWF`) as S3 refuses a write
    /// conflicting with one in progress (409, `Precondition`), the object unchanged.
    struct Conflicting {
        inner: Arc<ObjectBucket>,
        refusals: AtomicU64,
    }

    impl Bucket for Conflicting {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<bucket::Object, bucket::Error>> + Send {
            self.inner.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: bucket::ByteRange,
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
            mode: bucket::PutMode,
        ) -> impl Future<Output = Result<bucket::Version, bucket::Error>> + Send {
            self.inner.put(key, bytes, mode)
        }

        async fn append(&self, key: &str, offset: u64, bytes: Bytes) -> Result<u64, bucket::Error> {
            let refused = bytes.starts_with(&FENCE_MAGIC)
                && self
                    .refusals
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |left| left.checked_sub(1))
                    .is_ok();
            match refused {
                true => Err(bucket::Error::Precondition),
                false => self.inner.append(key, offset, bytes).await,
            }
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), bucket::Error>> + Send {
            self.inner.delete(key)
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    /// A take's fence refused at the segment's end, nobody appending, is a write in progress
    /// that ends (S3's 409, which `ObjectBucket` answers `Precondition`): the take backs off and
    /// fences once it ends; refused `FENCE_REFUSALS` times, the segment is at its appends' limit,
    /// and the take fails rather than try for ever (verifying review of board 14433).
    #[test]
    fn takes_outlast_conflicting_writes_but_not_full_segments() {
        fn take(refusals: u64) -> Result<usize, Failure> {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let (cold, inner) = (memory_bucket(), memory_bucket());
                let cell = layout::test_cell(13);
                lifecycle::create(&*cold, cell, 1).await.unwrap();
                let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
                let active1 =
                    ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
                let fast_wal =
                    |active| Some(FastWal { fsync: Fsync::FastWal, active: Some(active) });
                w1.activate_fast_wal(fast_wal(active1.clone())).await.unwrap();
                let sink = FastWalSink::new(
                    "memory:///fast".into(),
                    0,
                    Arc::new(Event::new()),
                    Arc::new(|| {}),
                    None,
                );
                let mut writer = FastWalWriter::new(
                    w1.clone(),
                    inner.clone(),
                    sink,
                    DEFAULT_MAX_WRITER_APPENDS,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                );
                writer.open = Some(OpenSegment::new(cell, w1.epoch(), 0, w1.keys()).unwrap());
                let sequence = w1.chain().next_sequence();
                let batch = WalRecord::Batch(vec![FastWalCommit {
                    epoch: 1,
                    tag: layout::tag(w1.epoch(), 1),
                    inline_extents: vec![(ExtentId::new(cell.id, sequence), vec![7])],
                    large_refs: Vec::new(),
                    frees: Vec::new(),
                    root: None,
                    capacity: Some(1 << 20),
                    next_sequence: sequence + 1,
                    versions: Vec::new(),
                }]);
                assert!(writer.append_record(&batch, 1).await.unwrap());

                let fast = Arc::new(Conflicting { inner, refusals: AtomicU64::new(refusals) });
                let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
                let active2 =
                    ActiveWal { epoch: w2.epoch(), bucket: "memory:///fast".into(), shared: None };
                fence_and_recover(&w2, &cold, &fast, &active1, fast_wal(active2)).await
            })
        }

        assert_eq!(take(2).unwrap(), 1);
        let full = take(u64::from(FENCE_REFUSALS)).unwrap_err().to_string();
        assert!(full.contains("it can be fenced never"), "{full}");
    }

    struct MapOpener(std::collections::HashMap<String, Arc<AnyBucket>>);

    impl FastWalOpener for MapOpener {
        fn allowed(&self) -> Vec<String> {
            let mut urls: Vec<String> = self.0.keys().cloned().collect();
            urls.sort();
            urls
        }

        fn open(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
            let found =
                self.0.get(url).cloned().ok_or_else(|| format!("unknown fast WAL bucket {url}"));
            async move { found }.boxed()
        }
    }

    /// Two zones' fast WAL buckets, each open to the other's hosts, and a cold bucket of layout 39
    /// (`storage` 6): where a cell made at the Fast WAL level and its takers meet (doc-33).
    struct Zones {
        objects: Arc<InMemory>,
        cold: Arc<bucket_cell::object_bucket::RoutedBucket>,
        az1: Arc<AnyBucket>,
        az2: Arc<AnyBucket>,
        opener: Arc<dyn FastWalOpener>,
        host: crate::upload::Runtime,
    }

    impl Zones {
        fn new() -> Self {
            let any = || {
                Arc::new(AnyBucket::new(Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))))
            };
            let (az1, az2) = (any(), any());
            let mut map = std::collections::HashMap::new();
            map.insert("memory:///fast-az1".to_owned(), az1.clone());
            map.insert("memory:///fast-az2".to_owned(), az2.clone());
            let host = crate::upload::Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: bucket_cell::fetch::Budget::new(bucket_cell::fetch::Limits::UNBOUNDED),
                keys: bucket_cell::keys::testing::host(),
            };
            let objects = Arc::new(InMemory::new());
            let cold = Arc::new(ObjectBucket::new(objects.clone(), "cold").unrouted());
            Self { objects, cold, az1, az2, opener: Arc::new(MapOpener(map)), host }
        }

        /// The cold bucket as a host of a build whose bucket's `storage` gate is `storage` sees it.
        fn cold_at(&self, storage: u32) -> Arc<bucket_cell::object_bucket::RoutedBucket> {
            let gates =
                formats::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            let ratchet = Arc::new(formats::Ratchet::from_gates(gates).unwrap());
            Arc::new(
                ObjectBucket::new(self.objects.clone(), "cold").with_ratchet(ratchet).unrouted(),
            )
        }

        /// A host of zone `az`'s, its cell's placement `token`: at the Fast WAL level, its commits
        /// appended to that zone's bucket; at the Ordered level for zone 0, a host with no fast WAL.
        fn options(&self, az: u8, token: u64) -> crate::upload::Options {
            if az == 0 {
                let (interval, upload_closed) = (Duration::MAX, true);
                return crate::upload::Options {
                    interval,
                    upload_closed,
                    token,
                    ..Default::default()
                };
            }
            let bucket = if az == 1 { &self.az1 } else { &self.az2 };
            crate::upload::Options {
                interval: Duration::MAX,
                upload_closed: false,
                token,
                fast_wal: Some(Some(Fsync::FastWal)),
                fast_wal_config: Some(FastWalConfig::new(
                    format!("memory:///fast-az{az}"),
                    bucket.clone(),
                    self.opener.clone(),
                )),
                ..crate::upload::Options::default()
            }
        }

        /// Opens `cell` as a host of zone `az` does, `first` saying where its head is.
        async fn open(
            &self,
            cell: CellId,
            placing: (u8, u64, u64),
            first: crate::upload::First,
        ) -> Result<
            (Arc<crate::LocalCell<crate::MemDir>>, crate::upload::Uploader<crate::MemDir>),
            Failure,
        > {
            self.open_on(self.cold.clone(), cell, placing, first).await
        }

        /// Opens `cell` as [`Zones::open`] does, its bucket seen as `cold`.
        async fn open_on(
            &self,
            cold: Arc<bucket_cell::object_bucket::RoutedBucket>,
            cell: CellId,
            (az, holder, token): (u8, u64, u64),
            first: crate::upload::First,
        ) -> Result<
            (Arc<crate::LocalCell<crate::MemDir>>, crate::upload::Uploader<crate::MemDir>),
            Failure,
        > {
            self.open_with(cold, cell, (holder, self.options(az, token)), first).await
        }

        /// Opens `cell` as a host whose uploads `options` configure does, `holder` its writer.
        async fn open_with(
            &self,
            cold: Arc<bucket_cell::object_bucket::RoutedBucket>,
            cell: CellId,
            (holder, options): (u64, crate::upload::Options),
            first: crate::upload::First,
        ) -> Result<
            (Arc<crate::LocalCell<crate::MemDir>>, crate::upload::Uploader<crate::MemDir>),
            Failure,
        > {
            let desc = crate::Description { block_size: 4096, capacity: 1 << 30, cell };
            let dir = crate::MemDir::new();
            let kind = Some(bucket_cell::cell::Kind::Disk);
            crate::LocalCell::make(&dir, desc, Some("memory:///cold"), kind).unwrap();
            crate::upload::open_first_cancellable(
                crate::LocalCell::recover_unmade(dir).unwrap(),
                crate::Options::default(),
                cold,
                (holder, options),
                &self.host,
                first,
                None,
            )
            .await
        }

        /// A cell made at the Fast WAL level in zone 1 by a maker, holder 10, then lost, as
        /// `start_root` makes it: its record planned in its final form, claimed at epoch 1, naming
        /// the level it is made at; its zonal made record created; its cold record created too, if
        /// `recorded`, its first state not. The record's bytes.
        async fn made_and_lost(&self, cell: CellId, recorded: bool) -> Vec<u8> {
            use bucket_cell::layout::{ActiveWal, FastWal, Head};
            let active = ActiveWal { epoch: 1, bucket: "memory:///fast-az1".into(), shared: None };
            let planned = Head {
                epoch: 1,
                holder: 10,
                token: 1,
                kind: Some(bucket_cell::cell::Kind::Disk),
                opened: Some(1),
                fast_wal: Some(FastWal { fsync: Fsync::FastWal, active: Some(active) }),
                level: Some(Fsync::FastWal),
                ..Head::of(bucket_cell::record::Made::Root, 0x99)
            };
            let kms = &self.host.keys.kms;
            let (planned, _) = bucket_cell::keys::root_taken(kms, cell, planned).await.unwrap();
            let made = bucket_cell::head::born_record(&planned);
            let created = bucket::create(&*self.az1, &layout::made(cell), made.clone()).await;
            assert!(matches!(created, Ok(bucket::Created::Created(_))));
            if recorded {
                lifecycle::create_taken(&*self.cold, cell, planned).await.unwrap();
            }
            made
        }

        /// A collector of the cold bucket whose fast buckets are both zones', exclusively its
        /// bucket's, completing a making whatever its zonal made record's age.
        fn collector(&self) -> bucket_cell::collector::Collector {
            bucket_cell::collector::Collector::new()
                .fast_buckets(vec![
                    ("memory:///fast-az1".to_owned(), self.az1.clone()),
                    ("memory:///fast-az2".to_owned(), self.az2.clone()),
                ])
                .exclusive_fast_buckets(true)
                .made_age(0)
        }

        /// Whether `cell`'s zonal made record is in zone 1's bucket, waiting for its deletion, which
        /// goes in the background, if `gone`.
        async fn made(&self, cell: CellId, gone: bool) -> bool {
            for _ in 0..200 {
                let there = bucket::get(&*self.az1, &layout::made(cell)).await.unwrap().is_some();
                if !gone || !there {
                    return there;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            true
        }
    }

    /// doc-33, board 16305 (specs/fast-wal's `zonalMade`): a cell made at the Fast WAL level in
    /// zone 1, its zonal made record created, its maker gone before its cold record names its WAL:
    /// with no cold record yet, or with one but no state. A taker in zone 2 goes by the zonal
    /// record: it creates the cold record at its own epoch, or claims the maker's, opening from the
    /// maker's epoch, whose WAL the zonal record names, and fences it there; the zonal record then
    /// goes. The maker's create, after, finds the key taken; its state, after the taker's claim,
    /// fails: its writer is fenced either way. Each order played out step by step.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_taker_goes_by_a_zonal_made_record_and_fences_its_maker() {
        use bucket_cell::layout::{ActiveWal, FastWal, Head};
        // Rounds: the maker's create late; the maker's create first, its state not; and, review
        // 716, the maker's create late and a first taker lost after its claim, before its state.
        for (round, (maker_first, taker_lost)) in
            [(false, false), (true, false), (false, true)].into_iter().enumerate()
        {
            let zones = Zones::new();
            let cell = layout::test_cell(70 + round as u64);
            // The maker, as `start_root` makes the cell: its head planned in its final form,
            // claimed at epoch 1, its WAL epoch 1's in zone 1, its zonal made record created.
            let active = ActiveWal { epoch: 1, bucket: "memory:///fast-az1".into(), shared: None };
            let planned = Head {
                epoch: 1,
                holder: 10,
                token: 1,
                kind: Some(bucket_cell::cell::Kind::Disk),
                opened: Some(1),
                fast_wal: Some(FastWal { fsync: Fsync::FastWal, active: Some(active) }),
                ..Head::of(bucket_cell::record::Made::Root, 0x99)
            };
            let kms = &zones.host.keys.kms;
            let (planned, maker_keys) =
                bucket_cell::keys::root_taken(kms, cell, planned).await.unwrap();
            let made = bucket_cell::head::born_record(&planned);
            let created = bucket::create(&*zones.az1, &layout::made(cell), made.clone()).await;
            assert!(matches!(created, Ok(bucket::Created::Created(_))));
            let maker = match maker_first {
                false => None,
                true => {
                    // Its cold record landed, holding the zonal record's bytes; its state not.
                    let held = lifecycle::create_taken(&*zones.cold, cell, planned.clone()).await;
                    let held = held.unwrap();
                    let record = bucket::get(&*zones.cold, &layout::head(cell)).await.unwrap();
                    assert_eq!(record.unwrap().bytes.to_vec(), made);
                    Some(held)
                }
            };

            if taker_lost {
                // Its cold record created at its epoch, 2, going by the zonal record; its first
                // state never written: the next taker finds a record of 2 naming no WAL.
                let taking = bucket_cell::head::Taking {
                    holder: 15,
                    token: 2,
                    kind: Some(bucket_cell::cell::Kind::Disk),
                    fast_wal: Some(Some(Fsync::FastWal)),
                    ..Default::default()
                };
                let layout::Joined::Head(made) = bucket_cell::layout::Head::joined(
                    cell,
                    layout::Record::decode(cell, &made).unwrap(),
                    None,
                )
                .unwrap() else {
                    panic!("a record alone is never behind itself")
                };
                let wal = ActiveWal { epoch: 1, bucket: "memory:///fast-az1".into(), shared: None };
                let claimed = bucket_cell::head::claim_made(&*zones.cold, cell, made, &taking, wal);
                assert!(claimed.await.unwrap().is_some());
            }
            let epoch = if taker_lost { 3 } else { 2 };
            let (taken, up) = zones
                .open(cell, (2, 20, 2), crate::upload::First::Read(None))
                .await
                .unwrap_or_else(|err| panic!("round {round}: {err}"));
            taken.made().unwrap();
            assert_eq!(up.fast_wal_fsync(), Some(Fsync::FastWal), "round {round}");
            let head = bucket_cell::head::get(&*zones.cold, cell).await.unwrap().unwrap();
            assert_eq!((head.epoch, head.holder, head.opened), (epoch, 20, Some(1)));
            // Its state names its own WAL, in zone 2, having flushed and fenced the maker's.
            let named = head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref());
            assert_eq!(
                named.map(|a| (a.epoch, a.bucket.as_str())),
                Some((epoch, "memory:///fast-az2"))
            );
            let fence =
                bucket::get(&*zones.az1, &layout::Keys::wal(layout::Paths::NEW, cell, 1, 0))
                    .await
                    .unwrap();
            let fence = fence.unwrap();
            assert_eq!(fence.bytes.len(), TOMBSTONE_LEN, "the maker's WAL fenced at its start");
            assert!(!zones.made(cell, true).await, "the zonal made record left behind");

            match maker {
                // Its create, late: the key taken.
                None => assert!(matches!(
                    lifecycle::create_taken(&*zones.cold, cell, planned).await,
                    Err(bucket_cell::Error::IdTaken(_))
                )),
                // Its first state, late: refused, the record another's.
                Some(held) => {
                    let ring =
                        bucket_cell::keys::ring(&*zones.cold, &maker_keys, cell, &held.head, true)
                            .await
                            .unwrap();
                    let writer = Writer::holding(
                        zones.cold.clone(),
                        cell,
                        held,
                        None,
                        ring,
                        bucket_cell::writer::Open::Eager,
                    )
                    .await
                    .unwrap();
                    let stated = writer.write_first_state().await;
                    assert!(stated.is_err(), "the maker's state counted after the take");
                }
            }
            up.close().await;
        }
    }

    /// Board 16390: a cell made on its host at the Ordered level is created claimed, its record
    /// saying epoch 1 opened (doc-33: `opened` = 1): a commit of it uploaded and acknowledged, its
    /// host lost before any state of its, a taker walks epoch 1's segments and recovers it, rather
    /// than opening the cell anew at its own claim.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_made_here_and_lost_before_its_first_state_keeps_its_uploads() {
        let zones = Zones::new();
        let cell = layout::test_cell(81);
        let root = crate::upload::First::Root { owner: 0x99 };
        let (made, up) = zones.open(cell, (0, 10, 1), root).await.unwrap();
        made.made().unwrap();
        let extent = ExtentId::new(cell.id, up.next_sequence());
        made.write(extent, 0, &[0x3c; 4096]).await.unwrap();
        made.commit_ordered(Some(b"uploaded-root")).await.unwrap();
        made.flush().await.unwrap();
        up.uploaded(made.last_commit().unwrap()).await.unwrap();
        let head = bucket_cell::head::get(&*zones.cold, cell).await.unwrap().unwrap();
        assert_eq!((head.epoch, head.state), (1, None), "acknowledged, no state");
        up.cut_short()();
        drop(made);
        up.close().await;

        let (taken, up2) =
            zones.open(cell, (0, 20, 2), crate::upload::First::Read(None)).await.unwrap();
        taken.made().unwrap();
        assert_eq!(taken.root().unwrap(), b"uploaded-root");
        up2.close().await;
    }

    /// Review 716: a taker whose read found no cold record, the maker's record and first state
    /// landing and its zonal made record deleted before the taker looks for that, reads the record
    /// again: the cell is taken, not refused as none.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_taker_reading_no_record_before_its_maker_made_it_reads_again() {
        let zones = Zones::new();
        let cell = layout::test_cell(83);
        let stale = bucket_cell::head::read(&*zones.cold, cell).await.unwrap();
        assert!(stale.head().unwrap().is_none());
        let root = crate::upload::First::Root { owner: 0x99 };
        let (made, up) = zones.open(cell, (1, 10, 1), root).await.unwrap();
        made.made().unwrap();
        up.born().await.unwrap();
        assert!(!zones.made(cell, true).await, "the zonal made record left behind");
        up.cut_short()();
        drop(made);
        up.close().await;
        let first = crate::upload::First::Read(Some(stale));
        let (taken, up2) = zones.open(cell, (2, 20, 2), first).await.unwrap();
        taken.made().unwrap();
        let head = bucket_cell::head::get(&*zones.cold, cell).await.unwrap().unwrap();
        assert_eq!((head.epoch, head.holder), (2, 20));
        up2.close().await;
    }

    /// Review 716: a cell of format 38 whose per-cell WAL holds a commit told durable, its host
    /// lost; the bucket ratcheted to 6, a first taker of 39 claims it and writes its first state,
    /// naming that WAL, then is lost before its replay. The next taker, going on from that state,
    /// finds the WAL at format 38's keys, not 39's, and recovers the commit.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_converted_cells_wal_outlives_a_take_lost_before_its_replay() {
        let zones = Zones::new();
        let cell = layout::test_cell(84);
        let cold5 = zones.cold_at(5);
        lifecycle::create(&*cold5, cell, 1).await.unwrap();
        let read = crate::upload::First::Read(None);
        let (made, up) = zones.open_on(cold5.clone(), cell, (1, 10, 1), read).await.unwrap();
        made.made().unwrap();
        let extent = ExtentId::new(cell.id, up.next_sequence());
        made.write(extent, 0, &[0x66; 4096]).await.unwrap();
        made.commit_ordered(Some(b"converted-root")).await.unwrap();
        made.flush().await.unwrap();
        up.fast_wal(made.last_commit().unwrap()).await.unwrap();
        assert_eq!(up.last_uploaded(), 0, "durable in the WAL alone");
        // A cell of format 38: its epoch's WAL at format 38's flat key, `<C>wal/<E>/<seg>`
        // (doc-33, Keys), where the converting taker must find it.
        assert!(
            bucket::head(&*zones.az1, &layout::Keys::wal(layout::Paths::FLAT, cell, 1, 0))
                .await
                .unwrap()
                .is_some()
        );
        up.cut_short()();
        drop(made);
        up.close().await;

        let cold6 = zones.cold_at(6);
        let lost = Writer::open(cold6.clone(), cell, 30, 2).await.unwrap();
        assert!(lost.of_states(), "the first take of 39 converted the cell");
        drop(lost);
        let read = crate::upload::First::Read(None);
        let (taken, up2) = zones.open_on(cold6, cell, (2, 20, 3), read).await.unwrap();
        taken.made().unwrap();
        assert_eq!(taken.root().unwrap(), b"converted-root");
        up2.close().await;
    }

    /// doc-33, board 16305: a cell made at the Fast WAL level by its host's opening
    /// (`upload::First::Root`) on layout 39: its zonal made record created before the opening
    /// returns, its cold record and first state, naming epoch 1's WAL in its zone, behind; its
    /// commits durable once appended there, the zonal record gone. Its host lost, a taker in the
    /// other zone recovers every commit told durable from that WAL.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_made_at_the_fast_wal_level_outlives_its_host() {
        let zones = Zones::new();
        let cell = layout::test_cell(80);
        let root = crate::upload::First::Root { owner: 0x99 };
        let (made, up) = zones.open(cell, (1, 10, 1), root).await.unwrap();
        made.made().unwrap();
        up.born().await.unwrap();
        let head = bucket_cell::head::get(&*zones.cold, cell).await.unwrap().unwrap();
        assert_eq!((head.epoch, head.opened, head.state), (1, Some(1), Some((1, 0))));
        let named = head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref());
        assert_eq!(
            named.map(|a| (a.epoch, a.bucket.as_str(), a.shared)),
            Some((1, "memory:///fast-az1", None))
        );
        assert!(!zones.made(cell, true).await, "the zonal made record left behind");

        let extent = ExtentId::new(cell.id, up.next_sequence());
        made.write(extent, 0, &[0x5a; 4096]).await.unwrap();
        made.commit_ordered(Some(b"made-root-1")).await.unwrap();
        made.flush().await.unwrap();
        up.fast_wal(made.last_commit().unwrap()).await.unwrap();
        assert_eq!(up.last_uploaded(), 0, "durable in the WAL alone");
        up.cut_short()();
        drop(made);
        up.close().await;

        let (taken, up2) =
            zones.open(cell, (2, 20, 2), crate::upload::First::Read(None)).await.unwrap();
        taken.made().unwrap();
        assert_eq!(taken.root().unwrap(), b"made-root-1");
        up2.close().await;
    }

    /// Board 16425 (specs/fast-wal's `levelInRecord`): a cell made at the Fast WAL level, its maker
    /// lost once its cold record landed, before its first state: the record names the level the
    /// cell was made at, and no state names a WAL. A host with no Fast WAL configuration, and one
    /// whose allowlist lacks the maker's zonal bucket, find no zonal made record: each refuses the
    /// cell before any claim, rather than open it at the Ordered level. A host allowed the maker's
    /// zonal bucket takes it at the Fast WAL level.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_that_cant_serve_a_cells_level_refuses_it() {
        let zones = Zones::new();
        let cell = layout::test_cell(85);
        zones.made_and_lost(cell, true).await;
        let read = || crate::upload::First::Read(None);
        let record = || async {
            let record = bucket::get(&*zones.cold, &layout::head(cell)).await.unwrap();
            record.unwrap().bytes
        };
        let before = record().await;

        let unconfigured = zones.open(cell, (0, 20, 2), read()).await;
        let refused = unconfigured.err().expect("a host without Fast WAL refuses the cell");
        assert!(refused.to_string().contains("not configured"), "{refused}");
        assert_eq!(record().await, before, "no claim");

        let mut zone2 = std::collections::HashMap::new();
        zone2.insert("memory:///fast-az2".to_owned(), zones.az2.clone());
        let opener: Arc<dyn FastWalOpener> = Arc::new(MapOpener(zone2));
        let url = "memory:///fast-az2".to_owned();
        let options = crate::upload::Options {
            fast_wal_config: Some(FastWalConfig::new(url, zones.az2.clone(), opener)),
            ..zones.options(2, 2)
        };
        let disallowed = zones.open_with(zones.cold.clone(), cell, (21, options), read()).await;
        let refused = disallowed.err().expect("a host not allowed zone 1 refuses the cell");
        assert!(refused.to_string().contains("allows"), "{refused}");
        assert_eq!(record().await, before, "no claim");

        let (taken, up) = zones.open(cell, (2, 22, 2), read()).await.unwrap();
        taken.made().unwrap();
        assert_eq!(up.fast_wal_fsync(), Some(Fsync::FastWal));
        up.close().await;
    }

    /// Board 16393 (specs/fast-wal's `madeCompleted`; the user's decision, 2026-12-06): a cell made
    /// at the Fast WAL level, its maker lost before its cold record, or after it, before its first
    /// state. The sweep of its zonal bucket leaves a made record younger than a making takes to its
    /// maker; an older one's making it completes as its maker would: its cold record of the made
    /// record's bytes, then the maker's first state naming epoch 1's WAL in zone 1, then the made
    /// record goes. A taker after finds the cell made, at its level (doc-33's first rule, deleting
    /// the made record of a maker gone, lost the cell).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_sweep_of_a_zonal_bucket_completes_a_lost_makers_making() {
        for (round, recorded) in [false, true].into_iter().enumerate() {
            let zones = Zones::new();
            let cell = layout::test_cell(86 + round as u64);
            let made = zones.made_and_lost(cell, recorded).await;
            let (cold, az1) = (&*zones.cold, &*zones.az1);
            let young = zones.collector().made_age(u64::MAX);
            young.sweep_fast_bucket(cold, false, None, "memory:///fast-az1", az1).await.unwrap();
            assert!(zones.made(cell, false).await, "round {round}: a young made record swept");
            let head = bucket_cell::head::get(cold, cell).await.unwrap();
            assert_eq!(head.map(|head| head.state), recorded.then_some(None), "round {round}");

            let sweep = zones.collector();
            sweep.sweep_fast_bucket(cold, false, None, "memory:///fast-az1", az1).await.unwrap();
            let record = bucket::get(cold, &layout::head(cell)).await.unwrap().unwrap();
            assert_eq!(record.bytes.to_vec(), made, "round {round}: its record the made record");
            let head = bucket_cell::head::get(cold, cell).await.unwrap().unwrap();
            let taking = (head.epoch, head.holder, head.state, head.level);
            assert_eq!(taking, (1, 10, Some((1, 0)), Some(Fsync::FastWal)), "round {round}");
            let named = head.fast_wal.as_ref().map(|fw| {
                (fw.fsync, fw.active.as_ref().map(|active| (active.epoch, active.bucket.clone())))
            });
            let wal = Some((1, "memory:///fast-az1".to_owned()));
            assert_eq!(named, Some((Fsync::FastWal, wal)), "round {round}");
            assert!(!zones.made(cell, false).await, "round {round}: the made record left");

            let read = crate::upload::First::Read(None);
            let opened = zones.open(cell, (2, 20, 2), read).await;
            let (taken, up) = opened.unwrap_or_else(|err| panic!("round {round}: {err}"));
            taken.made().unwrap();
            assert_eq!(up.fast_wal_fsync(), Some(Fsync::FastWal), "round {round}");
            let head = bucket_cell::head::get(cold, cell).await.unwrap().unwrap();
            assert_eq!((head.epoch, head.holder), (2, 20), "round {round}");
            up.close().await;
        }
    }

    /// Board 16492: a cell made at the Fast WAL level and deleted as it was made, its making
    /// failed, no cold record created: its deletion ends it as made, its record as planned deleted,
    /// naming its level, which a taker going by its zonal made record finds. A collector unable to
    /// look in its zonal buckets keeps that record; one able deletes the made record before the
    /// record, so that no taker after, nor the sweep, finds no record and makes the cell again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_deleted_as_it_was_made_stays_deleted() {
        let zones = Zones::new();
        let cell = layout::test_cell(88);
        let made = zones.made_and_lost(cell, false).await;
        let record = layout::Record::decode(cell, &made).unwrap();
        let layout::Joined::Head(planned) =
            bucket_cell::layout::Head::joined(cell, record, None).unwrap()
        else {
            panic!("a record alone is never behind itself")
        };
        lifecycle::delete_as_made(&*zones.cold, cell, (30, 1), &planned).await.unwrap();
        let head = bucket_cell::head::get(&*zones.cold, cell).await.unwrap().unwrap();
        assert!(head.deleted());
        assert_eq!(head.unstated_level(), Some(Fsync::FastWal), "its level named");
        let read = || crate::upload::First::Read(None);
        let taken = zones.open(cell, (2, 20, 2), read()).await;
        let refused = taken.err().expect("a deleted cell taken");
        assert!(matches!(refused, Failure::Bucket(bucket_cell::Error::Deleted)), "{refused}");

        // Not exclusively the cold bucket's, its fast buckets aren't looked in: the record kept.
        let mut blind = bucket_cell::collector::Collector::new();
        for holder in 40..43 {
            blind.collect(&*zones.cold, holder).await.unwrap();
        }
        assert!(bucket_cell::head::get(&*zones.cold, cell).await.unwrap().is_some());
        assert!(zones.made(cell, false).await);

        for holder in 50..53 {
            zones.collector().collect(&*zones.cold, holder).await.unwrap();
        }
        assert!(!zones.made(cell, false).await, "the made record left");
        let gone = bucket_cell::head::get(&*zones.cold, cell).await.unwrap();
        assert!(
            gone.as_ref().is_none_or(bucket_cell::layout::Head::deleted),
            "made again: {gone:?}"
        );
        let taken = zones.open(cell, (2, 21, 3), read()).await;
        assert!(taken.is_err(), "a deleted cell made again by a taker");
    }

    /// doc-29: full `upload::open` lifecycle with Fast WAL: inline + large (>= 256 KiB) writes,
    /// complete loss of local disk (`MemDir` wiped without cold sync), cross-AZ failover recovery,
    /// zero double upload of pre-uploaded large extents, and clean disable flush.
    #[tokio::test(flavor = "multi_thread")]
    async fn upload_open_fast_wal_crash_wipe_local_disk_recovers_inline_and_large_and_cross_az() {
        use crate::{Description, LocalCell, MemDir, upload};
        use bucket_cell::fetch::{Budget, Limits};

        let host = upload::Runtime {
            handle: tokio::runtime::Handle::current(),
            uploads: Budget::new(Limits::UNBOUNDED),
            keys: bucket_cell::keys::testing::host(),
        };
        let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "cold").unrouted());
        let fast_az1 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "az1"));
        let fast_az2 = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "az2"));
        let mut map = std::collections::HashMap::new();
        let any = |bucket: &Arc<ObjectBucket>| Arc::new(AnyBucket::new(bucket.clone()));
        map.insert("memory:///fast-az1".to_owned(), any(&fast_az1));
        map.insert("memory:///fast-az2".to_owned(), any(&fast_az2));
        let opener: Arc<dyn FastWalOpener> = Arc::new(MapOpener(map));

        let cell_id = layout::test_cell(42);
        lifecycle::create(&*cold, cell_id, 1).await.unwrap();
        let desc = Description { block_size: 4096, capacity: 1 << 30, cell: cell_id };
        let kind = bucket_cell::cell::Kind::RemovedFxfs;

        // Writer 1 in AZ 1: interval = MAX so cold bucket receives zero segment uploads!
        let dir1 = MemDir::new();
        LocalCell::make(&dir1, desc, Some("memory:///cold"), Some(kind)).unwrap();
        let opts1 = upload::Options {
            interval: Duration::MAX,
            upload_closed: false,
            token: 1,
            fast_wal: Some(Some(Fsync::FastWal)),
            fast_wal_config: Some(FastWalConfig::new(
                "memory:///fast-az1".to_owned(),
                any(&fast_az1),
                opener.clone(),
            )),
            fast_wal_large_extent: 256 << 10,
            ..upload::Options::default()
        };
        let (cell1, up1) = upload::open(
            LocalCell::recover_unmade(dir1).unwrap(),
            crate::Options::default(),
            cold.clone(),
            (10, opts1),
            &host,
        )
        .await
        .unwrap();
        cell1.made().unwrap();
        assert_eq!(up1.fast_wal_fsync(), Some(Fsync::FastWal));
        assert_eq!(
            up1.status().unwrap().fast_wal.as_ref().map(|fw| (fw.bucket.as_str(), fw.degraded)),
            Some(("memory:///fast-az1", false))
        );

        let e_small = ExtentId::new(cell_id.id, up1.next_sequence());
        let e_large = ExtentId::new(cell_id.id, up1.next_sequence() + 1);
        let small_data = vec![0x33u8; 8192];
        let large_data = vec![0x77u8; 300 << 10];
        cell1.write(e_small, 0, &small_data).await.unwrap();
        cell1.write(e_large, 0, &large_data).await.unwrap();
        cell1.commit_ordered(Some(b"fast-wal-root-1")).await.unwrap();
        cell1.flush().await.unwrap();
        let commit1 = cell1.last_commit().unwrap();
        up1.fast_wal(commit1).await.unwrap();

        // Cold bucket head has NOT acknowledged any segment yet, yet large extent is already there!
        assert_eq!(up1.last_uploaded(), 0);
        let head1 = bucket_cell::head::get(&*cold, cell_id).await.unwrap().unwrap();
        assert_eq!(head1.end, 0);
        assert_eq!(
            head1
                .fast_wal
                .as_ref()
                .and_then(|fw| fw.active.as_ref())
                .map(|a| (a.epoch, a.bucket.as_str())),
            Some((1, "memory:///fast-az1"))
        );

        // Simulate abrupt node loss: cut uploader short (no cold upload) and discard dir1 completely!
        up1.cut_short()();
        drop(cell1);
        up1.close().await;

        // Writer 2 in AZ 2 on a brand-new empty MemDir (zero local state!).
        let dir2 = MemDir::new();
        LocalCell::make(&dir2, desc, Some("memory:///cold"), Some(kind)).unwrap();
        let opts2 = upload::Options {
            interval: Duration::MAX,
            upload_closed: false,
            token: 2,
            fast_wal: None, // inherits FastWal from head
            fast_wal_config: Some(FastWalConfig::new(
                "memory:///fast-az2".to_owned(),
                any(&fast_az2),
                opener.clone(),
            )),
            fast_wal_large_extent: 256 << 10,
            ..upload::Options::default()
        };
        let (cell2, up2) = upload::open(
            LocalCell::recover_unmade(dir2).unwrap(),
            crate::Options::default(),
            cold.clone(),
            (20, opts2),
            &host,
        )
        .await
        .unwrap();
        cell2.made().unwrap();
        assert_eq!(cell2.root().unwrap(), b"fast-wal-root-1");
        let head2_for_rec = bucket_cell::head::get(&*cold, cell_id).await.unwrap();
        let rec2 = bucket_cell::recovery::recover_under_from(
            &*cold,
            cell_id,
            None,
            head2_for_rec,
            cell2.keys(),
        )
        .await
        .unwrap();
        assert_eq!(
            bucket_cell::fetch::read(
                &cold,
                cell2.keys(),
                e_small,
                rec2.state.extents.get(&e_small).unwrap()
            )
            .await
            .unwrap(),
            small_data
        );
        assert_eq!(
            bucket_cell::fetch::read(
                &cold,
                cell2.keys(),
                e_large,
                rec2.state.extents.get(&e_large).unwrap()
            )
            .await
            .unwrap(),
            large_data
        );

        let head2 = bucket_cell::head::get(&*cold, cell_id).await.unwrap().unwrap();
        assert_eq!(
            head2
                .fast_wal
                .as_ref()
                .and_then(|fw| fw.active.as_ref())
                .map(|a| (a.epoch, a.bucket.as_str())),
            Some((2, "memory:///fast-az2"))
        );

        // Zero double upload: commit a new 300 KiB large extent, wait for fast WAL, then wait for
        // cold upload, and confirm the cold bucket saw ONLY ONE create for that extent!
        let creates_before = cold.stats().requests(bucket_cell::object_bucket::Request::Create);
        let e_large2 = ExtentId::new(cell_id.id, up2.next_sequence());
        let large_data2 = vec![0x99u8; 300 << 10];
        cell2.write(e_large2, 0, &large_data2).await.unwrap();
        cell2.commit_ordered(Some(b"fast-wal-root-2")).await.unwrap();
        cell2.flush().await.unwrap();
        let commit2 = cell2.last_commit().unwrap();
        up2.fast_wal(commit2).await.unwrap();
        let creates_after_fast_wal =
            cold.stats().requests(bucket_cell::object_bucket::Request::Create);
        assert_eq!(
            creates_after_fast_wal - creates_before,
            1,
            "large extent pre-uploaded directly to cold bucket once"
        );
        up2.uploaded(commit2).await.unwrap();
        let creates_after_cold = cold.stats().requests(bucket_cell::object_bucket::Request::Create);
        // Only the cold segment object itself should be created (1), NOT the own-extent again!
        assert_eq!(
            creates_after_cold - creates_after_fast_wal,
            1,
            "cold upload must skip pre-uploaded own-extent (zero double upload)"
        );

        // Commit one more unuploaded small extent in AZ 2, crash writer 2, then disable Fast WAL
        // on Writer 3 (`fast_wal: Some(None)`) and confirm it flushes and clears `head.fast_wal`.
        let e_small2 = ExtentId::new(cell_id.id, up2.next_sequence() + 1);
        let small_data2 = vec![0x55u8; 4096];
        cell2.write(e_small2, 0, &small_data2).await.unwrap();
        cell2.commit_ordered(Some(b"fast-wal-root-3")).await.unwrap();
        cell2.flush().await.unwrap();
        up2.fast_wal(cell2.last_commit().unwrap()).await.unwrap();
        up2.cut_short()();
        drop(cell2);
        up2.close().await;

        let dir3 = MemDir::new();
        LocalCell::make(&dir3, desc, Some("memory:///cold"), Some(kind)).unwrap();
        let opts3 = upload::Options {
            interval: Duration::MAX,
            upload_closed: false,
            token: 3,
            fast_wal: Some(None),
            fast_wal_config: Some(FastWalConfig::new(
                "memory:///fast-az2".to_owned(),
                any(&fast_az2),
                opener,
            )),
            ..upload::Options::default()
        };
        let (cell3, up3) = upload::open(
            LocalCell::recover_unmade(dir3).unwrap(),
            crate::Options::default(),
            cold.clone(),
            (30, opts3),
            &host,
        )
        .await
        .unwrap();
        cell3.made().unwrap();
        assert_eq!(cell3.root().unwrap(), b"fast-wal-root-3");
        let head3_for_rec = bucket_cell::head::get(&*cold, cell_id).await.unwrap();
        let rec3 = bucket_cell::recovery::recover_under_from(
            &*cold,
            cell_id,
            None,
            head3_for_rec,
            cell3.keys(),
        )
        .await
        .unwrap();
        assert_eq!(
            bucket_cell::fetch::read(
                &cold,
                cell3.keys(),
                e_small2,
                rec3.state.extents.get(&e_small2).unwrap()
            )
            .await
            .unwrap(),
            small_data2
        );
        assert_eq!(up3.fast_wal_fsync(), None);
        let head3 = bucket_cell::head::get(&*cold, cell_id).await.unwrap().unwrap();
        assert_eq!(head3.fast_wal, None);
        drop(cell3);
        up3.close().await;
    }

    #[test]
    fn cfwf_fence_rejects_tampered_offset_and_epoch_and_preserves_next_sequence() {
        let cell = layout::test_cell(15);
        let ring = bucket_cell::testing::ring([cell]);
        let (_, key_id) = ring.try_encrypting().unwrap();
        let header = WalHeader {
            key_generation: key_id.generation,
            cell,
            epoch: 2,
            segment: 0,
            salt: Salt::random(),
        };
        let header_bytes = wire::encode_header(&header);
        let aead = wire::derive_aead(&header, &ring).unwrap();
        let batch = WalRecord::Batch(vec![FastWalCommit {
            epoch: 1,
            tag: layout::tag(2, 1),
            inline_extents: Vec::new(),
            large_refs: Vec::new(),
            frees: Vec::new(),
            root: Some(b"root-with-high-seq".to_vec()),
            capacity: None,
            next_sequence: 42,
            versions: Vec::new(),
        }]);
        let rec = wire::encode_record(&header_bytes, &aead, 0, &batch).unwrap();
        let fence_offset = (HEADER_LEN + rec.len()) as u64;
        let fence = wire::encode_fence(&header, &header_bytes, &ring, fence_offset, 3).unwrap();

        let mut valid = header_bytes.to_vec();
        valid.extend_from_slice(&rec);
        valid.extend_from_slice(&fence);

        let (_, _, decoded) = wire::decode_segment(&valid, cell, 2, 0, &ring).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], (0, batch));
        assert_eq!(decoded[1], (u64::MAX, WalRecord::Fence { by_epoch: 3 }));

        // `encode_record` refuses `WalRecord::Fence` inside writer `CFWR` frames.
        assert!(
            wire::encode_record(&header_bytes, &aead, 0, &WalRecord::Fence { by_epoch: 3 })
                .is_err()
        );

        // A `CFWF` fence replayed at a different byte offset fails AEAD authentication.
        let mut shifted = header_bytes.to_vec();
        shifted.extend_from_slice(&fence);
        assert!(wire::decode_segment(&shifted, cell, 2, 0, &ring).is_err());

        // A `CFWF` fence with `by_epoch <= header.epoch` is rejected.
        let stale_fence =
            wire::encode_fence(&header, &header_bytes, &ring, HEADER_LEN as u64, 2).unwrap();
        let mut stale = header_bytes.to_vec();
        stale.extend_from_slice(&stale_fence);
        assert!(wire::decode_segment(&stale, cell, 2, 0, &ring).is_err());

        // Verify `fence_and_recover` preserves `next_sequence` even on a commit with zero extents.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();
            let seg_hdr = WalHeader {
                key_generation: w1.keys().try_encrypting().unwrap().1.generation,
                cell,
                epoch: w1.epoch(),
                segment: 0,
                salt: Salt::random(),
            };
            let hdr_bytes = wire::encode_header(&seg_hdr);
            let seg_aead = wire::derive_aead(&seg_hdr, w1.keys()).unwrap();
            let r0 = wire::encode_record(
                &hdr_bytes,
                &seg_aead,
                0,
                &WalRecord::Batch(vec![FastWalCommit {
                    epoch: 1,
                    tag: layout::tag(w1.epoch(), 1),
                    inline_extents: Vec::new(),
                    large_refs: Vec::new(),
                    frees: Vec::new(),
                    root: Some(b"seq-jump".to_vec()),
                    capacity: None,
                    next_sequence: 99,
                    versions: Vec::new(),
                }]),
            )
            .unwrap();
            let mut obj = hdr_bytes.to_vec();
            obj.extend_from_slice(&r0);
            fast.append(&w1.paths().wal(cell, w1.epoch(), 0), 0, Bytes::from(obj)).await.unwrap();

            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let recovered = fence_and_recover(&w2, &cold, &fast, &active1, target).await.unwrap();
            assert_eq!(recovered, 1);
            assert!(
                w2.chain().next_sequence() >= 99,
                "recovered writer next_sequence {} must preserve commit next_sequence 99",
                w2.chain().next_sequence()
            );
        });
    }

    #[test]
    fn delayed_append_reconciles_offset_without_falsely_acking_next_batch() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(16);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new("memory:///fast".into(), 0, changed, Arc::new(|| {}), None);
            let mut writer = FastWalWriter::new(
                w1.clone(),
                fast.clone(),
                sink,
                DEFAULT_MAX_WRITER_APPENDS,
                DEFAULT_MAX_SEGMENT_BYTES,
                tokio_clock(),
            );
            let seg = OpenSegment::new(cell, w1.epoch(), 0, w1.keys()).unwrap();
            let key = w1.paths().wal(cell, w1.epoch(), 0);

            // Simulate batch A (seq=0) timing out locally while landing late on the fast bucket:
            // the writer advanced next_record_seq to 1 before sealing A, then dropped A after cold
            // head ack so open.offset is still 0, while batch A actually landed on the server!
            let rec_a = WalRecord::Batch(vec![FastWalCommit {
                epoch: 1,
                tag: layout::tag(w1.epoch(), 1),
                inline_extents: Vec::new(),
                large_refs: Vec::new(),
                frees: Vec::new(),
                root: Some(b"batch-A".to_vec()),
                capacity: None,
                next_sequence: 1,
                versions: Vec::new(),
            }]);
            let enc_a = wire::encode_record(&seg.header_bytes, &seg.aead, 0, &rec_a).unwrap();
            let mut raw_a = seg.header_bytes.to_vec();
            raw_a.extend_from_slice(&enc_a);
            fast.append(&key, 0, Bytes::from(raw_a)).await.unwrap();

            let mut stale_seg = seg;
            stale_seg.next_record_seq = 1; // A already consumed seq=0
            stale_seg.offset = 0; // writer never saw A's reply
            writer.open = Some(stale_seg);
            writer.next_segment = 1;

            // Now the writer tries to append batch B at stale offset 0. It MUST NOT treat batch A
            // as an acknowledgement of batch B; it must reconcile offset, mint a fresh seq, and
            // append batch B after batch A.
            let rec_b = WalRecord::Batch(vec![FastWalCommit {
                epoch: 2,
                tag: layout::tag(w1.epoch(), 2),
                inline_extents: Vec::new(),
                large_refs: Vec::new(),
                frees: Vec::new(),
                root: Some(b"batch-B".to_vec()),
                capacity: None,
                next_sequence: 2,
                versions: Vec::new(),
            }]);
            let landed = writer.append_record(&rec_b, 2).await.unwrap();
            assert!(landed);

            let obj = fast.get(&key).await.unwrap();
            let (_, _, recs) =
                wire::decode_segment(&obj.bytes, cell, w1.epoch(), 0, w1.keys()).unwrap();
            assert_eq!(recs.len(), 2, "both delayed batch A and new batch B must be in WAL");
            assert_eq!(recs[0].1, rec_a);
            assert_eq!(recs[1].1, rec_b);
            assert!(recs[1].0 > recs[0].0, "batch B must have strictly higher seq than batch A");
        });
    }

    /// A fast bucket whose first append fails with `error`, the object unchanged, running `first`
    /// as it fails: what happens meanwhile, while that append is in flight.
    struct FailsOnce {
        inner: Arc<ObjectBucket>,
        error: bucket::Error,
        first: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Bucket for FailsOnce {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<bucket::Object, bucket::Error>> + Send {
            self.inner.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: bucket::ByteRange,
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
            mode: bucket::PutMode,
        ) -> impl Future<Output = Result<bucket::Version, bucket::Error>> + Send {
            self.inner.put(key, bytes, mode)
        }

        async fn append(&self, key: &str, offset: u64, bytes: Bytes) -> Result<u64, bucket::Error> {
            let first = self.first.lock().unwrap().take();
            match first {
                Some(first) => {
                    first();
                    Err(self.error)
                }
                None => self.inner.append(key, offset, bytes).await,
            }
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), bucket::Error>> + Send {
            self.inner.delete(key)
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    /// `walContiguous` (doc-29, specs/fast-wal's `NoGaps`) across a stop: commit 1's batch is in
    /// flight as commit 2 is staged and the cell's uploader stops (a close, or its failure,
    /// `upload::Shared::stop`); commit 1's append then times out. `append_record` drops a batch the
    /// cold head doesn't cover once the sink is stopped (`if ...stopped { return Ok(false) }`),
    /// and the writer goes on to the next batch, which `take_batch` still hands it: commit 2 is
    /// appended alone, and `mark_durable(2)` tells commit 1's waiter durable too. A take before
    /// the cold drain covers commit 1 (the host lost, the drain cut short) recovers commit 2 over
    /// commit 0: commit 1, acknowledged, is lost, and the cell is no prefix of its commits. The
    /// `wal_contiguous` rule mutates only the first condition, so the simulation's rule search
    /// never reaches this exit; the TLA+ model has no stopping writer.
    #[test]
    fn a_stopped_writer_never_appends_past_a_batch_it_dropped() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let inner = memory_bucket();
            let cell = layout::test_cell(17);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new("memory:///fast".into(), 0, changed, Arc::new(|| {}), None);
            let first = w1.chain().next_sequence();
            let (e1, e2) = (ExtentId::new(cell.id, first), ExtentId::new(cell.id, first + 1));
            let commit = |epoch: u64, extent: ExtentId, root: &[u8]| StagedCommit {
                epoch,
                tag: layout::tag(w1.epoch(), epoch),
                inline_extents: vec![(extent, root.to_vec())],
                large_extents: Vec::new(),
                frees: Vec::new(),
                root: Some(root.to_vec()),
                capacity: None,
                next_sequence: extent.sequence + 1,
                versions: Vec::new(),
            };
            // While commit 1's append is in flight: commit 2 staged, and the uploader stopping.
            let meanwhile = {
                let (sink, second) = (sink.clone(), commit(2, e2, b"root2"));
                Box::new(move || {
                    sink.push(vec![second], 2);
                    sink.stop();
                }) as Box<dyn FnOnce() + Send>
            };
            let fast = Arc::new(FailsOnce {
                inner: inner.clone(),
                error: bucket::Error::Unavailable,
                first: Mutex::new(Some(meanwhile)),
            });
            sink.push(vec![commit(1, e1, b"root1")], 1);
            FastWalWriter::new(
                w1.clone(),
                fast,
                sink.clone(),
                DEFAULT_MAX_WRITER_APPENDS,
                DEFAULT_MAX_SEGMENT_BYTES,
                tokio_clock(),
            )
            .run()
            .await;
            // The cold head never covered commit 1 (the host lost before the cold drain).
            assert_eq!(w1.head().await.end, 0);
            let durable = sink.durable();
            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let recovered = fence_and_recover(&w2, &cold, &inner, &active1, target).await.unwrap();
            // Nothing past commit 1 is durable, nor recovered, as commit 1 is neither.
            assert_eq!(
                (durable, recovered, w2.state().root.clone(), w2.state().extents.contains_key(&e2)),
                (0, 0, None, false),
                "commit 2 told durable and recovered without commit 1"
            );
        });
    }

    /// The writer's own append refused as S3 Express refuses a write conflicting with one in
    /// progress (409, which `ObjectBucket` answers `Precondition`), the object unchanged: its
    /// earlier attempt timed out on the client while the service still ran it. The take already
    /// counts such a refusal as transient (`FENCE_REFUSALS`, board 14433); the writer finds no
    /// tombstone, no fence and no record of its own, and takes it for a fence (`Err(Fenced)`),
    /// failing the cell's fast WAL, and every commit waiting on it, with no taker anywhere.
    #[test]
    fn a_writers_append_refused_by_a_write_in_progress_is_tried_again() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let inner = memory_bucket();
            let cell = layout::test_cell(18);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new("memory:///fast".into(), 0, changed, Arc::new(|| {}), None);
            let fast = Arc::new(FailsOnce {
                inner: inner.clone(),
                error: bucket::Error::Precondition,
                first: Mutex::new(Some(Box::new(|| {}))),
            });
            let mut writer = FastWalWriter::new(
                w1.clone(),
                fast,
                sink,
                DEFAULT_MAX_WRITER_APPENDS,
                DEFAULT_MAX_SEGMENT_BYTES,
                tokio_clock(),
            );
            writer.open = Some(OpenSegment::new(cell, w1.epoch(), 0, w1.keys()).unwrap());
            writer.next_segment = 1;
            let record = WalRecord::Batch(vec![FastWalCommit {
                epoch: 1,
                tag: layout::tag(w1.epoch(), 1),
                inline_extents: Vec::new(),
                large_refs: Vec::new(),
                frees: Vec::new(),
                root: Some(b"root1".to_vec()),
                capacity: None,
                next_sequence: 1,
                versions: Vec::new(),
            }]);
            let landed = writer.append_record(&record, 1).await;
            assert!(matches!(landed, Ok(true)), "{landed:?}");
            let key = w1.paths().wal(cell, w1.epoch(), 0);
            let obj = inner.get(&key).await.unwrap();
            let (_, _, recs) =
                wire::decode_segment(&obj.bytes, cell, w1.epoch(), 0, w1.keys()).unwrap();
            assert_eq!(recs.into_iter().map(|(_, r)| r).collect::<Vec<_>>(), vec![record]);
        });
    }

    /// Board 12295: damaging a data part while keeping the footer intact must be rejected by both
    /// Fast WAL pre-upload (`put_large_extent`) and takeover recovery (`fence_and_recover`).
    #[test]
    fn corrupt_large_extent_data_part_rejected_on_preupload_and_takeover() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(17);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();

            let seq = w1.chain().next_sequence();
            let extent = ExtentId::new(cell.id, seq);
            let data = vec![0x42u8; 8192];
            let mut damaged =
                layout::own_extent(extent, &data, w1.keys().try_encrypting().unwrap());
            // Flip a byte inside the first data part while keeping the authenticated footer intact.
            damaged[0] ^= 0xff;
            assert!(
                extent_frame::footer(&damaged, &w1.keys().of(cell.id)).is_ok(),
                "footer itself must remain intact for this test"
            );

            // 1. Pre-upload rejects the damaged frame before creating it in the cold bucket.
            let old_key = w1.paths().extent(cell, w1.epoch(), 0, extent);
            let err = w1.put_large_extent(&old_key, damaged.clone()).await.unwrap_err();
            assert!(matches!(err, bucket_cell::Error::Corrupt(_)), "expected Corrupt, got {err:?}");
            assert!(bucket::get(&*cold, &old_key).await.unwrap().is_none());

            // 2. If the damaged frame is somehow already stored in the cold bucket and referenced
            //    by an active fast WAL segment, takeover MUST refuse it rather than republishing.
            bucket::overwrite(&*cold, &old_key, Bytes::from(damaged)).await.unwrap();
            let seg_hdr = WalHeader {
                key_generation: w1.keys().try_encrypting().unwrap().1.generation,
                cell,
                epoch: w1.epoch(),
                segment: 0,
                salt: Salt::random(),
            };
            let hdr_bytes = wire::encode_header(&seg_hdr);
            let seg_aead = wire::derive_aead(&seg_hdr, w1.keys()).unwrap();
            let rec = wire::encode_record(
                &hdr_bytes,
                &seg_aead,
                0,
                &WalRecord::Batch(vec![FastWalCommit {
                    epoch: 1,
                    tag: layout::tag(w1.epoch(), 1),
                    inline_extents: Vec::new(),
                    large_refs: vec![LargeRef {
                        sequence: seq,
                        logical_len: data.len() as u64,
                        bucket_segment: 0,
                    }],
                    frees: Vec::new(),
                    root: Some(b"damaged-large".to_vec()),
                    capacity: None,
                    next_sequence: seq + 1,
                    versions: Vec::new(),
                }]),
            )
            .unwrap();
            let mut seg_bytes = hdr_bytes.to_vec();
            seg_bytes.extend_from_slice(&rec);
            fast.append(&w1.paths().wal(cell, w1.epoch(), 0), 0, Bytes::from(seg_bytes))
                .await
                .unwrap();

            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let rec_err = fence_and_recover(&w2, &cold, &fast, &active1, target).await.unwrap_err();
            assert!(
                matches!(rec_err, Failure::Bucket(bucket_cell::Error::Corrupt(_))),
                "takeover must reject damaged own-extent part, got {rec_err:?}"
            );
            assert_eq!(w2.head().await.fast_wal.as_ref().unwrap().active, Some(active1));
        });
    }

    /// Board 12299: replacing an active WAL segment with a forged, swept (`CFTS`), or premature
    /// rolled (`CFTR`) tombstone must cause takeover to fail hard and preserve `head.fast_wal.active`.
    #[test]
    fn forged_or_premature_tombstone_refused_preserving_active_head() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(18);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();

            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let target = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let wal_key = w1.paths().wal(cell, w1.epoch(), 0);

            // 1. Forged 36-byte tombstone (bad MAC).
            let forged = vec![0xaa; TOMBSTONE_LEN];
            bucket::overwrite(&*fast, &wal_key, Bytes::from(forged)).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target.clone()).await.unwrap_err();
            assert!(matches!(err, Failure::Bucket(bucket_cell::Error::Corrupt(_))));
            assert_eq!(w2.head().await.fast_wal.as_ref().unwrap().active, Some(active1.clone()));

            // 2. Valid `CFTS` swept tombstone placed on an active WAL segment.
            let swept = wire::encode_tombstone(
                cell,
                w1.epoch(),
                0,
                w2.keys(),
                Tombstone::Swept { head_epoch: w2.epoch() },
            )
            .unwrap();
            bucket::overwrite(&*fast, &wal_key, Bytes::from(swept.to_vec())).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target.clone()).await.unwrap_err();
            assert!(matches!(err, Failure::Bucket(bucket_cell::Error::Corrupt(_))));
            assert_eq!(w2.head().await.fast_wal.as_ref().unwrap().active, Some(active1.clone()));

            // 3. Valid `CFTR` rolled tombstone claiming commit epoch 5 when cold head is at 0.
            let premature_rolled = wire::encode_tombstone(
                cell,
                w1.epoch(),
                0,
                w2.keys(),
                Tombstone::Rolled { max_commit_epoch: 5 },
            )
            .unwrap();
            bucket::overwrite(&*fast, &wal_key, Bytes::from(premature_rolled.to_vec()))
                .await
                .unwrap();
            let err = fence_and_recover(&w2, &cold, &fast, &active1, target).await.unwrap_err();
            assert!(matches!(err, Failure::Bucket(bucket_cell::Error::Corrupt(_))));
            assert_eq!(w2.head().await.fast_wal.as_ref().unwrap().active, Some(active1));
        });
    }

    /// Board 16016: when a strictly newer opener (`w3`) overtakes an in-flight takeover (`w2`)
    /// while `head.fast_wal.active` still points to `w1`, `w3` may legitimately write an
    /// `EmptyFence`, a `WalRecord::Fence`, or (after finishing recovery) a `Swept` tombstone
    /// stamped with `w3.epoch() > w2.epoch()`. `w2`'s `fence_and_recover` must return `Fenced`
    /// rather than misreporting `Corrupt`, while still rejecting impossible epochs `<= old_epoch`.
    #[test]
    fn fence_and_recover_returns_fenced_when_overtaken_by_newer_epoch() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(0x16016);
            lifecycle::create(cold.as_ref(), cell, 0).await.unwrap();

            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 =
                ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();

            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let w3 = Arc::new(Writer::open(cold.clone(), cell, 30, 3).await.unwrap());
            assert!(w1.epoch() < w2.epoch() && w2.epoch() < w3.epoch());

            let target2 = Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(ActiveWal {
                    epoch: w2.epoch(),
                    bucket: "memory:///fast".into(),
                    shared: None,
                }),
            });
            let wal_key = w1.paths().wal(cell, w1.epoch(), 0);

            // 1. Newer opener `w3` wrote `EmptyFence { by_epoch: w3.epoch() }` -> `w2` is Fenced.
            let newer_empty = wire::encode_tombstone(
                cell,
                w1.epoch(),
                0,
                w3.keys(),
                Tombstone::EmptyFence { by_epoch: w3.epoch() },
            )
            .unwrap();
            bucket::overwrite(&*fast, &wal_key, Bytes::from(newer_empty.to_vec())).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target2.clone()).await.unwrap_err();
            assert!(
                matches!(err, Failure::Bucket(bucket_cell::Error::Fenced)),
                "expected Fenced for newer EmptyFence, got {err:?}"
            );

            // 2. Impossible `EmptyFence { by_epoch: w1.epoch() }` (<= old_epoch) -> still Corrupt.
            let bad_empty = wire::encode_tombstone(
                cell,
                w1.epoch(),
                0,
                w2.keys(),
                Tombstone::EmptyFence { by_epoch: w1.epoch() },
            )
            .unwrap();
            bucket::overwrite(&*fast, &wal_key, Bytes::from(bad_empty.to_vec())).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target2.clone()).await.unwrap_err();
            assert!(
                matches!(err, Failure::Bucket(bucket_cell::Error::Corrupt(_))),
                "expected Corrupt for <= old_epoch EmptyFence, got {err:?}"
            );

            // 3. Newer opener `w3` finished recovery and swept `w1`'s segment -> `w2` is Fenced.
            let newer_swept = wire::encode_tombstone(
                cell,
                w1.epoch(),
                0,
                w3.keys(),
                Tombstone::Swept { head_epoch: w3.epoch() },
            )
            .unwrap();
            bucket::overwrite(&*fast, &wal_key, Bytes::from(newer_swept.to_vec())).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target2.clone()).await.unwrap_err();
            assert!(
                matches!(err, Failure::Bucket(bucket_cell::Error::Fenced)),
                "expected Fenced for newer Swept tombstone, got {err:?}"
            );

            // 4. Non-empty segment fenced by newer opener `w3` (`WalRecord::Fence`) -> Fenced.
            let (_, key_id) = w1.keys().try_encrypting().unwrap();
            let header = WalHeader {
                key_generation: key_id.generation,
                cell,
                epoch: w1.epoch(),
                segment: 0,
                salt: Salt::random(),
            };
            let header_bytes = wire::encode_header(&header);
            let fence_rec = wire::encode_fence(
                &header,
                &header_bytes,
                w3.keys(),
                header_bytes.len() as u64,
                w3.epoch(),
            )
            .unwrap();
            let mut seg_bytes = header_bytes.to_vec();
            seg_bytes.extend_from_slice(&fence_rec);
            bucket::overwrite(&*fast, &wal_key, Bytes::from(seg_bytes)).await.unwrap();
            let err =
                fence_and_recover(&w2, &cold, &fast, &active1, target2.clone()).await.unwrap_err();
            assert!(
                matches!(err, Failure::Bucket(bucket_cell::Error::Fenced)),
                "expected Fenced for newer WalRecord::Fence, got {err:?}"
            );

            // 5. Non-empty segment fenced with impossible epoch `<= old_epoch` -> Corrupt.
            let bad_fence_rec = wire::encode_fence(
                &header,
                &header_bytes,
                w2.keys(),
                header_bytes.len() as u64,
                w1.epoch(),
            )
            .unwrap();
            let mut bad_seg_bytes = header_bytes.to_vec();
            bad_seg_bytes.extend_from_slice(&bad_fence_rec);
            bucket::overwrite(&*fast, &wal_key, Bytes::from(bad_seg_bytes)).await.unwrap();
            let err = fence_and_recover(&w2, &cold, &fast, &active1, target2).await.unwrap_err();
            assert!(
                matches!(err, Failure::Bucket(bucket_cell::Error::Corrupt(_))),
                "expected Corrupt for <= old_epoch WalRecord::Fence, got {err:?}"
            );
        });
    }

    /// Board 12331: staging commits larger than the writer's upload `Budget` (with `requests: 1`)
    /// must never deadlock `put_large_extent` or cold uploads, while still reporting staged bytes
    /// to `HotBudget` and releasing them once flushed.
    #[test]
    fn small_upload_budget_never_deadlocks_fast_wal_staging() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let fast = memory_bucket();
            let cell = layout::test_cell(19);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let tiny_budget = bucket_cell::fetch::Budget::new(bucket_cell::fetch::Limits {
                requests: 1,
                bytes: 1,
            });
            let w1 = Arc::new(
                Writer::open(cold.clone(), cell, 10, 1)
                    .await
                    .unwrap()
                    .uploading_within(tiny_budget),
            );
            let hot_budget = HotBudget::new();
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new(
                "memory:///fast".into(),
                0,
                changed,
                Arc::new(|| {}),
                Some(hot_budget.clone()),
            );
            let seq = w1.chain().next_sequence();
            let e = ExtentId::new(cell.id, seq);
            let framed =
                layout::own_extent(e, &[0x21u8; 8192], w1.keys().try_encrypting().unwrap());
            let framed_len = framed.len() as u64;
            // Push two commits (exceeding requests=1 and bytes=1) BEFORE spawning the writer.
            sink.push(
                vec![
                    StagedCommit {
                        epoch: 1,
                        tag: layout::tag(w1.epoch(), 1),
                        inline_extents: Vec::new(),
                        large_extents: vec![StagedLargeExtent {
                            sequence: seq,
                            logical_len: 8192,
                            bucket_segment: 0,
                            data: StagedLargeData::Bytes(framed),
                        }],
                        frees: Vec::new(),
                        root: Some(b"r1".to_vec()),
                        capacity: None,
                        next_sequence: seq + 1,
                        versions: Vec::new(),
                    },
                    StagedCommit {
                        epoch: 2,
                        tag: layout::tag(w1.epoch(), 2),
                        inline_extents: vec![(ExtentId::new(cell.id, seq + 1), vec![0x33u8; 4096])],
                        large_extents: Vec::new(),
                        frees: Vec::new(),
                        root: Some(b"r2".to_vec()),
                        capacity: None,
                        next_sequence: seq + 2,
                        versions: Vec::new(),
                    },
                ],
                2,
            );
            assert!(
                hot_budget.bytes() >= framed_len + 4096,
                "staged bytes ({}) must be counted in HotBudget",
                hot_budget.bytes()
            );

            let writer_task = tokio::spawn(
                FastWalWriter::new(
                    w1.clone(),
                    fast.clone(),
                    sink.clone(),
                    DEFAULT_MAX_WRITER_APPENDS,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                )
                .run(),
            );
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.durable() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("fast WAL staging must not deadlock under a tiny upload Budget");
            sink.stop();
            let _ = writer_task.await;
            assert_eq!(
                hot_budget.bytes(),
                0,
                "HotBudget must release all staged bytes after flush"
            );
        });
    }

    /// A fast bucket wrapper whose `append` can be toggled to return `Unavailable`.
    struct SwitchableBucket {
        inner: Arc<ObjectBucket>,
        unavailable: Arc<AtomicBool>,
        lose_next_append_reply: Arc<AtomicBool>,
    }

    impl Bucket for SwitchableBucket {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<bucket::Object, bucket::Error>> + Send {
            self.inner.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: bucket::ByteRange,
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
            mode: bucket::PutMode,
        ) -> impl Future<Output = Result<bucket::Version, bucket::Error>> + Send {
            self.inner.put(key, bytes, mode)
        }

        async fn append(&self, key: &str, offset: u64, bytes: Bytes) -> Result<u64, bucket::Error> {
            if self.lose_next_append_reply.swap(false, Ordering::AcqRel) {
                let _ = self.inner.append(key, offset, bytes).await?;
                return Err(bucket::Error::Unavailable);
            }
            if self.unavailable.load(Ordering::Acquire) {
                return Err(bucket::Error::Unavailable);
            }
            self.inner.append(key, offset, bytes).await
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

    /// When the fast bucket becomes `Unavailable` right as a segment must roll, `FastWalWriter`
    /// stays stuck retrying `append_record(&WalRecord::Rolled)` because line 1416 skips the
    /// `head_acked >= last_epoch` exit for `WalRecord::Rolled`. Meanwhile, in degraded mode, cold
    /// uploads continue acknowledging commits via `FastWalSink::head_acknowledged`, which never
    /// drains `state.queue`, causing unbounded RAM and `HotBudget` growth for every subsequent commit.
    #[test]
    fn roll_blocked_during_outage_must_not_grow_sink_queue_unboundedly() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let inner_fast = memory_bucket();
            let unavailable = Arc::new(AtomicBool::new(false));
            let fast = Arc::new(SwitchableBucket {
                inner: inner_fast,
                unavailable: unavailable.clone(),
                lose_next_append_reply: Arc::new(AtomicBool::new(false)),
            });
            let cell = layout::test_cell(20);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let hot_budget = HotBudget::new();
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new(
                "memory:///fast".into(),
                0,
                changed,
                Arc::new(|| {}),
                Some(hot_budget.clone()),
            );

            // `max_writer_appends = 1` so commit 1 fills segment 0 and commit 2 triggers a roll.
            let writer_task = tokio::spawn(
                FastWalWriter::new(
                    w1.clone(),
                    fast,
                    sink.clone(),
                    1,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                )
                .run(),
            );

            let base_seq = w1.chain().next_sequence();
            let make_commit = |epoch: u64, payload_len: usize| {
                let seq = base_seq + epoch - 1;
                StagedCommit {
                    epoch,
                    tag: layout::tag(w1.epoch(), epoch),
                    inline_extents: vec![(ExtentId::new(cell.id, seq), vec![0x55u8; payload_len])],
                    large_extents: Vec::new(),
                    frees: Vec::new(),
                    root: Some(format!("root-{epoch}").into_bytes()),
                    capacity: None,
                    next_sequence: seq + 1,
                    versions: Vec::new(),
                }
            };

            // Commit 1 lands in segment 0, saturating `max_writer_appends`.
            sink.push(vec![make_commit(1, 4096)], 1);
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.durable() < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("commit 1 should land in fast WAL");
            sink.head_acknowledged(1);

            // Start a fast-bucket outage and push commit 2 (trapping writer in `roll_current_segment`).
            unavailable.store(true, Ordering::Release);
            sink.push(vec![make_commit(2, 64 * 1024)], 2);
            tokio::time::sleep(Duration::from_millis(50)).await;
            sink.head_acknowledged(2);

            // Degraded mode: cold uploader keeps acknowledging commits 3..=20.
            for epoch in 3..=20 {
                sink.push(vec![make_commit(epoch, 64 * 1024)], epoch);
                sink.head_acknowledged(epoch);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;

            let queued = sink.state.lock().unwrap().queue.len();
            let held_bytes = hot_budget.bytes();

            sink.stop();
            let _ = tokio::time::timeout(Duration::from_secs(5), writer_task).await;

            assert_eq!(
                (queued, held_bytes),
                (0, 0),
                "cold-acknowledged commits must be drained from FastWalSink queue and HotBudget \
                 during fast-bucket outage, observed queued={queued}, held_bytes={held_bytes}"
            );
        });
    }

    /// Review 318 #1837: if a `WalRecord::Rolled` append lands on the fast bucket while its reply
    /// is lost (`Unavailable`), and cold-head acknowledgement then abandons the roll attempt, a
    /// subsequent commit after the fast bucket recovers must reconcile our own landed `Rolled`
    /// marker via `pending_roll_seq` instead of falsely fencing the writer.
    #[test]
    fn lost_reply_on_abandoned_roll_reconciles_without_fencing() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = memory_bucket();
            let inner_fast = memory_bucket();
            let unavailable = Arc::new(AtomicBool::new(false));
            let lose_next_append_reply = Arc::new(AtomicBool::new(false));
            let fast = Arc::new(SwitchableBucket {
                inner: inner_fast,
                unavailable: unavailable.clone(),
                lose_next_append_reply: lose_next_append_reply.clone(),
            });
            let cell = layout::test_cell(21);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let changed = Arc::new(Event::new());
            let sink = FastWalSink::new("memory:///fast".into(), 0, changed, Arc::new(|| {}), None);

            let writer_task = tokio::spawn(
                FastWalWriter::new(
                    w1.clone(),
                    fast,
                    sink.clone(),
                    1,
                    DEFAULT_MAX_SEGMENT_BYTES,
                    tokio_clock(),
                )
                .run(),
            );

            let base_seq = w1.chain().next_sequence();
            let make_commit = |epoch: u64| {
                let seq = base_seq + epoch - 1;
                StagedCommit {
                    epoch,
                    tag: layout::tag(w1.epoch(), epoch),
                    inline_extents: vec![(ExtentId::new(cell.id, seq), vec![0x33u8; 4096])],
                    large_extents: Vec::new(),
                    frees: Vec::new(),
                    root: Some(format!("root-{epoch}").into_bytes()),
                    capacity: None,
                    next_sequence: seq + 1,
                    versions: Vec::new(),
                }
            };

            // Commit 1 lands in segment 0 (`max_writer_appends = 1`).
            sink.push(vec![make_commit(1)], 1);
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.durable() < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("commit 1 should land in fast WAL");
            sink.head_acknowledged(1);

            // Next append (`WalRecord::Rolled` for segment 0) lands in `inner_fast` but returns
            // `Unavailable`, and subsequent retries stay `Unavailable` until cold ack abandons it.
            unavailable.store(true, Ordering::Release);
            lose_next_append_reply.store(true, Ordering::Release);
            sink.push(vec![make_commit(2)], 2);
            tokio::time::timeout(Duration::from_secs(5), async {
                while lose_next_append_reply.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("roll append should have landed with lost reply");
            sink.head_acknowledged(2);
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Fast bucket recovers; commit 3 must reconcile the landed `Rolled` marker and land
            // cleanly in segment 1 without fencing the writer.
            unavailable.store(false, Ordering::Release);
            sink.push(vec![make_commit(3)], 3);
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.durable() < 3 && sink.failed().is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("commit 3 should land after recovery");

            let failed = sink.failed();
            let durable = sink.durable();
            sink.stop();
            let _ = tokio::time::timeout(Duration::from_secs(5), writer_task).await;

            assert!(
                failed.is_none() && durable >= 3,
                "lost reply on abandoned roll must reconcile without fencing: failed={failed:?}, \
                 durable={durable}"
            );
        });
    }

    /// Board 12297: frozen golden corpus for the `fast wal` format family (`formats/fast-wal/`).
    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<FastWalFormat>(env!("CARGO_MANIFEST_DIR"));
    }

    struct FastWalFormat;

    const GOLDEN_CELL: CellId = CellId { tenant: 0x2f, id: (3 << 48) | 7 };
    const GOLDEN_EPOCH: u64 = 2;
    const GOLDEN_SEG: u64 = 0;
    const GOLDEN_SALT: Salt = Salt([0x11; 32]);

    fn golden_ring() -> Arc<Ring> {
        bucket_cell::testing::ring([GOLDEN_CELL])
    }

    /// The shared stream segment the corpus's cases of v2 and v3 are of.
    fn golden_shared_header() -> crate::fast_wal_shared::SharedWalHeader {
        crate::fast_wal_shared::SharedWalHeader {
            host_incarnation: 0x42,
            stream_epoch: 1,
            segment: GOLDEN_SEG,
        }
    }

    /// The stream key K of the corpus's v3 cases: fixed, as every case's key is.
    fn golden_stream_key() -> crate::fast_wal_shared::v3::StreamKey {
        crate::fast_wal_shared::v3::StreamKey::of(extent_keys::Secret::from_bytes(&[0x3c; 32]))
    }

    fn golden_header() -> WalHeader {
        WalHeader {
            key_generation: 1,
            cell: GOLDEN_CELL,
            epoch: GOLDEN_EPOCH,
            segment: GOLDEN_SEG,
            salt: GOLDEN_SALT,
        }
    }

    fn golden_batch() -> WalRecord {
        WalRecord::Batch(vec![FastWalCommit {
            epoch: 1,
            tag: layout::tag(GOLDEN_EPOCH, 1),
            inline_extents: vec![(ExtentId::new(GOLDEN_CELL.id, 5), b"hello-wal".to_vec())],
            large_refs: vec![LargeRef { sequence: 6, logical_len: 262_144, bucket_segment: 0 }],
            frees: vec![ExtentId::new(GOLDEN_CELL.id, 1)],
            root: Some(b"root-v1".to_vec()),
            capacity: Some(1 << 30),
            next_sequence: 7,
            versions: vec![NewVersion { id: 0xbe, keep_last: Some(2) }],
        }])
    }

    impl formats::golden::Family for FastWalFormat {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let ring = golden_ring();
            let header = golden_header();
            let header_bytes = wire::encode_header(&header);
            let aead = wire::derive_aead(&header, &ring).unwrap();
            let rec_batch = wire::encode_record(&header_bytes, &aead, 0, &golden_batch()).unwrap();
            let rec_rolled =
                wire::encode_record(&header_bytes, &aead, 1, &WalRecord::Rolled).unwrap();
            let fence_off = (HEADER_LEN + rec_batch.len()) as u64;
            let rec_fence =
                wire::encode_fence(&header, &header_bytes, &ring, fence_off, GOLDEN_EPOCH + 1)
                    .unwrap();

            let mut seg_rolled = header_bytes.to_vec();
            seg_rolled.extend_from_slice(&rec_batch);
            seg_rolled.extend_from_slice(&rec_rolled);

            let mut seg_fenced = header_bytes.to_vec();
            seg_fenced.extend_from_slice(&rec_batch);
            seg_fenced.extend_from_slice(&rec_fence);

            let tomb_empty = wire::encode_tombstone(
                GOLDEN_CELL,
                GOLDEN_EPOCH,
                GOLDEN_SEG,
                &ring,
                Tombstone::EmptyFence { by_epoch: GOLDEN_EPOCH + 1 },
            )
            .unwrap()
            .to_vec();
            let tomb_rolled = wire::encode_tombstone(
                GOLDEN_CELL,
                GOLDEN_EPOCH,
                GOLDEN_SEG,
                &ring,
                Tombstone::Rolled { max_commit_epoch: 1 },
            )
            .unwrap()
            .to_vec();
            let tomb_swept = wire::encode_tombstone(
                GOLDEN_CELL,
                GOLDEN_EPOCH,
                GOLDEN_SEG,
                &ring,
                Tombstone::Swept { head_epoch: GOLDEN_EPOCH + 1 },
            )
            .unwrap()
            .to_vec();

            // v2 host-shared multi-cell fast WAL cases.
            use crate::fast_wal_shared::{SharedTombstone, wire as swire};
            let shdr = golden_shared_header();
            let shdr_bytes = swire::encode_shared_header(&shdr).to_vec();
            let batch_commits = match golden_batch() {
                WalRecord::Batch(c) => c,
                _ => unreachable!(),
            };
            let sbatch = swire::encode_shared_batch(
                &shdr,
                0,
                &[crate::fast_wal_shared::SharedBatchInput {
                    cell: GOLDEN_CELL,
                    cell_epoch: GOLDEN_EPOCH,
                    keys: &ring,
                    salt: GOLDEN_SALT,
                    commits: &batch_commits,
                }],
            )
            .unwrap();
            let srolled = swire::encode_shared_rolled(&shdr).unwrap();
            let mut sseg_rolled = sbatch.clone();
            sseg_rolled.extend_from_slice(&srolled);

            let sfence_off = sbatch.len() as u64;
            let sfence =
                swire::encode_shared_fence(&shdr, sfence_off, GOLDEN_CELL, GOLDEN_EPOCH + 1, &ring)
                    .unwrap();
            let mut sseg_fenced = sbatch;
            sseg_fenced.extend_from_slice(&sfence);

            let stomb_empty = swire::encode_shared_tombstone(SharedTombstone::EmptyFence {
                host_incarnation: shdr.host_incarnation,
                by_epoch: GOLDEN_EPOCH + 1,
            })
            .to_vec();
            let stomb_rolled = swire::encode_shared_tombstone(SharedTombstone::Rolled {
                host_incarnation: shdr.host_incarnation,
                segment: GOLDEN_SEG,
            })
            .to_vec();

            // v3 host-shared streams, every record authenticated under the stream's key (doc-33,
            // board 16189).
            use crate::fast_wal_shared::v3;
            let skey = golden_stream_key();
            let v3_header = v3::encode_header(&shdr, &skey).to_vec();
            let v3_batch = v3::encode_batch(
                &shdr,
                0,
                &[crate::fast_wal_shared::SharedBatchInput {
                    cell: GOLDEN_CELL,
                    cell_epoch: GOLDEN_EPOCH,
                    keys: &ring,
                    salt: GOLDEN_SALT,
                    commits: &batch_commits,
                }],
                &skey,
            )
            .unwrap();
            let v3_end = v3_batch.len() as u64;
            let mut v3_rolled = v3_batch.clone();
            v3_rolled.extend_from_slice(&v3::encode_rolled(&shdr, v3_end, &skey).unwrap());
            let mut v3_fenced = v3_batch;
            v3_fenced.extend_from_slice(&v3::encode_fence(
                &shdr,
                v3_end,
                GOLDEN_CELL,
                GOLDEN_EPOCH + 1,
                &skey,
            ));
            let v3_empty_fence = v3::encode_tombstone(
                SharedTombstone::EmptyFence {
                    host_incarnation: shdr.host_incarnation,
                    by_epoch: GOLDEN_EPOCH + 1,
                },
                shdr.stream_epoch,
                GOLDEN_SEG,
                &skey,
            )
            .to_vec();
            let v3_rolled_tomb = v3::encode_tombstone(
                SharedTombstone::Rolled {
                    host_incarnation: shdr.host_incarnation,
                    segment: GOLDEN_SEG,
                },
                shdr.stream_epoch,
                GOLDEN_SEG,
                &skey,
            )
            .to_vec();

            vec![
                ("header", header_bytes.to_vec()),
                ("segment-batch-rolled", seg_rolled),
                ("segment-batch-fence", seg_fenced),
                ("tombstone-empty-fence", tomb_empty),
                ("tombstone-rolled", tomb_rolled),
                ("tombstone-swept", tomb_swept),
                ("shared-header", shdr_bytes),
                ("shared-segment-batch-rolled", sseg_rolled),
                ("shared-segment-batch-fence", sseg_fenced),
                ("shared-tombstone-empty-fence", stomb_empty),
                ("shared-tombstone-rolled", stomb_rolled),
                ("shared-v3-header", v3_header),
                ("shared-v3-segment-batch-rolled", v3_rolled),
                ("shared-v3-segment-batch-fence", v3_fenced),
                ("shared-v3-tombstone-empty-fence", v3_empty_fence),
                ("shared-v3-tombstone-rolled", v3_rolled_tomb),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            match version {
                1..=3 => Self::read_as(case, bytes),
                _ => Err(format!("no decoder of version {version}")),
            }
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_as(case, bytes).map(drop)
        }

        fn fingerprint(version: u32) -> Option<String> {
            match version {
                1..=3 => Some(
                    [
                        format!("WalRecord = {}", WalRecord::fingerprint()),
                        format!("FastWalCommit = {}", FastWalCommit::fingerprint()),
                        format!("LargeRef = {}", LargeRef::fingerprint()),
                    ]
                    .join("\n")
                        + "\n",
                ),
                _ => None,
            }
        }
    }

    impl FastWalFormat {
        fn read_as(case: &str, bytes: &[u8]) -> Result<String, String> {
            let ring = golden_ring();
            let fmt = |res: Result<String, bucket_cell::Error>| res.map_err(|e| e.to_string());
            use crate::fast_wal_shared::{v3, wire as swire};
            match case {
                "header" => fmt(wire::decode_header(bytes, GOLDEN_CELL, GOLDEN_EPOCH, GOLDEN_SEG)
                    .map(|(h, _)| format!("{h:#?}"))),
                "segment-batch-rolled" | "segment-batch-fence" => {
                    fmt(wire::decode_segment(bytes, GOLDEN_CELL, GOLDEN_EPOCH, GOLDEN_SEG, &ring)
                        .map(|(h, _, recs)| format!("{h:#?}\n{recs:#?}")))
                }
                "tombstone-empty-fence" | "tombstone-rolled" | "tombstone-swept" => {
                    fmt(wire::decode_tombstone(bytes, GOLDEN_CELL, GOLDEN_EPOCH, GOLDEN_SEG, &ring)
                        .map(|t| format!("{t:#?}")))
                }
                "shared-header" => fmt(swire::decode_shared_header(bytes, 0x42, 1, GOLDEN_SEG)
                    .map(|h| format!("{h:#?}"))),
                "shared-segment-batch-rolled" | "shared-segment-batch-fence" => {
                    fmt(swire::decode_shared_segment(
                        bytes,
                        0x42,
                        1,
                        GOLDEN_SEG,
                        GOLDEN_CELL,
                        GOLDEN_EPOCH,
                        &ring,
                    )
                    .map(|d| format!("{d:#?}")))
                }
                "shared-tombstone-empty-fence" | "shared-tombstone-rolled" => {
                    fmt(swire::decode_shared_tombstone(bytes, 0x42, GOLDEN_SEG)
                        .map(|t| format!("{t:#?}")))
                }
                "shared-v3-header" => {
                    fmt(v3::decode_header(bytes, &golden_shared_header(), &golden_stream_key())
                        .map(|h| format!("{h:#?}")))
                }
                "shared-v3-segment-batch-rolled" | "shared-v3-segment-batch-fence" => {
                    fmt(v3::decode_segment(
                        bytes,
                        &golden_shared_header(),
                        (GOLDEN_CELL, GOLDEN_EPOCH),
                        &ring,
                        &golden_stream_key(),
                    )
                    .map(|d| format!("{d:#?}")))
                }
                "shared-v3-tombstone-empty-fence" | "shared-v3-tombstone-rolled" => {
                    fmt(v3::decode_tombstone(bytes, &golden_shared_header(), &golden_stream_key())
                        .map(|t| format!("{t:#?}")))
                }
                _ => Err(format!("no case {case}")),
            }
        }
    }

    /// Board 15127 (review 241 #1239, review 243 #1281): real `fence_and_recover` on a storage-1
    /// cold bucket must frame recovered cold segments with bucket layout version 35 (readable by
    /// v35 builds).
    #[test]
    fn fast_wal_recovery_respects_storage_v1_ratchet() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let v1_ratchet = Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: 1,
                    removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                })
                .unwrap(),
            );
            let cold = Arc::new(
                ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
                    .with_ratchet(v1_ratchet),
            );
            let fast = memory_bucket();
            let cell = layout::test_cell(21);
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let active1 = ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal {
                fsync: Fsync::FastWal,
                active: Some(active1.clone()),
            }))
            .await
            .unwrap();
            let sink = FastWalSink::new(
                "memory:///fast".into(),
                0,
                Arc::new(Event::new()),
                Arc::new(|| {}),
                None,
            );
            let mut writer = FastWalWriter::new(
                w1.clone(),
                fast.clone(),
                sink,
                64,
                DEFAULT_MAX_SEGMENT_BYTES,
                tokio_clock(),
            );
            writer.open = Some(OpenSegment::new(cell, w1.epoch(), 0, w1.keys()).unwrap());
            let mut seq = w1.chain().next_sequence();
            let mut epoch = 1u64;
            // 1. Trigger size rollover (`builder_bytes + inline_bytes > RECOVERY_SEGMENT_BYTES`):
            //    33 x 1 MiB zeroed commits compress to a few KiB in the WAL while exceeding 32 MiB
            //    uncompressed, forcing the mid-loop `builder.close().frame_as(...)` flush (seg 0).
            let one_mib = vec![0u8; 1 << 20];
            for _ in 0..33 {
                let batch = WalRecord::Batch(vec![FastWalCommit {
                    epoch,
                    tag: layout::tag(w1.epoch(), epoch),
                    inline_extents: vec![(ExtentId::new(cell.id, seq), one_mib.clone())],
                    large_refs: Vec::new(),
                    frees: Vec::new(),
                    root: None,
                    capacity: Some(64 << 20),
                    next_sequence: seq + 1,
                    versions: Vec::new(),
                }]);
                assert!(writer.append_record(&batch, epoch).await.unwrap());
                seq += 1;
                epoch += 1;
            }
            // 2. Trigger the version-cut branch (`close_with_versions().frame_as(...)`, seg 1).
            let cut_batch = WalRecord::Batch(vec![FastWalCommit {
                epoch,
                tag: layout::tag(w1.epoch(), epoch),
                inline_extents: vec![(ExtentId::new(cell.id, seq), b"v1-cut".to_vec())],
                large_refs: Vec::new(),
                frees: Vec::new(),
                root: Some(b"root-cut".to_vec()),
                capacity: Some(64 << 20),
                next_sequence: seq + 1,
                versions: vec![layout::NewVersion { id: 1, keep_last: None }],
            }]);
            assert!(writer.append_record(&cut_batch, epoch).await.unwrap());
            seq += 1;
            epoch += 1;
            // 3. Trigger the final flush branch (`builder.close().frame_as(...)`, seg 2).
            let tail_batch = WalRecord::Batch(vec![FastWalCommit {
                epoch,
                tag: layout::tag(w1.epoch(), epoch),
                inline_extents: vec![(ExtentId::new(cell.id, seq), b"v1-tail".to_vec())],
                large_refs: Vec::new(),
                frees: Vec::new(),
                root: Some(b"root-v1".to_vec()),
                capacity: Some(64 << 20),
                next_sequence: seq + 1,
                versions: Vec::new(),
            }]);
            assert!(writer.append_record(&tail_batch, epoch).await.unwrap());

            let w2 = Arc::new(Writer::open(cold.clone(), cell, 20, 2).await.unwrap());
            let active2 = ActiveWal { epoch: w2.epoch(), bucket: "memory:///fast".into(), shared: None };
            let target = Some(FastWal { fsync: Fsync::FastWal, active: Some(active2) });
            let recovered = fence_and_recover(&w2, &cold, &fast, &active1, target).await.unwrap();
            assert_eq!(recovered, 35);

            let head = w2.head().await;
            assert_eq!(head.format, layout::FORMAT_STORAGE_V1, "head must stay v35 at storage 1");
            assert_eq!(
                head.end, 3,
                "recovery must emit 3 segments covering rollover, version-cut, and final flush (#1327)"
            );
            for seg_num in 0..head.end {
                let seg_key = w2.paths().segment(cell, seg_num, w2.epoch());
                let seg_obj = bucket::get(&*cold, &seg_key).await.unwrap().unwrap();
                let footer_raw =
                    extent_frame::footer(&seg_obj.bytes, &w2.keys().of(cell.id)).unwrap();
                let footer_ver: u32 = layout::decode(&footer_raw[..4]).unwrap();
                assert_eq!(
                    footer_ver,
                    layout::FORMAT_STORAGE_V1,
                    "Fast WAL recovery segment {seg_num} footer must be v35 at storage 1 (#1239, #1327)"
                );
            }
        });
    }

    /// Board 14444: `LocalCell::stage_fast_wal` must NOT read large own-extents under the flush
    /// lock or hold their bytes in `FastWalSink`/`HotBudget`; instead `FastWalWriter` reads them
    /// lazily under `Writer::budget` when uploading the batch, and skips reading if the cold head
    /// already acknowledged the segment.
    #[test]
    fn deferred_large_extents_read_lazily_under_upload_budget_not_flush_lock() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let fast = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = CellId { tenant: 0, id: 144441 };
            let blocker_cell = CellId { tenant: 0, id: 144442 };
            lifecycle::create(&*cold, cell, 1).await.unwrap();
            lifecycle::create(&*cold, blocker_cell, 1).await.unwrap();

            // Tight upload budget: 1 request at a time, 16 KiB max bytes so a held upload on
            // `blocker_cell` blocks reading the deferred large extent until the budget has room.
            let upload_budget = bucket_cell::fetch::Budget::new(bucket_cell::fetch::Limits {
                requests: 1,
                bytes: 16 * 1024,
            });
            let w1 = Arc::new(
                Writer::open(cold.clone(), cell, 10, 1)
                    .await
                    .unwrap()
                    .uploading_within(upload_budget.clone()),
            );
            let w_blocker = Arc::new(
                Writer::open(cold.clone(), blocker_cell, 10, 1)
                    .await
                    .unwrap()
                    .uploading_within(upload_budget.clone()),
            );
            let active = ActiveWal { epoch: w1.epoch(), bucket: "memory:///fast".into(), shared: None };
            w1.activate_fast_wal(Some(FastWal { fsync: Fsync::FastWal, active: Some(active) }))
                .await
                .unwrap();

            let seq = w1.chain().next_sequence();
            let extent = ExtentId::new(cell.id, seq);
            let framed =
                layout::own_extent(extent, &[0x5Au8; 8192], w1.keys().try_encrypting().unwrap());
            let framed_len = framed.len() as u64;

            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let reads_for_body = reads.clone();
            let framed_for_body = framed.clone();
            let body = bucket_cell::writer::Body::new(framed_len, move || {
                reads_for_body.fetch_add(1, Ordering::AcqRel);
                Ok(framed_for_body.clone())
            });

            let hot_budget = crate::hot_budget::HotBudget::new();
            let changed = Arc::new(event_listener::Event::new());
            let sink = FastWalSink::new(
                "memory:///fast".into(),
                0,
                changed,
                Arc::new(|| {}),
                Some(hot_budget.clone()),
            );

            sink.push(
                vec![StagedCommit {
                    epoch: 1,
                    tag: layout::tag(w1.epoch(), 1),
                    inline_extents: Vec::new(),
                    large_extents: vec![StagedLargeExtent {
                        sequence: seq,
                        logical_len: 8192,
                        bucket_segment: 0,
                        data: StagedLargeData::Deferred(body),
                    }],
                    frees: Vec::new(),
                    root: Some(b"r-lazy".to_vec()),
                    capacity: None,
                    next_sequence: seq + 1,
                    versions: Vec::new(),
                }],
                1,
            );

            // Staging a deferred large extent must NOT read it and must NOT charge its framed
            // bytes to `HotBudget`.
            assert_eq!(reads.load(Ordering::Acquire), 0, "staging must not read large extent");
            assert!(
                hot_budget.bytes() < framed_len,
                "deferred large extent bytes must not be held in HotBudget (held={}, framed={framed_len})",
                hot_budget.bytes()
            );

            // Occupy the single upload-budget slot with another writer's in-flight upload so
            // `FastWalWriter` must wait for room before calling `body.read()`.
            let blocker_seq = w_blocker.chain().next_sequence();
            let blocker_ext = ExtentId::new(blocker_cell.id, blocker_seq);
            let blocker_framed = layout::own_extent(
                blocker_ext,
                &[0x11u8; 4096],
                w_blocker.keys().try_encrypting().unwrap(),
            );
            let blocker_key = w_blocker.paths().extent(blocker_cell, w_blocker.epoch(), 0, blocker_ext);
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let release_rx = std::sync::Mutex::new(release_rx);
            let blocker_body =
                bucket_cell::writer::Body::new(blocker_framed.len() as u64, move || {
                    crate::upload::blocking(|| {
                        let _ = entered_tx.send(());
                        let _ = release_rx.lock().unwrap().recv();
                        Ok(blocker_framed.clone())
                    })
                });
            let blocker_task = tokio::spawn(async move {
                w_blocker.put_large_extent_for_segment(&blocker_key, 0, blocker_body).await.unwrap();
            });
            entered_rx.recv_timeout(Duration::from_secs(5)).expect("blocker acquired upload budget");

            let writer = FastWalWriter::new(
                w1.clone(),
                fast.clone(),
                sink.clone(),
                DEFAULT_MAX_WRITER_APPENDS,
                DEFAULT_MAX_SEGMENT_BYTES,
                tokio_clock(),
            );
            let task = tokio::spawn(writer.run());

            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                reads.load(Ordering::Acquire),
                0,
                "FastWalWriter must wait for upload budget room before reading deferred extent"
            );

            // Release the upload budget slot: now the writer reads and uploads the extent once.
            let _ = release_tx.send(());
            blocker_task.await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.durable() < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("fast WAL commit should become durable once upload budget frees up");

            assert_eq!(reads.load(Ordering::Acquire), 1, "deferred extent should be read once");
            let own_key = w1.paths().extent(cell, w1.epoch(), 0, extent);
            assert!(bucket::head(&*cold, &own_key).await.unwrap().is_some());

            sink.stop();
            task.await.unwrap();
        });
    }

    /// Review 487 #3078: once the cold writer has uploaded and acknowledged segment 0 (retiring
    /// its own-extent key from `preuploaded_own` and allowing local unlink), a racing deferred
    /// Fast WAL large-extent upload for segment 0 must skip reading the gone local file without
    /// returning `ENOENT` or stopping the writer, and later uploads for segment 1 must succeed.
    #[test]
    fn deferred_large_extent_skips_read_after_cold_acknowledgement_and_unlink() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let cold = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = CellId { tenant: 0, id: 144443 };
            lifecycle::create(&*cold, cell, 1).await.unwrap();

            let w1 = Arc::new(Writer::open(cold.clone(), cell, 10, 1).await.unwrap());
            let mut chain = w1.chain();
            let seq0 = chain.next_sequence();
            let ext0 = ExtentId::new(cell.id, seq0);
            let encrypting = w1.keys().try_encrypting().unwrap();
            let framed0 = layout::own_extent(ext0, &[0x33u8; 8192], encrypting.clone());

            let mut builder = SegmentBuilder::default();
            builder.commit(Commit {
                tag: layout::tag(w1.epoch(), 1),
                extents: Vec::new(),
                own: Vec::new(),
                own_preframed: vec![(seq0, 8192, framed0)],
                frees: Vec::new(),
                root: Some(b"r-cold-0".to_vec()),
                capacity: None,
                next_sequence: seq0 + 1,
            });
            let objects = builder.close(&mut chain).frame_as(&encrypting, w1.framing());
            let seg0 = w1.add_segment(objects).unwrap();
            assert_eq!(seg0, 0);
            w1.upload(seg0).await.unwrap();
            assert_eq!(w1.acknowledge().await.unwrap(), Some(0));

            // Segment 0 is now acknowledged (`state.through == Some(0)`) and its key has been
            // removed from `preuploaded_own`, matching the window where `LocalCell` unlinks the
            // local own-extent file. A late deferred Fast WAL upload for segment 0 must skip
            // calling `body.read()` altogether instead of hitting `ENOENT` and poisoning `w1`.
            let own_key0 = w1.paths().extent(cell, w1.epoch(), seg0, ext0);
            let reads0 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let reads0_body = reads0.clone();
            let unlinked_body = bucket_cell::writer::Body::new(8192, move || {
                reads0_body.fetch_add(1, Ordering::AcqRel);
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            });
            w1.put_large_extent_for_segment(&own_key0, seg0, unlinked_body)
                .await
                .expect("acknowledged segment's deferred upload must skip unlinked local file");
            assert_eq!(reads0.load(Ordering::Acquire), 0, "must not read retired local file");
            assert!(
                w1.stopped().is_none(),
                "writer must remain healthy after skipping retired seg"
            );

            // Subsequent deferred uploads for unacknowledged segment 1 still work normally.
            let seq1 = seq0 + 1;
            let ext1 = ExtentId::new(cell.id, seq1);
            let framed1 = layout::own_extent(ext1, &[0x77u8; 8192], encrypting);
            let own_key1 = w1.paths().extent(cell, w1.epoch(), seg0 + 1, ext1);
            let reads1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let reads1_body = reads1.clone();
            let framed1_body = framed1.clone();
            let live_body = bucket_cell::writer::Body::new(framed1.len() as u64, move || {
                reads1_body.fetch_add(1, Ordering::AcqRel);
                Ok(framed1_body.clone())
            });
            w1.put_large_extent_for_segment(&own_key1, seg0 + 1, live_body)
                .await
                .expect("subsequent segment 1 upload must succeed");
            assert_eq!(reads1.load(Ordering::Acquire), 1);
            assert!(bucket::head(&*cold, &own_key1).await.unwrap().is_some());
        });
    }

    /// Rule `trusted_cleanup` (doc-33): no superseded fast WAL is swept while a take of the cell
    /// is mid-way, the record's epoch past the newest state's. Without it, the sweep goes by a
    /// taking that a later claim superseded, whose state may yet be the newest.
    #[tokio::test]
    async fn sweeps_wait_out_takes_mid_way() {
        async fn swept(rules: bucket_cell::Rules) -> usize {
            bucket_cell::set_rules(rules);
            let (cold, fast) = (memory_bucket(), memory_bucket());
            let cell = layout::test_cell(5);
            lifecycle::create(&*cold, cell, 0).await.unwrap();
            let _w1 = Writer::open(cold.clone(), cell, 10, 0).await.unwrap();
            let w2 = Writer::open(cold.clone(), cell, 20, 0).await.unwrap();
            let superseded = bucket_cell::testing::paths().wal(cell, 1, 0);
            let body = Bytes::from(vec![7u8; 4 * TOMBSTONE_LEN]);
            fast.put(&superseded, body, bucket::PutMode::Create).await.unwrap();
            // A later claim, its taker yet to open: a take mid-way.
            let read = bucket_cell::head::read(&*cold, cell).await.unwrap();
            let taking = bucket_cell::head::Taking { holder: 30, ..Default::default() };
            bucket_cell::head::take(&*cold, cell, read, &taking).await.unwrap();
            let swept = sweep_superseded(&fast, &*cold, cell, 2, Some(2), w2.keys()).await;
            bucket_cell::set_rules(bucket_cell::Rules::ALL);
            swept.unwrap()
        }
        assert_eq!(swept(bucket_cell::Rules::ALL).await, 0);
        let untrusting = bucket_cell::Rules { trusted_cleanup: false, ..bucket_cell::Rules::ALL };
        assert_eq!(swept(untrusting).await, 1);
    }

    /// Board 16487: a fast WAL cell's directory is a cache (doc-29, Hotbed review 118), which its
    /// flushes sync nothing of. Crashed at each step of a random workload, what the crash keeps of
    /// the writes since their files' last syncs torn or garbage at times (`crash_corrupting`), it
    /// opens again, to exactly what one of its commits began with: never refused, as one whose
    /// framed file a crash tore under its segment's name, its raw file and log gone, was ("a
    /// framed file of another build"), nor holding a segment's commits past one it lost. Its
    /// framings run on the test's thread ([`crate::MemDir::serial`]), so each crash, a function of
    /// its seed, lands between the steps of the cell's I/O the workload's step made.
    /// Its first round to fail without each half of the fix: a framed file renamed unsynced and
    /// torn, its raw file gone (`segments::make_durable`), and a segment kept going on with a
    /// commit whose ending segment went (`wal::recover`).
    #[tokio::test(flavor = "multi_thread")]
    async fn cache_directories_open_again_to_a_commit_through_torn_crashes() {
        use crate::{Description, LocalCell, MemDir, Opening, Options};
        use rand::{RngExt as _, SeedableRng as _};
        use std::collections::BTreeMap;

        /// What a cell holds: its extents' contents, and its root.
        type Model = (BTreeMap<ExtentId, Vec<u8>>, Vec<u8>);
        const ROUNDS: u64 = 40;
        const STEPS: u64 = 120;
        const BLOCK: usize = 4096;
        // Small segments, and large extents, so that segments fill and frame between commits and
        // commits name extents stored on their own (as the crash tests' rounds have them).
        const OPTIONS: Options = Options {
            max_extent: 48 << 10,
            segment_size: 16 << 10,
            segment_age: Duration::from_secs(3600),
            large_extent: 24 << 10,
            open_files: 3,
            held_most: 8 << 10,
        };
        let cell_id = layout::test_cell(31);
        let description =
            Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: cell_id };
        let contents = |cell: &LocalCell<MemDir>| -> anyhow::Result<Model> {
            let mut extents = BTreeMap::new();
            for (extent, len) in cell.extents()? {
                let mut data = vec![0; len as usize];
                cell.read(extent, 0, &mut data)?;
                extents.insert(extent, data);
            }
            Ok((extents, cell.root()?))
        };
        let (mut framed, mut reopened) = (0u64, 0u64);
        for round in 0..ROUNDS {
            let mut rng = rand::rngs::StdRng::seed_from_u64(round);
            let blocks = |rng: &mut rand::rngs::StdRng, most: usize| -> Vec<u8> {
                let byte: u8 = rng.random();
                let len = rng.random_range(1..=most) * BLOCK;
                (0..len).map(|i| byte ^ (i / BLOCK) as u8 ^ (i as u8)).collect()
            };
            // Its page cache writing back what is dirty past a few pages to a few hundred, as a
            // host's flusher writes back what no sync asked for: the framed files on the disk,
            // unsynced, as the crash finds them. Under the directory's own, whose 256 KiB this
            // workload never dirties, they were on it only once a sync wrote them back.
            let hard = [8 << 10, 64 << 10, 1 << 20][rng.random_range(0..3)];
            let cache = crate::pages::PageCache::without_flusher(crate::pages::Options {
                background: hard / 2,
                hard,
                most: 4 << 20,
                ..crate::pages::Options::default()
            });
            let dir = MemDir::on(crate::mem::MemDisk::serial(), cache);
            let cell = LocalCell::create(dir.clone(), description, OPTIONS).unwrap();
            let changed = Arc::new(Event::new());
            cell.fast_wal_to(FastWalSink::new(
                "memory:///fast".into(),
                0,
                changed,
                Arc::new(|| {}),
                None,
            ));
            let mut model = Model::default();
            let mut epochs = vec![model.clone()];
            let mut open: Vec<ExtentId> = Vec::new();
            let mut next = cell.info().unwrap().next_sequence;
            for step in 0..STEPS {
                let mut write_new = |model: &mut Model, data: Vec<u8>| {
                    let extent = ExtentId::new(cell_id.id, next);
                    next += 1;
                    model.0.insert(extent, data.clone());
                    (extent, data)
                };
                match rng.random_range(0..12) {
                    // A new extent, held in the open segment or stored on its own.
                    0..=3 => {
                        let (extent, data) = write_new(&mut model, blocks(&mut rng, 8));
                        cell.write(extent, 0, &data).await.unwrap();
                        open.push(extent);
                    }
                    // More of an extent written since the last commit, past what it holds.
                    4 if !open.is_empty() => {
                        let extent = open[rng.random_range(0..open.len())];
                        let held = model.0[&extent].len();
                        let data = blocks(&mut rng, 2);
                        if (held + data.len()) as u64 <= OPTIONS.max_extent {
                            cell.write(extent, held as u64, &data).await.unwrap();
                            model.0.get_mut(&extent).unwrap().extend_from_slice(&data);
                        }
                    }
                    5 if !model.0.is_empty() => {
                        let extents: Vec<_> = model.0.keys().copied().collect();
                        let extent = extents[rng.random_range(0..extents.len())];
                        cell.free(extent).unwrap();
                        model.0.remove(&extent);
                        open.retain(|open| *open != extent);
                    }
                    // A commit, staged for the fast WAL at once or by a flush, setting the root or
                    // not; or a burst of extents filling segments, and its commit.
                    6..=9 => {
                        if rng.random_ratio(1, 3) {
                            for _ in 0..6 {
                                let (extent, data) = write_new(&mut model, blocks(&mut rng, 5));
                                cell.write(extent, 0, &data).await.unwrap();
                            }
                        }
                        let root = rng.random_bool(0.5).then(|| format!("root {round}.{step}"));
                        if let Some(root) = &root {
                            model.1 = root.clone().into_bytes();
                        }
                        epochs.push(model.clone());
                        open.clear();
                        let root = root.as_deref().map(str::as_bytes);
                        match rng.random_bool(0.5) {
                            true => cell.commit(root).await.unwrap(),
                            false => cell.commit_ordered(root).await.unwrap(),
                        }
                    }
                    10 => cell.flush().await.unwrap(),
                    // The open segment closed between commits, as an uploader has it closed.
                    _ => {
                        cell.close_now().await.unwrap();
                    }
                }
                let crashed = dir.crash_corrupting(round << 16 | step);
                let keys = Opening::new(cell_id).keys;
                let found = crate::wal::recover_read_only(&crashed, cell_id, None, &keys);
                framed += found.is_ok_and(|found| !found.segments.is_empty()) as u64;
                let opened = LocalCell::recover(crashed)
                    .and_then(|recovering| recovering.open(OPTIONS, Opening::new(cell_id)));
                let opened = opened.unwrap_or_else(|err| {
                    panic!("round {round} step {step}: the crashed cache opens not: {err:#}")
                });
                let found = contents(&opened).unwrap_or_else(|err| {
                    panic!("round {round} step {step}: the crashed cache reads not: {err:#}")
                });
                assert!(
                    epochs.contains(&found),
                    "round {round} step {step}: the crashed cache opened to no commit's contents"
                );
                reopened += 1;
            }
        }
        // Most crashes found segments framed, which the workload's commits left in the cache.
        assert!(framed > reopened / 2, "{framed} of {reopened} crashes found segments framed");
    }
}
