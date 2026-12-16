// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's content-addressed blob store and action cache (`cladefs.cas.v1`, board
//! 15894; `proto/cladefs/cas/v1/cas.proto` says what its calls do): a build farm's blobs kept on
//! the host's disk as they come, found by the hosts sharing the bucket through each blob's owner
//! among them, and packed into the bucket in the background, hundreds of blobs an object.
//!
//! Its parts:
//!
//! - [`format`]: packs, their tables, index manifests and action results' wrappers, as written on
//!   the host's disk and in the bucket, and their checked decoders.
//! - [`store`]: the packs on the host's disk: the one open, appended to by one writer task that
//!   syncs each batch of blobs once (group commit), and closed every couple of seconds or 16 MiB;
//!   those closed, until uploaded; those uploaded and those of blobs fetched, kept as a cache
//!   within `[cas].disk_bytes`.
//! - [`upload`]: the uploader task: each closed pack put into the bucket, then its blobs' places
//!   told their owners and listed in the next index manifest; and the action results waiting for
//!   their outputs to be in the bucket, written there once they are.
//! - [`remote`]: what is read of the bucket: a blob's range of its pack, packs' tables, index
//!   manifests (as the daemon starts, and new ones as hosts write them), action results.
//! - [`peer`]: the peers' calls, made and served.
//! - [`service`]: the control socket's `cladefs.cas.v1.Cas`.
//!
//! What this host knows of each blob is its [`Entry`] in the index, by SHA-256: where on its disk,
//! where in the bucket, and, as the blob's owner, which peers hold it. Bounded, as everything here
//! is: the index by `[cas].index_entries`, the blobs in memory by `[cas].memory_bytes` (and the
//! daemon's governor, [`Cas::trim_memory`]), the packs on disk by `[cas].disk_bytes` (and the disk
//! governor's pressure, which gives back every pack in the bucket already).
//!
//! The CAS is apart from every cell: its objects are under its own prefix of the home bucket
//! (`[cas].prefix`), which no cell's key is under, and the collector never lists; it holds no
//! tenant's key, as what it holds is a build's, named by its digest; its formats are its own,
//! a cache's ([`format`]).

mod actions;
mod catalog;
mod circuits;
mod eviction;
mod find_missing;
mod get;
mod index;
mod locate;
mod put;

use circuits::*;
pub(crate) use index::*;

mod format;
pub(crate) mod peer;
mod remote;
mod service;
mod store;
mod upload;

pub use proto::cas_server::CasServer;
pub(crate) use service::Service;

/// Computes the SHA-256 digest of `bytes`, as CAS blob and action digests use.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    format::sha256(bytes)
}

#[doc(hidden)]
pub mod fuzz_hooks {
    pub use super::format::{
        AC_MAGIC, ActionResult, Corrupt, ENTRY, Encoding, HEADER, Listed, MANIFEST_MAGIC, MAX_BLOB,
        MAX_PACK, Output, PACK_MAGIC, Record, SHA_LEN, Sha, Stored, TRAILER, Table, VERSION, civil,
        crc, date, decode_manifest, encode_manifest, is_pack_key, pack_bytes, scan_with, sha256,
    };
}

use crate::Daemon;
use bucket_cell::host_disk::HostDisk;
use bucket_cell::object_bucket::ObjectBucket;
use format::{ActionResult, MAX_BLOB, Output, SHA_LEN, Sha, Stored};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tonic::Status;

/// The CAS's messages and service, generated from its .proto.
#[allow(missing_docs)]
pub mod proto {
    pub use cladefs_proto::cas_v1::*;
}

/// The most digests one call of the control API names (FindMissingBlobs, BatchGetBlobs), and blobs
/// one BatchPutBlobs carries.
pub(crate) const MOST_DIGESTS: usize = 16384;

/// The most digests a peer's call names.
pub(crate) const MOST_PEER_DIGESTS: usize = 4096;

/// The most blobs' bytes one unary batch answer or request carries: a multi-digest peer CasRead,
/// a BatchPutBlobs or BatchGetBlobs call. Streaming `PutBlob`/`GetBlob`/single-digest `CasRead`
/// carry up to [`MAX_BLOB`] (4 GiB) in `STREAM_CHUNK` (1 MiB) frames (board 15908).
pub(crate) const MOST_BYTES: u64 = format::MAX_UNARY_BLOB;

/// Outcome of attempting to stream a blob from one peer into a caller's `GetBlob` stream.
enum PeerStreamAttempt {
    Streamed,
    Cancelled,
    FailedAfterPartial,
    NotFound,
}

/// The memory the results of actions held take at most.
const ACTIONS_BYTES: u64 = 64 << 20;

/// What an action's result held weighs beside its bytes and outputs': its place in the map, so that
/// empty ones are bounded too (review 501 finding 3161).
const ACTION_WEIGHT: u64 = 256;

/// Weighted memory footprint of an [`ActionResult`] shared by the trimmable action LRU and
/// [`upload::Uploads`]'s pending-action byte cap (board 15952).
pub(crate) fn action_weight(action: &ActionResult) -> u64 {
    let outputs = (action.outputs.len() as u64).saturating_mul(128);
    (action.result.len() as u64).saturating_add(outputs).saturating_add(ACTION_WEIGHT)
}

/// Maximum number of concurrent detached `Cas::cache` tasks (board 15952).
const CACHE_FILL_SLOTS: usize = 512;

/// Maximum concurrent blocking zstd compression jobs for detached `Cas::cache` fills (board 15952).
const CACHE_COMPRESS_AT_ONCE: usize = 8;

/// Converts a byte count into 1 KiB semaphore permits (minimum 1) without overflowing `u32`.
fn bytes_to_kib(bytes: u64) -> u32 {
    u32::try_from(bytes.saturating_add(1023) / 1024).unwrap_or(u32::MAX).max(1)
}

/// How long a call waits at most for what the bucket holds of the CAS to be read, as the daemon
/// starts, before it says a blob is found nowhere.
const INDEXED_PATIENCE: Duration = Duration::from_secs(60);

/// How many blobs a peer says are in the bucket are read at once, to check it.
const HINTS_AT_ONCE: usize = 8;

/// What `[cas]` says, resolved.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub prefix: String,
    pub disk: Option<String>,
    pub disk_bytes: u64,
    pub memory_bytes: u64,
    pub pack_bytes: u64,
    pub flush: Duration,
    pub large_blob_bytes: u64,
    pub push_below_bytes: u64,
    pub index_entries: u64,
    pub manifest_every: Duration,
    pub level: i32,
    /// How long an action result waits for its outputs to be in the bucket before it is given up:
    /// not `[cas]`'s to say, 10 minutes, but a test's.
    pub action_patience: Duration,
}

impl Settings {
    /// `config`'s `[cas]`, its defaults for what it leaves unset; compressed at the host's zstd
    /// level (`[bucket].zstd_level`).
    pub(crate) fn of(config: &cladefs_config::Config) -> Self {
        let cas = &config.cas;
        let bytes = |value: Option<cladefs_config::ByteSize>, default: u64| {
            value.map_or(default, cladefs_config::ByteSize::bytes)
        };
        #[cfg(feature = "failpoints")]
        // Only a valid failpoint override changes the test limit.
        let env_u64 = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        #[cfg(not(feature = "failpoints"))]
        let env_u64 = |_name: &str| -> Option<u64> { None };
        Self {
            prefix: cas.prefix().to_owned(),
            disk: cas.disk.clone(),
            disk_bytes: env_u64("CLADEFS_CAS_DISK_BYTES_OVERRIDE")
                .unwrap_or_else(|| bytes(cas.disk_bytes, 16 << 30)),
            memory_bytes: bytes(cas.memory_bytes, 256 << 20),
            pack_bytes: env_u64("CLADEFS_CAS_PACK_BYTES_OVERRIDE")
                .unwrap_or_else(|| bytes(cas.pack_bytes, 16 << 20)),
            flush: Duration::from_millis(cas.flush_ms.unwrap_or(2000)),
            large_blob_bytes: bytes(cas.large_blob_bytes, 2 << 20),
            push_below_bytes: bytes(cas.push_below_bytes, 64 << 10),
            index_entries: env_u64("CLADEFS_CAS_INDEX_ENTRIES_OVERRIDE")
                .unwrap_or_else(|| cas.index_entries.unwrap_or(1 << 20)),
            manifest_every: Duration::from_secs(cas.manifest_secs.unwrap_or(30)),
            level: config.bucket.zstd_level.unwrap_or(extent_frame::DEFAULT_ZSTD_LEVEL),
            action_patience: env_u64("CLADEFS_CAS_ACTION_PATIENCE_MS_OVERRIDE")
                .map_or(Duration::from_secs(600), Duration::from_millis),
        }
    }

    /// The prefix of its packs' keys.
    pub(crate) fn packs(&self) -> String {
        format!("{}packs/", self.prefix)
    }

    /// The prefix of its index manifests' keys.
    pub(crate) fn manifests(&self) -> String {
        format!("{}index/", self.prefix)
    }

    /// The key of the result of the action whose SHA-256 is `action`.
    pub(crate) fn action_key(&self, action: &Sha) -> String {
        format!("{}ac/{}", self.prefix, format::hex(action))
    }
}

/// A blob's name, as the API says it: its SHA-256 and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Digest {
    pub sha: Sha,
    pub size: u64,
}

impl Digest {
    /// The digest `digest` names: INVALID_ARGUMENT if none, or not of a SHA-256's 32 bytes;
    /// OUT_OF_RANGE for a blob larger than any kept.
    pub(crate) fn of(digest: Option<&proto::Digest>) -> Result<Self, Status> {
        let digest = digest.ok_or_else(|| Status::invalid_argument("no digest"))?;
        let sha = sha_of(&digest.sha256)?;
        if digest.size > MAX_BLOB {
            return Err(Status::out_of_range(format!(
                "{}: {} bytes, past the largest blob a call carries, {MAX_BLOB}",
                format::hex(&sha),
                digest.size
            )));
        }
        Ok(Self { sha, size: digest.size })
    }

    pub(crate) fn proto(self) -> proto::Digest {
        proto::Digest { sha256: self.sha.to_vec(), size: self.size }
    }

    /// The digest of `output`, an action's.
    pub(crate) fn of_output(output: &Output) -> Self {
        Self { sha: output.sha, size: output.size }
    }

    /// Whether it is the empty blob's: every host has it, its bytes none, and no place holds it,
    /// in no pack to read, nor any peer's to say where (review 509 finding 3222).
    pub(crate) fn intrinsic(&self) -> bool {
        self.size == 0 && self.sha == format::sha256(&[])
    }
}

/// The SHA-256 `bytes` are: INVALID_ARGUMENT unless 32 bytes.
pub(crate) fn sha_of(bytes: &[u8]) -> Result<Sha, Status> {
    <Sha>::try_from(bytes).map_err(|_| {
        Status::invalid_argument(format!("a SHA-256 of {} bytes, not {SHA_LEN}", bytes.len()))
    })
}

/// What the CAS did since the daemon started, as its stats line says.
#[derive(Default)]
pub(crate) struct Counts {
    pub puts: AtomicU64,
    pub put_bytes: AtomicU64,
    pub kept_already: AtomicU64,
    pub from_memory: AtomicU64,
    pub from_disk: AtomicU64,
    pub from_peers: AtomicU64,
    pub from_bucket: AtomicU64,
    pub missing: AtomicU64,
    pub corrupt: AtomicU64,
    pub packs_uploaded: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub announces_failed: AtomicU64,
    pub peer_fast_fails: AtomicU64,
    pub index_refreshes: AtomicU64,
    pub packs_discovered: AtomicU64,
    pub actions_published: AtomicU64,
    pub actions_given_up: AtomicU64,
    pub manifests_written: AtomicU64,
    /// Blobs read from elsewhere, kept on this host's disk as a cache.
    pub cached: AtomicU64,
}

/// The CAS's eviction of packs off its disk, one at a time ([`Cas::evict_soon`]).
struct Evicting {
    /// The least of what was asked to be left since it last looked: `u64::MAX` for nothing.
    asked: AtomicU64,
    running: AtomicBool,
}

/// What this host told, or failed to tell, the owners of the blobs found through it alone
/// ([`Cas::reannounce`], review 501 finding 3164).
#[derive(Default)]
struct Announcing {
    /// The hosts sharing the bucket as it last looked.
    members: Mutex<Option<Vec<String>>>,
    /// What failed to be told, by blob, to tell again.
    failed: Mutex<BTreeMap<Sha, peer::proto::CasLocation>>,
    running: AtomicBool,
}

/// Maximum number of retired `(Sha, Remote)` bucket coordinates retained across digest-index
/// evictions so old manifests cannot resurrect coordinates proved corrupt or missing (review 562
/// #3607).
const RETIRED_LIMIT: u64 = 65_536;

/// Replacement invalidation record for a single bucket pack key whose object was replaced by a
/// different valid pack (board 16140, review 620 #3911, review 622 #3922).
enum ReplacedPack {
    /// Replacement table fit within the global exact-entry budget (`RETIRED_LIMIT`): only
    /// `(sha, stored)` coordinates present in this set are valid for the pack key.
    Exact(Arc<HashSet<(Sha, Stored)>>),
    /// Replacement table exceeded the exact-entry budget: conservatively reject all coordinates
    /// citing this pack key so stale coordinates from old manifests/wrappers can never be
    /// resurrected while keeping memory strictly bounded (1 slot, 0 heap entries).
    RejectAll,
}

impl ReplacedPack {
    fn exact_len(&self) -> usize {
        match self {
            Self::Exact(allowed) => allowed.len(),
            Self::RejectAll => 0,
        }
    }

    fn rejects(&self, sha: Sha, stored: Stored) -> bool {
        match self {
            Self::Exact(allowed) => !allowed.contains(&(sha, stored)),
            Self::RejectAll => true,
        }
    }

    /// Rejection check for a coordinate just read directly from the live bucket pack suffix:
    /// honors `Exact` allowlists while allowing live suffix reads of large `RejectAll` packs so
    /// valid blobs whose only copy lives in a >65,536-entry replacement pack remain readable
    /// (review 623 #3929).
    fn rejects_direct(&self, sha: Sha, stored: Stored) -> bool {
        match self {
            Self::Exact(allowed) => !allowed.contains(&(sha, stored)),
            Self::RejectAll => false,
        }
    }

    fn is_reject_all(&self) -> bool {
        matches!(self, Self::RejectAll)
    }
}

/// Bounded map of replaced pack keys (`RETIRED_LIMIT` pack keys at cost 1 each, plus a separate
/// `RETIRED_LIMIT` cap on total `Exact` coordinate entries) so a single legal large pack
/// (>65,536 entries) never evicts its own replacement record (review 622 #3922).
pub(crate) struct ReplacedPacks {
    map: Bounded<Arc<str>, ReplacedPack>,
    exact_entries: usize,
    reject_all_count: usize,
}

impl ReplacedPacks {
    fn new() -> Self {
        Self { map: Bounded::new(RETIRED_LIMIT, |_| 1), exact_entries: 0, reject_all_count: 0 }
    }

    /// Records `replacement` for `key`. Returns `true` if the full `Exact` set was installed, or
    /// `false` if the entry fell back to conservative `RejectAll`.
    fn insert(&mut self, key: Arc<str>, replacement: &format::Table) -> bool {
        if let Some(prev) = self.map.remove(&key) {
            self.exact_entries = self.exact_entries.saturating_sub(prev.exact_len());
            if prev.is_reject_all() {
                self.reject_all_count = self.reject_all_count.saturating_sub(1);
            }
        }
        let max_exact = RETIRED_LIMIT as usize;
        let len = replacement.entries.len();
        let (entry, is_exact) =
            if len <= max_exact && self.exact_entries.saturating_add(len) <= max_exact {
                let allowed: HashSet<(Sha, Stored)> = replacement.entries.iter().copied().collect();
                self.exact_entries = self.exact_entries.saturating_add(allowed.len());
                (ReplacedPack::Exact(Arc::new(allowed)), true)
            } else {
                self.reject_all_count = self.reject_all_count.saturating_add(1);
                (ReplacedPack::RejectAll, false)
            };
        let evictions_before = self.map.evictions();
        self.map.insert(key, entry);
        if self.map.evictions() > evictions_before {
            self.exact_entries = self.map.map.iter_lru().map(|(_, v)| v.exact_len()).sum();
            self.reject_all_count =
                self.map.map.iter_lru().filter(|(_, v)| v.is_reject_all()).count();
        }
        is_exact
    }

    fn remove(&mut self, key: &Arc<str>) {
        if let Some(prev) = self.map.remove(key) {
            self.exact_entries = self.exact_entries.saturating_sub(prev.exact_len());
            if prev.is_reject_all() {
                self.reject_all_count = self.reject_all_count.saturating_sub(1);
            }
        }
    }

    pub(crate) fn rejects(&self, sha: Sha, remote: &Remote) -> bool {
        self.map.peek(&remote.key).is_some_and(|rp| rp.rejects(sha, remote.stored))
    }

    pub(crate) fn rejects_direct(&self, sha: Sha, remote: &Remote) -> bool {
        self.map.peek(&remote.key).is_some_and(|rp| rp.rejects_direct(sha, remote.stored))
    }

    pub(crate) fn is_reject_all(&self, pack_key: &str) -> bool {
        self.map.peek(&Arc::<str>::from(pack_key)).is_some_and(ReplacedPack::is_reject_all)
    }

    /// Whether `pack_key` currently holds an `Exact` allowlist whose coordinate set differs from
    /// `table` (including when `table` is a strict subset of `allowed`, review 661 #4156).
    fn differs_from_exact(&self, pack_key: &str, table: &format::Table) -> bool {
        let Some(ReplacedPack::Exact(allowed)) = self.map.peek(&Arc::<str>::from(pack_key)) else {
            return false;
        };
        if table.entries.len() < allowed.len()
            || table.entries.iter().any(|entry| !allowed.contains(entry))
        {
            return true;
        }
        let unique: HashSet<(Sha, Stored)> = table.entries.iter().copied().collect();
        unique.len() != allowed.len()
    }

    fn has_reject_all(&self) -> bool {
        self.reject_all_count > 0
    }

    fn evictions(&self) -> u64 {
        self.map.evictions()
    }
}

/// Maximum bounded re-scan rounds in `Cas::get` when an evicted coordinate returned by
/// `lookup_evicted` turns out to be stale/missing while an older manifest/pack still holds an
/// intact copy (review 562 #3608).
const MAX_EVICTED_RETRIES: usize = 4;

struct ConflictQuarantine {
    next_gen: u64,
    keys: HashMap<Arc<str>, u64>,
    /// Bounded per-pack last-mutated generation (whole-pack quarantine, replacement,
    /// reconciliation, whole-pack retirement, and fresh upload confirmation) so unrelated pack
    /// mutations never spuriously reject each other (review 678 #4262), with `evicted_pack_gen`
    /// as a monotonic conservative floor whenever more than `RETIRED_LIMIT` distinct packs mutate.
    pack_gens: Bounded<Arc<str>, u64>,
    evicted_pack_gen: u64,
    /// Bounded per-coordinate last-mutated generation (per-coordinate corruption retirement and
    /// positive revalidation clearing a prior retirement) kept separate from `pack_gens` so one
    /// bad coordinate never masks a concurrent bad sibling or whole-pack 404 in the same pack
    /// (review 680 #4289, #4290).
    coord_gens: Bounded<(Sha, Remote), u64>,
    evicted_coord_gen: u64,
}

impl Default for ConflictQuarantine {
    fn default() -> Self {
        Self {
            next_gen: 0,
            keys: HashMap::new(),
            pack_gens: Bounded::new(RETIRED_LIMIT, |_| 1),
            evicted_pack_gen: 0,
            coord_gens: Bounded::new(RETIRED_LIMIT, |_| 1),
            evicted_coord_gen: 0,
        }
    }
}

impl ConflictQuarantine {
    fn pack_gen(&self, pack_key: &str) -> u64 {
        self.pack_gens.peek(&Arc::<str>::from(pack_key)).copied().unwrap_or(self.evicted_pack_gen)
    }

    fn coord_gen(&self, sha: Sha, remote: &Remote) -> u64 {
        self.coord_gens.peek(&(sha, remote.clone())).copied().unwrap_or(self.evicted_coord_gen)
    }

    fn bump_pack(&mut self, pack_key: &Arc<str>) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        let epoch = self.next_gen;
        let evicted = &mut self.evicted_pack_gen;
        self.pack_gens.insert_with_evicted(Arc::clone(pack_key), epoch, |_, old_gen| {
            *evicted = (*evicted).max(old_gen);
        });
        epoch
    }

    fn bump_coord(&mut self, sha: Sha, remote: &Remote) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        let epoch = self.next_gen;
        let evicted = &mut self.evicted_coord_gen;
        self.coord_gens.insert_with_evicted((sha, remote.clone()), epoch, |_, old_gen| {
            *evicted = (*evicted).max(old_gen);
        });
        epoch
    }
}

/// Global mutation generation captured before `put_pack` so a concurrent 404, corruption
/// retirement, quarantine, or replacement during upload or inline manifest publication is detected
/// before confirming outputs or allowing local eviction, without unrelated uploads evicting older
/// entries causing false retries (review 685 #4304, review 688 #4313, board 16309).
#[derive(Clone, Copy, Debug)]
pub(crate) struct UploadFence {
    started_gen: u64,
}

/// Outcome of [`Cas::learn_table`] atomically validating a manifest or pack table against live
/// index/quarantine/replacement state (review 705 #4376).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LearnOutcome {
    /// Table entries learned (or pack already retired / awaiting `.up` reconciliation).
    Applied,
    /// Pack is conflict-quarantined, already replaced differently, or conflicts with the pinned
    /// fingerprint/coordinates in `DigestIndex`; caller must reconcile against the live bucket pack.
    Conflict,
}

/// Result of attempting to atomically publish or manifest an uploaded pack under [`UploadFence`]
/// or a `confirmed_gen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmUpload {
    /// No conflicting retirement/replacement intervened; carries the pack generation at which the
    /// upload was confirmed so batched manifest publication can fence local eviction against later
    /// 404s (review 688 #4311).
    Confirmed(u64),
    /// A concurrent 404, coordinate retirement, quarantine, or reconciliation intervened; caller
    /// must re-validate/re-upload without confirming outputs or allowing local eviction.
    Retry,
    /// The pack key is invalidated by `replaced_packs`; caller must repack under a fresh key.
    Repack,
}

/// Metadata-commit outcome of [`Cas::confirm_remote_if_current`] (review 680 #4288).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConfirmOutcome {
    /// Coordinate was confirmed into `index` and waiting uploads (false for `RejectAll`, retired,
    /// quarantined, or generation-fenced packs).
    pub(crate) confirmed: bool,
    /// Coordinate is valid at the current generation under direct live-suffix rules (true when
    /// `confirmed` is true, OR when the pack is `RejectAll` and neither quarantined, superseded,
    /// whole-pack retired, pending reconcile, nor coordinate-retired).
    pub(crate) verified_direct: bool,
}

/// Tracks digests whose cached remote coordinate was retired, quarantined, or stripped by
/// replacement and have not yet completed an error-free alternate-pack recovery, paired with a
/// monotonic generation so concurrent quarantines cannot be erased by earlier scans (boards 16481,
/// 16607).
struct PendingAlternateLookup {
    next_gen: u64,
    digests: Bounded<Digest, u64>,
}

impl PendingAlternateLookup {
    fn new(limit: u64) -> Self {
        Self { next_gen: 0, digests: Bounded::new(limit, |_| 1) }
    }
}

/// The daemon's CAS. See the module docs.
pub(crate) struct Cas {
    /// Itself, for the work it spawns.
    me: Weak<Cas>,
    mesh: Arc<dyn peer::Mesh>,
    /// The runtime its tasks run on.
    runtime: crate::run::Runtime,
    pub(crate) settings: Settings,
    bucket: Arc<ObjectBucket>,
    store: store::Store,
    writer: store::Writer,
    uploads: upload::Uploads,
    index: Mutex<DigestIndex>,
    /// Retired `(Sha, Remote)` coordinates preserved independently of `index` capacity so
    /// `index_entries` evictions never resurrect coordinates proved missing or corrupt (strict
    /// `index` -> `retired` -> `retired_packs` -> `uploads.progress` lock order; review 562
    /// #3607).
    retired: Mutex<Bounded<(Sha, Remote), RetireReason>>,
    /// Pack keys proved absent (`404 NotFound`) in the bucket, so a missing pack with >65,536
    /// entries consumes 1 retirement slot instead of overflowing `retired` (strict `index` ->
    /// `retired` -> `retired_packs` -> `replaced_packs` -> `pending_reconcile_packs` ->
    /// `uploads.progress` lock order; review 563 #3623, board 16140 / review 620 #3910/#3911).
    retired_packs: Mutex<RetiredPacks>,
    /// Monotonic counter bumped whenever any pack is retired as missing (`404 NotFound`) so
    /// discovery invalidates cached `pack_day_digests` even if identical bytes (same size and
    /// ETag) are later restored at the same key (review 769 #4620).
    not_found_retire_gen: AtomicU64,
    /// Digests (`(Sha, size)`) whose cached remote coordinate was retired, quarantined, or
    /// stripped by replacement and have not yet completed an error-free alternate-pack
    /// `lookup_evicted` scan (board 16481, review 787 #4689, review 790 #4715/#4716, board 16607).
    /// Strict leaf lock: acquired last under `index -> ... -> conflict_quarantined_packs ->
    /// uploads.progress -> pending_alternate_lookup` or standalone, never held across `.await`.
    pending_alternate_lookup: Mutex<PendingAlternateLookup>,
    /// Pack keys whose bucket object was replaced by a different valid pack: maps `pack_key` to
    /// either the replacement table's allowed `(sha, stored)` coordinates (`Exact`) or a compact
    /// `RejectAll` marker when the table exceeds the exact-entry budget so a single large legal
    /// pack (>65,536 entries) never evicts its replacement record while memory stays bounded
    /// (board 16140, review 620 #3911, review 622 #3922).
    replaced_packs: Mutex<ReplacedPacks>,
    /// Recovered `.up` pack keys still awaiting startup manifest reconciliation or manifest
    /// publication: kept out of authoritative remote deduplication across discovery, hints, and
    /// `FindMissingBlobs`/`PutBlob` until their manifest is durably published or the key is
    /// retired/replaced (board 16140, review 620 #3910).
    pending_reconcile_packs: Mutex<HashSet<Arc<str>>>,
    /// Pack keys quarantined because two manifests disagreed on their table fingerprint while live
    /// bucket verification failed transiently: tracked independently of the bounded `known.packs`
    /// LRU with a monotonic generation counter so fingerprint eviction or a delayed upload
    /// verification can never strand or prematurely clear a newer quarantine (board 16174,
    /// review 630 #3992, review 645 #4047/#4048). Lock order: acquired strictly after
    /// `pending_reconcile_packs` and before `uploads.progress`.
    conflict_quarantined_packs: Mutex<ConflictQuarantine>,
    memory: Mutex<Bounded<Sha, Arc<[u8]>>>,
    actions: Mutex<Bounded<Sha, Arc<ActionResult>>>,
    /// Per-peer circuit breakers (Closed / Open with backoff / Half-Open single probe / Foreign).
    circuits: PeerCircuits,
    /// Coalesced on-demand R2 index/pack refresher for cross-DC sharing.
    refresher: remote::Refresher,
    /// Whether what the bucket holds of the CAS was read, as the daemon started
    /// ([`remote::keep_up`]).
    indexed: tokio::sync::watch::Sender<bool>,
    /// Recovered `.up` packs awaiting verification against durable bucket manifests during startup
    /// `bootstrap` so legacy pre-manifest-gating `.up` files lacking a manifest are published
    /// without causing manifest churn on normal restarts (board 16051).
    unverified_up: Mutex<HashMap<Arc<str>, Arc<store::Pack>>>,
    /// Becomes `true` once every recovered `.up` pack has been reconciled against `_cas/index/`
    /// manifests (immediately `true` when no `.up` files were recovered; board 16051).
    up_reconciled: tokio::sync::watch::Sender<bool>,
    /// Serializes async pack unlinks across `evict_asked`, `evict_for_write`, and discard paths
    /// so concurrent puts observe completed unlinks and never double-spend physical disk headroom
    /// (board 16099). Lock order: strictly outside `index`, `store.packs`, and `pack.named`.
    unlink_lock: tokio::sync::Mutex<()>,
    evicting: Evicting,
    announcing: Announcing,
    /// The blobs read from elsewhere being kept on this host's disk as a cache: each once at a
    /// time, however many ask (review 527 finding 3396).
    caching: Mutex<HashSet<Sha>>,
    /// Bounds total resident bytes across all detached `Cas::cache` tasks and queued
    /// `Command::Cache` writes (in 1 KiB permits; board 15952).
    cache_fill_kib: Arc<tokio::sync::Semaphore>,
    cache_fill_limit_kib: u32,
    /// Bounds total concurrent detached `Cas::cache` tasks (board 15952).
    cache_fill_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent zstd compression jobs inside detached `Cas::cache` tasks (board 15952).
    cache_compress: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    test_now_ms: AtomicU64,
    /// Deterministic test pause inside `remote::read` right after `confirm_remote_if_current`
    /// returns and before `ReadOutcome` is handed back to `read_bucket_batch`, so tests can
    /// interleave a concurrent `quarantine_pack` before any caller handling runs (review 826
    /// #4883, review 834 #4918).
    #[cfg(test)]
    pub(super) after_bucket_read_pause:
        Mutex<Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>>,
    pub(crate) counts: Counts,
}

/// The tasks of a CAS just opened, which run as long as it does: its writer's
/// ([`store::write`]), its uploader's ([`upload::run`]), and its index's ([`remote::keep_up`]).
pub(crate) struct Tasks {
    writing: store::Writing,
    uploading: upload::Uploading,
}

/// `daemon`'s CAS, if it keeps one.
pub(crate) fn on(daemon: &Daemon) -> Option<&Arc<Cas>> {
    daemon.cas.get()
}

/// Builds the canonical bucket provenance string hashed into `.origin` and, when the bucket is
/// formatted with a verified `(number, id)` identity, the pre-board-16098 legacy provenance
/// string so upgrades from older builds preserve dirty packs and `.up` files while atomically
/// upgrading `.origin` (board 15950, board 16098, review 595 #3761).
pub(crate) async fn resolve_bucket_origins(
    bucket: &ObjectBucket,
    url: &str,
    endpoint: &str,
    legacy_endpoint: &str,
) -> Result<(String, Option<String>), bucket_cell::Error> {
    let identity = bucket_cell::identity::get(bucket).await?;
    Ok(match identity {
        Some(id) => {
            // Version-tag the new canonical cloud provenance encoding (`v2\n...`) so pre-upgrade
            // unformatted `.origin` hashes can never collide with new effective destinations
            // across path-style <-> virtual-host changes (review 605 #3827), while formatted
            // buckets still recognize their verified pre-v2 marker and upgrade `.origin` in place.
            let current = format!(
                "v2\nidentity:{}:{:016x}\nurl:{url}\nendpoint:{endpoint}",
                id.number, id.id
            );
            let legacy = Some(format!(
                "identity:{}:{:016x}\nurl:{url}\nendpoint:{legacy_endpoint}",
                id.number, id.id
            ));
            (current, legacy)
        }
        None => {
            // Preserve the exact pre-board-16098 unformatted encoding for non-cloud backends
            // (`file://`, `memory://`) whose origin endpoint is empty and unchanged so upgrades
            // never reject dirty packs or drop legacy `.up` files (review 612 #3862). Version-tag
            // unformatted cloud backends (`v2\n...`) so legacy custom endpoints never collide with
            // v2 virtual-host destinations (review 605 #3827).
            let current = if endpoint.is_empty() && legacy_endpoint.is_empty() {
                format!("unformatted\nurl:{url}\nendpoint:{endpoint}")
            } else {
                format!("v2\nunformatted\nurl:{url}\nendpoint:{endpoint}")
            };
            (current, None)
        }
    })
}

/// Builds the durable bucket provenance string hashed into `.origin` (board 15950).
#[cfg(test)]
pub(crate) async fn resolve_bucket_origin(
    bucket: &ObjectBucket,
    url: &str,
    endpoint: &str,
) -> Result<String, bucket_cell::Error> {
    resolve_bucket_origins(bucket, url, endpoint, endpoint).await.map(|(cur, _)| cur)
}

/// Starts `daemon`'s CAS as `config` says, if `[cas]` enables it: its packs on the managed disk
/// it names (or the first) recovered (a pack a crash left open closed, every pack not yet in the
/// bucket queued for it), its writer and uploader started, and what the bucket holds of it read
/// in the background. After peers are prepared ([`crate::peers::prepare_on`]), before the control
/// API serves.
pub(crate) async fn start_on(
    daemon: &Arc<Daemon>,
    config: &cladefs_config::Config,
) -> Result<(), String> {
    if !config.cas.enabled {
        return Ok(());
    }
    let settings = Settings::of(config);
    let failed = |what: String| format!("starting the CAS: {what}");
    let pool = daemon.disk_pool().ok_or_else(|| failed("no managed disks".to_owned()))?;
    let root = pool.cas_root(settings.disk.as_deref()).map_err(failed)?;
    let bucket = crate::storage::daemon_bucket_on(daemon)
        .map_err(|errno| failed(format!("its bucket: {errno}")))?
        .own();
    let dir = root.join("cas");
    let mesh = Arc::new(peer::DaemonMesh(Arc::downgrade(daemon)));
    let runtime = crate::run::Runtime::of(daemon);
    let bucket_url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host).unwrap_or_default();
    let (origin_bucket, legacy_origin) = resolve_bucket_origins(
        &bucket,
        &bucket_url,
        bucket.origin_endpoint(),
        bucket.legacy_origin_endpoint(),
    )
    .await
    .map_err(|err| failed(format!("reading bucket identity: {err}")))?;
    let disk = host_fs::blocking_async(|| HostDisk::of_on(daemon.host.bucket_host(), &root))
        .await
        .map_err(|err| failed(format!("its packs in {}: {err}", dir.display())))?;
    let (cas, tasks) = Cas::open(
        mesh,
        settings,
        bucket,
        &origin_bucket,
        legacy_origin.as_deref(),
        &dir,
        disk,
        runtime,
    )
    .await
    .map_err(|err| failed(format!("its packs in {}: {err}", dir.display())))?;
    if daemon.cas.set(Arc::clone(&cas)).is_err() {
        return Err(failed("started already".to_owned()));
    }
    let Tasks { writing, uploading } = tasks;
    let writing_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas writer", move || store::write(writing_cas, writing))
        .map_err(|err| failed(err.to_string()))?;
    let uploading_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas uploader", move || {
        upload::run(uploading_cas, uploading)
    })
    .map_err(|err| failed(err.to_string()))?;
    let reading_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas index", move || remote::keep_up(reading_cas))
        .map_err(|err| failed(err.to_string()))?;
    Ok(())
}

/// The disk governor's urging under pressure: every pack in the bucket already, and every cache
/// pack, given back.
impl bucket_cell::host_disk::Urge for Cas {
    fn urge(&self) {
        bucket_cell::buggify::probe("cas_urge_evict");
        self.evict_soon(0);
    }
}

impl Cas {
    /// The CAS of `settings`, its packs in `dir` on `disk` (blocking: they are read, those a crash
    /// left open closed, those not yet in the bucket handed to be), its bucket `bucket`, its peers
    /// `mesh`'s, its tasks to run on `runtime` (and the [`Tasks`] its caller runs).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open(
        mesh: Arc<dyn peer::Mesh>,
        settings: Settings,
        bucket: Arc<ObjectBucket>,
        origin_bucket: &str,
        legacy_origin_bucket: Option<&str>,
        dir: &Path,
        disk: Arc<HostDisk>,
        runtime: crate::run::Runtime,
    ) -> std::io::Result<(Arc<Self>, Tasks)> {
        // Floor covers one full max-size unary batch's (`MAX_UNARY_BLOB`) raw + queued record
        // allocations (review 570 #3663).
        let writer_limit =
            (settings.memory_bytes / 2).clamp(format::MAX_UNARY_BLOB * 2 + (4 << 20), 256 << 20);
        let cache_fill_limit = (settings.memory_bytes / 4).clamp(4 << 20, 32 << 20);
        Self::open_with_limits(
            mesh,
            settings,
            bucket,
            origin_bucket,
            legacy_origin_bucket,
            dir,
            disk,
            runtime,
            writer_limit,
            ACTIONS_BYTES,
            cache_fill_limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_with_limits(
        mesh: Arc<dyn peer::Mesh>,
        settings: Settings,
        bucket: Arc<ObjectBucket>,
        origin_bucket: &str,
        legacy_origin_bucket: Option<&str>,
        dir: &Path,
        disk: Arc<HostDisk>,
        runtime: crate::run::Runtime,
        writer_queue_bytes: u64,
        max_pending_action_bytes: u64,
        cache_fill_bytes: u64,
    ) -> std::io::Result<(Arc<Self>, Tasks)> {
        let (store, recovered) = store::Store::open(
            dir,
            disk,
            settings.disk_bytes,
            origin_bucket,
            legacy_origin_bucket,
            &settings.prefix,
        )
        .await?;
        let (writer, writing) = store::Writer::with_limit(writer_queue_bytes);
        let index_entries = settings.index_entries;
        let memory_bytes = settings.memory_bytes;
        let cache_fill_limit_kib = bytes_to_kib(cache_fill_bytes);
        let mut unverified_up: HashMap<Arc<str>, Arc<store::Pack>> = HashMap::new();
        for pack in &recovered {
            if pack.is_uploaded_own() {
                let key: Arc<str> = Arc::from(pack.key(&settings));
                unverified_up.insert(key, Arc::clone(pack));
            }
        }
        let pending_reconcile_packs: HashSet<Arc<str>> = unverified_up.keys().cloned().collect();
        let reconciled_initially = unverified_up.is_empty();
        let (uploads, uploading) =
            upload::Uploads::new(max_pending_action_bytes, reconciled_initially);
        let cas = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            mesh,
            runtime,
            settings,
            bucket,
            store,
            writer,
            uploads,
            index: Mutex::new(DigestIndex::new(index_entries)),
            retired: Mutex::new(Bounded::new(RETIRED_LIMIT, |_| 1)),
            retired_packs: Mutex::new(Bounded::new(RETIRED_LIMIT, |_| 1)),
            not_found_retire_gen: AtomicU64::new(0),
            pending_alternate_lookup: Mutex::new(PendingAlternateLookup::new(RETIRED_LIMIT)),
            replaced_packs: Mutex::new(ReplacedPacks::new()),
            pending_reconcile_packs: Mutex::new(pending_reconcile_packs),
            conflict_quarantined_packs: Mutex::new(ConflictQuarantine::default()),
            memory: Mutex::new(Bounded::new(memory_bytes, |blob: &Arc<[u8]>| {
                (blob.len() as u64).saturating_add(64)
            })),
            actions: Mutex::new(Bounded::new(ACTIONS_BYTES, |action: &Arc<ActionResult>| {
                action_weight(action)
            })),
            circuits: PeerCircuits::default(),
            refresher: remote::Refresher::new(),
            indexed: tokio::sync::watch::channel(false).0,
            unverified_up: Mutex::new(unverified_up),
            up_reconciled: tokio::sync::watch::channel(reconciled_initially).0,
            unlink_lock: tokio::sync::Mutex::new(()),
            evicting: Evicting { asked: AtomicU64::new(u64::MAX), running: AtomicBool::new(false) },
            announcing: Announcing::default(),
            caching: Mutex::default(),
            cache_fill_kib: Arc::new(tokio::sync::Semaphore::new(cache_fill_limit_kib as usize)),
            cache_fill_limit_kib,
            cache_fill_slots: Arc::new(tokio::sync::Semaphore::new(CACHE_FILL_SLOTS)),
            cache_compress: Arc::new(tokio::sync::Semaphore::new(CACHE_COMPRESS_AT_ONCE)),
            #[cfg(test)]
            test_now_ms: AtomicU64::new(0),
            #[cfg(test)]
            after_bucket_read_pause: Mutex::new(None),
            counts: Counts::default(),
        });
        let recovered_packs = recovered.len();
        for pack in recovered {
            // Do not index unverified recovered `.up` packs into `entry.local` before startup
            // manifest reconciliation proves their remote copy matches: otherwise
            // `FindMissingBlobs` can suppress a client upload while reconciliation later discards
            // the stale local `.up` (board 16140, review 622 #3924).
            if !pack.is_uploaded_own() {
                cas.learn_pack(&pack);
            }
            if pack.waits_for_upload() {
                cas.uploads.sealed_recovered(pack);
            }
        }
        log::info!(
            "cladefsd: CAS under {} of the bucket, its packs in {} ({recovered_packs} kept)",
            cas.settings.prefix,
            dir.display()
        );
        // The disk holds it weakly, alive as long as the CAS is: one allocation.
        let urged: Arc<dyn bucket_cell::host_disk::Urge> = Arc::clone(&cas) as _;
        cas.store.disk().on_pressure(Arc::downgrade(&urged));
        Ok((cas, Tasks { writing, uploading }))
    }

    /// Runs `future` on the CAS's runtime, as long as it takes.
    fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        self.runtime.spawn(future);
    }

    /// This host's peer address and the active same-site hosts sharing the bucket now, its own
    /// first; none if it asks no peers.
    fn peers(&self) -> Option<(String, Vec<String>)> {
        self.mesh.members()
    }

    /// Whether `address` is still an active member of this host's peer ring at ring generation
    /// `expected_gen` (board 15983, review 554 #3573). Any `SetPeers` topology change (including
    /// removing and re-adding the same address) bumps the ring generation and ends in-flight
    /// batches before later chunks are sent so a replacement daemon cannot receive payloads before
    /// fresh admission and site verification.
    pub(crate) fn is_peer_at(&self, address: &str, expected_gen: u64) -> bool {
        self.mesh.members_with_gen().is_some_and(|(me, addresses, peer_gen)| {
            peer_gen == expected_gen
                && address != me
                && addresses.iter().any(|known| known == address)
        })
    }

    #[cfg(test)]
    pub(crate) fn peer_gen(&self) -> u64 {
        self.mesh.members_with_gen().map_or(0, |(_, _, peer_gen)| peer_gen)
    }

    /// Prunes circuit breaker state for peers removed by `SetPeers` / `SetScopedPeers` at ring
    /// generation `peer_gen`.
    pub(crate) fn prune_peers(&self, active: &[String], peer_gen: u64) {
        bucket_cell::buggify::probe("cas_peer_prune");
        self.circuits.prune(active, peer_gen);
    }

    /// Marks `address` foreign on the peer ring only if still at `generation`.
    fn mark_peer_foreign(&self, generation: u64, address: &str, why: &str) {
        self.mesh.mark_foreign(generation, address, why);
    }

    /// The owner of the blob (or action) whose SHA-256 is `sha` among `addresses`: by rendezvous
    /// hashing, as parts' owners are (`cladefs_core::bucket::peers::owner_of`), of the SHA-256's
    /// first 8 bytes as the part, under a key of the CAS's own.
    fn owner_of<'a>(addresses: &'a [String], sha: &Sha) -> Option<&'a str> {
        let mut first = [0u8; 8];
        first.copy_from_slice(&sha[..8]);
        cladefs_core::bucket::peers::owner_of(
            addresses.iter().map(String::as_str),
            "cladefs.cas",
            u64::from_le_bytes(first),
        )
    }

    /// The owner of `sha`, if another host than this one: none if this host is, or asks no peers.
    fn other_owner(&self, sha: &Sha) -> Option<String> {
        let (me, addresses) = self.peers()?;
        let owner = Self::owner_of(&addresses, sha)?;
        (owner != me).then(|| owner.to_owned())
    }

    /// Admits a CAS call to `address` if it is an active member of this host's peer ring (and not
    /// this host; review 501 finding 3165) and its circuit breaker is closed or ready for a single
    /// half-open probe. Returns `None` (counting a fast-fail) when an active member's circuit is
    /// open, foreign, or already being probed.
    fn admit_peer(&self, address: &str) -> Option<CircuitGuard> {
        let (me, addresses, peer_gen) = self.mesh.members_with_gen()?;
        let member = address != me && addresses.iter().any(|known| known == address);
        if !member {
            return None;
        }
        let incarnation = self.mesh.transport_incarnation(address, peer_gen);
        let guard = self.circuits.acquire_at(address, peer_gen, incarnation, Instant::now());
        if guard.is_none() {
            bucket_cell::buggify::probe("cas_peer_fast_fail");
            self.counts.peer_fast_fails.fetch_add(1, Ordering::Relaxed);
        }
        guard
    }

    /// On a site-scoped daemon (`[peers].site` non-empty), confirms via a zero-payload
    /// `CasLocate(&[])` that `address` echoes the same site on the CURRENT live transport
    /// incarnation before transferring inline blob bytes or action results (review 517 finding
    /// 3317, board 15986).
    async fn ensure_peer_site(
        &self,
        address: &str,
        guard: &mut CircuitGuard,
    ) -> Result<(), peer::CallError> {
        if self.mesh.site().is_empty() {
            return Ok(());
        }
        let before_inc = self.mesh.transport_incarnation(address, guard.peer_gen());
        if guard.is_site_verified(before_inc) {
            return Ok(());
        }
        let (_, verified_inc) = peer::locate(self, address, guard.peer_gen(), &[]).await?;
        let Some(verified_inc) = verified_inc else {
            return Err(peer::CallError::Transient(
                "peer transport incarnation rotated during site check".to_owned(),
            ));
        };
        guard.mark_site_verified(Some(verified_inc));
        Ok(())
    }

    /// Returns once what the bucket holds of the CAS was read as the daemon started, or
    /// [`INDEXED_PATIENCE`] after it started waiting: so that a host just started says no blob
    /// the bucket holds is found nowhere.
    async fn indexed(&self) {
        let mut indexed = self.indexed.subscribe();
        // The sender lives as long as the CAS.
        let _ = tokio::time::timeout(INDEXED_PATIENCE, indexed.wait_for(|indexed| *indexed)).await;
    }

    /// The bucket's time now, in milliseconds since the epoch, as far as it said; this host's
    /// before it said.
    fn bucket_now(&self) -> u64 {
        #[cfg(test)]
        {
            let override_ms = self.test_now_ms.load(Ordering::Acquire);
            if override_ms != 0 {
                return override_ms;
            }
        }
        use bucket_cell::bucket::Bucket as _;
        match self.bucket.now() {
            0 => bucket_cell::clock::Clock::Host.now(),
            now => now,
        }
    }

    /// Whether this host holds the blob `sha`, in memory or on its disk.
    fn holds(&self, sha: &Sha) -> bool {
        self.memory.lock().unwrap().peek(sha).is_some()
            || self.index.lock().unwrap().peek(sha).is_some_and(|entry| entry.local.is_some())
    }

    /// The blob `sha` from this host alone, whatever its length, using an optional pre-batched
    /// local pack-table `fallback` (review 562 #3612, review 563 #3626).
    async fn held_with(&self, sha: &Sha, fallback: Option<Local>) -> Option<Arc<[u8]>> {
        let mem_size = self.memory.lock().unwrap().peek(sha).map(|blob| blob.len() as u64);
        let size = if let Some(size) = mem_size {
            size
        } else if let Some(size) =
            self.index.lock().unwrap().peek(sha).filter(|e| e.local.is_some()).map(|e| e.size)
        {
            size
        } else {
            fallback?.stored.raw_len
        };
        self.here_with(&Digest { sha: *sha, size }, fallback).await
    }

    /// The blob `digest` from this host alone: its memory, then its disk (`index`, or `fallback`
    /// from a batched local pack-table scan), checked.
    async fn here_with(&self, digest: &Digest, fallback: Option<Local>) -> Option<Arc<[u8]>> {
        if let Some(blob) = self.memory.lock().unwrap().get(&digest.sha) {
            if blob.len() as u64 == digest.size {
                bucket_cell::buggify::probe("cas_hit_memory");
                self.counts.from_memory.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(blob));
            }
            return None;
        }
        let local = self
            .index
            .lock()
            .unwrap()
            .get(&digest.sha)
            .and_then(|entry| entry.local)
            .or(fallback)?;
        if local.stored.raw_len != digest.size {
            return None;
        }
        match self.store.read(local.pack, &digest.sha, &local.stored).await {
            Ok(Some(blob)) => {
                let blob: Arc<[u8]> = blob.into();
                bucket_cell::buggify::probe("cas_hit_disk");
                self.counts.from_disk.fetch_add(1, Ordering::Relaxed);
                self.remember(digest.sha, &blob);
                Some(blob)
            }
            // Given back since.
            Ok(None) => None,
            Err(store::Unread::Corrupt(err)) => {
                bucket_cell::buggify::probe("cas_corrupt_detected");
                self.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!(
                    "cladefsd: CAS: {} on this host's disk: {err}",
                    format::hex(&digest.sha)
                );
                self.forget_placed(&digest.sha, local.pack, local.stored);
                None
            }
            // The disk, or the process, failing a moment: its place kept, read again as the blob
            // is next asked for (review 509 finding 3236).
            Err(store::Unread::Failed(err)) => {
                log::warn!(
                    "cladefsd: CAS: reading {} on this host's disk: {err}: read again as it is \
                     next asked for",
                    format::hex(&digest.sha)
                );
                None
            }
        }
    }

    /// Returns once every blob given before it, and every action result kept before it, is in the
    /// bucket (or, a result whose outputs never reach it, given up): UNAVAILABLE if a pack fails to
    /// close, FAILED_PRECONDITION if a result outstanding was given up.
    pub(crate) async fn flush(self: &Arc<Self>) -> Result<(), Status> {
        // Begun before the blobs given before it are sealed, so that it is told every outcome
        // of theirs, and of the results kept before it, as it comes (review 509 finding 3217).
        let flush = self.uploads.flush();
        self.writer.seal().await.map_err(|err| {
            Status::unavailable(format!("closing the blobs given on the host's disk: {err}"))
        })?;
        // Wait for startup legacy `.up` manifest reconciliation before waiting on manifests so
        // `Flush` never succeeds before any unmanifested legacy `.up` pack has a durable manifest
        // published in `_cas/index/` (board 16051).
        if !*self.up_reconciled.borrow() {
            // The watch sender lives as long as this operation.
            let _ = self.up_reconciled.subscribe().wait_for(|done| *done).await;
        }
        flush.wait().await
    }

    /// The daemon drains: everything flushed, within what is left of the drain's bound; the
    /// flush's failure the drain's (review 509 finding 3219).
    pub(crate) async fn drain(self: &Arc<Self>) -> Result<(), Status> {
        let flushed = self.flush().await;
        match &flushed {
            Ok(()) => {
                bucket_cell::buggify::probe("cas_drain_ok");
                log::info!("cladefsd: CAS drained: every blob given is in the bucket");
            }
            Err(status) => {
                bucket_cell::buggify::probe("cas_drain_err");
                log::error!("cladefsd: CAS drained: {}", status.message());
            }
        }
        flushed
    }

    /// Its line in the daemon's stats file.
    pub(crate) fn line(&self) -> String {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counts = &self.counts;
        format!(
            "cas: puts={} put-bytes={} kept-already={} from-memory={} from-disk={} from-peers={} \
             from-bucket={} missing={} corrupt={} packs-uploaded={} bytes-uploaded={} \
             announces-failed={} peer-fast-fails={} index-refreshes={} packs-discovered={} \
             actions-published={} actions-given-up={} manifests={} \
             cached={} disk-bytes={} disk-dirty={} memory-bytes={}",
            count(&counts.puts),
            count(&counts.put_bytes),
            count(&counts.kept_already),
            count(&counts.from_memory),
            count(&counts.from_disk),
            count(&counts.from_peers),
            count(&counts.from_bucket),
            count(&counts.missing),
            count(&counts.corrupt),
            count(&counts.packs_uploaded),
            count(&counts.bytes_uploaded),
            count(&counts.announces_failed),
            count(&counts.peer_fast_fails),
            count(&counts.index_refreshes),
            count(&counts.packs_discovered),
            count(&counts.actions_published),
            count(&counts.actions_given_up),
            count(&counts.manifests_written),
            count(&counts.cached),
            self.store.bytes(),
            self.store.dirty(),
            self.memory_bytes(),
        )
    }
}

/// What is known of where a blob is: its owner's answer, or this host's index.
#[derive(Clone, Debug, Default)]
pub(crate) struct Located {
    pub size: u64,
    pub data: Option<Arc<[u8]>>,
    pub remote: Option<Remote>,
    pub holders: Vec<Arc<str>>,
}

/// Whether `blob` is `digest`'s: its length and its SHA-256.
fn check_found(digest: &Digest, blob: &[u8]) -> bool {
    blob.len() as u64 == digest.size && format::sha256(blob) == digest.sha
}

/// Whether a blob given is its digest's: INVALID_ARGUMENT if not.
fn check_blob((digest, data): &(Digest, Vec<u8>)) -> Result<(), Status> {
    if data.len() as u64 != digest.size {
        return Err(Status::invalid_argument(format!(
            "{}: {} bytes given, its digest says {}",
            format::hex(&digest.sha),
            data.len(),
            digest.size
        )));
    }
    let sha = format::sha256(data);
    if sha != digest.sha {
        return Err(Status::invalid_argument(format!(
            "{}: its bytes' SHA-256 is {}",
            format::hex(&digest.sha),
            format::hex(&sha)
        )));
    }
    Ok(())
}
