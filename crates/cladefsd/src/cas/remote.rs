// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what the CAS reads and writes of the bucket (board 15894), under its prefix alone:
//!
//! - `packs/<yyyymmdd>/<id>.pack`: packs (`format`), each put once by the host that closed it. A
//!   blob is read by the range of its stored bytes alone, then checked: its CRC, its SHA-256.
//! - `index/<yyyymmdd>/<millis>-<random>.idx`: index manifests, each listing the tables of the
//!   packs a host uploaded since its last. As the daemon starts, it reads every manifest, then the
//!   table of every pack none lists (a host's last packs before it crashed); and every
//!   `[cas].manifest_secs` after, the manifests of today and yesterday it hasn't read
//!   ([`keep_up`]). So that a host knows where in the bucket every blob is, whoever uploaded it,
//!   its index bounding how many.
//! - `ac/<sha256>`: action results, each wrapped with where its outputs are (`format`), written
//!   once they are in the bucket ([`super::upload`]), the newest kept.
//!
//! What is read of manifests and actions' wrappers is bounded by their formats' largest
//! ([`format::MAX_MANIFEST_BYTES`], [`format::MAX_ACTION_BYTES`]), whatever the object is.

use super::format::{self, ActionResult, Listed, Sha, Table};
use super::{Cas, Digest, Remote};
use bucket_cell::bucket::{Bucket as _, ByteRange, Error, Listing, Page, PutMode};
use futures::StreamExt as _;
use sha2::Digest as _;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore, watch};
use tonic::Status;

/// How long a read of the bucket a caller waits for takes at most.
const DEADLINE: Duration = Duration::from_secs(30);

/// How many packs' tables are read at once.
pub(super) const READS_AT_ONCE: usize = 16;

/// How many index manifests (each up to [`format::MAX_MANIFEST_BYTES`], 10 MiB) are downloaded in
/// flight at once so streaming discovery bounds peak memory (review 517 finding 3311).
const MANIFEST_READS_AT_ONCE: usize = 4;

/// The suffix of a pack read first for its table: most packs' whole.
const FIRST_SUFFIX: u64 = 64 << 10;

/// Cooldown after an empty on-demand manifest refresh, bounding R2 `LIST` rate under continuous
/// miss storms while keeping post-`Flush` reads linearizable (review 517 findings 3313, 3314).
const MANIFEST_EMPTY_COOLDOWN: Duration = Duration::from_millis(250);

/// Cooldown after an empty on-demand unlisted-pack scan.
const PACK_EMPTY_COOLDOWN: Duration = Duration::from_millis(250);

/// Maximum time a caller waits for a coalesced on-demand R2 refresh before failing `UNAVAILABLE`
/// (review 517 finding 3312).
pub(super) const REFRESH_WAIT: Duration = Duration::from_secs(10);

/// Per-generation completion channel so each waiter reads the exact outcome of its own scan
/// without reacquiring [`Refresher::state`] while holding a `watch::Ref` (eliminating AB-BA lock
/// inversion and error-history eviction; review 526 findings 3381, 3388).
type DoneTx = watch::Sender<Option<Result<(), String>>>;
type DoneRx = watch::Receiver<Option<Result<(), String>>>;

#[derive(Default)]
struct RefreshSlot {
    /// Currently running scan's start instant (strictly before R2 `LIST`) and completion channel.
    running: Option<(Instant, DoneTx)>,
    /// Queued next scan's completion channel (will start strictly after every waiter that joined it).
    queued: Option<DoneTx>,
    /// Earliest instant a new scan may start after an empty scan.
    empty_until: Option<Instant>,
}

impl RefreshSlot {
    fn schedule(&mut self, arrived: Instant) -> (DoneRx, bool) {
        if let Some((started, tx)) = &self.running
            && *started >= arrived
        {
            return (tx.subscribe(), false);
        }
        if let Some(tx) = &self.queued {
            return (tx.subscribe(), false);
        }
        let (tx, rx) = watch::channel(None);
        self.queued = Some(tx);
        (rx, true)
    }

    fn take_if_ready(&mut self, now: Instant) -> Result<bool, Instant> {
        if self.queued.is_none() {
            return Ok(false);
        }
        if let Some(until) = self.empty_until
            && now < until
        {
            return Err(until);
        }
        let tx = self.queued.take().unwrap();
        self.running = Some((now, tx));
        Ok(true)
    }

    fn finish(
        &mut self,
        learned: usize,
        err: Option<String>,
        cooldown: Duration,
    ) -> Option<DoneTx> {
        let tx = self.running.take().map(|(_, tx)| tx);
        if err.is_some() || learned > 0 {
            self.empty_until = None;
        } else {
            self.empty_until = Some(Instant::now() + cooldown);
        }
        tx
    }
}

#[derive(Default)]
struct RefreshState {
    manifests: RefreshSlot,
    packs: RefreshSlot,
    /// Alternates priority between manifest and pack scans so continuous manifest discoveries
    /// cannot starve a queued pack scan (review 526 finding 3389).
    prefer_packs: bool,
}

enum NextWork {
    RunManifests,
    RunPacks,
    WaitUntil(Instant),
    Idle,
}

/// Coalesced, rate-limited, linearizable single-flight coordinator between
/// `GetBlob`/`FindMissingBlobs` misses and [`keep_up`]'s R2 index reader (board 15899, review 517
/// findings 3312–3314, review 526 findings 3381, 3388, 3389).
///
/// Every caller joins either an in-flight scan that started at or after its arrival or a queued
/// scan scheduled after any active empty-scan cooldown, guaranteeing:
/// - linearizable post-`Flush` reads (no stale negative returned inside a cooldown),
/// - strict rate limiting under continuous miss storms (all overlapping misses share one queued
///   scan after the cooldown expires),
/// - round-robin fairness between manifest and pack scans, and
/// - deadlock-free, lossless per-generation error propagation when R2 is unreachable or times out.
/// Fixed 256 KiB lock-free Bloom filter over `(sha, size)` digests observed in the bucket
/// (`bootstrap`, incremental manifest/pack refreshes, and local uploads/confirmed reads).
///
/// Allows `GetBlob` and `FindMissingBlobs` to reject genuinely absent digests in O(1) without
/// scanning the manifest corpus when the bounded in-memory digest index has evicted entries,
/// eliminating `UNAVAILABLE` loops on busy buckets with more than `max_manifests` manifests
/// (review 564 #3629). Only consulted after `bootstrap` completes so it can never return a false
/// negative.
const BLOOM_BITS: usize = 1 << 21;
const BLOOM_WORDS: usize = BLOOM_BITS / 64;

struct BucketBloom {
    words: Box<[AtomicU64]>,
}

impl BucketBloom {
    fn new() -> Self {
        let mut words = Vec::with_capacity(BLOOM_WORDS);
        words.resize_with(BLOOM_WORDS, || AtomicU64::new(0));
        Self { words: words.into_boxed_slice() }
    }

    #[inline]
    fn probes(digest: &Digest) -> [(usize, u64); 4] {
        // SHA-256 already provides four independent 64-bit lanes; mix `digest.size` with distinct
        // odd golden-ratio multipliers so wrong-length queries hash independently too.
        const SALTS: [u64; 4] = [
            0x9e37_79b9_7f4a_7c15,
            0xbf58_476d_1ce4_e5b9,
            0x94d0_49bb_1331_11eb,
            0xd6e8_feb8_6659_fd93,
        ];
        let mut out = [(0usize, 0u64); 4];
        for i in 0..4 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&digest.sha[i * 8..(i + 1) * 8]);
            let mixed = u64::from_le_bytes(lane)
                ^ digest.size.wrapping_mul(SALTS[i]).rotate_left((i as u32) * 13);
            let bit = (mixed as usize) & (BLOOM_BITS - 1);
            out[i] = (bit >> 6, 1u64 << (bit & 63));
        }
        out
    }

    fn insert(&self, digest: Digest) {
        for (word, mask) in Self::probes(&digest) {
            self.words[word].fetch_or(mask, Ordering::Release);
        }
    }

    fn might_contain(&self, digest: &Digest) -> bool {
        for (word, mask) in Self::probes(digest) {
            if self.words[word].load(Ordering::Acquire) & mask == 0 {
                return false;
            }
        }
        true
    }
}

/// Maximum number of unresolved digests whose multi-retry evicted-scan progress is tracked in
/// [`Refresher::evicted_progress`]: 2x [`super::MOST_DIGESTS`] so any legal RPC batch up to
/// 16,384 digests fits without self-eviction (boards 16056, 16057 / review 565 #3635, #3636,
/// review 566 #3637).
const EVICTED_PROGRESS_LIMIT: u64 = (super::MOST_DIGESTS as u64) * 2;

/// Monotonic scan position within one phase (`manifests` or `packs`) in canonical order: day
/// prefixes descending (newest day first), highest covered object key ascending, opaque page
/// index ascending within that lineage, and last cleanly scanned object key ascending within the
/// current page (boards 16056, 16057 / review 565 #3635, #3636, review 567 #3643, review 568
/// #3650).
///
/// `page_token` is ALWAYS `None` (page 0) or an exact opaque [`Listing::next`] cursor returned by
/// `ObjectBucket::list_delimited` — never an object key. Combining multiple digests only advances
/// digests whose prior cursor matches the selected scan start cursor identically (including
/// `covered_key` and `page_token`), so independent listings across a mutable day can never credit
/// one digest with another listing's page boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PhaseProgress {
    NotStarted,
    /// Every object before `(day, covered_key, page_index, after_key)` in this listing lineage has
    /// been checked. Resuming lists `day` with `Page { after: page_token }` and skips objects with
    /// `key <= after_key` client-side.
    At {
        day: String,
        covered_key: Option<String>,
        page_index: u64,
        page_token: Option<String>,
        after_key: Option<String>,
    },
    Complete,
}

impl Ord for PhaseProgress {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::NotStarted, Self::NotStarted) | (Self::Complete, Self::Complete) => {
                Ordering::Equal
            }
            (Self::NotStarted, _) | (_, Self::Complete) => Ordering::Less,
            (Self::Complete, _) | (_, Self::NotStarted) => Ordering::Greater,
            (
                Self::At {
                    day: d1,
                    covered_key: c1,
                    page_index: p1,
                    page_token: t1,
                    after_key: k1,
                },
                Self::At {
                    day: d2,
                    covered_key: c2,
                    page_index: p2,
                    page_token: t2,
                    after_key: k2,
                },
            ) => {
                // Newer days come EARLIER in canonical scan order (descending day order).
                // Within a day, order by highest covered object key, then page_index, then
                // intra-page after_key, breaking ties on page_token so `Ord` is a strict total
                // order consistent with derived `Eq` (review 568 #3650).
                d2.cmp(d1)
                    .then_with(|| c1.cmp(c2))
                    .then_with(|| p1.cmp(p2))
                    .then_with(|| k1.cmp(k2))
                    .then_with(|| t1.cmp(t2))
            }
        }
    }
}

impl PartialOrd for PhaseProgress {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug)]
struct ScanProgress {
    manifests: PhaseProgress,
    packs: PhaseProgress,
    /// Monotonic generation at which this digest was registered in `evicted_progress`: a cached
    /// root day-prefix listing may only be reused if its `enum_gen >= registered_gen` so a fresh
    /// lookup never inherits a root snapshot that predates a newly uploaded day (review 570
    /// #3657).
    registered_gen: u64,
    /// Coordinate captured directly by `remote::learn` if a newly uploaded manifest/pack containing
    /// this digest arrived between evicted-scan retries (even if `index_entries = 1` evicted it
    /// during refresh).
    discovered: Option<Remote>,
}

/// Maximum number of day prefixes buffered during resumable root enumeration (`~180 years` of
/// daily prefixes; board 16064). Exceeding this cap returns an explicit error instead of silently
/// truncating or exhausting memory.
const MAX_DAY_PREFIXES: usize = 65_536;

/// Inactivity timeout for a cached/partial root day-prefix enumeration (board 16064, review 570
/// #3656): renewed on every successful root page so active multi-page listings never expire while
/// advancing.
const ROOT_ENUM_TTL: Duration = Duration::from_secs(30);

/// Maximum number of concurrent partial root enumeration cursors retained per phase so unrelated
/// newer lookups do not evict an active older lookup's root cursor (review 570 #3658).
const MAX_PARTIAL_ROOT_CURSORS: usize = 4;

struct RootEnum {
    enum_gen: u64,
    prefixes: Vec<String>,
    next_token: Option<String>,
    last_progress_at: Instant,
}

#[derive(Default)]
struct RootEnumPhase {
    complete: Option<RootEnum>,
    partials: Vec<RootEnum>,
}

impl RootEnumPhase {
    fn prune_expired(&mut self) {
        if self.complete.as_ref().is_some_and(|e| e.last_progress_at.elapsed() >= ROOT_ENUM_TTL) {
            self.complete = None;
        }
        self.partials.retain(|e| e.last_progress_at.elapsed() < ROOT_ENUM_TTL);
    }

    fn take_for(&mut self, min_gen: u64) -> Result<(u64, Vec<String>), Option<RootEnum>> {
        self.prune_expired();
        if let Some(done) = self.complete.as_ref()
            && done.enum_gen >= min_gen
        {
            return Ok((done.enum_gen, done.prefixes.clone()));
        }
        // Resume the most-advanced partial cursor valid for `min_gen` without disturbing older
        // cursors belonging to other in-flight lookups (#3657, #3658).
        let best = self
            .partials
            .iter()
            .enumerate()
            .filter(|(_, e)| e.enum_gen >= min_gen)
            .max_by_key(|(_, e)| (e.prefixes.len(), e.enum_gen))
            .map(|(idx, _)| idx);
        Err(best.map(|idx| self.partials.remove(idx)))
    }

    fn save_partial(&mut self, entry: RootEnum) {
        self.prune_expired();
        self.partials.push(entry);
        if self.partials.len() > MAX_PARTIAL_ROOT_CURSORS {
            // Keep the most-advanced partial cursors (by prefixes collected, then newest gen).
            if let Some((drop_idx, _)) =
                self.partials.iter().enumerate().min_by_key(|(_, e)| (e.prefixes.len(), e.enum_gen))
            {
                self.partials.remove(drop_idx);
            }
        }
    }

    fn save_complete(&mut self, entry: RootEnum) {
        self.prune_expired();
        let entry_gen = entry.enum_gen;
        self.partials.retain(|p| p.enum_gen > entry_gen);
        if self.complete.as_ref().is_none_or(|prev| entry_gen >= prev.enum_gen) {
            self.complete = Some(entry);
        }
    }
}

#[derive(Default)]
struct RootEnumCache {
    next_generation: u64,
    manifests: RootEnumPhase,
    packs: RootEnumPhase,
}

impl RootEnumCache {
    fn next_gen(&mut self) -> u64 {
        self.next_generation = self.next_generation.saturating_add(1);
        self.next_generation
    }

    fn slot(&mut self, packs: bool) -> &mut RootEnumPhase {
        if packs { &mut self.packs } else { &mut self.manifests }
    }

    fn clear_cursors(&mut self) {
        self.manifests = RootEnumPhase::default();
        self.packs = RootEnumPhase::default();
    }
}

pub(crate) struct Refresher {
    state: Mutex<RefreshState>,
    kick: Notify,
    /// Serializes bounded on-demand coordinate recovery scans after index eviction so concurrent
    /// miss storms cannot launch unbounded parallel full-bucket scans (boards 15954, 15979).
    evicted_gate: Semaphore,
    /// Per-digest monotonic `(manifests, packs)` scan continuation preserved across budget-exhausted
    /// retries so Bloom-positive misses above `max_manifests` prove absence and Phase 2 pack
    /// recovery reaches past the 256th unlisted pack (boards 16056, 16057 / review 565 #3635,
    /// #3636). Leaf lock: never acquire `Cas::index`, `retired`, `retired_packs`, or `state` while
    /// holding this mutex.
    evicted_progress: Mutex<super::Bounded<Digest, ScanProgress>>,
    /// Resumable root day-prefix enumeration state for Phase 1 (`_cas/index/`) and Phase 2
    /// (`_cas/packs/`) so root listings exceeding `max_pages` or the per-call deadline make
    /// forward progress across retries (board 16064). Leaf lock, only accessed under
    /// `evicted_gate`.
    root_enum: Mutex<RootEnumCache>,
    /// Fast lock-free flag avoiding `evicted_progress` lock in `remote::learn` when empty.
    has_evicted_progress: AtomicBool,
    /// Lock-free filter of every digest observed in the bucket; queried only once `bloom_complete`
    /// is true (review 564 #3629).
    bucket_bloom: BucketBloom,
    bloom_complete: AtomicBool,
    /// Leaf cache of live-verified `(pack_key -> (table_fp, meta_version_hash))` updated by
    /// `read_unlisted_packs` so `lookup_evicted_inner` Phase 2 only skips a manifest-seen pack
    /// when its current bucket listing object version is already certified against that exact
    /// manifest table fingerprint (review 730 #4474). Leaf lock: never acquire with other locks.
    certified_packs: Mutex<super::Bounded<Arc<str>, ([u8; 32], u64)>>,
    /// Targeted historical `404 NotFound`-retired pack keys prioritized by foreground `GetBlob` /
    /// `FindMissingBlobs` misses so `reconcile_not_found_retired_packs` probes them first within
    /// its bounded per-refresh budget (board 16551, review 781 #4657). Leaf lock.
    prioritized_retired_probes: Mutex<std::collections::VecDeque<Arc<str>>>,
    /// Last transient probe/verification/budget error per historical `404 NotFound`-retired pack
    /// key (`(message, budget_deferred)`) so callers requesting digests from that pack receive
    /// `UNAVAILABLE` instead of false `NOT_FOUND`, while multi-pass callers distinguish budget
    /// deferral from real I/O failures (board 16551, review 787 #4686, review 799 #4757). Leaf
    /// lock.
    retired_probe_errors: Mutex<super::Bounded<Arc<str>, (String, bool)>>,
    /// Monotonic counter incremented on every `reconcile_not_found_retired_packs` pass, paired
    /// with `retired_probe_absent_gen` (sized to `RETIRED_LIMIT` and pruned to the live eligible
    /// `not_found_retired_pack_keys()` set before inserting) so callers require a conclusive
    /// post-request absence proof without healthy listings ever evicting their own proof
    /// (review 790 #4713, review 840 #4934) and without certifying skipped pending-reconcile or
    /// newly-retired packs as absent (board 16643, review 841 #4935).
    retired_probe_pass: AtomicU64,
    retired_probe_absent_gen: Mutex<super::Bounded<Arc<str>, u64>>,
}

impl Refresher {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::default(),
            kick: Notify::new(),
            evicted_gate: Semaphore::new(1),
            evicted_progress: Mutex::new(super::Bounded::new(EVICTED_PROGRESS_LIMIT, |_| 1)),
            root_enum: Mutex::default(),
            has_evicted_progress: AtomicBool::new(false),
            bucket_bloom: BucketBloom::new(),
            bloom_complete: AtomicBool::new(false),
            certified_packs: Mutex::new(super::Bounded::new(EVICTED_PROGRESS_LIMIT, |_| 1)),
            prioritized_retired_probes: Mutex::default(),
            retired_probe_errors: Mutex::new(super::Bounded::new(EVICTED_PROGRESS_LIMIT, |_| 1)),
            retired_probe_pass: AtomicU64::new(0),
            retired_probe_absent_gen: Mutex::new(super::Bounded::new(super::RETIRED_LIMIT, |_| 1)),
        }
    }

    pub(crate) fn certify_pack(&self, key: &Arc<str>, table_fp: [u8; 32], meta_hash: Option<u64>) {
        let mut certified = self.certified_packs.lock().unwrap();
        if let Some(mh) = meta_hash {
            certified.insert(Arc::clone(key), (table_fp, mh));
        } else {
            certified.remove(key);
        }
    }

    pub(crate) fn uncertify_pack(&self, key: &Arc<str>) {
        self.certified_packs.lock().unwrap().remove(key);
    }

    /// Enqueues historical `404 NotFound`-retired pack keys requested by foreground callers so the
    /// next `reconcile_not_found_retired_packs` pass probes them first (board 16551).
    pub(crate) fn prioritize_retired_probes(&self, keys: Vec<Arc<str>>) {
        const LIMIT: usize = 256;
        let mut queue = self.prioritized_retired_probes.lock().unwrap();
        for key in keys {
            if queue.iter().any(|existing| existing == &key) {
                continue;
            }
            if queue.len() >= LIMIT {
                queue.pop_front();
            }
            queue.push_back(key);
        }
    }

    /// Takes up to `max` active keys from `prioritized_retired_probes`, discarding inactive keys
    /// so stale entries never consume priority slots (board 16551, review 787 #4687).
    fn take_prioritized_retired_probes(&self, max: usize, active: &HashSet<&str>) -> Vec<Arc<str>> {
        let mut queue = self.prioritized_retired_probes.lock().unwrap();
        let mut taken = Vec::with_capacity(max.min(queue.len()));
        while taken.len() < max {
            let Some(key) = queue.pop_front() else {
                break;
            };
            if active.contains(key.as_ref()) {
                taken.push(key);
            }
        }
        taken
    }

    fn remaining_prioritized_active(&self, active: &HashSet<&str>) -> Vec<Arc<str>> {
        let mut queue = self.prioritized_retired_probes.lock().unwrap();
        queue.retain(|key| active.contains(key.as_ref()));
        queue.iter().cloned().collect()
    }

    fn snapshot_prioritized_retired_probes(&self) -> HashSet<Arc<str>> {
        self.prioritized_retired_probes.lock().unwrap().iter().cloned().collect()
    }

    fn drain_prioritized_retired(&self, mut should_remove: impl FnMut(&Arc<str>) -> bool) {
        let mut queue = self.prioritized_retired_probes.lock().unwrap();
        queue.retain(|key| !should_remove(key));
    }

    pub(crate) fn record_retired_probe_error(&self, key: &Arc<str>, err: String) {
        self.retired_probe_errors.lock().unwrap().insert(Arc::clone(key), (err, false));
    }

    pub(crate) fn record_retired_probe_deferred(&self, key: &Arc<str>, err: String) {
        self.retired_probe_errors.lock().unwrap().insert(Arc::clone(key), (err, true));
    }

    pub(crate) fn clear_retired_probe_error(&self, key: &str) {
        self.retired_probe_errors.lock().unwrap().remove(&Arc::<str>::from(key));
    }

    pub(crate) fn retired_probe_error(&self, key: &str) -> Option<String> {
        self.retired_probe_errors
            .lock()
            .unwrap()
            .peek(&Arc::<str>::from(key))
            .map(|(err, _)| err.clone())
    }

    pub(crate) fn retired_probe_error_info(&self, key: &str) -> Option<(String, bool)> {
        self.retired_probe_errors.lock().unwrap().peek(&Arc::<str>::from(key)).cloned()
    }

    pub(crate) fn retired_probe_pass(&self) -> u64 {
        self.retired_probe_pass.load(Ordering::Acquire)
    }

    fn next_retired_probe_pass(&self) -> u64 {
        self.retired_probe_pass.fetch_add(1, Ordering::AcqRel).saturating_add(1)
    }

    fn record_retired_probe_absent(&self, key: &Arc<str>, pass: u64) {
        self.retired_probe_absent_gen.lock().unwrap().insert(Arc::clone(key), pass);
    }

    fn record_retired_probes_absent<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a Arc<str>>,
        pass: u64,
    ) {
        let mut absent = self.retired_probe_absent_gen.lock().unwrap();
        for key in keys {
            absent.insert(Arc::clone(key), pass);
        }
    }

    fn retain_retired_probe_absent(&self, active: &HashSet<&str>) {
        self.retired_probe_absent_gen
            .lock()
            .unwrap()
            .retain_keys(|key| active.contains(key.as_ref()));
    }

    pub(crate) fn was_retired_pack_proved_absent_since(&self, key: &str, since_pass: u64) -> bool {
        self.retired_probe_absent_gen
            .lock()
            .unwrap()
            .peek(&Arc::<str>::from(key))
            .is_some_and(|&pass| pass > since_pass)
    }

    /// Whether `digest` still has unfinished resumable `lookup_evicted` progress so a subsequent
    /// retry resumes duplicate-pack recovery even without index evictions (board 16481, review
    /// 787 #4689).
    pub(crate) fn has_evicted_progress_for(&self, digest: &Digest) -> bool {
        if !self.has_evicted_progress.load(Ordering::Acquire) {
            return false;
        }
        self.evicted_progress.lock().unwrap().peek(digest).is_some()
    }

    pub(crate) fn is_pack_certified_at(
        &self,
        key: &str,
        expected_fp: [u8; 32],
        meta_hash: u64,
    ) -> bool {
        self.certified_packs
            .lock()
            .unwrap()
            .peek(&Arc::<str>::from(key))
            .is_some_and(|&(fp, mh)| fp == expected_fp && mh == meta_hash)
    }

    fn record_known(&self, _manifests: usize, _packs: usize, _pack_evictions: u64) {}

    /// Records `digest` in the bucket presence filter so evicted negative lookups never skip it.
    pub(crate) fn note_bucket_digest(&self, digest: Digest) {
        self.bucket_bloom.insert(digest);
    }

    /// If `digest` currently has an in-flight multi-retry evicted scan tracked in
    /// `evicted_progress`, attaches newly discovered bucket coordinate `remote` directly so
    /// concurrent refresh ingestion cannot evict it from a tiny `Cas::index` before the next retry
    /// (boards 16056, 16057).
    pub(crate) fn capture_discovered(&self, digest: Digest, remote: &Remote) {
        if !self.has_evicted_progress.load(Ordering::Acquire) {
            return;
        }
        let mut progress = self.evicted_progress.lock().unwrap();
        if let Some(entry) = progress.peek_mut(&digest) {
            entry.discovered = Some(remote.clone());
        }
    }

    /// Marks the bucket presence filter complete once initial full-bucket `bootstrap` succeeds.
    fn mark_bloom_complete(&self) {
        self.bloom_complete.store(true, Ordering::Release);
    }

    /// Whether `digest` might exist in the bucket according to the complete bucket filter. Always
    /// returns `true` until initial `bootstrap` completes so it never causes a false negative
    /// (review 564 #3629).
    pub(crate) fn might_be_in_bucket(&self, digest: &Digest) -> bool {
        !self.bloom_complete.load(Ordering::Acquire) || self.bucket_bloom.might_contain(digest)
    }

    /// Requests a linearizable on-demand refresh of unseen `_cas/index/` manifests (today +
    /// yesterday). Returns `Err` if R2 listing/reading failed or timed out.
    pub(crate) async fn refresh_manifests(&self) -> Result<(), String> {
        self.request(false).await
    }

    /// Requests a linearizable on-demand scan of unseen `_cas/packs/` suffix tables (today +
    /// yesterday), discovering packs uploaded after `flush_ms` before their host writes a manifest.
    pub(crate) async fn refresh_packs(&self) -> Result<(), String> {
        self.request(true).await
    }

    async fn request(&self, packs: bool) -> Result<(), String> {
        let arrived = Instant::now();
        let mut rx = {
            let mut state = self.state.lock().unwrap();
            let slot = if packs { &mut state.packs } else { &mut state.manifests };
            let (rx, notify) = slot.schedule(arrived);
            if notify {
                self.kick.notify_one();
            }
            rx
        };
        match tokio::time::timeout(REFRESH_WAIT, rx.wait_for(Option::is_some)).await {
            Ok(Ok(done)) => done.as_ref().expect("wait_for guarantees Some").clone(),
            // Translate the failure to the caller's error type.
            Ok(Err(_)) => Err("CAS index reader stopped".to_owned()),
            Err(_) => Err(format!("refreshing the bucket index timed out after {REFRESH_WAIT:?}")),
        }
    }

    fn next_work(&self, now: Instant) -> NextWork {
        let mut state = self.state.lock().unwrap();
        let mut wait_until: Option<Instant> = None;
        let order = if state.prefer_packs { [true, false] } else { [false, true] };
        for packs in order {
            let slot = if packs { &mut state.packs } else { &mut state.manifests };
            match slot.take_if_ready(now) {
                Ok(true) => {
                    state.prefer_packs = !packs;
                    return if packs { NextWork::RunPacks } else { NextWork::RunManifests };
                }
                Ok(false) => {}
                Err(until) => {
                    wait_until = Some(match wait_until {
                        Some(earlier) => earlier.min(until),
                        None => until,
                    });
                }
            }
        }
        match wait_until {
            Some(until) => NextWork::WaitUntil(until),
            None => NextWork::Idle,
        }
    }

    fn finish_manifests(&self, learned: usize, err: Option<String>, cooldown: Duration) {
        let result = match &err {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        };
        let tx = {
            let mut state = self.state.lock().unwrap();
            state.manifests.finish(learned, err, cooldown)
        };
        // Publish outside `self.state` so no watch lock is ever taken while holding `self.state`.
        if let Some(tx) = tx {
            tx.send_replace(Some(result));
        }
    }

    fn finish_packs(&self, learned: usize, err: Option<String>, cooldown: Duration) {
        let result = match &err {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        };
        // Skip the empty-scan cooldown while prioritized retired historical packs remain queued so
        // multi-pass batches (> 24 retired packs) advance immediately (review 799 #4757).
        let has_more_prio = !self.prioritized_retired_probes.lock().unwrap().is_empty();
        let effective_cooldown = if has_more_prio { Duration::ZERO } else { cooldown };
        let tx = {
            let mut state = self.state.lock().unwrap();
            state.packs.finish(learned, err, effective_cooldown)
        };
        if let Some(tx) = tx {
            tx.send_replace(Some(result));
        }
    }
}

/// Result of an ordinary bucket range GET (`remote::read`): separates verified payload bytes (safe
/// to return to byte readers) from whether `confirm_remote_if_current` confirmed the coordinate as
/// a current durable bucket location (`confirmed`) or validated it under direct live-suffix rules
/// for `RejectAll` packs (`verified_direct`; review 678 #4263, review 680 #4288).
#[derive(Debug)]
pub(crate) struct ReadOutcome {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) confirmed: bool,
    pub(crate) verified_direct: bool,
}

/// Outcome of [`read_at_gen`], preserving whether a negative read (`404`, range past pack size,
/// or checksum mismatch) was superseded by a newer pack/coordinate mutation so callers can retry
/// discovery instead of treating a moved blob as absent (review 685 #4305, board 16310).
#[derive(Debug)]
pub(crate) enum ReadAtGen {
    Found(ReadOutcome),
    Missing,
    Superseded,
}

/// Reads `digest` from `remote` in the bucket, checking its CRC and SHA-256: its uncompressed
/// bytes plus whether `remote` was confirmed/verified at the current generation, or `None` if it
/// isn't there or isn't `digest`, which forgets it (its whole pack if the pack is gone). On an I/O
/// error, says so, forgetting nothing of what it holds. The empty blob is read of no pack, nor any
/// place of it noted (review 509 finding 3222): every host has it.
pub(crate) async fn read(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
) -> Result<Option<ReadOutcome>, String> {
    let seen_gen = cas.quarantine_gen();
    match read_at_gen(cas, digest, remote, seen_gen).await? {
        ReadAtGen::Found(outcome) => Ok(Some(outcome)),
        ReadAtGen::Missing | ReadAtGen::Superseded => Ok(None),
    }
}

/// Like [`read`], fencing metadata confirmation/retirement against an earlier `seen_gen` captured
/// by the caller (e.g., before reading a Phase 2 live pack suffix, so a replacement reconciled
/// between suffix discovery and payload GET cannot combine two pack versions; review 683 #4303),
/// and surfacing [`ReadAtGen::Superseded`] when a negative read's retirement was rejected due to a
/// newer pack/coordinate mutation (review 685 #4305, board 16310).
pub(crate) async fn read_at_gen(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
    seen_gen: u64,
) -> Result<ReadAtGen, String> {
    let stored = remote.stored;
    if stored.raw_len != digest.size {
        return Ok(ReadAtGen::Missing);
    }
    if stored.len == 0 {
        return Ok(match stored.unpack(&digest.sha, &[]) {
            Ok(bytes) => ReadAtGen::Found(ReadOutcome {
                bytes: Arc::from(bytes),
                confirmed: true,
                verified_direct: true,
            }),
            // Invalid empty payload cannot satisfy this digest.
            Err(_) => ReadAtGen::Missing,
        });
    }
    let Some(end) = stored.offset.checked_add(stored.len) else {
        return Ok(ReadAtGen::Missing);
    };
    let range = ByteRange::Bounded(stored.offset..end);
    let read = tokio::time::timeout(DEADLINE, cas.bucket.get_range(&remote.key, range)).await;
    let bytes = match read {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(Error::NotFound)) => {
            log::warn!("cladefsd: CAS: {} not in the bucket, as was said: forgotten", remote.key);
            return Ok(
                if cas.retire_pack_and_coord_if_current(&remote.key, &digest.sha, remote, seen_gen)
                {
                    ReadAtGen::Missing
                } else {
                    ReadAtGen::Superseded
                },
            );
        }
        Ok(Err(err)) => {
            // Distinguish an out-of-range peer hint (HTTP 416 / range past EOF) or vanished pack
            // from a real bucket outage so invalid hints are retired and fall through to discovery
            // (review 526 finding 3392, review 509 finding 3223).
            match tokio::time::timeout(DEADLINE, cas.bucket.head(&remote.key)).await {
                Ok(Err(Error::NotFound)) => {
                    log::warn!(
                        "cladefsd: CAS: {} not in the bucket, as was said: forgotten",
                        remote.key
                    );
                    return Ok(
                        if cas.retire_pack_and_coord_if_current(
                            &remote.key,
                            &digest.sha,
                            remote,
                            seen_gen,
                        ) {
                            ReadAtGen::Missing
                        } else {
                            ReadAtGen::Superseded
                        },
                    );
                }
                Ok(Ok(meta)) if end > meta.size => {
                    log::warn!(
                        "cladefsd: CAS: {} range {}..{} past pack size {}: forgotten",
                        remote.key,
                        stored.offset,
                        end,
                        meta.size
                    );
                    return Ok(if cas.retire_if_current(&digest.sha, remote, seen_gen) {
                        ReadAtGen::Missing
                    } else {
                        ReadAtGen::Superseded
                    });
                }
                _ => {
                    return Err(format!(
                        "reading {} of {}: {err}",
                        format::hex(&digest.sha),
                        remote.key
                    ));
                }
            }
        }
        Err(_) => return Err(format!("reading {}: no answer within {DEADLINE:?}", remote.key)),
    };
    let unpack = || stored.unpack(&digest.sha, &bytes);
    let unpacked = match stored.len >= 1 << 20 {
        true => host_fs::blocking_async(unpack).await,
        false => unpack(),
    };
    match unpacked {
        Ok(blob) => {
            bucket_cell::buggify::probe("cas_hit_bucket");
            cas.counts.from_bucket.fetch_add(1, Ordering::Relaxed);
            let outcome = cas.confirm_remote_if_current(digest.sha, remote.clone(), seen_gen);
            #[cfg(test)]
            {
                let pause = cas.after_bucket_read_pause.lock().unwrap().take();
                if let Some((entered, proceed)) = pause {
                    let _ = entered.send(());
                    let _ = proceed.await;
                }
            }
            Ok(ReadAtGen::Found(ReadOutcome {
                bytes: blob.into(),
                confirmed: outcome.confirmed,
                verified_direct: outcome.verified_direct,
            }))
        }
        Err(err) => {
            bucket_cell::buggify::probe("cas_corrupt_detected");
            cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
            log::error!(
                "cladefsd: CAS: {} at {}: {err}: forgotten",
                format::hex(&digest.sha),
                remote.key
            );
            Ok(if cas.retire_if_current(&digest.sha, remote, seen_gen) {
                ReadAtGen::Missing
            } else {
                ReadAtGen::Superseded
            })
        }
    }
}

/// Outcome of [`read_stream`]: distinguishes whether any bytes were already forwarded to the
/// caller's gRPC stream (so a pre-first-byte miss/404 can still fall through to discovery/retry,
/// while a mid-stream error terminates the stream cleanly).
#[derive(Debug)]
pub(crate) enum StreamReadOutcome {
    /// Bytes (or a terminal mid-stream error) were sent to `tx`.
    Streamed,
    /// Coordinate was absent/stale before any byte was sent to `tx`.
    Missing,
    /// Negative read's retirement was superseded before any byte was sent to `tx`.
    Superseded,
    /// Transient bucket I/O error before any byte was sent to `tx`.
    Failed(String),
}

/// Slice size for streaming ranged bucket GETs of large raw CAS blobs (4 MiB).
const BUCKET_STREAM_SLICE: u64 = 4 << 20;

/// Streams `req_len` bytes starting at `req_offset` of `digest` from `remote` in the bucket into
/// `tx` in chunks of at most `STREAM_CHUNK` (1 MiB) without holding large raw blobs whole in
/// memory (board 15908). Always verifies full-blob CRC32C and SHA-256 (even for ranged or
/// zero-length reads) and holds back the final chunk (or empty chunk) until verification succeeds
/// so corrupt bytes or deleted packs can never return `Ok` (review 861 #5039/#5040).
pub(crate) async fn read_stream(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
    seen_gen: u64,
    req_offset: u64,
    req_len: u64,
    tx: &tokio::sync::mpsc::Sender<Result<super::proto::GetBlobResponse, tonic::Status>>,
) -> StreamReadOutcome {
    use sha2::Digest as _;
    let stored = remote.stored;
    if stored.raw_len != digest.size {
        return StreamReadOutcome::Missing;
    }
    let Some(req_end) = req_offset.checked_add(req_len) else {
        return StreamReadOutcome::Missing;
    };
    if req_end > digest.size {
        return StreamReadOutcome::Missing;
    }
    // Compressed blobs are bounded to `<= MAX_UNARY_BLOB` by `Stored::plausible`; verify via
    // `read_at_gen` and emit the requested range (or a verified empty chunk if `req_len == 0`).
    if stored.encoding != format::Encoding::Raw {
        return match read_at_gen(cas, digest, remote, seen_gen).await {
            Ok(ReadAtGen::Found(outcome)) => {
                if req_len == 0 {
                    // A closed channel means the receiver has gone.
                    let _ = tx
                        .send(Ok(super::proto::GetBlobResponse {
                            data: Vec::new(),
                            offset: req_offset,
                        }))
                        .await;
                    return StreamReadOutcome::Streamed;
                }
                let start = req_offset as usize;
                let end = req_end as usize;
                let slice = outcome.bytes.get(start..end).unwrap_or_default();
                let mut pos = 0usize;
                while pos < slice.len() {
                    let take = (slice.len() - pos).min(format::STREAM_CHUNK);
                    if tx
                        .send(Ok(super::proto::GetBlobResponse {
                            data: slice[pos..pos + take].to_vec(),
                            offset: req_offset + pos as u64,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    pos += take;
                }
                StreamReadOutcome::Streamed
            }
            Ok(ReadAtGen::Missing) => StreamReadOutcome::Missing,
            Ok(ReadAtGen::Superseded) => StreamReadOutcome::Superseded,
            Err(err) => StreamReadOutcome::Failed(err),
        };
    }
    if stored.len != stored.raw_len {
        return StreamReadOutcome::Missing;
    }
    let Some(range_end) = stored.offset.checked_add(stored.len) else {
        return StreamReadOutcome::Missing;
    };
    if tx.is_closed() {
        return StreamReadOutcome::Streamed;
    }
    // Pin the live object's version/size with an initial `HEAD` and enforce `If-Match` / version
    // matching on every 4 MiB range GET so concurrent replacement cannot mix two object versions
    // (review 865 #5078). Abort promptly on receiver cancellation (#5085).
    let head = tokio::select! {
        biased;
        () = tx.closed() => return StreamReadOutcome::Streamed,
        res = tokio::time::timeout(DEADLINE, cas.bucket.head(&remote.key)) => res,
    };
    let pinned = match head {
        Ok(Ok(meta)) if range_end > meta.size => {
            let retired = cas.retire_if_current(&digest.sha, remote, seen_gen);
            return if retired {
                StreamReadOutcome::Missing
            } else {
                StreamReadOutcome::Superseded
            };
        }
        Ok(Ok(meta)) => meta,
        Ok(Err(Error::NotFound)) => {
            log::warn!("cladefsd: CAS: {} not in the bucket, as was said: forgotten", remote.key);
            let retired =
                cas.retire_pack_and_coord_if_current(&remote.key, &digest.sha, remote, seen_gen);
            return if retired {
                StreamReadOutcome::Missing
            } else {
                StreamReadOutcome::Superseded
            };
        }
        Ok(Err(err)) => {
            return StreamReadOutcome::Failed(format!(
                "reading {} of {}: {err}",
                format::hex(&digest.sha),
                remote.key
            ));
        }
        // Report the expired deadline as a failed read or connection.
        Err(_) => {
            return StreamReadOutcome::Failed(format!(
                "reading {}: no answer within {DEADLINE:?}",
                remote.key
            ));
        }
    };
    let mut crc = extent_frame::Crc::new();
    let mut sha = sha2::Sha256::new();
    let mut sent_any = false;
    let mut pos = 0u64;
    let mut held_final: Option<(u64, Vec<u8>)> = None;
    while pos < digest.size {
        if tx.is_closed() {
            return StreamReadOutcome::Streamed;
        }
        let slice_len = (digest.size - pos).min(BUCKET_STREAM_SLICE);
        let Some(bucket_start) = stored.offset.checked_add(pos) else {
            return StreamReadOutcome::Missing;
        };
        let Some(bucket_end) = bucket_start.checked_add(slice_len) else {
            return StreamReadOutcome::Missing;
        };
        if bucket_end > range_end {
            return StreamReadOutcome::Missing;
        }
        let range = ByteRange::Bounded(bucket_start..bucket_end);
        let fetched = tokio::select! {
            biased;
            () = tx.closed() => return StreamReadOutcome::Streamed,
            res = tokio::time::timeout(
                DEADLINE,
                cas.bucket.get_range_meta(&remote.key, range, Some(&pinned.version)),
            ) => res,
        };
        let bytes = match fetched {
            Ok(Ok((bytes, slice_meta)))
                if bytes.len() as u64 == slice_len && slice_meta.size == pinned.size =>
            {
                bytes
            }
            Ok(Ok((short, slice_meta))) => {
                let msg = format!(
                    "reading {} of {}: unexpected range response (len={} want={slice_len}, size={} want={})",
                    format::hex(&digest.sha),
                    remote.key,
                    short.len(),
                    slice_meta.size,
                    pinned.size
                );
                if !sent_any {
                    return StreamReadOutcome::Failed(msg);
                }
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(tonic::Status::unavailable(msg))).await;
                return StreamReadOutcome::Streamed;
            }
            Ok(Err(Error::Precondition)) => {
                let msg = format!(
                    "reading {} of {}: object version changed mid-stream",
                    format::hex(&digest.sha),
                    remote.key
                );
                if !sent_any {
                    return StreamReadOutcome::Failed(msg);
                }
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(tonic::Status::unavailable(msg))).await;
                return StreamReadOutcome::Streamed;
            }
            Ok(Err(Error::NotFound)) => {
                log::warn!(
                    "cladefsd: CAS: {} not in the bucket, as was said: forgotten",
                    remote.key
                );
                let retired = cas.retire_pack_and_coord_if_current(
                    &remote.key,
                    &digest.sha,
                    remote,
                    seen_gen,
                );
                if !sent_any {
                    return if retired {
                        StreamReadOutcome::Missing
                    } else {
                        StreamReadOutcome::Superseded
                    };
                }
                // A closed channel means the receiver has gone.
                let _ = tx
                    .send(Err(tonic::Status::unavailable(format!(
                        "{}: vanished mid-stream from {}",
                        format::hex(&digest.sha),
                        remote.key
                    ))))
                    .await;
                return StreamReadOutcome::Streamed;
            }
            Ok(Err(err)) => {
                if !sent_any {
                    return StreamReadOutcome::Failed(format!(
                        "reading {} of {}: {err}",
                        format::hex(&digest.sha),
                        remote.key
                    ));
                }
                // A closed channel means the receiver has gone.
                let _ = tx
                    .send(Err(tonic::Status::unavailable(format!(
                        "reading {} of {}: {err}",
                        format::hex(&digest.sha),
                        remote.key
                    ))))
                    .await;
                return StreamReadOutcome::Streamed;
            }
            // Report the expired deadline as a failed read or connection.
            Err(_) => {
                let msg = format!("reading {}: no answer within {DEADLINE:?}", remote.key);
                if !sent_any {
                    return StreamReadOutcome::Failed(msg);
                }
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(tonic::Status::unavailable(msg))).await;
                return StreamReadOutcome::Streamed;
            }
        };
        crc.update(&bytes);
        sha.update(&bytes);
        // Emit only the intersection of `[pos .. pos + slice_len]` with `[req_offset .. req_end]`,
        // holding back the final requested chunk until full-blob CRC32C + SHA-256 succeed.
        let slice_end = pos + slice_len;
        let emit_start = pos.max(req_offset);
        let emit_end = slice_end.min(req_end);
        if emit_start < emit_end {
            let mut sub = (emit_start - pos) as usize;
            let sub_end = (emit_end - pos) as usize;
            while sub < sub_end {
                let take = (sub_end - sub).min(format::STREAM_CHUNK);
                let chunk_off = pos + sub as u64;
                let is_very_last = chunk_off + take as u64 == req_end;
                let data = bytes[sub..sub + take].to_vec();
                if is_very_last {
                    held_final = Some((chunk_off, data));
                } else {
                    sent_any = true;
                    if tx
                        .send(Ok(super::proto::GetBlobResponse { data, offset: chunk_off }))
                        .await
                        .is_err()
                    {
                        return StreamReadOutcome::Streamed;
                    }
                }
                sub += take;
            }
        }
        pos += slice_len;
    }
    let actual_crc = crc.finish();
    let actual_sha: Sha = sha.finalize().into();
    if actual_crc != stored.crc || actual_sha != digest.sha {
        bucket_cell::buggify::probe("cas_corrupt_detected");
        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
        log::error!(
            "cladefsd: CAS: {} at {}: corrupt during streaming bucket read: forgotten",
            format::hex(&digest.sha),
            remote.key
        );
        let retired = cas.retire_if_current(&digest.sha, remote, seen_gen);
        if !sent_any {
            return if retired {
                StreamReadOutcome::Missing
            } else {
                StreamReadOutcome::Superseded
            };
        }
        // A closed channel means the receiver has gone.
        let _ = tx
            .send(Err(tonic::Status::data_loss(format!(
                "{}: corrupt bytes in {}",
                format::hex(&digest.sha),
                remote.key
            ))))
            .await;
        return StreamReadOutcome::Streamed;
    }
    if req_len == 0 {
        // A closed channel means the receiver has gone.
        let _ = tx
            .send(Ok(super::proto::GetBlobResponse { data: Vec::new(), offset: req_offset }))
            .await;
    } else if let Some((offset, data)) = held_final {
        // A closed channel means the receiver has gone.
        let _ = tx.send(Ok(super::proto::GetBlobResponse { data, offset })).await;
    }
    bucket_cell::buggify::probe("cas_hit_bucket");
    cas.counts.from_bucket.fetch_add(1, Ordering::Relaxed);
    // A concurrent replacement wins. Never retry against newer metadata.
    let _ = cas.confirm_remote_if_current(digest.sha, remote.clone(), seen_gen);
    StreamReadOutcome::Streamed
}

/// Outcome of [`verify_at_gen`]: mirrors [`ReadAtGen`] without retaining large raw blob bytes in
/// memory (review 865 #5077/#5078).
pub(crate) enum VerifyAtGen {
    Found { confirmed: bool, verified_direct: bool },
    Missing,
    Superseded,
}

/// Verifies that `digest` is intact at `remote` in the bucket under `seen_gen` without
/// materializing large raw blobs whole in memory, pinning every 4 MiB range GET to the initial
/// `HEAD` object version so concurrent replacement cannot mix two versions (review 861 #5042,
/// review 865 #5077/#5078).
pub(crate) async fn verify_at_gen(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
    seen_gen: u64,
) -> Result<VerifyAtGen, String> {
    use sha2::Digest as _;
    let stored = remote.stored;
    if stored.raw_len != digest.size {
        return Ok(VerifyAtGen::Missing);
    }
    if stored.encoding != format::Encoding::Raw || stored.len <= format::MAX_UNARY_BLOB {
        return match read_at_gen(cas, digest, remote, seen_gen).await? {
            ReadAtGen::Found(outcome) => Ok(VerifyAtGen::Found {
                confirmed: outcome.confirmed,
                verified_direct: outcome.verified_direct,
            }),
            ReadAtGen::Missing => Ok(VerifyAtGen::Missing),
            ReadAtGen::Superseded => Ok(VerifyAtGen::Superseded),
        };
    }
    if stored.len != stored.raw_len {
        return Ok(VerifyAtGen::Missing);
    }
    let Some(range_end) = stored.offset.checked_add(stored.len) else {
        return Ok(VerifyAtGen::Missing);
    };
    let pinned = match tokio::time::timeout(DEADLINE, cas.bucket.head(&remote.key)).await {
        Ok(Ok(meta)) if range_end > meta.size => {
            let retired = cas.retire_if_current(&digest.sha, remote, seen_gen);
            return Ok(if retired { VerifyAtGen::Missing } else { VerifyAtGen::Superseded });
        }
        Ok(Ok(meta)) => meta,
        Ok(Err(Error::NotFound)) => {
            log::warn!("cladefsd: CAS: {} not in the bucket, as was said: forgotten", remote.key);
            let retired =
                cas.retire_pack_and_coord_if_current(&remote.key, &digest.sha, remote, seen_gen);
            return Ok(if retired { VerifyAtGen::Missing } else { VerifyAtGen::Superseded });
        }
        Ok(Err(err)) => {
            return Err(format!("verifying {} of {}: {err}", format::hex(&digest.sha), remote.key));
        }
        Err(_) => {
            return Err(format!("verifying {}: no answer within {DEADLINE:?}", remote.key));
        }
    };
    let mut crc = extent_frame::Crc::new();
    let mut sha = sha2::Sha256::new();
    let mut pos = 0u64;
    while pos < digest.size {
        let slice_len = (digest.size - pos).min(BUCKET_STREAM_SLICE);
        let Some(bucket_start) = stored.offset.checked_add(pos) else {
            return Ok(VerifyAtGen::Missing);
        };
        let Some(bucket_end) = bucket_start.checked_add(slice_len) else {
            return Ok(VerifyAtGen::Missing);
        };
        if bucket_end > range_end {
            return Ok(VerifyAtGen::Missing);
        }
        let range = ByteRange::Bounded(bucket_start..bucket_end);
        let bytes = match tokio::time::timeout(
            DEADLINE,
            cas.bucket.get_range_meta(&remote.key, range, Some(&pinned.version)),
        )
        .await
        {
            Ok(Ok((bytes, slice_meta)))
                if bytes.len() as u64 == slice_len && slice_meta.size == pinned.size =>
            {
                bytes
            }
            Ok(Ok((short, slice_meta))) => {
                return Err(format!(
                    "verifying {} of {}: unexpected range response (len={} want={slice_len}, size={} want={})",
                    format::hex(&digest.sha),
                    remote.key,
                    short.len(),
                    slice_meta.size,
                    pinned.size
                ));
            }
            Ok(Err(Error::Precondition)) => {
                return Err(format!(
                    "verifying {} of {}: object version changed during verification",
                    format::hex(&digest.sha),
                    remote.key
                ));
            }
            Ok(Err(Error::NotFound)) => {
                log::warn!(
                    "cladefsd: CAS: {} not in the bucket, as was said: forgotten",
                    remote.key
                );
                let retired = cas.retire_pack_and_coord_if_current(
                    &remote.key,
                    &digest.sha,
                    remote,
                    seen_gen,
                );
                return Ok(if retired { VerifyAtGen::Missing } else { VerifyAtGen::Superseded });
            }
            Ok(Err(err)) => {
                return Err(format!(
                    "verifying {} of {}: {err}",
                    format::hex(&digest.sha),
                    remote.key
                ));
            }
            Err(_) => {
                return Err(format!("verifying {}: no answer within {DEADLINE:?}", remote.key));
            }
        };
        crc.update(&bytes);
        sha.update(&bytes);
        pos += slice_len;
    }
    let actual_crc = crc.finish();
    let actual_sha: Sha = sha.finalize().into();
    if actual_crc != stored.crc || actual_sha != digest.sha {
        bucket_cell::buggify::probe("cas_corrupt_detected");
        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
        log::error!(
            "cladefsd: CAS: {} at {}: corrupt during streaming verification: forgotten",
            format::hex(&digest.sha),
            remote.key
        );
        let retired = cas.retire_if_current(&digest.sha, remote, seen_gen);
        return Ok(if retired { VerifyAtGen::Missing } else { VerifyAtGen::Superseded });
    }
    let outcome = cas.confirm_remote_if_current(digest.sha, remote.clone(), seen_gen);
    Ok(VerifyAtGen::Found {
        confirmed: outcome.confirmed,
        verified_direct: outcome.verified_direct,
    })
}

/// Verifies that `digest` is intact at `remote` in the bucket without materializing large raw
/// blobs whole in memory (review 861 #5042, review 865 #5077/#5078). Returns `Ok(Some(confirmed))`
/// when intact, `Ok(None)` when missing/corrupt/superseded, and `Err` on transient bucket outages.
pub(crate) async fn verify(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
) -> Result<Option<bool>, String> {
    let seen_gen = cas.quarantine_gen();
    match verify_at_gen(cas, digest, remote, seen_gen).await? {
        VerifyAtGen::Found { confirmed, .. } => Ok(Some(confirmed)),
        VerifyAtGen::Missing | VerifyAtGen::Superseded => Ok(None),
    }
}

/// Why a pack's table, or a manifest, was not read.
enum Unread {
    /// What the bucket holds is not one: passed over.
    Corrupt(String),
    /// The bucket returned an I/O error: read again later (review 501 finding 3167).
    Unavailable(String),
    /// The caller's per-scan wall-clock budget expired (review 566 #3640): treated as budget
    /// exhaustion rather than a bucket error so earlier completed batches keep their continuation.
    TimedOut(String),
}

/// Cryptographic fingerprint of a decoded pack [`Table`] (entry count plus every record's digest,
/// byte range, encoding, and CRC) so `upload::write_manifests` detects if a recovered remote pack
/// was replaced by a different same-length pack between reconciliation and manifest retry (board
/// 16140, review 615 #3863).
pub(super) fn table_fingerprint(table: &Table) -> [u8; 32] {
    table_fingerprint_entries(&table.entries)
}

pub(super) fn table_fingerprint_entries(entries: &[(Sha, format::Stored)]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update((entries.len() as u64).to_le_bytes());
    for (sha, stored) in entries {
        hasher.update(sha);
        hasher.update(stored.offset.to_le_bytes());
        hasher.update(stored.len.to_le_bytes());
        hasher.update(stored.raw_len.to_le_bytes());
        hasher.update([stored.encoding.code()]);
        hasher.update(stored.crc.to_le_bytes());
    }
    hasher.finalize().into()
}

/// Outcome of re-fetching a recovered `.up` pack's remote suffix table during manifest write
/// (board 16140, review 615 #3863).
pub(super) enum ReconciledTable {
    /// Remote object still has the exact size and table fingerprint verified at reconciliation.
    Matched(Table),
    /// Remote object disappeared (`404`): retire `key` as missing and discard the local `.up`.
    Gone,
    /// Remote object is corrupt: retire `key` as corrupt (preserving repair eligibility; review
    /// 730 #4473) and discard the local `.up`.
    Corrupt,
    /// Remote object was replaced by a different valid pack (different size or table fingerprint):
    /// invalidate stale coordinates for `key`, learn the replacement's table, and discard the
    /// stale local `.up` WITHOUT blacklisting `key` so the replacement stays visible.
    Replaced { size: u64, table: Table },
}

/// Result of stably reading a bucket pack's suffix table across concurrent object replacement
/// (board 16140, review 620 #3912, board 16455).
enum StableTable {
    Present { size: u64, table: Table, meta_hash: Option<u64> },
    NotFound,
    Corrupt { err: String, meta_hash: Option<u64> },
}

/// Error from [`read_table_meta_within`], distinguishing version-bound precondition/absence
/// failures from corrupt trailers and transient transport errors (board 16455, review 765).
enum ReadTableError {
    Corrupt(String),
    NotFound,
    VersionChanged,
    Unavailable(String),
    TimedOut(String),
}

/// Reads `key`'s metadata and suffix table via version-bound range GETs (`If-Match` / `version`
/// plus response `Meta` verification), retrying when a concurrent overwrite changes
/// `(meta.size, meta.version)` so a valid newer generation is never misclassified as corrupt and
/// a table fingerprint is never certified under another object version even across ABA rollbacks
/// (board 16140, review 620 #3912, board 16455, review 765).
async fn read_table_stable(cas: &Cas, key: &str) -> Result<StableTable, String> {
    read_table_stable_until(cas, key, None).await
}

async fn read_table_stable_until(
    cas: &Cas,
    key: &str,
    stop_at: Option<Instant>,
) -> Result<StableTable, String> {
    const MAX_ATTEMPTS: usize = 3;
    let remaining = |what: &str| -> Result<Duration, String> {
        match stop_at {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    Err(format!("{what} {key}: exceeded verification deadline"))
                } else {
                    Ok(left.min(DEADLINE))
                }
            }
            None => Ok(DEADLINE),
        }
    };
    for attempt in 0..MAX_ATTEMPTS {
        let wait = remaining("checking reconciled")?;
        let meta = match tokio::time::timeout(wait, cas.bucket.head(key)).await {
            Ok(Ok(meta)) => meta,
            Ok(Err(Error::NotFound)) => return Ok(StableTable::NotFound),
            Ok(Err(err)) => return Err(format!("checking reconciled {key}: {err}")),
            Err(_) => {
                return Err(format!("checking reconciled {key}: no answer within {wait:?}"));
            }
        };
        let meta_hash = meta_version_hash(&meta);
        let wait = remaining("reading reconciled")?;
        match read_table_meta_within(cas, key, meta.size, Some(&meta.version), wait).await {
            Ok((table, read_meta)) => {
                return Ok(StableTable::Present {
                    size: read_meta.size,
                    table,
                    meta_hash: meta_version_hash(&read_meta),
                });
            }
            Err(ReadTableError::VersionChanged) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    continue;
                }
                return Err(format!(
                    "reconciled {key} changed concurrently during verification (size {})",
                    meta.size
                ));
            }
            Err(ReadTableError::NotFound) => return Ok(StableTable::NotFound),
            Err(ReadTableError::Corrupt(err)) => {
                // Re-check HEAD before concluding the object is genuinely corrupt: if another
                // writer replaced `key` with a newer generation between `HEAD` and `get_range`,
                // retry against the new metadata instead of blacklisting a valid replacement.
                let wait = remaining("re-checking reconciled")?;
                match tokio::time::timeout(wait, cas.bucket.head(key)).await {
                    Ok(Ok(after))
                        if after.size != meta.size
                            || after.version != meta.version
                            || meta_version_hash(&after) != meta_hash =>
                    {
                        if attempt + 1 < MAX_ATTEMPTS {
                            continue;
                        }
                        return Err(format!(
                            "reconciled {key} changed concurrently during verification ({} -> {})",
                            meta.size, after.size
                        ));
                    }
                    Ok(Ok(_)) => return Ok(StableTable::Corrupt { err, meta_hash }),
                    Ok(Err(Error::NotFound)) => return Ok(StableTable::NotFound),
                    Ok(Err(head_err)) => {
                        return Err(format!("re-checking reconciled {key}: {head_err}"));
                    }
                    Err(_) => {
                        return Err(format!(
                            "re-checking reconciled {key}: no answer within {wait:?}"
                        ));
                    }
                }
            }
            Err(ReadTableError::Unavailable(err)) => {
                if let Ok(wait) = remaining("re-checking reconciled")
                    && matches!(
                        tokio::time::timeout(wait, cas.bucket.head(key)).await,
                        Ok(Err(Error::NotFound))
                    )
                {
                    return Ok(StableTable::NotFound);
                }
                return Err(err);
            }
            Err(ReadTableError::TimedOut(err)) => return Err(err),
        }
    }
    Err(format!("reconciled {key} did not stabilize across {MAX_ATTEMPTS} attempts"))
}

/// Live-verifies manifest-only pack keys against their live bucket objects within `budget` before
/// trusting them for confirmed action admission or action publication (board 16446, review 787
/// #4690, review 790 #4717, review 799 #4760). Returns `(progress_count, first_err)`.
pub(super) async fn verify_manifest_packs_within(
    cas: &Cas,
    keys: Vec<Arc<str>>,
    budget: Duration,
) -> (usize, Option<String>) {
    if keys.is_empty() {
        return (0, None);
    }
    let stop_at = Instant::now() + budget;
    let mut checks = futures::stream::iter(keys)
        .map(|key| async move {
            let q_gen = cas.quarantine_gen();
            let res = read_table_stable_until(cas, &key, Some(stop_at)).await;
            (key, q_gen, res)
        })
        .buffer_unordered(READS_AT_ONCE);
    let mut progressed = 0usize;
    let mut first_err: Option<String> = None;
    while let Some((key, q_gen, res)) = checks.next().await {
        match res {
            Ok(StableTable::Present { table, meta_hash, .. }) => {
                let fp = table_fingerprint(&table);
                if cas.confirm_reconciled_pack_if_current(&key, &table, q_gen) {
                    cas.refresher.certify_pack(&key, fp, meta_hash);
                    progressed = progressed.saturating_add(1);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("verification of manifest pack {key} superseded by newer state")
                    });
                }
            }
            Ok(StableTable::NotFound) => {
                if cas.retire_pack_if_current(&key, q_gen) {
                    cas.refresher.uncertify_pack(&key);
                    progressed = progressed.saturating_add(1);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("retire of missing manifest pack {key} superseded by newer state")
                    });
                }
            }
            Ok(StableTable::Corrupt { meta_hash, .. }) => {
                if cas.retire_corrupt_pack_if_current(&key, q_gen, meta_hash) {
                    cas.refresher.uncertify_pack(&key);
                    progressed = progressed.saturating_add(1);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("retire of corrupt manifest pack {key} superseded by newer state")
                    });
                }
            }
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    (progressed, first_err)
}

/// Fetches and re-verifies a remote suffix table on demand when `upload::write_manifests` encodes
/// a bounded manifest chunk containing a recovered `.up` pack (review 612 #3861, board 16140 /
/// review 615 #3863, review 620 #3912).
pub(super) async fn read_reconciled_table(
    cas: &Cas,
    key: &str,
    size: u64,
    expected_fp: [u8; 32],
) -> Result<ReconciledTable, String> {
    match read_table_stable(cas, key).await? {
        StableTable::Present { size: cur_size, table, .. }
            if cur_size == size && table_fingerprint(&table) == expected_fp =>
        {
            Ok(ReconciledTable::Matched(table))
        }
        StableTable::Present { size: cur_size, table, .. } => {
            log::warn!(
                "cladefsd: CAS: reconciled {key} changed before manifest write (size {cur_size} \
                 vs {size}): discarding stale local .up pack without blacklisting key"
            );
            Ok(ReconciledTable::Replaced { size: cur_size, table })
        }
        StableTable::NotFound => {
            log::info!(
                "cladefsd: CAS: reconciled {key} disappeared before manifest write: retiring"
            );
            Ok(ReconciledTable::Gone)
        }
        StableTable::Corrupt { err, .. } => {
            log::warn!("cladefsd: CAS: {err}: discarding reconciled .up pack");
            Ok(ReconciledTable::Corrupt)
        }
    }
}

/// Reads the suffix table of the pack at `key` (expected byte length `size`), binding every
/// suffix range GET to `expected` (when supplied) and returning the response [`Meta`] of the exact
/// object version that supplied the decoded bytes (board 16455, review 765).
async fn read_table_meta_within(
    cas: &Cas,
    key: &str,
    size: u64,
    expected: Option<&bucket_cell::bucket::Version>,
    deadline: Duration,
) -> Result<(Table, bucket_cell::bucket::Meta), ReadTableError> {
    if size < format::TRAILER {
        return Err(ReadTableError::Corrupt(format!(
            "{key}: {size} bytes, short of a pack's trailer"
        )));
    }
    let started = Instant::now();
    async fn read_suffix(
        cas: &Cas,
        key: &str,
        size: u64,
        len: u64,
        cond: Option<&bucket_cell::bucket::Version>,
        started: Instant,
        deadline: Duration,
    ) -> Result<(Vec<u8>, bucket_cell::bucket::Meta), ReadTableError> {
        let left = deadline.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(ReadTableError::TimedOut(format!(
                "reading the end of {key}: no answer within {deadline:?}"
            )));
        }
        match tokio::time::timeout(
            left,
            cas.bucket.get_range_meta(key, ByteRange::Suffix(len), cond),
        )
        .await
        {
            Ok(Ok((bytes, meta))) => {
                if meta.size != size {
                    return Err(ReadTableError::VersionChanged);
                }
                Ok((bytes, meta))
            }
            Ok(Err(Error::Precondition)) => Err(ReadTableError::VersionChanged),
            Ok(Err(Error::NotFound)) => Err(ReadTableError::NotFound),
            Ok(Err(err)) => {
                Err(ReadTableError::Unavailable(format!("reading the end of {key}: {err}")))
            }
            Err(_) => Err(ReadTableError::TimedOut(format!(
                "reading the end of {key}: no answer within {deadline:?}"
            ))),
        }
    }
    let corrupt = |err: format::Corrupt| ReadTableError::Corrupt(format!("{key}: {err}"));
    let (first, first_meta) =
        read_suffix(cas, key, size, size.min(FIRST_SUFFIX), expected, started, deadline).await?;
    let trailer_at = first.len().saturating_sub(format::TRAILER as usize);
    let trailer = first.get(trailer_at..).unwrap_or_default();
    let len = Table::suffix_len(trailer, size).map_err(corrupt)?;
    let bytes = match len <= first.len() as u64 {
        true => first,
        false => {
            let (second, second_meta) =
                read_suffix(cas, key, size, len, Some(&first_meta.version), started, deadline)
                    .await?;
            if second_meta.size != first_meta.size || second_meta.version != first_meta.version {
                return Err(ReadTableError::VersionChanged);
            }
            second
        }
    };
    let table = Table::decode(&bytes, size).map_err(corrupt)?;
    Ok((table, first_meta))
}

/// The table of the pack at `key`, of `size` bytes, read from its suffix: checked. One too short
/// for a trailer is none, read of nothing (review 509 finding 3229): a backend refuses a range of
/// no bytes as it fails out of reach. Retries on concurrent `VersionChanged` (including Azure's
/// `HEAD`+bounded suffix fallback race; review 769 #4621) by re-reading live `HEAD` metadata
/// within `deadline`.
async fn read_table_within(
    cas: &Cas,
    key: &str,
    size: u64,
    deadline: Duration,
) -> Result<Table, Unread> {
    const MAX_ATTEMPTS: usize = 3;
    let started = Instant::now();
    let mut cur_size = size;
    let mut expected: Option<bucket_cell::bucket::Version> = None;
    for attempt in 0..MAX_ATTEMPTS {
        let left = deadline.saturating_sub(started.elapsed());
        match read_table_meta_within(cas, key, cur_size, expected.as_ref(), left).await {
            Ok((table, _)) => return Ok(table),
            Err(ReadTableError::Corrupt(err)) => return Err(Unread::Corrupt(err)),
            Err(ReadTableError::NotFound) => {
                return Err(Unread::Unavailable(format!("reading the end of {key}: not found")));
            }
            Err(ReadTableError::VersionChanged) => {
                if attempt + 1 >= MAX_ATTEMPTS {
                    return Err(Unread::Unavailable(format!(
                        "reading the end of {key}: changed concurrently"
                    )));
                }
                let head_left = deadline.saturating_sub(started.elapsed());
                if head_left.is_zero() {
                    return Err(Unread::TimedOut(format!(
                        "reading the end of {key}: no answer within {deadline:?}"
                    )));
                }
                match tokio::time::timeout(head_left, cas.bucket.head(key)).await {
                    Ok(Ok(meta)) => {
                        cur_size = meta.size;
                        expected = Some(meta.version);
                    }
                    Ok(Err(Error::NotFound)) => {
                        return Err(Unread::Unavailable(format!(
                            "reading the end of {key}: not found"
                        )));
                    }
                    Ok(Err(err)) => {
                        return Err(Unread::Unavailable(format!(
                            "reading the end of {key}: {err}"
                        )));
                    }
                    Err(_) => {
                        return Err(Unread::TimedOut(format!(
                            "reading the end of {key}: no answer within {deadline:?}"
                        )));
                    }
                }
            }
            Err(ReadTableError::Unavailable(err)) => return Err(Unread::Unavailable(err)),
            Err(ReadTableError::TimedOut(err)) => return Err(Unread::TimedOut(err)),
        }
    }
    Err(Unread::Unavailable(format!("reading the end of {key}: changed concurrently")))
}

/// The object at `key`, if any, read no further than one byte past `most`, whatever it is:
/// refused, as corrupt, if longer (review 501 finding 3157).
async fn read_bounded(cas: &Cas, key: &str, most: u64) -> Result<Option<Vec<u8>>, Unread> {
    read_bounded_within(cas, key, most, DEADLINE).await
}

async fn read_bounded_within(
    cas: &Cas,
    key: &str,
    most: u64,
    deadline: Duration,
) -> Result<Option<Vec<u8>>, Unread> {
    if deadline.is_zero() {
        return Err(Unread::TimedOut(format!("reading {key}: no answer within {deadline:?}")));
    }
    let started = Instant::now();
    let range = ByteRange::Bounded(0..most.saturating_add(1));
    let bytes = match tokio::time::timeout(deadline, cas.bucket.get_range(key, range)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(Error::NotFound)) => return Ok(None),
        // No byte of an empty object is a range's: its size says it is one.
        Ok(Err(err)) => {
            let left = deadline.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(Unread::TimedOut(format!(
                    "reading {key}: no answer within {deadline:?}"
                )));
            }
            match tokio::time::timeout(left, cas.bucket.head(key)).await {
                Ok(Ok(meta)) if meta.size == 0 => Vec::new(),
                Ok(Err(Error::NotFound)) => return Ok(None),
                Err(_) => {
                    return Err(Unread::TimedOut(format!(
                        "reading {key}: no answer within {deadline:?}"
                    )));
                }
                _ => return Err(Unread::Unavailable(format!("reading {key}: {err}"))),
            }
        }
        Err(_) => {
            return Err(Unread::TimedOut(format!("reading {key}: no answer within {deadline:?}")));
        }
    };
    if bytes.len() as u64 > most {
        return Err(Unread::Corrupt(format!("{key}: more than {most} bytes")));
    }
    Ok(Some(bytes))
}

/// Notes in `cas`'s index where in the bucket each blob of the pack at `key` is, as `table` says,
/// atomically checking for fingerprint/quarantine/replacement conflicts and pinning `fp` on
/// `DigestIndex` (board 16219, review 702 #4359, review 705 #4376).
fn learn(
    cas: &Cas,
    key: &Arc<str>,
    table: Table,
    fp: [u8; 32],
    live_verified: bool,
) -> super::LearnOutcome {
    cas.learn_table(key, table, fp, live_verified)
}

/// Floor and ceiling for [`Known`]'s bounded manifest and pack key caches (board 15953): scaled to
/// `index_entries` within `[KNOWN_MIN_ENTRIES, KNOWN_MAX_ENTRIES]` while historical days older
/// than the active polling window are pruned unconditionally.
const KNOWN_MIN_ENTRIES: u64 = 1_024;
const KNOWN_MAX_ENTRIES: u64 = 65_536;

/// Page size used by streaming manifest and pack discovery listings (board 15953).
const DISCOVERY_PAGE: usize = 1_000;

/// Maximum number of verified legacy `.up` packs queued per incremental batch during startup
/// reconciliation so memory stays bounded and partial progress survives transient bucket errors
/// (review 595 #3767).
const RECONCILE_BATCH_PACKS: usize = 64;

/// Streaming fingerprint of every matching object `(key, size, modified, version)` listed under
/// one day prefix, so when a high-volume active day exceeds [`Known`]'s bounded LRU capacity an
/// unchanged listing returns `Ok(0)` without re-downloading evicted manifests or pack suffixes
/// (review 595 #3769, board 16397). Including `modified` and object `e_tag`/`version` ensures
/// same-size in-place replacements invalidate the day digest; backends that omit both `e_tag` and
/// `version` produce `None` so stale entries are never skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DayDigest {
    count: u64,
    sha256: [u8; 32],
}

#[derive(Default)]
struct DayDigestBuilder {
    count: u64,
    hasher: sha2::Sha256,
    weak_version: bool,
}

impl DayDigestBuilder {
    fn push(&mut self, meta: &bucket_cell::bucket::Meta) {
        self.count = self.count.saturating_add(1);
        self.hasher.update((meta.key.len() as u64).to_le_bytes());
        self.hasher.update(meta.key.as_bytes());
        self.hasher.update(meta.size.to_le_bytes());
        self.hasher.update(meta.modified.to_le_bytes());
        let e_tag = meta.version.e_tag.as_deref().filter(|s| !s.is_empty());
        let version = meta.version.version.as_deref().filter(|s| !s.is_empty());
        match e_tag {
            Some(tag) => {
                self.hasher.update([1u8]);
                self.hasher.update((tag.len() as u64).to_le_bytes());
                self.hasher.update(tag.as_bytes());
            }
            None => self.hasher.update([0u8]),
        }
        match version {
            Some(ver) => {
                self.hasher.update([1u8]);
                self.hasher.update((ver.len() as u64).to_le_bytes());
                self.hasher.update(ver.as_bytes());
            }
            None => self.hasher.update([0u8]),
        }
        if e_tag.is_none() && version.is_none() {
            self.weak_version = true;
        }
    }

    fn finish(self) -> Option<DayDigest> {
        (!self.weak_version)
            .then(|| DayDigest { count: self.count, sha256: self.hasher.finalize().into() })
    }
}

/// Extracts the UTC `yyyymmdd` day directory component immediately under `root`, if valid.
fn key_day<'a>(key: &'a str, root: &str) -> Option<&'a str> {
    let rest = key.strip_prefix(root)?;
    let (day, _) = rest.split_once('/')?;
    (day.len() == 8 && day.bytes().all(|b| b.is_ascii_digit())).then_some(day)
}

/// Compact 64-bit hash of a listed pack object's `(size, modified, e_tag, version)` metadata so
/// `read_unlisted_packs` detects in-place pack overwrites (including same-length ones) even while
/// the pack key is still cached in `Known::packs` (board 16397). Returns `None` if the backend
/// omits both `e_tag` and `version`.
/// Returns the day-directory prefix (including trailing `/`) for a pack object key such as
/// `_cas/packs/20261206/<id>.pack` (matching the keys of `Known::pack_day_digests`).
fn pack_day_prefix(pack_key: &str) -> Option<&str> {
    pack_key.rfind('/').map(|slash| &pack_key[..=slash])
}

/// Hashes the version fields that `LIST`, `HEAD`, and `GET` supply consistently across backends:
/// omits `modified` (whose precision differs between S3 `LIST` milliseconds and `HEAD`/`GET`
/// HTTP-date whole seconds; review 765) and hashes `(size, e_tag)` whenever `e_tag` is present
/// (falling back to `(size, version)` only on backends that omit `e_tag`), because S3
/// `ListObjectsV2` omits `x-amz-version-id` while `HEAD`/`GET` on versioned buckets include it
/// (review 769 #4618).
pub(super) fn meta_version_hash(meta: &bucket_cell::bucket::Meta) -> Option<u64> {
    let e_tag = meta.version.e_tag.as_deref().filter(|s| !s.is_empty());
    let version = meta.version.version.as_deref().filter(|s| !s.is_empty());
    let (kind, validator) = match (e_tag, version) {
        (Some(tag), _) => (1u8, tag),
        (None, Some(ver)) => (2u8, ver),
        (None, None) => return None,
    };
    let mut hasher = sha2::Sha256::new();
    hasher.update(meta.size.to_le_bytes());
    hasher.update([kind]);
    hasher.update((validator.len() as u64).to_le_bytes());
    hasher.update(validator.as_bytes());
    let digest = hasher.finalize();
    Some(u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]))
}

/// Tracks how `Known::packs` learned a pack's table fingerprint (review 719 #4432):
/// - `Manifest`: learned from a manifest (never certified against a listing's ETag without reading
///   the live pack suffix).
/// - `Listed`: verified directly from the bucket pack suffix together with the object metadata
///   hash observed when reading it (`None` on backends lacking ETag/version, which forces
///   revalidation rather than skipping).
/// - `Absent`: confirmed missing (`404 NotFound`) during a prior scan so a later recreation at the
///   same key always triggers generation-checked reconciliation (review 765).
#[derive(Clone, Copy, Debug)]
enum KnownPack {
    Manifest(Option<[u8; 32]>),
    Listed { table_fp: Option<[u8; 32]>, meta_hash: Option<u64> },
    Absent,
}

impl KnownPack {
    fn table_fp(self) -> Option<[u8; 32]> {
        match self {
            Self::Manifest(fp) | Self::Listed { table_fp: fp, .. } => fp,
            Self::Absent => None,
        }
    }
}

/// What `cas` read of the bucket's index: bounded caches of recently-polled manifests and packs,
/// per-day listing fingerprints so high-volume active days do not trigger infinite re-downloads
/// after LRU eviction (review 595 #3769), the latest UTC `yyyymmdd` day up through which
/// incremental refreshes have succeeded continuously (board 16055 / review 565 #3634), and the
/// highest historical day completed and pruned during `bootstrap` (board 15953).
struct Known {
    manifests: super::Bounded<String, ()>,
    packs: super::Bounded<Arc<str>, KnownPack>,
    manifest_day_digests: HashMap<String, DayDigest>,
    pack_day_digests: HashMap<String, DayDigest>,
    manifests_covered_day: Option<String>,
    packs_covered_day: Option<String>,
    bootstrap_done_through: Option<String>,
    seen_not_found_retire_gen: u64,
    retired_probe_after: Option<Arc<str>>,
    retired_rr_first: bool,
}

impl Known {
    fn new(index_entries: u64) -> Self {
        let cap = index_entries.clamp(KNOWN_MIN_ENTRIES, KNOWN_MAX_ENTRIES);
        Self {
            manifests: super::Bounded::new(cap, |_| 1),
            packs: super::Bounded::new(cap, |_| 1),
            manifest_day_digests: HashMap::new(),
            pack_day_digests: HashMap::new(),
            manifests_covered_day: None,
            packs_covered_day: None,
            bootstrap_done_through: None,
            seen_not_found_retire_gen: 0,
            retired_probe_after: None,
            retired_rr_first: false,
        }
    }

    fn prune_manifests_before(&mut self, manifests_root: &str, min_day: &str) {
        self.manifests
            .retain_keys(|key| key_day(key, manifests_root).is_none_or(|day| day >= min_day));
        self.manifest_day_digests
            .retain(|prefix, _| key_day(prefix, manifests_root).is_none_or(|day| day >= min_day));
    }

    fn prune_packs_before(&mut self, packs_root: &str, min_day: &str) {
        self.packs.retain_keys(|key| key_day(key, packs_root).is_none_or(|day| day >= min_day));
        self.pack_day_digests
            .retain(|prefix, _| key_day(prefix, packs_root).is_none_or(|day| day >= min_day));
    }

    fn prune_through(&mut self, manifests_root: &str, packs_root: &str, done_day: &str) {
        self.manifests
            .retain_keys(|key| key_day(key, manifests_root).is_none_or(|day| day > done_day));
        self.packs.retain_keys(|key| key_day(key, packs_root).is_none_or(|day| day > done_day));
        self.manifest_day_digests
            .retain(|prefix, _| key_day(prefix, manifests_root).is_none_or(|day| day > done_day));
        self.pack_day_digests
            .retain(|prefix, _| key_day(prefix, packs_root).is_none_or(|day| day > done_day));
    }

    fn prune_covered(&mut self, cas: &Cas) {
        let manifests_root = cas.settings.manifests();
        let packs_root = cas.settings.packs();
        if let Some(min_manifest_day) = self.manifests_covered_day.clone() {
            self.prune_manifests_before(&manifests_root, &min_manifest_day);
        }
        let min_pack_day = match (&self.manifests_covered_day, &self.packs_covered_day) {
            (Some(a), Some(b)) => Some(a.min(b).clone()),
            (Some(a), None) | (None, Some(a)) => Some(a.clone()),
            (None, None) => None,
        };
        if let Some(min_pack_day) = min_pack_day {
            self.prune_packs_before(&packs_root, &min_pack_day);
        }
        cas.refresher.record_known(self.manifests.len(), self.packs.len(), self.packs.evictions());
    }
}

/// Lists all immediate day subdirectories under `root` using paginated delimited listings so
/// bootstrap never materializes the entire bucket's object list in memory (board 15953).
async fn list_day_prefixes(cas: &Cas, root: &str) -> Result<BTreeSet<String>, String> {
    let mut days = BTreeSet::new();
    let mut after: Option<String> = None;
    loop {
        let page = Page { after: after.as_deref(), max: DISCOVERY_PAGE };
        let listing = cas
            .bucket
            .list_delimited(root, page)
            .await
            .map_err(|err| format!("listing {root}: {err}"))?;
        for prefix in listing.prefixes {
            if let Some(day) = prefix.strip_prefix(root).and_then(|s| s.strip_suffix('/')) {
                if days.len() >= MAX_DAY_PREFIXES && !days.contains(day) {
                    return Err(format!(
                        "listing {root}: exceeded {MAX_DAY_PREFIXES} day prefixes"
                    ));
                }
                days.insert(day.to_owned());
            }
        }
        match listing.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(days)
}

/// Streams one day prefix listing into a bounded [`DayDigest`] without retaining object keys
/// (review 595 #3769).
async fn fingerprint_prefix(
    cas: &Cas,
    prefix: &str,
    mut include: impl FnMut(&str) -> bool,
) -> Result<Option<DayDigest>, String> {
    let mut builder = DayDigestBuilder::default();
    let mut after: Option<String> = None;
    loop {
        let page = Page { after: after.as_deref(), max: DISCOVERY_PAGE };
        let listing = cas
            .bucket
            .list_delimited(prefix, page)
            .await
            .map_err(|err| format!("listing {prefix}: {err}"))?;
        for meta in listing.objects {
            if include(&meta.key) {
                builder.push(&meta);
            }
        }
        match listing.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(builder.finish())
}

/// Reads the manifests under day prefix `prefix` not read yet, paginating listings and streaming
/// up to [`MANIFEST_READS_AT_ONCE`] manifest downloads in flight so decoded manifest bodies and
/// full-directory listings are never retained in memory (review 501 finding 3157, review 517
/// finding 3311, board 15953). When `known.manifests` has evicted older entries, verifies the
/// day's streaming [`DayDigest`] first so an unchanged high-volume day performs 0 GETs and
/// preserves empty-scan cooldowns (review 595 #3769, board 16397).
async fn read_manifests(cas: &Cas, prefix: &str, known: &mut Known) -> Result<usize, String> {
    if known.manifests.evictions() > 0
        && let Some(&prev) = known.manifest_day_digests.get(prefix)
        && let Some(current) = fingerprint_prefix(cas, prefix, |key| key.ends_with(".idx")).await?
        && current == prev
    {
        return Ok(0);
    }
    // Invalidate any prior day digest before mutating discoveries so a partial or interrupted pass
    // can never leave an older digest short-circuiting a future rollback (review 765).
    known.manifest_day_digests.remove(prefix);
    let mut read_count = 0usize;
    let mut first_err: Option<String> = None;
    let mut after: Option<String> = None;
    let mut digest = DayDigestBuilder::default();
    loop {
        let page = Page { after: after.as_deref(), max: DISCOVERY_PAGE };
        let listing = cas
            .bucket
            .list_delimited(prefix, page)
            .await
            .map_err(|err| format!("listing {prefix}: {err}"))?;
        let mut new = Vec::new();
        for meta in listing.objects {
            if meta.key.ends_with(".idx") {
                digest.push(&meta);
                if known.manifests.peek(&meta.key).is_none() {
                    new.push(meta.key);
                }
            }
        }
        if !new.is_empty() {
            // Preserve chronological manifest key order while downloading in parallel so a newer
            // replacement/repair manifest always wins over an earlier stale manifest (board 16140,
            // review 622 #3920).
            let mut reads = futures::stream::iter(new)
                .map(|key| async move {
                    let res = read_bounded(cas, &key, format::MAX_MANIFEST_BYTES).await;
                    (key, res)
                })
                .buffered(MANIFEST_READS_AT_ONCE);
            while let Some((key, res)) = reads.next().await {
                match res {
                    Ok(Some(bytes)) => {
                        match format::decode_manifest(&bytes, &cas.settings.packs()) {
                            Ok(listed) => {
                                let mut manifest_ok = true;
                                for Listed { key: pack_key, table } in listed {
                                    let fp = table_fingerprint(&table);
                                    cas.mark_up_manifested(&pack_key, &table).await;
                                    let known_conflict = cas.is_conflict_quarantined(&pack_key)
                                        || matches!(
                                            known.packs.peek(&pack_key).and_then(|kp| kp.table_fp()),
                                            Some(prev) if prev != fp
                                        );
                                    // Always validate against the live `DigestIndex` fingerprint
                                    // atomically with table installation (review 705 #4376).
                                    let conflict = known_conflict
                                        || matches!(
                                            learn(cas, &pack_key, table, fp, false),
                                            super::LearnOutcome::Conflict
                                        );
                                    if conflict {
                                        // Two manifests disagree on `pack_key`'s table (e.g. a
                                        // retried older manifest GET arriving after a newer
                                        // replacement manifest, or same-millisecond random suffix):
                                        // quarantine `pack_key` immediately BEFORE awaiting the
                                        // live bucket read so a transient `HEAD` failure cannot
                                        // let `PutBlob` deduplicate against stale indexed entries
                                        // (board 16140, review 623 #3928, board 16174 / review
                                        // 626 #3957).
                                        let q_gen = cas.quarantine_pack(&pack_key);
                                        match read_table_stable(cas, &pack_key).await {
                                            Ok(StableTable::Present { table: actual, .. }) => {
                                                let actual_fp = table_fingerprint(&actual);
                                                if cas.replace_pack_entries_if_current(
                                                    &pack_key, &actual, q_gen,
                                                ) {
                                                    cas.refresher.uncertify_pack(&pack_key);
                                                    if let Some(day_prefix) =
                                                        pack_day_prefix(&pack_key)
                                                    {
                                                        known.pack_day_digests.remove(day_prefix);
                                                    }
                                                    known.packs.insert(
                                                        pack_key,
                                                        KnownPack::Manifest(Some(actual_fp)),
                                                    );
                                                } else {
                                                    first_err.get_or_insert_with(|| {
                                                        format!(
                                                            "reconcile of {pack_key} superseded by \
                                                             newer quarantine"
                                                        )
                                                    });
                                                    manifest_ok = false;
                                                }
                                            }
                                            Ok(StableTable::NotFound) => {
                                                if cas.retire_pack_if_current(&pack_key, q_gen) {
                                                    cas.refresher.uncertify_pack(&pack_key);
                                                    if let Some(day_prefix) =
                                                        pack_day_prefix(&pack_key)
                                                    {
                                                        known.pack_day_digests.remove(day_prefix);
                                                    }
                                                    known.packs.insert(
                                                        pack_key,
                                                        KnownPack::Manifest(None),
                                                    );
                                                } else {
                                                    first_err.get_or_insert_with(|| {
                                                        format!(
                                                            "retire of {pack_key} superseded by \
                                                             newer quarantine"
                                                        )
                                                    });
                                                    manifest_ok = false;
                                                }
                                            }
                                            Ok(StableTable::Corrupt { meta_hash, .. }) => {
                                                if cas.retire_corrupt_pack_if_current(
                                                    &pack_key, q_gen, meta_hash,
                                                ) {
                                                    cas.refresher.uncertify_pack(&pack_key);
                                                    if let Some(day_prefix) =
                                                        pack_day_prefix(&pack_key)
                                                    {
                                                        known.pack_day_digests.remove(day_prefix);
                                                    }
                                                    known.packs.insert(
                                                        pack_key,
                                                        KnownPack::Manifest(None),
                                                    );
                                                } else {
                                                    first_err.get_or_insert_with(|| {
                                                        format!(
                                                            "retire of {pack_key} superseded by \
                                                             newer quarantine"
                                                        )
                                                    });
                                                    manifest_ok = false;
                                                }
                                            }
                                            Err(err) => {
                                                first_err.get_or_insert(err);
                                                manifest_ok = false;
                                            }
                                        }
                                    } else if !matches!(
                                        known.packs.peek(&pack_key),
                                        Some(KnownPack::Listed { table_fp: Some(prev), .. })
                                            if *prev == fp
                                    ) {
                                        // Invalidate the affected day digest so the next
                                        // `read_unlisted_packs` verifies this newly learned
                                        // manifest entry against the live pack suffix even if no
                                        // bucket pack listing changed (review 730 #4472).
                                        if let Some(day_prefix) = pack_day_prefix(&pack_key) {
                                            known.pack_day_digests.remove(day_prefix);
                                        }
                                        known.packs.insert(pack_key, KnownPack::Manifest(Some(fp)));
                                    }
                                }
                                if manifest_ok {
                                    known.manifests.insert(key.clone(), ());
                                    read_count += 1;
                                }
                            }
                            Err(err) => {
                                known.manifests.insert(key.clone(), ());
                                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                                log::error!("cladefsd: CAS: {key}: {err}: skipped");
                            }
                        }
                    }
                    Ok(None) => {
                        // Deleted since it was listed: what it listed is read as packs are.
                        known.manifests.insert(key, ());
                    }
                    Err(Unread::Corrupt(err)) => {
                        known.manifests.insert(key, ());
                        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                        log::error!("cladefsd: CAS: {err}: skipped");
                    }
                    Err(Unread::Unavailable(err) | Unread::TimedOut(err)) => {
                        // Not known: read again on the next poll or bootstrap retry.
                        first_err.get_or_insert(err);
                    }
                }
            }
        }
        match listing.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    match digest.finish() {
        Some(day_digest) => {
            known.manifest_day_digests.insert(prefix.to_owned(), day_digest);
        }
        None => {
            known.manifest_day_digests.remove(prefix);
        }
    }
    Ok(read_count)
}

/// Reconciles every pack currently in `cas.conflict_quarantined_packs` directly against the live
/// bucket independently of day digests, directory listings, or whether the conflicting manifest
/// was deleted before retry (board 16174, review 630 #3992, review 641 #4033).
async fn reconcile_conflict_quarantined(cas: &Cas, known: &mut Known) -> (usize, Option<String>) {
    let keys = cas.conflict_quarantined_snapshot();
    if keys.is_empty() {
        return (0, None);
    }
    let mut learned = 0usize;
    let mut first_err: Option<String> = None;
    for key in keys {
        let q_gen = cas.quarantine_gen();
        match read_table_stable(cas, &key).await {
            Ok(StableTable::Present { table: actual, .. }) => {
                let actual_fp = table_fingerprint(&actual);
                if cas.replace_pack_entries_if_current(&key, &actual, q_gen) {
                    cas.refresher.uncertify_pack(&key);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(key, KnownPack::Manifest(Some(actual_fp)));
                    learned = learned.saturating_add(1);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("reconcile of quarantined {key} superseded by newer quarantine")
                    });
                }
            }
            Ok(StableTable::NotFound) => {
                if cas.retire_pack_if_current(&key, q_gen) {
                    cas.refresher.uncertify_pack(&key);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(key, KnownPack::Absent);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("retire of quarantined {key} superseded by newer quarantine")
                    });
                }
            }
            Ok(StableTable::Corrupt { meta_hash, .. }) => {
                if cas.retire_corrupt_pack_if_current(&key, q_gen, meta_hash) {
                    cas.refresher.uncertify_pack(&key);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(key, KnownPack::Absent);
                } else {
                    first_err.get_or_insert_with(|| {
                        format!("retire of quarantined {key} superseded by newer quarantine")
                    });
                }
            }
            Err(err) => {
                log::warn!("cladefsd: CAS: reconciling quarantined {key}: {err}: will retry");
                first_err.get_or_insert(err);
            }
        }
    }
    (learned, first_err)
}

/// Reads the suffix tables of packs under day prefix `prefix` not yet in `known.packs`,
/// paginating listings and streaming up to [`READS_AT_ONCE`] table reads in flight so decoded
/// tables and full-directory listings are never accumulated in memory (review 517 finding 3311,
/// board 15953). When `known.packs` has evicted older entries, verifies the day's streaming
/// [`DayDigest`] first so an unchanged high-volume day performs 0 suffix reads (review 595 #3769).
/// Returns `(learned, clean_retire_gen)` where `clean_retire_gen` is `Some(retire_gen)` iff the
/// day prefix was verified completely with zero skipped pending-reconcile/ambiguous packs and an
/// unchanged `not_found_retire_gen`, proving that every pack already `404`-retired under `prefix`
/// before this scan was absent from the listing (board 16643, review 841 #4935).
async fn read_unlisted_packs(
    cas: &Cas,
    prefix: &str,
    known: &mut Known,
) -> Result<(usize, Option<u64>), String> {
    let packs_root = cas.settings.packs();
    let retire_gen = cas.not_found_retire_gen();
    if retire_gen != known.seen_not_found_retire_gen {
        // An out-of-band `404 NotFound` retirement (e.g. during a payload GET) invalidates cached
        // day digests so a pack later restored with identical bytes and the same ETag is never
        // skipped by a cached day fingerprint (review 769 #4620).
        known.pack_day_digests.clear();
        known.seen_not_found_retire_gen = retire_gen;
    }
    if known.packs.evictions() > 0
        && let Some(&prev) = known.pack_day_digests.get(prefix)
        && let Some(current) =
            fingerprint_prefix(cas, prefix, |key| format::is_pack_key(key, &packs_root)).await?
        && current == prev
    {
        let clean = (cas.not_found_retire_gen() == retire_gen).then_some(retire_gen);
        return Ok((0, clean));
    }
    // Invalidate any prior day digest BEFORE mutating discoveries so a partial scan (skipped
    // pending pack, concurrent replacement, or transient error) never leaves an older digest
    // trusted across a subsequent rollback (review 765).
    known.pack_day_digests.remove(prefix);
    let mut learned = 0usize;
    let mut skipped_pending = false;
    let mut first_err: Option<String> = None;
    let mut after: Option<String> = None;
    let mut digest = DayDigestBuilder::default();
    loop {
        let page = Page { after: after.as_deref(), max: DISCOVERY_PAGE };
        let listing = cas
            .bucket
            .list_delimited(prefix, page)
            .await
            .map_err(|err| format!("listing {prefix}: {err}"))?;
        let mut unlisted: Vec<(
            Arc<str>,
            u64,
            bucket_cell::bucket::Version,
            Option<u64>,
            Option<[u8; 32]>,
            bool,
        )> = Vec::new();
        for meta in listing.objects {
            if format::is_pack_key(&meta.key, &packs_root) {
                digest.push(&meta);
                let meta_hash = meta_version_hash(&meta);
                let key = Arc::<str>::from(meta.key);
                if cas.is_pending_reconcile(&key) {
                    // Keep recovered `.up` and conflict-quarantined packs out of authoritative
                    // discovery until `write_manifests` / `reconcile_conflict_quarantined`
                    // resolves them (board 16140, review 620 #3910, review 641 #4033).
                    skipped_pending = true;
                } else {
                    match known.packs.peek(&key).copied() {
                        None => {
                            unlisted.push((key, meta.size, meta.version, meta_hash, None, false))
                        }
                        // First listing of a pack only seen through a manifest: read and verify its
                        // live suffix before caching a listing identity or certifying `DayDigest`
                        // (review 724 #4462).
                        Some(KnownPack::Manifest(manifest_fp)) => {
                            unlisted.push((
                                key,
                                meta.size,
                                meta.version,
                                meta_hash,
                                manifest_fp,
                                false,
                            ));
                        }
                        // Previously confirmed absent (`404`) and now listed again: reconcile via
                        // live stable read so a recreated pack is unretired cleanly (review 765).
                        Some(KnownPack::Absent) => {
                            unlisted.push((key, meta.size, meta.version, meta_hash, None, true));
                        }
                        // Re-read any listed pack whose object version changed in place, when the
                        // backend cannot supply an ETag/version, or when an out-of-band `404`
                        // retired it and identical bytes (same size + ETag) were later restored
                        // (board 16397, review 719 #4432, review 769 #4620).
                        Some(KnownPack::Listed { table_fp, meta_hash: prev })
                            if prev.is_none()
                                || meta_hash != prev
                                || cas.is_repaired_retired_pack(&key, meta_hash) =>
                        {
                            let version_changed =
                                (table_fp.is_none() && prev.is_some() && meta_hash != prev)
                                    || cas.is_repaired_retired_pack(&key, meta_hash);
                            unlisted.push((
                                key,
                                meta.size,
                                meta.version,
                                meta_hash,
                                table_fp,
                                version_changed,
                            ));
                        }
                        Some(KnownPack::Listed { .. }) => {}
                    }
                }
            }
        }
        if !unlisted.is_empty() {
            let mut reads = futures::stream::iter(unlisted)
                .map(|(key, size, listed_version, meta_hash, expected_fp, version_changed)| async move {
                    // Bind the suffix range GET directly to `listed_version` (`If-Match` + response
                    // `Meta`) so neither a concurrent replacement nor an ABA rollback can pair
                    // another version's table with `meta_hash` (board 16455, review 765).
                    let result =
                        read_table_meta_within(cas, &key, size, Some(&listed_version), DEADLINE)
                            .await;
                    (key, meta_hash, expected_fp, version_changed, result)
                })
                .buffer_unordered(READS_AT_ONCE);
            while let Some((key, meta_hash, expected_fp, version_changed, table)) =
                reads.next().await
            {
                match table {
                    Ok((table, read_meta)) => {
                        let read_meta_hash = meta_version_hash(&read_meta);
                        let version_matched = read_meta_hash == meta_hash;
                        let fp = table_fingerprint(&table);
                        // Reconcile via generation-checked live read when:
                        // - the object changed between LIST and the suffix read (board 16455),
                        // - a retired pack was repaired or recreated in place (via
                        //   `KnownPack::Absent`, changed listing ETag, or persisted retirement
                        //   evidence after `Known::packs` eviction / on weak backends; review 719
                        //   #4433, review 724 #4463, review 765),
                        // - the live table fingerprint disagrees with the manifest/previous
                        //   fingerprint (even if `DigestIndex` evicted all SHAs; review 724 #4462),
                        // - or `learn` detects a fingerprint conflict against indexed entries /
                        //   waiting actions (board 16219, review 705 #4376, board 16397).
                        if !version_matched {
                            skipped_pending = true;
                        }
                        let repaired_retired = (version_changed && cas.is_pack_retired(&key))
                            || cas.is_repaired_retired_pack(&key, read_meta_hash);
                        let fp_mismatch = expected_fp.is_some_and(|prev_fp| prev_fp != fp);
                        let needs_reconcile = !version_matched
                            || repaired_retired
                            || fp_mismatch
                            || matches!(
                                learn(cas, &key, table, fp, true),
                                super::LearnOutcome::Conflict
                            );
                        if needs_reconcile {
                            let q_gen = cas.quarantine_pack(&key);
                            match read_table_stable(cas, &key).await {
                                Ok(StableTable::Present {
                                    table: actual,
                                    meta_hash: actual_meta_hash,
                                    ..
                                }) => {
                                    if actual_meta_hash != meta_hash {
                                        skipped_pending = true;
                                    }
                                    let actual_fp = table_fingerprint(&actual);
                                    if cas.replace_pack_entries_if_current(&key, &actual, q_gen) {
                                        cas.refresher.certify_pack(
                                            &key,
                                            actual_fp,
                                            actual_meta_hash,
                                        );
                                        known.packs.insert(
                                            key,
                                            KnownPack::Listed {
                                                table_fp: Some(actual_fp),
                                                meta_hash: actual_meta_hash,
                                            },
                                        );
                                        learned += 1;
                                    } else {
                                        first_err.get_or_insert_with(|| {
                                            format!(
                                                "reconcile of {key} superseded by newer quarantine"
                                            )
                                        });
                                    }
                                }
                                Ok(StableTable::NotFound) => {
                                    skipped_pending = true;
                                    if cas.retire_pack_if_current(&key, q_gen) {
                                        cas.refresher.uncertify_pack(&key);
                                        known.packs.insert(key, KnownPack::Absent);
                                    } else {
                                        first_err.get_or_insert_with(|| {
                                            format!(
                                                "retire of {key} superseded by newer quarantine"
                                            )
                                        });
                                    }
                                }
                                Ok(StableTable::Corrupt {
                                    meta_hash: actual_meta_hash, ..
                                }) => {
                                    if actual_meta_hash != meta_hash {
                                        skipped_pending = true;
                                    }
                                    if cas.retire_corrupt_pack_if_current(
                                        &key,
                                        q_gen,
                                        actual_meta_hash,
                                    ) {
                                        cas.refresher.uncertify_pack(&key);
                                        known.packs.insert(
                                            key,
                                            KnownPack::Listed {
                                                table_fp: None,
                                                meta_hash: actual_meta_hash,
                                            },
                                        );
                                    } else {
                                        first_err.get_or_insert_with(|| {
                                            format!(
                                                "retire of {key} superseded by newer quarantine"
                                            )
                                        });
                                    }
                                }
                                Err(err) => {
                                    first_err.get_or_insert(err);
                                }
                            }
                        } else if cas.is_pack_retired(&key) {
                            // Record the retired object's metadata hash so a subsequent in-place
                            // replacement with a new ETag/version triggers reconciliation (#4433).
                            cas.refresher.uncertify_pack(&key);
                            known.packs.insert(
                                key,
                                KnownPack::Listed { table_fp: None, meta_hash: read_meta_hash },
                            );
                        } else {
                            cas.refresher.certify_pack(&key, fp, read_meta_hash);
                            known.packs.insert(
                                key,
                                KnownPack::Listed { table_fp: Some(fp), meta_hash: read_meta_hash },
                            );
                            learned += 1;
                        }
                    }
                    Err(
                        ref err @ (ReadTableError::Corrupt(_)
                        | ReadTableError::VersionChanged
                        | ReadTableError::NotFound),
                    ) => {
                        match err {
                            ReadTableError::Corrupt(msg) => {
                                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                                log::error!("cladefsd: CAS: {msg}: its blobs not found through it");
                            }
                            ReadTableError::VersionChanged | ReadTableError::NotFound => {
                                skipped_pending = true;
                            }
                            _ => unreachable!(),
                        }
                        // Unconditionally quarantine, stably verify, and retire/replace corrupt,
                        // concurrently replaced, or disappeared packs even when `DigestIndex` has
                        // already evicted all SHAs for `key`, so queued/in-flight action outputs
                        // holding coordinates in `key` are also invalidated (review 702 #4363,
                        // review 705 #4379, board 16455, review 765).
                        let q_gen = cas.quarantine_pack(&key);
                        match read_table_stable(cas, &key).await {
                            Ok(StableTable::Present {
                                table: actual,
                                meta_hash: actual_meta_hash,
                                ..
                            }) => {
                                if actual_meta_hash != meta_hash {
                                    skipped_pending = true;
                                }
                                let actual_fp = table_fingerprint(&actual);
                                if cas.replace_pack_entries_if_current(&key, &actual, q_gen) {
                                    cas.refresher.certify_pack(&key, actual_fp, actual_meta_hash);
                                    known.packs.insert(
                                        key,
                                        KnownPack::Listed {
                                            table_fp: Some(actual_fp),
                                            meta_hash: actual_meta_hash,
                                        },
                                    );
                                    learned += 1;
                                } else {
                                    first_err.get_or_insert_with(|| {
                                        format!("reconcile of {key} superseded by newer quarantine")
                                    });
                                }
                            }
                            Ok(StableTable::NotFound) => {
                                skipped_pending = true;
                                if cas.retire_pack_if_current(&key, q_gen) {
                                    cas.refresher.uncertify_pack(&key);
                                    known.packs.insert(key, KnownPack::Absent);
                                } else {
                                    first_err.get_or_insert_with(|| {
                                        format!("retire of {key} superseded by newer quarantine")
                                    });
                                }
                            }
                            Ok(StableTable::Corrupt { meta_hash: actual_meta_hash, .. }) => {
                                if actual_meta_hash != meta_hash {
                                    skipped_pending = true;
                                }
                                if cas.retire_corrupt_pack_if_current(&key, q_gen, actual_meta_hash)
                                {
                                    cas.refresher.uncertify_pack(&key);
                                    known.packs.insert(
                                        key,
                                        KnownPack::Listed {
                                            table_fp: None,
                                            meta_hash: actual_meta_hash,
                                        },
                                    );
                                } else {
                                    first_err.get_or_insert_with(|| {
                                        format!("retire of {key} superseded by newer quarantine")
                                    });
                                }
                            }
                            Err(err) => {
                                first_err.get_or_insert(err);
                            }
                        }
                    }
                    // Not known: read again as bootstrap or the next scan retries (review 501 finding 3167).
                    Err(ReadTableError::Unavailable(err) | ReadTableError::TimedOut(err)) => {
                        log::warn!("cladefsd: CAS: {err}: will retry");
                        first_err.get_or_insert(err);
                    }
                }
            }
        }
        match listing.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let clean =
        (!skipped_pending && cas.not_found_retire_gen() == retire_gen).then_some(retire_gen);
    if clean.is_some() {
        match digest.finish() {
            Some(day_digest) => {
                known.pack_day_digests.insert(prefix.to_owned(), day_digest);
            }
            None => {
                known.pack_day_digests.remove(prefix);
            }
        }
    }
    Ok((learned, clean))
}

/// Reconciles any recovered legacy `.up` packs that were NOT listed in any durable bucket
/// manifest during `bootstrap` (board 16051): verifies each still exists in the bucket AND its
/// remote suffix table matches the recovered local table (or uses the verified remote suffix table
/// when the local `.up` trailer was damaged; review 605 #3830/#3831), enqueues lightweight pack
/// references in bounded batches (saving progress across transient retries without cloning full
/// tables into `progress.listed`; review 595 #3767, review 605 #3832), retires missing/corrupt
/// objects or discards mismatched local packs without blacklisting valid replacements, and marks
/// reconciliation complete once every recovered `.up` pack is accounted for (review 595
/// #3765/#3766/#3767/#3768).
async fn reconcile_unverified_up(cas: &Cas) -> Result<(), String> {
    if *cas.up_reconciled.borrow() {
        return Ok(());
    }
    let remaining = cas.unverified_up_packs();
    let mut batch: Vec<(Arc<str>, Arc<super::store::Pack>, (u64, [u8; 32], bool), u64)> =
        Vec::new();
    let mut batch_entries = 0u64;
    let max_packs = usize::try_from(format::MAX_MANIFEST_PACKS)
        .unwrap_or(RECONCILE_BATCH_PACKS)
        .min(RECONCILE_BATCH_PACKS);
    for (key, pack) in remaining {
        let q_gen = cas.quarantine_gen();
        let (remote_size, remote_table) = match read_table_stable(cas, &key).await {
            Ok(StableTable::Present { size, table, .. }) => (size, table),
            Ok(StableTable::NotFound) => {
                log::info!(
                    "cladefsd: CAS: recovered {key} is no longer in the bucket: retiring local \
                     .up pack"
                );
                if !cas.retire_pack_if_current(&key, q_gen) {
                    cas.enqueue_reconciled_up_batch(batch);
                    return Err(format!(
                        "retiring missing recovered uploaded pack {key} superseded by newer pack \
                         state"
                    ));
                }
                cas.retire_recovered_up(&key, &pack, false).await;
                continue;
            }
            Ok(StableTable::Corrupt { err, meta_hash }) => {
                log::warn!(
                    "cladefsd: CAS: recovered {key} remote table is corrupt ({err}): retiring \
                     local .up pack"
                );
                if !cas.retire_corrupt_pack_if_current(&key, q_gen, meta_hash) {
                    cas.enqueue_reconciled_up_batch(batch);
                    return Err(format!(
                        "retiring corrupt recovered uploaded pack {key} superseded by newer pack \
                         state"
                    ));
                }
                cas.retire_recovered_up(&key, &pack, false).await;
                continue;
            }
            Err(err) => {
                cas.enqueue_reconciled_up_batch(batch);
                return Err(format!("verifying recovered uploaded pack {key}: {err}"));
            }
        };
        let corrupt_local = pack.has_corrupt_local_table();
        let (entries, reconciled_remote) = if corrupt_local {
            log::info!(
                "cladefsd: CAS: recovered damaged local .up {key} verified from remote suffix \
                 table; scheduling manifest"
            );
            let count = remote_table.entries.len() as u64;
            let fp = table_fingerprint(&remote_table);
            (count, (remote_size, fp, true))
        } else {
            let local_entries = pack.entries();
            if remote_size != pack.size() || remote_table.entries != local_entries {
                log::warn!(
                    "cladefsd: CAS: recovered {key} remote object differs from local .up \
                     (size {remote_size} vs {}): discarding stale local .up pack without \
                     publishing",
                    pack.size()
                );
                // Record the replacement table's allowed coordinates without blacklisting `key` in
                // `retired_packs` so stale coordinates cannot be re-learned while the valid
                // replacement remains discoverable (review 605 #3831, review 620 #3911, review
                // 652 #4080).
                if !cas.replace_pack_entries_if_current(&key, &remote_table, q_gen) {
                    cas.enqueue_reconciled_up_batch(batch);
                    return Err(format!(
                        "reconciling recovered uploaded pack {key} superseded by newer pack state"
                    ));
                }
                cas.retire_recovered_up(&key, &pack, false).await;
                continue;
            }
            log::info!(
                "cladefsd: CAS: recovered legacy uploaded pack {key} lacks a bucket manifest; \
                 publishing one"
            );
            pack.mark_remote_verified();
            let fp = table_fingerprint(&remote_table);
            (local_entries.len() as u64, (remote_size, fp, false))
        };
        if !batch.is_empty()
            && (batch.len() >= max_packs
                || batch_entries.saturating_add(entries) > format::MAX_MANIFEST_ENTRIES)
        {
            cas.enqueue_reconciled_up_batch(std::mem::take(&mut batch));
            batch_entries = 0;
        }
        batch_entries = batch_entries.saturating_add(entries);
        batch.push((key, pack, reconciled_remote, entries));
    }
    cas.enqueue_reconciled_up_batch(batch);
    cas.mark_up_reconciled();
    Ok(())
}

/// What the bucket holds of the CAS, as the daemon starts:
/// 1. Manifests streamed day-by-day in ascending order, followed immediately by legacy `.up`
///    manifest reconciliation (board 16051) BEFORE any `_cas/packs/` listing or suffix read so a
///    stalled or failing `_cas/packs/` endpoint never delays `Flush` (review 595 #3768, review
///    605 #3833).
/// 2. Unlisted packs streamed day-by-day in ascending order, pruning historical `< yesterday`
///    discovery keys from `Known` once each historical day completes (board 15953).
async fn bootstrap(cas: &Cas, known: &mut Known) -> Result<(), String> {
    // Record `yesterday` (the oldest day that can still accept unmanifested packs during `today`
    // under `upload.rs::is_recent_day`) so a late previous-day pack uploaded after `bootstrap` is
    // still caught up after day rollover or a multi-day gap (review 566 #3638).
    let started_covered = format::date(cas.bucket_now().saturating_sub(86_400_000));
    let manifests_root = cas.settings.manifests();
    let packs_root = cas.settings.packs();

    // Phase 1: scan all durable manifests and reconcile recovered `.up` packs completely
    // independently of `_cas/packs/` (review 605 #3833).
    let manifest_days = list_day_prefixes(cas, &manifests_root).await?;
    let mut manifests = 0usize;
    for day in &manifest_days {
        if known.bootstrap_done_through.as_deref().is_some_and(|done| day.as_str() <= done) {
            continue;
        }
        let prefix = format!("{manifests_root}{day}/");
        manifests = manifests.saturating_add(read_manifests(cas, &prefix, known).await?);
    }
    let (reconciled_n, reconciled_err) = reconcile_conflict_quarantined(cas, known).await;
    if let Some(err) = reconciled_err {
        return Err(err);
    }
    let _ = reconciled_n;
    reconcile_unverified_up(cas).await?;

    // Phase 2: scan unlisted packs day-by-day and prune historical days once both manifests and
    // packs for each day `< started_covered` are ingested (board 15953).
    let pack_days = list_day_prefixes(cas, &packs_root).await?;
    let all_days: BTreeSet<String> = manifest_days.union(&pack_days).cloned().collect();
    let mut packs_read = 0usize;
    for day in all_days {
        if known.bootstrap_done_through.as_deref().is_some_and(|done| day.as_str() <= done) {
            continue;
        }
        if pack_days.contains(&day) {
            let prefix = format!("{packs_root}{day}/");
            packs_read =
                packs_read.saturating_add(read_unlisted_packs(cas, &prefix, known).await?.0);
        }
        if day.len() == 8
            && day.bytes().all(|b| b.is_ascii_digit())
            && day.as_str() < started_covered.as_str()
        {
            known.prune_through(&manifests_root, &packs_root, &day);
            known.bootstrap_done_through = Some(day);
        }
    }
    known.manifests_covered_day = Some(started_covered.clone());
    known.packs_covered_day = Some(started_covered);
    known.prune_covered(cas);
    cas.refresher.mark_bloom_complete();
    bucket_cell::buggify::probe("cas_bucket_bootstrap");
    log::info!("cladefsd: CAS: read {manifests} index manifests and {packs_read} packs' tables");
    Ok(())
}

/// Today and yesterday UTC `yyyymmdd` prefixes (deduplicated) derived from one timestamp
/// sample so a midnight rollover never splits `yesterday` and `prefixes` across two days
/// (review 567 #3647).
fn recent_days_at(millis: u64) -> Vec<String> {
    let today = format::date(millis);
    let yesterday = format::date(millis.saturating_sub(86_400_000));
    if today == yesterday { vec![today] } else { vec![today, yesterday] }
}

/// Today and yesterday UTC `yyyymmdd` prefixes (deduplicated).
fn recent_days(cas: &Cas) -> Vec<String> {
    recent_days_at(cas.bucket_now())
}

/// Returns the day prefixes to poll under `root` and the new `covered_day` (`yesterday`, the
/// oldest day still mutable without an immediate manifest under `upload.rs::is_recent_day`):
/// normally `[today, yesterday]`, or every existing day prefix `>= prev` (plus `today` and
/// `yesterday`) when `covered_day` lags behind `yesterday` after a day rollover or multi-day gap
/// so `BucketBloom` never suppresses durable blobs written on missed days or late previous-day
/// packs (board 16055 / review 565 #3634, review 566 #3638, review 567 #3647).
async fn prefixes_to_poll(
    cas: &Cas,
    root: &str,
    covered_day: Option<&str>,
) -> Result<(Vec<String>, String), String> {
    let millis = cas.bucket_now();
    let yesterday = format::date(millis.saturating_sub(86_400_000));
    let mut prefixes: Vec<String> =
        recent_days_at(millis).into_iter().map(|day| format!("{root}{day}/")).collect();
    if let Some(prev) = covered_day
        && prev < yesterday.as_str()
    {
        let mut after: Option<String> = None;
        loop {
            let page = Page { after: after.as_deref(), max: 1_000 };
            let listing = cas
                .bucket
                .list_delimited(root, page)
                .await
                .map_err(|err| format!("listing {root}: {err}"))?;
            for prefix in listing.prefixes {
                if let Some(day) = prefix.strip_prefix(root).and_then(|s| s.strip_suffix('/'))
                    && day >= prev
                    && !prefixes.contains(&prefix)
                {
                    prefixes.push(prefix);
                }
            }
            match listing.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
    }
    Ok((prefixes, yesterday))
}

fn advance_covered_day(slot: &mut Option<String>, covered_through: String) {
    *slot = Some(match slot.as_deref() {
        Some(prev) if prev > covered_through.as_str() => prev.to_owned(),
        _ => covered_through,
    });
}

/// Whether `date` (`yyyymmdd`) falls inside the today/yesterday on-demand pack discovery window
/// (review 517 finding 3322).
pub(super) fn is_recent_day(cas: &Cas, date: &str) -> bool {
    recent_days(cas).iter().any(|day| day == date)
}

async fn poll_recent_manifests(cas: &Cas, known: &mut Known) -> (usize, Option<String>) {
    let (prefixes, started_day) = match prefixes_to_poll(
        cas,
        &cas.settings.manifests(),
        known.manifests_covered_day.as_deref(),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            log::warn!("cladefsd: CAS: listing manifest day prefixes: {err}");
            return (0, Some(err));
        }
    };
    let mut learned = 0usize;
    let mut first_err = None;
    for prefix in prefixes {
        match read_manifests(cas, &prefix, known).await {
            Ok(n) => learned = learned.saturating_add(n),
            Err(err) => {
                log::warn!("cladefsd: CAS: reading new index manifests: {err}");
                first_err.get_or_insert(err);
            }
        }
    }
    let (reconciled_n, reconciled_err) = reconcile_conflict_quarantined(cas, known).await;
    learned = learned.saturating_add(reconciled_n);
    if let Some(err) = reconciled_err {
        first_err.get_or_insert(err);
    }
    if first_err.is_none() {
        advance_covered_day(&mut known.manifests_covered_day, started_day);
        known.prune_covered(cas);
    } else {
        cas.refresher.record_known(
            known.manifests.len(),
            known.packs.len(),
            known.packs.evictions(),
        );
    }
    (learned, first_err)
}

/// Maximum historical `404 NotFound`-retired pack keys probed per `poll_recent_packs` pass
/// (board 16551, review 781 #4657): keeps foreground refreshes strictly bounded well below
/// `REFRESH_WAIT` (10 s) even when thousands of deleted historical packs remain in `retired_packs`.
const RETIRED_PROBE_BUDGET: usize = 32;

/// Maximum priority slots per pass when round-robin keys exist, reserving at least 8 slots for
/// cursor advancement so priority traffic cannot starve background recovery (board 16551, review
/// 787 #4687).
const RETIRED_PRIORITY_BUDGET: usize = 24;

/// Maximum wall-clock time spent issuing initial `HEAD` probes for historical `404 NotFound`-
/// retired packs in one `poll_recent_packs` pass (board 16551, review 787 #4685/#4687).
const RETIRED_PROBE_DEADLINE: Duration = Duration::from_secs(1);

/// Maximum total wall-clock time spent across both initial `HEAD` probes AND subsequent suffix
/// table verifications of restored historical packs in one `poll_recent_packs` pass, keeping the
/// entire operation well inside `REFRESH_WAIT` (10 s) (board 16551, review 787 #4685).
const RECONCILE_RETIRED_DEADLINE: Duration = Duration::from_secs(3);

/// Directly probes pack keys retired as missing (`404 NotFound`) whose day prefix was not
/// covered by `skip_prefixes` (historical packs older than yesterday that regular
/// `poll_recent_packs` listings do not visit), so restoring an older pack at the same key and ETag
/// unretires and re-indexes it without re-listing historical day directories (review 776 #4634).
///
/// Bounded to [`RETIRED_PROBE_BUDGET`] keys and [`RECONCILE_RETIRED_DEADLINE`] total wall-clock
/// time per pass with fair priority/round-robin scheduling and attempt-tracked cursor advancement
/// (`known.retired_probe_after`), recording per-key errors in `Refresher::retired_probe_errors` so
/// requested digests surface `UNAVAILABLE` without stalling unrelated foreground `GetBlob` /
/// `lookup_evicted` callers (board 16551, review 781 #4657, review 787 #4685–#4688).
async fn reconcile_not_found_retired_packs(
    cas: &Cas,
    clean_prefixes: &[(String, u64)],
    known: &mut Known,
) -> (usize, Option<String>) {
    struct ProbeItem {
        key: Arc<str>,
        is_prio: bool,
        is_rr: bool,
        is_last_unwrapped: bool,
    }
    enum ProbeOutcome {
        Present,
        Absent,
        Failed(String),
        SkippedBudget,
    }

    let pass_gen = cas.refresher.next_retired_probe_pass();
    let prioritized_before = cas.refresher.snapshot_prioritized_retired_probes();
    let eligible = cas.not_found_retired_pack_keys();
    let retire_gen_now = cas.not_found_retire_gen();
    // Prune `retired_probe_absent_gen` to the live `eligible` set (`<= RETIRED_LIMIT`) BEFORE
    // inserting cleanly-listed absences so even a full day of retired packs never evicts its own
    // proof (review 840 #4934), while only certifying keys that were already eligible during an
    // unskipped day listing whose `not_found_retire_gen` did not advance (board 16643, review 841
    // #4935).
    let eligible_set: HashSet<&str> = eligible.iter().map(|k| k.as_ref()).collect();
    cas.refresher.retain_retired_probe_absent(&eligible_set);
    let mut cleanly_absent: Vec<Arc<str>> = Vec::new();
    let mut all_keys: Vec<Arc<str>> = Vec::new();
    for key in eligible {
        if pack_day_prefix(&key).is_some_and(|prefix| {
            clean_prefixes
                .iter()
                .any(|(polled, retire_gen)| polled == prefix && *retire_gen == retire_gen_now)
        }) {
            cas.refresher.clear_retired_probe_error(&key);
            cleanly_absent.push(key);
        } else {
            all_keys.push(key);
        }
    }
    if !cleanly_absent.is_empty() {
        cas.refresher.record_retired_probes_absent(cleanly_absent.iter(), pass_gen);
    }
    if all_keys.is_empty() {
        // Drain only priorities already snapshotted before `eligible` or covered by this pass's
        // clean day listing, preserving any newer historical priority enqueued concurrently so
        // `finish_packs` cooldown still applies without discarding fresh foreground probes
        // (review 850 #4987, review 853 #4999).
        let covered: HashSet<&str> = cleanly_absent.iter().map(|k| k.as_ref()).collect();
        cas.refresher.drain_prioritized_retired(|key| {
            prioritized_before.contains(key) || covered.contains(key.as_ref())
        });
        known.retired_probe_after = None;
        known.retired_rr_first = false;
        return (0, None);
    }
    all_keys.sort_unstable();
    let active_set: HashSet<&str> = all_keys.iter().map(|k| k.as_ref()).collect();
    let mut chosen: HashSet<Arc<str>> = HashSet::new();
    let mut prio_items: Vec<ProbeItem> = Vec::new();
    for key in cas.refresher.take_prioritized_retired_probes(RETIRED_PRIORITY_BUDGET, &active_set) {
        if chosen.insert(Arc::clone(&key)) {
            prio_items.push(ProbeItem {
                key,
                is_prio: true,
                is_rr: false,
                is_last_unwrapped: false,
            });
        }
    }
    let mut rr_items: Vec<ProbeItem> = Vec::new();
    if prio_items.len() < RETIRED_PROBE_BUDGET {
        let start = match &known.retired_probe_after {
            Some(after) => all_keys.partition_point(|k| k <= after),
            None => 0,
        };
        let last_idx = all_keys.len().saturating_sub(1);
        for (idx, key) in all_keys.iter().enumerate().skip(start) {
            if prio_items.len() + rr_items.len() >= RETIRED_PROBE_BUDGET {
                break;
            }
            if chosen.insert(Arc::clone(key)) {
                rr_items.push(ProbeItem {
                    key: Arc::clone(key),
                    is_prio: false,
                    is_rr: true,
                    is_last_unwrapped: idx == last_idx,
                });
            }
        }
        if prio_items.len() + rr_items.len() < RETIRED_PROBE_BUDGET && start > 0 {
            for key in all_keys.iter().take(start) {
                if prio_items.len() + rr_items.len() >= RETIRED_PROBE_BUDGET {
                    break;
                }
                if chosen.insert(Arc::clone(key)) {
                    rr_items.push(ProbeItem {
                        key: Arc::clone(key),
                        is_prio: false,
                        is_rr: true,
                        is_last_unwrapped: false,
                    });
                }
            }
        }
    }
    if prio_items.len() + rr_items.len() < RETIRED_PROBE_BUDGET {
        let extra = RETIRED_PROBE_BUDGET - (prio_items.len() + rr_items.len());
        for key in cas.refresher.take_prioritized_retired_probes(extra, &active_set) {
            if chosen.insert(Arc::clone(&key)) {
                prio_items.push(ProbeItem {
                    key,
                    is_prio: true,
                    is_rr: false,
                    is_last_unwrapped: false,
                });
            }
        }
    }
    for deferred in cas.refresher.remaining_prioritized_active(&active_set) {
        cas.refresher.record_retired_probe_deferred(
            &deferred,
            format!("checking retired pack {deferred}: deferred by foreground probe budget"),
        );
    }
    let rr_scheduled = rr_items.len();
    let mut batch: Vec<ProbeItem> = Vec::with_capacity(prio_items.len() + rr_items.len());
    if known.retired_rr_first && !rr_items.is_empty() {
        known.retired_rr_first = false;
        batch.extend(rr_items);
        batch.extend(prio_items);
    } else {
        batch.extend(prio_items);
        batch.extend(rr_items);
    }
    if batch.is_empty() {
        return (0, None);
    }
    let started = Instant::now();
    let total_deadline = started + RECONCILE_RETIRED_DEADLINE;
    let probe_deadline = started + RETIRED_PROBE_DEADLINE;
    // Ordered concurrent `HEAD` probes (`.buffered`) so round-robin cursor advancement stops
    // strictly before the first budget-skipped key and never skips keys permanently (board 16551,
    // review 787 #4687).
    let mut probes = futures::stream::iter(batch)
        .map(|item| async move {
            let left = probe_deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (item, ProbeOutcome::SkippedBudget);
            }
            let outcome =
                match tokio::time::timeout(left.min(DEADLINE), cas.bucket.head(&item.key)).await {
                    Ok(Ok(_)) => ProbeOutcome::Present,
                    Ok(Err(Error::NotFound)) => ProbeOutcome::Absent,
                    Ok(Err(err)) => {
                        ProbeOutcome::Failed(format!("checking retired pack {}: {err}", item.key))
                    }
                    // Translate the failure to the caller's error type.
                    Err(_) => ProbeOutcome::Failed(format!(
                        "checking retired pack {}: timed out within {RETIRED_PROBE_DEADLINE:?}",
                        item.key
                    )),
                };
            (item, outcome)
        })
        .buffered(READS_AT_ONCE);
    let mut present: Vec<(Arc<str>, bool)> = Vec::new();
    let mut requeue_prio: Vec<Arc<str>> = Vec::new();
    let mut rr_skipped = false;
    let mut rr_attempted = 0usize;
    let mut last_attempted_rr: Option<(Arc<str>, bool)> = None;
    while let Some((item, outcome)) = probes.next().await {
        if item.is_rr {
            match &outcome {
                ProbeOutcome::SkippedBudget => {
                    rr_skipped = true;
                }
                ProbeOutcome::Present | ProbeOutcome::Absent | ProbeOutcome::Failed(_) => {
                    rr_attempted += 1;
                    if !rr_skipped {
                        last_attempted_rr = Some((Arc::clone(&item.key), item.is_last_unwrapped));
                    }
                }
            }
        }
        match outcome {
            ProbeOutcome::Present => present.push((item.key, item.is_prio)),
            ProbeOutcome::Absent => {
                cas.refresher.clear_retired_probe_error(&item.key);
                cas.refresher.record_retired_probe_absent(&item.key, pass_gen);
            }
            ProbeOutcome::Failed(err) => {
                log::warn!("cladefsd: CAS: {err}: will retry");
                cas.refresher.record_retired_probe_error(&item.key, err);
            }
            ProbeOutcome::SkippedBudget => {
                if item.is_prio {
                    cas.refresher.record_retired_probe_deferred(
                        &item.key,
                        format!(
                            "checking retired pack {}: skipped by foreground probe deadline",
                            item.key
                        ),
                    );
                    requeue_prio.push(item.key);
                }
            }
        }
    }
    if let Some((key, is_last_unwrapped)) = last_attempted_rr {
        known.retired_probe_after = if is_last_unwrapped { None } else { Some(key) };
    } else if rr_scheduled > 0 && rr_attempted == 0 {
        known.retired_rr_first = true;
    }
    // Verify all positive `present` probes concurrently under one shared `total_deadline`
    // (`.buffer_unordered(READS_AT_ONCE)`) so one stalled suffix never starves healthy restored
    // packs in the same pass, and re-enqueue skipped keys ahead of attempted failures (review 790
    // #4714). `key` is already masked in `retired_packs`, so capture `quarantine_gen()` directly
    // without calling `quarantine_pack` (review 787 #4685).
    let mut verifications = futures::stream::iter(present)
        .map(|(key, is_prio)| async move {
            if Instant::now() >= total_deadline {
                return (key, is_prio, 0u64, None);
            }
            let q_gen = cas.quarantine_gen();
            let res = read_table_stable_until(cas, &key, Some(total_deadline)).await;
            (key, is_prio, q_gen, Some(res))
        })
        .buffer_unordered(READS_AT_ONCE);
    let mut learned = 0usize;
    let mut requeue_skipped: Vec<Arc<str>> = Vec::new();
    let mut requeue_failed: Vec<Arc<str>> = Vec::new();
    while let Some((key, is_prio, q_gen, res)) = verifications.next().await {
        let Some(res) = res else {
            cas.refresher.record_retired_probe_deferred(
                &key,
                format!(
                    "reconciling restored retired pack {key}: exceeded foreground verification \
                     budget"
                ),
            );
            requeue_skipped.push(key);
            continue;
        };
        match res {
            Ok(StableTable::Present { table: actual, meta_hash: actual_meta_hash, .. }) => {
                let actual_fp = table_fingerprint(&actual);
                if cas.replace_pack_entries_if_current(&key, &actual, q_gen) {
                    cas.refresher.clear_retired_probe_error(&key);
                    cas.refresher.certify_pack(&key, actual_fp, actual_meta_hash);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(
                        key,
                        KnownPack::Listed {
                            table_fp: Some(actual_fp),
                            meta_hash: actual_meta_hash,
                        },
                    );
                    learned = learned.saturating_add(1);
                } else {
                    cas.refresher.record_retired_probe_error(
                        &key,
                        format!(
                            "reconcile of restored retired pack {key} superseded by newer \
                             quarantine"
                        ),
                    );
                }
            }
            Ok(StableTable::NotFound) => {
                if cas.retire_pack_if_current(&key, q_gen) {
                    cas.refresher.clear_retired_probe_error(&key);
                    cas.refresher.record_retired_probe_absent(&key, pass_gen);
                    cas.refresher.uncertify_pack(&key);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(key, KnownPack::Absent);
                } else {
                    cas.refresher.record_retired_probe_error(
                        &key,
                        format!("retire of missing pack {key} superseded by newer quarantine"),
                    );
                }
            }
            Ok(StableTable::Corrupt { meta_hash: actual_meta_hash, .. }) => {
                if cas.retire_corrupt_pack_if_current(&key, q_gen, actual_meta_hash) {
                    cas.refresher.clear_retired_probe_error(&key);
                    cas.refresher.uncertify_pack(&key);
                    if let Some(day_prefix) = pack_day_prefix(&key) {
                        known.pack_day_digests.remove(day_prefix);
                    }
                    known.packs.insert(
                        key,
                        KnownPack::Listed { table_fp: None, meta_hash: actual_meta_hash },
                    );
                } else {
                    cas.refresher.record_retired_probe_error(
                        &key,
                        format!("retire of corrupt pack {key} superseded by newer quarantine"),
                    );
                }
            }
            Err(err) => {
                log::warn!(
                    "cladefsd: CAS: reconciling restored retired pack {key}: {err}: will retry"
                );
                cas.refresher.record_retired_probe_error(&key, err);
                if is_prio {
                    requeue_failed.push(key);
                }
            }
        }
    }
    // Requeue skipped/unstarted keys before attempted-and-failed keys so a persistently slow
    // pack cannot starve healthy keys across passes (review 790 #4714).
    requeue_prio.extend(requeue_skipped);
    requeue_prio.extend(requeue_failed);
    if !requeue_prio.is_empty() {
        cas.refresher.prioritize_retired_probes(requeue_prio);
    }
    (learned, None)
}

async fn poll_recent_packs(cas: &Cas, known: &mut Known) -> (usize, Option<String>) {
    let (mut learned, mut first_err) = reconcile_conflict_quarantined(cas, known).await;
    let (prefixes, started_day) = match prefixes_to_poll(
        cas,
        &cas.settings.packs(),
        known.packs_covered_day.as_deref(),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            log::warn!("cladefsd: CAS: listing pack day prefixes: {err}");
            return (learned, first_err.or(Some(err)));
        }
    };
    let mut clean_prefixes: Vec<(String, u64)> = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        match read_unlisted_packs(cas, &prefix, known).await {
            Ok((n, clean_retire_gen)) => {
                learned = learned.saturating_add(n);
                if let Some(retire_gen) = clean_retire_gen {
                    clean_prefixes.push((prefix, retire_gen));
                }
            }
            Err(err) => {
                log::warn!("cladefsd: CAS: scanning unlisted packs: {err}");
                first_err.get_or_insert(err);
            }
        }
    }
    let (restored_n, restored_err) =
        reconcile_not_found_retired_packs(cas, &clean_prefixes, known).await;
    learned = learned.saturating_add(restored_n);
    if let Some(err) = restored_err {
        first_err.get_or_insert(err);
    }
    if first_err.is_none() {
        advance_covered_day(&mut known.packs_covered_day, started_day);
        known.prune_covered(cas);
    }
    (learned, first_err)
}

/// Keeps `cas`'s index up with the bucket: everything as it starts, tried again until it is read;
/// then, every `[cas].manifest_secs` (and on-demand via [`Refresher`] when `GetBlob` or
/// `FindMissingBlobs` misses), the manifests and unlisted packs of today and yesterday not read
/// yet.
pub(crate) async fn keep_up(cas: Arc<Cas>) {
    let mut known = Known::new(cas.settings.index_entries);
    let mut failures = 0u32;
    while let Err(err) = bootstrap(&cas, &mut known).await {
        failures = failures.saturating_add(1);
        log::warn!("cladefsd: CAS: reading the bucket's index: {err}: tried again");
        cas.bucket.pause(failures).await;
    }
    cas.indexed.send_replace(true);
    let manifest_cooldown = MANIFEST_EMPTY_COOLDOWN.min(cas.settings.manifest_every);
    let pack_cooldown = PACK_EMPTY_COOLDOWN.min(cas.settings.manifest_every);
    let mut periodic_due = Instant::now() + cas.settings.manifest_every;
    loop {
        match cas.refresher.next_work(Instant::now()) {
            NextWork::RunManifests => {
                cas.counts.index_refreshes.fetch_add(1, Ordering::Relaxed);
                let (learned, err) = poll_recent_manifests(&cas, &mut known).await;
                if learned > 0 {
                    bucket_cell::buggify::probe("cas_refresh_manifests");
                }
                cas.refresher.finish_manifests(learned, err, manifest_cooldown);
            }
            NextWork::RunPacks => {
                let (learned, err) = poll_recent_packs(&cas, &mut known).await;
                if learned > 0 {
                    bucket_cell::buggify::probe("cas_refresh_packs");
                    cas.counts.packs_discovered.fetch_add(learned as u64, Ordering::Relaxed);
                }
                cas.refresher.finish_packs(learned, err, pack_cooldown);
            }
            NextWork::WaitUntil(until) => {
                let wake_at = until.min(periodic_due);
                let sleep_for = wake_at.saturating_duration_since(Instant::now());
                tokio::select! {
                    () = tokio::time::sleep(sleep_for) => {
                        if Instant::now() >= periodic_due {
                            // Background index polling retries on the next tick.
                            let _ = poll_recent_manifests(&cas, &mut known).await;
                            periodic_due = Instant::now() + cas.settings.manifest_every;
                        }
                    }
                    () = cas.refresher.kick.notified() => {}
                }
            }
            NextWork::Idle => {
                let sleep_for = periodic_due.saturating_duration_since(Instant::now());
                tokio::select! {
                    () = tokio::time::sleep(sleep_for) => {
                        // Background index polling retries on the next tick.
                        let _ = poll_recent_manifests(&cas, &mut known).await;
                        periodic_due = Instant::now() + cas.settings.manifest_every;
                    }
                    () = cas.refresher.kick.notified() => {}
                }
            }
        }
    }
}

/// Total time, pagination, object, and working-memory bounds for an on-demand evicted-index scan
/// (review 562 #3609). Exceeding any budget while digests remain unresolved returns an error
/// (surfaced as `UNAVAILABLE`) rather than stalling the gate or falsely claiming `NOT_FOUND`.
#[derive(Clone, Copy)]
pub(crate) struct EvictedBudget {
    pub deadline: Duration,
    pub list_page: usize,
    pub max_pages: usize,
    pub max_manifests: usize,
    pub max_packs: usize,
    pub max_seen_packs: usize,
}

const EVICTED_BUDGET: EvictedBudget = EvictedBudget {
    deadline: Duration::from_secs(10),
    list_page: 128,
    max_pages: 64,
    max_manifests: 256,
    max_packs: 256,
    max_seen_packs: 16_384,
};

/// Bounded, targeted on-demand coordinate recovery for digests that may have been evicted from the
/// bounded in-memory digest index (boards 15954, 15979, review 562 #3607/#3608/#3609, review 563
/// #3622/#3625/#3627).
///
/// Unlike incremental `read_manifests`/`read_unlisted_packs`, this paginates day prefixes
/// newest-first with strict total wall-clock, page, object, and memory bounds, persists a
/// resumable manifest cursor across budget-exhausted retries so busy days advance through all
/// pages, matches full `(sha, size)` `Digest` pairs so wrong-length entries never mask valid
/// copies, skips retired and already-tried coordinates (`exclude`), stops as soon as every
/// requested digest is found, and returns only coordinates for `wanted` so unrelated entries never
/// evict requested digests even when `wanted.len() > index_entries`.
pub(crate) async fn lookup_evicted(
    cas: &Cas,
    wanted: &HashSet<Digest>,
    exclude: &HashSet<(Sha, Remote)>,
) -> (HashMap<Digest, Remote>, Option<String>) {
    lookup_evicted_with_budget(cas, wanted, exclude, EVICTED_BUDGET).await
}

/// Like [`lookup_evicted`], preserving the `Some(suffix_gen)` captured BEFORE a Phase 2 live
/// pack suffix read vs. `None` for index/manifest/captured sources, so retirement overflow
/// revalidation can verify live-suffix `RejectAll` packs against the suffix's own epoch without
/// combining two pack versions or promoting stale manifests (review 680 #4288, review 683 #4303).
pub(crate) async fn lookup_evicted_with_provenance(
    cas: &Cas,
    wanted: &HashSet<Digest>,
    exclude: &HashSet<(Sha, Remote)>,
) -> (HashMap<Digest, (Remote, Option<u64>)>, Option<String>) {
    lookup_evicted_inner(cas, wanted, exclude, EVICTED_BUDGET).await
}

pub(crate) async fn lookup_evicted_with_budget(
    cas: &Cas,
    wanted: &HashSet<Digest>,
    exclude: &HashSet<(Sha, Remote)>,
    budget: EvictedBudget,
) -> (HashMap<Digest, Remote>, Option<String>) {
    let (found, err) = lookup_evicted_inner(cas, wanted, exclude, budget).await;
    (found.into_iter().map(|(d, (r, _))| (d, r)).collect(), err)
}

fn acceptable(cas: &Cas, exclude: &HashSet<(Sha, Remote)>, sha: &Sha, remote: &Remote) -> bool {
    !exclude.contains(&(*sha, remote.clone())) && !cas.is_retired(sha, remote)
}

fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn lookup_evicted_inner(
    cas: &Cas,
    wanted: &HashSet<Digest>,
    exclude: &HashSet<(Sha, Remote)>,
    budget: EvictedBudget,
) -> (HashMap<Digest, (Remote, Option<u64>)>, Option<String>) {
    let mut found: HashMap<Digest, (Remote, Option<u64>)> = HashMap::new();
    if wanted.is_empty() {
        return (found, None);
    }
    let wait = budget.deadline.min(REFRESH_WAIT);
    let _permit = match tokio::time::timeout(wait, cas.refresher.evicted_gate.acquire()).await {
        Ok(Ok(permit)) => permit,
        // Translate the failure to the caller's error type.
        Ok(Err(_)) => return (found, Some("CAS evicted lookup gate closed".to_owned())),
        // Mark the search incomplete on timeout so absence is not authoritative.
        Err(_) => {
            return (
                found,
                Some(format!("recovering evicted coordinates timed out after {wait:?}")),
            );
        }
    };

    // Re-check the in-memory index (ONLY live-verified coordinates so an unverified manifest
    // cannot bypass Phase 1 live verification; board 16446) and any live-verified
    // `capture_discovered` coordinates in `evicted_progress` after acquiring the gate.
    {
        let index = cas.index.lock().unwrap();
        for &digest in wanted {
            if let Some(remote) = index
                .peek(&digest.sha)
                .filter(|entry| entry.remote_verified)
                .and_then(|entry| entry.remote.clone())
                .filter(|remote| remote.stored.raw_len == digest.size)
                && acceptable(cas, exclude, &digest.sha, &remote)
            {
                found.insert(digest, (remote, None));
            }
        }
    }
    let mut progress_map: HashMap<Digest, ScanProgress> =
        if cas.refresher.has_evicted_progress.load(Ordering::Acquire) {
            let progress = cas.refresher.evicted_progress.lock().unwrap();
            wanted
                .iter()
                .filter_map(|&digest| progress.peek(&digest).cloned().map(|p| (digest, p)))
                .collect()
        } else {
            HashMap::new()
        };
    let mut stale_discovered: Vec<Digest> = Vec::new();
    for &digest in wanted {
        if let Some(remote) = progress_map.get(&digest).and_then(|p| p.discovered.as_ref()) {
            if acceptable(cas, exclude, &digest.sha, remote) {
                found.entry(digest).or_insert_with(|| (remote.clone(), None));
            } else {
                // Retained or captured coordinate was retired/excluded since the prior attempt:
                // reset its scan progress to `NotStarted` so we search for any alternate live
                // copy instead of trusting a prior `Complete` marker (review 567 #3644).
                stale_discovered.push(digest);
            }
        }
    }
    for digest in &stale_discovered {
        progress_map.remove(digest);
    }
    if found.len() == wanted.len() {
        if cas.refresher.has_evicted_progress.load(Ordering::Acquire) {
            let mut progress = cas.refresher.evicted_progress.lock().unwrap();
            for digest in found.keys() {
                progress.remove(digest);
            }
            let empty = progress.is_empty();
            cas.refresher.has_evicted_progress.store(!empty, Ordering::Release);
            drop(progress);
            if empty {
                cas.refresher.root_enum.lock().unwrap().clear_cursors();
            }
        }
        return (found, None);
    }

    // Pre-register every unresolved digest in `evicted_progress` BEFORE scanning so concurrent
    // `remote::learn` / `Cas::confirm_remote` refreshes behind the cursor capture newly uploaded
    // coordinates even during the very first scan (review 566 #3639). Assign a fresh monotonic
    // `registered_gen` to newly registered digests so they never inherit a cached root listing
    // that predates their arrival (review 570 #3657).
    bucket_cell::buggify::probe("cas_evicted_lookup");
    let needs_new_reg =
        wanted.iter().any(|d| !found.contains_key(d) && !progress_map.contains_key(d));
    let new_reg_gen =
        if needs_new_reg { cas.refresher.root_enum.lock().unwrap().next_gen() } else { 0 };
    {
        let mut progress = cas.refresher.evicted_progress.lock().unwrap();
        for digest in &stale_discovered {
            progress.remove(digest);
        }
        for &digest in wanted {
            if !found.contains_key(&digest) && progress.peek(&digest).is_none() {
                let fresh = ScanProgress {
                    manifests: PhaseProgress::NotStarted,
                    packs: PhaseProgress::NotStarted,
                    registered_gen: new_reg_gen,
                    discovered: None,
                };
                progress.insert(digest, fresh.clone());
                progress_map.insert(digest, fresh);
            }
        }
        cas.refresher.has_evicted_progress.store(!progress.is_empty(), Ordering::Release);
    }

    // Advance the MOST-advanced incomplete frontier first (rather than the minimum across all
    // digests) so even if a huge interleaved workload exceeds `EVICTED_PROGRESS_LIMIT`, frontier
    // digests finish and drain out of `evicted_progress` instead of restarting forever
    // (review 566 #3637).
    let p1_start = wanted
        .iter()
        .filter(|d| !found.contains_key(*d))
        .filter_map(|d| {
            let p = progress_map.get(d).map_or(PhaseProgress::NotStarted, |s| s.manifests.clone());
            (p != PhaseProgress::Complete).then_some(p)
        })
        .max();
    let p2_start = wanted
        .iter()
        .filter(|d| !found.contains_key(*d))
        .filter_map(|d| {
            let p = progress_map.get(d).map_or(PhaseProgress::NotStarted, |s| s.packs.clone());
            (p != PhaseProgress::Complete).then_some(p)
        })
        .max();
    // Select the OLDEST (`min`) registration cohort at the selected cursor position so newly
    // added digests in a growing retry batch never starve an existing digest's partial root
    // pagination cursor; only digests with `registered_gen <= used_enum_gen` are credited with
    // the resulting progress (review 570 #3657, review 571 #3671).
    let p1_cohort_reg = p1_start.as_ref().map_or(0, |start| {
        wanted
            .iter()
            .filter(|d| !found.contains_key(*d))
            .filter_map(|d| progress_map.get(d).filter(|s| s.manifests == *start))
            .map(|s| s.registered_gen)
            .min()
            .unwrap_or(new_reg_gen)
    });
    let p2_cohort_reg = p2_start.as_ref().map_or(0, |start| {
        wanted
            .iter()
            .filter(|d| !found.contains_key(*d))
            .filter_map(|d| progress_map.get(d).filter(|s| s.packs == *start))
            .map(|s| s.registered_gen)
            .min()
            .unwrap_or(new_reg_gen)
    });

    let started_scan = Instant::now();
    let scan_deadline = started_scan + budget.deadline;
    // Cap Phase 1 (manifests) to half the wall-clock budget whenever Phase 2 (unlisted packs) is
    // enabled and incomplete so a huge manifest corpus never starves Phase 2 pack recovery
    // (review 564 #3629).
    let run_phase2 = budget.max_packs > 0 && p2_start.is_some();
    let phase1_deadline = match run_phase2 {
        true => started_scan + budget.deadline / 2,
        false => scan_deadline,
    };
    let mut scan = EvictedScan {
        cas,
        wanted,
        exclude,
        budget,
        found,
        first_err: None,
        seen_packs: HashSet::new(),
        manifest_skipped: HashMap::new(),
        packs_read: 0,
        manifests_read: 0,
    };
    let manifests = scan.manifests(p1_start.as_ref(), p1_cohort_reg, phase1_deadline).await;
    let packs = scan.packs(p2_start.as_ref(), p2_cohort_reg, scan_deadline, run_phase2).await;
    let EvictedScan { mut found, mut first_err, manifests_read, packs_read, .. } = scan;

    // Harvest any coordinates captured concurrently by `remote::learn` or `Cas::confirm_remote`
    // while Phase 1/2 ran (review 566 #3639). Snapshot under leaf lock, validate outside.
    let concurrent_hits: Vec<(Digest, Remote)> = {
        let progress = cas.refresher.evicted_progress.lock().unwrap();
        wanted
            .iter()
            .filter(|d| !found.contains_key(*d))
            .filter_map(|&d| progress.peek(&d).and_then(|p| p.discovered.clone()).map(|r| (d, r)))
            .collect()
    };
    for (digest, remote) in concurrent_hits {
        if !found.contains_key(&digest) && acceptable(cas, exclude, &digest.sha, &remote) {
            found.insert(digest, (remote, None));
        }
    }

    // Persist monotonic continuation for any digest whose scan did not finish both phases.
    // Advance ONLY digests whose prior cursor matches the exact selected `p1_start`/`p2_start`
    // cursor (including `covered_key` and `page_token`), so independent listings across a mutable
    // day can never skip keys by sharing an equal page number (review 566 #3637, #3640, review 568
    // #3650). While the overall call will still return an error (`UNAVAILABLE`), retain BOTH
    // partial `found` hits AND proved-absent `done_absent` entries in `evicted_progress` (still
    // receiving `capture_discovered` on any concurrent upload) so multi-digest batches converge
    // instead of losing partial hits or cycling between completed digests (review 567 #3644, board
    // 16065 / review 569 #3653). Clear all resolved entries once the call succeeds (`!returning_err`).
    let mut any_incomplete = false;
    let mut done_absent: Vec<(Digest, PhaseProgress, PhaseProgress, u64)> = Vec::new();
    let progress_empty = {
        let mut progress = cas.refresher.evicted_progress.lock().unwrap();
        for &digest in wanted {
            if found.contains_key(&digest) {
                continue;
            }
            let prev = progress_map.get(&digest);
            let prev_m = prev.map_or(PhaseProgress::NotStarted, |p| p.manifests.clone());
            let prev_p = prev.map_or(PhaseProgress::NotStarted, |p| p.packs.clone());
            let reg_gen = prev.map_or(new_reg_gen, |p| p.registered_gen);
            let next_m = match &p1_start {
                Some(start)
                    if prev_m == *start && manifests.used_gen.is_some_and(|g| reg_gen <= g) =>
                {
                    manifests.end.clone()
                }
                _ => prev_m,
            };
            let next_p = match &p2_start {
                Some(start) if prev_p == *start && packs.used_gen.is_some_and(|g| reg_gen <= g) => {
                    packs.end.clone()
                }
                _ => prev_p,
            };
            let done = next_m == PhaseProgress::Complete
                && (budget.max_packs == 0 || next_p == PhaseProgress::Complete);
            if done {
                done_absent.push((digest, next_m, next_p, reg_gen));
            } else {
                any_incomplete = true;
                let discovered = progress.peek(&digest).and_then(|p| p.discovered.clone());
                progress.insert(
                    digest,
                    ScanProgress {
                        manifests: next_m,
                        packs: next_p,
                        registered_gen: reg_gen,
                        discovered,
                    },
                );
            }
        }
        let returning_err = found.len() < wanted.len() && (any_incomplete || first_err.is_some());
        if returning_err {
            for (&digest, (remote, _)) in &found {
                let reg_gen = progress_map.get(&digest).map_or(new_reg_gen, |p| p.registered_gen);
                progress.insert(
                    digest,
                    ScanProgress {
                        manifests: PhaseProgress::Complete,
                        packs: PhaseProgress::Complete,
                        registered_gen: reg_gen,
                        discovered: Some(remote.clone()),
                    },
                );
            }
            for (digest, next_m, next_p, reg_gen) in done_absent {
                let discovered = progress.peek(&digest).and_then(|p| p.discovered.clone());
                progress.insert(
                    digest,
                    ScanProgress {
                        manifests: next_m,
                        packs: next_p,
                        registered_gen: reg_gen,
                        discovered,
                    },
                );
            }
        } else {
            for digest in found.keys() {
                progress.remove(digest);
            }
            for (digest, _, _, _) in done_absent {
                progress.remove(&digest);
            }
        }
        let empty = progress.is_empty();
        cas.refresher.has_evicted_progress.store(!empty, Ordering::Release);
        empty
    };

    // Only clear root enumeration cursors when NO other lookup has pending progress in
    // `evicted_progress`, so one succeeding lookup cannot erase another lookup's partial root
    // pagination cursor (review 570 #3658).
    if progress_empty {
        cas.refresher.root_enum.lock().unwrap().clear_cursors();
    }

    if !found.is_empty() {
        bucket_cell::buggify::probe("cas_evicted_found");
    }
    if found.len() == wanted.len() {
        return (found, None);
    }

    if any_incomplete {
        first_err.get_or_insert_with(|| {
            format!(
                "evicted coordinate scan exceeded budget ({} pages, \
                 {manifests_read} manifests, {packs_read} packs)",
                manifests.pages + packs.pages
            )
        });
    }

    (found, first_err)
}

/// Shared budget and evidence across manifest and live pack scans.
struct EvictedScan<'a> {
    cas: &'a Cas,
    wanted: &'a HashSet<Digest>,
    exclude: &'a HashSet<(Sha, Remote)>,
    budget: EvictedBudget,
    found: HashMap<Digest, (Remote, Option<u64>)>,
    first_err: Option<String>,
    seen_packs: HashSet<Arc<str>>,
    // Packs skipped in Phase 1 solely because a manifest did not contain `wanted`: maps
    // `pack_key -> manifest_fp` so Phase 2 skips the pack ONLY if its current live listing object
    // version is already certified in `Refresher::certified_packs` with that exact fingerprint
    // (review 730 #4474).
    manifest_skipped: HashMap<Arc<str>, [u8; 32]>,
    packs_read: usize,
    manifests_read: usize,
}

struct ScanPhase {
    end: PhaseProgress,
    used_gen: Option<u64>,
    pages: usize,
}

impl EvictedScan<'_> {
    // Lists one delimited page under `prefix`, respecting total scan deadline and page budget.
    #[allow(clippy::too_many_arguments)]
    async fn list_page(
        cas: &Cas,
        prefix: &str,
        after: Option<&str>,
        budget: EvictedBudget,
        scan_deadline: Instant,
        pages_used: &mut usize,
        budget_exhausted: &mut bool,
        io_err: &mut bool,
        first_err: &mut Option<String>,
    ) -> Option<Listing> {
        if *pages_used >= budget.max_pages {
            *budget_exhausted = true;
            return None;
        }
        let left = scan_deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            *budget_exhausted = true;
            return None;
        }
        *pages_used += 1;
        let page = Page { after, max: budget.list_page.max(1) };
        match tokio::time::timeout(left, cas.bucket.list_delimited(prefix, page)).await {
            Ok(Ok(listing)) => Some(listing),
            Ok(Err(err)) => {
                *io_err = true;
                first_err.get_or_insert_with(|| format!("listing {prefix}: {err}"));
                None
            }
            // Mark the search incomplete on timeout so absence is not authoritative.
            Err(_) => {
                *budget_exhausted = true;
                None
            }
        }
    }

    /// Enumerates day prefixes under `root`, preserving partial pagination state in
    /// `cas.refresher.root_enum` across `max_pages`/deadline retries so large root prefix trees
    /// always make forward progress instead of restarting from `after = None` (board 16064, review
    /// 570 #3656/#3657/#3658). Only reuses cached/partial snapshots started at or after
    /// `min_root_gen`, and refreshes `last_progress_at` on every successful page.
    #[allow(clippy::too_many_arguments)]
    async fn list_day_prefixes(
        cas: &Cas,
        root: &str,
        packs_phase: bool,
        min_root_gen: u64,
        budget: EvictedBudget,
        scan_deadline: Instant,
        pages_used: &mut usize,
        budget_exhausted: &mut bool,
        io_err: &mut bool,
        first_err: &mut Option<String>,
    ) -> (Option<u64>, Vec<String>) {
        let (enum_gen, mut day_prefixes, mut after, mut last_progress_at) = {
            let mut cache = cas.refresher.root_enum.lock().unwrap();
            match cache.slot(packs_phase).take_for(min_root_gen) {
                Ok((used_gen, prefixes)) => return (Some(used_gen), prefixes),
                Err(Some(partial)) => (
                    partial.enum_gen,
                    partial.prefixes,
                    partial.next_token,
                    partial.last_progress_at,
                ),
                Err(None) => (cache.next_gen(), Vec::new(), None, Instant::now()),
            }
        };
        loop {
            let Some(listing) = Self::list_page(
                cas,
                root,
                after.as_deref(),
                budget,
                scan_deadline,
                pages_used,
                budget_exhausted,
                io_err,
                first_err,
            )
            .await
            else {
                if after.is_some() {
                    let mut cache = cas.refresher.root_enum.lock().unwrap();
                    cache.slot(packs_phase).save_partial(RootEnum {
                        enum_gen,
                        prefixes: day_prefixes,
                        next_token: after,
                        last_progress_at,
                    });
                }
                return (None, Vec::new());
            };
            last_progress_at = Instant::now();
            if day_prefixes.len().saturating_add(listing.prefixes.len()) > MAX_DAY_PREFIXES {
                *io_err = true;
                first_err.get_or_insert_with(|| {
                    format!("listing {root}: exceeded {MAX_DAY_PREFIXES} day prefixes")
                });
                return (None, Vec::new());
            }
            day_prefixes.extend(listing.prefixes);
            match listing.next {
                Some(next) => after = Some(next),
                None => {
                    day_prefixes.sort_unstable_by(|a, b| b.cmp(a));
                    day_prefixes.dedup();
                    let mut cache = cas.refresher.root_enum.lock().unwrap();
                    cache.slot(packs_phase).save_complete(RootEnum {
                        enum_gen,
                        prefixes: day_prefixes.clone(),
                        next_token: None,
                        last_progress_at,
                    });
                    return (Some(enum_gen), day_prefixes);
                }
            }
        }
    }

    // Builds forward-only canonical scan segments
    // `(day_prefix, start_covered_key, start_page_index, start_page_token, start_after_key)`
    // starting from `start_pos` without wrapping around (boards 16056, 16057 / review 565 #3635,
    // #3636, review 567 #3643, review 568 #3650).
    #[allow(clippy::type_complexity)]
    fn forward_segments(
        days_desc: Vec<String>,
        start_pos: &PhaseProgress,
    ) -> Vec<(String, Option<String>, u64, Option<String>, Option<String>)> {
        match start_pos {
            PhaseProgress::NotStarted => {
                days_desc.into_iter().map(|d| (d, None, 0, None, None)).collect()
            }
            PhaseProgress::Complete => Vec::new(),
            PhaseProgress::At {
                day: start_day,
                covered_key,
                page_index,
                page_token,
                after_key,
            } => days_desc
                .into_iter()
                .filter_map(|day| match day.as_str().cmp(start_day.as_str()) {
                    std::cmp::Ordering::Greater => None,
                    std::cmp::Ordering::Equal => Some((
                        day,
                        covered_key.clone(),
                        *page_index,
                        page_token.clone(),
                        after_key.clone(),
                    )),
                    std::cmp::Ordering::Less => Some((day, None, 0, None, None)),
                })
                .collect(),
        }
    }

    /// Phase 1: stream manifests forward from `p1_start` (days descending, opaque page tokens
    /// forwarded verbatim to `list_delimited`, keys ascending across multi-batch pages with
    /// client-side `after_key` filtering so slow/truncated pages always resume using the exact
    /// opaque page token; board 16056 / review 565 #3635, review 566 #3640, review 567 #3643,
    /// review 568 #3650).
    async fn manifests(
        &mut self,
        p1_start: Option<&PhaseProgress>,
        p1_cohort_reg: u64,
        phase1_deadline: Instant,
    ) -> ScanPhase {
        let (cas, wanted, exclude, budget) = (self.cas, self.wanted, self.exclude, self.budget);
        let mut phase1_pages = 0usize;
        let mut phase1_exhausted = false;
        let mut p1_io_err = false;
        // Fingerprints observed per pack across Phase 1 manifests (`None` = conflicting manifests
        // seen for that pack, so leave it out of `seen_packs` for Phase 2 live suffix verification;
        // review 705 #4381).
        let mut manifest_fps: HashMap<Arc<str>, Option<[u8; 32]>> = HashMap::new();
        let mut p1_end = p1_start.cloned().unwrap_or(PhaseProgress::Complete);
        let mut p1_used_gen: Option<u64> = None;
        if let Some(p1_from) = p1_start {
            let (used_gen, manifest_days) = Self::list_day_prefixes(
                cas,
                &cas.settings.manifests(),
                false,
                p1_cohort_reg,
                budget,
                phase1_deadline,
                &mut phase1_pages,
                &mut phase1_exhausted,
                &mut p1_io_err,
                &mut self.first_err,
            )
            .await;
            p1_used_gen = used_gen;

            if !phase1_exhausted && !p1_io_err {
                let segments = Self::forward_segments(manifest_days, p1_from);
                'manifest_days: for (
                    day_idx,
                    (day_prefix, mut covered_key, mut page_index, mut page_token, mut after_key),
                ) in segments.into_iter().enumerate()
                {
                    if self.found.len() == wanted.len() || phase1_exhausted || p1_io_err {
                        break;
                    }
                    if day_idx > 0 {
                        // Every earlier day in `segments` completed cleanly.
                        p1_end = p1_end.max(PhaseProgress::At {
                            day: day_prefix.clone(),
                            covered_key: covered_key.clone(),
                            page_index,
                            page_token: page_token.clone(),
                            after_key: after_key.clone(),
                        });
                    }
                    loop {
                        if self.found.len() == wanted.len() || phase1_exhausted || p1_io_err {
                            break 'manifest_days;
                        }
                        if self.manifests_read >= budget.max_manifests {
                            phase1_exhausted = true;
                            p1_end = p1_end.max(PhaseProgress::At {
                                day: day_prefix.clone(),
                                covered_key: covered_key.clone(),
                                page_index,
                                page_token: page_token.clone(),
                                after_key: after_key.clone(),
                            });
                            break 'manifest_days;
                        }
                        let Some(listing) = Self::list_page(
                            cas,
                            &day_prefix,
                            page_token.as_deref(),
                            budget,
                            phase1_deadline,
                            &mut phase1_pages,
                            &mut phase1_exhausted,
                            &mut p1_io_err,
                            &mut self.first_err,
                        )
                        .await
                        else {
                            if phase1_exhausted && !p1_io_err {
                                p1_end = p1_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                            }
                            break 'manifest_days;
                        };
                        let last_listed_key =
                            listing.objects.iter().map(|m| m.key.as_str()).max().map(str::to_owned);
                        let mut keys: Vec<String> = listing
                            .objects
                            .into_iter()
                            .map(|meta| meta.key)
                            .filter(|key| {
                                key.ends_with(".idx")
                                    && after_key.as_deref().is_none_or(|skip| key.as_str() > skip)
                            })
                            .collect();
                        keys.sort_unstable();
                        let room = budget.max_manifests.saturating_sub(self.manifests_read);
                        let truncated = keys.len() > room;
                        let reversed_single_batch = if truncated {
                            // Keep ascending order when truncating mid-page so continuation advances
                            // strictly past the exact last key read with zero skipped manifests.
                            keys.truncate(room);
                            phase1_exhausted = true;
                            false
                        } else if keys.len() <= MANIFEST_READS_AT_ONCE {
                            // Entire page fits in a single batch: check newest-first deterministically
                            // (#3608, #3627).
                            keys.reverse();
                            true
                        } else {
                            // Multi-batch page: keep ascending order so every completed batch advances
                            // continuation even if a later batch hits the scan deadline (#3640).
                            false
                        };
                        for batch in keys.chunks(MANIFEST_READS_AT_ONCE) {
                            if self.found.len() == wanted.len() {
                                break 'manifest_days;
                            }
                            let left = remaining_until(phase1_deadline);
                            if left.is_zero() {
                                phase1_exhausted = true;
                                p1_end = p1_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                                break 'manifest_days;
                            }
                            self.manifests_read += batch.len();
                            let mut reads = futures::stream::iter(batch.iter().cloned())
                                .map(|key| async move {
                                    let res = read_bounded_within(
                                        cas,
                                        &key,
                                        format::MAX_MANIFEST_BYTES,
                                        remaining_until(phase1_deadline),
                                    )
                                    .await;
                                    (key, res)
                                })
                                .buffered(MANIFEST_READS_AT_ONCE);
                            let mut batch_io_err = false;
                            let mut batch_timed_out = false;
                            let mut last_completed_key: Option<String> = None;
                            let mut verified_packs = 0usize;
                            let max_verify_packs = if budget.max_packs > 0 {
                                budget.max_packs
                            } else {
                                budget.max_manifests.max(1)
                            };
                            while !batch_io_err && !batch_timed_out {
                                let step_left = remaining_until(phase1_deadline);
                                if step_left.is_zero() {
                                    batch_timed_out = true;
                                    phase1_exhausted = true;
                                    break;
                                }
                                let (key, res) =
                                    match tokio::time::timeout(step_left, reads.next()).await {
                                        Ok(Some(item)) => item,
                                        Ok(None) => break,
                                        // Mark the search incomplete on timeout so absence is not authoritative.
                                        Err(_) => {
                                            batch_timed_out = true;
                                            phase1_exhausted = true;
                                            break;
                                        }
                                    };
                                let mut manifest_completed = true;
                                match res {
                                    Ok(Some(bytes)) => {
                                        match format::decode_manifest(&bytes, &cas.settings.packs())
                                        {
                                            Ok(entries) => {
                                                for Listed { key: pack_key, table } in entries {
                                                    // Verify manifest table against live `DigestIndex`
                                                    // fingerprint, conflict quarantine, and earlier
                                                    // manifests in this scan; on any conflict, strip
                                                    // stale hits and leave `pack_key` out of
                                                    // `self.seen_packs` so Phase 2 reads its live pack
                                                    // suffix directly (review 705 #4381).
                                                    let fp = table_fingerprint(&table);
                                                    let conflicts = cas
                                                        .is_conflict_quarantined(&pack_key)
                                                        || cas.pack_table_conflicts(
                                                            &pack_key, fp, &table,
                                                        );
                                                    let manifest_mismatch = if conflicts {
                                                        true
                                                    } else if let Some(prev) =
                                                        manifest_fps.get(&pack_key)
                                                    {
                                                        *prev != Some(fp)
                                                    } else if manifest_fps.len()
                                                        < budget.max_seen_packs
                                                    {
                                                        manifest_fps.insert(
                                                            Arc::clone(&pack_key),
                                                            Some(fp),
                                                        );
                                                        false
                                                    } else {
                                                        // Fingerprint cache full: cannot prove no
                                                        // earlier manifest disagreed for `pack_key`,
                                                        // so refuse to trust this manifest and leave
                                                        // `pack_key` out of `self.seen_packs` for Phase 2
                                                        // live suffix verification (review 713).
                                                        true
                                                    };
                                                    if manifest_mismatch {
                                                        if manifest_fps.len()
                                                            < budget.max_seen_packs
                                                            || manifest_fps.contains_key(&pack_key)
                                                        {
                                                            manifest_fps.insert(
                                                                Arc::clone(&pack_key),
                                                                None,
                                                            );
                                                        }
                                                        self.seen_packs.remove(&pack_key);
                                                        self.manifest_skipped.remove(&pack_key);
                                                        self.found.retain(|_, (remote, _)| {
                                                            remote.key.as_ref() != pack_key.as_ref()
                                                        });
                                                        continue;
                                                    }
                                                    let mut matches_wanted = false;
                                                    for &(sha, stored) in &table.entries {
                                                        let digest =
                                                            Digest { sha, size: stored.raw_len };
                                                        cas.refresher.note_bucket_digest(digest);
                                                        if !matches_wanted
                                                            && wanted.contains(&digest)
                                                            && !self.found.contains_key(&digest)
                                                        {
                                                            let remote = Remote {
                                                                key: Arc::clone(&pack_key),
                                                                stored,
                                                            };
                                                            if acceptable(
                                                                cas, exclude, &sha, &remote,
                                                            ) {
                                                                matches_wanted = true;
                                                            }
                                                        }
                                                    }
                                                    if !matches_wanted {
                                                        // Record the manifest fingerprint instead of
                                                        // unconditionally adding to `self.seen_packs`: Phase
                                                        // 2 skips `pack_key` only if its live listing
                                                        // version is already certified at `fp` (review
                                                        // 730 #4474), and never skips `RejectAll`
                                                        // replacement packs (review 623 #3929).
                                                        if self.manifest_skipped.len()
                                                            < budget.max_seen_packs
                                                            && !cas
                                                                .is_replaced_reject_all(&pack_key)
                                                        {
                                                            self.manifest_skipped
                                                                .insert(Arc::clone(&pack_key), fp);
                                                        }
                                                        continue;
                                                    }
                                                    // Verify any manifest candidate against the live
                                                    // bucket pack before trusting it in `self.found`, under
                                                    // Phase 1's time and pack budgets, so a resumed
                                                    // scan whose `manifest_fps` map started empty (or
                                                    // a lone stale manifest) can never publish a
                                                    // missing action output (board 16410, review 714
                                                    // #4420, review 719 #4434–#4436).
                                                    if verified_packs >= max_verify_packs
                                                        || (budget.max_packs > 0
                                                            && self.packs_read >= budget.max_packs)
                                                    {
                                                        batch_timed_out = true;
                                                        phase1_exhausted = true;
                                                        manifest_completed = false;
                                                        break;
                                                    }
                                                    let verify_left =
                                                        remaining_until(phase1_deadline);
                                                    if verify_left.is_zero() {
                                                        batch_timed_out = true;
                                                        phase1_exhausted = true;
                                                        manifest_completed = false;
                                                        break;
                                                    }
                                                    verified_packs += 1;
                                                    if budget.max_packs > 0 {
                                                        self.packs_read += 1;
                                                    }
                                                    let needs_reconcile =
                                                        match tokio::time::timeout(
                                                            verify_left,
                                                            read_table_stable(cas, &pack_key),
                                                        )
                                                        .await
                                                        {
                                                            Ok(Ok(StableTable::Present {
                                                                table: live_table,
                                                                ..
                                                            })) if table_fingerprint(
                                                                &live_table,
                                                            ) == fp =>
                                                            {
                                                                if self.seen_packs.len()
                                                                    < budget.max_seen_packs
                                                                    && !cas.is_replaced_reject_all(
                                                                        &pack_key,
                                                                    )
                                                                {
                                                                    self.seen_packs.insert(
                                                                        Arc::clone(&pack_key),
                                                                    );
                                                                }
                                                                for (sha, stored) in
                                                                    live_table.entries
                                                                {
                                                                    let digest = Digest {
                                                                        sha,
                                                                        size: stored.raw_len,
                                                                    };
                                                                    if wanted.contains(&digest)
                                                                        && !self
                                                                            .found
                                                                            .contains_key(&digest)
                                                                    {
                                                                        let remote = Remote {
                                                                            key: Arc::clone(
                                                                                &pack_key,
                                                                            ),
                                                                            stored,
                                                                        };
                                                                        if acceptable(
                                                                            cas, exclude, &sha,
                                                                            &remote,
                                                                        ) {
                                                                            self.found.insert(
                                                                                digest,
                                                                                (remote, None),
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                                false
                                                            }
                                                            Ok(Ok(
                                                                StableTable::Present { .. }
                                                                | StableTable::NotFound
                                                                | StableTable::Corrupt { .. },
                                                            )) => true,
                                                            Ok(Err(err)) => {
                                                                batch_io_err = true;
                                                                p1_io_err = true;
                                                                manifest_completed = false;
                                                                self.first_err.get_or_insert(err);
                                                                break;
                                                            }
                                                            // Mark the search incomplete on timeout so absence is not authoritative.
                                                            Err(_) => {
                                                                batch_timed_out = true;
                                                                phase1_exhausted = true;
                                                                manifest_completed = false;
                                                                break;
                                                            }
                                                        };
                                                    if needs_reconcile {
                                                        if manifest_fps.len()
                                                            < budget.max_seen_packs
                                                            || manifest_fps.contains_key(&pack_key)
                                                        {
                                                            manifest_fps.insert(
                                                                Arc::clone(&pack_key),
                                                                None,
                                                            );
                                                        }
                                                        self.seen_packs.remove(&pack_key);
                                                        self.manifest_skipped.remove(&pack_key);
                                                        self.found.retain(|_, (remote, _)| {
                                                            remote.key.as_ref() != pack_key.as_ref()
                                                        });
                                                        // Quarantine BEFORE re-reading so an older
                                                        // read can never overwrite a newer
                                                        // reconciliation, and preserve the installed
                                                        // generation as live-suffix provenance (review
                                                        // 719 #4434, #4435).
                                                        let q_gen = cas.quarantine_pack(&pack_key);
                                                        let reconcile_left =
                                                            remaining_until(phase1_deadline);
                                                        if reconcile_left.is_zero() {
                                                            batch_timed_out = true;
                                                            phase1_exhausted = true;
                                                            manifest_completed = false;
                                                            break;
                                                        }
                                                        match tokio::time::timeout(
                                                            reconcile_left,
                                                            read_table_stable(cas, &pack_key),
                                                        )
                                                        .await
                                                        {
                                                            Ok(Ok(StableTable::Present {
                                                                table: actual,
                                                                ..
                                                            })) => {
                                                                if let Some(installed_gen) = cas
                                                                    .replace_pack_entries_if_current_gen(
                                                                        &pack_key, &actual, q_gen,
                                                                    )
                                                                {
                                                                    for (sha, stored) in actual.entries
                                                                    {
                                                                        let digest = Digest {
                                                                            sha,
                                                                            size: stored.raw_len,
                                                                        };
                                                                        cas.refresher
                                                                            .note_bucket_digest(digest);
                                                                        if wanted.contains(&digest)
                                                                            && !self.found
                                                                                .contains_key(&digest)
                                                                        {
                                                                            let remote = Remote {
                                                                                key: Arc::clone(
                                                                                    &pack_key,
                                                                                ),
                                                                                stored,
                                                                            };
                                                                            if !exclude.contains(&(
                                                                                sha,
                                                                                remote.clone(),
                                                                            )) && !cas
                                                                                .is_retired_pack_direct(
                                                                                    &sha, &remote,
                                                                                )
                                                                            {
                                                                                self.found.insert(
                                                                                    digest,
                                                                                    (
                                                                                        remote,
                                                                                        Some(
                                                                                            installed_gen,
                                                                                        ),
                                                                                    ),
                                                                                );
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            Ok(Ok(StableTable::NotFound)) => {
                                                                // A concurrent replacement wins. Never retry against newer metadata.
                                                                let _ = cas.retire_pack_if_current(
                                                                    &pack_key, q_gen,
                                                                );
                                                            }
                                                            Ok(Ok(StableTable::Corrupt {
                                                                meta_hash,
                                                                ..
                                                            })) => {
                                                                // A concurrent replacement wins. Never retry against newer metadata.
                                                                let _ = cas
                                                                    .retire_corrupt_pack_if_current(
                                                                        &pack_key, q_gen, meta_hash,
                                                                    );
                                                            }
                                                            Ok(Err(err)) => {
                                                                batch_io_err = true;
                                                                p1_io_err = true;
                                                                manifest_completed = false;
                                                                self.first_err.get_or_insert(err);
                                                                break;
                                                            }
                                                            // Mark the search incomplete on timeout so absence is not authoritative.
                                                            Err(_) => {
                                                                batch_timed_out = true;
                                                                phase1_exhausted = true;
                                                                manifest_completed = false;
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                                                log::error!("cladefsd: CAS: {key}: {err}: skipped");
                                            }
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(Unread::Corrupt(err)) => {
                                        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                                        log::error!("cladefsd: CAS: {err}: skipped");
                                    }
                                    Err(Unread::TimedOut(_)) => {
                                        batch_timed_out = true;
                                        phase1_exhausted = true;
                                        manifest_completed = false;
                                    }
                                    Err(Unread::Unavailable(err)) => {
                                        batch_io_err = true;
                                        p1_io_err = true;
                                        manifest_completed = false;
                                        self.first_err.get_or_insert(err);
                                    }
                                }
                                if manifest_completed && !batch_io_err && !batch_timed_out {
                                    last_completed_key = Some(key);
                                }
                            }
                            if !reversed_single_batch && let Some(done_key) = last_completed_key {
                                after_key = Some(done_key);
                                covered_key = covered_key.max(after_key.clone());
                                p1_end = p1_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                            }
                            if batch_io_err || batch_timed_out {
                                break 'manifest_days;
                            }
                        }
                        if self.found.len() == wanted.len() || truncated {
                            break 'manifest_days;
                        }
                        covered_key = covered_key.max(last_listed_key);
                        match listing.next {
                            Some(next) => {
                                page_index = page_index.saturating_add(1);
                                page_token = Some(next);
                                after_key = None;
                                p1_end = p1_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: None,
                                });
                            }
                            None => break,
                        }
                    }
                }
                if !phase1_exhausted && !p1_io_err && self.found.len() < wanted.len() {
                    p1_end = PhaseProgress::Complete;
                }
            }
        }
        ScanPhase { end: p1_end, used_gen: p1_used_gen, pages: phase1_pages }
    }

    /// Phase 2: stream pack suffix tables not seen in Phase 1, forward from `p2_start` with an
    /// independent page, time, and opaque-token continuation budget so slow pages and >256 unlisted
    /// packs always make forward progress across retries (board 16057 / review 565 #3636, review
    /// 566 #3640, review 567 #3643, review 568 #3650).
    async fn packs(
        &mut self,
        p2_start: Option<&PhaseProgress>,
        p2_cohort_reg: u64,
        scan_deadline: Instant,
        run_phase2: bool,
    ) -> ScanPhase {
        let (cas, wanted, exclude, budget) = (self.cas, self.wanted, self.exclude, self.budget);
        let mut phase2_pages = 0usize;
        let mut phase2_exhausted = false;
        let mut p2_io_err = false;
        let mut p2_end = p2_start.cloned().unwrap_or(PhaseProgress::Complete);
        let mut p2_used_gen: Option<u64> = None;
        if self.found.len() < wanted.len()
            && run_phase2
            && !remaining_until(scan_deadline).is_zero()
            && let Some(p2_from) = p2_start
        {
            let packs_root = cas.settings.packs();
            let (used_gen, pack_days) = Self::list_day_prefixes(
                cas,
                &packs_root,
                true,
                p2_cohort_reg,
                budget,
                scan_deadline,
                &mut phase2_pages,
                &mut phase2_exhausted,
                &mut p2_io_err,
                &mut self.first_err,
            )
            .await;
            p2_used_gen = used_gen;

            if !phase2_exhausted && !p2_io_err {
                let segments = Self::forward_segments(pack_days, p2_from);
                'pack_days: for (
                    day_idx,
                    (day_prefix, mut covered_key, mut page_index, mut page_token, mut after_key),
                ) in segments.into_iter().enumerate()
                {
                    if self.found.len() == wanted.len() || phase2_exhausted || p2_io_err {
                        break;
                    }
                    if day_idx > 0 {
                        p2_end = p2_end.max(PhaseProgress::At {
                            day: day_prefix.clone(),
                            covered_key: covered_key.clone(),
                            page_index,
                            page_token: page_token.clone(),
                            after_key: after_key.clone(),
                        });
                    }
                    loop {
                        if self.found.len() == wanted.len() || phase2_exhausted || p2_io_err {
                            break 'pack_days;
                        }
                        if self.packs_read >= budget.max_packs {
                            phase2_exhausted = true;
                            p2_end = p2_end.max(PhaseProgress::At {
                                day: day_prefix.clone(),
                                covered_key: covered_key.clone(),
                                page_index,
                                page_token: page_token.clone(),
                                after_key: after_key.clone(),
                            });
                            break 'pack_days;
                        }
                        let Some(listing) = Self::list_page(
                            cas,
                            &day_prefix,
                            page_token.as_deref(),
                            budget,
                            scan_deadline,
                            &mut phase2_pages,
                            &mut phase2_exhausted,
                            &mut p2_io_err,
                            &mut self.first_err,
                        )
                        .await
                        else {
                            if phase2_exhausted && !p2_io_err {
                                p2_end = p2_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                            }
                            break 'pack_days;
                        };
                        let last_listed_key =
                            listing.objects.iter().map(|m| m.key.as_str()).max().map(str::to_owned);
                        let mut unlisted: Vec<(Arc<str>, u64)> = listing
                            .objects
                            .into_iter()
                            .filter(|meta| {
                                format::is_pack_key(&meta.key, &packs_root)
                                    && after_key
                                        .as_deref()
                                        .is_none_or(|skip| meta.key.as_str() > skip)
                            })
                            .filter(|meta| {
                                if self.seen_packs.contains(meta.key.as_str()) {
                                    return false;
                                }
                                if let Some(&fp) = self.manifest_skipped.get(meta.key.as_str())
                                    && let Some(mh) = meta_version_hash(meta)
                                    && cas.refresher.is_pack_certified_at(meta.key.as_str(), fp, mh)
                                {
                                    return false;
                                }
                                true
                            })
                            .map(|meta| (Arc::<str>::from(meta.key), meta.size))
                            .collect();
                        unlisted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                        let room = budget.max_packs.saturating_sub(self.packs_read);
                        let truncated = unlisted.len() > room;
                        let reversed_single_batch = if truncated {
                            unlisted.truncate(room);
                            phase2_exhausted = true;
                            false
                        } else if unlisted.len() <= READS_AT_ONCE {
                            unlisted.reverse();
                            true
                        } else {
                            // Multi-batch page: keep ascending order so every completed batch advances
                            // continuation even if a later batch times out (#3640).
                            false
                        };
                        for batch in unlisted.chunks(READS_AT_ONCE) {
                            if self.found.len() == wanted.len() {
                                break 'pack_days;
                            }
                            let left = remaining_until(scan_deadline);
                            if left.is_zero() {
                                phase2_exhausted = true;
                                p2_end = p2_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                                break 'pack_days;
                            }
                            self.packs_read += batch.len();
                            let mut reads = futures::stream::iter(batch.iter().cloned())
                                .map(|(key, size)| async move {
                                    let suffix_gen = cas.quarantine_gen();
                                    let table = read_table_within(cas, &key, size, left).await;
                                    (key, suffix_gen, table)
                                })
                                .buffered(READS_AT_ONCE);
                            let mut batch_io_err = false;
                            let mut batch_timed_out = false;
                            while let Some((key, suffix_gen, table)) = reads.next().await {
                                match table {
                                    Ok(table) => {
                                        for (sha, stored) in table.entries {
                                            let digest = Digest { sha, size: stored.raw_len };
                                            cas.refresher.note_bucket_digest(digest);
                                            if wanted.contains(&digest)
                                                && !self.found.contains_key(&digest)
                                            {
                                                let remote =
                                                    Remote { key: Arc::clone(&key), stored };
                                                if !exclude.contains(&(sha, remote.clone()))
                                                    && !cas.is_retired_pack_direct(&sha, &remote)
                                                {
                                                    self.found
                                                        .insert(digest, (remote, Some(suffix_gen)));
                                                }
                                            }
                                        }
                                    }
                                    Err(Unread::Corrupt(err)) => {
                                        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                                        log::error!("cladefsd: CAS: {err}: skipped");
                                    }
                                    Err(Unread::TimedOut(_)) => {
                                        batch_timed_out = true;
                                        phase2_exhausted = true;
                                    }
                                    Err(Unread::Unavailable(err)) => {
                                        batch_io_err = true;
                                        p2_io_err = true;
                                        self.first_err.get_or_insert(err);
                                    }
                                }
                            }
                            if batch_io_err || batch_timed_out {
                                break 'pack_days;
                            }
                            if !reversed_single_batch && let Some((last_key, _)) = batch.last() {
                                after_key = Some(last_key.to_string());
                                covered_key = covered_key.max(after_key.clone());
                                p2_end = p2_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: after_key.clone(),
                                });
                            }
                        }
                        if self.found.len() == wanted.len() || truncated {
                            break 'pack_days;
                        }
                        covered_key = covered_key.max(last_listed_key);
                        match listing.next {
                            Some(next) => {
                                page_index = page_index.saturating_add(1);
                                page_token = Some(next);
                                after_key = None;
                                p2_end = p2_end.max(PhaseProgress::At {
                                    day: day_prefix.clone(),
                                    covered_key: covered_key.clone(),
                                    page_index,
                                    page_token: page_token.clone(),
                                    after_key: None,
                                });
                            }
                            None => break,
                        }
                    }
                }
                if !phase2_exhausted && !p2_io_err && self.found.len() < wanted.len() {
                    p2_end = PhaseProgress::Complete;
                }
            }
        }
        ScanPhase { end: p2_end, used_gen: p2_used_gen, pages: phase2_pages }
    }
}

/// Writes an index manifest of `listed`. Uses [`bucket_cell::ObjectBucket::put_once`] so transient
/// bucket failures return to [`super::upload::write_manifests`] for retry and re-verification of
/// any pending reconciled `.up` packs rather than retrying stale manifest bytes internally.
pub(crate) async fn write_manifest(cas: &Cas, listed: &[Listed]) -> Result<(), String> {
    let millis = cas.bucket_now();
    let key = format!(
        "{}{}/{millis:016x}-{:016x}.idx",
        cas.settings.manifests(),
        format::date(millis),
        bucket_cell::bucket::Bucket::random_u64(&*cas.bucket)
    );
    let bytes = format::encode_manifest(listed);
    cas.bucket
        .put_once(&key, bytes.into(), PutMode::Create)
        .await
        .map(drop)
        .map_err(|err| format!("{key}: {err}"))
}

/// Writes the result of `action`, wrapped with where its outputs are, replacing any there.
/// Performs a single non-retried HTTP attempt ([`bucket_cell::ObjectBucket::put_once`]) so
/// transient 503s return to [`super::upload`] for backoff and revalidation of `waiting.kept`
/// against concurrent pack retirements (review 554 #3572, review 556 #3582).
pub(crate) async fn put_action(cas: &Cas, action: &Sha, kept: &ActionResult) -> Result<(), String> {
    let key = cas.settings.action_key(action);
    cas.bucket
        .put_once(&key, kept.encode().into(), PutMode::Overwrite)
        .await
        .map(drop)
        .map_err(|err| format!("{key}: {err}"))
}

/// The result of `action` in the bucket, if any: UNAVAILABLE if the bucket doesn't answer;
/// none if what is there is no result (said).
pub(crate) async fn get_action(cas: &Cas, action: &Sha) -> Result<Option<ActionResult>, Status> {
    let key = cas.settings.action_key(action);
    let decoded = match read_bounded(cas, &key, format::MAX_ACTION_BYTES).await {
        Ok(None) => return Ok(None),
        Ok(Some(bytes)) => {
            ActionResult::decode(&bytes, &cas.settings.packs()).map_err(|err| err.to_string())
        }
        Err(Unread::Corrupt(why)) => Err(why),
        Err(Unread::Unavailable(why) | Unread::TimedOut(why)) => {
            return Err(Status::unavailable(why));
        }
    };
    match decoded {
        Ok(kept) => Ok(Some(kept)),
        Err(err) => {
            cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
            log::error!("cladefsd: CAS: {key}: {err}");
            Ok(None)
        }
    }
}
