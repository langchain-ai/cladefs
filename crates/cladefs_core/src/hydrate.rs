// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-wide adaptive base hydrator (`BaseHydrator`, board 15562).
//!
//! Keyed per parent version [`Origin`] (`(parent_cell, version_at, epoch)`) on [`crate::Host`], so
//! all concurrent and back-to-back forks of the same base version share one hydrator and never
//! duplicate work.
//!
//! Escalation is driven strictly by foreground `Priority::Demand` misses of inherited parent
//! extents that actually hit `Source::Bucket` (reported unconditionally by `Fetcher::read_sourced`,
//! never depending on OTel tracing, never counting child-owned extents, and never counting
//! `Source::Peer`, `Source::PartCache`, or `Source::Memory` hits):
//! - **Stage 0 (`Cold`):** Zero speculative R2 work. Short-lived ephemeral forks and warm-peer
//!   cluster hits stay here.
//! - **Stage 1 (`Ramp`):** Triggered once sustained `Source::Bucket` demand misses cross
//!   `stage1_bytes` across `stage1_segments` within `stage1_window`. Completes touched segments
//!   into disk `PartCache` via peer-aware coalesced range GETs (`HostFetcher::fetch_ahead_range`)
//!   at exponentially ramping concurrency (`2 -> 4 -> 8 -> 16` every `ramp_interval`).
//! - **Stage 2 (`Full`):** Triggered once sustained `Source::Bucket` demand misses cross
//!   `stage2_bytes` across `stage2_segments` within `stage2_window` AND the remaining base fits
//!   within safe `PartCache` capacity (`<= 75%` of `cache.capacity()`). Snapshots unique inherited
//!   bucket object keys from `LocalCell`'s in-memory extents (zero bucket `LIST`s, excluding
//!   child-written extents), skips keys already complete in `PartCache` (`Cache::holds_all`),
//!   orders by proximity to recently missed segments, and streams whole segments into `PartCache`
//!   only (via `HostFetcher::hydrate_object` in peerless mode, or peer-aware
//!   `HostFetcher::fetch_ahead_range` when `CLADEFSD_PEERS` is configured).
//!
//! All hydration writes strictly to disk `PartCache` (`PartCacheOnly`), never `ExtentCache` RAM or
//! `PartMemory`, reserves in-flight byte headroom against destination `PartCache` shards, interrupts
//! active batches immediately on fork close or key revocation (`forget`), and yields to foreground
//! `Demand` via `Budget`'s `AheadLimits` (board 15557).

use crate::bucket::HostFetcher;
use bucket_cell::cache::Cache;
use bucket_cell::layout::{CellId, Origin, PART};
use local_cell::{HostDir, LocalCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

/// Adaptive hydration stage of a parent base [`Origin`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Stage 0: No speculative background hydration (short-lived forks & warm clusters stay here).
    #[default]
    Cold = 0,
    /// Stage 1: Exponentially ramping touched-segment completion into `PartCache`.
    Ramp = 1,
    /// Stage 2: Full parent-version hydration into `PartCache`.
    Full = 2,
}

/// Reason a base hydration run stopped or declined promotion (exposed in Prometheus metrics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    Complete = 0,
    ForksClosed = 1,
    DiskPressure = 2,
    Capacity = 3,
    Failed = 4,
    Idle = 5,
    Forgotten = 6,
}

impl StopReason {
    pub const ALL: [Self; 7] = [
        Self::Complete,
        Self::ForksClosed,
        Self::DiskPressure,
        Self::Capacity,
        Self::Failed,
        Self::Idle,
        Self::Forgotten,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ForksClosed => "forks_closed",
            Self::DiskPressure => "disk_pressure",
            Self::Capacity => "capacity",
            Self::Failed => "failed",
            Self::Idle => "idle",
            Self::Forgotten => "forgotten",
        }
    }
}

/// Transport mode used by `BaseHydrator` to populate `PartCache` (exposed in Prometheus metrics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HydrationMode {
    Whole = 0,
    Coalesced = 1,
    Peer = 2,
}

impl HydrationMode {
    pub const ALL: [Self; 3] = [Self::Whole, Self::Coalesced, Self::Peer];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Whole => "whole",
            Self::Coalesced => "coalesced",
            Self::Peer => "peer",
        }
    }
}

/// Tunable thresholds and guardrails for [`HostHydrator`].
#[derive(Clone, Copy, Debug)]
pub struct HydratorConfig {
    /// Sliding window for Stage 1 escalation.
    pub stage1_window: Duration,
    /// Uncompressed `Source::Bucket` demand bytes within `stage1_window` to enter Stage 1.
    pub stage1_bytes: u64,
    /// Distinct segments missed from `Source::Bucket` within `stage1_window` to enter Stage 1.
    pub stage1_segments: usize,
    /// Sliding window for Stage 2 escalation.
    pub stage2_window: Duration,
    /// Uncompressed `Source::Bucket` demand bytes within `stage2_window` to enter Stage 2.
    pub stage2_bytes: u64,
    /// Distinct segments missed from `Source::Bucket` within `stage2_window` to enter Stage 2.
    pub stage2_segments: usize,
    /// Interval at which Stage 1 concurrency doubles (`2 -> 4 -> 8 -> 16`).
    pub ramp_interval: Duration,
    /// Initial Stage 1 concurrency.
    pub stage1_min_concurrency: usize,
    /// Maximum Stage 1 concurrency.
    pub stage1_max_concurrency: usize,
    /// Stage 2 batch concurrency (still bounded by `Budget` `AheadLimits`).
    pub stage2_concurrency: usize,
    /// Grace period after the last active fork closes before tearing down an idle worker.
    /// Active batches are interrupted immediately once `active_forks == 0`.
    pub close_grace: Duration,
    /// Idle timeout with no demand misses while active forks remain in Stage 1.
    pub idle_timeout: Duration,
    /// Half-life for retaining decayed per-`Origin` carry-over across back-to-back short forks.
    pub history_ttl: Duration,
    /// Pause/stop hydrating whenever `cache.bytes() + inflight >= capacity * max_cache_pct / 100`.
    pub max_cache_pct: u64,
    /// Refuse Stage 2 if estimated remaining base exceeds `capacity * max_stage2_base_pct / 100`.
    pub max_stage2_base_pct: u64,
    /// Strict upper bound on tracked `Origin` entries retained in host memory.
    pub max_origins: usize,
}

impl Default for HydratorConfig {
    fn default() -> Self {
        Self {
            stage1_window: Duration::from_secs(5),
            stage1_bytes: 16 << 20,
            stage1_segments: 5,
            stage2_window: Duration::from_secs(30),
            stage2_bytes: 28 << 20,
            stage2_segments: 7,
            ramp_interval: Duration::from_secs(2),
            stage1_min_concurrency: 2,
            stage1_max_concurrency: 16,
            stage2_concurrency: 8,
            close_grace: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(30),
            history_ttl: Duration::from_secs(120),
            max_cache_pct: 85,
            max_stage2_base_pct: 75,
            max_origins: 256,
        }
    }
}

/// Atomic Prometheus counters and gauges for [`HostHydrator`].
#[derive(Default)]
struct Metrics {
    active_stage1: AtomicU64,
    active_stage2: AtomicU64,
    promotions_stage1: AtomicU64,
    promotions_stage2: AtomicU64,
    stopped: [AtomicU64; 7],
    parts: [AtomicU64; 3],
    bytes: [AtomicU64; 3],
}

impl Metrics {
    fn record_stop(&self, reason: StopReason) {
        self.stopped[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn record_hydrated(&self, mode: HydrationMode, parts: u64, bytes: u64) {
        if parts > 0 {
            self.parts[mode as usize].fetch_add(parts, Ordering::Relaxed);
        }
        if bytes > 0 {
            self.bytes[mode as usize].fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> HydratorStats {
        HydratorStats {
            active_stage1: self.active_stage1.load(Ordering::Relaxed),
            active_stage2: self.active_stage2.load(Ordering::Relaxed),
            promotions_stage1: self.promotions_stage1.load(Ordering::Relaxed),
            promotions_stage2: self.promotions_stage2.load(Ordering::Relaxed),
            stopped: std::array::from_fn(|i| self.stopped[i].load(Ordering::Relaxed)),
            parts: std::array::from_fn(|i| self.parts[i].load(Ordering::Relaxed)),
            bytes: std::array::from_fn(|i| self.bytes[i].load(Ordering::Relaxed)),
        }
    }
}

/// Point-in-time snapshot of [`HostHydrator`] metrics for Prometheus exposition and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HydratorStats {
    pub active_stage1: u64,
    pub active_stage2: u64,
    pub promotions_stage1: u64,
    pub promotions_stage2: u64,
    stopped: [u64; 7],
    parts: [u64; 3],
    bytes: [u64; 3],
}

impl HydratorStats {
    pub fn stopped(&self, reason: StopReason) -> u64 {
        self.stopped[reason as usize]
    }

    pub fn parts(&self, mode: HydrationMode) -> u64 {
        self.parts[mode as usize]
    }

    pub fn bytes(&self, mode: HydrationMode) -> u64 {
        self.bytes[mode as usize]
    }
}

/// O(1)-amortized sliding window tracking cumulative bytes and distinct segment count without
/// scanning the full event queue on every miss (review 372 finding 2223).
#[derive(Default)]
struct SlidingWindow {
    events: VecDeque<(Instant, String, u64)>,
    bytes: u64,
    seg_counts: HashMap<String, usize>,
}

impl SlidingWindow {
    fn push(&mut self, at: Instant, key: &str, bytes: u64, window: Duration) {
        self.evict_expired(at, window);
        self.bytes = self.bytes.saturating_add(bytes);
        *self.seg_counts.entry(key.to_owned()).or_insert(0) += 1;
        self.events.push_back((at, key.to_owned(), bytes));
    }

    fn evict_expired(&mut self, now: Instant, window: Duration) {
        while let Some((at, _, _)) = self.events.front() {
            if now.saturating_duration_since(*at) > window {
                let (_, key, bytes) = self.events.pop_front().unwrap();
                self.bytes = self.bytes.saturating_sub(bytes);
                if let Some(count) = self.seg_counts.get_mut(&key) {
                    *count -= 1;
                    if *count == 0 {
                        self.seg_counts.remove(&key);
                    }
                }
            } else {
                break;
            }
        }
    }

    fn clear(&mut self) {
        self.events.clear();
        self.bytes = 0;
        self.seg_counts.clear();
    }
}

/// Live fork handle paired with its own `LocalCell` and `HostFetcher` so closing a newer fork
/// never strands older live forks of the same `Origin` (review 372 finding 2220).
struct LiveFork {
    id: u64,
    local: Weak<LocalCell<HostDir>>,
    fetcher: Weak<HostFetcher>,
}

/// Conservative fallback size estimate per segment when an exact inherited-byte estimate is
/// unavailable (e.g. Stage 1 before Stage 2 snapshots `inherited_bucket_segments`).
const DEFAULT_SEGMENT_ESTIMATE: u64 = 8 << 20;

const MAX_RECENT_SEGMENTS: usize = 32;
const MAX_TOUCHED_QUEUE: usize = 256;
const MAX_DECAYED_SEGMENTS: usize = 64;
const MAX_SCHEDULED: usize = 512;

struct OriginState {
    stage: Stage,
    active_forks: usize,
    /// Live forks paired with their `(LocalCell, HostFetcher)` weak handles (review 372 #2220).
    forks: Vec<LiveFork>,
    /// O(1) sliding windows for Stage 1 and Stage 2 escalation (review 372 #2223).
    stage1_win: SlidingWindow,
    stage2_win: SlidingWindow,
    /// Frozen carry-over captured when the previous fork closed (`active_forks == 0`). Never
    /// refreshed on open-fork misses, so a slow drip cannot defeat `history_ttl` decay (review
    /// 372 finding 2222).
    carry_bytes: u64,
    carry_segments: HashSet<String>,
    carry_at: Option<Instant>,
    last_miss_at: Option<Instant>,
    /// When `active_forks` dropped to 0 (used for `close_grace`).
    closed_at: Option<Instant>,
    /// When Stage 1 began (used for exponential ramp concurrency).
    stage1_started: Option<Instant>,
    /// Recently missed segment keys queued for Stage 1 completion.
    touched_queue: VecDeque<String>,
    /// Bounded FIFO set of segment keys already scheduled in Stage 1 (review 372 #2224).
    scheduled: HashSet<String>,
    scheduled_order: VecDeque<String>,
    /// Most recently missed segment keys (anchors for Stage 2 proximity ordering).
    recent_segments: VecDeque<String>,
    /// Whether Stage 2 has been requested (by sustained misses or `warm_origin` hint).
    stage2_requested: bool,
    /// Whether Stage 2 was refused due to `PartCache` capacity guardrail in this cycle.
    stage2_denied_capacity: bool,
    /// Ordered remaining segment keys for Stage 2 full hydration.
    stage2_plan: Option<VecDeque<String>>,
    /// All segment keys included in the current Stage 2 plan (verified for disk coverage before
    /// recording `StopReason::Complete`, review 372 finding 2217).
    stage2_all_keys: Vec<String>,
    /// Per-segment byte size estimates from `inherited_bucket_segments()` for Stage 2 headroom
    /// reservation (review 372 finding 2216).
    segment_sizes: HashMap<String, u64>,
    /// Set when any Stage 2 key fails or finishes without full disk coverage (review 372 #2217).
    stage2_incomplete: bool,
    /// Whether a background worker task is currently spawned for this `Origin`.
    worker_running: bool,
    /// Wakes a paused/waiting worker on new misses, fork open/close, warm hint, or forget.
    notify: Arc<Notify>,
    /// Monotonic cancellation token bumped on `active_forks == 0` or `forget` to interrupt
    /// in-flight `RunBatch` futures immediately (review 372 finding 2213).
    cancel_tx: watch::Sender<u64>,
    /// Set by `forget` (shredding/revocation) to abort active hydration immediately.
    cancelled: bool,
    /// Explicit warm hint (`warm_origin` / `warm_origin_with`) bypassing demand-miss thresholds.
    warm_hint: bool,
    /// Temporary `(LocalCell, HostFetcher)` hold for explicit `WarmVersion` / `ForkCell(warm)`
    /// pre-warming started when `active_forks == 0` (board 15656). `local` is dropped as soon as
    /// `BuildStage2Plan` snapshots the segment list; the whole hold clears in `reset_run` and
    /// `forget`.
    warm_hold: Option<WarmHold>,
}

struct WarmHold {
    local: Option<Arc<LocalCell<HostDir>>>,
    fetcher: Arc<HostFetcher>,
}

impl OriginState {
    fn new() -> Self {
        let (cancel_tx, _) = watch::channel(0u64);
        Self {
            stage: Stage::Cold,
            active_forks: 0,
            forks: Vec::new(),
            stage1_win: SlidingWindow::default(),
            stage2_win: SlidingWindow::default(),
            carry_bytes: 0,
            carry_segments: HashSet::new(),
            carry_at: None,
            last_miss_at: None,
            closed_at: None,
            stage1_started: None,
            touched_queue: VecDeque::new(),
            scheduled: HashSet::new(),
            scheduled_order: VecDeque::new(),
            recent_segments: VecDeque::new(),
            stage2_requested: false,
            stage2_denied_capacity: false,
            stage2_plan: None,
            stage2_all_keys: Vec::new(),
            segment_sizes: HashMap::new(),
            stage2_incomplete: false,
            worker_running: false,
            notify: Arc::new(Notify::new()),
            cancel_tx,
            cancelled: false,
            warm_hint: false,
            warm_hold: None,
        }
    }

    fn bump_cancel(&self) {
        self.cancel_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Prunes dead weak entries and returns the first live `(LocalCell, HostFetcher)` pair
    /// (review 372 finding 2220).
    fn live_fork(&mut self) -> Option<(Arc<LocalCell<HostDir>>, Arc<HostFetcher>)> {
        let mut found = None;
        self.forks.retain(|f| {
            let local = f.local.upgrade();
            let fetcher = f.fetcher.upgrade();
            match (local, fetcher) {
                (Some(local), Some(fetcher)) => {
                    if found.is_none() {
                        found = Some((local, fetcher));
                    }
                    true
                }
                _ => false,
            }
        });
        found
    }

    /// Live `(LocalCell, HostFetcher)` suitable for building a Stage 2 segment plan: prefers an
    /// active guest fork, falling back to an explicit `warm_hold` (board 15656).
    fn live_plan_source(&mut self) -> Option<(Arc<LocalCell<HostDir>>, Arc<HostFetcher>)> {
        self.live_fork().or_else(|| {
            self.warm_hold
                .as_ref()
                .and_then(|h| h.local.as_ref().map(|l| (Arc::clone(l), Arc::clone(&h.fetcher))))
        })
    }

    fn live_fetcher(&mut self) -> Option<Arc<HostFetcher>> {
        self.live_fork()
            .map(|(_, fetcher)| fetcher)
            .or_else(|| self.warm_hold.as_ref().map(|h| Arc::clone(&h.fetcher)))
    }

    /// Returns decayed carry-over `(bytes, segments)` from previously closed forks without
    /// mutating `carry_at`, so a slow trickle while a fork is open cannot keep stale carry-over
    /// alive indefinitely (review 372 finding 2222).
    fn decayed_carry(&self, now: Instant, ttl: Duration) -> (u64, &HashSet<String>) {
        let Some(at) = self.carry_at else {
            return (0, &self.carry_segments);
        };
        if self.carry_bytes == 0 || ttl.is_zero() {
            return (0, &self.carry_segments);
        }
        let elapsed = now.saturating_duration_since(at);
        let halvings = elapsed.as_millis() / ttl.as_millis().max(1);
        if halvings >= 8 {
            (0, &self.carry_segments)
        } else {
            (self.carry_bytes >> (halvings as u32), &self.carry_segments)
        }
    }

    /// Combines an active sliding window with frozen decayed carry-over from prior closed forks.
    fn effective_totals(&self, win: &SlidingWindow, now: Instant, ttl: Duration) -> (u64, usize) {
        if win.bytes == 0 {
            return (0, 0);
        }
        let (carry_bytes, carry_segs) = self.decayed_carry(now, ttl);
        if carry_bytes == 0 {
            return (win.bytes, win.seg_counts.len());
        }
        let total_bytes = win.bytes.saturating_add(carry_bytes);
        let extra_segs =
            carry_segs.iter().filter(|seg| !win.seg_counts.contains_key(seg.as_str())).count();
        (total_bytes, win.seg_counts.len().saturating_add(extra_segs))
    }

    /// Snapshots current sliding-window heat into frozen carry-over when the last active fork
    /// closes so back-to-back short forks of the same `Origin` can accumulate heat across opens.
    fn snapshot_carry_on_close(&mut self, now: Instant, config: HydratorConfig) {
        self.stage1_win.evict_expired(now, config.stage1_window);
        self.stage2_win.evict_expired(now, config.stage2_window);
        let (prior_bytes, _) = self.decayed_carry(now, config.history_ttl);
        let combined_bytes = prior_bytes.saturating_add(self.stage2_win.bytes);
        if combined_bytes == 0 {
            self.carry_bytes = 0;
            self.carry_segments.clear();
            self.carry_at = None;
        } else {
            if prior_bytes == 0 {
                self.carry_segments.clear();
            }
            for seg in self.stage2_win.seg_counts.keys() {
                if self.carry_segments.len() >= MAX_DECAYED_SEGMENTS {
                    break;
                }
                self.carry_segments.insert(seg.clone());
            }
            self.carry_bytes = combined_bytes;
            self.carry_at = Some(now);
        }
        // Clear active windows so those bytes are not double-counted if a fork immediately
        // reopens and adds new misses on top of `carry_bytes`.
        self.stage1_win.clear();
        self.stage2_win.clear();
    }

    fn insert_scheduled(&mut self, key: String) -> bool {
        if !self.scheduled.insert(key.clone()) {
            return false;
        }
        self.scheduled_order.push_back(key);
        while self.scheduled_order.len() > MAX_SCHEDULED {
            if let Some(evicted) = self.scheduled_order.pop_front() {
                self.scheduled.remove(&evicted);
            }
        }
        true
    }

    fn record_recent_segment(&mut self, key: &str) {
        if let Some(pos) = self.recent_segments.iter().position(|k| k == key) {
            self.recent_segments.remove(pos);
        }
        self.recent_segments.push_back(key.to_owned());
        while self.recent_segments.len() > MAX_RECENT_SEGMENTS {
            self.recent_segments.pop_front();
        }
    }

    fn reset_run(&mut self) {
        self.stage = Stage::Cold;
        self.stage1_started = None;
        self.touched_queue.clear();
        self.scheduled.clear();
        self.scheduled_order.clear();
        self.stage2_requested = false;
        self.stage2_denied_capacity = false;
        self.stage2_plan = None;
        self.stage2_all_keys.clear();
        self.stage2_incomplete = false;
        self.warm_hint = false;
        self.warm_hold = None;
    }

    /// Resets the run AND clears accumulated miss history after completing hydration or hitting a
    /// resource guardrail (`Complete`, `Failed`, `Capacity`, `DiskPressure`, `Forgotten`) so
    /// in-flight misses from the just-finished wave cannot immediately re-promote the same origin
    /// in a tight loop.
    fn finish_cycle(&mut self) {
        self.reset_run();
        self.stage1_win.clear();
        self.stage2_win.clear();
        self.carry_bytes = 0;
        self.carry_segments.clear();
        self.carry_at = None;
    }
}

struct State {
    config: HydratorConfig,
    origins: HashMap<Origin, OriginState>,
}

/// Per-host adaptive base hydrator, owned by [`crate::Host`].
pub struct HostHydrator {
    state: Mutex<State>,
    metrics: Metrics,
    next_fork_id: AtomicU64,
    /// Total estimated bytes currently in flight across all concurrent speculative hydration
    /// fetches on this host, checked against `Cache::has_headroom` before starting each segment
    /// (review 372 finding 2216).
    inflight_bytes: Arc<AtomicU64>,
}

/// RAII fork membership guard stored on [`crate::OpenCell`]: removes its registered fork and
/// decrements the `Origin`'s active fork count when the fork closes or drops, immediately
/// interrupting active hydration batches once the last fork of that `Origin` leaves.
pub struct ForkGuard {
    hydrator: Weak<HostHydrator>,
    origin: Origin,
    fork_id: u64,
}

impl ForkGuard {
    pub fn origin(&self) -> Origin {
        self.origin
    }
}

impl Drop for ForkGuard {
    fn drop(&mut self) {
        if let Some(hydrator) = self.hydrator.upgrade() {
            hydrator.close_fork(self.origin, self.fork_id);
        }
    }
}

/// RAII guard releasing reserved in-flight hydration bytes on completion or cancellation.
struct InflightBytesGuard {
    counter: Arc<AtomicU64>,
    bytes: u64,
}

impl InflightBytesGuard {
    fn reserve(counter: &Arc<AtomicU64>, bytes: u64) -> (Self, u64) {
        let prev = counter.fetch_add(bytes, Ordering::Relaxed);
        (Self { counter: Arc::clone(counter), bytes }, prev.saturating_add(bytes))
    }
}

impl Drop for InflightBytesGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

impl HostHydrator {
    pub fn new() -> Arc<Self> {
        Self::with_config(HydratorConfig::default())
    }

    pub fn with_config(config: HydratorConfig) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State { config, origins: HashMap::new() }),
            metrics: Metrics::default(),
            next_fork_id: AtomicU64::new(1),
            inflight_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Replaces the active [`HydratorConfig`] (useful for tuning and unit/simulation tests).
    pub fn configure(&self, config: HydratorConfig) {
        self.state.lock().unwrap().config = config;
    }

    /// Returns a copy of the current [`HydratorConfig`].
    pub fn config(&self) -> HydratorConfig {
        self.state.lock().unwrap().config
    }

    /// Point-in-time Prometheus metrics snapshot for this host's hydrator.
    pub fn stats(&self) -> HydratorStats {
        self.metrics.snapshot()
    }

    /// Returns the current [`Stage`] of `origin` (`Stage::Cold` if untracked).
    pub fn stage_of(&self, origin: Origin) -> Stage {
        self.state.lock().unwrap().origins.get(&origin).map_or(Stage::Cold, |entry| entry.stage)
    }

    /// Registers a live fork of `origin` backed by `local` and `fetcher`. Returns an RAII
    /// [`ForkGuard`] that removes this fork on close/drop. If the host's `max_origins` cap is
    /// completely occupied by active origins, returns a no-op guard rather than growing unboundedly
    /// (review 372 finding 2224).
    pub fn open_fork(
        self: &Arc<Self>,
        origin: Origin,
        local: &Arc<LocalCell<HostDir>>,
        fetcher: &Arc<HostFetcher>,
    ) -> ForkGuard {
        let now = Instant::now();
        let fork_id = self.next_fork_id.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.lock().unwrap();
        let max_origins = state.config.max_origins;
        let history_ttl = state.config.history_ttl;
        if !state.origins.contains_key(&origin) {
            if state.origins.len() >= max_origins {
                prune_inactive_origins(&mut state.origins, now, history_ttl, max_origins);
            }
            if state.origins.len() >= max_origins {
                return ForkGuard { hydrator: Weak::new(), origin, fork_id: 0 };
            }
        }
        let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
        entry.cancelled = false;
        entry.active_forks = entry.active_forks.saturating_add(1);
        entry.closed_at = None;
        entry.forks.retain(|f| f.local.strong_count() > 0 && f.fetcher.strong_count() > 0);
        entry.forks.push(LiveFork {
            id: fork_id,
            local: Arc::downgrade(local),
            fetcher: Arc::downgrade(fetcher),
        });
        entry.notify.notify_one();
        ForkGuard { hydrator: Arc::downgrade(self), origin, fork_id }
    }

    fn close_fork(&self, origin: Origin, fork_id: u64) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let config = state.config;
        if let Some(entry) = state.origins.get_mut(&origin) {
            if fork_id != 0 {
                entry.forks.retain(|f| f.id != fork_id);
            }
            entry.active_forks = entry.active_forks.saturating_sub(1);
            if entry.active_forks == 0 {
                entry.closed_at = Some(now);
                entry.snapshot_carry_on_close(now, config);
                if entry.warm_hold.is_none() {
                    entry.bump_cancel();
                }
                entry.notify.notify_one();
            }
        }
    }

    /// Records a foreground `Priority::Demand` miss on an inherited parent extent that actually
    /// went to `Source::Bucket` (never `Source::Peer`, `Source::PartCache`, or `Source::Memory`),
    /// updating the O(1) sliding windows and escalating Stage 0 -> Stage 1 -> Stage 2 when
    /// sustained cold misses cross the configured thresholds.
    pub fn record_bucket_miss(self: &Arc<Self>, origin: Origin, segment_key: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        let spawn_worker = {
            let mut state = self.state.lock().unwrap();
            let config = state.config;
            let Some(entry) = state.origins.get_mut(&origin) else {
                return;
            };
            if entry.cancelled || entry.active_forks == 0 {
                return;
            }
            entry.last_miss_at = Some(now);
            entry.record_recent_segment(segment_key);
            if entry.stage < Stage::Full
                && !entry.scheduled.contains(segment_key)
                && entry.touched_queue.len() < MAX_TOUCHED_QUEUE
                && !entry.touched_queue.iter().any(|k| k == segment_key)
            {
                entry.touched_queue.push_back(segment_key.to_owned());
            }

            // Skip sliding-window maintenance once Stage 2 is already active or requested
            // (review 372 finding 2223).
            if entry.stage < Stage::Full && !entry.stage2_requested {
                entry.stage1_win.push(now, segment_key, bytes, config.stage1_window);
                entry.stage2_win.push(now, segment_key, bytes, config.stage2_window);

                if entry.stage == Stage::Cold {
                    let (s1_bytes, s1_segs) =
                        entry.effective_totals(&entry.stage1_win, now, config.history_ttl);
                    if s1_bytes >= config.stage1_bytes && s1_segs >= config.stage1_segments {
                        entry.stage = Stage::Ramp;
                        entry.stage1_started = Some(now);
                        self.metrics.promotions_stage1.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if entry.stage >= Stage::Ramp && !entry.stage2_denied_capacity {
                    let (s2_bytes, s2_segs) =
                        entry.effective_totals(&entry.stage2_win, now, config.history_ttl);
                    if s2_bytes >= config.stage2_bytes && s2_segs >= config.stage2_segments {
                        entry.stage2_requested = true;
                    }
                }
            }

            entry.notify.notify_one();

            if entry.stage >= Stage::Ramp && !entry.worker_running {
                if let Some(fetcher) = entry.live_fetcher()
                    && fetcher.keeps_parts()
                {
                    entry.worker_running = true;
                    Some(fetcher.runtime().clone())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(runtime) = spawn_worker {
            let this = Arc::clone(self);
            drop(runtime.spawn(async move {
                this.run_origin_worker(origin).await;
            }));
        }
    }

    /// Best-effort control hook: pushes a live registered `origin` straight to Stage 2 hydration
    /// (subject to `PartCache` disk-pressure and 75%/85% capacity guardrails). Returns `true` if
    /// hydration was scheduled or is already active.
    pub fn warm_origin(self: &Arc<Self>, origin: Origin) -> bool {
        let now = Instant::now();
        let spawn_worker = {
            let mut state = self.state.lock().unwrap();
            let Some(entry) = state.origins.get_mut(&origin) else {
                return false;
            };
            if entry.cancelled || entry.active_forks == 0 {
                return false;
            }
            let Some(fetcher) = entry.live_fetcher() else {
                return false;
            };
            if !fetcher.keeps_parts() {
                return false;
            }
            entry.warm_hint = true;
            entry.stage2_requested = true;
            entry.stage2_denied_capacity = false;
            if entry.stage == Stage::Cold {
                entry.stage = Stage::Ramp;
                entry.stage1_started = Some(now);
                self.metrics.promotions_stage1.fetch_add(1, Ordering::Relaxed);
            }
            entry.notify.notify_one();
            if !entry.worker_running {
                entry.worker_running = true;
                Some(fetcher.runtime().clone())
            } else {
                None
            }
        };
        if let Some(runtime) = spawn_worker {
            let this = Arc::clone(self);
            drop(runtime.spawn(async move {
                this.run_origin_worker(origin).await;
            }));
        }
        true
    }

    /// Best-effort control hook: schedules Stage 2 full `PartCache` hydration for `origin` even
    /// when no guest fork is open yet (`active_forks == 0`, e.g. `WarmVersion` or
    /// `ForkCell(warm = true)` at `t = 0`; board 15656). Holds `local` only until
    /// `BuildStage2Plan` snapshots the segment list and `fetcher` until Stage 2 finishes, stops,
    /// or is forgotten. Returns `true` if hydration was scheduled or is already active.
    pub fn warm_origin_with(
        self: &Arc<Self>,
        origin: Origin,
        local: &Arc<LocalCell<HostDir>>,
        fetcher: &Arc<HostFetcher>,
    ) -> bool {
        if !fetcher.keeps_parts() || local.keys().is_revoked() {
            return false;
        }
        bucket_cell::buggify::probe("hydrator_warm_scheduled");
        let now = Instant::now();
        let spawn_worker = {
            let mut state = self.state.lock().unwrap();
            let max_origins = state.config.max_origins;
            let history_ttl = state.config.history_ttl;
            if !state.origins.contains_key(&origin) {
                if state.origins.len() >= max_origins {
                    prune_inactive_origins(&mut state.origins, now, history_ttl, max_origins);
                }
                if state.origins.len() >= max_origins {
                    return false;
                }
            }
            let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
            if entry.cancelled && entry.worker_running {
                return false;
            }
            entry.cancelled = false;
            if entry.worker_running && (entry.stage == Stage::Full || entry.stage2_requested) {
                return true;
            }
            entry.warm_hold =
                Some(WarmHold { local: Some(Arc::clone(local)), fetcher: Arc::clone(fetcher) });
            entry.warm_hint = true;
            entry.stage2_requested = true;
            entry.stage2_denied_capacity = false;
            if entry.stage == Stage::Cold {
                entry.stage = Stage::Ramp;
                entry.stage1_started = Some(now);
                self.metrics.promotions_stage1.fetch_add(1, Ordering::Relaxed);
            }
            entry.notify.notify_one();
            if !entry.worker_running {
                entry.worker_running = true;
                Some(fetcher.runtime().clone())
            } else {
                None
            }
        };
        if let Some(runtime) = spawn_worker {
            let this = Arc::clone(self);
            drop(runtime.spawn(async move {
                this.run_origin_worker(origin).await;
            }));
        }
        true
    }

    /// Immediately cancels any active hydration for parent cells matching `scope` (called on key
    /// shredding / tenant revocation in `crate::bucket::forget_on` and `on_kms_revoked_on`).
    pub fn forget(&self, scope: impl Fn(CellId) -> bool) {
        let mut state = self.state.lock().unwrap();
        for (origin, entry) in state.origins.iter_mut() {
            let matches_hold = entry
                .warm_hold
                .as_ref()
                .and_then(|h| h.local.as_ref())
                .is_some_and(|l| scope(l.description().cell));
            if scope(origin.parent) || matches_hold {
                entry.cancelled = true;
                entry.warm_hold = None;
                entry.bump_cancel();
                entry.notify.notify_one();
            }
        }
    }

    /// Atomically stops the worker under `self.state` lock and clears `worker_running = false` so
    /// no concurrent miss/fork can ever observe a stale `worker_running == true` after exit
    /// (review 372 finding 2221).
    fn finish_worker_locked(
        entry: &mut OriginState,
        active_guard: &mut WorkerActiveGuard<'_>,
        clear_history: bool,
    ) {
        if clear_history {
            entry.finish_cycle();
        } else {
            entry.reset_run();
        }
        entry.worker_running = false;
        active_guard.disarm_worker_flag();
    }

    async fn run_origin_worker(self: Arc<Self>, origin: Origin) {
        let mut active_guard = WorkerActiveGuard::new(&self, origin, Stage::Ramp);
        loop {
            enum Action {
                SleepFor(Duration, Arc<Notify>),
                WaitNotify(Arc<Notify>, Option<Duration>),
                BuildStage2Plan {
                    local: Arc<LocalCell<HostDir>>,
                    fetcher: Arc<HostFetcher>,
                    recent: Vec<String>,
                    max_stage2_base_pct: u64,
                    max_cache_pct: u64,
                },
                RunBatch {
                    stage: Stage,
                    fetcher: Arc<HostFetcher>,
                    items: Vec<(String, u64)>,
                    max_cache_pct: u64,
                    cancel_rx: watch::Receiver<u64>,
                },
                VerifyStage2Complete {
                    fetcher: Arc<HostFetcher>,
                    all_keys: Vec<String>,
                    incomplete: bool,
                },
                Stop(StopReason),
                ExitSilent,
            }

            let action = {
                let mut state = self.state.lock().unwrap();
                let config = state.config;
                let Some(entry) = state.origins.get_mut(&origin) else {
                    active_guard.disarm_worker_flag();
                    break;
                };
                if entry.cancelled {
                    Self::finish_worker_locked(entry, &mut active_guard, true);
                    Action::Stop(StopReason::Forgotten)
                } else if entry.active_forks == 0 && entry.warm_hold.is_none() {
                    let now = Instant::now();
                    let closed_at = entry.closed_at.get_or_insert(now);
                    let elapsed = now.saturating_duration_since(*closed_at);
                    if elapsed >= config.close_grace {
                        Self::finish_worker_locked(entry, &mut active_guard, false);
                        Action::Stop(StopReason::ForksClosed)
                    } else {
                        Action::SleepFor(config.close_grace - elapsed, entry.notify.clone())
                    }
                } else if entry.stage2_requested
                    && !entry.stage2_denied_capacity
                    && entry.stage2_plan.is_none()
                {
                    match entry.live_plan_source() {
                        Some((local, fetcher)) if fetcher.keeps_parts() => {
                            let recent = entry.recent_segments.iter().cloned().collect();
                            Action::BuildStage2Plan {
                                local,
                                fetcher,
                                recent,
                                max_stage2_base_pct: config.max_stage2_base_pct,
                                max_cache_pct: config.max_cache_pct,
                            }
                        }
                        _ => {
                            Self::finish_worker_locked(entry, &mut active_guard, false);
                            Action::ExitSilent
                        }
                    }
                } else {
                    match entry.live_fetcher() {
                        None => {
                            Self::finish_worker_locked(entry, &mut active_guard, false);
                            Action::ExitSilent
                        }
                        Some(fetcher) if !fetcher.keeps_parts() => {
                            Self::finish_worker_locked(entry, &mut active_guard, false);
                            Action::ExitSilent
                        }
                        Some(fetcher) if entry.stage == Stage::Full => {
                            let mut items = Vec::new();
                            if let Some(plan) = entry.stage2_plan.as_mut() {
                                while items.len() < config.stage2_concurrency {
                                    let Some(key) = plan.pop_front() else { break };
                                    let est = entry
                                        .segment_sizes
                                        .get(&key)
                                        .copied()
                                        .unwrap_or(DEFAULT_SEGMENT_ESTIMATE)
                                        .max(PART);
                                    items.push((key, est));
                                }
                            }
                            if items.is_empty() {
                                let all_keys = entry.stage2_all_keys.clone();
                                let incomplete = entry.stage2_incomplete;
                                Action::VerifyStage2Complete { fetcher, all_keys, incomplete }
                            } else {
                                let mut cancel_rx = entry.cancel_tx.subscribe();
                                cancel_rx.borrow_and_update();
                                Action::RunBatch {
                                    stage: Stage::Full,
                                    fetcher,
                                    items,
                                    max_cache_pct: config.max_cache_pct,
                                    cancel_rx,
                                }
                            }
                        }
                        Some(fetcher) => {
                            // Stage 1: exponential concurrency ramp over recently touched segments.
                            let now = Instant::now();
                            let started = entry.stage1_started.get_or_insert(now);
                            let concurrency = ramp_concurrency(
                                now.saturating_duration_since(*started),
                                config.ramp_interval,
                                config.stage1_min_concurrency,
                                config.stage1_max_concurrency,
                            );
                            let mut items = Vec::new();
                            while items.len() < concurrency {
                                let Some(key) = entry.touched_queue.pop_front() else { break };
                                if entry.insert_scheduled(key.clone()) {
                                    let est = entry
                                        .segment_sizes
                                        .get(&key)
                                        .copied()
                                        .unwrap_or(DEFAULT_SEGMENT_ESTIMATE)
                                        .max(PART);
                                    items.push((key, est));
                                }
                            }
                            if !items.is_empty() {
                                let mut cancel_rx = entry.cancel_tx.subscribe();
                                cancel_rx.borrow_and_update();
                                Action::RunBatch {
                                    stage: Stage::Ramp,
                                    fetcher,
                                    items,
                                    max_cache_pct: config.max_cache_pct,
                                    cancel_rx,
                                }
                            } else if !entry.warm_hint {
                                let idle_elapsed = entry
                                    .last_miss_at
                                    .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
                                if idle_elapsed >= config.idle_timeout {
                                    Self::finish_worker_locked(entry, &mut active_guard, false);
                                    Action::Stop(StopReason::Idle)
                                } else {
                                    Action::WaitNotify(
                                        entry.notify.clone(),
                                        Some(config.idle_timeout - idle_elapsed),
                                    )
                                }
                            } else {
                                // `warm_hint` asked for Stage 2, which was denied by capacity.
                                Self::finish_worker_locked(entry, &mut active_guard, false);
                                Action::ExitSilent
                            }
                        }
                    }
                }
            };

            match action {
                Action::Stop(reason) => {
                    self.metrics.record_stop(reason);
                    break;
                }
                Action::ExitSilent => break,
                Action::SleepFor(dur, notify) => {
                    tokio::select! {
                        biased;
                        _ = notify.notified() => {}
                        _ = tokio::time::sleep(dur) => {}
                    }
                }
                Action::WaitNotify(notify, timeout) => match timeout {
                    Some(dur) => {
                        tokio::select! {
                            biased;
                            _ = notify.notified() => {}
                            _ = tokio::time::sleep(dur) => {}
                        }
                    }
                    None => notify.notified().await,
                },
                Action::VerifyStage2Complete { fetcher, all_keys, incomplete } => {
                    let covered = !incomplete
                        && fetcher
                            .cache()
                            .is_some_and(|cache| all_keys.iter().all(|k| cache.holds_all(k)));
                    let reason = if covered { StopReason::Complete } else { StopReason::Failed };
                    let mut state = self.state.lock().unwrap();
                    if let Some(entry) = state.origins.get_mut(&origin) {
                        Self::finish_worker_locked(entry, &mut active_guard, true);
                    } else {
                        active_guard.disarm_worker_flag();
                    }
                    drop(state);
                    self.metrics.record_stop(reason);
                    break;
                }
                Action::BuildStage2Plan {
                    local,
                    fetcher,
                    recent,
                    max_stage2_base_pct,
                    max_cache_pct,
                } => {
                    let Some(cache) = fetcher.cache() else {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, false);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        break;
                    };
                    let inflight = self.inflight_bytes.load(Ordering::Relaxed);
                    if let Some(reason) =
                        check_cache_guardrails(cache, None, max_cache_pct, inflight)
                    {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, true);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        drop(state);
                        self.metrics.record_stop(reason);
                        break;
                    }
                    // A kept version snapshot (`local.cell == origin.parent`) includes the
                    // version's own segments; a live fork (`local.cell != origin.parent`) hydrates
                    // only inherited parent/ancestor segments (board 15656).
                    let segments_res = if local.description().cell == origin.parent {
                        local.all_bucket_segments()
                    } else {
                        local.inherited_bucket_segments()
                    };
                    let segments = match segments_res {
                        Ok(segments) => segments,
                        Err(err) => {
                            log::debug!("cladefs: hydrator snapshot bucket segments: {err}");
                            let mut state = self.state.lock().unwrap();
                            if let Some(entry) = state.origins.get_mut(&origin) {
                                Self::finish_worker_locked(entry, &mut active_guard, false);
                            } else {
                                active_guard.disarm_worker_flag();
                            }
                            break;
                        }
                    };
                    let all_keys: Vec<String> = segments.iter().map(|(k, _)| k.clone()).collect();
                    let remaining_set: HashSet<String> = segments
                        .iter()
                        .filter(|(key, _)| !cache.holds_all(key))
                        .map(|(key, _)| key.clone())
                        .collect();
                    if remaining_set.is_empty() {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, true);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        drop(state);
                        self.metrics.record_stop(StopReason::Complete);
                        break;
                    }
                    // Conservative un-discounted byte estimate (live inherited extent bytes,
                    // floored at 1 part per remaining segment object; review 372 finding 2216).
                    let remaining_bytes: u64 = segments
                        .iter()
                        .filter(|(key, _)| remaining_set.contains(key))
                        .fold(0u64, |acc, (_, b)| acc.saturating_add((*b).max(PART)));
                    let capacity = cache.capacity();
                    let fits = capacity > 0
                        && remaining_bytes.saturating_mul(100)
                            <= capacity.saturating_mul(max_stage2_base_pct);

                    let mut state = self.state.lock().unwrap();
                    let Some(entry) = state.origins.get_mut(&origin) else {
                        active_guard.disarm_worker_flag();
                        break;
                    };
                    if entry.cancelled {
                        Self::finish_worker_locked(entry, &mut active_guard, true);
                        drop(state);
                        self.metrics.record_stop(StopReason::Forgotten);
                        break;
                    }
                    if !fits {
                        entry.stage2_denied_capacity = true;
                        entry.stage2_requested = false;
                        drop(state);
                        self.metrics.record_stop(StopReason::Capacity);
                        continue;
                    }
                    entry.segment_sizes.clear();
                    for (k, b) in &segments {
                        entry.segment_sizes.insert(k.clone(), (*b).max(PART));
                    }
                    let ordered: Vec<String> = order_by_proximity(&all_keys, &recent)
                        .into_iter()
                        .filter(|k| remaining_set.contains(k))
                        .collect();
                    entry.stage2_all_keys = all_keys;
                    entry.stage2_incomplete = false;
                    entry.stage2_plan = Some(ordered.into_iter().collect());
                    // Release the `LocalCell` hold immediately once the Stage 2 plan is built so
                    // explicit `WarmVersion` never pins a closing version directory (board 15656).
                    if let Some(hold) = entry.warm_hold.as_mut() {
                        hold.local = None;
                    }
                    entry.stage = Stage::Full;
                    self.metrics.promotions_stage2.fetch_add(1, Ordering::Relaxed);
                    active_guard.set_stage(Stage::Full);
                }
                Action::RunBatch { stage, fetcher, items, max_cache_pct, mut cancel_rx } => {
                    let Some(cache) = fetcher.cache() else {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, false);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        break;
                    };
                    let inflight = self.inflight_bytes.load(Ordering::Relaxed);
                    if let Some(reason) =
                        check_cache_guardrails(cache, None, max_cache_pct, inflight)
                    {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, true);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        drop(state);
                        self.metrics.record_stop(reason);
                        break;
                    }
                    let batch_keys: Vec<String> = items.iter().map(|(k, _)| k.clone()).collect();
                    let has_peers = fetcher.has_peers();
                    enum ItemOutcome {
                        AlreadyHeld,
                        Hydrated(HydrationMode, bucket_cell::fetch::Hydrated),
                        Failed,
                        Guardrail(StopReason),
                    }
                    let futs = items.into_iter().map(|(key, est_bytes)| {
                        let fetcher = fetcher.clone();
                        let cache = cache.clone();
                        let this = Arc::clone(&self);
                        async move {
                            if cache.holds_all(&key) {
                                return ItemOutcome::AlreadyHeld;
                            }
                            if !this.should_continue_origin(origin) {
                                return ItemOutcome::Failed;
                            }
                            let (_reserve, reserved_total) =
                                InflightBytesGuard::reserve(&this.inflight_bytes, est_bytes);
                            if let Some(reason) = check_cache_guardrails(
                                &cache,
                                Some(&key),
                                max_cache_pct,
                                reserved_total,
                            ) {
                                return ItemOutcome::Guardrail(reason);
                            }
                            let res = if stage == Stage::Full && !has_peers {
                                fetcher
                                    .hydrate_object(&key)
                                    .await
                                    .map(|h| (HydrationMode::Whole, h))
                            } else {
                                fetcher
                                    .fetch_ahead_range(&key, 0..u64::MAX)
                                    .await
                                    .map(|h| (HydrationMode::Coalesced, h))
                            };
                            match res {
                                Ok((mode, h)) => {
                                    if !cache.holds_all(&key) {
                                        log::debug!(
                                            "cladefs: base hydrator {key} finished without full \
                                             disk coverage"
                                        );
                                        return ItemOutcome::Failed;
                                    }
                                    ItemOutcome::Hydrated(mode, h)
                                }
                                Err(err) => {
                                    log::debug!("cladefs: base hydrator {key}: {err}");
                                    ItemOutcome::Failed
                                }
                            }
                        }
                    });

                    // Interrupt in-flight hydration fetches immediately on fork close or `forget`
                    // (review 372 finding 2213), dropping futures and cancelling queued `Budget`
                    // waiters (finding 2230).
                    let results = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => None,
                        results = futures::future::join_all(futs) => Some(results),
                    };

                    let Some(results) = results else {
                        // Interrupted by fork close or `forget`. Re-queue un-held Stage 2 keys so
                        // a fork reopening within `close_grace` resumes where it left off; if
                        // `cancelled` or `close_grace` expires, the next loop iteration clears the
                        // plan and stops immediately.
                        if stage == Stage::Full {
                            let mut state = self.state.lock().unwrap();
                            if let Some(entry) = state.origins.get_mut(&origin)
                                && !entry.cancelled
                                && let Some(plan) = entry.stage2_plan.as_mut()
                            {
                                for key in batch_keys.into_iter().rev() {
                                    if !cache.holds_all(&key) {
                                        plan.push_front(key);
                                    }
                                }
                            }
                        }
                        continue;
                    };

                    let mut stop_reason: Option<StopReason> = None;
                    let mut had_failure = false;
                    for res in results {
                        match res {
                            ItemOutcome::Hydrated(HydrationMode::Whole, h) => {
                                self.metrics.record_hydrated(
                                    HydrationMode::Whole,
                                    h.parts,
                                    h.bytes,
                                );
                            }
                            ItemOutcome::Hydrated(HydrationMode::Coalesced, h) => {
                                let local_parts = h.parts.saturating_sub(h.peer_parts);
                                let local_bytes = h.bytes.saturating_sub(h.peer_bytes);
                                self.metrics.record_hydrated(
                                    HydrationMode::Coalesced,
                                    local_parts,
                                    local_bytes,
                                );
                                self.metrics.record_hydrated(
                                    HydrationMode::Peer,
                                    h.peer_parts,
                                    h.peer_bytes,
                                );
                            }
                            ItemOutcome::Hydrated(HydrationMode::Peer, h) => {
                                self.metrics.record_hydrated(HydrationMode::Peer, h.parts, h.bytes);
                            }
                            ItemOutcome::AlreadyHeld => {}
                            ItemOutcome::Failed => {
                                had_failure = true;
                            }
                            ItemOutcome::Guardrail(reason) => {
                                if stop_reason.is_none() {
                                    stop_reason = Some(reason);
                                }
                            }
                        }
                    }
                    if stage == Stage::Full && had_failure {
                        if let Some(entry) = self.state.lock().unwrap().origins.get_mut(&origin) {
                            entry.stage2_incomplete = true;
                        }
                    }
                    if let Some(reason) = stop_reason {
                        let mut state = self.state.lock().unwrap();
                        if let Some(entry) = state.origins.get_mut(&origin) {
                            Self::finish_worker_locked(entry, &mut active_guard, true);
                        } else {
                            active_guard.disarm_worker_flag();
                        }
                        drop(state);
                        self.metrics.record_stop(reason);
                        break;
                    }
                }
            }
        }
        drop(active_guard);
    }

    fn should_continue_origin(&self, origin: Origin) -> bool {
        self.state
            .lock()
            .unwrap()
            .origins
            .get(&origin)
            .is_some_and(|e| !e.cancelled && (e.active_forks > 0 || e.warm_hold.is_some()))
    }
}

/// Ensures `worker_running` and active-stage Prometheus gauges are always restored even if the
/// worker task is aborted or panics. Normal exits clear `worker_running` inside the `state` lock
/// and call `disarm_worker_flag()` to eliminate the exit/respawn race (review 372 finding 2221).
struct WorkerActiveGuard<'a> {
    hydrator: &'a HostHydrator,
    origin: Origin,
    stage: Stage,
    owns_worker_flag: bool,
}

impl<'a> WorkerActiveGuard<'a> {
    fn new(hydrator: &'a HostHydrator, origin: Origin, stage: Stage) -> Self {
        match stage {
            Stage::Ramp => {
                hydrator.metrics.active_stage1.fetch_add(1, Ordering::Relaxed);
            }
            Stage::Full => {
                hydrator.metrics.active_stage2.fetch_add(1, Ordering::Relaxed);
            }
            Stage::Cold => {}
        }
        Self { hydrator, origin, stage, owns_worker_flag: true }
    }

    fn disarm_worker_flag(&mut self) {
        self.owns_worker_flag = false;
    }

    fn set_stage(&mut self, next: Stage) {
        if self.stage == next {
            return;
        }
        match self.stage {
            Stage::Ramp => {
                self.hydrator.metrics.active_stage1.fetch_sub(1, Ordering::Relaxed);
            }
            Stage::Full => {
                self.hydrator.metrics.active_stage2.fetch_sub(1, Ordering::Relaxed);
            }
            Stage::Cold => {}
        }
        match next {
            Stage::Ramp => {
                self.hydrator.metrics.active_stage1.fetch_add(1, Ordering::Relaxed);
            }
            Stage::Full => {
                self.hydrator.metrics.active_stage2.fetch_add(1, Ordering::Relaxed);
            }
            Stage::Cold => {}
        }
        self.stage = next;
    }
}

impl Drop for WorkerActiveGuard<'_> {
    fn drop(&mut self) {
        match self.stage {
            Stage::Ramp => {
                self.hydrator.metrics.active_stage1.fetch_sub(1, Ordering::Relaxed);
            }
            Stage::Full => {
                self.hydrator.metrics.active_stage2.fetch_sub(1, Ordering::Relaxed);
            }
            Stage::Cold => {}
        }
        if self.owns_worker_flag
            && let Ok(mut state) = self.hydrator.state.lock()
            && let Some(entry) = state.origins.get_mut(&self.origin)
        {
            entry.worker_running = false;
        }
    }
}

fn check_cache_guardrails(
    cache: &Cache,
    key: Option<&str>,
    max_cache_pct: u64,
    extra_bytes: u64,
) -> Option<StopReason> {
    if cache.disks().iter().any(|disk| disk.under_pressure()) {
        return Some(StopReason::DiskPressure);
    }
    if !cache.has_headroom(key, max_cache_pct, extra_bytes) {
        return Some(StopReason::Capacity);
    }
    None
}

/// Computes Stage 1 exponential ramp concurrency (`min * 2^steps`, capped at `max`).
pub(crate) fn ramp_concurrency(
    elapsed: Duration,
    interval: Duration,
    min: usize,
    max: usize,
) -> usize {
    let min = min.max(1);
    let max = max.max(min);
    let steps = if interval.is_zero() {
        4u32
    } else {
        (elapsed.as_millis() / interval.as_millis().max(1)).min(4) as u32
    };
    min.saturating_mul(1usize << steps).min(max)
}

/// Orders remaining segment `keys` by index proximity to the most recently missed `recent`
/// segment keys, preferring forward neighbors (`idx > anchor`) on distance ties so both sequential
/// scans and clustered random reads get their nearest segments hydrated first.
pub(crate) fn order_by_proximity(keys: &[String], recent: &[String]) -> Vec<String> {
    if keys.len() <= 1 || recent.is_empty() {
        return keys.to_vec();
    }
    let index_of: HashMap<&str, usize> =
        keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
    let anchors: Vec<usize> =
        recent.iter().filter_map(|k| index_of.get(k.as_str()).copied()).collect();
    if anchors.is_empty() {
        return keys.to_vec();
    }
    let mut ranked: Vec<(usize, bool, usize)> = (0..keys.len())
        .map(|i| {
            let mut best_dist = usize::MAX;
            let mut best_backward = true;
            for &anchor in &anchors {
                let dist = i.abs_diff(anchor);
                let backward = i < anchor;
                if (dist, backward) < (best_dist, best_backward) {
                    best_dist = dist;
                    best_backward = backward;
                }
            }
            (best_dist, best_backward, i)
        })
        .collect();
    ranked.sort_unstable();
    ranked.into_iter().map(|(_, _, i)| keys[i].clone()).collect()
}

fn prune_inactive_origins(
    origins: &mut HashMap<Origin, OriginState>,
    now: Instant,
    ttl: Duration,
    max_origins: usize,
) {
    origins.retain(|_, entry| {
        entry.active_forks > 0
            || entry.worker_running
            || entry.warm_hold.is_some()
            || entry.last_miss_at.is_some_and(|t| now.saturating_duration_since(t) < ttl)
    });
    if origins.len() >= max_origins {
        let mut inactive: Vec<(Option<Instant>, Origin)> = origins
            .iter()
            .filter(|(_, e)| e.active_forks == 0 && !e.worker_running && e.warm_hold.is_none())
            .map(|(&origin, e)| (e.last_miss_at, origin))
            .collect();
        inactive.sort_by_key(|(at, _)| *at);
        let remove = origins.len().saturating_sub(max_origins / 2);
        for (_, origin) in inactive.into_iter().take(remove) {
            origins.remove(&origin);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ramp_concurrency_doubles_every_interval_to_max() {
        let interval = Duration::from_secs(2);
        assert_eq!(ramp_concurrency(Duration::from_millis(0), interval, 2, 16), 2);
        assert_eq!(ramp_concurrency(Duration::from_millis(1999), interval, 2, 16), 2);
        assert_eq!(ramp_concurrency(Duration::from_secs(2), interval, 2, 16), 4);
        assert_eq!(ramp_concurrency(Duration::from_secs(4), interval, 2, 16), 8);
        assert_eq!(ramp_concurrency(Duration::from_secs(6), interval, 2, 16), 16);
        assert_eq!(ramp_concurrency(Duration::from_secs(60), interval, 2, 16), 16);
    }

    #[test]
    fn proximity_ordering_prefers_forward_neighbors_of_recent_segments() {
        let keys: Vec<String> = (0..8).map(|i| format!("seg-{i}")).collect();
        let ordered = order_by_proximity(&keys, &["seg-3".to_owned()]);
        // Distance 0: seg-3, then forward before backward: seg-4, seg-2, seg-5, seg-1, seg-6, seg-0, seg-7.
        assert_eq!(
            ordered,
            vec!["seg-3", "seg-4", "seg-2", "seg-5", "seg-1", "seg-6", "seg-0", "seg-7"]
        );
    }

    #[tokio::test]
    async fn escalation_thresholds_and_short_fork_guardrail() {
        let hydrator = HostHydrator::with_config(HydratorConfig {
            stage1_bytes: 4 << 20,
            stage1_segments: 2,
            stage2_bytes: 8 << 20,
            stage2_segments: 4,
            ..HydratorConfig::default()
        });
        let origin = Origin { parent: CellId { tenant: 0, id: 42 }, at: 1, epoch: 1 };
        {
            let mut state = hydrator.state.lock().unwrap();
            let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
            entry.active_forks = 1;
        }
        // Short-lived fork: 2 MiB across 1 segment stays strictly in Stage 0.
        hydrator.record_bucket_miss(origin, "seg-0", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Cold);
        assert_eq!(hydrator.stats().promotions_stage1, 0);

        // Crossing 4 MiB across 2 segments promotes to Stage 1 (`Ramp`).
        hydrator.record_bucket_miss(origin, "seg-1", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Ramp);
        assert_eq!(hydrator.stats().promotions_stage1, 1);

        // Crossing 8 MiB across 4 segments requests Stage 2.
        hydrator.record_bucket_miss(origin, "seg-2", 2 << 20);
        hydrator.record_bucket_miss(origin, "seg-3", 2 << 20);
        assert!(hydrator.state.lock().unwrap().origins[&origin].stage2_requested);
    }

    #[tokio::test]
    async fn decayed_history_carries_across_back_to_back_short_forks() {
        let hydrator = HostHydrator::with_config(HydratorConfig {
            stage1_bytes: 4 << 20,
            stage1_segments: 2,
            history_ttl: Duration::from_secs(60),
            ..HydratorConfig::default()
        });
        let origin = Origin { parent: CellId { tenant: 0, id: 99 }, at: 1, epoch: 1 };
        {
            let mut state = hydrator.state.lock().unwrap();
            let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
            entry.active_forks = 1;
        }
        // First short fork reads 2 MiB from seg-0 and closes -> stays Stage 0, snapshots carry-over.
        hydrator.record_bucket_miss(origin, "seg-0", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Cold);
        hydrator.close_fork(origin, 0);

        // Second short fork opens immediately and reads 2 MiB from seg-1 -> combined decayed
        // carry-over + active window reaches 4 MiB across 2 segments and promotes to Stage 1.
        {
            let mut state = hydrator.state.lock().unwrap();
            state.origins.get_mut(&origin).unwrap().active_forks = 1;
        }
        hydrator.record_bucket_miss(origin, "seg-1", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Ramp);
    }

    /// Review 372 finding 2222: a slow trickle of small misses spaced longer than `stage1_window`
    /// inside an open fork must NOT accumulate into a Stage 1 promotion.
    #[tokio::test(start_paused = true)]
    async fn slow_drip_misses_do_not_accumulate_past_window() {
        let hydrator = HostHydrator::with_config(HydratorConfig {
            stage1_window: Duration::from_secs(5),
            stage1_bytes: 4 << 20,
            stage1_segments: 2,
            stage2_window: Duration::from_secs(10),
            stage2_bytes: 8 << 20,
            stage2_segments: 4,
            history_ttl: Duration::from_secs(60),
            ..HydratorConfig::default()
        });
        let origin = Origin { parent: CellId { tenant: 0, id: 101 }, at: 1, epoch: 1 };
        {
            let mut state = hydrator.state.lock().unwrap();
            let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
            entry.active_forks = 1;
        }
        // Drip 1 MiB every 6 s (> stage1_window = 5 s) across 10 different segments.
        for i in 0..10 {
            hydrator.record_bucket_miss(origin, &format!("seg-{i}"), 1 << 20);
            assert_eq!(
                hydrator.stage_of(origin),
                Stage::Cold,
                "slow drip at step {i} must not promote to Stage 1"
            );
            tokio::time::advance(Duration::from_secs(6)).await;
        }
    }

    /// Review 372 finding 2224: `scheduled` stays strictly bounded via FIFO eviction.
    #[test]
    fn scheduled_set_stays_bounded() {
        let mut entry = OriginState::new();
        for i in 0..(MAX_SCHEDULED + 100) {
            assert!(entry.insert_scheduled(format!("seg-{i}")));
        }
        assert_eq!(entry.scheduled.len(), MAX_SCHEDULED);
        assert_eq!(entry.scheduled_order.len(), MAX_SCHEDULED);
        assert!(!entry.scheduled.contains("seg-0"));
        assert!(entry.scheduled.contains(&format!("seg-{}", MAX_SCHEDULED + 99)));
    }
}
