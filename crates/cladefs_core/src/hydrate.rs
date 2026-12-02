// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-wide adaptive base hydrator (`BaseHydrator`, board 15562).
//!
//! Keyed per parent version [`Origin`] (`(parent_cell, version_at, epoch)`) on [`crate::Host`], so
//! all concurrent and back-to-back forks of the same base version share one hydrator and never
//! duplicate work.
//!
//! Escalation is driven strictly by foreground `Priority::Demand` misses that actually hit
//! `Source::Bucket` (reported unconditionally by `Fetcher::read_sourced`, never depending on OTel
//! tracing, and never counting `Source::Peer`, `Source::PartCache`, or `Source::Memory` hits):
//! - **Stage 0 (`Cold`):** Zero speculative R2 work. Short-lived ephemeral forks and warm-peer
//!   cluster hits stay here.
//! - **Stage 1 (`Ramp`):** Triggered once sustained `Source::Bucket` demand misses cross
//!   `stage1_bytes` across `stage1_segments` within `stage1_window`. Completes touched segments
//!   into disk `PartCache` via peer-aware coalesced range GETs (`HostFetcher::fetch_ahead_range`)
//!   at exponentially ramping concurrency (`2 -> 4 -> 8 -> 16` every `ramp_interval`).
//! - **Stage 2 (`Full`):** Triggered once sustained `Source::Bucket` demand misses cross
//!   `stage2_bytes` across `stage2_segments` within `stage2_window` AND the remaining base fits
//!   within safe `PartCache` capacity (`<= 75%` of `cache.capacity()`). Snapshots unique bucket
//!   object keys from `LocalCell`'s in-memory extents (zero bucket `LIST`s), skips keys already
//!   complete in `PartCache` (`Cache::holds_all`), orders by proximity to recently missed
//!   segments, and streams whole segments into `PartCache` only (via `HostFetcher::hydrate_object`
//!   in peerless mode, or peer-aware `HostFetcher::fetch_ahead_range` when `CLADEFSD_PEERS` is
//!   configured).
//!
//! All hydration writes strictly to disk `PartCache` (`PartCacheOnly`), never `ExtentCache` RAM or
//! `PartMemory`, and yields to foreground `Demand` via `Budget`'s `AheadLimits` (board 15557).

use crate::bucket::HostFetcher;
use bucket_cell::cache::Cache;
use bucket_cell::layout::{CellId, Origin};
use local_cell::{HostDir, LocalCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Notify;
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
    WarmPeers = 4,
    Idle = 5,
    Forgotten = 6,
}

impl StopReason {
    pub const ALL: [Self; 7] = [
        Self::Complete,
        Self::ForksClosed,
        Self::DiskPressure,
        Self::Capacity,
        Self::WarmPeers,
        Self::Idle,
        Self::Forgotten,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ForksClosed => "forks_closed",
            Self::DiskPressure => "disk_pressure",
            Self::Capacity => "capacity",
            Self::WarmPeers => "warm_peers",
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
    /// New segment dispatches pause immediately once `active_forks == 0`.
    pub close_grace: Duration,
    /// Idle timeout with no demand misses while active forks remain in Stage 1.
    pub idle_timeout: Duration,
    /// Half-life for retaining decayed per-`Origin` miss history across back-to-back short forks.
    pub history_ttl: Duration,
    /// Pause/stop hydrating whenever `cache.bytes() >= capacity * max_cache_pct / 100`.
    pub max_cache_pct: u64,
    /// Refuse Stage 2 if estimated remaining base exceeds `capacity * max_stage2_base_pct / 100`.
    pub max_stage2_base_pct: u64,
    /// Upper bound on tracked `Origin` entries retained in host memory.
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

struct MissEvent {
    at: Instant,
    key: String,
    bytes: u64,
}

const MAX_RECENT_SEGMENTS: usize = 32;
const MAX_TOUCHED_QUEUE: usize = 256;
const MAX_DECAYED_SEGMENTS: usize = 64;

struct OriginState {
    stage: Stage,
    active_forks: usize,
    /// Weak refs to live forks' `LocalCell`s so Stage 2 can snapshot unique bucket segment keys
    /// directly from in-memory extents with zero bucket LISTs without extending cell lifetimes.
    locals: Vec<Weak<LocalCell<HostDir>>>,
    /// Weak ref to the most recently registered `HostFetcher` for this origin.
    fetcher: Option<Weak<HostFetcher>>,
    /// Sliding window of demand `Source::Bucket` misses.
    misses: VecDeque<MissEvent>,
    /// Decayed miss history carried across back-to-back short forks of the same `Origin`.
    decayed_bytes: u64,
    decayed_segments: HashSet<String>,
    last_miss_at: Option<Instant>,
    /// When `active_forks` dropped to 0 (used for `close_grace`).
    closed_at: Option<Instant>,
    /// When Stage 1 began (used for exponential ramp concurrency).
    stage1_started: Option<Instant>,
    /// Recently missed segment keys queued for Stage 1 completion.
    touched_queue: VecDeque<String>,
    /// Segment keys already scheduled or hydrated in this run.
    scheduled: HashSet<String>,
    /// Most recently missed segment keys (anchors for Stage 2 proximity ordering).
    recent_segments: VecDeque<String>,
    /// Whether Stage 2 has been requested (by sustained misses or `warm_origin` hint).
    stage2_requested: bool,
    /// Whether Stage 2 was refused due to `PartCache` capacity guardrail in this cycle.
    stage2_denied_capacity: bool,
    /// Ordered remaining segment keys for Stage 2 full hydration.
    stage2_plan: Option<VecDeque<String>>,
    /// Whether a background worker task is currently spawned for this `Origin`.
    worker_running: bool,
    /// Wakes a paused/waiting worker on new misses, fork open/close, warm hint, or forget.
    notify: Arc<Notify>,
    /// Set by `forget` (shredding/revocation) to abort active hydration immediately.
    cancelled: bool,
    /// Explicit warm hint (`warm_origin`) bypassing demand-miss thresholds.
    warm_hint: bool,
    /// Tracks whether this Stage 2 run saw any bucket GETs (used to classify `WarmPeers`).
    stage2_bucket_gets: u64,
    stage2_peer_parts: u64,
}

impl OriginState {
    fn new() -> Self {
        Self {
            stage: Stage::Cold,
            active_forks: 0,
            locals: Vec::new(),
            fetcher: None,
            misses: VecDeque::new(),
            decayed_bytes: 0,
            decayed_segments: HashSet::new(),
            last_miss_at: None,
            closed_at: None,
            stage1_started: None,
            touched_queue: VecDeque::new(),
            scheduled: HashSet::new(),
            recent_segments: VecDeque::new(),
            stage2_requested: false,
            stage2_denied_capacity: false,
            stage2_plan: None,
            worker_running: false,
            notify: Arc::new(Notify::new()),
            cancelled: false,
            warm_hint: false,
            stage2_bucket_gets: 0,
            stage2_peer_parts: 0,
        }
    }

    /// Decays carry-over miss history across idle intervals so back-to-back short forks of the
    /// same base accumulate heat while old unused bases cool back down to zero.
    fn decay_history(&mut self, now: Instant, ttl: Duration) {
        let Some(last) = self.last_miss_at else { return };
        if ttl.is_zero() {
            self.decayed_bytes = 0;
            self.decayed_segments.clear();
            return;
        }
        let elapsed = now.saturating_duration_since(last);
        let halvings = elapsed.as_millis() / ttl.as_millis().max(1);
        if halvings >= 8 {
            self.decayed_bytes = 0;
            self.decayed_segments.clear();
        } else if halvings > 0 {
            self.decayed_bytes >>= halvings as u32;
            if self.decayed_bytes == 0 {
                self.decayed_segments.clear();
            }
        }
    }

    fn window_totals(&self, now: Instant, window: Duration) -> (u64, usize) {
        let mut bytes = 0u64;
        let mut segments: HashSet<&str> = HashSet::new();
        for ev in &self.misses {
            if now.saturating_duration_since(ev.at) <= window {
                bytes = bytes.saturating_add(ev.bytes);
                segments.insert(ev.key.as_str());
            }
        }
        // Include decayed carry-over from back-to-back short forks of the same `Origin` when
        // active misses are occurring so repeated ephemeral-length runs still warm the base once.
        if bytes > 0 && self.decayed_bytes > bytes {
            bytes = self.decayed_bytes;
            for seg in &self.decayed_segments {
                segments.insert(seg.as_str());
            }
        }
        (bytes, segments.len())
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
        self.stage2_requested = false;
        self.stage2_denied_capacity = false;
        self.stage2_plan = None;
        self.warm_hint = false;
        self.stage2_bucket_gets = 0;
        self.stage2_peer_parts = 0;
    }

    /// Resets the run AND clears accumulated miss history after completing hydration or hitting a
    /// resource guardrail (`Complete`, `WarmPeers`, `Capacity`, `DiskPressure`, `Forgotten`) so
    /// in-flight misses from the just-finished wave cannot immediately re-promote the same origin
    /// in a tight loop.
    fn finish_cycle(&mut self) {
        self.reset_run();
        self.misses.clear();
        self.decayed_bytes = 0;
        self.decayed_segments.clear();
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
}

/// RAII fork membership guard stored on [`crate::OpenCell`]: decrements the `Origin`'s active
/// fork count when the fork closes or drops, immediately pausing new background hydration GETs
/// once the last fork of that `Origin` leaves.
pub struct ForkGuard {
    hydrator: Weak<HostHydrator>,
    origin: Origin,
}

impl ForkGuard {
    pub fn origin(&self) -> Origin {
        self.origin
    }
}

impl Drop for ForkGuard {
    fn drop(&mut self) {
        if let Some(hydrator) = self.hydrator.upgrade() {
            hydrator.close_fork(self.origin);
        }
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
    /// [`ForkGuard`] that decrements `active_forks` on close/drop.
    pub fn open_fork(
        self: &Arc<Self>,
        origin: Origin,
        local: &Arc<LocalCell<HostDir>>,
        fetcher: &Arc<HostFetcher>,
    ) -> ForkGuard {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let max_origins = state.config.max_origins;
        let history_ttl = state.config.history_ttl;
        if state.origins.len() >= max_origins && !state.origins.contains_key(&origin) {
            prune_inactive_origins(&mut state.origins, now, history_ttl, max_origins);
        }
        let entry = state.origins.entry(origin).or_insert_with(OriginState::new);
        entry.cancelled = false;
        entry.active_forks = entry.active_forks.saturating_add(1);
        entry.closed_at = None;
        entry.locals.retain(|w| w.strong_count() > 0);
        entry.locals.push(Arc::downgrade(local));
        entry.fetcher = Some(Arc::downgrade(fetcher));
        entry.notify.notify_one();
        ForkGuard { hydrator: Arc::downgrade(self), origin }
    }

    fn close_fork(&self, origin: Origin) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        if let Some(entry) = state.origins.get_mut(&origin) {
            entry.active_forks = entry.active_forks.saturating_sub(1);
            entry.locals.retain(|w| w.strong_count() > 0);
            if entry.active_forks == 0 {
                entry.closed_at = Some(now);
                entry.notify.notify_one();
            }
        }
    }

    /// Records a foreground `Priority::Demand` miss that actually went to `Source::Bucket`
    /// (never `Source::Peer`, `Source::PartCache`, or `Source::Memory`), updating the sliding
    /// window and escalating Stage 0 -> Stage 1 -> Stage 2 when sustained cold misses cross the
    /// configured thresholds.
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
            entry.decay_history(now, config.history_ttl);
            entry.misses.push_back(MissEvent { at: now, key: segment_key.to_owned(), bytes });
            let max_window = config.stage1_window.max(config.stage2_window);
            while let Some(front) = entry.misses.front() {
                if now.saturating_duration_since(front.at) > max_window {
                    entry.misses.pop_front();
                } else {
                    break;
                }
            }
            entry.decayed_bytes = entry.decayed_bytes.saturating_add(bytes);
            if entry.decayed_segments.len() < MAX_DECAYED_SEGMENTS {
                entry.decayed_segments.insert(segment_key.to_owned());
            }
            entry.last_miss_at = Some(now);
            entry.record_recent_segment(segment_key);
            if !entry.scheduled.contains(segment_key)
                && entry.touched_queue.len() < MAX_TOUCHED_QUEUE
                && !entry.touched_queue.iter().any(|k| k == segment_key)
            {
                entry.touched_queue.push_back(segment_key.to_owned());
            }

            let (s1_bytes, s1_segs) = entry.window_totals(now, config.stage1_window);
            let (s2_bytes, s2_segs) = entry.window_totals(now, config.stage2_window);

            if entry.stage == Stage::Cold
                && s1_bytes >= config.stage1_bytes
                && s1_segs >= config.stage1_segments
            {
                entry.stage = Stage::Ramp;
                entry.stage1_started = Some(now);
                self.metrics.promotions_stage1.fetch_add(1, Ordering::Relaxed);
            }
            if entry.stage >= Stage::Ramp
                && !entry.stage2_requested
                && !entry.stage2_denied_capacity
                && s2_bytes >= config.stage2_bytes
                && s2_segs >= config.stage2_segments
            {
                entry.stage2_requested = true;
            }

            entry.notify.notify_one();

            if entry.stage >= Stage::Ramp && !entry.worker_running {
                if let Some(fetcher) = entry.fetcher.as_ref().and_then(Weak::upgrade)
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
            let Some(fetcher) = entry.fetcher.as_ref().and_then(Weak::upgrade) else {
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

    /// Immediately cancels any active hydration for parent cells matching `scope` (called on key
    /// shredding / tenant revocation in `crate::bucket::forget_on`).
    pub fn forget(&self, scope: impl Fn(CellId) -> bool) {
        let mut state = self.state.lock().unwrap();
        for (origin, entry) in state.origins.iter_mut() {
            if scope(origin.parent) {
                entry.cancelled = true;
                entry.notify.notify_one();
            }
        }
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
                },
                RunBatch {
                    stage: Stage,
                    fetcher: Arc<HostFetcher>,
                    keys: Vec<String>,
                    max_cache_pct: u64,
                },
                Stop(StopReason),
                ExitSilent,
            }

            let action = {
                let mut state = self.state.lock().unwrap();
                let config = state.config;
                let Some(entry) = state.origins.get_mut(&origin) else {
                    break;
                };
                if entry.cancelled {
                    entry.finish_cycle();
                    Action::Stop(StopReason::Forgotten)
                } else if entry.active_forks == 0 {
                    let now = Instant::now();
                    let closed_at = entry.closed_at.get_or_insert(now);
                    let elapsed = now.saturating_duration_since(*closed_at);
                    if elapsed >= config.close_grace {
                        entry.reset_run();
                        Action::Stop(StopReason::ForksClosed)
                    } else {
                        Action::SleepFor(config.close_grace - elapsed, entry.notify.clone())
                    }
                } else {
                    match entry.fetcher.as_ref().and_then(Weak::upgrade) {
                        None => {
                            entry.reset_run();
                            Action::ExitSilent
                        }
                        Some(fetcher) if !fetcher.keeps_parts() => {
                            entry.reset_run();
                            Action::ExitSilent
                        }
                        Some(fetcher)
                            if entry.stage2_requested
                                && !entry.stage2_denied_capacity
                                && entry.stage2_plan.is_none() =>
                        {
                            let local = entry.locals.iter().find_map(Weak::upgrade);
                            if let Some(local) = local {
                                let recent = entry.recent_segments.iter().cloned().collect();
                                Action::BuildStage2Plan {
                                    local,
                                    fetcher,
                                    recent,
                                    max_stage2_base_pct: config.max_stage2_base_pct,
                                }
                            } else {
                                entry.reset_run();
                                Action::ExitSilent
                            }
                        }
                        Some(fetcher) if entry.stage == Stage::Full => {
                            let plan = entry.stage2_plan.as_mut();
                            let mut keys = Vec::new();
                            if let Some(plan) = plan {
                                while keys.len() < config.stage2_concurrency {
                                    let Some(key) = plan.pop_front() else { break };
                                    keys.push(key);
                                }
                            }
                            if keys.is_empty() {
                                let reason = if entry.stage2_bucket_gets == 0
                                    && entry.stage2_peer_parts > 0
                                {
                                    StopReason::WarmPeers
                                } else {
                                    StopReason::Complete
                                };
                                entry.finish_cycle();
                                Action::Stop(reason)
                            } else {
                                Action::RunBatch {
                                    stage: Stage::Full,
                                    fetcher,
                                    keys,
                                    max_cache_pct: config.max_cache_pct,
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
                            let mut keys = Vec::new();
                            while keys.len() < concurrency {
                                let Some(key) = entry.touched_queue.pop_front() else { break };
                                if entry.scheduled.insert(key.clone()) {
                                    keys.push(key);
                                }
                            }
                            if !keys.is_empty() {
                                Action::RunBatch {
                                    stage: Stage::Ramp,
                                    fetcher,
                                    keys,
                                    max_cache_pct: config.max_cache_pct,
                                }
                            } else if !entry.warm_hint {
                                let idle_elapsed = entry
                                    .last_miss_at
                                    .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
                                if idle_elapsed >= config.idle_timeout {
                                    entry.reset_run();
                                    Action::Stop(StopReason::Idle)
                                } else {
                                    Action::WaitNotify(
                                        entry.notify.clone(),
                                        Some(config.idle_timeout - idle_elapsed),
                                    )
                                }
                            } else {
                                // `warm_hint` asked for Stage 2, which was denied by capacity.
                                entry.reset_run();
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
                        _ = notify.notified() => {}
                        _ = tokio::time::sleep(dur) => {}
                    }
                }
                Action::WaitNotify(notify, timeout) => match timeout {
                    Some(dur) => {
                        tokio::select! {
                            _ = notify.notified() => {}
                            _ = tokio::time::sleep(dur) => {}
                        }
                    }
                    None => notify.notified().await,
                },
                Action::BuildStage2Plan { local, fetcher, recent, max_stage2_base_pct } => {
                    let Some(cache) = fetcher.cache() else {
                        break;
                    };
                    if let Some(reason) = check_cache_guardrails(cache, self.config().max_cache_pct)
                    {
                        self.state
                            .lock()
                            .unwrap()
                            .origins
                            .get_mut(&origin)
                            .map(OriginState::finish_cycle);
                        self.metrics.record_stop(reason);
                        break;
                    }
                    let segments = match local.bucket_segments() {
                        Ok(segments) => segments,
                        Err(err) => {
                            log::debug!("cladefs: hydrator snapshot bucket_segments: {err}");
                            self.state
                                .lock()
                                .unwrap()
                                .origins
                                .get_mut(&origin)
                                .map(OriginState::reset_run);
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
                        self.state
                            .lock()
                            .unwrap()
                            .origins
                            .get_mut(&origin)
                            .map(OriginState::finish_cycle);
                        self.metrics.record_stop(StopReason::Complete);
                        break;
                    }
                    let remaining_uncompressed: u64 = segments
                        .iter()
                        .filter(|(key, _)| remaining_set.contains(key))
                        .fold(0u64, |acc, (_, b)| acc.saturating_add(*b));
                    // Estimate compressed storage at ~60% of uncompressed (matching ~50% build
                    // bases with safety margin); per-segment live `cache.bytes() < 85% * capacity`
                    // guards incompressible bases from evicting hot entries.
                    let estimated_compressed = remaining_uncompressed.saturating_mul(6) / 10;
                    let capacity = cache.capacity();
                    let fits = capacity > 0
                        && estimated_compressed.saturating_mul(100)
                            <= capacity.saturating_mul(max_stage2_base_pct);

                    let mut state = self.state.lock().unwrap();
                    let Some(entry) = state.origins.get_mut(&origin) else { break };
                    if entry.cancelled {
                        entry.finish_cycle();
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
                    let ordered: Vec<String> = order_by_proximity(&all_keys, &recent)
                        .into_iter()
                        .filter(|k| remaining_set.contains(k))
                        .collect();
                    entry.stage2_plan = Some(ordered.into_iter().collect());
                    entry.stage = Stage::Full;
                    self.metrics.promotions_stage2.fetch_add(1, Ordering::Relaxed);
                    active_guard.set_stage(Stage::Full);
                }
                Action::RunBatch { stage, fetcher, keys, max_cache_pct } => {
                    let Some(cache) = fetcher.cache() else {
                        break;
                    };
                    if let Some(reason) = check_cache_guardrails(cache, max_cache_pct) {
                        self.state
                            .lock()
                            .unwrap()
                            .origins
                            .get_mut(&origin)
                            .map(OriginState::finish_cycle);
                        self.metrics.record_stop(reason);
                        break;
                    }
                    let has_peers = fetcher.has_peers();
                    let futs = keys.into_iter().map(|key| {
                        let fetcher = fetcher.clone();
                        let cache = cache.clone();
                        let this = Arc::clone(&self);
                        async move {
                            if cache.holds_all(&key) {
                                return Ok::<
                                    Option<(HydrationMode, bucket_cell::fetch::Hydrated)>,
                                    StopReason,
                                >(None);
                            }
                            if let Some(reason) = check_cache_guardrails(&cache, max_cache_pct) {
                                return Err(reason);
                            }
                            if !this.should_continue_origin(origin) {
                                return Ok(None);
                            }
                            if stage == Stage::Full && !has_peers {
                                match fetcher.hydrate_object(&key).await {
                                    Ok(h) => Ok(Some((HydrationMode::Whole, h))),
                                    Err(err) => {
                                        log::debug!("cladefs: base hydrator whole {key}: {err}");
                                        Ok(None)
                                    }
                                }
                            } else {
                                match fetcher.fetch_ahead_range(&key, 0..u64::MAX).await {
                                    Ok(h) => Ok(Some((HydrationMode::Coalesced, h))),
                                    Err(err) => {
                                        log::debug!("cladefs: base hydrator range {key}: {err}");
                                        Ok(None)
                                    }
                                }
                            }
                        }
                    });
                    let results = futures::future::join_all(futs).await;
                    let mut stop_reason: Option<StopReason> = None;
                    let mut batch_bucket_gets = 0u64;
                    let mut batch_peer_parts = 0u64;
                    for res in results {
                        match res {
                            Ok(Some((HydrationMode::Whole, h))) => {
                                self.metrics.record_hydrated(
                                    HydrationMode::Whole,
                                    h.parts,
                                    h.bytes,
                                );
                                batch_bucket_gets = batch_bucket_gets.saturating_add(h.gets);
                            }
                            Ok(Some((HydrationMode::Coalesced, h))) => {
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
                                batch_bucket_gets = batch_bucket_gets.saturating_add(h.gets);
                                batch_peer_parts = batch_peer_parts.saturating_add(h.peer_parts);
                            }
                            Ok(Some((HydrationMode::Peer, h))) => {
                                self.metrics.record_hydrated(HydrationMode::Peer, h.parts, h.bytes);
                                batch_peer_parts = batch_peer_parts.saturating_add(h.parts);
                            }
                            Ok(None) => {}
                            Err(reason) => {
                                if stop_reason.is_none() {
                                    stop_reason = Some(reason);
                                }
                            }
                        }
                    }
                    if stage == Stage::Full
                        && let Some(entry) = self.state.lock().unwrap().origins.get_mut(&origin)
                    {
                        entry.stage2_bucket_gets =
                            entry.stage2_bucket_gets.saturating_add(batch_bucket_gets);
                        entry.stage2_peer_parts =
                            entry.stage2_peer_parts.saturating_add(batch_peer_parts);
                    }
                    if let Some(reason) = stop_reason {
                        self.state
                            .lock()
                            .unwrap()
                            .origins
                            .get_mut(&origin)
                            .map(OriginState::finish_cycle);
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
            .is_some_and(|e| !e.cancelled && e.active_forks > 0)
    }
}

/// Ensures `worker_running` and active-stage Prometheus gauges are always restored even if the
/// worker task exits early or is aborted on shutdown.
struct WorkerActiveGuard<'a> {
    hydrator: &'a HostHydrator,
    origin: Origin,
    stage: Stage,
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
        Self { hydrator, origin, stage }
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
        if let Ok(mut state) = self.hydrator.state.lock()
            && let Some(entry) = state.origins.get_mut(&self.origin)
        {
            entry.worker_running = false;
        }
    }
}

fn check_cache_guardrails(cache: &Cache, max_cache_pct: u64) -> Option<StopReason> {
    if cache.disks().iter().any(|disk| disk.under_pressure()) {
        return Some(StopReason::DiskPressure);
    }
    let capacity = cache.capacity();
    if capacity == 0 || cache.bytes().saturating_mul(100) >= capacity.saturating_mul(max_cache_pct)
    {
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
            || entry.last_miss_at.is_some_and(|t| now.saturating_duration_since(t) < ttl)
    });
    if origins.len() >= max_origins {
        let mut inactive: Vec<(Option<Instant>, Origin)> = origins
            .iter()
            .filter(|(_, e)| e.active_forks == 0 && !e.worker_running)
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
        // Register an origin entry directly without a fetcher to exercise pure state transitions.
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
        // First short fork reads 2 MiB from seg-0 and closes -> stays Stage 0.
        hydrator.record_bucket_miss(origin, "seg-0", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Cold);
        hydrator.close_fork(origin);

        // Second short fork opens immediately and reads 2 MiB from seg-1 -> combined decayed
        // history reaches 4 MiB across 2 segments and promotes to Stage 1.
        {
            let mut state = hydrator.state.lock().unwrap();
            state.origins.get_mut(&origin).unwrap().active_forks = 1;
        }
        hydrator.record_bucket_miss(origin, "seg-1", 2 << 20);
        assert_eq!(hydrator.stage_of(origin), Stage::Ramp);
    }
}
