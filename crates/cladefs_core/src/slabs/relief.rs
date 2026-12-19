// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The relief of starved arenas (TASK-50.3). An allocation that finds its arena starved asks for
//! relief, and one that can wait waits for it: the relief thread frees runs for each arena asked
//! for since its last pass, and starved still (TASK-79.76), with the evictor the daemon gives it
//! ([`relieve_with`]), the arena's own past its own cap, any arena's past the total's. A pass that
//! frees nothing for an arena starved still exhausts it: its allocations fail rather than wait for
//! ever, until a run of it is freed, a cap changes, or a later pass, which each of them still asks
//! for, frees something. What a pass evicts that is quarantined is owed to the arena it evicted
//! for until it comes back, and no pass evicts for the arena meanwhile (TASK-161): its allocations
//! wait for what is on its way rather than have relief evict the rest.
//!
//! Without relief, nothing makes a starved arena room: its allocations fail, whether or not they
//! may wait.

use super::sync::Signal;
use super::{Arena, ArenaId, HostSlabs, Node, SLAB, Starved, Wait};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// What a pass frees for an arena at least: four slabs, so that the next allocations find room.
/// What it asks of [`relieve_with`]'s evictor.
pub const RELIEF_BYTES: u64 = 4 * SLAB;

/// Maximum cap-scaled hysteresis headroom added on top of a starved cap's immediate overshoot
/// (board 12315): 1/64 of the cap, clamped to `RELIEF_BYTES..=MAX_RELIEF_HEADROOM`, so large hosts
/// wake relief less often without evicting hot working sets.
const MAX_RELIEF_HEADROOM: u64 = 16 * SLAB;

/// Maximum bytes a single relief pass asks the evictor to free, keeping quarantine batches and VM
/// unmap bursts bounded even after a large cap drop (board 12315).
const MAX_RELIEF_BATCH: u64 = 64 * SLAB;

/// Initial and maximum exponential backoff after a relief pass frees 0 bytes (board 12315),
/// preventing `arena-relief-thread` from spinning under sustained memory pressure when nothing is
/// evictable.
const EMPTY_BACKOFF_FIRST: Duration = Duration::from_millis(1);
const EMPTY_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// Exponential backoff state for 0-byte relief passes (board 12315).
#[derive(Default)]
pub(super) struct Backoff {
    until: Option<Instant>,
    delay: Duration,
}

impl Backoff {
    pub(super) fn clear(&mut self) {
        self.until = None;
        self.delay = Duration::ZERO;
    }

    pub(super) fn record_empty(&mut self, now: Instant) {
        let next = if self.delay.is_zero() {
            EMPTY_BACKOFF_FIRST
        } else {
            self.delay.saturating_mul(2).min(EMPTY_BACKOFF_MAX)
        };
        self.delay = next;
        self.until = Some(now + next);
    }

    pub(super) fn active(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }
}

/// Which cap relief's current eviction pass is relieving (TASK-161, board 12315).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Relieving {
    Arena(ArenaId),
    Total,
}

/// Periodic governor callback run on the unified eviction thread (board 11703).
pub(super) struct GovernorTick {
    interval: Duration,
    next: Instant,
    tick: Box<dyn FnMut(&mut dyn FnMut()) + Send>,
}

/// Active governor callback slot on [`Reliever`], tagged with a monotonic generation so an older
/// callback whose `tick()` was temporarily taken out (or a stale startup handoff) can never
/// overwrite a newer replacement (review 515 #3294).
struct GovernorSlot {
    generation: u64,
    tick: Option<GovernorTick>,
}

/// The relief/eviction thread's: what wakes it, whether it runs, and its optional periodic
/// governor tick (board 11703).
pub(super) struct Reliever {
    /// Signaled as an allocation asks for relief, a governor attaches, or counted quarantine clears.
    wanted: Signal,
    /// Whether the thread runs: once it has gone, as its evictor panicked, the allocations it
    /// would make room for fail.
    running: AtomicBool,
    /// Optional periodic memory-governor tick driven on the same thread as slab relief.
    governor: Mutex<GovernorSlot>,
    /// Test hook signaled right after the relief thread observes an empty queue and selects its
    /// indefinite `wanted.wait()` (review 515 #3295).
    #[cfg(test)]
    on_indefinite_wait: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}

impl Reliever {
    pub(super) fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.wanted.signal();
    }

    #[cfg(not(madsim))]
    pub(super) fn signal(&self) {
        self.wanted.signal();
    }

    #[cfg(not(madsim))]
    pub(super) fn wait_timeout(&self, duration: Duration) {
        self.wanted.wait_timeout(duration);
    }
}

/// Guard restoring `node.set_relieving(None)` on scope exit or panic (board 11703).
struct RelievingGuard<'a>(&'a Node);

impl<'a> RelievingGuard<'a> {
    fn enter(node: &'a Node, target: Relieving) -> Self {
        node.set_relieving(Some(target));
        Self(node)
    }
}

impl Drop for RelievingGuard<'_> {
    fn drop(&mut self) {
        self.0.set_relieving(None);
    }
}

/// Attaches a periodic governor tick to `slabs`'s unified eviction thread (board 11703).
#[cfg(not(madsim))]
pub(super) fn attach_governor_on(
    slabs: &HostSlabs,
    interval: Duration,
    tick: impl FnMut(&mut dyn FnMut()) + Send + 'static,
) -> bool {
    if cfg!(feature = "shuttle") {
        return false;
    }
    let gov = GovernorTick { interval, next: Instant::now(), tick: Box::new(tick) };
    // Hold `pending_governor` across both the published fast path and the pending handoff so
    // startup's post-publication drain in `relieve_with_on_hooks` can never overwrite a newer
    // governor attached directly after publication (review 515 #3294). Lock order is always
    // `pending_governor` -> `reliever.governor`.
    let mut pending = slabs.pending_governor.lock().unwrap();
    if let Some(slot) = slabs.reliever.get() {
        *pending = None;
        let Some(reliever) = slot.as_ref() else {
            return false;
        };
        if !reliever.running.load(Ordering::Acquire) {
            return false;
        }
        install_governor(reliever, gov);
        drop(pending);
        reliever.wanted.signal();
        return true;
    }
    *pending = Some(gov);
    // Re-check while still holding `pending` in case `relieve_with_on_hooks` published
    // `slabs.reliever` concurrently.
    if let Some(slot) = slabs.reliever.get() {
        let Some(reliever) = slot.as_ref() else {
            *pending = None;
            return false;
        };
        if !reliever.running.load(Ordering::Acquire) {
            *pending = None;
            return false;
        }
        if let Some(gov) = pending.take() {
            install_governor(reliever, gov);
        }
        drop(pending);
        reliever.wanted.signal();
        return true;
    }
    true
}

fn install_governor(reliever: &Reliever, gov: GovernorTick) {
    let mut slot = reliever.governor.lock().unwrap();
    slot.generation = slot.generation.wrapping_add(1);
    slot.tick = Some(gov);
}

/// Starts the relief of starved arenas on `slabs`, on a thread of its own, which frees runs with
/// `evict` and drives any attached periodic memory governor tick (board 11703). Starts once per
/// [`HostSlabs`]; under Shuttle or madsim no thread starts.
pub(super) fn relieve_with_on(
    slabs: &Arc<HostSlabs>,
    evict: impl FnMut(Option<ArenaId>, u64) -> u64 + Send + 'static,
) -> std::io::Result<()> {
    relieve_with_on_hooks(
        slabs,
        evict,
        || {},
        || {},
        #[cfg(test)]
        None,
    )
}

fn relieve_with_on_hooks(
    slabs: &Arc<HostSlabs>,
    evict: impl FnMut(Option<ArenaId>, u64) -> u64 + Send + 'static,
    after_spawn: impl FnOnce(),
    after_publish: impl FnOnce(),
    #[cfg(test)] on_indefinite_wait: Option<std::sync::mpsc::SyncSender<()>>,
) -> std::io::Result<()> {
    let mut started = Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "the arenas' relief has started",
    ));
    let weak = Arc::downgrade(slabs);
    let mut after_spawn = Some(after_spawn);
    #[cfg(test)]
    let mut on_indefinite_wait = on_indefinite_wait;
    let published = slabs.reliever.get_or_init(|| {
        let pending = slabs.pending_governor.lock().unwrap().take();
        let initial_gen = u64::from(pending.is_some());
        let reliever = Arc::new(Reliever {
            wanted: Signal::new(),
            running: AtomicBool::new(true),
            governor: Mutex::new(GovernorSlot { generation: initial_gen, tick: pending }),
            #[cfg(test)]
            on_indefinite_wait: Mutex::new(on_indefinite_wait.take()),
        });
        let thread = reliever.clone();
        let spawned =
            super::sync::try_spawn("cladefs-eviction", move || relieve(&thread, weak, evict));
        if spawned.as_ref().is_ok_and(|spawned| *spawned)
            && let Some(hook) = after_spawn.take()
        {
            hook();
        }
        let installed = spawned.as_ref().is_ok_and(|spawned| *spawned).then_some(reliever);
        started = spawned.map(drop);
        installed
    });
    if started.is_ok()
        && let Some(reliever) = published.as_ref()
    {
        after_publish();
        // Board 15448 (review 298 #1732, review 515 #3294): once `OnceLock::get_or_init` publishes
        // `slabs.reliever`, pick up any governor still waiting in `pending_governor` under the
        // same lock `attach_governor_on` takes (so any newer direct attachment has already cleared
        // `pending_governor`), and signal the relief thread so a scrub fallback or arena
        // starvation that observed `reliever() == None` while the thread entered its first wait
        // cannot strand it indefinitely.
        let mut pending = slabs.pending_governor.lock().unwrap();
        if let Some(gov) = pending.take() {
            install_governor(reliever, gov);
        }
        drop(pending);
        reliever.wanted.signal();
    }
    started
}

/// Starts the relief of starved arenas, on a thread of its own, which frees runs with `evict`:
/// given the arena whose runs to free, or none for any arena's, and how many bytes at least, it
/// frees what it may of them and returns the bytes it freed. It must not wait for an allocation
/// that waits for relief, as its own thread relieves them. The runs it frees on its thread that are
/// quarantined are owed to the arena it was called for, which no pass evicts for again until they
/// come back.
///
/// Relief starts once: a later call fails with `AlreadyExists`, whether or not the first started
/// its thread. Under Shuttle no thread starts, and starved arenas' allocations fail, as without
/// relief; nor under madsim.
#[cfg(not(madsim))]
pub fn relieve_with(
    evict: impl FnMut(Option<ArenaId>, u64) -> u64 + Send + 'static,
) -> std::io::Result<()> {
    relieve_with_on(crate::Host::process().slabs(), evict)
}

/// Computes how many bytes a relief pass asks its evictor to free given the active cap and current
/// overshoot bytes: covers the overshoot plus cap-scaled hysteresis headroom, bounded per pass by
/// [`MAX_RELIEF_BATCH`] (board 12315).
fn relief_bytes_for(cap_bytes: u64, overshoot_bytes: u64) -> u64 {
    let headroom = (cap_bytes / 64).clamp(RELIEF_BYTES, MAX_RELIEF_HEADROOM);
    // Steady-state single-slab starvation (`overshoot_bytes <= SLAB`) already fits inside
    // `headroom`, preserving `RELIEF_BYTES` for small caps.
    overshoot_bytes
        .saturating_sub(SLAB)
        .saturating_add(headroom)
        .max(overshoot_bytes)
        .clamp(RELIEF_BYTES, MAX_RELIEF_BATCH)
}

/// How many bytes a relief pass for `arena`, starved at `starved` for `pages` pages, asks its
/// evictor to free (board 12315).
fn relief_bytes(arena: &Arena, starved: Starved, pages: u16) -> u64 {
    let ps = super::page_size();
    let (cap_pages, overshoot_pages) = match starved {
        Starved::Arena => {
            let state = arena.state.lock().unwrap();
            let need = state.need(pages);
            let (cap, used) = match &state.budget {
                Some(budget) => (budget.limit, *budget.used.lock().unwrap()),
                None => (state.cap.unwrap_or(0), state.populated),
            };
            let overshoot = (used + need).saturating_sub(cap);
            (cap, overshoot)
        }
        Starved::Total => {
            let need = arena.state.lock().unwrap().need(pages);
            let cap = arena.node.limit();
            let populated = arena.node.populated.load(Ordering::Relaxed);
            let overshoot = (populated + need).saturating_sub(cap);
            (cap, overshoot)
        }
        Starved::Removed => return 0,
    };
    relief_bytes_for(cap_pages.saturating_mul(ps), overshoot_pages.saturating_mul(ps))
}

/// Runs one reactive relief pass for any starved arenas on `node`.
fn relieve_pass(node: &Arc<Node>, evict: &mut impl FnMut(Option<ArenaId>, u64) -> u64) {
    let mut arena_asks = Vec::new();
    let mut total_asks = Vec::new();
    for arena in node.all() {
        let Some((starved, pages)) = arena.state.lock().unwrap().relief.asked.take() else {
            continue;
        };
        match starved {
            Starved::Arena => arena_asks.push((arena, pages)),
            Starved::Total => total_asks.push((arena, pages)),
            Starved::Removed => unreachable!("relief asked for {:?}, removed", arena.id),
        }
    }
    for (arena, pages) in arena_asks {
        // An ask made stale, by a pass that relieved the arena since, as its allocations asked
        // again while it ran (TASK-79.76), or by a cap changed, has nothing to relieve: a pass
        // would evict as much again for no allocation. Nor has one made while what a pass
        // evicted for it is quarantined still (TASK-161), or during empty-pass backoff
        // (board 12315).
        if !wants_relief(&arena, Starved::Arena, pages) {
            continue;
        }
        let target = relief_bytes(&arena, Starved::Arena, pages);
        let mut freed = {
            let _relieving = RelievingGuard::enter(node, Relieving::Arena(arena.id));
            evict(Some(arena.id), target)
        };
        // A cold reader may have nothing to evict while a sibling holds the tenant's pages.
        let budget = arena.state.lock().unwrap().budget.clone();
        if let Some(budget) = budget {
            for peer in node.all() {
                if freed >= target || !wants_relief(&arena, Starved::Arena, pages) {
                    break;
                }
                if peer.id == arena.id
                    || !peer
                        .state
                        .lock()
                        .unwrap()
                        .budget
                        .as_ref()
                        .is_some_and(|b| Arc::ptr_eq(b, &budget))
                {
                    continue;
                }
                let _relieving = RelievingGuard::enter(node, Relieving::Arena(peer.id));
                peer.release_spares();
                if wants_relief(&arena, Starved::Arena, pages) {
                    freed += evict(Some(peer.id), target - freed);
                }
            }
        }
        if relieved_arena(&arena, freed, pages) {
            node.pulse();
        }
    }
    if !total_asks.is_empty() {
        relieve_total(node, &total_asks, evict);
    }
}

/// The unified eviction thread: frees runs with `evict` for each starved arena and drives the
/// periodic memory governor tick when attached (TASK-50.3, board 12315, board 11703).
fn relieve(
    reliever: &Reliever,
    slabs: Weak<HostSlabs>,
    mut evict: impl FnMut(Option<ArenaId>, u64) -> u64,
) {
    let _gone = Gone(reliever, &slabs);
    loop {
        let now = Instant::now();
        let gov_wait = reliever
            .governor
            .lock()
            .unwrap()
            .tick
            .as_ref()
            .map(|gov| gov.next.saturating_duration_since(now));
        let scrub_wait = slabs.upgrade().and_then(|s| s.pending_scrub_wait(now));
        let wait_for = match (gov_wait, scrub_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match wait_for {
            Some(dur) if dur.is_zero() => {}
            Some(dur) => reliever.wanted.wait_timeout(dur),
            None => {
                #[cfg(test)]
                if let Some(tx) = reliever.on_indefinite_wait.lock().unwrap().take() {
                    // Test receiver may have already timed out and dropped.
                    let _ = tx.send(());
                }
                reliever.wanted.wait();
            }
        }
        if !reliever.running.load(Ordering::Acquire) {
            break;
        }
        let Some(slabs) = slabs.upgrade() else { break };
        let node = slabs.node();
        // Once a memory governor is attached, supervise every relief, scrub-retry, and governor
        // pass under `Holding::work("memory governor")` so any panic on the unified eviction
        // thread aborts the daemon naming `"memory governor"` rather than silently halting relief
        // and governance (hotbed review 140 #521, review 293 #1711).
        let supervised = reliever.governor.lock().unwrap().tick.is_some();
        let _supervised = supervised.then(|| local_cell::shared::Holding::work("memory governor"));
        // Drain any due deferred failed slab scrubs on the already-running eviction thread with
        // bounded exponential backoff when no dedicated retry thread is active (review 291 #1684,
        // review 293 #1707/#1711).
        node.retry_pending_scrubs_if_due(Instant::now());
        relieve_pass(node, &mut evict);
        let due = {
            let mut slot = reliever.governor.lock().unwrap();
            if slot.tick.as_ref().is_some_and(|gov| Instant::now() >= gov.next) {
                slot.tick.take().map(|gov| (slot.generation, gov))
            } else {
                None
            }
        };
        if let Some((taken_gen, mut gov)) = due {
            let mut service_relief = || relieve_pass(node, &mut evict);
            (gov.tick)(&mut service_relief);
            // Re-check starved arenas immediately after the governor tick returns so an ask that
            // arrived near tick end (or whose `wanted` signal was consumed by `wait_eviction`) is
            // relieved without waiting up to `gov.interval` (hotbed review 139 finding 1).
            relieve_pass(node, &mut evict);
            gov.next = Instant::now() + gov.interval;
            let mut slot = reliever.governor.lock().unwrap();
            if slot.generation == taken_gen && slot.tick.is_none() {
                slot.tick = Some(gov);
            }
        }
    }
}

/// Relieves all arenas starved at the node-wide total cap in a single pass so `K` starved arenas
/// do not trigger `K` redundant evictions or spin while quarantined runs return (board 12315).
fn relieve_total(
    node: &Arc<Node>,
    asks: &[(Arc<Arena>, u16)],
    evict: &mut impl FnMut(Option<ArenaId>, u64) -> u64,
) {
    let still_starved: Vec<&(Arc<Arena>, u16)> = asks
        .iter()
        .filter(|(arena, pages)| arena.starved(*pages) == Some(Starved::Total))
        .collect();
    let Some((rep, max_pages)) = still_starved.iter().copied().max_by_key(|(_, pages)| *pages)
    else {
        return;
    };
    let now = Instant::now();
    if node.total_owed.load(Ordering::Acquire) > 0 || node.total_backoff_active_at(now) {
        return;
    }
    let target = relief_bytes(rep, Starved::Total, *max_pages);
    let freed = {
        let _relieving = RelievingGuard::enter(node, Relieving::Total);
        evict(None, target)
    };
    if relieved_total(node, asks, freed) {
        node.pulse();
    }
}

/// Whether relief's pass for `arena`, asked for as it was starved, held to `starved`, for a run of
/// `pages`, evicts for it: it is starved still, held to the same cap, owed no run a pass before
/// evicted for it still to come back (TASK-161), and not in empty-pass backoff (board 12315).
fn wants_relief(arena: &Arena, starved: Starved, pages: u16) -> bool {
    if arena.starved(pages) != Some(starved) {
        return false;
    }
    let now = Instant::now();
    match starved {
        Starved::Arena => {
            let state = arena.state.lock().unwrap();
            state.relief.owed == 0 && !state.relief.backoff.active(now)
        }
        Starved::Total => {
            arena.node.total_owed.load(Ordering::Acquire) == 0
                && !arena.node.total_backoff_active_at(now)
        }
        Starved::Removed => false,
    }
}

/// Records the result of a `Starved::Arena` relief pass and returns whether callers waiting on
/// `node.room` should be pulsed (board 12315): pulsing when `freed == 0` while quarantined runs
/// are coming back wakes waiters immediately and spins `arena-relief-thread`.
fn relieved_arena(arena: &Arena, freed: u64, pages: u16) -> bool {
    let starved = arena.starved(pages);
    let mut state = arena.state.lock().unwrap();
    if freed > 0 {
        state.relief.exhausted = false;
        state.relief.backoff.clear();
        return state.relief.owed == 0 || starved.is_none();
    }
    if starved.is_none() {
        state.relief.backoff.clear();
        return true;
    }
    let coming_back = state.quarantined > state.wedged;
    state.relief.backoff.record_empty(Instant::now());
    if !coming_back {
        state.relief.exhausted = true;
        return true;
    }
    false
}

/// Records the result of a `Starved::Total` relief pass across all `asks` and returns whether
/// callers waiting on `node.room` should be pulsed (board 12315).
fn relieved_total(node: &Node, asks: &[(Arc<Arena>, u16)], freed: u64) -> bool {
    if freed > 0 {
        node.total_exhausted.store(false, Ordering::Release);
        node.clear_total_backoff();
        for (arena, _) in asks {
            let mut state = arena.state.lock().unwrap();
            state.relief.exhausted = false;
            state.relief.backoff.clear();
        }
        return node.total_owed.load(Ordering::Acquire) == 0
            || asks.iter().any(|(arena, pages)| arena.starved(*pages).is_none());
    }
    let any_starved = asks.iter().any(|(arena, pages)| arena.starved(*pages).is_some());
    if !any_starved {
        node.clear_total_backoff();
        return true;
    }
    let coming_back =
        || node.quarantined.load(Ordering::Acquire) > node.wedged.load(Ordering::Acquire);
    let now = Instant::now();
    if !coming_back() {
        node.record_total_empty_backoff(now);
        // Node-level total exhaustion is tracked exclusively by `node.total_exhausted`; never set
        // per-arena `relief.exhausted` here, or another arena freeing slabs clears only
        // `total_exhausted` and leaves this arena permanently poisoned at its own cap (board 15069).
        node.total_exhausted.store(true, Ordering::Release);
        return true;
    }
    node.record_total_empty_backoff(now);
    // Re-check after recording backoff in case the last quarantined slab returned concurrently.
    if !coming_back() {
        node.clear_total_backoff();
        node.total_exhausted.store(true, Ordering::Release);
        return true;
    }
    false
}

/// Marks relief gone as its thread ends, as its evictor panicked: the allocations it would make
/// room for fail, those waiting for it now too.
struct Gone<'a>(&'a Reliever, &'a Weak<HostSlabs>);

impl Drop for Gone<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        if let Some(slabs) = self.1.upgrade() {
            slabs.pulse_if_init();
        }
    }
}

/// What an allocation that found its arena starved does ([`starved`]).
pub(super) enum Asked {
    /// Waits for relief, and tries again.
    Wait,
    /// Fails: nothing makes it room.
    Fail,
}

/// What an allocation of `arena`'s, of `pages` pages, that found it starved, held to `starved`,
/// does: with relief, it asks for it, and one that may `wait` waits for it, unless the arena is
/// exhausted, or relief gone, when it fails. Without relief it fails.
pub(super) fn starved(arena: &Arena, starved: Starved, pages: u16, wait: Wait) -> Asked {
    let Some(reliever) = arena.node.reliever() else { return Asked::Fail };
    if !reliever.running.load(Ordering::Acquire) {
        return Asked::Fail;
    }
    let now = Instant::now();
    let (exhausted, should_signal) = match starved {
        Starved::Arena => {
            let mut state = arena.state.lock().unwrap();
            let should_signal = state.relief.owed == 0 && !state.relief.backoff.active(now);
            if should_signal {
                state.relief.asked = Some((starved, pages));
            }
            (state.relief.exhausted, should_signal)
        }
        Starved::Total => {
            let should_signal = arena.node.total_owed.load(Ordering::Acquire) == 0
                && !arena.node.total_backoff_active_at(now);
            let mut state = arena.state.lock().unwrap();
            if should_signal {
                state.relief.asked = Some((starved, pages));
            }
            let exhausted = arena.node.total_exhausted.load(Ordering::Acquire);
            (exhausted, should_signal)
        }
        Starved::Removed => return Asked::Fail,
    };
    if should_signal {
        reliever.wanted.signal();
    }
    match exhausted || wait == Wait::No {
        true => Asked::Fail,
        false => Asked::Wait,
    }
}
