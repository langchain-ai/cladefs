// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the heap of this crate's test processes, counted as it is allocated ([`Bounded`]), so
//! that a test bounds what the code it runs holds: what the daemon holds of a hostile VM process's
//! (`cladefsd::tests::hostile`, TASK-150.3), or what a cell's uploads hold while the bucket takes
//! none of them (`bucket`'s tests, TASK-317). nextest runs each test in a process of its own, so
//! that what one counts is its own.

#[cfg(target_env = "musl")]
use mimalloc::MiMalloc as Underlying;
#[cfg(not(target_env = "musl"))]
use std::alloc::System as Underlying;
use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Counts what the process holds of its heap ([`held`]), and, while a [`LIMIT`] is set, aborts
/// past it, saying the [`CASE`] and where it allocated: as fxfs-posix's corrupt tests bound theirs.
/// Aborted, as what is asked for past it might be asked for without end, the machine's memory
/// with it; and so as soon as it is asked for.
pub struct Bounded;

/// Maximum number of concurrent or nested [`Snapshot`] / [`peak_while`] measurement windows.
const PEAK_SLOTS: usize = 32;
/// Bit width of live-heap byte values packed into each [`PEAK_SLOTS_PACKED`] entry (up to 4 TiB).
const PEAK_VALUE_BITS: u32 = 42;
/// Mask extracting the packed live-heap byte count from a [`PEAK_SLOTS_PACKED`] word.
const PEAK_VALUE_MASK: u64 = (1u64 << PEAK_VALUE_BITS) - 1;
/// Mask extracting the 22-bit generation counter from `word >> PEAK_VALUE_BITS`.
/// Even generations are inactive; odd generations are active.
const PEAK_GEN_MASK: u64 = (1u64 << (64 - PEAK_VALUE_BITS)) - 1;

// Process-wide conservative reservation counter for `LIMIT` enforcement (includes in-flight
// allocations/reallocations so `LIMIT` aborts before asking the OS for memory).
static HELD: AtomicUsize = AtomicUsize::new(0);
// Process-wide logical live heap bytes across successful allocations/reallocations/deallocations.
static LIVE: AtomicUsize = AtomicUsize::new(0);
// Process-wide bitmask of peak slots currently claimed by a live `Snapshot` or `peak_while`.
static PEAK_CLAIMED: AtomicU32 = AtomicU32::new(0);
// Process-wide bitmask of active peak slots updated on the allocation path (lock-free).
static PEAK_ACTIVE: AtomicU32 = AtomicU32::new(0);
// Round-robin slot cursor to spread consecutive windows across slots.
static PEAK_CURSOR: AtomicUsize = AtomicUsize::new(0);
// Monotonic window-open epoch so growth updates distinguish windows already open before
// `LIVE.fetch_add` (which must record the exact growth-time `live_peak` even across concurrent
// frees) from windows opened/reused later (which must never receive a pre-window peak).
static PEAK_EPOCH: AtomicU64 = AtomicU64::new(0);
// Window-open epoch recorded for each slot before publishing its active generation.
static PEAK_START_EPOCH: [AtomicU64; PEAK_SLOTS] = [const { AtomicU64::new(0) }; PEAK_SLOTS];
// Per-window `(generation << PEAK_VALUE_BITS) | peak_live` packed words (odd generation = active,
// even = inactive). Packing generation and peak into one atomic lets CAS updates reject delayed
// writes after a slot has been released and reused without locks or spin-waits.
static PEAK_SLOTS_PACKED: [AtomicU64; PEAK_SLOTS] = [const { AtomicU64::new(0) }; PEAK_SLOTS];
// Process-wide count of successful `alloc` / `alloc_zeroed` / `realloc` calls.
static TOTAL_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
// Process-wide total bytes requested across successful `alloc` / `alloc_zeroed` / `realloc` calls.
static TOTAL_BYTES: AtomicU64 = AtomicU64::new(0);
/// The most the heap may hold, or 0, which checks nothing.
// Process-wide heap bound for tests.
pub static LIMIT: AtomicUsize = AtomicUsize::new(0);
/// The case running, as the test says it, which a heap past its limit names.
// Process-wide active test case label.
pub static CASE: Mutex<String> = Mutex::new(String::new());

/// Process-wide heap allocation deltas captured between [`Snapshot::start`] and
/// [`Snapshot::elapsed`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Number of successful `alloc` / `alloc_zeroed` / `realloc` calls across all threads.
    pub allocations: u64,
    /// Total bytes requested across successful `alloc` / `alloc_zeroed` / `realloc` calls
    /// (counting the new size on `realloc`).
    pub bytes: u64,
    /// Peak logical live heap bytes above the starting live heap during the window.
    pub peak_delta: u64,
    /// Change in logical live heap bytes from start to end of the window.
    pub live_delta: isize,
}

/// Starting point for measuring process-wide heap allocations across sync or async work.
///
/// Owns an independent lock-free peak tracking slot (up to 32 concurrent or nested windows) so
/// overlapping [`Snapshot`] and [`peak_while`] calls never clobber each other's high-water marks.
/// Releases its slot automatically on [`elapsed`](Self::elapsed) or [`Drop`].
#[derive(Debug)]
pub struct Snapshot {
    allocations: u64,
    bytes: u64,
    live: usize,
    slot: Option<(usize, u64)>,
}

#[inline]
fn pack_peak(generation: u64, value: usize) -> u64 {
    ((generation & PEAK_GEN_MASK) << PEAK_VALUE_BITS) | ((value as u64).min(PEAK_VALUE_MASK))
}

fn acquire_peak_slot() -> (usize, u64, usize) {
    let start = PEAK_CURSOR.fetch_add(1, Ordering::Relaxed) % PEAK_SLOTS;
    let mut claimed = PEAK_CLAIMED.load(Ordering::Acquire);
    let slot = loop {
        let free = !claimed;
        assert!(free != 0, "at most {PEAK_SLOTS} concurrent heap::Snapshot windows are supported");
        let rotated = free.rotate_right(start as u32);
        let slot = (rotated.trailing_zeros() as usize + start) % PEAK_SLOTS;
        let bit = 1u32 << slot;
        match PEAK_CLAIMED.compare_exchange_weak(
            claimed,
            claimed | bit,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break slot,
            Err(now) => claimed = now,
        }
    };
    // Record the window-open epoch and transition this exclusively claimed slot from its previous
    // even (inactive) generation to the next odd (active) generation before publishing its bit in
    // `PEAK_ACTIVE`.
    let start_epoch = PEAK_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
    PEAK_START_EPOCH[slot].store(start_epoch, Ordering::Release);
    let prev_gen = PEAK_SLOTS_PACKED[slot].load(Ordering::Acquire) >> PEAK_VALUE_BITS;
    let active_gen = (prev_gen + 1) & PEAK_GEN_MASK;
    debug_assert_eq!(active_gen & 1, 1);
    PEAK_SLOTS_PACKED[slot].store(pack_peak(active_gen, 0), Ordering::Release);
    PEAK_ACTIVE.fetch_or(1u32 << slot, Ordering::SeqCst);
    // Capture the starting live heap after `PEAK_ACTIVE` is visible so any later allocation either
    // is included in `live` or observes this slot in `PEAK_ACTIVE`.
    let live = LIVE.load(Ordering::SeqCst);
    seed_slot_peak(slot, active_gen, live);
    (slot, active_gen, live)
}

fn release_peak_slot(slot: usize, active_gen: u64) -> usize {
    let mask = !(1u32 << slot);
    PEAK_ACTIVE.fetch_and(mask, Ordering::SeqCst);
    let inactive_gen = (active_gen + 1) & PEAK_GEN_MASK;
    debug_assert_eq!(inactive_gen & 1, 0);
    // Atomically read the final peak and transition the slot to an even (inactive) generation so
    // any delayed CAS targeting `active_gen` fails and cannot corrupt a future reuse of `slot`.
    let final_packed = PEAK_SLOTS_PACKED[slot].swap(pack_peak(inactive_gen, 0), Ordering::AcqRel);
    PEAK_CLAIMED.fetch_and(mask, Ordering::Release);
    (final_packed & PEAK_VALUE_MASK) as usize
}

#[inline]
fn seed_slot_peak(slot: usize, active_gen: u64, live: usize) {
    let clamped = (live as u64).min(PEAK_VALUE_MASK);
    let mut cur = PEAK_SLOTS_PACKED[slot].load(Ordering::Acquire);
    loop {
        if (cur >> PEAK_VALUE_BITS) != active_gen || clamped <= (cur & PEAK_VALUE_MASK) {
            return;
        }
        let next = pack_peak(active_gen, clamped as usize);
        match PEAK_SLOTS_PACKED[slot].compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

#[inline]
fn update_slot_peak(slot: usize, epoch_before: u64, live_peak: usize) {
    let mut cur = PEAK_SLOTS_PACKED[slot].load(Ordering::Acquire);
    loop {
        let generation = cur >> PEAK_VALUE_BITS;
        if generation & 1 == 0 {
            return;
        }
        // Windows opened at or before `epoch_before` were already active when `LIVE.fetch_add`
        // ran, so push the exact growth-time `live_peak` (a concurrent free cannot hide it).
        // Windows opened/reused after `epoch_before` sample current `LIVE` instead so a delayed
        // writer can never inject a pre-window peak into a reused slot.
        let start_epoch = PEAK_START_EPOCH[slot].load(Ordering::Acquire);
        let candidate =
            if start_epoch <= epoch_before { live_peak } else { LIVE.load(Ordering::SeqCst) };
        let clamped = (candidate as u64).min(PEAK_VALUE_MASK);
        if clamped <= (cur & PEAK_VALUE_MASK) {
            return;
        }
        let next = pack_peak(generation, clamped as usize);
        match PEAK_SLOTS_PACKED[slot].compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

#[inline]
fn update_peaks(epoch_before: u64, live_peak: usize) {
    let mut active = PEAK_ACTIVE.load(Ordering::SeqCst);
    while active != 0 {
        let slot = active.trailing_zeros() as usize;
        update_slot_peak(slot, epoch_before, live_peak);
        active &= active - 1;
    }
}

impl Snapshot {
    /// Captures the current counters and begins tracking an independent peak high-water mark.
    pub fn start() -> Self {
        let (slot, active_gen, live) = acquire_peak_slot();
        Self {
            allocations: TOTAL_ALLOCATIONS.load(Ordering::Relaxed),
            bytes: TOTAL_BYTES.load(Ordering::Relaxed),
            live,
            slot: Some((slot, active_gen)),
        }
    }

    /// Allocation deltas since [`Snapshot::start`].
    pub fn elapsed(mut self) -> Stats {
        let allocations =
            TOTAL_ALLOCATIONS.load(Ordering::Relaxed).saturating_sub(self.allocations);
        let bytes = TOTAL_BYTES.load(Ordering::Relaxed).saturating_sub(self.bytes);
        let live = LIVE.load(Ordering::SeqCst);
        let peak = match self.slot.take() {
            Some((slot, active_gen)) => release_peak_slot(slot, active_gen).max(live),
            None => live,
        };
        Stats {
            allocations,
            bytes,
            peak_delta: peak.saturating_sub(self.live) as u64,
            live_delta: live as isize - self.live as isize,
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Some((slot, active_gen)) = self.slot.take() {
            let _ = release_peak_slot(slot, active_gen);
        }
    }
}

/// Runs `work` and returns process-wide allocation [`Stats`] alongside its result.
pub fn measure<R>(work: impl FnOnce() -> R) -> (Stats, R) {
    let start = Snapshot::start();
    let done = work();
    (start.elapsed(), done)
}

thread_local! {
    /// How many times this thread allocated, or grew an allocation ([`allocations_while`]): of
    /// its own, whatever the process's other threads do meanwhile.
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

/// How many times this thread allocated, or grew an allocation, while `work` ran, with what it
/// returned: so that a test asserts a path allocates nothing (TASK-453).
pub fn allocations_while<R>(work: impl FnOnce() -> R) -> (u64, R) {
    let count = || ALLOCATIONS.with(Cell::get);
    let before = count();
    let done = work();
    (count() - before, done)
}

/// What the process holds of its heap now.
pub fn held() -> usize {
    HELD.load(Ordering::Relaxed)
}

impl Bounded {
    /// Reserves `size` against [`LIMIT`] before asking `Underlying` for memory so an excessive
    /// request aborts before it is asked for; returns `pointer` and rolls back the reservation on
    /// refusal (null).
    fn reserve_and_call(size: usize, allocate: impl FnOnce() -> *mut u8) -> *mut u8 {
        Self::check_limit(size);
        let pointer = allocate();
        if pointer.is_null() {
            HELD.fetch_sub(size, Ordering::Relaxed);
        }
        pointer
    }

    fn check_limit(size: usize) {
        let held = HELD.fetch_add(size, Ordering::Relaxed) + size;
        let limit = LIMIT.load(Ordering::Relaxed);
        if limit != 0 && held > limit {
            // Nothing below may come back here.
            LIMIT.store(0, Ordering::Relaxed);
            let backtrace = std::backtrace::Backtrace::force_capture();
            let case = CASE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            eprintln!("{held} bytes held, of at most {limit}, in {case}:\n{backtrace}");
            std::process::abort();
        }
    }

    #[inline]
    fn record_call(requested_bytes: usize) {
        // Gone with its thread, as it ends: nothing to count for it then.
        let _ = ALLOCATIONS.try_with(|allocations| allocations.set(allocations.get() + 1));
        TOTAL_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        TOTAL_BYTES.fetch_add(requested_bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    fn record_live_growth(delta: usize) {
        let epoch_before = PEAK_EPOCH.load(Ordering::SeqCst);
        let live_peak = LIVE.fetch_add(delta, Ordering::SeqCst) + delta;
        update_peaks(epoch_before, live_peak);
    }
}

// SAFETY: each method is `Underlying`'s (`System`, or `MiMalloc` on musl), with the caller's
// arguments, the contract `GlobalAlloc` asks of the caller passed on unchanged; what it adds,
// counting, touches no memory but atomics, and can't unwind: HELD conservatively bounds in-flight
// requests against LIMIT (refusals rolled back), and LIVE tracks exact successful live bytes.
unsafe impl GlobalAlloc for Bounded {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's `layout`, of nonzero size, as `GlobalAlloc::alloc` asks of it.
        let ptr = Self::reserve_and_call(layout.size(), || unsafe { Underlying.alloc(layout) });
        if !ptr.is_null() {
            Self::record_call(layout.size());
            Self::record_live_growth(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        let ptr =
            Self::reserve_and_call(layout.size(), || unsafe { Underlying.alloc_zeroed(layout) });
        if !ptr.is_null() {
            Self::record_call(layout.size());
            Self::record_live_growth(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
        // SAFETY: the caller's `pointer`, allocated by this allocator (`Underlying`, as each method
        // delegates to it) with `layout`, as `GlobalAlloc::dealloc` asks of it.
        unsafe { Underlying.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the caller's `pointer` and `layout`, as `dealloc`, and `size`, nonzero and
        // not overflowing `isize` once rounded to `layout`'s alignment, as `GlobalAlloc::realloc`
        // asks of it.
        let grown =
            Self::reserve_and_call(size, || unsafe { Underlying.realloc(pointer, layout, size) });
        // Refused, the old allocation is still held, as `realloc` leaves it.
        if !grown.is_null() {
            HELD.fetch_sub(layout.size(), Ordering::Relaxed);
            Self::record_call(size);
            if size > layout.size() {
                Self::record_live_growth(size - layout.size());
            } else if layout.size() > size {
                LIVE.fetch_sub(layout.size() - size, Ordering::SeqCst);
            }
        }
        grown
    }
}

/// The most the heap held past what it holds now while `work` ran.
pub fn peak_while(work: impl FnOnce()) -> u64 {
    let snap = Snapshot::start();
    work();
    snap.elapsed().peak_delta
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serializes process-wide heap tests when libtest runs multiple tests in one process.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// What the system refuses to allocate, the heap doesn't hold: counted, it stayed held,
    /// and each refusal brought the count nearer a limit and to overflow (TASK-444.13).
    #[test]
    fn a_refused_allocation_holds_nothing() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = held();
        let snap = Snapshot::start();
        let mut bytes = Vec::<u8>::new();
        assert!(bytes.try_reserve_exact(isize::MAX as usize).is_err());
        let stats = snap.elapsed();
        assert_held_as(before);
        assert!(
            stats.peak_delta < 1 << 20,
            "refused allocation must not inflate peak_delta: {stats:?}"
        );
    }

    /// A growth the system refuses leaves what was held held: it was counted as the new size
    /// held and the old one freed.
    #[test]
    fn a_refused_growth_holds_what_it_held() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut bytes = vec![0u8; 4096];
        let before = held();
        let snap = Snapshot::start();
        assert!(bytes.try_reserve_exact(isize::MAX as usize - bytes.len()).is_err());
        let stats = snap.elapsed();
        assert_held_as(before);
        assert!(
            stats.peak_delta < 1 << 20,
            "refused growth must not inflate peak_delta: {stats:?}"
        );
    }

    /// Nested and overlapping `Snapshot` and `peak_while` windows keep independent peaks.
    #[test]
    fn overlapping_windows_keep_independent_peaks() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let outer = Snapshot::start();
        let buf = vec![1u8; 2 << 20];
        std::hint::black_box(&buf);
        drop(buf);

        let inner_peak = peak_while(|| {});
        let inner = Snapshot::start();
        let inner_stats = inner.elapsed();
        let outer_stats = outer.elapsed();

        assert!(
            outer_stats.peak_delta >= 2 << 20,
            "outer window lost its peak to inner window: {outer_stats:?}"
        );
        assert!(
            inner_peak < 1 << 20 && inner_stats.peak_delta < 1 << 20,
            "inner idle windows unexpectedly saw outer peak: inner_peak={inner_peak}, {inner_stats:?}"
        );
    }

    /// Shrinking a `Vec` via `realloc` must not report spurious live-heap growth in `peak_delta`.
    #[test]
    fn shrinking_realloc_does_not_inflate_peak() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut bytes = vec![0u8; 2 << 20];
        bytes.truncate(1 << 20);
        let snap = Snapshot::start();
        bytes.shrink_to_fit();
        std::hint::black_box(&bytes);
        let stats = snap.elapsed();
        assert!(stats.peak_delta < 512 << 10, "shrinking realloc inflated peak_delta: {stats:?}");
    }

    /// Dropping a `Snapshot` without calling `elapsed` releases its slot even past `PEAK_SLOTS`,
    /// a delayed peak update from an earlier epoch cannot corrupt a reused slot, and an in-window
    /// growth-time peak is preserved even if `LIVE` drops before `update_slot_peak` runs.
    #[test]
    fn dropped_snapshots_release_slots_and_preserve_epoch_isolation() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for _ in 0..(PEAK_SLOTS * 3) {
            let _unused = Snapshot::start();
        }
        let first = Snapshot::start();
        let (slot, first_gen) = first.slot.unwrap();
        let first_epoch = PEAK_EPOCH.load(Ordering::SeqCst);
        let _ = first.elapsed();

        let mut reused = Snapshot::start();
        while reused.slot.unwrap().0 != slot {
            let _ = reused.elapsed();
            reused = Snapshot::start();
        }
        assert_ne!(reused.slot.unwrap().1, first_gen);
        let reused_epoch = PEAK_EPOCH.load(Ordering::SeqCst);
        assert!(reused_epoch > first_epoch);

        // Delayed update from `first_epoch` with a huge stale peak must not corrupt `reused`.
        update_slot_peak(slot, first_epoch, 64 << 20);
        // Growth-time peak from `reused_epoch` IS recorded even though `LIVE` is currently lower.
        let synthetic_spike = reused.live + (8 << 20);
        update_slot_peak(slot, reused_epoch, synthetic_spike);
        let stats = reused.elapsed();
        assert!(
            stats.peak_delta >= (8 << 20) && stats.peak_delta < (16 << 20),
            "expected 8 MiB in-window spike without 64 MiB stale corruption: {stats:?}"
        );
    }

    /// The heap holds what it held `before`, give or take what the process's other threads, the
    /// test harness's, allocated meanwhile, a few bytes: a refusal counted was `isize::MAX`'s.
    fn assert_held_as(before: usize) {
        let held = held();
        assert!(held.abs_diff(before) < 1 << 20, "{held} bytes held, {before} before");
    }
}
