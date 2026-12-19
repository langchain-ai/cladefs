// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified DAX window revocation, stage-pinning, demand-fault publication, dirty-tracking handoff,
//! and partial-discard state machine (board 17172, board 17073).
//!
//! All `unsafe` virtual-memory operations (`mmap`, `mprotect`, atomic COW break, raw memory
//! copies) are isolated behind [`PageOps`], while guest PFN visibility/dirty flags live behind
//! [`PageStateTable`]. [`DaxWindowTracker`] owns the pure-Rust state transitions and lock
//! discipline so revocation and publication invariants live in one place and are exhaustively
//! verified under Shuttle against [`SoftwarePageTable`] (which panics on `PROT_NONE` reads,
//! read-only writes, or use after arena revocation).
//!
//! ## Lock ordering
//!
//! Callers with an outer operation mutex (`fault_lock` serializing demand faults, commits,
//! discards, and reclaims) MUST obey the strict lock hierarchy:
//!
//! ```text
//! outer op_lock (caller) -> stage_lock -> read_guard
//! ```
//!
//! - [`DaxWindowTracker::stage_map`], [`DaxWindowTracker::stage_unmap`],
//!   [`DaxWindowTracker::stage_remap`], and [`DaxWindowTracker::revoke_all`] are strictly leaf
//!   operations on `stage_lock` (and `read_guard`) and NEVER acquire any outer lock or issue IPC.
//! - Neither `stage_lock` nor `read_guard` is EVER held across blocking storage or daemon IPC.
//! - Every `state_table` publication (`0 -> 1`) and every `PROT_NONE` transition (`1/2 -> 0` +
//!   `map_prot_none`) runs under `stage_lock` (with `read_guard.write()` for `PROT_NONE`), making
//!   stale post-revocation publication (board 17073) and concurrent `PROT_NONE` reads impossible.

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests;

use super::{Anew, Private};
use crate::pages::PhysLocation;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;

#[cfg(feature = "shuttle")]
use shuttle::sync::{Mutex, RwLock};
#[cfg(not(feature = "shuttle"))]
use std::sync::{Mutex, RwLock};

#[cfg(feature = "shuttle")]
use shuttle::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(feature = "shuttle"))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Monotonic generation token (`stage_gen`) for generation-fenced DAX revocation and publication.
///
/// Operations performing blocking work outside the stage lock capture a [`StageGen`] beforehand
/// and validate it under the lock before publishing mappings, clean-page state, or fast-path
/// commit entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageGen(pub u64);

/// Failure returned by [`RevocationFence::validate_live`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceError {
    /// The window or queue has been permanently revoked.
    Revoked,
    /// A concurrent stage mutation advanced `stage_gen` past `expected`.
    Stale { expected: StageGen, current: StageGen },
}

/// Generation-fenced liveness and terminal-revocation latch shared across DAX window trackers,
/// daemon [`super::Window`]s, and memory-backend commit queues (`VqDiskFastPath`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RevocationFence {
    stage_gen: u64,
    revoked: bool,
}

impl RevocationFence {
    pub const fn new() -> Self {
        Self { stage_gen: 0, revoked: false }
    }

    /// Current monotonic stage generation.
    pub const fn stage_gen(&self) -> StageGen {
        StageGen(self.stage_gen)
    }

    /// Whether terminal revocation has occurred.
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Whether the fence is still live (not revoked).
    pub const fn is_live(&self) -> bool {
        !self.revoked
    }

    /// Advances `stage_gen` on any mapping, protection, pause, or discard state change.
    pub fn bump(&mut self) -> StageGen {
        self.stage_gen = self.stage_gen.wrapping_add(1);
        StageGen(self.stage_gen)
    }

    /// Irreversibly marks this fence revoked and advances `stage_gen`.
    pub fn revoke(&mut self) -> StageGen {
        self.revoked = true;
        self.bump()
    }

    /// Returns `true` iff live and `stage_gen` still equals `expected`.
    pub const fn matches_live(&self, expected: StageGen) -> bool {
        !self.revoked && self.stage_gen == expected.0
    }

    /// Validates that the fence is live and still at `expected`.
    pub const fn validate_live(&self, expected: StageGen) -> Result<(), FenceError> {
        if self.revoked {
            Err(FenceError::Revoked)
        } else if self.stage_gen != expected.0 {
            Err(FenceError::Stale { expected, current: StageGen(self.stage_gen) })
        } else {
            Ok(())
        }
    }
}

/// Low-level page mapping and memory-access operations on a DAX window's virtual address range.
///
/// Production backends implement this with `mmap`, `mprotect`, atomic COW breaks, and raw memory
/// copies. Tests implement it with [`SoftwarePageTable`], which panics immediately on any read of
/// a `PROT_NONE` page, write to a read-only page, or access to a recycled arena slab.
pub trait PageOps: Send + Sync {
    /// Maps a single host page at window offset `window_off` (host-page-aligned) backed by
    /// `phys` (`MAP_PRIVATE | MAP_FIXED`, read-only when `read_only`, read-write otherwise).
    fn map_shared(
        &self,
        window_off: u64,
        phys: PhysLocation,
        host_ps: u64,
        read_only: bool,
    ) -> io::Result<()>;

    /// Maps `len` bytes starting at `window_off` (host-page-aligned) as anonymous zero memory
    /// (`MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED`).
    fn map_anon_zero(&self, window_off: u64, len: u64, read_only: bool) -> io::Result<()>;

    /// Maps a single host page at `window_off` as private anonymous memory initialized with
    /// `bytes` (`bytes.len() == host_ps`), restoring `PROT_READ` when `read_only`.
    fn map_read_copy(&self, window_off: u64, bytes: &[u8], read_only: bool) -> io::Result<()>;

    /// Replaces `len` bytes at `window_off` (host-page-aligned) with anonymous `PROT_NONE`,
    /// releasing physical RAM and revoking any shared arena mapping.
    fn map_prot_none(&self, window_off: u64, len: u64) -> io::Result<()>;

    /// Forces an in-place atomic copy-on-write break away from any arena mapping at `window_off`
    /// without unmapping the page or clobbering concurrent writes.
    fn force_cow_break(&self, window_off: u64, host_ps: u64, read_only: bool) -> io::Result<()>;

    /// Zeroes `[edge_start..edge_end)` within a single already-mapped writable host page,
    /// breaking COW away from any arena mapping without disturbing sibling subpages.
    fn zero_subpage(&self, edge_start: u64, edge_end: u64) -> io::Result<()>;

    /// Copies `out.len()` bytes starting at `window_off` from the live mapped window into `out`.
    fn read_bytes(&self, window_off: u64, out: &mut [u8]) -> io::Result<()>;
}

/// Guest-visible page state table (`0 = unmapped/PROT_NONE`, `1 = mapped clean`,
/// `2 = mapped dirty`) indexed by disk byte offset at `guest_page_size()` granularity.
pub trait PageStateTable: Send + Sync {
    /// Guest sub-page granularity in bytes (typically 4 KiB).
    fn guest_page_size(&self) -> u64;

    /// Loads the state slot covering `disk_off`, or `None` if `disk_off` is out of range.
    fn load(&self, disk_off: u64) -> Option<u8>;

    /// Stores `state` (`0`, `1`, or `2`) into the slot covering `disk_off` if in range.
    fn store(&self, disk_off: u64, state: u8);

    /// Atomically transitions the slot covering `disk_off` from `current` to `new`, returning
    /// `Ok(current)` on success, `Err(observed)` on mismatch, or `Err(u8::MAX)` if out of range.
    fn compare_exchange(&self, disk_off: u64, current: u8, new: u8) -> Result<u8, u8>;

    /// Sweeps every non-zero slot to `0` fail-closed without writing to already-zero slots (so
    /// sparse multi-GiB tables keep zero RSS on untouched zero pages).
    fn clear_all_nonzero(&self);
}

#[derive(Default)]
struct TrackerState {
    fence: RevocationFence,
    /// Set by `quiesce_for_detach()` to reject new faults, host reads, commits, discards,
    /// reclaims, and `stage_map` while allowing `stage_unmap` and `revoke_all` to finish
    /// releasing arena mappings cleanly before teardown.
    detaching: bool,
    /// Host pages currently backed by a shared arena FD (`hp_idx = window_off / host_ps`).
    mapped_hps: HashMap<u64, PhysLocation>,
    /// Host pages holding private anonymous/COW bytes mapped to their monotonic insertion seq.
    private_hps: HashMap<u64, u64>,
    /// Bounded FIFO queue of `(hp_idx, seq)` entries for clean private-page reclaim.
    private_order: VecDeque<(u64, u64)>,
    next_private_seq: u64,
    /// Explicit per-host-page pin refcounts (pinned pages are never evicted by reclaim).
    pinned_hps: HashMap<u64, u32>,
    /// Host pages currently mid-reclaim (between clearing `state_table` and finishing
    /// `map_prot_none`) so concurrent `stage_map` or `pin_host_page` never races an active
    /// reclaim.
    reclaiming_hps: HashSet<u64>,
}

impl TrackerState {
    fn is_live_for_ops(&self) -> bool {
        self.fence.is_live() && !self.detaching
    }

    fn is_page_backed(&self, hp_idx: u64) -> bool {
        self.mapped_hps.contains_key(&hp_idx) || self.private_hps.contains_key(&hp_idx)
    }

    fn insert_private(&mut self, hp_idx: u64) {
        if self.private_hps.contains_key(&hp_idx) {
            return;
        }
        self.next_private_seq = self.next_private_seq.wrapping_add(1);
        let seq = self.next_private_seq;
        self.private_hps.insert(hp_idx, seq);
        self.private_order.push_back((hp_idx, seq));
        self.compact_private_order_if_needed();
    }

    fn remove_private(&mut self, hp_idx: u64) {
        if self.private_hps.remove(&hp_idx).is_some() {
            self.compact_private_order_if_needed();
        }
    }

    fn compact_private_order_if_needed(&mut self) {
        let limit = self.private_hps.len().saturating_mul(2).saturating_add(64);
        if self.private_order.len() > limit {
            self.private_order.retain(|&(hp, seq)| self.private_hps.get(&hp) == Some(&seq));
            self.private_order.shrink_to(self.private_order.len().saturating_mul(2).max(64));
        }
    }

    fn clear_all(&mut self) {
        self.mapped_hps.clear();
        self.private_hps.clear();
        self.private_order.clear();
        self.private_order.shrink_to(0);
        self.pinned_hps.clear();
        self.reclaiming_hps.clear();
    }
}

/// RAII stage pin keeping a host page exempt from private-page reclaim until dropped.
pub struct StagePinGuard<'a, P: PageOps, S: PageStateTable> {
    tracker: &'a DaxWindowTracker<P, S>,
    hp_idx: u64,
    stage_gen: StageGen,
}

impl<P: PageOps, S: PageStateTable> StagePinGuard<'_, P, S> {
    /// Host-page index pinned by this guard.
    pub fn hp_idx(&self) -> u64 {
        self.hp_idx
    }

    /// `stage_gen` observed when the pin was acquired.
    pub fn stage_gen(&self) -> StageGen {
        self.stage_gen
    }
}

impl<P: PageOps, S: PageStateTable> Drop for StagePinGuard<'_, P, S> {
    fn drop(&mut self) {
        self.tracker.unpin_host_page(self.hp_idx);
    }
}

/// Coalesces a sorted, deduplicated slice of host-page indices into contiguous `(start_off, len)`
/// byte ranges clamped to `window_len`.
fn coalesced_hp_ranges(hps: &[u64], host_ps: u64, window_len: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < hps.len() {
        let start_idx = hps[i];
        let mut end_idx = start_idx + 1;
        i += 1;
        while i < hps.len() && hps[i] == end_idx {
            end_idx += 1;
            i += 1;
        }
        let start = start_idx.saturating_mul(host_ps);
        let end = end_idx.saturating_mul(host_ps).min(window_len);
        if start < end {
            out.push((start, end - start));
        }
    }
    out
}

fn revoked_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "DAX window detached or revoked")
}

/// Unified DAX window revocation, stage-pinning, demand-fault publication, dirty-tracking handoff,
/// reclaim, and partial-discard state machine.
pub struct DaxWindowTracker<P: PageOps, S: PageStateTable> {
    page_ops: P,
    state_table: S,
    window_len: u64,
    disk_size: u64,
    host_ps: u64,
    guest_ps: u64,
    read_only: bool,
    private_hp_count: AtomicUsize,
    stage_lock: Mutex<TrackerState>,
    /// Innermost leaf lock synchronizing lock-free-path host readers (`try_read_mapped_host_page`)
    /// against `PROT_NONE` transitions (`revoke_all`, `reclaim_private_pages`,
    /// `discard_full_pages`, `quiesce_for_detach`).
    read_guard: RwLock<bool>,
}

impl<P: PageOps, S: PageStateTable> DaxWindowTracker<P, S> {
    /// Creates a new tracker for a DAX window of `window_len` bytes covering a disk of
    /// `disk_size` bytes (`disk_size <= window_len`, both multiples of `host_ps`, and `host_ps` a
    /// non-zero multiple of `state_table.guest_page_size()`).
    pub fn new(
        page_ops: P,
        state_table: S,
        window_len: u64,
        disk_size: u64,
        host_ps: u64,
        read_only: bool,
    ) -> io::Result<Self> {
        let guest_ps = state_table.guest_page_size();
        if guest_ps == 0
            || host_ps == 0
            || !host_ps.is_multiple_of(guest_ps)
            || window_len == 0
            || disk_size == 0
            || disk_size > window_len
            || !window_len.is_multiple_of(host_ps)
            || !disk_size.is_multiple_of(host_ps)
        {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(Self {
            page_ops,
            state_table,
            window_len,
            disk_size,
            host_ps,
            guest_ps,
            read_only,
            private_hp_count: AtomicUsize::new(0),
            stage_lock: Mutex::new(TrackerState::default()),
            read_guard: RwLock::new(true),
        })
    }

    pub fn page_ops(&self) -> &P {
        &self.page_ops
    }

    pub fn state_table(&self) -> &S {
        &self.state_table
    }

    pub fn window_len(&self) -> u64 {
        self.window_len
    }

    pub fn disk_size(&self) -> u64 {
        self.disk_size
    }

    pub fn host_ps(&self) -> u64 {
        self.host_ps
    }

    pub fn guest_ps(&self) -> u64 {
        self.guest_ps
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Current monotonic stage generation.
    pub fn stage_gen(&self) -> StageGen {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).fence.stage_gen()
    }

    /// Whether terminal revocation has completed.
    pub fn is_revoked(&self) -> bool {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).fence.is_revoked()
    }

    /// Approximate count of tracked private anonymous/COW host pages (lock-free read).
    pub fn private_hp_count(&self) -> usize {
        self.private_hp_count.load(Ordering::Acquire)
    }

    /// Number of host pages currently mapped from shared arena FDs.
    pub fn installed_arena_hps(&self) -> u64 {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).mapped_hps.len() as u64
    }

    /// Whether host page `hp_idx` is currently tracked as private anonymous/COW memory.
    pub fn is_private_hp(&self, hp_idx: u64) -> bool {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).private_hps.contains_key(&hp_idx)
    }

    /// Whether host page `hp_idx` is currently tracked as backed by a shared arena mapping.
    pub fn is_arena_mapped_hp(&self, hp_idx: u64) -> bool {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).mapped_hps.contains_key(&hp_idx)
    }

    /// Current length of the bounded FIFO reclaim queue (observability / bounded-churn check).
    pub fn private_order_len(&self) -> usize {
        self.stage_lock.lock().unwrap_or_else(|e| e.into_inner()).private_order.len()
    }

    /// Whether every guest sub-page in the host page starting at `disk_hp` has `state_table != 0`.
    pub fn is_host_page_mapped(&self, disk_hp: u64) -> bool {
        if !disk_hp.is_multiple_of(self.host_ps) || disk_hp >= self.disk_size {
            return false;
        }
        let sub_pages = self.host_ps / self.guest_ps;
        for i in 0..sub_pages {
            let off = disk_hp + i * self.guest_ps;
            if self.state_table.load(off).is_none_or(|v| v == 0) {
                return false;
            }
        }
        true
    }

    /// Whether every guest sub-page in the host page starting at `disk_hp` has `state_table == 0`
    /// (completely cold — no guest CPU or host reader can access it without faulting).
    fn is_host_page_all_cold(&self, disk_hp: u64) -> bool {
        if !disk_hp.is_multiple_of(self.host_ps) || disk_hp >= self.disk_size {
            return false;
        }
        let sub_pages = self.host_ps / self.guest_ps;
        for i in 0..sub_pages {
            let off = disk_hp + i * self.guest_ps;
            if self.state_table.load(off) != Some(0) {
                return false;
            }
        }
        true
    }

    /// Whether any guest sub-page in host page `hp_idx` is dirty in `state_table` (`== 2`) or
    /// retained in an uncommitted pending dirty set (`is_pending(disk_off)`).
    pub fn is_host_page_dirty(&self, hp_idx: u64, is_pending: impl Fn(u64) -> bool) -> bool {
        let hp = hp_idx.saturating_mul(self.host_ps);
        let sub_pages = self.host_ps / self.guest_ps;
        for i in 0..sub_pages {
            let off = hp + i * self.guest_ps;
            if is_pending(off) {
                return true;
            }
            if self.state_table.load(off) == Some(2) {
                return true;
            }
        }
        false
    }

    fn mark_host_page_state(&self, disk_hp: u64, state: u8) {
        let sub_pages = self.host_ps / self.guest_ps;
        for i in 0..sub_pages {
            self.state_table.store(disk_hp + i * self.guest_ps, state);
        }
    }

    /// Atomically transitions every clean (`1`) guest sub-page of `hp_idx` to cold (`0`). If any
    /// sub-page is dirty (`2`, e.g. from a concurrent guest `CAS(1 -> 2)`), rolls back any
    /// sub-pages already flipped `1 -> 0` and returns `false` so a dirty write is never clobbered.
    fn try_mark_host_page_cold(&self, hp_idx: u64) -> bool {
        let disk_hp = hp_idx.saturating_mul(self.host_ps);
        let sub_pages = self.host_ps / self.guest_ps;
        let mut flipped_mask: u64 = 0;
        let mut flipped_extra: Vec<u64> = Vec::new();
        for i in 0..sub_pages {
            let off = disk_hp + i * self.guest_ps;
            match self.state_table.compare_exchange(off, 1, 0) {
                Ok(_) => {
                    if i < 64 {
                        flipped_mask |= 1u64 << i;
                    } else {
                        flipped_extra.push(off);
                    }
                }
                Err(0) => {}
                // Any other state (2 = dirty) means a concurrent writer dirtied the sub-page;
                // roll back earlier 1 -> 0 flips and abort reclaim of this host page.
                Err(_cur) => {
                    for j in 0..i.min(64) {
                        if (flipped_mask & (1u64 << j)) != 0 {
                            // If CAS 0 -> 1 fails, a concurrent writer already moved it to dirty (2).
                            let _ = self.state_table.compare_exchange(
                                disk_hp + j * self.guest_ps,
                                0,
                                1,
                            );
                        }
                    }
                    for back_off in flipped_extra {
                        // If CAS 0 -> 1 fails, a concurrent writer already moved it to dirty (2).
                        let _ = self.state_table.compare_exchange(back_off, 0, 1);
                    }
                    return false;
                }
            }
        }
        true
    }

    fn sync_private_count(&self, st: &TrackerState) {
        self.private_hp_count.store(st.private_hps.len(), Ordering::Release);
    }

    fn check_aligned_range(&self, offset: u64, len: u64) -> io::Result<u64> {
        if !offset.is_multiple_of(self.host_ps) || !len.is_multiple_of(self.host_ps) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let end = offset
            .checked_add(len)
            .filter(|&e| e <= self.window_len)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        Ok(end)
    }

    /// Pins a currently mapped host page against private-page reclaim until the returned
    /// [`StagePinGuard`] drops. Fails if the window is revoked/detaching, the page is unmapped,
    /// or the page is mid-reclaim.
    pub fn pin_host_page(&self, hp_idx: u64) -> io::Result<StagePinGuard<'_, P, S>> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        if st.reclaiming_hps.contains(&hp_idx) || !st.is_page_backed(hp_idx) {
            return Err(io::Error::from_raw_os_error(libc::EAGAIN));
        }
        let count = st.pinned_hps.entry(hp_idx).or_insert(0);
        *count = count.checked_add(1).ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        let stage_gen = st.fence.stage_gen();
        drop(alive);
        drop(st);
        Ok(StagePinGuard { tracker: self, hp_idx, stage_gen })
    }

    fn unpin_host_page(&self, hp_idx: u64) {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = st.pinned_hps.get_mut(&hp_idx) {
            if *count <= 1 {
                st.pinned_hps.remove(&hp_idx);
            } else {
                *count -= 1;
            }
        }
    }

    /// Leaf callback for `STAGE_MAP`: maps non-private, non-reclaiming host pages in
    /// `[offset..offset + len)` to `phys` via [`PageOps::map_shared`].
    pub fn stage_map(&self, offset: u64, phys: PhysLocation, len: u64) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.stage_map_locked(&mut st, offset, phys, len)
    }

    fn stage_map_locked(
        &self,
        st: &mut TrackerState,
        offset: u64,
        phys: PhysLocation,
        len: u64,
    ) -> io::Result<()> {
        if !st.is_live_for_ops() || len == 0 {
            return Ok(());
        }
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !*alive {
            return Ok(());
        }
        self.check_aligned_range(offset, len)?;
        if !phys.offset.is_multiple_of(self.host_ps) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut cur = 0u64;
        let mut changed = false;
        while cur < len {
            let hp = offset + cur;
            let hp_idx = hp / self.host_ps;
            if st.private_hps.contains_key(&hp_idx) || st.reclaiming_hps.contains(&hp_idx) {
                cur += self.host_ps;
                continue;
            }
            let target = PhysLocation { arena: phys.arena, offset: phys.offset + cur };
            if st.mapped_hps.get(&hp_idx) == Some(&target) {
                cur += self.host_ps;
                continue;
            }
            self.page_ops.map_shared(hp, target, self.host_ps, self.read_only)?;
            st.mapped_hps.insert(hp_idx, target);
            changed = true;
            cur += self.host_ps;
        }
        if changed {
            st.fence.bump();
        }
        Ok(())
    }

    /// Leaf callback for `STAGE_UNMAP`: breaks COW in place on arena-mapped host pages in
    /// `[offset..offset + len)` via [`PageOps::force_cow_break`] so the daemon can safely recycle
    /// its arena slabs without ever exposing `PROT_NONE` to an active reader or guest.
    pub fn stage_unmap(&self, offset: u64, len: u64, private: Private) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.stage_unmap_locked(&mut st, offset, len, private)
    }

    fn stage_unmap_locked(
        &self,
        st: &mut TrackerState,
        offset: u64,
        len: u64,
        private: Private,
    ) -> io::Result<()> {
        if st.fence.is_revoked() || len == 0 {
            return Ok(());
        }
        let end = self.check_aligned_range(offset, len)?;
        let mut hp = offset;
        let mut changed = false;
        while hp < end {
            let hp_idx = hp / self.host_ps;
            if st.mapped_hps.contains_key(&hp_idx) {
                if self.is_host_page_all_cold(hp) {
                    // Completely cold page (`state_table == 0` on every sub-page): no guest CPU or
                    // host reader can access it without faulting. Drop it back to `PROT_NONE`
                    // without inserting into `private_hps` so a following `Anew::Map` in
                    // `STAGE_REMAP(Keep)` installs the replacement extent instead of freezing
                    // stale bytes as a private page.
                    let _alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
                    self.page_ops.map_prot_none(hp, self.host_ps)?;
                    st.mapped_hps.remove(&hp_idx);
                    st.remove_private(hp_idx);
                } else {
                    self.page_ops.force_cow_break(hp, self.host_ps, self.read_only)?;
                    st.mapped_hps.remove(&hp_idx);
                    if matches!(private, Private::Keep) {
                        st.insert_private(hp_idx);
                    } else {
                        st.remove_private(hp_idx);
                    }
                }
                changed = true;
            } else if matches!(private, Private::End) && st.private_hps.contains_key(&hp_idx) {
                st.remove_private(hp_idx);
                changed = true;
            }
            hp += self.host_ps;
        }
        if changed {
            st.fence.bump();
        }
        self.sync_private_count(st);
        Ok(())
    }

    /// Leaf callback for `STAGE_REMAP`: atomically applies `stage_unmap` followed by each
    /// `Anew::Map` under one `stage_lock` acquisition.
    pub fn stage_remap(
        &self,
        offset: u64,
        len: u64,
        private: Private,
        anew: &[Anew],
    ) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        if st.fence.is_revoked() {
            return Ok(());
        }
        self.stage_unmap_locked(&mut st, offset, len, private)?;
        for entry in anew {
            if let Anew::Map { offset, phys, len } = *entry {
                self.stage_map_locked(&mut st, offset, phys, len)?;
            }
        }
        Ok(())
    }

    /// Atomically breaks COW away from arena mappings for every arena-mapped host page in `hps`,
    /// moving live pages into `private_hps` (and dropping completely cold pages to `PROT_NONE`)
    /// without touching already-private pages or clobbering concurrent guest writes.
    ///
    /// Called while compacted extents are still pinned so their arena slabs are live and unpunched,
    /// ensuring subsequent `OpenCell::free` -> `STAGE_REMAP(Private::Keep, [Zeros])` leaves every
    /// live page intact in `private_hps` rather than replacing it with zeros.
    pub fn privatize_mapped_hps(&self, hps: &[u64]) -> io::Result<()> {
        if hps.is_empty() {
            return Ok(());
        }
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() {
            return Err(revoked_err());
        }
        let mut changed = false;
        for &hp_idx in hps {
            if !st.mapped_hps.contains_key(&hp_idx) {
                continue;
            }
            let hp = hp_idx.saturating_mul(self.host_ps);
            if hp >= self.window_len {
                continue;
            }
            if self.is_host_page_all_cold(hp) {
                let _alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
                self.page_ops.map_prot_none(hp, self.host_ps)?;
                st.mapped_hps.remove(&hp_idx);
                st.remove_private(hp_idx);
            } else {
                self.page_ops.force_cow_break(hp, self.host_ps, self.read_only)?;
                st.mapped_hps.remove(&hp_idx);
                st.insert_private(hp_idx);
            }
            changed = true;
        }
        if changed {
            st.fence.bump();
        }
        self.sync_private_count(&st);
        Ok(())
    }

    /// Quiesces and disables new host reads, demand faults, commits, discards, reclaims, and
    /// `stage_map` prior to detaching the window, while still letting `stage_unmap` and
    /// [`Self::revoke_all`] release remaining arena VMAs cleanly.
    pub fn quiesce_for_detach(&self) {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
        st.detaching = true;
        *alive = false;
        st.fence.bump();
    }

    /// Terminal revocation (`CustomStage::release` / `on_daemon_lost`): marks the fence revoked,
    /// disables `read_guard`, sweeps every non-zero `state_table` slot to `0` fail-closed, and
    /// replaces all coalesced arena-mapped host pages with `PROT_NONE` BEFORE returning.
    ///
    /// If [`PageOps::map_prot_none`] fails, returns `Err` so the caller can fail closed (abort)
    /// rather than confirming release while a live arena VMA remains.
    pub fn revoke_all(&self) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
        st.fence.revoke();
        st.detaching = true;
        *alive = false;
        self.state_table.clear_all_nonzero();
        let mut hps: Vec<u64> = st.mapped_hps.keys().copied().collect();
        hps.sort_unstable();
        for (start, len) in coalesced_hp_ranges(&hps, self.host_ps, self.window_len) {
            self.page_ops.map_prot_none(start, len)?;
        }
        drop(alive);
        st.clear_all();
        self.private_hp_count.store(0, Ordering::Release);
        Ok(())
    }

    /// Verifies the window is live and captures the current [`StageGen`] at the start of a demand
    /// fault (before any blocking IPC).
    pub fn begin_fault(&self) -> io::Result<StageGen> {
        let st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        Ok(st.fence.stage_gen())
    }

    /// Atomically installs anonymous zero pages covering `[disk_at..disk_at + len)`, records them
    /// as private, and publishes `state_table = 1` under `stage_lock` + `read_guard.read()`.
    pub fn install_anon_zero(&self, disk_at: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = self.check_aligned_range(disk_at, len)?;
        if end > self.disk_size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        self.page_ops.map_anon_zero(disk_at, len, self.read_only)?;
        let mut hp = disk_at;
        while hp < end {
            let hp_idx = hp / self.host_ps;
            st.reclaiming_hps.remove(&hp_idx);
            st.mapped_hps.remove(&hp_idx);
            st.insert_private(hp_idx);
            self.mark_host_page_state(hp, 1);
            hp += self.host_ps;
        }
        st.fence.bump();
        self.sync_private_count(&st);
        Ok(())
    }

    /// Atomically installs a single host page at `disk_hp` with `bytes` (`bytes.len() == host_ps`),
    /// records it as private, and publishes `state_table = 1` under `stage_lock` +
    /// `read_guard.read()`.
    pub fn install_read_copy(&self, disk_hp: u64, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() as u64 != self.host_ps {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let end = self.check_aligned_range(disk_hp, self.host_ps)?;
        if end > self.disk_size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        self.page_ops.map_read_copy(disk_hp, bytes, self.read_only)?;
        let hp_idx = disk_hp / self.host_ps;
        st.reclaiming_hps.remove(&hp_idx);
        st.mapped_hps.remove(&hp_idx);
        st.insert_private(hp_idx);
        self.mark_host_page_state(disk_hp, 1);
        st.fence.bump();
        self.sync_private_count(&st);
        Ok(())
    }

    /// Removes `private_hps` tracking over `ranges` before requesting `map_many_warm` so incoming
    /// `STAGE_MAP` messages are allowed to install shared arena mappings over cold/re-faulted
    /// host pages. Fails closed if the window is already revoked or detaching.
    pub fn clear_private_ranges(
        &self,
        ranges: impl IntoIterator<Item = (u64, u64)>,
    ) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() {
            return Err(revoked_err());
        }
        for (offset, len) in ranges {
            let mut hp = offset;
            let end = offset.saturating_add(len).min(self.window_len);
            while hp < end {
                st.remove_private(hp / self.host_ps);
                hp = hp.saturating_add(self.host_ps);
            }
        }
        self.sync_private_count(&st);
        Ok(())
    }

    /// Returns which of the `count_hp` host pages starting at `window_offset` are currently backed
    /// by a shared arena mapping (or COW-preserved private page after a concurrent
    /// `STAGE_UNMAP(Private::Keep)`). Fails closed if the window is revoked or detaching.
    pub fn backed_mask(&self, window_offset: u64, count_hp: usize) -> io::Result<Vec<bool>> {
        let st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        let base_hp = window_offset / self.host_ps;
        Ok((0..count_hp).map(|i| st.is_page_backed(base_hp + i as u64)).collect())
    }

    /// Atomically publishes `state_table = 1` under `stage_lock` + `read_guard.read()` for each of
    /// the `count_hp` host pages starting at `window_offset` that is currently backed (arena or
    /// COW-broken private) and returns the mask of published pages.
    ///
    /// Because publication holds `stage_lock`, it is strictly serialized with [`Self::revoke_all`]
    /// and can never republish `state_table = 1` over a `PROT_NONE` or revoked page (board 17073).
    pub fn publish_mapped_pages(
        &self,
        window_offset: u64,
        count_hp: usize,
    ) -> io::Result<Vec<bool>> {
        let len = (count_hp as u64)
            .checked_mul(self.host_ps)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let end = self.check_aligned_range(window_offset, len)?;
        if end > self.disk_size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        let base_hp = window_offset / self.host_ps;
        let mut published = vec![false; count_hp];
        for (i, slot) in published.iter_mut().enumerate() {
            let hp_idx = base_hp + i as u64;
            if st.is_page_backed(hp_idx) && !st.reclaiming_hps.contains(&hp_idx) {
                self.mark_host_page_state(window_offset + (i as u64) * self.host_ps, 1);
                *slot = true;
            }
        }
        drop(alive);
        drop(st);
        Ok(published)
    }

    /// Fast-path concurrent host read of `out.len()` bytes at `disk_off` (must lie within a single
    /// host page `hp = (disk_off / host_ps) * host_ps`).
    ///
    /// Returns `Ok(true)` if the host page was already mapped and `out` was filled under
    /// `read_guard.read()`, `Ok(false)` if the page is cold and the caller must drop locks and run
    /// a demand fault, or `Err` if the window is detached/revoked or `disk_off` is out of bounds.
    pub fn try_read_mapped_slice(&self, disk_off: u64, out: &mut [u8]) -> io::Result<bool> {
        if out.is_empty() {
            return Ok(true);
        }
        let end = disk_off
            .checked_add(out.len() as u64)
            .filter(|&e| e <= self.disk_size)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let hp = (disk_off / self.host_ps) * self.host_ps;
        if end > hp + self.host_ps {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !*alive {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        if self.is_host_page_mapped(hp) {
            self.page_ops.read_bytes(disk_off, out)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Checks that the window is live (neither revoked nor detaching).
    pub fn check_live(&self) -> io::Result<()> {
        let st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        Ok(())
    }

    /// Copies a dirty commit run `[off..off + buf.len())` into an owned buffer while holding
    /// `stage_lock` + `read_guard.read()`, verifying the window is live AND every covered host
    /// page is mapped before calling [`PageOps::read_bytes`] (board 17063).
    pub fn copy_commit_run(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return self.check_live();
        }
        let end = off
            .checked_add(buf.len() as u64)
            .filter(|&e| e <= self.disk_size)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        let first_hp = off / self.host_ps;
        let last_hp = (end - 1) / self.host_ps;
        for hp_idx in first_hp..=last_hp {
            if !st.is_page_backed(hp_idx) && !self.is_host_page_mapped(hp_idx * self.host_ps) {
                return Err(revoked_err());
            }
        }
        self.page_ops.read_bytes(off, buf)
    }

    /// Completes commit dirty-tracking handoff: verifies the window is STILL live (even for empty
    /// `disk_offs`, closing silent `fsync` confirmation after revocation swept `state_table` to
    /// zero) and marks every host page covering `disk_offs` as private.
    pub fn finish_commit_handoff(&self, disk_offs: &[u64]) -> io::Result<()> {
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        let mut prev_hp = u64::MAX;
        for &off in disk_offs {
            let hp_idx = off / self.host_ps;
            if hp_idx != prev_hp {
                // Only record `hp_idx` as private if it is still backed or mapped: a concurrent
                // reclaim or full-page discard may have transitioned it to PROT_NONE while disk
                // I/O ran outside `stage_lock` (caught by `DaxRevocation.tla`), while a page
                // COW-broken by `STAGE_UNMAP(Private::End)` remains mapped in `state_table` and
                // must be re-tracked as private for future reclaim.
                if st.is_page_backed(hp_idx) || self.is_host_page_mapped(hp_idx * self.host_ps) {
                    st.insert_private(hp_idx);
                }
                prev_hp = hp_idx;
            }
        }
        self.sync_private_count(&st);
        Ok(())
    }

    /// Discards full host pages `[full_start..full_end)`:
    /// 1. Under `stage_lock`, verifies live, clears `state_table` to `0`, and bumps `stage_gen`.
    /// 2. Outside locks, runs `quiesce()` and `unmap_client(full_start, len)`.
    /// 3. Under `stage_lock -> read_guard.write()`, re-clears `state_table`, drops `mapped_hps`
    ///    and `private_hps`, transitions the range to `PROT_NONE`, and bumps `stage_gen`.
    pub fn discard_full_pages<Q, U>(
        &self,
        full_start: u64,
        full_end: u64,
        mut quiesce: Q,
        mut unmap_client: U,
    ) -> io::Result<()>
    where
        Q: FnMut(),
        U: FnMut(u64, u64) -> io::Result<()>,
    {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        if full_start >= full_end {
            return Ok(());
        }
        let len = full_end - full_start;
        let end = self.check_aligned_range(full_start, len)?;
        if end > self.disk_size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        {
            let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !st.is_live_for_ops() {
                return Err(revoked_err());
            }
            for off in (full_start..full_end).step_by(self.guest_ps as usize) {
                if self.state_table.load(off).is_some_and(|v| v != 0) {
                    self.state_table.store(off, 0);
                }
            }
            st.fence.bump();
        }
        quiesce();
        unmap_client(full_start, len)?;
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        for off in (full_start..full_end).step_by(self.guest_ps as usize) {
            if self.state_table.load(off).is_some_and(|v| v != 0) {
                self.state_table.store(off, 0);
            }
        }
        self.page_ops.map_prot_none(full_start, len)?;
        let mut hp = full_start;
        while hp < full_end {
            let hp_idx = hp / self.host_ps;
            st.reclaiming_hps.remove(&hp_idx);
            st.mapped_hps.remove(&hp_idx);
            st.remove_private(hp_idx);
            hp += self.host_ps;
        }
        st.fence.bump();
        self.sync_private_count(&st);
        Ok(())
    }

    /// Discards a partial-host-page edge `[edge_start..edge_end)` (both `guest_ps`-aligned,
    /// lying inside a single host page): zeroes the sub-pages in place and republishes
    /// `state_table = 1` **atomically** under `stage_lock` + `read_guard.read()` (board 17073).
    ///
    /// Returns `Ok(true)` if the enclosing host page was mapped and zeroed, `Ok(false)` if it was
    /// cold (`PROT_NONE`), or `Err` if read-only, invalid, or revoked.
    pub fn discard_subpage_edge<Q>(
        &self,
        edge_start: u64,
        edge_end: u64,
        mut quiesce: Q,
    ) -> io::Result<bool>
    where
        Q: FnMut(),
    {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        if edge_start >= edge_end {
            return Ok(false);
        }
        if !edge_start.is_multiple_of(self.guest_ps)
            || !edge_end.is_multiple_of(self.guest_ps)
            || edge_end > self.disk_size
        {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let hp_idx = edge_start / self.host_ps;
        if (edge_end - 1) / self.host_ps != hp_idx {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let hp = hp_idx * self.host_ps;

        // Mark the discarded sub-pages cold (`0`) before `quiesce()` so no concurrent vCPU can
        // race `zero_subpage()` after `quiesce()` drains in-flight accesses.
        {
            let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
            let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
            if !st.is_live_for_ops() || !*alive {
                return Err(revoked_err());
            }
            if !self.is_host_page_mapped(hp) {
                return Ok(false);
            }
            for off in (edge_start..edge_end).step_by(self.guest_ps as usize) {
                if self.state_table.load(off).is_some_and(|v| v != 0) {
                    self.state_table.store(off, 0);
                }
            }
            st.fence.bump();
        }

        quiesce();

        // Atomically re-verify liveness + mapping presence, zero the discarded sub-pages (breaking
        // COW away from any arena mapping), record the page private, and store `state_table = 1`
        // while holding `stage_lock` + `read_guard.read()`.
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !st.is_live_for_ops() || !*alive {
            return Err(revoked_err());
        }
        let sub_pages = self.host_ps / self.guest_ps;
        let sibling_mapped = (0..sub_pages).any(|i| {
            let off = hp + i * self.guest_ps;
            (off < edge_start || off >= edge_end)
                && self.state_table.load(off).is_some_and(|v| v != 0)
        });
        if !st.is_page_backed(hp_idx) && !sibling_mapped {
            return Ok(false);
        }
        self.page_ops.zero_subpage(edge_start, edge_end)?;
        st.mapped_hps.remove(&hp_idx);
        st.insert_private(hp_idx);
        for off in (edge_start..edge_end).step_by(self.guest_ps as usize) {
            self.state_table.store(off, 1);
        }
        st.fence.bump();
        self.sync_private_count(&st);
        Ok(true)
    }

    /// Reclaims clean, unpinned private host pages down to `target_hps`, replacing them with
    /// `PROT_NONE` so physical RAM is released immediately (board 17007).
    ///
    /// Dirty pages (`state_table == 2` or `is_pending_dirty(off)`) and explicitly pinned pages
    /// ([`Self::pin_host_page`]) are never evicted. If `unmap_client` fails, un-evicted live pages
    /// are rolled back into the reclaim queue and their `state_table` entries restored cleanly.
    pub fn reclaim_private_pages<D, U, Q>(
        &self,
        target_hps: usize,
        is_pending_dirty: D,
        unmap_client: U,
        quiesce: Q,
    ) -> io::Result<usize>
    where
        D: Fn(u64) -> bool,
        U: FnMut(u64, u64) -> io::Result<()>,
        Q: FnMut(),
    {
        self.reclaim_private_pages_unmapping(
            target_hps,
            is_pending_dirty,
            |_| false,
            unmap_client,
            quiesce,
        )
    }

    /// Reclaims clean, unpinned private host pages down to `target_hps`, additionally unmapping
    /// any evicted page for which `is_client_mapped(hp_idx)` is true (even if a prior
    /// `STAGE_UNMAP(Private::Keep)` already removed `hp_idx` from `mapped_hps` while leaving the
    /// daemon's `Window` mapping intact).
    pub fn reclaim_private_pages_unmapping<D, M, U, Q>(
        &self,
        target_hps: usize,
        is_pending_dirty: D,
        is_client_mapped: M,
        mut unmap_client: U,
        mut quiesce: Q,
    ) -> io::Result<usize>
    where
        D: Fn(u64) -> bool,
        M: Fn(u64) -> bool,
        U: FnMut(u64, u64) -> io::Result<()>,
        Q: FnMut(),
    {
        let mut evict_entries: Vec<(u64, u64)> = Vec::new();
        let mut arena_unmap_hps: Vec<u64> = Vec::new();

        {
            let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !st.is_live_for_ops() || st.private_hps.len() <= target_hps {
                self.sync_private_count(&st);
                return Ok(0);
            }
            let scan_limit = st.private_order.len();
            let mut live_remaining = st.private_hps.len();
            for _ in 0..scan_limit {
                if live_remaining <= target_hps {
                    break;
                }
                let Some((hp_idx, seq)) = st.private_order.pop_front() else {
                    break;
                };
                if st.private_hps.get(&hp_idx) != Some(&seq) {
                    continue;
                }
                if st.pinned_hps.contains_key(&hp_idx)
                    || st.reclaiming_hps.contains(&hp_idx)
                    || self.is_host_page_dirty(hp_idx, &is_pending_dirty)
                    || !self.try_mark_host_page_cold(hp_idx)
                {
                    st.private_order.push_back((hp_idx, seq));
                    continue;
                }
                if st.mapped_hps.contains_key(&hp_idx) || is_client_mapped(hp_idx) {
                    arena_unmap_hps.push(hp_idx);
                }
                st.reclaiming_hps.insert(hp_idx);
                evict_entries.push((hp_idx, seq));
                live_remaining = live_remaining.saturating_sub(1);
            }
            st.compact_private_order_if_needed();
            if !evict_entries.is_empty() {
                st.fence.bump();
            }
        }

        if evict_entries.is_empty() {
            return Ok(0);
        }

        // Guard ensures `reclaiming_hps` is cleared even if `quiesce` or `unmap_client` unwinds.
        struct ReclaimGuard<'a, P: PageOps, S: PageStateTable> {
            tracker: &'a DaxWindowTracker<P, S>,
            entries: &'a [(u64, u64)],
            armed: bool,
        }
        impl<P: PageOps, S: PageStateTable> Drop for ReclaimGuard<'_, P, S> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let mut st = self.tracker.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
                let live = st.is_live_for_ops();
                for &(hp_idx, seq) in self.entries {
                    let was_reclaiming = st.reclaiming_hps.remove(&hp_idx);
                    if was_reclaiming && st.private_hps.get(&hp_idx) == Some(&seq) {
                        st.private_order.push_back((hp_idx, seq));
                        if live {
                            let disk_hp = hp_idx * self.tracker.host_ps;
                            let sub_pages = self.tracker.host_ps / self.tracker.guest_ps;
                            for i in 0..sub_pages {
                                let off = disk_hp + i * self.tracker.guest_ps;
                                if self.tracker.state_table.load(off) == Some(0) {
                                    self.tracker.state_table.store(off, 1);
                                }
                            }
                        }
                    }
                }
                st.compact_private_order_if_needed();
                self.tracker.sync_private_count(&st);
            }
        }
        let mut guard = ReclaimGuard { tracker: self, entries: &evict_entries, armed: true };

        quiesce();

        if !arena_unmap_hps.is_empty() {
            arena_unmap_hps.sort_unstable();
            arena_unmap_hps.dedup();
            for (start, len) in coalesced_hp_ranges(&arena_unmap_hps, self.host_ps, self.window_len)
            {
                unmap_client(start, len)?;
            }
        }

        // Strict lock order: `stage_lock` -> `read_guard.write()`.
        let mut st = self.stage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let alive = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
        guard.armed = false;
        let live = st.is_live_for_ops() && *alive;
        let mut final_evict_hps = Vec::with_capacity(evict_entries.len());
        for &(hp_idx, seq) in &evict_entries {
            if !st.reclaiming_hps.remove(&hp_idx) {
                continue;
            }
            if !live {
                continue;
            }
            if st.pinned_hps.contains_key(&hp_idx)
                || self.is_host_page_dirty(hp_idx, &is_pending_dirty)
            {
                if st.private_hps.get(&hp_idx) == Some(&seq) {
                    st.private_order.push_back((hp_idx, seq));
                    let disk_hp = hp_idx * self.host_ps;
                    let sub_pages = self.host_ps / self.guest_ps;
                    for i in 0..sub_pages {
                        let off = disk_hp + i * self.guest_ps;
                        if self.state_table.load(off) == Some(0) {
                            self.state_table.store(off, 1);
                        }
                    }
                }
                continue;
            }
            final_evict_hps.push(hp_idx);
        }
        st.compact_private_order_if_needed();
        if !live || final_evict_hps.is_empty() {
            self.sync_private_count(&st);
            return Ok(0);
        }
        final_evict_hps.sort_unstable();
        final_evict_hps.dedup();
        for &hp_idx in &final_evict_hps {
            st.remove_private(hp_idx);
            st.mapped_hps.remove(&hp_idx);
        }
        for (start, len) in coalesced_hp_ranges(&final_evict_hps, self.host_ps, self.window_len) {
            self.page_ops.map_prot_none(start, len)?;
        }
        st.fence.bump();
        self.sync_private_count(&st);
        Ok(final_evict_hps.len())
    }
}

/// Strict software page-table mock implementing [`PageOps`] for unit and Shuttle concurrency
/// tests.
///
/// Enforces hardware/OS page-table semantics in software and panics immediately on:
/// - Any read or write to a `PROT_NONE` page
/// - Any write (`zero_subpage` / `guest_write`) to a `PROT_READ` page
/// - Any read, write, COW break, or stale mapping referencing an arena slab that has been
///   recycled/revoked
#[cfg(any(test, feature = "testing"))]
pub mod software_pt {
    use super::*;
    use std::sync::Arc;

    #[cfg(feature = "shuttle")]
    use shuttle::sync::atomic::AtomicU8;
    #[cfg(not(feature = "shuttle"))]
    use std::sync::atomic::AtomicU8;

    /// OS protection state of a single host page in [`SoftwarePageTable`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PageProt {
        None,
        ReadOnly,
        ReadWrite,
    }

    /// Backing state of a single host page in [`SoftwarePageTable`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PageBacking {
        None,
        Arena(PhysLocation),
        Private,
    }

    #[derive(Clone, Debug)]
    struct PageSlot {
        prot: PageProt,
        backing: PageBacking,
        bytes: Vec<u8>,
    }

    struct PtInner {
        host_ps: u64,
        pages: Vec<PageSlot>,
        arena_data: HashMap<PhysLocation, Vec<u8>>,
        recycled_arenas: HashSet<PhysLocation>,
    }

    /// Shuttle-compatible software page table panicking on `PROT_NONE` reads, RO writes, or
    /// use-after-revocation of recycled arena slabs.
    #[derive(Clone)]
    pub struct SoftwarePageTable {
        inner: Arc<Mutex<PtInner>>,
    }

    impl SoftwarePageTable {
        pub fn new(num_host_pages: usize, host_ps: u64) -> Self {
            let pages = (0..num_host_pages)
                .map(|_| PageSlot {
                    prot: PageProt::None,
                    backing: PageBacking::None,
                    bytes: vec![0u8; host_ps as usize],
                })
                .collect();
            Self {
                inner: Arc::new(Mutex::new(PtInner {
                    host_ps,
                    pages,
                    arena_data: HashMap::new(),
                    recycled_arenas: HashSet::new(),
                })),
            }
        }

        /// Seeds a live arena slab page at `phys` with `bytes` (`bytes.len() == host_ps`).
        pub fn seed_arena(&self, phys: PhysLocation, bytes: Vec<u8>) {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(bytes.len() as u64, inner.host_ps);
            inner.recycled_arenas.remove(&phys);
            inner.arena_data.insert(phys, bytes);
        }

        /// Simulates the daemon recycling/reclaiming arena slab `phys` after `stage_unmap` or
        /// `revoke_all` has returned. Panics immediately if ANY host page in the window still
        /// holds a live `PageBacking::Arena(phys)` mapping.
        pub fn recycle_arena(&self, phys: PhysLocation) {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for (idx, slot) in inner.pages.iter().enumerate() {
                assert!(
                    slot.backing != PageBacking::Arena(phys),
                    "use-after-revocation: host page {idx} still maps arena {phys:?} during recycle"
                );
            }
            inner.recycled_arenas.insert(phys);
            inner.arena_data.remove(&phys);
        }

        /// Inspects `(prot, backing)` of host page `hp_idx`.
        pub fn page_state(&self, hp_idx: usize) -> (PageProt, PageBacking) {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let slot = &inner.pages[hp_idx];
            (slot.prot, slot.backing)
        }

        /// Simulates a guest store of `data` at `window_off` (within one host page), panicking on
        /// `PROT_NONE`, `PROT_READ`, or recycled-arena write, and automatically performing OS
        /// `MAP_PRIVATE` COW break away from an arena mapping.
        pub fn guest_write(&self, window_off: u64, data: &[u8]) {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            let hp_idx = (window_off / host_ps) as usize;
            let within = (window_off % host_ps) as usize;
            assert!(within + data.len() <= host_ps as usize, "guest_write crosses host page");
            let (prot, backing) = {
                let slot = &inner.pages[hp_idx];
                (slot.prot, slot.backing)
            };
            match prot {
                PageProt::None => panic!("SIGSEGV: write to PROT_NONE page at {window_off:#x}"),
                PageProt::ReadOnly => {
                    panic!("SIGSEGV: write to RO page at {window_off:#x}")
                }
                PageProt::ReadWrite => {}
            }
            if let PageBacking::Arena(phys) = backing {
                assert!(
                    !inner.recycled_arenas.contains(&phys),
                    "use-after-revocation: write COW on recycled arena {phys:?} at {window_off:#x}"
                );
                let src = inner
                    .arena_data
                    .get(&phys)
                    .unwrap_or_else(|| panic!("missing arena data for {phys:?}"))
                    .clone();
                let slot = &mut inner.pages[hp_idx];
                slot.bytes = src;
                slot.backing = PageBacking::Private;
            }
            inner.pages[hp_idx].bytes[within..within + data.len()].copy_from_slice(data);
        }
    }

    impl PageOps for SoftwarePageTable {
        fn map_shared(
            &self,
            window_off: u64,
            phys: PhysLocation,
            host_ps: u64,
            read_only: bool,
        ) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(host_ps, inner.host_ps);
            assert!(window_off.is_multiple_of(host_ps));
            assert!(
                !inner.recycled_arenas.contains(&phys),
                "use-after-revocation: map_shared on recycled arena {phys:?}"
            );
            assert!(inner.arena_data.contains_key(&phys), "map_shared on unseeded arena {phys:?}");
            let hp_idx = (window_off / host_ps) as usize;
            let slot = &mut inner.pages[hp_idx];
            slot.prot = if read_only { PageProt::ReadOnly } else { PageProt::ReadWrite };
            slot.backing = PageBacking::Arena(phys);
            Ok(())
        }

        fn map_anon_zero(&self, window_off: u64, len: u64, read_only: bool) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            assert!(window_off.is_multiple_of(host_ps) && len.is_multiple_of(host_ps));
            let prot = if read_only { PageProt::ReadOnly } else { PageProt::ReadWrite };
            for off in (window_off..window_off + len).step_by(host_ps as usize) {
                let hp_idx = (off / host_ps) as usize;
                let slot = &mut inner.pages[hp_idx];
                slot.prot = prot;
                slot.backing = PageBacking::Private;
                slot.bytes.fill(0);
            }
            Ok(())
        }

        fn map_read_copy(&self, window_off: u64, bytes: &[u8], read_only: bool) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            assert!(window_off.is_multiple_of(host_ps) && bytes.len() as u64 == host_ps);
            let hp_idx = (window_off / host_ps) as usize;
            let slot = &mut inner.pages[hp_idx];
            slot.prot = if read_only { PageProt::ReadOnly } else { PageProt::ReadWrite };
            slot.backing = PageBacking::Private;
            slot.bytes.copy_from_slice(bytes);
            Ok(())
        }

        fn map_prot_none(&self, window_off: u64, len: u64) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            assert!(window_off.is_multiple_of(host_ps) && len.is_multiple_of(host_ps));
            for off in (window_off..window_off + len).step_by(host_ps as usize) {
                let hp_idx = (off / host_ps) as usize;
                let slot = &mut inner.pages[hp_idx];
                slot.prot = PageProt::None;
                slot.backing = PageBacking::None;
                slot.bytes.fill(0);
            }
            Ok(())
        }

        fn force_cow_break(
            &self,
            window_off: u64,
            host_ps: u64,
            read_only: bool,
        ) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(host_ps, inner.host_ps);
            assert!(window_off.is_multiple_of(host_ps));
            let hp_idx = (window_off / host_ps) as usize;
            let (prot, backing) = {
                let slot = &inner.pages[hp_idx];
                (slot.prot, slot.backing)
            };
            assert!(
                prot != PageProt::None,
                "SIGSEGV: force_cow_break on PROT_NONE page at {window_off:#x}"
            );
            if let PageBacking::Arena(phys) = backing {
                assert!(
                    !inner.recycled_arenas.contains(&phys),
                    "use-after-revocation: force_cow_break on recycled arena {phys:?}"
                );
                let src = inner
                    .arena_data
                    .get(&phys)
                    .unwrap_or_else(|| panic!("missing arena data for {phys:?}"))
                    .clone();
                let slot = &mut inner.pages[hp_idx];
                slot.bytes = src;
                slot.backing = PageBacking::Private;
                slot.prot = if read_only { PageProt::ReadOnly } else { PageProt::ReadWrite };
            }
            Ok(())
        }

        fn zero_subpage(&self, edge_start: u64, edge_end: u64) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            let hp_idx = (edge_start / host_ps) as usize;
            assert_eq!((edge_end - 1) / host_ps, hp_idx as u64);
            let within_start = (edge_start % host_ps) as usize;
            let within_end = within_start + (edge_end - edge_start) as usize;
            let (prot, backing) = {
                let slot = &inner.pages[hp_idx];
                (slot.prot, slot.backing)
            };
            match prot {
                PageProt::None => {
                    panic!("SIGSEGV: zero_subpage on PROT_NONE page at {edge_start:#x}")
                }
                PageProt::ReadOnly => {
                    panic!("SIGSEGV: zero_subpage on RO page at {edge_start:#x}")
                }
                PageProt::ReadWrite => {}
            }
            if let PageBacking::Arena(phys) = backing {
                assert!(
                    !inner.recycled_arenas.contains(&phys),
                    "use-after-revocation: zero_subpage on recycled arena {phys:?}"
                );
                let src = inner
                    .arena_data
                    .get(&phys)
                    .unwrap_or_else(|| panic!("missing arena data for {phys:?}"))
                    .clone();
                let slot = &mut inner.pages[hp_idx];
                slot.bytes = src;
                slot.backing = PageBacking::Private;
            }
            inner.pages[hp_idx].bytes[within_start..within_end].fill(0);
            Ok(())
        }

        fn read_bytes(&self, window_off: u64, out: &mut [u8]) -> io::Result<()> {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let host_ps = inner.host_ps;
            let mut cur = window_off;
            let mut pos = 0usize;
            while pos < out.len() {
                let hp_idx = (cur / host_ps) as usize;
                let within = (cur % host_ps) as usize;
                let take = ((host_ps as usize) - within).min(out.len() - pos);
                let slot = &inner.pages[hp_idx];
                assert!(
                    slot.prot != PageProt::None,
                    "SIGSEGV: read_bytes hit PROT_NONE page at {cur:#x}"
                );
                match slot.backing {
                    PageBacking::None => {
                        panic!("SIGSEGV: read_bytes hit unbacked page at {cur:#x}")
                    }
                    PageBacking::Arena(phys) => {
                        assert!(
                            !inner.recycled_arenas.contains(&phys),
                            "use-after-revocation: read_bytes hit recycled arena {phys:?} at {cur:#x}"
                        );
                        let src = inner
                            .arena_data
                            .get(&phys)
                            .unwrap_or_else(|| panic!("missing arena data for {phys:?}"));
                        out[pos..pos + take].copy_from_slice(&src[within..within + take]);
                    }
                    PageBacking::Private => {
                        out[pos..pos + take].copy_from_slice(&slot.bytes[within..within + take]);
                    }
                }
                cur += take as u64;
                pos += take;
            }
            Ok(())
        }
    }

    /// Shuttle-compatible atomic [`PageStateTable`] for tests.
    #[derive(Clone)]
    pub struct AtomicStateTable {
        guest_ps: u64,
        slots: Arc<Vec<AtomicU8>>,
    }

    impl AtomicStateTable {
        pub fn new(disk_size: u64, guest_ps: u64) -> Self {
            let count = (disk_size / guest_ps) as usize;
            let slots = (0..count).map(|_| AtomicU8::new(0)).collect();
            Self { guest_ps, slots: Arc::new(slots) }
        }

        /// Rearms every dirty (`2`) slot to clean (`1`) and returns their disk byte offsets.
        pub fn drain_dirty(&self) -> Vec<u64> {
            let mut out = Vec::new();
            for (idx, slot) in self.slots.iter().enumerate() {
                if slot.compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    out.push(idx as u64 * self.guest_ps);
                }
            }
            out
        }

        pub fn all_zero(&self) -> bool {
            self.slots.iter().all(|s| s.load(Ordering::Acquire) == 0)
        }
    }

    impl PageStateTable for AtomicStateTable {
        fn guest_page_size(&self) -> u64 {
            self.guest_ps
        }

        fn load(&self, disk_off: u64) -> Option<u8> {
            let idx = (disk_off / self.guest_ps) as usize;
            self.slots.get(idx).map(|s| s.load(Ordering::Acquire))
        }

        fn store(&self, disk_off: u64, state: u8) {
            let idx = (disk_off / self.guest_ps) as usize;
            if let Some(slot) = self.slots.get(idx) {
                slot.store(state, Ordering::Release);
            }
        }

        fn compare_exchange(&self, disk_off: u64, current: u8, new: u8) -> Result<u8, u8> {
            let idx = (disk_off / self.guest_ps) as usize;
            let Some(slot) = self.slots.get(idx) else {
                return Err(u8::MAX);
            };
            slot.compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
        }

        fn clear_all_nonzero(&self) {
            for slot in self.slots.iter() {
                if slot.load(Ordering::Acquire) != 0 {
                    slot.store(0, Ordering::Release);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::software_pt::{AtomicStateTable, PageBacking, PageProt, SoftwarePageTable};
    use super::*;
    use crate::pages::ArenaId;

    #[test]
    #[should_panic(expected = "PROT_NONE")]
    fn software_page_table_panics_on_prot_none_read() {
        let pt = SoftwarePageTable::new(2, 4096);
        let mut buf = [0u8; 4096];
        let _ = pt.read_bytes(0, &mut buf);
    }

    #[test]
    #[should_panic(expected = "RO page")]
    fn software_page_table_panics_on_ro_write() {
        let pt = SoftwarePageTable::new(2, 4096);
        pt.map_anon_zero(0, 4096, true).unwrap();
        pt.guest_write(0, &[1u8; 16]);
    }

    #[test]
    #[should_panic(expected = "use-after-revocation")]
    fn software_page_table_panics_on_use_after_revocation() {
        let pt = SoftwarePageTable::new(2, 4096);
        let phys = PhysLocation { arena: ArenaId(0), offset: 0 };
        pt.seed_arena(phys, vec![0xaa; 4096]);
        pt.map_shared(0, phys, 4096, false).unwrap();
        pt.recycle_arena(phys);
    }

    #[test]
    fn tracker_revocation_fences_fault_discard_commit_and_pinning() {
        let host_ps = 16384u64;
        let guest_ps = 4096u64;
        let disk_size = 4 * host_ps;
        let pt = SoftwarePageTable::new(4, host_ps);
        let phys = PhysLocation { arena: ArenaId(0), offset: 0 };
        pt.seed_arena(phys, vec![0x55; host_ps as usize]);
        let table = AtomicStateTable::new(disk_size, guest_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
                .unwrap();

        let gen0 = tracker.begin_fault().unwrap();
        tracker.stage_map(0, phys, host_ps).unwrap();
        assert!(tracker.stage_gen() > gen0);
        assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![true]);

        // Pin hp 0 and install clean private hp 1; reclaim must skip pinned hp 0 and evict hp 1.
        tracker.install_anon_zero(host_ps, host_ps).unwrap();
        let pin = tracker.pin_host_page(0).unwrap();
        let evicted = tracker.reclaim_private_pages(0, |_| false, |_, _| Ok(()), || {}).unwrap();
        assert_eq!(evicted, 1);
        assert_eq!(pt.page_state(1), (PageProt::None, PageBacking::None));
        assert_eq!(pt.page_state(0), (PageProt::ReadWrite, PageBacking::Arena(phys)));
        drop(pin);

        // Partial-host-page discard zeroes subpage 1 while preserving subpages 0, 2, 3 and COW-breaking.
        assert!(tracker.discard_subpage_edge(guest_ps, 2 * guest_ps, || {}).unwrap());
        assert_eq!(pt.page_state(0), (PageProt::ReadWrite, PageBacking::Private));
        pt.recycle_arena(phys);
        let mut buf = vec![0u8; host_ps as usize];
        tracker.copy_commit_run(0, &mut buf).unwrap();
        assert!(buf[..guest_ps as usize].iter().all(|&b| b == 0x55));
        assert!(buf[guest_ps as usize..2 * guest_ps as usize].iter().all(|&b| b == 0));
        assert!(buf[2 * guest_ps as usize..].iter().all(|&b| b == 0x55));

        // Revoke fails closed on empty commit, fault publication, and partial discard.
        tracker.revoke_all().unwrap();
        assert!(tracker.is_revoked());
        assert!(table.all_zero());
        assert!(tracker.finish_commit_handoff(&[]).is_err());
        assert!(tracker.publish_mapped_pages(0, 1).is_err());
        assert!(tracker.discard_subpage_edge(0, guest_ps, || {}).is_err());
        assert!(table.all_zero());
    }

    /// Regression test for the bug caught by `DaxRevocation.tla`: if a host page is reclaimed or
    /// discarded to `PROT_NONE` while commit I/O is in flight outside `stage_lock`,
    /// `finish_commit_handoff` must NOT re-insert the unmapped page into `private_hps`, or a
    /// subsequent `publish_mapped_pages` would publish `state_table = 1` over `PROT_NONE` and
    /// fault readers (`SIGSEGV`).
    #[test]
    fn finish_commit_handoff_never_resurrects_reclaimed_or_discarded_prot_none_page() {
        let host_ps = 8192u64;
        let guest_ps = 4096u64;
        let disk_size = host_ps;
        let pt = SoftwarePageTable::new(1, host_ps);
        let table = AtomicStateTable::new(disk_size, guest_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
                .unwrap();

        tracker.install_anon_zero(0, host_ps).unwrap();
        pt.guest_write(0, &vec![0x77; guest_ps as usize]);
        table.store(0, 2);

        // Drain dirty and copy into owned buffer, then release locks for disk I/O.
        let dirty = table.drain_dirty();
        assert_eq!(dirty, vec![0]);
        let mut copy = vec![0u8; guest_ps as usize];
        tracker.copy_commit_run(0, &mut copy).unwrap();

        // While disk I/O is in flight, reclaim evicts clean hp 0 to PROT_NONE.
        let evicted = tracker.reclaim_private_pages(0, |_| false, |_, _| Ok(()), || {}).unwrap();
        assert_eq!(evicted, 1);
        assert_eq!(pt.page_state(0), (PageProt::None, PageBacking::None));

        // Now commit finishes and calls finish_commit_handoff: hp 0 must remain unbacked!
        tracker.finish_commit_handoff(&dirty).unwrap();
        assert!(
            !tracker.is_private_hp(0),
            "finish_commit_handoff resurrected PROT_NONE page into private_hps"
        );
        // Subsequent publish_mapped_pages must NOT publish PROT_NONE as mapped, and readers must
        // never SIGSEGV on SoftwarePageTable.
        assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![false]);
        let mut buf = [0u8; 16];
        assert_eq!(tracker.try_read_mapped_slice(0, &mut buf).unwrap(), false);
    }

    /// Regression test for `STAGE_UNMAP(Private::End)` followed by dirty commit or partial-host-page
    /// discard: `stage_unmap(Private::End)` breaks COW in place (keeping the page mapped in RAM and
    /// `state_table` non-zero) while dropping `mapped_hps`/`private_hps` so a future `STAGE_MAP`
    /// may replace it. Until unmapped to `PROT_NONE`, both `copy_commit_run` and
    /// `discard_subpage_edge` must continue to operate on the live mapped page rather than failing
    /// commits or silently skipping sub-page zeroing.
    #[test]
    fn stage_unmap_private_end_keeps_mapped_page_committable_and_discardable() {
        let host_ps = 16384u64;
        let guest_ps = 4096u64;
        let disk_size = host_ps;
        let pt = SoftwarePageTable::new(1, host_ps);
        let phys = PhysLocation { arena: ArenaId(0), offset: 0 };
        pt.seed_arena(phys, vec![0x66; host_ps as usize]);
        let table = AtomicStateTable::new(disk_size, guest_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
                .unwrap();

        tracker.stage_map(0, phys, host_ps).unwrap();
        assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![true]);

        // Guest writes dirty bytes to subpage 0, then daemon delivers STAGE_UNMAP(Private::End)
        // and immediately recycles the arena slab.
        pt.guest_write(0, &vec![0x99; guest_ps as usize]);
        table.store(0, 2);
        tracker.stage_unmap(0, host_ps, Private::End).unwrap();
        pt.recycle_arena(phys);

        // Commit capture MUST succeed on the still-mapped COW page (no spurious BrokenPipe).
        let mut copy = vec![0u8; guest_ps as usize];
        tracker.copy_commit_run(0, &mut copy).unwrap();
        assert!(copy.iter().all(|&b| b == 0x99));

        // Partial-host-page discard of subpage 1 MUST zero subpage 1 (not silently skip!).
        assert!(tracker.discard_subpage_edge(guest_ps, 2 * guest_ps, || {}).unwrap());
        let mut s1 = vec![0xffu8; guest_ps as usize];
        assert!(tracker.try_read_mapped_slice(guest_ps, &mut s1).unwrap());
        assert!(s1.iter().all(|&b| b == 0), "subpage 1 was not zeroed after Private::End");
    }

    /// Regression test: `reclaim_private_pages` transitions clean sub-pages `1 -> 0` with an
    /// atomic CAS rather than an unconditional `store(0)`, so a concurrent guest `CAS(1 -> 2)` on
    /// any sub-page aborts eviction and rolls back sibling sub-pages to `1` without losing data.
    #[test]
    fn reclaim_atomic_cas_rolls_back_when_subpage_dirtied() {
        let host_ps = 8192u64;
        let guest_ps = 4096u64;
        let disk_size = host_ps;
        let pt = SoftwarePageTable::new(1, host_ps);
        let table = AtomicStateTable::new(disk_size, guest_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
                .unwrap();

        tracker.install_anon_zero(0, host_ps).unwrap();
        assert_eq!(table.load(0), Some(1));
        assert_eq!(table.load(guest_ps), Some(1));

        // Subpage 1 is concurrently dirtied (`2`): `try_mark_host_page_cold` must fail and roll
        // subpage 0 back to `1` rather than leaving it `0` or clobbering subpage 1.
        table.store(guest_ps, 2);
        assert!(!tracker.try_mark_host_page_cold(0));
        assert_eq!(table.load(0), Some(1));
        assert_eq!(table.load(guest_ps), Some(2));
        assert_eq!(tracker.reclaim_private_pages(0, |_| false, |_, _| Ok(()), || {}).unwrap(), 0);
        assert_eq!(table.load(0), Some(1));
        assert_eq!(table.load(guest_ps), Some(2));
    }

    #[test]
    fn stage_remap_keep_on_cold_page_installs_new_mapping() {
        let host_ps = 4096u64;
        let pt = SoftwarePageTable::new(1, host_ps);
        let old_phys = PhysLocation { arena: ArenaId(1), offset: 0 };
        let new_phys = PhysLocation { arena: ArenaId(1), offset: host_ps };
        pt.seed_arena(old_phys, vec![0x00; host_ps as usize]);
        pt.seed_arena(new_phys, vec![0x5a; host_ps as usize]);
        let table = AtomicStateTable::new(host_ps, host_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), host_ps, host_ps, host_ps, false)
                .unwrap();

        // Cold page (`state_table == 0`) mapped to stale `old_phys`, then replaced via
        // `STAGE_REMAP(Keep, [Anew::Map { new_phys }])`. Must drop `old_phys` without freezing it
        // as private and install `new_phys`.
        tracker.stage_map(0, old_phys, host_ps).unwrap();
        assert_eq!(table.load(0), Some(0));
        tracker
            .stage_remap(
                0,
                host_ps,
                Private::Keep,
                &[Anew::Map { offset: 0, phys: new_phys, len: host_ps }],
            )
            .unwrap();
        pt.recycle_arena(old_phys);
        assert!(!tracker.is_private_hp(0));
        assert!(tracker.is_arena_mapped_hp(0));
        assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![true]);
        let mut out = vec![0u8; host_ps as usize];
        assert!(tracker.try_read_mapped_slice(0, &mut out).unwrap());
        assert!(out.iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn reclaim_unmaps_client_tracked_page_after_stage_unmap_keep() {
        let host_ps = 4096u64;
        let pt = SoftwarePageTable::new(1, host_ps);
        let phys = PhysLocation { arena: ArenaId(1), offset: 0 };
        pt.seed_arena(phys, vec![0x77; host_ps as usize]);
        let table = AtomicStateTable::new(host_ps, host_ps);
        let tracker =
            DaxWindowTracker::new(pt.clone(), table.clone(), host_ps, host_ps, host_ps, false)
                .unwrap();

        tracker.stage_map(0, phys, host_ps).unwrap();
        assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![true]);
        // Daemon evicts the slab via STAGE_UNMAP(Keep): page leaves `mapped_hps` and enters
        // `private_hps`, while the daemon's `Window` still tracks the extent mapping.
        tracker.stage_unmap(0, host_ps, Private::Keep).unwrap();
        assert!(!tracker.is_arena_mapped_hp(0));
        assert!(tracker.is_private_hp(0));

        let mut unmapped = Vec::new();
        let evicted = tracker
            .reclaim_private_pages_unmapping(
                0,
                |_| false,
                |hp_idx| hp_idx == 0,
                |s, l| {
                    unmapped.push((s, l));
                    Ok(())
                },
                || {},
            )
            .unwrap();
        assert_eq!(evicted, 1);
        assert_eq!(unmapped, vec![(0, host_ps)]);
    }
}
