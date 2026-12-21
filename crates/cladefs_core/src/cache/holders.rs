// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cells that can supply an extent and holds across a swap.

use super::*;

/// The cells a cached extent's pages are read from (TASK-79.7): each that asked for it, as forks
/// of a base share it, held weakly, so that the cache keeps none open, nor its files and disk
/// space, once it closes. A page-in reads through the first open still that holds the extent, or
/// keeps it, freed, for its uploader: a cell that frees an extent its siblings map, or closes,
/// leaves them reading it through theirs. Each holds the same data by its ID, which its cell
/// writes once (TASK-79.6).
/// Upper bound on distinct closed-cell [`Holder`] entries retained per cached extent so shared
/// extents accessed by many short-lived forks cannot grow metadata unboundedly (review 288
/// finding 1657). Once exceeded, `closed_overflow` triggers conservative eviction on any
/// subsequent `forget` once no live holders remain.
pub(super) const MAX_CLOSED_HOLDERS: usize = 64;

#[derive(Default)]
pub(super) struct HoldersState {
    pub(super) list: Vec<Holder>,
    pub(super) closed_overflow: bool,
}

pub(super) struct Holders(
    pub(super) SharedLock<Mutex<HoldersState>>,
    /// Monotonic generation bumped under the lock whenever a live holder is added or adopted, so a
    /// `NoExtent` page-in can detect a sibling holder registering concurrently and retry instead
    /// of poisoning waiters with `ENOENT` (board 19043).
    AtomicU64,
);

impl Default for Holders {
    fn default() -> Self {
        Self(SharedLock::new("cached extent holders", Mutex::default()), AtomicU64::new(0))
    }
}

/// A cell a cached extent's pages are read from, and its object storage, which holds them if the
/// cell holds them without their data.
/// What holds an extent in [`ExtentCache`]: either an open local cell or a pure in-memory
/// read-only bucket snapshot (board 16957).
#[derive(Clone)]
pub(crate) enum ExtentHolder {
    Local(Arc<LocalCell<HostDir>>),
    Snapshot(Arc<crate::read_only::BucketSnapshot>),
}

impl ExtentHolder {
    pub(super) fn cell_id(&self) -> crate::CellId {
        match self {
            Self::Local(local) => local.description().cell,
            Self::Snapshot(snap) => snap.cell_id(),
        }
    }

    pub(super) fn downgrade(&self) -> WeakHolder {
        match self {
            Self::Local(local) => WeakHolder::Local(Arc::downgrade(local)),
            Self::Snapshot(snap) => WeakHolder::Snapshot(Arc::downgrade(snap)),
        }
    }

    pub(super) fn ptr_key(&self) -> (u8, usize) {
        match self {
            Self::Local(local) => (1, Arc::as_ptr(local) as usize),
            Self::Snapshot(snap) => (2, Arc::as_ptr(snap) as usize),
        }
    }

    pub(super) fn place(&self, extent: ExtentId) -> anyhow::Result<Option<local_cell::Place>> {
        match self {
            Self::Local(local) => local.place(extent),
            Self::Snapshot(snap) => snap.place(extent),
        }
    }

    pub(super) fn has_extent(&self, extent: ExtentId) -> bool {
        match self {
            Self::Local(local) => local.extent(extent).is_ok_and(|held| held.is_some()),
            Self::Snapshot(snap) => snap.has_extent(extent),
        }
    }

    pub(super) fn read_local(
        &self,
        id: ExtentId,
        offset: u64,
        buf: &mut [u8],
    ) -> anyhow::Result<()> {
        match self {
            Self::Local(local) => read_local(local, id, offset, buf),
            Self::Snapshot(snap) => snap.read_local(id, offset, buf),
        }
    }
}

#[derive(Clone)]
pub(super) enum WeakHolder {
    None,
    Local(Weak<LocalCell<HostDir>>),
    Snapshot(Weak<crate::read_only::BucketSnapshot>),
}

impl WeakHolder {
    pub(super) fn strong_count(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Local(w) => w.strong_count(),
            Self::Snapshot(w) => w.strong_count(),
        }
    }

    pub(super) fn upgrade(&self) -> Option<ExtentHolder> {
        match self {
            Self::None => None,
            Self::Local(w) => w.upgrade().map(ExtentHolder::Local),
            Self::Snapshot(w) => w.upgrade().map(ExtentHolder::Snapshot),
        }
    }

    pub(super) fn ptr_key(&self) -> (u8, usize) {
        match self {
            Self::None => (0, 0),
            Self::Local(w) => (1, w.as_ptr() as usize),
            Self::Snapshot(w) => (2, w.as_ptr() as usize),
        }
    }

    pub(super) fn matches_local(&self, local: &Arc<LocalCell<HostDir>>) -> bool {
        matches!(self, Self::Local(w) if std::ptr::eq(w.as_ptr(), Arc::as_ptr(local)))
    }
}

#[derive(Clone)]
pub(super) struct Holder {
    /// Its cell ID, kept so `Holders::forget` still identifies and evicts extents cached by a
    /// store that has since closed (TASK-601, board 2598, board 2704).
    pub(super) cell: crate::CellId,
    pub(super) local: WeakHolder,
    pub(super) fetcher: Option<Weak<crate::bucket::HostFetcher>>,
    /// Live hold registered while a handler temporarily closes its `LocalCell` during a live
    /// promotion swap so an unrelated cell's `forget` cannot revoke an extent still placed by this
    /// cell, while a `forget` matching `cell` still removes and revokes it (review 300 #1751).
    pub(super) swap_hold: Option<Weak<()>>,
}

impl Holder {
    pub(super) fn is_open(&self) -> bool {
        self.local.strong_count() > 0
            || self.swap_hold.as_ref().is_some_and(|hold| hold.strong_count() > 0)
    }
}

/// Active hold keeping a paused handler's cell registered as an open holder on its placed
/// [`CachedExtent`]s across a live promotion swap ([`ExtentCache::hold_for_swap`], review 300
/// finding 1751).
pub struct SwapHold {
    pub(super) token: Option<Arc<()>>,
    pub(super) holders: Vec<Weak<Holders>>,
}

impl Drop for SwapHold {
    fn drop(&mut self) {
        drop(self.token.take());
        for holders in &self.holders {
            if let Some(holders) = holders.upgrade() {
                holders.drop_dead_swap_holds();
            }
        }
    }
}

/// A [`Holder`] open still.
pub(super) type OpenHolder = (ExtentHolder, Option<Arc<crate::bucket::HostFetcher>>);

impl Holders {
    /// Adds `source`, reading through `fetcher`, unless it is there, letting go of closed entries
    /// for the same cell while preserving up to [`MAX_CLOSED_HOLDERS`] closed holders of other
    /// cells so later shreds still find and revoke this cached extent (board 15155, review 288
    /// finding 1657).
    pub(super) fn add(
        &self,
        source: &ExtentHolder,
        fetcher: Option<&Arc<crate::bucket::HostFetcher>>,
    ) {
        let cell = source.cell_id();
        let source_key = source.ptr_key();
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| {
            if holder.swap_hold.is_some() {
                // Keep all live swap holds (including for `cell` itself: `handle_swap` acquires a
                // `SwapHold` before closing its `LocalCell`, so a concurrent `add` must not wipe
                // the live token before `LocalCell` drops; hotbed review 409 #2502).
                holder.is_open()
            } else {
                holder.is_open() || holder.cell != cell
            }
        });
        let closed = state.list.iter().filter(|h| !h.is_open()).count();
        if closed > MAX_CLOSED_HOLDERS {
            let mut to_drop = closed - MAX_CLOSED_HOLDERS;
            state.list.retain(|holder| {
                if to_drop > 0 && !holder.is_open() {
                    to_drop -= 1;
                    return false;
                }
                true
            });
            state.closed_overflow = true;
        }
        if !state.list.iter().any(|holder| holder.local.ptr_key() == source_key) {
            let (local, fetcher) = (source.downgrade(), fetcher.map(Arc::downgrade));
            state.list.push(Holder { cell, local, fetcher, swap_hold: None });
            self.1.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn add_swap_hold(&self, cell: crate::CellId, token: &Arc<()>) {
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| holder.swap_hold.is_none() || holder.is_open());
        state.list.push(Holder {
            cell,
            local: WeakHolder::None,
            fetcher: None,
            swap_hold: Some(Arc::downgrade(token)),
        });
    }

    pub(super) fn drop_dead_swap_holds(&self) {
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| holder.swap_hold.is_none() || holder.is_open());
    }

    /// Adopts all open holders, active swap holds, closed-holder history, and `closed_overflow`
    /// from `others` in O(|self| + sum(|other|)) time using hash indexes while preserving read
    /// order, distinct live swap tokens (even alongside a live `LocalCell` for the same cell), and
    /// bounded closed-holder history (hotbed review 408 #2497, review 409 #2502, review 410 #2518).
    pub(super) fn adopt_all(&self, others: &[&Holders]) {
        let mut incoming_lists = Vec::with_capacity(others.len());
        let mut incoming_overflow = false;
        let mut incoming_count = 0usize;
        for other in others {
            let state = other.0.with(Mutex::lock);
            incoming_overflow |= state.closed_overflow;
            incoming_count += state.list.len();
            incoming_lists.push(state.list.clone());
        }
        let mut state = self.0.with(Mutex::lock);
        state.closed_overflow |= incoming_overflow;
        let total = state.list.len() + incoming_count;
        // Classify each holder once (single `strong_count()` read) so a cell closing mid-adoption
        // cannot be skipped from both `merged` and `closed_buf` (hotbed review 414 #2553).
        let mut retained_live_local_cells: HashSet<crate::CellId> = HashSet::new();
        let mut seen_locals: HashSet<(u8, usize)> = HashSet::new();
        let mut seen_swaps: HashSet<(crate::CellId, usize)> = HashSet::new();
        let mut seen_closed_cells: HashSet<crate::CellId> = HashSet::new();
        let mut merged: Vec<Holder> = Vec::with_capacity(total);
        let mut closed_buf: Vec<Holder> = Vec::new();
        let existing = std::mem::take(&mut state.list);
        let existing_len = existing.len();
        let mut adopted_new_live = false;
        for (idx, holder) in
            existing.into_iter().chain(incoming_lists.into_iter().flatten()).enumerate()
        {
            if let Some(swap) = &holder.swap_hold {
                if swap.strong_count() == 0 {
                    continue;
                }
                if seen_swaps.insert((holder.cell, swap.as_ptr() as usize)) {
                    merged.push(holder);
                }
            } else if holder.local.strong_count() > 0 {
                retained_live_local_cells.insert(holder.cell);
                if seen_locals.insert(holder.local.ptr_key()) {
                    if idx >= existing_len {
                        adopted_new_live = true;
                    }
                    merged.push(holder);
                }
            } else if seen_closed_cells.insert(holder.cell) {
                closed_buf.push(holder);
            }
        }
        closed_buf.retain(|holder| !retained_live_local_cells.contains(&holder.cell));
        if closed_buf.len() > MAX_CLOSED_HOLDERS {
            let skip = closed_buf.len() - MAX_CLOSED_HOLDERS;
            merged.extend(closed_buf.into_iter().skip(skip));
            state.closed_overflow = true;
        } else {
            merged.extend(closed_buf);
        }
        if adopted_new_live {
            self.1.fetch_add(1, Ordering::Release);
        }
        state.list = merged;
    }

    /// Current monotonic generation of live holder registrations (board 19043).
    pub(super) fn generation(&self) -> u64 {
        self.1.load(Ordering::Acquire)
    }

    /// Those open still, in the order they asked, with their object storage.
    pub(super) fn open(&self) -> Vec<OpenHolder> {
        let state = self.0.with(Mutex::lock);
        (state.list.iter())
            .filter_map(|holder| {
                Some((holder.local.upgrade()?, holder.fetcher.as_ref().and_then(Weak::upgrade)))
            })
            .collect()
    }

    /// cladefs: lets go of those whose cells `scope` says are of it, open or closed: no page-in
    /// reads through them again, and closed stores' cached extents are still evicted on forget
    /// (TASK-411.7, TASK-601, board 2598, board 2704). Closed holders outside `scope` are kept so
    /// an unrelated forget never hides another cell's cached plaintext from a subsequent shred
    /// (board 15155). If the closed-holder history previously overflowed [`MAX_CLOSED_HOLDERS`] and
    /// no open holder remains, conservatively reports a match so the idle extent is evicted
    /// (review 288 finding 1657). Returns whether it let go of one of `scope`.
    pub(super) fn forget(&self, scope: &dyn Fn(crate::CellId) -> bool) -> bool {
        let mut forgot = false;
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| {
            // Drop dead swap holds before matching `scope` so an expired adopted swap hold never
            // acts as a closed holder (hotbed review 408 #2497).
            if holder.swap_hold.is_some() && !holder.is_open() {
                return false;
            }
            if scope(holder.cell) {
                forgot = true;
                return false;
            }
            true
        });
        if !forgot && state.closed_overflow && !state.list.iter().any(Holder::is_open) {
            state.closed_overflow = false;
            forgot = true;
        }
        forgot
    }

    /// Returns `true` and clears `closed_overflow` if this extent previously overflowed
    /// [`MAX_CLOSED_HOLDERS`] and has no remaining open holders (review 290 finding 1667).
    pub(super) fn take_idle_overflow(&self) -> bool {
        let mut state = self.0.with(Mutex::lock);
        if state.closed_overflow && !state.list.iter().any(Holder::is_open) {
            state.closed_overflow = false;
            return true;
        }
        false
    }

    /// Whether `cell` is the sole holder of this extent (no other cell open or closed, no live
    /// promotion `SwapHold`, and no live `LocalCell` other than `closing_local`), so evicting the
    /// extent on ephemeral close or cell deletion cannot affect any other cell or active promotion
    /// swap (board 15816).
    pub(super) fn sole_closing_or_closed_holder(
        &self,
        cell: crate::CellId,
        closing_local: Option<&Arc<LocalCell<HostDir>>>,
    ) -> bool {
        let state = self.0.with(Mutex::lock);
        if state.closed_overflow {
            return false;
        }
        let mut matched = false;
        for holder in &state.list {
            if let Some(swap) = &holder.swap_hold {
                if swap.strong_count() > 0 {
                    return false;
                }
                continue;
            }
            if holder.cell != cell {
                return false;
            }
            if holder.local.strong_count() > 0 {
                let is_closing =
                    closing_local.is_some_and(|local| holder.local.matches_local(local));
                if !is_closing {
                    return false;
                }
            }
            matched = true;
        }
        matched
    }

    /// Whether one is open still.
    pub(super) fn any_open(&self) -> bool {
        self.0.with(Mutex::lock).list.iter().any(Holder::is_open)
    }

    /// Whether one open still, but `local`, holds `extent` (including another cell paused under a
    /// live promotion [`SwapHold`], review 303 finding 1774).
    pub(super) fn another_holds(&self, local: &Arc<LocalCell<HostDir>>, extent: ExtentId) -> bool {
        let cell = local.description().cell;
        let local_key = (1u8, Arc::as_ptr(local) as usize);
        let has_other_swap_hold = self.0.with(Mutex::lock).list.iter().any(|holder| {
            holder.cell != cell
                && holder.swap_hold.as_ref().is_some_and(|hold| hold.strong_count() > 0)
        });
        has_other_swap_hold
            || (self.open().into_iter())
                .filter(|(holder, _)| holder.ptr_key() != local_key)
                .any(|(holder, _)| holder.has_extent(extent))
    }
}
