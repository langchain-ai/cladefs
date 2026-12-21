// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Preparing a DAX window and mapping and unmapping extents.

use super::*;

/// A mapping of an open cell's DAX window, as a snapshot of its VM records it, to map it again
/// where the VM is restored ([`OpenCell::window_mappings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowMapping {
    /// Where in the window it is.
    pub window_offset: u64,
    /// How many bytes it maps.
    pub len: u64,
    /// What it maps.
    pub contents: MappingContents,
}

/// What a [`WindowMapping`] maps, read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingContents {
    /// A sealed extent's bytes.
    Extent {
        /// The extent.
        extent: ExtentId,
        /// Where in it the bytes mapped start.
        offset: u64,
    },
    /// Zeros.
    Zeros,
}

/// A copying DAX window prepared by [`OpenCell::prepare_copying_dax_window`] (or a read-only
/// window prepared by [`crate::ReadOnlyCell::prepare_dax_window`]) and not yet installed; dropping
/// it discards the window cleanly without mutating the cell.
pub struct PreparedDax(pub(crate) Dax);

/// cladefs: the `MAP`s of open extents refused (backlog doc-13), which no guest makes: a tripwire,
/// which the daemon's metrics show.
// The process's count, every simulated host's together, as a process's metrics are.
pub(super) static OPEN_MAPS_REFUSED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// cladefs: the `MAP`s of open extents refused so far.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn open_maps_refused() -> u64 {
    OPEN_MAPS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: refuses a `MAP` of `extent`, open: counts and logs it (each of the first thousand, and
/// every power of two after), and returns `EPERM`.
pub(super) fn refuse_open_map(extent: ExtentId) -> Errno {
    let count = OPEN_MAPS_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 1000 || count.is_power_of_two() {
        log::warn!(
            "cladefs: a MAP of {extent:?}, open, refused: windows map sealed extents alone ({count} \
             so far)"
        );
    }
    Errno::EPERM
}

impl OpenCell {
    /// Monotonic sequence bumped whenever [`OpenCell::free`] replaces a live `DaxWindow` mapping
    /// with zeros (used by `F_DAX` + `F_DISK` to detect unexpected frees of mapped extents).
    pub fn window_freed_seq(&self) -> u64 {
        self.window_freed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Returns the sorted, coalesced DAX window byte ranges currently mapped to any extent in
    /// `extents` (empty if no DAX window is attached; board 16110).
    pub fn mapped_ranges_of_extents(
        &self,
        extents: &[ExtentId],
    ) -> Result<Vec<std::ops::Range<u64>>> {
        let dax = self.window.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, |dax| dax.mapped_ranges_of_extents(extents)))
    }

    /// Creates the DAX window of `size` bytes that [`map`](Self::map) maps extents into, each
    /// change to whose mappings is made in `second_stage`, if given, rather than in this process's
    /// memory: the extent daemon's connection to the VM process (`crate::cladefsd`), which makes it
    /// in the VM's memory. The guest's faults on the window must be passed to
    /// [`DaxWindow::fault`], as the daemon passes those its VM process reports. An open cell has
    /// one window. cladefs: it refuses every write; a guest takes one that copies on write
    /// ([`create_copying_dax_window`](Self::create_copying_dax_window)).
    pub fn create_dax_window(
        &self,
        size: u64,
        second_stage: Option<Arc<dyn SecondStage>>,
    ) -> Result<DaxWindow, Error> {
        self.check_live()?;
        self.window.install_with(&self.halt, || {
            Ok(Dax::new_on(
                &self.host,
                self.arenas.own().ok_or(Errno::EACCES)?,
                size,
                second_stage,
            )?)
        })
    }

    /// cladefs: creates the DAX window as [`create_dax_window`](Self::create_dax_window) does, one
    /// whose `second_stage` copies on write (backlog doc-13): a write to a page gives the page a
    /// private copy there, its VM process's memory, which it bounds, and the daemon knows nothing
    /// of (TASK-501, doc-26). A cell whose extents can't change, a version or a public base, takes
    /// none (as [`CellAccess::may_write`]).
    pub fn create_copying_dax_window(
        &self,
        size: u64,
        second_stage: Arc<dyn SecondStage>,
    ) -> Result<DaxWindow, Error> {
        let (prepared, window) = self.prepare_copying_dax_window(size, second_stage)?;
        self.install_prepared_dax(prepared)?;
        Ok(window)
    }

    /// Validates and constructs a copying DAX window without installing it yet, so
    /// callers can finish fallible setup (such as macOS DAX disk attachment) before publishing
    /// and drop the [`PreparedDax`] cleanly on error for a retry (board 16002).
    pub fn prepare_copying_dax_window(
        &self,
        size: u64,
        second_stage: Arc<dyn SecondStage>,
    ) -> Result<(PreparedDax, DaxWindow), Error> {
        let _admitted = self.admit(Changing::Contents)?;
        self.window.prepare(&self.halt, || {
            Dax::copying_on(&self.host, self.arenas.own().ok_or(Errno::EACCES)?, size, second_stage)
        })
    }

    /// Installs a previously prepared copying DAX window from [`Self::prepare_copying_dax_window`].
    pub fn install_prepared_dax(&self, prepared: PreparedDax) -> Result<(), Error> {
        let _admitted = self.admit(Changing::Contents)?;
        self.window.install(&self.halt, prepared)
    }

    /// Maps `len` bytes at `offset` in `extent` into the DAX window at `window_offset`, read-only,
    /// replacing what was mapped there (`MAP`), the private pages there too. Offsets and length
    /// must be multiples of the page size. Without a window, fails with `ENOSYS`.
    ///
    /// The mapping is of a sealed extent's cached pages: cladefs: of an open one, it fails with
    /// `EPERM`, a guest's bug, counted (backlog doc-13). What of the range is past the extent
    /// reads as zeros, as the padding of its last page does.
    pub async fn map(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let start = std::time::Instant::now();
        let mapped = self.map_counted(extent, offset, len, window_offset).await;
        stats::count_since(Counter::Maps, Counter::MapNs, start);
        let result = mapped.as_ref().map(|_| ()).map_err(|errno| *errno);
        let change = WindowChangeKind::Map { extent, offset, result };
        self.window.changes.lock(&self.halt)?.record(window_offset, len, change);
        mapped
    }

    pub(super) async fn map_counted(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let (cached, within) = self.mapped_of(extent, offset, len, window_offset).await?;
        let mut dax = self.window.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        // Recheck reader-pin liveness under the DAX lock after async cache lookup so an expired
        // or reaped pin never publishes a new mapping (review 1478 #6351).
        self.check_live()?;
        // Held still, as of the window's lock, which a free takes after its cell lets the extent
        // go: one freed since it was looked up maps not (board 14723).
        self.held_sealed(extent)?;
        if within > 0 && len > within {
            let cached = cached.current();
            let source: Arc<dyn Source> = cached.clone();
            dax.map_many_atomic(&[
                DaxMapping {
                    offset: window_offset,
                    len: within,
                    source: Some((source.clone(), offset)),
                },
                DaxMapping { offset: window_offset + within, len: len - within, source: None },
            ])?;
            // If `cached` was promoted to the default arena concurrently after `current()` and
            // after the promoter snapshotted `from.windows()`, rebind immediately so no stale
            // tenant source stays installed past promotion (hotbed review 408 #2496).
            if let Some(promoted) = cached.promoted_to() {
                let promoted_source: Arc<dyn Source> = promoted;
                dax.rebind(&source, promoted_source);
            }
        } else if within > 0 {
            let cached = cached.current();
            let source: Arc<dyn Source> = cached.clone();
            dax.map(window_offset, &source, offset, within)?;
            if let Some(promoted) = cached.promoted_to() {
                let promoted_source: Arc<dyn Source> = promoted;
                dax.rebind(&source, promoted_source);
            }
        } else if len > within {
            dax.map_zeros(window_offset + within, len - within)?;
        }
        Ok(())
    }

    /// cladefs: `Ok` if the cell holds `extent` sealed, `ENOENT` if not: what a `MAP` checks again
    /// under the window's lock, after its lookup's awaits, which a guest's `FREE` of the extent may
    /// have gone through whole between (board 14723).
    pub(super) fn held_sealed(&self, extent: ExtentId) -> Result<()> {
        match self.local.extent(extent).map_err(errno)? {
            Some((_, false)) => Ok(()),
            Some((_, true)) => Err(refuse_open_map(extent)),
            None => Err(Errno::ENOENT),
        }
    }

    /// What a `MAP` of `len` bytes at `offset` in `extent` into the window at `window_offset`
    /// maps, checked: the extent's cached pages, and how many of the bytes they hold, those within
    /// the extent; zeros the rest.
    pub(super) async fn mapped_of(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        self.window.check_range(&self.halt, window_offset, len)?;
        self.extent_for_list(extent, offset, len).await
    }

    /// cladefs: the sealed `extent`'s copy in the cache whose bytes `offset..offset + len` a
    /// mapping names, and how many of those bytes it holds, past which the mapping is of zeros:
    /// as a `MAP` finds it, but for no window: the memory backend's lists' (board 14630).
    pub async fn extent_for_list(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        self.check_live()?;
        // cladefs: an open extent maps nowhere: a guest's bug, counted, as a tripwire
        // (`open_maps_refused`).
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached = self.cached(extent, extent_len).await?;
        self.check_live()?;
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok((cached, within - offset))
    }

    /// Non-blocking fast path of [`OpenCell::extent_for_list`]: returns `Ok(Some((cached, within)))`
    /// only when `extent` is already present in `ExtentCache` at its target arena, or `Ok(None)`
    /// when creating or promoting the cache entry would need async work (board 15558, review 380
    /// finding 2297).
    pub fn try_extent_for_list_hot(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>> {
        self.check_live()?;
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached_in = self.arenas.cached_in(&self.local, extent)?;
        let Some(cached) =
            self.host.cache().try_cached_sync(&self.local, cached_in, Some(self.fetcher()), extent)
        else {
            return Ok(None);
        };
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok(Some((cached, within - offset)))
    }

    /// Speculative lookahead variant of [`OpenCell::extent_for_list`]: resolves or creates the
    /// `CachedExtent` without ever triggering an unbudgeted tenant-to-public promotion copy
    /// (review 387 finding 2335).
    pub fn extent_for_lookahead(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>> {
        self.check_live()?;
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached_in = self.arenas.cached_in(&self.local, extent)?;
        let Some(cached) = self.host.cache().cached_for_lookahead(
            &self.local,
            cached_in,
            Some(self.fetcher()),
            extent,
            extent_len,
        ) else {
            return Ok(None);
        };
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok(Some((cached, within - offset)))
    }

    /// cladefs: maps each of `mappings`, in order, as [`OpenCell::map`] or
    /// [`OpenCell::map_zeros_at`] would, in one change of the window (`MAP_MANY`): the first
    /// that fails fails the call, those before it mapped. A snapshot's window's mappings
    /// ([`OpenCell::window_mappings`]) are mapped again so as its VM is restored, where a `MAP`
    /// each took a change of their own (TASK-92.14).
    pub async fn map_many(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, false, crate::dax::Private::End, false).await
    }

    /// Maps `mappings` atomically while keeping existing private pages in the stage
    /// (`Private::Keep`): used when lazily populating or refreshing `F_DAX` + `F_DISK` chunk
    /// mappings so live dirty or clean-private guest pages are never discarded, and a failed
    /// extent lookup never installs a partial `Zeros` prefix over a live sibling unit on a
    /// sub-host-page boundary (board 16129).
    pub async fn map_many_keeping_private(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, false, crate::dax::Private::Keep, true).await
    }

    /// cladefs: [`OpenCell::map_many`], warming each mapped extent range in the daemon's
    /// [`ExtentCache`] before installing the mappings (`MAP_MANY_WARM`, board 11681).
    pub async fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, true, crate::dax::Private::End, false).await
    }

    /// Maps and warms `mappings` atomically while keeping existing private pages in the stage
    /// (`Private::Keep`): used by daemon-managed `BlockImage` fault resolution so warming cold
    /// shared pages never discards neighboring dirty or clean-private pages.
    pub async fn map_many_warm_keeping_private(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, true, crate::dax::Private::Keep, true).await
    }

    pub(super) async fn map_many_with(
        &self,
        mappings: &[WindowMapping],
        warm: bool,
        private: crate::dax::Private,
        atomic: bool,
    ) -> Result<()> {
        self.check_live()?;
        let start = std::time::Instant::now();
        // What each maps, as far as the first that fails. Pre-size to `mappings.len()` so a large
        // `MAP_MANY` avoids 2x Vec growth overhead above `MAP_MANY_HELD` (TASK-614, board 2624).
        let mut pieces = Vec::with_capacity(mappings.len());
        // Parallel `(piece_index, mapping_at, cached, offset, within)` list for extent-backed
        // pieces so `map_many_with` can resolve promotions (and re-warm promoted default sources
        // outside the DAX lock for `MAP_MANY_WARM`) before and after installing into the DAX
        // window (hotbed review 409 #2501, review 410 #2517).
        let mut piece_extents: Vec<(usize, usize, Arc<CachedExtent>, u64, u64)> =
            Vec::with_capacity(mappings.len());
        // Where each mapping's pieces begin in `pieces`.
        let mut starts = Vec::with_capacity(mappings.len());
        let mut failed = None;
        for (at, mapping) in mappings.iter().enumerate() {
            starts.push(pieces.len());
            let WindowMapping { window_offset, len, contents } = *mapping;
            let mapped = match contents {
                MappingContents::Extent { extent, offset } => {
                    match self.mapped_of(extent, offset, len, window_offset).await {
                        Ok((cached, within)) => {
                            let mut cached = cached.current();
                            let mut warmed = Ok(());
                            if warm && within > 0 {
                                loop {
                                    warmed = cached.warm(offset, within).await;
                                    if warmed.is_err() {
                                        break;
                                    }
                                    if let Some(promoted) = cached.promoted_to() {
                                        cached = promoted;
                                        continue;
                                    }
                                    break;
                                }
                            }
                            warmed.map(|()| {
                                if within > 0 {
                                    // Preserve the exact `cached` identity that was warmed so
                                    // `warm` reconciliation below always detects a promotion that
                                    // happened right after `warm()` returned (hotbed review 414
                                    // #2554).
                                    let source: Arc<dyn Source> = cached.clone();
                                    piece_extents.push((pieces.len(), at, cached, offset, within));
                                    pieces.push(DaxMapping {
                                        offset: window_offset,
                                        len: within,
                                        source: Some((source, offset)),
                                    });
                                }
                                if len > within {
                                    let (offset, len) = (window_offset + within, len - within);
                                    pieces.push(DaxMapping { offset, len, source: None });
                                }
                            })
                        }
                        Err(errno) => Err(errno),
                    }
                }
                MappingContents::Zeros => {
                    self.window.check_range(&self.halt, window_offset, len).map(|()| {
                        pieces.push(DaxMapping { offset: window_offset, len, source: None });
                    })
                }
            };
            if let Err(errno) = mapped {
                failed = Some((at, errno));
                break;
            }
        }
        if atomic && failed.is_some() {
            pieces.clear();
            piece_extents.clear();
        }
        // Reconcile any piece promoted while later pieces in the batch were collected/warmed (or
        // right before locking the DAX window), warming promoted default-arena ranges outside the
        // DAX lock so `MAP_MANY_WARM` never installs a cold public extent (hotbed review 410
        // #2517). Each piece can transition tenant -> default at most once, so this loop always
        // terminates in bounded steps.
        loop {
            if warm {
                let mut warm_failed: Option<(usize, Errno)> = None;
                for (idx, at, cached, offset, within) in &mut piece_extents {
                    while let Some(promoted) = cached.promoted_to() {
                        match promoted.warm(*offset, *within).await {
                            Ok(()) => {
                                if let Some((source, _)) = &mut pieces[*idx].source {
                                    *source = promoted.clone();
                                }
                                *cached = promoted;
                            }
                            Err(errno) => {
                                warm_failed = Some((*at, errno));
                                break;
                            }
                        }
                    }
                    if warm_failed.is_some() {
                        break;
                    }
                }
                if let Some((fail_at, errno)) = warm_failed {
                    let prefix = starts[fail_at];
                    failed = Some((fail_at, errno));
                    pieces.truncate(prefix);
                    piece_extents.retain(|(p_idx, _, _, _, _)| *p_idx < prefix);
                }
            }
            let post_warm: Option<Vec<(Arc<CachedExtent>, u64, u64)>> = {
                let mut dax_guard = self.window.dax.lock(&self.halt)?;
                let dax = dax_guard.as_mut().ok_or(Errno::ENOSYS)?;
                // Recheck reader-pin liveness under the DAX lock after async lookup/warming
                // before publishing any mappings (review 1478 #6351).
                self.check_live()?;
                // Each extent held still, as of the window's lock, as `MAP`'s is (board 14723):
                // the first freed since it was looked up fails there, as its lookup would have.
                let mut kept_mappings = failed.map_or(mappings.len(), |(at, _)| at);
                let mut kept = pieces.len();
                for (at, mapping) in mappings[..kept_mappings].iter().enumerate() {
                    if let MappingContents::Extent { extent, .. } = mapping.contents
                        && let Err(errno) = self.held_sealed(extent)
                    {
                        failed = Some((at, errno));
                        kept_mappings = if atomic { 0 } else { at };
                        kept = if atomic { 0 } else { starts[at] };
                        break;
                    }
                }
                if atomic && failed.is_some() {
                    kept_mappings = 0;
                    kept = 0;
                }
                starts.truncate(kept_mappings);
                pieces.truncate(kept);
                piece_extents.retain(|(idx, _, _, _, _)| *idx < kept);
                // If `warm` is requested and any kept piece was promoted right before acquiring
                // the DAX lock, release it and warm the promoted default-arena source before
                // installing (hotbed review 410 #2517).
                if warm
                    && piece_extents
                        .iter()
                        .any(|(_, _, cached, _, _)| cached.promoted_to().is_some())
                {
                    None
                } else {
                    // Resolve any tenant-to-public promotions that happened while collecting a
                    // non-warm batch before installing into the window (hotbed review 409 #2501;
                    // warm batches already looped above so they never substitute an unwarmed
                    // source, review 414 #2554).
                    if !warm {
                        for (idx, _, cached, _, _) in &mut piece_extents {
                            if let Some(promoted) = cached.promoted_to() {
                                if let Some((source, _)) = &mut pieces[*idx].source {
                                    *source = promoted.clone();
                                }
                                *cached = promoted;
                            }
                        }
                    }
                    let applied_mappings = if !pieces.is_empty() {
                        match private {
                            crate::dax::Private::End => {
                                match dax.map_many_grouped(&pieces, &starts) {
                                    Ok(()) => kept_mappings,
                                    Err((fail_at, errno)) => {
                                        failed = Some((fail_at, errno));
                                        fail_at
                                    }
                                }
                            }
                            crate::dax::Private::Keep => {
                                match dax.map_many_keeping_private(&pieces) {
                                    Ok(()) => kept_mappings,
                                    Err(errno) => {
                                        failed = Some((0, errno));
                                        0
                                    }
                                }
                            }
                        }
                    } else {
                        kept_mappings
                    };
                    // If any kept piece's source was promoted concurrently after `promoted_to()`
                    // above and after the promoter snapshotted `from.windows()`, rebind
                    // immediately under the window lock so no stale tenant source stays installed
                    // past promotion (hotbed review 409 #2501). For `MAP_MANY_WARM`, also record
                    // those newly rebound default ranges and warm them after releasing `dax_guard`
                    // before returning (hotbed review 414 #2554).
                    let mut rebound: Option<std::collections::BTreeSet<usize>> = None;
                    let mut post_warm: Vec<(Arc<CachedExtent>, u64, u64)> = Vec::new();
                    for (_, at, cached, offset, within) in &piece_extents {
                        if *at >= applied_mappings {
                            continue;
                        }
                        if let Some(promoted) = cached.promoted_to() {
                            if rebound
                                .get_or_insert_with(std::collections::BTreeSet::new)
                                .insert(Arc::as_ptr(cached) as usize)
                            {
                                let from_source: Arc<dyn Source> = cached.clone();
                                let to_source: Arc<dyn Source> = promoted.clone();
                                dax.rebind(&from_source, to_source);
                            }
                            if warm {
                                post_warm.push((promoted, *offset, *within));
                            }
                        }
                    }
                    Some(post_warm)
                }
            };
            let Some(post_warm) = post_warm else {
                continue;
            };
            for (promoted, offset, within) in post_warm {
                // Speculative warming only. Demand reads report their own failures.
                let _ = promoted.warm(offset, within).await;
            }
            break;
        }
        // Each recorded as its own MAP would have it, the one that failed too, but zeros'. When no
        // refused accesses wait to be matched, only the tail of `WindowChanges::MOST` entries can
        // remain in the ring buffer (avoiding millions of wasted `Instant::now()` calls on a large
        // `MAP_MANY`).
        let tried = failed.map_or(mappings.len(), |(at, _)| at + 1);
        let mut changes = self.window.changes.lock(&self.halt)?;
        let record_from = if changes.has_refused() {
            0
        } else {
            tried.saturating_sub(crate::dax::WindowChanges::MOST)
        };
        let mut maps = 0;
        for (at, mapping) in mappings[..tried].iter().enumerate() {
            let result = match failed {
                Some((failed, errno)) if failed == at => Err(errno),
                Some(_) if atomic => continue,
                _ => Ok(()),
            };
            let is_extent = matches!(mapping.contents, MappingContents::Extent { .. });
            if is_extent {
                maps += 1;
            }
            if at < record_from {
                continue;
            }
            let change = match mapping.contents {
                MappingContents::Extent { extent, offset } => {
                    WindowChangeKind::Map { extent, offset, result }
                }
                MappingContents::Zeros if result.is_ok() => WindowChangeKind::Zeros,
                MappingContents::Zeros => continue,
            };
            changes.record(mapping.window_offset, mapping.len, change);
        }
        stats::add(Counter::Maps, maps);
        stats::add_since(Counter::MapNs, start);
        failed.map_or(Ok(()), |(_, errno)| Err(errno))
    }

    /// Maps zeros, read-only, at `len` bytes of the DAX window at `window_offset`, as a mapping a
    /// snapshot recorded did ([`MappingContents::Zeros`]).
    pub fn map_zeros_at(&self, window_offset: u64, len: u64) -> Result<()> {
        self.check_live()?;
        self.window.map_zeros_at(&self.halt, window_offset, len)
    }

    /// Whether the cell's DAX window copies on write, as a writer's does (backlog doc-13): none,
    /// without a window.
    pub fn window_copies(&self) -> Result<bool> {
        let dax = self.window.dax.lock(&self.halt)?;
        Ok(dax.as_ref().is_some_and(Dax::copies))
    }

    /// The DAX window's length in bytes, if the cell has one: what a guest's `MAP`, `UNMAP` and
    /// `PRIVATE` sent over its stream keep within (`VIRTIO_EXTENT_F_STREAM_WINDOW`).
    pub fn window_len(&self) -> Result<Option<u64>> {
        let dax = self.window.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map(Dax::size))
    }

    /// The DAX window's mappings, in order: what a snapshot of the VM records, to map them again
    /// where it is restored, at the same offsets, with [`OpenCell::map_many`]. Without a
    /// window, none. cladefs: a VM process with private pages, which no mapping names the bytes
    /// of, asks for none, as it refuses its snapshot then (TASK-203, doc-26).
    pub fn window_mappings(&self) -> Result<Vec<WindowMapping>> {
        self.check_live()?;
        self.window.mappings(&self.halt)
    }

    /// cladefs: notes the page at `window_offset` refused `what` (a guest's access), and returns
    /// what the window maps there, the extent's state here and in the open cell, and the page's
    /// latest changes, said for a log: why the access was refused (TASK-99). The next change of
    /// the window covering the page is logged too, with what it did, which the refusal met
    /// (TASK-44.12).
    pub fn refused(&self, window_offset: u64, what: &str) -> String {
        self.window.refused(&self.halt, window_offset, what, self.window_mappings(), |extent| {
            let stored = self.local.extent(extent).map(|stored| {
                stored.map(|(len, open)| {
                    format!("{len:#x} bytes, {}", if open { "open" } else { "sealed" })
                })
            });
            format!("in the cell: {stored:?}")
        })
    }

    /// Unmaps `len` bytes of the DAX window at `window_offset` (`UNMAP`).
    pub fn unmap(&self, window_offset: u64, len: u64) -> Result<()> {
        self.window.unmap(&self.halt, window_offset, len)
    }
}
