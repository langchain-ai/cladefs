// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cold faults: page-ins that must read the image or bring parts in, run off the `Vm::run` thread
//! and finished on it (board 15558).

use super::*;

/// Maximum concurrent asynchronous cold UFFD page-ins per VM (board 15558). Bounds runtime
/// task and channel memory under a fast/hostile multi-vCPU guest while allowing deep parallel
/// overlap across cold `BlockDevice` nodes.
#[cfg(target_os = "linux")]
pub(super) const MAX_INFLIGHT_COLD_FAULTS: usize = 64;

/// Maximum distinct cold UFFD faults deferred in memory while `inflight_faults` is at
/// [`MAX_INFLIGHT_COLD_FAULTS`] so hot faults continue serving without blocking (review 380 #2296).
#[cfg(target_os = "linux")]
pub(super) const MAX_DEFERRED_COLD_FAULTS: usize = 256;

/// Kind of asynchronous cold UFFD work running off the `Vm::run` thread (board 15558, review 380).
#[cfg(target_os = "linux")]
pub(super) enum ColdWork {
    /// Already-mapped pieces waiting on `ExtentCache::bring_in`. When requeued from
    /// `apply_nodes_listing`, `leases` keep `BlockDevice::active_runs > 0` through installation
    /// without ever remapping an already-published node (review 395 #2399/#2402, review 396
    /// #2408, board 15654).
    BringIn { installs: Vec<(u64, u64)>, leases: Vec<PinnedLease> },
    /// Unmapped image node whose tree lookup, extent open, `place`, and `bring_in` (or
    /// over-budget disk materialization) run off the `Vm::run` thread (finding 2297).
    PrepareNode {
        node: u64,
        disk_id: Option<u64>,
        range: Range<u64>,
        from_to: Range<u64>,
        node_bytes: u64,
    },
    /// Already-materialized anonymous disk page evicted by `MADV_DONTNEED`, read off-thread.
    ReadBackingPage { offset: u64, disk_id: Option<u64> },
}

/// Payload produced by an asynchronous cold UFFD worker task.
#[cfg(target_os = "linux")]
pub(super) enum ColdOutcome {
    BroughtIn,
    /// Unpinned `BringIn` on an already-mapped image node received `Errno::ENOENT` (concurrent
    /// `BlockDevice` flush freed the mapped extent); `finish_cold_fault_inner` falls back to
    /// reading the authoritative page from `BlockDevice` (board 15793).
    BringInNotFound,
    PreparedListing {
        listing: Listing,
        tree_epoch: u64,
        lease: PinnedLease,
    },
    PreparedMaterialized {
        bytes: Vec<u8>,
        tree_epoch: u64,
    },
    BackingPage {
        bytes: Vec<u8>,
        tree_epoch: u64,
    },
}

/// Exact deferred continuation queued when `inflight_faults` is at [`MAX_INFLIGHT_COLD_FAULTS`]
/// so multi-page post-`send_map` refills keep their remaining installs, snapshot lease, and full
/// wake range while pre-admission demand faults preserve whether lookahead already observed them
/// (review 389 findings 2351 & 2362, review 395 findings 2399 & 2402).
#[cfg(target_os = "linux")]
pub(super) enum DeferredWork {
    Fault { fault: Fault, lookahead_observed: bool },
    BringIn { index: usize, installs: Vec<(u64, u64)>, leases: Vec<PinnedLease> },
}

#[cfg(target_os = "linux")]
pub(super) struct DeferredColdFault {
    pub(super) wake: Range<u64>,
    pub(super) admitted_at: Instant,
    pub(super) work: DeferredWork,
}

/// Explicit resolution outcome of [`Vm::fault_inner`] so deferred replay records latency without
/// inferring status from unrelated queue lengths and wakes any portion of the original deferred
/// wake range not covered by a replacement task (review 389 #2363, review 393 #2372).
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FaultOutcome {
    /// Synchronously resolved and woken (`Some(range)` is the range woken, `None` when no range
    /// needed waking such as a WP unprotect).
    Resolved(Option<Range<u64>>),
    /// Handed off to a newly spawned async cold task or deferred queue covering `Range<u64>`.
    Pending(Range<u64>),
    /// Coalesced onto an already in-flight or deferred cold fault covering `Range<u64>`.
    Coalesced(Range<u64>),
    /// Aborted because the VM disconnected (`self.gone`).
    Disconnected,
}

/// Explicit completion outcome of [`Vm::finish_cold_fault`] / [`Vm::finish_cold_fault_inner`] so
/// nested drains never lose a terminal disconnect signal (review 389 finding 2356).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ColdFinishOutcome {
    /// Fault completed, installed, and woken (and latency recorded).
    Done,
    /// Follow-up async task took ownership of `admitted_at`.
    Requeued,
    /// VM disconnected during nested drain; remaining tasks were aborted.
    Disconnected,
}

/// An asynchronous cold userfaultfd fault running on `Vm::runtime` so `Vm::run` stays free to
/// serve hot faults and overlap independent cold nodes concurrently (board 15558).
#[cfg(target_os = "linux")]
pub(super) struct PendingColdFault {
    pub(super) index: usize,
    pub(super) wake: Range<u64>,
    pub(super) work: ColdWork,
    pub(super) admitted_at: Instant,
    pub(super) handle: tokio::task::JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl PendingColdFault {
    /// Coalesces strictly by effective wake range so a 1-page `BringIn` or `ReadBackingPage` can
    /// never swallow a sibling page's fault in the same node (review 387 finding 2324).
    pub(super) fn covers(&self, index: usize, address: u64) -> bool {
        self.index == index && self.wake.contains(&address)
    }
}

/// Completion message sent by a spawned cold-fault task back to `Vm::run`.
#[cfg(target_os = "linux")]
pub(super) struct ColdFaultDone {
    pub(super) id: u64,
    pub(super) result: Result<ColdOutcome, Error>,
}

/// Parameters for off-thread [`prepare_node_listing`].
#[cfg(target_os = "linux")]
pub(super) struct PrepareNodeListing {
    pub(super) tenant: Arc<Tenant>,
    pub(super) image: CellBlocks,
    pub(super) range: Range<u64>,
    pub(super) image_start: u64,
    pub(super) pending_discards: Vec<Range<u64>>,
    pub(super) record_reads: bool,
    pub(super) allow_ahead: bool,
}

/// Parameters for committing prepared node listings via [`Vm::apply_nodes_listing`].
#[cfg(target_os = "linux")]
pub(super) struct ApplyListing {
    pub(super) index: usize,
    pub(super) nodes_placed: Vec<(u64, Placed)>,
    pub(super) from_to: Range<u64>,
    pub(super) wake: Range<u64>,
    pub(super) listing: Listing,
    pub(super) leases: Vec<PinnedLease>,
    pub(super) admitted_at: Instant,
    pub(super) allow_defer: bool,
    pub(super) is_hot: bool,
}

/// Parameters for [`Vm::admit_or_defer_bring_in`].
#[cfg(target_os = "linux")]
pub(super) struct BringInRequest {
    pub(super) index: usize,
    pub(super) installs: Vec<(u64, u64)>,
    pub(super) wake: Range<u64>,
    pub(super) fetches: Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>>,
    pub(super) admitted_at: Instant,
    pub(super) allow_defer: bool,
    pub(super) leases: Vec<PinnedLease>,
}

/// Parameters for [`Vm::admit_or_defer_prepare_node`].
#[cfg(target_os = "linux")]
pub(super) struct PrepareNodeRequest {
    pub(super) fault: Option<(Fault, bool)>,
    pub(super) index: usize,
    pub(super) node: u64,
    pub(super) range: Range<u64>,
    pub(super) from_to: Range<u64>,
    pub(super) wake: Range<u64>,
    pub(super) node_bytes: u64,
    pub(super) materialize_only: bool,
    pub(super) admitted_at: Instant,
}

/// Prepares an unmapped image node off the `Vm::run` thread: pinned unlocked
/// `BlockDevice::runs_async_pinned` (preventing concurrent flushes from freeing extents before
/// `extent_for_list` / `place` / `bring_in` complete), discard overlay, `OpenCell::extent_for_list`,
/// `CachedExtent::place`, and concurrent `bring_in` for all missing parts (board 15558, review 380
/// #2297, review 389 #2352, #2353, #2355). Returns `(listing, tree_epoch)`.
#[cfg(target_os = "linux")]
pub(super) async fn prepare_node_listing(
    req: PrepareNodeListing,
) -> Result<(Listing, u64, PinnedLease), Error> {
    let PrepareNodeListing {
        tenant,
        image,
        range,
        image_start,
        pending_discards,
        record_reads,
        allow_ahead,
    } = req;
    let ps = page_size();
    let began = record_reads.then(Instant::now);
    let (runs, tree_epoch, lease) = image
        .blocks()
        .runs_async_pinned(range.start, range.end - range.start)
        .await
        .map_err(Error::Storage)?;
    let lease = PinnedLease::new(lease, image.cell().clone());
    let cell = image.cell();
    let mut listing = Listing::default();
    for (raw_run, raw_contents) in runs {
        for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
            let offset = run.start - image_start;
            let len = run.end - run.start;
            if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                return Err(Error::internal(format!(
                    "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                    offset + len
                )));
            }
            let (extent, at) = match contents {
                None | Some(Contents::Zeros) => {
                    listing.entries.push(Entry::Zeros { offset, len });
                    continue;
                }
                Some(Contents::Extent { extent, offset: at }) => {
                    if !at.is_multiple_of(ps) {
                        return Err(Error::internal(format!(
                            "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                        )));
                    }
                    (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                }
            };
            if let Some(began) = began {
                cell.guest_read(extent, at, len, began);
            }
            let (cached, within) = cell
                .extent_for_list(extent, at, len)
                .await
                .map_err(|errno| Error::cell(format!("{extent:?} at {at:#x}"), errno))?;
            if !within.is_multiple_of(ps) {
                return Err(Error::cell(format!("{extent:?} at {at:#x}"), Errno::ENOTSUP));
            }
            if within > 0 {
                let pages = at / ps..(at + within).div_ceil(ps);
                let placements = cached
                    .place(pages.clone())
                    .await
                    .map_err(|errno| Error::cell(format!("{extent:?} at {at:#x}"), errno))?;
                listing.placed.add(cached.clone(), pages, false);
                for placement in placements {
                    let part = placement.pages.start * ps..placement.pages.end * ps;
                    let (p_from, p_to) = (part.start.max(at), part.end.min(at + within));
                    if p_from >= p_to {
                        continue;
                    }
                    let fd = match listing.arenas.get(&placement.at.arena) {
                        Some(fd) => *fd,
                        None => {
                            let Some(memory) =
                                cell.tenant(&tenant).arena_memory(placement.at.arena)
                            else {
                                log::error!(
                                    "cladefsd: {extent:?} placed in another tenant's arena"
                                );
                                return Err(Error::cell(
                                    format!("{extent:?} at {at:#x}"),
                                    Errno::EIO,
                                ));
                            };
                            listing.fds.push(memory.as_raw_fd());
                            listing.arenas.insert(placement.at.arena, listing.fds.len() - 1);
                            listing.fds.len() - 1
                        }
                    };
                    let file_offset = placement.at.offset + (p_from - part.start);
                    let piece_offset = offset + (p_from - at);
                    let piece_len = p_to - p_from;
                    listing.entries.push(Entry::File {
                        fd,
                        file_offset,
                        offset: piece_offset,
                        len: piece_len,
                    });
                    let piece = Piece {
                        len: piece_len,
                        cached: cached.clone(),
                        page: p_from / ps,
                        at: PhysLocation { arena: placement.at.arena, offset: file_offset },
                        placed: None,
                    };
                    listing.pieces.push((piece_offset, piece));
                }
            }
            if within < len {
                listing.entries.push(Entry::Zeros { offset: offset + within, len: len - within });
            }
        }
    }
    listing.coalesce_entries();
    let allow_local_ahead = crate::governor::lookahead_allowed_on(tenant.daemon());
    let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
    let mut fetches = Vec::new();
    for (_, piece) in &listing.pieces {
        let mut page = piece.page;
        let end_page = piece.page + piece.len.div_ceil(ps);
        while page < end_page {
            let step = piece.cached.brought_in_with(page);
            let mut present = false;
            piece.cached.each_present(page..page + 1, &mut |found| {
                if found.page == page {
                    present = true;
                }
            });
            if !present && seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                fetches.push(if allow_ahead {
                    piece.cached.clone().bring_in(page)
                } else if allow_local_ahead {
                    piece.cached.clone().bring_in_local_ahead(page)
                } else {
                    piece.cached.clone().bring_in_exact(page)
                });
            }
            page = page.saturating_add(step);
        }
    }
    if !fetches.is_empty() {
        futures::future::try_join_all(fetches)
            .await
            .map_err(|errno| Error::cell("paging in", errno))?;
    }
    Ok((listing, tree_epoch, lease))
}

/// Pure async unlocked image range reader for off-thread over-budget disk node materialization and
/// evicted backing-page refills: holds a [`block_device::PinnedRuns`] lease so concurrent
/// `Ordered` flushes cannot reclaim extents before they are read, and reads through
/// [`OpenCell::read`] so all pre- and post-read halt checks are preserved (review 387 #2329/#2331,
/// review 389 #2352, #2353, #2354, review 393 #2377). Returns `(bytes, tree_epoch)`.
#[cfg(target_os = "linux")]
pub(super) async fn read_image_bytes_async(
    image: CellBlocks,
    range: Range<u64>,
    pending_discards: Vec<Range<u64>>,
) -> Result<(Vec<u8>, u64), Error> {
    let len = (range.end - range.start) as usize;
    let mut bytes = vec![0u8; len];
    let (runs, tree_epoch, lease) =
        image.blocks().runs_async_pinned(range.start, range.end - range.start).await.map_err(
            |err| Error::Storage(err.context(format!("reading image runs at {:#x}", range.start))),
        )?;
    let _lease = PinnedLease::new(lease, image.cell().clone());
    let cell = image.cell();
    for (raw_run, raw_contents) in runs {
        for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
            let Some(Contents::Extent { extent, offset: at }) = contents else {
                continue;
            };
            let dst_start = (run.start - range.start) as usize;
            let run_len = (run.end - run.start) as usize;
            if run_len == 0 {
                continue;
            }
            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
            cell.read(
                eid,
                at,
                &mut [cladefs_core::VolatileSliceMut::from(
                    &mut bytes[dst_start..dst_start + run_len],
                )],
            )
            .await
            .map_err(|errno| Error::cell(format!("reading {eid:?} at {at:#x}"), errno))?;
        }
    }
    Ok((bytes, tree_epoch))
}

impl Vm {
    /// Returns `bring_in` futures for every distinct part in `ranges` of region `index` that is
    /// not currently present in `ExtentCache` (board 15558). Empty when all pages are already hot
    /// in `ExtentCache`, allowing `Vm::fault` to install and wake synchronously without spawning.
    #[cfg(target_os = "linux")]
    pub(super) fn missing_piece_fetches(
        &self,
        index: usize,
        ranges: &[(u64, u64)],
    ) -> Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>> {
        let ps = page_size();
        let region = &self.regions[index];
        let allow_ahead = region.disk().is_none_or(|d| d.lookahead.window > 0);
        let allow_local_ahead = crate::governor::lookahead_allowed_on(self.tenant.daemon());
        let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    let mut present = false;
                    piece.cached.each_present(page..page + 1, &mut |found| {
                        if found.page == page {
                            present = true;
                        }
                    });
                    if !present && seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                        fetches.push(if allow_ahead {
                            piece.cached.clone().bring_in(page)
                        } else if allow_local_ahead {
                            piece.cached.clone().bring_in_local_ahead(page)
                        } else {
                            piece.cached.clone().bring_in_exact(page)
                        });
                    }
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        fetches
    }

    /// Returns `bring_in` futures for every distinct part in `ranges` of region `index`
    /// unconditionally (used when `try_install_present` observed a concurrent eviction race so we
    /// always requeue asynchronously rather than calling sync `block_on`; review 387 #2332).
    #[cfg(target_os = "linux")]
    pub(super) fn piece_bring_in_fetches(
        &self,
        index: usize,
        ranges: &[(u64, u64)],
    ) -> Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>> {
        let ps = page_size();
        let region = &self.regions[index];
        let allow_ahead = region.disk().is_none_or(|d| d.lookahead.window > 0);
        let allow_local_ahead = crate::governor::lookahead_allowed_on(self.tenant.daemon());
        let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    if seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                        fetches.push(if allow_ahead {
                            piece.cached.clone().bring_in(page)
                        } else if allow_local_ahead {
                            piece.cached.clone().bring_in_local_ahead(page)
                        } else {
                            piece.cached.clone().bring_in_exact(page)
                        });
                    }
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        fetches
    }

    /// Returns the effective `wake` range of any existing in-flight or deferred cold fault
    /// covering `(index, address)`, so duplicate vCPU faults coalesce without consuming another
    /// slot and deferred replays know the exact covered sub-range (review 380 #2296, review 387
    /// #2324, review 393 #2372).
    #[cfg(target_os = "linux")]
    pub(super) fn existing_cover_range(&self, index: usize, address: u64) -> Option<Range<u64>> {
        if let Some(p) = self.cold.inflight.values().find(|p| p.covers(index, address)) {
            return Some(p.wake.clone());
        }
        self.cold.deferred.iter().find(|d| d.wake.contains(&address)).map(|d| d.wake.clone())
    }

    /// Wakes every sub-range of `original` not covered by `covered` (zero syscalls when `covered`
    /// already spans all of `original`), ensuring a narrower replacement wake can never strand a
    /// sibling waiter that coalesced under `original` (review 389 #2351, review 393 #2372).
    #[cfg(target_os = "linux")]
    pub(super) fn wake_uncovered(
        &self,
        original: &Range<u64>,
        covered: Option<&Range<u64>>,
    ) -> Result<(), Error> {
        if original.is_empty() {
            return Ok(());
        }
        let Some(covered) = covered else {
            return self
                .uffd()
                .wake(original.start, original.end - original.start)
                .map_err(|err| Error::io("waking deferred faults", err));
        };
        if covered.end <= original.start || covered.start >= original.end {
            return self
                .uffd()
                .wake(original.start, original.end - original.start)
                .map_err(|err| Error::io("waking deferred faults", err));
        }
        if original.start < covered.start {
            self.uffd()
                .wake(original.start, covered.start - original.start)
                .map_err(|err| Error::io("waking deferred faults", err))?;
        }
        if covered.end < original.end {
            self.uffd()
                .wake(covered.end, original.end - covered.end)
                .map_err(|err| Error::io("waking deferred faults", err))?;
        }
        Ok(())
    }

    /// Validates that an image-backed region's `BlockDevice` has not suffered a terminal root
    /// commit failure, its `OpenCell` has not halted, and no asynchronous `Ordered` writeback
    /// failure (`disk.failed` / `FlushShared::failed_disks` / panicked flush worker) has occurred
    /// (review 395 finding 2402, review 396 finding 2411).
    pub(super) fn check_image_healthy(&self, index: usize, context: &str) -> Result<(), Error> {
        if !self.regions[index].of_an_image() {
            return Ok(());
        }
        let (image, _) = self.image_of(index);
        if image.is_failed() {
            return Err(Error::internal(format!("block device failed before {context}")));
        }
        if let Some(errno) = image.cell().halted() {
            return Err(Error::cell(format!("cell halted before {context}"), errno));
        }
        #[cfg(target_os = "linux")]
        if let Some(disk) = self.regions[index].disk() {
            if disk.failed {
                return Err(Error::internal(format!("disk writeback failed before {context}")));
            }
            if let Some(committer) = self.committer.as_ref() {
                match committer.flush.check_disk_ok(disk.id) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(Error::internal(format!(
                            "disk writeback failed before {context}"
                        )));
                    }
                    Err(err) => {
                        return Err(
                            err.with_context(format!("disk commit worker failed before {context}"))
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Non-blocking hot-path image listing: succeeds with `Ok(Some((listing, tree_epoch, lease)))`
    /// only when every radix-tree node, `ExtentCache` entry, and cache part covering `range` is
    /// already resident in memory (zero I/O, zero `home_of` wait, pinned via `PinnedRuns` so
    /// extents cannot be freed mid-open or mid-install; board 15558, review 380 #2297, review 393
    /// #2381, review 395 #2399/#2401).
    #[cfg(target_os = "linux")]
    pub(super) fn try_list_image_hot(
        &self,
        index: usize,
        range: Range<u64>,
    ) -> Result<Option<(Listing, u64, PinnedLease)>, Error> {
        let ps = page_size();
        let (image, from) = self.image_of(index);
        let cell = image.cell();
        let record_reads = self.regions[index].disk().is_some() && cell.records_reads();
        let began = record_reads.then(Instant::now);
        let start = from + range.start;
        // Capture effective discards BEFORE reading `try_runs_cached_pinned` (review 857 #5006).
        let pending_discards = self.effective_pending_discards(index);
        let Some((runs, tree_epoch, lease)) = image
            .blocks()
            .try_runs_cached_pinned(start, range.end - range.start)
            .map_err(Error::Storage)?
        else {
            return Ok(None);
        };
        let lease = PinnedLease::new(lease, image.cell().clone());
        let mut listing = Listing::default();
        for (raw_run, raw_contents) in runs {
            for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                let offset = run.start - from;
                let len = run.end - run.start;
                if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                    return Err(Error::internal(format!(
                        "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                        offset + len
                    )));
                }
                let (extent, at) = match contents {
                    None | Some(Contents::Zeros) => {
                        listing.entries.push(Entry::Zeros { offset, len });
                        continue;
                    }
                    Some(Contents::Extent { extent, offset: at }) => {
                        if !at.is_multiple_of(ps) {
                            return Err(Error::internal(format!(
                                "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                            )));
                        }
                        (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                    }
                };
                let Some((cached, within)) = cell
                    .try_extent_for_list_hot(extent, at, len)
                    .map_err(|errno| Error::cell(format!("{extent:?} at {at:#x}"), errno))?
                else {
                    return Ok(None);
                };
                if !within.is_multiple_of(ps) {
                    return Err(Error::cell(format!("{extent:?} at {at:#x}"), Errno::ENOTSUP));
                }
                if within > 0 {
                    let pages = at / ps..(at + within).div_ceil(ps);
                    let Some(placements) = cached
                        .try_place_if_present(pages.clone())
                        .map_err(|errno| Error::cell(format!("{extent:?} at {at:#x}"), errno))?
                    else {
                        return Ok(None);
                    };
                    listing.placed.add(cached.clone(), pages, false);
                    if let Some(began) = began {
                        cell.guest_read(extent, at, len, began);
                    }
                    for placement in placements {
                        let part = placement.pages.start * ps..placement.pages.end * ps;
                        let (p_from, p_to) = (part.start.max(at), part.end.min(at + within));
                        if p_from >= p_to {
                            continue;
                        }
                        let fd = match listing.arenas.get(&placement.at.arena) {
                            Some(fd) => *fd,
                            None => {
                                let Some(memory) =
                                    cell.tenant(&self.tenant).arena_memory(placement.at.arena)
                                else {
                                    log::error!(
                                        "cladefsd: {extent:?} placed in another tenant's arena"
                                    );
                                    return Err(Error::cell(
                                        format!("{extent:?} at {at:#x}"),
                                        Errno::EIO,
                                    ));
                                };
                                listing.fds.push(memory.as_raw_fd());
                                listing.arenas.insert(placement.at.arena, listing.fds.len() - 1);
                                listing.fds.len() - 1
                            }
                        };
                        let file_offset = placement.at.offset + (p_from - part.start);
                        let piece_offset = offset + (p_from - at);
                        let piece_len = p_to - p_from;
                        listing.entries.push(Entry::File {
                            fd,
                            file_offset,
                            offset: piece_offset,
                            len: piece_len,
                        });
                        let piece = Piece {
                            len: piece_len,
                            cached: cached.clone(),
                            page: p_from / ps,
                            at: PhysLocation { arena: placement.at.arena, offset: file_offset },
                            placed: None,
                        };
                        listing.pieces.push((piece_offset, piece));
                    }
                }
                if within < len {
                    listing
                        .entries
                        .push(Entry::Zeros { offset: offset + within, len: len - within });
                }
            }
        }
        listing.coalesce_entries();
        Ok(Some((listing, tree_epoch, lease)))
    }

    /// Returns `true` if any in-flight or deferred cold fault overlaps `wake` on `index`, so
    /// multi-node sequential hot batching never races with an already-queued cold preparation for
    /// a neighbour node (board 15654).
    #[cfg(target_os = "linux")]
    pub(super) fn has_pending_fault_overlapping(&self, index: usize, wake: &Range<u64>) -> bool {
        if self
            .cold
            .inflight
            .values()
            .any(|p| p.index == index && p.wake.start < wake.end && wake.start < p.wake.end)
        {
            return true;
        }
        self.cold.deferred.iter().any(|d| d.wake.start < wake.end && wake.start < d.wake.end)
    }

    /// Maps an unmapped image node synchronously if every tree leaf, extent, and cache part is
    /// already hot in memory; on sequential hot `F_DISK` reads, extends across contiguous unmapped
    /// hot nodes (up to `DiskLookahead::MAX_HOT_MAP_NODES`, bounded by mapping budget) into one
    /// coalesced `ToVmm::Map` + `try_install_all_or_requeue` pass (board 15654). Otherwise
    /// offloads tree lookup, extent open, `place`, `bring_in` (or over-budget disk
    /// materialization) onto `self.runtime` (board 15558, review 380 #2297).
    #[cfg(target_os = "linux")]
    pub(super) fn map_node_hot_or_async(
        &mut self,
        fault: Fault,
        index: usize,
        node: u64,
        admitted_at: Instant,
        lookahead_observed: bool,
    ) -> Result<FaultOutcome, Error> {
        let described = self.regions[index].described.clone();
        let (blocks, image_start) = self.image_of(index);
        let windows = self.regions[index].is_window();
        let budget = if windows { self.budget.windows } else { self.budget.memory };
        let node_bytes = node_bytes(&blocks);
        let region_end = match self.regions[index].disk() {
            Some(disk) => image_start + disk.size,
            None => image_start + described.size as u64,
        };
        let start = (node * node_bytes).max(image_start);
        let end = ((node + 1) * node_bytes).min(region_end);
        if start >= end {
            return Err(Error::protocol(format!(
                "node {node} range {start:#x}..{end:#x} lies outside region {index} ({image_start:#x}..{region_end:#x})"
            )));
        }
        let (from, to) = (start - image_start, end - image_start);
        let host = |at: u64| described.base_host_virt_addr + (at - image_start);
        let wake = host(start)..host(end);

        let observe_single = |this: &mut Self| -> bool {
            if !lookahead_observed && this.regions[index].disk().is_some() {
                this.maybe_spawn_disk_lookahead_range(index, node, node, node_bytes);
                true
            } else {
                lookahead_observed
            }
        };

        if let Some((mut listing, tree_epoch, lease)) = self.try_list_image_hot(index, from..to)? {
            self.check_image_healthy(index, &format!("mapping node {node}"))?;
            if tree_epoch != blocks.tree_epoch()
                || listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
            {
                drop(listing);
                drop(lease);
                let observed = observe_single(self);
                return self.admit_or_defer_prepare_node(PrepareNodeRequest {
                    fault: Some((fault, observed)),
                    index,
                    node,
                    range: start..end,
                    from_to: from..to,
                    wake,
                    node_bytes,
                    materialize_only: false,
                    admitted_at,
                });
            }
            let mut steps = self.lay_out(index, &listing.entries);
            if self.mappings(windows) > budget {
                self.regions[index].layout.undo(steps);
                drop(listing);
                drop(lease);
                let observed = observe_single(self);
                if self.regions[index].disk().is_some() {
                    return self.admit_or_defer_prepare_node(PrepareNodeRequest {
                        fault: Some((fault, observed)),
                        index,
                        node,
                        range: start..end,
                        from_to: from..to,
                        wake,
                        node_bytes,
                        materialize_only: true,
                        admitted_at,
                    });
                }
                // Fence all in-flight cold preparations before `map_node` -> `rewrite()` mutates
                // the shared guest-RAM `BlockDevice` root (review 387 finding 2333).
                if !self.drain_inflight_faults()? {
                    return Ok(FaultOutcome::Disconnected);
                }
                if self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node)) {
                    return Ok(FaultOutcome::Resolved(Some(wake)));
                }
                return Ok(FaultOutcome::Resolved(Some(self.map_node(index, node)?)));
            }

            let first_placed = std::mem::take(&mut listing.placed);
            let mut nodes_placed: Vec<(u64, Placed)> = vec![(node, first_placed)];
            let mut leases: Vec<PinnedLease> = vec![lease];
            let mut batch_to = to;
            let mut batch_end = end;

            // Board 15654: on sequential hot `F_DISK` reads, batch contiguous unmapped lazy hot
            // nodes into one coalesced `ToVmm::Map` + install pass, staying strictly within
            // `budget` and never racing any in-flight/deferred cold fault or non-lazy span.
            let max_batch = if !lookahead_observed {
                self.regions[index].disk().map_or(1, |d| d.lookahead.peek_hot_batch_limit(node))
            } else {
                1
            };
            while nodes_placed.len() < max_batch {
                let next_node = node + nodes_placed.len() as u64;
                let next_start = (next_node * node_bytes).max(image_start);
                let next_end = ((next_node + 1) * node_bytes).min(region_end);
                if next_start >= next_end {
                    break;
                }
                let (next_from, next_to) = (next_start - image_start, next_end - image_start);
                let eligible = self.regions[index].disk().is_some_and(|d| {
                    !d.nodes.contains_key(&next_node) && d.is_range_lazy(next_from..next_to)
                });
                if !eligible {
                    break;
                }
                let next_wake = host(next_start)..host(next_end);
                if self.has_pending_fault_overlapping(index, &next_wake) {
                    break;
                }
                let Some((next_listing, next_epoch, next_lease)) =
                    self.try_list_image_hot(index, next_from..next_to)?
                else {
                    break;
                };
                if next_epoch != tree_epoch
                    || next_epoch != blocks.tree_epoch()
                    || next_listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
                {
                    drop(next_listing);
                    drop(next_lease);
                    break;
                }
                // Snapshot reversible fields so exceeding `budget` cleanly restores the prior
                // coalesced batch without leaking `next_placed` or `next_lease`.
                let prev_entries = listing.entries.clone();
                let prev_fds_len = listing.fds.len();
                let prev_arenas = listing.arenas.clone();
                let prev_pieces_len = listing.pieces.len();
                self.regions[index].layout.undo(steps);
                let next_placed = listing.append_node_listing(next_listing);
                let trial_steps = self.lay_out(index, &listing.entries);
                if self.mappings(windows) > budget {
                    self.regions[index].layout.undo(trial_steps);
                    listing.entries = prev_entries;
                    listing.fds.truncate(prev_fds_len);
                    listing.arenas = prev_arenas;
                    listing.pieces.truncate(prev_pieces_len);
                    steps = self.lay_out(index, &listing.entries);
                    drop(next_placed);
                    drop(next_lease);
                    break;
                }
                steps = trial_steps;
                nodes_placed.push((next_node, next_placed));
                leases.push(next_lease);
                batch_to = next_to;
                batch_end = next_end;
            }
            drop(steps);

            // Board 15559 + board 15654: advance sequential lookahead once across the exact
            // batched node span so lookahead stays ahead of `batch_end` rather than resetting.
            let batch_last = node + nodes_placed.len() as u64 - 1;
            if !lookahead_observed && self.regions[index].disk().is_some() {
                self.maybe_spawn_disk_lookahead_range(index, node, batch_last, node_bytes);
            }
            return self.apply_nodes_listing(ApplyListing {
                index,
                nodes_placed,
                from_to: from..batch_to,
                wake: host(start)..host(batch_end),
                listing,
                leases,
                admitted_at,
                allow_defer: true,
                is_hot: true,
            });
        }

        let observed = observe_single(self);
        self.admit_or_defer_prepare_node(PrepareNodeRequest {
            fault: Some((fault, observed)),
            index,
            node,
            range: start..end,
            from_to: from..to,
            wake,
            node_bytes,
            materialize_only: false,
            admitted_at,
        })
    }

    /// Commits one or more contiguous prepared node `Listing`s (`send_map`, `pieces`, `nodes`,
    /// `lazy_ranges`) while holding `leases: Vec<PinnedLease>` across both `send_map` and page
    /// installation (and any requeued `BringIn`), without ever remapping an already-published node
    /// (preserving private guest writes while keeping referenced extents pinned against concurrent
    /// compaction; review 380 #2298, review 389 #2351, review 395 #2399/#2401/#2402, review 396
    /// #2408/#2410/#2411, board 15654).
    #[cfg(target_os = "linux")]
    pub(super) fn apply_nodes_listing(&mut self, req: ApplyListing) -> Result<FaultOutcome, Error> {
        let ApplyListing {
            index,
            nodes_placed,
            from_to,
            wake,
            listing,
            leases,
            admitted_at,
            allow_defer,
            is_hot,
        } = req;
        let Listing { entries, fds, pieces, .. } = listing;
        let first_node = nodes_placed.first().map_or(0, |(n, _)| *n);
        let node_count = nodes_placed.len() as u64;
        let entry_count = entries.len() as u64;
        self.check_image_healthy(index, &format!("mapping node {first_node}"))?;
        // Clear `from_to` from the VQ fast-path's cached `lazy_ranges` BEFORE installing pages
        // into guest memory so a concurrent flush cannot discard a write to a newly mapped page.
        if let Some(disk) = self.regions[index].disk() {
            disk.check_listing(from_to.clone())?;
            self.clear_vq_lazy_range(index, from_to.clone());
        }
        let map_started = Instant::now();
        self.send_map(index, entries, &fds)?;
        let send_map_ns = map_started.elapsed().as_nanos() as u64;
        let region = &mut self.regions[index];
        cut(&mut region.pieces, from_to.start, from_to.end);
        let installs: Vec<(u64, u64)> =
            pieces.iter().map(|(offset, piece)| (*offset, piece.len)).collect();
        region.pieces.extend(pieces);
        if let Some(nodes) = region.nodes_mut() {
            for (node, placed) in nodes_placed {
                drop(nodes.insert(node, placed));
            }
        }
        if let Some(disk) = region.disk_mut() {
            disk.remove_lazy(from_to);
            if is_hot {
                disk.stats.hot_maps = disk.stats.hot_maps.saturating_add(1);
                disk.stats.hot_nodes = disk.stats.hot_nodes.saturating_add(node_count);
                disk.stats.hot_entries = disk.stats.hot_entries.saturating_add(entry_count);
            }
            disk.stats.send_map_ns = disk.stats.send_map_ns.saturating_add(send_map_ns);
        }
        if self.regions[index].disk().is_some() {
            self.refresh_vq_fast_path(index)?;
        }
        let install_started = Instant::now();
        let outcome = self.try_install_all_or_requeue(
            index,
            installs,
            wake,
            admitted_at,
            allow_defer,
            leases,
        )?;
        let install_ns = install_started.elapsed().as_nanos() as u64;
        if let Some(disk) = self.regions[index].disk_mut() {
            disk.stats.install_ns = disk.stats.install_ns.saturating_add(install_ns);
        }
        Ok(outcome)
    }

    /// Attempts to install every `(offset, len)` range in `installs` using only already-present
    /// cache parts while keeping any `leases: Vec<PinnedRuns>` alive through installation and any
    /// requeued `BringIn`. Validates image health (`blocks.is_failed()`, `cell.halted()`,
    /// `disk.failed`, and `FlushShared::failed_disks`) before and after installation (review 380
    /// #2298, review 387 #2332, review 389 #2351, review 395 #2399/#2402, review 396 #2408/#2411).
    #[cfg(target_os = "linux")]
    pub(super) fn try_install_all_or_requeue(
        &mut self,
        index: usize,
        installs: Vec<(u64, u64)>,
        wake: Range<u64>,
        admitted_at: Instant,
        allow_defer: bool,
        leases: Vec<PinnedLease>,
    ) -> Result<FaultOutcome, Error> {
        self.check_image_healthy(index, "installing image pages")?;
        for (pos, &(offset, len)) in installs.iter().enumerate() {
            let mut cur_off = offset;
            let mut cur_len = len;
            let mut retries = 0u8;
            while let Some((rem_off, rem_len)) =
                self.try_install_present(index, cur_off, cur_len)?
            {
                let mut remaining = Vec::with_capacity(installs.len() - pos);
                remaining.push((rem_off, rem_len));
                remaining.extend_from_slice(&installs[pos + 1..]);
                // Board 15793: if an unpinned image-node install hits a piece whose extent was
                // retired after its slab was evicted, re-read the authoritative page through
                // `BlockDevice` instead of calling `bring_in` on the freed extent.
                if self.regions[index].of_an_image()
                    && leases.is_empty()
                    && remaining.len() == 1
                    && remaining[0].1 == page_size()
                    && !self.has_live_piece(index, remaining[0].0)
                {
                    let off = remaining[0].0;
                    if self.regions[index].layout.is_unmapped(off)
                        || self.regions[index].disk().is_some_and(|disk| off >= disk.size)
                        || self.regions[index].layout.is_unregistered_zeros(off)
                    {
                        break;
                    }
                    if allow_defer && !self.has_pending_disk_commits(index) {
                        let address = self.regions[index].described.base_host_virt_addr + off;
                        return self.admit_or_defer_read_backing_page(
                            Fault { address, wp: false, minor: false },
                            index,
                            off,
                            wake,
                            admitted_at,
                        );
                    }
                    if !allow_defer {
                        let pending_wake = wake.clone();
                        self.spawn_read_backing_page(index, off, wake, admitted_at);
                        return Ok(FaultOutcome::Pending(pending_wake));
                    }
                    self.install_backing_page_sync(index, off, false)?;
                    break;
                }
                let mut fetches = self.missing_piece_fetches(index, &remaining);
                if fetches.is_empty() && retries == 0 {
                    // Part raced back to present right after `try_install_present`; retry non-
                    // blocking install once before forcing an async `bring_in` requeue.
                    retries += 1;
                    cur_off = rem_off;
                    cur_len = rem_len;
                    continue;
                }
                if fetches.is_empty() {
                    fetches = self.piece_bring_in_fetches(index, &remaining);
                }
                if !fetches.is_empty() {
                    if allow_defer {
                        return self.admit_or_defer_bring_in(BringInRequest {
                            index,
                            installs: remaining,
                            wake,
                            fetches,
                            admitted_at,
                            allow_defer: true,
                            leases,
                        });
                    }
                    // Called from `finish_cold_fault` or `Vm::run` replay when
                    // `inflight_faults.len() < MAX_INFLIGHT_COLD_FAULTS`.
                    let pending_wake = wake.clone();
                    self.spawn_cold_bring_in(index, remaining, wake, fetches, admitted_at, leases);
                    return Ok(FaultOutcome::Pending(pending_wake));
                }
                // Piece disappeared concurrently (e.g. unmapped): nothing left to install here.
                break;
            }
        }
        self.check_image_healthy(index, "installing image pages")?;
        drop(leases);
        self.maybe_spawn_deferred_reclaim(index);
        Ok(FaultOutcome::Resolved(Some(wake)))
    }

    /// Checks capacity before admitting a new asynchronous cold fault. When `inflight_faults` is
    /// at [`MAX_INFLIGHT_COLD_FAULTS`], defers `defer_work` (alongside its effective `wake` range)
    /// into `deferred_cold_faults` (up to [`MAX_DEFERRED_COLD_FAULTS`]) without blocking `Vm::run`
    /// so unrelated hot faults proceed immediately (review 380 #2293 & #2296, review 387 #2324,
    /// review 389 #2351 & #2363, review 393 #2372).
    #[cfg(target_os = "linux")]
    pub(super) fn ensure_cold_slot_or_defer(
        &mut self,
        defer_work: Option<DeferredWork>,
        wake: &Range<u64>,
        admitted_at: Instant,
    ) -> Result<FaultOutcome, Error> {
        if self.cold.inflight.len() < MAX_INFLIGHT_COLD_FAULTS {
            return Ok(FaultOutcome::Resolved(None));
        }
        if let Some(work) = defer_work
            && self.cold.deferred.len() < MAX_DEFERRED_COLD_FAULTS
        {
            self.cold.deferred.push_back(DeferredColdFault {
                wake: wake.clone(),
                admitted_at,
                work,
            });
            return Ok(FaultOutcome::Pending(wake.clone()));
        }
        while self.cold.inflight.len() >= MAX_INFLIGHT_COLD_FAULTS {
            if !self.wait_one_cold_fault()? {
                return Ok(FaultOutcome::Disconnected);
            }
        }
        Ok(FaultOutcome::Resolved(None))
    }

    /// Spawns a cold fault task with panic/unwind safety (`ColdFaultGuard`) and tracked
    /// `JoinHandle` so task panics cannot strand vCPUs or barriers and VM teardown cancels
    /// outstanding waiter futures immediately (review 380 #2295 & #2310). Publishes in-flight
    /// counters BEFORE spawning the task so cross-thread observers never race task startup
    /// (review 387 finding 2343).
    #[cfg(target_os = "linux")]
    pub(super) fn insert_cold_task<F>(
        &mut self,
        index: usize,
        wake: Range<u64>,
        work: ColdWork,
        admitted_at: Instant,
        task_fn: F,
    ) where
        F: FnOnce() -> futures::future::BoxFuture<'static, Result<ColdOutcome, Error>>
            + Send
            + 'static,
    {
        struct ColdFaultGuard {
            id: u64,
            tx: mpsc::Sender<ColdFaultDone>,
            bell: Arc<Bell>,
            cancelled: Arc<AtomicBool>,
            sent: bool,
        }
        impl ColdFaultGuard {
            fn send(mut self, result: Result<ColdOutcome, Error>) {
                self.sent = true;
                if self.tx.send(ColdFaultDone { id: self.id, result }).is_ok() {
                    self.bell.ring();
                }
            }
        }
        impl Drop for ColdFaultGuard {
            fn drop(&mut self) {
                if !self.sent
                    && !self.cancelled.load(Ordering::Acquire)
                    && self
                        .tx
                        .send(ColdFaultDone {
                            id: self.id,
                            result: Err(Error::internal("cold fault worker panicked")),
                        })
                        .is_ok()
                {
                    self.bell.ring();
                }
            }
        }

        let id = self.cold.next_id;
        self.cold.next_id = self.cold.next_id.wrapping_add(1).max(1);
        crate::metrics::inc_uffd_faults_in_flight();
        let guard = ColdFaultGuard {
            id,
            tx: self.cold.done_tx.clone(),
            bell: self.window_dispatch.bell.clone(),
            cancelled: Arc::clone(&self.cold.cancelled),
            sent: false,
        };
        // A cancelled cold fault can own the last version pin. Keep drain
        // waiting through cancellation, including a future never polled.
        let cleanup = self.tenant.daemon().cleanup_work.track();
        let handle = self.runtime.spawn(async move {
            let _cleanup = cleanup;
            let result = task_fn().await;
            guard.send(result);
        });
        self.cold.inflight.insert(id, PendingColdFault { index, wake, work, admitted_at, handle });
    }

    #[cfg(target_os = "linux")]
    pub(super) fn admit_or_defer_bring_in(
        &mut self,
        req: BringInRequest,
    ) -> Result<FaultOutcome, Error> {
        let BringInRequest { index, installs, wake, fetches, admitted_at, allow_defer, leases } =
            req;
        if self.cold.inflight.len() < MAX_INFLIGHT_COLD_FAULTS {
            let pending_wake = wake.clone();
            self.spawn_cold_bring_in(index, installs, wake, fetches, admitted_at, leases);
            return Ok(FaultOutcome::Pending(pending_wake));
        }
        if allow_defer && self.cold.deferred.len() < MAX_DEFERRED_COLD_FAULTS {
            self.cold.deferred.push_back(DeferredColdFault {
                wake: wake.clone(),
                admitted_at,
                work: DeferredWork::BringIn { index, installs, leases },
            });
            return Ok(FaultOutcome::Pending(wake));
        }
        while self.cold.inflight.len() >= MAX_INFLIGHT_COLD_FAULTS {
            if !self.wait_one_cold_fault()? {
                return Ok(FaultOutcome::Disconnected);
            }
        }
        let pending_wake = wake.clone();
        self.spawn_cold_bring_in(index, installs, wake, fetches, admitted_at, leases);
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn spawn_cold_bring_in(
        &mut self,
        index: usize,
        installs: Vec<(u64, u64)>,
        wake: Range<u64>,
        fetches: Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>>,
        admitted_at: Instant,
        leases: Vec<PinnedLease>,
    ) {
        let allow_stale_fallback = self.regions[index].of_an_image() && leases.is_empty();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::BringIn { installs, leases },
            admitted_at,
            move || {
                Box::pin(async move {
                    match futures::future::try_join_all(fetches).await {
                        Ok(_) => Ok(ColdOutcome::BroughtIn),
                        Err(Errno::ENOENT) if allow_stale_fallback => {
                            Ok(ColdOutcome::BringInNotFound)
                        }
                        Err(errno) => Err(Error::cell("paging in", errno)),
                    }
                })
            },
        );
    }

    #[cfg(target_os = "linux")]
    pub(super) fn admit_or_defer_prepare_node(
        &mut self,
        req: PrepareNodeRequest,
    ) -> Result<FaultOutcome, Error> {
        let PrepareNodeRequest {
            fault,
            index,
            node,
            range,
            from_to,
            wake,
            node_bytes,
            materialize_only,
            admitted_at,
        } = req;
        let defer = fault
            .map(|(fault, lookahead_observed)| DeferredWork::Fault { fault, lookahead_observed });
        match self.ensure_cold_slot_or_defer(defer, &wake, admitted_at)? {
            FaultOutcome::Resolved(_) => {}
            other => return Ok(other),
        }
        let (image, image_start) = self.image_of(index);
        let disk_id = self.regions[index].disk().map(|d| d.id);
        let allow_ahead = self.regions[index].disk().is_none_or(|d| d.lookahead.window > 0);
        let record_reads = disk_id.is_some() && image.cell().records_reads();
        let pending_discards: Vec<Range<u64>> = self
            .effective_pending_discards(index)
            .iter()
            .filter(|r| r.end > range.start && r.start < range.end)
            .cloned()
            .collect();
        let tenant = Arc::clone(&self.tenant);
        let task_range = range.clone();
        let pending_wake = wake.clone();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
            admitted_at,
            move || {
                Box::pin(async move {
                    if materialize_only {
                        // Pure async pinned read via `OpenCell::read` (no `spawn_blocking`, no
                        // blocking device mutex, extents pinned against concurrent flushes, full
                        // per-cell halt checks; review 387 #2329/#2331, review 389 #2352–2354).
                        let (bytes, tree_epoch) =
                            read_image_bytes_async(image, task_range, pending_discards).await?;
                        return Ok(ColdOutcome::PreparedMaterialized { bytes, tree_epoch });
                    }
                    let (listing, tree_epoch, lease) = prepare_node_listing(PrepareNodeListing {
                        tenant,
                        image,
                        range: task_range,
                        image_start,
                        pending_discards,
                        record_reads,
                        allow_ahead,
                    })
                    .await?;
                    Ok(ColdOutcome::PreparedListing { listing, tree_epoch, lease })
                })
            },
        );
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn admit_or_defer_read_backing_page(
        &mut self,
        fault: Fault,
        index: usize,
        offset: u64,
        wake: Range<u64>,
        admitted_at: Instant,
    ) -> Result<FaultOutcome, Error> {
        let defer = Some(DeferredWork::Fault { fault, lookahead_observed: true });
        match self.ensure_cold_slot_or_defer(defer, &wake, admitted_at)? {
            FaultOutcome::Resolved(_) => {}
            other => return Ok(other),
        }
        let pending_wake = wake.clone();
        bucket_cell::buggify::probe("fdisk_retired_piece_recovered");
        self.spawn_read_backing_page(index, offset, wake, admitted_at);
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn spawn_read_backing_page(
        &mut self,
        index: usize,
        offset: u64,
        wake: Range<u64>,
        admitted_at: Instant,
    ) {
        let ps = page_size();
        let (image, image_start) = self.image_of(index);
        let disk_id = self.regions[index].disk().map(|d| d.id);
        let read_range = image_start + offset..image_start + offset + ps;
        let pending_discards: Vec<Range<u64>> = self
            .effective_pending_discards(index)
            .iter()
            .filter(|r| r.end > read_range.start && r.start < read_range.end)
            .cloned()
            .collect();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::ReadBackingPage { offset, disk_id },
            admitted_at,
            move || {
                Box::pin(async move {
                    let (bytes, tree_epoch) =
                        read_image_bytes_async(image, read_range, pending_discards).await?;
                    Ok(ColdOutcome::BackingPage { bytes, tree_epoch })
                })
            },
        );
    }

    /// Schedules single-flight deferred dying-extent reclamation off the demand-fault critical path
    /// on a blocking thread tracked by `Disk::lookahead_tracker` (cancelled and joined before
    /// `detach_disk` closes `BlockDevice`; review 393 #2377, review 395 #2403/#2405, review 396
    /// #2413/#2414/#2415).
    #[cfg(target_os = "linux")]
    pub(super) fn maybe_spawn_deferred_reclaim(&self, index: usize) {
        let Some(disk) = self.regions[index].disk() else {
            return;
        };
        disk.lookahead_tracker.schedule_reclaim_if_needed(&self.runtime, disk.blocks.blocks());
    }

    /// Completes one finished asynchronous cold fault: validates mapping state, `tree_epoch`,
    /// device failure, cell halt, writeback failure, and extent retirement, applies any prepared
    /// mapping or materialized bytes, installs present pages (re-enqueuing on eviction race without
    /// blocking), wakes parked vCPUs, triggers off-path deferred reclamation if needed, and
    /// records the full admission-to-wake latency (board 15558, review 380 #2297/#2298/#2306,
    /// review 389 #2355/#2356, review 393 #2373/#2374/#2377/#2382, review 395 #2399/#2401/#2402,
    /// review 396 #2408/#2411/#2412).
    #[cfg(target_os = "linux")]
    pub(super) fn finish_cold_fault(
        &mut self,
        done: ColdFaultDone,
    ) -> Result<ColdFinishOutcome, Error> {
        let Some(pending) = self.cold.inflight.remove(&done.id) else {
            return Ok(if self.cold.cancelled.load(Ordering::Acquire) {
                ColdFinishOutcome::Disconnected
            } else {
                ColdFinishOutcome::Done
            });
        };
        crate::metrics::dec_uffd_faults_in_flight(1);
        let index = pending.index;
        let admitted_at = pending.admitted_at;
        let wake = pending.wake.clone();
        bucket_cell::buggify::maybe_yield_sync("mem::cold_fault_hydration");
        match self.finish_cold_fault_inner(pending, done.result) {
            Ok(ColdFinishOutcome::Done) => {
                let (start, len) = (wake.start, wake.end - wake.start);
                let wake_res =
                    self.uffd().wake(start, len).map_err(|err| Error::io("waking faults", err));
                crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), wake_res.is_err());
                wake_res?;
                self.maybe_spawn_deferred_reclaim(index);
                Ok(ColdFinishOutcome::Done)
            }
            Ok(ColdFinishOutcome::Requeued) => {
                // Re-enqueued asynchronously (eviction race, stale epoch, or over-budget disk
                // materialization): the replacement task carries `admitted_at`. If the prior
                // snapshot lease was dropped on requeue, trigger deferred reclaim if eligible.
                self.maybe_spawn_deferred_reclaim(index);
                Ok(ColdFinishOutcome::Requeued)
            }
            Ok(ColdFinishOutcome::Disconnected) => Ok(ColdFinishOutcome::Disconnected),
            Err(err) => {
                crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), true);
                Err(err)
            }
        }
    }

    /// Inner completion handler returning [`ColdFinishOutcome`].
    #[cfg(target_os = "linux")]
    pub(super) fn finish_cold_fault_inner(
        &mut self,
        pending: PendingColdFault,
        result: Result<ColdOutcome, Error>,
    ) -> Result<ColdFinishOutcome, Error> {
        let outcome = result?;
        let index = pending.index;
        match (pending.work, outcome) {
            (ColdWork::BringIn { installs, leases }, ColdOutcome::BroughtIn) => {
                match self.try_install_all_or_requeue(
                    index,
                    installs,
                    pending.wake,
                    pending.admitted_at,
                    false,
                    leases,
                )? {
                    FaultOutcome::Resolved(_) => Ok(ColdFinishOutcome::Done),
                    FaultOutcome::Pending(_) | FaultOutcome::Coalesced(_) => {
                        Ok(ColdFinishOutcome::Requeued)
                    }
                    FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                }
            }
            (ColdWork::BringIn { installs, leases }, ColdOutcome::BringInNotFound) => {
                drop(leases);
                self.check_image_healthy(index, "reading retired image page")?;
                // Board 15793: an unpinned `BringIn` on an already-mapped image node raced with
                // `BlockDevice` freeing the old extent. Re-read the faulting page via
                // `ReadBackingPage` (which acquires a `PinnedRuns` lease on the current tree): a
                // superseded extent recovers cleanly, while a genuinely missing live extent still
                // fails hard with `ENOENT`.
                let ps = page_size();
                if installs.len() == 1 && installs[0].1 == ps {
                    let offset = installs[0].0;
                    if self.regions[index].layout.is_unmapped(offset)
                        || self.regions[index].disk().is_some_and(|disk| offset >= disk.size)
                        || self.regions[index].layout.is_unregistered_zeros(offset)
                    {
                        return Ok(ColdFinishOutcome::Done);
                    }
                    self.spawn_read_backing_page(index, offset, pending.wake, pending.admitted_at);
                    return Ok(ColdFinishOutcome::Requeued);
                }
                Err(Error::cell("paging in", Errno::ENOENT))
            }
            (
                ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
                ColdOutcome::PreparedListing { listing, tree_epoch, lease },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches
                    || self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                {
                    drop(listing);
                    drop(lease);
                    return Ok(ColdFinishOutcome::Done);
                }
                // Validate that no terminal root-commit/writeback failure, cell halt, `rewrite()`,
                // or `Ordered` / VQ flush invalidated this snapshot BEFORE `send_map` publishes
                // the node, WITHOUT calling `drain_disk` on the VM thread (review 389 #2353/#2355,
                // review 393 #2373/#2382, review 395 #2399/#2401/#2402, review 396 #2408/#2411).
                if let Err(err) = self.check_image_healthy(index, &format!("mapping node {node}")) {
                    drop(listing);
                    drop(lease);
                    return Err(err);
                }
                let blocks = self.image_of(index).0;
                if tree_epoch != blocks.tree_epoch()
                    || listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
                {
                    drop(listing);
                    drop(lease);
                    return match self.admit_or_defer_prepare_node(PrepareNodeRequest {
                        fault: None,
                        index,
                        node,
                        range,
                        from_to,
                        wake: pending.wake,
                        node_bytes,
                        materialize_only: false,
                        admitted_at: pending.admitted_at,
                    })? {
                        FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                        _ => Ok(ColdFinishOutcome::Requeued),
                    };
                }
                let windows = self.regions[index].is_window();
                let budget = if windows { self.budget.windows } else { self.budget.memory };
                let steps = self.lay_out(index, &listing.entries);
                if self.mappings(windows) > budget {
                    self.regions[index].layout.undo(steps);
                    drop(listing);
                    drop(lease);
                    if self.regions[index].disk().is_some() {
                        return match self.admit_or_defer_prepare_node(PrepareNodeRequest {
                            fault: None,
                            index,
                            node,
                            range,
                            from_to,
                            wake: pending.wake,
                            node_bytes,
                            materialize_only: true,
                            admitted_at: pending.admitted_at,
                        })? {
                            FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                            _ => Ok(ColdFinishOutcome::Requeued),
                        };
                    }
                    // Fence all other in-flight cold preparations before `map_node` -> `rewrite()`
                    // mutates the shared guest-RAM `BlockDevice` root (review 387 finding 2333,
                    // review 389 finding 2356).
                    if !self.drain_inflight_faults()? {
                        return Ok(ColdFinishOutcome::Disconnected);
                    }
                    if self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node)) {
                        return Ok(ColdFinishOutcome::Done);
                    }
                    self.map_node(index, node)?;
                    return Ok(ColdFinishOutcome::Done);
                }
                drop(steps);
                // Keep `lease` alive through `apply_nodes_listing` (`send_map` + install + any
                // requeued `BringIn`) without ever remapping after publication (review 395 #2399,
                // review 396 #2408).
                let mut listing = listing;
                let placed = std::mem::take(&mut listing.placed);
                match self.apply_nodes_listing(ApplyListing {
                    index,
                    nodes_placed: vec![(node, placed)],
                    from_to,
                    wake: pending.wake,
                    listing,
                    leases: vec![lease],
                    admitted_at: pending.admitted_at,
                    allow_defer: false,
                    is_hot: false,
                })? {
                    FaultOutcome::Resolved(_) => Ok(ColdFinishOutcome::Done),
                    FaultOutcome::Pending(_) | FaultOutcome::Coalesced(_) => {
                        Ok(ColdFinishOutcome::Requeued)
                    }
                    FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                }
            }
            (
                ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
                ColdOutcome::PreparedMaterialized { bytes, tree_epoch },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches
                    || self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                {
                    return Ok(ColdFinishOutcome::Done);
                }
                self.check_image_healthy(index, &format!("materializing node {node}"))?;
                let blocks = self.image_of(index).0;
                if tree_epoch != blocks.tree_epoch() {
                    return match self.admit_or_defer_prepare_node(PrepareNodeRequest {
                        fault: None,
                        index,
                        node,
                        range,
                        from_to,
                        wake: pending.wake,
                        node_bytes,
                        materialize_only: true,
                        admitted_at: pending.admitted_at,
                    })? {
                        FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                        _ => Ok(ColdFinishOutcome::Requeued),
                    };
                }
                self.install_materialized_bytes(index, node, from_to.start, &bytes)?;
                self.check_image_healthy(index, &format!("materializing node {node}"))?;
                Ok(ColdFinishOutcome::Done)
            }
            (
                ColdWork::ReadBackingPage { offset, disk_id },
                ColdOutcome::BackingPage { bytes: page, tree_epoch },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches || self.regions[index].layout.is_unmapped(offset) {
                    return Ok(ColdFinishOutcome::Done);
                }
                self.check_image_healthy(
                    index,
                    &format!("installing backing page at {offset:#x}"),
                )?;
                let blocks = self.image_of(index).0;
                // If an `Ordered` flush committed a new tree epoch while we were reading, wake
                // without installing stale bytes so the guest re-faults cleanly against the new
                // root (and checks `has_pending_disk_commits`).
                if tree_epoch != blocks.tree_epoch() {
                    return Ok(ColdFinishOutcome::Done);
                }
                let address = self.regions[index].described.base_host_virt_addr + offset;
                match self.uffd().copy_dontwake(address, &page, false) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(err) => {
                        return Err(Error::io(
                            format!("installing backing page at {address:#x}"),
                            err,
                        ));
                    }
                }
                self.check_image_healthy(
                    index,
                    &format!("installing backing page at {offset:#x}"),
                )?;
                Ok(ColdFinishOutcome::Done)
            }
            _ => unreachable!("mismatched ColdWork and ColdOutcome"),
        }
    }

    /// Non-blockingly drains all already-completed asynchronous cold faults (board 15558).
    /// Returns `true` if at least one cold fault was completed.
    #[cfg(target_os = "linux")]
    pub(super) fn drain_ready_cold_faults(&mut self) -> Result<bool, Error> {
        let mut drained = false;
        while let Ok(done) = self.cold.done_rx.try_recv() {
            let outcome = self.finish_cold_fault(done)?;
            drained = true;
            if outcome == ColdFinishOutcome::Disconnected {
                break;
            }
        }
        Ok(drained)
    }

    /// Blocks until at least one in-flight cold fault completes (used for bounded overload
    /// backpressure and barrier draining; board 15558). Returns `Ok(true)` if one fault completed,
    /// or `Ok(false)` if the VM disconnected (`self.gone` or a nested drain aborted on
    /// disconnect; review 380 #2293, review 389 #2356).
    #[cfg(target_os = "linux")]
    pub(super) fn wait_one_cold_fault(&mut self) -> Result<bool, Error> {
        loop {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err(Error::cancelled("the daemon drains"));
            }
            if let Ok(done) = self.cold.done_rx.try_recv() {
                return Ok(self.finish_cold_fault(done)? != ColdFinishOutcome::Disconnected);
            }
            if self.gone.load(Ordering::Acquire) || self.cold.cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            match self.cold.done_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(done) => {
                    return Ok(self.finish_cold_fault(done)? != ColdFinishOutcome::Disconnected);
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::internal("cold fault completion channel closed"));
                }
            }
        }
    }

    /// Synchronously resolves one [`DeferredColdFault`], preserving multi-page `BringIn`
    /// continuations, whole-node wake ranges, and end-to-end queue latency metrics.
    #[cfg(target_os = "linux")]
    pub(super) fn resolve_deferred_cold_fault_sync(
        &mut self,
        deferred: DeferredColdFault,
    ) -> Result<(), Error> {
        let DeferredColdFault { wake, admitted_at, work } = deferred;
        let res: Result<(), Error> = match work {
            DeferredWork::Fault { fault, .. } => {
                match self.fault_inner(fault, false, admitted_at, true, false) {
                    Ok(FaultOutcome::Resolved(woken)) => self.wake_uncovered(&wake, woken.as_ref()),
                    Ok(_) => Ok(()),
                    Err(err) => Err(err),
                }
            }
            DeferredWork::BringIn { index, installs, leases } => (|| {
                let ps = page_size();
                let allow_stale = self.regions[index].of_an_image() && leases.is_empty();
                self.check_image_healthy(index, "installing deferred pages")?;
                for (offset, len) in installs {
                    if !allow_stale {
                        self.install_dontwake(index, offset, len)?;
                        continue;
                    }
                    let mut cur_off = offset;
                    let mut cur_len = len;
                    while cur_len > 0 {
                        let Some((stale_off, rem_len)) =
                            self.install_dontwake_wp_or_stale(index, cur_off, cur_len, false)?
                        else {
                            break;
                        };
                        if !self.regions[index].layout.is_unmapped(stale_off)
                            && !self.regions[index]
                                .disk()
                                .is_some_and(|disk| stale_off >= disk.size)
                            && !self.regions[index].layout.is_unregistered_zeros(stale_off)
                        {
                            self.install_backing_page_sync(index, stale_off, false)?;
                        }
                        cur_off = stale_off + ps;
                        cur_len = rem_len.saturating_sub(ps);
                    }
                }
                self.check_image_healthy(index, "installing deferred pages")?;
                drop(leases);
                self.maybe_spawn_deferred_reclaim(index);
                self.uffd()
                    .wake(wake.start, wake.end - wake.start)
                    .map_err(|err| Error::io("waking deferred faults", err))
            })(),
        };
        crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), res.is_err());
        res
    }

    /// Barrier fence: waits for all in-flight asynchronous cold UFFD page-ins to install and wake,
    /// and synchronously resolves any deferred cold faults (preserving multi-page `BringIn`
    /// continuations and whole-node wake ranges, and recording their end-to-end queue latency;
    /// review 387 #2338, review 389 #2351 & #2356) before any state-mutating operation.
    /// Returns `Ok(true)` only when fully fenced with no disconnect, or `Ok(false)` if the VM
    /// disconnected (`self.gone` / `self.cold_cancelled`), aborting any remaining cold tasks.
    #[cfg(target_os = "linux")]
    pub(super) fn drain_inflight_faults(&mut self) -> Result<bool, Error> {
        bucket_cell::buggify::maybe_yield_sync("mem::drain_inflight_faults");
        if self.gone.load(Ordering::Acquire) || self.cold.cancelled.load(Ordering::Acquire) {
            self.abort_remaining_cold_faults();
            return Ok(false);
        }
        while !self.cold.inflight.is_empty() {
            if !self.wait_one_cold_fault()? {
                self.abort_remaining_cold_faults();
                return Ok(false);
            }
        }
        while let Some(deferred) = self.cold.deferred.pop_front() {
            if self.gone.load(Ordering::Acquire) || self.cold.cancelled.load(Ordering::Acquire) {
                self.abort_remaining_cold_faults();
                return Ok(false);
            }
            self.resolve_deferred_cold_fault_sync(deferred)?;
        }
        if self.gone.load(Ordering::Acquire) || self.cold.cancelled.load(Ordering::Acquire) {
            self.abort_remaining_cold_faults();
            return Ok(false);
        }
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn abort_remaining_cold_faults(&mut self) {
        self.cold.cancelled.store(true, Ordering::Release);
        if !self.cold.inflight.is_empty() {
            let count = self.cold.inflight.len() as u64;
            for (_, pending) in self.cold.inflight.drain() {
                pending.handle.abort();
            }
            crate::metrics::dec_uffd_faults_in_flight(count);
        }
        self.cold.deferred.clear();
    }

    /// Aborts every in-flight cold fault task, awaits their cancellation so held `CellBlocks` /
    /// `OpenCell` references drop, and drains any already-queued `ColdOutcome` results (whose
    /// `PinnedLease` holds `AsyncCell`) from `cold_done_rx` before `detach_disk` replies (review
    /// 462 #2946).
    #[cfg(target_os = "linux")]
    pub(super) fn abort_and_drain_cold_faults(&mut self) {
        self.cold.cancelled.store(true, Ordering::Release);
        let mut handles = Vec::new();
        if !self.cold.inflight.is_empty() {
            let count = self.cold.inflight.len() as u64;
            for (_, pending) in self.cold.inflight.drain() {
                pending.handle.abort();
                handles.push(pending.handle);
            }
            crate::metrics::dec_uffd_faults_in_flight(count);
        }
        if !handles.is_empty() {
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            self.runtime.block_on(async {
                for handle in handles {
                    // The background task can be cancelled during teardown.
                    let _ = handle.await;
                }
            });
        }
        while self.cold.done_rx.try_recv().is_ok() {}
        self.cold.deferred.clear();
    }

    /// Brings in every distinct part spanned by `ranges` in region `index` concurrently so
    /// multi-extent and multi-part nodes read from local disk cache, peers, or object storage in
    /// parallel rather than serially page-by-page (board 15486).
    pub(super) fn prefetch_pieces(&self, index: usize, ranges: &[(u64, u64)]) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        if matches!(self.filling, Filling::Closed) {
            return Ok(());
        }
        if matches!(self.filling, Filling::Eager) {
            return Ok(());
        }
        let ps = page_size();
        let region = &self.regions[index];
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    fetches.push(piece.cached.clone().bring_in(page));
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        if fetches.is_empty() {
            return Ok(());
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        self.runtime
            .block_on(futures::future::try_join_all(fetches))
            .map_err(|errno| Error::cell("paging in", errno))?;
        Ok(())
    }

    /// Pages in the parts that `pieces` map, each at its placement, for a VM process with no
    /// userfaultfd, whose kernel faults its pages in from them (board 15017): pinned as they were
    /// placed, they stay. Called before `send_map` so a page-in failure never leaves the VM
    /// partially remapped (review 242 finding 1259).
    pub(super) fn page_in_pieces(&self, pieces: &[(u64, Piece)]) -> Result<(), Error> {
        let ps = page_size();
        let mut fetches = Vec::new();
        for (_, piece) in pieces {
            let mut page = piece.page;
            let end_page = piece.page + piece.len.div_ceil(ps);
            while page < end_page {
                let step = piece.cached.brought_in_with(page);
                fetches.push(piece.cached.clone().bring_in(page));
                page = page.saturating_add(step);
            }
        }
        if fetches.is_empty() {
            return Ok(());
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        self.runtime
            .block_on(futures::future::try_join_all(fetches))
            .map_err(|errno| Error::cell("paging in", errno))?;
        Ok(())
    }
}
