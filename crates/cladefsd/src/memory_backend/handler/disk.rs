// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! An attached `F_DISK` window: attaching, resizing, committing, draining, discarding and
//! detaching it.

use super::*;

/// Effective discard overlay returned by [`Vm::effective_pending_discards`], borrowing either
/// `disk.pending_discards` or `CommitWorker`'s precomputed `Arc<[Range<u64>]>` summary with zero
/// heap allocation in the common case (review 857 #5009).
pub(super) enum EffectiveDiscards<'a> {
    Borrowed(&'a [Range<u64>]),
    #[cfg(target_os = "linux")]
    Shared(Arc<[Range<u64>]>),
    #[cfg(target_os = "linux")]
    Owned(Vec<Range<u64>>),
}

impl std::ops::Deref for EffectiveDiscards<'_> {
    type Target = [Range<u64>];

    fn deref(&self) -> &[Range<u64>] {
        match self {
            Self::Borrowed(slice) => slice,
            #[cfg(target_os = "linux")]
            Self::Shared(arc) => arc,
            #[cfg(target_os = "linux")]
            Self::Owned(vec) => vec,
        }
    }
}

/// A window that is its cell's block device, byte for byte (doc-4's `F_DISK`, board 14870): served
/// from the cell's image (contiguous unregistered `Entry::Zeros` for all-hole spans with 2 MiB
/// THP, `Entry::Lazy` for populated nodes mapped on demand). Guest dirty pages are tracked by the
/// guest driver and sent via `VIRTIO_EXTENT_COMMIT_DIRTY` (zero UFFD-WP faults on commits);
/// snapshot/quiesce commits scan all non-lazy spans via `PAGEMAP_SCAN`.
pub(super) struct Disk {
    #[cfg(target_os = "linux")]
    pub(super) monitor: Arc<disk_metrics::Monitor>,
    /// Monotonic per-VM disk identity so async commit queue entries and errors never cross between
    /// a detached disk and a newly attached disk on the same window region (board 15487).
    #[cfg(target_os = "linux")]
    pub(super) id: u64,
    /// `BlockDevice` paired with its [`AsyncCell`] so `blocks` (`OpenCellDevice` ->
    /// `Arc<OpenCell>`) always drops before `cell`, releasing the final `OpenCell` asynchronously
    /// on `runtime` (board 15747).
    pub(super) blocks: CellBlocks,
    /// The disk image's nodes mapped, by index, and the parts each placed.
    pub(super) nodes: HashMap<u64, Placed>,
    /// Sorted, disjoint byte ranges within `0..size` that are currently mapped as `Entry::Lazy`
    /// (unmaterialized). Every `node_bytes`-aligned node is either 100% lazy (in `lazy_ranges`)
    /// or 100% mapped (initial `Entry::Zeros`, `map_node`, or `materialize_disk_node`).
    pub(super) lazy_ranges: Vec<Range<u64>>,
    /// Current logical size of the disk in bytes (whole host pages, `<= region.described.size`).
    pub(super) size: u64,
    /// When true, mutations (`commit`, `discard`, `resize`, and direct `F_COMMIT_VQ` flushes)
    /// are refused with `EROFS`.
    pub(super) read_only: bool,
    /// Window byte offsets (page-aligned) of pages that hit a transient WP fault during reclaim
    /// or discard-collapse (empty in normal operation).
    pub(super) dirty: BTreeSet<u64>,
    /// Last `lru_gen` at which each image node had committed writes, WP faults, or skipped
    /// uncommitted modifications, for LRU victim ordering during reclaim (O(nodes), never per-page).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) node_last_gen: HashMap<u64, u64>,
    /// High-water page budget before clean private nodes are reclaimed after a commit.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) private_budget_pages: u64,
    /// Last time actual private anonymous RSS was measured via `PAGEMAP_SCAN`.
    #[cfg(target_os = "linux")]
    pub(super) last_rss_scan: Option<Instant>,
    /// True when the last reclaim pass made progress yet remained above `target`, shortening the
    /// cooldown to [`RSS_SCAN_BACKLOG_INTERVAL`] until RSS drops below `target` (board 15790).
    #[cfg(target_os = "linux")]
    pub(super) reclaim_backlog: bool,
    /// Committed bytes accumulated since the last RSS scan so heavy write bursts trigger reclaim
    /// promptly without waiting for [`RSS_SCAN_INTERVAL`] (board 15790).
    #[cfg(target_os = "linux")]
    pub(super) committed_bytes_since_rss_scan: u64,
    /// Monotonic count of slow-path commits (`commit_disk_at`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) commit_gen: u64,
    /// Monotonic LRU generation stored in `node_last_gen`, incremented on slow-path commits, WP
    /// faults, and reclaim batches that encounter uncommitted modified nodes so a modified prefix
    /// on a fast-path-only disk (`commit_gen == 0`) always ages past unvisited clean tail nodes
    /// (review 842 #4944).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) lru_gen: u64,
    /// Monotonic counter incremented by `CommitVqWorker` on every `Plan::Fast` enqueue so
    /// background reclaim selects fast-path-only disks and an unpaused empty scan never erases a
    /// concurrent fast-path commit (board 15816, review 461 #2933, review 842 #4939).
    #[cfg(target_os = "linux")]
    pub(super) vq_fast_commit_gen: Arc<AtomicU64>,
    /// Highest `vq_fast_commit_gen` observed by a completed empty reclaim scan (`total_private_pages
    /// == 0`); `next_reclaim_disk` stays eligible whenever `vq_fast_commit_gen >
    /// empty_scan_vq_gen` (review 842 #4939).
    #[cfg(target_os = "linux")]
    pub(super) empty_scan_vq_gen: u64,
    /// Bytes committed on the `CommitVqWorker` fast path since the last RSS scan, shared directly
    /// with `CommitVqWorker` so fast-path `fsync()` never diverts to `Plan::Slow` just to trigger
    /// reclaim (board 16619).
    #[cfg(target_os = "linux")]
    pub(super) vq_fast_bytes_since_rss_scan: Arc<AtomicU64>,
    /// Active incremental background reclaim state (`Scanning` or `Draining`), if any (board
    /// 16619, review 842 #4937).
    #[cfg(target_os = "linux")]
    pub(super) reclaim_state: Option<ReclaimState>,
    /// Sorted, disjoint byte ranges discarded via `discard_disk` since the last commit so lazy
    /// faults on unmaterialized nodes see zeros without flushing `blocks` (review 265 finding
    /// 1462).
    pub(super) pending_discards: Vec<Range<u64>>,
    /// Whether a commit failed: each later commit is refused (`EIO`) rather than lose writes
    /// unsaid.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) failed: bool,
    /// Host-side sequential logical-node lookahead state (board 15559).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) lookahead: DiskLookahead,
    /// Tracks active background lookahead tasks and their handles so `detach_disk` can abort and
    /// fence until every upgraded `Arc<BlockDevice>` / `Arc<OpenCell>` has dropped (review 380
    /// finding 2299).
    #[cfg(target_os = "linux")]
    pub(super) lookahead_tracker: Arc<LookaheadTracker>,
    /// Set to `true` on `detach_disk`, `discard_disk`, `resize_disk`, or `Disk::drop` so any
    /// in-flight background lookahead task stops immediately without extending cell lifetimes.
    #[cfg(target_os = "linux")]
    pub(super) lookahead_cancel: Arc<AtomicBool>,
    /// Commit breakdown, logged once as the disk goes.
    pub(super) stats: DiskStats,
}

impl Disk {
    #[cfg(target_os = "linux")]
    pub(super) fn reclaim_event(
        &self,
        range: Range<u64>,
        reason: &str,
        wp: bool,
        event_count: &AtomicU64,
    ) {
        let count = event_count.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        // Unflushed mmap stores and contention are routine. Sample them without
        // flooding logs or formatting a diagnostic on every skipped node.
        if count.is_power_of_two() {
            let node = range.start / node_bytes(&self.blocks);
            log::info!(
                "disk reclaim disk={} cell={} node={node} range={range:#x?} reason={reason} count={count} dirty={} wp={wp} node_gen={:?} gen={} vq_gen={}",
                self.id,
                self.monitor.cell,
                self.dirty.range(range.clone()).next().is_some(),
                self.node_last_gen.get(&node),
                self.lru_gen,
                self.vq_fast_commit_gen.load(Ordering::Acquire)
            );
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn verified_reclaim(
        &self,
        wp: &ReclaimWpState,
        scan_gen: u64,
        result: Option<Result<ReclaimVerified, Error>>,
    ) -> Result<ReclaimVerified, Error> {
        let counters = &self.monitor.counters;
        let result = result.unwrap_or_else(|| {
            Err(Error::conflict(
                self.monitor.violation(self.id, "reclaim verifier disconnected".into()),
            ))
        });
        let verified = result.inspect_err(|err| {
            counters.reclaim_errors.fetch_add(1, Ordering::Relaxed);
            log::error!("disk reclaim verification disk={} cell={} wp=true ranges={:#x?} dirty_pages={} scan_gen={scan_gen} gen={} error={err}",
                self.id, self.monitor.cell, wp.protect_ranges, self.dirty.len(), self.lru_gen);
        })?;
        for (_, range) in &verified.modified {
            self.reclaim_event(range.clone(), "guest_modified", true, &counters.reclaim_modified);
        }
        ReclaimGuard {
            monitor: &self.monitor,
            id: self.id,
            scan_gen,
            protected: &wp.protect_ranges,
            dirty: &self.dirty,
            node_last_gen: &self.node_last_gen,
            lazy_ranges: &self.lazy_ranges,
        }
        .check(&verified.clean)?;
        Ok(verified)
    }

    /// Fault listings replace whole lazy nodes, never a materialized sibling.
    #[cfg(target_os = "linux")]
    pub(super) fn check_listing(&self, range: Range<u64>) -> Result<(), Error> {
        let dirty = self.dirty.range(range.clone()).next();
        if !self.is_range_lazy(range.clone()) || dirty.is_some() {
            return Err(Error::conflict(self.monitor.conflict(
                self.id,
                format!(
                    "listing over live data range={range:#x?} dirty={dirty:?} gen={}",
                    self.lru_gen
                ),
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn cancel_and_reset_lookahead(&mut self) {
        self.lookahead.reset();
        self.lookahead_cancel.store(true, Ordering::Release);
        self.lookahead_tracker.abort_all();
        self.lookahead_cancel = Arc::new(AtomicBool::new(false));
    }

    /// Cancels all lookahead tasks, aborts their futures, and blocks until every task guard has
    /// dropped (guaranteeing no upgraded `Arc<BlockDevice>` or `Arc<OpenCell>` survives past
    /// `detach_disk`; review 380 finding 2299). Returns whether any task/reclaim remained active
    /// under the tracker mutex on exit (always `false`).
    #[cfg(target_os = "linux")]
    pub(super) fn stop_and_wait_lookahead(&mut self) -> bool {
        self.lookahead.reset();
        self.lookahead_cancel.store(true, Ordering::Release);
        self.lookahead_tracker.abort_and_wait()
    }
    pub(super) fn is_lazy(&self, offset: u64) -> bool {
        let idx = self.lazy_ranges.partition_point(|r| r.end <= offset);
        self.lazy_ranges.get(idx).is_some_and(|r| r.contains(&offset))
    }

    /// Returns `true` iff every byte in non-empty `range` is currently covered by `lazy_ranges`
    /// (unmaterialized `Entry::Lazy`, never an initial unregistered `Entry::Zeros` span or already
    /// mapped node; board 15654).
    #[cfg(target_os = "linux")]
    pub(super) fn is_range_lazy(&self, range: Range<u64>) -> bool {
        covers(&self.lazy_ranges, range)
    }

    pub(super) fn add_lazy(&mut self, range: Range<u64>) {
        add_range(&mut self.lazy_ranges, range);
    }

    pub(super) fn remove_lazy(&mut self, range: Range<u64>) {
        sub_range(&mut self.lazy_ranges, range);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn next_lru_gen(&mut self) -> u64 {
        self.lru_gen = self.lru_gen.saturating_add(1);
        self.lru_gen
    }

    #[cfg(target_os = "linux")]
    pub(super) fn note_touched_node(&mut self, node: u64, generation: u64) {
        let entry = self.node_last_gen.entry(node).or_insert(0);
        *entry = (*entry).max(generation);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn note_touched_runs(&mut self, runs: &[Range<u64>], nb: u64, generation: u64) {
        for run in runs {
            if run.is_empty() {
                continue;
            }
            for node in run.start / nb..run.end.div_ceil(nb) {
                self.note_touched_node(node, generation);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn rss_scan_due(&self) -> bool {
        let bytes = self
            .committed_bytes_since_rss_scan
            .saturating_add(self.vq_fast_bytes_since_rss_scan.load(Ordering::Acquire));
        if bytes >= RSS_RECLAIM_FAST_BYTES {
            return true;
        }
        let interval =
            if self.reclaim_backlog { RSS_SCAN_BACKLOG_INTERVAL } else { rss_scan_interval() };
        self.last_rss_scan.is_none_or(|t| t.elapsed() >= interval)
    }
}

#[derive(Default)]
pub(super) struct DiskStats {
    pub(super) commits: u64,
    pub(super) pages: u64,
    pub(super) wp_faults: u64,
    pub(super) wp_ns: u64,
    pub(super) read_ns: u64,
    pub(super) write_ns: u64,
    pub(super) flush_ns: u64,
    pub(super) reclaimed_nodes: u64,
    pub(super) reclaimed_pages: u64,
    pub(super) reclaim_ns: u64,
    pub(super) hot_maps: u64,
    pub(super) hot_nodes: u64,
    pub(super) hot_entries: u64,
    pub(super) send_map_ns: u64,
    pub(super) install_ns: u64,
}

impl DiskStats {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    pub(super) fn add(&mut self, other: &Self) {
        self.commits += other.commits;
        self.pages += other.pages;
        self.wp_faults += other.wp_faults;
        self.wp_ns += other.wp_ns;
        self.read_ns += other.read_ns;
        self.write_ns += other.write_ns;
        self.flush_ns += other.flush_ns;
        self.reclaimed_nodes += other.reclaimed_nodes;
        self.reclaimed_pages += other.reclaimed_pages;
        self.reclaim_ns += other.reclaim_ns;
        self.hot_maps += other.hot_maps;
        self.hot_nodes += other.hot_nodes;
        self.hot_entries += other.hot_entries;
        self.send_map_ns += other.send_map_ns;
        self.install_ns += other.install_ns;
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.stop_and_wait_lookahead() {
            self.monitor.violation(self.id, "lookahead still active at drop".into());
        }
        let s = &self.stats;
        if s.hot_maps > 0 {
            log::info!(
                "cladefsd: disk hot maps={}, nodes={}, entries={}, send_map={:.1}ms, install={:.1}ms",
                s.hot_maps,
                s.hot_nodes,
                s.hot_entries,
                s.send_map_ns as f64 / 1e6,
                s.install_ns as f64 / 1e6,
            );
        }
        if s.commits > 0 {
            let f = self.blocks.flush_stats();
            log::info!(
                "cladefsd: disk {} commits, {} pages ({} wp faults, reclaimed {} nodes / {} pages in {:.1}ms): \
                 wp {:.1}ms, read {:.1}ms, write {:.1}ms, flush {:.1}ms \
                 (flushes={}, journal={}, sparse_chunks={}, plan_sparse={:.1}ms, plan_rest={:.1}ms, write_commit={:.1}ms, free={:.1}ms, apply={:.1}ms)",
                s.commits,
                s.pages,
                s.wp_faults,
                s.reclaimed_nodes,
                s.reclaimed_pages,
                s.reclaim_ns as f64 / 1e6,
                s.wp_ns as f64 / 1e6,
                s.read_ns as f64 / 1e6,
                s.write_ns as f64 / 1e6,
                s.flush_ns as f64 / 1e6,
                f.flushes,
                f.journal_flushes,
                f.sparse_chunks,
                f.plan_sparse_ns as f64 / 1e6,
                f.plan_rest_ns as f64 / 1e6,
                f.write_commit_ns as f64 / 1e6,
                f.free_ns as f64 / 1e6,
                f.apply_ns as f64 / 1e6,
            );
        }
    }
}

impl Vm {
    /// Returns sorted, disjoint discard ranges that must be overlaid on reads of `disk.blocks`:
    /// uncommitted `disk.pending_discards` plus any committed-but-unflushed `Ordered` discards in
    /// `CommitWorker` (net of subsequent queued writes; board 16673, review 857 #5009). Callers
    /// must snapshot this BEFORE reading `disk.blocks` so a concurrent async discard flush
    /// finishing mid-read cannot retire the overlay after stale pre-discard bytes were read
    /// (review 857 #5006).
    pub(super) fn effective_pending_discards(&self, index: usize) -> EffectiveDiscards<'_> {
        let Some(disk) = self.regions[index].disk() else {
            return EffectiveDiscards::Borrowed(&[]);
        };
        #[cfg(target_os = "linux")]
        if let Some(worker) = self.committer.as_ref()
            && let Some(queued) = worker.pending_discards(disk.id)
        {
            if disk.pending_discards.is_empty() {
                return EffectiveDiscards::Shared(queued);
            }
            let mut merged = queued.to_vec();
            union_ranges_bulk(&mut merged, &disk.pending_discards);
            return EffectiveDiscards::Owned(merged);
        }
        EffectiveDiscards::Borrowed(&disk.pending_discards)
    }

    /// Makes extent device `device`'s window the block device of `cell`, the cell the device serves
    /// (board 14870): its image opened, sized to `min(cell.capacity, window_len)` if new, of zeros,
    /// and the window listed lazy over `0..size`, its nodes mapped as the guest touches them, as
    /// guest memory's are. What its stream asks before it serves any of its guest's requests; asked
    /// again, returns the attached size. `EBUSY` if the window is another cell's disk already, or
    /// maps extents; `EINVAL` if the image is past the window or not whole pages; `EIO` if the
    /// image can't be opened or made.
    /// Resolves `device` to its region index and verifies it holds an attached `F_DISK` owned by
    /// `cell` (board 15316). Missing window -> `ENOENT`; non-disk window -> `EINVAL`; foreign
    /// cell -> `EBUSY`.
    pub(super) fn disk_mut(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
    ) -> Result<(usize, &mut Disk), Errno> {
        let index = self.window_of(device).ok_or(Errno::ENOENT)?;
        match &mut self.regions[index].kind {
            RegionKind::Disk(disk) => {
                if !disk.blocks.cell().live_cell().is_some_and(|c| Arc::ptr_eq(c, cell)) {
                    return Err(Errno::EBUSY);
                }
                Ok((index, disk))
            }
            RegionKind::Unattached | RegionKind::GuestRam { .. } => Err(Errno::EINVAL),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn ensure_committer(&mut self) -> Result<(), Error> {
        if self.committer.is_none() {
            let memory = self.tenant.daemon().memory.disk_commits.clone();
            let worker = CommitWorker::spawn(&self.guest, memory)?;
            // A replacement worker inherits every still-attached disk's counters.
            worker.flush.state.lock().unwrap_or_else(PoisonError::into_inner).monitors.extend(
                self.regions.iter().filter_map(Region::disk).map(|d| (d.id, d.monitor.clone())),
            );
            self.tenant.daemon().memory_backends.diagnostics.track(&worker.flush);
            self.committer = Some(worker);
        }
        Ok(())
    }

    pub(super) fn attach_disk(
        &mut self,
        device: &str,
        cell: &ImageSource,
        read_only: bool,
    ) -> Result<Result<u64, Errno>, Error> {
        bucket_cell::buggify::probe("fdisk_attach");
        #[cfg(target_os = "linux")]
        if matches!(self.filling, Filling::Closed) {
            return Ok(Err(Errno::EIO));
        }
        if matches!(self.filling, Filling::Eager) {
            return Ok(Err(Errno::ENOTSUP));
        }
        let Some(index) = self.window_of(device) else {
            return Ok(Err(Errno::ENOENT));
        };
        let region = &self.regions[index];
        match &region.kind {
            RegionKind::Disk(disk) => {
                return Ok(if disk.blocks.cell().same(cell) && disk.read_only == read_only {
                    Ok(disk.size)
                } else {
                    Err(Errno::EBUSY)
                });
            }
            RegionKind::Unattached => {}
            RegionKind::GuestRam { .. } => return Ok(Err(Errno::EINVAL)),
        }
        let window_len = region.described.size as u64;
        let ps = page_size();
        let how = crate::disk_image::Opening {
            read_only,
            window: window_len,
            unit: ps,
            max_cached_nodes: Some(DISK_CELL_MAX_CACHED_NODES),
        };
        let block_memory = self.tenant.daemon().memory.block_buffers.clone();
        let opened = match cell {
            ImageSource::Live(live) => cladefs_fs::OpenCellDevice::for_guest_disk(
                live.as_arc().clone(),
            )
            .and_then(|device| crate::disk_image::open(live.as_arc(), device, how, block_memory)),
            ImageSource::Version { reader, .. } if read_only => {
                crate::disk_image::open_version(reader.clone(), how.max_cached_nodes)
            }
            ImageSource::Version { .. } => return Ok(Err(Errno::EROFS)),
        };
        let (blocks, size) = match opened {
            Ok((blocks, size)) if how.fits(size) => (blocks, size),
            Ok((_, size)) => {
                log::warn!(
                    "cladefsd: a disk's image of {size} bytes, not whole {ps}-byte pages within \
                     its window's {window_len}"
                );
                return Ok(Err(Errno::EINVAL));
            }
            Err(err) => {
                return Ok(Err(crate::disk_image::errno_of(
                    &err,
                    format_args!("cell {}", cell.cell()),
                )));
            }
        };
        #[cfg(target_os = "linux")]
        self.ensure_committer()?;
        let available = self.budget.windows.saturating_sub(self.mappings(true));
        let entries = match initial_entries_for(&blocks, 0, size, available.max(1)) {
            Ok(entries) => entries,
            Err(err) => {
                return Ok(Err(crate::disk_image::errno_of(
                    &err,
                    format_args!("cell {}", cell.cell()),
                )));
            }
        };
        let lazy_ranges: Vec<Range<u64>> = entries
            .iter()
            .filter_map(|e| match *e {
                Entry::Lazy { offset, len } => Some(offset..offset + len),
                _ => None,
            })
            .collect();
        #[cfg(target_os = "linux")]
        let disk_id = {
            let id = self.next_disk_id;
            self.next_disk_id = self.next_disk_id.wrapping_add(1).max(1);
            id
        };
        let private_budget_pages = self.reclaim.disk_private_bytes / ps;
        #[cfg(target_os = "linux")]
        let monitor = Arc::new(disk_metrics::Monitor {
            vm: self._live_guard.as_ref().expect("registered before attach").id,
            cell: cell.cell(),
            footprint: cell.live_cell().map(|c| c.disk_footprint()).unwrap_or_default(),
            counters: self.tenant.daemon().memory_backends.diagnostics.counters.clone(),
            failures: Default::default(),
        });
        #[cfg(target_os = "linux")]
        self.committer
            .as_ref()
            .expect("ensured above")
            .flush
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .monitors
            .insert(disk_id, monitor.clone());
        let disk = Disk {
            #[cfg(target_os = "linux")]
            monitor,
            #[cfg(target_os = "linux")]
            id: disk_id,
            blocks: CellBlocks::new(blocks, cell.clone()),
            nodes: HashMap::new(),
            lazy_ranges,
            size,
            read_only,
            dirty: BTreeSet::new(),
            node_last_gen: HashMap::new(),
            private_budget_pages,
            #[cfg(target_os = "linux")]
            last_rss_scan: (private_budget_pages > 0).then(Instant::now),
            #[cfg(target_os = "linux")]
            reclaim_backlog: false,
            #[cfg(target_os = "linux")]
            committed_bytes_since_rss_scan: 0,
            commit_gen: 0,
            lru_gen: 0,
            #[cfg(target_os = "linux")]
            vq_fast_commit_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "linux")]
            empty_scan_vq_gen: 0,
            #[cfg(target_os = "linux")]
            vq_fast_bytes_since_rss_scan: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "linux")]
            reclaim_state: None,
            pending_discards: Vec::new(),
            failed: false,
            lookahead: DiskLookahead::default(),
            #[cfg(target_os = "linux")]
            lookahead_tracker: Arc::new(LookaheadTracker::default()),
            #[cfg(target_os = "linux")]
            lookahead_cancel: Arc::new(AtomicBool::new(false)),
            stats: DiskStats::default(),
        };
        self.regions[index].kind = RegionKind::Disk(disk);
        drop(self.lay_out(index, &entries));
        self.send_map(index, entries, &[])?;
        #[cfg(target_os = "linux")]
        {
            self.refresh_vq_fast_path(index)?;
            self.spawn_disk_tree_warm(index);
        }
        Ok(Ok(size))
    }

    /// Grows extent device `device`'s attached disk to `new_size` bytes (whole host pages,
    /// `<= window_len`): commits the resized [`BlockDevice`] root and exposes `old_size..new_size`
    /// in the VM's window without disturbing any already-mapped or dirty pages below `old_size`.
    pub(super) fn resize_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        new_size: u64,
        set_cell_capacity: bool,
    ) -> Result<Result<(), Errno>, Error> {
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        bucket_cell::buggify::probe("fdisk_resize");
        #[cfg(target_os = "linux")]
        {
            if self.reclaim.active.as_ref().is_some_and(|a| a.index == index) {
                self.settle_active_reclaim()?;
            }
            self.pause_commit_queue(index)?;
            if !self.drain_inflight_faults()? {
                self.resume_commit_queue(index)?;
                return Ok(Err(Errno::EIO));
            }
            self.drain_disk(index)?;
            debug_assert!(self.cold.inflight.is_empty() && self.cold.deferred.is_empty());
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.cancel_and_reset_lookahead();
            }
        }
        let result = self.resize_disk_inner(index, cell, new_size, set_cell_capacity);
        #[cfg(target_os = "linux")]
        self.resume_commit_queue(index)?;
        result
    }

    pub(super) fn resize_disk_inner(
        &mut self,
        index: usize,
        cell: &Arc<OpenCell>,
        new_size: u64,
        set_cell_capacity: bool,
    ) -> Result<Result<(), Errno>, Error> {
        let ps = page_size();
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        if disk.read_only {
            return Ok(Err(Errno::EROFS));
        }
        if disk.failed {
            return Ok(Err(Errno::EIO));
        }
        let old_size = disk.size;
        let window_len = self.regions[index].described.size as u64;
        if new_size == 0 || new_size > window_len || !new_size.is_multiple_of(ps) {
            return Ok(Err(Errno::EINVAL));
        }
        if new_size < old_size {
            return Ok(Err(Errno::ENOTSUP));
        }
        if new_size == old_size {
            return Ok(Ok(()));
        }
        // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree headroom
        // above `new_size`, board 15833) so flushing a full disk across a block-tree height
        // boundary cannot hit `ENOSPC` under the old quota, while the `BlockDevice` root commit
        // atomically persists both `new_size` and the new cell capacity together (board 15661,
        // hotbed review 428 #2676).
        let current_cap = cell.info().map(|info| info.capacity).unwrap_or(0);
        let target_cap = cladefs_core::memory::disk_cell_capacity(new_size).max(current_cap);
        let growth = match cell.stage_capacity_growth(target_cap) {
            Ok(guard) => guard,
            Err(errno) => return Ok(Err(errno)),
        };
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        #[cfg(target_os = "linux")]
        if let Some(state) = disk.reclaim_state.take() {
            finish_reclaim_state(disk, state, ps);
        }
        bucket_cell::buggify::maybe_yield_sync("mem::resize_disk_flush");
        // `disk.blocks` contains only committed state (`pending_discards` are applied only during
        // `commit_disk`), so flushing `resize` persists `new_size` and (when requested by
        // `ResizeCell` or when growing past the current quota) the CoW-padded cell capacity
        // atomically in one commit without shrinking a larger pre-provisioned cell on internal
        // disk-only resizes (board 15269, board 15661, board 15833, hotbed review 429 #2689,
        // review 437 #2770).
        let resized = disk.blocks.resize(new_size).and_then(|()| {
            if set_cell_capacity || growth.is_some() {
                disk.blocks.flush_with_capacity(target_cap)
            } else {
                disk.blocks.flush()
            }
        });
        drop(growth);
        if let Err(err) = resized {
            log::error!("cladefsd: resizing a disk to {new_size} bytes: {err:#}");
            disk.failed = true;
            return Ok(Err(Errno::EIO));
        }
        let nb = node_bytes(&disk.blocks);
        let tail_node = old_size / nb;
        let tail_lazy = disk.is_lazy(tail_node * nb);
        let mut entries = Vec::with_capacity(2);
        let mut added_lazy: Option<Range<u64>> = None;
        if !old_size.is_multiple_of(nb) && tail_lazy {
            // `tail_node` is currently `Entry::Lazy` up to `old_size`: keep the rest of
            // `tail_node` lazy so a later fault in `tail_node` never overwrites guest writes
            // in its grown tail, then map everything past `tail_node` as contiguous zeros.
            let tail_end = ((tail_node + 1) * nb).min(new_size);
            entries.push(Entry::Lazy { offset: old_size, len: tail_end - old_size });
            added_lazy = Some(old_size..tail_end);
            if tail_end < new_size {
                entries.push(Entry::Zeros { offset: tail_end, len: new_size - tail_end });
            }
        } else {
            entries.push(Entry::Zeros { offset: old_size, len: new_size - old_size });
        }
        drop(self.lay_out(index, &entries));
        self.send_map(index, entries, &[])?;
        let disk = self.regions[index].disk_mut().expect("disk checked above");
        if let Some(lazy) = added_lazy {
            disk.add_lazy(lazy);
        }
        disk.size = new_size;
        Ok(Ok(()))
    }

    /// Commits extent device `device`'s disk (board 14870, board 15487, board 16673):
    /// - For guest-tracked `Ordered` commits (`guest_runs: Some(_)`, `!sync`, `!waits_for_wal`,
    ///   and `private_budget_pages > 0`), snapshots dirty pages out of guest RAM via `CopyWorker`
    ///   (streaming >4 MiB commits in bounded 4 MiB chunks with atomic single-`flush()` grouping,
    ///   and carrying any `pending_discards` on chunk 0), appends to the bounded async coalescing
    ///   queue, and replies immediately without draining unrelated cold faults or waiting on
    ///   `BlockDevice::flush()`.
    /// - Otherwise (`guest_runs: None` snapshot/quiesce, `sync: true` for `COMMIT_UPLOADED`,
    ///   `waits_for_wal`, or `private_budget_pages == 0`), drains any queued async commits for
    ///   this disk first and streams + flushes synchronously.
    /// `EINVAL` if the window is no disk, `EBUSY` if `cell` does not own it, `EIO` if the image
    /// fails to be written, which fails the disk.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn commit_disk(
        &mut self,
        _device: &str,
        _cell: &Arc<OpenCell>,
        _guest_runs: Option<Vec<Range<u64>>>,
        _sync: bool,
    ) -> Result<Result<(), Errno>, Error> {
        Ok(Err(Errno::ENOTSUP))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn commit_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        guest_runs: Option<Vec<Range<u64>>>,
        sync: bool,
    ) -> Result<Result<(), Errno>, Error> {
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        self.pause_commit_queue(index)?;
        let res = self.commit_disk_at(index, guest_runs, sync);
        self.resume_commit_queue(index)?;
        res
    }

    #[cfg(target_os = "linux")]
    pub(super) fn commit_disk_at(
        &mut self,
        index: usize,
        guest_runs: Option<Vec<Range<u64>>>,
        sync: bool,
    ) -> Result<Result<(), Errno>, Error> {
        /// Claims above this size are intersected with `PAGEMAP_SCAN` so a hostile guest claiming
        /// an untouched multi-GiB zero span cannot trigger unbounded reads or allocations.
        const LARGE_DIRTY_CLAIM_BYTES: u64 = 4 << 20;

        let ps = page_size();
        let (read_only, initial_budget) = {
            let Some(disk) = self.regions[index].disk() else {
                return Ok(Err(Errno::EINVAL));
            };
            (disk.read_only, disk.private_budget_pages)
        };
        if read_only {
            return Ok(Err(Errno::EROFS));
        }
        let needs_reclaim_settle =
            self.commit_conflicts_with_active_reclaim(index, guest_runs.as_deref(), sync);
        bucket_cell::buggify::probe(if sync { "fdisk_commit_sync" } else { "fdisk_commit_async" });
        bucket_cell::buggify::probe("fdisk_commit");
        if needs_reclaim_settle {
            self.settle_active_reclaim()?;
        }
        // Only snapshot/quiesce commits, explicit `sync` barriers, and eager zero-budget reclaim
        // need to drain unrelated in-flight cold faults before proceeding; guest-tracked commits
        // (`guest_runs: Some(_)`) only touch already-materialized pages (lazy in-flight faults are
        // excluded by `disk.lazy_ranges`; board 16673).
        if (guest_runs.is_none() || sync || initial_budget == 0) && !self.drain_inflight_faults()? {
            return Ok(Err(Errno::EIO));
        }
        self.harvest_disk_outcomes(index)?;
        let (
            disk_id,
            blocks,
            disk_size,
            nb,
            dirty,
            mut pending_discards,
            budget,
            waits_for_durable,
        ) = {
            let Some(disk) = self.regions[index].disk_mut() else {
                return Ok(Err(Errno::EINVAL));
            };
            if disk.failed {
                return Ok(Err(Errno::EIO));
            }
            let blocks = disk.blocks.clone();
            let nb = node_bytes(&blocks);
            (
                disk.id,
                blocks,
                disk.size,
                nb,
                std::mem::take(&mut disk.dirty),
                disk.pending_discards.clone(),
                disk.private_budget_pages,
                disk.blocks.cell().waits_for_wal(),
            )
        };
        let described = self.regions[index].described.clone();
        self.ensure_committer()?;
        let mut runs = std::mem::take(&mut self.commit_runs_buf);
        runs.clear();
        let base = described.base_host_virt_addr;
        let is_guest_runs = guest_runs.is_some();
        let wp_ns = match guest_runs {
            Some(raw_runs) => {
                let disk = self.regions[index].disk().expect("disk verified above");
                normalize_guest_dirty_runs(
                    raw_runs,
                    &dirty,
                    &disk.lazy_ranges,
                    disk_size,
                    ps,
                    &mut runs,
                );
                let total_claimed: u64 =
                    runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
                let elapsed = if total_claimed > LARGE_DIRTY_CLAIM_BYTES {
                    let t0 = Instant::now();
                    let pagemap =
                        self.guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;
                    let mut filtered: Vec<Range<u64>> = Vec::new();
                    for r in runs.drain(..) {
                        let found = pagemap
                            .runs(base + r.start, base + r.end)
                            .map_err(|err| Error::io("filtering claimed dirty runs", err))?;
                        for pr in found {
                            let s = pr.start - base;
                            let e = pr.end - base;
                            match filtered.last_mut() {
                                Some(last) if last.end == s => last.end = e,
                                _ => filtered.push(s..e),
                            }
                        }
                    }
                    runs = filtered;
                    t0.elapsed().as_nanos() as u64
                } else {
                    0
                };
                if !runs.is_empty()
                    && let Some(disk) = self.regions[index].disk_mut()
                {
                    let touch_gen = disk.next_lru_gen();
                    disk.note_touched_runs(&runs, nb, touch_gen);
                }
                elapsed
            }
            None => {
                // Snapshot / quiesce commit (`Request::Version` / `Mappings { quiescent }` /
                // host-side `Window::commit`): scan all non-lazy spans via `PAGEMAP_SCAN` to
                // capture any uncommitted or un-msynced `mmap` private pages too.
                let t0 = Instant::now();
                let scanned = self.scan_materialized_private(index, disk_size)?;
                let elapsed = t0.elapsed().as_nanos() as u64;
                merge_dirty_runs(&scanned, &dirty, disk_size, ps, &mut runs);
                if !runs.is_empty()
                    && let Some(disk) = self.regions[index].disk_mut()
                {
                    let touch_gen = disk.next_lru_gen();
                    disk.note_touched_runs(&runs, nb, touch_gen);
                }
                elapsed
            }
        };
        let total_bytes: u64 = runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
        let within_lag = match blocks.cell().is_within_lag() {
            Ok(within) => within,
            Err(errno) => {
                self.commit_runs_buf = runs;
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.dirty.extend(dirty);
                }
                return Ok(Err(errno));
            }
        };
        let headroom_tight =
            blocks.cell().disk_headroom_tight(total_bytes, DISK_COMMIT_HEADROOM_MARGIN);
        let can_async = disk_commit_can_async(
            is_guest_runs,
            sync,
            waits_for_durable,
            budget,
            headroom_tight,
            within_lag,
        );
        if can_async {
            if runs.is_empty() && pending_discards.is_empty() {
                self.commit_runs_buf = runs;
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Err(Error::internal("a disk gone as it committed"));
                };
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.stats.commits += 1;
                disk.stats.wp_ns += wp_ns;
                crate::metrics::record_disk_commit(0, wp_ns, 0, 0, 0);
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                return Ok(Ok(()));
            }
            if runs.is_empty() {
                self.commit_runs_buf = runs;
                self.wait_for_flush_condition(|s| {
                    s.queue.len() < MAX_QUEUED_DISK_COMMITS
                        || (s.queue.is_empty() && s.in_flight.is_none())
                })?;
                self.harvest_disk_outcomes(index)?;
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Err(Error::internal("a disk gone as it committed"));
                };
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                let Some(worker) = self.committer.as_ref() else {
                    disk.failed = true;
                    return Ok(Err(Errno::EIO));
                };
                let enqueued = worker.enqueue(QueuedCommit {
                    disk_id,
                    blocks,
                    discards: pending_discards,
                    slices: Vec::new(),
                    bytes: CommitBuf::empty(),
                    flush: true,
                    abort_staged: false,
                })?;
                if !enqueued {
                    self.harvest_disk_outcomes(index)?;
                    if let Some(disk) = self.regions[index].disk_mut() {
                        disk.failed = true;
                    }
                    return Ok(Err(Errno::EIO));
                }
                disk.pending_discards.clear();
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.stats.commits += 1;
                disk.stats.wp_ns += wp_ns;
                crate::metrics::record_disk_commit(0, wp_ns, 0, 0, 0);
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                return Ok(Ok(()));
            }
            let chunk_cap = self.tenant.daemon().memory.disk_commits.async_chunk_cap();
            let chunks: Vec<Vec<Range<u64>>> = if total_bytes <= chunk_cap as u64 {
                vec![runs]
            } else {
                let split = split_runs_into_chunks(&runs, chunk_cap as u64);
                self.commit_runs_buf = runs;
                split
            };
            let num_chunks = chunks.len();
            let mut total_read_ns = 0u64;
            for (ci, chunk_runs) in chunks.into_iter().enumerate() {
                let chunk_bytes: u64 =
                    chunk_runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
                let chunk_len = chunk_bytes as usize;
                let is_last = ci + 1 == num_chunks;
                let reservation = self.wait_for_commit_budget(chunk_len)?;
                let buf = self
                    .committer
                    .as_ref()
                    .expect("commit worker spawned above")
                    .take_buf_reserved(reservation);
                let done =
                    self.run_copy_task(CopyTask::Snapshot { base, runs: chunk_runs, buf })?;
                let (snapshotted, returned_runs) = match done {
                    Some((CopyOutcome::Snapshot(res), runs)) => (res, runs),
                    Some((_, _)) => {
                        unreachable!("snapshot task returned unexpected outcome")
                    }
                    None => (Err(Error::internal("it panicked")), Vec::new()),
                };
                if num_chunks == 1 {
                    self.commit_runs_buf = returned_runs;
                }
                self.harvest_disk_outcomes(index)?;
                let Some(disk) = self.regions[index].disk_mut() else {
                    if ci > 0
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.abort_partial_commit(
                            disk_id,
                            blocks.clone(),
                            "disk disappeared mid-commit".into(),
                        );
                    }
                    return Err(Error::internal("a disk gone as it committed"));
                };
                if disk.failed {
                    if let Ok((_, bytes, _)) = snapshotted
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.recycle_buf(bytes);
                    }
                    if ci > 0
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.abort_partial_commit(
                            disk_id,
                            blocks.clone(),
                            "disk failed mid-commit".into(),
                        );
                    }
                    return Ok(Err(Errno::EIO));
                }
                let (slices, bytes, read_ns) = match snapshotted {
                    Ok(snap) => snap,
                    Err(err) => {
                        log::error!("cladefsd: reading dirty disk pages, failing disk: {err}");
                        disk.failed = true;
                        if let Some(worker) = self.committer.as_ref() {
                            worker.abort_partial_commit(disk_id, blocks.clone(), err.to_string());
                        }
                        return Ok(Err(Errno::EIO));
                    }
                };
                total_read_ns = total_read_ns.saturating_add(read_ns);
                let Some(worker) = self.committer.as_ref() else {
                    disk.failed = true;
                    return Ok(Err(Errno::EIO));
                };
                let chunk_discards =
                    if ci == 0 { std::mem::take(&mut pending_discards) } else { Vec::new() };
                let had_discards = !chunk_discards.is_empty();
                // Check worker panic and per-disk failure atomically under the enqueue lock so a
                // flush failure racing between `harvest_disk_outcomes` and `enqueue` cannot
                // acknowledge a snapshot that `flush_thread` will subsequently discard (review 325).
                let enqueued = worker.enqueue(QueuedCommit {
                    disk_id,
                    blocks: blocks.clone(),
                    discards: chunk_discards,
                    slices,
                    bytes,
                    flush: is_last,
                    abort_staged: false,
                })?;
                if !enqueued {
                    self.harvest_disk_outcomes(index)?;
                    if let Some(disk) = self.regions[index].disk_mut() {
                        disk.failed = true;
                    }
                    return Ok(Err(Errno::EIO));
                }
                if had_discards {
                    disk.pending_discards.clear();
                }
            }
            let Some(disk) = self.regions[index].disk_mut() else {
                return Err(Error::internal("a disk gone as it committed"));
            };
            disk.commit_gen = disk.commit_gen.saturating_add(1);
            disk.stats.commits += 1;
            disk.stats.pages += total_bytes / ps;
            disk.stats.wp_ns += wp_ns;
            disk.stats.read_ns += total_read_ns;
            disk.committed_bytes_since_rss_scan =
                disk.committed_bytes_since_rss_scan.saturating_add(total_bytes);
            crate::metrics::record_disk_commit(total_bytes, wp_ns, total_read_ns, 0, 0);
            if disk.failed {
                return Ok(Err(Errno::EIO));
            }
            return Ok(Ok(()));
        }

        // Synchronous path: drain any earlier queued async commits for this disk first so every
        // earlier commit lands before this barrier, then reserve global commit memory and stream
        // and flush synchronously.
        self.drain_disk(index)?;
        if self.regions[index].disk().is_some_and(|disk| disk.failed) {
            self.commit_runs_buf = runs;
            return Ok(Err(Errno::EIO));
        }
        let stage_cap = self.tenant.daemon().memory.disk_commits.sync_stage_cap();
        let sync_bytes = total_bytes.min(stage_cap as u64) as usize;
        let reservation = self.wait_for_global_commit_budget(sync_bytes)?;
        let done = self.run_copy_task(CopyTask::SyncCommit {
            blocks: blocks.clone(),
            base,
            runs,
            discards: pending_discards,
            wp_ns,
            cancel: self.gone.clone(),
            stage_cap,
            _reservation: reservation,
        })?;
        let (committed, returned_runs) = match done {
            Some((CopyOutcome::Sync(res), runs)) => (res, runs),
            Some((_, _)) => {
                unreachable!("sync commit task returned unexpected outcome")
            }
            None => (
                Err(CommitRunsError {
                    error: anyhow::anyhow!("disk commit task panicked"),
                    rollback_ok: false,
                }),
                Vec::new(),
            ),
        };
        self.commit_runs_buf = returned_runs;
        let Some(disk) = self.regions[index].disk_mut() else {
            return Err(Error::internal("a disk gone as it committed"));
        };
        let eager_reclaim = match committed {
            Ok(stats) => {
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.pending_discards.clear();
                disk.stats.add(&stats);
                disk.committed_bytes_since_rss_scan =
                    disk.committed_bytes_since_rss_scan.saturating_add(total_bytes);
                // Only `disk_private_bytes == 0` (eager reclaim mode) runs reclaim synchronously
                // inside `commit_disk_at`; budgeted disks reclaim incrementally off the `fsync()`
                // reply path on `Vm::run` (board 16619). Skip reclaim if `self.gone` flipped while
                // the copy worker ran (closing `self.filling`).
                disk.private_budget_pages == 0 && !self.gone.load(Ordering::Acquire)
            }
            Err(CommitRunsError { error: err, rollback_ok }) => {
                let errno = disk_commit_errno(&err);
                let cancelled = err.chain().any(|cause| cause.is::<block_device::Cancelled>());
                let recoverable =
                    rollback_ok && !blocks.is_failed() && blocks.cell().halted().is_none();
                if cancelled && recoverable {
                    log::info!(
                        "cladefsd: cancelled unacknowledged disk commit on gone VM \
                         (disk={} cell={})",
                        disk.id,
                        disk.monitor.cell,
                    );
                } else {
                    disk.monitor.failed(disk.id, err);
                }
                if recoverable {
                    // Board 17396: this synchronous commit was never acknowledged and
                    // `BlockDevice::abort_staged` cleanly restored the last committed root.
                    // Restore WP-tracked dirty pages (and keep `pending_discards`) and return the
                    // exact errno (`ENOSPC` stays `ENOSPC`) without permanently killing the disk.
                    disk.dirty.extend(dirty);
                } else {
                    disk.failed = true;
                }
                return Ok(Err(errno));
            }
        };
        if eager_reclaim {
            if self.reclaim.active.is_some() {
                self.settle_active_reclaim()?;
            }
            self.reclaim_disk_private_sync(index)?;
        }
        if self.regions[index].disk().is_some_and(|disk| disk.failed) {
            return Ok(Err(Errno::EIO));
        }
        Ok(Ok(()))
    }

    /// Drains and harvests async flush outcomes for every attached disk from a disconnected
    /// `CommitWorker` before discarding it so another disk's flush failure is never erased if a
    /// fresh worker is later spawned (board 15528, review 343).
    #[cfg(target_os = "linux")]
    pub(super) fn discard_dead_committer(&mut self) {
        let Some(worker) = self.committer.take() else {
            return;
        };
        // Mark the dead committer closed before draining so any already-staged partial prefix
        // (`unflushed_group`) rolls back via `BlockDevice::abort_staged()` and its outcome is
        // harvested before discarding the worker (review 858 #5014).
        worker.close_and_drain_blocking();
        // A VQ may still hold this closed worker when its replacement registers.
        worker.flush.state.lock().unwrap_or_else(PoisonError::into_inner).monitors.clear();
        for i in 0..self.regions.len() {
            let Some(disk_id) = self.regions[i].disk().map(|d| d.id) else {
                continue;
            };
            match worker.take_outcome(disk_id) {
                Ok(Some(outcome)) => {
                    if let Some(disk) = self.regions[i].disk_mut() {
                        disk.stats.add(&outcome.stats);
                        if let Some(err) = outcome.error {
                            log::error!(
                                "cladefsd: async committing disk {disk_id}, failing disk: {err}"
                            );
                            disk.failed = true;
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    log::error!("disk worker stopped disk={disk_id} error={err}");
                    if let Some(disk) = self.regions[i].disk_mut() {
                        disk.failed = true;
                    }
                }
            }
        }
        drop(worker);
    }

    /// Runs `task` on the VM's persistent copy worker while continuing to serve `userfaultfd`
    /// faults (so `process_vm_readv` on unpopulated pages can never deadlock). Returns `Ok(None)`
    /// if the copy worker disconnected/panicked.
    #[cfg(target_os = "linux")]
    pub(super) fn run_copy_task(
        &mut self,
        task: CopyTask,
    ) -> Result<Option<(CopyOutcome, Vec<Range<u64>>)>, Error> {
        let Some(worker) = self.committer.as_ref() else {
            return Ok(None);
        };
        let bell = worker.copy_bell.clone();
        bell.answer();
        if !worker.submit_copy(task) {
            self.discard_dead_committer();
            return Ok(None);
        }
        loop {
            let gone = self.gone.load(Ordering::Acquire);
            if gone {
                // Close `userfaultfd` before waiting on the copy worker so any `process_vm_readv`
                // blocked inside `handle_userfault` on the dead peer's `mm` unblocks immediately
                // with EFAULT instead of deadlocking (review 1511 #6407, review 1513 #6419).
                self.close_uffd_on_dead_peer();
            } else {
                while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                    self.fault_sync(fault)?;
                }
            }
            let recv = match self.committer.as_ref() {
                Some(worker) => worker.try_recv_copy(),
                None => return Ok(None),
            };
            match recv {
                Ok(done) => return Ok(Some(done)),
                Err(TryRecvError::Disconnected) => {
                    self.discard_dead_committer();
                    return Ok(None);
                }
                Err(TryRecvError::Empty) => {}
            }
            if gone {
                bell.wait(100).map_err(|err| Error::io("waiting for copy worker", err))?;
            } else {
                match self.uffd().next(100, Some(bell.fd())) {
                    Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                    Ok(Next::Also) => bell.answer(),
                    Ok(Next::Nothing) => {}
                    Err(err) => return Err(Error::io("its faults", err)),
                }
            }
        }
    }

    /// Waits for `pred` on the async flush worker's shared state while continuing to serve
    /// `userfaultfd` faults synchronously (respecting any active `self.reclaim_wp` write freeze via
    /// [`Vm::fault_sync`]; review 380 findings 2292 & 2294, review 387 finding 2325, review 842
    /// #4936). Once `self.gone` is observed, closes `userfaultfd` (so any worker blocked in
    /// `handle_userfault` unblocks immediately; review 1511 #6407) and waits only on `bell`
    /// (board 18707).
    #[cfg(target_os = "linux")]
    pub(super) fn wait_for_flush_condition<F>(&mut self, pred: F) -> Result<(), Error>
    where
        F: FnMut(&FlushState) -> bool,
    {
        let Some(shared) = self.committer.as_ref().map(CommitWorker::flush_shared) else {
            return Ok(());
        };
        wait_for_flush_with(&shared, pred, |bell| self.poll_uffd_or_bell(bell))
    }

    #[cfg(target_os = "linux")]
    fn poll_uffd_or_bell(&mut self, bell: &Bell) -> Result<(), Error> {
        if self.gone.load(Ordering::Acquire) {
            self.close_uffd_on_dead_peer();
            bell.wait(100).map_err(|err| Error::io("waiting for disk drain", err))?;
            return Ok(());
        }
        while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
            self.fault_sync(fault)?;
        }
        match self.uffd().next(100, Some(bell.fd())) {
            Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
            Ok(Next::Also) => bell.answer(),
            Ok(Next::Nothing) => {}
            Err(err) => return Err(Error::io("its faults", err)),
        }
        Ok(())
    }

    /// Waits until both this VM's per-VM commit queue cap and the daemon-wide [`DiskCommitMemory`]
    /// budget admit `chunk_len` bytes, serving `userfaultfd` faults meanwhile so backpressure
    /// cannot deadlock page-fault handling.
    #[cfg(target_os = "linux")]
    fn wait_for_commit_budget(&mut self, chunk_len: usize) -> Result<CommitReservation, Error> {
        let shared = self.committer.as_ref().expect("commit worker spawned above").flush_shared();
        let memory = shared.memory().clone();
        let _wait_guard = memory.register_waiter(&shared.bell);
        let mut _urgent: Option<UrgentFlushGuard<'_>> = None;
        loop {
            shared.bell.answer();
            let per_vm_ok = {
                let s = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                if s.panicked {
                    return Err(Error::internal("disk commit worker panicked"));
                }
                (s.queued_bytes.saturating_add(s.in_flight_bytes).saturating_add(chunk_len)
                    <= MAX_QUEUED_DISK_COMMIT_BYTES
                    && s.queue.len() < MAX_QUEUED_DISK_COMMITS)
                    || (s.queue.is_empty() && s.in_flight.is_none())
            };
            if per_vm_ok {
                if let Some(reservation) = memory.try_reserve_active(chunk_len) {
                    return Ok(reservation);
                }
                memory.urge_all();
            } else if _urgent.is_none() {
                _urgent = Some(shared.enter_urgent());
            }
            self.poll_uffd_or_bell(&shared.bell)?;
        }
    }

    /// Waits until the daemon-wide [`DiskCommitMemory`] budget admits `bytes` for a synchronous
    /// disk commit, serving `userfaultfd` faults meanwhile.
    #[cfg(target_os = "linux")]
    fn wait_for_global_commit_budget(&mut self, bytes: usize) -> Result<CommitReservation, Error> {
        let shared = self.committer.as_ref().expect("commit worker spawned above").flush_shared();
        let memory = shared.memory().clone();
        if let Some(reservation) = memory.try_reserve_active(bytes) {
            return Ok(reservation);
        }
        let _wait_guard = memory.register_waiter(&shared.bell);
        loop {
            shared.bell.answer();
            if let Some(reservation) = memory.try_reserve_active(bytes) {
                return Ok(reservation);
            }
            memory.urge_all();
            self.poll_uffd_or_bell(&shared.bell)?;
        }
    }

    /// Applies any completed async flush stats/errors for disk region `index`.
    #[cfg(target_os = "linux")]
    pub(super) fn harvest_disk_outcomes(&mut self, index: usize) -> Result<(), Error> {
        let Some(worker) = self.committer.as_ref() else {
            return Ok(());
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        let Some(outcome) = worker.take_outcome(disk_id)? else {
            return Ok(());
        };
        if let Some(disk) = self.regions[index].disk_mut() {
            disk.stats.add(&outcome.stats);
            if let Some(err) = outcome.error {
                log::error!("cladefsd: async committing disk {disk_id}, failing disk: {err}");
                disk.failed = true;
            }
        }
        Ok(())
    }

    /// Returns true if disk region `index` currently has queued, in-flight, or staged partial
    /// async commits.
    #[cfg(target_os = "linux")]
    pub(super) fn has_pending_disk_commits(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_pending(disk_id)
    }

    /// Returns true if disk region `index` currently has an entry queued or in flight in
    /// `CommitWorker` (excluding already-staged `unflushed_group` chunks that are already visible
    /// in `BlockDevice::read`, so nested faults inside a multi-chunk `commit_disk_at` can drain
    /// without deadlocking; review 857 #5004).
    #[cfg(target_os = "linux")]
    pub(super) fn has_queued_or_inflight_disk_commits(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_queued_or_inflight(disk_id)
    }

    /// Returns true if disk region `index` currently has an active in-flight async flush running
    /// on `DiskFlushPool` (`s.in_flight == Some(disk_id)`).
    #[cfg(target_os = "linux")]
    pub(super) fn has_inflight_disk_flush(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_in_flight(disk_id)
    }

    /// Returns sorted, disjoint byte ranges covered by any in-flight or queued async commits for
    /// disk region `index` so reclaim can skip only conflicting ranges without blocking on
    /// continuous writeback elsewhere on the disk (review 851 #4990).
    #[cfg(target_os = "linux")]
    pub(super) fn pending_disk_commit_ranges(&self, index: usize) -> Vec<Range<u64>> {
        let Some(worker) = self.committer.as_ref() else {
            return Vec::new();
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Vec::new();
        };
        worker.pending_ranges(disk_id)
    }

    /// Drains all queued and in-flight async commits for disk region `index` (while serving
    /// `userfaultfd` faults) and harvests their stats and error state.
    #[cfg(target_os = "linux")]
    pub(super) fn drain_disk(&mut self, index: usize) -> Result<(), Error> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight != Some(disk_id)
                && !s.unflushed_group.contains_key(&disk_id)
                && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        })?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all ALREADY-ENQUEUED and in-flight entries for disk region `index` into
    /// `BlockDevice` WITHOUT waiting for `unflushed_group` (which only clears when a suspended
    /// multi-chunk `commit_disk_at` below us on the stack enqueues its final `flush: true` chunk;
    /// review 857 #5004). Used by `install_backing_page_sync` before `blocks.read(...)`.
    #[cfg(target_os = "linux")]
    pub(super) fn drain_disk_queued(&mut self, index: usize) -> Result<(), Error> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight != Some(disk_id) && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        })?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all queued and in-flight async commits for disk region `index` WITHOUT servicing
    /// `userfaultfd` or `pending_faults`, used when the VMM peer process has already exited during
    /// `detach_disk` (board 15816, review 461 #2942).
    #[cfg(target_os = "linux")]
    pub(super) fn drain_disk_no_uffd(&mut self, index: usize) -> Result<(), Error> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        let Some(worker) = self.committer.as_ref() else {
            return Ok(());
        };
        let shared = worker.flush.clone();
        wait_for_flush_with(
            &shared,
            |s| {
                s.in_flight != Some(disk_id)
                    && !s.unflushed_group.contains_key(&disk_id)
                    && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
            },
            |bell| bell.wait(100).map_err(|err| Error::io("waiting for disk drain", err)),
        )?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all queued and in-flight async commits across every attached disk (while serving
    /// `userfaultfd` faults) and harvests their outcomes.
    #[cfg(target_os = "linux")]
    pub(super) fn drain_all_disks(&mut self) -> Result<(), Error> {
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight.is_none() && s.unflushed_group.is_empty() && s.queue.is_empty()
        })?;
        for index in 0..self.regions.len() {
            if self.regions[index].disk().is_some() {
                self.harvest_disk_outcomes(index)?;
            }
        }
        Ok(())
    }

    /// Drains any remaining async commits blocking on the flush worker when the VM process has
    /// already gone (`self.gone == true`), harvesting final stats before `Disk::drop` logs them.
    #[cfg(target_os = "linux")]
    pub(super) fn finish_disk_commits(&mut self) -> Result<(), Error> {
        let Some(worker) = self.committer.as_ref() else {
            return Ok(());
        };
        worker.drain_blocking();
        for index in 0..self.regions.len() {
            self.harvest_disk_outcomes(index)?;
        }
        Ok(())
    }

    /// Discards `len` bytes at `at` of extent device `device`'s disk (board 14870), whole pages:
    /// its image's, which reads zeros there from then on, and the window's, zeros too where the
    /// guest touched it; where it hasn't, its nodes, listed lazy still, map the image's zeros as
    /// it does. Not committed: the next commit is.
    pub(super) fn discard_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        at: u64,
        len: u64,
    ) -> Result<Result<(), Errno>, Error> {
        bucket_cell::buggify::probe("fdisk_discard");
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        // Fence: settle any active reclaim on this disk, pause commit queue, and drain queued async
        // `Ordered` commits before staging a discard so an earlier commit cannot overwrite a later
        // discard in `BlockDevice`.
        #[cfg(target_os = "linux")]
        {
            if self.reclaim.active.as_ref().is_some_and(|a| a.index == index) {
                self.settle_active_reclaim()?;
            }
            self.pause_commit_queue(index)?;
            if !self.drain_inflight_faults()? {
                self.resume_commit_queue(index)?;
                return Ok(Err(Errno::EIO));
            }
            self.drain_disk(index)?;
            debug_assert!(self.cold.inflight.is_empty() && self.cold.deferred.is_empty());
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.cancel_and_reset_lookahead();
            }
        }
        let result = self.discard_disk_inner(index, at, len);
        #[cfg(target_os = "linux")]
        self.resume_commit_queue(index)?;
        result
    }

    pub(super) fn discard_disk_inner(
        &mut self,
        index: usize,
        at: u64,
        len: u64,
    ) -> Result<Result<(), Errno>, Error> {
        let ps = page_size();
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        let size = disk.size;
        if disk.read_only {
            return Ok(Err(Errno::EROFS));
        }
        if disk.failed {
            return Ok(Err(Errno::EIO));
        }
        let end = at.checked_add(len).filter(|&end| end <= size);
        let Some(end) = end.filter(|_| len > 0 && at.is_multiple_of(ps) && len.is_multiple_of(ps))
        else {
            return Ok(Err(Errno::EINVAL));
        };
        let node_bytes = node_bytes(&disk.blocks);
        // Prune only candidates overlapping `at..end` from any in-progress reclaim scan/pass so
        // repeated disjoint trims never reset scan or drain progress (review 849 #4975).
        #[cfg(target_os = "linux")]
        if let Some(state) = disk.reclaim_state.as_mut() {
            let discarded_nodes = at / node_bytes..end.div_ceil(node_bytes);
            match state {
                ReclaimState::Scanning(scan) => scan.prune_nodes(discarded_nodes),
                ReclaimState::Draining(pass) => pass.prune_nodes(discarded_nodes),
            }
        }
        bucket_cell::buggify::maybe_yield_sync("mem::discard_disk");
        bucket_cell::buggify::probe("fdisk_discard");
        // Keep uncommitted discards out of `disk.blocks` until `commit_disk` (recording them in
        // `disk.pending_discards` and overlaying them on reads) so an online `resize_disk` can
        // durably flush `new_size` without committing uncommitted discards ahead of uncommitted
        // guest writes (board 15269, board 15661).
        let mut entries: Vec<Entry> = Vec::new();
        let mut affected_nodes: Vec<u64> = Vec::new();
        for node in at / node_bytes..end.div_ceil(node_bytes) {
            if disk.is_lazy(node * node_bytes) {
                continue;
            }
            affected_nodes.push(node);
            let (from, to) = ((node * node_bytes).max(at), ((node + 1) * node_bytes).min(end));
            match entries.last_mut() {
                Some(Entry::Zeros { offset, len }) if *offset + *len == from => *len += to - from,
                _ => entries.push(Entry::Zeros { offset: from, len: to - from }),
            }
        }
        let mut collapsed = false;
        if !entries.is_empty() {
            let steps = self.lay_out(index, &entries);
            #[cfg(target_os = "linux")]
            if self.mappings(true) > self.budget.windows {
                // Splitting materialized `F_DISK` nodes with `Entry::Zeros` would exceed
                // `budget.windows` (board 15264): undo the split and collapse the affected nodes
                // back into `Entry::Lazy` (reinstalling any surviving dirty pages via `uffd.copy`)
                // without flushing `disk.blocks` or adding VMAs.
                self.regions[index].layout.undo(steps);
                self.collapse_discarded_nodes(index, &affected_nodes, at..end, node_bytes, size)?;
                collapsed = true;
            } else {
                drop(steps);
                self.send_map(index, entries, &[])?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (&affected_nodes, &mut collapsed);
                drop(steps);
                self.send_map(index, entries, &[])?;
            }
        }
        let region = &mut self.regions[index];
        if !collapsed {
            cut(&mut region.pieces, at, end);
        }
        if let Some(disk) = region.disk_mut() {
            disk.dirty.retain(|&page| !(at..end).contains(&page));
            add_range(&mut disk.pending_discards, at..end);
        }
        Ok(Ok(()))
    }

    /// Collapses materialized `F_DISK` `nodes` affected by an uncommitted `discard` (`at..end`)
    /// back into `Entry::Lazy` VMAs when splitting them with `Entry::Zeros` would exceed
    /// `self.budget.windows` (board 15264). Clean nodes become lazy (re-faulting lazily later via
    /// `map_node` / `materialize_disk_node`); nodes with surviving dirty pages outside `discard`
    /// are frozen, snapshotted before the atomic `Entry::Lazy` `mremap`, and reinstalled into the
    /// single anonymous VMA via `uffd.copy`.
    #[cfg(target_os = "linux")]
    pub(super) fn collapse_discarded_nodes(
        &mut self,
        index: usize,
        nodes: &[u64],
        discard: Range<u64>,
        node_bytes: u64,
        disk_size: u64,
    ) -> Result<(), Error> {
        let ps = page_size();
        let base = self.regions[index].described.base_host_virt_addr;
        let blocks = self.regions[index].disk().expect("disk checked by caller").blocks.clone();

        // Preflight `lazy_entries` against `budget.windows`: if collapsing only `nodes` splits an
        // enclosing `UnregisteredZeros` VMA past `budget.windows`, expand `collapse_nodes` to
        // replace that entire enclosing VMA with one `Entry::Lazy` (0 net VMAs added).
        let mut collapse_nodes: BTreeSet<u64> = nodes.iter().copied().collect();
        let max_node = disk_size.div_ceil(node_bytes);
        let probe: Vec<Entry> = {
            let items: Vec<(u64, u64, u64, u64)> = collapse_nodes
                .iter()
                .filter_map(|&n| {
                    let s = n * node_bytes;
                    let e = ((n + 1) * node_bytes).min(disk_size);
                    (s < e).then_some((n, s, e, 0))
                })
                .collect();
            lazy_entries_for(&items).0
        };
        let steps = self.lay_out(index, &probe);
        let over_budget = self.mappings(true) > self.budget.windows;
        self.regions[index].layout.undo(steps);
        if over_budget {
            for &node in nodes {
                if let Some(uz) =
                    self.regions[index].layout.enclosing_unregistered_zeros(node * node_bytes)
                {
                    let first = uz.start / node_bytes;
                    let last = uz.end.div_ceil(node_bytes).min(max_node);
                    collapse_nodes.extend(first..last);
                }
            }
        }
        let collapse_nodes: Vec<u64> = collapse_nodes.into_iter().collect();

        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &node in &collapse_nodes {
            let start = node * node_bytes;
            let end = ((node + 1) * node_bytes).min(disk_size);
            if start < end {
                match protect_ranges.last_mut() {
                    Some(last) if last.end == start => last.end = end,
                    _ => protect_ranges.push(start..end),
                }
            }
        }
        for r in &protect_ranges {
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                self.uffd().register_wp(base + uz.start, uz.end - uz.start).map_err(|err| {
                    Error::io(format!("registering collapse {:#x}", base + uz.start), err)
                })?;
            }
            self.uffd().writeprotect(base + r.start, r.end - r.start, true).map_err(|err| {
                Error::io(format!("protecting collapse {:#x}", base + r.start), err)
            })?;
        }
        let pagemap = self.guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;

        struct DirtyNode {
            node: u64,
            start: u64,
            end: u64,
            bytes: Vec<u8>,
        }

        let mut clean_nodes: Vec<(u64, u64, u64)> = Vec::new();
        let mut dirty_nodes: Vec<DirtyNode> = Vec::new();
        let mut lazy_entries: Vec<Entry> = Vec::new();
        let mut lazy_ranges: Vec<Range<u64>> = Vec::new();

        for &node in &collapse_nodes {
            let start = node * node_bytes;
            let end = ((node + 1) * node_bytes).min(disk_size);
            if start >= end {
                continue;
            }
            match lazy_entries.last_mut() {
                Some(Entry::Lazy { offset, len }) if *offset + *len == start => {
                    *len += end - start;
                    lazy_ranges.last_mut().expect("lazy_ranges mirrors lazy_entries").end = end;
                }
                _ => {
                    lazy_entries.push(Entry::Lazy { offset: start, len: end - start });
                    lazy_ranges.push(start..end);
                }
            }
            let mut surviving_dirty: std::collections::BTreeSet<u64> = self.regions[index]
                .disk()
                .expect("disk checked by caller")
                .dirty
                .range(start..end)
                .copied()
                .filter(|p| !discard.contains(p))
                .collect();
            let priv_runs = pagemap
                .runs(base + start, base + end)
                .map_err(|err| Error::io(format!("scanning collapse node {node}"), err))?;
            for pr in priv_runs {
                for addr in (pr.start..pr.end).step_by(ps as usize) {
                    let off = addr - base;
                    if !discard.contains(&off) {
                        surviving_dirty.insert(off);
                    }
                }
            }
            if surviving_dirty.is_empty() {
                clean_nodes.push((node, start, end));
                continue;
            }
            let len = (end - start) as usize;
            let mut bytes = vec![0u8; len];
            let read = blocks.read(start, &mut bytes).map_err(|err| {
                Error::Storage(err.context(format!("reading disk node at {start:#x}")))
            })?;
            if read != len {
                return Err(Error::internal(format!(
                    "{read} bytes of disk node at {start:#x}, of {len}"
                )));
            }
            let pending_discards = self.effective_pending_discards(index);
            if !pending_discards.is_empty() {
                zero_discarded_bytes(start, &mut bytes, &pending_discards);
            }
            zero_discarded_bytes(start, &mut bytes, std::slice::from_ref(&discard));
            for &page in &surviving_dirty {
                let within = (page - start) as usize;
                let addr = base + page;
                self.guest
                    .read(addr, &mut bytes[within..within + ps as usize])
                    .map_err(|err| Error::io(format!("reading its memory at {addr:#x}"), err))?;
            }
            dirty_nodes.push(DirtyNode { node, start, end, bytes });
        }

        if lazy_entries.is_empty() {
            return Ok(());
        }
        drop(self.lay_out(index, &lazy_entries));
        self.send_map(index, lazy_entries, &[])?;

        for &(node, start, end) in &clean_nodes {
            let region = &mut self.regions[index];
            cut(&mut region.pieces, start, end);
            if let Some(disk) = region.disk_mut() {
                drop(disk.nodes.remove(&node));
                disk.add_lazy(start..end);
                disk.node_last_gen.remove(&node);
            }
        }

        for dirty in dirty_nodes {
            let len = (dirty.end - dirty.start) as usize;
            for off in (0..len).step_by(ps as usize) {
                let page_off = dirty.start + off as u64;
                let address = base + page_off;
                match self.uffd().copy(address, &dirty.bytes[off..off + ps as usize], false) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(err) => {
                        return Err(Error::io(format!("installing disk page {address:#x}"), err));
                    }
                }
            }
            let region = &mut self.regions[index];
            cut(&mut region.pieces, dirty.start, dirty.end);
            if let Some(disk) = region.disk_mut() {
                drop(disk.nodes.insert(dirty.node, Placed::default()));
                disk.remove_lazy(dirty.start..dirty.end);
            }
        }

        // Drop stale pre-`mremap` WP faults and wake any vCPUs sleeping in `fault_wqh` on the
        // replaced ranges so they retry on the new `Entry::Lazy` VMA.
        self.window_dispatch.pending_faults.retain(|fault| {
            if !fault.wp {
                return true;
            }
            let Some(off) = fault.address.checked_sub(base) else {
                return true;
            };
            !lazy_ranges.iter().any(|r| r.contains(&off))
        });
        for r in &lazy_ranges {
            self.uffd()
                .wake(base + r.start, r.end - r.start)
                .map_err(|err| Error::io(format!("waking collapsed {:#x}", base + r.start), err))?;
        }
        Ok(())
    }

    /// Detaches extent device `device`'s attached disk (for `release_cell` live migration or
    /// connection teardown): verifies `cell` matches the attached disk, remaps the disk pmem
    /// region to `Entry::None`, and transitions `region.kind` back to an empty `Window` (dropping
    /// `Disk`, its `nodes`, and `region.pieces`) so no `OpenCell` or `Placed` reference remains
    /// held by the memory backend. Idempotent if no disk is attached.
    pub(super) fn detach_disk(
        &mut self,
        device: &str,
        cell: &ImageSource,
    ) -> Result<Result<(), Errno>, Error> {
        bucket_cell::buggify::probe("fdisk_detach");
        let Some(index) = self.window_of(device) else {
            return Ok(Ok(()));
        };
        let Some(disk) = self.regions[index].disk() else {
            return Ok(Ok(()));
        };
        if !disk.blocks.cell().same(cell) {
            return Ok(Err(Errno::EBUSY));
        }
        // Fence: revoke any direct commit virtqueue on this region, drain in-flight cold faults,
        // stop and join all lookahead tasks (so no upgraded `Arc<BlockDevice>` or `Arc<OpenCell>`
        // survives past detach; review 380 finding 2299), and drain queued async `Ordered` commits
        // before dropping `Disk` and replying.
        #[cfg(target_os = "linux")]
        let mut peer_exited = {
            let mut discarded_dead_peer = false;
            if self.reclaim.active.as_ref().is_some_and(|a| a.index == index) {
                if self.peer.has_exited() {
                    self.discard_active_reclaim_on_dead_peer();
                    discarded_dead_peer = true;
                } else if let Err(err) = self.settle_active_reclaim() {
                    if self.peer.has_exited() {
                        self.discard_active_reclaim_on_dead_peer();
                        discarded_dead_peer = true;
                    } else {
                        return Err(err);
                    }
                }
            }
            let mut peer_exited = match self.revoke_commit_queue(index) {
                RevokeOutcome::Failed => {
                    return Err(Error::internal("commit queue revocation failed"));
                }
                RevokeOutcome::PeerExited => true,
                RevokeOutcome::Clean => {
                    if self.commit_vq.broken.load(Ordering::Acquire) {
                        return Err(Error::internal("commit queue revocation failed"));
                    }
                    discarded_dead_peer || self.peer.has_exited()
                }
            };
            if peer_exited {
                // Set `gone` for every confirmed peer exit, even when no direct commit queue was
                // attached (review 462 #2947), and abort + join cold fault tasks and discard
                // queued `ColdOutcome` leases before replying (review 462 #2946).
                self.gone.store(true, Ordering::Release);
                self.abort_and_drain_cold_faults();
            } else {
                match self.drain_inflight_faults() {
                    Ok(true) => {}
                    Ok(false) => {
                        if self.peer.has_exited() {
                            peer_exited = true;
                            self.gone.store(true, Ordering::Release);
                            self.abort_and_drain_cold_faults();
                        } else {
                            return Ok(Err(Errno::EIO));
                        }
                    }
                    Err(err) => {
                        // A UFFD copy/wake error caused by the peer exiting mid-drain switches to
                        // dead-peer local teardown instead of failing before dropping Disk
                        // (review 462 #2945).
                        if self.peer.has_exited() {
                            peer_exited = true;
                            self.gone.store(true, Ordering::Release);
                            self.abort_and_drain_cold_faults();
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            if let Some(disk) = self.regions[index].disk_mut()
                && disk.stop_and_wait_lookahead()
            {
                return Err(Error::conflict(
                    disk.monitor.violation(disk.id, "lookahead still active at detach".into()),
                ));
            }
            if !peer_exited && self.peer.has_exited() {
                peer_exited = true;
                self.gone.store(true, Ordering::Release);
                self.abort_and_drain_cold_faults();
            }
            let disk_id = self.regions[index].disk().map(|d| d.id);
            if peer_exited {
                // Clear stale queued guest faults and drain the local flush worker without
                // servicing UFFD against a dead process (review 461 #2942).
                self.window_dispatch.pending_faults.clear();
                self.drain_disk_no_uffd(index)?;
            } else if let Err(err) = self.drain_disk(index) {
                // If the peer exited mid-flush while `drain_disk` serviced UFFD faults, drop
                // queued faults and finish draining the local flush worker without UFFD so genuine
                // flush worker errors are preserved while dead-peer fault errors do not abort
                // teardown (review 462 #2945).
                if self.peer.has_exited() {
                    peer_exited = true;
                    self.gone.store(true, Ordering::Release);
                    self.window_dispatch.pending_faults.clear();
                    self.drain_disk_no_uffd(index)?;
                } else {
                    return Err(err);
                }
            }
            debug_assert!(self.cold.inflight.is_empty() && self.cold.deferred.is_empty());
            // Nothing here reads the window's pages to judge them. A detach is the VM process
            // hanging up its cell, which this can't tell apart: a paused VM's `release_cell` for a
            // migration, whose window stays mapped, or its VMM tearing down, which unmaps or
            // reuses the window as it likes, unordered with this detach (board 17613, where a
            // verify here read a window its exiting VMM was unmapping). Only a VM held still by
            // whoever asks is verified (`Change::VerifyDiskDax`, its harness pausing the VM: a
            // migration's at its hand-over, before the release).
            if let (Some(disk_id), Some(worker)) = (disk_id, self.committer.as_ref()) {
                worker.forget_disk(disk_id);
            }
            peer_exited
        };
        let window_len = self.regions[index].described.size as u64;
        #[cfg(target_os = "linux")]
        {
            if !peer_exited && self.peer.has_exited() {
                peer_exited = true;
                self.gone.store(true, Ordering::Release);
            }
        }
        #[cfg(target_os = "linux")]
        let skip_send_map = peer_exited;
        #[cfg(not(target_os = "linux"))]
        let skip_send_map = false;
        if !skip_send_map {
            let entries = vec![Entry::None { offset: 0, len: window_len }];
            drop(self.lay_out(index, &entries));
            if let Err(err) = self.send_map(index, entries, &[]) {
                #[cfg(target_os = "linux")]
                if self.peer.has_exited() {
                    peer_exited = true;
                    self.gone.store(true, Ordering::Release);
                } else {
                    return Err(err);
                }
                #[cfg(not(target_os = "linux"))]
                return Err(err);
            }
        }
        let region = &mut self.regions[index];
        region.kind = RegionKind::Unattached;
        region.pieces.clear();
        // Prune any faults drained into `pending_faults` while `send_map` waited for `Mapped` and
        // wake any thread still sleeping in `handle_userfault` on the detached window: the region
        // is now `Entry::None` (unregistered from userfaultfd), so issuing `UFFDIO_WRITEPROTECT`
        // on those stale faults would fail with `ENOENT` and kill the VM's memory backend, while
        // `mmap(MAP_FIXED)` alone does not wake threads already parked in `fault_wqh` (board
        // 15292).
        #[cfg(target_os = "linux")]
        {
            let base = self.regions[index].described.base_host_virt_addr;
            self.window_dispatch
                .pending_faults
                .retain(|fault| !(base..base + window_len).contains(&fault.address));
            if !peer_exited
                && window_len > 0
                && let Filling::Faults(uffd) = &self.filling
            {
                // A concurrent fault resolution may already have woken the waiter.
                let _ = uffd.wake(base, window_len);
            }
        }
        Ok(Ok(()))
    }

    /// Scans all non-lazy spans of disk region `index` via `PAGEMAP_SCAN` to collect every
    /// present/swapped private anonymous page run (used for snapshot / quiesce commits on
    /// `guest_dirty` disks and eager `budget == 0` reclaim).
    #[cfg(target_os = "linux")]
    pub(super) fn scan_materialized_private(
        &self,
        index: usize,
        disk_size: u64,
    ) -> Result<Vec<Range<u64>>, Error> {
        let (runs, _) = self.scan_materialized_private_step(index, 0, disk_size, u64::MAX)?;
        Ok(runs)
    }

    /// Scans non-lazy spans of disk region `index` starting at `from` up to `disk_size`, scanning
    /// at most `budget_bytes` of materialized virtual address space in this call and skipping lazy
    /// spans in O(log N) via `partition_point`. Returns `(private_runs, next_offset)` where
    /// `next_offset >= disk_size` means the scan reached the end of the disk (review 842 #4937).
    #[cfg(target_os = "linux")]
    pub(super) fn scan_materialized_private_step(
        &self,
        index: usize,
        from: u64,
        disk_size: u64,
        budget_bytes: u64,
    ) -> Result<(Vec<Range<u64>>, u64), Error> {
        let Some(disk) = self.regions[index].disk() else {
            return Ok((Vec::new(), disk_size));
        };
        if from >= disk_size {
            return Ok((Vec::new(), disk_size));
        }
        let budget = budget_bytes.max(page_size());
        let mut spans: Vec<Range<u64>> = Vec::new();
        let mut scanned = 0u64;
        let mut cursor = from;
        let start_idx = disk.lazy_ranges.partition_point(|r| r.end <= cursor);
        for lazy in &disk.lazy_ranges[start_idx..] {
            let l_start = lazy.start.min(disk_size);
            let l_end = lazy.end.min(disk_size);
            if cursor < l_start {
                let take = (l_start - cursor).min(budget - scanned);
                spans.push(cursor..cursor + take);
                cursor += take;
                scanned += take;
                if scanned >= budget {
                    break;
                }
            }
            if cursor < l_end {
                cursor = l_end;
            }
            if cursor >= disk_size {
                break;
            }
        }
        if scanned < budget && cursor < disk_size {
            let take = (disk_size - cursor).min(budget - scanned);
            spans.push(cursor..cursor + take);
            cursor += take;
        }
        // Advance `cursor` past any immediately following lazy ranges so an all-lazy tail finishes
        // in the same turn without an extra empty step.
        let tail_idx = disk.lazy_ranges.partition_point(|r| r.end <= cursor);
        for lazy in &disk.lazy_ranges[tail_idx..] {
            let l_start = lazy.start.min(disk_size);
            let l_end = lazy.end.min(disk_size);
            if l_start > cursor {
                break;
            }
            cursor = cursor.max(l_end);
            if cursor >= disk_size {
                break;
            }
        }
        if spans.is_empty() {
            return Ok((Vec::new(), cursor.min(disk_size)));
        }
        let base = self.regions[index].described.base_host_virt_addr;
        let pagemap = self.guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;
        let mut out: Vec<Range<u64>> = Vec::new();
        for span in spans {
            let found = pagemap
                .runs(base + span.start, base + span.end)
                .map_err(|err| Error::io("scanning disk private pages", err))?;
            for r in found {
                let start = r.start - base;
                let end = r.end - base;
                match out.last_mut() {
                    Some(last) if last.end == start => last.end = end,
                    _ => out.push(start..end),
                }
            }
        }
        Ok((out, cursor.min(disk_size)))
    }
}
