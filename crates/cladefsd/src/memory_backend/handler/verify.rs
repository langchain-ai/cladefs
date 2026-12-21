// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checks of an `F_DISK`'s DAX dirty tracking: comparing the guest's memory with the image it was
//! committed to.

use super::*;

/// Maximum number of per-page mismatch samples retained by [`diff_disk_chunk`] and returned by
/// `VerifyDiskDax`.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "used by Linux DAX oracle and tests")
)]
pub(super) const MAX_DAX_VERIFY_SAMPLES: usize = 16;

/// Maximum bytes included in each sample's live/committed byte preview.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "used by Linux DAX oracle and tests")
)]
pub(super) const MAX_DAX_SAMPLE_BYTES: usize = 16;

/// Formats `bytes` as lowercase space-less hex for `UNTRACKED DAX MUTATION` diagnostics.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "used by Linux DAX oracle and tests")
)]
pub(super) fn format_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compares one page-aligned chunk (`live` from guest DAX RAM vs `committed` from `BlockDevice`)
/// at `chunk_offset` page-by-page (`ps` bytes per host page) and accumulates mismatches into
/// `report`.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "used by Linux DAX oracle and tests")
)]
pub(super) fn diff_disk_chunk(
    chunk_offset: u64,
    live: &[u8],
    committed: &[u8],
    ps: u64,
    report: &mut window::DaxVerifyReport,
) {
    let page_len = ps as usize;
    debug_assert_eq!(live.len(), committed.len());
    debug_assert!(page_len > 0 && live.len().is_multiple_of(page_len));
    debug_assert!(chunk_offset.is_multiple_of(ps));
    for (page_idx, (live_page, comm_page)) in
        live.chunks_exact(page_len).zip(committed.chunks_exact(page_len)).enumerate()
    {
        if live_page == comm_page {
            continue;
        }
        report.mismatched_pages = report.mismatched_pages.saturating_add(1);
        let first_diff = live_page
            .iter()
            .zip(comm_page.iter())
            .position(|(a, b)| a != b)
            .expect("unequal pages must have a differing byte");
        let differing_bytes =
            live_page.iter().zip(comm_page.iter()).filter(|(a, b)| a != b).count() as u32;
        report.mismatched_bytes =
            report.mismatched_bytes.saturating_add(u64::from(differing_bytes));
        if report.samples.len() < MAX_DAX_VERIFY_SAMPLES {
            let page_offset = chunk_offset.saturating_add((page_idx as u64).saturating_mul(ps));
            let disk_offset = page_offset.saturating_add(first_diff as u64);
            let sample_end = first_diff.saturating_add(MAX_DAX_SAMPLE_BYTES).min(page_len);
            report.samples.push(window::DaxMismatchSample {
                disk_offset,
                page_offset,
                differing_bytes,
                live_sample: live_page[first_diff..sample_end].to_vec(),
                committed_sample: comm_page[first_diff..sample_end].to_vec(),
            });
        }
    }
}

/// Maximum materialized DAX address space scanned per `PAGEMAP_SCAN` step during
/// `VerifyDiskDax` so temporary private-run allocations remain bounded on large disks.
#[cfg(target_os = "linux")]
pub(super) const VERIFY_DAX_SCAN_BUDGET: u64 = 64 << 20;

/// Computes the next bounded slice of non-lazy materialized spans starting at `from` up to
/// `disk_size`, scanning at most `budget_bytes` of materialized address space.
#[cfg(target_os = "linux")]
pub(super) fn materialized_spans_step(
    lazy_ranges: &[Range<u64>],
    from: u64,
    disk_size: u64,
    budget_bytes: u64,
) -> (Vec<Range<u64>>, u64) {
    if from >= disk_size {
        return (Vec::new(), disk_size);
    }
    let budget = budget_bytes.max(page_size());
    let mut spans: Vec<Range<u64>> = Vec::new();
    let mut scanned = 0u64;
    let mut cursor = from;
    let start_idx = lazy_ranges.partition_point(|r| r.end <= cursor);
    for lazy in &lazy_ranges[start_idx..] {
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
    let tail_idx = lazy_ranges.partition_point(|r| r.end <= cursor);
    for lazy in &lazy_ranges[tail_idx..] {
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
    (spans, cursor.min(disk_size))
}

/// Incrementally scans every non-lazy private anonymous page in `0..disk_size` from the live VM
/// process via `PAGEMAP_SCAN` + `process_vm_readv` and compares it byte-for-byte against `blocks`
/// (accounting for `pending_discards`). Fails hard on short committed reads rather than
/// zero-filling.
#[cfg(target_os = "linux")]
pub(super) fn verify_disk_dax_incremental(
    guest: &dyn GuestMemory,
    blocks: &CellBlocks,
    base: u64,
    disk_size: u64,
    lazy_ranges: &[Range<u64>],
    pending_discards: &[Range<u64>],
    abort: &AtomicBool,
) -> Result<window::DaxVerifyReport, Error> {
    let ps = page_size();
    let pagemap = guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;
    let mut report = window::DaxVerifyReport { disk_size, ..Default::default() };
    let mut live_buf = Vec::new();
    let mut committed_buf = Vec::new();
    let mut cursor = 0u64;
    while cursor < disk_size {
        if abort.load(Ordering::Acquire) {
            return Err(Error::cancelled("DAX verification aborted"));
        }
        let (spans, next_cursor) =
            materialized_spans_step(lazy_ranges, cursor, disk_size, VERIFY_DAX_SCAN_BUDGET);
        cursor = next_cursor;
        for span in spans {
            if abort.load(Ordering::Acquire) {
                return Err(Error::cancelled("DAX verification aborted"));
            }
            let found = pagemap
                .runs(base + span.start, base + span.end)
                .map_err(|err| Error::io("scanning disk private pages", err))?;
            for r in found {
                let start = (r.start - base).min(disk_size);
                let end = (r.end - base).min(disk_size);
                if start >= end {
                    continue;
                }
                report.scanned_private_pages =
                    report.scanned_private_pages.saturating_add((end - start) / ps);
                let mut off = start;
                while off < end {
                    if abort.load(Ordering::Acquire) {
                        return Err(Error::cancelled("DAX verification aborted"));
                    }
                    let len = (end - off).min(RECLAIM_VERIFY_CHUNK) as usize;
                    if live_buf.len() < len {
                        live_buf.resize(len, 0);
                    }
                    if committed_buf.len() < len {
                        committed_buf.resize(len, 0);
                    }
                    guest.read(base + off, &mut live_buf[..len]).map_err(|err| {
                        Error::io(format!("reading live DAX window at {off:#x}"), err)
                    })?;
                    let read =
                        blocks.read_no_fill(off, &mut committed_buf[..len]).map_err(|err| {
                            Error::Storage(
                                err.context(format!("reading committed disk at {off:#x}")),
                            )
                        })?;
                    if read != len {
                        return Err(Error::internal(format!(
                            "short committed disk read ({read} of {len} bytes) at {off:#x} \
                             (disk_size={disk_size:#x})"
                        )));
                    }
                    zero_discarded_bytes(off, &mut committed_buf[..len], pending_discards);
                    diff_disk_chunk(off, &live_buf[..len], &committed_buf[..len], ps, &mut report);
                    off += len as u64;
                }
            }
        }
    }
    Ok(report)
}

impl Vm {
    /// Compares every live private page in the attached `F_DISK` DAX window of `device` against
    /// the committed `BlockDevice` state after quiescing in-flight commits, faults, and reclaim.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn verify_disk_dax(
        &mut self,
        _device: &str,
        _cell: &Arc<OpenCell>,
        _allow_mismatch: bool,
    ) -> Result<Result<window::DaxVerifyReport, Errno>, Error> {
        Ok(Err(Errno::ENOTSUP))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn verify_disk_dax(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        allow_mismatch: bool,
    ) -> Result<Result<window::DaxVerifyReport, Errno>, Error> {
        // The scan takes over userfaultfd and can only resolve RAM from
        // the local image. It must not serve zeros for still-remote pages.
        if self.incoming.is_some() {
            return Ok(Err(Errno::EBUSY));
        }
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        // Settle active reclaim only when it targets this disk (matching `discard_disk`) so
        // replaying a parked verification never drains unrelated later deferred operations.
        if self.reclaim.active.as_ref().is_some_and(|a| a.index == index) {
            self.settle_active_reclaim()?;
        }
        // Complete commit-VQ fence: pause the fast path, then drain any in-flight `pending_slow`
        // request, the full avail ring, and pending Fast WAL durability completions in one step
        // so no racing fast-path or slow-path commit can remain outstanding during the scan.
        let paused = self.commit_vq.queues.iter().any(|q| q.region_index == index);
        if let Err(err) = self.pause_and_drain_commit_queue(index) {
            log::error!(
                "cladefsd: DAX VERIFY ERROR draining commit queue on device {device}: {err}"
            );
            if paused {
                self.resume_commit_queue(index)?;
            }
            return Ok(Err(Errno::EIO));
        }
        let res = self.verify_disk_dax_quiesce_and_scan(index, device, allow_mismatch);
        self.resume_commit_queue(index)?;
        res
    }

    /// Pauses the fast path on `region_index`'s commit queue and drains any in-flight slow commit,
    /// the full avail ring, and pending durable completions without clearing
    /// `dirty_resp_pages`/`dirty_all`.
    #[cfg(target_os = "linux")]
    pub(super) fn pause_and_drain_commit_queue(
        &mut self,
        region_index: usize,
    ) -> Result<(), Error> {
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        {
            let mut fp = self.commit_vq.queues[q_idx]
                .fast_path
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            fp.pause();
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_vq.queues[q_idx].reply_bell.clone();
        if self.commit_vq.queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Drain { reply: reply_tx })
            .is_err()
        {
            return Err(Error::internal("commit virtqueue worker is no longer running"));
        }
        self.commit_vq.queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        match self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, true) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) | Err(err) => {
                self.commit_vq.broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn verify_disk_dax_quiesce_and_scan(
        &mut self,
        index: usize,
        device: &str,
        allow_mismatch: bool,
    ) -> Result<Result<window::DaxVerifyReport, Errno>, Error> {
        if !self.drain_inflight_faults()? {
            return Ok(Err(Errno::EIO));
        }
        self.harvest_disk_outcomes(index)?;
        self.drain_disk(index)?;
        self.verify_disk_dax_scan_serving_faults(index, device, allow_mismatch)
    }

    /// Scans `index`'s materialized private DAX pages incrementally on a scoped worker thread
    /// while this thread continues serving `userfaultfd` faults (preventing self-deadlock if a
    /// page is discarded between `PAGEMAP_SCAN` and `process_vm_readv`). Recoverable scan,
    /// pagemap, peer-read, and short-read errors return `Ok(Err(Errno::EIO))` so a failed
    /// diagnostic RPC never tears down a healthy VM.
    #[cfg(target_os = "linux")]
    pub(super) fn verify_disk_dax_scan_serving_faults(
        &mut self,
        index: usize,
        device: &str,
        allow_mismatch: bool,
    ) -> Result<Result<window::DaxVerifyReport, Errno>, Error> {
        let (blocks, disk_size, lazy_ranges, pending_discards, cell_id) = {
            let Some(disk) = self.regions[index].disk() else {
                return Ok(Err(Errno::EINVAL));
            };
            if disk.failed {
                return Ok(Err(Errno::EIO));
            }
            (
                disk.blocks.clone(),
                disk.size,
                disk.lazy_ranges.clone(),
                disk.pending_discards.clone(),
                disk.blocks.cell().cell(),
            )
        };
        let base = self.regions[index].described.base_host_virt_addr;
        let ps = page_size();
        let abort = AtomicBool::new(false);
        let worker_result: Result<window::DaxVerifyReport, Error> =
            if matches!(self.filling, Filling::Faults(_)) {
                let mut uffd = match std::mem::replace(&mut self.filling, Filling::Closed) {
                    Filling::Faults(uffd) => Some(uffd),
                    Filling::Closed | Filling::Eager => {
                        unreachable!("checked Filling::Faults above")
                    }
                };
                let mut materialized_nodes: Vec<(usize, u64, Range<u64>)> = Vec::new();
                let mut disk_dirty: Vec<(usize, u64, u64)> = Vec::new();
                let mut fatal: Option<Error> = None;
                let scanned = std::thread::scope(|scope| {
                    let guest = &*self.guest;
                    let blocks_ref = &blocks;
                    let lazy_ref = &lazy_ranges[..];
                    let discards_ref = &pending_discards[..];
                    let abort_ref = &abort;
                    let verifying = scope.spawn(move || {
                        verify_disk_dax_incremental(
                            guest,
                            blocks_ref,
                            base,
                            disk_size,
                            lazy_ref,
                            discards_ref,
                            abort_ref,
                        )
                    });
                    let mut clean_ram_blocks: Option<Arc<BlockDevice>> = None;
                    let mut local_pending_faults: std::collections::VecDeque<Fault> =
                        std::collections::VecDeque::new();
                    let abort_scan =
                        |uffd: &mut Option<Box<dyn Userfaultfd>>, fault_addr: Option<u64>| {
                            abort.store(true, Ordering::Release);
                            if let Some(active) = uffd.take() {
                                for region in &self.regions {
                                    let rbase = region.described.base_host_virt_addr;
                                    let rsize = region.described.size as u64;
                                    if active.unregister(rbase, rsize).is_err() {
                                        for (&start, &(len, _)) in &region.layout.0 {
                                            if len > 0 {
                                                // Best-effort undo, keeping the original error.
                                                let _ = active.unregister(rbase + start, len);
                                            }
                                        }
                                    }
                                }
                                if let Some(addr) = fault_addr {
                                    // Best-effort undo while preserving the original error.
                                    let _ = active.unregister(addr, ps);
                                }
                                drop(active);
                            }
                            if !self.peer.is_self() {
                                // The peer may already have exited.
                                let _ = self.peer.kill();
                            }
                        };
                    while !verifying.is_finished() {
                        let Some(active_uffd) = uffd.as_deref() else { break };
                        let fault = if let Some(fault) = local_pending_faults.pop_front() {
                            fault
                        } else {
                            match active_uffd.next(10, None) {
                                Ok(Next::Fault(fault)) => fault,
                                Ok(Next::Event | Next::Nothing | Next::Also) => continue,
                                Err(err) => {
                                    fatal.get_or_insert_with(|| Error::io("its faults", err));
                                    abort_scan(&mut uffd, None);
                                    break;
                                }
                            }
                        };
                        let address = fault.address & !(ps - 1);
                        if let Err(err) = self.resolve_persist_fault(
                            active_uffd,
                            &mut local_pending_faults,
                            fault,
                            &mut clean_ram_blocks,
                            &mut materialized_nodes,
                            &mut disk_dirty,
                        ) {
                            fatal.get_or_insert_with(|| {
                                err.with_context(format!(
                                    "unresolvable fault at {address:#x} during verify"
                                ))
                            });
                            abort_scan(&mut uffd, Some(address));
                            break;
                        }
                    }
                    let outcome = verifying.join().unwrap_or_else(|_| {
                        Err(Error::internal("verify_disk_dax worker thread panicked"))
                    });
                    (outcome, local_pending_faults)
                });
                let (scanned, local_pending_faults) = scanned;
                if let Some(active_uffd) = uffd {
                    self.filling = Filling::Faults(active_uffd);
                }
                self.window_dispatch.pending_faults.extend(local_pending_faults);
                for (ridx, node, range) in materialized_nodes {
                    let region = &mut self.regions[ridx];
                    cut(&mut region.pieces, range.start, range.end);
                    if let Some(nodes) = region.nodes_mut() {
                        drop(nodes.insert(node, Placed::default()));
                    }
                    if let Some(disk) = region.disk_mut() {
                        disk.remove_lazy(range);
                    }
                }
                for (ridx, offset, node) in disk_dirty {
                    if let Some(disk) = self.regions[ridx].disk_mut() {
                        disk.dirty.insert(offset);
                        let next_gen = disk.next_lru_gen();
                        disk.note_touched_node(node, next_gen);
                        disk.stats.wp_faults += 1;
                        crate::metrics::record_disk_wp_fault();
                    }
                }
                if let Some(err) = fatal {
                    return Err(err);
                }
                scanned
            } else {
                verify_disk_dax_incremental(
                    &*self.guest,
                    &blocks,
                    base,
                    disk_size,
                    &lazy_ranges,
                    &pending_discards,
                    &abort,
                )
            };

        let report = match worker_result {
            Ok(report) => report,
            Err(err) => {
                if self.peer.has_exited() {
                    log::debug!(
                        "cladefsd: DAX verify aborted on device {device} (cell {cell_id}): peer \
                         exited ({err})"
                    );
                    return Ok(Err(Errno::EIO));
                }
                log::error!(
                    "cladefsd: DAX VERIFY ERROR on device {device} (cell {cell_id}): {err}"
                );
                return Ok(Err(Errno::EIO));
            }
        };
        if report.mismatched_pages > 0 && !allow_mismatch {
            let detail = report.samples.first().map_or_else(String::new, |s| {
                format!(
                    "; first diff at disk offset {:#x} (page {:#x}, {} differing bytes on page, \
                     live={}, committed={})",
                    s.disk_offset,
                    s.page_offset,
                    s.differing_bytes,
                    format_hex_bytes(&s.live_sample),
                    format_hex_bytes(&s.committed_sample),
                )
            });
            log::error!(
                "cladefsd: UNTRACKED DAX MUTATION on device {device} (cell {cell_id}): {} \
                 mismatched pages ({} bytes) out of {} scanned private pages (disk_size={:#x})\
                 {detail}",
                report.mismatched_pages,
                report.mismatched_bytes,
                report.scanned_private_pages,
                report.disk_size,
            );
        }
        Ok(Ok(report))
    }
}
