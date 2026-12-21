// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Persists: writing a paused VM's private pages into its memory cell's image and making a version.

use super::*;

/// A persist asked: optional request correlation ID (review 555 #3580) plus the private pages a VM
/// process with no userfaultfd sent with it.
pub(super) struct PersistAsked {
    pub(super) id: Option<u64>,
    pub(super) private: Option<(PrivatePages, File)>,
}

/// A failed root commit is indeterminate. The old handle refuses rollback, and only
/// reopening can tell which root was committed. Before that point, free staged extents
/// so a later persist cannot publish bytes from the failed attempt (board 15220).
pub(super) fn rollback_persist(blocks: &BlockDevice, error: &Error) -> Result<(), Error> {
    if blocks.is_failed() {
        log::error!("cladefsd: reopening memory after uncertain root commit: {error}");
        return Ok(());
    }
    blocks.abort_staged().map_err(|abort| {
        Error::Storage(
            abort.context(format!("persist failed: {error}, rolling back staged memory")),
        )
    })
}

/// Outcome of a failed persist step: `Recoverable` reopens the memory image and reports an error
/// JSON while keeping the VM running; `Fatal` tears down the backend so the VM cannot resume with
/// corrupted memory (board 15170).
pub(super) enum PersistError {
    Recoverable(Error),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Fatal(Error),
}

/// What a persist wrote of a VM's private pages into its image: the nodes of guest memory they
/// were in, by region.
pub(super) struct Kept {
    pub(super) nodes: BTreeSet<(usize, u64)>,
}

/// Writes the private pages of `guest`, the memory of `peer`, the VM process whose memory `regions`
/// are, into its memory cell's image, `blocks`, an all-zero one as a hole, uncommitted. What it
/// wrote.
#[cfg(target_os = "linux")]
pub(super) fn keep_private_pages(
    peer: &Peer,
    guest: &dyn GuestMemory,
    regions: &[Region],
    blocks: &BlockDevice,
    abort: &AtomicBool,
) -> Result<Kept, Error> {
    let ps = page_size();
    let pagemap = guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;
    let mut kept = Kept { nodes: BTreeSet::new() };
    let mut buf = vec![0u8; PERSIST_CHUNK];
    // Stage every `DIFF_WINDOW` (16 MiB) of guest pages written so `BlockDevice`'s uncommitted
    // dirty-page map stays bounded even when persisting multi-GiB VMs, without publishing a root
    // before the persist finishes.
    let mut staged_bytes = 0u64;
    for (index, region) in regions.iter().enumerate() {
        if abort.load(Ordering::Acquire) {
            return Err(Error::cancelled("persist scan aborted"));
        }
        // Pmem windows (attached disks or unattached) are not part of the VM's memory cell.
        if region.is_window() {
            continue;
        }
        let described = &region.described;
        let base = described.base_host_virt_addr;
        let runs = pagemap
            .runs(base, base + described.size as u64)
            .map_err(|err| Error::io("scanning its pagemap", err))?;
        // A pagemap of a process gone scans as empty.
        peer.check().map_err(|err| Error::io("scanning its pagemap", err))?;
        for run in runs {
            let mut at = run.start;
            while at < run.end {
                if abort.load(Ordering::Acquire) {
                    return Err(Error::cancelled("persist scan aborted"));
                }
                let bytes = &mut buf[..(run.end - at).min(PERSIST_CHUNK as u64) as usize];
                (guest.read(at, bytes))
                    .map_err(|err| Error::io(format!("reading its memory at {at:#x}"), err))?;
                if abort.load(Ordering::Acquire) {
                    return Err(Error::cancelled("persist scan aborted"));
                }
                write_pages(blocks, region.image_at + (at - base), bytes, ps)?;
                at += bytes.len() as u64;
                staged_bytes += bytes.len() as u64;
                if staged_bytes >= DIFF_WINDOW {
                    blocks
                        .stage()
                        .map_err(|err| Error::Storage(err.context("staging persisted memory")))?;
                    staged_bytes = 0;
                }
            }
            let node_of = |at: u64| (described.offset + (at - base)) / node_bytes(blocks);
            let nodes = node_of(run.start)..=node_of(run.end - 1);
            kept.nodes.extend(nodes.map(|node| (index, node)));
        }
    }
    Ok(kept)
}

impl Vm {
    /// Persists its guest memory, Firecracker having saved its device state, its vCPUs paused,
    /// and answers what came of it: the version made, or why none was. Its private pages written
    /// into the memory cell's image, the image committed, a version made of it (an ephemeral
    /// cell checkpointed); then each node they were in mapped anew, from the image, so that what
    /// was private is shared again. Failing before the remap, it leaves the VM as it was, its
    /// pages private still; a remap failing ends the VM, its memory then neither.
    ///
    /// Its windows' private pages are written into the image too, at each window's part of the
    /// layout, and the record of what its windows map with them ([`record`], board 14696), which
    /// a VM restored from the version maps its windows from; then each range of them mapped anew
    /// from the image, shared again, as its windows' budget allows.
    pub(super) fn persist(&mut self, asked: PersistAsked) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        if self.incoming.is_some() {
            let result = serde_json::json!({"error": "RAM transfer still in progress"});
            return protocol::send(
                &self.writer.lock().unwrap(),
                &ToVmm::Persisted { id: asked.id, result },
                &[],
            )
            .map_err(|err| Error::protocol(err.to_string()));
        }
        let _deadline =
            Deadline::arm(&self.runtime, &self.peer, &self.writer, self.persist_deadline)
                .map_err(|err| Error::io("a persist's deadline", err))?;
        // Pause attached direct commit queues, drain any in-flight cold faults, and drain queued
        // async `Ordered` disk commits before persist-time faults or `keep_private` scan memory or
        // read disk `BlockDevice`s.
        #[cfg(target_os = "linux")]
        let paused_regions: Vec<usize> =
            self.commit_vq.queues.iter().map(|q| q.region_index).collect();
        #[cfg(target_os = "linux")]
        {
            self.settle_active_reclaim()?;
            for &ridx in &paused_regions {
                self.pause_commit_queue(ridx)?;
            }
            if !self.drain_inflight_faults()? {
                for ridx in paused_regions {
                    self.resume_commit_queue(ridx)?;
                }
                return Ok(());
            }
            self.drain_all_disks()?;
            let ps = page_size();
            for region in &mut self.regions {
                if let Some(disk) = region.disk_mut()
                    && let Some(state) = disk.reclaim_state.take()
                {
                    finish_reclaim_state(disk, state, ps);
                }
            }
        }
        let persisted = self.persist_inner(asked);
        #[cfg(target_os = "linux")]
        for ridx in paused_regions {
            self.resume_commit_queue(ridx)?;
        }
        persisted
    }

    pub(super) fn persist_inner(&mut self, asked: PersistAsked) -> Result<(), Error> {
        let PersistAsked { id, private } = asked;
        let committed = self.keep_private(private).and_then(|kept| {
            self.blocks().flush().map_err(|err| {
                PersistError::Recoverable(Error::Storage(err.context("committing its image")))
            })?;
            Ok(kept)
        });
        let result = match committed {
            Ok(kept) => {
                // `blocks.flush()` already committed the new image root. Even if `self.version()`
                // fails, finish remapping the persisted nodes so live VM mappings remain coherent
                // with the committed root on disk (board 15173, review 281 finding 1613).
                let version = self.version();
                for (index, node) in kept.nodes {
                    let woken = self.map_node(index, node)?;
                    #[cfg(target_os = "linux")]
                    if let Filling::Faults(uffd) = &self.filling {
                        uffd.wake(woken.start, woken.end - woken.start).map_err(|err| {
                            Error::io(format!("waking persisted node {node}"), err)
                        })?;
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = woken;
                }
                match version {
                    Ok(version) => version,
                    Err(err) => {
                        log::error!("cladefsd: persisting a VM's memory: {err}");
                        serde_json::json!({ "error": err.to_string() })
                    }
                }
            }
            Err(PersistError::Fatal(err)) => {
                log::error!("cladefsd: fatal error persisting a VM's memory: {err}");
                return Err(err);
            }
            Err(PersistError::Recoverable(err)) => {
                log::error!("cladefsd: persisting a VM's memory: {err}");
                rollback_persist(self.blocks(), &err)?;
                let fresh = open_blocks(
                    &self.memory().embedded,
                    Arc::clone(&self.tenant.daemon().memory.block_buffers),
                )?;
                self.memory.as_mut().expect("memory cell attached").blocks = fresh;
                serde_json::json!({ "error": err.to_string() })
            }
        };
        let persisted = ToVmm::Persisted { id, result };
        protocol::send(&self.writer.lock().unwrap(), &persisted, &[])
            .map_err(|err| Error::protocol(err.to_string()))
    }

    /// Writes its private pages into its image ([`Kept`]): read here, from a VM process whose faults
    /// are served here; sent with the persist by one with no userfaultfd, which must send them.
    pub(super) fn keep_private(
        &mut self,
        asked: Option<(PrivatePages, File)>,
    ) -> Result<Kept, PersistError> {
        match (&self.filling, asked) {
            #[cfg(target_os = "linux")]
            (Filling::Faults(_), None) => self.keep_private_pages_serving_faults(),
            #[cfg(target_os = "linux")]
            (Filling::Faults(_), Some(_)) => Err(PersistError::Recoverable(Error::protocol(
                "private pages sent by a VM process whose memory is read here",
            ))),
            #[cfg(target_os = "linux")]
            (Filling::Closed, _) => {
                Err(PersistError::Fatal(Error::peer_gone("userfaultfd closed (VM gone)")))
            }
            (Filling::Eager, Some((pages, file))) => {
                keep_sent_pages(&self.regions, self.blocks(), pages, &file)
                    .map_err(PersistError::Recoverable)
            }
            (Filling::Eager, None) => Err(PersistError::Recoverable(Error::protocol(
                "a persist without its private pages, from a VM process that sends them",
            ))),
        }
    }

    /// Resolves a UFFD fault observed during `persist()` using the real pre-persist backing bytes
    /// (never fabricated zeros and never reading uncommitted writes staged by `keep_private_pages`;
    /// board 15170, review 281 findings 1611, 1612, 1615).
    ///
    /// Returns `Ok(true)` if the fault touched a persisted region (guest RAM or non-disk window) so
    /// the persist returns a recoverable error, or `Ok(false)` for legitimate stale detached-window
    /// or disk events handled identically to `Vm::fault`.
    #[cfg(target_os = "linux")]
    pub(super) fn resolve_persist_fault(
        &self,
        uffd: &dyn Userfaultfd,
        fault: Fault,
        clean_ram_blocks: &mut Option<Arc<BlockDevice>>,
        materialized_nodes: &mut Vec<(usize, u64, Range<u64>)>,
        disk_dirty: &mut Vec<(usize, u64, u64)>,
    ) -> Result<bool, Error> {
        let ps = page_size();
        let address = fault.address & !(ps - 1);
        let index = (self.regions.iter())
            .position(|r| {
                let base = r.described.base_host_virt_addr;
                (base..base + r.described.size as u64).contains(&address)
            })
            .ok_or_else(|| Error::protocol(format!("a fault at {address:#x}, in no region")))?;
        let offset = address - self.regions[index].described.base_host_virt_addr;
        // Stale fault on a detached window, `VmaKind::None` span, or beyond an attached disk's
        // size: ignore and wake, just like `Vm::fault` (board 15292, review 281 #1615, review 283
        // #1633 & #1634).
        if self.regions[index].layout.is_unmapped(offset)
            || self.regions[index].disk().is_some_and(|disk| offset >= disk.size)
        {
            // A concurrent fault resolution may already have woken the waiter.
            let _ = uffd.wake(address, ps);
            return Ok(false);
        }
        if fault.wp {
            if self.regions[index].layout.is_unregistered_zeros(offset) {
                // A concurrent fault resolution may already have woken the waiter.
                let _ = uffd.wake(address, ps);
                return Ok(false);
            }
            if let Some(disk) = self.regions[index].disk() {
                let node = offset / node_bytes(&disk.blocks);
                let already_materialized =
                    materialized_nodes.iter().any(|&(idx, n, _)| idx == index && n == node);
                if disk.is_lazy(offset) && !already_materialized {
                    uffd.wake(address, ps).map_err(|err| {
                        Error::io(format!("waking stale wp fault at {address:#x}"), err)
                    })?;
                    return Ok(false);
                }
                disk_dirty.push((index, offset, node));
            }
            uffd.writeprotect(address, ps, false)
                .map_err(|err| Error::io(format!("unprotecting {address:#x}"), err))?;
            return Ok(false);
        }
        let is_disk = self.regions[index].disk().is_some();
        let of_image = self.regions[index].of_an_image();
        let has_piece = if of_image {
            self.has_live_piece(index, offset)
        } else {
            self.regions[index]
                .pieces
                .range(..=offset)
                .next_back()
                .is_some_and(|(&piece_off, piece)| offset < piece_off + piece.len)
        };
        if has_piece {
            self.check_image_healthy(index, "installing persist fault pages")?;
            let stale = self.install_inner(
                uffd,
                index,
                offset,
                ps,
                InstallOptions {
                    refetch: RefetchPolicy::SyncRefetch,
                    wake: WakePolicy::DontWake,
                    write_protect: false,
                    stale_fallback: of_image,
                },
            )?;
            if stale.is_none() {
                self.check_image_healthy(index, "installing persist fault pages")?;
                uffd.wake(address, ps).map_err(|err| Error::io("waking persist fault", err))?;
                return Ok(!is_disk);
            }
            // Board 15793: piece retired/freed concurrently; fall through to reading the
            // authoritative backing page from `blocks` below.
        }
        if self.regions[index].of_an_image() {
            let (blocks, image_start, region_end) = match self.regions[index].disk() {
                Some(disk) => (disk.blocks.blocks().clone(), 0u64, disk.size),
                None => {
                    // Open a clean read-only view of the pre-persist committed root so we never
                    // read uncommitted writes staged onto `self.blocks` by `keep_private_pages`
                    // AND never run `BlockDevice::open` orphan recovery, which would free extents
                    // already staged by `keep_private_pages` (review 281 #1612, review 300 #1752).
                    let blocks = match clean_ram_blocks {
                        Some(b) => b.clone(),
                        None => {
                            let opened = open_blocks_read_only(&self.memory().embedded)?;
                            clean_ram_blocks.insert(opened).clone()
                        }
                    };
                    let image_start = self.regions[index].image_at;
                    (blocks, image_start, image_start + self.regions[index].described.size as u64)
                }
            };
            let nb = node_bytes(&blocks);
            let node = (image_start + offset) / nb;
            let already_node =
                self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                    || materialized_nodes.iter().any(|&(idx, n, _)| idx == index && n == node);
            if already_node {
                if !self.regions[index].layout.is_unregistered_zeros(offset) {
                    let pending_discards = self.effective_pending_discards(index);
                    let mut page = vec![0u8; ps as usize];
                    let read = blocks.read(image_start + offset, &mut page).map_err(|err| {
                        Error::Storage(err.context(format!(
                            "reading backing page at {:#x}",
                            image_start + offset
                        )))
                    })?;
                    if read != ps as usize {
                        return Err(Error::internal(format!(
                            "short read ({read} of {ps}) for backing page at {:#x}",
                            image_start + offset
                        )));
                    }
                    if !pending_discards.is_empty() {
                        zero_discarded_bytes(image_start + offset, &mut page, &pending_discards);
                    }
                    match uffd.copy(address, &page, false) {
                        Ok(()) => {}
                        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(err) => {
                            return Err(Error::io(
                                format!("installing backing page at {address:#x}"),
                                err,
                            ));
                        }
                    }
                }
                uffd.wake(address, ps).map_err(|err| Error::io("waking persist fault", err))?;
                return Ok(!is_disk);
            }
            // Materialize the entire lazy node coherently and record it in `materialized_nodes` so
            // `self.regions[index].nodes` (and `disk.lazy_ranges`) are updated before resuming,
            // ensuring a later fault on a sibling page never calls `map_node` over guest writes
            // (review 281 finding 1611).
            let start = (node * nb).max(image_start);
            let end = ((node + 1) * nb).min(region_end);
            let Some(len_u64) = end.checked_sub(start).filter(|&n| n > 0) else {
                return Err(Error::protocol(format!(
                    "persist fault node {node} range {start:#x}..{end:#x} lies outside region \
                     {index}"
                )));
            };
            let (from, to) = (start - image_start, end - image_start);
            let pending_discards = self.effective_pending_discards(index);
            let len = len_u64 as usize;
            let mut bytes = vec![0u8; len];
            let read = blocks.read(start, &mut bytes).map_err(|err| {
                Error::Storage(err.context(format!("reading backing node at {start:#x}")))
            })?;
            if read != len {
                return Err(Error::internal(format!(
                    "short read ({read} of {len}) for backing node at {start:#x}"
                )));
            }
            if !pending_discards.is_empty() {
                zero_discarded_bytes(start, &mut bytes, &pending_discards);
            }
            let base = self.regions[index].described.base_host_virt_addr;
            match uffd.copy(base + from, &bytes, false) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EEXIST | libc::ENOENT | libc::EAGAIN)
                    ) =>
                {
                    for off in (0..len).step_by(ps as usize) {
                        let page_addr = base + from + off as u64;
                        match uffd.copy(page_addr, &bytes[off..off + ps as usize], false) {
                            Ok(()) => {}
                            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                            Err(err) => {
                                return Err(Error::io(
                                    format!("installing backing page at {page_addr:#x}"),
                                    err,
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    return Err(Error::io(
                        format!("installing backing node at {:#x}", base + from),
                        err,
                    ));
                }
            }
            materialized_nodes.push((index, node, from..to));
            uffd.wake(base + from, len as u64)
                .map_err(|err| Error::io("waking persist fault", err))?;
            return Ok(!is_disk);
        }
        Err(Error::internal(format!(
            "fault on unmapped window page at {address:#x} during persist"
        )))
    }

    /// [`keep_private_pages`], on a thread of its own, this one serving the faults its reads
    /// meet meanwhile: none, its vCPUs paused, unless the VM process discarded a page it had since
    /// its scan (`MADV_DONTNEED`) or a thread faulted concurrently, whose read would wait on the
    /// userfaultfd that only this thread serves. Each fault is resolved with its real pre-persist
    /// backing node so live VM RAM is never corrupted with zeros (board 15170); on any fatal UFFD
    /// error or unresolvable fault, the userfaultfd descriptor is closed before `join` so Linux
    /// `userfaultfd_release()` immediately unblocks any `process_vm_readv` in `keeping` for both
    /// external and same-process peers (review 281 #1614, review 283 #1635).
    #[cfg(target_os = "linux")]
    pub(super) fn keep_private_pages_serving_faults(&mut self) -> Result<Kept, PersistError> {
        let ps = page_size();
        let mut uffd = match std::mem::replace(&mut self.filling, Filling::Closed) {
            Filling::Faults(uffd) => Some(uffd),
            Filling::Closed | Filling::Eager => {
                unreachable!("keep_private_pages_serving_faults requires UFFD")
            }
        };
        let mut materialized_nodes: Vec<(usize, u64, Range<u64>)> = Vec::new();
        let mut disk_dirty: Vec<(usize, u64, u64)> = Vec::new();
        let abort = AtomicBool::new(false);
        let result = std::thread::scope(|scope| {
            let (peer, guest, regions) = (&self.peer, &*self.guest, &self.regions[..]);
            let (blocks, abort_ref) = (&**self.blocks(), &abort);
            let keeping =
                scope.spawn(move || keep_private_pages(peer, guest, regions, blocks, abort_ref));
            let mut faulted: Result<(), Error> = Ok(());
            let mut fatal: Option<Error> = None;
            let mut clean_ram_blocks: Option<Arc<BlockDevice>> = None;
            let abort_scan = |uffd: &mut Option<Box<dyn Userfaultfd>>, fault_addr: Option<u64>| {
                abort.store(true, Ordering::Release);
                // Unregister all UFFD ranges BEFORE closing our duplicate fd so the kernel wakes
                // any `process_vm_readv` sleeping in `handle_userfault` even when the VM process
                // retains its own original userfaultfd descriptor (which prevents
                // `userfaultfd_release()` on daemon close) or is a same-process test peer where
                // `peer.kill()` is skipped (review 283 #1635, review 286 #1644).
                if let Some(active) = uffd.take() {
                    for region in &self.regions {
                        let base = region.described.base_host_virt_addr;
                        let size = region.described.size as u64;
                        if active.unregister(base, size).is_err() {
                            for (&start, &(len, _)) in &region.layout.0 {
                                if len > 0 {
                                    // Undo partial fault registration while preserving the original error.
                                    let _ = active.unregister(base + start, len);
                                }
                            }
                        }
                    }
                    if let Some(addr) = fault_addr {
                        // Undo partial fault registration while preserving the original error.
                        let _ = active.unregister(addr, ps);
                    }
                    drop(active);
                }
                if !self.peer.is_self() {
                    // The failed peer may already have exited.
                    let _ = self.peer.kill();
                }
            };
            // No return while it runs: the scope would wait for it.
            while !keeping.is_finished() {
                let Some(active_uffd) = uffd.as_deref() else { break };
                let fault = match active_uffd.next(10, None) {
                    Ok(Next::Fault(fault)) => fault,
                    Ok(Next::Nothing | Next::Also) => continue,
                    Err(err) => {
                        fatal.get_or_insert_with(|| Error::io("its faults", err));
                        abort_scan(&mut uffd, None);
                        break;
                    }
                };
                let address = fault.address & !(ps - 1);
                let at = format!("a fault at {address:#x} as its memory was persisted");
                match self.resolve_persist_fault(
                    active_uffd,
                    fault,
                    &mut clean_ram_blocks,
                    &mut materialized_nodes,
                    &mut disk_dirty,
                ) {
                    Ok(true) => {
                        faulted = faulted.and(Err(Error::internal(format!(
                            "{at}: a page discarded since its scan"
                        ))));
                    }
                    Ok(false) => {}
                    Err(err) => {
                        fatal
                            .get_or_insert_with(|| err.with_context(format!("{at}, unresolvable")));
                        abort_scan(&mut uffd, Some(address));
                        break;
                    }
                }
            }
            let kept = keeping.join().map_err(|_| {
                PersistError::Fatal(Error::internal("keeping its private pages panicked"))
            })?;
            if let Some(err) = fatal {
                return Err(PersistError::Fatal(err));
            }
            faulted.and(kept).map_err(PersistError::Recoverable)
        });
        if let Some(active_uffd) = uffd {
            self.filling = Filling::Faults(active_uffd);
        }
        for (index, node, range) in materialized_nodes {
            let region = &mut self.regions[index];
            cut(&mut region.pieces, range.start, range.end);
            if let Some(nodes) = region.nodes_mut() {
                drop(nodes.insert(node, Placed::default()));
            }
            if let Some(disk) = region.disk_mut() {
                disk.remove_lazy(range);
            }
        }
        for (index, offset, node) in disk_dirty {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.dirty.insert(offset);
                let next_gen = disk.next_lru_gen();
                disk.note_touched_node(node, next_gen);
                disk.stats.wp_faults += 1;
                crate::metrics::record_disk_wp_fault();
            }
        }
        result
    }

    /// A version of its memory cell, made now; of an ephemeral cell, a checkpoint: what a persist
    /// answers, which `/snapshot/create` returns. Its cell, and the version (`CellVersion`'s
    /// fields), or 0 and what the checkpoint committed, ephemeral, as a memory cell's snapshot
    /// was answered before (`memory_cell`).
    pub(super) fn version(&self) -> Result<serde_json::Value, Error> {
        let cell = self.cell().cell();
        if self.cell().is_ephemeral() {
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            let committed = (self.runtime)
                .block_on(Box::pin(self.cell().quiesce_ephemeral()))
                .map_err(|err| Error::Core(err.context("checkpointing its memory cell")))?;
            return Ok(serde_json::json!({
                "tenant": cell.tenant, "cell": cell.id, "version": 0,
                "committed": committed, "ephemeral": true,
            }));
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        let version = (self.runtime)
            .block_on(Box::pin(self.cell().make_version(None)))
            .map_err(|err| Error::Core(err.context("making a version of its memory cell")))?;
        let version = CellVersion { tenant: cell.tenant, cell: cell.id, version };
        let mut result = serde_json::to_value(version).expect("a version as JSON");
        result["ephemeral"] = false.into();
        Ok(result)
    }
}
