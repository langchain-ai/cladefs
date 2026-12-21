// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The commit virtqueue's worker thread, which serves the guest's commits beside the `Vm` thread.

use super::*;

/// Validates that `fd` is a Linux `eventfd` (via `/proc/self/fd/<fd>`) and sets `O_NONBLOCK`
/// so reads/writes can never block indefinitely.
#[cfg(target_os = "linux")]
pub(super) fn validate_and_prepare_eventfd(fd: &File, label: &str) -> Result<(), Error> {
    let raw = fd.as_raw_fd();
    // Inspecting procfs eventfd target runs outside the simulation.
    let target = std::fs::read_link(format!("/proc/self/fd/{raw}"))
        .map_err(|err| Error::io(format!("inspecting {label}"), err))?;
    if target.as_os_str() != "anon_inode:[eventfd]" {
        return Err(Error::protocol(format!("{label} is not an eventfd ({})", target.display())));
    }
    // SAFETY: Queries and updates `O_NONBLOCK` on our owned eventfd descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(Error::io(format!("checking {label} flags"), std::io::Error::last_os_error()));
    }
    if flags & libc::O_NONBLOCK == 0 {
        // SAFETY: Sets `O_NONBLOCK` on our owned eventfd descriptor.
        if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(Error::io(
                format!("setting {label} non-blocking"),
                std::io::Error::last_os_error(),
            ));
        }
    }
    Ok(())
}

/// Drains an `eventfd` counter via `preadv2(..., -1, RWF_NOWAIT)`, which enforces kernel-atomic
/// `IOCB_NOWAIT` in Linux's `eventfd_read` even if a hostile peer cleared `O_NONBLOCK` on the
/// shared open file description.
#[cfg(target_os = "linux")]
pub(super) fn drain_eventfd_nowait(fd: RawFd) -> Result<(), Error> {
    let mut count = 0u64;
    let iov = libc::iovec { iov_base: (&mut count as *mut u64).cast(), iov_len: 8 };
    // SAFETY: Single 8-byte `preadv2` with `RWF_NOWAIT` on our owned eventfd descriptor.
    let rc = unsafe { libc::preadv2(fd, &iov, 1, -1, libc::RWF_NOWAIT) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock
            && err.kind() != std::io::ErrorKind::Interrupted
        {
            return Err(Error::io("reading kick eventfd", err));
        }
    }
    Ok(())
}

/// Signals an `eventfd` by writing `1u64` without blocking when already saturated: checks `POLLOUT`
/// with timeout 0 first (`POLLOUT` is set iff the eventfd counter is `< u64::MAX - 1`; if
/// `!POLLOUT`, a notification is already pending).
#[cfg(target_os = "linux")]
pub(super) fn signal_eventfd_nonblocking(fd: RawFd) -> Result<(), Error> {
    let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: Non-blocking readiness check on our owned eventfd descriptor.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc < 0 {
        return Err(Error::io("polling eventfd", std::io::Error::last_os_error()));
    }
    if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return Err(Error::internal("eventfd reported POLLERR/POLLNVAL"));
    }
    if (pfd.revents & libc::POLLOUT) == 0 {
        // Counter already saturated at `u64::MAX - 1`: notification is already pending.
        return Ok(());
    }
    let one = 1u64;
    // SAFETY: Writes 8-byte increment to our eventfd verified ready for POLLOUT.
    let wrc = unsafe { libc::write(fd, (&one as *const u64).cast(), 8) };
    if wrc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(Error::io("writing eventfd", err));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) struct CommitVqWorkerConfig {
    pub(super) region_index: usize,
    pub(super) peer: Peer,
    /// The VM's guest memory, where its rings and requests are.
    pub(super) guest: Arc<dyn GuestMemory>,
    pub(super) ram_spans: Vec<RamSpan>,
    pub(super) kick_fd: File,
    pub(super) call_fd: File,
    pub(super) size: u16,
    pub(super) desc_hva: u64,
    pub(super) avail_hva: u64,
    pub(super) used_hva: u64,
    pub(super) next_avail: u16,
    pub(super) next_used: u16,
    pub(super) ctrl_rx: Receiver<VqWorkerCtrl>,
    pub(super) ctrl_bell: Arc<Bell>,
    pub(super) reply_bell: Arc<Bell>,
    pub(super) slow_reply_bell: Arc<Bell>,
    pub(super) lag_bell: Arc<Bell>,
    pub(super) vm_bell: Arc<Bell>,
    pub(super) vq_slow_tx: mpsc::Sender<VqSlowCommit>,
    pub(super) fast_path: Arc<Mutex<VqDiskFastPath>>,
    pub(super) vq_broken: Arc<AtomicBool>,
    pub(super) stop_flag: Arc<AtomicBool>,
    pub(super) publish_gate: Arc<Mutex<bool>>,
}

/// Whether `commit_disk_at` may acknowledge a guest-tracked `Ordered` disk commit asynchronously
/// via [`CommitWorker`] before `FlushWorker` runs `blocks.flush()` (including commits carrying
/// `pending_discards` or larger than `MAX_ASYNC_DISK_COMMIT_BYTES`, which stream in bounded 4 MiB
/// chunks with atomic single-flush grouping; board 16673). Must be `false` whenever
/// `waits_for_durable` is true so the guest never receives an ack before durability, `false` when
/// local disk/allotment headroom is tight or the cell is past its upload lag bound (board 17396,
/// board 17452) so `ENOSPC` is returned synchronously rather than silently rolling back
/// acknowledged commits, and `false` for `sync` (`COMMIT_UPLOADED`), quiesce/snapshot
/// (`!is_guest_runs`), or eager reclaim (`budget == 0`).
#[cfg(target_os = "linux")]
pub(super) fn disk_commit_can_async(
    is_guest_runs: bool,
    sync: bool,
    waits_for_durable: bool,
    budget: u64,
    headroom_tight: bool,
    within_lag: bool,
) -> bool {
    is_guest_runs && !sync && !waits_for_durable && budget > 0 && !headroom_tight && within_lag
}

/// Evaluates whether a deferred `CommitVqWorker` completion for `(disk_id, target_seq)` is ready
/// to be published to the guest: `None` while the durable flush is still in flight, `Some(0)` once
/// durable, or `Some(EIO)` if the disk or flush worker failed.
#[cfg(target_os = "linux")]
pub(super) fn poll_pending_vq_completion<B>(
    flush: &FlushShared<B>,
    disk_id: u64,
    target_seq: u64,
) -> Option<u32> {
    match flush.poll_flushed_seq(disk_id) {
        Ok(Ok(flushed)) if flushed >= target_seq => Some(0),
        Ok(Ok(_)) => None,
        // Translate the failure to the caller's error type.
        Ok(Err(())) | Err(_) => Some(Errno::EIO.raw().cast_unsigned()),
    }
}

/// Dedicated per-queue worker thread for direct `F_DISK` `COMMIT_DIRTY` virtqueues
/// (`F_COMMIT_VQ`). Runs completely off the `Vm` UFFD thread so guest memory accesses can never
/// deadlock the fault handler, writes through [`GuestMemory::write`] (a VM process's mm-pinned
/// `/proc/<pid>/mem`) so writes can never target a recycled PID, and enforces explicit
/// acquire/release ring ordering.
#[cfg(target_os = "linux")]
pub(super) fn run_commit_vq_worker(mut cfg: CommitVqWorkerConfig) {
    const LARGE_DIRTY_CLAIM_BYTES: u64 = 4 << 20;
    /// Cap distinct dirty response pages tracked per sync interval (a normal guest uses 1 page)
    /// so a hostile guest rotating response GPAs cannot grow memory or overflow the 64 MiB frame.
    const MAX_DIRTY_RESP_PAGES: usize = 4096;

    struct PendingVqCompletion {
        head: u16,
        resp_info: Option<(u64, u64)>,
        disk_id: u64,
        target_seq: u64,
        flush: Arc<FlushShared>,
    }

    /// One in-flight slow-path `VqSlowCommit` forwarded to `Vm` (at most one per worker at a time
    /// so virtqueue ordering is preserved while `VqWorkerCtrl::Barrier` can still be answered
    /// without blocking on `ans_rx.recv()`; review 858 #5012).
    struct PendingVqSlowCompletion {
        head: u16,
        resp_info: Option<(u64, u64)>,
        ans_rx: Receiver<Result<(), Errno>>,
    }

    let ps = page_size();
    let desc_len = usize::from(cfg.size) * 16;
    let avail_ring_len = usize::from(cfg.size) * 2;
    let mut ring_and_desc_buf = vec![0u8; avail_ring_len + desc_len];
    let mut req_buf: Vec<u8> = Vec::new();
    let mut raw_runs: Vec<Range<u64>> = Vec::new();
    let mut norm_runs: Vec<Range<u64>> = Vec::new();
    let empty_extra: BTreeSet<u64> = BTreeSet::new();
    let mut dirty_resp_pages: BTreeSet<u64> = BTreeSet::new();
    let mut dirty_all = false;
    let mut last_resp_page: Option<u64> = None;
    let mut last_reclaim_bell: Option<Instant> = None;
    let mut broken_err: Option<VqDetachError> = None;
    let mut pending_durable: std::collections::VecDeque<PendingVqCompletion> =
        std::collections::VecDeque::new();
    let mut pending_slow: Option<PendingVqSlowCompletion> = None;
    let mut cached_vq_bell: Option<(usize, Arc<Bell>)> = None;
    struct AbortOnDrop(Option<tokio::task::AbortHandle>);
    impl AbortOnDrop {
        fn clear(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.clear();
        }
    }
    let mut lag_wait_abort = AbortOnDrop(None);

    let peer_io_err = |peer: &Peer, context: &str, err: std::io::Error| -> VqDetachError {
        if err.raw_os_error() == Some(libc::ESRCH) || peer.has_exited() {
            VqDetachError::PeerExited
        } else {
            VqDetachError::Broken(format!("{context}: {err}"))
        }
    };

    let write_vq_completion = |cfg: &mut CommitVqWorkerConfig,
                               dirty_resp_pages: &mut BTreeSet<u64>,
                               dirty_all: &mut bool,
                               last_resp_page: &mut Option<u64>,
                               head: u16,
                               status: u32,
                               resp_info: Option<(u64, u64)>|
     -> Result<(), VqDetachError> {
        let publish_stopped = cfg.publish_gate.lock().unwrap_or_else(PoisonError::into_inner);
        if *publish_stopped || cfg.stop_flag.load(Ordering::Acquire) {
            return Err(VqDetachError::Broken(
                "commit queue stopped before publishing completion".into(),
            ));
        }
        let used_slot = u64::from(cfg.next_used % cfg.size);
        let used_elem_hva = cfg.used_hva + 4 + used_slot * 8;
        let written_len = if resp_info.is_some() { 4u32 } else { 0u32 };
        let mut elem_bytes = [0u8; 8];
        elem_bytes[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem_bytes[4..8].copy_from_slice(&written_len.to_le_bytes());

        // Write response payload & used element via mm-pinned `/proc/<pid>/mem`, then Release
        // fence, then publish `used.idx`.
        if let Some((resp_gpa, resp_hva)) = resp_info {
            if !*dirty_all {
                let record_page = |p: u64,
                                   set: &mut BTreeSet<u64>,
                                   overflow: &mut bool,
                                   last: &mut Option<u64>| {
                    if *last != Some(p) {
                        if set.len() >= MAX_DIRTY_RESP_PAGES && !set.contains(&p) {
                            *overflow = true;
                            set.clear();
                            *last = None;
                        } else {
                            set.insert(p);
                            *last = Some(p);
                        }
                    }
                };
                let page = resp_gpa & !(ps - 1);
                record_page(page, dirty_resp_pages, dirty_all, last_resp_page);
                if !*dirty_all
                    && let Some(end_page) = resp_gpa.checked_add(3).map(|e| e & !(ps - 1))
                    && end_page != page
                {
                    record_page(end_page, dirty_resp_pages, dirty_all, last_resp_page);
                }
            }
            cfg.guest
                .write(resp_hva, &status.to_le_bytes())
                .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue response", err))?;
        }
        cfg.guest
            .write(used_elem_hva, &elem_bytes)
            .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue used elem", err))?;
        if cfg.stop_flag.load(Ordering::Acquire) {
            return Err(VqDetachError::Broken(
                "commit queue stopped before publishing used.idx".into(),
            ));
        }
        std::sync::atomic::fence(Ordering::Release);
        cfg.next_used = cfg.next_used.wrapping_add(1);
        cfg.guest
            .write(cfg.used_hva + 2, &cfg.next_used.to_le_bytes())
            .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue used.idx", err))?;
        Ok(())
    };

    let clone_vq_err = |err: &VqDetachError| -> VqDetachError {
        match err {
            VqDetachError::PeerExited => VqDetachError::PeerExited,
            VqDetachError::Broken(msg) => VqDetachError::Broken(msg.clone()),
        }
    };

    let drain_ready_durable =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>|
         -> Result<(), VqDetachError> {
            if let Some(err) = broken_err.as_ref() {
                return Err(clone_vq_err(err));
            }
            let mut completed_any = false;
            let res = (|| -> Result<(), VqDetachError> {
                while let Some(front) = pending_durable.front() {
                    let Some(status) =
                        poll_pending_vq_completion(&front.flush, front.disk_id, front.target_seq)
                    else {
                        break;
                    };
                    let done = pending_durable.pop_front().expect("checked front");
                    write_vq_completion(
                        cfg,
                        dirty_resp_pages,
                        dirty_all,
                        last_resp_page,
                        done.head,
                        status,
                        done.resp_info,
                    )?;
                    completed_any = true;
                }
                if completed_any {
                    signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                        VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                    })?;
                }
                Ok(())
            })();
            if let Err(ref err) = res {
                *broken_err = Some(clone_vq_err(err));
                if !matches!(err, VqDetachError::PeerExited) {
                    cfg.vq_broken.store(true, Ordering::Release);
                }
                cfg.vm_bell.ring();
            }
            res
        };

    let get_vq_bell = |cached: &mut Option<(usize, Arc<Bell>)>,
                       flush: &Arc<FlushShared>|
     -> Result<Arc<Bell>, Error> {
        let key = Arc::as_ptr(flush) as usize;
        if let Some((cached_key, bell)) = cached
            && *cached_key == key
        {
            return Ok(bell.clone());
        }
        let bell = flush.subscribe_vq_bell()?;
        *cached = Some((key, bell.clone()));
        Ok(bell)
    };

    let wait_all_durable =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         cached_vq_bell: &mut Option<(usize, Arc<Bell>)>|
         -> Result<(), VqDetachError> {
            let deadline = Instant::now() + ANSWER;
            loop {
                if cfg.stop_flag.load(Ordering::Acquire) {
                    return Err(VqDetachError::Broken(
                        "commit queue stopped while waiting for durable flush".into(),
                    ));
                }
                drain_ready_durable(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                )?;
                let Some(flush) = pending_durable.front().map(|p| p.flush.clone()) else {
                    return Ok(());
                };
                if Instant::now() >= deadline {
                    let err = "timed out waiting for durable Fast WAL disk flush".to_owned();
                    *broken_err = Some(VqDetachError::Broken(err.clone()));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::Broken(err));
                }
                let bell = get_vq_bell(cached_vq_bell, &flush)
                    .map_err(|err| VqDetachError::Broken(err.to_string()))?;
                let mut polls = [
                    libc::pollfd { fd: bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd {
                        fd: cfg.ctrl_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: Polls owned live descriptors `bell` and `ctrl_bell`.
                let _ = unsafe { libc::poll(polls.as_mut_ptr(), 2, 10) };
                if polls[0].revents & libc::POLLIN != 0 {
                    bell.answer();
                }
                if polls[1].revents & libc::POLLIN != 0 {
                    cfg.ctrl_bell.answer();
                }
            }
        };

    let poll_pending_slow =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         pending_slow: &mut Option<PendingVqSlowCompletion>|
         -> Result<bool, VqDetachError> {
            if let Some(err) = broken_err.as_ref() {
                return Err(clone_vq_err(err));
            }
            let outcome = match pending_slow.as_ref() {
                None => return Ok(false),
                Some(slow) => match slow.ans_rx.try_recv() {
                    Ok(res) => res,
                    Err(TryRecvError::Disconnected) => {
                        if cfg.peer.has_exited() {
                            *pending_slow = None;
                            *broken_err = Some(VqDetachError::PeerExited);
                            cfg.vm_bell.ring();
                            return Err(VqDetachError::PeerExited);
                        }
                        Err(Errno::EIO)
                    }
                    Err(TryRecvError::Empty) => return Ok(false),
                },
            };
            if !pending_durable.is_empty() {
                drain_ready_durable(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                )?;
            }
            let done = pending_slow.take().expect("checked Some above");
            let status = match outcome {
                Ok(()) => 0u32,
                Err(errno) => errno.raw().cast_unsigned(),
            };
            let res = write_vq_completion(
                cfg,
                dirty_resp_pages,
                dirty_all,
                last_resp_page,
                done.head,
                status,
                done.resp_info,
            )
            .and_then(|()| {
                signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                    VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                })
            });
            if let Err(ref err) = res {
                *broken_err = Some(clone_vq_err(err));
                if !matches!(err, VqDetachError::PeerExited) {
                    cfg.vq_broken.store(true, Ordering::Release);
                }
                cfg.vm_bell.ring();
            }
            res.map(|()| true)
        };

    let wait_pending_slow =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         pending_slow: &mut Option<PendingVqSlowCompletion>|
         -> Result<(), VqDetachError> {
            let deadline = Instant::now() + ANSWER;
            while pending_slow.is_some() {
                if cfg.stop_flag.load(Ordering::Acquire) {
                    return Err(if cfg.peer.has_exited() {
                        VqDetachError::PeerExited
                    } else {
                        VqDetachError::Broken(
                            "commit queue stopped while waiting for slow commit".into(),
                        )
                    });
                }
                if poll_pending_slow(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                    pending_slow,
                )? {
                    return Ok(());
                }
                if cfg.peer.has_exited() {
                    *pending_slow = None;
                    *broken_err = Some(VqDetachError::PeerExited);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::PeerExited);
                }
                if Instant::now() >= deadline {
                    let err = "timed out waiting for slow VQ commit completion".to_owned();
                    *broken_err = Some(VqDetachError::Broken(err.clone()));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::Broken(err));
                }
                let mut polls = [
                    libc::pollfd {
                        fd: cfg.slow_reply_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: cfg.ctrl_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: Polls owned live descriptors `slow_reply_bell` and `ctrl_bell`.
                let _ = unsafe { libc::poll(polls.as_mut_ptr(), 2, 10) };
                if polls[0].revents & libc::POLLIN != 0 {
                    cfg.slow_reply_bell.answer();
                }
                if polls[1].revents & libc::POLLIN != 0 {
                    cfg.ctrl_bell.answer();
                }
            }
            Ok(())
        };

    let mut drain_ring = |cfg: &mut CommitVqWorkerConfig,
                          mut admission: Option<&mut AbortOnDrop>,
                          broken_err: &mut Option<VqDetachError>,
                          dirty_resp_pages: &mut BTreeSet<u64>,
                          dirty_all: &mut bool,
                          last_resp_page: &mut Option<u64>,
                          pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
                          pending_slow: &mut Option<PendingVqSlowCompletion>|
     -> Result<(), VqDetachError> {
        if let Some(err) = broken_err.as_ref() {
            return Err(clone_vq_err(err));
        }
        if pending_slow.is_some() {
            return Ok(());
        }
        let mut inner = || -> Result<(), VqDetachError> {
            // Drain kick eventfd counter with kernel-atomic `RWF_NOWAIT` (never blocks even if a
            // hostile peer cleared `O_NONBLOCK` on the shared open file description).
            drain_eventfd_nowait(cfg.kick_fd.as_raw_fd())
                .map_err(|err| VqDetachError::Broken(err.to_string()))?;

            // Step 1: Load 2-byte-aligned `avail.idx` separately via `process_vm_readv` (resolves
            // `Entry::Lazy` UFFD pages on snapshot restore and verifies `pidfd`), then Acquire
            // fence before reading `avail.ring` and `desc_table` in one vectored read.
            let mut avail_idx_bytes = [0u8; 2];
            cfg.guest
                .read(cfg.avail_hva + 2, &mut avail_idx_bytes)
                .map_err(|err| peer_io_err(&cfg.peer, "reading commit queue avail.idx", err))?;
            std::sync::atomic::fence(Ordering::Acquire);
            let avail_idx = u16::from_le_bytes(avail_idx_bytes);
            let pending = avail_idx.wrapping_sub(cfg.next_avail);
            if pending == 0 {
                return Ok(());
            }
            if usize::from(pending).saturating_add(pending_durable.len()) > usize::from(cfg.size) {
                return Err(VqDetachError::Broken(format!(
                    "commit queue in-flight entries ({pending} new + {} deferred) exceed queue \
                     size {}",
                    pending_durable.len(),
                    cfg.size
                )));
            }

            cfg.guest
                .read_vectored(
                    &[(cfg.avail_hva + 4, avail_ring_len), (cfg.desc_hva, desc_len)],
                    &mut ring_and_desc_buf,
                )
                .map_err(|err| peer_io_err(&cfg.peer, "reading commit queue rings", err))?;
            let (avail_ring_buf, desc_buf) = ring_and_desc_buf.split_at(avail_ring_len);

            enum VqStep {
                Immediate(Result<(), Errno>),
                AlreadyCompleted,
                Broken(VqDetachError),
                Defer { disk_id: u64, target_seq: u64, flush: Arc<FlushShared> },
                Slow(Receiver<Result<(), Errno>>),
            }

            let mut completed_any = false;
            for _ in 0..pending {
                // Control drains finish the ring, even during a bucket outage. Normal
                // processing leaves the next descriptor available until lag clears.
                if let Some(lag_wait_abort) = admission.as_deref_mut() {
                    let lag_cell = {
                        let fp = cfg.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
                        if !fp.fence.is_revoked()
                            && !fp.paused
                            && !fp.barrier_parked
                            && let Some(active) = fp.active.as_ref()
                            && let Some(live) = active.blocks.cell().live_handle()
                            && matches!(live.is_within_lag(), Ok(false))
                        {
                            Some((live.clone(), live.runtime.clone()))
                        } else {
                            None
                        }
                    };
                    if let Some((cell, runtime)) = lag_cell {
                        if lag_wait_abort.0.is_none() {
                            let bell = cfg.lag_bell.clone();
                            bell.answer();
                            let handle = runtime.spawn(async move {
                                // Ring `lag_bell` whether lag cleared or the uploader failed so the
                                // worker wakes and surfaces any terminal error promptly.
                                let _ = cell.within_lag().await;
                                bell.ring();
                            });
                            lag_wait_abort.0 = Some(handle.abort_handle());
                        }
                        break;
                    }
                    lag_wait_abort.clear();
                }
                let ring_slot = usize::from(cfg.next_avail % cfg.size);
                let head_off = ring_slot * 2;
                let head =
                    u16::from_le_bytes([avail_ring_buf[head_off], avail_ring_buf[head_off + 1]]);

                let (step, resp_info) = match parse_vq_commit_chain(desc_buf, cfg.size, head) {
                    Ok(chain) => {
                        let resp_hva = translate_ram_gpa(&cfg.ram_spans, chain.resp_gpa, 4);
                        let mut out_hvas: Vec<(u64, usize)> =
                            Vec::with_capacity(chain.out_descs.len());
                        let mut out_ok = true;
                        for &(gpa, len) in &chain.out_descs {
                            match translate_ram_gpa(&cfg.ram_spans, gpa, len as u64) {
                                Some(hva) => out_hvas.push((hva, len)),
                                None => {
                                    out_ok = false;
                                    break;
                                }
                            }
                        }
                        if !out_ok || resp_hva.is_none() {
                            (
                                VqStep::Immediate(Err(Errno::EINVAL)),
                                resp_hva.map(|hva| (chain.resp_gpa, hva)),
                            )
                        } else {
                            let resp_info = resp_hva.map(|hva| (chain.resp_gpa, hva));
                            req_buf.resize(chain.out_total, 0);
                            cfg.guest.read_vectored(&out_hvas, &mut req_buf).map_err(|err| {
                                peer_io_err(&cfg.peer, "reading commit queue payload", err)
                            })?;

                            let step: VqStep = (|| {
                                enum Plan {
                                    Done {
                                        disk_id: u64,
                                        flush: Arc<FlushShared>,
                                        sync_flush: bool,
                                    },
                                    Fast {
                                        stage_gen: StageGen,
                                        disk_id: u64,
                                        region_base: u64,
                                        blocks: CellBlocks,
                                        flush: Arc<FlushShared>,
                                        buf: CommitBuf,
                                        total_bytes: u64,
                                        sync_flush: bool,
                                    },
                                    Slow {
                                        expected_disk_id: Option<u64>,
                                    },
                                }
                                let mut vq_fast_commit_gen_counter: Option<Arc<AtomicU64>> = None;
                                let mut vq_fast_bytes_counter: Option<Arc<AtomicU64>> = None;
                                let plan = {
                                    let mut fp = cfg
                                        .fast_path
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    if fp.fence.is_revoked() {
                                        return VqStep::Immediate(Err(Errno::EINVAL));
                                    }
                                    if let Some(s) = fp.active.as_ref() {
                                        let disk_id = s.disk_id;
                                        let halted = s.blocks.cell().halted();
                                        let sync_flush = s.blocks.cell().waits_for_wal();
                                        let disk_size = s.disk_size;
                                        let fast_allowed = s.fast_allowed;
                                        vq_fast_commit_gen_counter =
                                            Some(s.vq_fast_commit_gen.clone());
                                        vq_fast_bytes_counter =
                                            Some(s.vq_fast_bytes_since_rss_scan.clone());
                                        let region_base = s.region_base;
                                        let lazy_ranges_empty = s.lazy_ranges.is_empty();
                                        let blocks = s.blocks.clone();
                                        let flush = s.flush.clone();
                                        if let Some(bound) = fp.bound_disk_id {
                                            if bound != disk_id {
                                                return VqStep::Immediate(Err(Errno::EINVAL));
                                            }
                                        } else {
                                            fp.bound_disk_id = Some(disk_id);
                                        }
                                        if let Some(errno) = halted {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        raw_runs.clear();
                                        if let Err(errno) = parse_vq_commit_req(
                                            &req_buf,
                                            disk_size,
                                            ps,
                                            &mut raw_runs,
                                        ) {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        if fp.paused || fp.barrier_parked || !fast_allowed {
                                            Plan::Slow { expected_disk_id: Some(disk_id) }
                                        } else {
                                            norm_runs.clear();
                                            let lazy = if lazy_ranges_empty {
                                                &[][..]
                                            } else {
                                                &fp.active.as_ref().expect("active").lazy_ranges[..]
                                            };
                                            normalize_guest_dirty_runs(
                                                raw_runs.clone(),
                                                &empty_extra,
                                                lazy,
                                                disk_size,
                                                ps,
                                                &mut norm_runs,
                                            );
                                            let overlaps_reclaim = !fp.reclaim_protected.is_empty()
                                                && norm_runs.iter().any(|r| {
                                                    ranges_overlap(&fp.reclaim_protected, r.clone())
                                                });
                                            let total_bytes: u64 = norm_runs
                                                .iter()
                                                .map(|r| r.end - r.start)
                                                .fold(0u64, u64::saturating_add);
                                            let tight_headroom = blocks.cell().disk_headroom_tight(
                                                total_bytes,
                                                DISK_COMMIT_HEADROOM_MARGIN,
                                            );
                                            let within_lag = match blocks.cell().is_within_lag() {
                                                Ok(within) => within,
                                                Err(errno) => return VqStep::Immediate(Err(errno)),
                                            };
                                            if total_bytes == 0 {
                                                Plan::Done { disk_id, flush, sync_flush }
                                            } else if !overlaps_reclaim
                                                && !tight_headroom
                                                && within_lag
                                                && total_bytes
                                                    <= flush.memory().async_chunk_cap() as u64
                                                && total_bytes <= LARGE_DIRTY_CLAIM_BYTES
                                            {
                                                if let Some(buf) =
                                                    flush.try_take_buf(total_bytes as usize)
                                                {
                                                    Plan::Fast {
                                                        stage_gen: fp.fence.stage_gen(),
                                                        disk_id,
                                                        region_base,
                                                        blocks,
                                                        flush,
                                                        buf,
                                                        total_bytes,
                                                        sync_flush,
                                                    }
                                                } else {
                                                    flush.memory().urge_all();
                                                    Plan::Slow { expected_disk_id: Some(disk_id) }
                                                }
                                            } else {
                                                Plan::Slow { expected_disk_id: Some(disk_id) }
                                            }
                                        }
                                    } else if fp.paused || fp.barrier_parked {
                                        raw_runs.clear();
                                        if let Err(errno) = parse_vq_commit_req(
                                            &req_buf,
                                            u64::MAX,
                                            ps,
                                            &mut raw_runs,
                                        ) {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        Plan::Slow { expected_disk_id: fp.bound_disk_id }
                                    } else {
                                        return VqStep::Immediate(Err(Errno::EINVAL));
                                    }
                                };

                                match plan {
                                    Plan::Done { disk_id, flush, sync_flush } => {
                                        if sync_flush {
                                            match flush.pending_seq(disk_id) {
                                                Ok(Ok(Some(target_seq))) => {
                                                    VqStep::Defer { disk_id, target_seq, flush }
                                                }
                                                Ok(Ok(None)) => {
                                                    crate::metrics::record_disk_commit(
                                                        0, 0, 0, 0, 0,
                                                    );
                                                    VqStep::Immediate(Ok(()))
                                                }
                                                Ok(Err(())) => VqStep::Immediate(Err(Errno::EIO)),
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefsd: VQ flush worker failed: {err}"
                                                    );
                                                    VqStep::Immediate(Err(Errno::EIO))
                                                }
                                            }
                                        } else {
                                            match flush.check_disk_ok(disk_id) {
                                                Ok(true) => {
                                                    crate::metrics::record_disk_commit(
                                                        0, 0, 0, 0, 0,
                                                    );
                                                    VqStep::Immediate(Ok(()))
                                                }
                                                Ok(false) => VqStep::Immediate(Err(Errno::EIO)),
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefsd: VQ flush worker failed: {err}"
                                                    );
                                                    VqStep::Immediate(Err(Errno::EIO))
                                                }
                                            }
                                        }
                                    }
                                    Plan::Fast {
                                        stage_gen,
                                        disk_id,
                                        region_base,
                                        blocks,
                                        flush,
                                        buf,
                                        total_bytes,
                                        sync_flush,
                                    } => {
                                        let snap = read_runs_snapshot(
                                            &*cfg.guest,
                                            region_base,
                                            &norm_runs,
                                            buf,
                                        );
                                        let (slices, bytes, read_ns) = match snap {
                                            Ok(s) => s,
                                            Err(err) => {
                                                log::error!(
                                                    "cladefsd: VQ reading dirty disk pages: {err}"
                                                );
                                                return VqStep::Immediate(Err(Errno::EIO));
                                            }
                                        };
                                        let still_valid = {
                                            let fp = cfg
                                                .fast_path
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner);
                                            if fp.fence.is_revoked() {
                                                flush.recycle_buf(bytes);
                                                return VqStep::Immediate(Err(Errno::EINVAL));
                                            }
                                            if let Some(s) = fp.active.as_ref()
                                                && let Some(errno) = s.blocks.cell().halted()
                                            {
                                                flush.recycle_buf(bytes);
                                                return VqStep::Immediate(Err(errno));
                                            }
                                            fp.validate_fast_commit(stage_gen, disk_id)
                                        };
                                        if !still_valid {
                                            flush.recycle_buf(bytes);
                                            cfg.slow_reply_bell.answer();
                                            let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                            let req = VqSlowCommit {
                                                region_index: cfg.region_index,
                                                expected_disk_id: Some(disk_id),
                                                runs: std::mem::take(&mut raw_runs),
                                                answer: ans_tx,
                                                reply_bell: cfg.slow_reply_bell.clone(),
                                            };
                                            if cfg.vq_slow_tx.send(req).is_err() {
                                                return VqStep::Immediate(Err(Errno::EIO));
                                            }
                                            cfg.vm_bell.ring();
                                            return VqStep::Slow(ans_rx);
                                        }
                                        let queued = QueuedCommit {
                                            disk_id,
                                            blocks,
                                            discards: Vec::new(),
                                            slices,
                                            bytes,
                                            flush: true,
                                            abort_staged: false,
                                        };
                                        let queued = if sync_flush
                                            && pending == 1
                                            && pending_durable.is_empty()
                                        {
                                            let mut replied_early = false;
                                            let mut early_err: Option<VqDetachError> = None;
                                            let inline_res = {
                                                let gen_ref = &vq_fast_commit_gen_counter;
                                                let on_durable = || {
                                                    if let Some(gen_counter) = gen_ref {
                                                        gen_counter.fetch_add(1, Ordering::AcqRel);
                                                    }
                                                    match write_vq_completion(
                                                        cfg,
                                                        dirty_resp_pages,
                                                        dirty_all,
                                                        last_resp_page,
                                                        head,
                                                        0,
                                                        resp_info,
                                                    )
                                                    .and_then(|()| {
                                                        signal_eventfd_nonblocking(
                                                            cfg.call_fd.as_raw_fd(),
                                                        )
                                                        .map_err(|err| {
                                                            VqDetachError::Broken(format!(
                                                                "signaling commit queue call_fd: \
                                                                 {err}"
                                                            ))
                                                        })
                                                    }) {
                                                        Ok(()) => replied_early = true,
                                                        Err(err) => early_err = Some(err),
                                                    }
                                                };
                                                flush.try_flush_inline(queued, on_durable)
                                            };
                                            match inline_res {
                                                Ok(TryInlineFlush::Done(res)) => {
                                                    if !replied_early
                                                        && let Some(gen_counter) =
                                                            &vq_fast_commit_gen_counter
                                                    {
                                                        gen_counter.fetch_add(1, Ordering::AcqRel);
                                                    }
                                                    if let Some(counter) = &vq_fast_bytes_counter {
                                                        let prev = counter.fetch_add(
                                                            total_bytes,
                                                            Ordering::AcqRel,
                                                        );
                                                        if prev.saturating_add(total_bytes)
                                                            >= RSS_RECLAIM_FAST_BYTES
                                                            && last_reclaim_bell.is_none_or(|t| {
                                                                t.elapsed()
                                                                    >= RSS_SCAN_BACKLOG_INTERVAL
                                                            })
                                                        {
                                                            last_reclaim_bell =
                                                                Some(Instant::now());
                                                            cfg.vm_bell.ring();
                                                        }
                                                    }
                                                    crate::metrics::record_disk_commit(
                                                        total_bytes,
                                                        0,
                                                        read_ns,
                                                        0,
                                                        0,
                                                    );
                                                    if let Some(err) = early_err {
                                                        return VqStep::Broken(err);
                                                    }
                                                    if replied_early {
                                                        return VqStep::AlreadyCompleted;
                                                    }
                                                    return VqStep::Immediate(
                                                        res.map_err(|()| Errno::EIO),
                                                    );
                                                }
                                                Ok(TryInlineFlush::DiskFailed) => {
                                                    return VqStep::Immediate(Err(Errno::EIO));
                                                }
                                                Ok(TryInlineFlush::Busy(queued)) => queued,
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefsd: VQ inline flush failed: {err}"
                                                    );
                                                    if let Some(err) = early_err {
                                                        return VqStep::Broken(err);
                                                    }
                                                    if replied_early {
                                                        return VqStep::AlreadyCompleted;
                                                    }
                                                    return VqStep::Immediate(Err(Errno::EIO));
                                                }
                                            }
                                        } else {
                                            queued
                                        };
                                        match flush.try_enqueue_bounded(queued, sync_flush) {
                                            Ok(TryEnqueue::Enqueued(target_seq)) => {
                                                if let Some(gen_counter) =
                                                    &vq_fast_commit_gen_counter
                                                {
                                                    gen_counter.fetch_add(1, Ordering::AcqRel);
                                                }
                                                if let Some(counter) = &vq_fast_bytes_counter {
                                                    let prev = counter
                                                        .fetch_add(total_bytes, Ordering::AcqRel);
                                                    if prev.saturating_add(total_bytes)
                                                        >= RSS_RECLAIM_FAST_BYTES
                                                        && last_reclaim_bell.is_none_or(|t| {
                                                            t.elapsed() >= RSS_SCAN_BACKLOG_INTERVAL
                                                        })
                                                    {
                                                        last_reclaim_bell = Some(Instant::now());
                                                        cfg.vm_bell.ring();
                                                    }
                                                }
                                                crate::metrics::record_disk_commit(
                                                    total_bytes,
                                                    0,
                                                    read_ns,
                                                    0,
                                                    0,
                                                );
                                                if sync_flush {
                                                    VqStep::Defer { disk_id, target_seq, flush }
                                                } else {
                                                    VqStep::Immediate(Ok(()))
                                                }
                                            }
                                            Ok(TryEnqueue::DiskFailed) => {
                                                VqStep::Immediate(Err(Errno::EIO))
                                            }
                                            Ok(TryEnqueue::QueueFull(commit)) => {
                                                flush.recycle_buf(commit.bytes);
                                                cfg.slow_reply_bell.answer();
                                                let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                                let req = VqSlowCommit {
                                                    region_index: cfg.region_index,
                                                    expected_disk_id: Some(disk_id),
                                                    runs: std::mem::take(&mut raw_runs),
                                                    answer: ans_tx,
                                                    reply_bell: cfg.slow_reply_bell.clone(),
                                                };
                                                if cfg.vq_slow_tx.send(req).is_err() {
                                                    return VqStep::Immediate(Err(Errno::EIO));
                                                }
                                                cfg.vm_bell.ring();
                                                VqStep::Slow(ans_rx)
                                            }
                                            Err(err) => {
                                                log::error!(
                                                    "cladefsd: VQ flush worker failed: {err}"
                                                );
                                                VqStep::Immediate(Err(Errno::EIO))
                                            }
                                        }
                                    }
                                    Plan::Slow { expected_disk_id } => {
                                        cfg.slow_reply_bell.answer();
                                        let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                        let req = VqSlowCommit {
                                            region_index: cfg.region_index,
                                            expected_disk_id,
                                            runs: std::mem::take(&mut raw_runs),
                                            answer: ans_tx,
                                            reply_bell: cfg.slow_reply_bell.clone(),
                                        };
                                        if cfg.vq_slow_tx.send(req).is_err() {
                                            return VqStep::Immediate(Err(Errno::EIO));
                                        }
                                        cfg.vm_bell.ring();
                                        VqStep::Slow(ans_rx)
                                    }
                                }
                            })();
                            (step, resp_info)
                        }
                    }
                    Err(errno) => (VqStep::Immediate(Err(errno)), None),
                };

                // Advance `next_avail` only after the request payload has been read and handled.
                cfg.next_avail = cfg.next_avail.wrapping_add(1);

                match step {
                    VqStep::Immediate(outcome) => {
                        let status = match outcome {
                            Ok(()) => 0u32,
                            Err(errno) => errno.raw().cast_unsigned(),
                        };
                        write_vq_completion(
                            cfg,
                            dirty_resp_pages,
                            dirty_all,
                            last_resp_page,
                            head,
                            status,
                            resp_info,
                        )?;
                        completed_any = true;
                    }
                    VqStep::AlreadyCompleted => {}
                    VqStep::Broken(err) => return Err(err),
                    VqStep::Defer { disk_id, target_seq, flush } => {
                        pending_durable.push_back(PendingVqCompletion {
                            head,
                            resp_info,
                            disk_id,
                            target_seq,
                            flush,
                        });
                    }
                    VqStep::Slow(ans_rx) => {
                        *pending_slow = Some(PendingVqSlowCompletion { head, resp_info, ans_rx });
                        break;
                    }
                }
            }

            if completed_any {
                signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                    VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                })?;
            }
            Ok(())
        };
        let res = inner();
        if let Err(ref err) = res {
            *broken_err = Some(clone_vq_err(err));
            // Always fail the VM's memory backend cleanly on a live ring/notification error
            // (including during `Sync`/`Detach`) so a failed snapshot cannot resume with a dead
            // worker; when the peer process has already exited (`ESRCH` / `has_exited()`), let
            // teardown finish cleanly without setting `vq_broken` (board 15816).
            if !matches!(err, VqDetachError::PeerExited) {
                cfg.vq_broken.store(true, Ordering::Release);
            }
            cfg.vm_bell.ring();
        }
        res
    };

    let mut need_drain_ring = false;
    loop {
        // Complete any durable Fast WAL flushes and answered slow-path commits before checking
        // control commands.
        if broken_err.is_none() && !pending_durable.is_empty() {
            // Failure is recorded through broken_err.
            let _ = drain_ready_durable(
                &mut cfg,
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
            );
        }
        if broken_err.is_none() && pending_slow.is_some() {
            match poll_pending_slow(
                &mut cfg,
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
                &mut pending_slow,
            ) {
                Ok(true) => need_drain_ring = true,
                Ok(false) => {}
                Err(VqDetachError::Broken(err)) => {
                    log::error!("cladefsd: commit virtqueue slow completion error: {err}");
                }
                Err(VqDetachError::PeerExited) => {}
            }
        }

        // Process any pending control commands first. `Barrier` never waits on `pending_slow`
        // (review 858 #5012), while `Sync`/`Detach` drain `pending_slow` and the full avail ring.
        let mut stop = false;
        while let Ok(ctrl) = cfg.ctrl_rx.try_recv() {
            match ctrl {
                VqWorkerCtrl::Barrier { wait_durable, reply } => {
                    let res = if wait_durable {
                        wait_all_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                            &mut cached_vq_bell,
                        )
                    } else {
                        drain_ready_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                        )
                    }
                    .map_err(Error::from);
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                }
                VqWorkerCtrl::Drain { reply } => {
                    lag_wait_abort.clear();
                    need_drain_ring = false;
                    let res = (|| -> Result<(), VqDetachError> {
                        loop {
                            wait_pending_slow(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            drain_ring(
                                &mut cfg,
                                None,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            if pending_slow.is_none() {
                                break;
                            }
                        }
                        wait_all_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                            &mut cached_vq_bell,
                        )
                    })()
                    .map_err(Error::from);
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                }
                VqWorkerCtrl::Sync { reply } => {
                    lag_wait_abort.clear();
                    need_drain_ring = false;
                    let res = (|| -> Result<(), VqDetachError> {
                        loop {
                            wait_pending_slow(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            drain_ring(
                                &mut cfg,
                                None,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            if pending_slow.is_none() {
                                break;
                            }
                        }
                        wait_all_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                            &mut cached_vq_bell,
                        )
                    })()
                    .map(|()| {
                        let dirty: Vec<u64> = dirty_resp_pages.iter().copied().collect();
                        let all = dirty_all;
                        dirty_resp_pages.clear();
                        dirty_all = false;
                        last_resp_page = None;
                        (cfg.next_avail, cfg.next_used, dirty, all)
                    })
                    .map_err(Error::from);
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                }
                VqWorkerCtrl::Detach { reply } => {
                    lag_wait_abort.clear();
                    need_drain_ring = false;
                    let res = if matches!(broken_err, Some(VqDetachError::PeerExited))
                        || cfg.peer.has_exited()
                    {
                        Err(VqDetachError::PeerExited)
                    } else {
                        (|| -> Result<(), VqDetachError> {
                            loop {
                                wait_pending_slow(
                                    &mut cfg,
                                    &mut broken_err,
                                    &mut dirty_resp_pages,
                                    &mut dirty_all,
                                    &mut last_resp_page,
                                    &mut pending_durable,
                                    &mut pending_slow,
                                )?;
                                drain_ring(
                                    &mut cfg,
                                    None,
                                    &mut broken_err,
                                    &mut dirty_resp_pages,
                                    &mut dirty_all,
                                    &mut last_resp_page,
                                    &mut pending_durable,
                                    &mut pending_slow,
                                )?;
                                if pending_slow.is_none() {
                                    break;
                                }
                            }
                            wait_all_durable(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut cached_vq_bell,
                            )
                        })()
                        .map(|()| {
                            let dirty: Vec<u64> = dirty_resp_pages.iter().copied().collect();
                            let all = dirty_all;
                            dirty_resp_pages.clear();
                            dirty_all = false;
                            last_resp_page = None;
                            (cfg.next_avail, cfg.next_used, dirty, all)
                        })
                    };
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                    stop = true;
                    break;
                }
                VqWorkerCtrl::Stop => {
                    stop = true;
                    break;
                }
            }
        }
        if stop || cfg.stop_flag.load(Ordering::Acquire) {
            break;
        }
        if need_drain_ring && broken_err.is_none() && pending_slow.is_none() {
            need_drain_ring = false;
            if let Err(VqDetachError::Broken(err)) = drain_ring(
                &mut cfg,
                Some(&mut lag_wait_abort),
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
                &mut pending_slow,
            ) {
                log::error!("cladefsd: commit virtqueue error: {err}");
            }
            continue;
        }

        let flush_bell = if broken_err.is_none()
            && let Some(front_flush) = pending_durable.front().map(|p| p.flush.clone())
        {
            match get_vq_bell(&mut cached_vq_bell, &front_flush) {
                Ok(bell) => {
                    // Re-check durability after subscribing so a flush that completed before our
                    // first subscription cannot sleep until the poll timeout.
                    let _ = drain_ready_durable(
                        &mut cfg,
                        &mut broken_err,
                        &mut dirty_resp_pages,
                        &mut dirty_all,
                        &mut last_resp_page,
                        &mut pending_durable,
                    );
                    if broken_err.is_none() && !pending_durable.is_empty() {
                        Some(bell)
                    } else {
                        None
                    }
                }
                Err(err) => {
                    broken_err = Some(VqDetachError::Broken(err.to_string()));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    None
                }
            }
        } else {
            None
        };
        let mut polls = [
            libc::pollfd {
                fd: if broken_err.is_none() && pending_slow.is_none() && lag_wait_abort.0.is_none()
                {
                    cfg.kick_fd.as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd { fd: cfg.ctrl_bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd {
                fd: if broken_err.is_none() {
                    flush_bell.as_ref().map_or(-1, |b| b.fd().as_raw_fd())
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if broken_err.is_none() && pending_slow.is_some() {
                    cfg.slow_reply_bell.fd().as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if broken_err.is_none() && lag_wait_abort.0.is_some() {
                    cfg.lag_bell.fd().as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: Polls owned live descriptors (`kick_fd`, `ctrl_bell`, optional `flush.bell`,
        // `slow_reply_bell`, `lag_bell`; negative fds are ignored by POSIX `poll`).
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, 100) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            broken_err = Some(VqDetachError::Broken(format!("polling commit queue: {err}")));
            cfg.vq_broken.store(true, Ordering::Release);
            cfg.vm_bell.ring();
            continue;
        }
        if polls[1].revents & libc::POLLIN != 0 {
            cfg.ctrl_bell.answer();
        }
        if let Some(ref bell) = flush_bell
            && polls[2].fd >= 0
            && (polls[2].revents & libc::POLLIN) != 0
        {
            bell.answer();
        }
        if polls[3].fd >= 0 && (polls[3].revents & libc::POLLIN) != 0 {
            cfg.slow_reply_bell.answer();
        }
        if polls[4].fd >= 0 && (polls[4].revents & libc::POLLIN) != 0 {
            cfg.lag_bell.answer();
            lag_wait_abort.clear();
            need_drain_ring = true;
        }
        if broken_err.is_none()
            && pending_slow.is_none()
            && polls[0].fd >= 0
            && (polls[0].revents & libc::POLLIN) != 0
        {
            need_drain_ring = true;
        }
    }
}
