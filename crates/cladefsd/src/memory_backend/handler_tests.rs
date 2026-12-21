// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unit and hostile trust-boundary tests for `memory_backend::handler` (board 17172).
//!
//! Covers generation-fenced `VqDiskFastPath` revocation, `Layout` / `Step::undo` VMA rollback,
//! `Listing` entry coalescing and arena FD remapping, hostile guest `F_COMMIT_VQ` descriptor
//! chains & payloads, dirty-run normalization against `lazy_ranges`, `ReclaimScan` / `ReclaimPass`
//! bounded candidate selection & discard pruning, and `FlushShared` per-disk failure isolation.

use super::*;
use cladefs_core::extent_requests::protocol::{MAX_COMMIT_DIRTY_DATA, VIRTIO_EXTENT_COMMIT_DIRTY};

fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&addr.to_le_bytes());
    b[8..12].copy_from_slice(&len.to_le_bytes());
    b[12..14].copy_from_slice(&flags.to_le_bytes());
    b[14..16].copy_from_slice(&next.to_le_bytes());
    b
}

#[test]
fn vq_commit_decoders_reject_hostile_chains_and_overflows() {
    const F_NEXT: u16 = 1;
    const F_WRITE: u16 = 2;

    // Valid 2-descriptor chain: 8-byte OUT header + 4-byte IN response.
    let mut valid_table = Vec::new();
    valid_table.extend_from_slice(&encode_desc(0x1000, 8, F_NEXT, 1));
    valid_table.extend_from_slice(&encode_desc(0x2000, 4, F_WRITE, 0));
    let chain = parse_vq_commit_chain(&valid_table, 2, 0).unwrap();
    assert_eq!(chain.out_descs, vec![(0x1000, 8)]);
    assert_eq!(chain.out_total, 8);
    assert_eq!(chain.resp_gpa, 0x2000);

    // Cycle in descriptor ring must be refused with EINVAL (never hang).
    let mut cycle_table = Vec::new();
    cycle_table.extend_from_slice(&encode_desc(0x1000, 8, F_NEXT, 1));
    cycle_table.extend_from_slice(&encode_desc(0x2000, 8, F_NEXT, 0));
    assert_eq!(parse_vq_commit_chain(&cycle_table, 2, 0).err(), Some(Errno::EINVAL));

    // Missing write-only response descriptor or undersized response (< 4 bytes) must fail.
    let mut no_resp = Vec::new();
    no_resp.extend_from_slice(&encode_desc(0x1000, 8, 0, 0));
    assert_eq!(parse_vq_commit_chain(&no_resp, 1, 0).err(), Some(Errno::EINVAL));

    let mut tiny_resp = Vec::new();
    tiny_resp.extend_from_slice(&encode_desc(0x1000, 8, F_NEXT, 1));
    tiny_resp.extend_from_slice(&encode_desc(0x2000, 3, F_WRITE, 0));
    assert_eq!(parse_vq_commit_chain(&tiny_resp, 2, 0).err(), Some(Errno::EINVAL));

    // Unknown descriptor flag (bit 2 = INDIRECT) and OUT descriptor after IN must fail.
    let mut bad_flag = Vec::new();
    bad_flag.extend_from_slice(&encode_desc(0x1000, 8, F_NEXT | 4, 1));
    bad_flag.extend_from_slice(&encode_desc(0x2000, 4, F_WRITE, 0));
    assert_eq!(parse_vq_commit_chain(&bad_flag, 2, 0).err(), Some(Errno::EINVAL));

    let mut out_after_in = Vec::new();
    out_after_in.extend_from_slice(&encode_desc(0x1000, 8, F_NEXT, 1));
    out_after_in.extend_from_slice(&encode_desc(0x2000, 4, F_WRITE | F_NEXT, 2));
    out_after_in.extend_from_slice(&encode_desc(0x3000, 8, 0, 0));
    assert_eq!(parse_vq_commit_chain(&out_after_in, 3, 0).err(), Some(Errno::EINVAL));

    // Oversized OUT chain exceeding MAX_COMMIT_DIRTY_DATA + 8 must fail.
    let mut oversized = Vec::new();
    oversized.extend_from_slice(&encode_desc(
        0x1000,
        (MAX_COMMIT_DIRTY_DATA + 16) as u32,
        F_NEXT,
        1,
    ));
    oversized.extend_from_slice(&encode_desc(0x2000, 4, F_WRITE, 0));
    assert_eq!(parse_vq_commit_chain(&oversized, 2, 0).err(), Some(Errno::EINVAL));

    // `parse_vq_commit_req`: truncated header, bad flags, nr_runs overflow, unaligned run,
    // offset + len overflow, end > disk_size, and zero-length run all refused.
    let ps = 4096u64;
    let disk_size = 16 * ps;
    let mut runs = Vec::new();
    assert_eq!(parse_vq_commit_req(&[0u8; 7], disk_size, ps, &mut runs), Err(Errno::EINVAL));
    assert_eq!(parse_vq_commit_req(&[0u8; 8], disk_size, 0, &mut runs), Err(Errno::EINVAL));

    let mut bad_flags = [0u8; 8];
    bad_flags[0..4].copy_from_slice(&(VIRTIO_EXTENT_COMMIT_DIRTY | 0x8000).to_le_bytes());
    assert_eq!(parse_vq_commit_req(&bad_flags, disk_size, ps, &mut runs), Err(Errno::EINVAL));

    let mut nr_overflow = [0u8; 8];
    nr_overflow[0..4].copy_from_slice(&VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes());
    nr_overflow[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse_vq_commit_req(&nr_overflow, disk_size, ps, &mut runs), Err(Errno::EINVAL));

    let mk_req = |entries: &[(u64, u64)]| -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + entries.len() * 16);
        out.extend_from_slice(&VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for &(off, len) in entries {
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
        out
    };

    // Zero length, unaligned offset, overflow, past disk_size.
    assert_eq!(
        parse_vq_commit_req(&mk_req(&[(0, 0)]), disk_size, ps, &mut runs),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        parse_vq_commit_req(&mk_req(&[(512, ps)]), disk_size, ps, &mut runs),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        parse_vq_commit_req(&mk_req(&[(u64::MAX - ps + 1, ps)]), disk_size, ps, &mut runs),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        parse_vq_commit_req(&mk_req(&[(disk_size, ps)]), disk_size, ps, &mut runs),
        Err(Errno::EINVAL)
    );

    // Valid runs decode cleanly.
    runs.clear();
    parse_vq_commit_req(&mk_req(&[(ps, 2 * ps), (15 * ps, ps)]), disk_size, ps, &mut runs).unwrap();
    assert_eq!(runs, vec![ps..3 * ps, 15 * ps..16 * ps]);

    // `translate_ram_gpa`: zero len, wraparound, cross-span straddle, and exact bounds.
    let spans = [
        RamSpan { gpa: 0x1000, hva: 0x10_0000, len: 0x2000 },
        RamSpan { gpa: 0x3000, hva: 0x20_0000, len: 0x2000 },
    ];
    assert_eq!(translate_ram_gpa(&spans, 0x1000, 0), None);
    assert_eq!(translate_ram_gpa(&spans, u64::MAX, 4), None);
    // Straddling two physically contiguous GPA spans with disjoint HVAs must be refused.
    assert_eq!(translate_ram_gpa(&spans, 0x2800, 0x1000), None);
    assert_eq!(translate_ram_gpa(&spans, 0x1000, 0x2000), Some(0x10_0000));
    assert_eq!(translate_ram_gpa(&spans, 0x3800, 0x800), Some(0x20_0800));
}

#[test]
fn normalize_guest_dirty_runs_subtracts_lazy_ranges_and_merges_wp_pages() {
    let ps = 4096u64;
    let disk_size = 16 * ps;
    let raw = vec![
        10 * ps..20 * ps, // clamped to 16*ps
        2 * ps..6 * ps,   // overlaps lazy [3*ps..5*ps)
        1 * ps..3 * ps,   // overlaps previous
        8 * ps..8 * ps,   // empty
    ];
    let mut extra = BTreeSet::new();
    extra.insert(0);
    extra.insert(7 * ps);
    extra.insert(15 * ps);
    extra.insert(u64::MAX); // past disk_size, must not wrap or panic

    let lazy = vec![3 * ps..5 * ps, 12 * ps..14 * ps];
    let mut out = Vec::new();
    normalize_guest_dirty_runs(raw, &extra, &lazy, disk_size, ps, &mut out);
    assert_eq!(
        out,
        vec![0..3 * ps, 5 * ps..6 * ps, 7 * ps..8 * ps, 10 * ps..12 * ps, 14 * ps..16 * ps,]
    );
}

#[test]
fn layout_split_coalesce_and_undo_restore_exact_state() {
    let mut layout = Layout::default();
    let mut steps = Vec::new();
    layout.put(0, 16384, VmaKind::None, &mut steps);
    assert_eq!(layout.0.len(), 1);
    assert_eq!(layout.0.get(&0), Some(&(16384, VmaKind::None)));

    // Split middle into UnregisteredZeros, then punch a Uffd window inside it.
    let mut s1 = Vec::new();
    layout.put(4096, 8192, VmaKind::UnregisteredZeros, &mut s1);
    assert_eq!(layout.0.len(), 3);

    #[cfg(target_os = "linux")]
    {
        assert!(layout.is_unmapped(0));
        assert!(!layout.is_unmapped(4096));
        assert_eq!(layout.enclosing_unregistered_zeros(8192), Some(4096..12288));
        assert_eq!(layout.unregistered_zeros_in(2048..14336), vec![4096..12288]);
    }

    let snapshot: Vec<_> = layout.0.iter().map(|(&k, &v)| (k, v)).collect();

    // Put a Uffd mapping across the boundary, then undo it — layout must match snapshot exactly.
    let mut s2 = Vec::new();
    layout.put(8192, 4096, VmaKind::Uffd, &mut s2);
    assert_eq!(layout.0.get(&8192), Some(&(4096, VmaKind::Uffd)));
    layout.undo(s2);
    let restored: Vec<_> = layout.0.iter().map(|(&k, &v)| (k, v)).collect();
    assert_eq!(restored, snapshot);

    // Replacing the middle back with VmaKind::None coalesces all three spans back to one.
    let mut s3 = Vec::new();
    layout.put(4096, 8192, VmaKind::None, &mut s3);
    assert_eq!(layout.0.len(), 1);
    assert_eq!(layout.0.get(&0), Some(&(16384, VmaKind::None)));
}

#[test]
fn listing_coalesces_adjacent_entries_and_remaps_arena_fds() {
    let mut a = Listing::default();
    a.fds.push(10);
    a.arenas.insert(ArenaId(1), 0);
    a.entries.push(Entry::File { fd: 0, file_offset: 0, offset: 0, len: 4096 });
    a.entries.push(Entry::File { fd: 0, file_offset: 4096, offset: 4096, len: 4096 });
    a.entries.push(Entry::Zeros { offset: 8192, len: 4096 });
    a.entries.push(Entry::Zeros { offset: 12288, len: 4096 });
    a.coalesce_entries();
    assert_eq!(a.entries.len(), 2);
    assert!(matches!(a.entries[0], Entry::File { fd: 0, file_offset: 0, offset: 0, len: 8192 }));
    assert!(matches!(a.entries[1], Entry::Zeros { offset: 8192, len: 8192 }));

    #[cfg(target_os = "linux")]
    {
        let mut b = Listing::default();
        b.fds.push(20);
        b.fds.push(10);
        b.arenas.insert(ArenaId(2), 0);
        b.arenas.insert(ArenaId(1), 1);
        b.entries.push(Entry::Zeros { offset: 16384, len: 4096 });
        b.entries.push(Entry::File { fd: 0, file_offset: 0, offset: 20480, len: 4096 });
        b.entries.push(Entry::File { fd: 1, file_offset: 8192, offset: 24576, len: 4096 });
        let _ = a.append_node_listing(b);
        assert_eq!(a.fds, vec![10, 20]);
        assert_eq!(a.entries.len(), 4);
        assert!(matches!(a.entries[1], Entry::Zeros { offset: 8192, len: 12288 }));
        assert!(matches!(
            a.entries[2],
            Entry::File { fd: 1, file_offset: 0, offset: 20480, len: 4096 }
        ));
        assert!(matches!(
            a.entries[3],
            Entry::File { fd: 0, file_offset: 8192, offset: 24576, len: 4096 }
        ));
    }
}

#[cfg(target_os = "linux")]
fn make_test_flush_shared() -> Arc<FlushShared<()>> {
    Arc::new(FlushShared {
        state: Mutex::new(FlushState::default()),
        condvar: Condvar::new(),
        bell: Arc::new(Bell::new().unwrap()),
        wake_pool: OnceLock::new(),
        vq_bells: Mutex::new(Vec::new()),
        memory: DiskCommitMemory::new(Arc::new(block_device::MemoryTracker::new())),
    })
}

#[cfg(target_os = "linux")]
fn make_test_vq_state(disk_id: u64, fast_allowed: bool) -> VqDiskState<()> {
    VqDiskState {
        disk_id,
        blocks: (),
        region_base: 0,
        disk_size: 16 * 4096,
        lazy_ranges: Vec::new(),
        fast_allowed,
        vq_fast_commit_gen: Arc::new(AtomicU64::new(0)),
        vq_fast_bytes_since_rss_scan: Arc::new(AtomicU64::new(0)),
        flush: make_test_flush_shared(),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn vq_disk_fast_path_revocation_fence_rejects_stale_paused_and_revoked_commits() {
    let mut fp = VqDiskFastPath::<()> {
        fence: RevocationFence::new(),
        paused: false,
        reclaim_protected: Vec::new(),
        barrier_parked: false,
        bound_disk_id: Some(7),
        active: Some(make_test_vq_state(7, true)),
    };

    let gen0 = fp.fence.stage_gen();
    assert!(fp.validate_fast_commit(gen0, 7));
    assert!(!fp.validate_fast_commit(gen0, 8));

    // Pause bumps stage_gen and invalidates both gen0 and current gen while paused.
    fp.pause();
    let gen_paused = fp.fence.stage_gen();
    assert!(gen_paused > gen0);
    assert!(!fp.validate_fast_commit(gen0, 7));
    assert!(!fp.validate_fast_commit(gen_paused, 7));

    // Reclaim range update bumps stage_gen and invalidates earlier snapshot.
    fp.update_active(Some(make_test_vq_state(7, true)), true);
    let gen_resumed = fp.fence.stage_gen();
    assert!(fp.validate_fast_commit(gen_resumed, 7));
    fp.set_reclaim_protected(Vec::from([0..4096]));
    assert!(!fp.validate_fast_commit(gen_resumed, 7));
    let gen_prot = fp.fence.stage_gen();
    assert!(fp.validate_fast_commit(gen_prot, 7));

    // Parked device barrier blocks fast commits even when stage_gen matches.
    fp.barrier_parked = true;
    assert!(!fp.validate_fast_commit(gen_prot, 7));
    fp.barrier_parked = false;

    // `disable_fast` invalidates prior gen and blocks future fast commits.
    fp.disable_fast();
    let gen_disabled = fp.fence.stage_gen();
    assert!(!fp.validate_fast_commit(gen_prot, 7));
    assert!(!fp.validate_fast_commit(gen_disabled, 7));

    // Attempting to attach a different disk_id on a bound queue must clear `active`.
    fp.update_active(Some(make_test_vq_state(99, true)), true);
    assert!(fp.active.is_none());

    // Terminal revocation clears `active` permanently; subsequent `update_active` cannot resurrect.
    fp.update_active(Some(make_test_vq_state(7, true)), true);
    assert!(fp.active.is_some());
    fp.revoke();
    assert!(fp.fence.is_revoked());
    assert!(fp.active.is_none());
    let gen_revoked = fp.fence.stage_gen();
    assert!(!fp.validate_fast_commit(gen_revoked, 7));

    fp.update_active(Some(make_test_vq_state(7, true)), true);
    assert!(fp.active.is_none());
    assert!(fp.fence.is_revoked());
    assert!(!fp.validate_fast_commit(fp.fence.stage_gen(), 7));
}

#[cfg(target_os = "linux")]
#[test]
fn reclaim_scan_and_pass_bound_candidates_and_prune_discarded_nodes() {
    let mut scan = ReclaimScan {
        scan_lru_gen: 10,
        start_vq_gen: 0,
        cursor_offset: 64 * 1024,
        disk_size: 1024 * 1024,
        nb: 16 * 1024,
        total_private_pages: 0,
        current_node: Some((5, 4)),
        coldest: std::collections::BinaryHeap::new(),
        truncated: false,
        work_ns: 0,
    };
    scan.total_private_pages = 4 + 10 + 11 + 12 + 13;
    // Cap = 3: must retain the 3 coldest (gen 1, 2, 3) and mark truncated when gen 5 & 0 arrive.
    scan.push_candidate(1, 10, 2, 3);
    scan.push_candidate(2, 11, 5, 3);
    scan.push_candidate(3, 12, 1, 3);
    assert!(!scan.truncated);
    scan.push_candidate(4, 13, 3, 3);
    assert!(scan.truncated);

    let sorted_before: Vec<_> = scan.coldest.clone().into_sorted_vec();
    assert_eq!(sorted_before, vec![(1, 3, 12), (2, 1, 10), (3, 4, 13)]);

    // Prune nodes 3..6: removes current_node (5, 4 pages) and candidate nodes 3 (12) and 4 (13)
    // without touching cursor_offset.
    scan.prune_nodes(3..6);
    assert!(scan.current_node.is_none());
    assert_eq!(scan.cursor_offset, 64 * 1024);
    assert_eq!(scan.total_private_pages, 4 + 10 + 11 + 12 + 13 - 4 - 12 - 13);
    assert_eq!(scan.coldest.into_sorted_vec(), vec![(2, 1, 10)]);

    // ReclaimPass prune skips already-visited prefix `< cursor` and adjusts `remaining`.
    let mut pass = ReclaimPass {
        scan_lru_gen: 10,
        candidates: vec![(1, 0, 5), (2, 2, 6), (3, 3, 7), (4, 5, 8)],
        cursor: 1,
        remaining: 6 + 7 + 8,
        target: 0,
        truncated: false,
        flush_defer_since: None,
        batches_done: 1,
        reclaimed_nodes: 1,
        reclaimed_pages: 5,
        work_ns: 0,
    };
    pass.prune_nodes(0..4);
    // Node 0 (< cursor) stays in prefix; nodes 2 and 3 removed; node 5 preserved.
    assert_eq!(pass.cursor, 1);
    assert_eq!(pass.candidates, vec![(1, 0, 5), (4, 5, 8)]);
    assert_eq!(pass.remaining, 8);
}

#[cfg(target_os = "linux")]
#[test]
fn flush_shared_isolates_failed_disk_and_enforces_backpressure() {
    let shared = make_test_flush_shared();
    let mk_commit = |disk_id: u64, bytes_len: usize| QueuedCommit::<()> {
        disk_id,
        blocks: (),
        bytes: vec![0xaa; bytes_len].into(),
        slices: vec![(0, bytes_len)],
        discards: Vec::new(),
        flush: true,
        abort_staged: false,
    };

    // Enqueue on disk 1 and disk 2.
    let seq1 = match shared.try_enqueue_bounded(mk_commit(1, 4096), false).unwrap() {
        TryEnqueue::Enqueued(s) => s,
        _ => panic!("expected Enqueued for disk 1"),
    };
    let seq2 = match shared.try_enqueue_bounded(mk_commit(2, 4096), false).unwrap() {
        TryEnqueue::Enqueued(s) => s,
        _ => panic!("expected Enqueued for disk 2"),
    };
    assert_eq!(shared.pending_seq(1).unwrap(), Ok(Some(seq1)));
    assert_eq!(shared.pending_seq(2).unwrap(), Ok(Some(seq2)));

    // Failing disk 1 must reject subsequent disk 1 enqueues and report failure on check_disk_ok,
    // without poisoning disk 2.
    {
        let mut s = shared.state.lock().unwrap();
        s.failed_disks.insert(1);
    }
    assert!(!shared.check_disk_ok(1).unwrap());
    assert!(shared.check_disk_ok(2).unwrap());
    assert!(matches!(
        shared.try_enqueue_bounded(mk_commit(1, 4096), false).unwrap(),
        TryEnqueue::DiskFailed
    ));
    assert_eq!(shared.pending_seq(1).unwrap(), Err(()));
    assert_eq!(shared.pending_seq(2).unwrap(), Ok(Some(seq2)));

    // Oversized enqueue while queue is non-empty returns QueueFull (never exceeds byte budget).
    let huge = mk_commit(2, MAX_QUEUED_DISK_COMMIT_BYTES);
    assert!(matches!(shared.try_enqueue_bounded(huge, false).unwrap(), TryEnqueue::QueueFull(_)));
}

#[cfg(target_os = "linux")]
fn monitor(metrics: &disk_metrics::Diagnostics<()>) -> disk_metrics::Monitor {
    disk_metrics::Monitor {
        vm: 9,
        cell: cladefs_core::CellId { tenant: 2, id: 3 },
        counters: metrics.counters.clone(),
        footprint: std::sync::Weak::new(),
        failures: Default::default(),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn speculative_lookups_distinguish_retirement_from_invalid_committed_extents() {
    let metrics = disk_metrics::Diagnostics::default();
    let read = LookaheadRead { monitor: Arc::new(monitor(&metrics)), disk: 4, window: 4096..8192 };
    let extent = ExtentId { cell: 3, sequence: 17 };
    for errno in [Errno::ENOENT, Errno::EAGAIN, Errno::EIO] {
        assert_eq!(read.probe::<bool>(Err(errno), extent, 4096, 4096), None);
    }
    assert!(bucket_cell::buggify::violations().is_empty());
    for errno in [Errno::EPERM, Errno::EINVAL] {
        // The probe touches only atomic counters. The monitor has no live
        // footprint or disk sampler in this test.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            read.probe::<bool>(Err(errno), extent, 4096, 4096)
        }));
        assert_eq!(outcome.is_err(), cfg!(debug_assertions));
        let messages = bucket_cell::buggify::violations();
        assert_eq!(messages.len(), 1);
        for field in [
            "disk=4",
            "sequence: 17",
            "offset=0x1000",
            "window=0x1000..0x2000",
            errno.name().unwrap(),
        ] {
            assert!(messages[0].contains(field), "missing {field} in {messages:?}");
        }
    }
    let mut page = String::new();
    metrics.render(&mut page);
    assert!(page.contains("cladefsd_disk_lookahead_protocol_errors_total 2\n"));
    assert!(page.contains("cladefsd_disk_lookahead_errors_total 1\n"));
}

#[cfg(target_os = "linux")]
#[test]
fn remap_refuses_partial_overlap_across_queue_flush_and_staged_prefix() {
    let metrics = disk_metrics::Diagnostics::default();
    let m = monitor(&metrics);
    let shared = make_test_flush_shared();
    let commit = QueuedCommit {
        disk_id: 1,
        blocks: (),
        discards: Vec::from([0..12288]),
        bytes: vec![0x55; 4096].into(),
        slices: vec![(4096, 4096)],
        flush: false,
        abort_staged: false,
    };
    assert!(matches!(shared.try_enqueue_bounded(commit, false).unwrap(), TryEnqueue::Enqueued(_)));
    let zeros = Entry::Zeros { offset: 0, len: 4096 };
    let lazy = Entry::Lazy { offset: 12288, len: 4096 };
    shared.check_map(&m, 1, &[zeros, lazy]).unwrap();
    let overlap = [Entry::Zeros { offset: 0, len: 8192 }];
    shared.check_map(&m, 2, &overlap).unwrap();
    assert!(shared.check_map(&m, 1, &overlap).is_err());
    {
        let mut s = shared.state.lock().unwrap();
        s.pop_target_batch(&mut Vec::new(), &mut Vec::new()).unwrap();
        s.in_flight = Some(1);
        // The next commit goes backwards in the batch. Neither sorted
        // run may hide a pending write in the other.
        s.in_flight_ranges.push(32768..36864);
        s.in_flight_ranges.push(4096..8192);
    }
    let lazy = [Entry::Lazy { offset: 4096, len: 8192 }];
    assert!(shared.check_map(&m, 1, &lazy).is_err());
    {
        let mut s = shared.state.lock().unwrap();
        s.in_flight = None;
        let ranges = std::mem::take(&mut s.in_flight_ranges);
        s.unflushed_group.insert(
            1,
            UnflushedGroup { since: Instant::now(), blocks: (), ranges, discards: vec![] },
        );
    }
    assert!(shared.check_map(&m, 1, &overlap).is_err());
    assert!(shared.check_map(&m, 1, &lazy).is_err());
    shared.check_map(&m, 1, &[Entry::Lazy { offset: 8192, len: 24576 }]).unwrap();
    assert!(shared.check_map(&m, 1, &[Entry::Lazy { offset: 28672, len: 8192 }]).is_err());
    assert_eq!(bucket_cell::buggify::violations().len(), 5);
    assert_eq!(metrics.counters.mapping_conflicts.load(Ordering::Relaxed), 5);
}

#[cfg(target_os = "linux")]
#[test]
fn remap_checks_every_run_in_queued_and_staged_batches() {
    // A discard can precede lower-address writes. Concurrent producers
    // can also enqueue overlapping batches in either offset order.
    let shared = make_test_flush_shared();
    let runs = [12..15, 1..3, 3..4, 6..8, 14..16, 0..2, 7..10, 5..6];
    // Disk 6 still has both commits queued. Disk 7 has staged the same
    // changes in chunks with different boundaries.
    for (discards, writes) in [(&runs[..1], &runs[1..5]), (&runs[5..7], &runs[7..])] {
        let commit = QueuedCommit {
            disk_id: 6,
            blocks: (),
            discards: discards.to_vec(),
            slices: writes.iter().map(|r| (r.start, (r.end - r.start) as usize)).collect(),
            bytes: vec![1; writes.iter().map(|r| (r.end - r.start) as usize).sum()].into(),
            flush: true,
            abort_staged: false,
        };
        assert!(matches!(
            shared.try_enqueue_bounded(commit, false).unwrap(),
            TryEnqueue::Enqueued(_)
        ));
    }
    let mut s = shared.state.lock().unwrap();
    let mut staged = PendingRanges::default();
    for chunk in runs.chunks(3) {
        let mut batch = PendingRanges::default();
        for range in chunk {
            batch.push(range.clone());
        }
        staged.append(batch);
    }
    s.unflushed_group.insert(
        7,
        UnflushedGroup { since: Instant::now(), blocks: (), ranges: staged, discards: vec![] },
    );
    for start in 0..17 {
        for end in start + 1..=18 {
            for disk in [6, 7] {
                let observed: Vec<_> = s.pending_ranges(disk, start..end).collect();
                assert!(observed.iter().all(|r| r.start < end && start < r.end));
                for offset in start..end {
                    assert_eq!(
                        observed.iter().any(|r| r.contains(&offset)),
                        runs.iter().any(|r| r.contains(&offset)),
                        "disk {disk} window {start}..{end} at {offset}"
                    );
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn commit_failure_preserves_errno_and_allows_reopening_an_uncertain_root() {
    use extent_device::fake_device::{FakeDevice, Op};

    let mut device = FakeDevice::new(4096, 4096).with_atomic_commits();
    let fail = Arc::new(AtomicBool::new(false));
    let armed = fail.clone();
    device.set_op_callback(move |op| {
        if matches!(op, Op::Flush | Op::PostBarrier) && armed.swap(false, Ordering::Relaxed) {
            return Err(local_cell::footprint::DiskFull::Share.into());
        }
        Ok(())
    });
    let holder = extent_device::DeviceHolder::new(device);
    let reopen = holder.take_when_dropped();
    let blocks = BlockDevice::open(holder, block_device::Options::default()).unwrap();
    blocks.write(0, &[1; 4096]).unwrap();
    blocks.flush().unwrap();

    // Before the root commit, a failed persist must discard even a staged prefix.
    blocks.write(0, &[2; 4096]).unwrap();
    blocks.stage().unwrap();
    rollback_persist(&blocks, &Error::internal("interrupted before flush")).unwrap();
    let mut page = [0; 4096];
    assert_eq!(blocks.read(0, &mut page).unwrap(), page.len());
    assert_eq!(page, [1; 4096]);

    // The synchronous disk path must preserve the error across the copy worker.
    let (socket, _peer) = UnixStream::pair().unwrap();
    let guest = ProcessMemory::of(&Peer::of(&socket).unwrap()).unwrap();
    blocks.write(0, &[3; 4096]).unwrap();
    fail.store(true, Ordering::Relaxed);
    let cancel = AtomicBool::new(false);
    let CommitRunsError { error, rollback_ok } = commit_runs(
        CommitRunsJob {
            guest: &guest,
            blocks: &blocks,
            base: 0,
            runs: &[],
            discards: &[],
            wp_ns: 0,
            cancel: &cancel,
            stage_cap: MAX_ASYNC_DISK_COMMIT_BYTES,
        },
        &mut vec![],
    )
    .err()
    .unwrap();
    assert!(!rollback_ok);
    let metrics = disk_metrics::Diagnostics::default();
    let message = monitor(&metrics).failed(1, error);
    let mut text = String::new();
    metrics.render(&mut text);
    assert!(text.contains("cladefsd_disk_commit_failures_total{error=\"ENOSPC\"} 1"));

    // At the same failure boundary for a memory image, rollback is forbidden.
    // The persist error must reach the VMM and the next persist must still work.
    assert!(blocks.is_failed());
    assert!(blocks.abort_staged().is_err());
    rollback_persist(&blocks, &Error::internal(&message)).unwrap();
    drop(blocks);
    let holder = futures::FutureExt::now_or_never(reopen).expect("device released");
    let fresh = BlockDevice::open(holder, block_device::Options::default()).unwrap();
    assert_eq!(fresh.read(0, &mut page).unwrap(), page.len());
    assert_eq!(page, [1; 4096]);
    fresh.write(0, &[4; 4096]).unwrap();
    fresh.flush().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn commit_runs_cancels_when_vm_gone() {
    use extent_device::fake_device::{FakeDevice, Op};

    let mut device = FakeDevice::new(4096, 4096).with_atomic_commits();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_on_read = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let arm_cb = cancel_on_read.clone();
    device.set_op_callback(move |op| {
        if matches!(op, Op::Read) && arm_cb.load(Ordering::Acquire) {
            cancel_cb.store(true, Ordering::Release);
        }
        Ok(())
    });
    let holder = extent_device::DeviceHolder::new(device);
    let reopen = holder.take_when_dropped();
    let blocks = BlockDevice::open(holder, block_device::Options::default()).unwrap();
    let initial = vec![0x5a; 16 * 4096];
    blocks.write(0, &initial).unwrap();
    blocks.flush().unwrap();
    drop(blocks);

    // Reopen cold so discarding must read tree nodes from the underlying device.
    let holder = futures::FutureExt::now_or_never(reopen).expect("device released");
    let blocks = BlockDevice::open(holder, block_device::Options::default()).unwrap();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let guest = ProcessMemory::of(&Peer::of(&socket).unwrap()).unwrap();

    cancel_on_read.store(true, Ordering::Release);
    let CommitRunsError { error: err, rollback_ok } = commit_runs(
        CommitRunsJob {
            guest: &guest,
            blocks: &blocks,
            base: 0,
            runs: &[],
            discards: &[0..(16 * 4096)],
            wp_ns: 0,
            cancel: &cancel,
            stage_cap: MAX_ASYNC_DISK_COMMIT_BYTES,
        },
        &mut vec![],
    )
    .err()
    .unwrap();
    assert!(
        err.chain().any(|cause| cause.is::<block_device::Cancelled>()),
        "expected Cancelled error, got: {err:#}"
    );
    assert!(rollback_ok);
    assert!(!blocks.is_failed());

    // The cancelled unacknowledged discard must leave the last committed root untouched.
    cancel_on_read.store(false, Ordering::Release);
    let mut got = vec![0u8; initial.len()];
    assert_eq!(blocks.read(0, &mut got).unwrap(), got.len());
    assert_eq!(got, initial);
}

#[cfg(target_os = "linux")]
#[test]
fn commit_scrape_separates_stalled_disks_and_keeps_failures_after_detach() {
    let metrics = disk_metrics::Diagnostics::default();
    let (started, batch) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let worker = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
        |_, ()| ((), vec![]),
        move |_, items| {
            if items[0].disk_id == 3 {
                Ok(DiskStats::default())
            } else if items[0].disk_id == 1 {
                started.send(()).unwrap();
                gate.recv_timeout(Duration::from_secs(10)).unwrap();
                Err(anyhow::Error::new(local_cell::footprint::DiskFull::Share).context("staging"))
            } else {
                Err(anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EIO))
                    .context("flush"))
            }
        },
        Duration::ZERO,
    )
    .unwrap();
    metrics.track(&worker.flush);
    let dir = tempfile::tempdir().unwrap();
    let host = local_cell::Host::new();
    let allotment = local_cell::footprint::allotment_on(&host, dir.path()).unwrap();
    let child = tempfile::tempdir_in(dir.path()).unwrap();
    let local = local_cell::HostDir::new_on(&host, child.path()).unwrap();
    let pledge = local.footprint().admit_made().unwrap();
    let charged = allotment.charged();
    assert!(charged > 0);
    allotment.set_limit(Some(charged + 5000));
    allotment.set_share(Some(charged + 100));
    for disk in [1, 2, 3] {
        let mut m = monitor(&metrics);
        m.footprint = Arc::downgrade(local.footprint());
        worker.flush.state.lock().unwrap().monitors.insert(disk, Arc::new(m));
    }
    let commit = |disk_id, len| QueuedCommit {
        disk_id,
        blocks: (),
        bytes: vec![1; len].into(),
        slices: vec![(0, len)],
        discards: vec![],
        flush: true,
        abort_staged: false,
    };
    let earlier = Instant::now() - Duration::from_secs(5);
    // No buffered bytes remain between chunks, but the partial group has
    // not committed yet. Its age must survive recycling the first buffer.
    let mut partial = commit(3, 4096);
    partial.flush = false;
    assert!(worker.enqueue_at(partial, earlier).unwrap());
    worker.drain_blocking();
    assert!(worker.enqueue_at(commit(1, 4096), earlier).unwrap());
    batch.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(worker.enqueue(commit(2, 8192)).unwrap());
    assert!(worker.enqueue(commit(1, 12288)).unwrap());
    let scrape = || {
        let mut page = String::new();
        metrics.render(&mut page);
        crate::metrics::parsed(&page).unwrap();
        page
    };
    let stalled = scrape();
    assert!(worker.enqueue(commit(3, 4096)).unwrap());
    release.send(()).unwrap();
    worker.drain_blocking();
    let value = |name: &str, disk: u64| {
        let prefix = format!("cladefsd_disk_{name}{{vm=\"9\",disk=\"{disk}\"");
        stalled
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap()
            .split_whitespace()
            .last()
            .unwrap()
            .parse::<f64>()
            .unwrap()
    };
    assert_eq!(value("commit_queued_bytes", 1), 12288.0);
    assert_eq!(value("commit_queued_bytes", 2), 8192.0);
    assert_eq!(value("commit_inflight_bytes", 1), 4096.0);
    assert_eq!(value("commit_inflight_bytes", 2), 0.0);
    assert!(value("commit_lag_seconds", 1) >= 5.0);
    assert_eq!(value("commit_inflight_bytes", 3), 0.0);
    assert_eq!(value("commit_queued_bytes", 3), 0.0);
    assert!(value("commit_lag_seconds", 3) >= 5.0);
    assert_eq!(value("allotment_headroom_bytes", 1), 100.0);
    allotment.set_share(Some(charged - 1));
    let failed = scrape();
    for (disk, class) in [(1, "ENOSPC"), (2, "EIO")] {
        assert!(failed.lines().any(|line| {
            line.starts_with("cladefsd_disk_attached_commit_failures_total{")
                && line.contains(&format!("disk=\"{disk}\""))
                && line.ends_with(&format!("error=\"{class}\"}} 1"))
        }));
        worker.forget_disk(disk);
    }
    for key in [
        "commit_lag_seconds",
        "allotment_headroom_bytes",
        "commit_queued_bytes",
        "commit_inflight_bytes",
    ] {
        let prefix = format!("cladefsd_disk_{key}{{");
        let lines: Vec<_> = failed.lines().filter(|line| line.starts_with(&prefix)).collect();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|line| line.ends_with(" 0")), "{lines:?}");
    }
    let remaining = scrape();
    assert!(!remaining.contains("disk=\"1\""));
    assert!(!remaining.contains("disk=\"2\""));
    assert!(remaining.contains("disk=\"3\""));
    // A detached virtqueue can still hold the shared state when the VM exits.
    let retained = worker.flush_shared();
    drop(worker);
    drop(pledge);
    let detached = scrape();
    assert!(!detached.contains("vm=\"9\""));
    drop(retained);
    assert!(detached.contains("cladefsd_disk_commit_failures_total{error=\"ENOSPC\"} 1"));
    assert!(detached.contains("cladefsd_disk_commit_failures_total{error=\"EIO\"} 1"));
}

#[cfg(target_os = "linux")]
#[test]
fn reclaim_requires_full_write_protection_and_unchanged_victim_generation() {
    let metrics = disk_metrics::Diagnostics::default();
    let m = monitor(&metrics);
    let victims = [(1, 8192, 16384, 2), (2, 16384, 24576, 2)];
    let verify = |protected: &[Range<u64>], dirty: u64, generation: u64, lazy: &[Range<u64>]| {
        ReclaimGuard {
            monitor: &m,
            id: 3,
            scan_gen: 8,
            protected,
            dirty: &BTreeSet::from([dirty]),
            node_last_gen: &HashMap::from([(1, 8), (2, generation), (3, 10)]),
            lazy_ranges: lazy,
        }
        .check(&victims)
    };
    let all = Vec::from([8192..24576]);
    let adjacent = Vec::from([24576..32768]);
    verify(&all, 24576, 8, &adjacent).unwrap();
    for (outcome, reason) in [
        (verify(&[8192..16384, 20480..24576], 24576, 8, &adjacent), "wp=false"),
        (verify(&all, 20480, 8, &adjacent), "dirty=true"),
        (verify(&all, 24576, 9, &adjacent), "node_gen=9"),
        (verify(&all, 24576, 8, &Vec::from([20480..32768])), "lazy=true"),
    ] {
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("node=2") && message.contains(reason), "{message}");
    }
    assert_eq!(bucket_cell::buggify::violations().len(), 4);
    assert_eq!(metrics.counters.reclaim_errors.load(Ordering::Relaxed), 4);
    assert_eq!(metrics.counters.reclaim_modified.load(Ordering::Relaxed), 0);
}

#[test]
fn diff_disk_chunk_reports_exact_offsets_byte_samples_and_caps_samples() {
    let ps = 4096u64;
    let pages = MAX_DAX_VERIFY_SAMPLES + 4;
    let len = pages * ps as usize;
    let mut live = vec![0x5au8; len];
    let committed = vec![0x5au8; len];

    // Identical buffers produce zero mismatches.
    let mut clean = window::DaxVerifyReport { disk_size: 1 << 20, ..Default::default() };
    diff_disk_chunk(0x10_000, &live, &committed, ps, &mut clean);
    assert_eq!(clean.mismatched_pages, 0);
    assert_eq!(clean.mismatched_bytes, 0);
    assert!(clean.samples.is_empty());

    // Mutate exact edge offsets on multiple pages:
    // - Page 0: single byte at end of page (4095) -> sample clamped to 1 byte.
    // - Page 2: two bytes at offset 17 and 18 -> exact disk_offset & 16-byte sample.
    // - Remaining pages up to `pages - 1`: 1 byte each to exercise `MAX_DAX_VERIFY_SAMPLES` cap.
    live[4095] = 0xa5;
    live[2 * 4096 + 17] = 0xde;
    live[2 * 4096 + 18] = 0xad;
    for p in 3..pages {
        live[p * 4096 + p] = 0xff;
    }

    let mut report = window::DaxVerifyReport { disk_size: 1 << 20, ..Default::default() };
    diff_disk_chunk(0x10_000, &live, &committed, ps, &mut report);

    let expected_pages = (pages - 1) as u64; // page 1 stayed clean
    let expected_bytes = 1 + 2 + (pages - 3) as u64;
    assert_eq!(report.mismatched_pages, expected_pages);
    assert_eq!(report.mismatched_bytes, expected_bytes);
    assert_eq!(report.samples.len(), MAX_DAX_VERIFY_SAMPLES);

    let s0 = &report.samples[0];
    assert_eq!(s0.page_offset, 0x10_000);
    assert_eq!(s0.disk_offset, 0x10_000 + 4095);
    assert_eq!(s0.differing_bytes, 1);
    assert_eq!(s0.live_sample, vec![0xa5]);
    assert_eq!(s0.committed_sample, vec![0x5a]);

    let s1 = &report.samples[1];
    assert_eq!(s1.page_offset, 0x10_000 + 2 * 4096);
    assert_eq!(s1.disk_offset, 0x10_000 + 2 * 4096 + 17);
    assert_eq!(s1.differing_bytes, 2);
    assert_eq!(s1.live_sample.len(), MAX_DAX_SAMPLE_BYTES);
    assert_eq!(&s1.live_sample[..2], &[0xde, 0xad]);
    assert_eq!(&s1.committed_sample[..2], &[0x5a, 0x5a]);
    assert_eq!(format_hex_bytes(&s1.live_sample[..2]), "dead");
}

/// Hold the runtime off until two deadlines have passed. The VM that
/// finished while the watch was waiting to run must be left alone.
#[tokio::test(start_paused = true)]
async fn persist_deadline_counts_queue_time_and_spares_a_finished_vm() {
    let runtime = tokio::runtime::Handle::current();
    let limit = Duration::from_secs(60);
    let (done, mut events) = async_mpsc::unbounded_channel();
    let watch = |vm| {
        let done = done.clone();
        Deadline::watch(&runtime, limit, move || done.send(vm).unwrap()).unwrap()
    };
    let finished = watch(1);
    let _stalled = watch(2);
    drop(finished);
    drop(done);
    tokio::time::advance(limit + Duration::from_secs(1)).await;
    let before = tokio::time::Instant::now();
    assert_eq!(events.recv().await, Some(2));
    assert_eq!(events.recv().await, None);
    assert_eq!(tokio::time::Instant::now(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn disk_commit_memory_governs_active_pooled_and_wakes_waiters_on_release() {
    use extent_device::fake_device::FakeDevice;

    let block_buffers = Arc::new(block_device::MemoryTracker::new());
    let mem = DiskCommitMemory::new(Arc::clone(&block_buffers));

    // Set a tight 2 MiB active limit, 2 MiB combined limit, and 0 idle pool target.
    mem.govern(2 << 20, 2 << 20, 0);
    assert_eq!(mem.limit(), 2 << 20);
    assert_eq!(mem.async_chunk_cap(), 1 << 20);
    assert_eq!(mem.sync_stage_cap(), 1 << 20);

    // Reserving the full 2 MiB succeeds; any further reservation stalls until release.
    let res = mem.try_reserve_active(2 << 20).expect("initial 2 MiB reservation");
    assert_eq!(mem.active_bytes(), 2 << 20);
    assert!(mem.try_reserve_active(4096).is_none(), "must stall once active hits limit");

    // Register a waiter bell and verify dropping the reservation wakes it promptly (Linux-only
    // unit test, outside the simulation).
    let bell = Arc::new(Bell::new().unwrap());
    let _wait_guard = mem.register_waiter(&bell);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(res);
    });
    let mut pfd = libc::pollfd { fd: bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` points to a valid single `pollfd` with an owned live pipe fd.
    let rc = unsafe { libc::poll(&mut pfd, 1, 5_000) };
    assert_eq!(rc, 1, "waiter bell must be rung on release");
    bell.answer();
    releaser.join().unwrap();
    drop(_wait_guard);
    assert_eq!(mem.active_bytes(), 0);

    // BlockDevice dirty buffers share the same active limit: when BlockDevice holds >= limit,
    // one commit can still proceed while active == 0 (deadlock-free), but a second stalls until
    // BlockDevice releases its buffers and rings waiters via `on_release`.
    let dev = FakeDevice::new(2048, 4096).calm().with_atomic_commits();
    let bd =
        BlockDevice::open(extent_device::DeviceHolder::new(dev), block_device::Options::default())
            .unwrap();
    bd.attach_memory_tracker(Arc::clone(&block_buffers));
    bd.write(0, &vec![0xabu8; 2 << 20]).unwrap();
    assert!(block_buffers.held() >= 2 << 20);

    let first = mem
        .try_reserve_active(1 << 20)
        .expect("active == 0 must allow one commit even while block_buffers is full");
    assert!(
        mem.try_reserve_active(1 << 20).is_none(),
        "second concurrent commit must stall while active + block_buffers > limit"
    );

    let _wait_guard2 = mem.register_waiter(&bell);
    bd.flush().unwrap();
    block_buffers.evict_to(0);
    assert_eq!(block_buffers.held(), 0);
    let mut pfd = libc::pollfd { fd: bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` points to a valid single `pollfd` with an owned live pipe fd.
    let rc = unsafe { libc::poll(&mut pfd, 1, 5_000) };
    assert_eq!(rc, 1, "block_buffers release must wake waiting F_DISK committers");
    bell.answer();
    drop(_wait_guard2);
    let second = mem
        .try_reserve_active(1 << 20)
        .expect("commit reservation must succeed once block_buffers released");
    drop(first);
    drop(second);
    assert_eq!(mem.active_bytes(), 0);

    // With `active_limit = commit_limit / 2` and `combined_limit = commit_limit`, retained
    // `BlockDevice` buffers up to `commit_limit / 2` must NOT serialize concurrent F_DISK commits.
    mem.govern(4 << 20, 8 << 20, 4 << 20);
    block_buffers.evict_to(4 << 20);
    bd.write(0, &vec![0xcdu8; 3 << 20]).unwrap();
    assert!(block_buffers.held() >= 3 << 20);
    let c1 = mem.try_reserve_active(2 << 20).expect("first concurrent commit fits");
    let c2 = mem
        .try_reserve_active(2 << 20)
        .expect("second concurrent commit fits alongside retained block_buffers");
    assert!(
        mem.try_reserve_active(1 << 20).is_none(),
        "third commit must stall once active reaches active_limit"
    );
    drop(c1);
    drop(c2);
    bd.flush().unwrap();
    block_buffers.evict_to(0);

    // Pooled idle buffers are counted and trimmed immediately by `govern()`.
    mem.govern(8 << 20, 16 << 20, 8 << 20);
    let flush = Arc::new(FlushShared::<()>::with_memory_for_test(Arc::clone(&mem), bell));
    let queue_ref: Arc<dyn commit_memory::DiskCommitQueue> = flush.clone();
    mem.register_queue(&queue_ref);
    let buf = flush.try_take_buf(1 << 20).expect("take 1 MiB buf");
    assert_eq!(mem.active_bytes(), buf.buf.capacity() as u64);
    flush.recycle_buf(buf);
    assert_eq!(mem.active_bytes(), 0);
    assert!(mem.pooled_bytes() >= 1 << 20);

    mem.govern(2 << 20, 4 << 20, 0);
    assert_eq!(mem.pooled_bytes(), 0, "govern(..., 0) must drain idle per-VM buffer pools");
}

#[cfg(target_os = "linux")]
mod uffd_eagain_tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::os::fd::BorrowedFd;
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum FakePage {
        Zero,
        Bytes(Vec<u8>),
        Continued { protected: bool },
    }

    struct FakeUffdState {
        ps: u64,
        /// Installed pages by virtual address.
        pages: BTreeMap<u64, FakePage>,
        /// Maximum bytes a single `zero_once` / `copy_once` / `continue_once` may install before
        /// stopping with partial `FillOutcome::Again { copied }`.
        max_fill_bytes: u64,
        /// Number of pending non-cooperative mm changes (`ctx->mmap_changing`). Decremented ONLY
        /// when `next()` reads a `Next::Event`, so blind retries without draining events stall.
        mmap_changing: usize,
        /// Queued messages returned by `next()`.
        queue: VecDeque<Next>,
        /// Scripted `(trigger_call_index, queued_messages)` injected into `queue` and
        /// `mmap_changing` before the N-th ioctl call.
        scripts: VecDeque<(usize, Vec<Next>)>,
        call_count: usize,
        /// Optional VMA boundary: any multi-page call straddling this address returns `ENOENT`.
        vma_split: Option<u64>,
        /// Unmapped single-page addresses that always return `ENOENT`.
        unmapped: BTreeSet<u64>,
        /// Recorded `(op, start, len)` calls to assert partial progress never re-sends a prefix.
        calls: Vec<(&'static str, u64, u64)>,
        /// Recorded `(start, len)` wake calls.
        wakes: Vec<(u64, u64)>,
        /// Recorded writeprotect calls `(start, len, protected)`.
        wps: Vec<(u64, u64, bool)>,
        /// When true, `next()` endlessly returns `Next::Event` without clearing `mmap_changing`,
        /// modeling an adversarial VMM flooding non-cooperative events.
        flood_events: bool,
    }

    struct FakeUffd(Mutex<FakeUffdState>);

    impl FakeUffd {
        fn new(ps: u64) -> Self {
            Self(Mutex::new(FakeUffdState {
                ps,
                pages: BTreeMap::new(),
                max_fill_bytes: u64::MAX,
                mmap_changing: 0,
                queue: VecDeque::new(),
                scripts: VecDeque::new(),
                call_count: 0,
                vma_split: None,
                unmapped: BTreeSet::new(),
                calls: Vec::new(),
                wakes: Vec::new(),
                wps: Vec::new(),
                flood_events: false,
            }))
        }

        fn state(&self) -> std::sync::MutexGuard<'_, FakeUffdState> {
            self.0.lock().unwrap()
        }
    }

    impl FakeUffdState {
        fn maybe_trigger_script(&mut self) {
            let idx = self.call_count;
            self.call_count += 1;
            while self.scripts.front().is_some_and(|(at, _)| *at == idx) {
                let (_, msgs) = self.scripts.pop_front().unwrap();
                for msg in msgs {
                    if matches!(msg, Next::Event) {
                        self.mmap_changing += 1;
                    }
                    self.queue.push_back(msg);
                }
            }
        }

        fn check_vma(&self, start: u64, len: u64) -> std::io::Result<()> {
            if let Some(split) = self.vma_split
                && start < split
                && start + len > split
            {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
            if len == self.ps && self.unmapped.contains(&start) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
            Ok(())
        }

        fn fill_range(
            &mut self,
            op: &'static str,
            start: u64,
            len: u64,
            mut make_page: impl FnMut(u64) -> FakePage,
        ) -> std::io::Result<uffd::FillOutcome> {
            self.calls.push((op, start, len));
            self.maybe_trigger_script();
            if self.mmap_changing > 0 {
                return Ok(uffd::FillOutcome::Again { copied: 0 });
            }
            self.check_vma(start, len)?;
            let ps = self.ps;
            let mut copied = 0u64;
            while copied < len {
                let addr = start + copied;
                if self.unmapped.contains(&addr) {
                    return if copied > 0 {
                        Ok(uffd::FillOutcome::Again { copied })
                    } else {
                        Err(std::io::Error::from_raw_os_error(libc::ENOENT))
                    };
                }
                if self.pages.contains_key(&addr) {
                    return if copied > 0 {
                        Ok(uffd::FillOutcome::Again { copied })
                    } else {
                        Ok(uffd::FillOutcome::Exists)
                    };
                }
                if copied >= self.max_fill_bytes {
                    return Ok(uffd::FillOutcome::Again { copied });
                }
                let page = make_page(copied);
                self.pages.insert(addr, page);
                copied += ps;
            }
            Ok(uffd::FillOutcome::Done)
        }
    }

    impl uffd::Userfaultfd for FakeUffd {
        fn next(&self, _timeout_ms: i32, _also: Option<BorrowedFd<'_>>) -> std::io::Result<Next> {
            let mut st = self.state();
            if st.flood_events {
                return Ok(Next::Event);
            }
            let Some(msg) = st.queue.pop_front() else {
                return Ok(Next::Nothing);
            };
            if matches!(msg, Next::Event) {
                st.mmap_changing = st.mmap_changing.saturating_sub(1);
            }
            Ok(msg)
        }

        fn zero_once(&self, start: u64, len: u64) -> std::io::Result<uffd::FillOutcome> {
            self.state().fill_range("zero", start, len, |_| FakePage::Zero)
        }

        fn copy_once(
            &self,
            start: u64,
            bytes: &[u8],
            _install: uffd::Install,
        ) -> std::io::Result<uffd::FillOutcome> {
            let ps = self.state().ps as usize;
            self.state().fill_range("copy", start, bytes.len() as u64, |off| {
                let o = off as usize;
                FakePage::Bytes(bytes[o..o + ps].to_vec())
            })
        }

        fn continue_once(
            &self,
            start: u64,
            len: u64,
            install: uffd::Install,
        ) -> std::io::Result<uffd::FillOutcome> {
            self.state().fill_range("continue", start, len, |_| FakePage::Continued {
                protected: install.protected,
            })
        }

        fn writeprotect_once(
            &self,
            start: u64,
            len: u64,
            protected: bool,
        ) -> std::io::Result<bool> {
            let mut st = self.state();
            st.calls.push(("wp", start, len));
            st.maybe_trigger_script();
            if st.mmap_changing > 0 {
                return Ok(false);
            }
            st.wps.push((start, len, protected));
            Ok(true)
        }

        fn register_wp(&self, _start: u64, _len: u64) -> std::io::Result<()> {
            Ok(())
        }

        fn unregister(&self, _start: u64, _len: u64) -> std::io::Result<()> {
            Ok(())
        }

        fn wake(&self, start: u64, len: u64) -> std::io::Result<()> {
            self.state().wakes.push((start, len));
            Ok(())
        }
    }

    #[test]
    fn uffd_post_copy_and_ops_resume_partial_eagain_and_drain_events() {
        let ps = page_size();
        let ps_usize = ps as usize;
        let base = 0x1000_0000u64;

        // Build a 16-page (64 KiB) post-copy chunk:
        // - pages 0..6: all zeros (`UFFDIO_ZEROPAGE` run of 6 pages)
        // - pages 6..12: distinct non-zero payloads (`UFFDIO_COPY` run of 6 pages)
        // - pages 12..16: all zeros (`UFFDIO_ZEROPAGE` run of 4 pages)
        let mut chunk = vec![0u8; 16 * ps_usize];
        for p in 6..12usize {
            chunk[p * ps_usize..(p + 1) * ps_usize].fill((0x40 + p) as u8);
        }

        let fake = FakeUffd::new(ps);
        let pre_zero_sentinel = vec![0xee; ps_usize];
        let pre_copy_sentinel = vec![0xdd; ps_usize];
        let fault_before_remap_1 = Fault { address: base + 99 * ps, wp: false, minor: false };
        let fault_before_remap_2 = Fault { address: base + 100 * ps, wp: true, minor: false };
        {
            let mut st = fake.state();
            // Force partial EAGAIN every 2 pages so every multi-page run must resume from `copied`.
            st.max_fill_bytes = 2 * ps;
            // Pre-populate page 3 (mid-zero-run) and page 9 (mid-copy-run): the kernel reports
            // partial `EAGAIN` up to the present page and `EEXIST` when starting at it.
            st.pages.insert(base + 3 * ps, FakePage::Bytes(pre_zero_sentinel.clone()));
            st.pages.insert(base + 9 * ps, FakePage::Bytes(pre_copy_sentinel.clone()));
            // Trigger `mmap_changing` (with a queued Fault ahead of `Next::Event`) during both
            // the zero run and the copy run.
            st.scripts.push_back((1, vec![Next::Fault(fault_before_remap_1), Next::Event]));
            st.scripts.push_back((6, vec![Next::Fault(fault_before_remap_2), Next::Event]));
        }

        let mut pending_faults = VecDeque::new();
        let mut never_stop = || Ok(());
        {
            let mut ops = uffd::Ops::new(
                &fake,
                &mut pending_faults,
                Instant::now() + Duration::from_secs(5),
                &mut never_stop,
            );
            post_copy::install_ram_pages(&mut ops, base, &chunk).unwrap();
        }

        // Both faults queued ahead of `Next::Event` were preserved in FIFO order, never dropped.
        assert_eq!(
            pending_faults.into_iter().collect::<Vec<_>>(),
            vec![fault_before_remap_1, fault_before_remap_2]
        );

        let st = fake.state();
        assert_eq!(st.mmap_changing, 0, "all non-cooperative events must be drained");
        // Verify exact contents of all 16 pages: pre-existing pages untouched, all others installed.
        for p in 0..16u64 {
            let addr = base + p * ps;
            let actual = st.pages.get(&addr).expect("page installed");
            if p == 3 {
                assert_eq!(actual, &FakePage::Bytes(pre_zero_sentinel.clone()));
            } else if p == 9 {
                assert_eq!(actual, &FakePage::Bytes(pre_copy_sentinel.clone()));
            } else if (6..12).contains(&p) {
                assert_eq!(actual, &FakePage::Bytes(vec![(0x40 + p) as u8; ps_usize]));
            } else {
                assert_eq!(actual, &FakePage::Zero);
            }
        }
        // `EEXIST` on `wake: true` paths must wake the already-present pages.
        assert_eq!(st.wakes, vec![(base + 3 * ps, ps), (base + 9 * ps, ps)]);
        // Confirm calls resumed strictly from `copied` (never re-issuing an installed prefix):
        // after call 0 installed 0..2, call 1 (zero-progress EAGAIN) and call 2 both start at 2*ps.
        assert_eq!(st.calls[0], ("zero", base, 6 * ps));
        assert_eq!(st.calls[1], ("zero", base + 2 * ps, 4 * ps));
        assert_eq!(st.calls[2], ("zero", base + 2 * ps, 4 * ps));
        assert_eq!(st.calls[3], ("zero", base + 3 * ps, 3 * ps)); // Exists -> skip 1 page
        assert_eq!(st.calls[4], ("zero", base + 4 * ps, 2 * ps));
        drop(st);

        // DONTWAKE (`wake: false`) must NOT call `wake` on `EEXIST`, AND multi-page `ENOENT` across
        // a VMA split must fall back to single-page copies while still failing on an unmapped page.
        let fake_vma = FakeUffd::new(ps);
        {
            let mut st = fake_vma.state();
            st.vma_split = Some(base + 2 * ps);
            st.pages.insert(base + ps, FakePage::Zero);
        }
        let mut pending = VecDeque::new();
        let data = vec![0x77u8; 4 * ps_usize];
        {
            let mut ops = uffd::Ops::new(
                &fake_vma,
                &mut pending,
                Instant::now() + Duration::from_secs(5),
                &mut never_stop,
            );
            ops.copy(base, &data, uffd::Install { protected: false, wake: false }, "test split")
                .unwrap();
        }
        assert!(fake_vma.state().wakes.is_empty(), "DONTWAKE must not wake on EEXIST");
        assert_eq!(fake_vma.state().pages.get(&(base + ps)), Some(&FakePage::Zero));
        for p in [0u64, 2, 3] {
            assert_eq!(
                fake_vma.state().pages.get(&(base + p * ps)),
                Some(&FakePage::Bytes(vec![0x77u8; ps_usize]))
            );
        }

        // Single unmapped page must still fail hard with ENOENT.
        fake_vma.state().unmapped.insert(base + 10 * ps);
        {
            let mut ops = uffd::Ops::new(
                &fake_vma,
                &mut pending,
                Instant::now() + Duration::from_secs(5),
                &mut never_stop,
            );
            let err = ops
                .copy(
                    base + 10 * ps,
                    &vec![0x11u8; ps_usize],
                    uffd::Install { protected: false, wake: false },
                    "unmapped page",
                )
                .unwrap_err();
            assert!(err.to_string().contains("unmapped page"), "{err}");
        }

        // `writeprotect` must retry across `mmap_changing` `EAGAIN` after draining Fault + Event.
        let fake_wp = FakeUffd::new(ps);
        let wp_fault = Fault { address: base + 5 * ps, wp: false, minor: true };
        fake_wp.state().scripts.push_back((0, vec![Next::Fault(wp_fault), Next::Event]));
        let mut wp_pending = VecDeque::new();
        {
            let mut ops = uffd::Ops::new(
                &fake_wp,
                &mut wp_pending,
                Instant::now() + Duration::from_secs(5),
                &mut never_stop,
            );
            ops.writeprotect(base, 4 * ps, true, "test wp").unwrap();
        }
        assert_eq!(wp_pending.into_iter().collect::<Vec<_>>(), vec![wp_fault]);
        assert_eq!(fake_wp.state().wps, vec![(base, 4 * ps, true)]);

        // Stuck zero-progress EAGAIN with no events must respect `deadline` and `check_stop`.
        let stuck = FakeUffd::new(ps);
        stuck.state().mmap_changing = 1;
        let mut stuck_pending = VecDeque::new();
        {
            let mut ops = uffd::Ops::new(
                &stuck,
                &mut stuck_pending,
                Instant::now() + Duration::from_millis(15),
                &mut never_stop,
            );
            let err = ops.zero(base, ps, "stuck zero").unwrap_err();
            assert!(err.to_string().contains("EAGAIN timed out"), "{err}");
        }

        // An endless stream of non-fault events during `drain_events` must also respect
        // `check_stop` and `deadline` without spinning forever.
        let flood = FakeUffd::new(ps);
        {
            let mut st = flood.state();
            st.mmap_changing = 1;
            st.flood_events = true;
        }
        let mut flood_pending = VecDeque::new();
        {
            let mut ops = uffd::Ops::new(
                &flood,
                &mut flood_pending,
                Instant::now() + Duration::from_millis(15),
                &mut never_stop,
            );
            let err = ops.zero(base, ps, "flood deadline").unwrap_err();
            assert!(err.to_string().contains("EAGAIN timed out"), "{err}");
        }
        let mut stop_after = 0usize;
        let mut stop_soon = || {
            stop_after += 1;
            if stop_after >= 5 { Err(Error::peer_gone("VM stopped during flood")) } else { Ok(()) }
        };
        {
            let mut ops = uffd::Ops::new(
                &flood,
                &mut flood_pending,
                Instant::now() + Duration::from_secs(5),
                &mut stop_soon,
            );
            let err = ops.zero(base, ps, "flood stop").unwrap_err();
            assert!(err.to_string().contains("VM stopped during flood"), "{err}");
        }
    }

    #[test]
    fn uffd_fault_install_inner_resumes_continue_and_copy_across_eagain() {
        crate::tests::host();
        let ps = page_size();
        let ps_usize = ps as usize;
        let daemon = crate::Daemon::process();
        let tenant = crate::server::default_tenant().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cell_path = dir.path().join("install-eagain");
        let pages_total = 6u64;
        let payload: Vec<u8> = (0..(pages_total as usize * ps_usize))
            .map(|i| ((i / ps_usize) as u8).wrapping_mul(17).wrapping_add(1))
            .collect();

        // Linux-only unit test, outside the simulation.
        let (embedded, cached, placement) = daemon.block_on(async {
            let cell_id = crate::cells::create(
                daemon,
                cell_path.clone(),
                16 << 20,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, bucket_cell::cell::Kind::Disk, None, true),
            )
            .await
            .unwrap();
            let extent_id = ExtentId { cell: cell_id.id, sequence: 1 };
            let embedded =
                crate::embedded::embed_at(daemon, &cell_path, tenant.memory_arena().clone())
                    .await
                    .unwrap();
            let open = embedded.open_cell();
            open.write(extent_id, 0, &[cladefs_core::VolatileSlice::from(payload.as_slice())])
                .await
                .unwrap();
            open.commit(None).await.unwrap();
            let (cached, within) =
                open.extent_for_list(extent_id, 0, payload.len() as u64).await.unwrap();
            assert_eq!(within, payload.len() as u64);
            let placements = cached.place(0..pages_total).await.unwrap();
            assert_eq!(placements.len(), 1);
            cached.clone().bring_in(0).await.unwrap();
            (embedded, cached, placements[0].clone())
        });

        let base = 0x2000_0000u64;
        let make_region = |piece_at: PhysLocation| {
            let mut region = Region::new(GuestRegion {
                base_host_virt_addr: base,
                size: (pages_total * ps) as usize,
                offset: 0,
                page_size: ps_usize,
                pmem_id: Some("disk".into()),
                guest_phys_addr: None,
            });
            region.pieces.insert(
                0,
                Piece {
                    len: pages_total * ps,
                    cached: cached.clone(),
                    page: 0,
                    at: piece_at,
                    placed: None,
                },
            );
            region
        };

        // 1. `UFFDIO_CONTINUE` path (`present.at == expected`): partial EAGAIN every 2 pages,
        //    `EEXIST` on page 3, and `mmap_changing` gated on Fault + Event drain.
        let regions = [make_region(placement.at)];
        let fake = FakeUffd::new(ps);
        let queued_fault = Fault { address: base + 50 * ps, wp: false, minor: false };
        {
            let mut st = fake.state();
            st.max_fill_bytes = 2 * ps;
            st.pages.insert(base + 3 * ps, FakePage::Zero);
            st.scripts.push_back((1, vec![Next::Fault(queued_fault), Next::Event]));
        }
        let mut pending = VecDeque::new();
        let mut never_stop = || Ok(());
        let missing = faults::install_inner_on(
            &regions,
            daemon.runtime().handle(),
            &fake,
            &mut pending,
            &mut never_stop,
            0,
            0,
            pages_total * ps,
            InstallOptions {
                refetch: RefetchPolicy::PresentOnly,
                wake: WakePolicy::Wake,
                write_protect: true,
                stale_fallback: false,
            },
        )
        .unwrap();
        assert_eq!(missing, None);
        assert_eq!(pending.into_iter().collect::<Vec<_>>(), vec![queued_fault]);
        {
            let st = fake.state();
            assert_eq!(st.mmap_changing, 0);
            assert_eq!(st.wakes, vec![(base + 3 * ps, ps)]);
            for p in 0..pages_total {
                let expected =
                    if p == 3 { FakePage::Zero } else { FakePage::Continued { protected: true } };
                assert_eq!(st.pages.get(&(base + p * ps)), Some(&expected));
            }
            // Resumed from `copied = 2*ps`, never re-continuing pages 0..2.
            assert_eq!(st.calls[0], ("continue", base, 6 * ps));
            assert_eq!(st.calls[1], ("continue", base + 2 * ps, 4 * ps));
            assert_eq!(st.calls[2], ("continue", base + 2 * ps, 4 * ps));
        }

        // 2. `UFFDIO_COPY` fallback path (`present.at != expected`): zero-progress EAGAIN gated
        //    on Event drain plus `EEXIST` with `DontWake` (must NOT wake).
        let shifted = PhysLocation { arena: placement.at.arena, offset: placement.at.offset + ps };
        let regions_copy = [make_region(shifted)];
        let fake_copy = FakeUffd::new(ps);
        {
            let mut st = fake_copy.state();
            st.pages.insert(base + ps, FakePage::Zero);
            st.scripts.push_back((0, vec![Next::Event]));
        }
        let mut pending_copy = VecDeque::new();
        let missing = faults::install_inner_on(
            &regions_copy,
            daemon.runtime().handle(),
            &fake_copy,
            &mut pending_copy,
            &mut never_stop,
            0,
            0,
            3 * ps,
            InstallOptions {
                refetch: RefetchPolicy::PresentOnly,
                wake: WakePolicy::DontWake,
                write_protect: false,
                stale_fallback: false,
            },
        )
        .unwrap();
        assert_eq!(missing, None);
        {
            let st = fake_copy.state();
            assert_eq!(st.mmap_changing, 0);
            assert!(st.wakes.is_empty(), "DontWake copy fallback must not wake on EEXIST");
            assert_eq!(st.pages.get(&base), Some(&FakePage::Bytes(payload[0..ps_usize].to_vec())));
            assert_eq!(st.pages.get(&(base + ps)), Some(&FakePage::Zero));
            assert_eq!(
                st.pages.get(&(base + 2 * ps)),
                Some(&FakePage::Bytes(payload[2 * ps_usize..3 * ps_usize].to_vec()))
            );
        }

        // 3. Multi-page `UFFDIO_CONTINUE` crossing a VMA split (`ENOENT`) must fall back to
        //    single-page CONTINUE, while a single unmapped page must still fail hard.
        let fake_split = FakeUffd::new(ps);
        fake_split.state().vma_split = Some(base + 2 * ps);
        let mut pending_split = VecDeque::new();
        let missing = faults::install_inner_on(
            &regions,
            daemon.runtime().handle(),
            &fake_split,
            &mut pending_split,
            &mut never_stop,
            0,
            0,
            4 * ps,
            InstallOptions {
                refetch: RefetchPolicy::PresentOnly,
                wake: WakePolicy::DontWake,
                write_protect: false,
                stale_fallback: false,
            },
        )
        .unwrap();
        assert_eq!(missing, None);
        for p in 0..4u64 {
            assert_eq!(
                fake_split.state().pages.get(&(base + p * ps)),
                Some(&FakePage::Continued { protected: false })
            );
        }
        let fake_unmapped = FakeUffd::new(ps);
        fake_unmapped.state().unmapped.insert(base);
        let err = faults::install_inner_on(
            &regions,
            daemon.runtime().handle(),
            &fake_unmapped,
            &mut pending_split,
            &mut never_stop,
            0,
            0,
            2 * ps,
            InstallOptions {
                refetch: RefetchPolicy::PresentOnly,
                wake: WakePolicy::DontWake,
                write_protect: false,
                stale_fallback: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("installing"), "{err}");

        cached.unplace(0..pages_total);
        drop(regions);
        drop(regions_copy);
        drop(cached);
        drop(embedded);
    }

    #[test]
    fn uffd_kernel_install_ram_handles_real_eagain_partial_and_remap() {
        let ps = page_size() as usize;
        // SAFETY: `SYS_userfaultfd` with `UFFD_USER_MODE_ONLY` takes no pointer arguments.
        let fd =
            unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | libc::O_NONBLOCK | 1) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                eprintln!("skipping real-kernel uffd test: {err}");
                return;
            }
            panic!("SYS_userfaultfd failed: {err}");
        }
        // SAFETY: `fd` is a newly created userfaultfd owned here.
        let file = unsafe { File::from_raw_fd(fd as i32) };
        // `UFFDIO_API` with `UFFD_FEATURE_EVENT_REMAP` (`1 << 2`).
        let mut api = [0xaau64, 1 << 2, 0];
        // SAFETY: `api` matches `struct uffdio_api` (three u64s).
        assert_eq!(
            unsafe { libc::ioctl(file.as_raw_fd(), 0xc018_aa3f_u64 as _, api.as_mut_ptr()) },
            0,
            "UFFDIO_API: {}",
            std::io::Error::last_os_error()
        );
        let raw_uffd = file.as_raw_fd();
        let kernel = uffd::Kernel::new(file).unwrap();

        // Map 10 pages:
        // - pages 0..4: zero-run partial-EAGAIN test
        // - pages 4..8: copy-run partial-EAGAIN test
        // - pages 8..10: real `mremap` (`UFFD_EVENT_REMAP`) + `mmap_changing` EAGAIN test
        let total = 10 * ps;
        // SAFETY: Anonymous private mapping owned by this test and unmapped before return.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        struct Unmap(*mut libc::c_void, usize);
        impl Drop for Unmap {
            fn drop(&mut self) {
                // SAFETY: Unmaps the reservation created above.
                unsafe { libc::munmap(self.0, self.1) };
            }
        }
        let _guard = Unmap(mapping, total);
        let base = mapping as u64;

        // Register all 10 pages for MISSING | WP (`3`).
        let mut reg = [base, total as u64, 3u64, 0];
        // SAFETY: `reg` matches `struct uffdio_register` (four u64s).
        assert_eq!(
            unsafe { libc::ioctl(raw_uffd, 0xc020_aa00_u64 as _, reg.as_mut_ptr()) },
            0,
            "UFFDIO_REGISTER: {}",
            std::io::Error::last_os_error()
        );

        // 1. Real kernel partial-progress `EAGAIN` on both `UFFDIO_ZEROPAGE` and `UFFDIO_COPY`:
        //    pre-populate page 1 and page 5, then run `install_ram_pages` over pages 0..8.
        let sentinel_a = vec![0xaau8; ps];
        let sentinel_b = vec![0xbbu8; ps];
        assert_eq!(
            kernel
                .copy_once(
                    base + ps as u64,
                    &sentinel_a,
                    uffd::Install { protected: false, wake: true }
                )
                .unwrap(),
            uffd::FillOutcome::Done
        );
        assert_eq!(
            kernel
                .copy_once(
                    base + 5 * ps as u64,
                    &sentinel_b,
                    uffd::Install { protected: false, wake: true }
                )
                .unwrap(),
            uffd::FillOutcome::Done
        );

        let mut ram = vec![0u8; 8 * ps];
        for p in 4..8usize {
            ram[p * ps..(p + 1) * ps].fill((0x30 + p) as u8);
        }
        let mut pending = VecDeque::new();
        let mut never_stop = || Ok(());
        {
            let mut ops = uffd::Ops::new(
                &kernel,
                &mut pending,
                Instant::now() + Duration::from_secs(10),
                &mut never_stop,
            );
            post_copy::install_ram_pages(&mut ops, base, &ram).unwrap();
        }
        for p in 0..8usize {
            // SAFETY: Every page in `0..8` is now populated and readable.
            let slice =
                unsafe { std::slice::from_raw_parts((mapping as *const u8).add(p * ps), ps) };
            let expected_byte = match p {
                1 => 0xaa,
                5 => 0xbb,
                0 | 2 | 3 => 0x00,
                _ => (0x30 + p) as u8,
            };
            assert!(slice.iter().all(|&b| b == expected_byte), "page {p} content mismatch");
        }

        // 2. Real kernel `UFFD_FEATURE_EVENT_REMAP` (`ctx->mmap_changing > 0`):
        //    block a second thread inside `mremap` onto page 9 so `ctx->mmap_changing == 1` and
        //    `UFFD_EVENT_REMAP` is pending, then run `install_ram_pages` on page 8 and
        //    `writeprotect` on page 8 through `uffd::Ops`.
        let remap_dst = (base + 9 * ps as u64) as usize;
        // Linux-only unit test, outside the simulation.
        let remapper = std::thread::spawn(move || {
            // SAFETY: Stages a 1-page private mapping and moves it onto page 9 of `mapping`.
            let tmp = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    ps,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(tmp, libc::MAP_FAILED);
            let mut tmp_reg = [tmp as u64, ps as u64, 3u64, 0];
            // SAFETY: Registers `tmp` on the same uffd so `mremap` emits `UFFD_EVENT_REMAP`.
            assert_eq!(
                unsafe { libc::ioctl(raw_uffd, 0xc020_aa00_u64 as _, tmp_reg.as_mut_ptr()) },
                0
            );
            // SAFETY: Atomically replaces page 9; blocks in `userfaultfd_event_wait_completion`
            // with `ctx->mmap_changing == 1` until `Ops` reads `UFFD_EVENT_REMAP`.
            let moved = unsafe {
                libc::mremap(
                    tmp,
                    ps,
                    ps,
                    libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                    remap_dst as *mut libc::c_void,
                )
            };
            assert_eq!(moved as usize, remap_dst, "mremap: {}", std::io::Error::last_os_error());
        });

        // Wait until `UFFD_EVENT_REMAP` is actually queued on `raw_uffd` (`POLLIN`), proving
        // `ctx->mmap_changing == 1` before calling `install_ram_pages` (so the first ioctl MUST
        // observe real kernel `EAGAIN`).
        let mut pfd = libc::pollfd { fd: raw_uffd, events: libc::POLLIN, revents: 0 };
        // SAFETY: Valid single `pollfd` on live `raw_uffd`.
        assert_eq!(
            unsafe { libc::poll(&mut pfd, 1, 5_000) },
            1,
            "mremap did not queue UFFD_EVENT_REMAP"
        );
        assert_eq!(
            kernel
                .copy_once(
                    base + 8 * ps as u64,
                    &vec![0x55u8; ps],
                    uffd::Install { protected: false, wake: true },
                )
                .unwrap(),
            uffd::FillOutcome::Again { copied: 0 },
            "expected real kernel EAGAIN while mremap holds ctx->mmap_changing"
        );

        let page8 = vec![0x55u8; ps];
        {
            let mut ops = uffd::Ops::new(
                &kernel,
                &mut pending,
                Instant::now() + Duration::from_secs(10),
                &mut never_stop,
            );
            post_copy::install_ram_pages(&mut ops, base + 8 * ps as u64, &page8).unwrap();
            ops.writeprotect(base + 8 * ps as u64, ps as u64, true, "wp after remap").unwrap();
            ops.writeprotect(base + 8 * ps as u64, ps as u64, false, "unwp after remap").unwrap();
        }
        remapper.join().unwrap();
        // SAFETY: Page 8 was populated above and is readable.
        let slice8 = unsafe { std::slice::from_raw_parts((mapping as *const u8).add(8 * ps), ps) };
        assert!(slice8.iter().all(|&b| b == 0x55));
    }
}
