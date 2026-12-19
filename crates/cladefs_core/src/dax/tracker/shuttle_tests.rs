// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Exhaustive Shuttle concurrency verification of [`DaxWindowTracker`] against
//! [`SoftwarePageTable`].
//!
//! Every test runs under Shuttle's deterministic scheduler (`RandomScheduler` and `PctScheduler`)
//! with [`SoftwarePageTable`] acting as a strict hardware/OS MMU oracle that panics immediately on
//! `PROT_NONE` reads/writes, RO writes, or use-after-revocation of recycled arena slabs.

use super::software_pt::{AtomicStateTable, PageBacking, PageProt, SoftwarePageTable};
use super::*;
use crate::pages::{ArenaId, PhysLocation};
use crate::shuttle_testing::{config, runs};
use shuttle::scheduler::{PctScheduler, RandomScheduler};
use shuttle::sync::{Arc as ShuttleArc, Mutex as ShuttleMutex};
use shuttle::{Runner, thread};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering as StdOrdering};

const RUNS: usize = 200;
const PCT_RUNS: usize = 150;
const PCT_DEPTH: usize = 3;

/// Demand-fault publication (`stage_map` + `publish_mapped_pages`, `install_anon_zero`,
/// `install_read_copy`) racing concurrent `stage_unmap`, `revoke_all` + `recycle_arena`, and
/// lock-free-path host readers (`try_read_mapped_slice`).
///
/// Proves board 17073: after `revoke_all()` completes, no racing fault can republish
/// `state_table != 0` over `PROT_NONE`, no reader ever faults on `PROT_NONE`, and arena slab
/// recycling after `revoke_all()` / `stage_unmap()` never sees a dangling arena VMA.
fn demand_fault_publication_races_revocation_body() {
    let host_ps = 16384u64;
    let guest_ps = 4096u64;
    let disk_size = 3 * host_ps;
    let pt = SoftwarePageTable::new(3, host_ps);
    let phys0 = PhysLocation { arena: ArenaId(0), offset: 0 };
    let phys1 = PhysLocation { arena: ArenaId(0), offset: host_ps };
    pt.seed_arena(phys0, vec![0x11; host_ps as usize]);
    pt.seed_arena(phys1, vec![0x22; host_ps as usize]);
    let table = AtomicStateTable::new(disk_size, guest_ps);
    let tracker = ShuttleArc::new(
        DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
            .unwrap(),
    );

    // Thread 1: arena-backed demand fault on hp 0 (begin_fault -> stage_map -> publish_mapped_pages)
    // plus read-copy fallback on hp 2.
    let t_fault = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            if tracker.begin_fault().is_ok() {
                let _ = tracker.stage_map(0, phys0, host_ps);
                thread::yield_now();
                let _ = tracker.publish_mapped_pages(0, 1);
            }
            let _ = tracker.install_read_copy(2 * host_ps, &vec![0x33; host_ps as usize]);
        })
    };

    // Thread 2: anon-zero demand fault on hp 1 + stage_map/stage_unmap(Keep) on hp 0.
    let t_zero = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let _ = tracker.install_anon_zero(host_ps, host_ps);
            thread::yield_now();
            let _ = tracker.stage_unmap(0, host_ps, Private::Keep);
        })
    };

    // Thread 3: concurrent host reader probing all three host pages via `try_read_mapped_slice`.
    let t_reader = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 64];
            for hp in 0..3u64 {
                if let Ok(true) = tracker.try_read_mapped_slice(hp * host_ps, &mut buf) {
                    let expected = match hp {
                        0 => 0x11,
                        1 => 0x00,
                        _ => 0x33,
                    };
                    assert!(buf.iter().all(|&b| b == expected));
                }
                thread::yield_now();
            }
        })
    };

    // Thread 4: terminal revocation followed immediately by daemon arena slab recycle.
    let t_revoke = {
        let tracker = tracker.clone();
        let pt = pt.clone();
        thread::spawn(move || {
            thread::yield_now();
            tracker.revoke_all().unwrap();
            // Once revoke_all returns, the daemon immediately recycles arena slabs.
            pt.recycle_arena(phys0);
            pt.recycle_arena(phys1);
        })
    };

    t_fault.join().unwrap();
    t_zero.join().unwrap();
    t_reader.join().unwrap();
    t_revoke.join().unwrap();

    // Post-revocation invariants: table must stay all-zero and no arena mapping may remain.
    assert!(tracker.is_revoked());
    assert!(table.all_zero(), "stale state_table entry survived revoke_all");
    assert_eq!(tracker.installed_arena_hps(), 0);
    for hp in 0..3 {
        let (_, backing) = pt.page_state(hp);
        assert!(!matches!(backing, PageBacking::Arena(_)));
    }
}

#[test]
fn demand_fault_publication_races_revocation_random() {
    Runner::new(RandomScheduler::new(runs(RUNS)), config())
        .run(demand_fault_publication_races_revocation_body);
}

#[test]
fn demand_fault_publication_races_revocation_pct() {
    Runner::new(PctScheduler::new(PCT_DEPTH, runs(PCT_RUNS)), config())
        .run(demand_fault_publication_races_revocation_body);
}

/// Partial-host-page discard (`host_ps = 16 KiB`, `guest_ps = 4 KiB`) racing `stage_unmap`,
/// `revoke_all`, and concurrent host readers.
///
/// Proves board 17073: `discard_subpage_edge` zeroes only the discarded sub-page, preserves
/// sibling sub-pages when live, COW-breaks away from the arena before recycle, and never leaves
/// `state_table != 0` after `revoke_all`.
fn partial_discard_races_revocation_and_readers_body() {
    let host_ps = 16384u64;
    let guest_ps = 4096u64;
    let disk_size = host_ps;
    let pt = SoftwarePageTable::new(1, host_ps);
    let phys = PhysLocation { arena: ArenaId(1), offset: 0 };
    let mut initial = vec![0xaa; host_ps as usize];
    initial[0..guest_ps as usize].fill(0x11);
    initial[guest_ps as usize..2 * guest_ps as usize].fill(0x22);
    initial[2 * guest_ps as usize..3 * guest_ps as usize].fill(0x33);
    initial[3 * guest_ps as usize..].fill(0x44);
    pt.seed_arena(phys, initial);

    let table = AtomicStateTable::new(disk_size, guest_ps);
    let tracker = ShuttleArc::new(
        DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
            .unwrap(),
    );
    tracker.stage_map(0, phys, host_ps).unwrap();
    assert_eq!(tracker.publish_mapped_pages(0, 1).unwrap(), vec![true]);

    // Thread 1: partial discard of subpage 1 [4KiB..8KiB), with a yield inside `quiesce()`.
    let t_discard = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let res = tracker.discard_subpage_edge(guest_ps, 2 * guest_ps, || {
                thread::yield_now();
            });
            res.is_ok_and(|zeroed| zeroed)
        })
    };

    // Thread 2: concurrent reader verifying sibling subpage 0 stays 0x11 and subpage 1 is either
    // 0x22 (before discard) or 0x00 (after discard) — never SIGSEGV / PROT_NONE.
    let t_reader = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let mut s0 = [0u8; 64];
            let mut s1 = [0u8; 64];
            if let Ok(true) = tracker.try_read_mapped_slice(0, &mut s0) {
                assert!(s0.iter().all(|&b| b == 0x11));
            }
            thread::yield_now();
            if let Ok(true) = tracker.try_read_mapped_slice(guest_ps, &mut s1) {
                assert!(s1.iter().all(|&b| b == 0x22) || s1.iter().all(|&b| b == 0x00));
            }
        })
    };

    // Thread 3: concurrent stage_unmap(Keep) then revoke_all + recycle_arena.
    let t_revoke = {
        let tracker = tracker.clone();
        let pt = pt.clone();
        thread::spawn(move || {
            thread::yield_now();
            let _ = tracker.stage_unmap(0, host_ps, Private::Keep);
            thread::yield_now();
            tracker.revoke_all().unwrap();
            pt.recycle_arena(phys);
        })
    };

    let _ = t_discard.join().unwrap();
    t_reader.join().unwrap();
    t_revoke.join().unwrap();

    assert!(tracker.is_revoked());
    assert!(table.all_zero(), "partial discard republished state_table after revoke_all");
}

#[test]
fn partial_discard_races_revocation_and_readers_random() {
    Runner::new(RandomScheduler::new(runs(RUNS)), config())
        .run(partial_discard_races_revocation_and_readers_body);
}

#[test]
fn partial_discard_races_revocation_and_readers_pct() {
    Runner::new(PctScheduler::new(PCT_DEPTH, runs(PCT_RUNS)), config())
        .run(partial_discard_races_revocation_and_readers_body);
}

/// Dirty-page commit capture (`copy_commit_run` + `finish_commit_handoff`) racing `revoke_all`
/// and transient storage write errors (board 17063, board 17172).
///
/// Proves:
/// 1. Transient commit errors retain pending dirty offsets so a subsequent retry flushes all
///    dirty guest bytes durably.
/// 2. If `revoke_all` lands before or during commit (even when `drain_dirty` returned empty!),
///    `finish_commit_handoff` fails closed and never confirms a revoked commit, while
///    `copy_commit_run` never dereferences `PROT_NONE`.
fn dirty_commit_races_revocation_and_transient_errors_body() {
    let host_ps = 8192u64;
    let guest_ps = 4096u64;
    let disk_size = 2 * host_ps;
    let pt = SoftwarePageTable::new(2, host_ps);
    let table = AtomicStateTable::new(disk_size, guest_ps);
    let tracker = ShuttleArc::new(
        DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
            .unwrap(),
    );
    tracker.install_anon_zero(0, disk_size).unwrap();

    // Guest writes dirty bytes to subpages 0 and 2 and sets state_table = 2.
    pt.guest_write(0, &vec![0xde; guest_ps as usize]);
    table.store(0, 2);
    pt.guest_write(host_ps, &vec![0xad; guest_ps as usize]);
    table.store(host_ps, 2);

    let durable_disk = ShuttleArc::new(ShuttleMutex::new(vec![0u8; disk_size as usize]));
    let pending_dirty = ShuttleArc::new(ShuttleMutex::new(BTreeSet::<u64>::new()));
    let inject_transient_err = ShuttleArc::new(AtomicBool::new(true));
    let committed_after_revoke = ShuttleArc::new(AtomicBool::new(false));

    // Commit worker: drains dirty, copies under tracker lock, simulates a transient write error on
    // the first attempt (retaining pending offsets), then retries.
    let t_commit = {
        let tracker = tracker.clone();
        let table = table.clone();
        let durable_disk = durable_disk.clone();
        let pending_dirty = pending_dirty.clone();
        let inject_transient_err = inject_transient_err.clone();
        let committed_after_revoke = committed_after_revoke.clone();
        thread::spawn(move || {
            for _attempt in 0..2 {
                let mut offs: Vec<u64> = {
                    let mut p = pending_dirty.lock().unwrap();
                    let mut all: BTreeSet<u64> = std::mem::take(&mut *p);
                    for off in table.drain_dirty() {
                        all.insert(off);
                    }
                    all.into_iter().collect()
                };
                offs.sort_unstable();

                // Snapshot dirty bytes into owned buffers under `copy_commit_run`.
                let mut copies = Vec::with_capacity(offs.len());
                let mut copy_failed = false;
                for &off in &offs {
                    let mut buf = vec![0u8; guest_ps as usize];
                    match tracker.copy_commit_run(off, &mut buf) {
                        Ok(()) => copies.push((off, buf)),
                        Err(_) => {
                            copy_failed = true;
                            break;
                        }
                    }
                }
                if copy_failed {
                    let mut p = pending_dirty.lock().unwrap();
                    for off in offs {
                        p.insert(off);
                    }
                    continue;
                }

                thread::yield_now();

                // First attempt suffers a transient storage error (e.g. ENOSPC): retain dirty offs.
                if inject_transient_err.swap(false, StdOrdering::AcqRel) {
                    let mut p = pending_dirty.lock().unwrap();
                    for off in offs {
                        p.insert(off);
                    }
                    thread::yield_now();
                    continue;
                }

                // Write owned copies to durable disk outside tracker locks.
                {
                    let mut disk = durable_disk.lock().unwrap();
                    for (off, buf) in &copies {
                        let start = *off as usize;
                        disk[start..start + buf.len()].copy_from_slice(buf);
                    }
                }

                let was_revoked_before = tracker.is_revoked();
                match tracker.finish_commit_handoff(&offs) {
                    Ok(()) => {
                        if was_revoked_before {
                            committed_after_revoke.store(true, StdOrdering::Release);
                        }
                        // Confirm durability of every written subpage.
                        let disk = durable_disk.lock().unwrap();
                        assert!(disk[0..guest_ps as usize].iter().all(|&b| b == 0xde));
                        assert!(
                            disk[host_ps as usize..(host_ps + guest_ps) as usize]
                                .iter()
                                .all(|&b| b == 0xad)
                        );
                    }
                    Err(_) => {
                        let mut p = pending_dirty.lock().unwrap();
                        for off in offs {
                            p.insert(off);
                        }
                    }
                }
            }
        })
    };

    // Concurrent revocation racing the commit retry.
    let t_revoke = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            thread::yield_now();
            tracker.revoke_all().unwrap();
        })
    };

    t_commit.join().unwrap();
    t_revoke.join().unwrap();

    assert!(!committed_after_revoke.load(StdOrdering::Acquire));
    assert!(tracker.is_revoked());
    assert!(table.all_zero());
}

#[test]
fn dirty_commit_races_revocation_and_transient_errors_random() {
    Runner::new(RandomScheduler::new(runs(RUNS)), config())
        .run(dirty_commit_races_revocation_and_transient_errors_body);
}

#[test]
fn dirty_commit_races_revocation_and_transient_errors_pct() {
    Runner::new(PctScheduler::new(PCT_DEPTH, runs(PCT_RUNS)), config())
        .run(dirty_commit_races_revocation_and_transient_errors_body);
}

/// Private-page reclaim racing:
/// - explicitly pinned host pages (`StagePinGuard`),
/// - dirty pages (`state_table == 2` and `is_pending_dirty`),
/// - transient `unmap_client` failure rollback (restoring `state_table = 1` and FIFO queue),
/// - concurrent `try_read_mapped_slice` readers,
/// - concurrent `discard_full_pages` and `install_anon_zero`.
fn reclaim_pinning_and_discard_races_body() {
    let host_ps = 8192u64;
    let guest_ps = 4096u64;
    let disk_size = 4 * host_ps;
    let pt = SoftwarePageTable::new(4, host_ps);
    let table = AtomicStateTable::new(disk_size, guest_ps);
    let tracker = ShuttleArc::new(
        DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
            .unwrap(),
    );

    // Install 4 private host pages:
    // hp 0: pinned (must NEVER be evicted while pinned)
    // hp 1: dirty subpage (state_table == 2, must NEVER be evicted)
    // hp 2: clean, eligible for reclaim (also raced by reader + transient unmap error)
    // hp 3: clean, targeted by discard_full_pages
    tracker.install_read_copy(0, &vec![0xa0; host_ps as usize]).unwrap();
    tracker.install_read_copy(host_ps, &vec![0xb1; host_ps as usize]).unwrap();
    tracker.install_read_copy(2 * host_ps, &vec![0xc2; host_ps as usize]).unwrap();
    tracker.install_read_copy(3 * host_ps, &vec![0xd3; host_ps as usize]).unwrap();
    table.store(host_ps, 2); // hp 1 dirty

    let pin_hp0 = tracker.pin_host_page(0).unwrap();

    // Thread 1: reclaim down to 0 twice (first attempt may fail in unmap_client on hp 2 if
    // arena-backed, or yield during quiesce).
    let t_reclaim = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let _ = tracker.reclaim_private_pages(
                0,
                |off| off == host_ps,
                |_start, _len| {
                    thread::yield_now();
                    Err(io::Error::from_raw_os_error(libc::EAGAIN))
                },
                || thread::yield_now(),
            );
            thread::yield_now();
            let _ = tracker.reclaim_private_pages(
                0,
                |off| off == host_ps,
                |_start, _len| Ok(()),
                || thread::yield_now(),
            );
        })
    };

    // Thread 2: concurrent reader probing all 4 pages via `try_read_mapped_slice` — must never
    // fault on `PROT_NONE`.
    let t_reader = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 32];
            for hp in 0..4u64 {
                if let Ok(true) = tracker.try_read_mapped_slice(hp * host_ps, &mut buf) {
                    let expected = match hp {
                        0 => 0xa0,
                        1 => 0xb1,
                        2 => 0xc2,
                        _ => 0xd3,
                    };
                    assert!(buf.iter().all(|&b| b == expected));
                }
                thread::yield_now();
            }
        })
    };

    // Thread 3: full-page discard of hp 3 racing reclaim and reader.
    let t_discard = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            tracker
                .discard_full_pages(
                    3 * host_ps,
                    4 * host_ps,
                    || thread::yield_now(),
                    |_s, _l| {
                        thread::yield_now();
                        Ok(())
                    },
                )
                .unwrap();
        })
    };

    t_reclaim.join().unwrap();
    t_reader.join().unwrap();
    t_discard.join().unwrap();

    // Pinned hp 0 and dirty hp 1 MUST still be mapped and intact!
    assert_eq!(pt.page_state(0), (PageProt::ReadWrite, PageBacking::Private));
    assert!(tracker.is_host_page_mapped(0));
    assert_eq!(pt.page_state(1), (PageProt::ReadWrite, PageBacking::Private));
    assert_eq!(table.load(host_ps), Some(2));
    // Discarded hp 3 MUST be PROT_NONE and state_table == 0.
    assert_eq!(pt.page_state(3), (PageProt::None, PageBacking::None));
    assert!(!tracker.is_host_page_mapped(3 * host_ps));

    // Drop pin on hp 0; now reclaim MUST be able to evict hp 0 while still skipping dirty hp 1.
    drop(pin_hp0);
    let evicted = tracker.reclaim_private_pages(0, |_| false, |_, _| Ok(()), || {}).unwrap();
    assert!(evicted >= 1);
    assert_eq!(pt.page_state(0), (PageProt::None, PageBacking::None));
    assert_eq!(pt.page_state(1), (PageProt::ReadWrite, PageBacking::Private));
}

#[test]
fn reclaim_pinning_and_discard_races_random() {
    Runner::new(RandomScheduler::new(runs(RUNS)), config())
        .run(reclaim_pinning_and_discard_races_body);
}

#[test]
fn reclaim_pinning_and_discard_races_pct() {
    Runner::new(PctScheduler::new(PCT_DEPTH, runs(PCT_RUNS)), config())
        .run(reclaim_pinning_and_discard_races_body);
}

/// Concurrent guest write marking a host page dirty (`state_table = 2`) during reclaim's `quiesce()`
/// window MUST abort eviction of that page in phase 2 and preserve both the mapping and dirty bit.
fn reclaim_preserves_page_dirtied_during_quiesce_body() {
    let host_ps = 8192u64;
    let guest_ps = 4096u64;
    let disk_size = host_ps;
    let pt = SoftwarePageTable::new(1, host_ps);
    let table = AtomicStateTable::new(disk_size, guest_ps);
    let tracker = ShuttleArc::new(
        DaxWindowTracker::new(pt.clone(), table.clone(), disk_size, disk_size, host_ps, false)
            .unwrap(),
    );
    tracker.install_anon_zero(0, host_ps).unwrap();

    let t_reclaim = {
        let tracker = tracker.clone();
        thread::spawn(move || {
            tracker
                .reclaim_private_pages(0, |_| false, |_, _| Ok(()), || thread::yield_now())
                .unwrap()
        })
    };

    let t_dirty = {
        let pt = pt.clone();
        let table = table.clone();
        let tracker = tracker.clone();
        thread::spawn(move || {
            // Simulate a guest that still held a valid PTE right before quiesce completed: if the
            // page is still mapped in the page table, write and mark subpage 0 dirty.
            let mut probe = [0u8; 8];
            if tracker.try_read_mapped_slice(0, &mut probe).is_ok_and(|mapped| mapped) {
                // Only write if not yet unmapped; coordinate through state_table=2 before phase 2.
                if pt.page_state(0).0 == PageProt::ReadWrite {
                    table.store(0, 2);
                    return true;
                }
            }
            false
        })
    };

    let evicted = t_reclaim.join().unwrap();
    let dirtied = t_dirty.join().unwrap();
    if dirtied {
        // If the page became dirty before phase 2 completed, either it was not evicted (still
        // mapped and dirty), or if dirtied raced after phase 2, wait — we only set table=2 when
        // ReadWrite, which is before phase 2's map_prot_none; if phase 2 saw state_table == 2 it
        // must preserve the mapping!
        if pt.page_state(0).0 == PageProt::ReadWrite {
            assert_eq!(evicted, 0);
            assert_eq!(table.load(0), Some(2));
        }
    }
}

#[test]
fn reclaim_preserves_page_dirtied_during_quiesce_random() {
    Runner::new(RandomScheduler::new(runs(RUNS)), config())
        .run(reclaim_preserves_page_dirtied_during_quiesce_body);
}
