// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shuttle concurrency tests for `memory_backend::handler` generation-fenced revocation
//! (`VqDiskFastPath` + `RevocationFence`).

use super::*;
use shuttle::sync::{Arc as ShuttleArc, Mutex as ShuttleMutex};
use shuttle::thread;
use std::sync::atomic::{AtomicBool, Ordering as StdOrdering};

/// Exercises the `CommitVqWorker` <-> `Vm` fast-path protocol under Shuttle:
///
/// - Worker captures `(stage_gen, disk_id)` under the fast-path lock, releases the lock to copy
///   dirty guest pages, then re-acquires the lock and validates via `validate_fast_commit`.
/// - Concurrent `Vm` thread pauses, updates `reclaim_protected`, unpauses, and terminally revokes
///   the queue.
///
/// Invariants verified across all Shuttle schedules:
/// 1. A fast-path commit validated after `revoke()` NEVER succeeds.
/// 2. A fast-path commit whose captured `stage_gen` was superseded by `pause`,
///    `set_reclaim_protected`, or `disable_fast` NEVER succeeds.
/// 3. Once revoked, `update_active` cannot resurrect `active`.
#[test]
fn vq_fast_path_commit_races_revoke_pause_and_reclaim_protect() {
    #[cfg(target_os = "linux")]
    let body = || {
        let flush = Arc::new(FlushShared::<()> {
            state: Mutex::new(FlushState::default()),
            condvar: Condvar::new(),
            bell: Arc::new(Bell::new().unwrap()),
            wake_pool: OnceLock::new(),
            vq_bells: Mutex::new(Vec::new()),
        });
        let mk_state = move || VqDiskState::<()> {
            disk_id: 42,
            blocks: (),
            region_base: 0,
            disk_size: 16 * 4096,
            lazy_ranges: Vec::new(),
            fast_allowed: true,
            vq_fast_commit_gen: Arc::new(AtomicU64::new(0)),
            vq_fast_bytes_since_rss_scan: Arc::new(AtomicU64::new(0)),
            flush: flush.clone(),
        };
        let fp = ShuttleArc::new(ShuttleMutex::new(VqDiskFastPath::<()> {
            fence: RevocationFence::new(),
            paused: false,
            reclaim_protected: Vec::new(),
            barrier_parked: false,
            bound_disk_id: Some(42),
            active: Some(mk_state()),
        }));
        let revoked_flag = ShuttleArc::new(AtomicBool::new(false));

        let t_worker = {
            let fp = fp.clone();
            let revoked_flag = revoked_flag.clone();
            // Shuttle concurrency test outside the simulation.
            thread::spawn(move || {
                for _ in 0..2 {
                    let captured = {
                        let g = fp.lock().unwrap();
                        if g.fence.is_revoked() || g.paused || g.barrier_parked {
                            None
                        } else {
                            g.active
                                .as_ref()
                                .filter(|s| s.fast_allowed)
                                .map(|s| (g.fence.stage_gen(), s.disk_id))
                        }
                    };
                    let Some((gen0, disk_id)) = captured else {
                        thread::yield_now();
                        continue;
                    };
                    // Simulate copying dirty guest pages outside the fast-path lock.
                    thread::yield_now();

                    let g = fp.lock().unwrap();
                    if g.validate_fast_commit(gen0, disk_id) {
                        assert!(
                            !revoked_flag.load(StdOrdering::Acquire),
                            "fast-path commit validated after terminal revoke"
                        );
                        assert!(!g.fence.is_revoked());
                        assert!(!g.paused);
                        assert!(!g.barrier_parked);
                        assert_eq!(g.fence.stage_gen(), gen0);
                    }
                }
            })
        };

        let t_vm_reclaim = {
            let fp = fp.clone();
            // Shuttle concurrency test outside the simulation.
            thread::spawn(move || {
                {
                    let mut g = fp.lock().unwrap();
                    g.set_reclaim_protected(Vec::from([0..4096]));
                }
                thread::yield_now();
                {
                    let mut g = fp.lock().unwrap();
                    g.pause();
                }
                thread::yield_now();
                {
                    let mut g = fp.lock().unwrap();
                    g.update_active(Some(mk_state()), true);
                }
            })
        };

        let t_vm_revoke = {
            let fp = fp.clone();
            let revoked_flag = revoked_flag.clone();
            // Shuttle concurrency test outside the simulation.
            thread::spawn(move || {
                thread::yield_now();
                let mut g = fp.lock().unwrap();
                g.revoke();
                revoked_flag.store(true, StdOrdering::Release);
            })
        };

        t_worker.join().unwrap();
        t_vm_reclaim.join().unwrap();
        t_vm_revoke.join().unwrap();

        let g = fp.lock().unwrap();
        assert!(g.fence.is_revoked());
        assert!(g.active.is_none());
    };

    #[cfg(not(target_os = "linux"))]
    let body = || {
        let fence = ShuttleArc::new(ShuttleMutex::new(RevocationFence::new()));
        let t1 = {
            let fence = fence.clone();
            // Shuttle concurrency test outside the simulation.
            thread::spawn(move || {
                let gen0 = fence.lock().unwrap().stage_gen();
                thread::yield_now();
                let g = fence.lock().unwrap();
                if g.matches_live(gen0) {
                    assert!(!g.is_revoked());
                }
            })
        };
        let t2 = {
            let fence = fence.clone();
            // Shuttle concurrency test outside the simulation.
            thread::spawn(move || {
                fence.lock().unwrap().bump();
                thread::yield_now();
                fence.lock().unwrap().revoke();
            })
        };
        t1.join().unwrap();
        t2.join().unwrap();
        assert!(fence.lock().unwrap().is_revoked());
    };

    shuttle::check_random(body, 200);
}
