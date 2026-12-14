// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coordination between background POSIX WAL recovery draining, foreground cell opens, and
//! `SIGTERM` daemon drain (board 17273).
//!
//! Each active background drainer attempt registers a [`DrainGuard`] for its `CellId`.
//! - A foreground opener calls [`WalDrainerCoord::yield_for_foreground`] before acquiring a table
//!   hold or disk reservation: if a background drainer is active for that cell, the attempt is
//!   marked cancelled, any registered `cut_short` callback is invoked outside the lock, and the
//!   foreground opener waits until the [`DrainGuard`] drops (releasing its hold, reservation, and
//!   staging directory).
//! - [`WalDrainerCoord::cancel_all`] marks the coordinator draining and cancels every active
//!   attempt so `SIGTERM` shutdown never waits on background cold uploads.

use crate::cell_table::Wanted;
use bucket_cell::layout::CellId;
use event_listener::Event;
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(feature = "shuttle")]
use shuttle::sync::Mutex;
#[cfg(not(feature = "shuttle"))]
use std::sync::Mutex;

#[derive(Default)]
struct State {
    draining: bool,
    active: HashMap<CellId, Arc<ActiveAttempt>>,
}

struct ActiveAttempt {
    generation: u64,
    cancelled: Mutex<AttemptCancel>,
    cancel_event: Event,
    done_event: Event,
}

struct AttemptCancel {
    cancelled: bool,
    cut_short: Option<Wanted>,
}

/// Per-daemon coordinator for background POSIX WAL recovery draining (board 17273).
#[derive(Clone, Default)]
pub struct WalDrainerCoord {
    inner: Arc<CoordInner>,
}

#[derive(Default)]
struct CoordInner {
    next_gen: Mutex<u64>,
    state: Mutex<State>,
}

impl WalDrainerCoord {
    /// Creates a new empty coordinator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a background drainer attempt for `cell`.
    ///
    /// Returns `None` if `cancel_all` has already been called (daemon draining) or another
    /// drainer attempt is already active for `cell`.
    pub fn begin(&self, cell: CellId) -> Option<DrainGuard> {
        let generation = {
            let mut next = self.inner.next_gen.lock().unwrap();
            *next = next.wrapping_add(1);
            *next
        };
        let mut state = self.inner.state.lock().unwrap();
        if state.draining || state.active.contains_key(&cell) {
            return None;
        }
        let attempt = Arc::new(ActiveAttempt {
            generation,
            cancelled: Mutex::new(AttemptCancel { cancelled: false, cut_short: None }),
            cancel_event: Event::new(),
            done_event: Event::new(),
        });
        state.active.insert(cell, Arc::clone(&attempt));
        Some(DrainGuard { inner: Arc::clone(&self.inner), cell, attempt })
    }

    /// Cancels any active background drainer attempt for `cell`, invokes its `cut_short` callback
    /// if installed, and awaits until its [`DrainGuard`] drops (releasing holds/reservations).
    ///
    /// Fast-path returns immediately with zero awaits when no background drainer holds `cell`.
    pub async fn yield_for_foreground(&self, cell: CellId) {
        loop {
            let Some(attempt) = ({
                let state = self.inner.state.lock().unwrap();
                state.active.get(&cell).cloned()
            }) else {
                return;
            };
            let done_listener = attempt.done_event.listen();
            // Re-check map membership AFTER registering `done_listener` so we cannot miss a
            // concurrent `DrainGuard::drop` notification.
            let still_same = {
                let state = self.inner.state.lock().unwrap();
                state.active.get(&cell).is_some_and(|cur| Arc::ptr_eq(cur, &attempt))
            };
            if !still_same {
                continue;
            }
            let cut = {
                let mut cancel = attempt.cancelled.lock().unwrap();
                cancel.cancelled = true;
                cancel.cut_short.take()
            };
            attempt.cancel_event.notify(usize::MAX);
            if let Some(cut) = cut {
                cut();
            }
            done_listener.await;
        }
    }

    /// Marks the coordinator as shutting down (`SIGTERM`), cancelling every active drainer attempt
    /// and preventing any new attempts from starting.
    pub fn cancel_all(&self) {
        let attempts: Vec<Arc<ActiveAttempt>> = {
            let mut state = self.inner.state.lock().unwrap();
            state.draining = true;
            state.active.values().cloned().collect()
        };
        for attempt in attempts {
            let cut = {
                let mut cancel = attempt.cancelled.lock().unwrap();
                cancel.cancelled = true;
                cancel.cut_short.take()
            };
            attempt.cancel_event.notify(usize::MAX);
            if let Some(cut) = cut {
                cut();
            }
        }
    }

    /// Returns whether `cell` currently has an active background drainer attempt.
    pub fn is_active(&self, cell: CellId) -> bool {
        self.inner.state.lock().unwrap().active.contains_key(&cell)
    }
}

/// RAII guard for one active background drainer attempt on a `CellId`.
///
/// Dropping this guard removes the attempt from [`WalDrainerCoord`] and wakes every foreground
/// opener awaiting [`WalDrainerCoord::yield_for_foreground`].
pub struct DrainGuard {
    inner: Arc<CoordInner>,
    cell: CellId,
    attempt: Arc<ActiveAttempt>,
}

impl DrainGuard {
    /// Returns whether a foreground opener or daemon shutdown has cancelled this attempt.
    pub fn is_cancelled(&self) -> bool {
        self.attempt.cancelled.lock().unwrap().cancelled
    }

    /// Resolves once a foreground opener or daemon shutdown cancels this attempt.
    pub async fn cancelled(&self) {
        loop {
            let listener = self.attempt.cancel_event.listen();
            if self.is_cancelled() {
                return;
            }
            listener.await;
        }
    }

    /// Installs `cut_short` for this drainer attempt's opened cell.
    ///
    /// If cancellation already occurred before `set_cut_short` ran, invokes `cut_short()`
    /// immediately (outside the lock) and returns `false`; otherwise stores it and returns `true`.
    pub fn set_cut_short(&self, cut_short: Wanted) -> bool {
        let immediate = {
            let mut cancel = self.attempt.cancelled.lock().unwrap();
            if cancel.cancelled {
                Some(cut_short)
            } else {
                cancel.cut_short = Some(cut_short);
                None
            }
        };
        if let Some(cut) = immediate {
            cut();
            return false;
        }
        true
    }
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        {
            let mut state = self.inner.state.lock().unwrap();
            if state
                .active
                .get(&self.cell)
                .is_some_and(|cur| cur.generation == self.attempt.generation)
            {
                state.active.remove(&self.cell);
            }
        }
        self.attempt.done_event.notify(usize::MAX);
    }
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use shuttle::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn yield_invokes_cut_short_and_releases_before_foreground_resumes() {
        shuttle::check_random(
            || {
                let coord = WalDrainerCoord::new();
                let cell = CellId { tenant: 0, id: 7 };
                let cut_calls = Arc::new(AtomicUsize::new(0));
                let released = Arc::new(AtomicUsize::new(0));
                // Register the drainer attempt before spawning foreground waiters so every
                // Shuttle schedule exercises real yield + cut_short + release-before-resume.
                let guard = coord.begin(cell).expect("initial begin succeeds");

                let cut_drain = Arc::clone(&cut_calls);
                let rel_drain = Arc::clone(&released);
                let drainer = shuttle::thread::spawn(move || {
                    let cut_cb = Arc::clone(&cut_drain);
                    let active = guard.set_cut_short(Arc::new(move || {
                        cut_cb.fetch_add(1, Ordering::SeqCst);
                    }));
                    if active {
                        shuttle::future::block_on(guard.cancelled());
                    }
                    // Simulate closing open_cell and dropping staging dir / reservation.
                    rel_drain.store(1, Ordering::SeqCst);
                    drop(guard);
                });

                let c_fg1 = coord.clone();
                let rel_fg1 = Arc::clone(&released);
                let fg1 = shuttle::thread::spawn(move || {
                    shuttle::future::block_on(c_fg1.yield_for_foreground(cell));
                    // Once yield returns, the active drainer MUST have released before foreground resumes.
                    assert_eq!(rel_fg1.load(Ordering::SeqCst), 1);
                    assert!(!c_fg1.is_active(cell));
                });

                let c_fg2 = coord.clone();
                let fg2 = shuttle::thread::spawn(move || {
                    shuttle::future::block_on(c_fg2.yield_for_foreground(cell));
                });

                // Always trigger cancellation after spawns so the drainer never waits forever when
                // both foreground threads raced ahead of `begin`.
                shuttle::thread::yield_now();
                coord.cancel_all();

                drainer.join().unwrap();
                fg1.join().unwrap();
                fg2.join().unwrap();
                assert!(!coord.is_active(cell));
                if released.load(Ordering::SeqCst) == 1 {
                    assert_eq!(cut_calls.load(Ordering::SeqCst), 1);
                }
            },
            1000,
        );
    }

    #[test]
    fn cancel_all_races_begin_and_set_cut_short_without_deadlock() {
        shuttle::check_random(
            || {
                let coord = WalDrainerCoord::new();
                let cell_a = CellId { tenant: 0, id: 1 };
                let cell_b = CellId { tenant: 0, id: 2 };
                let cuts = Arc::new(AtomicUsize::new(0));

                let mut handles = Vec::new();
                for cell in [cell_a, cell_b] {
                    let c = coord.clone();
                    let cuts = Arc::clone(&cuts);
                    handles.push(shuttle::thread::spawn(move || {
                        let Some(guard) = c.begin(cell) else {
                            return;
                        };
                        let cb_cuts = Arc::clone(&cuts);
                        let ok = guard.set_cut_short(Arc::new(move || {
                            cb_cuts.fetch_add(1, Ordering::SeqCst);
                        }));
                        if ok {
                            shuttle::future::block_on(guard.cancelled());
                        }
                        assert!(guard.is_cancelled());
                        drop(guard);
                    }));
                }

                let c_term = coord.clone();
                let term = shuttle::thread::spawn(move || {
                    c_term.cancel_all();
                });

                term.join().unwrap();
                for h in handles {
                    h.join().unwrap();
                }
                assert!(!coord.is_active(cell_a));
                assert!(!coord.is_active(cell_b));
                assert!(coord.begin(cell_a).is_none());
            },
            1000,
        );
    }
}
