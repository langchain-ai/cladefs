// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's drain, what SIGTERM has it do before it exits (TASK-141.4): its cells
//! closed, so durable, and their commits uploaded, as a host upgrading its daemon needs before it
//! starts the new one (backlog doc-11, `docs/operating.md`). Before, SIGTERM had the health
//! service say NOT_SERVING and the daemon exit, its cells as a crash leaves them: their last
//! ordered commits not durable, and none of what was durable since the last upload uploaded.
//!
//! [`drain`] does, in order:
//!
//! 1. The health service says NOT_SERVING ([`super::stop_serving`]), within [`REPORTING`]: past
//!    it, its reporter gone, the drain goes on, and fails (board 8503).
//! 2. The daemon drains: its mounted disks' reads fail (`super::mounted`, board 15893), so that
//!    nothing they wait for holds an unmount in flight; its VM sockets take no more connections,
//!    the daemon's own and every tenant's, their listeners shut down; the control API refuses
//!    calls (`UNAVAILABLE`); its buckets hear it stops, so that a wait on another host's take
//!    gives up (`bucket_cell::Bucket::stopping`, board 18482); its FUSE disk files' images are committed and let go of, their
//!    requests failing from then on, their mount detached, lazily if something has it open
//!    (`crate::fuse`, board 16153); and every VM process's connection is closed, its VM told its daemon went, as at any daemon's
//!    exit (`CladefsdLost`), its requests received served, its commits made durable and uploaded,
//!    the open segment's too, which a cell closed leaves for the next to open it, and its cell
//!    closed, as a connection whose VM process goes closes it.
//! 3. It waits for the connections to be gone and the control API's calls in flight to be done
//!    ([`Work`]); detaches its mounted disks (`super::mounted`, board 15893), letting go of those
//!    whose detach fails but for a moment; closes the versions it keeps open for forks; and waits
//!    for every cell's uploader
//!    to have uploaded what its cell made durable, and stopped, as each does as its cell closes
//!    ([`crate::bucket::uploaders`]).
//!
//! All of it within a bound, `CLADEFSD_DRAIN` seconds ([`bound`]): past it, what is left is
//! logged, and the daemon exits anyway, failing; its cells' commits that weren't durable are
//! lost, as at a crash, and those durable that weren't uploaded are uploaded by the next daemon to
//! open their cells. cladefs: the daemon's last spans, if it exports them, are exported in what is
//! left of the bound once the drain is done, or not at all (`super::otel::shutdown`, board 8569):
//! a collector that never answers holds its exit no longer.

use crate::Daemon;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Whether `daemon` drains.
pub(super) fn draining(daemon: &Daemon) -> bool {
    *daemon.draining.borrow()
}

/// Returns once `daemon` drains: at once if it does.
pub(super) async fn started(daemon: &Daemon) {
    let mut draining = daemon.draining.subscribe();
    // The sender lives as long as `daemon`.
    let _ = draining.wait_for(|draining| *draining).await;
}

/// Returns once `daemon` is ready to disconnect established VM storage connections (after active
/// remote exports have flushed and committed cleanly; review 575 #3683).
pub(super) async fn closing_connections(daemon: &Daemon) {
    let mut closing = daemon.closing_connections.subscribe();
    // The sender lives as long as `daemon`.
    let _ = closing.wait_for(|closing| *closing).await;
}

/// How long a drain takes at most when `[daemon].drain_secs` is unset: long enough for a few
/// cells' last uploads, short of an orchestrator's patience before it kills.
pub const DEFAULT_BOUND: Duration = Duration::from_secs(60);

/// How long a drain takes at most from TOML `[daemon].drain_secs`, or [`DEFAULT_BOUND`].
pub fn bound_from(drain_secs: Option<u64>) -> Duration {
    drain_secs.map_or(DEFAULT_BOUND, Duration::from_secs)
}

/// cladefs: how long a drain waits at most, of its bound, for the health service to report
/// NOT_SERVING ([`super::stop_serving`]): in the process, it takes a moment; past this, its
/// reporter is gone, which would report it never, and the drain goes on without, so as to close
/// the cells all the same, failing (board 8503, hotbed question 447). Before, it waited for ever,
/// outside its bound, the daemon neither drained nor exited.
pub const REPORTING: Duration = Duration::from_secs(1);

/// What a drain left, past its bound: nothing of it if it drained.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// cladefs: whether the health service was left saying SERVING, not having reported
    /// NOT_SERVING within [`REPORTING`] (board 8503).
    pub health: bool,
    /// VM socket, HTTP, and control listeners still shutting down.
    pub accepting: usize,
    /// VM processes' connections not yet gone, their cells open.
    pub connections: usize,
    /// cladefs: cells open in the daemon's process not yet let go of by their holders (board 13909).
    pub embedded: usize,
    /// The control API's calls in flight.
    pub calls: usize,
    /// Peer gRPC calls in flight (board 5380).
    pub peers: usize,
    /// Detached cell teardown, version-directory discard, or closed-cell sync tasks still running.
    pub cleanup: usize,
    /// cladefs: disks mounted still, or being mounted or unmounted (board 15893).
    pub mounted: usize,
    /// cladefs: mounted disks let go of undetached, their detach failing, their kernel's devices
    /// left (hotbed review 507 #3204).
    pub undetached: usize,
    /// cladefs: remote filesystem exports (`Serve9p`, board 16073) still active or failed to stop.
    pub exports: usize,
    /// cladefs: FUSE disk files whose images failed to commit as the drain closed them, or were
    /// still open past its bound (board 16153).
    pub fuse: usize,
    /// Cells whose uploaders have not stopped: open, or closing, uploading still.
    pub uploaders: usize,
    /// Unborn cells whose background bucket head creation has not settled (High #13).
    pub pending_makings: usize,
    /// Whether a final local durability barrier (`flush`/`close`) failed during `DrainMode::Wal`
    /// shutdown (High #12).
    pub wal_drain_failed: bool,
    /// cladefs: whether the CAS's flush failed: blobs given it, or action results kept, not all in
    /// the bucket (board 15894, review 509 finding 3219).
    pub cas: bool,
}

impl std::fmt::Display for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            health,
            accepting,
            connections,
            embedded,
            calls,
            peers,
            cleanup,
            mounted,
            undetached,
            exports,
            fuse,
            uploaders,
            pending_makings,
            wal_drain_failed,
            cas,
        } = self;
        write!(
            f,
            "{connections} VM processes' connections, {embedded} embedded cells, {calls} control \
             calls and {uploaders} cells' uploaders left"
        )?;
        if *pending_makings > 0 {
            write!(f, ", and {pending_makings} pending cell head makings")?;
        }
        if *wal_drain_failed {
            write!(f, ", and WAL-drain local durability barrier failed")?;
        }
        if *peers > 0 {
            write!(f, ", and {peers} peer RPCs")?;
        }
        if *accepting > 0 {
            write!(f, ", and {accepting} listeners")?;
        }
        if *cleanup > 0 {
            write!(f, ", and {cleanup} detached cell cleanups")?;
        }
        if *mounted > 0 {
            write!(f, ", and {mounted} mounted disks")?;
        }
        if *undetached > 0 {
            write!(f, ", and {undetached} mounted disks let go of undetached")?;
        }
        if *exports > 0 {
            write!(f, ", and {exports} remote exports")?;
        }
        if *fuse > 0 {
            write!(f, ", and {fuse} FUSE disk files not committed")?;
        }
        if *cas {
            write!(f, ", and the CAS's blobs or action results not all in the bucket")?;
        }
        match health {
            true => write!(f, "; the health service never reported NOT_SERVING"),
            false => Ok(()),
        }
    }
}

/// Drains `daemon`, as the module says, within `within`: `Err` with what is left past it, or
/// if the health service never said it stopped serving.
/// cladefs: a future, awaited where the daemon is told to drain, its signal's thread blocking on it
/// there, its outermost entry (doc-24 step 12).
pub async fn drain_daemon(daemon: &Arc<Daemon>, within: Duration) -> Result<(), Left> {
    let began = tokio::time::Instant::now();
    let reported = tokio::time::timeout(REPORTING.min(within), daemon.stop_serving()).await;
    let health = reported.is_err();
    if health {
        log::error!(
            "cladefsd: draining: the health service reported NOT_SERVING not within \
             {REPORTING:?}: draining all the same"
        );
    }
    let wal_drain = daemon.drain_mode() == cladefs_config::DrainMode::Wal && daemon.has_wal();
    if wal_drain {
        daemon.host.local().set_wal_drain(true);
    }
    daemon.draining.send_replace(true);
    // cladefs: its buckets told it stops, so that what waits through them on another host's
    // progress, as a fork's read of a parent another host is taking (whose taker may have crashed,
    // its take never to end), gives up now with the answer its waits give once spent, rather than
    // holding the calls and connections waited for below for their length (board 18482).
    cladefs_core::host_cell::stop_buckets_on(&daemon.host);
    daemon.wal_drainers.cancel_all();
    // cladefs: before waiting for anything, as what a mounted disk's reads wait for may hold an
    // unmount in flight (hotbed review 516 #3307).
    crate::mounted::stop_reads(daemon);
    // cladefs: stop remote exports before disconnecting established VM storage connections so
    // `unkernel` workers flush and commit their XFS disks cleanly over their cell-scoped VM
    // sockets (board 16073, review 575 #3683).
    let exports_failed = tokio::time::timeout(
        within.saturating_sub(began.elapsed()),
        crate::export::stop_all(daemon),
    )
    .await
    // Count outstanding work in the drain failure on timeout.
    .unwrap_or_else(|_| crate::export::count(daemon));
    // cladefs: its FUSE disk files' images committed and let go of, their cells closing, before
    // the embedded cells they are are waited for (board 16153).
    #[cfg(not(madsim))]
    let fuse_failed =
        tokio::time::timeout(within.saturating_sub(began.elapsed()), crate::fuse::stop(daemon))
            .await
            // Count outstanding work in the drain failure on timeout.
            .unwrap_or_else(|_| crate::fuse::open_count(daemon).max(1));
    #[cfg(madsim)]
    let fuse_failed = 0;
    daemon.closing_connections.send_replace(true);
    daemon.host.hydrator().forget(|_| true);
    crate::server::stop_accepting(daemon);
    let mut cas_failed = false;
    let mut makings_timed_out = false;
    let drained = async {
        tokio::time::timeout(within.saturating_sub(began.elapsed()), async {
            daemon.accepting_work.done().await;
            daemon.connections_work.done().await;
            daemon.embedded_work.done().await;
            daemon.calls_work.done().await;
            daemon.peers_work.done().await;
            daemon.peer_transport.done().await;
            // cladefs: every blob its CAS was given in the bucket, and every action result whose
            // outputs are (board 15894): no call puts more now.
            // Its failure the drain's, the rest drained all the same (review 509 finding 3219).
            if let Some(cas) = crate::cas::on(daemon) {
                cas_failed = cas.drain().await.is_err();
            }
            crate::promote::stop_all(daemon).await;
            // cladefs: before the versions kept open, which mounted disks pin (board 15893).
            let undetached = crate::mounted::unmount_all(daemon).await;
            crate::cells::close_all_kept(daemon).await;
            // cladefs: the cells made here, their heads made in the background (board 16305): a
            // cell told made at the Ordered level is lost with its host alone, not a drain. Before
            // the cleanup work: a making settling with its cell's commits left not uploaded queues
            // their upload there, counted before its making is (hotbed review 701 #4347).
            // Even in `DrainMode::Wal` (board 17273), unborn cells whose bucket head has never
            // landed live only in memory, so we must NOT silently abandon them and report clean
            // success (High #13): await `makings_settled` (0ms when no unborn cells exist) within
            // the drain timeout and surface any remaining pending makings in `Left`.
            if wal_drain {
                if daemon.host.local().pending_makings() > 0 {
                    let wait = Duration::from_secs(2).min(within.saturating_sub(began.elapsed()));
                    if tokio::time::timeout(wait, daemon.host.local().makings_settled())
                        .await
                        .is_err()
                    {
                        log::warn!(
                            "cladefsd: WAL drain timed out waiting for {} pending cell head \
                             making(s)",
                            daemon.host.local().pending_makings()
                        );
                        makings_timed_out = true;
                    }
                }
            } else {
                daemon.host.local().makings_settled().await;
            }
            daemon.cleanup_work.done().await;
            let mut uploaders = cladefs_core::bucket::uploaders_on(&daemon.host);
            let uploaded = uploaders.wait_for(|uploading| *uploading == 0).await.is_ok();
            let wal_drain_failed = daemon.host.local().wal_drain_failure().is_some();
            let pending_makings = daemon.host.local().pending_makings();
            // Never release durable volume locks unless makings settled BEFORE the cleanup and
            // uploader barriers, uploaders reached zero, no durability error was recorded, and no
            // makings remain pending (H4).
            if !makings_timed_out && uploaded && !wal_drain_failed && pending_makings == 0 {
                let mut total_cells = 0usize;
                let mut total_bytes = 0u64;
                if wal_drain && let Some(pool) = daemon.disk_pool() {
                    let dirs: Vec<std::path::PathBuf> =
                        pool.disks().iter().map(|d| d.cells_dir.clone()).collect();
                    let mut cells = 0usize;
                    let mut bytes = 0u64;
                    for dir in dirs {
                        let (dc, db) =
                            local_cell::wal_volume::unuploaded_volume_summary(&dir).await;
                        cells += dc;
                        bytes = bytes.saturating_add(db);
                    }
                    total_cells = cells;
                    total_bytes = bytes;
                }
                for entry in daemon.wals() {
                    entry.wal.shutdown().await;
                }
                drop(std::mem::take(&mut *daemon.legacy_rings.lock().unwrap()));
                // Every uploader stopped: an `Fsync::Ordered` cell's having uploaded what it
                // committed, what is left not uploaded is `Fsync::Wal` cells', fenced by their
                // heads' `Record::wal` (board 17370).
                if wal_drain {
                    log::info!(
                        "cladefsd: WAL drain preserved {total_cells} Fsync::Wal cell(s) \
                         ({total_bytes} local bytes) and released {} durable volume lock(s)",
                        daemon.wals().len(),
                    );
                }
            }
            // Stop the published control API listener and wait for its socket + flock to release
            // once all control RPCs and uploaders have drained (board 16769).
            daemon.control_shutdown.send_replace(true);
            daemon.control_listener_work.done().await;
            (uploaded, undetached, pending_makings, wal_drain_failed)
        })
        .await
    };
    let drained = drained.await;
    // Always signal control listener shutdown even when the timed drain expired early so a
    // lingering control server releases its Unix socket and `.lock` flock (review 928 #5387).
    daemon.control_shutdown.send_replace(true);
    let exports_left = exports_failed.max(crate::export::count(daemon));
    let pending_makings = daemon.host.local().pending_makings();
    let wal_drain_failed = daemon.host.local().wal_drain_failure().is_some();
    match drained {
        Ok((true, 0, 0, false))
            if !health
                && !cas_failed
                && !makings_timed_out
                && exports_left == 0
                && fuse_failed == 0
                && pending_makings == 0
                && !wal_drain_failed =>
        {
            Ok(())
        }
        _ => Err(Left {
            health,
            accepting: daemon.accepting_work.count() + daemon.control_listener_work.count(),
            connections: daemon.connections_work.count(),
            embedded: daemon.embedded_work.count(),
            calls: daemon.calls_work.count(),
            // Report active in-flight peer RPC handlers when any remain, or lingering peer
            // transport / connection descriptors once all handlers have finished (review 559
            // #3598).
            peers: match daemon.peers_work.count() {
                0 => daemon.peer_transport.count(),
                active => active,
            },
            cleanup: daemon.cleanup_work.count(),
            mounted: crate::mounted::count(daemon),
            undetached: drained.as_ref().map_or(0, |(_, undetached, _, _)| *undetached),
            exports: exports_left,
            fuse: fuse_failed,
            uploaders: *cladefs_core::bucket::uploaders_on(&daemon.host).borrow(),
            pending_makings: if makings_timed_out {
                pending_makings.max(1)
            } else {
                pending_makings
            },
            wal_drain_failed,
            cas: cas_failed,
        }),
    }
}

/// Drains the process's default daemon within `within`.
#[cfg(not(madsim))]
pub async fn drain(within: Duration) -> Result<(), Left> {
    drain_daemon(Daemon::process(), within).await
}

/// cladefs: work of a kind that a drain waits for, counted as it begins and ends ([`Work::begin`]):
/// VM processes' connections, the control API's calls. Owned by [`Daemon`], so each daemon counts
/// its own (board 5806).
pub(super) struct Work(Arc<watch::Sender<usize>>);

impl Work {
    pub fn new() -> Self {
        Self(Arc::new(watch::channel(0).0))
    }

    /// Begins work of the kind on `daemon`, until what it returns is dropped; or none, `None`,
    /// once `daemon` drains: counted first, and given up if then the daemon drains, so that a
    /// drain that finds none counted finds none begun after, whatever their order.
    pub fn begin(&self, daemon: &Daemon) -> Option<Doing> {
        self.begin_with(daemon, ()).map(|(doing, ())| doing)
    }

    /// Like [`Work::begin`], taking ownership of `resource` so that if `daemon` is already
    /// draining, `resource` is dropped (e.g. closing a pre-bound `UnixListener`) before `Doing`
    /// releases its count and wakes `drain_daemon` (review 364 #2144).
    pub fn begin_with<T>(&self, daemon: &Daemon, resource: T) -> Option<(Doing, T)> {
        let doing = self.track();
        // Schedule shutdown between counting a request and observing the drain latch.
        #[cfg(all(test, feature = "shuttle"))]
        shuttle::thread::yield_now();
        if draining(daemon) {
            drop(resource);
            drop(doing);
            return None;
        }
        Some((doing, resource))
    }

    /// Tracks background teardown/cleanup work that must still be awaited by drain even if
    /// initiated after draining has begun (board 14867, hotbed review 264 #1447).
    pub fn track(&self) -> Doing {
        self.0.send_modify(|count| *count += 1);
        Doing(Arc::clone(&self.0))
    }

    /// How much of it is under way.
    pub fn count(&self) -> usize {
        *self.0.borrow()
    }

    /// Returns once none of it is under way.
    pub(super) async fn done(&self) {
        let mut count = self.0.subscribe();
        // The sender lives while `Work` does.
        let _ = count.wait_for(|count| *count == 0).await;
    }
}

/// Work under way ([`Work::begin`]), until dropped: of the count it began in, wherever it is
/// dropped.
pub(super) struct Doing(Arc<watch::Sender<usize>>);

impl Drop for Doing {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use shuttle::thread;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn drain_waits_for_admitted_calls_and_their_cleanup() {
        // The full shutdown future needs the same stack as the cell and DAX schedules.
        let mut config = shuttle::Config::new();
        config.stack_size = 4 << 20;
        shuttle::Runner::new(shuttle::scheduler::RandomScheduler::new(100), config).run(|| {
            let daemon = Daemon::new();
            let finished = Arc::new(AtomicBool::new(false));
            let caller = {
                let daemon = daemon.clone();
                let finished = finished.clone();
                thread::spawn(move || {
                    if let Some(call) = daemon.calls_work.begin(&daemon) {
                        thread::yield_now();
                        let cleanup = daemon.cleanup_work.track();
                        drop(call);
                        thread::yield_now();
                        assert!(!finished.load(Ordering::Acquire));
                        drop(cleanup);
                    }
                })
            };
            thread::yield_now();
            // Even an unmounted daemon spawns a Tokio task to stop FUSE. Let Tokio run
            // those tasks. Once drain starts waiting for connections and calls, give the
            // scheduled caller a turn on every pending poll until it releases its work.
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
            let mut drain = Box::pin(drain_daemon(&daemon, Duration::from_secs(30)));
            runtime
                .block_on(std::future::poll_fn(|cx| {
                    let result = drain.as_mut().poll(cx);
                    if result.is_pending()
                        && *daemon.closing_connections.borrow()
                        && (daemon.calls_work.count() > 0 || daemon.cleanup_work.count() > 0)
                    {
                        thread::yield_now();
                        cx.waker().wake_by_ref();
                    }
                    result
                }))
                .unwrap();
            finished.store(true, Ordering::Release);
            assert!(daemon.calls_work.begin(&daemon).is_none());
            caller.join().unwrap();
            assert_eq!(daemon.calls_work.count(), 0);
            assert_eq!(daemon.cleanup_work.count(), 0);
        });
    }
}
