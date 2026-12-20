// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Background flushes and pacing.

use super::*;

/// Outcome of one [`flush_behind`] turn (board 15249).
pub(super) enum FlushOutcome {
    /// Flush succeeded or nothing was pending; resume normal `FLUSH_EVERY` cadence.
    Ok,
    /// Transient OS error (`EMFILE`, `ENOSPC`, `EIO`, etc.) while the cell remains healthy
    /// (`!open_cell.is_halted()`): back off briefly and retry so background durability recovers
    /// once the transient condition clears.
    Transient,
    /// Cell is halted or flush panicked: stop the background flusher permanently.
    Stop,
}

/// Upper bound on [`flush_behind`] backoff after consecutive transient flush errors (board 15249).
pub(crate) const FLUSH_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_millis(250);

/// Grace window before periodic `flush_turn` flushes an open raw segment for a WAL-backed cell:
/// long enough that transient checkpoints or upload-lag waits never trigger redundant open-segment
/// `fdatasync`s while still catching genuinely un-WAL-synced `Ordered` commits.
pub(super) const WAL_BACKGROUND_FLUSH_GRACE: std::time::Duration =
    std::time::Duration::from_millis(500);

/// One turn of [`flush_behind`]: distinguishes transient flush errors on a still-healthy cell from
/// fatal/halted states or panics (board 15249).
pub(super) async fn flush_turn(daemon: &Daemon, open_cell: &OpenCell) -> FlushOutcome {
    if !open_cell.background_flush_pending(WAL_BACKGROUND_FLUSH_GRACE) {
        open_cell.flush_turned();
        return FlushOutcome::Ok;
    }
    let flushed = async {
        let _turn = daemon.flush_turns.acquire().await.expect("never closed");
        match open_cell.background_flush_pending(WAL_BACKGROUND_FLUSH_GRACE) {
            true => open_cell.flush().await,
            false => Ok(()),
        }
    };
    match futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(flushed)).await {
        Ok(Ok(())) => {
            open_cell.flush_turned();
            FlushOutcome::Ok
        }
        Ok(Err(err)) => {
            if open_cell.is_halted() || open_cell.is_failed() || open_cell.uploading().is_err() {
                log::error!("cladefsd: making a cell's commits durable (halted/failed): {err:?}");
                FlushOutcome::Stop
            } else {
                log::warn!("cladefsd: transient error making a cell's commits durable: {err:?}");
                FlushOutcome::Transient
            }
        }
        // Its panic went through the cell (board 1212).
        Err(_) => {
            open_cell.halt(|| "a panic making its commits durable".into());
            FlushOutcome::Stop
        }
    }
}

/// Wait strategy between turns of [`flush_behind_with`] (board 15980, review 559 #3599).
pub(crate) trait FlushWait {
    /// Waits `duration`, a turn's: whether to go on (`stopped` not told).
    fn wait(
        &mut self,
        duration: std::time::Duration,
        stopped: &mut tokio::sync::oneshot::Receiver<()>,
    ) -> impl std::future::Future<Output = bool> + Send;

    /// Sleeps until `ordered` is told, a commit ordered, with no timer: whether to go on.
    fn ordered(
        &mut self,
        ordered: event_listener::EventListener,
        stopped: &mut tokio::sync::oneshot::Receiver<()>,
    ) -> impl std::future::Future<Output = bool> + Send;
}

pub(super) struct RealFlushWait;

impl FlushWait for RealFlushWait {
    async fn wait(
        &mut self,
        duration: std::time::Duration,
        stopped: &mut tokio::sync::oneshot::Receiver<()>,
    ) -> bool {
        tokio::time::timeout(duration, stopped).await.is_err()
    }

    async fn ordered(
        &mut self,
        ordered: event_listener::EventListener,
        stopped: &mut tokio::sync::oneshot::Receiver<()>,
    ) -> bool {
        tokio::select! {
            biased;
            _ = stopped => false,
            () = ordered => true,
        }
    }
}

/// Core retry loop of [`flush_behind`] parameterized by its wait step so tests can drive retry
/// cadence and verify backoff and individual turn outcomes without wall-clock sleeps (board 15980,
/// review 559 #3599).
pub(crate) async fn flush_behind_with<W: FlushWait>(
    daemon: Arc<Daemon>,
    open_cell: Arc<OpenCell>,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
    mut waiter: W,
) {
    let mut wait = FLUSH_EVERY;
    let mut started = tokio::time::Instant::now();
    loop {
        // Idle, nothing to make local: asleep until a commit is ordered, with no timer, as a host
        // holds thousands of cells most of which commit now and then (board 16889). Listened for
        // before the look, so that none ordered after it is missed.
        let remaining = if wait == FLUSH_EVERY {
            let ordered = open_cell.listen_ordered();
            if !open_cell.flush_pending() && !waiter.ordered(ordered, &mut stopped).await {
                break;
            }
            // Charge the previous sync and any idle time to this turn. A fresh 50 ms
            // wait on every wake makes even a lone commit miss the Local target (board 18025).
            wait.saturating_sub(started.elapsed())
        } else {
            // Retry backoff starts when the failed flush returns.
            wait
        };
        if !waiter.wait(remaining, &mut stopped).await {
            break;
        }
        started = tokio::time::Instant::now();
        match flush_turn(&daemon, &open_cell).await {
            FlushOutcome::Ok => wait = FLUSH_EVERY,
            FlushOutcome::Transient => wait = (wait * 2).min(FLUSH_BACKOFF_MAX),
            FlushOutcome::Stop => break,
        }
    }
}

/// cladefs: starts a flush of `open_cell`'s pending commits every [`FLUSH_EVERY`], until
/// `stopped` says to stop: on the daemon's runtime, [`FLUSHES`] cells' flushes at once
/// ([`FLUSH_TURNS`]), each holding its thread only for its syncs (board 2944). Looking at every
/// turn, every cell open took a blocking thread at every turn, which hundreds of cells, their turns
/// coming at once, kept as many of, each idle for a while after (TASK-34). And so did their
/// flushes, every cell's whose guest committed, on the runtime's blocking threads (TASK-92.49): no
/// more threads do them than [`FLUSHES`], the work beyond waiting its turn, holding none. What the
/// guest frees leaves the host's disk with the segments acknowledged in the bucket, whose collector
/// takes it back, not collected behind the guest's commits as it was (TASK-79.2, TASK-165.8).
pub(crate) async fn flush_behind(
    daemon: Arc<Daemon>,
    open_cell: Arc<OpenCell>,
    stopped: tokio::sync::oneshot::Receiver<()>,
) {
    flush_behind_with(daemon, open_cell, stopped, RealFlushWait).await;
}

/// cladefs: how many cells' flushes run at once, at most ([`flush_behind`], board 744), each on a
/// thread of the runtime's for its syncs alone (board 2944): as many syncs at once as a host's disk
/// takes, those past them waiting a few milliseconds for their turn, holding no thread; and the
/// 15 a flush of many files syncs them on beside its own, which every flush shares
/// (`local_cell`'s `HELPERS`), threads of the cell's pool, kept (`local_cell::pool`). A
/// blocking thread each, for every cell whose flush came due at its turn, hundreds of cells'
/// guests committing together kept as many as their syncs' waits took, each idle 10 s after,
/// and made no cell durable sooner: on a GCE host's disk, 300 cells' guests committing at once
/// kept 297, their commits durable within 54 ms, the median, as with these; half as many took
/// twice as long (`hundreds_of_writers_flush_on_threads_they_share`).
pub(crate) const FLUSHES: usize = 32;
