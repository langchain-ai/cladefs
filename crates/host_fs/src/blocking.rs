// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: enforces that slow disk calls never run directly on an async runtime's workers
//! (board 10824; past bugs: boards 5378, 5438, 5440, 605, 604, 580).
//!
//! Sanctioned ways off the workers (`cladefsd::run::off_the_runtime`,
//! `local_cell::upload::blocking`, `bucket_cell::fetch::blocking`) wrap their synchronous disk work
//! in [`may_block`]. In debug and test builds (`debug_assertions`), every disk-touching `host_fs`
//! call checks [`assert_may_block`] and panics if it runs inside a tokio (or madsim) runtime
//! outside a [`may_block`] scope. Release builds compile the check out completely.

#[cfg(debug_assertions)]
thread_local! {
    /// Depth of [`may_block`] scopes currently active on this OS thread.
    // Per thread: tracks whether this OS thread is inside a synchronous blocking scope; under
    // madsim, `may_block` takes a synchronous closure and never yields across `.await`, so no
    // other simulated host runs while the depth is non-zero.
    static MAY_BLOCK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(not(madsim))]
thread_local! {
    // Per thread, outside the simulation: `cladefs::filesystem::EnterFuture` enters a multi-thread
    // runtime handle on non-multi-thread caller threads (`current_thread` or
    // `futures::executor::block_on`) so Fxfs background tasks spawn on a live runtime, where
    // `tokio::task::block_in_place` would panic (board 11691).
    static WITHOUT_BLOCK_IN_PLACE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // Per thread, outside the simulation: avoids redundant `Handle::try_current()` and
    // `tokio::task::block_in_place` transitions when `blocking`/`aio` calls are nested inside an
    // outer blocking scope.
    static IN_BLOCKING: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Runs `work` with `tokio::task::block_in_place` disabled in [`blocking`] and [`blocking_async`]
/// on the current OS thread (used when entering a multi-thread `Handle` from a non-multi-thread
/// thread, board 11691).
pub fn without_block_in_place<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(madsim)]
    return work();
    #[cfg(not(madsim))]
    {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                WITHOUT_BLOCK_IN_PLACE.with(|depth| depth.set(depth.get() - 1));
            }
        }
        WITHOUT_BLOCK_IN_PLACE.with(|depth| depth.set(depth.get() + 1));
        let _reset = Reset;
        work()
    }
}

/// Runs `work`, which blocks on the host's disk, synchronously: in `tokio::task::block_in_place`
/// on a multi-threaded Tokio worker (unless inside [`without_block_in_place`]), or directly via
/// [`may_block`] on a current-thread runtime, plain OS thread, or under MadSim.
#[allow(clippy::disallowed_methods, reason = "the work waits on the disk alone")]
pub fn blocking<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(madsim)]
    return may_block(work);
    #[cfg(not(madsim))]
    {
        if IN_BLOCKING.with(|depth| depth.get() > 0) {
            return may_block(work);
        }
        struct BlockingGuard;
        impl Drop for BlockingGuard {
            fn drop(&mut self) {
                IN_BLOCKING.with(|depth| depth.set(depth.get() - 1));
            }
        }
        IN_BLOCKING.with(|depth| depth.set(depth.get() + 1));
        let _guard = BlockingGuard;
        if WITHOUT_BLOCK_IN_PLACE.with(|depth| depth.get() == 0)
            && matches!(
                tokio::runtime::Handle::try_current().map(|runtime| runtime.runtime_flavor()),
                Ok(tokio::runtime::RuntimeFlavor::MultiThread)
            )
        {
            tokio::task::block_in_place(|| may_block(work))
        } else {
            may_block(work)
        }
    }
}

/// Runs `work`, which blocks on the host's disk, behind an async boundary:
/// - Under `not(madsim)`: executes zero-copy inline via [`blocking`] (`block_in_place` on
///   multi-thread Tokio, avoiding `spawn_blocking` wakeup and owned-buffer copy overhead).
/// - Under `cfg(madsim)`: simulates pre-op and post-op virtual disk latency as well as per-mount
///   slow/stalled disks configured via `host_fs::faults`. When no latency or slow/stalled disk is
///   active, runs without yielding or drawing from `madsim::rand`.
pub async fn blocking_async<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(not(madsim))]
    return blocking(work);
    #[cfg(madsim)]
    crate::sim::run_blocking_async(work).await
}

/// Runs `work` with the current thread marked allowed to block on the host's disk: what the
/// sanctioned ways off an async runtime's workers (`cladefsd::run::off_the_runtime`,
/// `local_cell::upload::blocking`, `bucket_cell::fetch::blocking`) wrap their synchronous disk
/// work in (board 10824).
///
/// Reentrant: nested calls keep blocking allowed until the outermost returns, even if `work`
/// panics. Compiled out of release builds (`not(debug_assertions)`).
#[inline]
pub fn may_block<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(debug_assertions)]
    {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                MAY_BLOCK.with(|depth| depth.set(depth.get() - 1));
            }
        }
        MAY_BLOCK.with(|depth| depth.set(depth.get() + 1));
        let _guard = Guard;
        work()
    }
    #[cfg(not(debug_assertions))]
    work()
}

/// Asserts, in debug and test builds, that the current thread is either outside an async runtime
/// or inside a [`may_block`] scope. Compiled out of release builds.
#[inline]
#[track_caller]
pub(crate) fn assert_may_block(what: &'static str) {
    #[cfg(debug_assertions)]
    {
        if MAY_BLOCK.with(|depth| depth.get() > 0) {
            return;
        }
        #[cfg(not(madsim))]
        let on_runtime = tokio::runtime::Handle::try_current().is_ok();
        #[cfg(madsim)]
        let on_runtime = madsim::runtime::Handle::try_current().is_ok();
        if on_runtime {
            panic!(
                "host_fs::{what} called on an async runtime thread outside may_block \
                 (run disk I/O through off_the_runtime or upload::blocking; board 10824)"
            );
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = what;
}
