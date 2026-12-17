// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stock SQLite on the simulator's one thread (board 18347). SQLite keeps its C stack,
//! including borrowed page buffers, while a VFS call waits for the simulated daemon.
//! Only the simulator polls the operation. No nested executor or helper thread.

use crate::{Database, Options, register};
use anyhow::{Context as _, Error};
use block_device::BlockDevice;
use corosensei::{Coroutine, CoroutineResult, Yielder};
use extent_device::DeviceHolder;
use rusqlite::{Connection, OpenFlags};
use std::cell::Cell;
use std::future::poll_fn;
use std::ptr::NonNull;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

type Switch = Yielder<Option<Waker>, ()>;
type Call = (NonNull<Switch>, Waker);

thread_local! {
    // The thread's current SQLite call only. Empty while suspended, including when another
    // simulated host runs on this same thread. No per-host state lives here.
    static ACTIVE: Cell<Option<Call>> = const { Cell::new(None) };
}

/// Poll in place: neither the borrowed future nor SQLite's buffers leave this stack.
pub(crate) fn wait<T>(io: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    let mut io = std::pin::pin!(io);
    let (switch, mut waker) =
        ACTIVE.take().context("SQLite call cancelled or outside simulation")?;
    loop {
        if let Poll::Ready(result) = io.as_mut().poll(&mut Context::from_waker(&waker)) {
            ACTIVE.set(Some((switch, waker)));
            return result;
        }
        // SAFETY: run installs the yielder for this stack alone, from the coroutine's
        // entry until it returns. ACTIVE is empty across the switch. The coroutine is
        // !Send, and its stack stays allocated until this callback returns, even on cancel.
        waker = unsafe { switch.as_ref() }.suspend(()).context("SQLite call cancelled")?;
    }
}

struct Reset(Option<Call>);

impl Drop for Reset {
    fn drop(&mut self) {
        ACTIVE.set(self.0.take());
    }
}

struct Driver<T>(Coroutine<Option<Waker>, (), Result<T, Error>>);

impl<T> Driver<T> {
    // Scope the callback state to each poll, including a cancellation triggered from
    // another SQL workload. Never use the outer call's yielder to suspend an inner one.
    fn resume(&mut self, waker: Option<Waker>) -> CoroutineResult<(), Result<T, Error>> {
        let _reset = Reset(ACTIVE.take());
        self.0.resume(waker)
    }
}

impl<T> Drop for Driver<T> {
    fn drop(&mut self) {
        if self.0.started() && !self.0.done() {
            // A node can die inside a VFS callback. Never let Coroutine::drop force an
            // unwind through C. Return an I/O error and keep rejecting I/O through xClose.
            // With no waker installed, no further callback can suspend.
            assert!(matches!(self.resume(None), CoroutineResult::Return(_)));
        }
    }
}

/// Run a finite synchronous SQL workload on one private, unmapped connection. Use deterministic
/// SQL (no wall clock or random functions) and propagate I/O errors, including on cancellation.
/// Each independent connection owns its database and locks, as on separate simulated hosts.
pub async fn run<T: 'static>(
    device: DeviceHolder,
    options: Options,
    sql: impl FnOnce(&Connection) -> rusqlite::Result<T> + 'static,
) -> Result<T, Error> {
    let (blocks, flags) = if device.is_read_only() {
        (
            BlockDevice::open_read_only_async(device, options).await?,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
    } else {
        (BlockDevice::open_async(device, options).await?, OpenFlags::default())
    };
    let database = Database::new(blocks.clone());
    // SQLite's VFS registry is process-wide, including across parallel test runtimes.
    let name = format!("sim-{:p}", std::sync::Arc::as_ptr(&database));
    let mut driver = Driver(Coroutine::new(move |switch, waker: Option<Waker>| {
        let waker = waker.context("SQLite call cancelled before start")?;
        ACTIVE.set(Some((NonNull::from(switch), waker)));
        let _registration = register(&name, database)?;
        let db = Connection::open_with_flags_and_vfs("cell.db", flags, name.as_str())?;
        db.busy_timeout(Duration::ZERO)?;
        Ok(sql(&db)?)
    }));
    let result = poll_fn(|cx| match driver.resume(Some(cx.waker().clone())) {
        CoroutineResult::Yield(()) => Poll::Pending,
        CoroutineResult::Return(result) => Poll::Ready(result),
    })
    .await;
    blocks.close_async().await?;
    result
}
