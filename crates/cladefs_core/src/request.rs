// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the guest request a piece of work is for, end to end (TASK-260), which logs and traces
//! name: [`current`].
//!
//! A guest's virtio extent driver numbers every request it makes of its device (doc-4's `unique`, a
//! per-device counter from 1), which costs it nothing more: that number is the request's ID. The
//! VMM serves each request with it current ([`guest_request`]); the extent daemon's client says it
//! in each call it makes for the request (`cladefsd::wire::REQUEST`); and the daemon serves each
//! such call with it current again, with the cell its connection serves, since every VM's device
//! numbers its own requests. So the daemon's log records about a request (`cladefsd::logging`), the
//! object store's requests made for it among them, name it, as anything that traces it can.
//!
//! A request is current while what serves it is polled, or run, on a thread ([`InRequest`],
//! [`within_now`]), and carried by hand to another ([`within`]): the bucket runtime's reads of
//! object storage, and the pager's.

use std::cell::Cell;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// A guest request: what [`current`] says the work on a thread is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId {
    /// The guest's own number of it, its virtio extent device's `unique` (doc-4): unique among
    /// that device's requests, not among a host's.
    pub guest: NonZeroU64,
    /// In the extent daemon, the cell whose VM process made the call, which tells one VM's device
    /// from another's: none in the VMM, which serves one device, nor before its cell is open.
    pub open_cell: Option<Arc<str>>,
}

thread_local! {
    // Per thread, set and cleared within one call: no host's state outlives it.
    static CURRENT: Cell<Option<RequestId>> = const { Cell::new(None) };
}

/// The guest request the work on this thread is for, if it is for one: in the VMM, as it serves
/// the request; in the extent daemon, as it serves a call for it, and as the object store is read
/// for it. What logs and traces read, as the daemon's log does for each record (`request_id`).
pub fn current() -> Option<RequestId> {
    CURRENT.with(|current| {
        let held = current.take();
        let request = held.clone();
        current.set(held);
        request
    })
}

/// The guest's number of the request current, if any: what the daemon's client says in its calls.
pub fn current_guest() -> Option<NonZeroU64> {
    CURRENT.with(|current| {
        let held = current.take();
        let guest = held.as_ref().map(|request| request.guest);
        current.set(held);
        guest
    })
}

/// `future`, polled with the guest request numbered `guest` current, unless it is 0, no number:
/// the VMM serves each of the guest's requests so.
pub fn guest_request<F: Future>(guest: u64, future: F) -> InRequest<F> {
    within(NonZeroU64::new(guest).map(|guest| RequestId { guest, open_cell: None }), future)
}

/// `future`, polled with `request`, or none, current: what carries the request current to a
/// future polled elsewhere, as on another thread.
pub fn within<F: Future>(request: Option<RequestId>, future: F) -> InRequest<F> {
    InRequest { request, future }
}

/// Runs `f` with `request`, or none, current, and the one current before after: as a test's
/// synchronous code serves as a request would. cladefs: the daemon's requests are futures, which
/// [`within`] carries it to (TASK-685.3).
#[cfg(any(test, feature = "testing"))]
pub fn within_now<R>(request: Option<RequestId>, f: impl FnOnce() -> R) -> R {
    let before = CURRENT.replace(request);
    let result = f();
    CURRENT.set(before);
    result
}

pin_project_lite::pin_project! {
    /// A future polled with a guest request, or none, current ([`guest_request`], [`within`]).
    pub struct InRequest<F> {
        request: Option<RequestId>,
        #[pin]
        future: F,
    }
}

impl<F: Future> Future for InRequest<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.project();
        let before = CURRENT.replace(this.request.take());
        let polled = this.future.poll(cx);
        // As the poll left it, for the next.
        *this.request = CURRENT.replace(before);
        polled
    }
}
