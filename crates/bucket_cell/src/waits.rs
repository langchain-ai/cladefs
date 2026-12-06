// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the time a request path spends waiting for its bucket's backend, charged to the
//! control RPC it serves, while one is in flight (board 16307).
//!
//! A backend may take writes of one key no faster than so often: GCS about once a second
//! ([`crate::object_bucket::GCS_REWRITE_EVERY`]), a file bucket as `CLADEFS_BUCKET_REWRITE_EVERY`
//! says. Each write of a key that comes sooner waits out the rest in [`crate::Bucket::rewritable`]
//! first, and a control RPC making several head writes in a row waits once per write (board 16305:
//! 6.6 s of a VM boot's 8.4 s on GCS). What it waited, it is charged here: the daemon serving the
//! RPC scopes its work with the RPC's [`Charge`] ([`Charge::around`], [`Charge::run`]), which what
//! is done for it on other tasks and threads carries ([`crate::trace::Parent`]), a cell's uploader
//! opened for it among them; and what it charges to, a [`Waited`], is the RPC's series of the
//! daemon's metrics. A wait while no RPC is in flight for it (a VM's writes, a daemon's start, an
//! uploader's after the RPC that opened it answered: [`Charge::end`]) goes to what
//! [`charge_uncharged_to`] names, if anything.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// What a request path's waits are charged to: one control RPC's metrics, or those of no RPC's.
pub trait Waited: Sync {
    /// The request path waited `took` in [`crate::Bucket::rewritable`] for its backend to take
    /// another write of a key: zero if it took it at once.
    fn rewritable(&self, took: Duration);
}

/// An RPC's [`Waited`], while the RPC is in flight.
#[derive(Clone)]
struct Charged {
    waited: &'static dyn Waited,
    /// Whether the RPC is in flight still: not once it answered ([`Charge::end`]).
    flying: Arc<AtomicBool>,
}

tokio::task_local! {
    /// What the waits of the task's request paths are charged to: the control RPC it serves.
    static CHARGED: Charged;
}

/// What waits no RPC is in flight for are charged to, once named ([`charge_uncharged_to`]).
// The process's, as the daemon's metrics are: every simulated host's waits together, as its gRPC
// calls' are (cladefsd's `grpc::CALLS`).
static UNCHARGED: std::sync::OnceLock<&'static dyn Waited> = std::sync::OnceLock::new();

/// Has the waits no RPC is in flight for charged to `waited` from now on: the first named, for the
/// process's life.
pub fn charge_uncharged_to(waited: &'static dyn Waited) {
    // Named once already: the process's one series of waits uncharged, the same each time.
    let _ = UNCHARGED.set(waited);
}

/// What a task's waits are charged to: an RPC's [`Waited`] while it is in flight, or nothing.
#[derive(Clone, Default)]
pub struct Charge(Option<Charged>);

impl Charge {
    /// Waits charged to `waited` until [`Charge::end`]: an RPC's, as it begins.
    pub fn to(waited: &'static dyn Waited) -> Self {
        Self(Some(Charged { waited, flying: Arc::new(AtomicBool::new(true)) }))
    }

    /// The RPC it charges answered: what it began that goes on, on whatever task, charges it no
    /// more, as a cell's uploader opened for it, which lives on with the cell.
    pub fn end(&self) {
        if let Some(charged) = &self.0 {
            charged.flying.store(false, Ordering::Relaxed);
        }
    }

    /// What the waits of the task polling now are charged to: as the parent of what another task
    /// does for it, which would lose it ([`Charge::around`]).
    pub fn current() -> Self {
        // Outside any RPC's scope: no RPC to charge.
        Self(CHARGED.try_with(Charged::clone).ok())
    }

    /// `future`, its waits charged as this says, on whatever task polls it; `future` itself, as
    /// charged as the task polling it is, while this says nothing: as every VM process's request
    /// is, at no cost (`trace::Parent`).
    pub fn around<F: Future>(
        &self,
        future: F,
    ) -> futures::future::Either<F, impl Future<Output = F::Output> + use<F>> {
        match &self.0 {
            Some(charged) => futures::future::Either::Right(CHARGED.scope(charged.clone(), future)),
            None => futures::future::Either::Left(future),
        }
    }

    /// Runs `work`, the waits of what it polls charged as this says: a future it makes and hands
    /// another task takes it with it ([`Charge::current`]).
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        match &self.0 {
            Some(charged) => CHARGED.sync_scope(charged.clone(), work),
            None => work(),
        }
    }
}

/// The request path polling now waited `took` in [`crate::Bucket::rewritable`]: charged to its
/// RPC, while in flight, or to what [`charge_uncharged_to`] named.
pub(crate) fn rewritable(took: Duration) {
    // Outside any RPC's scope, or past its answer: charged as no RPC's.
    let flying = CHARGED
        .try_with(|charged| charged.flying.load(Ordering::Relaxed).then_some(charged.waited));
    // `try_with` fails only outside every RPC's scope: a wait no RPC's.
    let charged = flying.ok().flatten().or_else(|| UNCHARGED.get().copied());
    if let Some(waited) = charged {
        waited.rewritable(took);
    }
}
