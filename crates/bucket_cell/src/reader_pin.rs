// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: expiring per-reader GC pins (`<C>refs/<at>/reader-pins/<run>`, board 16957).
//!
//! A read-only open of a cell's latest uploaded bucket state does not take or modify the cell's
//! head. Instead, it creates a disjoint pin object under `<C>refs/<at>/reader-pins/<run>`,
//! refreshes it periodically while the open stays alive, and deletes it on close.
//!
//! While a pin is fresh (`meta.modified + PIN_STALE >= bucket.now()`), the collector keeps the
//! cell's state at `at` (and the cell's head/state if the cell was deleted). Once a pin goes
//! unrefreshed past [`PIN_STALE`] (e.g. after a reader host crashes), the collector stops keeping
//! `at` on its behalf and deletes the stale pin.

#[cfg(feature = "full")]
use crate::Error;
#[cfg(feature = "full")]
use crate::bucket::{self, Created, Refused, Updated, Version};
use crate::bucket::{Bucket, Meta};
#[cfg(feature = "full")]
use crate::layout::{self, CellId, Reference};
#[cfg(feature = "full")]
use futures::future::BoxFuture;
#[cfg(feature = "full")]
use std::sync::Arc;
#[cfg(feature = "full")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

#[cfg(all(feature = "full", madsim))]
pub type Monotonic = tokio::time::Instant;
#[cfg(all(feature = "full", not(madsim)))]
pub type Monotonic = std::time::Instant;

/// Retry interval when a background pin refresh hits a transient bucket error.
#[cfg(feature = "full")]
const TRANSIENT_REFRESH_RETRY: Duration = Duration::from_secs(5);

/// Maximum time a closing reader waits to DELETE its pin object before returning and leaving
/// cleanup to the collector after [`PIN_STALE`] (review 1478 #6350). Prevents a bucket outage
/// during unmount or synchronous `Drop` from hanging indefinitely.
#[cfg(feature = "full")]
pub const PIN_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum simulated hold injected under BUGGIFY to widen pin refresh race windows.
#[cfg(feature = "full")]
const BUGGIFY_HOLD: Duration = Duration::from_secs(2);

/// How long, in milliseconds by the bucket's clock, a reader pin stands unrefreshed before the
/// collector considers it stale and reaps it (10 minutes, matching `mirror::PIN_STALE`).
pub const PIN_STALE: u64 = 10 * 60 * 1000;

/// Safety margin subtracted from [`PIN_STALE`] for the reader's local monotonic lease deadline
/// (1 minute, bounding clock-rate skew and in-flight refresh RPC latency between the reader host
/// and the bucket/collector).
pub const PIN_MARGIN: Duration = Duration::from_secs(60);

/// Maximum duration, in milliseconds by the reader host's monotonic clock from the start of the
/// last confirmed pin write (`acquire` or `refresh`), during which the reader considers its pin
/// live and may refresh it (9 minutes). Once elapsed, the reader halts (`ESTALE`) and stops
/// refreshing so it can never resurrect a pin the collector has already decided to reap
/// (review 1006 #5606).
pub const PIN_LIVE_MS: u64 = PIN_STALE - 60 * 1000;

/// [`PIN_LIVE_MS`] as a [`Duration`].
pub const PIN_LIVE: Duration = Duration::from_millis(PIN_LIVE_MS);

/// How often a live read-only open refreshes its pin by the host's monotonic clock (~3m20s,
/// giving two scheduled renewal opportunities plus transient retries within [`PIN_LIVE`]).
pub const PIN_REFRESH: Duration = Duration::from_millis(PIN_STALE / 3);

/// Whether the reader pin listed in `meta` has gone unrefreshed past [`PIN_STALE`] by `bucket`'s
/// clock.
pub fn stale(bucket: &impl Bucket, meta: &Meta) -> bool {
    meta.modified.saturating_add(PIN_STALE) < bucket.now()
}

/// An active expiring GC pin held by one read-only open of a cell at segment `at`.
#[cfg(feature = "full")]
#[derive(Clone, Debug)]
pub struct ReaderPin {
    cell: CellId,
    at: u64,
    key: String,
    bytes: Vec<u8>,
    version: Version,
}

#[cfg(feature = "full")]
impl ReaderPin {
    /// Creates a disjoint expiring GC pin keeping `cell`'s state at `at` alive in `bucket`.
    ///
    /// Fails with [`Error::FormatGated`] (`ENOTSUP`) if `cell`'s bucket has not yet ratcheted to
    /// [`layout::STORAGE_READER_PINS`], so older collectors never encounter un-reapable pins.
    pub async fn acquire(bucket: &impl Bucket, cell: CellId, at: u64) -> Result<Self, Error> {
        let storage = bucket.storage_for(cell).await?;
        if storage < layout::STORAGE_READER_PINS {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_READER_PINS,
                gated: storage,
            });
        }
        let format = layout::format_for_storage(storage);
        for _ in 0..4 {
            #[cfg(feature = "full")]
            crate::buggify::maybe_yield("reader_pin::acquire").await;
            let run = bucket.random_u64();
            let key = layout::reader_pin(cell, at, run);
            let bytes = layout::encode(&Reference::of_format(run, format));
            if let Created::Created(version) = bucket::create(bucket, &key, bytes.clone()).await? {
                #[cfg(feature = "full")]
                crate::buggify::probe("reader_pin_acquired");
                return Ok(Self { cell, at, key, bytes, version });
            }
        }
        Err(Error::Read(format!("{cell}: failed to allocate unique reader pin at {at:x}")))
    }

    /// The cell this pin belongs to.
    pub fn cell(&self) -> CellId {
        self.cell
    }

    /// The segment number pinned by this pin.
    pub fn at(&self) -> u64 {
        self.at
    }

    /// The bucket key of this pin object.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Refreshes the pin's modification time via conditional `PutMode::Update`.
    ///
    /// Returns `Ok(true)` if renewed, or `Ok(false)` if the pin was already reaped (e.g. after an
    /// outage longer than [`PIN_STALE`]) or overwritten.
    pub async fn refresh(&mut self, bucket: &impl Bucket) -> Result<bool, Refused> {
        #[cfg(feature = "full")]
        crate::buggify::maybe_yield("reader_pin::refresh").await;
        match bucket::update(bucket, &self.key, self.bytes.clone(), &self.version).await? {
            Updated::Updated(version) => {
                #[cfg(feature = "full")]
                crate::buggify::probe("reader_pin_refreshed");
                self.version = version;
                Ok(true)
            }
            Updated::Changed => {
                #[cfg(feature = "full")]
                crate::buggify::probe("reader_pin_reaped");
                Ok(false)
            }
        }
    }

    /// Unconditionally deletes this open's own pin object. Safe even if it lands late because
    /// every open draws a fresh random run ID.
    pub async fn release(self, bucket: &impl Bucket) -> Result<(), Refused> {
        #[cfg(feature = "full")]
        crate::buggify::maybe_yield("reader_pin::release").await;
        let res = bucket::delete(bucket, &self.key).await;
        #[cfg(feature = "full")]
        if res.is_ok() {
            crate::buggify::probe("reader_pin_released");
        }
        res
    }

    /// Best-effort bounded delete used on close, cancellation, or error cleanup: waits at most
    /// [`PIN_RELEASE_TIMEOUT`] so an unreachable bucket never stalls unmount or drop, relying on
    /// collector stale-pin reaping after [`PIN_STALE`] if the bucket stays down (review 1478
    /// #6350).
    pub async fn release_best_effort(self, bucket: &impl Bucket) {
        let pin_key = self.key.clone();
        let pin_cell = self.cell;
        match tokio::time::timeout(PIN_RELEASE_TIMEOUT, self.release(bucket)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                log::warn!("cladefs: releasing reader pin {pin_key} for cell {pin_cell}: {err}",);
            }
            // Best-effort close cleanup: return promptly and let the collector reap after PIN_STALE.
            Err(_) => {
                log::warn!(
                    "cladefs: timed out releasing reader pin {pin_key} for cell {pin_cell} after {:?}; collector will reap after PIN_STALE",
                    PIN_RELEASE_TIMEOUT,
                );
            }
        }
    }
}

/// Local monotonic lease tracking the start of the last confirmed pin write (`acquire` or
/// `refresh`). Once `now - confirmed >= PIN_LIVE_MS`, the reader halts (`ESTALE`) and refuses to
/// send or accept further refreshes so it can never resurrect a pin the collector has already
/// decided to reap (review 1006 #5606).
#[cfg(feature = "full")]
pub struct PinLease {
    base: Monotonic,
    /// Milliseconds since `base` when the last confirmed pin write was sent (before the RPC).
    confirmed_ms: AtomicU64,
}

#[cfg(feature = "full")]
impl PinLease {
    /// Captures the current monotonic timestamp (virtual clock under `madsim`).
    pub fn now() -> Monotonic {
        Monotonic::now()
    }

    /// Starts a new lease anchored at `acquired_at`, captured before `ReaderPin::acquire`.
    pub fn new(acquired_at: Monotonic) -> Self {
        Self { base: acquired_at, confirmed_ms: AtomicU64::new(0) }
    }

    fn elapsed_ms(&self, now: Monotonic) -> u64 {
        let ms = now.saturating_duration_since(self.base).as_millis();
        u64::try_from(ms).unwrap_or(u64::MAX)
    }

    /// Whether the local lease deadline (`PIN_LIVE_MS`) has been reached at `now`.
    pub fn is_expired_at(&self, now: Monotonic) -> bool {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        self.elapsed_ms(now).saturating_sub(confirmed) >= PIN_LIVE_MS
    }

    /// Remaining local lease duration at `now`.
    pub fn remaining_at(&self, now: Monotonic) -> Duration {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        let age = self.elapsed_ms(now).saturating_sub(confirmed);
        Duration::from_millis(PIN_LIVE_MS.saturating_sub(age))
    }

    /// Delay until the next scheduled refresh at `now`, bounded by the remaining lease.
    pub fn next_refresh_wait(&self, now: Monotonic) -> Duration {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        let age = Duration::from_millis(self.elapsed_ms(now).saturating_sub(confirmed));
        PIN_REFRESH.saturating_sub(age).min(self.remaining_at(now))
    }

    /// Accepts a completed refresh only if `done` is still strictly within the previous lease
    /// window (`done - prev_confirmed < PIN_LIVE_MS`). If so, advances `confirmed_ms` to `sent`
    /// (captured before the RPC left the host) and returns `true`; otherwise returns `false`.
    pub fn confirm_refresh(&self, sent: Monotonic, done: Monotonic) -> bool {
        let prev = self.confirmed_ms.load(Ordering::Acquire);
        if self.elapsed_ms(done).saturating_sub(prev) >= PIN_LIVE_MS {
            return false;
        }
        let sent_ms = self.elapsed_ms(sent);
        self.confirmed_ms.fetch_max(sent_ms, Ordering::Release);
        true
    }
}

/// Shared liveness state of an active [`PinKeeper`]: checked by readers before and after every
/// read so expired or reaped pins halt reads with `ESTALE`.
#[cfg(feature = "full")]
pub struct PinStatus {
    lease: PinLease,
    lost: AtomicBool,
}

#[cfg(feature = "full")]
impl PinStatus {
    /// Creates a live status backed by `lease`.
    pub fn new(lease: PinLease) -> Self {
        Self { lease, lost: AtomicBool::new(false) }
    }

    /// Marks the pin as permanently lost (reaped or expired).
    pub fn mark_lost(&self) {
        self.lost.store(true, Ordering::Release);
    }

    /// Whether the pin has already been marked lost.
    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    /// Returns `true` if the pin is still live and within its local monotonic lease; marks it
    /// lost and returns `false` once `PIN_LIVE_MS` elapses or after a refresh detects reaping.
    pub fn is_live(&self) -> bool {
        if self.is_lost() {
            return false;
        }
        if self.lease.is_expired_at(Monotonic::now()) {
            self.mark_lost();
            return false;
        }
        true
    }
}

/// Background lifecycle manager for a single [`ReaderPin`]: refreshes it every [`PIN_REFRESH`]
/// within [`PIN_LIVE`], halts [`PinStatus`] on expiry or reaping without resurrecting a reaped
/// pin, and deletes the pin object on clean close or drop.
#[cfg(feature = "full")]
pub struct PinKeeper {
    key: String,
    status: Arc<PinStatus>,
    stop: tokio::sync::watch::Sender<bool>,
    done: tokio::sync::watch::Receiver<bool>,
    incarnation: node_local::Incarnation,
}

#[cfg(feature = "full")]
impl PinKeeper {
    /// Starts refreshing `pin` in `bucket` on `runtime`.
    pub fn start<B: Bucket + 'static>(
        runtime: &tokio::runtime::Handle,
        bucket: Arc<B>,
        pin: ReaderPin,
        lease: PinLease,
    ) -> Self {
        Self::start_on(|fut| drop(runtime.spawn(fut)), bucket, pin, lease)
    }

    /// Starts refreshing `pin` in `bucket` using the supplied `spawn` callback.
    pub fn start_on<B: Bucket + 'static>(
        spawn: impl FnOnce(BoxFuture<'static, ()>),
        bucket: Arc<B>,
        mut pin: ReaderPin,
        lease: PinLease,
    ) -> Self {
        let key = pin.key().to_owned();
        let status = Arc::new(PinStatus::new(lease));
        let task_status = Arc::clone(&status);
        let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        let incarnation = node_local::Incarnation::now();
        spawn(Box::pin(async move {
            async fn wait_stopped(stop_rx: &mut tokio::sync::watch::Receiver<bool>) {
                // Sender closing (owner dropped) is also a stop signal.
                let _ = stop_rx.wait_for(|&stopped| stopped).await;
            }
            let next_wait = |now: Monotonic| {
                let wait = task_status.lease.next_refresh_wait(now);
                if crate::buggify!(0.25) { wait.min(Duration::from_secs(1)) } else { wait }
            };
            let mut wait = next_wait(Monotonic::now());
            loop {
                tokio::select! {
                    biased;
                    () = wait_stopped(&mut stop_rx) => break,
                    () = tokio::time::sleep(wait) => {
                        if task_status.is_lost() {
                            break;
                        }
                        let sent = Monotonic::now();
                        let remaining = task_status.lease.remaining_at(sent);
                        if remaining.is_zero() {
                            log::warn!(
                                "cladefs: reader pin {} for cell {} exceeded local lease deadline; halting reader",
                                pin.key(),
                                pin.cell(),
                            );
                            crate::buggify::probe("read_only_pin_lease_expired");
                            task_status.mark_lost();
                            // Receiver may already be dropped if the owner dropped without closing.
                            let _ = done_tx.send(true);
                            return;
                        }
                        let refresh = async {
                            crate::buggify::maybe_yield("read_only::before_refresh").await;
                            if crate::buggify!(0.25) {
                                crate::buggify::hold(BUGGIFY_HOLD).await;
                            }
                            pin.refresh(&*bucket).await
                        };
                        let outcome = tokio::select! {
                            biased;
                            () = wait_stopped(&mut stop_rx) => break,
                            outcome = tokio::time::timeout(remaining, refresh) => outcome,
                        };
                        match outcome {
                            Ok(Ok(true)) => {
                                let done = Monotonic::now();
                                if !task_status.lease.confirm_refresh(sent, done)
                                    || task_status.is_lost()
                                {
                                    log::warn!(
                                        "cladefs: reader pin {} for cell {} refresh completed past local lease deadline; halting reader",
                                        pin.key(),
                                        pin.cell(),
                                    );
                                    crate::buggify::probe("read_only_pin_lease_expired");
                                    task_status.mark_lost();
                                    break;
                                }
                                crate::buggify::probe("read_only_pin_refreshed");
                                wait = next_wait(done);
                            }
                            Ok(Ok(false)) => {
                                log::warn!(
                                    "cladefs: reader pin {} for cell {} was reaped; halting reader",
                                    pin.key(),
                                    pin.cell(),
                                );
                                crate::buggify::probe("read_only_pin_reaped");
                                task_status.mark_lost();
                                // Receiver may already be dropped if the owner dropped without closing.
                                let _ = done_tx.send(true);
                                return;
                            }
                            Ok(Err(err)) => {
                                let now = Monotonic::now();
                                if task_status.lease.is_expired_at(now) {
                                    log::warn!(
                                        "cladefs: reader pin {} for cell {} exceeded local lease deadline during refresh error ({err}); halting reader",
                                        pin.key(),
                                        pin.cell(),
                                    );
                                    crate::buggify::probe("read_only_pin_lease_expired");
                                    task_status.mark_lost();
                                    // Receiver may already be dropped if the owner dropped without closing.
                                    let _ = done_tx.send(true);
                                    return;
                                }
                                log::warn!(
                                    "cladefs: refreshing reader pin {} for cell {}: {err}",
                                    pin.key(),
                                    pin.cell(),
                                );
                                wait = TRANSIENT_REFRESH_RETRY
                                    .min(task_status.lease.remaining_at(now));
                            }
                            // A timeout halts the reader just like an expired lease.
                            Err(_) => {
                                log::warn!(
                                    "cladefs: reader pin {} for cell {} refresh timed out at local lease deadline; halting reader",
                                    pin.key(),
                                    pin.cell(),
                                );
                                crate::buggify::probe("read_only_pin_lease_expired");
                                task_status.mark_lost();
                                // Receiver may already be dropped if the owner dropped without closing.
                                let _ = done_tx.send(true);
                                return;
                            }
                        }
                    }
                }
            }
            pin.release_best_effort(&*bucket).await;
            // Receiver may already be dropped if the owner dropped without awaiting `close`.
            let _ = done_tx.send(true);
        }));
        Self { key, status, stop, done: done_rx, incarnation }
    }

    /// The bucket key of the managed pin object.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Shared liveness status updated by the refresh loop and checked on reads.
    pub fn status(&self) -> &Arc<PinStatus> {
        &self.status
    }

    /// Stops refreshing and waits for the background task to delete the pin object (bounded by
    /// [`PIN_RELEASE_TIMEOUT`]).
    pub async fn close(self) {
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        let mut done = self.done.clone();
        // Background task may already have exited (e.g., pin reaped/expired).
        let _ = self.stop.send(true);
        // Watch sender sends `true` or drops when the background task exits.
        let _ = done.wait_for(|&finished| finished).await;
    }

    /// Releases a shared `Arc<PinKeeper>`: awaits pin deletion if this was the last owner,
    /// otherwise drops this clone and leaves the pin refreshing for remaining holders.
    pub async fn release_arc(this: Arc<Self>) {
        if cfg!(madsim) && this.incarnation.is_gone() {
            return;
        }
        let mut done = this.done.clone();
        match Arc::try_unwrap(this) {
            Ok(keeper) => keeper.close().await,
            Err(shared) => {
                let weak = Arc::downgrade(&shared);
                drop(shared);
                if weak.strong_count() == 0 {
                    // Watch sender sends `true` or drops when the background task exits.
                    let _ = done.wait_for(|&finished| finished).await;
                }
            }
        }
    }
}

#[cfg(feature = "full")]
impl Drop for PinKeeper {
    fn drop(&mut self) {
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        // Wake the background task so it deletes the pin asynchronously without blocking Drop;
        // receiver may already be dropped if the task exited.
        let _ = self.stop.send(true);
    }
}
