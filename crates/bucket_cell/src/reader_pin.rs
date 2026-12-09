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

#[cfg(any(feature = "full", feature = "wasm-client"))]
use crate::Error;
#[cfg(any(feature = "full", feature = "wasm-client"))]
use crate::bucket::{self, Created, Refused, Updated, Version};
use crate::bucket::{Bucket, Meta};
#[cfg(any(feature = "full", feature = "wasm-client"))]
use crate::layout::{self, CellId, Reference};
use std::time::Duration;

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
#[cfg(any(feature = "full", feature = "wasm-client"))]
#[derive(Clone, Debug)]
pub struct ReaderPin {
    cell: CellId,
    at: u64,
    key: String,
    bytes: Vec<u8>,
    version: Version,
}

#[cfg(any(feature = "full", feature = "wasm-client"))]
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
}
