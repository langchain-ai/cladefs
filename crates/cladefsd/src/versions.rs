// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-wide single flight and bucket retention for named versions.
//!
//! Each live [`VersionReader`] holds an expiring storage-v8 [`ReaderPin`] managed by
//! [`PinKeeper`] (matching [`cladefs_core::read_only::ReadOnlyCell`]). An upgraded weak pointer
//! shares that reader across concurrent callers after re-authorizing against the trusted head;
//! once the last `Arc<VersionReader>` (and any provisional local fork holding its
//! [`local_cell::upload::VersionHold`]) drops, [`PinKeeper`] releases the pin with a bounded
//! best-effort `DELETE`, and the collector reaps any pin orphaned by a crash or outage after
//! `PIN_STALE` (10 min).

use crate::Daemon;
use crate::cells::{CellError, error_of};
use crate::storage::{daemon_bucket_on, part_cache};
use bucket_cell::layout::{self, Head, Origin};
use bucket_cell::object_bucket::RoutedBucket;
use bucket_cell::reader_pin::{PinKeeper, PinLease, ReaderPin};
use cladefs_core::read_only::VersionReader;
use cladefs_core::{CellId, Errno};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

type Key = (CellId, u64);
type Slot = Arc<AsyncMutex<Weak<VersionReader>>>;

/// Maximum simulated hold injected under BUGGIFY to widen the pin -> post-pin trusted-head check
/// window.
const BUGGIFY_HOLD: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct Versions {
    slots: Mutex<BTreeMap<Key, Slot>>,
}

impl Versions {
    pub(super) fn bytes(&self, daemon: &Daemon) -> u64 {
        let slots = self.slots.lock().unwrap().len() as u64;
        let layers = daemon
            .bucket
            .get()
            .and_then(|bucket| bucket_cell::Bucket::decoded(&**bucket))
            .map_or(0, bucket_cell::recovery::Decoded::reader_bytes);
        layers.saturating_add(
            slots.saturating_mul(std::mem::size_of::<(Key, VersionReader)>() as u64),
        )
    }

    pub(super) fn stats(&self) -> String {
        format!("version_readers={}", self.slots.lock().unwrap().len())
    }

    fn slot(&self, key: Key) -> Result<Slot, CellError> {
        let mut slots = self.slots.lock().unwrap();
        if let Some(slot) = slots.get(&key) {
            if Arc::strong_count(slot) > 1024 {
                return Err(Errno::EBUSY.into());
            }
            return Ok(slot.clone());
        }
        slots.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot.try_lock().map_or(true, |reader| reader.strong_count() != 0)
        });
        if slots.len() >= 4096 {
            return Err(Errno::EBUSY.into());
        }
        Ok(slots.entry(key).or_default().clone())
    }

    pub(super) async fn open(
        &self,
        daemon: &Arc<Daemon>,
        key: Key,
        tenant: Option<u64>,
    ) -> Result<Arc<VersionReader>, CellError> {
        self.open_inner(daemon, key, tenant, true).await
    }

    /// VM requests name uploaded versions only. A miss cannot force a writer to sync.
    pub(super) async fn open_uploaded(
        &self,
        daemon: &Arc<Daemon>,
        key: Key,
    ) -> Result<Arc<VersionReader>, CellError> {
        self.open_inner(daemon, key, None, false).await
    }

    async fn open_inner(
        &self,
        daemon: &Arc<Daemon>,
        key: Key,
        tenant: Option<u64>,
        sync_local: bool,
    ) -> Result<Arc<VersionReader>, CellError> {
        let (cell, version) = key;
        let slot = self.slot(key)?;
        let mut weak = slot.lock().await;
        // A halted reader (revoked KMS ring, expired/reaped pin, or retired) cannot be revived:
        // fall through to acquire a fresh ReaderPin and recover cleanly.
        let existing = weak.upgrade().filter(|reader| !reader.is_halted());
        let (head, origin) =
            admitted(daemon, key, tenant, sync_local && existing.is_none()).await?;
        if let Some(reader) = existing {
            if reader.origin() != origin || Some(reader.kind()) != head.kind {
                return Err(Errno::ESTALE.into());
            }
            reader.info()?;
            return Ok(reader);
        }
        let bucket = daemon_bucket_on(daemon)?;
        let cache = part_cache(daemon)?;
        let runtime = cladefs_core::bucket::runtime_on(&daemon.host).map_err(|failure| {
            error_of(
                format_args!("opening bucket runtime for version {version:x} of {cell}"),
                cladefs_core::Error::from(failure),
            )
        })?;
        let acquired_at = PinLease::now();
        let pin = ReaderPin::acquire(&*bucket, origin.parent, origin.at).await.map_err(|err| {
            error_of(
                format_args!("acquiring reader pin for version {version:x} of {cell}"),
                cladefs_core::Error::new(err),
            )
        })?;
        let pin_guard = PinGuard::new(runtime.handle.clone(), bucket.clone(), pin);
        // BUGGIFY: widen the pin -> post-pin trusted-head check window so concurrent version
        // drops and collector passes exercise post-pin verification and cleanup.
        bucket_cell::buggify::maybe_yield("versions::after_pin").await;
        if bucket_cell::buggify!(0.1) {
            bucket_cell::buggify::hold(BUGGIFY_HOLD).await;
        }
        // Survey reads the trusted head before listing `refs/`. If this check still sees the name,
        // every survey missing it must see our pin.
        let (checked, current) = match admitted(daemon, key, tenant, false).await {
            Ok(admitted) => admitted,
            Err(err) => {
                pin_guard.release().await;
                return Err(err);
            }
        };
        let lease = PinLease::new(acquired_at);
        if origin != current || checked.kind != head.kind || lease.is_expired_at(PinLease::now()) {
            pin_guard.release().await;
            return Err(Errno::ESTALE.into());
        }
        let pin = pin_guard.take();
        let keeper = Arc::new(PinKeeper::start(&runtime.handle, bucket.clone(), pin, lease));
        let hold = local_cell::upload::VersionHold::pin(Arc::clone(&keeper));
        let reader = match VersionReader::recover(
            daemon.host.clone(),
            bucket,
            cell,
            version,
            checked,
            cache,
            hold,
        )
        .await
        {
            Ok(reader) => reader,
            Err(err) => {
                PinKeeper::release_arc(keeper).await;
                return Err(error_of(format_args!("reading version {version:x} of {cell}"), err));
            }
        };
        drop(keeper);
        if let Some(arena) = reader.arena() {
            crate::memory::register_version(daemon, cell.tenant, arena);
        }
        let reader = Arc::new(reader);
        *weak = Arc::downgrade(&reader);
        Ok(reader)
    }
}

/// Releases an unverified [`ReaderPin`] asynchronously if an open future is dropped mid-check.
struct PinGuard {
    runtime: tokio::runtime::Handle,
    bucket: Arc<RoutedBucket>,
    pin: Option<ReaderPin>,
    incarnation: node_local::Incarnation,
}

impl PinGuard {
    fn new(runtime: tokio::runtime::Handle, bucket: Arc<RoutedBucket>, pin: ReaderPin) -> Self {
        Self { runtime, bucket, pin: Some(pin), incarnation: node_local::Incarnation::now() }
    }

    fn take(mut self) -> ReaderPin {
        self.pin.take().expect("pin guard taken once")
    }

    async fn release(mut self) {
        if let Some(pin) = self.pin.take() {
            pin.release_best_effort(&*self.bucket).await;
        }
    }
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        if let Some(pin) = self.pin.take() {
            let bucket = self.bucket.clone();
            drop(self.runtime.spawn(async move {
                pin.release_best_effort(&*bucket).await;
            }));
        }
    }
}

async fn admitted(
    daemon: &Arc<Daemon>,
    (cell, version): Key,
    tenant: Option<u64>,
    sync_local: bool,
) -> Result<(Head, Origin), CellError> {
    let foreign = tenant.is_some_and(|t| t != cell.tenant);
    let absent = if foreign { Errno::EACCES } else { Errno::ENOENT };
    if cladefs_core::bucket::is_forgotten_on(&daemon.host, cell)
        || tenant.is_some_and(|tenant| {
            cladefs_core::bucket::is_forgotten_on(&daemon.host, CellId { tenant, id: 0 })
        })
    {
        return Err(Errno::EACCES.into());
    }
    let mut head = crate::cells::read_head(&crate::cells::read_trusted(daemon, cell).await?)?;
    if sync_local && !foreign && head.as_ref().and_then(|h| h.version(version)).is_none() {
        crate::cells::upload_pending(daemon, cell, version).await?;
        head = crate::cells::read_head(&crate::cells::read_trusted(daemon, cell).await?)?;
    }
    let head = head.filter(|h| !h.deleted()).ok_or(absent)?;
    if head.shredded {
        return Err(Errno::EACCES.into());
    }
    let named = head.version(version).ok_or(absent)?;
    if layout::crosses(cell, tenant.unwrap_or(cell.tenant)) && !named.shared {
        return Err(Errno::EACCES.into());
    }
    let origin = Origin { parent: cell, at: named.at, epoch: named.epoch };
    Ok((head, origin))
}
