// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: pure in-memory read-only open of a cell's latest uploaded bucket state, with no local
//! cell directory, no placement/fencing token, and no head writes (board 16957).
//!
//! Opening recovers the cell's latest uploaded state from the bucket via a trusted head read,
//! acquires an expiring GC pin (`<C>refs/<at>/reader-pins/<run>`) to keep that state from being
//! collected while open, and re-verifies the head after the pin lands so no concurrent collector
//! pass can delete objects needed by the snapshot.
//!
//! A background task on the host's bucket runtime periodically refreshes the pin (within the
//! 10-minute bucket-clock TTL) and deletes it on close. The snapshot enforces a local monotonic
//! lease deadline (`PIN_LIVE`, 9 minutes — a 1-minute safety margin before `PIN_STALE`) and halts
//! (`ESTALE`) without sending further refreshes if it cannot confirm a renewal in time or if a
//! refresh observes that the pin was reaped, so reads never observe reclaimed segments.

use crate::cache::{CachedExtent, CachedIn};
use crate::dax::{Dax, DaxWindow, SecondStage, Source, WindowChangeKind, WindowChanges};
use crate::error::{Errno, Error, Result};
use crate::halt::{CellMutex, Halt};
use crate::memory::{VolatileSliceMut, scatter};
use crate::open_cell::{ExtentInfo, MappingContents, PreparedDax, WindowMapping};
use crate::pages::{Arena, ArenaId};
use crate::stats::{self, Counter};
use bucket_cell::Bucket as _;
use bucket_cell::cell::Kind;
use bucket_cell::keys::{CellKeys, Ring, RingHold};
use bucket_cell::layout::CellId;
use bucket_cell::object_bucket::RoutedBucket;
use bucket_cell::reader_pin::{PIN_LIVE_MS, PIN_REFRESH, ReaderPin};
use bucket_cell::recovery::State;
use extent_device::{ExtentId, NoExtent};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

#[cfg(madsim)]
type Monotonic = tokio::time::Instant;
#[cfg(not(madsim))]
type Monotonic = std::time::Instant;

/// Maximum open retry attempts when the cell head advances or is mid-take during open.
const MAX_OPEN_RETRIES: usize = 8;

/// Retry interval when a background pin refresh hits a transient bucket error.
const TRANSIENT_REFRESH_RETRY: Duration = Duration::from_secs(5);

/// Maximum simulated hold injected under BUGGIFY to widen read-only open and refresh race windows.
const BUGGIFY_HOLD: Duration = Duration::from_secs(2);

/// Maximum extent size enforced on read ranges (matching [`crate::OpenCell::MAX_EXTENT`]).
const MAX_EXTENT: u64 = 1 << 30;

/// Piece size for chunked reads (matching [`crate::OpenCell`]).
const READ_PIECE: usize = 1 << 20;

/// Local monotonic lease tracking the start of the last confirmed pin write (`acquire` or
/// `refresh`). Once `now - confirmed >= PIN_LIVE_MS`, the reader halts (`ESTALE`) and refuses to
/// send or accept further refreshes so it can never resurrect a pin the collector has already
/// decided to reap (review 1006 #5606).
struct PinLease {
    base: Monotonic,
    /// Milliseconds since `base` when the last confirmed pin write was sent (before the RPC).
    confirmed_ms: AtomicU64,
}

impl PinLease {
    fn new(acquired_at: Monotonic) -> Self {
        Self { base: acquired_at, confirmed_ms: AtomicU64::new(0) }
    }

    fn elapsed_ms(&self, now: Monotonic) -> u64 {
        let ms = now.saturating_duration_since(self.base).as_millis();
        u64::try_from(ms).unwrap_or(u64::MAX)
    }

    fn is_expired_at(&self, now: Monotonic) -> bool {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        self.elapsed_ms(now).saturating_sub(confirmed) >= PIN_LIVE_MS
    }

    fn remaining_at(&self, now: Monotonic) -> Duration {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        let age = self.elapsed_ms(now).saturating_sub(confirmed);
        Duration::from_millis(PIN_LIVE_MS.saturating_sub(age))
    }

    fn next_refresh_wait(&self, now: Monotonic) -> Duration {
        let confirmed = self.confirmed_ms.load(Ordering::Acquire);
        let age = Duration::from_millis(self.elapsed_ms(now).saturating_sub(confirmed));
        PIN_REFRESH.saturating_sub(age).min(self.remaining_at(now))
    }

    /// Accepts a completed refresh only if `done` is still strictly within the previous lease
    /// window (`done - prev_confirmed < PIN_LIVE_MS`). If so, advances `confirmed_ms` to `sent`
    /// (captured before the RPC left the host) and returns `true`; otherwise returns `false`.
    fn confirm_refresh(&self, sent: Monotonic, done: Monotonic) -> bool {
        let prev = self.confirmed_ms.load(Ordering::Acquire);
        if self.elapsed_ms(done).saturating_sub(prev) >= PIN_LIVE_MS {
            return false;
        }
        let sent_ms = self.elapsed_ms(sent);
        self.confirmed_ms.fetch_max(sent_ms, Ordering::Release);
        true
    }
}

/// Immutable in-memory snapshot state shared with [`crate::cache::ExtentCache`] holders so cached
/// extents can page in through [`crate::bucket::HostFetcher`] without any local cell directory.
pub(crate) struct BucketSnapshot {
    cell: CellId,
    state: Arc<State>,
    keys: Arc<Ring>,
    /// Local monotonic deadline for the active GC pin (`None` only for empty root cells with no
    /// segments or origin).
    pin_lease: Option<PinLease>,
    /// Set if the background GC pin was reaped or exceeded its local lease deadline.
    pin_lost: AtomicBool,
}

impl BucketSnapshot {
    pub(crate) fn cell_id(&self) -> CellId {
        self.cell
    }

    pub(crate) fn halt_pin_lost(&self) {
        self.pin_lost.store(true, Ordering::Release);
    }

    pub(crate) fn is_pin_lost(&self) -> bool {
        self.pin_lost.load(Ordering::Acquire)
    }

    fn is_lease_expired_at(&self, now: Monotonic) -> bool {
        self.pin_lease.as_ref().is_some_and(|lease| lease.is_expired_at(now))
    }

    fn lease_remaining_at(&self, now: Monotonic) -> Duration {
        self.pin_lease.as_ref().map_or(PIN_REFRESH, |lease| lease.remaining_at(now))
    }

    fn next_refresh_wait(&self, now: Monotonic) -> Duration {
        self.pin_lease.as_ref().map_or(PIN_REFRESH, |lease| lease.next_refresh_wait(now))
    }

    fn confirm_refresh(&self, sent: Monotonic, done: Monotonic) -> bool {
        self.pin_lease.as_ref().is_none_or(|lease| lease.confirm_refresh(sent, done))
    }

    fn check_live(&self) -> Result<()> {
        if self.keys.is_revoked() {
            return Err(Errno::EACCES);
        }
        if self.is_pin_lost() {
            return Err(Errno::ESTALE);
        }
        if self.is_lease_expired_at(Monotonic::now()) {
            self.halt_pin_lost();
            return Err(Errno::ESTALE);
        }
        Ok(())
    }

    pub(crate) fn has_extent(&self, extent: ExtentId) -> bool {
        self.check_live().is_ok() && self.state.extents.contains_key(&extent)
    }

    pub(crate) fn extent_len(&self, extent: ExtentId) -> Option<u64> {
        self.state.extents.get(&extent).map(|loc| loc.len)
    }

    pub(crate) fn place(&self, extent: ExtentId) -> anyhow::Result<Option<local_cell::Place>> {
        self.check_live().map_err(anyhow::Error::new)?;
        Ok(self.state.extents.get(&extent).cloned().map(local_cell::Place::Bucket))
    }

    pub(crate) fn read_local(
        &self,
        extent: ExtentId,
        _offset: u64,
        _buf: &mut [u8],
    ) -> anyhow::Result<()> {
        self.check_live().map_err(anyhow::Error::new)?;
        match self.state.extents.get(&extent) {
            Some(location) => Err(anyhow::Error::new(local_cell::BucketData {
                extent,
                location: location.clone(),
            })),
            None => Err(anyhow::Error::new(NoExtent(extent))),
        }
    }
}

/// Active GC pin lifecycle owned by a [`ReadOnlyCell`].
struct PinKeeper {
    key: String,
    stop: Arc<Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
    incarnation: node_local::Incarnation,
}

impl PinKeeper {
    fn start(
        runtime: &tokio::runtime::Handle,
        bucket: Arc<RoutedBucket>,
        mut pin: ReaderPin,
        snapshot: Arc<BucketSnapshot>,
    ) -> Self {
        let key = pin.key().to_owned();
        let stop = Arc::new(Notify::new());
        let stop_rx = Arc::clone(&stop);
        let incarnation = node_local::Incarnation::now();
        let task = runtime.spawn(async move {
            let next_wait = |now: Monotonic| {
                let wait = snapshot.next_refresh_wait(now);
                if bucket_cell::buggify!(0.25) {
                    wait.min(Duration::from_secs(1))
                } else {
                    wait
                }
            };
            let mut wait = next_wait(Monotonic::now());
            loop {
                tokio::select! {
                    biased;
                    () = stop_rx.notified() => break,
                    () = tokio::time::sleep(wait) => {
                        if snapshot.is_pin_lost() {
                            break;
                        }
                        let sent = Monotonic::now();
                        let remaining = snapshot.lease_remaining_at(sent);
                        if remaining.is_zero() {
                            log::warn!(
                                "cladefs: reader pin {} for cell {} exceeded local lease deadline; halting snapshot",
                                pin.key(),
                                pin.cell(),
                            );
                            bucket_cell::buggify::probe("read_only_pin_lease_expired");
                            snapshot.halt_pin_lost();
                            return;
                        }
                        let refresh = async {
                            bucket_cell::buggify::maybe_yield("read_only::before_refresh").await;
                            if bucket_cell::buggify!(0.25) {
                                bucket_cell::buggify::hold(BUGGIFY_HOLD).await;
                            }
                            pin.refresh(&*bucket).await
                        };
                        match tokio::time::timeout(remaining, refresh).await {
                            Ok(Ok(true)) => {
                                let done = Monotonic::now();
                                if !snapshot.confirm_refresh(sent, done) || snapshot.is_pin_lost() {
                                    log::warn!(
                                        "cladefs: reader pin {} for cell {} refresh completed past local lease deadline; halting snapshot",
                                        pin.key(),
                                        pin.cell(),
                                    );
                                    bucket_cell::buggify::probe("read_only_pin_lease_expired");
                                    snapshot.halt_pin_lost();
                                    break;
                                }
                                bucket_cell::buggify::probe("read_only_pin_refreshed");
                                wait = next_wait(done);
                            }
                            Ok(Ok(false)) => {
                                log::warn!(
                                    "cladefs: reader pin {} for cell {} was reaped; halting snapshot",
                                    pin.key(),
                                    pin.cell(),
                                );
                                bucket_cell::buggify::probe("read_only_pin_reaped");
                                snapshot.halt_pin_lost();
                                return;
                            }
                            Ok(Err(err)) => {
                                let now = Monotonic::now();
                                if snapshot.is_lease_expired_at(now) {
                                    log::warn!(
                                        "cladefs: reader pin {} for cell {} exceeded local lease deadline during refresh error ({err}); halting snapshot",
                                        pin.key(),
                                        pin.cell(),
                                    );
                                    bucket_cell::buggify::probe("read_only_pin_lease_expired");
                                    snapshot.halt_pin_lost();
                                    return;
                                }
                                log::warn!(
                                    "cladefs: refreshing reader pin {} for cell {}: {err}",
                                    pin.key(),
                                    pin.cell(),
                                );
                                wait = TRANSIENT_REFRESH_RETRY.min(snapshot.lease_remaining_at(now));
                            }
                            // A timeout halts the snapshot just like an expired lease.
                            Err(_) => {
                                log::warn!(
                                    "cladefs: reader pin {} for cell {} refresh timed out at local lease deadline; halting snapshot",
                                    pin.key(),
                                    pin.cell(),
                                );
                                bucket_cell::buggify::probe("read_only_pin_lease_expired");
                                snapshot.halt_pin_lost();
                                return;
                            }
                        }
                    }
                }
            }
            let pin_key = pin.key().to_owned();
            let pin_cell = pin.cell();
            if let Err(err) = pin.release(&*bucket).await {
                log::warn!(
                    "cladefs: releasing reader pin {pin_key} for cell {pin_cell}: {err}",
                );
            }
        });
        Self { key, stop, task: Some(task), incarnation }
    }

    async fn close(mut self) {
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        self.stop.notify_one();
        if let Some(task) = self.task.take() {
            // Best-effort join: cancellation or panic already logged inside the task.
            let _ = task.await;
        }
    }
}

impl Drop for PinKeeper {
    fn drop(&mut self) {
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        // Wake the background task so it deletes the pin asynchronously without blocking Drop.
        self.stop.notify_one();
    }
}

/// A named cut has one recovered extent map, one private arena and a
/// non-expiring reference. The extent cache can retain metadata after the
/// last reader closes, but never owns the reference.
pub struct VersionReader {
    reader: ReadOnlyCell,
    source: local_cell::upload::VersionSource,
    public: std::collections::BTreeSet<u64>,
}

impl std::ops::Deref for VersionReader {
    type Target = ReadOnlyCell;
    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}

impl VersionReader {
    /// The caller published protection and revalidated this trusted head.
    pub async fn recover(
        host: Arc<crate::Host>,
        bucket: Arc<RoutedBucket>,
        cell: CellId,
        version: u64,
        head: bucket_cell::layout::Head,
        cache: Option<Arc<bucket_cell::cache::Cache>>,
        protection: Arc<dyn Send + Sync>,
    ) -> Result<Self, Error> {
        let kind = head.kind.ok_or(Errno::ENOENT)?;
        let runtime = crate::bucket::runtime_on(&host).map_err(failure_err)?;
        let (source, ring) = local_cell::upload::VersionSource::recover(
            bucket.clone(),
            cell,
            head,
            version,
            &runtime,
            protection,
        )
        .await
        .map_err(failure_err)?;
        if let Some(decoded) = bucket.decoded() {
            decoded.track_version(source.state());
        }
        let keys = runtime.keys.ring.hold(ring.clone());
        let halt =
            Halt::new_on(&host, std::path::Path::new(&format!("version:{cell}/{version}")), cell);
        // Pair registration with forget_on and on_kms_revoked_on, as in ReadOnlyCell::open.
        std::sync::atomic::fence(Ordering::SeqCst);
        if ring.is_revoked() || crate::bucket::is_forgotten_on(&host, cell) {
            return Err(Errno::EACCES.into());
        }
        let fetcher =
            crate::bucket::HostFetcher::new_on(&host, bucket, cache).map_err(failure_err)?;
        let public = match crate::host_cell::version_made_of_on(&host, cell, version) {
            Some(path) => host_fs::blocking_async(|| crate::cell_dir::public_cells(&path)).await?,
            None => Default::default(),
        };
        let state = source.state().clone();
        let used = state
            .extents
            .values()
            .try_fold(0u64, |n, loc| n.checked_add(loc.len))
            .ok_or(Errno::EIO)?;
        let capacity =
            state.capacity.unwrap_or(used).max(used).max(u64::from(crate::OpenCell::BLOCK_SIZE));
        let arena = Some(Arena::new_on(&host).map_err(Error::new)?);
        let snapshot = Arc::new(BucketSnapshot {
            cell,
            state,
            keys: ring,
            pin_lease: None,
            pin_lost: AtomicBool::new(false),
        });
        let reader = ReadOnlyCell {
            host,
            kind,
            capacity,
            used,
            snapshot,
            arena,
            fetcher,
            _keys: keys,
            pin: None,
            dax: CellMutex::new("version dax", None),
            changes: CellMutex::new("version window changes", WindowChanges::default()),
            halt,
        };
        reader.check_live()?;
        Ok(Self { reader, source, public })
    }

    pub fn origin(&self) -> bucket_cell::layout::Origin {
        self.source.origin()
    }

    /// Returns this version reader's private slab arena, if allocated.
    pub fn arena(&self) -> Option<&Arc<Arena>> {
        self.reader.arena.as_ref()
    }

    /// Opens an independent [`ReadOnlyCell`] view sharing this version's recovered snapshot,
    /// private arena, and fetcher, with its own DAX window slot so concurrent VM-socket exports
    /// (such as `Serve9p` and `ServeNfs` on the same version) each attach their own DAX window.
    pub fn open_view(&self) -> Result<ReadOnlyCell> {
        self.reader.check_live()?;
        let runtime = crate::bucket::runtime_on(&self.reader.host).map_err(|_| Errno::EIO)?;
        let keys = runtime.keys.ring.hold(self.reader.snapshot.keys.clone());
        let halt = Halt::new_on(
            &self.reader.host,
            std::path::Path::new(&format!("version-view:{}", self.reader.snapshot.cell)),
            self.reader.snapshot.cell,
        );
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.reader.snapshot.keys.is_revoked()
            || crate::bucket::is_forgotten_on(&self.reader.host, self.reader.snapshot.cell)
        {
            return Err(Errno::EACCES);
        }
        Ok(ReadOnlyCell {
            host: Arc::clone(&self.reader.host),
            kind: self.reader.kind,
            capacity: self.reader.capacity,
            used: self.reader.used,
            snapshot: Arc::clone(&self.reader.snapshot),
            arena: self.reader.arena.clone(),
            fetcher: Arc::clone(&self.reader.fetcher),
            _keys: keys,
            pin: None,
            dax: CellMutex::new("version dax", None),
            changes: CellMutex::new("version window changes", WindowChanges::default()),
            halt,
        })
    }

    pub async fn read_uncached(
        &self,
        extent: ExtentId,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        self.check_live()?;
        let location = self.snapshot.state.extents.get(&extent).ok_or(Errno::ENOENT)?;
        let len = data.len() as u64;
        if offset.checked_add(len).is_none_or(|end| end > MAX_EXTENT) {
            return Err(Errno::EINVAL);
        }
        stats::add(Counter::Reads, 1);
        stats::add(Counter::ReadBytes, len);
        stats::add(Counter::ReadStoredBytes, len);
        let count = location.len.saturating_sub(offset).min(len);
        if count > 0 {
            let read = self
                .fetcher
                .read_chunks(extent, location.clone(), offset, count)
                .await
                .map_err(|err| crate::bucket::errno(&err).unwrap_or(Errno::EIO))?;
            if read.copy_into(&mut data[..count as usize]) != count as usize {
                return Err(Errno::EIO);
            }
        }
        data[count as usize..].fill(0);
        self.check_live()
    }

    fn list_range(&self, extent: ExtentId, offset: u64, len: u64) -> Result<(u64, u64)> {
        self.check_live()?;
        let extent_len = self.extent_len(extent).ok_or(Errno::ENOENT)?;
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        Ok((extent_len, end.min(extent_len.next_multiple_of(unit)).saturating_sub(offset)))
    }

    /// Resolve a resident version extent without scheduling a cold fault.
    pub fn try_extent_for_list_hot(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>> {
        let (_, within) = self.list_range(extent, offset, len)?;
        let cached = self.host.cache().try_cached_holder(
            &crate::cache::ExtentHolder::Snapshot(self.snapshot.clone()),
            CachedIn::Arena(self.arena_id()),
            Some(&self.fetcher),
            extent,
        );
        self.check_live()?;
        Ok(cached.map(|cached| (cached, within)))
    }

    pub async fn extent_for_list(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        let (extent_len, within) = self.list_range(extent, offset, len)?;
        let cached = self.cached(extent, extent_len).await?;
        self.check_live()?;
        Ok((cached, within))
    }

    pub(crate) fn extents(&self) -> impl ExactSizeIterator<Item = (ExtentId, u64)> + '_ {
        self.snapshot.state.extents.iter().map(|(extent, loc)| (*extent, loc.len))
    }

    fn base(&self, path: &std::path::Path) -> Result<crate::host_cell::ChildBase, Error> {
        self.check_live()?;
        Ok(crate::host_cell::ChildBase {
            capacity: self.capacity,
            kind: self.kind(),
            url: crate::host_cell::bucket_for_on(&self.host, path).map_err(Error::new)?,
        })
    }

    fn child(cell: CellId) -> bucket_cell::layout::Child {
        bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        }
    }

    pub async fn fork_local(
        &self,
        path: &std::path::Path,
        (cell, token): (CellId, Option<u64>),
        opening: crate::Opening,
    ) -> Result<crate::OpenCell, Error> {
        let child = Self::child(cell);
        let base = self.base(path)?;
        let fork = self.source.local_fork(child).await?;
        let opened = Box::pin(crate::host_cell::fork_local_with_on(
            &self.host,
            base,
            (path, child, token),
            |m| crate::cell_dir::inherit_version(&self.public, m),
            opening.keeping.clone(),
            fork,
        ))
        .await?;
        Box::pin(crate::OpenCell::new(path, opened, opening)).await
    }

    pub async fn fork_into(&self, path: &std::path::Path, cell: CellId) -> Result<(), Error> {
        crate::host_cell::fork_with_on(
            &self.host,
            self.base(path)?,
            crate::host_cell::ForkSource::Named(&self.source),
            path,
            Self::child(cell),
            |m| crate::cell_dir::inherit_version(&self.public, m),
            |child, keys| self.source.forked(child, keys),
        )
        .await
    }

    pub async fn fork(&self, path: &std::path::Path, tenant: u64) -> Result<CellId, Error> {
        let cell = crate::host_cell::new_cell(self.source.bucket(), tenant).await?;
        self.fork_into(path, cell).await?;
        Ok(cell)
    }

    pub fn retire(&self) {
        // Every open view shares the snapshot but has its own DAX halt state.
        self.snapshot.halt_pin_lost();
        self.halt.halt(|| "version reader incarnation decommissioned".to_owned());
    }

    pub(crate) fn source(&self) -> &local_cell::upload::VersionSource {
        &self.source
    }

    pub fn warm_base(self: &Arc<Self>) -> bool {
        if self.check_live().is_err() {
            return false;
        }
        self.host.hydrator().warm_named(self.clone(), &self.fetcher)
    }

    pub fn prefetch_forks_prediction(self: &Arc<Self>, tenant: u64) {
        if self.check_live().is_ok() && self.fetcher.keeps_parts() {
            crate::evidence::prefetch_named(
                &self.host,
                self.clone(),
                tenant,
                self.snapshot.keys.clone(),
                self.fetcher.clone(),
            );
        }
    }

    pub async fn fork_ephemeral_in(
        &self,
        dir: &std::path::Path,
        tenant: u64,
    ) -> Result<(CellId, std::path::PathBuf), Error> {
        let cell = crate::host_cell::new_cell(self.source.bucket(), tenant).await?;
        let path = dir.join(base32_id::Padded(cell.id).to_string());
        self.ephemeral_to(&path, cell).await?;
        Ok((cell, path))
    }

    pub async fn fork_ephemeral(
        &self,
        path: &std::path::Path,
        tenant: u64,
    ) -> Result<CellId, Error> {
        let cell = crate::host_cell::new_cell(self.source.bucket(), tenant).await?;
        self.ephemeral_to(path, cell).await?;
        Ok(cell)
    }

    async fn ephemeral_to(&self, path: &std::path::Path, cell: CellId) -> Result<(), Error> {
        crate::host_cell::fork_ephemeral_from(
            &self.host,
            self.base(path)?,
            &self.source,
            path,
            Self::child(cell),
            |m| crate::cell_dir::inherit_version(&self.public, m),
        )
        .await
    }
}

/// A pure in-memory read-only snapshot of a cell's latest uploaded bucket state (board 16957).
pub struct ReadOnlyCell {
    pub host: Arc<crate::Host>,
    kind: Kind,
    capacity: u64,
    used: u64,
    snapshot: Arc<BucketSnapshot>,
    arena: Option<Arc<Arena>>,
    fetcher: Arc<crate::bucket::HostFetcher>,
    _keys: RingHold,
    pin: Option<PinKeeper>,
    dax: CellMutex<Option<Dax>>,
    changes: CellMutex<WindowChanges>,
    halt: Halt,
}

impl ReadOnlyCell {
    /// Opens `cell` in `bucket` strictly read-only at its latest uploaded state without placing it,
    /// creating a local directory, or modifying its head.
    ///
    /// - Refuses buckets not yet ratcheted to [`bucket_cell::layout::STORAGE_READER_PINS`]
    ///   (`ENOTSUP`).
    /// - Refuses missing, deleted, or in-progress forking cells (`ENOENT`).
    /// - Refuses shredded or host-forgotten cells (`EACCES`).
    /// - Refuses cells whose kind does not match `expected_kind` (`EINVAL`).
    pub async fn open(
        host: Arc<crate::Host>,
        bucket: Arc<RoutedBucket>,
        cell: CellId,
        expected_kind: Kind,
        arena: Option<Arc<Arena>>,
        part_cache: Option<Arc<bucket_cell::cache::Cache>>,
    ) -> Result<Self, Error> {
        if crate::bucket::is_forgotten_on(&host, cell) {
            return Err(Errno::EACCES.into());
        }
        let storage = bucket.storage_for(cell).await.map_err(bucket_err)?;
        if storage < bucket_cell::layout::STORAGE_READER_PINS {
            return Err(Errno::ENOTSUP.into());
        }
        let runtime = crate::bucket::runtime_on(&host).map_err(failure_err)?;

        for attempt in 0..MAX_OPEN_RETRIES {
            let read = match bucket_cell::states::read_trusted(&*bucket, cell).await {
                Ok(read) => read,
                Err(bucket_cell::Error::Raced) => {
                    if attempt + 1 < MAX_OPEN_RETRIES {
                        bucket.pause(attempt as u32 + 1).await;
                    }
                    continue;
                }
                Err(err) => return Err(bucket_err(err)),
            };
            let Some(found) = read.head().map_err(bucket_err)? else {
                return Err(Errno::ENOENT.into());
            };
            if found.deleted() || found.forking().is_some() {
                return Err(Errno::ENOENT.into());
            }
            if found.shredded {
                return Err(Errno::EACCES.into());
            }
            if found.kind != Some(expected_kind) {
                return Err(Errno::EINVAL.into());
            }
            if found.mid_take() {
                if attempt + 1 < MAX_OPEN_RETRIES {
                    bucket.pause(attempt as u32 + 1).await;
                }
                continue;
            }
            let has_deks = !found.deks.is_empty();
            let cell_keys = CellKeys::fresh(cell, &found, runtime.keys.kms.clone());
            let ring = bucket_cell::keys::ring(&*bucket, &cell_keys, cell, &found, has_deks)
                .await
                .map_err(bucket_err)?;
            let recovered = bucket_cell::recovery::recover_under_from(
                &*bucket,
                cell,
                found.origin(),
                Some(found.clone()),
                &ring,
            )
            .await
            .map_err(bucket_err)?;
            if !bucket_cell::head::unchanged(Some(&found), recovered.head.as_ref()) {
                continue;
            }
            fail::fail_point!("read_only::before_pin");
            // Widen the recovery -> pin window under simulation so concurrent EpochState commits,
            // checkpoints, and collector passes exercise the post-pin verification retry path.
            bucket_cell::buggify::maybe_yield("read_only::before_pin").await;
            if bucket_cell::buggify!(0.3) {
                bucket_cell::buggify::hold(BUGGIFY_HOLD).await;
            }
            // Pin the recovered state before returning so no collector pass can reap objects
            // belonging to `recovered.state` while this open is alive:
            // - If `recovered.end() > 0`, pin `(cell, recovered.end() - 1)`: keeps `cell`'s own
            //   segments up to `at` and keeps `cell` non-dead (preserving any parent origin
            //   reference even if `cell` is later deleted).
            // - If `recovered.end() == 0` and `cell` is a fork (`found.origin()`), pin
            //   `(origin.parent, origin.at)` directly so deleting the untouched fork cannot let
            //   the collector retire its reference and reclaim the parent's origin segments
            //   (review 1004 #5602).
            let pin_target = if recovered.end() > 0 {
                Some((cell, recovered.end() - 1))
            } else {
                found.origin().map(|origin| (origin.parent, origin.at))
            };
            let pin_and_lease = if let Some((pin_cell, at)) = pin_target {
                let acquired_at = Monotonic::now();
                let pin = ReaderPin::acquire(&*bucket, pin_cell, at).await.map_err(bucket_err)?;
                // Widen the pin -> post-pin `states::read_trusted` window under simulation.
                bucket_cell::buggify::maybe_yield("read_only::after_pin").await;
                if bucket_cell::buggify!(0.3) {
                    bucket_cell::buggify::hold(BUGGIFY_HOLD).await;
                }
                // Re-verify the trusted head (including newest `EpochState` for format 39+ cells)
                // after the pin write landed (review 1004 #5601): because the collector reads the
                // trusted head BEFORE listing `refs/`, an unchanged trusted head guarantees every
                // concurrent collector pass either saw our pin or saw no newer checkpoint/deletion
                // that could reclaim `recovered.state`.
                let after = match bucket_cell::states::read_trusted(&*bucket, cell).await {
                    Ok(after) => after,
                    Err(bucket_cell::Error::Raced) => {
                        // Preserve the open error. An unreleased pin expires with its lease.
                        let _ = pin.release(&*bucket).await;
                        if attempt + 1 < MAX_OPEN_RETRIES {
                            bucket.pause(attempt as u32 + 1).await;
                        }
                        continue;
                    }
                    Err(err) => {
                        // Best-effort cleanup of unverified pin; GC reaps after PIN_STALE if lost.
                        let _ = pin.release(&*bucket).await;
                        return Err(bucket_err(err));
                    }
                };
                let after_head = match after.head() {
                    Ok(h) => h,
                    Err(err) => {
                        // Preserve the open error. An unreleased pin expires with its lease.
                        let _ = pin.release(&*bucket).await;
                        return Err(bucket_err(err));
                    }
                };
                let head_same = after_head.as_ref().is_some_and(|now| {
                    !now.deleted()
                        && !now.shredded
                        && bucket_cell::head::unchanged(Some(&found), Some(now))
                });
                let version_same = !found.of_states() || read.version() == after.version();
                let lease = PinLease::new(acquired_at);
                if !(head_same && version_same) || lease.is_expired_at(Monotonic::now()) {
                    bucket_cell::buggify::probe("read_only_open_retried");
                    // Preserve the open error. An unreleased pin expires with its lease.
                    let _ = pin.release(&*bucket).await;
                    continue;
                }
                Some((pin, lease))
            } else {
                None
            };

            let ring = if has_deks { ring } else { ring.for_version(cell) };
            let keys_hold = runtime.keys.ring.hold(Arc::clone(&ring));
            if crate::bucket::is_forgotten_on(&host, cell) {
                if let Some((pin, _)) = pin_and_lease {
                    // Preserve the open error. An unreleased pin expires with its lease.
                    let _ = pin.release(&*bucket).await;
                }
                return Err(Errno::EACCES.into());
            }

            let fetcher = match crate::bucket::HostFetcher::new_on(
                &host,
                Arc::clone(&bucket),
                part_cache.clone(),
            ) {
                Ok(fetcher) => fetcher,
                Err(failure) => {
                    if let Some((pin, _)) = pin_and_lease {
                        // Preserve the open error. An unreleased pin expires with its lease.
                        let _ = pin.release(&*bucket).await;
                    }
                    return Err(failure_err(failure));
                }
            };

            let halt =
                Halt::new_on(&host, std::path::Path::new(&format!("read-only:{cell}")), cell);
            // Close the TOCTOU window between registering `halt` in `host.halts` and concurrent
            // `bucket::forget_on` / `on_kms_revoked_on`, which publish refusal + revoke rings and
            // execute a `SeqCst` fence before scanning `host.halts`.
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            if ring.is_revoked() || crate::bucket::is_forgotten_on(&host, cell) {
                if let Some((pin, _)) = pin_and_lease {
                    // Preserve the open error. An unreleased pin expires with its lease.
                    let _ = pin.release(&*bucket).await;
                }
                return Err(Errno::EACCES.into());
            }
            if pin_and_lease
                .as_ref()
                .is_some_and(|(_, lease)| lease.is_expired_at(Monotonic::now()))
            {
                if let Some((pin, _)) = pin_and_lease {
                    // Preserve the open error. An unreleased pin expires with its lease.
                    let _ = pin.release(&*bucket).await;
                }
                continue;
            }
            let (pin, pin_lease) = match pin_and_lease {
                Some((pin, lease)) => (Some(pin), Some(lease)),
                None => (None, None),
            };

            let used: u64 = recovered.state.extents.values().map(|loc| loc.len).sum();
            let min_cap = crate::pages::page_size().max(u64::from(crate::OpenCell::BLOCK_SIZE));
            let capacity = recovered.state.capacity.unwrap_or(used).max(used).max(min_cap);
            let snapshot = Arc::new(BucketSnapshot {
                cell,
                state: Arc::new(recovered.state),
                keys: ring,
                pin_lease,
                pin_lost: AtomicBool::new(false),
            });
            let pin_keeper = pin.map(|p| {
                PinKeeper::start(&runtime.handle, Arc::clone(&bucket), p, Arc::clone(&snapshot))
            });
            bucket_cell::buggify::probe("read_only_opened");

            return Ok(Self {
                host,
                kind: expected_kind,
                capacity,
                used,
                snapshot,
                arena,
                fetcher,
                _keys: keys_hold,
                pin: pin_keeper,
                dax: CellMutex::new("readonly dax", None),
                changes: CellMutex::new("readonly window changes", WindowChanges::default()),
                halt,
            });
        }

        Err(Errno::ESTALE.into())
    }

    /// Closes this read-only snapshot, stopping its background pin renewal task and deleting its
    /// GC pin from the bucket.
    pub async fn close(mut self) {
        if let Some(pin) = self.pin.take() {
            pin.close().await;
        }
    }

    pub fn cell(&self) -> CellId {
        self.snapshot.cell
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn pin_key(&self) -> Option<&str> {
        self.pin.as_ref().map(|p| p.key.as_str())
    }

    pub fn is_halted(&self) -> bool {
        self.halted().is_some()
    }

    pub fn halted(&self) -> Option<Errno> {
        self.check_live().err()
    }

    fn arena_id(&self) -> ArenaId {
        self.arena.as_ref().map_or(ArenaId::DEFAULT, |a| a.id())
    }

    fn check_live(&self) -> Result<()> {
        self.halt.check()?;
        self.snapshot.check_live()
    }

    pub fn info(&self) -> Result<ExtentInfo> {
        self.check_live()?;
        Ok(ExtentInfo {
            capacity: self.capacity,
            used: self.used,
            available: self.capacity.saturating_sub(self.used),
            next_sequence: self.snapshot.state.next_sequence,
            sequence_floor: 0,
        })
    }

    pub fn root(&self) -> Result<Vec<u8>> {
        self.check_live()?;
        Ok(self.snapshot.state.root.clone().unwrap_or_default())
    }

    pub fn extent_len(&self, extent: ExtentId) -> Option<u64> {
        self.snapshot.extent_len(extent)
    }

    pub fn live_extents_since_page(&self, since: u64, limit: usize) -> Result<Vec<u64>> {
        self.check_live()?;
        let cell_id = self.snapshot.cell.id;
        let from = ExtentId { cell: cell_id, sequence: since };
        let mut out = Vec::new();
        for (extent, _) in self.snapshot.state.extents.range(from..) {
            if extent.cell != cell_id {
                break;
            }
            if out.len() >= limit {
                break;
            }
            out.push(extent.sequence);
        }
        Ok(out)
    }

    async fn cached(&self, extent: ExtentId, len: u64) -> Result<Arc<CachedExtent>> {
        self.host
            .cache()
            .cached_snapshot(
                &self.snapshot,
                CachedIn::Arena(self.arena_id()),
                Some(Arc::clone(&self.fetcher)),
                extent,
                len,
            )
            .await
    }

    pub async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<()> {
        let len = buffers.iter().map(VolatileSliceMut::len).sum::<usize>();
        stats::add(Counter::Reads, 1);
        stats::add(Counter::ReadBytes, len as u64);
        self.check_live()?;
        let extent_len = self.snapshot.extent_len(extent).ok_or(Errno::ENOENT)?;
        let end = offset.checked_add(len as u64).ok_or(Errno::EINVAL)?;
        if end > MAX_EXTENT {
            return Err(Errno::EINVAL);
        }
        let mut piece = vec![0u8; len.min(READ_PIECE)];
        let mut done = 0usize;
        loop {
            let data = &mut piece[..(len - done).min(READ_PIECE)];
            let at = offset.checked_add(done as u64).ok_or(Errno::EINVAL)?;
            self.check_live()?;
            let held = extent_len.saturating_sub(at).min(data.len() as u64) as usize;
            let (bytes, zeros) = data.split_at_mut(held);
            zeros.fill(0);
            if !bytes.is_empty() {
                let read_res = async {
                    let cached = self.cached(extent, extent_len).await?;
                    cached.read(at, bytes).await
                }
                .await;
                self.check_live()?;
                read_res?;
            } else {
                self.check_live()?;
            }
            scatter(buffers, done, data);
            done += data.len();
            if done == len {
                return Ok(());
            }
        }
    }

    /// Validates and prepares a non-copying read-only DAX window without installing it yet.
    pub fn prepare_dax_window(
        &self,
        size: u64,
        second_stage: Arc<dyn SecondStage>,
    ) -> Result<(PreparedDax, DaxWindow), Error> {
        self.check_live()?;
        let dax = self.dax.lock(&self.halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        drop(dax);
        let (new, window) = Dax::new_on(&self.host, self.arena_id(), size, Some(second_stage))?;
        Ok((PreparedDax(new), window))
    }

    /// Installs a read-only DAX window previously prepared by [`Self::prepare_dax_window`].
    pub fn install_prepared_dax(&self, prepared: PreparedDax) -> Result<(), Error> {
        self.check_live()?;
        let mut dax = self.dax.lock(&self.halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        *dax = Some(prepared.0);
        Ok(())
    }

    fn dax_range_checked(&self, window_offset: u64, len: u64) -> Result<()> {
        let unit = crate::dax::map_unit();
        let end = window_offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !window_offset.is_multiple_of(unit) || !len.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let dax = self.dax.lock(&self.halt)?;
        let size = dax.as_ref().ok_or(Errno::ENOSYS)?.size();
        if end > size {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    async fn resolve_mapping(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        self.check_live()?;
        let extent_len = self.snapshot.extent_len(extent).ok_or(Errno::ENOENT)?;
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached = match self.cached(extent, extent_len).await {
            Ok(cached) => {
                self.check_live()?;
                cached
            }
            Err(errno) => {
                self.check_live()?;
                return Err(errno);
            }
        };
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok((cached, within - offset))
    }

    pub async fn map(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let start = std::time::Instant::now();
        let mapped = async {
            self.dax_range_checked(window_offset, len)?;
            let (cached, within) = self.resolve_mapping(extent, offset, len).await?;
            self.check_live()?;
            let mut dax = self.dax.lock(&self.halt)?;
            let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
            if within > 0 {
                let cached = cached.current();
                let source: Arc<dyn Source> = cached.clone();
                dax.map(window_offset, &source, offset, within);
                if let Some(promoted) = cached.promoted_to() {
                    let promoted_source: Arc<dyn Source> = promoted;
                    dax.rebind(&source, promoted_source);
                }
            }
            if len > within {
                dax.map_zeros(window_offset + within, len - within);
            }
            Ok(())
        }
        .await;
        stats::count_since(Counter::Maps, Counter::MapNs, start);
        let result = mapped.as_ref().map(|_| ()).map_err(|errno| *errno);
        let change = WindowChangeKind::Map { extent, offset, result };
        self.changes.lock(&self.halt)?.record(window_offset, len, change);
        mapped
    }

    pub async fn map_many(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, false).await
    }

    pub async fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, true).await
    }

    async fn map_many_with(&self, mappings: &[WindowMapping], warm: bool) -> Result<()> {
        let start = std::time::Instant::now();
        let mut pieces = Vec::with_capacity(mappings.len());
        let mut piece_extents: Vec<(usize, Arc<CachedExtent>, u64, u64)> =
            Vec::with_capacity(mappings.len());
        let mut failed = None;

        for mapping in mappings {
            if let Err(errno) = self.dax_range_checked(mapping.window_offset, mapping.len) {
                failed = Some(errno);
                break;
            }
            match mapping.contents {
                MappingContents::Zeros => {
                    pieces.push(crate::dax::DaxMapping {
                        offset: mapping.window_offset,
                        len: mapping.len,
                        source: None,
                    });
                }
                MappingContents::Extent { extent, offset } => {
                    match self.resolve_mapping(extent, offset, mapping.len).await {
                        Ok((cached, within)) => {
                            if within > 0 {
                                let cached = cached.current();
                                let idx = pieces.len();
                                pieces.push(crate::dax::DaxMapping {
                                    offset: mapping.window_offset,
                                    len: within,
                                    source: Some((cached.clone() as Arc<dyn Source>, offset)),
                                });
                                piece_extents.push((idx, cached, offset, within));
                            }
                            if mapping.len > within {
                                pieces.push(crate::dax::DaxMapping {
                                    offset: mapping.window_offset + within,
                                    len: mapping.len - within,
                                    source: None,
                                });
                            }
                        }
                        Err(errno) => {
                            failed = Some(errno);
                            break;
                        }
                    }
                }
            }
        }

        if warm {
            for (_, cached, offset, within) in &piece_extents {
                if let Err(errno) = cached.warm(*offset, *within).await {
                    failed = Some(self.check_live().err().unwrap_or(errno));
                    break;
                }
            }
        }

        if !pieces.is_empty() {
            self.check_live()?;
            let mut dax = self.dax.lock(&self.halt)?;
            let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
            dax.map_many(&pieces);
            for (_, cached, _, _) in &piece_extents {
                if let Some(promoted) = cached.promoted_to() {
                    let from: Arc<dyn Source> = cached.clone();
                    let to: Arc<dyn Source> = promoted;
                    dax.rebind(&from, to);
                }
            }
        }
        stats::count_since(Counter::Maps, Counter::MapNs, start);
        match failed {
            Some(errno) => Err(errno),
            None => Ok(()),
        }
    }

    pub fn map_zeros_at(&self, window_offset: u64, len: u64) -> Result<()> {
        self.check_live()?;
        self.dax_range_checked(window_offset, len)?;
        let mut dax = self.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        dax.map_zeros(window_offset, len);
        self.changes.lock(&self.halt)?.record(window_offset, len, WindowChangeKind::Zeros);
        Ok(())
    }

    pub fn unmap(&self, window_offset: u64, len: u64) -> Result<()> {
        self.check_live()?;
        self.dax_range_checked(window_offset, len)?;
        let mut dax = self.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        dax.unmap(window_offset, len);
        self.changes.lock(&self.halt)?.record(window_offset, len, WindowChangeKind::Unmap);
        Ok(())
    }

    pub fn window_mappings(&self) -> Result<Vec<WindowMapping>> {
        self.check_live()?;
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, Dax::mappings))
    }

    pub fn refused(&self, window_offset: u64, what: &str) -> String {
        let mapped = self.describe_mapping(window_offset);
        let Ok(mut changes) = self.changes.lock(&self.halt) else {
            return format!("{mapped}; the read-only cell is halted");
        };
        let history = changes.of(window_offset);
        changes.refuse(window_offset, what, mapped.clone());
        format!("{mapped}; the page's latest MAPs and UNMAPs: {history:#?}")
    }

    fn describe_mapping(&self, window_offset: u64) -> String {
        let Ok(mappings) = self.window_mappings() else {
            return "the read-only cell is halted".into();
        };
        let mapping = mappings.into_iter().find(|mapping| {
            (mapping.window_offset..mapping.window_offset + mapping.len).contains(&window_offset)
        });
        let Some(mapping) = mapping else {
            return "nothing mapped".into();
        };
        let MappingContents::Extent { extent, offset } = mapping.contents else {
            return format!("zeros, {:#x} bytes from {:#x}", mapping.len, mapping.window_offset);
        };
        let stored = self.snapshot.extent_len(extent).map(|len| format!("{len:#x} bytes, sealed"));
        format!(
            "{extent:?} from {offset:#x}, {:#x} bytes from {:#x}; in the snapshot: {stored:?}",
            mapping.len, mapping.window_offset,
        )
    }
}

fn bucket_err(err: bucket_cell::Error) -> Error {
    let failure = local_cell::upload::Failure::Bucket(err);
    failure_err(failure)
}

fn failure_err(failure: local_cell::upload::Failure) -> Error {
    match crate::bucket::errno(&failure) {
        Some(errno) => Error::new(anyhow::Error::from(failure).context(errno)),
        None => Error::from(failure),
    }
}

#[cfg(all(test, not(madsim)))]
mod tests {
    use super::*;
    use bucket_cell::batch::{Commit, SegmentBuilder};
    use bucket_cell::collector::Collector;
    use bucket_cell::layout::{self, CellId, Kind as LayoutKind, NewVersion};
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::writer::{Open, Writer};
    use std::collections::BTreeSet;

    async fn setup_bucket_and_host()
    -> (Arc<crate::Host>, Arc<RoutedBucket>, Arc<bucket_cell::keys::CachingKms>) {
        let host = crate::Host::new();
        let kms = bucket_cell::keys::CachingKms::new(Arc::new(extent_keys::testing::KnownKms));
        crate::bucket::set_kms_on(&host, Arc::new(extent_keys::testing::KnownKms)).unwrap();
        let mem = Arc::new(object_store::memory::InMemory::new());
        let bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
        (host, bucket, kms)
    }

    async fn open_sqlite_writer(
        bucket: &Arc<RoutedBucket>,
        cell: CellId,
        kms: &Arc<bucket_cell::keys::CachingKms>,
    ) -> Writer<RoutedBucket> {
        bucket_cell::lifecycle::create(&**bucket, cell, 0).await.unwrap();
        let read = bucket_cell::head::read(&**bucket, cell).await.unwrap();
        let taking = bucket_cell::head::Taking {
            holder: 1,
            token: 1,
            kind: Some(Kind::Sqlite),
            ..bucket_cell::head::Taking::default()
        };
        let (held, keys) =
            bucket_cell::keys::taking(&**bucket, kms, cell, read, taking).await.unwrap();
        let ring = bucket_cell::keys::ring(&**bucket, &keys, cell, &held.head, true).await.unwrap();
        Writer::holding(Arc::clone(bucket), cell, held, None, ring, Open::Eager).await.unwrap()
    }

    async fn write_commit(
        writer: &Writer<RoutedBucket>,
        commit: Commit,
        version: Option<NewVersion>,
    ) -> u64 {
        let builder = SegmentBuilder::from(commit);
        let closed = match version {
            Some(ver) => builder.cut(ver, &mut writer.chain()),
            None => builder.close(&mut writer.chain()),
        };
        let framed = closed.frame_as(writer.keys().encrypting(), writer.framing());
        let seg = writer.add_segment(framed).unwrap();
        writer.upload(seg).await.unwrap();
        writer.acknowledge().await.unwrap();
        writer.state().through.expect("segment acknowledged")
    }

    async fn read_bytes(ro: &ReadOnlyCell, extent: ExtentId, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let mut slices = [VolatileSliceMut::from(&mut buf[..])];
        ro.read(extent, 0, &mut slices).await.unwrap();
        buf
    }

    /// Review 1004 #5601: on an epoch-state (format 39+) cell, if the writer commits a newer
    /// `EpochState` + checkpoint and GC deletes the old segments between `recover_under_from` and
    /// `ReaderPin::acquire`, the post-pin `states::read_trusted` re-check must catch the advanced
    /// state (even though the taking record object itself did not change), release the stale pin,
    /// retry, and open cleanly at the newer state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_pin_recheck_catches_epoch_state_advance_and_gc_before_pin() {
        let _scenario = fail::FailScenario::setup();
        let (host, bucket, kms) = setup_bucket_and_host().await;
        let cell = CellId { tenant: 0, id: (1 << 48) | 10 };
        let writer = Arc::new(open_sqlite_writer(&bucket, cell, &kms).await);
        let ext = ExtentId::new(cell.id, 1);
        let old_data = vec![0x11u8; 4096];
        let new_data = vec![0x22u8; 4096];
        write_commit(
            &writer,
            Commit { tag: 1, extents: vec![(ext, old_data)], ..Commit::default() },
            None,
        )
        .await;
        writer.checkpoint().await.unwrap();

        // Inject a writer overwrite + new EpochState + checkpoint + GC pass once, right before
        // `ReaderPin::acquire` runs on attempt 0.
        let writer_cb = Arc::clone(&writer);
        let bucket_cb = Arc::clone(&bucket);
        let new_data_cb = new_data.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let fired_cb = Arc::clone(&fired);
        let handle = tokio::runtime::Handle::current();
        fail::cfg_callback("read_only::before_pin", move || {
            if fired_cb.swap(true, Ordering::SeqCst) {
                return;
            }
            let writer_cb = Arc::clone(&writer_cb);
            let bucket_cb = Arc::clone(&bucket_cb);
            let new_data_cb = new_data_cb.clone();
            let handle = handle.clone();
            std::thread::spawn(move || {
                handle.block_on(async move {
                    write_commit(
                        &writer_cb,
                        Commit { tag: 2, extents: vec![(ext, new_data_cb)], ..Commit::default() },
                        None,
                    )
                    .await;
                    writer_cb.checkpoint().await.unwrap();
                    let mut gc = Collector::new();
                    let report = gc.collect(&*bucket_cb, 1).await.unwrap();
                    assert!(
                        report.deleted > 0,
                        "GC must delete superseded old segment before pin lands"
                    );
                });
            })
            .join()
            .unwrap();
        })
        .unwrap();

        let ro = ReadOnlyCell::open(
            Arc::clone(&host),
            Arc::clone(&bucket),
            cell,
            Kind::Sqlite,
            None,
            None,
        )
        .await
        .unwrap();
        fail::remove("read_only::before_pin");
        assert!(fired.load(Ordering::SeqCst), "failpoint must have fired");

        // Must have retried and opened at the new state whose bytes are intact.
        assert_eq!(read_bytes(&ro, ext, 4096).await, new_data);

        ro.close().await;
        let leftover_pins: Vec<_> = bucket_cell::Bucket::list(&*bucket, &cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| matches!(layout::kind(&m.key), LayoutKind::ReaderPin { .. }))
            .collect();
        assert!(
            leftover_pins.is_empty(),
            "stale and active reader pins must all be cleaned up: {leftover_pins:?}"
        );
    }

    /// Review 1004 #5602: a read-only open of a forked cell with `end == 0` (no segments of its
    /// own) must acquire a `ReaderPin` under `(origin.parent, origin.at)` so that deleting the
    /// fork and running GC on both child and parent cannot reclaim the parent's origin segments
    /// while the reader stays open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn end_zero_fork_pins_parent_origin_and_survives_child_deletion() {
        let (host, bucket, kms) = setup_bucket_and_host().await;
        let parent = CellId { tenant: 0, id: (1 << 48) | 20 };
        let child = CellId { tenant: 0, id: (1 << 48) | 21 };

        let writer = open_sqlite_writer(&bucket, parent, &kms).await;
        let ext = ExtentId::new(parent.id, 1);
        let orig_data = vec![0x42u8; 4096];
        let at = write_commit(
            &writer,
            Commit { tag: 1, extents: vec![(ext, orig_data.clone())], ..Commit::default() },
            Some(NewVersion { id: 7, keep_last: None }),
        )
        .await;
        writer.checkpoint().await.unwrap();
        let origin = bucket_cell::layout::Origin { parent, at, epoch: writer.epoch() };

        // Fork `child` from version 7 and claim it as `Kind::Sqlite` without writing any segments
        // (`end == 0`, matching production `ForkCell` before any commit).
        let mut inheriting = bucket_cell::keys::inheriting(
            &kms,
            writer.keys(),
            layout::Child { cell: child, owner: 0 },
        )
        .await
        .unwrap();
        bucket_cell::lifecycle::fork_version_keyed(
            &*bucket,
            child,
            7,
            origin,
            (0, Some(&mut inheriting)),
            bucket_cell::keys::Parents::Held(writer.keys()),
        )
        .await
        .unwrap();
        let child_read = bucket_cell::head::read(&*bucket, child).await.unwrap();
        let child_taking = bucket_cell::head::Taking {
            holder: 2,
            token: 1,
            kind: Some(Kind::Sqlite),
            ..bucket_cell::head::Taking::default()
        };
        let (child_held, child_keys) =
            bucket_cell::keys::taking(&*bucket, &kms, child, child_read, child_taking)
                .await
                .unwrap();
        let child_ring =
            bucket_cell::keys::ring(&*bucket, &child_keys, child, &child_held.head, true)
                .await
                .unwrap();
        let child_writer =
            Writer::holding(Arc::clone(&bucket), child, child_held, None, child_ring, Open::Eager)
                .await
                .unwrap();
        assert_eq!(child_writer.state().through, None, "child must have end == 0");
        drop(child_writer);

        // Open `child` read-only: pin must land under `parent` at `origin.at`.
        let ro = ReadOnlyCell::open(
            Arc::clone(&host),
            Arc::clone(&bucket),
            child,
            Kind::Sqlite,
            None,
            None,
        )
        .await
        .unwrap();
        let pin_key = ro.pin_key().expect("end-0 fork must hold a reader pin under its parent");
        assert!(
            matches!(
                layout::kind(pin_key),
                LayoutKind::ReaderPin { parent: p, at: a } if p == parent && a == at
            ),
            "unexpected pin key for end-0 fork: {pin_key}"
        );
        let pin_key = pin_key.to_owned();

        // Delete `child`, drop version 7 on `parent`, overwrite `ext` and checkpoint on `parent`,
        // then run GC across the whole bucket (retiring `child`'s reference and sweeping `parent`).
        bucket_cell::lifecycle::delete(&*bucket, child, 3, 1).await.unwrap();
        writer.drop_versions(&BTreeSet::from([7])).await.unwrap();
        write_commit(
            &writer,
            Commit { tag: 2, extents: vec![(ext, vec![0x99u8; 4096])], ..Commit::default() },
            None,
        )
        .await;
        writer.checkpoint().await.unwrap();

        let mut gc = Collector::new();
        let _ = gc.collect(&*bucket, 1).await.unwrap();
        let _ = gc.collect(&*bucket, 2).await.unwrap();

        // Despite child deletion and parent overwrite+checkpoint+GC, our reader pin on `parent`
        // kept `origin.at` alive and `ro.read` still returns the original bytes!
        assert!(
            bucket_cell::bucket::get(&*bucket, &pin_key).await.unwrap().is_some(),
            "parent reader pin must remain alive while end-0 fork reader is open"
        );
        assert_eq!(read_bytes(&ro, ext, 4096).await, orig_data);

        // Closing `ro` deletes the parent reader pin so the next GC pass reclaims the origin.
        ro.close().await;
        assert!(
            bucket_cell::bucket::get(&*bucket, &pin_key).await.unwrap().is_none(),
            "closing end-0 fork reader must delete parent reader pin"
        );
        let after = gc.collect(&*bucket, 3).await.unwrap();
        assert!(after.deleted > 0, "GC must reclaim origin segments after pin release");
    }
}
