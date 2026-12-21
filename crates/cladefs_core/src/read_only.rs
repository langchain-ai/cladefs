// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Immutable read-only views of named cell versions ([`VersionReader`], [`ReadOnlyCell`]).

use crate::cache::{CachedExtent, CachedIn};
use crate::dax::{Dax, DaxWindow, SecondStage, Source, WindowChangeKind};
use crate::error::{Errno, Error, Result};
use crate::halt::Halt;
use crate::memory::{VolatileSliceMut, scatter};
use crate::open_cell::{ExtentInfo, MappingContents, PreparedDax, WindowMapping};
use crate::pages::{Arena, ArenaId};
use crate::stats::{self, Counter};
use crate::window_slot::WindowSlot;
use bucket_cell::Bucket;
use bucket_cell::cell::Kind;
use bucket_cell::keys::{Ring, RingHold};
use bucket_cell::layout::CellId;
use bucket_cell::object_bucket::ObjectBucket;
use bucket_cell::reader_pin::PinStatus;
use bucket_cell::recovery::State;
use extent_device::{ExtentId, NoExtent};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum extent size enforced on read ranges (matching [`crate::OpenCell::MAX_EXTENT`]).
const MAX_EXTENT: u64 = 1 << 30;

/// Piece size for chunked reads (matching [`crate::OpenCell`]).
const READ_PIECE: usize = 1 << 20;

/// Immutable in-memory snapshot state shared with [`crate::cache::ExtentCache`] holders so cached
/// extents can page in through [`crate::bucket::HostFetcher`] without any local cell directory.
pub(crate) struct BucketSnapshot {
    cell: CellId,
    state: Arc<State>,
    keys: Arc<Ring>,
    /// Shared liveness state for the active expiring GC pin (`None` for empty root cells).
    pin_status: Option<Arc<PinStatus>>,
    /// Set if the reader was explicitly halted/retired.
    retired: AtomicBool,
}

impl BucketSnapshot {
    pub(crate) fn cell_id(&self) -> CellId {
        self.cell
    }

    pub(crate) fn halt_pin_lost(&self) {
        self.retired.store(true, Ordering::Release);
        if let Some(status) = &self.pin_status {
            status.mark_lost();
        }
    }

    fn check_live(&self) -> Result<()> {
        if self.keys.is_revoked() {
            return Err(Errno::EACCES);
        }
        if self.retired.load(Ordering::Acquire) {
            return Err(Errno::ESTALE);
        }
        if self.pin_status.as_ref().is_some_and(|status| !status.is_live()) {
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

/// A named cut has one recovered extent map, one private arena and an expiring
/// [`bucket_cell::reader_pin::ReaderPin`] managed by `PinKeeper`. The extent cache can retain
/// metadata after the last reader closes, but never owns the pin.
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
    /// The caller acquired `hold` (e.g. an expiring `ReaderPin` managed by `PinKeeper`) and
    /// revalidated this trusted head.
    pub async fn recover(
        host: Arc<crate::Host>,
        bucket: Arc<ObjectBucket>,
        cell: CellId,
        version: u64,
        head: bucket_cell::layout::Head,
        cache: Option<Arc<bucket_cell::cache::Cache>>,
        hold: local_cell::upload::VersionHold,
    ) -> Result<Self, Error> {
        let kind = head.kind.ok_or(Errno::ENOENT)?;
        let runtime = crate::bucket::runtime_on(&host).map_err(failure_err)?;
        let pin_status = hold.pin_status().cloned();
        let (source, ring) = local_cell::upload::VersionSource::recover(
            bucket.clone(),
            cell,
            head,
            version,
            &runtime,
            hold,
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
            Some(path) => crate::cell_dir::public_cells_async(&path).await?,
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
            pin_status,
            retired: AtomicBool::new(false),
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
            window: WindowSlot::version(),
            halt,
        };
        reader.check_live()?;
        Ok(Self { reader, source, public })
    }

    pub fn origin(&self) -> bucket_cell::layout::Origin {
        self.source.origin()
    }

    /// Bucket key of this version reader's active [`ReaderPin`], if backed by one.
    pub fn pin_key(&self) -> Option<&str> {
        self.source.pin_key()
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
            window: WindowSlot::version(),
            halt,
        })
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
        self.check_live()?;
        let cell = crate::host_cell::new_cell(self.source.bucket(), tenant).await?;
        self.fork_into(path, cell).await?;
        Ok(cell)
    }

    pub fn retire(&self) {
        // Every open view shares the snapshot (and its pin status) but has its own DAX halt state.
        self.snapshot.halt_pin_lost();
        self.halt.halt_with(Errno::ESTALE, || "version reader pin lost".to_owned());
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
        self.check_live()?;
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
        self.check_live()?;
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

/// An immutable read-only view of a named version ([`VersionReader::open_view`]).
pub struct ReadOnlyCell {
    pub host: Arc<crate::Host>,
    kind: Kind,
    capacity: u64,
    used: u64,
    snapshot: Arc<BucketSnapshot>,
    arena: Option<Arc<Arena>>,
    fetcher: Arc<crate::bucket::HostFetcher>,
    _keys: RingHold,
    window: WindowSlot,
    halt: Halt,
}

impl ReadOnlyCell {
    /// Drops this read-only view.
    pub async fn close(self) {}

    pub fn cell(&self) -> CellId {
        self.snapshot.cell
    }

    pub fn kind(&self) -> Kind {
        self.kind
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

    pub(crate) fn check_live(&self) -> Result<()> {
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
        self.window.prepare(&self.halt, || {
            Dax::new_on(&self.host, self.arena_id(), size, Some(second_stage))
        })
    }

    /// Installs a read-only DAX window previously prepared by [`Self::prepare_dax_window`].
    pub fn install_prepared_dax(&self, prepared: PreparedDax) -> Result<(), Error> {
        self.check_live()?;
        self.window.install(&self.halt, prepared)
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
            self.window.check_range(&self.halt, window_offset, len)?;
            let (cached, within) = self.resolve_mapping(extent, offset, len).await?;
            self.check_live()?;
            let mut dax = self.window.dax.lock(&self.halt)?;
            let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
            if within > 0 && len > within {
                let cached = cached.current();
                let source: Arc<dyn Source> = cached.clone();
                dax.map_many_atomic(&[
                    crate::dax::DaxMapping {
                        offset: window_offset,
                        len: within,
                        source: Some((source.clone(), offset)),
                    },
                    crate::dax::DaxMapping {
                        offset: window_offset + within,
                        len: len - within,
                        source: None,
                    },
                ])?;
                if let Some(promoted) = cached.promoted_to() {
                    let promoted_source: Arc<dyn Source> = promoted;
                    dax.rebind(&source, promoted_source);
                }
            } else if within > 0 {
                let cached = cached.current();
                let source: Arc<dyn Source> = cached.clone();
                dax.map(window_offset, &source, offset, within)?;
                if let Some(promoted) = cached.promoted_to() {
                    let promoted_source: Arc<dyn Source> = promoted;
                    dax.rebind(&source, promoted_source);
                }
            } else if len > within {
                dax.map_zeros(window_offset + within, len - within)?;
            }
            Ok(())
        }
        .await;
        stats::count_since(Counter::Maps, Counter::MapNs, start);
        let result = mapped.as_ref().map(|_| ()).map_err(|errno| *errno);
        let change = WindowChangeKind::Map { extent, offset, result };
        self.window.changes.lock(&self.halt)?.record(window_offset, len, change);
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
        let mut starts = Vec::with_capacity(mappings.len());
        let mut piece_extents: Vec<(usize, Arc<CachedExtent>, u64, u64)> =
            Vec::with_capacity(mappings.len());
        let mut failed = None;

        for mapping in mappings {
            if let Err(errno) =
                self.window.check_range(&self.halt, mapping.window_offset, mapping.len)
            {
                failed = Some(errno);
                break;
            }
            match mapping.contents {
                MappingContents::Zeros => {
                    starts.push(pieces.len());
                    pieces.push(crate::dax::DaxMapping {
                        offset: mapping.window_offset,
                        len: mapping.len,
                        source: None,
                    });
                }
                MappingContents::Extent { extent, offset } => {
                    match self.resolve_mapping(extent, offset, mapping.len).await {
                        Ok((cached, within)) => {
                            starts.push(pieces.len());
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
            let mut dax = self.window.dax.lock(&self.halt)?;
            let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
            let applied_pieces = match dax.map_many_grouped(&pieces, &starts) {
                Ok(()) => pieces.len(),
                Err((fail_at, errno)) => {
                    failed = Some(errno);
                    starts[fail_at]
                }
            };
            for (idx, cached, _, _) in &piece_extents {
                if *idx >= applied_pieces {
                    continue;
                }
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
        self.window.map_zeros_at(&self.halt, window_offset, len)
    }

    pub fn unmap(&self, window_offset: u64, len: u64) -> Result<()> {
        self.check_live()?;
        self.window.unmap(&self.halt, window_offset, len)
    }

    pub fn window_mappings(&self) -> Result<Vec<WindowMapping>> {
        self.check_live()?;
        self.window.mappings(&self.halt)
    }

    pub fn refused(&self, window_offset: u64, what: &str) -> String {
        self.window.refused(&self.halt, window_offset, what, self.window_mappings(), |extent| {
            let stored =
                self.snapshot.extent_len(extent).map(|len| format!("{len:#x} bytes, sealed"));
            format!("in the snapshot: {stored:?}")
        })
    }
}

fn failure_err(failure: local_cell::upload::Failure) -> Error {
    match crate::bucket::errno(&failure) {
        Some(errno) => Error::new(anyhow::Error::from(failure).context(errno)),
        None => Error::from(failure),
    }
}
