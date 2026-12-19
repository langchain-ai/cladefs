// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Opening a cell for a VM process.

use super::*;

/// Where a connection is in its life ([`Connection::phase`]): one `OPEN` at a time, and one cell
/// ([`Connection::cell`]), which it writes, holding its path (TASK-150.5, TASK-160.8).
pub(super) enum Phase {
    /// Its VM process opened no cell yet.
    Unopened,
    /// cladefs: an [`OPEN`] in progress, the only one ([`Opening`]).
    Opening,
    /// It writes its cell, which it holds in the daemon's table (`cells::table`) until it is
    /// dropped, after its cell and window ([`Connection`]'s drop). Shared only with what makes
    /// the cell's last commits durable as the connection goes ([`finish_connection`]), which holds
    /// the connection.
    Writing(Arc<cells::Hold>),
    /// It reads a pure in-memory bucket snapshot (`read_only_cell`, board 16957), holding no local
    /// directory or write hold.
    Reading,
}

/// cladefs: an [`OPEN`] in progress on a connection ([`Connection::opening`]), the only one, until
/// dropped; only it gives the connection its cell, which it has once: its phase goes back to
/// [`Phase::Unopened`] unless it opened one.
pub(super) struct Opening<'a>(&'a Connection);

impl Opening<'_> {
    /// The connection has `open_cell`, at `path`, from now on, writing it under `hold`
    /// ([`Phase::Writing`]). Checked without the phase's lock, which a panic would poison.
    pub(super) fn opened(self, path: &Path, open_cell: Arc<OpenCell>, hold: cells::Hold) {
        // cladefs: its guest's reads traced from now, if the daemon traces them (TASK-702.1).
        if let Some(trace) = crate::reads::Trace::opened(self.0.daemon(), open_cell.cell().id) {
            drop(self.0.reads.set(trace));
        }
        let key = cell_dir_key(path);
        drop(self.0.named.set(key.to_string_lossy().into()));
        self.0.report.opened(key, open_cell.cell());
        assert!(self.0.open_cell.set(open_cell).is_ok(), "a connection opened a second cell");
        let opened = Phase::Writing(Arc::new(hold));
        let was = std::mem::replace(&mut *self.0.phase.with(Mutex::lock), opened);
        assert!(matches!(was, Phase::Opening), "a connection opened a cell not opening one");
    }

    /// The connection has `read_only_cell` from now on, reading it strictly read-only
    /// ([`Phase::Reading`], board 16957).
    pub(super) fn opened_read_only(self, read_only_cell: Arc<cladefs_core::ReadOnlyCell>) {
        let cell = read_only_cell.cell();
        let label = format!("ro:{cell}");
        drop(self.0.named.set(label.as_str().into()));
        self.0.report.opened(PathBuf::from(label), cell);
        self.0.read_only.store(true, Ordering::Release);
        assert!(
            self.0.read_only_cell.set(read_only_cell).is_ok(),
            "a connection opened a second read-only cell"
        );
        let was = std::mem::replace(&mut *self.0.phase.with(Mutex::lock), Phase::Reading);
        assert!(matches!(was, Phase::Opening), "a connection opened a cell not opening one");
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let mut phase = self.0.phase.with(Mutex::lock);
        if matches!(*phase, Phase::Opening) {
            *phase = Phase::Unopened;
        }
    }
}

/// cladefs: refuses the [`OPEN`] of `header`, of a VM process of another wire version, its
/// connection opening nothing (TASK-141.3): logged, naming both versions, and replied to with
/// `EPROTONOSUPPORT` and the daemon's version.
pub(super) fn refuse_version(header: &Header, answer: Answer) {
    log::error!(
        "cladefsd: refusing a VM process of wire version {}: this daemon's is {VERSION}, and a VM \
         process and a daemon of different wire formats don't serve each other",
        codec::version(header)
    );
    let reply = codec::with_version(answer.reply_header());
    answer.send(Err(Errno::EPROTONOSUPPORT), reply, Vec::new(), Vec::new());
}

impl Connection {
    /// The VM process's physical memory, which the reply to its `OPEN` hands it, of the arena
    /// it says ([`Opened`]): its tenant's arena, and the default one, each read-only (TASK-43,
    /// doc-26); the default tenant's as any other's (TASK-79.17).
    pub(super) fn memories(&self) -> [std::os::fd::BorrowedFd<'_>; 2] {
        let memory = self.image_memory();
        [memory.memory.as_fd(), memory.public.as_fd()]
    }

    /// cladefs: the connection's one [`OPEN`] at a time: `EBUSY` if another is in progress, as its
    /// requests are served side by side, or it has its cell (TASK-150.5). What an `OPEN` holds
    /// meanwhile, its cell's path among it, its [`Opening`] gives the connection, or it lets go of.
    pub(super) fn opening(&self) -> Result<Opening<'_>, Errno> {
        let mut phase = self.phase.with(Mutex::lock);
        match *phase {
            Phase::Unopened => {
                *phase = Phase::Opening;
                Ok(Opening(self))
            }
            Phase::Opening | Phase::Writing(_) | Phase::Reading => Err(Errno::EBUSY),
        }
    }

    /// cladefs: serves an [`OPEN`] of the cell at `path` to write, as `how` says
    /// ([`Connection::open`]), recording its VM process's `build`, and replies with its cell,
    /// capacity and physical memory: a future, which holds no thread while it waits (TASK-92.5),
    /// served so ([`serve_future`]).
    pub(super) async fn serve_open(
        self: Arc<Self>,
        path: PathBuf,
        how: codec::Opening,
        build: String,
        answer: Answer,
    ) {
        let mut reply = answer.reply_header();
        let opened = self.open(&path, how, &build).await;
        // Release the connection's pending-open FD reservation only once an OPEN succeeds and
        // installs the cell's live descriptors; failed or EBUSY OPENs keep the reservation until a
        // retry succeeds or the connection closes (review 489 #3087).
        if opened.is_ok() {
            #[cfg(not(madsim))]
            self.wire_opening.lock().unwrap().take();
        }
        let (payload, fds) = match &opened {
            Ok((cell, ephemeral, capacity)) => {
                let (arena, max_map_count) = (self.arena_id(), max_map_count());
                let opened = Opened {
                    cell: cell.id,
                    tenant: cell.tenant,
                    arena,
                    max_map_count,
                    ephemeral: *ephemeral,
                    snapshot: self.read_only_cell.get().is_some(),
                    capacity: *capacity,
                };
                reply.set_body(&opened.to_body());
                (opened.capacity_bytes().to_vec(), Vec::from(self.memories()))
            }
            // Not opened: no memories to send; the failure goes in the answer.
            Err(_) => (Vec::new(), Vec::new()),
        };
        answer.send(opened.map(drop), reply, payload, fds);
    }

    /// cladefs: records in its trace of its guest's reads, if it keeps one (TASK-702.1), a read of
    /// `kind` the guest began at `began`, of `len` bytes at `offset` in `extent`, of `open_cell`.
    pub(super) fn traced(
        &self,
        kind: Kind,
        began: std::time::Instant,
        open_cell: &OpenCell,
        extent: cladefs_core::ExtentId,
        offset: u64,
        len: u64,
    ) {
        // cladefs: its cell's version's read evidence, if it records it (TASK-702.2).
        open_cell.guest_read(extent, offset, len, began);
        if let Some(trace) = self.reads.get() {
            // An extent the cell can't say the length of, an attached base's, is of 0.
            let extent_len =
                open_cell.stored_extent(extent).ok().flatten().map_or(0, |(len, _)| len);
            trace.record(kind, began, extent, extent_len, offset, len);
        }
    }

    /// cladefs: records in its trace, as [`Connection::traced`] does, the guest's `MAP`s of
    /// `mappings`, begun at `began` and made: each of a sealed extent's bytes, as the guest maps a
    /// file's range it touches, whose pages a warm host installs without a fault.
    pub(super) fn traced_maps(
        &self,
        began: std::time::Instant,
        open_cell: &OpenCell,
        mappings: &[WindowMapping],
    ) {
        if self.reads.get().is_none() && !open_cell.records_reads() {
            return;
        }
        for mapping in mappings {
            if let MappingContents::Extent { extent, offset } = mapping.contents {
                self.traced(Kind::Map, began, open_cell, extent, offset, mapping.len);
            }
        }
    }

    /// cladefs: records in its trace, as [`Connection::traced`] does, the guest's fault at `offset`
    /// in `window`, begun at `began` and resolved: the page of the sealed
    /// extent mapped there, if one is still.
    pub(super) fn traced_fault(&self, window: &DaxWindow, began: std::time::Instant, offset: u64) {
        let Some(open_cell) = self.cell() else { return };
        if self.reads.get().is_none() && !open_cell.records_reads() {
            return;
        }
        let Some((extent, at)) = window.extent_at(offset) else { return };
        self.traced(Kind::Fault, began, open_cell, extent, at, cladefs_core::pages::page_size());
    }

    /// Opens the cell at `path`, authorized, as `how` says: creating it if it doesn't exist, or
    /// forking it from the version `how` names if it doesn't exist ([`cells::fork_version`]);
    /// unless another connection has it open, or others have it open (`EBUSY`); and returns its
    /// cell. Its waits, for a connection whose VM
    /// process is gone to let the cell go, and for a restore's version, hold no thread
    /// (TASK-92.5); its I/O blocks. A version of another tenant's than the connection's forks only
    /// if it is shared (`EACCES`, TASK-395.7).
    pub(super) async fn open(
        &self,
        path: &Path,
        how: codec::Opening,
        build: &str,
    ) -> Result<(cladefs_core::CellId, bool, u64), Errno> {
        if matches!(
            how,
            codec::Opening::Create(_, bucket_cell::cell::Kind::RemovedFxfs)
                | codec::Opening::CreateEphemeral(_, bucket_cell::cell::Kind::RemovedFxfs)
        ) {
            return Err(Errno::ENOTSUP);
        }
        let opening = self.opening()?;
        if let Some(pinned) = self.tenant.policy.pinned_version.as_ref() {
            if !matches!(how, codec::Opening::Existing | codec::Opening::ReadOnlyDisk) {
                return Err(Errno::EROFS);
            }
            let cell = self.named(path)?.cell;
            if cell != pinned.cell() {
                return Err(Errno::EACCES);
            }
            let ro = pinned.open_view()?;
            let capacity = match ro.info() {
                Ok(info) => info.capacity,
                Err(errno) => {
                    ro.close().await;
                    return Err(errno);
                }
            };
            let cell = ro.cell();
            opening.opened_read_only(Arc::new(ro));
            // Build-ID telemetry is advisory; failure does not invalidate the opened view.
            let _ = self.report.said_build(build);
            return Ok((cell, false, capacity));
        }
        if let codec::Opening::DiskVersion(version) = how {
            let cell: cladefs_core::CellId =
                path.to_str().ok_or(Errno::EINVAL)?.parse().map_err(|_| Errno::EINVAL)?;
            if self.tenant.policy.allowed_cells.is_some() {
                if self.tenant.policy.versions.get(&cell) != Some(&version) {
                    return Err(Errno::EACCES);
                }
            } else if self.tenant.granted().is_some_and(|tenant| tenant != cell.tenant) {
                return Err(Errno::EACCES);
            }
            if cell.id == 0 {
                return Err(Errno::EINVAL);
            }
            let reader = self
                .daemon()
                .versions
                .open_uploaded(self.daemon(), (cell, version))
                .await
                .map_err(|e| e.errno)?;
            if reader.kind() != bucket_cell::cell::Kind::Disk {
                return Err(Errno::EINVAL);
            }
            let capacity = reader.info()?.capacity;
            let owner = Tenant::for_version(self.daemon(), reader.clone())?;
            let view = reader.open_view()?;
            self.disk_version.set(owner).map_err(|_| Errno::EEXIST)?;
            opening.opened_read_only(Arc::new(view));
            // Build-ID telemetry is advisory.
            let _ = self.report.said_build(build);
            return Ok((cell, false, capacity));
        }
        let disk_read = matches!(how, codec::Opening::ReadOnlyDisk);
        let snapshot = if matches!(how, codec::Opening::ReadOnlySqlite) {
            Some((self.named(path)?.cell, bucket_cell::cell::Kind::Sqlite))
        } else if let Some(pool) = self.daemon().disk_pool()
            && (disk_read
                || matches!(how, codec::Opening::Existing | codec::Opening::ExistingSqlite)
                    && self.named(path)?.read_only)
        {
            let cell = self.named(path)?.cell;
            if cell.id == 0 {
                return Err(Errno::EINVAL);
            }
            crate::migration::handover::finish_pending_install(self.daemon(), cell).await?;
            let kind = match cells::managed_cell_dir(pool, cell).await {
                Ok(dir) => Box::pin(cells::snapshot_kind(self.daemon(), &dir, cell)).await?,
                Err(Errno::ENOENT) if disk_read => Some(bucket_cell::cell::Kind::Disk),
                Err(err) => return Err(err),
            };
            if let Some(kind) = kind
                && ((disk_read && kind != bucket_cell::cell::Kind::Disk)
                    || (matches!(how, codec::Opening::ExistingSqlite)
                        && kind != bucket_cell::cell::Kind::Sqlite))
            {
                return Err(Errno::EINVAL);
            }
            kind.map(|kind| (cell, kind))
        } else {
            None
        };
        if let Some((cell, kind)) = snapshot {
            if cell.id == 0 {
                return Err(Errno::EINVAL);
            }
            let bucket = crate::storage::daemon_bucket_on(self.daemon())?;
            let ro = Box::pin(cladefs_core::ReadOnlyCell::open(
                Arc::clone(&self.daemon().host),
                bucket,
                cell,
                kind,
                Some(self.arena().clone()),
                crate::storage::opened_cache(self.daemon()),
            ))
            .await
            .map_err(|err| cells::errno_of(format_args!("opening cell {cell} read-only"), err))?;
            let capacity = match ro.info() {
                Ok(info) => info.capacity,
                Err(errno) => {
                    ro.close().await;
                    return Err(errno);
                }
            };
            let cell = ro.cell();
            opening.opened_read_only(Arc::new(ro));
            // Telemetry only. Missing samples do not authorize allocations.
            let _ = self.report.said_build(build);
            return Ok((cell, false, capacity));
        }
        let (resolved, effective_how, named_cell, drainer_cell, read_only) = if let Some(pool) =
            self.daemon().disk_pool()
        {
            let AuthorizedCell { cell: req_cell, read_only, .. } = self.named(path)?;
            let read_only = read_only || disk_read;
            if read_only && matches!(how, codec::Opening::CreateEphemeral(_, _)) {
                return Err(Errno::EROFS);
            }
            if let codec::Opening::ForkOf { tenant, cell, version, .. } = how {
                let caller_tenant = if req_cell.id != 0 {
                    Some(req_cell.tenant)
                } else {
                    Some(match req_cell.tenant {
                        0 => tenant,
                        named => named,
                    })
                };
                // Authorize cross-tenant restores BEFORE allocating a child ID, creating tenant
                // directories, or touching any destination path (TASK-664, board 2770, review 417
                // #2594).
                cells::authorize_cross_tenant_version(
                    self.daemon(),
                    cladefs_core::CellId { tenant, id: cell },
                    version,
                    caller_tenant,
                )
                .await?;
            }
            if req_cell.id != 0 {
                crate::migration::handover::finish_pending_install(self.daemon(), req_cell).await?;
                (
                    cells::managed_cell_dir(pool, req_cell).await?,
                    how,
                    None,
                    Some(req_cell),
                    read_only,
                )
            } else {
                let daemon = self.daemon();
                let disk = pool.pick_disk()?;
                match how {
                    codec::Opening::Existing
                    | codec::Opening::ExistingSqlite
                    | codec::Opening::ReadOnlySqlite
                    | codec::Opening::ReadOnlyDisk
                    | codec::Opening::DiskVersion(_)
                    | codec::Opening::LocalEphemeral { .. }
                    | codec::Opening::ExistingEphemeralMemory { .. } => {
                        return Err(Errno::EINVAL);
                    }
                    codec::Opening::Create(_, _) => {
                        let (final_path, cell) =
                            cells::new_managed_cell(daemon, &disk, req_cell.tenant).await?;
                        (final_path, how, Some(cell), Some(cell), false)
                    }
                    codec::Opening::CreateEphemeral(capacity, kind) => {
                        let disk_for_stage = Arc::clone(&disk);
                        let staging = cells::blocking(move || {
                            crate::disks::DiskPool::staging_path(&disk_for_stage, req_cell.tenant)
                        })
                        .await?;
                        let made = cells::create(
                            daemon,
                            staging.clone(),
                            capacity,
                            cladefs_core::CellId { tenant: req_cell.tenant, id: 0 },
                            (None, kind, None, true),
                        )
                        .await;
                        let made = match made {
                            Ok(made) => made,
                            Err(err) => {
                                cells::discard_staged(daemon.host.local(), &staging).await;
                                return Err(err.errno);
                            }
                        };
                        let pool_commit = Arc::clone(pool);
                        let disk_commit = Arc::clone(&disk);
                        let staging_commit = staging.clone();
                        let final_path = match cells::blocking(move || {
                            pool_commit
                                .commit_staged(&disk_commit, made, &staging_commit)
                                .map_err(|err| err.errno())
                        })
                        .await
                        {
                            Ok(final_path) => final_path,
                            Err(err) => {
                                cells::discard_staged(daemon.host.local(), &staging).await;
                                return Err(err);
                            }
                        };
                        (final_path, codec::Opening::Existing, None, Some(made), false)
                    }
                    codec::Opening::ForkOf { tenant, .. } => {
                        // Allocate the child cell ID up front so `open_held` forks and opens it
                        // directly at `<disk>/cells/<TENANT>/<CELL>` under `defer_durability_on`
                        // (board 7420), with no staging directory or eager syncs.
                        // `0/0` on the default tenant's socket: of the version's tenant.
                        let child_tenant = match req_cell.tenant {
                            0 => tenant,
                            named => named,
                        };
                        let child = cells::new_cell(daemon, child_tenant).await?;
                        let disk_prep = Arc::clone(&disk);
                        let final_path = cells::blocking(move || {
                            drop(crate::disks::DiskPool::ensure_tenant_dir(
                                &disk_prep,
                                child.tenant,
                            )?);
                            Ok(crate::disks::DiskPool::cell_path(&disk_prep, child))
                        })
                        .await?;
                        (final_path, how, Some(child), Some(child), false)
                    }
                }
            }
        } else {
            if disk_read {
                return Err(Errno::EINVAL);
            }
            self.tenant.reaches(path)?;
            if let codec::Opening::ForkOf { tenant, cell, version, .. } = how {
                // Authorize cross-tenant restores BEFORE removing any unfinished destination or
                // taking holds (TASK-664, board 2770, review 417 #2594).
                cells::authorize_cross_tenant_version(
                    self.daemon(),
                    cladefs_core::CellId { tenant, id: cell },
                    version,
                    self.tenant.granted(),
                )
                .await?;
            }
            (path.to_owned(), how, None, None, false)
        };
        if let Some(cell) = drainer_cell {
            // If the background durable-volume startup drainer is currently opening or staging
            // this cell, yield it immediately before taking our table hold so foreground opens
            // never stall behind cold uploads (boards 17273, 17308).
            self.daemon().yield_wal_drainer(cell).await;
        }
        let writer: Weak<dyn cells::CellWriter> = self.this.clone();
        let (hold, kept) = match cells::hold_to_write_taking_kept(
            self.daemon(),
            &cell_dir_key(&resolved),
            writer.clone(),
        )
        .await
        {
            Ok(held) => held,
            Err(Errno::EBUSY)
                if drainer_cell.is_some_and(|c| self.daemon().wal_drainers.is_active(c)) =>
            {
                // A background drainer began its clean-close window between our first yield and
                // `hold_to_write_taking_kept`: yield it (triggering `cut_short`) and retry once.
                if let Some(cell) = drainer_cell {
                    self.daemon().yield_wal_drainer(cell).await;
                }
                cells::hold_to_write_taking_kept(self.daemon(), &cell_dir_key(&resolved), writer)
                    .await?
            }
            Err(err) => return Err(err),
        };
        // cladefs: nor one of another tenant's cells (TASK-364).
        let scope = match self.scope(&resolved, &hold, named_cell, read_only) {
            Ok(scope) => scope,
            Err(err) => {
                cells::close_kept(self.daemon(), kept).await;
                return Err(err);
            }
        };
        // Adopt a compatible parked `OpenCell` (e.g. opened by `drain_recovered_wal_cells`) in
        // place so foreground VM opens resume immediately without closing, re-taking from the
        // bucket, or waiting on background cold uploads (board 17273).
        let adopted = if let Some(kept) = kept {
            let adopt_tenant = drainer_cell
                .map(|c| c.tenant)
                .or_else(|| self.tenant.granted())
                .unwrap_or(cladefs_core::host_cell::DEFAULT_TENANT);
            if matches!(effective_how, codec::Opening::Existing) && !read_only {
                match kept.try_adopt(adopt_tenant, Some(self.arena())) {
                    Ok(open_cell) => {
                        // Restore the daemon's foreground detach policy so an adopted cell does
                        // not keep the startup drainer's immediate-detach (`Duration::ZERO`)
                        // policy (Medium #20).
                        open_cell.set_wal_detach_idle(self.daemon().wal_detach_idle());
                        if let Err(err) = hold.open(&open_cell) {
                            cladefs_core::open_cell::release(open_cell).await;
                            return Err(err);
                        }
                        Some(open_cell)
                    }
                    Err(kept) => {
                        cells::close_kept(self.daemon(), Some(kept)).await;
                        None
                    }
                }
            } else {
                cells::close_kept(self.daemon(), Some(kept)).await;
                None
            }
        } else {
            None
        };
        // cladefs: a cell it makes, within its disk and its tenant's limits, as its making admits
        // it (doc-22).
        // Closed before its hold lets its path go, if it fails here.
        let open_cell = match adopted {
            Some(open_cell) => open_cell,
            None => self.open_held(scope, &effective_how).await?,
        };
        let capacity = match open_cell.info() {
            Ok(info) => info.capacity,
            Err(err) => {
                cladefs_core::open_cell::release(open_cell).await;
                return Err(err);
            }
        };
        if let Some(pool) = self.daemon().disk_pool()
            && let Some(cell) = named_cell
        {
            pool.register_cell(cell, resolved.clone());
        }
        let flushed = open_cell.clone();
        let flushing_daemon = Arc::clone(self.daemon());
        self.start_behind(move |stopped| flush_behind(flushing_daemon, flushed, stopped));
        let cell = open_cell.cell();
        let ephemeral = open_cell.is_ephemeral();
        // cladefs: should its VM process go, and a writer wait for its cell to close, the cell's
        // uploader stops at once rather than upload what it holds first (TASK-216).
        if let Some(hurry) = open_cell.hurry_close() {
            hold.when_wanted(hurry);
        }
        self.read_only.store(read_only, Ordering::Release);
        opening.opened(&resolved, open_cell, hold);
        // Recorded once per connection when OPEN succeeds; `Opening` ensures OPEN succeeds at most once.
        let _ = self.report.said_build(build);
        Ok((cell, ephemeral, capacity))
    }

    /// Opens the cell at `path`, which `hold` holds, as [`Connection::open`] does: the cell
    /// open there from now on.
    ///
    /// Its future boxed, made in a frame of its own (board 16360), as [`cells::open_cell_at`]'s
    /// is: it holds an opening's, which inline would grow [`Connection::open`]'s, and
    /// [`Connection::serve_open`]'s holding that, each copied into its poll's frame in a debug
    /// build.
    pub(super) fn open_held<'a>(
        &'a self,
        scope: TenantScope<'a>,
        how: &'a codec::Opening,
    ) -> futures::future::BoxFuture<'a, Result<Arc<OpenCell>, Errno>> {
        Box::pin(self.opening_held(scope, how))
    }

    /// [`Connection::open_held`]'s opening, unboxed.
    pub(super) async fn opening_held(
        &self,
        scope: TenantScope<'_>,
        how: &codec::Opening,
    ) -> Result<Arc<OpenCell>, Errno> {
        let TenantScope { path, hold, named_cell, read_only, .. } = scope;
        let daemon = self.daemon();
        let arena = self.arena();
        // cladefs: a restore's cell there already, which the snapshot was taken of or an earlier
        // restore forked, holds the version's state, or is refused, as it is (TASK-194).
        let mut there = None;
        if let codec::Opening::ForkOf { tenant, cell, version, capacity } = *how
            && cells::exists(path).await?
            && !host_fs::blocking_async(|| cells::unmade_on(&daemon.host, path)).await?
        {
            let caller_tenant = named_cell.map(|c| c.tenant).or_else(|| self.tenant.granted());
            let open_cell = Arc::new(open_cell_at(daemon, path, None, arena).await?);
            if let Err(err) = cells::at_version(
                daemon,
                (cladefs_core::CellId { tenant, id: cell }, version),
                capacity,
                caller_tenant,
                path,
                &open_cell,
                read_only,
            )
            .await
            {
                cladefs_core::open_cell::release(open_cell).await;
                return Err(err);
            }
            there = Some(open_cell);
        }
        let open_cell = match (there, how) {
            (Some(open_cell), _) => open_cell,
            // cladefs: or where a cell's making was left unmade, its host crashing, which is no
            // cell: retire any published bucket child and remove it first (TASK-79.84, review 425
            // #2631).
            (None, &codec::Opening::ForkOf { .. }) if read_only => {
                return Err(Errno::EROFS);
            }
            (None, &codec::Opening::ForkOf { tenant, cell, version, capacity }) => {
                cells::remove_unmade_bucket_cell(daemon, path).await?;
                let forked = (cladefs_core::CellId { tenant, id: cell }, version);
                // cladefs: a restore's fork, made and opened syncing nothing: durable by its first
                // flush or its close, before any commit of its VM is (board 7420, the user's
                // call). A host crash before leaves it unmade, as if the restore never was.
                // cladefs: a crash of the daemon's too, its VM processes going with it.
                let deferring = local_cell::defer_durability_on(daemon.host.local(), path);
                cells::fork_version(
                    daemon,
                    forked,
                    capacity,
                    (path, self.tenant.granted(), named_cell),
                )
                .await?;
                let open_cell = Arc::new(open_cell_at(daemon, path, None, arena).await?);
                // Honor a larger requested capacity on the newly forked cell (board 14805, hotbed
                // question 631), including initialized `Kind::Disk` `BlockDevice` resize when
                // explicitly growing past the source cell's capacity (review 417 #2589, review 421
                // #2618). If resizing fails, release the cell and perform ownership-aware bucket +
                // local deletion (review 417 #2590, review 421 #2620).
                if capacity > 0 {
                    let expected_head = open_cell
                        .holder()
                        .map(|holder| bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder })
                        .unwrap_or(bucket_cell::lifecycle::UnmadeHead::Untaken);
                    let source_capacity = match open_cell.info() {
                        Ok(info) => info.capacity,
                        Err(err) => {
                            // Abandon deferral BEFORE releasing `open_cell` so neither
                            // `LocalCell::close` nor `Drop for Deferring` settles/unlinks
                            // `UNMADE` (carrying `owned-holder:<holder>`); cleanup retires via
                            // holder-bound `delete_unmade_child` without writing `store.deleted`
                            // (review 446 #2817).
                            deferring.abandon();
                            cladefs_core::open_cell::release(open_cell).await;
                            cells::delete_held_bucket_cell(daemon, path, expected_head).await;
                            return Err(err);
                        }
                    };
                    if let Err(err) =
                        cells::ensure_capacity(&open_cell, capacity, source_capacity).await
                    {
                        deferring.abandon();
                        cladefs_core::open_cell::release(open_cell).await;
                        cells::delete_held_bucket_cell(daemon, path, expected_head).await;
                        return Err(err);
                    }
                }
                deferring.opened();
                open_cell
            }
            (None, codec::Opening::Create(capacity, kind)) => {
                let new = (!read_only).then_some(cells::New {
                    capacity: *capacity,
                    kind: *kind,
                    tenant: self.tenant.id,
                    cell: named_cell,
                    ephemeral: false,
                });
                let open_cell = Arc::new(open_cell_at(daemon, path, new, arena).await?);
                // A cell there already is of the kind asked for, or refused, as `CreateEphemeral`'s
                // is, rather than opened as if made (board 14797): one of no kind, made before
                // cells had kinds, is any. An ephemeral cell there is opened so, as made by a fork.
                if open_cell.kind().is_some_and(|of| of != *kind) {
                    cladefs_core::open_cell::release(open_cell).await;
                    return Err(Errno::EINVAL);
                }
                open_cell
            }
            (None, codec::Opening::CreateEphemeral(_, _)) if read_only => {
                return Err(Errno::EROFS);
            }
            (None, codec::Opening::CreateEphemeral(capacity, kind)) => {
                cells::remove_unmade_bucket_cell(daemon, path).await?;
                let new = cells::New {
                    capacity: *capacity,
                    kind: *kind,
                    tenant: self.tenant.id,
                    cell: None,
                    ephemeral: true,
                };
                let open_cell = Arc::new(open_cell_at(daemon, path, Some(new), arena).await?);
                if !open_cell.is_ephemeral() || open_cell.kind() != Some(*kind) {
                    cladefs_core::open_cell::release(open_cell).await;
                    return Err(Errno::EINVAL);
                }
                open_cell
            }
            (None, &codec::Opening::LocalEphemeral { tenant, cell, committed, capacity: _ }) => {
                let exists = cells::exists(path).await?
                    && !host_fs::blocking_async(|| cells::unmade_on(&daemon.host, path)).await?;
                if !exists {
                    return Err(Errno::ENOENT);
                }
                let open_cell = Arc::new(open_cell_at(daemon, path, None, arena).await?);
                let expected = cladefs_core::CellId { tenant, id: cell };
                let checked = (|| -> Result<(), Errno> {
                    if !open_cell.is_ephemeral() {
                        return Err(Errno::EINVAL);
                    }
                    if open_cell.cell() != expected {
                        log::warn!(
                            "cladefsd: refusing local ephemeral restore of {expected} into {}: \
                             holds cell {}",
                            path.display(),
                            open_cell.cell()
                        );
                        return Err(Errno::EEXIST);
                    }
                    let actual = open_cell.committed()?;
                    if actual != committed {
                        log::warn!(
                            "cladefsd: refusing local ephemeral restore of {expected} at commit \
                             {committed} into {}: cell is at commit {actual}",
                            path.display(),
                        );
                        return Err(Errno::EEXIST);
                    }
                    Ok(())
                })();
                if let Err(err) = checked {
                    cladefs_core::open_cell::release(open_cell).await;
                    return Err(err);
                }
                open_cell
            }
            (None, &codec::Opening::ExistingEphemeralMemory { tenant, cell, capacity: _ }) => {
                let exists = cells::exists(path).await?
                    && !host_fs::blocking_async(|| cells::unmade_on(&daemon.host, path)).await?;
                if !exists {
                    return Err(Errno::ENOENT);
                }
                let open_cell = Arc::new(open_cell_at(daemon, path, None, arena).await?);
                let checked = (|| -> Result<(), Errno> {
                    if !open_cell.is_ephemeral()
                        || open_cell.kind() != Some(bucket_cell::cell::Kind::Memory)
                    {
                        return Err(Errno::EINVAL);
                    }
                    if cell != 0 && open_cell.cell() != (cladefs_core::CellId { tenant, id: cell })
                    {
                        return Err(Errno::EEXIST);
                    }
                    Ok(())
                })();
                if let Err(err) = checked {
                    cladefs_core::open_cell::release(open_cell).await;
                    return Err(err);
                }
                open_cell
            }
            (None, codec::Opening::Existing | codec::Opening::ReadOnlyDisk) => {
                let opened = Arc::new(open_cell_at(daemon, path, None, arena).await?);
                if matches!(how, codec::Opening::ReadOnlyDisk)
                    && opened.kind().is_some_and(|kind| kind != bucket_cell::cell::Kind::Disk)
                {
                    cladefs_core::open_cell::release(opened).await;
                    return Err(Errno::EINVAL);
                }
                opened
            }
            (None, codec::Opening::ReadOnlySqlite | codec::Opening::DiskVersion(_)) => {
                return Err(Errno::EINVAL);
            }
            // cladefs: a SQLite VFS's opening, of a SQLite cell alone: a VM's disk or memory would
            // read as a database (board 16904).
            (None, codec::Opening::ExistingSqlite) => {
                let open_cell = Arc::new(open_cell_at(daemon, path, None, arena).await?);
                let kind = open_cell.kind();
                if kind != Some(bucket_cell::cell::Kind::Sqlite) {
                    log::warn!(
                        "cladefsd: refusing a SQLite opening of {}: a cell of kind {kind:?}",
                        path.display()
                    );
                    cladefs_core::open_cell::release(open_cell).await;
                    return Err(Errno::EINVAL);
                }
                open_cell
            }
        };
        // A VM process opens no cell to write that its writer may not write
        // ([`crate::CellAccess::may_write`]): checked before publishing via `hold.open`, and every
        // refused open closes through `release().await` (TASK-43, TASK-79.17, board 5386).
        if let Err(err) = open_cell.access().may_write().and_then(|()| hold.open(&open_cell)) {
            cladefs_core::open_cell::release(open_cell).await;
            return Err(err);
        }
        Ok(open_cell)
    }
}
