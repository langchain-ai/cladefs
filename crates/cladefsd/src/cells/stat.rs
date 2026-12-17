// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Placement, inspection and disk charges.

use super::*;

/// Places the cell at `path` on `daemon` at the placement whose fencing token is `token`,
/// synchronously fencing the bucket head before returning `Ok(())` when the cell is a closed
/// live bucket-backed cell whose record carries a lower token (doc-33, boards 16432, 16433,
/// review 859 findings 5027, 5028).
pub(crate) async fn place(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    token: u64,
) -> Result<(), CellError> {
    let held = hold_alone_within(daemon, &path, CLOSE_WAIT).await?;
    let key = cell_dir_key(&path);
    // Serialize against outgoing migrations and promotions in the same lock order as
    // `delete_alone` (`hold_alone` -> `migration::guard_delete` -> `promote::guard_delete`,
    // board 15726).
    let migration_guard = crate::migration::guard_delete(daemon, &key)?;
    let promote_guard = crate::promote::guard_delete(daemon, &key)?;
    let _guards = (held, migration_guard, promote_guard);
    let host = daemon.host.clone();
    if exists(&path.join(crate::migration::MARKER)).await?
        || exists(&path.join(local_cell::PROMOTING_MARKER)).await?
    {
        return Err(Errno::EBUSY.into());
    }
    if !exists(&path).await? {
        return Err(Errno::ENOENT.into());
    }
    let place_path = path.clone();
    blocking(move || {
        if unmade_on(&host, &place_path)?
            || local_cell::deleting_host(&place_path)
                .map_err(|err| stat_failed(&place_path, err))?
        {
            return Err(Errno::ENOENT);
        }
        Ok(())
    })
    .await?;
    if check_ephemeral_owned(&daemon.host, &path, true).await? {
        return Err(Errno::ENOTSUP.into());
    }
    let host = daemon.host.clone();
    let place_path = path.clone();
    let meta = blocking(move || {
        if bucket_cell::buggify_fault!("cells::place_io", 0.10) {
            return Err(Errno::EIO);
        }
        Ok(local_cell::place_host_local_on(host.local(), &place_path, token, false)
            .map_err(cladefs_core::Error::new)
            .map_err(|err| error_of(format_args!("placing {}", place_path.display()), err)))
    })
    .await??;
    if meta.version.is_none() {
        let bucket = match meta.bucket.as_deref() {
            Some(url) => cladefs_core::host_cell::bucket_loaded_on(&daemon.host, url)
                .await
                .map_err(|err| {
                    error_of(
                        format_args!("placing {}", path.display()),
                        cladefs_core::Error::new(err),
                    )
                })?,
            // Always resolve the daemon's default bucket for implicit-bucket cells (propagating
            // misconfiguration errors rather than silently skipping bucket fencing; review 862
            // finding 5063).
            None => daemon_bucket_on(daemon).map_err(CellError::from)?,
        };
        local_cell::upload::place_cell_on(
            daemon.host.local(),
            &bucket,
            meta.cell,
            meta.bucket.as_deref(),
            token,
        )
        .await
        .map_err(|failure| {
            let err = match cladefs_core::bucket::errno(&failure) {
                Some(errno) => {
                    cladefs_core::Error::new(anyhow::Error::from(failure).context(errno))
                }
                None => cladefs_core::Error::from(failure),
            };
            error_of(format_args!("placing {}", path.display()), err)
        })?;
    }
    Ok(())
}

/// Makes the cell at `path` on `daemon` a public base.
pub(crate) async fn make_public(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    let held = hold_alone_within(daemon, &path, CLOSE_WAIT).await?;
    let here = Here::open(daemon, &path, held.into_hold()).await?;
    let making = Arc::clone(here.held());
    let daemon_bg = Arc::clone(daemon);
    // Track the blocking worker in `cleanup_work` BEFORE handing off to the blocking pool so
    // direct future cancellation cannot observe `cleanup_work.done()` while `make_public` still
    // holds the path and mutates the cell, and hand off seamlessly to `release_held_behind`'s
    // close-task token before dropping this one (board 15620, hotbed review 404 #2465).
    let cleanup = daemon.cleanup_work.track();
    let made = blocking(move || {
        // Keep `Hold` alive across both `make_public` and asynchronous `OpenCell::close` even if
        // the caller cancels mid-blocking call, and never drop the last `Arc<OpenCell>`
        // synchronously on this blocking thread (board 15620, TASK-79.34).
        struct ReleaseOnDrop {
            daemon: Arc<Daemon>,
            held: Option<Arc<HeldCell>>,
            _cleanup: crate::drain::Doing,
        }
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                // Hand `held` to `release_held_behind` (which acquires its own `cleanup_work`
                // token when unwrapping the last reference) BEFORE `_cleanup` drops.
                if let Some(held) = self.held.take() {
                    drop(release_held_behind(&self.daemon, held));
                }
            }
        }
        let guard = ReleaseOnDrop { daemon: daemon_bg, held: Some(making), _cleanup: cleanup };
        guard.held.as_ref().expect("held until drop").open_cell.make_public()
    })
    .await;
    finish_here(here, made).await
}

/// What the cell at `path` is, and holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CellState {
    pub cell: CellId,
    pub info: ExtentInfo,
    /// What its cell holds, bytes and extents, and whose (TASK-49, TASK-454).
    pub holding: cladefs_core::CellHolding,
    /// Whether it is a public base.
    pub public: bool,
    /// Whether a connection has it open.
    pub open: bool,
    /// The epoch of its latest commit.
    pub committed: u64,
    /// What its uploader has done and has left to do, if its commits upload now.
    pub upload: Option<local_cell::upload::UploadStatus>,
    /// Cold/Fast-WAL durability metadata observed during read-only closed-cell inspection when no
    /// live uploader is running on this host (board 16190, review 719 #4430).
    pub durable: Option<local_cell::upload::InspectedDurability>,
    /// Whether this cell is a host-local ephemeral cell (doc-25).
    pub ephemeral: bool,
    /// The fencing token of this host's placement of it, open or not ([`placement_token`]): none
    /// for an ephemeral cell, which no bucket keeps.
    pub placement: Option<u64>,
    /// The bytes its files take of its host disk, and what it is charged there (doc-22).
    pub disk: Charged,
    /// Logical capacity (in bytes): for initialized `Kind::Disk` cells, the persisted
    /// `BlockDevice` image size rather than the CoW-padded `OpenCell` quota (`info.capacity`).
    pub logical_capacity: u64,
}

/// What a cell takes of its host disk, and what it is charged there: what it takes, its reserve
/// and its writes admitted (doc-22, board 14868).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Charged {
    pub bytes: u64,
    pub charged: u64,
    pub granted: u64,
}

impl Charged {
    /// `open_cell`'s.
    pub fn of(open_cell: &OpenCell) -> Self {
        Self {
            bytes: open_cell.disk_bytes(),
            charged: open_cell.disk_charged(),
            // Telemetry only. Missing samples do not authorize allocations.
            granted: open_cell.granted().ok().flatten().unwrap_or(0),
        }
    }
}

/// What `open_cell`, the cell at `path`, is, and holds; `open` if a connection has it open.
pub(super) fn state_of(
    daemon: &Daemon,
    open_cell: &OpenCell,
    path: &Path,
    open: bool,
) -> Result<CellState, Errno> {
    let ephemeral = open_cell.is_ephemeral();
    let info = open_cell.info()?;
    let logical_capacity = persisted_disk_size(open_cell)?.unwrap_or(info.capacity);
    Ok(CellState {
        cell: open_cell.cell(),
        info,
        holding: open_cell.holding()?,
        public: open_cell.is_public(),
        open,
        committed: open_cell.committed()?,
        upload: open_cell.upload_status()?,
        durable: None,
        ephemeral,
        placement: (!ephemeral).then(|| placement_token_on(daemon, path)).transpose()?,
        disk: Charged::of(open_cell),
        logical_capacity,
    })
}

/// The fencing token of this host's placement of the bucket-backed cell at `path`, whether a
/// connection has it open or not (board 13879): the one it was placed at, as its description
/// says ([`place`]); or, never placed, the daemon's own, which its uploader takes it with
/// ([`keeping`]).
pub(super) fn placement_token_on(daemon: &Daemon, path: &Path) -> Result<u64, Errno> {
    let placed = local_cell::upload::blocking(|| local_cell::host_token(path)).map_err(|err| {
        log::warn!("cladefsd: reading the placement of {}: {err:#}", path.display());
        Errno::EIO
    })?;
    placed.map_or_else(|| daemon_token_on(daemon), Ok)
}

/// The fencing token of `daemon`'s placement: `EINVAL` if it names none, logged.
pub(super) fn daemon_token_on(daemon: &Daemon) -> Result<u64, Errno> {
    cladefs_core::bucket::host_token_on(&daemon.host).map_err(|err| {
        log::error!("cladefsd: {err}");
        Errno::EINVAL
    })
}

/// Reads an open cell's metadata. If its owner let it go meanwhile, close it in a task of its
/// own, like a connection's teardown does (board 10569).
pub(crate) fn inspect<T>(
    daemon: &Daemon,
    cell: Arc<OpenCell>,
    read: impl FnOnce(&OpenCell) -> T,
) -> T {
    let result = read(&cell);
    if let Some(cell) = Arc::into_inner(cell) {
        cell.mark_closing();
        let cleanup = daemon.cleanup_work.track();
        drop(daemon.spawn(async move {
            let _cleanup = cleanup;
            cell.close().await;
        }));
    }
    result
}

/// The cells open on `daemon`, writers' and others', by their paths (TASK-50.5).
pub(crate) fn list(daemon: &Daemon) -> Result<Vec<(PathBuf, CellState)>, Errno> {
    let mut listed = Ok(Vec::new());
    for (path, cell) in daemon.table.instances() {
        // Even after an error, release every cell through inspect.
        inspect(daemon, cell, |cell| {
            if let Ok(cells) = &mut listed {
                match state_of(daemon, cell, &path, true) {
                    Ok(state) => cells.push((path, state)),
                    Err(err) => listed = Err(err),
                }
            }
        });
    }
    listed
}

/// Decodes the persisted logical `BlockDevice` image size (in bytes) from `open_cell`'s committed
/// `CLADEBLK` root if `open_cell` is a `Kind::Disk` or legacy untyped (`None`) cell whose image
/// has been initialized (board 15947, board 15963, review 534 #3424).
pub(crate) fn persisted_disk_size(open_cell: &OpenCell) -> Result<Option<u64>, Errno> {
    if !matches!(open_cell.kind(), None | Some(Kind::Disk)) {
        return Ok(None);
    }
    let root = open_cell.root().inspect_err(|&err| {
        log::error!("cladefsd: reading disk cell {}'s root: {err}", open_cell.cell());
    })?;
    let disk_size = block_device::root_image_size(&root).map_err(|err| {
        log::error!("cladefsd: decoding disk cell {}'s root size: {err:#}", open_cell.cell());
        Errno::EIO
    })?;
    Ok(disk_size.filter(|&size| size > 0))
}

/// Returns the logical capacity (in bytes) of an already-open cell synchronously: for initialized
/// `Kind::Disk` cells, decodes the persisted `BlockDevice` size directly from the committed
/// `CLADEBLK` root rather than returning the CoW-padded `OpenCell` quota (`disk_cell_capacity`,
/// board 15833 / board 15947). Reads `info().capacity` before `root()` so a concurrent first-attach
/// `flush_with_capacity` (which commits the `CLADEBLK` root and padded quota atomically together)
/// can never leave this lookup observing an empty root paired with the padded quota (review 510
/// #3238), and avoids spawning blocking work that outlives a cancelled `Hold` (review 510 #3239).
pub(super) fn logical_capacity_of(open_cell: &OpenCell) -> Result<u64, Errno> {
    let quota_cap = open_cell.info()?.capacity;
    if let Some(disk_size) = persisted_disk_size(open_cell)? {
        return Ok(disk_size);
    }
    Ok(quota_cap)
}

/// Returns the logical capacity (in bytes) of the cell at `path` on `daemon`: for initialized
/// `Kind::Disk` cells, the persisted `BlockDevice` image size rather than the CoW-padded
/// `OpenCell` quota (board 15947).
pub(crate) async fn logical_capacity(daemon: &Arc<Daemon>, path: PathBuf) -> Result<u64, Errno> {
    read_metadata(
        daemon,
        &path,
        |cell, _| logical_capacity_of(cell),
        |meta| inspected_capacity(&meta),
    )
    .await?
    .ok_or(Errno::ESTALE)
}

fn inspected_capacity(inspected: &cladefs_core::InspectedCell) -> Result<u64, Errno> {
    if matches!(inspected.kind, None | Some(Kind::Disk)) {
        let disk_size = block_device::root_image_size(&inspected.root).map_err(|err| {
            log::error!("cladefsd: decoding disk cell {}'s root size: {err:#}", inspected.cell);
            Errno::EIO
        })?;
        if let Some(size) = disk_size.filter(|&size| size > 0) {
            return Ok(size);
        }
    }
    Ok(inspected.info.capacity)
}

/// Metadata reads borrow an existing writer or inspect the closed directory without
/// taking the cell. The boolean distinguishes a live connection from a lingering instance.
/// None means the closed cell needs a writer to finish a take.
pub(super) async fn read_metadata<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    read: impl FnOnce(&OpenCell, bool) -> Result<T, Errno>,
    closed: impl FnOnce(cladefs_core::InspectedCell) -> Result<T, Errno>,
) -> Result<Option<T>, Errno> {
    if let Some(open_cell) = open_by_connection(daemon, path) {
        return inspect(daemon, open_cell, |cell| read(cell, true)).map(Some);
    }
    if let Some(kept) = kept(daemon, &cell_dir_key(path)) {
        let result = read(&kept.open_cell, false);
        release_held(kept).await;
        return result.map(Some);
    }
    let held = match daemon.table.writer_or_hold_async(&cell_dir_key(path), CLOSE_WAIT).await? {
        cladefs_core::cell_table::Holding::Writer(writer) => {
            let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
            return inspect(daemon, open_cell, |cell| read(cell, true)).map(Some);
        }
        cladefs_core::cell_table::Holding::Held(hold) => {
            close_kept_for_caller(daemon, hold).await?
        }
    };
    // Reuse a lingering `OpenCell` whose connection just released it instead of double-opening
    // the same directory, and close through `Here` + `finish_here` so cancellation never drops
    // `OpenCell` synchronously (board 15620, board 2730, board 2922).
    if let Some(open_cell) = held.instance() {
        let here = Here::of(daemon, open_cell, Some(held));
        let state = read(&here.held().open_cell, false);
        return finish_here(here, state).await.map(Some);
    }
    held.wait_closed_async(CLOSE_WAIT).await?;
    if !exists(path).await?
        || host_fs::blocking_async(|| {
            local_cell::deleting_host(path).map_err(|err| stat_failed(path, err))
        })
        .await?
    {
        return Err(Errno::ENOENT);
    }
    inspect_closed(daemon, path, held).await?.map(closed).transpose()
}

/// A pinned bucket view is sufficient only if it includes all local commits.
/// A local-only cell or a WAL awaiting upload still needs the local data path.
pub(crate) async fn snapshot_kind(
    daemon: &Arc<Daemon>,
    path: &Path,
    cell: CellId,
) -> Result<Option<Kind>, Errno> {
    let kind = read_metadata(
        daemon,
        path,
        |open, _| {
            if open.cell() != cell {
                return Err(Errno::EINVAL);
            }
            let committed = open.committed()?;
            let current = open.upload_status()?.is_some_and(|s| {
                s.pending_bytes == 0
                    && s.wal.is_none()
                    && s.taking.is_some()
                    && s.uploaded >= committed
            });
            Ok((current && !open.is_ephemeral()).then(|| open.kind().unwrap_or(Kind::Disk)))
        },
        |meta| {
            if meta.cell != cell {
                return Err(Errno::EINVAL);
            }
            let current = meta.durable.is_some_and(|s| s.current_in_bucket(meta.committed));
            Ok((current && !meta.ephemeral).then(|| meta.kind.unwrap_or(Kind::Disk)))
        },
    )
    .await?
    .flatten();
    if kind.is_none() {
        return Ok(None);
    }
    let bucket = daemon_bucket_on(daemon)?;
    if !cladefs_core::ReadOnlyCell::supported(&bucket, cell)
        .await
        .map_err(|err| errno_of(format_args!("checking reader pins for {cell}"), err))?
    {
        return Ok(None);
    }
    Ok(kind)
}

/// What the cell at `path` on `daemon` is, and holds.
pub(crate) async fn stat(daemon: &Arc<Daemon>, path: PathBuf) -> Result<CellState, Errno> {
    read_metadata(
        daemon,
        &path,
        |cell, open| state_of(daemon, cell, &path, open),
        |inspected| {
            let logical_capacity = inspected_capacity(&inspected)?;
            let placement =
                (!inspected.ephemeral).then(|| placement_token_on(daemon, &path)).transpose()?;
            Ok(CellState {
                cell: inspected.cell,
                info: inspected.info,
                holding: inspected.holding,
                public: inspected.public,
                open: false,
                committed: inspected.committed,
                upload: None,
                durable: inspected.durable,
                ephemeral: inspected.ephemeral,
                placement,
                disk: Charged {
                    bytes: inspected.disk_bytes,
                    charged: inspected.disk_charged,
                    granted: inspected.granted,
                },
                logical_capacity,
            })
        },
    )
    .await?
    .ok_or(Errno::ESTALE)
}

/// How many cells connections have open on `daemon`, to write (`metrics`).
pub(crate) fn open_count(daemon: &Daemon) -> usize {
    daemon.table.writers()
}

/// The cells open for connections on `daemon` whose commits upload now, and what their uploaders
/// have left to do (`metrics`, TASK-91.3).
pub(crate) fn upload_statuses(daemon: &Daemon) -> Vec<(CellId, local_cell::upload::UploadStatus)> {
    (daemon.table.instances().into_iter())
        .filter_map(|(_, cell)| {
            inspect(daemon, cell, |cell| {
                // An uploader that stopped on error has no live status to show.
                Some((cell.cell(), cell.upload_status().ok()??))
            })
        })
        .collect()
}

/// cladefs: what each open cell on `daemon` takes of its host disk and is charged there.
pub(crate) fn disk_charges(daemon: &Daemon) -> Vec<(CellId, Charged)> {
    (daemon.table.instances().into_iter())
        .filter_map(|(_, cell)| {
            inspect(daemon, cell, |cell| Some((cell.cell(), Charged::of(cell))))
        })
        .collect()
}
