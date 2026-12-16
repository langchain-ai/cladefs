// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Versions, forks and sharing.

use super::*;

/// The cell a fork forks ([`Here`]), and whether it is open elsewhere: its writer's, live, or
/// others', rather than opened here.
pub(super) struct Forked {
    pub(super) here: Here,
    pub(super) live: bool,
}

/// Authorizes a cross-tenant restore/fork against the immutable bucket head BEFORE touching any
/// kept cache entry, syncing victim writers, waiting for victim closes, allocating a child ID, or
/// mutating host directories (TASK-664, board 2770, review 417 #2594). Returns `Ok(None)` for
/// same-tenant requests, which read nothing; `Ok(Some(read))`, the head read trusted
/// ([`read_trusted`]), for a version into another tenant's cell that its cell's head names, the
/// cell live and not shredded, the default tenant's (which fork into any tenant's cells) or one
/// shared; and `Err(Errno::EACCES)` for any missing, deleted or shredded cell's version into
/// another tenant's cell, un-uploaded local version, or unshared version. Like
/// [`authorize_cross_tenant_version`], preserving storage error reasons in [`CellError`] (review
/// 488 #3083).
pub(super) async fn authorize_cross_tenant_version_detailed(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<Option<bucket_cell::head::Read>, CellError> {
    let Some(tenant) = tenant.filter(|&tenant| tenant != cell.tenant) else {
        return Ok(None);
    };
    let crosses = bucket_cell::layout::crosses(cell, tenant);
    // Read trusted (doc-33, Trusting a state: sharing a version with another tenant): a late state
    // of a writer taken over, never counted, may name a version or a share its cell never kept.
    let read = read_trusted(daemon, cell).await?;
    let found = read_head(&read)?;
    // A cell gone (no head, or its head ended) or shredded has no versions another tenant may
    // fork, shared or not, the default tenant's too: a shredded cell's versions stay named in its
    // head, its KEKs gone, and a deleted one's head may be collected since. A local fork opens its
    // child on this host's copy of the version, its keys perhaps not forgotten here yet, before
    // its protocol checks the head again (board 16305), so the refusal is here, before anything of
    // the version reaches another tenant (hotbed review 701 #4343, review 704 #4367, review 707
    // #4398; one head GET for a default-tenant version: hotbed question 692).
    let Some(object) = found.filter(|head| !head.shredded && !head.deleted()) else {
        return Err(Errno::EACCES.into());
    };
    // A version its head names no more is no other tenant's to fork, the default tenant's too:
    // this host may hold it open still (hotbed review 710 #4410).
    let Some(named) = object.version(version) else {
        return Err(Errno::EACCES.into());
    };
    // The default tenant's versions fork into any tenant's cells unshared.
    if crosses && !named.shared {
        return Err(Errno::EACCES.into());
    }
    Ok(Some(read))
}

/// cladefs: `cell`'s head on `daemon`'s bucket, read trusted ([`bucket_cell::states::read_trusted`]):
/// what a version's fork decides by, and its opening is handed (board 16615).
pub(crate) async fn read_trusted(
    daemon: &Arc<Daemon>,
    cell: CellId,
) -> Result<bucket_cell::head::Read, CellError> {
    let bucket = daemon_bucket_on(daemon)?;
    let read = bucket_cell::states::read_trusted(&*bucket, cell);
    let read = cladefs_core::caller::until_gone(read).await.ok_or(Errno::ECONNABORTED)?;
    read.map_err(|err| {
        log::warn!("cladefsd: reading head of {cell}: {err}");
        let failure = local_cell::upload::Failure::Bucket(err);
        let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
        CellError { errno, reason: Some(failure.to_string()) }
    })
}

/// cladefs: the head `read` found, if any: `EIO` if it is of a format this build reads none of.
pub(crate) fn read_head(
    read: &bucket_cell::head::Read,
) -> Result<Option<bucket_cell::layout::Head>, CellError> {
    read.head().map_err(|err| CellError { errno: Errno::EIO, reason: Some(err.to_string()) })
}

pub(crate) async fn authorize_cross_tenant_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<(), Errno> {
    authorize_cross_tenant_version_detailed(daemon, cell, version, tenant)
        .await
        .map(drop)
        .map_err(|err| err.errno)
}

/// Only a local caller may wait for an unpublished version. A foreign
/// caller cannot cause a sync or learn about pending versions.
pub(crate) async fn upload_pending(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
) -> Result<(), CellError> {
    // Their paths alone: a reference to a cell kept across its sync would keep it from
    // closing (TASK-648).
    let writers: Vec<PathBuf> = (daemon.table.instances().into_iter())
        .filter_map(|(path, open_cell)| {
            inspect(daemon, open_cell, |open| (open.cell() == cell).then_some(path))
        })
        .collect();
    for path in writers {
        match sync(daemon, path.clone()).await {
            // Fenced: a later placement took the cell, on another host, recovering from
            // what this copy uploaded, the rest lost with it. What it uploaded is in the
            // bucket, which the version is read from, or found not named there (`ENOENT`):
            // a version the cell's head names forks on any host, its stale copy here or
            // not.
            Err(Errno::EROFS) => log::info!(
                "cladefsd: {} fenced, a later placement's: version {version:x} read from \
                         the bucket",
                path.display()
            ),
            synced => synced?,
        }
    }
    // A cell its connection let go of is none of those, while it closes on a blocking
    // thread, uploading its last commits, the version's among them: its close waited for,
    // if the version was made here, before the bucket is read for it (TASK-644).
    if let Some(of) = cladefs_core::host_cell::version_made_of_on(&daemon.host, cell, version) {
        cladefs_core::caller::until_gone(local_cell::closed_on(daemon.host.local(), &of))
            .await
            .ok_or(Errno::ECONNABORTED)?
            .map_err(|err| {
                let reason = format!("waiting for {} to close: {err}", of.display());
                log::warn!("cladefsd: {reason}");
                CellError { errno: Errno::EBUSY, reason: Some(reason) }
            })?;
    }

    Ok(())
}

pub(crate) async fn pin_version(
    daemon: &Arc<Daemon>,
    key: (CellId, u64),
) -> Result<Arc<VersionReader>, CellError> {
    daemon.versions.open(daemon, key, None).await
}

/// A capacity refers to the logical disk size, which can be smaller
/// than the capacity of the cell containing the disk.
pub(super) async fn logical_size(reader: &Arc<VersionReader>) -> Result<u64, Errno> {
    let capacity = reader.info()?.capacity;
    if reader.kind() != Kind::Disk || !reader.root()?.starts_with(b"CLADEBLK") {
        return Ok(capacity);
    }
    let reader = reader.clone();
    blocking(move || {
        let image = || -> anyhow::Result<u64> {
            let device = cladefs_fs::VersionDevice::new(reader, false)?;
            let blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(device),
                block_device::Options { max_extent_blocks: 512 },
            )?;
            Ok(blocks.size()?)
        };
        image().map(|size| if size == 0 { capacity } else { size }).map_err(|err| {
            log::warn!("cladefsd: reading version image size: {err:#}");
            Errno::EIO
        })
    })
    .await
}

pub(super) async fn validate_size(reader: &Arc<VersionReader>, capacity: u64) -> Result<(), Errno> {
    if capacity == 0 {
        return Ok(());
    }
    let logical = logical_size(reader).await?;
    let growing =
        reader.kind() == Kind::Disk && capacity > logical && capacity != reader.info()?.capacity;
    let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
    if capacity < logical || (growing && !capacity.is_multiple_of(align)) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Forks the version `version` of `cell` on `daemon`, a VM snapshot's, to a new cell at `path`,
/// preserving detailed [`CellError`] reasons (review 487 #3072).
pub(super) async fn fork_version_detailed(
    daemon: &Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    (path, tenant, named): (&Path, Option<u64>, Option<CellId>),
) -> Result<(), CellError> {
    if matches!((named, tenant), (Some(child), Some(t)) if t != child.tenant) {
        return Err(Errno::EACCES.into());
    }
    let child_tenant = named.map(|named| named.tenant).or(tenant);
    let reader = daemon.versions.open(daemon, (cell, version), child_tenant).await?;
    validate_size(&reader, capacity).await?;
    let tenant = child_tenant.unwrap_or(cell.tenant);
    fail::fail_point!("cladefsd::fork_kept", |_| Err(Errno::ENOSPC.into()));
    match named {
        Some(child) => reader.fork_into(path, child).await,
        None => reader.fork(path, tenant).await.map(drop),
    }
    .map_err(|err| {
        error_of(format_args!("forking {cell} version {version:x} to {}", path.display()), err)
    })
}

/// Forks the version `version` of `cell` on `daemon`, a VM snapshot's, to a new cell at `path`.
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360).
pub(crate) fn fork_version<'a>(
    daemon: &'a Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    (path, tenant, named): (&'a Path, Option<u64>, Option<CellId>),
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(async move {
        fork_version_detailed(daemon, (cell, version), capacity, (path, tenant, named))
            .await
            .map_err(|err| err.errno)
    })
}

/// cladefs: forks the version `version` of `cell` on `daemon` to a new cell at `to`, through the
/// bucket, as ForkCell did before forks were made on their hosts ([`fork_local`], board 16305).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn fork_of_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    let _child = hold_to_fork(daemon, &to).await?;
    fork_version_detailed(daemon, (cell, version), 0, (&to, tenant, None)).await?;
    host_fs::blocking_async(|| local_cell::host_cell(&to)).await.map_err(|err| {
        error_of(
            format_args!("reading forked cell {}", to.display()),
            cladefs_core::Error::new(err),
        )
    })
}

/// A local fork opens the protected cut while its own bucket protocol runs.
#[cfg(test)]
pub(crate) async fn fork_local(
    daemon: &Arc<Daemon>,
    of_version: (CellId, u64, Option<u64>),
    into: (&Arc<crate::disks::ManagedDisk>, u64),
    asked: (Option<u64>, u64),
) -> Result<(CellId, PathBuf), CellError> {
    fork_local_with_fsync(daemon, of_version, into, asked, bucket_cell::layout::Fsync::Ordered)
        .await
}

/// Like [`fork_local`], setting the forked child's `fsync` durability level (board 16717).
pub(crate) async fn fork_local_with_fsync(
    daemon: &Arc<Daemon>,
    (cell, version, tenant): (CellId, u64, Option<u64>),
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    (token, capacity): (Option<u64>, u64),
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    if tenant.unwrap_or(cell.tenant) != child_tenant {
        return Err(Errno::EACCES.into());
    }
    // The version first: refused, nothing is minted (a version of a bucket no root records,
    // `NotFound`, board 15163).
    let reader = daemon.versions.open(daemon, (cell, version), Some(child_tenant)).await?;
    validate_size(&reader, capacity).await?;
    let source_capacity = reader.info()?.capacity;
    let (path, child) = new_managed_cell(daemon, disk, child_tenant).await?;
    let held = hold_to_fork(daemon, &path).await?;
    let fresh = !exists(&path).await?;
    let forked = async {
        // What its child's guest will read, fetched as the fork is made, once its asking is found
        // sound (board 16958, review 1012).
        reader.prefetch_forks_prediction(child_tenant);
        // A fork failing by its cell, its host's disk full (hotbed review 500 #3138).
        fail::fail_point!("cladefsd::fork_kept", |_| Err(Errno::ENOSPC.into()));
        let opened = attached_detailed(daemon, &path, async |keeping| {
            let keeping = local_cell::upload::Options { fsync, ..keeping };
            let opening = Opening::keeping_on(
                daemon.host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .guest(false);
            reader.fork_local(&path, (child, token), opening).await
        })
        .await?;
        Ok::<_, CellError>((Arc::new(opened), source_capacity))
    }
    .await;
    drop(reader);
    let (forked, source_capacity) = match forked {
        Ok(forked) => forked,
        Err(err) => {
            // Its child, whose making may have begun as it opened (its opening failing after),
            // retired: no ID answered, none of it left to pin the version (hotbed review 701
            // #4352). Only one this call made: a directory there before it is another's.
            drop(held);
            if fresh {
                retire_failed_fork(daemon, child, path, &err).await;
            }
            return Err(err);
        }
    };
    // Sized as asked: a local commit, uploaded once its head is made (ForkCell's capacity, board
    // 16305: fork, resize and place one call).
    let sized = match capacity {
        0 => Ok(()),
        capacity => ensure_capacity(&forked, capacity, source_capacity).await,
    };
    if let Err(errno) = sized {
        release(forked).await;
        drop(held);
        log::warn!("cladefsd: sizing the fork {child} of version {version:x} of {cell}: {errno}");
        let err = CellError::from(errno);
        retire_failed_fork(daemon, child, path, &err).await;
        return Err(err);
    }
    // Closed behind, as a cell CreateCell makes is ([`create_minted`]): its head's making is left
    // to its next opening here (`local_cell` takings), which waits for the close. At the Fast WAL
    // level the close waits for its fork's protocol, its first state and its WAL's first append,
    // which ForkCell does not (board 16393: one zonal append).
    close_behind(daemon, forked);
    drop(held);
    Ok((child, path))
}

/// cladefs: lets `open_cell` go, and, if this was its last reference, closes it in a task of its
/// own, the daemon's drain waiting for it, the cell marked closing now, so that an opening of it
/// after waits for the close: for a call that answers before a cell it made is closed (board
/// 16393).
pub(super) fn close_behind(daemon: &Daemon, open_cell: Arc<OpenCell>) {
    let Some(cell) = Arc::into_inner(open_cell) else { return };
    cell.mark_closing();
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        cell.close().await;
    }));
}

/// cladefs: deletes `child`, at `path`, the new cell of a ForkCell that failed after making it,
/// `failed` (board 16305; hotbed review 701 #4352, #4354): its directory here, and its head in the
/// bucket, as DeleteCell would, so that a call answered with no ID leaves no cell behind to pin the
/// version it forked. A child never made (the call failing before its directory was) is none to
/// delete.
pub(crate) async fn retire_failed_fork(
    daemon: &Arc<Daemon>,
    child: CellId,
    path: PathBuf,
    failed: &CellError,
) {
    fail::fail_point!("cladefsd::retiring_fork");
    match cladefs_core::caller::finish_to_end(delete_result(daemon, path)).await.outcome {
        Ok(_) => {}
        Err(err) if err.errno == Errno::ENOENT => {}
        Err(err) => {
            log::warn!(
                "cladefsd: deleting the fork {child}, as its making failed ({failed}): {err}"
            );
        }
    }
}

/// Hydration owns the protection until its worker stops.
pub(crate) async fn warm_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<bool, CellError> {
    let reader = daemon.versions.open(daemon, (cell, version), tenant).await?;
    bucket_cell::buggify::maybe_yield("cells::warm_version").await;
    Ok(reader.warm_base())
}

/// Moves a per-cell upload-interval override from `from` to `to` after a staged cell directory is
/// renamed into its canonical `DiskPool` path.
pub(crate) fn move_upload_interval(daemon: &Daemon, from: &Path, to: &Path) {
    let mut intervals =
        daemon.upload_intervals.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(interval) = intervals.remove(&cell_dir_key(from)) {
        intervals.insert(cell_dir_key(to), interval);
    }
}

/// Removes any per-cell upload interval override recorded under `path` (e.g. when a staged cell
/// creation is discarded on error, review 342 #2049).
pub(crate) fn remove_upload_interval(daemon: &Daemon, path: &Path) {
    daemon
        .upload_intervals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&cell_dir_key(path));
}

/// cladefs: forks the version `version` of `cell` on `daemon` directly into
/// `parent_dir/<CHILD_PADDED>`, returning the new ephemeral cell ID and its final path.
pub(crate) async fn fork_ephemeral_of_version_in(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    parent_dir: PathBuf,
    tenant: Option<u64>,
) -> Result<(CellId, PathBuf), CellError> {
    let reader = daemon.versions.open(daemon, (cell, version), tenant).await?;
    let tenant = tenant.unwrap_or(cell.tenant);
    reader.prefetch_forks_prediction(tenant);
    reader.fork_ephemeral_in(&parent_dir, tenant).await.map_err(|err| {
        error_of(format_args!("forking {cell} ephemerally in {}", parent_dir.display()), err)
    })
}

/// cladefs: forks the version `version` of `cell` on `daemon` to `to`, an ephemeral cell kept on
/// this host alone (doc-25, TASK-698.3; `ForkCell`'s `ephemeral`).
#[cfg(test)]
pub(crate) async fn fork_ephemeral_of_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, Errno> {
    let _child = hold_to_fork(daemon, &to).await?;
    let reader =
        daemon.versions.open(daemon, (cell, version), tenant).await.map_err(|e| e.errno)?;
    let tenant = tenant.unwrap_or(cell.tenant);
    reader.prefetch_forks_prediction(tenant);
    reader.fork_ephemeral(&to, tenant).await.map_err(|err| {
        errno_of(format_args!("forking {cell} ephemerally to {}", to.display()), err)
    })
}

/// cladefs: `Ok` if `open_cell`, at a restore's `path` already on `daemon`, holds what the version
/// `version` of `cell` does ([`OpenCell::holds_what`], or its exact pure-grown `Kind::Disk` image
/// for a retried growing restore, review 421 #2619) and satisfies any nonzero requested `capacity`.
/// Authorizes cross-tenant restores via `tenant` before opening or recovering the version
/// (TASK-664, board 2770, review 417 #2590). Its future boxed, made in a frame of its own, as
/// [`open_cell_at`]'s (board 16360).
pub(crate) fn at_version<'a>(
    daemon: &'a Arc<Daemon>,
    version: (CellId, u64),
    capacity: u64,
    tenant: Option<u64>,
    path: &'a Path,
    open_cell: &'a Arc<OpenCell>,
    read_only: bool,
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(held_at_version(daemon, version, capacity, tenant, path, open_cell, read_only))
}

/// [`at_version`]'s check, unboxed.
pub(super) async fn held_at_version(
    daemon: &Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    tenant: Option<u64>,
    path: &Path,
    open_cell: &Arc<OpenCell>,
    read_only: bool,
) -> Result<(), Errno> {
    // The snapshotted cell itself: its commits uploaded first, the version's among them, as a
    // version is local as it is made and uploaded behind.
    if open_cell.cell() == cell {
        cladefs_core::caller::until_gone(uploaded(open_cell))
            .await
            .ok_or(Errno::ECONNABORTED)??;
    }
    let reader =
        daemon.versions.open(daemon, (cell, version), tenant).await.map_err(|e| e.errno)?;
    let source_capacity = reader.info()?.capacity;
    let source_logical = logical_size(&reader).await?;
    let mut matches = open_cell.matches_version(&reader, true)?;
    // Review 421 #2619: retrying an identical growing restore after `blocks.resize(capacity)` +
    // `blocks.flush()` changed the `CLADEBLK` root must succeed when the destination's committed
    // `BlockDevice` image is an exact zero-extended growth of the snapshot's image (no guest
    // writes), while still rejecting any real write with `EEXIST`.
    let max_expected_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(source_capacity);
    if !matches
        && capacity > source_logical
        && capacity != source_capacity
        && open_cell.kind() == Some(Kind::Disk)
        && reader.kind() == Kind::Disk
        && open_cell.info().is_ok_and(|info| info.capacity <= max_expected_cap)
        && open_cell.root().is_ok_and(|root| root.starts_with(b"CLADEBLK"))
        && reader.root().is_ok_and(|root| root.starts_with(b"CLADEBLK"))
    {
        // Only allow the O(1) equal-`Ref` subtree shortcut if `open_cell` still holds every
        // extent in the version at the same length; otherwise force full leaf verification
        // so a raw `FREE` of an inherited extent is always caught (review 423 #2629).
        let prune_equal_refs = open_cell.matches_version(&reader, false)?;
        let src_cell = reader.clone();
        let dst_cell = Arc::clone(open_cell);
        let grown = blocking(move || {
            let src_dev = cladefs_fs::VersionDevice::new(src_cell, false).map_err(|err| {
                log::warn!("cladefsd: opening snapshot disk read-only for retry check: {err:#}");
                Errno::EIO
            })?;
            let src_blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(src_dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .map_err(|err| {
                log::warn!("cladefsd: reading snapshot block device for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_dev = cladefs_fs::OpenCellDevice::new(dst_cell, None).map_err(|err| {
                log::warn!("cladefsd: opening restored disk read-only for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(dst_dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .map_err(|err| {
                log::warn!("cladefsd: reading restored block device for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_size = dst_blocks.size().map_err(|err| {
                log::warn!("cladefsd: reading restored disk size for retry check: {err:#}");
                Errno::EIO
            })?;
            if dst_size > capacity {
                return Ok(false);
            }
            dst_blocks.is_grown_from(&src_blocks, prune_equal_refs).map_err(|err| {
                log::warn!("cladefsd: comparing grown disk image for retry check: {err:#}");
                Errno::EIO
            })
        })
        .await;
        matches = grown?;
    }
    drop(reader);
    if !matches {
        log::warn!(
            "cladefsd: refusing a restore of version {version} of {cell} into {}: written since, \
             it holds another state than the snapshot's",
            path.display()
        );
        return Err(Errno::EEXIST);
    }
    if capacity > 0 {
        if read_only {
            check_capacity_readonly(open_cell, capacity, source_capacity).await?;
        } else {
            ensure_capacity(open_cell, capacity, source_capacity).await?;
        }
    }
    Ok(())
}

/// cladefs: whether a fork that failed with `errno` may have failed by the cell it forks.
pub(super) fn cell_at_fault(errno: Errno) -> bool {
    !matches!(errno, Errno::EEXIST | Errno::EACCES | Errno::EINVAL | Errno::ECONNABORTED)
}

/// Forks the cell at `from` to a new cell at `to` on `daemon`, and returns its cell.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn fork(
    daemon: &Arc<Daemon>,
    from: PathBuf,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    fork_from_cell(daemon, &from, &to, tenant).await
}

/// cladefs: forks the cell at `from` to `to` on `daemon` as [`fork`] does.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn fork_from_cell(
    daemon: &Arc<Daemon>,
    from: &Path,
    to: &Path,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    let _child = hold_to_fork(daemon, to).await?;
    let key = cell_dir_key(from);
    // A new cell of `tenant`'s, or of the cell's tenant's (TASK-364).
    let from_cell =
        host_fs::blocking_async(|| local_cell::host_cell(from)).await.map_err(|_| Errno::ENOENT)?;
    let tenant = tenant.unwrap_or(from_cell.tenant);
    let was_kept = kept(daemon, &key).is_some();
    match fork_held(daemon, from, to, tenant, &key).await {
        Err(err) if was_kept && cell_at_fault(err.errno) => {
            fork_held(daemon, from, to, tenant, &key).await
        }
        forked => forked,
    }
}

/// cladefs: acquires the source cell at `from` (whose canonical key is `key`) for a live fork,
/// preferring a kept handle, then an active VM writer or open instance, else opening and keeping
/// it (shared by [`fork_held`] and [`fork_live_local_held`]).
pub(super) async fn acquire_for_fork(
    daemon: &Arc<Daemon>,
    from: &Path,
    key: &Path,
) -> Result<Forked, CellError> {
    match kept(daemon, key) {
        Some(kept) => Ok(Forked { here: Here::kept(daemon, kept), live: false }),
        None => Ok(daemon
            .table
            .fork_cell(
                key,
                CLOSE_WAIT,
                |connection| async move {
                    let open_cell = connection.cell().ok_or(Errno::EBUSY)?.clone();
                    Ok(Ok(Forked { here: Here::of(daemon, open_cell, None), live: true }))
                },
                |hold| async move {
                    if let Some(open_cell) = daemon.table.instance(key) {
                        Ok(Ok(Forked { here: Here::of(daemon, open_cell, hold), live: true }))
                    } else if let Some(kept) = kept(daemon, key) {
                        // Opened by a restore that held it before.
                        Ok(Ok(Forked { here: Here::kept(daemon, kept), live: false }))
                    } else {
                        if let Some(hold) = &hold {
                            hold.wait_closed_async(CLOSE_WAIT).await?;
                        }
                        // Map actual source absence (missing directory or tombstoned `store`) to
                        // `ENOENT` under `hold` while preserving disk I/O and corrupt-description
                        // errors from `open_here_detailed` (review 897 #5268, review 902 #5310).
                        let desc_path = from.join("store");
                        let present = entry_exists(&desc_path).await?;
                        if !present {
                            return Ok(Err(Errno::ENOENT.into()));
                        }
                        let open_cell = match open_here_detailed(daemon, from).await {
                            Ok(open_cell) => open_cell,
                            Err(err) => return Ok(Err(err)),
                        };
                        // Hold let go of once kept.
                        let here = match hold {
                            Some(hold) => Here::kept(daemon, keep(daemon, &hold, open_cell)),
                            None => Here::of(daemon, Arc::new(open_cell), None),
                        };
                        Ok(Ok(Forked { here, live: false }))
                    }
                },
            )
            .await??),
    }
}

pub(crate) async fn fork_live_local_with_fsync(
    daemon: &Arc<Daemon>,
    from: PathBuf,
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    token: Option<u64>,
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    let key = cell_dir_key(&from);
    let was_kept = kept(daemon, &key).is_some();
    match fork_live_local_held(daemon, &from, &key, (disk, child_tenant), token, fsync).await {
        Err(err) if was_kept && cell_at_fault(err.errno) => {
            fork_live_local_held(daemon, &from, &key, (disk, child_tenant), token, fsync).await
        }
        forked => forked,
    }
}

/// cladefs: [`fork_live_local`]'s attempt on one acquired parent handle.
pub(super) async fn fork_live_local_held(
    daemon: &Arc<Daemon>,
    from: &Path,
    key: &Path,
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    token: Option<u64>,
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    let forking = acquire_for_fork(daemon, from, key).await?;
    let (held, live) = (forking.here.held().clone(), forking.live);
    let weak = Arc::downgrade(&held);
    let forked = async {
        cladefs_core::caller::until_gone(uploaded(&held)).await.ok_or(Errno::ECONNABORTED)??;
        fail::fail_point!("cladefsd::fork_uploaded", |_| Err(Errno::EIO.into()));
        if bucket_cell::buggify_fault!("cells::fork_uploaded_err", 0.10) {
            return Err(Errno::EIO.into());
        }
        held.open_cell.may_fork_into(child_tenant).map_err(|err| {
            error_of(format_args!("forking {} to tenant {child_tenant}", from.display()), err)
        })?;
        let (path, child) =
            new_managed_cell_in(held.open_cell.bucket(), disk, child_tenant).await?;
        let child_held = hold_to_fork(daemon, &path).await?;
        let fresh = !exists(&path).await?;
        let opened = attached_detailed(daemon, &path, async |keeping| {
            let keeping = local_cell::upload::Options { fsync, ..keeping };
            let opening = Opening::keeping_on(
                daemon.host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .guest(false);
            held.open_cell.fork_live_local(&path, (child, token), live, opening).await
        })
        .await;
        match opened {
            Ok(cladefs_core::open_cell::LiveForked::Local(opened)) => {
                close_behind(daemon, Arc::new(opened));
                drop(child_held);
                Ok::<_, CellError>((child, path))
            }
            Ok(cladefs_core::open_cell::LiveForked::Synced) => {
                drop(child_held);
                if let Some(token) = token
                    && let Err(err) = place(daemon, path.clone(), token).await
                {
                    if fresh {
                        retire_failed_fork(daemon, child, path, &err).await;
                    }
                    return Err(err);
                }
                if fsync == bucket_cell::layout::Fsync::Wal
                    && let Err(err) = set_fsync_wal(daemon, path.clone()).await
                {
                    if fresh {
                        retire_failed_fork(daemon, child, path, &err).await;
                    }
                    return Err(err);
                }
                Ok((child, path))
            }
            Err(err) => {
                drop(child_held);
                if fresh {
                    retire_failed_fork(daemon, child, path, &err).await;
                }
                Err(err)
            }
        }
    }
    .await;
    drop(held);
    // Drop `forking.here` instead of awaiting `finish_here_detailed`:
    // 1. If this fork was the last owner of the parent (e.g. a closed source cell opened on
    //    demand), awaiting parent close would stall `ForkCell` behind the child's background fork
    //    protocol + scratch drop via `pending_drops.held` (review 897 #5264).
    // 2. If the RPC caller disconnects right after `LiveForked::Local` succeeded, awaiting
    //    `finish_here_detailed` would turn `Ok((child, path))` into `Err(ECONNABORTED)` without
    //    retiring `child` (review 897 #5263).
    // `Here::drop` delegates any last-owner close (marking closing synchronously and retaining the
    // path `Hold` and `cleanup_work` until close finishes) to `release_held_behind`.
    drop(forking.here);
    if forked.as_ref().is_err_and(|err| cell_at_fault(err.errno)) {
        let_go_failed(daemon, key, weak).await;
    }
    forked
}

/// cladefs: forks the cell at `from` on `daemon`, whose key is `key`, to `to`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn fork_held(
    daemon: &Arc<Daemon>,
    from: &Path,
    to: &Path,
    tenant: u64,
    key: &Path,
) -> Result<CellId, CellError> {
    let forking = acquire_for_fork(daemon, from, key).await?;
    let (held, live) = (forking.here.held().clone(), forking.live);
    let weak = Arc::downgrade(&held);
    let to = to.to_owned();
    let forked = async {
        cladefs_core::caller::until_gone(uploaded(&held)).await.ok_or(Errno::ECONNABORTED)??;
        fail::fail_point!("cladefsd::fork_uploaded", |_| Err(Errno::EIO.into()));
        if bucket_cell::buggify_fault!("cells::fork_uploaded_err", 0.10) {
            return Err(Errno::EIO.into());
        }
        let forked = match live {
            true => held.open_cell.fork_quiescent(&to, tenant).await,
            false => held.open_cell.fork(&to, tenant).await,
        };
        let cell =
            forked.map_err(|err| error_of(format_args!("forking to {}", to.display()), err))?;
        // cladefs: the fork made, its reply lost: its caller takes it to have failed.
        fail::fail_point!("cladefsd::forked", |_| Err(Errno::EIO.into()));
        Ok::<_, CellError>(cell)
    }
    .await;
    // `forking.here` still holds a clone of `Arc<HeldCell>`, so dropping `held` never closes it;
    // `finish_here` then awaits close while connected or hands last-reference graceful close to a
    // tracked daemon task if the caller disconnected (board 14867, hotbed review 264 #1446).
    drop(held);
    let forked = finish_here_detailed(forking.here, forked).await;
    if forked.as_ref().is_err_and(|err| cell_at_fault(err.errno)) {
        let_go_failed(daemon, key, weak).await;
    }
    forked
}

/// Like [`with_cell`], preserving detailed [`CellError`] reasons for control API calls (board
/// 14314). Waits for a going connection's close upload/checkpoint via [`CLOSE_WAIT`] (aborting
/// promptly on caller disconnect via `until_gone`, board 16427) and uses any live non-going writer
/// directly.
pub(super) async fn with_cell_detailed<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    work: impl AsyncFnOnce(&OpenCell) -> Result<T, CellError>,
) -> Result<T, CellError> {
    if let Some(open_cell) = open_by_connection(daemon, path) {
        let done = work(&open_cell).await;
        if let Err(aborted) = release_or_behind(daemon, open_cell).await {
            return Err(aborted.into());
        }
        return done;
    }
    let held = match daemon.table.writer_or_hold_async(&cell_dir_key(path), CLOSE_WAIT).await? {
        cladefs_core::cell_table::Holding::Writer(writer) => {
            let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
            let done = work(&open_cell).await;
            if let Err(aborted) = release_or_behind(daemon, open_cell).await {
                return Err(aborted.into());
            }
            return done;
        }
        cladefs_core::cell_table::Holding::Held(hold) => {
            close_kept_for_caller(daemon, hold).await?
        }
    };
    if let Some(open_cell) = held.instance() {
        let here = Here::of(daemon, open_cell, Some(held));
        let done = work(&here.held().open_cell).await;
        return finish_here_detailed(here, done).await;
    }
    held.wait_closed_async(CLOSE_WAIT).await?;
    let here = Here::open_detailed(daemon, path, held).await?;
    let done = work(&here.held().open_cell).await;
    finish_here_detailed(here, done).await
}

/// cladefs: awaits `work` with the cell at `path` on `daemon`.
pub(super) async fn with_cell<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    work: impl AsyncFnOnce(&OpenCell) -> Result<T, Errno>,
) -> Result<T, Errno> {
    with_cell_detailed(daemon, path, async |open_cell| {
        work(open_cell).await.map_err(CellError::from)
    })
    .await
    .map_err(|err| err.errno)
}

/// cladefs: makes a version of the cell at `path` on `daemon` ([`OpenCell::make_version`]).
pub(crate) async fn make_version(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    keep_last: Option<u32>,
) -> Result<u64, CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let made = open_cell.make_version(keep_last).await;
        made.map_err(|err| error_of(format_args!("making a version of {}", path.display()), err))
    })
    .await
}

/// cladefs: the versions of the cell at `path` on `daemon` ([`OpenCell::versions`]).
pub(crate) async fn versions(
    daemon: &Arc<Daemon>,
    path: PathBuf,
) -> Result<Vec<cladefs_core::VersionInfo>, Errno> {
    with_cell(daemon, &path, async |open_cell| Ok(open_cell.versions())).await
}

/// cladefs: the uploaded versions of `cell` read directly from its head in `daemon`'s bucket when
/// this host holds no local copy (board 17336): strictly read-only — takes no placement, fences no
/// writer, and creates no local directory. Returns `ENOENT` if the cell has no live branch in the
/// bucket (missing, deleted, or an unfinished fork) and `EACCES` if the cell or its tenant is
/// shredded/forgotten.
pub(crate) async fn bucket_versions(
    daemon: &Arc<Daemon>,
    cell: CellId,
) -> Result<Vec<cladefs_core::VersionInfo>, CellError> {
    if cladefs_core::bucket::is_forgotten_on(&daemon.host, cell) {
        return Err(Errno::EACCES.into());
    }
    let read = read_trusted(daemon, cell).await?;
    let found = read_head(&read)?;
    let Some(head) = found.filter(|head| !head.deleted() && head.forking().is_none()) else {
        return Err(Errno::ENOENT.into());
    };
    if head.shredded {
        return Err(Errno::EACCES.into());
    }
    Ok(head
        .versions
        .into_iter()
        .map(|version| cladefs_core::VersionInfo {
            id: version.id,
            uploaded: true,
            shared: version.shared,
        })
        .collect())
}

/// cladefs: drops the versions `ids` of the cell at `path` on `daemon`.
pub(crate) async fn drop_versions(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    ids: BTreeSet<u64>,
) -> Result<(), CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let dropped = open_cell.drop_versions(&ids).await;
        dropped
            .map_err(|err| error_of(format_args!("dropping versions of {}", path.display()), err))
    })
    .await
}

/// cladefs: shares the version `id` of the cell at `path` on `daemon`, or no longer.
pub(crate) async fn share_version(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    id: u64,
    shared: bool,
) -> Result<(), CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let shared = open_cell.share_version(id, shared).await;
        shared.map_err(|err| {
            error_of(format_args!("sharing version {id} of {}", path.display()), err)
        })
    })
    .await
}
