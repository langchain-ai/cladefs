// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Syncing cells and draining recovered WAL volumes.

use super::*;

/// Final local barrier while the VM is paused. A closing uploader can now
/// leave its tail for the receiver or for the original writer on abort.
pub(crate) async fn quiesce_handover(
    daemon: &Arc<Daemon>,
    path: &Path,
    token: u64,
) -> Result<(u64, u64), Errno> {
    let open = open_by_connection(daemon, path).ok_or(Errno::ENOENT)?;
    let result = async {
        if !matches!(
            open.kind(),
            Some(bucket_cell::cell::Kind::Disk | bucket_cell::cell::Kind::Sqlite)
        ) || open.is_ephemeral()
            || placement_token_on(daemon, path)? != token
        {
            return Err(Errno::ESTALE);
        }
        let cut = open.cut_short().ok_or(Errno::ENOTSUP)?;
        let committed = open.make_local().await?;
        let writer_epoch = open.writer_epoch().ok_or(Errno::EAGAIN)?;
        cut();
        Ok((committed, writer_epoch))
    }
    .await;
    release_or_behind(daemon, open).await?;
    result
}

pub(super) async fn uploaded_and_detach<S>(open_cell: &Arc<S>) -> Result<(), Errno>
where
    S: Borrow<OpenCell> + Send + Sync + 'static,
{
    uploaded(open_cell).await?;
    (**open_cell).borrow().detach_wal_if_caught_up().await
}

/// Waits until every commit of the cell at `path` on `daemon` is in the daemon's bucket.
pub(crate) async fn sync(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    if let Some(open_cell) = open_by_connection(daemon, &path) {
        let synced = cladefs_core::caller::until_gone(uploaded_and_detach(&open_cell))
            .await
            // Channel loss is returned as a connection failure.
            .unwrap_or(Err(Errno::ECONNABORTED));
        if let Err(err) = release_or_behind(daemon, open_cell).await {
            return Err(err);
        }
        return synced;
    }
    // `cladefsd.proto` lines 50–52 promises that an abandoned `SyncCell` continues uploading
    // durable local commits to object storage. Move path-hold acquisition, held-instance sync, and
    // closed-cell open+upload+close into one drain-tracked daemon task under `finish_to_end`, while
    // the RPC awaits `until_gone(syncing)` so disconnecting at any stage (including while waiting
    // on `hold`) frees `calls_work` without abandoning the WAL (board 14867, hotbed review 264
    // #1444/#1447, review 266 #1451).
    let daemon_bg = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let syncing = daemon.spawn(cladefs_core::caller::finish_to_end(async move {
        let _cleanup = cleanup;
        let held =
            match daemon_bg.table.writer_or_hold_async(&cell_dir_key(&path), CLOSE_WAIT).await? {
                cladefs_core::cell_table::Holding::Writer(writer) => {
                    let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
                    let synced = uploaded_and_detach(&open_cell).await;
                    if let Err(err) = release_or_behind(&daemon_bg, open_cell).await {
                        return Err(err);
                    }
                    return synced;
                }
                cladefs_core::cell_table::Holding::Held(hold) => {
                    close_kept_for_caller(&daemon_bg, hold).await?
                }
            };
        // A cell its connection let go of may live on a while, its last reference dropped on a
        // blocking thread: synced as it is, under the hold, never opened a second time beside it,
        // which this process's claim on its directory refuses (TASK-648).
        if let Some(open_cell) = held.instance() {
            let here = Here::of(&daemon_bg, open_cell, Some(held));
            let synced = uploaded(here.held()).await;
            let closed = here.close_checked().await;
            return synced.and(closed);
        }
        // If a prior writer dropped its hold while its last `Arc<OpenCell>` was already finishing
        // `OpenCell::close` in the background (`Open::Closing`), wait until `on_close` releases
        // the directory claim rather than racing `local_cell::closed_on`'s 10 s `CLOSING_WAIT`
        // (board 16200).
        held.wait_closed_async(CLOSE_WAIT).await?;
        let here = Here::open(&daemon_bg, &path, held).await?;
        let synced = uploaded(here.held()).await;
        let closed = here.close_checked().await;
        synced.and(closed)
    }));
    match cladefs_core::caller::until_gone(syncing).await {
        Some(Ok(synced)) => synced,
        Some(Err(err)) => {
            log::error!("cladefsd: syncing a cell: {err}");
            Err(Errno::EIO)
        }
        None => Err(Errno::ECONNABORTED),
    }
}

/// cladefs: uploads, in the background, the commits of `cell`, made on `daemon`'s host, which its
/// last opening here left as it closed before its head was made, made since with no opening of it
/// (board 16305, `local_cell`'s takings), or which its daemon's last run left, its making resumed
/// as the daemon booted (board 18522). While the daemon serves, the cell is parked as it uploads
/// ([`upload_left`]), so that a VM opening it meanwhile adopts or displaces it rather than meet
/// `EBUSY` for as long as the upload takes (board 19026); once the daemon drains, when no opening
/// comes, as [`sync`] does, the drain waiting for it. Tried again on any failure that may pass,
/// the drain waiting still, so that a drain that ends well leaves no commit of the cell here alone
/// (hotbed review 701 #4348, review 704 #4368): not once its directory is gone here (deleted), nor
/// once the bucket refuses for good what this host may upload no more ([`unuploadable`]: review
/// 707 #4401, #4402).
pub(crate) fn sync_unuploaded(daemon: &Arc<Daemon>, cell: CellId) {
    let Some(pool) = daemon.disk_pool().cloned() else {
        log::warn!("cladefsd: cell {cell}'s commits left not uploaded: no disks to find it on");
        return;
    };
    let syncing = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let mut pause = Backoff::unuploaded();
        loop {
            let draining = *syncing.draining.borrow();
            let tried = match managed_cell_dir(&pool, cell).await {
                // Draining, no VM opens it: uploaded to the end, the drain waiting for it.
                Ok(path) if draining => sync(&syncing, path).await.map(|()| Upload::Done),
                Ok(path) => match upload_left(&syncing, cell, &path).await {
                    // Taken by a holder that may not have uploaded it: done once nothing is
                    // left here to upload, as its holder's closing leaves it.
                    Ok(Upload::Displaced) => {
                        match local_cell::wal_volume::cell_has_unuploaded_local_files(&path).await {
                            Ok(false) => Ok(Upload::Done),
                            Ok(true) => Ok(Upload::Again),
                            // Not known: tried again, which finds out.
                            Err(err) => {
                                log::debug!("cladefsd: cell {cell}'s files left here: {err}");
                                Ok(Upload::Again)
                            }
                        }
                    }
                    tried => tried,
                },
                // Deleted here since: its commits with it.
                Err(Errno::ENOENT) => return,
                Err(errno) => Err(errno),
            };
            match tried {
                // Uploaded, or adopted by a foreground opening, which uploads them now.
                Ok(Upload::Done) => return,
                // Its park left when the drain began: the next try uploads it to the end.
                Ok(Upload::Stopped) => continue,
                // Held by another (a foreground opening, a hold of the cell's), its opening cut
                // short by one, or displaced by one with commits left here: again once it lets go.
                Ok(Upload::Again | Upload::Displaced) => {}
                Ok(Upload::Failed(errno)) | Err(errno)
                    if unuploadable(&syncing, cell, errno).await =>
                {
                    log::warn!("cladefsd: cell {cell}'s commits left here: {errno}");
                    return;
                }
                Ok(Upload::Failed(errno)) | Err(errno) => log::warn!(
                    "cladefsd: uploading cell {cell}'s commits, its head made: {errno}; again in \
                     {:?}",
                    pause.next
                ),
            }
            // A drain beginning ends the wait, as it waits for this; one begun, which is ready at
            // once, does not (hotbed review 1492).
            if draining {
                pause.wait().await;
            } else {
                tokio::select! {
                    () = pause.wait() => {}
                    () = crate::drain::started(&syncing) => {}
                }
            }
        }
    }));
}

/// cladefs: uploads the commits the cell `cell` at `path` holds here, which no opening has open,
/// in the background: opened under a hold and parked as it uploads ([`upload_parked`]), so that a
/// foreground opening adopts it in place or displaces it, never meeting `EBUSY` (board 19026).
/// `Again` while another holds it; `Done` once its commits are uploaded, or it is adopted in place
/// by a foreground opening; `Displaced` once another holder takes it, or a foreground opening asks
/// for it first; `Stopped` once the daemon drains.
async fn upload_left(daemon: &Arc<Daemon>, cell: CellId, path: &Path) -> Result<Upload, Errno> {
    let again = || if *daemon.draining.borrow() { Upload::Stopped } else { Upload::Again };
    let Some(drain_guard) = daemon.wal_drainers.begin(cell) else { return Ok(again()) };
    let Ok(held) = hold_within(daemon, path, std::time::Duration::from_millis(100)).await else {
        return Ok(Upload::Again);
    };
    // Still open by another (a control call's reference to it), or its last opening still
    // closing: again once it lets go, rather than open it beside it or wait holding its path.
    if held.instance().is_some() || held.wait_closed_async(std::time::Duration::ZERO).await.is_err()
    {
        return Ok(Upload::Again);
    }
    let Some((opened, adoptable)) = open_to_upload(daemon, cell, path, &drain_guard, Ok).await
    else {
        drop(held);
        return Ok(again());
    };
    match opened {
        Ok(open_cell) => Ok(upload_parked(
            daemon,
            "made cell's uploader",
            cell,
            path,
            held,
            drain_guard,
            open_cell,
            adoptable,
        )
        .await),
        // Its opening cut short (ECONNABORTED), by the drain or by a foreground opening asking for
        // it: what cut it short is the answer, not the error.
        Err(_) if *daemon.draining.borrow() => Ok(Upload::Stopped), // The drain cut it short.
        Err(_) if drain_guard.is_cancelled() => Ok(Upload::Displaced), // An opening asked first.
        Err(err) => Err(err.errno),
    }
}

/// Whether `errno`, what a sync of `cell` on `daemon` failed with, says its commits are this host's
/// to upload no more, whatever passes: its head another writer's or ended (`EROFS`: fenced or
/// deleted, a fork given up; `ESTALE`); or, of `EACCES`, which a KMS out of reach answers too, its
/// head shredded or ended, as the bucket says. Not no head of it (`ENOENT`): a cell whose making
/// failed before its head was created holds commits told done here alone, which the drain must not
/// say are safe (hotbed review 710 #4409; their making tried again: review 707 #4401's task).
pub(super) async fn unuploadable(daemon: &Arc<Daemon>, cell: CellId, errno: Errno) -> bool {
    match errno {
        Errno::EROFS | Errno::ESTALE => true,
        Errno::EACCES => {
            // No bucket, or a head not read, is no answer: tried again.
            let Ok(bucket) = daemon_bucket_on(daemon) else { return false };
            match bucket_cell::head::get(&*bucket, cell).await {
                Ok(head) => head.is_some_and(|head| head.shredded || head.deleted()),
                // An inconclusive check keeps the work pending for retry.
                Err(_) => false,
            }
        }
        _ => false,
    }
}

/// Sets a newly forked cell's bucket head `level` to `Fsync::Wal` by opening and cleanly closing
/// it with `fsync: Fsync::Wal` (board 16717).
pub(crate) async fn set_fsync_wal(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), CellError> {
    let _hold = hold_alone(daemon, &path).await?;
    let open_cell = attached_detailed(daemon, &path, async |keeping| {
        let keeping = local_cell::upload::Options {
            fsync: bucket_cell::layout::Fsync::Wal,
            // Opening solely to stamp `Head::level = Fsync::Wal` and immediately closing: avoid
            // an eager attach + close detach round trip (board 17272).
            wal_detach_idle: Some(local_cell::upload::WAL_DETACH_IDLE),
            ..keeping
        };
        let opening = Opening::keeping_on(
            daemon.host.clone(),
            keeping,
            cladefs_core::ArenaChoice::BypassCache,
        )
        .guest(false);
        OpenCell::open_with(&path, opening).await
    })
    .await?;
    open_cell.close().await;
    Ok(())
}

/// Spawns the background durable-volume startup/reattach drainer task tracked under `cleanup_work`
/// (boards 16717, 16996, 17273, 17308).
pub(crate) fn spawn_wal_drainer(
    daemon: &Arc<Daemon>,
    volume: Arc<local_cell::wal_volume::WalVolume>,
    disk_id: Option<String>,
    discovered: Vec<local_cell::wal_volume::DiscoveredCell>,
) {
    if discovered.is_empty() {
        return;
    }
    let daemon_bg = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        drain_recovered_wal_cells(&daemon_bg, &volume, disk_id.as_deref(), discovered).await;
    }));
}

/// Drains every cell discovered with un-uploaded local files under `<disk>/cells/` in O(cells)
/// (boards 17273, 17308):
/// - Opens the cell in-place using the tenant's shared arena and parks it via [`keep_draining`]
///   (`cut_on_displace = true`, `adoptable`), dropping the path `Hold` immediately so a foreground
///   VM open adopts it in place or displaces it without `EBUSY` or waiting for cold uploads.
/// - On clean upload completion, closes cleanly (detaching `<C>head.wal = None` via CAS).
/// - On `SIGTERM` (`daemon.draining`) or `WalDrainerCoord::cancel_all`, stops immediately without
///   blocking shutdown.
pub(super) async fn drain_recovered_wal_cells(
    daemon: &Arc<Daemon>,
    volume: &Arc<local_cell::wal_volume::WalVolume>,
    _disk_id: Option<&str>,
    discovered: Vec<local_cell::wal_volume::DiscoveredCell>,
) {
    let mut pending = discovered;
    let mut backoff = std::time::Duration::from_millis(200);
    while !pending.is_empty() {
        if *daemon.draining.borrow() {
            log::info!("cladefsd: stopping durable-volume drainer early due to daemon drain");
            break;
        }
        let mut retry = Vec::new();
        for item in pending {
            let cell_id = item.cell;
            let path = item.path.clone();
            if *daemon.draining.borrow() {
                log::info!("cladefsd: stopping durable-volume drainer early due to daemon drain");
                return;
            }
            let defer_drainer = (|| {
                fail::fail_point!("cladefsd::wal_drainer_cell", |arg| match arg {
                    Some(tid) => format!("{:?}", std::thread::current().id()) == tid,
                    None => true,
                });
                false
            })();
            if defer_drainer {
                retry.push(item);
                continue;
            }
            // Re-check whether the cell still has un-uploaded local files before touching bucket
            // or taking a hold (a foreground VM open may already have opened and uploaded it).
            let still_has = local_cell::wal_volume::cell_has_unuploaded_local_files(&path)
                .await
                // Fail safe (`true`): if local re-check fails, proceed to bucket check rather than skipping.
                .unwrap_or(true);
            if !still_has {
                continue;
            }
            // Coordinate with foreground opens, parked closers, and daemon shutdown via
            // `WalDrainerCoord`. Requeue on contention unless draining so an upload retry is never
            // permanently discarded behind a parked closer from an earlier failed attempt (M19).
            let Some(drain_guard) = daemon.wal_drainers.begin(cell_id) else {
                if !*daemon.draining.borrow() {
                    retry.push(item);
                }
                continue;
            };
            // Resolve this cell's authoritative bucket (supports non-default buckets; High #14).
            let bucket = tokio::select! {
                biased;
                () = crate::drain::started(daemon) => return,
                () = drain_guard.cancelled() => continue,
                res = bucket_of(daemon, &path) => res,
            };
            let bucket = match bucket {
                Ok(bucket) => bucket,
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer resolving bucket for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            // Read `<C>head` without holding any per-path `Hold`, cancelling immediately if a
            // foreground opener yields this cell or `SIGTERM` begins draining.
            let read = tokio::select! {
                biased;
                () = crate::drain::started(daemon) => return,
                () = drain_guard.cancelled() => continue,
                res = bucket_cell::head::read(&*bucket, cell_id) => res,
            };
            let read = match read {
                Ok(read) => read,
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer failed reading head for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            let head = match read.head() {
                Ok(Some(head)) => head,
                Ok(None) | Err(bucket_cell::Error::NoCell | bucket_cell::Error::Deleted) => {
                    continue;
                }
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer reading head for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            if head.deleted() || head.shredded {
                continue;
            }
            let Some(require_wal) = (match head.wal {
                Some(w) if w == volume.id() => Some(Some(volume.id())),
                Some(_) => {
                    // Owned by a different WAL volume; never take or fence it.
                    None
                }
                None => {
                    // `head.wal` is unset (`Fsync::Ordered`, already detached, or force-dropped
                    // onto another host): never take in the background drainer, which could fence
                    // an active writer on another host. Serialize stale `wal-attached` marker
                    // cleanup under a non-displacing path hold + re-read of `<C>head.wal` so a
                    // concurrent foreground open that just reattached can never lose its marker
                    // (Critical #5).
                    if let Ok(stale_hold) =
                        hold_to_fork_within(daemon, &path, std::time::Duration::from_millis(50))
                            .await
                    {
                        if kept(daemon, &cell_dir_key(&path)).is_none()
                            && !drain_guard.is_cancelled()
                            && !*daemon.draining.borrow()
                        {
                            let recheck = tokio::select! {
                                biased;
                                () = crate::drain::started(daemon) => {
                                    drop(stale_hold);
                                    return;
                                }
                                () = drain_guard.cancelled() => None,
                                res = bucket_cell::head::read(&*bucket, cell_id) => Some(res),
                            };
                            if let Some(Ok(recheck)) = recheck
                                && matches!(recheck.head(), Ok(Some(h)) if h.wal.is_none())
                            {
                                let marker = path.join(local_cell::wal_volume::WAL_ATTACHED);
                                // Best-effort cleanup of proven-stale marker while holding path hold.
                                let _ = host_fs::aio::remove_file(&marker).await;
                            }
                        }
                        drop(stale_hold);
                    }
                    None
                }
            }) else {
                continue;
            };

            let Ok(held) = hold_within(daemon, &path, std::time::Duration::from_millis(100)).await
            else {
                // Foreground open already holds the path; let it drive uploads.
                continue;
            };
            let Some((opened, adoptable)) =
                open_to_upload(daemon, cell_id, &path, &drain_guard, |keeping| {
                    // A recovery hint cannot supply a different directory's backing volume.
                    if keeping.volume.as_ref().map(|v| v.id()) != Some(volume.id()) {
                        return Err(cladefs_core::Error::new(anyhow::anyhow!(
                            "WAL volume does not own the recovery directory"
                        )));
                    }
                    Ok(local_cell::upload::Options {
                        require_wal,
                        wal_detach_idle: Some(std::time::Duration::ZERO),
                        ..keeping
                    })
                })
                .await
            else {
                drop(held);
                continue;
            };

            match opened {
                Ok(open_cell) => {
                    match upload_parked(
                        daemon,
                        "durable-volume drainer",
                        cell_id,
                        &path,
                        held,
                        drain_guard,
                        open_cell,
                        adoptable,
                    )
                    .await
                    {
                        // Displaced: its volume keeps what is not uploaded, for its holder or
                        // the next boot.
                        Upload::Done | Upload::Displaced => {}
                        Upload::Again | Upload::Failed(_) => retry.push(item),
                        Upload::Stopped => return,
                    }
                }
                Err(err) => {
                    drop(held);
                    let cancelled = drain_guard.is_cancelled();
                    drop(drain_guard);
                    let errno = err.errno;
                    if matches!(errno, Errno::ESTALE | Errno::ENOENT | Errno::EROFS | Errno::EPERM)
                    {
                        log::info!(
                            "cladefsd: durable-volume drainer skipping {cell_id} (moved/fenced): {err}"
                        );
                    } else {
                        log::warn!(
                            "cladefsd: durable-volume drainer opening {cell_id}: {err}; retrying"
                        );
                        if !cancelled && !*daemon.draining.borrow() {
                            retry.push(item);
                        }
                    }
                }
            }
        }
        pending = retry;
        if !pending.is_empty() && !*daemon.draining.borrow() {
            tokio::select! {
                biased;
                () = crate::drain::started(daemon) => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(std::time::Duration::from_secs(2));
        }
    }
}

/// cladefs: opens the cell `cell_id` at `path`, which the caller holds, in the background to upload
/// its commits ([`upload_parked`]), its options as `keeping` makes them of the opening's: cancelled
/// once a foreground opening asks `drain_guard` for the cell or the daemon drains, so that a
/// stalled bucket or KMS call holds neither up (Medium #18). None if either came first; else what
/// the opening came to, and how a foreground opening adopts the cell it parks.
pub(super) async fn open_to_upload(
    daemon: &Arc<Daemon>,
    cell_id: CellId,
    path: &Path,
    drain_guard: &cladefs_core::wal_drainer::DrainGuard,
    keeping: impl FnOnce(
        local_cell::upload::Options,
    ) -> Result<local_cell::upload::Options, cladefs_core::Error>,
) -> Option<(Result<OpenCell, CellError>, Option<AdoptableFor>)> {
    if drain_guard.is_cancelled() || *daemon.draining.borrow() {
        return None;
    }
    #[cfg(not(madsim))]
    let shared_arena = crate::embedded::shared_arena_of(daemon, cell_id.tenant)
        // Optional arena for in-place foreground adoption; falls back to `BypassCache` below.
        .ok()
        .flatten();
    #[cfg(madsim)]
    let shared_arena = None;
    let arena = match shared_arena.clone() {
        Some(shared) => Some(shared),
        // A background upload only uploads; `BypassCache` works without an extent arena.
        None => Arena::new_on(&daemon.host).ok(),
    };
    let adoptable = Some(AdoptableFor { tenant: cell_id.tenant, shared_arena });
    // Wire `drain_guard.set_cut_short` + daemon drain cancellation into
    // `cladefs_core::caller::with_cancel` so a stalled bucket/KMS call during recovery
    // open cancels promptly for foreground openers and `SIGTERM` shutdown, while still
    // running `open_cell.close().await` if `open_with` already reached the irreversible
    // point (Medium #18).
    let (cancel_tx, cancel_rx) = futures::channel::oneshot::channel::<()>();
    let cancel_slot = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
    let cancel_for_guard = Arc::clone(&cancel_slot);
    if !drain_guard.set_cut_short(Arc::new(move || {
        if let Some(tx) =
            cancel_for_guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            // Receiver already dropped means `open_with` already returned.
            let _ = tx.send(());
        }
    })) {
        return None;
    }
    let cancel_for_drain = Arc::clone(&cancel_slot);
    let daemon_for_drain = Arc::clone(daemon);
    let drain_watcher = daemon.spawn(async move {
        crate::drain::started(&daemon_for_drain).await;
        if let Some(tx) =
            cancel_for_drain.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            // Receiver already dropped means `open_with` already returned.
            let _ = tx.send(());
        }
    });
    let opened = cladefs_core::caller::with_cancel(
        cancel_rx,
        attached_detailed(daemon, path, async |options| {
            let keeping = keeping(options)?;
            let arena_choice = match arena {
                Some(arena) => cladefs_core::ArenaChoice::Tenant(arena),
                None => cladefs_core::ArenaChoice::BypassCache,
            };
            let opening =
                Opening::keeping_on(daemon.host.clone(), keeping, arena_choice).guest(false);
            OpenCell::open_with(path, opening).await
        }),
    )
    .await;
    drain_watcher.abort();
    Some((opened, adoptable))
}

/// What came of a cell's commits parked to upload in the background ([`upload_parked`]).
pub(super) enum Upload {
    /// Uploaded and closed, or the cell adopted in place by a foreground opening, whose uploads go
    /// on in its: nothing left to do here.
    Done,
    /// Taken from where it was parked by a holder that need not upload it (displaced, its uploads
    /// cut short), or asked for by a foreground opening before it was parked: uploaded by that
    /// holder, perhaps, perhaps not (a failed opening, a refused `CreateCell`). The boot's drainer
    /// of durable volumes leaves it, the volume keeping what is not uploaded; a made cell's
    /// commits left here, the volume keeping none, are seen to again (board 19026).
    Displaced,
    /// Not uploaded, for a reason that may pass: to try again.
    Again,
    /// Its upload, or its head's detaching from its durable volume, failed so, the cell closed:
    /// to try again, unless what failed says the cell is this host's to upload no more
    /// ([`unuploadable`], hotbed review 1487).
    Failed(Errno),
    /// The daemon drains, the cell no longer parked: left to the drain.
    Stopped,
}

/// cladefs: parks `open_cell`, the cell `cell_id` at `path` opened in the background under `held`
/// and `drain_guard` to upload its commits, adoptably (`adoptable`, `cut_on_displace`), then lets
/// both go: a foreground opening adopts it in place or displaces it, without `EBUSY` and without
/// waiting for its uploads (boards 17273, 17308). Waits for its commits to be uploaded, detaches
/// its head's durable volume once caught up, and closes it if it is still the one parked. The
/// boot's drainer of recovered durable volumes uploads so, and a made cell's commits left here
/// ([`upload_left`]).
pub(super) async fn upload_parked(
    daemon: &Arc<Daemon>,
    who: &'static str,
    cell_id: CellId,
    path: &Path,
    held: Hold,
    drain_guard: cladefs_core::wal_drainer::DrainGuard,
    open_cell: OpenCell,
    adoptable: Option<AdoptableFor>,
) -> Upload {
    if drain_guard.is_cancelled() || *daemon.draining.borrow() {
        if let Some(cut) = open_cell.cut_short() {
            cut();
        }
        open_cell.close().await;
        drop(held);
        drop(drain_guard);
        return if *daemon.draining.borrow() { Upload::Stopped } else { Upload::Displaced };
    }
    let wait_fut = open_cell.wait_uploaded_future();
    match keep_draining(daemon, &held, open_cell, adoptable) {
        Ok((weak_held, mut displaced_rx)) => {
            // Release both `held` and `drain_guard` now that the cell is parked in
            // `daemon.table` (`adoptable`, `cut_on_displace = true`): foreground
            // opens adopt it in place without `EBUSY` or cutting short its running
            // uploader (board 17273).
            drop(held);
            drop(drain_guard);
            let mut draining_rx = daemon.draining.subscribe();
            let drain_stop = async {
                while !*draining_rx.borrow() {
                    if draining_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            let uploaded_res = match wait_fut {
                Ok(wait_fut) => {
                    futures::pin_mut!(wait_fut);
                    futures::pin_mut!(drain_stop);
                    let wait_or_displaced = futures::future::select(
                        wait_fut,
                        futures::future::select(&mut displaced_rx, drain_stop),
                    )
                    .await;
                    match wait_or_displaced {
                        futures::future::Either::Left((res, _)) => res,
                        // Adopted in place, its uploads the adopter's; or displaced.
                        futures::future::Either::Right((
                            futures::future::Either::Left((taken, _)),
                            _,
                        )) => {
                            return match taken {
                                Ok(()) => Upload::Done,
                                Err(futures::channel::oneshot::Canceled) => Upload::Displaced,
                            };
                        }
                        // The daemon drains: the cell is closed here, as the drain's closing of
                        // what is kept may have run before it was parked (hotbed review 1487).
                        futures::future::Either::Right((
                            futures::future::Either::Right(((), _)),
                            _,
                        )) => {
                            close_parked(daemon, cell_id, path, weak_held).await;
                            return Upload::Stopped;
                        }
                    }
                }
                Err(err) => Err(err),
            };
            match uploaded_res {
                Ok(()) => {
                    bucket_cell::buggify::maybe_yield("wal_drainer::before_detach").await;
                    // Explicitly detach `<C>head.wal = None` BEFORE closing so a
                    // transient disk/bucket error during close never leaves
                    // `head.wal` attached without retrying (board 17273).
                    let detached = {
                        let fut =
                            weak_held.upgrade().map(|h| h.open_cell.detach_wal_if_caught_up());
                        match fut {
                            Some(fut) => tokio::select! {
                                biased;
                                () = crate::drain::started(daemon) => None,
                                _ = &mut displaced_rx => Some(Ok(())),
                                res = fut => Some(res),
                            },
                            None => Some(Ok(())),
                        }
                    };
                    // The daemon drains: the cell is closed here, as the drain's closing of what
                    // is kept may have run before it was parked (hotbed review 1492).
                    let Some(detached) = detached else {
                        close_parked(daemon, cell_id, path, weak_held).await;
                        return Upload::Stopped;
                    };
                    // Coordinate clean close with foreground opens via
                    // `WalDrainerCoord` (same lock order: `close_guard` before
                    // `close_hold`) and wire `cut_short` so a foreground VM open
                    // arriving during the final close checkpoint hurries teardown
                    // immediately instead of stalling 10s for `EBUSY`.
                    let mut closed_or_displaced = weak_held.upgrade().is_none();
                    if !closed_or_displaced
                        && let Some(close_guard) = daemon.wal_drainers.begin(cell_id)
                    {
                        // Use non-displacing `hold_to_fork_within` so we inspect
                        // `kept` identity BEFORE taking or closing anything (Medium #19).
                        if let Ok(close_hold) = hold_to_fork_within(
                            daemon,
                            &path,
                            std::time::Duration::from_millis(100),
                        )
                        .await
                        {
                            let is_ours = !close_guard.is_cancelled()
                                && !*daemon.draining.borrow()
                                && kept(daemon, &cell_dir_key(&path)).is_some_and(|cur| {
                                    weak_held.upgrade().is_some_and(|w| Arc::ptr_eq(&cur, &w))
                                });
                            if is_ours {
                                let taken = close_hold.take_kept();
                                if let Some(cut) =
                                    taken.as_ref().and_then(|k| k.held.open_cell.cut_short())
                                    && !close_guard.set_cut_short(Arc::clone(&cut))
                                {
                                    cut();
                                }
                                close_kept_clean(daemon, taken).await;
                                closed_or_displaced = true;
                            } else if weak_held.upgrade().is_none() {
                                closed_or_displaced = true;
                            }
                            drop(close_hold);
                        }
                        drop(close_guard);
                    }
                    if !closed_or_displaced
                        && weak_held.upgrade().is_some()
                        && !*daemon.draining.borrow()
                    {
                        spawn_drainer_parked_closer(
                            daemon,
                            cell_id,
                            path.to_path_buf(),
                            weak_held,
                            true,
                        );
                    }
                    match detached {
                        Ok(()) => {
                            log::info!("cladefsd: {who} drained cell {cell_id}");
                        }
                        Err(err) => {
                            log::warn!("cladefsd: {who} detaching head.wal for {cell_id}: {err}");
                            return if *daemon.draining.borrow() {
                                Upload::Stopped
                            } else {
                                Upload::Failed(err)
                            };
                        }
                    }
                }
                Err(err) => {
                    log::warn!("cladefsd: {who} uploading {cell_id}: {err}");
                    close_parked(daemon, cell_id, path, weak_held).await;
                    return if *daemon.draining.borrow() {
                        Upload::Stopped
                    } else {
                        Upload::Failed(err)
                    };
                }
            }
        }
        // Something else open at its path, its holder's.
        Err(open_cell) => {
            open_cell.close().await;
            drop(held);
            drop(drain_guard);
            return Upload::Displaced;
        }
    }
    Upload::Done
}

/// cladefs: closes the cell `cell_id` at `path` parked to upload ([`upload_parked`]), `weak_held`,
/// if it is still the one parked there, as [`close_kept`] does (cutting its uploader short as
/// displacing it would); or, its path held by another a moment, in the background
/// ([`spawn_drainer_parked_closer`]) unless the daemon drains, whose own closing of what is kept
/// takes it.
async fn close_parked(
    daemon: &Arc<Daemon>,
    cell_id: CellId,
    path: &Path,
    weak_held: Weak<HeldCell>,
) {
    let mut closed_or_displaced = weak_held.upgrade().is_none();
    if !closed_or_displaced
        && let Ok(close_hold) =
            hold_to_fork_within(daemon, path, std::time::Duration::from_millis(100)).await
    {
        let is_ours = kept(daemon, &cell_dir_key(path))
            .is_some_and(|cur| weak_held.upgrade().is_some_and(|w| Arc::ptr_eq(&cur, &w)));
        if is_ours {
            let taken = close_hold.take_kept();
            close_kept(daemon, taken).await;
            closed_or_displaced = true;
        } else if weak_held.upgrade().is_none() {
            closed_or_displaced = true;
        }
        drop(close_hold);
    }
    if !closed_or_displaced && weak_held.upgrade().is_some() && !*daemon.draining.borrow() {
        spawn_drainer_parked_closer(daemon, cell_id, path.to_path_buf(), weak_held, false);
    }
}

/// Spawns a `cleanup_work`-tracked closer keyed on `weak_held` whenever a drainer's inline 100ms
/// close hold expires while the parked cell is still alive (e.g. behind a concurrent `ForkCell`),
/// retrying close independently of discovery/detach so parked cells never leak (M19).
pub(super) fn spawn_drainer_parked_closer(
    daemon: &Arc<Daemon>,
    cell_id: CellId,
    close_path: PathBuf,
    weak_held: Weak<HeldCell>,
    clean: bool,
) {
    let daemon_close = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let mut drained = daemon_close.draining.subscribe();
        loop {
            if weak_held.upgrade().is_none() || *drained.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                res = drained.changed() => {
                    if res.is_err() || *drained.borrow() {
                        return;
                    }
                }
            }
            if weak_held.upgrade().is_none() || *drained.borrow() {
                return;
            }
            if let Some(close_guard) = daemon_close.wal_drainers.begin(cell_id) {
                if let Ok(close_hold) = hold_to_fork_within(
                    &daemon_close,
                    &close_path,
                    std::time::Duration::from_millis(100),
                )
                .await
                {
                    let still_in_kept = kept(&daemon_close, &cell_dir_key(&close_path))
                        .is_some_and(|cur| {
                            weak_held.upgrade().is_some_and(|w| Arc::ptr_eq(&cur, &w))
                        });
                    if !still_in_kept {
                        drop(close_hold);
                        drop(close_guard);
                        return;
                    }
                    if !close_guard.is_cancelled() && !*drained.borrow() {
                        let taken = close_hold.take_kept();
                        if clean {
                            if let Some(cut) =
                                taken.as_ref().and_then(|k| k.held.open_cell.cut_short())
                                && !close_guard.set_cut_short(Arc::clone(&cut))
                            {
                                cut();
                            }
                            close_kept_clean(&daemon_close, taken).await;
                        } else {
                            close_kept(&daemon_close, taken).await;
                        }
                        drop(close_hold);
                        drop(close_guard);
                        return;
                    }
                    drop(close_hold);
                }
                drop(close_guard);
            }
        }
    }));
}

/// Pin the live writer for one read-only round. Flush commits already
/// ordered without cutting the uploader short or stopping the next commit.
pub(crate) async fn pre_copy_hold(
    d: &Arc<Daemon>,
    path: &Path,
    cell: CellId,
    token: u64,
    epoch: u64,
) -> Result<impl Send + use<>, Errno> {
    let open = open_by_connection(d, path).map(|open| Here::of(d, open, None));
    let idle = if let Some(here) = &open {
        let writer: &OpenCell = here.held().as_ref().borrow();
        if writer.cell() != cell
            || writer.is_ephemeral()
            || writer.writer_epoch() != Some(epoch)
            || !matches!(writer.kind(), Some(Kind::Disk | Kind::Sqlite))
        {
            return Err(Errno::ESTALE);
        }
        writer.make_local().await?;
        None
    } else {
        let hold = hold_cell_alone(d, path).await?;
        let valid = host_fs::blocking_async(|| {
            Ok::<_, Errno>(
                local_cell::host_cell(path).map_err(|_| Errno::EIO)? == cell
                    && !local_cell::host_ephemeral(path).map_err(|_| Errno::EIO)?
                    && matches!(
                        local_cell::host_kind(path).map_err(|_| Errno::EIO)?,
                        Some(Kind::Disk | Kind::Sqlite)
                    ),
            )
        })
        .await?;
        if !valid {
            return Err(Errno::ESTALE);
        }
        Some(hold)
    };
    if placement_token_on(d, path)? != token {
        return Err(Errno::ESTALE);
    }
    Ok((open, idle))
}
