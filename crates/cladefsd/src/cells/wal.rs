// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Syncing cells, Peer WAL orphan recovery opening, and handover pre-copy pins.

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
    // Wait for cold upload of commits as of this `SyncCell` call without detaching or closing the
    // Peer WAL replicator on a live open cell (review #1540 #6487): detaching while open would
    // permanently disable fast peer replication and could drop commits peer-acked after `uploaded`.
    uploaded(open_cell).await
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
        if let Some(open_cell) = held.instance() {
            let here = Here::of(&daemon_bg, open_cell, Some(held));
            let synced = uploaded(here.held()).await;
            let closed = here.close_checked().await;
            return synced.and(closed);
        }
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

/// Opens an orphaned Peer WAL cell in a scratch directory strictly guarded by
/// `require_wal_peer = Some(self_peer)` so the backup peer can self-drain the un-uploaded tail to
/// object storage and clear `<C>head.wal_peer = None` without ever fencing a replacement writer.
pub(crate) async fn open_orphan_peer_wal(
    daemon: &Arc<Daemon>,
    scratch: &Path,
    cell: CellId,
    kind: Kind,
    token: u64,
    self_peer: bucket_cell::layout::WalPeer,
) -> Result<OpenCell, CellError> {
    let keeping = keeping_for(daemon, scratch)?;
    let keeping = local_cell::upload::Options {
        token,
        fsync: bucket_cell::layout::Fsync::Ordered,
        require_wal_peer: Some(self_peer),
        ..keeping
    };
    let opening =
        Opening::keeping_on(daemon.host.clone(), keeping, cladefs_core::ArenaChoice::BypassCache)
            .guest(false);
    OpenCell::create_kind_with(scratch, 1 << 30, (CellOf::Taken(cell), kind), opening)
        .await
        .map_err(|err| error_of(format_args!("orphan-draining peer WAL cell {cell}"), err))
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

/// Pin a live or closed ephemeral cell for one read-only pre-copy round (storage v11).
pub(crate) async fn pre_copy_ephemeral_hold(
    d: &Arc<Daemon>,
    path: &Path,
    cell: CellId,
) -> Result<impl Send + use<>, Errno> {
    let open = open_by_connection(d, path).map(|open| Here::of(d, open, None));
    let idle = if let Some(here) = &open {
        let writer: &OpenCell = here.held().as_ref().borrow();
        if writer.cell() != cell
            || !writer.is_ephemeral()
            || !matches!(writer.kind(), Some(Kind::Disk | Kind::Memory | Kind::Sqlite))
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
                    && local_cell::host_ephemeral(path).map_err(|_| Errno::EIO)?
                    && matches!(
                        local_cell::host_kind(path).map_err(|_| Errno::EIO)?,
                        Some(Kind::Disk | Kind::Memory | Kind::Sqlite)
                    ),
            )
        })
        .await?;
        if !valid {
            return Err(Errno::ESTALE);
        }
        Some(hold)
    };
    Ok((open, idle))
}
