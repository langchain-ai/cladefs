// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cell deletion, tombstones and recovery.

use super::*;
use bucket_cell::Bucket as _;

/// Holder-bound bucket + local deletion for a freshly forked cell whose post-fork setup (such as
/// `OPEN_FORK` capacity growth) failed while the caller already holds `path` (review 421 #2620,
/// review 423 #2630, review 425 #2631, review 446 #2817).
///
/// Never renames `store -> store.deleted` and never uses token-only `OpenCell::delete_on_outcome`
/// (which could delete a later writer's bucket head after a transient error or restart). Instead,
/// ensures `UNMADE` records `expected` (`owned-holder:<holder>`) and delegates to
/// [`remove_unmade_bucket_cell`], which retires the bucket head strictly via holder-bound
/// `delete_unmade_child` before descriptor-bound local directory removal. If the local filesystem
/// became read-only after `UNMADE` had already been settled, still attempts holder-bound
/// `delete_unmade_child` directly using `daemon.host`'s token.
///
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360):
/// `Connection::open_held` awaits it at several places.
pub(crate) fn delete_held_bucket_cell<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
    expected: bucket_cell::lifecycle::UnmadeHead,
) -> futures::future::BoxFuture<'a, ()> {
    Box::pin(cladefs_core::caller::finish_to_end(held_deleted(daemon, path, expected)))
}

/// [`delete_held_bucket_cell`]'s deletion, unboxed.
pub(super) async fn held_deleted(
    daemon: &Arc<Daemon>,
    path: &Path,
    expected: bucket_cell::lifecycle::UnmadeHead,
) {
    let mark_path = path.to_owned();
    let mark_res = blocking(move || {
        local_cell::mark_unmade_owned_head_on(&mark_path, expected).map_err(|io| {
            log::warn!("cladefsd: recording owned unmade head at {}: {io:#}", mark_path.display());
            Errno::EIO
        })
    })
    .await;
    if mark_res.is_ok() {
        if let Err(err) = remove_unmade_bucket_cell(daemon, path).await {
            log::warn!(
                "cladefsd: deleting failed fork at {} (preserving unmade state for retry): {err}",
                path.display()
            );
        }
        return;
    }
    // `mark_unmade_owned_head_on` failed (e.g. `EROFS`). If `UNMADE` is still on disk (the usual
    // case since `open_with_head_on` persisted `owned-holder:<holder>` before `head::take` and the
    // caller abandoned deferral), `remove_unmade_bucket_cell` still performs holder-bound bucket
    // retirement before attempting local removal. If `UNMADE` was already settled before `EROFS`,
    // retire our holder's bucket head directly while reachable.
    let check_host = daemon.host.clone();
    let check_path = path.to_owned();
    match blocking(move || unmade_on(&check_host, &check_path)).await {
        Ok(true) => {
            if let Err(err) = remove_unmade_bucket_cell(daemon, path).await {
                log::warn!(
                    "cladefsd: deleting failed fork at {} after marker failure (preserving unmade \
                     state for retry): {err}",
                    path.display()
                );
            }
            return;
        }
        Ok(false) => {}
        // A read failure authorizes no local removal. The in-memory expected head and the
        // holder token still fence bucket retirement, even if no marker remains for a retry.
        Err(err) => log::warn!(
            "cladefsd: cannot verify failed fork marker at {}: {err}. Retiring only the expected head",
            path.display()
        ),
    }
    let bucket_res = bucket_of(daemon, path).await;
    let info_path = path.to_owned();
    let cell_meta = blocking(move || {
        let cell = local_cell::host_cell(&info_path).map_err(|err| {
            log::warn!("cladefsd: reading failed fork cell id at {}: {err:#}", info_path.display());
            Errno::EIO
        })?;
        let token = local_cell::host_token(&info_path).map_err(|err| {
            log::warn!("cladefsd: reading failed fork token at {}: {err:#}", info_path.display());
            Errno::EIO
        })?;
        Ok((cell, token))
    })
    .await;
    if let (Ok(bucket), Ok((cell, placed_token))) = (&bucket_res, cell_meta) {
        let token = match placed_token {
            Some(token) => Ok(token),
            None => cladefs_core::bucket::host_token_on(&daemon.host),
        };
        match token {
            Ok(token) => {
                if let Err(del_err) = bucket_cell::lifecycle::delete_unmade_child(
                    &**bucket,
                    cell,
                    bucket.random_u64(),
                    token,
                    expected,
                )
                .await
                {
                    log::warn!(
                        "cladefsd: retiring failed fork {cell} at {} after marker failure: \
                         {del_err:#}",
                        path.display()
                    );
                }
            }
            Err(tok_err) => {
                log::warn!(
                    "cladefsd: resolving host token for failed fork {cell} at {}: {tok_err:#}",
                    path.display()
                );
            }
        }
    }
    log::warn!("cladefsd: leaving failed fork at {} intact after marker failure", path.display());
}

/// Removes an `unmade` directory at `path`, first retiring any published owned bucket child
/// described by its `store` metadata (review 425 #2631, board 15718).
///
/// If a prior failed fork could neither rename `store -> store.deleted` nor unlink `unmade` (for
/// example because the local filesystem went read-only), `store` and `unmade` (carrying
/// `UNMADE_OWNED_MARKER`) both remain on disk. Retiring any live bucket head via
/// `delete_unmade_child` (with the placement's fencing token, refusing promoting heads) before
/// removing the local directory ensures restarts and retries never orphan a published bucket child
/// or its inherited references, while unmarked `unmade` directories from interrupted `Taken`
/// attaches are removed locally without touching the existing bucket cell.
///
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360):
/// `Connection::open_held` awaits it at several places.
pub(crate) fn remove_unmade_bucket_cell<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(unmade_removed(daemon, path))
}

/// [`remove_unmade_bucket_cell`]'s removal, unboxed.
pub(super) async fn unmade_removed(daemon: &Arc<Daemon>, path: &Path) -> Result<(), Errno> {
    enum UnmadeBucket {
        Skip,
        LocalOnly {
            dir_inode: Option<(u64, u64)>,
        },
        Retire {
            cell: CellId,
            token: Option<u64>,
            bucket_url: Option<String>,
            expected: bucket_cell::lifecycle::UnmadeHead,
            dir_inode: Option<(u64, u64)>,
        },
    }
    let host = daemon.host.clone();
    let inspected_path = path.to_owned();
    let plan = blocking(move || {
        let dir_inode = local_cell::host_dir_inode(&inspected_path)
            .map_err(|err| stat_failed(&inspected_path, err))?;
        #[cfg(all(unix, not(madsim)))]
        if dir_inode.is_none() {
            return Ok(UnmadeBucket::Skip);
        }
        if local_cell::deleting_host(&inspected_path)
            .map_err(|err| stat_failed(&inspected_path, err))?
        {
            return Ok(UnmadeBucket::Skip);
        }
        if !unmade_on(&host, &inspected_path)? {
            return Ok(UnmadeBucket::Skip);
        }
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        // Only retire a bucket head if `unmade` explicitly carries an owned-child marker written
        // for newly created/forked children. An interrupted `Taken`/`Named` attach (or an
        // ambiguous pre-upgrade 0-byte `unmade` file) is cleaned up strictly locally without
        // touching the existing bucket cell or creating `store.deleted`, avoiding both `ESTALE`
        // wedges and live production cell deletion; non-`NotFound` errors reading `store` are
        // propagated so transient I/O errors never silently drop reconciliation identity (board
        // 15718, review 437 #2763/#2764/#2772, review 439 #2793/#2798).
        let expected = match local_cell::unmade_ownership_host(&inspected_path) {
            Ok(ownership) => match ownership.unmade_head() {
                Some(expected) => expected,
                None if ownership == local_cell::UnmadeOwnership::Absent => {
                    return Ok(UnmadeBucket::LocalOnly { dir_inode });
                }
                None => {
                    match local_cell::host_cell(&inspected_path) {
                        Ok(cell) => {
                            log::warn!(
                                "cladefsd: cleaning unmarked unmade directory at {} locally \
                                 without retiring bucket cell {cell} (interrupted Taken attach or \
                                 legacy unmade)",
                                inspected_path.display()
                            );
                        }
                        Err(err) if not_found(&err) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefsd: reading unmarked unmade cell id at {}: {err:#}",
                                inspected_path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                    return Ok(UnmadeBucket::LocalOnly { dir_inode });
                }
            },
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade marker at {}: {err}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let ephemeral = match local_cell::host_ephemeral(&inspected_path) {
            Ok(ephemeral) => ephemeral,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell description at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        if ephemeral {
            return Ok(UnmadeBucket::LocalOnly { dir_inode });
        }
        let version = match local_cell::host_version(&inspected_path) {
            Ok(version) => version,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell version at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        if version.is_some() {
            return Ok(UnmadeBucket::LocalOnly { dir_inode });
        }
        let cell = match local_cell::host_cell(&inspected_path) {
            Ok(cell) => cell,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell id at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let token = match local_cell::host_token(&inspected_path) {
            Ok(token) => token,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell token at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let bucket_url = match local_cell::host_bucket(&inspected_path) {
            Ok(url) => url,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell bucket at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        Ok(UnmadeBucket::Retire { cell, token, bucket_url, expected, dir_inode })
    })
    .await?;

    let (expected_cell, dir_inode) = match plan {
        UnmadeBucket::Skip => return Ok(()),
        UnmadeBucket::LocalOnly { dir_inode } => {
            // Remove local-only unmade directories via descriptor-bound cleanup without renaming
            // `store -> store.deleted` so an interruption mid-cleanup can never leave a deletion
            // tombstone and a concurrent replacement is never touched (board 15718, review 437
            // #2763, review 446 #2818).
            let host = daemon.host.clone();
            let remove_path = path.to_owned();
            return blocking(move || {
                local_cell::remove_verified_unmade_dir_on(
                    host.local(),
                    &remove_path,
                    dir_inode,
                    None,
                )
                .map_err(|err| {
                    log::warn!(
                        "cladefsd: removing local-only unmade cell at {}: {err:#}",
                        remove_path.display()
                    );
                    Errno::EIO
                })
            })
            .await;
        }
        UnmadeBucket::Retire { cell, token: placed_token, bucket_url, expected, dir_inode } => {
            let bucket = match bucket_url {
                Some(_) => Some(bucket_of(daemon, path).await?),
                None => match daemon_bucket_on(daemon) {
                    Ok(bucket) => Some(bucket),
                    Err(Errno::ENOENT) => None,
                    Err(err) => return Err(err),
                },
            };
            if let Some(bucket) = bucket {
                if bucket_cell::buggify_fault!("cells::remove_unmade_retire", 0.10) {
                    return Err(Errno::EIO);
                }
                let token = match placed_token {
                    Some(token) => token,
                    None => cladefs_core::bucket::host_token_on(&daemon.host).map_err(|err| {
                        log::warn!(
                            "cladefsd: resolving host token for unmade cell {cell} at {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?,
                };
                match bucket_cell::lifecycle::delete_unmade_child(
                    &*bucket,
                    cell,
                    bucket.random_u64(),
                    token,
                    expected,
                )
                .await
                {
                    Ok(_) => {}
                    Err(bucket_cell::Error::Stale) => {
                        // Another writer already took or promoted this cell in the bucket: leave
                        // the live bucket head untouched and clean up only the abandoned local
                        // directory (without writing `store.deleted`; review 444 #2812/#2815).
                        log::warn!(
                            "cladefsd: unmade bucket child {cell} at {} already owned by another \
                             writer; removing local directory without retiring bucket head",
                            path.display()
                        );
                    }
                    Err(err) => {
                        log::warn!(
                            "cladefsd: retiring unmade bucket child {cell} at {}: {err:#}",
                            path.display()
                        );
                        return Err(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO));
                    }
                }
            }
            (Some(cell), dir_inode)
        }
    };

    let host = daemon.host.clone();
    let remove_path = path.to_owned();
    blocking(move || {
        // Descriptor-bound local removal after bucket await so a concurrent process replacing
        // `remove_path` while we awaited the bucket is never deleted, and `store.deleted` is never
        // written (review 444 #2815, review 446 #2818).
        local_cell::remove_verified_unmade_dir_on(
            host.local(),
            &remove_path,
            dir_inode,
            expected_cell,
        )
        .map_err(|err| {
            log::warn!(
                "cladefsd: removing retired unmade cell at {}: {err:#}",
                remove_path.display()
            );
            Errno::EIO
        })
    })
    .await
}

/// Result of deleting or dropping a cell on the daemon, preserving whether the local cell
/// directory was already unlinked even when a subsequent parent-directory sync failed (hotbed
/// review 405 #2474, review 406 #2483).
pub(crate) struct DeleteResult {
    pub(crate) outcome: Result<cladefs_core::host_cell::DeleteOutcome, CellError>,
    pub(crate) local_removed: bool,
}

/// Deletes the cell at `path` on `daemon`, or the fork whose handle it is, and its branch in its
/// bucket ([`OpenCell::delete`], [`bucket_of`]): `EBUSY` while a connection has it open.
#[cfg(test)]
pub(crate) async fn delete(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    match delete_result(daemon, path).await.outcome.map_err(|err| err.errno)? {
        cladefs_core::host_cell::DeleteOutcome::Deleted => Ok(()),
        cladefs_core::host_cell::DeleteOutcome::LocalRemovedMissingMetadata => Err(Errno::ENOENT),
    }
}

/// Deletes the cell and its branch in the bucket. Callers clear managed disk-pool indices
/// whenever the local directory was actually removed, including when a trailing parent sync
/// failed after `rmdir` (hotbed review 405 #2474, review 406 #2483). Bucket resolution runs AFTER
/// `hold_alone` / locking the cell directory so concurrent path replacement cannot target the
/// wrong bucket (review 862 finding 5056).
pub(crate) async fn delete_result(daemon: &Arc<Daemon>, path: PathBuf) -> DeleteResult {
    delete_alone(daemon, path, true).await
}

/// The bucket the cell at `path`, or the fork whose handle it is, keeps its branch in (loading
/// the target bucket's `formats` gate asynchronously so simulated deletes never write above the
/// bucket gate; review 290 finding 1672).
pub(crate) async fn bucket_of(
    daemon: &Arc<Daemon>,
    path: &Path,
) -> Result<Arc<bucket_cell::object_bucket::RoutedBucket>, Errno> {
    match cladefs_core::host_cell::bucket_at_loaded_on(&daemon.host, path).await {
        Ok(Some(bucket)) => Ok(bucket),
        Ok(None) => daemon_bucket_on(daemon),
        Err(err) => {
            log::warn!("cladefsd: the bucket of {}: {err:#}", path.display());
            Err(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO))
        }
    }
}

/// cladefs: deletes this host's kept cell at `path` on `daemon`, leaving its branch in the bucket.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn drop_here(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    drop_here_result(daemon, path).await.outcome.map(|_| ()).map_err(|err| err.errno)
}

/// Deletes only the local cell, leaving its branch in the bucket. Callers clear disk-pool indices
/// whenever the local directory was actually removed, including when a trailing parent sync
/// failed after `rmdir` (hotbed review 406 #2483).
pub(crate) async fn drop_here_result(daemon: &Arc<Daemon>, path: PathBuf) -> DeleteResult {
    delete_alone(daemon, path, false).await
}

/// Peeks the ephemeral `CellId` of `path` (from `store`, or from `store.deleted` when resuming an
/// interrupted ephemeral deletion), returning `Ok(None)` if absent or non-ephemeral. Used to
/// acquire `migration::target::taking(child)` before `hold_alone(path)` without inverting lock
/// order (review 331 #1953/#1957, review 337 #2005/#2006).
pub(crate) async fn peek_ephemeral_child(path: &Path) -> Result<Option<CellId>, Errno> {
    let peek = path.to_owned();
    blocking(move || {
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        match local_cell::host_ephemeral(&peek) {
            Ok(true) => match local_cell::host_cell(&peek) {
                Ok(cell) => Ok(Some(cell)),
                Err(err) if not_found(&err) => match local_cell::host_deleted_ephemeral_cell(&peek)
                {
                    Ok(found) => Ok(found.map(|(cell, _)| cell)),
                    Err(err) => {
                        log::warn!(
                            "cladefsd: reading {} deleted description: {err:#}",
                            peek.display()
                        );
                        Err(Errno::EIO)
                    }
                },
                Err(err) => {
                    log::warn!("cladefsd: reading {} cell id: {err:#}", peek.display());
                    Err(Errno::EIO)
                }
            },
            Ok(false) => Ok(None),
            Err(err) if not_found(&err) => match local_cell::host_deleted_ephemeral_cell(&peek) {
                Ok(found) => Ok(found.map(|(cell, _)| cell)),
                Err(err) => {
                    log::warn!("cladefsd: reading {} deleted description: {err:#}", peek.display());
                    Err(Errno::EIO)
                }
            },
            Err(err) => {
                log::warn!("cladefsd: reading {} description: {err:#}", peek.display());
                Err(Errno::EIO)
            }
        }
    })
    .await
}

/// Durability state of an in-flight background unborn deletion tracked in
/// `Daemon::pending_unborn_deletes` (review 862 finding 5053).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingDeleteDurability {
    /// `store -> store.deleted` may have succeeded, but the post-rename directory sync has not yet
    /// succeeded; a repeated `DeleteCell` must NOT return `Ok(Deleted)` yet.
    Syncing,
    /// `delete.bucket` and `store -> store.deleted` are durably synced on disk; a repeated
    /// `DeleteCell` may safely return `Ok(Deleted)`.
    Durable,
}

/// Entry tracked in `Daemon::pending_unborn_deletes`, bound to the original directory's
/// `(dev, ino)` so a delayed cleanup worker can never fast-acknowledge or clobber a replacement
/// directory created at the same canonical path (review 866 finding 5095).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingUnbornDelete {
    pub(crate) orig_inode: (u64, u64),
    pub(crate) durability: PendingDeleteDurability,
}

pub(super) struct PendingDeleteGuard {
    pub(super) daemon: Arc<Daemon>,
    pub(super) key: PathBuf,
    pub(super) orig_inode: (u64, u64),
    /// Keeps the original tombstoned directory's `(dev, ino)` pinned in the kernel against OS
    /// inode reuse for the entire lifetime of this map entry (review 869 finding 5101).
    pub(super) _pinned: Option<local_cell::PinnedDir>,
}

impl PendingDeleteGuard {
    pub(super) fn register_syncing(
        daemon: &Arc<Daemon>,
        key: &Path,
        orig_inode: (u64, u64),
        pinned: Option<local_cell::PinnedDir>,
    ) -> Self {
        daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                PendingUnbornDelete { orig_inode, durability: PendingDeleteDurability::Syncing },
            );
        Self { daemon: Arc::clone(daemon), key: key.to_owned(), orig_inode, _pinned: pinned }
    }

    pub(super) fn register_durable(
        daemon: &Arc<Daemon>,
        key: &Path,
        orig_inode: (u64, u64),
        pinned: local_cell::PinnedDir,
    ) -> Self {
        daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                PendingUnbornDelete { orig_inode, durability: PendingDeleteDurability::Durable },
            );
        Self { daemon: Arc::clone(daemon), key: key.to_owned(), orig_inode, _pinned: Some(pinned) }
    }

    pub(super) fn attach_pinned(&mut self, pinned: local_cell::PinnedDir) {
        self._pinned = Some(pinned);
    }

    pub(super) fn mark_durable(&self) {
        let mut pending = self
            .daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = pending.get_mut(&self.key)
            && entry.orig_inode == self.orig_inode
        {
            entry.durability = PendingDeleteDurability::Durable;
        }
    }
}

impl Drop for PendingDeleteGuard {
    fn drop(&mut self) {
        let mut pending = self
            .daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.get(&self.key).is_some_and(|entry| entry.orig_inode == self.orig_inode) {
            pending.remove(&self.key);
        }
    }
}

pub(super) enum UnbornDelete<G> {
    Handled,
    NotUnborn(G),
}

pub(super) enum CleanupStep {
    Removed,
    GoneOrReplaced,
    Retry,
}

pub(super) fn finish_removed_cell_bookkeeping(daemon: &Daemon, path: &Path, cell: CellId) {
    if let Some(pool) = daemon.disk_pool() {
        pool.forget_cell(cell);
    }
    daemon
        .upload_intervals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&cell_dir_key(path));
}

/// Remove only the locked directory identified when deletion started.
fn remove_verified(
    host: &cladefs_core::Host,
    tombstoned: local_cell::TombstonedDir,
    p: &Path,
    orig_inode: (u64, u64),
    cell: CellId,
) -> CleanupStep {
    if tombstoned.dir_id() != orig_inode {
        return CleanupStep::GoneOrReplaced;
    }
    let removed = tombstoned.remove(host.local(), local_cell::ExpectedTombstone::BucketCell(cell));
    let local_removed =
        removed.is_ok() || removed.as_ref().is_err_and(local_cell::local_removed_despite_error);
    if local_removed {
        cladefs_core::host_cell::forget_removed_cell_on(host, p, cell);
        return CleanupStep::Removed;
    }
    if let Err(err) = removed {
        log::warn!("cladefsd: removing tombstoned dir {} for cell {cell}: {err:#}", p.display());
    }
    CleanupStep::Retry
}

/// Removes an already-locked `TombstonedDir` and, if that first attempt encounters a retryable
/// local error, retries via [`remove_tombstoned_dir_with_retry`]. Clears pool and upload-interval
/// bookkeeping ONLY when our original `(orig_inode)` directory was actually removed, NEVER on
/// inode mismatch (review 862 finding 5064).
pub(super) async fn remove_locked_or_retry(
    daemon: &Arc<Daemon>,
    tombstoned: local_cell::TombstonedDir,
    path: &Path,
    orig_inode: (u64, u64),
    cell: CellId,
) {
    let host = daemon.host.clone();
    let p = path.to_owned();
    let first =
        blocking(move || Ok(remove_verified(&host, tombstoned, &p, orig_inode, cell))).await;
    match first {
        Ok(CleanupStep::Removed) => finish_removed_cell_bookkeeping(daemon, path, cell),
        Ok(CleanupStep::GoneOrReplaced) => {}
        // An inconclusive check keeps the work pending for retry.
        Ok(CleanupStep::Retry) | Err(_) => {
            remove_tombstoned_dir_with_retry(daemon, path, orig_inode, cell).await;
        }
    }
}

/// Retries inode-verified local removal of a tombstoned directory carrying
/// `ExpectedTombstone::BucketCell(cell)` until removal succeeds or the original `(orig_inode)`
/// directory is confirmed gone/replaced (review 859 findings 5025, 5031, review 862 finding 5064).
/// Clears `pool` and `upload_intervals` ONLY when our directory was actually removed, never when
/// an inode mismatch shows a replacement cell already occupies `path`.
pub(super) async fn remove_tombstoned_dir_with_retry(
    daemon: &Arc<Daemon>,
    path: &Path,
    orig_inode: (u64, u64),
    cell: CellId,
) {
    let mut pause = Backoff::unuploaded();
    loop {
        let host = daemon.host.clone();
        let p = path.to_owned();
        let step = blocking(move || {
            let tombstoned = match local_cell::TombstonedDir::lock_on(host.local(), &p) {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(CleanupStep::GoneOrReplaced),
                Err(err) => {
                    // Stop cleanly if the original directory was already removed or replaced by a
                    // fresh directory with a different inode (review 859 finding 5025).
                    match local_cell::host_dir_inode(&p) {
                        Ok(None) => return Ok(CleanupStep::GoneOrReplaced),
                        Ok(Some(cur)) if cur != orig_inode => {
                            return Ok(CleanupStep::GoneOrReplaced);
                        }
                        _ => {}
                    }
                    log::warn!(
                        "cladefsd: locking tombstoned dir {} for cell {cell}: {err:#}",
                        p.display()
                    );
                    return Ok(CleanupStep::Retry);
                }
            };
            Ok(remove_verified(&host, tombstoned, &p, orig_inode, cell))
        })
        .await;
        match step {
            Ok(CleanupStep::Removed) => {
                finish_removed_cell_bookkeeping(daemon, path, cell);
                return;
            }
            Ok(CleanupStep::GoneOrReplaced) => return,
            // An inconclusive check keeps the work pending for retry.
            Ok(CleanupStep::Retry) | Err(_) => {}
        }
        pause.wait().await;
    }
}

/// Validates that `intent` matches a bucket-backed `store.deleted` description's
/// `(cell, token, bucket)` (review 862 finding 5054, review 866 finding 5093). When
/// `store.deleted` has no explicit token or bucket (`None`), `intent` preserves the effective
/// host token and default bucket URL captured at `DeleteCell` time (findings 5021, 5056).
pub(super) fn intent_matches_deleted(
    intent: &local_cell::DeleteBucketIntent,
    cell: CellId,
    deleted_token: Option<u64>,
    deleted_bucket: Option<&str>,
) -> bool {
    intent.cell == cell
        && deleted_token.is_none_or(|t| intent.token == t)
        && deleted_bucket.is_none_or(|b| intent.bucket.as_deref() == Some(b))
}

pub(super) enum LockedTombstoneCheck {
    /// Directory matches `orig_inode`, holds matching `store.deleted` + `delete.bucket`, and is
    /// exclusively locked for syncing or remote bucket deletion.
    LiveTombstone(local_cell::TombstonedDir),
    /// Directory matches `orig_inode` and holds matching `delete.bucket` after `store.deleted` was
    /// already unlinked (post-`FINAL` cleanup state; review 862 finding 5058).
    PostFinalCleanup(local_cell::TombstonedDir),
    /// Directory is gone or replaced by a different inode.
    GoneOrReplaced,
    /// Directory exists on `orig_inode` but `store.deleted` / `delete.bucket` disagree.
    Mismatched,
    /// Transient lock contention or local I/O error; caller must sleep and retry without mutating
    /// remote bucket state.
    RetryableError,
}

/// Exclusively locks `path` as a [`local_cell::TombstonedDir`] and validates `(orig_inode,
/// deleted_kind, delete.bucket)` coherently before syncing or issuing any remote bucket deletion
/// (review 862 findings 5054, 5066).
pub(super) async fn lock_and_verify_tombstoned_intent(
    host: &Arc<cladefs_core::Host>,
    path: &Path,
    orig_inode: (u64, u64),
    intent: &local_cell::DeleteBucketIntent,
) -> LockedTombstoneCheck {
    let host = Arc::clone(host);
    let p = path.to_owned();
    let expected = intent.clone();
    blocking(move || {
        let tomb = match local_cell::TombstonedDir::lock_on(host.local(), &p) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(LockedTombstoneCheck::GoneOrReplaced),
            Err(err) => {
                match local_cell::host_dir_inode(&p) {
                    Ok(None) => return Ok(LockedTombstoneCheck::GoneOrReplaced),
                    Ok(Some(cur)) if cur != orig_inode => {
                        return Ok(LockedTombstoneCheck::GoneOrReplaced);
                    }
                    _ => {}
                }
                log::warn!(
                    "cladefsd: locking tombstoned dir {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        if tomb.dir_id() != orig_inode {
            return Ok(LockedTombstoneCheck::GoneOrReplaced);
        }
        let kind = match tomb.deleted_kind() {
            Ok(kind) => kind,
            Err(err) => {
                log::warn!(
                    "cladefsd: reading store.deleted in {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        let on_disk_intent = match tomb.delete_bucket_intent() {
            Ok(intent) => intent,
            Err(err) => {
                log::warn!(
                    "cladefsd: reading delete.bucket in {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        match (kind, on_disk_intent) {
            (
                local_cell::DeletedKind::Bucket { cell, token, version: None, bucket },
                Some(found),
            ) if found == expected
                && intent_matches_deleted(&found, cell, token, bucket.as_deref()) =>
            {
                Ok(LockedTombstoneCheck::LiveTombstone(tomb))
            }
            (local_cell::DeletedKind::None, Some(found)) if found == expected => {
                Ok(LockedTombstoneCheck::PostFinalCleanup(tomb))
            }
            (kind, found) => {
                log::error!(
                    "cladefsd: refusing bucket deletion for {} (expected intent {expected:?}, \
                     found deleted_kind={kind:?}, delete.bucket={found:?})",
                    p.display()
                );
                Ok(LockedTombstoneCheck::Mismatched)
            }
        }
    })
    .await
    // Blocking pool failure treated as retryable so no remote bucket mutation proceeds.
    .unwrap_or(LockedTombstoneCheck::RetryableError)
}

/// cladefs: of the cell at `path` on `daemon`, deleted in its bucket if `delete_bucket` and the
/// cell is one made here whose head's making was not done as its last opening here closed (board
/// 16305, doc-33: DeleteCell of a cell with no head yet is local):
/// 1. Transfers `guards` (`Hold`, migration/promotion guards) into a `cleanup_work`-tracked
///    non-cancellable task BEFORE any cancellable await so dropping the RPC future cannot strand
///    `GivenUpUnborn`, `PendingDeleteGuard`, or an in-flight rename (review 859 finding 5023).
/// 2. Acquires an exclusive descriptor-bound [`local_cell::LockedLiveDir`] lock (`flock` +
///    `Host::dirs` + descriptor `store` read; review 862 finding 5055), propagating non-`NotFound`
///    errors rather than falling through to ordinary deletion (review 859 finding 5022).
/// 3. Atomically validates `delete_token` against unborn/raising tokens (`ESTALE` before mutating
///    disk; board 16431), resolves the effective target bucket + URL under the lock (review 862
///    finding 5056), registers `PendingDeleteGuard` in `Syncing` state (finding 5053), and commits
///    `delete.bucket` + `store -> store.deleted` + `fsync` on the locked descriptor (findings
///    5052, 5055, 5067).
/// 4. On `FailedBeforeRename`: restores `GivenUpUnborn` and returns `EIO`. On
///    `SyncFailedAfterRename`: keeps `PendingDeleteGuard` in `Syncing` (so repeated `DeleteCell`
///    gets `EIO`, never premature `Ok`; finding 5053), retries `TombstonedDir::sync_dir` + bucket
///    delete + cleanup in the background, and aborts immediately if the original inode disappears
///    (finding 5066). On `Committed`: marks `PendingDeleteGuard` `Durable`, returns `Handled`, and
///    finishes validated locked `delete_as_made` + local cleanup with retries (findings 5054,
///    5058, 5064, 5066).
pub(super) async fn unborn_ended_behind<G: Send + 'static>(
    daemon: &Arc<Daemon>,
    path: &Path,
    key: &Path,
    delete_bucket: bool,
    guards: G,
) -> Result<UnbornDelete<G>, CellError> {
    if !delete_bucket {
        return Ok(UnbornDelete::NotUnborn(guards));
    }
    let daemon_bg = Arc::clone(daemon);
    let path_bg = path.to_owned();
    let key_bg = key.to_owned();
    let cleanup = daemon.cleanup_work.track();
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<UnbornDelete<G>, CellError>>();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let host_lock = daemon_bg.host.clone();
        let path_lock = path_bg.clone();
        let locked_res = blocking(move || {
            local_cell::LockedLiveDir::lock_on(host_lock.local(), &path_lock).map_err(|err| {
                if err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
                }) {
                    Errno::EBUSY
                } else {
                    log::warn!(
                        "cladefsd: locking live metadata of {}: {err:#}",
                        path_lock.display()
                    );
                    Errno::EIO
                }
            })
        })
        .await;
        let locked = match locked_res {
            Ok(Some(locked)) => locked,
            Ok(None) => {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
                return;
            }
            Err(errno) => {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
        };
        let meta = locked.meta().clone();
        let orig_inode = locked.dir_id();
        if meta.version.is_some() {
            drop(locked);
            // A closed channel means the receiver has gone.
            let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
            return;
        }
        let delete_token = match meta.token {
            Some(token) => token,
            None => match cladefs_core::host_cell::keeping_on(&daemon_bg.host) {
                Ok(keeping) => keeping.token,
                Err(err) => {
                    drop(locked);
                    // A closed channel means the receiver has gone.
                    let _ = tx.send(Err(error_of(
                        format_args!("deleting {}", path_bg.display()),
                        err.into(),
                    )));
                    return;
                }
            },
        };
        let cell = meta.cell;
        // Board 16431: atomically check `delete_token` against any unborn or raising token and
        // claim the unborn entry BEFORE writing `delete.bucket` or `store.deleted`.
        let given_up = match daemon_bg.host.local().take_unborn_for_delete(
            cell,
            meta.bucket.as_deref(),
            delete_token,
        ) {
            Ok(Some(given_up)) => given_up,
            Ok(None) => {
                drop(locked);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
                return;
            }
            Err(()) => {
                drop(locked);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(Errno::ESTALE.into()));
                return;
            }
        };

        // Resolve the effective bucket and its URL AFTER acquiring the exclusive directory lock so
        // concurrent path replacement or default-bucket reconfiguration on restart can never aim
        // deletion at the wrong bucket (review 862 finding 5056).
        let resolved_bucket: Result<
            (Arc<bucket_cell::object_bucket::RoutedBucket>, Option<String>),
            CellError,
        > = match meta.bucket.as_deref() {
            Some(url) => cladefs_core::host_cell::bucket_loaded_on(&daemon_bg.host, url)
                .await
                .map(|b| (b, Some(url.to_owned())))
                .map_err(|err| {
                    log::warn!("cladefsd: the bucket of {}: {err:#}", path_bg.display());
                    CellError::from(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO))
                }),
            None => daemon_bucket_on(&daemon_bg)
                .map(|b| (b, cladefs_core::host_cell::host_bucket_url_on(&daemon_bg.host)))
                .map_err(CellError::from),
        };
        let (bucket, effective_bucket_url) = match resolved_bucket {
            Ok(pair) => pair,
            Err(err) => {
                given_up.restore(daemon_bg.host.local());
                drop(locked);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(err));
                return;
            }
        };

        let mut pending_guard =
            PendingDeleteGuard::register_syncing(&daemon_bg, &key_bg, orig_inode, None);
        let intent = local_cell::DeleteBucketIntent {
            cell,
            token: delete_token,
            bucket: effective_bucket_url,
        };
        let intent_commit = intent.clone();
        let commit_outcome =
            blocking(move || Ok(locked.commit_delete_bucket_intent(&intent_commit))).await;
        let need_sync_retry = match commit_outcome {
            Ok(local_cell::CommitDeleteOutcome::Committed(pinned)) => {
                pending_guard.attach_pinned(pinned);
                pending_guard.mark_durable();
                daemon_bg
                    .upload_intervals
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key_bg);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::Handled));
                false
            }
            Ok(local_cell::CommitDeleteOutcome::FailedBeforeRename(err)) => {
                given_up.restore(daemon_bg.host.local());
                log::warn!("cladefsd: committing tombstone for unborn cell {cell}: {err}");
                let errno = if err.kind() == std::io::ErrorKind::WouldBlock {
                    Errno::EBUSY
                } else {
                    Errno::EIO
                };
                drop(pending_guard);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
            Ok(local_cell::CommitDeleteOutcome::SyncFailedAfterRename(err, pinned)) => {
                // `store -> store.deleted` already happened on disk: NEVER restore `given_up`
                // (which would split disk tombstone vs live taking; review 859 finding 5024).
                // Keep `pending_guard` pinned in `Syncing` so repeated `DeleteCell` gets `EIO`
                // until `sync_dir` actually succeeds (review 862 finding 5053, review 869
                // finding 5101).
                pending_guard.attach_pinned(pinned);
                log::warn!(
                    "cladefsd: sync_dir failed after tombstoning unborn cell {cell}: {err}; \
                     continuing background deletion"
                );
                daemon_bg
                    .upload_intervals
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key_bg);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(Errno::EIO)));
                true
            }
            Err(errno) => {
                given_up.restore(daemon_bg.host.local());
                drop(pending_guard);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
        };

        let _pending_guard = pending_guard;
        if need_sync_retry {
            let mut sync_pause = Backoff::unuploaded();
            loop {
                match lock_and_verify_tombstoned_intent(
                    &daemon_bg.host,
                    &path_bg,
                    orig_inode,
                    &intent,
                )
                .await
                {
                    LockedTombstoneCheck::LiveTombstone(tomb) => {
                        let synced = blocking(move || Ok(tomb.sync_dir().is_ok())).await;
                        if matches!(synced, Ok(true)) {
                            _pending_guard.mark_durable();
                            break;
                        }
                    }
                    LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                        _pending_guard.mark_durable();
                        remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                        return;
                    }
                    // Original directory vanished, was replaced, or disagreed with our intent:
                    // abort immediately without issuing remote deletion (review 862 finding 5066).
                    LockedTombstoneCheck::GoneOrReplaced | LockedTombstoneCheck::Mismatched => {
                        return;
                    }
                    LockedTombstoneCheck::RetryableError => {}
                }
                sync_pause.wait().await;
            }
        }

        let making = given_up.into_making();
        let (_maker_token, _planned) = making.await;
        let mut pause = Backoff::unuploaded();
        loop {
            let tomb = match lock_and_verify_tombstoned_intent(
                &daemon_bg.host,
                &path_bg,
                orig_inode,
                &intent,
            )
            .await
            {
                LockedTombstoneCheck::LiveTombstone(tomb) => tomb,
                LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                LockedTombstoneCheck::GoneOrReplaced | LockedTombstoneCheck::Mismatched => return,
                LockedTombstoneCheck::RetryableError => {
                    pause.wait().await;
                    continue;
                }
            };
            let holder = bucket.random_u64();
            let deleted = bucket_cell::lifecycle::delete(&*bucket, cell, holder, delete_token);
            match deleted.await {
                Ok(()) | Err(bucket_cell::Error::Deleted | bucket_cell::Error::NoCell) => {
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                Err(bucket_cell::Error::Stale) => {
                    log::warn!(
                        "cladefsd: ending the head of unborn cell {cell} refused as stale at \
                         token {delete_token}"
                    );
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                Err(err) => {
                    drop(tomb);
                    log::warn!(
                        "cladefsd: ending the head of cell {cell}, deleted as it was made: {err}; \
                         retrying in {:?}",
                        pause.next
                    );
                    pause.wait().await;
                }
            }
        }
    }));

    match rx.await {
        Ok(res) => res,
        Err(_) => Err(CellError::from(Errno::EIO)),
    }
}

pub(super) enum BootTombstoneAction {
    ResumeBucketDelete {
        path: PathBuf,
        orig_inode: (u64, u64),
        intent: local_cell::DeleteBucketIntent,
        pinned: local_cell::PinnedDir,
    },
    CleanPostFinal {
        path: PathBuf,
        orig_inode: (u64, u64),
        cell: CellId,
        pinned: local_cell::PinnedDir,
    },
}

/// A transfer can outlive its journal entry if refusal or supersession was
/// interrupted. Reuse the boot walk, before any peers can prepare a migration.
/// Read the reconciled journal only if there is staging to recover (board 18093).
#[derive(Default)]
struct BootStaging {
    receiving: Option<BTreeSet<PathBuf>>,
}

impl BootStaging {
    async fn reap(&mut self, daemon: &Daemon, path: &Path) -> anyhow::Result<()> {
        let journal = match cladefs_core::ephemeral_host::host_on(&daemon.host) {
            Ok(host) => host,
            // Without a configured journal we cannot tell what is still in use.
            Err(Errno::ENOTSUP) => return Ok(()),
            Err(err) => anyhow::bail!("opening migration journal: {err}"),
        };
        let receiving = match &mut self.receiving {
            Some(paths) => paths,
            empty @ None => empty.insert(journal.receiving_staging().await?),
        };
        if !receiving.contains(path) {
            host_fs::blocking_async(|| local_cell::remove_dir_all_on(daemon.host.local(), path))
                .await?;
            cladefs_core::ephemeral_host::sync_removed_parent(path).await?;
        }
        Ok(())
    }
}

/// Scans managed disks on daemon boot for tombstoned bucket-backed cell deletions and leftover
/// crash states (board 16430, review 859 findings 5020–5031, review 862 findings 5052, 5054, 5058):
/// - Live `store` + stray `delete.bucket` (pre-rename crash): durably unlinks `delete.bucket` so a
///   subsequent `DropCell` crash can never activate it (`#5052`).
/// - `store.deleted` WITHOUT `delete.bucket` (interrupted `DropCell`): left untouched (`#5020`).
/// - `store.deleted` + `delete.bucket`: validated under [`local_cell::TombstonedDir`] lock
///   (`DeletedKind::Bucket { version: None }` matching `intent`'s cell and bucket) before resuming
///   remote deletion (`#5054`).
/// - `delete.bucket` WITHOUT `store` or `store.deleted` (post-`FINAL` cleanup crash) or empty
///   canonical cell directories (post-intent-unlink cleanup crash): removed locally without
///   touching the bucket so recreation never hits `EEXIST` (`#5058`).
/// Propagates non-`NotFound` scan or metadata read errors so boot never silently abandons intent.
pub(crate) async fn resume_tombstoned_deletions(daemon: &Arc<Daemon>) -> anyhow::Result<()> {
    let Some(pool) = daemon.disk_pool().cloned() else {
        return Ok(());
    };
    let mut staging = BootStaging::default();
    let mut actions: Vec<BootTombstoneAction> = Vec::new();
    for disk in pool.disks() {
        let mut tenants = match host_fs::aio::read_dir(&disk.cells_dir).await {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                log::error!("cladefsd: boot scan reading {}: {err}", disk.cells_dir.display());
                anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
            }
        };
        while let Some(tenant_entry) = tenants.next_entry().await.map_err(|err| {
            log::error!("cladefsd: boot scan iterating {}: {err}", disk.cells_dir.display());
            anyhow::anyhow!("scanning disks for tombstoned deletions failed: {}", Errno::EIO)
        })? {
            let tenant_name = tenant_entry.file_name();
            if tenant_name == "cladefs-versions" {
                continue;
            }
            let parsed_tenant = tenant_name.to_str().and_then(base32_id::parse_padded);
            let tenant_dir = tenant_entry.path();
            match host_fs::aio::symlink_metadata(&tenant_dir).await {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    log::error!("cladefsd: boot scan stating {}: {err}", tenant_dir.display());
                    anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
                }
            }
            // Explicit migration targets live directly under the disk's cells root.
            if tenant_name
                .to_str()
                .and_then(cladefs_core::ephemeral_host::staged_target)
                .is_some_and(crate::migration::target::valid_target_name)
            {
                staging.reap(daemon, &tenant_dir).await?;
                continue;
            }
            let mut cells = match host_fs::aio::read_dir(&tenant_dir).await {
                Ok(rd) => rd,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    log::error!("cladefsd: boot scan reading {}: {err}", tenant_dir.display());
                    anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
                }
            };
            while let Some(cell_entry) = cells.next_entry().await.map_err(|err| {
                log::error!("cladefsd: boot scan iterating {}: {err}", tenant_dir.display());
                anyhow::anyhow!("scanning disks for tombstoned deletions failed: {}", Errno::EIO)
            })? {
                let cell_name = cell_entry.file_name();
                if cell_name.to_str().is_some_and(|n| n.starts_with(".staging-")) {
                    continue;
                }
                let parsed_cell = cell_name.to_str().and_then(base32_id::parse_padded);
                let path = cell_entry.path();
                match host_fs::aio::symlink_metadata(&path).await {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        log::error!("cladefsd: boot scan stating {}: {err}", path.display());
                        anyhow::bail!(
                            "scanning disks for tombstoned deletions failed: {}",
                            Errno::EIO
                        );
                    }
                }
                // Partial migration descriptions are not tombstones (board 18053).
                // Only managed names in a canonical tenant directory are ours.
                if let Some(target) =
                    cell_name.to_str().and_then(cladefs_core::ephemeral_host::staged_target)
                    && base32_id::parse_padded(target).is_some()
                {
                    if parsed_tenant.is_some() {
                        staging.reap(daemon, &path).await?;
                    }
                    continue;
                }
                // Skip healthy live cell directories (and any crash-zeroed newly created
                // `store` lacking both markers) before locking `LockedLiveDir` so a host crash
                // mid-creation cannot abort daemon boot with `EIO` (board 16775).
                let has_store = entry_exists(&path.join("store")).await.map_err(|errno| {
                    anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                })?;
                let has_delete_intent = entry_exists(&path.join(local_cell::DELETE_BUCKET_INTENT))
                    .await
                    .map_err(|errno| {
                        anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                    })?;
                let has_deleted_desc =
                    entry_exists(&path.join("store.deleted")).await.map_err(|errno| {
                        anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                    })?;
                if has_store && !has_delete_intent && !has_deleted_desc {
                    continue;
                }
                let pool_scan = Arc::clone(&pool);
                let host_scan = daemon.host.clone();
                let maybe_action = blocking(move || -> Result<Option<BootTombstoneAction>, Errno> {
                    // Case 1: live `store` exists alongside a stray `delete.bucket` -> durably
                    // clean `delete.bucket` left by an uncommitted pre-rename crash so a later
                    // `DropCell` crash can never activate it (review 862 finding 5052).
                    match local_cell::LockedLiveDir::lock_on(host_scan.local(), &path) {
                        Ok(Some(live)) => {
                            live.remove_stray_delete_bucket_intent().map_err(|err| {
                                log::error!(
                                    "cladefsd: boot scan cleaning stray delete.bucket in {}: \
                                     {err}",
                                    path.display()
                                );
                                Errno::EIO
                            })?;
                            return Ok(None);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            log::error!(
                                "cladefsd: boot scan locking live dir {}: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                    // Case 2: no live `store` -> lock `TombstonedDir` and inspect coherently
                    // under the descriptor lock (review 862 findings 5054, 5058).
                    let tomb = match local_cell::TombstonedDir::lock_on(host_scan.local(), &path) {
                        Ok(Some(tomb)) => tomb,
                        Ok(None) => return Ok(None),
                        Err(err) => {
                            log::error!(
                                "cladefsd: boot scan locking tombstoned dir {}: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    };
                    let orig_inode = tomb.dir_id();
                    let kind = tomb.deleted_kind().map_err(|err| {
                        log::error!(
                            "cladefsd: boot scan reading store.deleted in {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?;
                    let intent = tomb.delete_bucket_intent().map_err(|err| {
                        log::error!(
                            "cladefsd: boot scan reading delete.bucket in {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?;
                    match (kind, intent) {
                        (
                            local_cell::DeletedKind::Bucket { cell, token, version: None, bucket },
                            Some(intent),
                        ) => {
                            if intent_matches_deleted(&intent, cell, token, bucket.as_deref()) {
                                // Durably fsync the locked directory before marking the recovered
                                // tombstone durable or issuing remote deletion so a process restart
                                // cannot acknowledge an unflushed rename (review 866 finding 5091).
                                tomb.sync_dir().map_err(|err| {
                                    log::error!(
                                        "cladefsd: boot scan syncing tombstoned dir {}: {err}",
                                        path.display()
                                    );
                                    Errno::EIO
                                })?;
                                let pinned = tomb.into_pinned();
                                return Ok(Some(BootTombstoneAction::ResumeBucketDelete {
                                    path,
                                    orig_inode,
                                    intent,
                                    pinned,
                                }));
                            }
                            log::error!(
                                "cladefsd: boot scan ignoring mismatched tombstone in {} \
                                 (store.deleted cell={cell} token={token:?} \
                                 bucket={bucket:?}, delete.bucket={intent:?})",
                                path.display()
                            );
                        }
                        (local_cell::DeletedKind::None, Some(intent)) => {
                            tomb.sync_dir().map_err(|err| {
                                log::error!(
                                    "cladefsd: boot scan syncing post-final dir {}: {err}",
                                    path.display()
                                );
                                Errno::EIO
                            })?;
                            let pinned = tomb.into_pinned();
                            return Ok(Some(BootTombstoneAction::CleanPostFinal {
                                path,
                                orig_inode,
                                cell: intent.cell,
                                pinned,
                            }));
                        }
                        (local_cell::DeletedKind::None, None) => {
                            drop(tomb);
                            if let (Some(tenant), Some(id)) = (parsed_tenant, parsed_cell) {
                                match local_cell::remove_empty_cell_dir_on(host_scan.local(), &path)
                                {
                                    Ok(local_cell::EmptyDirRemoval::Removed) => {
                                        pool_scan.forget_cell(CellId { tenant, id });
                                    }
                                    Ok(
                                        local_cell::EmptyDirRemoval::Gone
                                        | local_cell::EmptyDirRemoval::NotEmpty,
                                    ) => {}
                                    Err(err) => {
                                        log::warn!(
                                            "cladefsd: boot scan cleaning empty dir {}: {err:#}",
                                            path.display()
                                        );
                                    }
                                }
                            }
                        }
                        (_, None) => {
                            // Crashed local-only `DropCell` (`store.deleted` without
                            // `delete.bucket`): leave bucket head untouched (finding 5020).
                        }
                        (other, Some(intent)) => {
                            log::error!(
                                "cladefsd: boot scan ignoring mismatched delete.bucket in {} \
                                 (store.deleted={other:?}, delete.bucket={intent:?})",
                                path.display()
                            );
                        }
                    }
                    Ok(None)
                })
                .await
                .map_err(|errno| {
                    anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                })?;
                if let Some(action) = maybe_action {
                    actions.push(action);
                }
            }
        }
    }

    for action in actions {
        match action {
            BootTombstoneAction::ResumeBucketDelete { path, orig_inode, intent, pinned } => {
                let key = cell_dir_key(&path);
                let guard = PendingDeleteGuard::register_durable(daemon, &key, orig_inode, pinned);
                let daemon_bg = Arc::clone(daemon);
                let cleanup = daemon.cleanup_work.track();
                drop(daemon.spawn(async move {
                    let _cleanup = cleanup;
                    let _guard = guard;
                    let cell = intent.cell;
                    let mut pause = Backoff::unuploaded();
                    loop {
                        let tomb = match lock_and_verify_tombstoned_intent(
                            &daemon_bg.host,
                            &path,
                            orig_inode,
                            &intent,
                        )
                        .await
                        {
                            LockedTombstoneCheck::LiveTombstone(tomb) => tomb,
                            LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            LockedTombstoneCheck::GoneOrReplaced
                            | LockedTombstoneCheck::Mismatched => return,
                            LockedTombstoneCheck::RetryableError => {
                                pause.wait().await;
                                continue;
                            }
                        };
                        let target_bucket = match intent.bucket.as_deref() {
                            Some(url) => {
                                cladefs_core::host_cell::bucket_loaded_on(&daemon_bg.host, url)
                                    .await
                            }
                            None => daemon_bucket_on(&daemon_bg)
                                .map_err(|errno| anyhow::anyhow!("daemon default bucket: {errno}")),
                        };
                        let bucket = match target_bucket {
                            Ok(bucket) => bucket,
                            Err(err) => {
                                drop(tomb);
                                log::warn!(
                                    "cladefsd: resolving bucket to resume tombstoned deletion of \
                                     cell {cell} at {}: {err:#}; retrying in {:?}",
                                    path.display(),
                                    pause.next
                                );
                                pause.wait().await;
                                continue;
                            }
                        };
                        match local_cell::upload::delete_cell(&*bucket, cell, intent.token).await {
                            Ok(())
                            | Err(local_cell::upload::Failure::Bucket(
                                bucket_cell::Error::Deleted | bucket_cell::Error::NoCell,
                            )) => {
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            Err(local_cell::upload::Failure::Bucket(bucket_cell::Error::Stale)) => {
                                log::warn!(
                                    "cladefsd: resuming tombstoned deletion of cell {cell} \
                                     refused as stale at persisted token {}; leaving live head \
                                     intact",
                                    intent.token
                                );
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            Err(err) => {
                                drop(tomb);
                                log::warn!(
                                    "cladefsd: resuming tombstoned deletion of cell {cell} at {}: \
                                     {err}; retrying in {:?}",
                                    path.display(),
                                    pause.next
                                );
                                pause.wait().await;
                            }
                        }
                    }
                }));
            }
            BootTombstoneAction::CleanPostFinal { path, orig_inode, cell, pinned } => {
                let key = cell_dir_key(&path);
                let guard = PendingDeleteGuard::register_durable(daemon, &key, orig_inode, pinned);
                let daemon_bg = Arc::clone(daemon);
                let cleanup = daemon.cleanup_work.track();
                drop(daemon.spawn(async move {
                    let _cleanup = cleanup;
                    let _guard = guard;
                    remove_tombstoned_dir_with_retry(&daemon_bg, &path, orig_inode, cell).await;
                }));
            }
        }
    }
    Ok(())
}

async fn hold_for_removal(
    daemon: &Arc<Daemon>,
    path: &Path,
    delete_bucket: bool,
) -> Result<AloneHold, Errno> {
    if !delete_bucket {
        return hold_alone_within(daemon, path, CLOSE_WAIT).await;
    }
    let hold = daemon.table.hold_for_delete(&cell_dir_key(path), CLOSE_WAIT).await?;
    close_kept_for_caller(daemon, hold).await?.alone(CLOSE_WAIT).await
}

/// Deletes the cell at `path` on `daemon`, and its branch in its bucket when `delete_bucket` is
/// `true`.
pub(super) async fn delete_alone(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    delete_bucket: bool,
) -> DeleteResult {
    // Acquire `taking(child)` BEFORE `hold_alone(path)` (matching `target::take_over`,
    // `target::give_up`, and `target::reap_idle`) so ephemeral deletion and retirement are
    // serialized by child ID against `target::prepare` without lock-order inversion (review 331
    // #1953/#1957).
    let (taking, held) = loop {
        let child = match peek_ephemeral_child(&path).await {
            Ok(child) => child,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        let taking = match child {
            Some(c) => match crate::migration::target::taking_cancelable(daemon, c).await {
                Ok(taking) => Some(taking),
                Err(errno) => {
                    return DeleteResult { outcome: Err(errno.into()), local_removed: false };
                }
            },
            None => None,
        };
        let held = match hold_for_removal(daemon, &path, delete_bucket).await {
            Ok(held) => held,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        match peek_ephemeral_child(&path).await {
            Ok(now) if now == child => break (taking, held),
            Ok(_) => {}
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        }
    };
    let key = cell_dir_key(&path);
    // Refuse deleting a cell with an active outgoing migration (preparing, moving, or handing
    // over) or active promotion and prevent any new migration/promotion until removal completes
    // (board 5376, board 14975).
    let deleting = match crate::migration::guard_delete(daemon, &key) {
        Ok(guard) => guard,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    let deleting_promote = match crate::promote::guard_delete(daemon, &key) {
        Ok(guard) => guard,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    // Refuse deleting a cell given up to a live migration, an unaccepted incoming migration
    // (`Migrating::Receiving`), or a cell that already flipped to bucket-backed while
    // `PROMOTING_MARKER` is still on disk (board 11530, board 14975, board 15089, review 323
    // #1893). An ephemeral cell still carrying `PROMOTING_MARKER` after a failed promotion proceeds
    // into `OpenCell::delete_on`, which ends any unpromoted `Head` (`end == 0`) or refuses with
    // `EBUSY` if the bucket `Head` was already promoted (`end > 0`) (board 15065).
    if let Err(errno) = check_ephemeral_owned(&daemon.host, &path, false).await {
        return DeleteResult { outcome: Err(errno.into()), local_removed: false };
    }
    let our_wal = daemon.wal_for_path(&path).map(|w| w.id());
    let wal_attached_check = match async {
        let promoting_blocks = if exists(&path.join(local_cell::PROMOTING_MARKER)).await? {
            if exists(&path.join(local_cell::DESCRIPTION)).await? {
                let check = path.clone();
                blocking(move || match local_cell::host_ephemeral(&check) {
                    Ok(ephemeral) => Ok(!ephemeral),
                    Err(err) => {
                        log::warn!("cladefsd: reading {} description: {err:#}", check.display());
                        Err(Errno::EIO)
                    }
                })
                .await?
            } else {
                // Once `delete_on` has passed `delete_unpromoted` and renamed `store` to
                // `store.deleted`, a leftover `PROMOTING_MARKER` must not block retries from
                // finishing removal (review 337 #2009).
                let check = path.clone();
                blocking(move || {
                    Ok(!local_cell::deleting_host(&check)
                        .map_err(|err| stat_failed(&check, err))?)
                })
                .await?
            }
        } else {
            false
        };
        let blocked = exists(&path.join(crate::migration::MARKER)).await? || promoting_blocks;
        // `mark_wal_attached` + `sync_dir` always precedes `set_wal(Some)` and `clear_wal_attached`
        // is serialized under `LocalCell::opened` after `set_wal(None)`, so `WAL_ATTACHED` is both
        // necessary and sufficient to guard durable WAL commits without falsely blocking `DropCell`
        // on non-WAL (`Ordered`/`Uploaded`) cells during bucket outages (C3).
        let wal_attached = if !blocked
            && !delete_bucket
            && bucket_cell::rules().wal_drop_refuses_attached
            && exists(&path.join(local_cell::wal_volume::WAL_ATTACHED)).await?
        {
            let check = path.clone();
            // Reading `store` best-effort here: if unreadable, `Some(None)` fails closed below.
            Some(blocking(move || Ok(local_cell::host_cell(&check).ok())).await?)
        } else {
            None
        };
        Ok::<_, Errno>((blocked, wal_attached))
    }
    .await
    {
        Ok((true, _)) => {
            return DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false };
        }
        Ok((false, wal_attached)) => wal_attached,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    if let Some(maybe_cell_id) = wal_attached_check {
        // Verify against `<C>head.wal` in the cell's AUTHORITATIVE bucket (`bucket_of`, not the
        // home bucket alone; High #14) before refusing: if another host force-dropped or detached
        // this volume's WAL (`head.wal != Some(our_wal)` or cell deleted), the local `wal-attached`
        // marker is proven stale and `DropCell` may remove the obsolete directory. If the bucket is
        // unreachable or still names our volume, fail closed with `EBUSY` (board 17308).
        let authoritative_bucket = bucket_of(daemon, &path).await;
        let proven_stale =
            if let (Some(cell_id), Ok(bucket)) = (maybe_cell_id, authoritative_bucket) {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    bucket_cell::head::read(&*bucket, cell_id),
                )
                .await
                {
                    Ok(Ok(read)) => match read.head() {
                        Ok(Some(head)) => match head.wal {
                            None => true,
                            Some(w) => our_wal.is_some_and(|ours| w != ours),
                        },
                        Ok(None)
                        | Err(bucket_cell::Error::NoCell | bucket_cell::Error::Deleted) => true,
                        // Any unreadable/corrupt head fails closed (`EBUSY`) to protect local WAL data.
                        Err(_) => false,
                    },
                    // Bucket unreachable or timed out: fail closed (`EBUSY`) rather than dropping WAL.
                    Ok(Err(_)) | Err(_) => false,
                }
            } else {
                false
            };
        if !proven_stale {
            log::warn!(
                "cladefsd: refusing DropCell on {}: durable WAL commits still attached \
                 (wal-attached); sync cell first",
                path.display()
            );
            return DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false };
        }
    }
    bucket_cell::buggify::maybe_yield("cells::delete_alone").await;
    let pending = daemon
        .pending_unborn_deletes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied();
    if let Some(pending) = pending {
        // Scope fast-acknowledgement / `EBUSY` strictly to the original tombstoned directory's
        // kernel-pinned `(dev, ino)` (never a live replacement directory carrying `store`; review
        // 866 finding 5095, review 869 finding 5101).
        let check_path = path.clone();
        let still_original_tombstone = match async {
            let inode = blocking(move || {
                local_cell::host_dir_inode(&check_path).map_err(|err| stat_failed(&check_path, err))
            })
            .await?;
            if inode != Some(pending.orig_inode) {
                return Ok::<_, Errno>(false);
            }
            let has_live_store = exists(&path.join(local_cell::DESCRIPTION)).await?;
            Ok(!has_live_store)
        }
        .await
        {
            Ok(same) => same,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        if still_original_tombstone {
            return if delete_bucket {
                match pending.durability {
                    // Only acknowledge repeated `DeleteCell` once the tombstone is durably synced
                    // on disk; while post-rename `sync_dir` is still retrying, return `EIO`
                    // (review 862 finding 5053).
                    PendingDeleteDurability::Durable => DeleteResult {
                        outcome: Ok(cladefs_core::host_cell::DeleteOutcome::Deleted),
                        local_removed: false,
                    },
                    PendingDeleteDurability::Syncing => {
                        DeleteResult { outcome: Err(Errno::EIO.into()), local_removed: false }
                    }
                }
            } else {
                DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false }
            };
        }
    }
    let _guards = match unborn_ended_behind(
        daemon,
        &path,
        &key,
        delete_bucket,
        (taking, held, deleting, deleting_promote),
    )
    .await
    {
        Ok(UnbornDelete::Handled) => {
            return DeleteResult {
                outcome: Ok(cladefs_core::host_cell::DeleteOutcome::Deleted),
                local_removed: false,
            };
        }
        Ok(UnbornDelete::NotUnborn(guards)) => guards,
        Err(err) => return DeleteResult { outcome: Err(err), local_removed: false },
    };
    let bucket = if delete_bucket {
        match bucket_of(daemon, &path).await {
            Ok(bucket) => Some(bucket),
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        }
    } else {
        None
    };
    let deleted = OpenCell::delete_on_outcome(&daemon.host, &path, bucket.as_deref()).await;
    // Clear path-local upload interval ONLY when local directory removal succeeded (including
    // `LocalRemovedMissingMetadata` or when parent-directory sync failed after `rmdir`), NEVER
    // when a bucket-side error (such as `NoBucket` -> `ENOENT`) failed before removing the local
    // cell (hotbed review 404 #2466, review 405 #2474, review 406 #2483).
    let local_removed = deleted.is_ok()
        || deleted.as_ref().is_err_and(cladefs_core::Error::local_removed_despite_error);
    if local_removed {
        daemon
            .upload_intervals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
    let outcome = deleted.map_err(|err| error_of(format_args!("deleting {}", path.display()), err));
    DeleteResult { outcome, local_removed }
}

/// Whether `a` and `b` refer to the same directory, propagating non-`NotFound` stat errors
/// (review 331 #1960, review 337 #2008).
pub(crate) async fn same_dir_checked(a: &Path, b: &Path) -> Result<bool, Errno> {
    if a == b {
        return Ok(true);
    }
    use host_fs::MetadataExt as _;
    let ma = match host_fs::aio::metadata(a).await {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(stat_failed(a, err)),
    };
    let mb = match host_fs::aio::metadata(b).await {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(stat_failed(b, err)),
    };
    Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

/// Refuses mutating or deleting an ephemeral cell directory whose host journal entry is still
/// migrating (`Receiving` or `HandedOver`), owned at another path, or absent for an intact forked
/// cell (board 15089, review 323 #1893, review 326 #1920/#1922/#1923, review 331 #1954/#1960,
/// review 337 #2006/#2007). Returns `Ok(true)` when `path` is an owned ephemeral cell directory
/// and `Ok(false)` otherwise. Interrupted deletions commit `store -> store.deleted` before retiring
/// the journal entry so retries resume without an active `store`, while `unmade` directories
/// (`require_journal == false`) remain removable without touching another path's journal entry.
pub(super) async fn check_ephemeral_owned(
    host: &cladefs_core::Host,
    path: &Path,
    require_journal: bool,
) -> Result<bool, Errno> {
    enum Probe {
        Done(bool),
        DeletedEphemeral(CellId),
        LiveEphemeral { cell: CellId, unmade: bool },
    }
    let probe = host_fs::blocking_async(|| -> Result<Probe, Errno> {
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        let unmade = if require_journal {
            false
        } else {
            match local_cell::unmade_host_on(host.local(), path) {
                Ok(unmade) => unmade,
                Err(err) => return Err(stat_failed(path, err)),
            }
        };
        let ephemeral = match local_cell::host_ephemeral(path) {
            Ok(ephemeral) => ephemeral,
            Err(err) if not_found(&err) => {
                if !require_journal {
                    match local_cell::host_deleted_ephemeral_cell(path) {
                        Ok(Some((cell, _))) => return Ok(Probe::DeletedEphemeral(cell)),
                        Ok(None) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefsd: reading {} deleted description: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                }
                return Ok(Probe::Done(false));
            }
            Err(err) => {
                log::warn!("cladefsd: reading {} description: {err:#}", path.display());
                return Err(Errno::EIO);
            }
        };
        if !ephemeral {
            return Ok(Probe::Done(false));
        }
        let cell = match local_cell::host_cell(path) {
            Ok(cell) => cell,
            Err(err) if not_found(&err) => return Ok(Probe::Done(false)),
            Err(err) => {
                log::warn!("cladefsd: reading {} cell id: {err:#}", path.display());
                return Err(Errno::EIO);
            }
        };
        Ok(Probe::LiveEphemeral { cell, unmade })
    })
    .await?;

    let (cell, unmade) = match probe {
        Probe::Done(v) => return Ok(v),
        Probe::DeletedEphemeral(cell) => {
            if let Ok(eph) = cladefs_core::ephemeral_host::host_on(host) {
                match eph.entry(cell).await {
                    Ok(Some(entry)) if same_dir_checked(&entry.path, path).await? => {
                        if entry.migrating.is_some() {
                            return Err(Errno::EBUSY);
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
                        return Err(Errno::EIO);
                    }
                }
            }
            return Ok(false);
        }
        Probe::LiveEphemeral { cell, unmade } => (cell, unmade),
    };

    let is_forked = || async {
        host_fs::blocking_async(|| -> Result<bool, Errno> {
            let not_found = |err: &anyhow::Error| {
                err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                })
            };
            let dir = local_cell::HostDir::new_on(host.local(), path).map_err(|err| {
                log::warn!("cladefsd: opening {} for ownership check: {err:#}", path.display());
                Errno::EIO
            })?;
            match local_cell::LocalCheckpoint::read(&dir) {
                Ok(checkpoint) => Ok(checkpoint.parent().is_some()),
                Err(err) if not_found(&err) => {
                    log::warn!("cladefsd: {} missing local-checkpoint: {err:#}", path.display());
                    Err(Errno::ENOENT)
                }
                Err(err) => {
                    log::warn!("cladefsd: reading {} local-checkpoint: {err:#}", path.display());
                    Err(Errno::EIO)
                }
            }
        })
        .await
    };
    match cladefs_core::ephemeral_host::host_on(host) {
        Ok(eph) => match eph.entry(cell).await {
            Ok(Some(entry)) if same_dir_checked(&entry.path, path).await? => {
                if entry.migrating.is_some() { Err(Errno::EBUSY) } else { Ok(true) }
            }
            Ok(Some(_)) if unmade => Ok(true),
            Ok(Some(_)) => Err(Errno::EBUSY),
            Ok(None) if unmade => Ok(true),
            Ok(None) => {
                if is_forked().await? {
                    Err(Errno::EBUSY)
                } else {
                    Ok(true)
                }
            }
            Err(err) => {
                log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
                Err(Errno::EIO)
            }
        },
        // host_on returns ENOTSUP only when no ephemeral journal is configured.
        Err(_) if unmade => Ok(true),
        // host_on returns ENOTSUP only when no ephemeral journal is configured.
        Err(_) => {
            if is_forked().await? {
                Err(Errno::EBUSY)
            } else {
                Ok(true)
            }
        }
    }
}
