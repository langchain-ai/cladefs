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
        RetireEphemeral {
            cell: CellId,
            bucket_url: Option<String>,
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
            let cell = match local_cell::host_cell(&inspected_path) {
                Ok(cell) => cell,
                Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
                Err(err) => {
                    log::warn!(
                        "cladefsd: reading unmade ephemeral cell id at {}: {err:#}",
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
                        "cladefsd: reading unmade ephemeral cell bucket at {}: {err:#}",
                        inspected_path.display()
                    );
                    return Err(Errno::EIO);
                }
            };
            return Ok(UnmadeBucket::RetireEphemeral { cell, bucket_url, dir_inode });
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
        UnmadeBucket::RetireEphemeral { cell, bucket_url, dir_inode } => {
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
                let incarnation = cladefs_core::ephemeral_host::incarnation_on(&daemon.host);
                match bucket_cell::lifecycle::delete_ephemeral(
                    &*bucket,
                    cell,
                    incarnation,
                    bucket.random_u64(),
                )
                .await
                {
                    Ok(_) => {}
                    Err(bucket_cell::Error::Stale) => {
                        log::warn!(
                            "cladefsd: unmade ephemeral child {cell} at {} already owned by \
                             another host or transfer; removing local directory without retiring \
                             bucket head",
                            path.display()
                        );
                    }
                    Err(bucket_cell::Error::FormatGated { .. }) => {
                        // Pre-v11 bucket holds no ephemeral head for this directory.
                    }
                    Err(err) => {
                        log::warn!(
                            "cladefsd: retiring unmade ephemeral child {cell} at {}: {err:#}",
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
    let ephemeral_on_disk = match is_ephemeral_dir(&path).await {
        Ok(ephemeral) => ephemeral,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    let is_ephemeral = ephemeral_on_disk || taking.is_some();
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
        let blocked = promoting_blocks;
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
    let _guards = (taking, held, deleting, deleting_promote);
    // Ephemeral cells have no durable copy outside this host, so `DropCell` destroys them and must
    // end `<child>head` in the bucket just like `DeleteCell` (storage v11).
    let bucket = if delete_bucket || is_ephemeral {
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

/// Whether `path` holds an ephemeral cell's description (`store`). Returns `Ok(false)` if `store`
/// is absent (for example an interrupted deletion or unmade directory) and propagates non-`NotFound`
/// I/O errors as `EIO`. Ownership of ephemeral cells is enforced in the bucket on `<child>head`
/// (storage v11).
pub(super) async fn is_ephemeral_dir(path: &Path) -> Result<bool, Errno> {
    let check = path.to_owned();
    host_fs::blocking_async(move || match local_cell::host_ephemeral(&check) {
        Ok(ephemeral) => Ok(ephemeral),
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(false)
        }
        Err(err) => {
            log::warn!("cladefsd: reading {} description: {err:#}", check.display());
            Err(Errno::EIO)
        }
    })
    .await
}
