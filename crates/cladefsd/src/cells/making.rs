// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefsd: the makings of cells made here that the daemon's last run left unended, resumed as it
//! boots (board 18522): each cell directory keeping a making record
//! ([`local_cell::making_record`]), made (no `unmade`) and not deleted, has its making resumed in
//! the background ([`cladefs_core::host_cell::resume_making_on`]), its next opening waiting for
//! it. A cell told made at the Ordered level is lost with its host's disk alone, not a drain, nor
//! a crash of its daemon.

use super::*;

/// Resumes the making of every cell made on `daemon`'s host that its daemon's last run left
/// unended (the module's docs), before the daemon serves, so that no opening of such a cell finds
/// it neither unborn nor made. What fails of it, but for what may pass (its bucket out of reach as
/// the daemon boots, its disk's directory unread), is tried again in the background until done or
/// the daemon drains, which leaves it to the next boot: counted as cleanup work meanwhile.
pub(crate) async fn resume_makings(daemon: &Arc<Daemon>) {
    let Some(pool) = daemon.disk_pool().cloned() else { return };
    let left = resumed(daemon, &pool, None).await;
    if left.as_ref().is_none_or(|left| !left.is_empty()) {
        let resuming = Arc::clone(daemon);
        let cleanup = daemon.cleanup_work.track();
        drop(daemon.spawn(async move {
            let _cleanup = cleanup;
            let mut left = left;
            let mut pause = Backoff::unuploaded();
            while left.as_ref().is_none_or(|left| !left.is_empty())
                && !crate::drain::draining(&resuming)
            {
                pause.wait().await;
                left = resumed(&resuming, &pool, left).await;
            }
        }));
    }
}

/// Resumes the makings of `left`'s cell directories, or of every one `pool`'s disks hold if none
/// is given: those it failed to, to try again, or none if its disks could not be read.
async fn resumed(
    daemon: &Arc<Daemon>,
    pool: &crate::disks::DiskPool,
    left: Option<Vec<PathBuf>>,
) -> Option<Vec<PathBuf>> {
    let left = match left {
        Some(left) => left,
        None => {
            let mut found = Vec::new();
            for disk in pool.disks() {
                match recorded(&disk.cells_dir).await {
                    Ok(recorded) => found.extend(recorded),
                    Err(err) => {
                        log::warn!(
                            "cladefsd: reading {} for makings to resume: {err}; again later",
                            disk.cells_dir.display()
                        );
                        return None;
                    }
                }
            }
            found
        }
    };
    let mut failed = Vec::new();
    for path in left {
        if let Err(err) = cladefs_core::host_cell::resume_making_on(&daemon.host, &path).await {
            log::warn!(
                "cladefsd: resuming the making of the cell at {}: {err}; again later",
                path.display()
            );
            failed.push(path);
        }
    }
    Some(failed)
}

/// The cell directories under `cells`, a disk's cells root, that keep a making record and are
/// made and not deleted: whose making a boot resumes.
async fn recorded(cells: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for tenant in directories(cells).await? {
        // A tenant's directory alone holds cells: staging's, migrations' and versions' passed over.
        if !named_by_id(&tenant) {
            continue;
        }
        for cell in directories(&tenant).await? {
            if named_by_id(&cell) && keeps_making(&cell).await? {
                found.push(cell);
            }
        }
    }
    Ok(found)
}

/// Whether `path`'s name is an ID's, as a tenant's directory's and a cell's are.
fn named_by_id(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    name.and_then(base32_id::parse_padded).is_some()
}

/// Whether `cell`, a cell directory, keeps a making record its boot resumes: made, not deleted.
async fn keeps_making(cell: &Path) -> std::io::Result<bool> {
    for (name, wanted) in [
        (local_cell::making_record::MAKING, true),
        ("store", true),
        ("unmade", false),
        ("store.deleted", false),
        (local_cell::DELETE_BUCKET_INTENT, false),
    ] {
        let found = match host_fs::aio::symlink_metadata(cell.join(name)).await {
            Ok(_) => true,
            // None of it: an answer.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
        if found != wanted {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The directories in `dir`: none if it is gone.
async fn directories(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut read = match host_fs::aio::read_dir(dir).await {
        Ok(read) => read,
        // Gone: none in it.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(err) => return Err(err),
    };
    while let Some(entry) = read.next_entry().await? {
        match host_fs::aio::symlink_metadata(entry.path()).await {
            Ok(meta) if meta.is_dir() => found.push(entry.path()),
            Ok(_) => {}
            // Gone since: none.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(found)
}
