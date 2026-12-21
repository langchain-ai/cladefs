// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shared target-side primitives for unified bucket-fenced [`super::handover`]: per-cell
//! serialization (`Taking`), bounded peer file staging (`write` / `validate_file_request`),
//! directory durability (`sync_tree`), staged cleanup (`drop_staged`), and idle pre-copy reaping.

use super::*;

/// Maximum byte length of a metadata file received over peer transfer.
const MAX_METADATA_FILE_BYTES: u64 = 1 << 20;

/// Maximum byte length of a single data/segment file received over peer transfer (1 GiB).
const MAX_DATA_FILE_BYTES: u64 = 1 << 30;

/// Maximum total staged bytes admitted in a single handover directory (64 GiB).
const MAX_MIGRATION_BYTES: u64 = 64 << 30;

/// Longest cell directory name allowed in `cell_path_in_roots`.
const NAME_MOST: usize = 255 - 1 - ".migrating-".len() - 16;

/// How many cells currently hold a target-side `Taking` serialization guard.
pub(super) fn being_taken(daemon: &Daemon) -> usize {
    daemon.migrations.taking.lock().unwrap().len()
}

/// Per-cell serialization guard for handover receive/abort, promotion, and deletion.
pub(crate) struct Taking {
    daemon: Arc<Daemon>,
    child: CellId,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Acquires [`Taking`] for `child`.
pub(crate) async fn taking(daemon: &Arc<Daemon>, child: CellId) -> Taking {
    let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
    Taking { daemon: Arc::clone(daemon), child, held: Some(lock.lock_owned().await) }
}

/// Like [`taking`], aborting promptly with `ECONNABORTED` when the RPC caller disconnects.
pub(crate) async fn taking_cancelable(
    daemon: &Arc<Daemon>,
    child: CellId,
) -> Result<Taking, Errno> {
    let mut guard = Taking { daemon: Arc::clone(daemon), child, held: None };
    let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
    let held =
        cladefs_core::caller::until_gone(lock.lock_owned()).await.ok_or(Errno::ECONNABORTED)?;
    guard.held = Some(held);
    Ok(guard)
}

impl Drop for Taking {
    fn drop(&mut self) {
        self.held = None;
        let mut taking = self.daemon.migrations.taking.lock().unwrap();
        if taking.get(&self.child).is_some_and(|lock| Arc::strong_count(lock) == 1) {
            taking.remove(&self.child);
        }
    }
}

/// Runs `work` to completion on the bucket runtime tracked by `peers_work` even if the RPC
/// caller disconnects mid-flight.
pub(super) async fn to_the_end<T: Send + 'static>(
    daemon: &Daemon,
    work: impl std::future::Future<Output = Result<T, Status>> + Send + 'static,
) -> Result<T, Status> {
    let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
        .map_err(|err| status("its runtime", err))?;
    let tracked = daemon.peers_work.track();
    let done = runtime
        .spawn(bucket_cell::trace::Parent::current().around(async move {
            let _tracked = tracked;
            work.await
        }))
        .await;
    done.unwrap_or_else(|err| Err(status("serving it", err)))
}

fn valid_target_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\0'])
        && name.len() <= NAME_MOST
}

fn cell_path(root: &Path, to: &str) -> Option<PathBuf> {
    let name = to.strip_prefix(root.to_str()?)?.strip_prefix('/')?;
    valid_target_name(name).then(|| root.join(name))
}

/// Validates a path directly beneath one of `roots` (kept for `fuzz_hooks`).
pub(super) fn cell_path_in_roots(roots: &[PathBuf], to: &str) -> Option<PathBuf> {
    roots.iter().find_map(|root| cell_path(root, to))
}

/// Maximum file length permitted for a relative path inside a staged cell directory.
pub(super) fn max_file_len(path: &str) -> u64 {
    if path == local_cell::LOCAL_CHECKPOINT {
        local_cell::MAX_LOCAL_CHECKPOINT_BYTES
    } else if path.starts_with("logs/") {
        local_cell::MAX_LOG_BYTES
    } else if path == local_cell::DESCRIPTION
        || path == "start"
        || path == "unmade"
        || path == "attached-bases"
        || path == "ancestry"
        || path.starts_with("public-")
    {
        MAX_METADATA_FILE_BYTES
    } else {
        MAX_DATA_FILE_BYTES
    }
}

/// Validates untrusted `MigrateFileRequest` path, offset/length bounds, and hole ranges.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn validate_file_request<'a>(
    staged: &Path,
    request: &'a MigrateFileRequest,
) -> Result<Option<&'a str>, Status> {
    let MigrateFileRequest { path, offset, bytes, len, holes, .. } = request;
    if path
        .split('/')
        .next()
        .is_some_and(|first| ["migrating", "migrating.new", "store.deleted"].contains(&first))
    {
        return Err(Status::invalid_argument(format!(
            "{path:?} uses a reserved daemon control name"
        )));
    }
    let left = || Status::invalid_argument(format!("{path:?} leaves the cell"));
    if let Some(dir) = path.strip_suffix('/') {
        within(staged, dir).ok_or_else(left)?;
        if *offset != 0 || *len != 0 || !bytes.is_empty() || !holes.is_empty() {
            return Err(Status::invalid_argument(format!("{path:?}: directory has file data")));
        }
        return Ok(Some(dir));
    }
    within(staged, path).ok_or_else(left)?;
    let limit = max_file_len(path);
    let end = offset.checked_add(bytes.len() as u64);
    let valid_len = *len <= limit
        && len
            .checked_next_multiple_of(bucket_cell::direct::DIRECT_BLOCK)
            .is_some_and(|end| end <= i64::MAX as u64);
    if !valid_len || bytes.len() > PIECE || end.is_none_or(|end| end > *len) {
        return Err(Status::invalid_argument(format!(
            "{path:?}: offset {offset} or len {len} out of range (limit {limit})"
        )));
    }
    if holes.len() > HOLES_MOST {
        return Err(Status::invalid_argument(format!("{path:?}: too many holes")));
    }
    for hole in holes {
        if hole.len == 0 || hole.offset.checked_add(hole.len).is_none_or(|end| end > *len) {
            return Err(Status::invalid_argument(format!(
                "{path:?}: hole at {} of length {} outside {len} bytes or empty",
                hole.offset, hole.len
            )));
        }
    }
    Ok(None)
}

/// Writes one validated piece into `staging`, enforcing disk governor admission and bounds.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn write(
    staging: &local_cell::HostDir,
    request: MigrateFileRequest,
) -> Result<(), Status> {
    use local_cell::{Dir as _, File as _};
    let staged = staging.path();
    if let Some(dir) = validate_file_request(staged, &request)? {
        return made_dirs(staging, dir).map_err(|err| status(&request.path, err));
    }
    let MigrateFileRequest { migration, path, offset, bytes, len, holes } = request;
    let failed = |err: std::io::Error| status(&path, err);
    if let Some((dir, _)) = path.rsplit_once('/') {
        made_dirs(staging, dir).map_err(failed)?;
    }
    let file = match staging.open(&path, false) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        opened => Some(opened.map_err(failed)?),
    };
    let size = file.as_ref().map_or(Ok(0), |file| file.size()).map_err(failed)?;
    if let Some(existing) = file.as_ref()
        && size > len
    {
        existing.truncate(len).map_err(failed)?;
    }
    let grows = match file.as_ref() {
        Some(existing) => existing.write_charge(offset, bytes.len() as u64, len),
        None => len,
    };
    if staging
        .footprint()
        .bytes()
        .checked_add(grows)
        .is_none_or(|total| total > MAX_MIGRATION_BYTES)
    {
        return Err(Status::invalid_argument(format!(
            "{path:?}: total staged bytes past limit {MAX_MIGRATION_BYTES}"
        )));
    }
    let admitted = staging.footprint().admit(bytes.len() as u64, grows);
    let _pledge = admitted.map_err(|full| {
        Status::resource_exhausted(format!(
            "migration {migration:x}: {path:?}: no room on the disk: {full}"
        ))
    })?;
    let file = match file {
        Some(file) => file,
        None => staging.create(&path, false).map_err(failed)?,
    };
    if !bytes.is_empty() {
        file.write_at(&bytes, offset).map_err(failed)?;
        count(&COUNTS.taken_bytes, bytes.len() as u64);
    }
    if let Some(last) = len.checked_sub(1)
        && len > file.size().map_err(failed)?
    {
        file.write_at(&[0], last).map_err(failed)?;
    }
    for Range { offset, len } in holes {
        file.punch(offset, len).map_err(failed)?;
    }
    Ok(())
}

fn made_dirs(staging: &local_cell::HostDir, dir: &str) -> std::io::Result<()> {
    use local_cell::Dir as _;
    let mut at = String::new();
    for name in dir.split('/') {
        if !at.is_empty() {
            at.push('/');
        }
        at.push_str(name);
        match staging.create_dir(&at) {
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            made => made?,
        }
    }
    Ok(())
}

/// Durably removes a staged handover directory if present.
pub(super) async fn drop_staged(
    local: &Arc<local_cell::Host>,
    staged: &Path,
) -> std::io::Result<()> {
    if !host_fs::aio::exists(staged).await? {
        return Ok(());
    }
    host_fs::blocking_async(|| {
        local_cell::remove_cell_dir_on(local, staged).map_err(std::io::Error::other)
    })
    .await
}

/// Periodically reaps expired handover pre-copy grants and scratch directories.
pub(crate) async fn reap(daemon: Arc<Daemon>, idle: Duration) {
    loop {
        tokio::time::sleep((idle / 4).max(Duration::from_millis(250))).await;
        super::handover::reap(&daemon, idle).await;
    }
}

/// Checks that `path` stays strictly inside `staged` (no empty, `.`, or `..` components).
pub(super) fn within(staged: &Path, path: &str) -> Option<PathBuf> {
    let normal = |name: &str| !matches!(name, "" | "." | "..");
    (!path.is_empty() && path.split('/').all(normal)).then(|| staged.join(path))
}

/// Syncs every file and directory under `root`, bottom-up.
pub(super) async fn sync_tree(root: &Path) -> std::io::Result<()> {
    let mut stack = vec![root.to_owned()];
    let mut dirs_post = Vec::new();
    while let Some(dir) = stack.pop() {
        dirs_post.push(dir.clone());
        let mut entries = host_fs::aio::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if host_fs::aio::is_dir(&path).await? {
                stack.push(path);
            } else {
                host_fs::aio::File::open(&path).await?.sync_all().await?;
            }
        }
    }
    for dir in dirs_post.into_iter().rev() {
        host_fs::aio::sync_dir(&dir).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
