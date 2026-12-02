// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cells in directories of the host's, as cladefs's images and cladefsd's cells are: a directory
//! holds one cell (TASK-165.7). Forks, versions and deletions are the bucket's,
//! which the cell's description names: the cell makes nothing of them but the commit that names
//! a version ([`LocalCell::commit_version`]).

use crate::cell::{LocalCell, UNMADE};
use crate::dir::{Dir, DiskDir, File as _, HostDir};
use crate::layout::{CellFile, DESCRIPTION, Description};
use anyhow::{Context as _, Error};
use bucket_cell::cell::Kind;
use extent_frame::segment::CellId;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Most concurrent `LocalCell::flush` disk syncs per host: bounds blocking threads spawned on the
/// bucket and daemon runtimes when hundreds of cells' uploaders or background flushers flush at
/// once (board 744, board 2944, sqlite density).
pub(crate) const FLUSH_TURNS: usize = 32;

/// Explicit per-host state for `local_cell` (board 10962): owns the `bucket_cell::Host`, page
/// cache, directory locks/claims, disk footprints, uploader count, bucket Tokio runtime,
/// durability lag histogram, staged commit buffer budget, failed-making unmade set, unpacked
/// part cache, deferred-durability table, and host-wide flush concurrency semaphore.
pub struct Host {
    bucket: Arc<bucket_cell::Host>,
    pages: OnceLock<Arc<crate::pages::PageCache>>,
    pub(crate) dirs: crate::dir::Locks,
    pub(crate) footprints: crate::footprint::State,
    pub(crate) uploaders: tokio::sync::watch::Sender<usize>,
    pub(crate) bucket_runtime: crate::upload::BucketRuntime,
    pub(crate) durability_lags: Mutex<crate::durability::Lags>,
    pub(crate) hot_budget: Arc<crate::hot_budget::HotBudget>,
    pub(crate) left_unmade: Mutex<HashSet<PathBuf>>,
    unpacked: Arc<crate::framed::Unpacked>,
    pub(crate) deferred: Mutex<HashMap<PathBuf, Arc<crate::deferral::Deferral>>>,
    pub(crate) flush_turns: tokio::sync::Semaphore,
}

impl Host {
    /// Creates a fresh, isolated `local_cell` host context with its own `bucket_cell::Host`.
    pub fn new() -> Arc<Self> {
        Self::with_bucket(bucket_cell::Host::new())
    }

    /// Creates a fresh `local_cell` host context backed by `bucket`.
    pub fn with_bucket(bucket: Arc<bucket_cell::Host>) -> Arc<Self> {
        let unpacked = crate::framed::Unpacked::new(Arc::clone(bucket.parts()));
        Arc::new(Self {
            bucket,
            pages: OnceLock::new(),
            dirs: crate::dir::Locks::new(),
            footprints: crate::footprint::State::new(),
            uploaders: tokio::sync::watch::channel(0).0,
            bucket_runtime: crate::upload::BucketRuntime::new(),
            durability_lags: Mutex::new(crate::durability::Lags::new()),
            hot_budget: crate::hot_budget::HotBudget::new(),
            left_unmade: Mutex::new(HashSet::new()),
            unpacked,
            deferred: Mutex::new(HashMap::new()),
            flush_turns: tokio::sync::Semaphore::new(FLUSH_TURNS),
        })
    }

    /// The process's default `local_cell` host context outside `madsim`.
    #[cfg(not(madsim))]
    pub fn process() -> &'static Arc<Self> {
        // Outside the simulation: single default host context for standalone CLIs and tests.
        static PROCESS: OnceLock<Arc<Host>> = OnceLock::new();
        PROCESS.get_or_init(|| Self::with_bucket(Arc::clone(bucket_cell::Host::process())))
    }

    /// The underlying `bucket_cell::Host`.
    pub fn bucket(&self) -> &Arc<bucket_cell::Host> {
        &self.bucket
    }

    /// This host's shared cell page cache, created on first use.
    pub fn pages(&self) -> &Arc<crate::pages::PageCache> {
        self.pages.get_or_init(|| crate::pages::PageCache::new(crate::pages::Options::default()))
    }

    /// This host's unpacked-part cache (sharing `bucket().parts()`).
    pub fn unpacked(&self) -> &Arc<crate::framed::Unpacked> {
        &self.unpacked
    }

    /// How many cells' uploaders run on this host.
    pub fn uploaders(&self) -> tokio::sync::watch::Receiver<usize> {
        crate::upload::uploaders_on(self)
    }

    /// How long this host's cells' commits waited to be made durable.
    pub fn durability_lags(&self) -> crate::durability::Lags {
        crate::durability::durability_lags_on(self)
    }

    /// Total bytes held in staged commit buffers on this host.
    pub fn hot_bytes(&self) -> u64 {
        crate::hot_budget::hot_bytes_on(self)
    }

    /// This host's bucket Tokio runtime.
    pub fn bucket_runtime(&self) -> Result<&tokio::runtime::Runtime, crate::upload::Failure> {
        crate::upload::bucket_runtime_on(self)
    }

    /// Runs `future` on this host's bucket runtime.
    pub fn block_on<F: std::future::Future>(
        &self,
        future: F,
    ) -> Result<F::Output, crate::upload::Failure> {
        crate::upload::block_on_host(self, future)
    }

    /// Runs `future` on this host's bucket runtime, panicking if the runtime cannot be made.
    pub fn wait_on<F: std::future::Future>(&self, future: F) -> F::Output {
        crate::upload::wait_on_host(self, future)
    }
}

/// Makes a new cell at `path` on `host`, which must be a directory holding no cell, as
/// `description` describes.
pub fn create_host_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
) -> Result<(), Error> {
    create_host_with_on(host, path, description, bucket, kind, |_| Ok(()))
}

/// [`create_host_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn create_host(
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
) -> Result<(), Error> {
    create_host_on(Host::process(), path, description, bucket, kind)
}

/// cladefs: makes a new cell at `path` on `host` as [`create_host_on`] does, `extra` writing what
/// else its directory holds into its making first, made durable with its description at once
/// ([`Making`](crate::Making), board 7420).
pub fn create_host_with_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    LocalCell::make_with(
        &HostDir::new_on(host, path)?,
        description,
        Some(bucket),
        Some(kind),
        None,
        extra,
    )
}

/// [`create_host_with_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn create_host_with(
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    create_host_with_on(Host::process(), path, description, bucket, kind, extra)
}

/// cladefs: makes a new cell at `path` on `host` as [`create_host_on`] does, a cell at the version
/// `version` of its cell.
pub fn create_host_at_version_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    version: u64,
) -> Result<(), Error> {
    LocalCell::make_copy(
        &HostDir::new_on(host, path)?,
        description,
        Some(bucket),
        Some(kind),
        Some(version),
    )
}

/// [`create_host_at_version_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn create_host_at_version(
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    version: u64,
) -> Result<(), Error> {
    create_host_at_version_on(Host::process(), path, description, bucket, kind, version)
}

/// cladefs: the cell at `path` on `host` is whole, as its maker made it ([`LocalCell::made`],
/// TASK-196): the file saying it is not goes, durably, its maker having let it go.
pub fn made_host_on(host: &Arc<Host>, path: &Path) -> Result<(), Error> {
    // cladefs: its durability deferred, its `UNMADE` file goes as it settles (board 7420).
    if crate::deferral::of_on(host, path).is_some_and(|deferral| deferral.mark_made()) {
        return Ok(());
    }
    let dir = HostDir::new_on(host, path)?;
    let made = match dir.remove(UNMADE) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    made.and_then(|()| dir.sync_dir("")).with_context(|| format!("making {} whole", path.display()))
}

/// [`made_host_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn made_host(path: &Path) -> Result<(), Error> {
    made_host_on(Host::process(), path)
}

/// cladefs: the directory at `path`, which a making that failed on `host` left, its removal
/// failing too, is no cell on `host`, whatever it looks like on the disk ([`unmade_host_on`]),
/// until it goes ([`remove_cell_dir_on`]) (board 10506).
///
/// cladefs: and marked unmade on its disk again, durably, its `UNMADE` file written back, so that a
/// restart, which forgets what this host knew, finds it unmade too (board 14798): memory alone
/// where even that fails, its disk failing.
pub fn left_unmade_on(host: &Host, path: &Path) {
    host.left_unmade.lock().unwrap().insert(crate::deferral::key(path));
    let marked = (|| {
        host_fs::File::create(path.join(UNMADE))?.sync_all()?;
        host_fs::sync_dir(path)
    })();
    if let Err(err) = marked {
        log::warn!("cladefs: marking {} unmade again: {err}", path.display());
    }
}

/// [`left_unmade_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn left_unmade(path: &Path) {
    left_unmade_on(Host::process(), path);
}

/// cladefs: whether `path` is a directory a cell's making left unmade on `host` (TASK-79.84,
/// TASK-196, board 10506). A `stat` that fails says neither: its error, which a caller removing
/// what is unmade must not take for "unmade", a whole cell's description unread (board 14795).
pub fn unmade_host_on(host: &Host, path: &Path) -> std::io::Result<bool> {
    if host.left_unmade.lock().unwrap().contains(&crate::deferral::key(path)) {
        return host_fs::is_dir(path);
    }
    // cladefs: whole here, its durability deferred (board 7420).
    if crate::deferral::made_here_on(host, path) {
        return Ok(false);
    }
    Ok(host_fs::is_dir(path)?
        && (!host_fs::exists(path.join(DESCRIPTION))? || host_fs::exists(path.join(UNMADE))?))
}

/// cladefs: whether `path` is a directory explicitly marked as an unfinished cell creation on
/// `host` (`left_unmade` or carrying the `unmade` marker file, and NOT `store.deleted`). Unlike
/// [`unmade_host_on`], this never treats an empty unmarked directory (such as one left by a failed
/// final `rmdir` in `remove_cell`) as an unmade creation (review 339 #2023).
pub fn unmade_marked_host_on(host: &Host, path: &Path) -> std::io::Result<bool> {
    if deleting_host(path)? {
        return Ok(false);
    }
    if host.left_unmade.lock().unwrap().contains(&crate::deferral::key(path)) {
        return host_fs::is_dir(path);
    }
    if crate::deferral::made_here_on(host, path) {
        return Ok(false);
    }
    Ok(host_fs::is_dir(path)? && host_fs::exists(path.join(UNMADE))?)
}

/// [`unmade_host_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn unmade_host(path: &Path) -> std::io::Result<bool> {
    unmade_host_on(Host::process(), path)
}

/// cladefs: places the cell at `path` on `host` (TASK-39.7, TASK-681).
pub fn place_host_on(host: &Arc<Host>, path: &Path, token: u64, force: bool) -> Result<(), Error> {
    let placed =
        HostDir::new_on(host, path).map_err(Error::new).and_then(|dir| place(&dir, token, force));
    placed.with_context(|| format!("placing {}", path.display()))
}

/// cladefs: writes the `PROMOTE_PREPARED_MARKER` durably in `path` on `host` so deleting an
/// ephemeral cell after an aborted promotion cleans up its unpromoted bucket `Head` (board 14975),
/// and optionally persists the placement `token` requested at prepare time so a subsequent
/// default-token cutover publishes that token even across daemon restarts (board 15005, review 236
/// finding 1224).
pub fn mark_promote_prepared_on(
    host: &Arc<Host>,
    path: &Path,
    token: Option<u64>,
) -> Result<(), Error> {
    let dir = HostDir::new_on(host, path)?;
    let content = match token {
        Some(t) if t != 0 => format!("token={t}\n"),
        _ => "1".to_owned(),
    };
    dir.replace(crate::PROMOTE_PREPARED_MARKER, content.as_bytes())
        .with_context(|| format!("marking {} promote-prepared", path.display()))?;
    dir.sync_dir("").with_context(|| format!("syncing {} promote-prepared", path.display()))?;
    Ok(())
}

/// cladefs: reads any placement token persisted in `PROMOTE_PREPARED_MARKER` on `path` (board
/// 15005, review 236 finding 1224). Returns `Ok(None)` when absent or when no explicit token was
/// recorded (legacy `"1"` or `0`).
pub fn read_promote_prepared_token_on(host: &Arc<Host>, path: &Path) -> Result<Option<u64>, Error> {
    let dir = HostDir::new_on(host, path)?;
    let file = match dir.open(crate::PROMOTE_PREPARED_MARKER, false) {
        Ok(file) => file,
        Err(err) if crate::dir::not_found(&err) => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("opening {} promote-prepared", path.display()));
        }
    };
    let size = file.size()? as usize;
    if size > 64 {
        return Err(Error::msg(format!(
            "{} promote-prepared marker too large ({size} bytes)",
            path.display()
        )));
    }
    let mut bytes = vec![0u8; size];
    file.read_at(&mut bytes, 0)
        .with_context(|| format!("reading {} promote-prepared", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("decoding {} promote-prepared", path.display()))?
        .trim();
    if text == "1" {
        return Ok(None);
    }
    let Some(raw) = text.strip_prefix("token=") else {
        return Err(Error::msg(format!(
            "corrupt promote-prepared marker in {}: {:?}",
            path.display(),
            text
        )));
    };
    let token: u64 = raw
        .parse()
        .with_context(|| format!("parsing token in {} promote-prepared", path.display()))?;
    if token == 0 {
        return Err(Error::msg(format!(
            "corrupt zero token in {} promote-prepared",
            path.display()
        )));
    }
    Ok(Some(token))
}

/// cladefs: writes `PROMOTING_MARKER` durably in `path` on `host` before swapping the bucket
/// `Head` so no VM can reopen and write new local commits to the ephemeral cell across the commit
/// point if the daemon crashes before `promote_host_dir_on` flips `store` (board 14975).
pub fn mark_promoting_on(host: &Arc<Host>, path: &Path) -> Result<(), Error> {
    let dir = HostDir::new_on(host, path)?;
    dir.replace(crate::PROMOTING_MARKER, b"1")
        .with_context(|| format!("marking {} promoting", path.display()))?;
    dir.sync_dir("").with_context(|| format!("syncing {} promoting", path.display()))?;
    Ok(())
}

/// cladefs: converts an ephemeral cell directory at `path` on `host` into a bucket-backed cell
/// directory after its bucket `Head` has been durably swapped to `last_commit` (board 14975).
pub fn promote_host_dir_on(
    host: &Arc<Host>,
    path: &Path,
    last_commit: Option<u64>,
    token: Option<u64>,
    capacity: Option<u64>,
) -> Result<(), Error> {
    let dir = HostDir::new_on(host, path)?;
    crate::cell::ephemeral::promote_dir(dir, last_commit, token, capacity)
        .with_context(|| format!("converting promoted cell directory {}", path.display()))
}

/// [`place_host_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn place_host(path: &Path, token: u64, force: bool) -> Result<(), Error> {
    place_host_on(Host::process(), path, token, force)
}

/// cladefs: places the cell in `dir` at the placement whose fencing token is `token`, its takings
/// forced if `force`, as [`place_host`] places a host's cell: its description rewritten, durably.
pub fn place<D: Dir>(dir: &D, token: u64, force: bool) -> Result<(), Error> {
    let file = dir.open(DESCRIPTION, false).context("opening the description")?;
    let mut text = vec![0; file.size()? as usize];
    file.read_at(&mut text, 0).context("reading the description")?;
    let mut described = CellFile::parse(std::str::from_utf8(&text)?)?;
    // A forced taking's report stays its placement's, which placing again at its token is.
    if described.token != Some(token) {
        described.forced_after = None;
    }
    described.token = Some(token);
    described.forced = force.then_some(token);
    let text = described.text_for_storage(crate::layout::storage_for_dir(dir))?;
    dir.replace(DESCRIPTION, text.as_bytes())?;
    dir.sync_dir("")?;
    Ok(())
}

/// cladefs: the fencing token of the placement of the cell at `path`, if it was placed
/// ([`place_host`]).
pub fn host_token(path: &Path) -> Result<Option<u64>, Error> {
    Ok(cell_file(path)?.token)
}

/// Deletes the cell at `path`, which no cell has open: `before` goes once that is found so, with
/// the cell, before its directory goes, to delete what keeps the cell elsewhere, as a
/// bucket does; then the directory, whole. A deletion that stopped partway is finished by deleting
/// again, which calls `before` again unless the directory's removal had begun. A directory with no
/// description is no cell, but what a cell's making left, or its removal: it goes, `before`
/// called for nothing. It fails while another process has the cell open, or this one.
pub async fn delete_host_on(
    host: &Arc<Host>,
    path: &Path,
    before: impl AsyncFnOnce(CellId) -> Result<(), Error>,
) -> Result<(), Error> {
    // cladefs: its disk work off the runtime's threads, `before` awaited between (TASK-685.3).
    use crate::upload::blocking;
    // A `stat` of its description that fails is no deletion part way: the cell's bucket side
    // would be left for good (board 14795).
    let described = blocking(|| host_fs::exists(path.join(DESCRIPTION)))
        .with_context(|| format!("a stat of {}'s description", path.display()))?;
    if !described {
        return blocking(|| remove_cell_dir_on(host, path));
    }
    let (cell, dir) = blocking(|| -> Result<_, Error> {
        let cell = host_cell(path)?;
        let dir = HostDir::new_on(host, path)?;
        dir.take().context("taking the cell directory")?;
        Ok((cell, dir))
    })?;
    // cladefs: once no cell of the directory is closing on `host`, holding no thread, as an
    // opening awaits it before its claim, which then waits for none (board 2946).
    crate::closed_on(host, path).await.context("waiting for the cell's close")?;
    let removed = match blocking(|| dir.claim().context("taking the cell directory")) {
        Err(err) => Err(err),
        Ok(()) => {
            let removed = match before(cell).await {
                Ok(()) => blocking(|| -> Result<(), Error> {
                    failpoint!("delete::cell");
                    remove_cell_dir_on(host, path)
                }),
                Err(err) => Err(err),
            };
            dir.unclaim();
            removed
        }
    };
    dir.let_go();
    removed
}

/// [`delete_host_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub async fn delete_host(
    path: &Path,
    before: impl AsyncFnOnce(CellId) -> Result<(), Error>,
) -> Result<(), Error> {
    delete_host_on(Host::process(), path, before).await
}

/// The name a cell's description goes by as its directory goes ([`remove_cell_dir_on`]): its
/// [`DESCRIPTION`]'s, `.deleted` after it.
pub(crate) const DELETED: &str = "store.deleted";

/// Removes the directory of the cell at `cell_dir` on `host`, unless it went already: whole, or so
/// that removing it again finishes it (TASK-79.77, TASK-539.3).
pub fn remove_cell_dir_on(host: &Host, cell_dir: &Path) -> Result<(), Error> {
    // cladefs: its durability deferred no more: gone (board 7420).
    crate::deferral::forget_on(host, cell_dir);
    let removed = crate::footprint::removing_on(host, cell_dir, || remove_cell(cell_dir));
    // cladefs: what a failed making left gone, its last step failing or not, what is made there
    // next is what it is. Known gone alone: a `stat` failing leaves it unmade.
    if matches!(host_fs::exists(cell_dir), Ok(false)) {
        host.left_unmade.lock().unwrap().remove(&crate::deferral::key(cell_dir));
    }
    removed
}

/// [`remove_cell_dir_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn remove_cell_dir(cell_dir: &Path) -> Result<(), Error> {
    remove_cell_dir_on(Host::process(), cell_dir)
}

/// cladefs: whether the directory at `path` is a cell's going ([`remove_cell_dir`]): its
/// description renamed, the rest going, a removal stopped part way among them, which removing it
/// again finishes (board 5730).
pub fn deleting_host(path: &Path) -> std::io::Result<bool> {
    host_fs::exists(path.join(DELETED))
}

/// cladefs: durably commits `cell_dir` to deletion by renaming `store` to `store.deleted` and
/// syncing `cell_dir` before any external reference (e.g. an ephemeral cell's parent GC reference)
/// is retired, so a crash or failure mid-retirement never leaves the cell openable (review 337
/// #2006/#2007).
pub fn commit_delete_host(cell_dir: &Path) -> std::io::Result<()> {
    let from = cell_dir.join(DESCRIPTION);
    let to = cell_dir.join(DELETED);
    match host_fs::rename(&from, &to) {
        Ok(()) => host_fs::sync_dir(cell_dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if host_fs::exists(&to)? {
                host_fs::sync_dir(cell_dir)?;
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// cladefs: removes `local-checkpoint` from `cell_dir` (ignoring `NotFound`) and syncs `cell_dir`
/// once an ephemeral fork's parent bucket reference has been retired, before unlinking the journal
/// entry so subsequent retries can distinguish completed retirement from pending retirement even
/// without the original journal (review 339 #2021).
pub fn remove_local_checkpoint_host(cell_dir: &Path) -> std::io::Result<()> {
    match host_fs::remove_file(cell_dir.join(crate::layout::LOCAL_CHECKPOINT)) {
        Ok(()) => host_fs::sync_dir(cell_dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// cladefs: if `cell_dir` has a `store.deleted` description (a deletion committed by
/// [`commit_delete_host`] or [`remove_cell_dir_on`]) for an ephemeral cell, returns its
/// `(CellId, Option<bucket_url>)`; returns `Ok(None)` if `store.deleted` is absent or belongs to a
/// bucket-backed cell. Refuses symlinks, non-regular files, and oversized descriptions (review 337
/// #2006/#2007, review 341 #2029).
pub fn host_deleted_ephemeral_cell(
    cell_dir: &Path,
) -> Result<Option<(CellId, Option<String>)>, Error> {
    let deleted = cell_dir.join(DELETED);
    let text = match read_bounded_description(&deleted) {
        Ok(text) => text,
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(None);
        }
        Err(err) => {
            return Err(
                err.context(format!("reading {}'s deleted description", cell_dir.display()))
            );
        }
    };
    let parsed = CellFile::parse(&text)?;
    Ok(parsed.ephemeral.then_some((parsed.cell, parsed.bucket)))
}

/// cladefs: if `cell_dir` has a `store.deleted` description for a bucket-backed cell (an
/// interrupted `DropCell` or `DeleteCell` committed by [`remove_cell_dir_on`]), returns its
/// `(CellId, Option<placement_token>, Option<version>, Option<bucket_url>)`; returns `Ok(None)` if
/// `store.deleted` is absent or belongs to an ephemeral cell (board 15630).
pub fn host_deleted_bucket_cell(
    cell_dir: &Path,
) -> Result<Option<(CellId, Option<u64>, Option<u64>, Option<String>)>, Error> {
    let deleted = cell_dir.join(DELETED);
    let text = match read_bounded_description(&deleted) {
        Ok(text) => text,
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(None);
        }
        Err(err) => {
            return Err(
                err.context(format!("reading {}'s deleted description", cell_dir.display()))
            );
        }
    };
    let parsed = CellFile::parse(&text)?;
    Ok((!parsed.ephemeral).then_some((parsed.cell, parsed.token, parsed.version, parsed.bucket)))
}

/// What `store.deleted` inside a locked [`TombstonedDir`] describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletedKind {
    /// No `store.deleted` file exists inside the locked directory.
    None,
    /// `store.deleted` belongs to an ephemeral cell.
    Ephemeral(CellId, Option<String>),
    /// `store.deleted` belongs to a bucket-backed cell.
    Bucket { cell: CellId, token: Option<u64>, version: Option<u64>, bucket: Option<String> },
}

/// Exclusively locked, descriptor-bound handle to a tombstoned or unmarked cell directory lacking
/// a live `store` (board 15630, hotbed review 404 #2462, hotbed review 405 #2472).
///
/// On Unix outside `madsim`, holds an open `O_DIRECTORY | O_NOFOLLOW` descriptor with a
/// non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` plus an in-process [`HostDir`] claim across
/// bucket I/O. All metadata reads (`store`, `store.deleted`, `unmade`) and entry removals operate
/// directly via `openat`/`fstatat`/`unlinkat` on that descriptor so a concurrent replacement cell
/// at the same path can never have its files renamed or unlinked.
pub struct TombstonedDir {
    path: PathBuf,
    id: (u64, u64),
    #[cfg(all(unix, not(madsim)))]
    fd: std::os::fd::OwnedFd,
    dir: DiskDir,
    claimed: bool,
}

impl Drop for TombstonedDir {
    fn drop(&mut self) {
        if self.claimed {
            self.dir.unclaim();
            self.dir.let_go();
            self.claimed = false;
        }
    }
}

impl TombstonedDir {
    /// Opens and exclusively locks `path` as a tombstoned/unmarked directory (containing no live
    /// `store`). Returns `Ok(None)` if `path` does not exist, or an `EBUSY` I/O error if another
    /// deleter holds the lock, `path` was replaced before locking, or a live `store` is present.
    pub fn lock_on(host: &Arc<Host>, path: &Path) -> Result<Option<Self>, Error> {
        #[cfg(all(unix, not(madsim)))]
        {
            use host_fs::MetadataExt as _;
            use std::os::fd::AsRawFd as _;

            let Some(fd) = open_dir_fd(path)? else {
                return Ok(None);
            };
            flock_exclusive_nb(fd.as_raw_fd())?;
            let id = fstat_dev_ino(fd.as_raw_fd())?;
            match host_fs::symlink_metadata(path) {
                Ok(meta) if (meta.dev(), meta.ino()) == id => {}
                Ok(_) => return Err(io_ebusy("directory was replaced before locking").into()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            }
            let dir = match DiskDir::new_on(host, path) {
                Ok(dir) => dir,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            if dir.id() != id {
                return Err(io_ebusy("directory was replaced before claim").into());
            }
            dir.take().context("taking tombstoned cell directory")?;
            if let Err(err) = dir.claim() {
                dir.let_go();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(io_ebusy("cell directory is claimed in this process").into());
                }
                return Err(Error::from(err).context("claiming tombstoned cell directory"));
            }
            let handle = Self { path: path.to_owned(), id, fd, dir, claimed: true };
            if fstatat_exists(handle.fd.as_raw_fd(), c"store")? {
                return Err(io_ebusy("live store exists in directory").into());
            }
            Ok(Some(handle))
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            use host_fs::MetadataExt as _;

            let id = match host_fs::symlink_metadata(path) {
                Ok(meta) => (meta.dev(), meta.ino()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            let dir = match DiskDir::new_on(host, path) {
                Ok(dir) => dir,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            if dir.id() != id {
                return Err(io_ebusy("directory was replaced before claim").into());
            }
            dir.take().context("taking tombstoned cell directory")?;
            if let Err(err) = dir.claim() {
                dir.let_go();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(io_ebusy("cell directory is claimed in this process").into());
                }
                return Err(Error::from(err).context("claiming tombstoned cell directory"));
            }
            let handle = Self { path: path.to_owned(), id, dir, claimed: true };
            if host_fs::exists(path.join(DESCRIPTION))? {
                return Err(io_ebusy("live store exists in directory").into());
            }
            Ok(Some(handle))
        }
    }

    /// Reads and parses `store.deleted` directly from this locked directory handle.
    pub fn deleted_kind(&self) -> Result<DeletedKind, Error> {
        #[cfg(all(unix, not(madsim)))]
        let text = {
            use std::os::fd::AsRawFd as _;
            read_bounded_description_at(self.fd.as_raw_fd(), c"store.deleted", &self.path)?
        };
        #[cfg(not(all(unix, not(madsim))))]
        let text = match read_bounded_description(&self.path.join(DELETED)) {
            Ok(text) => Some(text),
            Err(err)
                if err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                None
            }
            Err(err) => {
                return Err(
                    err.context(format!("reading {}'s deleted description", self.path.display()))
                );
            }
        };
        let Some(text) = text else {
            return Ok(DeletedKind::None);
        };
        let parsed = CellFile::parse(&text)?;
        if parsed.ephemeral {
            Ok(DeletedKind::Ephemeral(parsed.cell, parsed.bucket))
        } else {
            Ok(DeletedKind::Bucket {
                cell: parsed.cell,
                token: parsed.token,
                version: parsed.version,
                bucket: parsed.bucket,
            })
        }
    }

    /// Whether this locked directory is explicitly marked as an unfinished cell creation
    /// (`left_unmade` or carrying the `unmade` marker file inside this directory descriptor, and
    /// NOT `store.deleted`).
    pub fn unmade_marked(&self, host: &Host) -> std::io::Result<bool> {
        #[cfg(all(unix, not(madsim)))]
        {
            use std::os::fd::AsRawFd as _;
            if fstatat_exists(self.fd.as_raw_fd(), c"store.deleted")? {
                return Ok(false);
            }
            if host.left_unmade.lock().unwrap().contains(&crate::deferral::key(&self.path)) {
                return Ok(true);
            }
            if crate::deferral::made_here_on(host, &self.path) {
                return Ok(false);
            }
            fstatat_exists(self.fd.as_raw_fd(), c"unmade")
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            unmade_marked_host_on(host, &self.path)
        }
    }

    /// Removes all contents of this locked directory descriptor (without ever re-resolving or
    /// renaming any file by path) and then unlinks the directory itself only if `self.path` still
    /// refers to the exact same `(dev, ino)`. Refuses with `EBUSY` if a live `store` appeared, if
    /// the tombstone does not match `expected_cell`, or if `self.path` was replaced by another
    /// directory inode.
    pub fn remove(self, host: &Host, expected_cell: Option<CellId>) -> Result<(), Error> {
        #[cfg(all(unix, not(madsim)))]
        {
            use host_fs::MetadataExt as _;
            use std::os::fd::AsRawFd as _;

            let fd = self.fd.as_raw_fd();
            if fstatat_exists(fd, c"store")? {
                return Err(io_ebusy("live store appeared in locked directory").into());
            }
            match (expected_cell, self.deleted_kind()?) {
                (Some(cell), DeletedKind::Bucket { cell: found, .. }) if found == cell => {}
                (Some(_), DeletedKind::None) => {}
                (None, DeletedKind::None) => {}
                _ => return Err(io_ebusy("conflicting tombstone in locked directory").into()),
            }
            // Check path identity BEFORE mutating footprint/deferral so a replacement at
            // `self.path` never loses its deferral or footprint tracking.
            let mut path_matches = match host_fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == self.id => true,
                Ok(_) => false,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if !path_matches {
                // Still unlink any residual entries inside our own locked directory fd (never
                // touching the replacement path), then report `EBUSY` if a replacement exists at
                // `self.path` (or `Ok(())` if `self.path` is already gone).
                let _ = remove_dir_entries_at(fd, Some(c"store.deleted"));
                let _ = unlinkat_ignore_enoent(fd, c"store.deleted", 0);
                return match host_fs::symlink_metadata(&self.path) {
                    Ok(_) => Err(io_ebusy("directory at path was replaced").into()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err.into()),
                };
            }
            crate::deferral::forget_on(host, &self.path);
            let removed = crate::footprint::removing_on(host, &self.path, || {
                remove_dir_entries_at(fd, Some(c"store.deleted"))?;
                unlinkat_ignore_enoent(fd, c"store.deleted", 0)?;
                // Re-verify `(dev, ino)` right before `rmdir`; POSIX guarantees `rmdir` never
                // removes a non-empty directory even if a replacement raced in after this check.
                match host_fs::symlink_metadata(&self.path) {
                    Ok(meta) if (meta.dev(), meta.ino()) == self.id => {}
                    Ok(_) => {
                        path_matches = false;
                        return Err(io_ebusy("directory at path was replaced").into());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                }
                match host_fs::remove_dir(&self.path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err)
                        if err.raw_os_error() == Some(libc::ENOTEMPTY)
                            || err.raw_os_error() == Some(libc::EEXIST) =>
                    {
                        return Err(io_ebusy("replacement directory is non-empty").into());
                    }
                    Err(err) => return Err(err.into()),
                }
                host_fs::sync_dir(parent(&self.path)).map_err(Error::from)
            });
            if path_matches && matches!(host_fs::exists(&self.path), Ok(false)) {
                host.left_unmade.lock().unwrap().remove(&crate::deferral::key(&self.path));
            }
            removed
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            use host_fs::MetadataExt as _;
            match host_fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == self.id => {}
                Ok(_) => return Err(io_ebusy("directory at path was replaced").into()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err.into()),
            }
            if host_fs::exists(self.path.join(DESCRIPTION))? {
                return Err(io_ebusy("live store appeared in locked directory").into());
            }
            match (expected_cell, self.deleted_kind()?) {
                (Some(cell), DeletedKind::Bucket { cell: found, .. }) if found == cell => {}
                (Some(_), DeletedKind::None) => {}
                (None, DeletedKind::None) => {}
                _ => return Err(io_ebusy("conflicting tombstone in locked directory").into()),
            }
            remove_cell_dir_on(host, &self.path)
        }
    }
}

fn io_ebusy(msg: &'static str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        format!("{msg} ({})", std::io::Error::from_raw_os_error(libc::EBUSY)),
    )
}

#[cfg(all(unix, not(madsim)))]
fn open_dir_fd(path: &Path) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd as _;

    let c_path = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `raw` is a freshly opened valid file descriptor.
    Ok(Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) }))
}

#[cfg(all(unix, not(madsim)))]
fn flock_exclusive_nb(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `fd` is a valid open directory descriptor.
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(io_ebusy("directory is locked by another deleter"));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn fstat_dev_ino(fd: std::os::fd::RawFd) -> std::io::Result<(u64, u64)> {
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is a valid mutable `libc::stat`.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}

#[cfg(all(unix, not(madsim)))]
fn fstatat_exists(dir_fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<bool> {
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is valid, `name` is NUL-terminated, and `st` is valid mutable storage.
    if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(true)
}

#[cfg(all(unix, not(madsim)))]
fn read_bounded_description_at(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
    display_dir: &Path,
) -> Result<Option<String>, Error> {
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;

    // SAFETY: `dir_fd` is a valid open directory fd and `name` is NUL-terminated.
    let raw = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(Error::from(err)
            .context(format!("opening {}'s deleted description", display_dir.display())));
    }
    // SAFETY: `raw` is a freshly opened valid file descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(raw) };
    let meta = file.metadata()?;
    if !meta.is_file() {
        anyhow::bail!("{}/{} is not a regular file", display_dir.display(), DELETED);
    }
    if meta.len() > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!(
            "{}/{} exceeds {} byte description limit ({} bytes)",
            display_dir.display(),
            DELETED,
            crate::MAX_DESCRIPTION_BYTES,
            meta.len()
        );
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(crate::MAX_DESCRIPTION_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!(
            "{}/{} grew past {} byte description limit",
            display_dir.display(),
            DELETED,
            crate::MAX_DESCRIPTION_BYTES
        );
    }
    let text = String::from_utf8(bytes)
        .with_context(|| format!("decoding {}/{} as UTF-8", display_dir.display(), DELETED))?;
    Ok(Some(text))
}

#[cfg(all(unix, not(madsim)))]
fn unlinkat_ignore_enoent(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: `dir_fd` is a valid open directory fd and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn remove_dir_entries_at(
    dir_fd: std::os::fd::RawFd,
    skip: Option<&std::ffi::CStr>,
) -> std::io::Result<()> {
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    // SAFETY: `dir_fd` is a valid open directory fd.
    let duped = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Reset directory stream offset to the start before `fdopendir`.
    // SAFETY: `duped` is a valid directory fd.
    let _ = unsafe { libc::lseek(duped, 0, libc::SEEK_SET) };
    // SAFETY: `fdopendir` takes ownership of `duped` on success.
    let dirp = unsafe { libc::fdopendir(duped) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `duped` must be closed manually.
        unsafe { libc::close(duped) };
        return Err(err);
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `fdopendir` and is closed once.
            unsafe { libc::closedir(self.0) };
        }
    }
    let guard = DirGuard(dirp);
    let mut names: Vec<CString> = Vec::new();
    loop {
        // SAFETY: `guard.0` is a valid open `DIR*`.
        let entry = unsafe { libc::readdir(guard.0) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated entry name inside `entry`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name == c"." || name == c".." || skip == Some(name) {
            continue;
        }
        names.push(name.to_owned());
    }
    drop(guard);

    for name in names {
        // SAFETY: `libc::stat` is plain old data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is valid, `name` is NUL-terminated, and `st` is valid mutable storage.
        if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(err);
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            // SAFETY: `dir_fd` and `name` are valid; `O_NOFOLLOW | O_DIRECTORY` avoids symlinks.
            let child = unsafe {
                libc::openat(
                    dir_fd,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(err);
            }
            // SAFETY: `child` is a freshly opened valid directory descriptor.
            let child = unsafe { std::os::fd::OwnedFd::from_raw_fd(child) };
            remove_dir_entries_at(child.as_raw_fd(), None)?;
            drop(child);
            unlinkat_ignore_enoent(dir_fd, &name, libc::AT_REMOVEDIR)?;
        } else {
            unlinkat_ignore_enoent(dir_fd, &name, 0)?;
        }
    }
    Ok(())
}

/// Removes the directory of the cell at `cell_dir`, as [`remove_cell_dir`] says.
fn remove_cell(cell_dir: &Path) -> Result<(), Error> {
    let name = DELETED;
    let deleted = cell_dir.join(name);
    let removing = || -> std::io::Result<()> {
        match removals::rename(&cell_dir.join(DESCRIPTION), &deleted) {
            Ok(()) => removals::sync_dir(cell_dir)?,
            // Going already, or no cell: a deletion that stopped, or a making that did.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let entries = match host_fs::read_dir(cell_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            entries => Some(entries?),
        };
        for entry in entries.into_iter().flatten() {
            let entry = entry?;
            if entry.file_name() == *name {
                continue;
            }
            remove(match entry.file_type()?.is_dir() {
                true => removals::remove_dir_all(&entry.path()),
                false => removals::remove_file(&entry.path()),
            })?;
        }
        remove(removals::remove_file(&deleted))?;
        remove(removals::remove_dir(cell_dir))?;
        // Gone durably, the directory it was in synced.
        removals::sync_dir(parent(cell_dir))
    };
    removing().with_context(|| format!("removing {}", cell_dir.display()))
}

/// The directory `path` is in.
fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The changes a deletion makes to the host's file system as it removes a cell directory
/// ([`remove_cell_dir`]): std's, each a step, which a test records, and stops after a number of, as
/// a crash would stop them (TASK-79.77).
mod removals {
    use std::io;
    use std::path::Path;

    /// What a step changes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Change {
        /// A file renamed to the path.
        Renamed,
        /// The file or directory at the path removed.
        Removed,
        /// The directory at the path's entries made durable.
        Synced,
    }

    /// Renames the file at `from` to `to`.
    pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
        step(Change::Renamed, to)?;
        host_fs::rename(from, to)
    }

    /// Removes the file at `path`.
    pub(super) fn remove_file(path: &Path) -> io::Result<()> {
        step(Change::Removed, path)?;
        host_fs::remove_file(path)
    }

    /// Removes the empty directory at `path`.
    pub(super) fn remove_dir(path: &Path) -> io::Result<()> {
        step(Change::Removed, path)?;
        host_fs::remove_dir(path)
    }

    /// Removes the directory at `path`, and all it holds.
    pub(super) fn remove_dir_all(path: &Path) -> io::Result<()> {
        step(Change::Removed, path)?;
        host_fs::remove_dir_all(path)
    }

    /// Makes the entries of the directory at `path` durable.
    pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
        step(Change::Synced, path)?;
        host_fs::File::open(path)?.sync_all()
    }

    /// Goes on to the step that makes `change` at `path`: at once, but in a test.
    #[cfg(not(test))]
    fn step(_: Change, _: &Path) -> io::Result<()> {
        Ok(())
    }

    #[cfg(test)]
    use super::tests::step;
}

/// What removing something gave, but for its being gone already.
fn remove(removed: std::io::Result<()>) -> std::io::Result<()> {
    match removed {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// The ID of the cell at `path`, as its description names it.
pub fn host_cell(path: &Path) -> Result<CellId, Error> {
    Ok(cell_file(path)?.cell)
}

/// cladefs: the URL of the bucket the cell at `path` keeps its cell in, as its description names
/// it: none for a cell of memory's, which names none (TASK-165.6).
pub fn host_bucket(path: &Path) -> Result<Option<String>, Error> {
    Ok(cell_file(path)?.bucket)
}

/// cladefs: the version of its cell the cell at `path` is at, if it is one.
pub fn host_version(path: &Path) -> Result<Option<u64>, Error> {
    Ok(cell_file(path)?.version)
}

/// cladefs: whether the cell at `path` is an ephemeral cell's (doc-25, TASK-698.3), as its
/// description says.
pub fn host_ephemeral(path: &Path) -> Result<bool, Error> {
    Ok(cell_file(path)?.ephemeral)
}

/// cladefs: the kind of the cell at `path`, if its description names one (doc-20).
pub fn host_kind(path: &Path) -> Result<Option<Kind>, Error> {
    Ok(cell_file(path)?.kind)
}

/// cladefs: the local checkpoint of the ephemeral cell at `path` on `host`, if it is one (doc-25,
/// TASK-698.3): what deleting it reads its reference of.
pub fn host_local_checkpoint_on(
    host: &Arc<Host>,
    path: &Path,
) -> Result<Option<crate::LocalCheckpoint>, Error> {
    if !cell_file(path)?.ephemeral {
        return Ok(None);
    }
    crate::LocalCheckpoint::read(&HostDir::new_on(host, path)?).map(Some)
}

/// [`host_local_checkpoint_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn host_local_checkpoint(path: &Path) -> Result<Option<crate::LocalCheckpoint>, Error> {
    host_local_checkpoint_on(Host::process(), path)
}

/// cladefs: makes a new ephemeral cell at `path` on `host` (doc-25, TASK-698.3).
pub fn create_host_ephemeral_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    checkpoint: &crate::LocalCheckpoint,
    encrypting: impl bucket_cell::layout::KeyArg,
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    LocalCell::make_ephemeral(
        &HostDir::new_on(host, path)?,
        description,
        Some(bucket),
        Some(kind),
        checkpoint,
        encrypting,
        extra,
    )
}

/// [`create_host_ephemeral_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn create_host_ephemeral(
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    checkpoint: &crate::LocalCheckpoint,
    encrypting: (&extent_frame::Secret, extent_frame::KeyId),
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    create_host_ephemeral_on(
        Host::process(),
        path,
        description,
        bucket,
        kind,
        checkpoint,
        encrypting,
        extra,
    )
}

/// Reads a cell description (`store` or `store.deleted`) without following symlinks, refusing
/// non-regular files and files exceeding [`crate::MAX_DESCRIPTION_BYTES`] before allocating or
/// parsing (review 333 #1980).
fn read_bounded_description(path: &Path) -> Result<String, Error> {
    use host_fs::OpenOptionsExt as _;
    use std::io::Read as _;
    let file = host_fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    if meta.len() > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!(
            "{} exceeds {} byte description limit ({} bytes)",
            path.display(),
            crate::MAX_DESCRIPTION_BYTES,
            meta.len()
        );
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(crate::MAX_DESCRIPTION_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!(
            "{} grew past {} byte description limit",
            path.display(),
            crate::MAX_DESCRIPTION_BYTES
        );
    }
    String::from_utf8(bytes).with_context(|| format!("decoding {} as UTF-8", path.display()))
}

/// The description of the cell whose directory is `cell_dir`.
pub(crate) fn cell_file(cell_dir: &Path) -> Result<CellFile, Error> {
    let text = read_bounded_description(&cell_dir.join(DESCRIPTION))
        .with_context(|| format!("reading {}'s description", cell_dir.display()))?;
    CellFile::parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostDir, Options};
    use anyhow::anyhow;
    use removals::Change;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use storage_device::ExtentId;

    const BLOCK: usize = 4096;

    /// The bucket the tests' cells name, which nothing here reaches.
    const BUCKET: &str = "memory:///host";

    /// The steps of this thread's deletions' removals ([`removals`]): those taken, and how many
    /// more may be, if limited.
    #[derive(Default)]
    struct Steps {
        taken: Vec<(Change, PathBuf)>,
        left: Option<usize>,
    }

    thread_local! {
        static STEPS: RefCell<Steps> = RefCell::default();
    }

    /// Takes the step that makes `change` at `path`, recording it; or fails, as a crash would stop
    /// it, once the steps allowed are taken ([`stop_after`]).
    pub(super) fn step(change: Change, path: &Path) -> std::io::Result<()> {
        STEPS.with_borrow_mut(|steps| {
            match &mut steps.left {
                Some(0) => return Err(std::io::Error::other("stopped")),
                Some(left) => *left -= 1,
                None => {}
            }
            steps.taken.push((change, path.to_owned()));
            Ok(())
        })
    }

    /// Stops this thread's deletions' removals after `left` more steps, or never if `None`.
    fn stop_after(left: Option<usize>) {
        STEPS.with_borrow_mut(|steps| steps.left = left);
    }

    /// The steps this thread's deletions' removals took since this was last asked.
    fn taken() -> Vec<(Change, PathBuf)> {
        STEPS.with_borrow_mut(|steps| std::mem::take(&mut steps.taken))
    }

    /// The cell at `path`, opened where the bucket holds nothing of its cell.
    fn open(path: &Path) -> Result<LocalCell<HostDir>, Error> {
        host_fs::may_block(|| LocalCell::open(HostDir::new(path)?, Options::default()))
    }

    /// A cell at `cell` in `temp`, holding an extent: its path.
    async fn stored(temp: &Path) -> PathBuf {
        let path = temp.join("cell");
        let cell = host_fs::may_block(|| {
            host_fs::create_dir(&path).unwrap();
            let description = Description {
                block_size: BLOCK as u32,
                capacity: 1 << 20,
                cell: bucket_cell::layout::test_cell(3),
            };
            create_host(&path, description, BUCKET, bucket_cell::cell::Kind::RemovedFxfs).unwrap();
            let cell = LocalCell::recover_unmade(HostDir::new(&path).unwrap()).unwrap();
            let cell = cell
                .open(Options::default(), crate::Opening::new(bucket_cell::layout::test_cell(3)))
                .unwrap();
            cell.made().unwrap();
            cell
        });
        cell.write(ExtentId::new(3, 0), 0, &[7; BLOCK]).await.unwrap();
        cell.commit(None).await.unwrap();
        path
    }

    /// Board 14798: a cell's making that failed after it was made whole, its removal failing too,
    /// is unmade on the disk as well as in the host's memory: a restart, a host of no memory of it,
    /// finds it unmade, not a cell.
    #[tokio::test(flavor = "multi_thread")]
    async fn makings_left_unmade_stay_unmade_across_a_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        assert!(!host_fs::may_block(|| unmade_host(&path)).unwrap());
        host_fs::may_block(|| left_unmade_on(&Host::new(), &path));
        let restarted = Host::new();
        assert!(host_fs::may_block(|| unmade_host_on(&restarted, &path)).unwrap());
    }

    /// Board 14795: a whole cell whose description can't be stat'd (a failing disk's `EIO`; a link
    /// to itself here, `ELOOP`) is neither unmade nor a deletion part way: asking fails, and a
    /// deletion fails before it removes anything or skips deleting the cell elsewhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn cells_whose_description_stat_fails_are_neither_unmade_nor_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        host_fs::may_block(|| {
            host_fs::rename(path.join(DESCRIPTION), path.join("store.real")).unwrap();
            std::os::unix::fs::symlink(DESCRIPTION, path.join(DESCRIPTION)).unwrap();
        });
        let unmade = host_fs::may_block(|| unmade_host(&path)).map_err(|err| err.raw_os_error());
        assert_eq!(unmade, Err(Some(libc::ELOOP)));
        let called = std::cell::Cell::new(false);
        let deleted = delete_host(&path, async |_| Ok(called.set(true))).await;
        assert!(format!("{:#}", deleted.unwrap_err()).contains("a stat of"));
        assert_eq!(
            (
                called.get(),
                host_fs::may_block(|| host_fs::exists(path.join("store.real"))).unwrap()
            ),
            (false, true)
        );
    }

    /// A deletion that stopped partway, its description renamed and part of the rest gone, is
    /// finished by deleting again, which calls nothing to delete the cell elsewhere; and so is
    /// a directory a cell's making left before its description, holding files of no cell's.
    #[tokio::test(flavor = "multi_thread")]
    async fn stopped_deletions_finish() {
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        host_fs::may_block(|| {
            host_fs::rename(path.join(DESCRIPTION), path.join("store.deleted")).unwrap();
            host_fs::remove_dir_all(path.join(crate::layout::LOGS)).unwrap();
        });
        delete_host(&path, async |_| Err(anyhow!("called"))).await.unwrap();
        assert!(!host_fs::may_block(|| host_fs::exists(&path).unwrap()));

        let unmade = temp.path().join("unmade");
        host_fs::may_block(|| {
            host_fs::create_dir_all(unmade.join("segments")).unwrap();
            host_fs::write(unmade.join("stray"), "").unwrap();
        });
        delete_host(&unmade, async |_| Err(anyhow!("called"))).await.unwrap();
        assert!(!host_fs::may_block(|| host_fs::exists(&unmade).unwrap()));
    }

    /// A deletion calls `before` with the cell, while the cell is open nowhere, before
    /// its directory goes: one `before` stopped leaves the cell, which deleting again finishes.
    /// One of a cell open in this process fails, calling nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn deletions_delete_their_cell_elsewhere_first() {
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        let opened = open(&path).unwrap();
        let refused = delete_host(&path, async |_| Err(anyhow!("called"))).await;
        assert!(
            refused.is_err()
                && host_fs::may_block(|| host_fs::exists(path.join(DESCRIPTION)).unwrap()),
            "{refused:?}"
        );
        drop(opened);
        let stopped = delete_host(&path, async |cell| Err(anyhow!("stopped at {cell}"))).await;
        assert_eq!(stopped.map_err(|err| err.to_string()), Err("stopped at 1/3".to_owned()));
        assert!(open(&path).is_ok(), "a cell stopped opens no more");
        let called = std::cell::Cell::new(None);
        delete_host(&path, async |cell| Ok(called.set(Some(cell)))).await.unwrap();
        assert_eq!(
            (called.get(), host_fs::may_block(|| host_fs::exists(&path).unwrap())),
            (Some(bucket_cell::layout::test_cell(3)), false)
        );
    }

    /// TASK-79.77: a deletion stopped at any step is finished by deleting again, which leaves
    /// nothing of the cell: one stopped before the cell went elsewhere, and one stopped before
    /// each step of the removals that follow ([`removals`]), as a crash would stop them.
    #[tokio::test(flavor = "multi_thread")]
    async fn deletions_stopped_at_any_step_finish() {
        // Stopped where it was stopped, and not before, by anything else.
        let stopped = |deleted: Result<(), Error>, at: &str| {
            let err = deleted.expect_err(&format!("went on {at}"));
            assert_eq!(err.root_cause().to_string(), "stopped", "stopped {at}: {err:#}");
        };
        let finished = async |temp: &Path, path: &Path, at: &str| {
            delete_host(path, async |_| Ok(()))
                .await
                .unwrap_or_else(|err| panic!("stopped {at}: {err:#}"));
            let left: Vec<_> = host_fs::may_block(|| host_fs::read_dir(temp).unwrap().collect());
            assert_eq!(left.len(), 0, "stopped {at}: {left:?} left");
        };
        let at = "before the cell went";
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        stopped(delete_host(&path, async |_| Err(anyhow!("stopped"))).await, at);
        finished(temp.path(), &path, at).await;
        // The removals' steps, as a deletion stopped at none takes them.
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        taken();
        delete_host(&path, async |_| Ok(())).await.unwrap();
        for (stop, (change, at)) in taken().into_iter().enumerate() {
            let at = format!("before step {stop}, {change:?} {:?}", at.file_name().unwrap());
            let temp = tempfile::tempdir().unwrap();
            let path = stored(temp.path()).await;
            stop_after(Some(stop));
            let deleted = delete_host(&path, async |_| Ok(())).await;
            stop_after(None);
            stopped(deleted, &at);
            finished(temp.path(), &path, &at).await;
        }
    }

    /// TASK-79.77: a deletion renames the cell's description first, durably, so that the
    /// directory is no cell from then on, and removes the directory durably, the directory it
    /// was in synced, last.
    #[tokio::test(flavor = "multi_thread")]
    async fn deletions_remove_the_cell_directory_durably() {
        let temp = tempfile::tempdir().unwrap();
        let path = stored(temp.path()).await;
        let parent = super::parent(&path).to_owned();
        taken();
        delete_host(&path, async |_| Ok(())).await.unwrap();
        let steps = taken();
        let removed = |at: PathBuf| {
            steps.iter().position(|(change, step)| *change == Change::Removed && *step == at)
        };
        assert_eq!(steps[0], (Change::Renamed, path.join("store.deleted")));
        assert_eq!(steps[1], (Change::Synced, path.clone()));
        assert_eq!(
            &steps[steps.len() - 3..],
            [
                (Change::Removed, path.join("store.deleted")),
                (Change::Removed, path.clone()),
                (Change::Synced, parent.clone()),
            ]
        );
        let (segments, description) = (path.join("segments"), path.join("store.deleted"));
        assert!(removed(segments).unwrap() < removed(description).unwrap());
    }
}
