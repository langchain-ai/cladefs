// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cells in directories of the host's, as cladefs's images and cladefsd's cells are: a directory
//! holds one cell (TASK-165.7). Forks, versions and deletions are the bucket's,
//! which the cell's description names: the cell makes nothing of them but the commit that names
//! a version ([`LocalCell::commit_version`]).

use crate::cell::{LocalCell, UNMADE};
use crate::dir::{Dir, File as _, HostDir};
use crate::layout::{CellFile, DESCRIPTION, Description};
use anyhow::{Context as _, Error};
use bucket_cell::cell::Kind;
use extent_frame::segment::CellId;
use std::collections::HashMap;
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
    pub(crate) bucket_threads: std::sync::atomic::AtomicUsize,
    pub(crate) durability_lags: Mutex<crate::durability::Lags>,
    pub(crate) hot_budget: Arc<crate::hot_budget::HotBudget>,
    pub(crate) left_unmade: Mutex<HashMap<PathBuf, Option<(u64, u64)>>>,
    unpacked: Arc<crate::framed::Unpacked>,
    pub(crate) deferred: Mutex<HashMap<PathBuf, Arc<crate::deferral::Deferral>>>,
    pub(crate) flush_turns: tokio::sync::Semaphore,
    /// cladefs: what its cells' openings left, their takings and their cells unborn, which their
    /// next openings here go on from (board 16305).
    pub(crate) takings: crate::takings::Takings,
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
            bucket_threads: std::sync::atomic::AtomicUsize::new(0),
            durability_lags: Mutex::new(crate::durability::Lags::new()),
            hot_budget: crate::hot_budget::HotBudget::new(),
            left_unmade: Mutex::new(HashMap::new()),
            unpacked,
            deferred: Mutex::new(HashMap::new()),
            flush_turns: tokio::sync::Semaphore::new(FLUSH_TURNS),
            takings: crate::takings::Takings::default(),
        })
    }

    /// The process's default `local_cell` host context outside `madsim`.
    #[cfg(not(madsim))]
    pub fn process() -> &'static Arc<Self> {
        // Outside the simulation: single default host context for standalone CLIs and tests.
        static PROCESS: OnceLock<Arc<Host>> = OnceLock::new();
        PROCESS.get_or_init(|| Self::with_bucket(Arc::clone(bucket_cell::Host::process())))
    }

    /// cladefs: has `told` called with each cell made here whose head was made after its last
    /// opening here closed, leaving commits not uploaded: the daemon's, which opens the cell to
    /// upload them (board 16305, `takings`).
    pub fn on_unuploaded(&self, told: Arc<dyn Fn(bucket_cell::layout::CellId) + Send + Sync>) {
        self.takings.on_unuploaded(told);
    }

    /// cladefs: whether `cell`, of the bucket `bucket` names, made here, had its head's making not
    /// done as its last opening here closed (board 16305): its bucket may hold nothing of it yet,
    /// and its next opening here adopts it with no request.
    pub fn holds_unborn(&self, cell: bucket_cell::layout::CellId, bucket: Option<&str>) -> bool {
        self.takings.unborn(cell, bucket)
    }

    /// cladefs: `cell`, of the bucket `bucket` names, made here, its head's making not done as its
    /// last opening here closed, given up on, as its deletion does (board 16305): no opening adopts
    /// it after. Returns, once its making is done, what its deleter ends its head as
    /// ([`bucket_cell::lifecycle::delete_as_made`]): the token of its placement, the one its head
    /// carries if its making made it, else its own, as planned or raised since; and its head as
    /// planned. None at all if no opening left it so.
    pub fn give_up_unborn(
        &self,
        cell: bucket_cell::layout::CellId,
        bucket: Option<&str>,
    ) -> Option<futures::future::BoxFuture<'static, (u64, bucket_cell::layout::Head)>> {
        use futures::FutureExt as _;
        let unborn = self.takings.give_up(cell, bucket)?;
        // A making that failed may yet have left the cell to be made by another (board 16492): a
        // zonal made record of a cell made at a fast WAL level, which a taker, or the sweep of
        // its zonal bucket, would make the cell again by; or a create that landed unanswered
        // (board 16429). Its deletion ends it in the bucket whatever its making did: its record,
        // as planned, deleted where none is, which they find.
        let making = unborn.making.clone();
        let ended = move |made: Result<bucket_cell::head::Held, crate::upload::Failure>| {
            let token = match made {
                Ok(held) => held.head.token,
                // Failed, its head ended as planned all the same: no answer taken from the error.
                Err(_) => unborn.token.load(std::sync::atomic::Ordering::Acquire),
            };
            (token, unborn.head.clone())
        };
        Some(making.map(ended).boxed())
    }

    /// cladefs: returns once no cell made here has its head's making under way, as a daemon
    /// draining waits for (board 16305): a cell told made at the Ordered level is lost only with
    /// its host.
    pub async fn makings_settled(&self) {
        self.takings.settled().await;
    }

    /// The underlying `bucket_cell::Host`.
    pub fn bucket(&self) -> &Arc<bucket_cell::Host> {
        &self.bucket
    }

    /// Configures the worker thread count for this host's `cladefs bucket` runtime (from TOML
    /// `[bucket].threads`, clamped to `1..=64`). Must be called before the bucket runtime starts.
    pub fn set_bucket_threads(&self, threads: usize) {
        self.bucket_threads.store(threads.clamp(1, 64), std::sync::atomic::Ordering::Relaxed);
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

/// Like [`create_host_with_on`], writing the encoded [`bucket_cell::lifecycle::UnmadeHead`]
/// ownership marker into `UNMADE` through `HostDir` before `store` (honoring [`crate::deferral`]
/// with zero extra syncs; board 15718, review 437 #2765, review 439 #2793, review 444 #2812/#2813).
pub fn create_host_owned_head_with_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    head: bucket_cell::lifecycle::UnmadeHead,
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    let marker = encode_unmade_marker(head);
    LocalCell::make_with_unmade_marker(
        &HostDir::new_on(host, path)?,
        description,
        Some(bucket),
        Some(kind),
        None,
        &marker,
        extra,
    )
}

/// Like [`create_host_owned_head_with_on`] with [`bucket_cell::lifecycle::UnmadeHead::Untaken`].
pub fn create_host_owned_with_on(
    host: &Arc<Host>,
    path: &Path,
    description: Description,
    bucket: &str,
    kind: Kind,
    extra: impl FnOnce(&mut crate::Making<'_, HostDir>) -> Result<(), Error>,
) -> Result<(), Error> {
    create_host_owned_head_with_on(
        host,
        path,
        description,
        bucket,
        kind,
        bucket_cell::lifecycle::UnmadeHead::Untaken,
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

/// Marker payload written into `UNMADE` for newly minted untaken bucket roots or forks
/// (`epoch == 0`; board 15718, review 439 #2793, review 444 #2812).
pub(crate) const UNMADE_OWNED_MARKER: &[u8] = b"owned\n";
/// Prefix for an owned newly minted root or fork bound to a specific creator `holder` (`epoch <= 1`).
const UNMADE_OWNED_HOLDER_PREFIX: &str = "owned-holder:";
/// Maximum valid `UNMADE` marker payload size in bytes (`owned-holder:` + 16 hex digits + `\n`).
const MAX_UNMADE_MARKER_BYTES: usize = 64;

/// Ownership state encoded in a cell directory's `UNMADE` marker file (board 15718, review 437
/// #2764, review 439 #2793, review 444 #2812/#2813).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmadeOwnership {
    /// No `UNMADE` file exists at `path`.
    Absent,
    /// `UNMADE` exists and is 0 bytes (interrupted `Taken` attach or legacy unmarked `unmade`).
    Unmarked,
    /// `UNMADE` exists and carries [`UNMADE_OWNED_MARKER`] (newly minted untaken root or fork).
    OwnedUntaken,
    /// `UNMADE` exists and carries `owned-holder:<hex>\n` (bound to creator `holder`).
    OwnedHolder(u64),
}

impl UnmadeOwnership {
    /// Whether this `UNMADE` state positively identifies an owned bucket child created/forked by
    /// this directory.
    pub fn is_owned(self) -> bool {
        matches!(self, Self::OwnedUntaken | Self::OwnedHolder(_))
    }

    /// Maps an owned `UNMADE` state to the exact [`bucket_cell::lifecycle::UnmadeHead`] CAS
    /// precondition permitted for retirement, or `None` for non-owned states.
    pub fn unmade_head(self) -> Option<bucket_cell::lifecycle::UnmadeHead> {
        match self {
            Self::Absent | Self::Unmarked => None,
            Self::OwnedUntaken => Some(bucket_cell::lifecycle::UnmadeHead::Untaken),
            Self::OwnedHolder(holder) => {
                Some(bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder })
            }
        }
    }
}

fn encode_unmade_marker(head: bucket_cell::lifecycle::UnmadeHead) -> Vec<u8> {
    match head {
        bucket_cell::lifecycle::UnmadeHead::Untaken => UNMADE_OWNED_MARKER.to_vec(),
        bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder } => {
            format!("{UNMADE_OWNED_HOLDER_PREFIX}{holder:016x}\n").into_bytes()
        }
    }
}

/// Marks `path`'s `UNMADE` file as owning a newly created/forked bucket child without following
/// symlinks or blocking on special files (board 15718, review 437 #2764, review 439 #2793).
pub fn mark_unmade_owned_head_on(
    path: &Path,
    head: bucket_cell::lifecycle::UnmadeHead,
) -> std::io::Result<()> {
    use host_fs::OpenOptionsExt as _;
    use std::io::Write as _;
    let payload = encode_unmade_marker(head);
    let unmade_path = path.join(UNMADE);
    let mut file = host_fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&unmade_path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", unmade_path.display()),
        ));
    }
    file.write_all(&payload)?;
    file.set_len(payload.len() as u64)?;
    file.sync_all()?;
    host_fs::sync_dir(path)
}

/// Convenience helper marking `path`'s `UNMADE` file as [`bucket_cell::lifecycle::UnmadeHead::Untaken`].
pub fn mark_unmade_owned_on(path: &Path) -> std::io::Result<()> {
    mark_unmade_owned_head_on(path, bucket_cell::lifecycle::UnmadeHead::Untaken)
}

/// Inspects `path`'s `UNMADE` marker file safely (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, regular
/// file check) and classifies it as absent, empty/unmarked, or one of the owned marker variants,
/// returning `InvalidData` on non-regular files or unrecognized non-empty payloads (board 15718,
/// review 437 #2764, review 439 #2793).
pub fn unmade_ownership_host(path: &Path) -> std::io::Result<UnmadeOwnership> {
    use host_fs::OpenOptionsExt as _;
    use std::io::Read as _;
    let unmade_path = path.join(UNMADE);
    let file = match host_fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&unmade_path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UnmadeOwnership::Absent);
        }
        Err(err) => return Err(err),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", unmade_path.display()),
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_UNMADE_MARKER_BYTES + 1) as u64).read_to_end(&mut buf)?;
    if buf.is_empty() {
        Ok(UnmadeOwnership::Unmarked)
    } else if buf == UNMADE_OWNED_MARKER {
        Ok(UnmadeOwnership::OwnedUntaken)
    } else if let Ok(text) = std::str::from_utf8(&buf)
        && let Some(rest) = text.strip_prefix(UNMADE_OWNED_HOLDER_PREFIX)
        && let Some(hex) = rest.strip_suffix('\n')
        && hex.len() == 16
        && let Ok(holder) = u64::from_str_radix(hex, 16)
    {
        Ok(UnmadeOwnership::OwnedHolder(holder))
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unrecognized unmade marker payload in {}", unmade_path.display()),
        ))
    }
}

/// Returns `Ok(Some((dev, ino)))` if `path` is a directory (without following symlinks), or
/// `Ok(None)` if absent or not a directory (review 446 #2818/#2819).
pub fn host_dir_inode(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    #[cfg(all(unix, not(madsim)))]
    {
        use host_fs::MetadataExt as _;
        match host_fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => Ok(Some((meta.dev(), meta.ino()))),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = path;
        Ok(None)
    }
}

fn left_unmade_matches(host: &Host, path: &Path) -> std::io::Result<bool> {
    let key = crate::deferral::key(path);
    let recorded = host.left_unmade.lock().unwrap().get(&key).copied();
    let Some(want) = recorded else { return Ok(false) };
    #[cfg(all(unix, not(madsim)))]
    {
        match (want, host_dir_inode(path)?) {
            (Some(want_id), Some(got_id)) if want_id == got_id => Ok(true),
            (Some(_), _) => {
                // Path vanished or was replaced by a different directory inode: drop stale entry
                // so a replacement cell is never misclassified as unmade (review 446 #2819).
                let mut left = host.left_unmade.lock().unwrap();
                if left.get(&key).copied() == Some(want) {
                    left.remove(&key);
                }
                Ok(false)
            }
            (None, Some(_)) => Ok(true),
            (None, None) => Ok(false),
        }
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = want;
        host_fs::is_dir(path)
    }
}

/// cladefs: the directory at `path`, which a making that failed on `host` left, its removal
/// failing too, is no cell on `host`, whatever it looks like on the disk ([`unmade_host_on`]),
/// until it goes ([`remove_cell_dir_on`]) (board 10506).
///
/// cladefs: and marked unmade on its disk again, durably, its `UNMADE` file written back, so that a
/// restart, which forgets what this host knew, finds it unmade too (board 14798): memory alone
/// where even that fails, its disk failing. Opens without following symlinks or truncating so any
/// existing owned marker is preserved, and when `owned_head` is `Some(head)` writes that exact
/// ownership marker (board 15718, review 437 #2762/#2764, review 439 #2793, review 446 #2819).
pub fn left_unmade_with_ownership_on(
    host: &Host,
    path: &Path,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
) {
    use host_fs::OpenOptionsExt as _;
    use std::io::Write as _;
    // Bind the in-memory entry to the directory's current `(dev, ino)` so a later replacement at
    // `path` is never misclassified as unmade (review 446 #2819).
    let inode = match host_dir_inode(path) {
        Ok(inode) => inode,
        Err(err) => {
            log::warn!("cladefs: statting {} for left_unmade: {err}", path.display());
            None
        }
    };
    #[cfg(all(unix, not(madsim)))]
    if let Some(id) = inode {
        host.left_unmade.lock().unwrap().insert(crate::deferral::key(path), Some(id));
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = inode;
        host.left_unmade.lock().unwrap().insert(crate::deferral::key(path), None);
    }
    let marked = (|| -> std::io::Result<()> {
        let unmade_path = path.join(UNMADE);
        let mut file = host_fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&unmade_path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} is not a regular file", unmade_path.display()),
            ));
        }
        if let Some(head) = owned_head {
            let payload = encode_unmade_marker(head);
            file.write_all(&payload)?;
            file.set_len(payload.len() as u64)?;
        }
        file.sync_all()?;
        host_fs::sync_dir(path)
    })();
    if let Err(err) = marked {
        log::warn!("cladefs: marking {} unmade again: {err}", path.display());
    }
}

/// [`left_unmade_with_ownership_on`] preserving any existing `UNMADE` contents without forcing an
/// owned marker.
pub fn left_unmade_on(host: &Host, path: &Path) {
    left_unmade_with_ownership_on(host, path, None);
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
    if left_unmade_matches(host, path)? {
        return Ok(true);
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
    if left_unmade_matches(host, path)? {
        return Ok(true);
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

/// cladefs: places the cell at `path` on `host` (TASK-39.7, TASK-681): a cell made here whose
/// head's making is not done, as its last opening here left it, takes `token` for its head
/// (board 16305, `Takings::place`; hotbed review 701 #4346).
pub fn place_host_on(host: &Arc<Host>, path: &Path, token: u64, force: bool) -> Result<(), Error> {
    let placed =
        HostDir::new_on(host, path).map_err(Error::new).and_then(|dir| place(&dir, token, force));
    placed.with_context(|| format!("placing {}", path.display()))?;
    let file = cell_file(path)?;
    host.takings.place(file.cell, file.bucket.as_deref(), token);
    Ok(())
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

/// Coherent metadata read directly from a claimed live cell directory's `store` description
/// (hotbed review 407 #2488).
#[derive(Debug, Clone)]
pub struct LiveCellMeta {
    pub cell: CellId,
    pub version: Option<u64>,
    pub bucket: Option<String>,
    pub token: Option<u64>,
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
    delete_host_inner(host, path, async |meta| before(meta.cell).await, true).await?;
    Ok(())
}

/// Like [`delete_host_on`], but only deletes a live cell whose [`DESCRIPTION`] (`store`) still
/// exists AFTER claiming the directory, passing the coherent [`LiveCellMeta`] read from that
/// claimed descriptor to `before`. Returns `Ok(true)` if the live cell was deleted, or `Ok(false)`
/// without modifying `path` if `store` is already absent (so a bucket-deleting caller can handle
/// any `store.deleted` tombstone through [`TombstonedDir`] instead of skipping bucket deletion;
/// hotbed review 406 #2478, review 407 #2488).
pub async fn delete_live_host_on(
    host: &Arc<Host>,
    path: &Path,
    before: impl AsyncFnOnce(LiveCellMeta) -> Result<(), Error>,
) -> Result<bool, Error> {
    delete_host_inner(host, path, before, false).await
}

async fn delete_host_inner(
    host: &Arc<Host>,
    path: &Path,
    before: impl AsyncFnOnce(LiveCellMeta) -> Result<(), Error>,
    remove_if_undescribed: bool,
) -> Result<bool, Error> {
    // cladefs: its disk work off the runtime's threads, `before` awaited between (TASK-685.3).
    use crate::upload::blocking;
    // A `stat` of its description that fails is no deletion part way: the cell's bucket side
    // would be left for good (board 14795).
    let described = blocking(|| host_fs::exists(path.join(DESCRIPTION)))
        .with_context(|| format!("a stat of {}'s description", path.display()))?;
    if !described {
        if !remove_if_undescribed {
            return Ok(false);
        }
        // Acquire the same descriptor-bound `TombstonedDir` lock (`flock` + in-process claim +
        // parent-locked `rmdir`) as resumed bucket deletions so a local-only or direct retry can
        // never bypass an active tombstone deleter or delete a replacement (hotbed review 406
        // #2478, #2479).
        blocking(|| -> Result<(), Error> {
            let Some(tombstoned) = TombstonedDir::lock_on(host, path)? else {
                return Ok(());
            };
            tombstoned.remove(host, ExpectedTombstone::Any)
        })?;
        return Ok(false);
    }

    struct ClaimGuard {
        host: Arc<Host>,
        id: (u64, u64),
        claimed: bool,
    }
    impl Drop for ClaimGuard {
        fn drop(&mut self) {
            if self.claimed {
                self.host.dirs.unclaim_id(self.id);
            }
            self.host.dirs.let_go_id(self.id);
        }
    }

    #[cfg(all(unix, not(madsim)))]
    let (fd, id) = {
        use host_fs::MetadataExt as _;
        use std::os::fd::AsRawFd as _;
        let Some((fd, id)) =
            blocking(|| -> Result<Option<(std::os::fd::OwnedFd, (u64, u64))>, Error> {
                let Some(fd) = open_dir_fd(path)? else {
                    return Ok(None);
                };
                flock_exclusive_nb(fd.as_raw_fd())?;
                let (dev, ino, _) = fstat_dev_ino_nlink(fd.as_raw_fd())?;
                let id = (dev, ino);
                match host_fs::symlink_metadata(path) {
                    Ok(meta) if (meta.dev(), meta.ino()) == id => {}
                    Ok(_) => return Err(io_ebusy("directory was replaced before locking").into()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(err.into()),
                }
                host.dirs.take_id(id);
                Ok(Some((fd, id)))
            })?
        else {
            return Ok(false);
        };
        (fd, id)
    };
    #[cfg(not(all(unix, not(madsim))))]
    let id = {
        use host_fs::MetadataExt as _;
        let Some(id) = blocking(|| -> Result<Option<(u64, u64)>, Error> {
            match host_fs::symlink_metadata(path) {
                Ok(meta) => {
                    let id = (meta.dev(), meta.ino());
                    host.dirs.take_id(id);
                    Ok(Some(id))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(err.into()),
            }
        })?
        else {
            return Ok(false);
        };
        id
    };

    let mut guard = ClaimGuard { host: Arc::clone(host), id, claimed: false };
    // cladefs: once no cell of the directory is closing on `host`, holding no thread, as an
    // opening awaits it before its claim, which then waits for none (board 2946).
    crate::closed_on(host, path).await.context("waiting for the cell's close")?;
    blocking(|| host.dirs.claim_id(id).context("taking the cell directory"))?;
    guard.claimed = true;

    // Read `store` AFTER claiming the directory (directly from `fd` on Unix) so cell ID, version,
    // bucket URL, and token all come coherently from the single claimed directory (hotbed review
    // 407 #2488).
    let live_meta = {
        #[cfg(all(unix, not(madsim)))]
        {
            use std::os::fd::AsRawFd as _;
            blocking(|| -> Result<Option<LiveCellMeta>, Error> {
                let Some(text) = read_bounded_description_at(fd.as_raw_fd(), c"store", path)?
                else {
                    return Ok(None);
                };
                let parsed = CellFile::parse(&text)?;
                Ok(Some(LiveCellMeta {
                    cell: parsed.cell,
                    version: parsed.version,
                    bucket: parsed.bucket,
                    token: parsed.token,
                }))
            })?
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            blocking(|| -> Result<Option<LiveCellMeta>, Error> {
                match read_bounded_description(&path.join(DESCRIPTION)) {
                    Ok(text) => {
                        let parsed = CellFile::parse(&text)?;
                        Ok(Some(LiveCellMeta {
                            cell: parsed.cell,
                            version: parsed.version,
                            bucket: parsed.bucket,
                            token: parsed.token,
                        }))
                    }
                    Err(err)
                        if err.chain().any(|cause| {
                            cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                        }) =>
                    {
                        Ok(None)
                    }
                    Err(err) => Err(err),
                }
            })?
        }
    };
    let Some(live_meta) = live_meta else {
        // `store` vanished before claim: release claim (and `fd` flock) so either the caller can
        // handle `store.deleted` via `TombstonedDir` (`Ok(false)`) or we clean it up directly.
        drop(guard);
        #[cfg(all(unix, not(madsim)))]
        drop(fd);
        if !remove_if_undescribed {
            return Ok(false);
        }
        blocking(|| -> Result<(), Error> {
            let Some(tombstoned) = TombstonedDir::lock_on(host, path)? else {
                return Ok(());
            };
            tombstoned.remove(host, ExpectedTombstone::Any)
        })?;
        return Ok(false);
    };

    before(live_meta).await?;
    blocking(|| -> Result<(), Error> {
        use host_fs::MetadataExt as _;
        failpoint!("delete::cell");
        // Verify `path` still names the exact claimed `(dev, ino)` immediately before removal so a
        // replacement directory at `path` can never be deleted (hotbed review 407 #2488).
        match host_fs::symlink_metadata(path) {
            Ok(meta) if (meta.dev(), meta.ino()) == id => {}
            Ok(_) => return Err(io_ebusy("directory at path was replaced").into()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        }
        remove_cell_dir_on(host, path)
    })?;
    drop(guard);
    #[cfg(all(unix, not(madsim)))]
    drop(fd);
    Ok(true)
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

/// Removes a directory (such as a staging directory that may have been opened as a [`HostDir`])
/// and forgets its footprint and durability deferral on `host` so subsequent inode reuse never
/// inherits a stale footprint entry (board 16199).
pub fn remove_dir_all_on(host: &Host, path: &Path) -> std::io::Result<()> {
    crate::deferral::forget_on(host, path);
    crate::footprint::removing_io_on(host, path, || host_fs::remove_dir_all(path))
}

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

/// Removes a local-only `unmade` cell directory (such as an interrupted `Taken` attach) WITHOUT
/// ever renaming `store -> store.deleted`, so a crash or I/O error mid-removal can never leave a
/// deletion tombstone naming a live production bucket cell, while keeping `unmade` on disk until
/// the final `rmdir` so interrupted cleanups stay resumable as unmade (board 15718, review 437
/// #2763). Refuses owned markers when `store` exists.
pub fn remove_unmade_local_only_on(host: &Host, cell_dir: &Path) -> Result<(), Error> {
    crate::deferral::forget_on(host, cell_dir);
    let removed =
        crate::footprint::removing_on(host, cell_dir, || remove_unmade_local_only(cell_dir, false));
    if matches!(host_fs::exists(cell_dir), Ok(false)) {
        host.left_unmade.lock().unwrap().remove(&crate::deferral::key(cell_dir));
    }
    removed
}

/// Like [`remove_unmade_local_only_on`], allowing owned markers too (for use ONLY after bucket
/// retirement has already succeeded or returned `Stale`, or on an explicit-ID attach retry where
/// the directory must be cleared locally without writing `store.deleted`; review 444 #2815).
pub fn remove_unmade_local_only_force_on(host: &Host, cell_dir: &Path) -> Result<(), Error> {
    crate::deferral::forget_on(host, cell_dir);
    let removed =
        crate::footprint::removing_on(host, cell_dir, || remove_unmade_local_only(cell_dir, true));
    if matches!(host_fs::exists(cell_dir), Ok(false)) {
        host.left_unmade.lock().unwrap().remove(&crate::deferral::key(cell_dir));
    }
    removed
}

/// Descriptor-bound local-only removal of an already-classified unmade directory (review 446
/// #2818): opens `cell_dir` with `O_DIRECTORY | O_NOFOLLOW`, verifies `(dev, ino) == expected_inode`
/// (and `expected_cell` when `store` is present), refuses `store.deleted`, unlinks `store` and
/// child entries strictly through the pinned `dir_fd`, and removes the directory under the parent
/// directory's exclusive `flock` only if the pathname still points to `expected_inode`. If `cell_dir`
/// has already vanished or been replaced by a different inode, returns `Ok(())` without touching
/// the replacement directory.
pub fn remove_verified_unmade_dir_on(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
) -> Result<(), Error> {
    #[cfg(all(unix, not(madsim)))]
    {
        remove_verified_unmade_dir_unix(host, cell_dir, expected_inode, expected_cell, || {})
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = expected_inode;
        if let Some(want) = expected_cell
            && let Ok(got) = host_cell(cell_dir)
            && got != want
        {
            return Ok(());
        }
        remove_unmade_local_only_force_on(host, cell_dir)
    }
}

/// Test hook running `after_pin` immediately after the initial descriptor `fstat` and `store`
/// verification, before unlinking or touching the footprint ledger (review 688 #4315).
#[cfg(all(test, unix, not(madsim)))]
pub(crate) fn remove_verified_unmade_dir_after_pin_on(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    after_pin: impl FnOnce(),
) -> Result<(), Error> {
    remove_verified_unmade_dir_unix(host, cell_dir, expected_inode, expected_cell, after_pin)
}

#[cfg(all(unix, not(madsim)))]
fn remove_verified_unmade_dir_unix(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    after_pin: impl FnOnce(),
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;

    let Some(expected_inode) = expected_inode else {
        return Ok(());
    };
    let Some(dir_fd) = open_dir_fd(cell_dir)? else {
        return Ok(());
    };
    let (dev, ino, _) = fstat_dev_ino_nlink(dir_fd.as_raw_fd())?;
    if (dev, ino) != expected_inode {
        return Ok(());
    }
    if let Some(want) = expected_cell
        && let Some(text) = read_bounded_description_at(dir_fd.as_raw_fd(), c"store", cell_dir)?
        && let Ok(desc) = CellFile::parse(&text)
        && desc.cell != want
    {
        return Ok(());
    }
    if fstatat_exists(dir_fd.as_raw_fd(), c"store.deleted")? {
        anyhow::bail!("{} already carries a deletion tombstone", cell_dir.display());
    }
    after_pin();

    let mut local_removed = false;
    let removed: Result<(), Error> = (|| {
        unlinkat_ignore_enoent(dir_fd.as_raw_fd(), c"store", 0)?;
        // SAFETY: `dir_fd` is a valid open directory descriptor.
        if unsafe { libc::fsync(dir_fd.as_raw_fd()) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        remove_dir_entries_at(dir_fd.as_raw_fd(), Some(c"unmade"), &|| Ok(()))?;
        unlinkat_ignore_enoent(dir_fd.as_raw_fd(), c"unmade", 0)?;
        let unlinked = with_parent_dir_lock(cell_dir, |parent_fd, name| {
            if fstatat_dev_ino(parent_fd, name)? != Some(expected_inode) {
                return Ok(false);
            }
            let removed = unlinkat_rmdir(parent_fd, name)?;
            if removed {
                crate::deferral::forget_on(host, cell_dir);
                host.left_unmade.lock().unwrap().remove(&crate::deferral::key(cell_dir));
            }
            Ok(removed)
        })?;
        local_removed = unlinked;
        if unlinked {
            sync_parent_after_rmdir(parent(cell_dir))
                .map_err(|err| Error::new(RemovedAfterSyncError(err)))?;
        }
        Ok(())
    })();
    // Discharge the pinned `expected_inode` footprint only when we actually unlinked it, while
    // `dir_fd` still keeps that inode pinned against reuse so a skipped unlink can never
    // discharge a live replacement directory (review 680 #4291, board 16304).
    if local_removed {
        crate::footprint::forget_pinned_id_on(host, expected_inode);
    }
    drop(dir_fd);
    removed
}

/// Descriptor-bound cleanup for a cell directory created by this operation whose setup failed
/// (review 444 #2814): verifies `(expected_inode, expected_cell)` on an open directory descriptor,
/// unlinks `store` and all child entries via `unlinkat` strictly inside that descriptor (never
/// writing `store.deleted` and never touching a concurrent replacement directory), coordinates the
/// final `fstatat` + `unlinkat(AT_REMOVEDIR)` with [`create_cell_dir`] via the parent directory's
/// exclusive `flock`, and if removal fails while the original descriptor is still intact, writes
/// any fallback `UNMADE` ownership marker through `openat(dir_fd, "unmade", ...)` on that same
/// descriptor.
///
/// On Unix outside `madsim`, refuses (`Ok(false)`) when `expected_inode` is `None` (never treats a
/// missing inode as a wildcard).
pub fn discard_created_unmade_dir_on(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
) {
    #[cfg(all(unix, not(madsim)))]
    {
        discard_created_unmade_dir_unix(
            host,
            cell_dir,
            expected_inode,
            expected_cell,
            owned_head,
            || {},
        );
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = expected_inode;
        if let Some(want) = expected_cell
            && let Ok(got) = host_cell(cell_dir)
            && got != want
        {
            return;
        }
        if let Err(err) = remove_unmade_local_only_force_on(host, cell_dir) {
            log::warn!("cladefs: removing {}, which a making left: {err:#}", cell_dir.display());
            if !local_removed_despite_error(&err) {
                left_unmade_with_ownership_on(host, cell_dir, owned_head);
            }
        }
    }
}

/// Test hook running `after_pin` immediately after the initial descriptor `fstat` and `store`
/// verification, before unlinking or touching the footprint ledger (review 688 #4315).
#[cfg(all(test, unix, not(madsim)))]
pub(crate) fn discard_created_unmade_dir_after_pin_on(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
    after_pin: impl FnOnce(),
) {
    discard_created_unmade_dir_unix(
        host,
        cell_dir,
        expected_inode,
        expected_cell,
        owned_head,
        after_pin,
    );
}

#[cfg(all(unix, not(madsim)))]
fn discard_created_unmade_dir_unix(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
    after_pin: impl FnOnce(),
) {
    use std::os::fd::AsRawFd as _;

    let Some(expected_inode) = expected_inode else {
        return;
    };
    let Some(dir_fd) = (match open_dir_fd(cell_dir) {
        Ok(fd) => fd,
        Err(err) => {
            log::warn!("cladefs: opening {} for created-dir cleanup: {err}", cell_dir.display());
            return;
        }
    }) else {
        return;
    };
    let (dev, ino, _) = match fstat_dev_ino_nlink(dir_fd.as_raw_fd()) {
        Ok(st) => st,
        Err(err) => {
            log::warn!("cladefs: statting {} for created-dir cleanup: {err}", cell_dir.display());
            return;
        }
    };
    if (dev, ino) != expected_inode {
        return;
    }
    if let Some(want) = expected_cell {
        match read_bounded_description_at(dir_fd.as_raw_fd(), c"store", cell_dir) {
            Ok(Some(text)) => {
                if let Ok(desc) = CellFile::parse(&text)
                    && desc.cell != want
                {
                    return;
                }
            }
            Ok(None) => {}
            // Fail-safe: refuse to remove when `store` cannot be read to verify cell identity.
            Err(err) => {
                log::warn!("cladefs: verifying {} before cleanup: {err:#}", cell_dir.display());
                return;
            }
        }
    }
    // Fail-safe: only proceed when `store.deleted` is confirmed absent.
    if !matches!(fstatat_exists(dir_fd.as_raw_fd(), c"store.deleted"), Ok(false)) {
        return;
    }
    after_pin();

    let mut local_removed = false;
    let removed: Result<(), Error> = (|| {
        unlinkat_ignore_enoent(dir_fd.as_raw_fd(), c"store", 0)?;
        // SAFETY: `dir_fd` is a valid open directory descriptor.
        if unsafe { libc::fsync(dir_fd.as_raw_fd()) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        remove_dir_entries_at(dir_fd.as_raw_fd(), Some(c"unmade"), &|| Ok(()))?;
        unlinkat_ignore_enoent(dir_fd.as_raw_fd(), c"unmade", 0)?;
        let unlinked = with_parent_dir_lock(cell_dir, |parent_fd, name| {
            if fstatat_dev_ino(parent_fd, name)? != Some(expected_inode) {
                return Ok(false);
            }
            let removed = unlinkat_rmdir(parent_fd, name)?;
            if removed {
                crate::deferral::forget_on(host, cell_dir);
                host.left_unmade.lock().unwrap().remove(&crate::deferral::key(cell_dir));
            }
            Ok(removed)
        })?;
        local_removed = unlinked;
        if unlinked {
            sync_parent_after_rmdir(parent(cell_dir))
                .map_err(|err| Error::new(RemovedAfterSyncError(err)))?;
        }
        Ok(())
    })();
    // Discharge the pinned `expected_inode` footprint only when we actually unlinked it, while
    // `dir_fd` still keeps that inode pinned against reuse so a skipped unlink can never
    // discharge a live replacement directory (review 680 #4291, board 16304).
    if local_removed {
        crate::footprint::forget_pinned_id_on(host, expected_inode);
    }
    if let Err(err) = removed {
        log::warn!("cladefs: removing {}, which a making left: {err:#}", cell_dir.display());
        if !local_removed_despite_error(&err) {
            // Write fallback `UNMADE` directly through our pinned `dir_fd` (never by pathname)
            // and only register `left_unmade` if `cell_dir` still resolves to `expected_inode`.
            if let Err(mark_err) = write_unmade_marker_at(dir_fd.as_raw_fd(), owned_head) {
                log::warn!(
                    "cladefs: marking {} unmade via descriptor: {mark_err}",
                    cell_dir.display()
                );
            }
            let still_ours = with_parent_dir_lock(cell_dir, |parent_fd, name| {
                Ok(fstatat_dev_ino(parent_fd, name)? == Some(expected_inode))
            })
            .unwrap_or(false);
            if still_ours {
                host.left_unmade
                    .lock()
                    .unwrap()
                    .insert(crate::deferral::key(cell_dir), Some(expected_inode));
            }
        }
    }
}

/// Descriptor-bound helper that checks whether `cell_dir` still matches `(expected_inode,
/// expected_cell)` AND contains `store`, and if so durably writes `owned_head` into `UNMADE`
/// through the verified directory descriptor (and records `left_unmade` bound to `expected_inode`
/// only if the pathname still resolves to `expected_inode`), returning `true` if the directory
/// must be preserved (either confirmed intact with `store` OR an inconclusive local I/O error
/// prevented proving `store` absent, so the caller must NOT proceed to erase a live bucket head's
/// sole local retirement record; review 444 #2814, review 446 #2819/#2822).
pub fn preserve_created_unmade_with_store_on(
    host: &Host,
    cell_dir: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    owned_head: bucket_cell::lifecycle::UnmadeHead,
) -> bool {
    #[cfg(all(unix, not(madsim)))]
    {
        use std::os::fd::AsRawFd as _;

        let Some(expected_inode) = expected_inode else {
            return false;
        };
        let dir_fd = match open_dir_fd(cell_dir) {
            Ok(Some(fd)) => fd,
            Ok(None) => return false,
            // Inconclusive local I/O error: do NOT discard the directory (review 446 #2822).
            Err(err) => {
                log::warn!("cladefs: opening {} before preserving: {err}", cell_dir.display());
                return true;
            }
        };
        let (dev, ino, _) = match fstat_dev_ino_nlink(dir_fd.as_raw_fd()) {
            Ok(st) => st,
            Err(err) => {
                log::warn!("cladefs: statting {} before preserving: {err}", cell_dir.display());
                return true;
            }
        };
        if (dev, ino) != expected_inode {
            return false;
        }
        match read_bounded_description_at(dir_fd.as_raw_fd(), c"store", cell_dir) {
            Ok(Some(text)) => {
                if let Some(want) = expected_cell
                    && let Ok(desc) = CellFile::parse(&text)
                    && desc.cell != want
                {
                    return false;
                }
            }
            Ok(None) => return false,
            // Inconclusive local I/O error reading `store`: preserve the directory so a later
            // `discard_created_on` cannot erase an intact retirement record (review 446 #2822).
            Err(err) => {
                log::warn!("cladefs: verifying {} before preserving: {err:#}", cell_dir.display());
                return true;
            }
        }
        if let Err(err) = write_unmade_marker_at(dir_fd.as_raw_fd(), Some(owned_head)) {
            log::warn!("cladefs: preserving owned unmade marker at {}: {err}", cell_dir.display());
        }
        let still_ours = with_parent_dir_lock(cell_dir, |parent_fd, name| {
            Ok(fstatat_dev_ino(parent_fd, name)? == Some(expected_inode))
        })
        .unwrap_or(false);
        if still_ours {
            host.left_unmade
                .lock()
                .unwrap()
                .insert(crate::deferral::key(cell_dir), Some(expected_inode));
        }
        true
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        let _ = expected_inode;
        if let Some(want) = expected_cell
            && let Ok(got) = host_cell(cell_dir)
            && got != want
        {
            return false;
        }
        match host_fs::exists(cell_dir.join(DESCRIPTION)) {
            Ok(false) => return false,
            Ok(true) => {}
            // Inconclusive local I/O error: preserve the directory so a later discard cannot erase
            // an intact retirement record (review 446 #2822).
            Err(_) => return true,
        }
        left_unmade_with_ownership_on(host, cell_dir, Some(owned_head));
        true
    }
}

/// Outcome of [`remove_empty_cell_dir_on`]. Lock contention is propagated as an `Err` rather than
/// collapsed into `NotEmpty` so callers (such as `migration::let_go`) keep their recovery record
/// until the directory is durably gone or a replacement is positively identified (hotbed review
/// 432 #2703).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyDirRemoval {
    /// The empty directory was unlinked and its parent directory synced.
    Removed,
    /// The path was already absent (`NotFound`).
    Gone,
    /// A live `store` or non-empty directory exists at the path (left untouched, footprint kept).
    NotEmpty,
}

/// Internal sentinel returned inside [`crate::footprint::removing_on`] when
/// [`remove_empty_cell_dir_on`] declines to unlink `cell_dir` so `removing_on` does NOT discharge
/// a live replacement directory's footprint (hotbed review 429 #2694).
#[derive(Debug)]
struct EmptyDirNotRemoved(EmptyDirRemoval);

impl std::fmt::Display for EmptyDirNotRemoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "empty directory was not removed ({:?})", self.0)
    }
}

impl std::error::Error for EmptyDirNotRemoved {}

/// Atomically removes an empty leftover cell directory at `cell_dir` (e.g., when a prior
/// [`remove_cell_dir_on`] unlinked `store.deleted` and then failed `rmdir`; board 14556) and syncs
/// its parent directory, without ever touching files or a freshly created replacement directory
/// (hotbed review 428 #2677, review 429 #2694/#2695, review 432 #2703).
///
/// Acquires [`TombstonedDir::lock_on`] (exclusive `flock`, in-process `Host::dirs` claim, inode
/// identity capture, and no live `store`), verifies emptiness on the locked directory, and
/// revalidates `(dev, ino)` under the parent directory's exclusive `flock` atomically with
/// `unlinkat(AT_REMOVEDIR)`. Never discharges `host.footprints` unless the directory was actually
/// unlinked. Transient lock contention propagates as `Err` so callers retry rather than retiring
/// recovery state prematurely.
pub fn remove_empty_cell_dir_on(
    host: &Arc<Host>,
    cell_dir: &Path,
) -> Result<EmptyDirRemoval, Error> {
    let locked = match TombstonedDir::lock_on(host, cell_dir) {
        Ok(Some(locked)) => locked,
        Ok(None) => return Ok(EmptyDirRemoval::Gone),
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock) =>
        {
            if host_fs::exists(cell_dir.join(DESCRIPTION))? {
                return Ok(EmptyDirRemoval::NotEmpty);
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    locked.remove_if_empty(host)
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

/// Which tombstone state [`TombstonedDir::remove`] allows inside the locked directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedTombstone {
    /// Any non-live tombstone state (used by direct `delete_host_on` / ephemeral cleanup after
    /// retirement).
    Any,
    /// No `store.deleted` marker present.
    NoneOnly,
    /// A bucket-backed `store.deleted` matching this exact [`CellId`] (or already absent).
    BucketCell(CellId),
}

/// Error indicating that the local cell directory was already unlinked from the running host, and
/// only a subsequent durability step (syncing the parent directory) failed (hotbed review 406
/// #2483).
///
/// Callers must still clear path-local in-memory bookkeeping (`versions_made`, upload intervals,
/// managed disk-pool index) while propagating this error to their caller.
#[derive(Debug)]
pub struct RemovedAfterSyncError(pub std::io::Error);

impl std::fmt::Display for RemovedAfterSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "syncing parent directory after local removal: {}", self.0)
    }
}

impl std::error::Error for RemovedAfterSyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Returns whether `err` reports that the local directory was already removed from the running
/// host before a final parent-directory sync failed (hotbed review 406 #2483).
pub fn local_removed_despite_error(err: &Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<RemovedAfterSyncError>().is_some())
}

/// Creates a new empty cell directory at `path`, serialized against [`TombstonedDir::remove`] and
/// [`discard_created_unmade_dir_on`]'s final `fstatat` + `unlinkat(AT_REMOVEDIR)` via an exclusive
/// `flock` on `path`'s parent directory, returning its `(st_dev, st_ino)` identity captured under
/// the same parent lock (hotbed review 406 #2479, review 444 #2814).
pub fn create_cell_dir_inode(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    #[cfg(all(unix, not(madsim)))]
    {
        with_parent_dir_lock(path, |parent_fd, name| {
            mkdirat_checked(parent_fd, name)?;
            fstatat_dev_ino(parent_fd, name)
        })
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        host_fs::create_dir(path)?;
        Ok(None)
    }
}

/// Like [`create_cell_dir_inode`], discarding the returned inode identity.
pub fn create_cell_dir(path: &Path) -> std::io::Result<()> {
    create_cell_dir_inode(path).map(|_| ())
}

/// Exclusively locked, descriptor-bound handle to a tombstoned or unmarked cell directory lacking
/// a live `store` (board 15630, hotbed review 404 #2462, review 405 #2472, review 406 #2478–#2487).
///
/// On Unix outside `madsim`, holds a single `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// descriptor with a non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` plus an in-process
/// `Host::dirs` claim across bucket I/O. Never re-opens `path` with blocking `File::open`, never
/// deletes a displaced/renamed directory, bounds cleanup traversal depth and entry batch memory,
/// and serializes the final `fstatat` + `unlinkat(AT_REMOVEDIR)` against [`create_cell_dir`] via
/// the parent directory's exclusive `flock`.
pub struct TombstonedDir {
    host: Arc<Host>,
    path: PathBuf,
    id: (u64, u64),
    #[cfg(all(unix, not(madsim)))]
    fd: std::os::fd::OwnedFd,
    claimed: bool,
}

impl Drop for TombstonedDir {
    fn drop(&mut self) {
        if self.claimed {
            self.host.dirs.unclaim_id(self.id);
            self.host.dirs.let_go_id(self.id);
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
            let (dev, ino, _) = fstat_dev_ino_nlink(fd.as_raw_fd())?;
            let id = (dev, ino);
            match host_fs::symlink_metadata(path) {
                Ok(meta) if (meta.dev(), meta.ino()) == id => {}
                Ok(_) => return Err(io_ebusy("directory was replaced before locking").into()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            }
            // Claim in-process directly by `(dev, ino)` from the already-open directory fd rather
            // than re-opening `path` via blocking `File::open` (hotbed review 406 #2487).
            host.dirs.take_id(id);
            if let Err(err) = host.dirs.claim_id(id) {
                host.dirs.let_go_id(id);
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(io_ebusy("cell directory is claimed in this process").into());
                }
                return Err(Error::from(err).context("claiming tombstoned cell directory"));
            }
            let handle =
                Self { host: Arc::clone(host), path: path.to_owned(), id, fd, claimed: true };
            if fstatat_exists(handle.fd.as_raw_fd(), c"store")? {
                return Err(io_ebusy("live store exists in directory").into());
            }
            Ok(Some(handle))
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            use host_fs::MetadataExt as _;

            let id = match host_fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.is_dir() {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR).into());
                    }
                    (meta.dev(), meta.ino())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            host.dirs.take_id(id);
            if let Err(err) = host.dirs.claim_id(id) {
                host.dirs.let_go_id(id);
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(io_ebusy("cell directory is claimed in this process").into());
                }
                return Err(Error::from(err).context("claiming tombstoned cell directory"));
            }
            let handle = Self { host: Arc::clone(host), path: path.to_owned(), id, claimed: true };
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
            if host
                .left_unmade
                .lock()
                .unwrap()
                .get(&crate::deferral::key(&self.path))
                .copied()
                .is_some_and(|want| want.is_none_or(|id| id == self.id))
            {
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
    /// refers to the exact same `(dev, ino)` under the parent directory's exclusive lock. Refuses
    /// with `EBUSY` if a live `store` appeared, if the tombstone does not match `expected`, or if
    /// `self.path` was replaced or moved away (leaving displaced directories intact).
    pub fn remove(self, host: &Host, expected: ExpectedTombstone) -> Result<(), Error> {
        #[cfg(all(unix, not(madsim)))]
        {
            use host_fs::MetadataExt as _;
            use std::os::fd::AsRawFd as _;

            let fd = self.fd.as_raw_fd();
            if fstatat_exists(fd, c"store")? {
                return Err(io_ebusy("live store appeared in locked directory").into());
            }
            match (expected, self.deleted_kind()?) {
                (ExpectedTombstone::Any, _) => {}
                (ExpectedTombstone::BucketCell(cell), DeletedKind::Bucket { cell: found, .. })
                    if found == cell => {}
                (ExpectedTombstone::BucketCell(_), DeletedKind::None) => {}
                (ExpectedTombstone::NoneOnly, DeletedKind::None) => {}
                _ => return Err(io_ebusy("conflicting tombstone in locked directory").into()),
            }
            // Check path identity BEFORE clearing deferral/footprint or modifying any entries
            // inside `fd` (hotbed review 406 #2482). If `self.path` was replaced or our directory
            // was moved away (`nlink > 0`), leave the displaced directory intact and return
            // `EBUSY`; only report `Ok(())` when `self.path` is gone and our directory is already
            // unlinked (`nlink == 0`).
            let path_matches = match host_fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == self.id => true,
                Ok(_) => false,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if !path_matches {
                let (_, _, nlink) = fstat_dev_ino_nlink(fd)?;
                return match host_fs::symlink_metadata(&self.path) {
                    Ok(_) => Err(io_ebusy("directory at path was replaced").into()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound && nlink == 0 => {
                        host.left_unmade.lock().unwrap().remove(&crate::deferral::key(&self.path));
                        Ok(())
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        Err(io_ebusy("directory was moved away from path").into())
                    }
                    Err(err) => Err(err.into()),
                };
            }
            let ensure_still_at_path = || -> std::io::Result<()> {
                match host_fs::symlink_metadata(&self.path) {
                    Ok(meta) if (meta.dev(), meta.ino()) == self.id => Ok(()),
                    Ok(_) => Err(io_ebusy("directory at path was replaced")),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        Err(io_ebusy("directory was moved away from path"))
                    }
                    Err(err) => Err(err),
                }
            };
            crate::deferral::forget_on(host, &self.path);
            let mut local_removed = false;
            let removed = crate::footprint::removing_on(host, &self.path, || {
                // Re-verify path identity before every batch and before unlinking `store.deleted`
                // so a concurrent rename away from `self.path` cannot strip the moved directory's
                // remaining entries or retry marker (hotbed review 407 #2490).
                remove_dir_entries_at(fd, Some(c"store.deleted"), &ensure_still_at_path)?;
                ensure_still_at_path()?;
                unlinkat_ignore_enoent(fd, c"store.deleted", 0)?;
                // Hold the parent directory's exclusive `flock` across `fstatat` +
                // `unlinkat(AT_REMOVEDIR)` so `create_cell_dir` can never race an empty
                // replacement directory into `self.path` between the identity check and `rmdir`
                // (hotbed review 406 #2479).
                let unlinked = with_parent_dir_lock(&self.path, |parent_fd, name| {
                    match fstatat_dev_ino(parent_fd, name)? {
                        Some(found) if found == self.id => {}
                        Some(_) => return Err(io_ebusy("directory at path was replaced")),
                        None => {
                            let (_, _, nlink) = fstat_dev_ino_nlink(fd)?;
                            if nlink == 0 {
                                return Ok(true);
                            }
                            return Err(io_ebusy("directory was moved away from path"));
                        }
                    }
                    match unlinkat_rmdir(parent_fd, name) {
                        Ok(true) => Ok(true),
                        Ok(false) => {
                            // `unlinkat` saw `ENOENT`: only treat as removed when our directory's
                            // link count is 0, never when it was moved elsewhere (hotbed review
                            // 407 #2490).
                            let (_, _, nlink) = fstat_dev_ino_nlink(fd)?;
                            if nlink == 0 {
                                Ok(true)
                            } else {
                                Err(io_ebusy("directory was moved away from path"))
                            }
                        }
                        Err(err)
                            if err.raw_os_error() == Some(libc::ENOTEMPTY)
                                || err.raw_os_error() == Some(libc::EEXIST) =>
                        {
                            Err(io_ebusy("replacement directory is non-empty"))
                        }
                        Err(err) => Err(err),
                    }
                })?;
                local_removed = unlinked;
                if let Err(err) = sync_parent_after_rmdir(parent(&self.path)) {
                    return Err(Error::new(RemovedAfterSyncError(err)));
                }
                Ok(())
            });
            if local_removed {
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
            match (expected, self.deleted_kind()?) {
                (ExpectedTombstone::Any, _) => {}
                (ExpectedTombstone::BucketCell(cell), DeletedKind::Bucket { cell: found, .. })
                    if found == cell => {}
                (ExpectedTombstone::BucketCell(_), DeletedKind::None) => {}
                (ExpectedTombstone::NoneOnly, DeletedKind::None) => {}
                _ => return Err(io_ebusy("conflicting tombstone in locked directory").into()),
            }
            remove_cell_dir_on(host, &self.path)
        }
    }

    /// Removes this exclusively locked directory ONLY if it is completely empty and still matches
    /// its captured `(dev, ino)` under the parent directory lock, preserving parent sync and never
    /// discharging footprint accounting on refusal (hotbed review 429 #2694/#2695, review 432
    /// #2703).
    fn remove_if_empty(self, host: &Host) -> Result<EmptyDirRemoval, Error> {
        #[cfg(all(unix, not(madsim)))]
        {
            use std::os::fd::AsRawFd as _;

            let fd = self.fd.as_raw_fd();
            if !read_dir_batch(fd, None)?.is_empty() {
                return Ok(EmptyDirRemoval::NotEmpty);
            }
            let mut local_removed = false;
            let removed =
                crate::footprint::removing_on(host, &self.path, || -> Result<(), Error> {
                    let outcome = with_parent_dir_lock(&self.path, |parent_fd, name| {
                        match fstatat_dev_ino(parent_fd, name)? {
                            Some(found) if found == self.id => {}
                            Some(_) => return Err(io_ebusy("directory at path was replaced")),
                            None => return Ok(EmptyDirRemoval::Gone),
                        }
                        match unlinkat_rmdir(parent_fd, name) {
                            Ok(true) => Ok(EmptyDirRemoval::Removed),
                            Ok(false) => Ok(EmptyDirRemoval::Gone),
                            Err(err)
                                if err.raw_os_error() == Some(libc::ENOTEMPTY)
                                    || err.raw_os_error() == Some(libc::EEXIST) =>
                            {
                                Ok(EmptyDirRemoval::NotEmpty)
                            }
                            Err(err) => Err(err),
                        }
                    })?;
                    if outcome != EmptyDirRemoval::Removed {
                        return Err(Error::new(EmptyDirNotRemoved(outcome)));
                    }
                    local_removed = true;
                    if let Err(err) = sync_parent_after_rmdir(parent(&self.path)) {
                        return Err(Error::new(RemovedAfterSyncError(err)));
                    }
                    Ok(())
                });
            if local_removed {
                crate::deferral::forget_on(host, &self.path);
                host.left_unmade.lock().unwrap().remove(&crate::deferral::key(&self.path));
            }
            match removed {
                Ok(()) => Ok(EmptyDirRemoval::Removed),
                Err(err) => match err.downcast_ref::<EmptyDirNotRemoved>() {
                    Some(EmptyDirNotRemoved(outcome)) => Ok(*outcome),
                    None => Err(err),
                },
            }
        }
        #[cfg(not(all(unix, not(madsim))))]
        {
            use host_fs::MetadataExt as _;

            match host_fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == self.id => {}
                Ok(_) => return Err(io_ebusy("directory at path was replaced").into()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(EmptyDirRemoval::Gone);
                }
                Err(err) => return Err(err.into()),
            }
            match host_fs::read_dir(&self.path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(EmptyDirRemoval::Gone);
                }
                Err(err) => return Err(err.into()),
                Ok(mut entries) => {
                    if entries.next().transpose()?.is_some() {
                        return Ok(EmptyDirRemoval::NotEmpty);
                    }
                }
            }
            let mut local_removed = false;
            let removed =
                crate::footprint::removing_on(host, &self.path, || -> Result<(), Error> {
                    match removals::remove_dir(&self.path) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            return Err(Error::new(EmptyDirNotRemoved(EmptyDirRemoval::Gone)));
                        }
                        Err(err)
                            if err.kind() == std::io::ErrorKind::DirectoryNotEmpty
                                || matches!(
                                    err.raw_os_error(),
                                    Some(libc::ENOTEMPTY | libc::EEXIST)
                                ) =>
                        {
                            return Err(Error::new(EmptyDirNotRemoved(EmptyDirRemoval::NotEmpty)));
                        }
                        Err(err) => {
                            return Err(Error::from(err).context(format!(
                                "removing empty cell directory {}",
                                self.path.display()
                            )));
                        }
                    }
                    local_removed = true;
                    fail::fail_point!("local_cell::sync_parent_after_rmdir", |_| Err(Error::new(
                        RemovedAfterSyncError(std::io::Error::other(
                            "failpoint local_cell::sync_parent_after_rmdir"
                        ))
                    )));
                    removals::sync_dir(parent(&self.path))
                        .map_err(|err| Error::new(RemovedAfterSyncError(err)))?;
                    Ok(())
                });
            if local_removed {
                crate::deferral::forget_on(host, &self.path);
                host.left_unmade.lock().unwrap().remove(&crate::deferral::key(&self.path));
            }
            match removed {
                Ok(()) => Ok(EmptyDirRemoval::Removed),
                Err(err) => match err.downcast_ref::<EmptyDirNotRemoved>() {
                    Some(EmptyDirNotRemoved(outcome)) => Ok(*outcome),
                    None => Err(err),
                },
            }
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
fn sync_parent_after_rmdir(dir: &Path) -> std::io::Result<()> {
    fail::fail_point!("local_cell::sync_parent_after_rmdir", |_| Err(std::io::Error::other(
        "failpoint local_cell::sync_parent_after_rmdir"
    )));
    host_fs::sync_dir(dir)
}

#[cfg(all(unix, not(madsim)))]
fn with_parent_dir_lock<T>(
    path: &Path,
    f: impl FnOnce(std::os::fd::RawFd, &std::ffi::CStr) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("cell path {} has no file name", path.display()),
        )
    })?;
    let c_name = CString::new(name.as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "file name contains NUL byte")
    })?;
    let parent_path = parent(path);
    let c_parent = CString::new(parent_path.as_os_str().as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "parent path contains NUL byte")
    })?;
    // SAFETY: `c_parent` is a valid NUL-terminated path string.
    let raw = unsafe {
        libc::open(c_parent.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly opened valid file descriptor.
    let parent_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    loop {
        // SAFETY: `parent_fd` is a valid open directory descriptor.
        if unsafe { libc::flock(parent_fd.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
    f(parent_fd.as_raw_fd(), &c_name)
}

#[cfg(all(unix, not(madsim)))]
fn mkdirat_checked(parent_fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: `parent_fd` is a valid open directory fd and `name` is NUL-terminated.
    if unsafe { libc::mkdirat(parent_fd, name.as_ptr(), 0o777) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn fstatat_dev_ino(
    parent_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<Option<(u64, u64)>> {
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent_fd` is valid, `name` is NUL-terminated, and `st` is valid mutable storage.
    if unsafe { libc::fstatat(parent_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some((st.st_dev as u64, st.st_ino as u64)))
}

#[cfg(all(unix, not(madsim)))]
fn unlinkat_rmdir(parent_fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<bool> {
    // SAFETY: `parent_fd` is a valid open directory fd and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(true)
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
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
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
fn fstat_dev_ino_nlink(fd: std::os::fd::RawFd) -> std::io::Result<(u64, u64, u64)> {
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is a valid mutable `libc::stat`.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((st.st_dev as u64, st.st_ino as u64, u64::from(st.st_nlink)))
}

#[cfg(all(unix, not(madsim)))]
fn clear_errno() {
    #[cfg(target_os = "linux")]
    // SAFETY: `__errno_location()` returns the current thread's mutable `errno` storage.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    // SAFETY: `__error()` returns the current thread's mutable `errno` storage.
    unsafe {
        *libc::__error() = 0;
    }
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
    // cladefs: outside the simulation: not built under madsim, whose host_fs opens descriptions
    // itself.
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

/// Maximum subdirectory nesting depth traversed by [`remove_dir_entries_at`] (hotbed review 406
/// #2486). Cell directories only contain 1–2 levels (`logs/`, `segments/`, `framed/`).
#[cfg(all(unix, not(madsim)))]
const MAX_CLEANUP_DEPTH: usize = 32;

/// Maximum directory entries buffered per pass in [`remove_dir_entries_at`] (hotbed review 406
/// #2486), bounding heap allocation independently of directory size.
#[cfg(all(unix, not(madsim)))]
const CLEANUP_ENTRY_BATCH: usize = 64;

#[cfg(all(unix, not(madsim)))]
fn read_dir_batch(
    dir_fd: std::os::fd::RawFd,
    skip: Option<&std::ffi::CStr>,
) -> std::io::Result<Vec<std::ffi::CString>> {
    use std::ffi::CStr;

    // SAFETY: `dir_fd` is a valid open directory fd.
    let duped = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Reset directory stream offset to the start before `fdopendir`, checking for errors so a
    // failed rewind is never mistaken for EOF (hotbed review 407 #2491).
    // SAFETY: `duped` is a valid directory fd.
    if unsafe { libc::lseek(duped, 0, libc::SEEK_SET) } < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `duped` is not owned by `fdopendir` yet and must be closed on error.
        unsafe { libc::close(duped) };
        return Err(err);
    }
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
    let mut names = Vec::with_capacity(CLEANUP_ENTRY_BATCH);
    while names.len() < CLEANUP_ENTRY_BATCH {
        // Distinguish POSIX `readdir` errors from EOF by clearing `errno` before every call
        // (hotbed review 406 #2481).
        clear_errno();
        // SAFETY: `guard.0` is a valid open `DIR*`.
        let entry = unsafe { libc::readdir(guard.0) };
        if entry.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(0) {
                return Err(err);
            }
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated entry name inside `entry`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name == c"." || name == c".." || skip == Some(name) {
            continue;
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

#[cfg(all(unix, not(madsim)))]
fn remove_dir_entries_at(
    root_fd: std::os::fd::RawFd,
    root_skip: Option<&std::ffi::CStr>,
    ensure_still_at_path: &impl Fn() -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    // Explicit iterative stack bounded to `MAX_CLEANUP_DEPTH` frames and `CLEANUP_ENTRY_BATCH`
    // buffered names per pass so deep or huge directories never blow the stack, exhaust fds, or
    // allocate unbounded heap (hotbed review 406 #2486).
    struct Frame {
        fd: std::os::fd::OwnedFd,
        name_in_parent: Option<CString>,
    }

    // SAFETY: `root_fd` is a valid open directory fd.
    let root_dup = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if root_dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `root_dup` is a freshly duplicated valid file descriptor.
    let root_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(root_dup) };
    let mut stack = vec![Frame { fd: root_fd, name_in_parent: None }];

    'outer: while let Some(top) = stack.last() {
        ensure_still_at_path()?;
        let dir_fd = top.fd.as_raw_fd();
        let skip = if stack.len() == 1 { root_skip } else { None };
        let batch = read_dir_batch(dir_fd, skip)?;
        if batch.is_empty() {
            let done = stack.pop().unwrap();
            drop(done.fd);
            if let (Some(name), Some(parent_frame)) = (done.name_in_parent, stack.last()) {
                ensure_still_at_path()?;
                unlinkat_ignore_enoent(parent_frame.fd.as_raw_fd(), &name, libc::AT_REMOVEDIR)?;
            }
            continue;
        }
        for name in batch {
            ensure_still_at_path()?;
            // SAFETY: `libc::stat` is plain old data.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `dir_fd` is valid, `name` is NUL-terminated, and `st` is valid mutable
            // storage.
            if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                < 0
            {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(err);
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                if stack.len() >= MAX_CLEANUP_DEPTH {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("cell directory nesting exceeds depth limit ({MAX_CLEANUP_DEPTH})"),
                    ));
                }
                // SAFETY: `dir_fd` and `name` are valid; `O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK`
                // avoids symlinks and FIFOs.
                let child = unsafe {
                    libc::openat(
                        dir_fd,
                        name.as_ptr(),
                        libc::O_RDONLY
                            | libc::O_DIRECTORY
                            | libc::O_NOFOLLOW
                            | libc::O_NONBLOCK
                            | libc::O_CLOEXEC,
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
                // Push child and drop the rest of the parent's batch immediately so siblings are
                // not retained across frames.
                stack.push(Frame { fd: child, name_in_parent: Some(name) });
                continue 'outer;
            }
            unlinkat_ignore_enoent(dir_fd, &name, 0)?;
        }
    }
    Ok(())
}

/// Removes the directory of the cell at `cell_dir`, as [`remove_cell_dir`] says.
fn remove_cell(cell_dir: &Path) -> Result<(), Error> {
    let name = DELETED;
    let deleted = cell_dir.join(name);
    let removing = || -> Result<(), Error> {
        match removals::rename(&cell_dir.join(DESCRIPTION), &deleted) {
            Ok(()) => removals::sync_dir(cell_dir)?,
            // Going already, or no cell: a deletion that stopped, or a making that did.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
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
        // Gone durably, the directory it was in synced. If syncing the parent fails after the
        // directory itself was already removed, mark it with `RemovedAfterSyncError` so callers
        // still clear path-local in-memory bookkeeping while propagating the error (hotbed review
        // 406 #2483).
        fail::fail_point!("local_cell::sync_parent_after_rmdir", |_| Err(Error::new(
            RemovedAfterSyncError(std::io::Error::other(
                "failpoint local_cell::sync_parent_after_rmdir"
            ))
        )));
        removals::sync_dir(parent(cell_dir)).map_err(|err| Error::new(RemovedAfterSyncError(err)))
    };
    removing().with_context(|| format!("removing {}", cell_dir.display()))
}

#[cfg(all(unix, not(madsim)))]
fn write_unmade_marker_at(
    dir_fd: std::os::fd::RawFd,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;

    // SAFETY: `dir_fd` is a valid open directory fd and `c"unmade"` is NUL-terminated.
    let raw = unsafe {
        libc::openat(
            dir_fd,
            c"unmade".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o666 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly opened valid file descriptor.
    // cladefs: outside the simulation: descriptor-bound `openat` on the pinned directory fd, not
    // built under madsim.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unmade entry is not a regular file",
        ));
    }
    if let Some(head) = owned_head {
        let payload = encode_unmade_marker(head);
        file.write_all(&payload)?;
        file.set_len(payload.len() as u64)?;
    }
    file.sync_all()?;
    // SAFETY: `dir_fd` is a valid open directory fd.
    if unsafe { libc::fsync(dir_fd) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Removes a local-only unmade directory without creating `store.deleted`, unlinking `store`
/// directly and retaining `unmade` until all other contents are gone (review 437 #2763, review
/// 439 #2796, review 444 #2815). When `allow_owned` is `false`, refuses owned markers when `store`
/// exists (so an owned marker written before `store` on a crashed creation is still cleanly
/// removable).
fn remove_unmade_local_only(cell_dir: &Path, allow_owned: bool) -> Result<(), Error> {
    let removing = || -> Result<(), Error> {
        if host_fs::exists(cell_dir.join(DELETED))? {
            anyhow::bail!("{} already carries a deletion tombstone", cell_dir.display());
        }
        let has_store = host_fs::exists(cell_dir.join(DESCRIPTION))?;
        if !allow_owned && has_store && unmade_ownership_host(cell_dir)?.is_owned() {
            anyhow::bail!("{} is marked as an owned unmade child with store", cell_dir.display());
        }
        // Unlink `DESCRIPTION` directly rather than renaming to `DELETED` so interruption never
        // leaves a bucket-deletion tombstone naming a live production cell.
        if has_store {
            match removals::remove_file(&cell_dir.join(DESCRIPTION)) {
                Ok(()) => removals::sync_dir(cell_dir)?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        let entries = match host_fs::read_dir(cell_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            entries => Some(entries?),
        };
        for entry in entries.into_iter().flatten() {
            let entry = entry?;
            if entry.file_name() == UNMADE {
                continue;
            }
            remove(match entry.file_type()?.is_dir() {
                true => removals::remove_dir_all(&entry.path()),
                false => removals::remove_file(&entry.path()),
            })?;
        }
        remove(removals::remove_file(&cell_dir.join(UNMADE)))?;
        remove(removals::remove_dir(cell_dir))?;
        removals::sync_dir(parent(cell_dir)).map_err(|err| Error::new(RemovedAfterSyncError(err)))
    };
    removing().with_context(|| format!("removing local-only unmade {}", cell_dir.display()))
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

    /// Hotbed review 406 #2487: `TombstonedDir::lock_on` opens the pathname once with
    /// `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`, so a FIFO at the path fails immediately without
    /// blocking.
    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn tombstoned_dir_lock_on_fifo_fails_without_blocking() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();
        let fifo = temp.path().join("cell.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path string.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = TombstonedDir::lock_on(&host, &fifo)
            .err()
            .expect("FIFO at cell path must fail immediately");
        assert!(
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.raw_os_error() == Some(libc::ENOTDIR))
            }),
            "expected ENOTDIR for FIFO, got {err:#}"
        );
    }

    /// Hotbed review 406 #2479 & #2482: if a locked tombstoned directory is moved aside and
    /// replaced with an empty directory created by `create_cell_dir` (or simply moved aside with no
    /// replacement), `TombstonedDir::remove` refuses with `EBUSY`, leaves the empty replacement
    /// directory untouched, and leaves the moved directory and its `store.deleted` marker intact.
    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn tombstoned_dir_remove_preserves_empty_replacement_and_displaced_dir() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();
        let cell_path = temp.path().join("cell");
        let displaced = temp.path().join("cell.moved");
        create_cell_dir(&cell_path).unwrap();
        let cell = bucket_cell::layout::test_cell(41);
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 20, cell };
        create_host_on(&host, &cell_path, description, BUCKET, Kind::Disk).unwrap();
        host_fs::rename(cell_path.join(DESCRIPTION), cell_path.join(DELETED)).unwrap();

        // 1. Displaced with an empty replacement at `cell_path`: neither is removed.
        let locked = TombstonedDir::lock_on(&host, &cell_path).unwrap().unwrap();
        host_fs::rename(&cell_path, &displaced).unwrap();
        create_cell_dir(&cell_path).unwrap();
        let err = locked.remove(&host, ExpectedTombstone::BucketCell(cell)).unwrap_err();
        assert!(
            err.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
            }),
            "expected EBUSY/WouldBlock, got {err:#}"
        );
        assert!(cell_path.is_dir(), "empty replacement directory must stay intact");
        assert!(
            displaced.join(DELETED).is_file(),
            "displaced directory's store.deleted must stay intact"
        );

        // 2. Displaced with `cell_path` absent (`nlink > 0`): moved directory stays intact and
        //    `remove` returns `EBUSY` rather than falsely succeeding.
        host_fs::remove_dir(&cell_path).unwrap();
        host_fs::rename(&displaced, &cell_path).unwrap();
        let locked = TombstonedDir::lock_on(&host, &cell_path).unwrap().unwrap();
        host_fs::rename(&cell_path, &displaced).unwrap();
        let err = locked.remove(&host, ExpectedTombstone::BucketCell(cell)).unwrap_err();
        assert!(
            err.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
            }),
            "expected EBUSY/WouldBlock when moved away, got {err:#}"
        );
        assert!(
            displaced.join(DELETED).is_file(),
            "moved directory's store.deleted must stay intact when path is absent"
        );
    }

    /// Hotbed review 406 #2486: cleanup traversal rejects excessive directory nesting while
    /// preserving `store.deleted`, and cleans multi-batch directories (> CLEANUP_ENTRY_BATCH)
    /// across subdirectories without unbounded buffering or recursion.
    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn tombstoned_dir_remove_enforces_depth_bound_and_multi_batch_cleanup() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();

        // 1. Nesting beyond MAX_CLEANUP_DEPTH fails cleanly and preserves `store.deleted`.
        let deep = temp.path().join("deep");
        create_cell_dir(&deep).unwrap();
        let cell = bucket_cell::layout::test_cell(42);
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 20, cell };
        create_host_on(&host, &deep, description, BUCKET, Kind::Disk).unwrap();
        host_fs::rename(deep.join(DESCRIPTION), deep.join(DELETED)).unwrap();
        let mut cursor = deep.clone();
        for level in 0..=MAX_CLEANUP_DEPTH {
            cursor = cursor.join(format!("d{level}"));
            host_fs::create_dir(&cursor).unwrap();
        }
        let locked = TombstonedDir::lock_on(&host, &deep).unwrap().unwrap();
        let err = locked.remove(&host, ExpectedTombstone::BucketCell(cell)).unwrap_err();
        assert!(
            err.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::InvalidData)
            }),
            "expected InvalidData on excessive nesting, got {err:#}"
        );
        assert!(
            deep.join(DELETED).is_file(),
            "store.deleted must remain intact when cleanup aborts on depth limit"
        );

        // 2. Multi-batch directory (> CLEANUP_ENTRY_BATCH files across nested subdirs) succeeds.
        let wide = temp.path().join("wide");
        create_cell_dir(&wide).unwrap();
        let sub = wide.join("extents").join("bucket0");
        host_fs::create_dir_all(&sub).unwrap();
        for i in 0..(CLEANUP_ENTRY_BATCH * 2 + 17) {
            host_fs::write(sub.join(format!("e{i:04}")), b"x").unwrap();
        }
        let locked = TombstonedDir::lock_on(&host, &wide).unwrap().unwrap();
        locked.remove(&host, ExpectedTombstone::NoneOnly).unwrap();
        assert!(!wide.exists(), "wide directory should be completely removed");
    }

    /// Hotbed review 406 #2483: if syncing the parent directory fails after `rmdir` succeeded,
    /// `TombstonedDir::remove` propagates `RemovedAfterSyncError` (`local_removed_despite_error`)
    /// and still clears `host.left_unmade`.
    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn tombstoned_dir_parent_sync_failure_reports_local_removal_and_clears_left_unmade() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("unmade-cell");
        create_cell_dir(&path).unwrap();
        left_unmade_on(&host, &path);
        assert!(host.left_unmade.lock().unwrap().contains_key(&crate::deferral::key(&path)));

        // Review 446 #2819: replacing a `left_unmade` path with a new directory inode must NOT
        // classify the replacement directory as unmade.
        let replaced = temp.path().join("replaced-unmade");
        create_cell_dir(&replaced).unwrap();
        left_unmade_on(&host, &replaced);
        assert!(unmade_marked_host_on(&host, &replaced).unwrap());
        host_fs::remove_dir_all(&replaced).unwrap();
        create_cell_dir(&replaced).unwrap();
        host_fs::write(replaced.join(DESCRIPTION), b"cell=1").unwrap();
        assert!(
            !unmade_marked_host_on(&host, &replaced).unwrap(),
            "replacement inode at a previously left_unmade path must not be classified unmade"
        );
        assert!(
            !unmade_host_on(&host, &replaced).unwrap(),
            "replacement inode with store must not be classified unmade"
        );

        fail::cfg("local_cell::sync_parent_after_rmdir", "1*return").unwrap();
        let locked = TombstonedDir::lock_on(&host, &path).unwrap().unwrap();
        let err = locked.remove(&host, ExpectedTombstone::NoneOnly).unwrap_err();
        fail::remove("local_cell::sync_parent_after_rmdir");

        assert!(local_removed_despite_error(&err), "expected RemovedAfterSyncError, got {err:#}");
        assert!(!path.exists(), "directory was unlinked before parent sync failed");
        assert!(
            !host.left_unmade.lock().unwrap().contains_key(&crate::deferral::key(&path)),
            "left_unmade must be cleared even when parent sync fails after rmdir"
        );
    }

    /// Hotbed review 428 #2677, review 429 #2694/#2695, review 432 #2703:
    /// `remove_empty_cell_dir_on` removes an empty leftover directory, preserves parent sync,
    /// refuses to delete a non-empty directory without discharging its footprint accounting, and
    /// propagates lock contention as a retryable error rather than treating it as `NotEmpty`.
    #[test]
    fn remove_empty_cell_dir_refuses_non_empty_and_removes_empty() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();

        let populated = temp.path().join("replaced");
        create_cell_dir(&populated).unwrap();
        let marker = populated.join(DESCRIPTION);
        host_fs::write(&marker, b"replacement").unwrap();
        assert_eq!(
            remove_empty_cell_dir_on(&host, &populated).unwrap(),
            EmptyDirRemoval::NotEmpty,
            "non-empty directory with live store must return NotEmpty"
        );
        assert!(marker.is_file(), "replacement file must remain untouched");

        let populated_other = temp.path().join("replaced-other");
        create_cell_dir(&populated_other).unwrap();
        let other_file = populated_other.join("extra");
        host_fs::write(&other_file, b"payload").unwrap();
        assert_eq!(
            remove_empty_cell_dir_on(&host, &populated_other).unwrap(),
            EmptyDirRemoval::NotEmpty,
            "non-empty directory without store must return NotEmpty"
        );
        assert!(other_file.is_file(), "extra file must remain untouched");

        // Lock contention on an empty directory must propagate as an error so callers retry
        // rather than retiring recovery state while the empty directory still exists.
        let empty = temp.path().join("empty-remnant");
        create_cell_dir(&empty).unwrap();
        let held = TombstonedDir::lock_on(&host, &empty).unwrap().unwrap();
        assert!(
            remove_empty_cell_dir_on(&host, &empty).is_err(),
            "lock contention on an empty directory must return Err"
        );
        drop(held);

        assert_eq!(
            remove_empty_cell_dir_on(&host, &empty).unwrap(),
            EmptyDirRemoval::Removed,
            "empty dir must be removed once lock is released"
        );
        assert!(!empty.exists(), "empty remnant directory should be gone");
        assert_eq!(
            remove_empty_cell_dir_on(&host, &empty).unwrap(),
            EmptyDirRemoval::Gone,
            "missing dir must return Gone"
        );
    }

    /// Board 15718, review 437 #2763/#2764: `unmade_ownership_host` classifies absent, unmarked,
    /// and owned markers while refusing non-regular files and invalid payloads; `left_unmade_on`
    /// preserves owned markers; and `remove_unmade_local_only_on` removes unmarked unmade dirs
    /// without creating `store.deleted` while refusing owned dirs.
    #[test]
    fn unmade_owned_marker_distinguishes_owned_from_unmarked_and_survives_left_unmade() {
        let host = Host::new();
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("cell");
        create_cell_dir(&dir).unwrap();

        assert_eq!(
            unmade_ownership_host(&dir).unwrap(),
            UnmadeOwnership::Absent,
            "missing unmade file must report Absent"
        );
        host_fs::write(dir.join(UNMADE), b"").unwrap();
        assert_eq!(
            unmade_ownership_host(&dir).unwrap(),
            UnmadeOwnership::Unmarked,
            "empty unmarked unmade file must report Unmarked"
        );

        // Corrupt non-empty payload must return InvalidData, never silently classify as Unmarked.
        host_fs::write(dir.join(UNMADE), b"garbage\n").unwrap();
        assert_eq!(
            unmade_ownership_host(&dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData,
            "unrecognized unmade payload must return InvalidData"
        );

        // Symlink as `unmade` must be refused by O_NOFOLLOW (never followed).
        host_fs::remove_file(dir.join(UNMADE)).unwrap();
        let target = temp.path().join("outside");
        host_fs::write(&target, UNMADE_OWNED_MARKER).unwrap();
        #[cfg(not(madsim))]
        {
            std::os::unix::fs::symlink(&target, dir.join(UNMADE)).unwrap();
            assert!(
                unmade_ownership_host(&dir).is_err(),
                "symlink unmade must be refused by O_NOFOLLOW"
            );
            assert!(
                mark_unmade_owned_on(&dir).is_err(),
                "mark_unmade_owned_on must refuse symlink unmade"
            );
            host_fs::remove_file(dir.join(UNMADE)).unwrap();
        }

        mark_unmade_owned_on(&dir).unwrap();
        assert_eq!(
            unmade_ownership_host(&dir).unwrap(),
            UnmadeOwnership::OwnedUntaken,
            "marked unmade file must report OwnedUntaken"
        );

        left_unmade_on(&host, &dir);
        assert_eq!(
            unmade_ownership_host(&dir).unwrap(),
            UnmadeOwnership::OwnedUntaken,
            "left_unmade_on must preserve an existing owned marker"
        );

        // Owned unmade dir WITH `store` must be refused by `remove_unmade_local_only_on`.
        host_fs::write(dir.join(DESCRIPTION), b"cell=1").unwrap();
        assert!(remove_unmade_local_only_on(&host, &dir).is_err());
        assert!(dir.exists());

        // Review 439 #2796: owned unmade dir WITHOUT `store` (crash between UNMADE and store)
        // must be cleanly removed by `remove_unmade_local_only_on`.
        host_fs::remove_file(dir.join(DESCRIPTION)).unwrap();
        remove_unmade_local_only_on(&host, &dir).unwrap();
        assert!(!dir.exists());

        // OwnedHolder round-trip + force local-only removal without `store.deleted`.
        let holder_dir = temp.path().join("holder");
        let holder_inode = create_cell_dir_inode(&holder_dir).unwrap();
        mark_unmade_owned_head_on(
            &holder_dir,
            bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder: 0x0123_4567_89ab_cdef },
        )
        .unwrap();
        assert_eq!(
            unmade_ownership_host(&holder_dir).unwrap(),
            UnmadeOwnership::OwnedHolder(0x0123_4567_89ab_cdef)
        );
        host_fs::write(holder_dir.join(DESCRIPTION), b"cell=1").unwrap();
        // Review 444 #2814: missing inode must NOT act as wildcard on Unix, and mismatched inode
        // must leave a replacement directory completely untouched.
        #[cfg(all(unix, not(madsim)))]
        {
            discard_created_unmade_dir_on(&host, &holder_dir, None, None, None);
            assert!(holder_dir.join(DESCRIPTION).exists(), "None inode must not delete dir");
            let wrong_inode = holder_inode.map(|(d, i)| (d, i.wrapping_add(1)));
            discard_created_unmade_dir_on(&host, &holder_dir, wrong_inode, None, None);
            assert!(
                holder_dir.join(DESCRIPTION).exists(),
                "mismatched inode must not delete replacement dir"
            );
            assert!(
                !preserve_created_unmade_with_store_on(
                    &host,
                    &holder_dir,
                    wrong_inode,
                    None,
                    bucket_cell::lifecycle::UnmadeHead::Untaken,
                ),
                "preserve_created_unmade_with_store_on must refuse mismatched inode"
            );
        }
        discard_created_unmade_dir_on(&host, &holder_dir, holder_inode, None, None);
        assert!(!holder_dir.exists(), "matching inode must remove created unmade dir cleanly");

        // For an unmarked unmade directory, `remove_unmade_local_only_on` removes it cleanly
        // without creating `store.deleted`.
        let local_only = temp.path().join("taken-unmade");
        create_cell_dir(&local_only).unwrap();
        host_fs::write(local_only.join(UNMADE), b"").unwrap();
        host_fs::write(local_only.join(DESCRIPTION), b"cell=1").unwrap();
        remove_unmade_local_only_on(&host, &local_only).unwrap();
        assert!(!local_only.exists());
    }
}
