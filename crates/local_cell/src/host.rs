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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Upper bounds for host-wide segment framing duration histograms, in seconds (board 17254).
pub const SEGMENT_FRAMING_DURATION_BOUNDS_SECS: [f64; 13] =
    [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Host-wide upload-lag wait, segment framing, and commit-seal copy vs. new counters/histograms
/// owned per [`Host`] (board 17254).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UploadHostStats {
    /// Cumulative nanoseconds commits spent waiting at the upload lag bound (`Awaited::Lag`).
    pub lag_wait_ns: u64,
    /// Per-bucket non-cumulative counts matching [`SEGMENT_FRAMING_DURATION_BOUNDS_SECS`].
    pub framing_duration_buckets: [u64; SEGMENT_FRAMING_DURATION_BOUNDS_SECS.len()],
    /// Total segment framings across all buckets (including `> 10 s`, matching `+Inf`).
    pub framing_duration_count: u64,
    /// Cumulative nanoseconds spent framing segments.
    pub framing_duration_ns: u64,
    /// Segments framed in place (no data copy).
    pub framings_in_place: u64,
    /// Segments framed in a copy (compressed/rewritten).
    pub framings_copy: u64,
    /// Logical segment bytes framed in place.
    pub framing_bytes_in_place: u64,
    /// Logical segment bytes framed in a copy.
    pub framing_bytes_copy: u64,
    /// Open extents sealed in place without copying during commits.
    pub sealed_extents_new: u64,
    /// Open extents copied while sealing during commits.
    pub sealed_extents_copied: u64,
    /// Bytes of open extents sealed in place without copying during commits.
    pub sealed_bytes_new: u64,
    /// Bytes of open extents copied while sealing during commits.
    pub sealed_bytes_copied: u64,
    /// Inline writer cleanup rounds that ran a deletion decision (board 18874).
    pub cleanup_rounds: u64,
    /// Dead bucket objects deleted inline by writers (board 18874).
    pub cleanup_deleted_objects: u64,
    /// Inline writer cleanup rounds aborted because listing `<C>refs/` failed (board 18874).
    pub cleanup_list_errors: u64,
    /// Inline writer cleanup rounds aborted because `<C>refs/` held an unrecognized key or prefix (board 18874).
    pub cleanup_unrecognized_refs: u64,
    /// Inline writer cleanup rounds aborted because a kept origin was out of range or failed recovery (board 18874).
    pub cleanup_origin_errors: u64,
    /// Inline writer cleanup delete batches that failed and remained queued for retry (board 18874).
    pub cleanup_delete_errors: u64,
}

pub(crate) struct UploadHostMetrics {
    lag_wait_ns: AtomicU64,
    framing_duration_buckets: [AtomicU64; SEGMENT_FRAMING_DURATION_BOUNDS_SECS.len() + 1],
    framing_duration_ns: AtomicU64,
    framings_in_place: AtomicU64,
    framings_copy: AtomicU64,
    framing_bytes_in_place: AtomicU64,
    framing_bytes_copy: AtomicU64,
    sealed_extents_new: AtomicU64,
    sealed_extents_copied: AtomicU64,
    sealed_bytes_new: AtomicU64,
    sealed_bytes_copied: AtomicU64,
    cleanup_rounds: AtomicU64,
    cleanup_deleted_objects: AtomicU64,
    cleanup_list_errors: AtomicU64,
    cleanup_unrecognized_refs: AtomicU64,
    cleanup_origin_errors: AtomicU64,
    cleanup_delete_errors: AtomicU64,
}

impl Default for UploadHostMetrics {
    fn default() -> Self {
        Self {
            lag_wait_ns: AtomicU64::new(0),
            framing_duration_buckets: [const { AtomicU64::new(0) };
                SEGMENT_FRAMING_DURATION_BOUNDS_SECS.len() + 1],
            framing_duration_ns: AtomicU64::new(0),
            framings_in_place: AtomicU64::new(0),
            framings_copy: AtomicU64::new(0),
            framing_bytes_in_place: AtomicU64::new(0),
            framing_bytes_copy: AtomicU64::new(0),
            sealed_extents_new: AtomicU64::new(0),
            sealed_extents_copied: AtomicU64::new(0),
            sealed_bytes_new: AtomicU64::new(0),
            sealed_bytes_copied: AtomicU64::new(0),
            cleanup_rounds: AtomicU64::new(0),
            cleanup_deleted_objects: AtomicU64::new(0),
            cleanup_list_errors: AtomicU64::new(0),
            cleanup_unrecognized_refs: AtomicU64::new(0),
            cleanup_origin_errors: AtomicU64::new(0),
            cleanup_delete_errors: AtomicU64::new(0),
        }
    }
}

impl UploadHostMetrics {
    pub(crate) fn record_lag_wait(&self, took: Duration) {
        self.lag_wait_ns.fetch_add(took.as_nanos() as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_segment_framing(&self, took: Duration, in_place: bool, len: u64) {
        let secs = took.as_secs_f64();
        let idx = SEGMENT_FRAMING_DURATION_BOUNDS_SECS
            .iter()
            .position(|bound| secs <= *bound)
            .unwrap_or(SEGMENT_FRAMING_DURATION_BOUNDS_SECS.len());
        self.framing_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.framing_duration_ns.fetch_add(took.as_nanos() as u64, Ordering::Relaxed);
        if in_place {
            self.framings_in_place.fetch_add(1, Ordering::Relaxed);
            self.framing_bytes_in_place.fetch_add(len, Ordering::Relaxed);
        } else {
            self.framings_copy.fetch_add(1, Ordering::Relaxed);
            self.framing_bytes_copy.fetch_add(len, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_commit_sealed(
        &self,
        new_extents: u64,
        new_bytes: u64,
        copied_extents: u64,
        copied_bytes: u64,
    ) {
        if new_extents > 0 {
            self.sealed_extents_new.fetch_add(new_extents, Ordering::Relaxed);
        }
        if new_bytes > 0 {
            self.sealed_bytes_new.fetch_add(new_bytes, Ordering::Relaxed);
        }
        if copied_extents > 0 {
            self.sealed_extents_copied.fetch_add(copied_extents, Ordering::Relaxed);
        }
        if copied_bytes > 0 {
            self.sealed_bytes_copied.fetch_add(copied_bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_cleanup_round(&self, deleted: usize, failed_batches: usize) {
        self.cleanup_rounds.fetch_add(1, Ordering::Relaxed);
        if deleted > 0 {
            self.cleanup_deleted_objects.fetch_add(deleted as u64, Ordering::Relaxed);
        }
        if failed_batches > 0 {
            self.cleanup_delete_errors.fetch_add(failed_batches as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_cleanup_list_error(&self) {
        self.cleanup_list_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_cleanup_unrecognized_ref(&self) {
        self.cleanup_unrecognized_refs.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_cleanup_origin_error(&self) {
        self.cleanup_origin_errors.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> UploadHostStats {
        let mut framing_duration_buckets = [0u64; SEGMENT_FRAMING_DURATION_BOUNDS_SECS.len()];
        let mut framing_duration_count = 0u64;
        for (i, slot) in self.framing_duration_buckets.iter().enumerate() {
            let v = slot.load(Ordering::Relaxed);
            if i < framing_duration_buckets.len() {
                framing_duration_buckets[i] = v;
            }
            framing_duration_count = framing_duration_count.saturating_add(v);
        }
        UploadHostStats {
            lag_wait_ns: self.lag_wait_ns.load(Ordering::Relaxed),
            framing_duration_buckets,
            framing_duration_count,
            framing_duration_ns: self.framing_duration_ns.load(Ordering::Relaxed),
            framings_in_place: self.framings_in_place.load(Ordering::Relaxed),
            framings_copy: self.framings_copy.load(Ordering::Relaxed),
            framing_bytes_in_place: self.framing_bytes_in_place.load(Ordering::Relaxed),
            framing_bytes_copy: self.framing_bytes_copy.load(Ordering::Relaxed),
            sealed_extents_new: self.sealed_extents_new.load(Ordering::Relaxed),
            sealed_extents_copied: self.sealed_extents_copied.load(Ordering::Relaxed),
            sealed_bytes_new: self.sealed_bytes_new.load(Ordering::Relaxed),
            sealed_bytes_copied: self.sealed_bytes_copied.load(Ordering::Relaxed),
            cleanup_rounds: self.cleanup_rounds.load(Ordering::Relaxed),
            cleanup_deleted_objects: self.cleanup_deleted_objects.load(Ordering::Relaxed),
            cleanup_list_errors: self.cleanup_list_errors.load(Ordering::Relaxed),
            cleanup_unrecognized_refs: self.cleanup_unrecognized_refs.load(Ordering::Relaxed),
            cleanup_origin_errors: self.cleanup_origin_errors.load(Ordering::Relaxed),
            cleanup_delete_errors: self.cleanup_delete_errors.load(Ordering::Relaxed),
        }
    }
}

/// Most concurrent `LocalCell::flush` disk syncs per host: bounds blocking threads spawned on the
/// bucket and daemon runtimes when hundreds of cells' uploaders or background flushers flush at
/// once (board 744, board 2944, sqlite density).
pub(crate) const FLUSH_TURNS: usize = 32;

/// Directory identity guard recorded in [`Host::left_unmade`]: prefers Linux's inode generation
/// (`FS_IOC_GETVERSION`, holding zero FDs) when supported by the filesystem, and otherwise pins
/// the directory inode with an unlocked `O_RDONLY | O_DIRECTORY` descriptor
/// so the kernel cannot recycle `(dev, ino)` while the entry lives in `Host::left_unmade` (review
/// 446 #2819, board 16814, review 959 #5484).
#[cfg(all(unix, not(madsim)))]
enum LeftUnmadeGuard {
    Generation(u32),
    Pinned(std::os::fd::OwnedFd),
    /// Recorded only when opening the directory itself failed (e.g. `EMFILE`/`EACCES`): neither
    /// generation nor a pinned fd could be obtained, so matching `(dev, ino)` reports an
    /// indeterminate-identity error rather than accepting a potentially recycled inode (review 960
    /// #5488).
    Unverified,
}

#[cfg(all(unix, not(madsim)))]
pub(crate) struct LeftUnmadeEntry {
    dev: u64,
    ino: u64,
    guard: LeftUnmadeGuard,
}

#[cfg(not(all(unix, not(madsim))))]
pub(crate) struct LeftUnmadeEntry;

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
    pub(crate) left_unmade: Mutex<HashMap<PathBuf, Arc<LeftUnmadeEntry>>>,
    unpacked: Arc<crate::framed::Unpacked>,
    pub(crate) deferred: Mutex<HashMap<PathBuf, Arc<crate::deferral::Deferral>>>,
    pub(crate) flush_turns: tokio::sync::Semaphore,
    /// cladefs: what its cells' closed openings left, their takings, which their next openings
    /// here go on from.
    pub(crate) takings: crate::takings::Takings,
    /// Set to `true` when `cladefsd` begins a `DrainMode::Wal` shutdown (board 17273): closing
    /// uploaders stop immediately without waiting for object storage or detaching `Record::wal`.
    pub(crate) wal_drain: tokio::sync::watch::Sender<bool>,
    /// Records any final local durability barrier failure (`flush`/`close` `ENOSPC`/`EIO`) during
    /// `DrainMode::Wal` shutdown so the daemon never reports a clean drain after losing dirty
    /// writes (High #12).
    wal_drain_failure: Mutex<Option<String>>,
    /// Host-wide upload lag-wait, segment framing, and commit-seal copy vs. new metrics (board 17254).
    pub(crate) upload_metrics: UploadHostMetrics,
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
            left_unmade: Mutex::new(HashMap::new()),
            unpacked,
            deferred: Mutex::new(HashMap::new()),
            flush_turns: tokio::sync::Semaphore::new(FLUSH_TURNS),
            takings: crate::takings::Takings::default(),
            wal_drain: tokio::sync::watch::channel(false).0,
            wal_drain_failure: Mutex::new(None),
            upload_metrics: UploadHostMetrics::default(),
        })
    }

    /// The process's default `local_cell` host context outside `madsim`.
    #[cfg(not(madsim))]
    pub fn process() -> &'static Arc<Self> {
        // Outside the simulation: single default host context for standalone CLIs and tests.
        static PROCESS: OnceLock<Arc<Host>> = OnceLock::new();
        PROCESS.get_or_init(|| Self::with_bucket(Arc::clone(bucket_cell::Host::process())))
    }

    /// Signals whether this host is executing a `DrainMode::Wal` shutdown (board 17273), waking
    /// active uploaders so closing cells exit cleanly without waiting for object storage.
    ///
    /// Preserves any previously recorded `wal_drain_failure` across repeated drain attempts so a
    /// failed final durability flush is never forgotten on retry (M-lossy durability failure).
    pub fn set_wal_drain(&self, draining: bool) {
        self.wal_drain.send_replace(draining);
    }

    /// Records a final local durability failure (`ENOSPC`/`EIO`) encountered during `DrainMode::Wal`
    /// shutdown so `drain_daemon` reports an error rather than false success (High #12).
    pub fn record_wal_drain_failure(&self, detail: String) {
        let mut slot =
            self.wal_drain_failure.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(detail);
        }
    }

    /// Returns the first local durability failure recorded during `DrainMode::Wal` shutdown, if
    /// any.
    pub fn wal_drain_failure(&self) -> Option<String> {
        self.wal_drain_failure.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Whether this host is currently in a `DrainMode::Wal` shutdown (board 17273).
    pub fn wal_draining(&self) -> bool {
        *self.wal_drain.borrow()
    }

    /// Subscribes to `DrainMode::Wal` shutdown transitions on this host (board 17273).
    pub(crate) fn wal_drain_rx(&self) -> tokio::sync::watch::Receiver<bool> {
        self.wal_drain.subscribe()
    }

    /// The underlying `bucket_cell::Host`.
    pub fn bucket(&self) -> &Arc<bucket_cell::Host> {
        &self.bucket
    }

    /// Snapshot of host-wide upload lag-wait, segment framing, and commit-seal copy vs. new
    /// metrics (board 17254).
    pub fn upload_metrics(&self) -> UploadHostStats {
        self.upload_metrics.snapshot()
    }

    /// Configures the worker thread count for this host's `cladefs bucket` runtime (from TOML
    /// `[bucket].threads`, clamped to `1..=64`). Must be called before the bucket runtime starts.
    pub fn set_bucket_threads(&self, threads: usize) {
        self.bucket_threads.store(threads.clamp(1, 64), std::sync::atomic::Ordering::Relaxed);
    }

    /// Bounds this host's page cache as `options` say (a daemon given its memory, board 17698):
    /// made with them if it isn't yet, bounded anew if it is, as a host a daemon boots on again
    /// has it ([`crate::pages::PageCache::bound`]).
    pub fn configure_pages(&self, options: crate::pages::Options) {
        let mut made = false;
        let pages = self.pages.get_or_init(|| {
            made = true;
            crate::pages::PageCache::new(options)
        });
        if !made {
            pages.bound(options);
        }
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

/// cladefs: the cell at `path` on `host` is whole, as its maker made it ([`LocalCell::made`],
/// TASK-196): the file saying it is not goes, durably, its maker having let it go.
pub fn made_host_on(host: &Arc<Host>, path: &Path) -> Result<(), Error> {
    let key = crate::deferral::key(path);
    // Snapshot any pre-existing `left_unmade` registration before marking the cell whole so a
    // concurrent replacement failure registered after `made_host_on` started is never cleared
    // (board 16814, review 959 #5483).
    let prior = host.left_unmade.lock().unwrap().get(&key).cloned();
    // cladefs: its durability deferred, its `UNMADE` file goes as it settles (board 7420).
    if crate::deferral::of_on(host, path).is_some_and(|deferral| deferral.mark_made()) {
        if let Some(prior) = prior {
            let mut left = host.left_unmade.lock().unwrap();
            if left.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &prior)) {
                left.remove(&key);
            }
        }
        return Ok(());
    }
    let dir = HostDir::new_on(host, path)?;
    let made = match dir.remove(UNMADE) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    made.and_then(|()| dir.sync_dir(""))
        .with_context(|| format!("making {} whole", path.display()))?;
    if let Some(prior) = prior {
        let mut left = host.left_unmade.lock().unwrap();
        if left.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &prior)) {
            left.remove(&key);
        }
    }
    Ok(())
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
/// `Ok(None)` if absent or not a directory (review 446 #2818/#2819, review 862 finding 5057).
pub fn host_dir_inode(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    #[cfg(unix)]
    {
        use host_fs::MetadataExt as _;
        match host_fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => Ok(Some((meta.dev(), meta.ino()))),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

#[cfg(all(unix, not(madsim)))]
fn left_unmade_entry_of_fd(
    fd: std::os::fd::OwnedFd,
    (dev, ino): (u64, u64),
    path: &Path,
) -> LeftUnmadeEntry {
    use std::os::fd::AsRawFd as _;

    let guard = match dir_inode_generation(fd.as_raw_fd()) {
        Ok(Some(generation)) => LeftUnmadeGuard::Generation(generation),
        Ok(None) => LeftUnmadeGuard::Pinned(fd),
        Err(err) => {
            log::warn!(
                "cladefs: reading inode generation of {} for left_unmade (pinning dir fd): {err}",
                path.display()
            );
            LeftUnmadeGuard::Pinned(fd)
        }
    };
    LeftUnmadeEntry { dev, ino, guard }
}

#[cfg(all(unix, not(madsim)))]
fn left_unmade_entry_of_path(path: &Path) -> std::io::Result<Option<LeftUnmadeEntry>> {
    use std::os::fd::AsRawFd as _;

    match open_dir_fd(path) {
        Ok(Some(fd)) => {
            let (dev, ino, _) = fstat_dev_ino_nlink(fd.as_raw_fd())?;
            Ok(Some(left_unmade_entry_of_fd(fd, (dev, ino), path)))
        }
        Ok(None) => Ok(None),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => Ok(None),
        Err(err) => {
            // Fall back to `symlink_metadata` when the directory cannot be opened (e.g. `EACCES`
            // or `EMFILE`), marking identity unverified so a recycled inode cannot silently match
            // (review 960 #5488).
            log::warn!("cladefs: opening {} for left_unmade: {err}", path.display());
            Ok(host_dir_inode(path)?.map(|(dev, ino)| LeftUnmadeEntry {
                dev,
                ino,
                guard: LeftUnmadeGuard::Unverified,
            }))
        }
    }
}

fn left_unmade_matches(host: &Host, path: &Path) -> std::io::Result<bool> {
    let key = crate::deferral::key(path);
    let want = host.left_unmade.lock().unwrap().get(&key).cloned();
    let Some(want) = want else { return Ok(false) };
    #[cfg(all(unix, not(madsim)))]
    {
        use std::os::fd::AsRawFd as _;

        let matched = match &want.guard {
            LeftUnmadeGuard::Pinned(pinned_fd) => {
                // `pinned_fd` keeps `(want.dev, want.ino)` allocated in the kernel so no
                // replacement directory can reuse it; checking `nlink > 0` plus `host_dir_inode`
                // detects both out-of-band unlink and path replacement.
                let (_, _, nlink) = fstat_dev_ino_nlink(pinned_fd.as_raw_fd())?;
                nlink > 0 && host_dir_inode(path)? == Some((want.dev, want.ino))
            }
            LeftUnmadeGuard::Generation(want_gen) => match host_dir_inode(path)? {
                Some((dev, ino)) if (dev, ino) == (want.dev, want.ino) => match open_dir_fd(path) {
                    Ok(Some(fd)) => {
                        let (fd_dev, fd_ino, _) = fstat_dev_ino_nlink(fd.as_raw_fd())?;
                        if (fd_dev, fd_ino) != (want.dev, want.ino) {
                            false
                        } else {
                            let Some(got_gen) = dir_inode_generation(fd.as_raw_fd())? else {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::Unsupported,
                                    format!(
                                        "inode generation unavailable while validating {}",
                                        path.display()
                                    ),
                                ));
                            };
                            got_gen == *want_gen
                        }
                    }
                    Ok(None) => false,
                    Err(err) if matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {
                        false
                    }
                    Err(err) => return Err(err),
                },
                _ => false,
            },
            LeftUnmadeGuard::Unverified => match host_dir_inode(path)? {
                Some((dev, ino)) if (dev, ino) == (want.dev, want.ino) => {
                    return Err(std::io::Error::other(format!(
                        "unmade directory identity for {} could not be verified without \
                         generation or pinned descriptor",
                        path.display()
                    )));
                }
                _ => false,
            },
        };
        if !matched {
            // Path vanished or was replaced by a different directory inode or generation: drop
            // this exact stale entry (by `Arc::ptr_eq`) so a replacement cell is never
            // misclassified as unmade (review 446 #2819, board 16814).
            let mut left = host.left_unmade.lock().unwrap();
            if left.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &want)) {
                left.remove(&key);
            }
        }
        Ok(matched)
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
    // Bind the in-memory entry to the directory's identity (generation or pinned fd) so a later
    // replacement at `path`—even on a recycled inode—is never misclassified as unmade (review 446
    // #2819, board 16814, review 959 #5484).
    #[cfg(all(unix, not(madsim)))]
    {
        let entry = match left_unmade_entry_of_path(path) {
            Ok(entry) => entry,
            Err(err) => {
                log::warn!("cladefs: statting {} for left_unmade: {err}", path.display());
                None
            }
        };
        if let Some(entry) = entry {
            let key = crate::deferral::key(path);
            let mut left = host.left_unmade.lock().unwrap();
            // Only an open pinned descriptor proves `(dev, ino)` could not have been recycled by
            // a replacement directory; preserve `Pinned` on transient open failure, but replace
            // `Generation` with `Unverified` so a recycled-inode replacement's failure is not
            // hidden behind the old generation (review 960 #5488, review 961 #5494).
            let keep_existing = matches!(entry.guard, LeftUnmadeGuard::Unverified)
                && left.get(&key).is_some_and(|cur| {
                    (cur.dev, cur.ino) == (entry.dev, entry.ino)
                        && matches!(cur.guard, LeftUnmadeGuard::Pinned(_))
                });
            if !keep_existing {
                left.insert(key, Arc::new(entry));
            }
        }
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        host.left_unmade
            .lock()
            .unwrap()
            .insert(crate::deferral::key(path), Arc::new(LeftUnmadeEntry));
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

/// cladefs: whether `path` is a directory a cell's making left unmade on `host` (TASK-79.84,
/// TASK-196, board 10506). A `stat` that fails says neither: its error, which a caller removing
/// what is unmade must not take for "unmade", a whole cell's description unread (board 14795).
pub fn unmade_host_on(host: &Host, path: &Path) -> std::io::Result<bool> {
    let left_unmade = left_unmade_matches(host, path);
    if matches!(left_unmade, Ok(true)) {
        return Ok(true);
    }
    // cladefs: whole here, its durability deferred (board 7420).
    if crate::deferral::made_here_on(host, path) {
        return left_unmade;
    }
    // Independent on-disk evidence (`UNMADE` marker or missing `DESCRIPTION`) still classifies
    // the directory as unmade even if `left_unmade_matches` was indeterminate (review 961 #5493).
    if host_fs::is_dir(path)?
        && (!host_fs::exists(path.join(DESCRIPTION))? || host_fs::exists(path.join(UNMADE))?)
    {
        return Ok(true);
    }
    left_unmade
}

/// cladefs: whether `path` is a directory explicitly marked as an unfinished cell creation on
/// `host` (`left_unmade` or carrying the `unmade` marker file, and NOT `store.deleted`). Unlike
/// [`unmade_host_on`], this never treats an empty unmarked directory (such as one left by a failed
/// final `rmdir` in `remove_cell`) as an unmade creation (review 339 #2023).
pub fn unmade_marked_host_on(host: &Host, path: &Path) -> std::io::Result<bool> {
    if deleting_host(path)? {
        return Ok(false);
    }
    let left_unmade = left_unmade_matches(host, path);
    if matches!(left_unmade, Ok(true)) {
        return Ok(true);
    }
    if crate::deferral::made_here_on(host, path) {
        return left_unmade;
    }
    // Independent on-disk `UNMADE` marker still classifies the directory as unmade even if
    // `left_unmade_matches` was indeterminate (review 961 #5493).
    if host_fs::is_dir(path)? && host_fs::exists(path.join(UNMADE))? {
        return Ok(true);
    }
    left_unmade
}

/// cladefs: places the cell at `path` on `host` (TASK-39.7, TASK-681).
pub fn place_host_on(host: &Arc<Host>, path: &Path, token: u64, force: bool) -> Result<(), Error> {
    place_host_local_on(host, path, token, force).map(|_| ())
}

/// Like [`place_host_on`], writing `token` to `path`'s local `store` description and returning the
/// coherent [`LiveCellMeta`] that was written while invalidating any lower-token cached taking on
/// `host`.
pub fn place_host_local_on(
    host: &Arc<Host>,
    path: &Path,
    token: u64,
    force: bool,
) -> Result<LiveCellMeta, Error> {
    place_host_local_with_hint_on(host, path, token, force).map(|(meta, _)| meta)
}

/// Like [`place_host_local_on`], also removing and returning any cached bucket taking on `host`
/// (and whether it is reopenable without a new epoch) so `PlaceCell` can raise the bucket head's
/// token in place without bumping the epoch.
pub fn place_host_local_with_hint_on(
    host: &Arc<Host>,
    path: &Path,
    token: u64,
    force: bool,
) -> Result<(LiveCellMeta, Option<(bucket_cell::head::Held, bool)>), Error> {
    let dir = HostDir::new_on(host, path).with_context(|| format!("placing {}", path.display()))?;
    dir.take().with_context(|| format!("placing {}", path.display()))?;
    struct Guard<'a, D: Dir> {
        dir: &'a D,
        claimed: bool,
    }
    impl<D: Dir> Drop for Guard<'_, D> {
        fn drop(&mut self) {
            if self.claimed {
                self.dir.unclaim();
            }
            self.dir.let_go();
        }
    }
    let mut guard = Guard { dir: &dir, claimed: false };
    dir.claim().with_context(|| format!("placing {}", path.display()))?;
    guard.claimed = true;
    let meta =
        place_meta(&dir, token, force).with_context(|| format!("placing {}", path.display()))?;
    let hint = host.takings.take_for_place(meta.cell, meta.bucket.as_deref());
    Ok((meta, hint))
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

/// cladefs: places the cell in `dir` at the placement whose fencing token is `token`, its takings
/// forced if `force`, as [`place_host_on`] places a host's cell: its description rewritten, durably.
pub fn place<D: Dir>(dir: &D, token: u64, force: bool) -> Result<(), Error> {
    place_meta(dir, token, force).map(|_| ())
}

pub(crate) fn place_meta<D: Dir>(dir: &D, token: u64, force: bool) -> Result<LiveCellMeta, Error> {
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
    Ok(LiveCellMeta {
        cell: described.cell,
        version: described.version,
        bucket: described.bucket,
        token: described.token,
    })
}

/// cladefs: places an already-open [`LocalCell<HostDir>`] on `host` at `token` through its
/// already-claimed directory lock and invalidates any lower-token cached taking on `host`.
pub fn place_open_cell(
    host: &Arc<Host>,
    cell: &LocalCell<HostDir>,
    token: u64,
    force: bool,
) -> Result<LiveCellMeta, Error> {
    let meta = cell.place_token(token, force)?;
    host.takings.invalidate_below(meta.cell, meta.bucket.as_deref(), token);
    Ok(meta)
}

/// cladefs: the fencing token of the placement of the cell at `path`, if it was placed
/// ([`place_host_on`]).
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
    let described = host_fs::aio::exists(path.join(DESCRIPTION))
        .await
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
                // sync host_fs: non-madsim fd-bound flock+fstat+lstat check before taking directory
                // claim.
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
        let Some(id) = (match host_fs::aio::symlink_metadata(path).await {
            Ok(meta) => {
                let id = (meta.dev(), meta.ino());
                host.dirs.take_id(id);
                Ok(Some(id))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        } as Result<Option<(u64, u64)>, Error>)?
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
    {
        use host_fs::MetadataExt as _;
        failpoint!("delete::cell");
        // Verify `path` still names the exact claimed `(dev, ino)` immediately before removal so a
        // replacement directory at `path` can never be deleted (hotbed review 407 #2488).
        match host_fs::aio::symlink_metadata(path).await {
            Ok(meta) if (meta.dev(), meta.ino()) == id => {}
            Ok(_) => return Err(io_ebusy("directory at path was replaced").into()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                drop(guard);
                #[cfg(all(unix, not(madsim)))]
                drop(fd);
                return Ok(true);
            }
            Err(err) => return Err(err.into()),
        }
        host_fs::blocking_async(|| remove_cell_dir_on(host, path)).await?;
    }
    drop(guard);
    #[cfg(all(unix, not(madsim)))]
    drop(fd);
    Ok(true)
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
        remove_dir_entries_at(dir_fd.as_raw_fd(), &[c"unmade"], &|| Ok(()))?;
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
        remove_dir_entries_at(dir_fd.as_raw_fd(), &[c"unmade"], &|| Ok(()))?;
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
            // Register `left_unmade` while still holding the parent directory lock after
            // confirming `cell_dir` resolves to `expected_inode` so a stale registration can
            // never overwrite a replacement's newer entry (review 960 #5492).
            let mut dir_fd = Some(dir_fd);
            if let Err(lock_err) = with_parent_dir_lock(cell_dir, |parent_fd, name| {
                if fstatat_dev_ino(parent_fd, name)? == Some(expected_inode)
                    && let Some(fd) = dir_fd.take()
                {
                    let entry = left_unmade_entry_of_fd(fd, expected_inode, cell_dir);
                    host.left_unmade
                        .lock()
                        .unwrap()
                        .insert(crate::deferral::key(cell_dir), Arc::new(entry));
                }
                Ok(())
            }) {
                log::warn!(
                    "cladefs: locking parent to record {} left_unmade: {lock_err}",
                    cell_dir.display()
                );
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
        // Register `left_unmade` while still holding the parent directory lock after confirming
        // `cell_dir` resolves to `expected_inode` so a stale registration can never overwrite a
        // replacement's newer entry (review 960 #5492).
        let mut dir_fd = Some(dir_fd);
        if let Err(lock_err) = with_parent_dir_lock(cell_dir, |parent_fd, name| {
            if fstatat_dev_ino(parent_fd, name)? == Some(expected_inode)
                && let Some(fd) = dir_fd.take()
            {
                let entry = left_unmade_entry_of_fd(fd, expected_inode, cell_dir);
                host.left_unmade
                    .lock()
                    .unwrap()
                    .insert(crate::deferral::key(cell_dir), Arc::new(entry));
            }
            Ok(())
        }) {
            log::warn!(
                "cladefs: locking parent to record {} left_unmade: {lock_err}",
                cell_dir.display()
            );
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

/// cladefs: whether the directory at `path` is a cell's going ([`remove_cell_dir_on`]): its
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
    fd: Option<std::os::fd::OwnedFd>,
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
            let handle = Self {
                host: Arc::clone(host),
                path: path.to_owned(),
                id,
                fd: Some(fd),
                claimed: true,
            };
            if fstatat_exists(handle.raw_fd(), c"store")? {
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

    #[cfg(all(unix, not(madsim)))]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd as _;
        self.fd.as_ref().expect("tombstoned dir holds fd").as_raw_fd()
    }

    /// Reads and parses `store.deleted` directly from this locked directory handle.
    pub fn deleted_kind(&self) -> Result<DeletedKind, Error> {
        #[cfg(all(unix, not(madsim)))]
        let text = read_bounded_description_at(self.raw_fd(), c"store.deleted", &self.path)?;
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
            if fstatat_exists(self.raw_fd(), c"store.deleted")? {
                return Ok(false);
            }
            // Compare this open descriptor against `host.left_unmade[path]` without evicting on
            // mismatch: if this descriptor was displaced (e.g. renamed aside while a replacement
            // directory failed at `self.path`), the map entry belongs to the replacement (review
            // 959 #5482).
            let key = crate::deferral::key(&self.path);
            let want = host.left_unmade.lock().unwrap().get(&key).cloned();
            let left_unmade: std::io::Result<bool> = match want {
                Some(want) if (want.dev, want.ino) == self.id => match &want.guard {
                    LeftUnmadeGuard::Generation(want_gen) => {
                        match dir_inode_generation(self.raw_fd()) {
                            Ok(Some(got_gen)) => Ok(got_gen == *want_gen),
                            Ok(None) => Err(std::io::Error::new(
                                std::io::ErrorKind::Unsupported,
                                format!(
                                    "inode generation unavailable while validating {}",
                                    self.path.display()
                                ),
                            )),
                            Err(err) => Err(err),
                        }
                    }
                    LeftUnmadeGuard::Pinned(_) => Ok(true),
                    LeftUnmadeGuard::Unverified => Err(std::io::Error::other(format!(
                        "unmade directory identity for {} could not be verified without \
                         generation or pinned descriptor",
                        self.path.display()
                    ))),
                },
                _ => Ok(false),
            };
            if matches!(left_unmade, Ok(true)) {
                return Ok(true);
            }
            if crate::deferral::made_here_on(host, &self.path) {
                return left_unmade;
            }
            // Independent on-disk `UNMADE` marker still classifies this locked directory as unmade
            // even if `left_unmade` was indeterminate (review 961 #5493).
            if fstatat_exists(self.raw_fd(), c"unmade")? {
                return Ok(true);
            }
            left_unmade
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

            let fd = self.raw_fd();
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
                // Re-verify path identity before every batch and preserve `store.deleted` while
                // wiping sibling entries, unlinking `store.deleted` right before `rmdir` (hotbed
                // review 407 #2490).
                remove_dir_entries_at(fd, &[c"store.deleted"], &ensure_still_at_path)?;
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
            let fd = self.raw_fd();
            if !read_dir_batch(fd, &[])?.is_empty() {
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
fn dir_inode_generation(fd: std::os::fd::RawFd) -> std::io::Result<Option<u32>> {
    #[cfg(target_os = "linux")]
    {
        // Linux filesystems (ext4, xfs, btrfs, f2fs) write `inode->i_generation` as a 32-bit
        // `c_int`, while `FS_IOC_GETVERSION` encodes `sizeof(c_long)`. Use a `c_long`-sized and
        // aligned union so neither 4-byte nor 8-byte writes can overrun (review 959 #5487).
        #[repr(C)]
        union GetVersionBuf {
            long: libc::c_long,
            int: libc::c_int,
        }
        let mut buf = GetVersionBuf { long: 0 };
        // SAFETY: `fd` is a valid open directory descriptor; `buf` has the size and alignment of
        // `libc::c_long` and is zero-initialized.
        if unsafe { libc::ioctl(fd, libc::FS_IOC_GETVERSION as _, &raw mut buf.long) } == 0 {
            // SAFETY: `buf` was initialized and written by `FS_IOC_GETVERSION`.
            return Ok(Some(unsafe { buf.int } as u32));
        }
        let err = std::io::Error::last_os_error();
        // Only treat filesystem/kernel-unsupported errnos as `Ok(None)`; propagate permission or
        // I/O errors (`EPERM`/`EACCES`/`EIO`) so a transient denial never evicts a valid entry
        // (review 959 #5485).
        if matches!(err.raw_os_error(), Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS)) {
            return Ok(None);
        }
        Err(err)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Ok(None)
    }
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
    read_description(
        file,
        meta.is_file(),
        meta.len(),
        format_args!("{}/{}", display_dir.display(), DELETED),
    )
    .map(Some)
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
    skip: &[&std::ffi::CStr],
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
        if name == c"." || name == c".." || skip.contains(&name) {
            continue;
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

#[cfg(all(unix, not(madsim)))]
fn remove_dir_entries_at(
    root_fd: std::os::fd::RawFd,
    root_skip: &[&std::ffi::CStr],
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
        let skip = if stack.len() == 1 { root_skip } else { &[] };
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

/// Removes the directory of the cell at `cell_dir`, as [`remove_cell_dir_on`] says.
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
/// ([`remove_cell_dir_on`]): std's, each a step, which a test records, and stops after a number of, as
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

    /// Goes on to the step that makes `change` at `path`.
    fn step(_: Change, _: &Path) -> io::Result<()> {
        Ok(())
    }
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

/// Reads a cell description (`store` or `store.deleted`) without following symlinks, refusing
/// non-regular files and files exceeding [`crate::MAX_DESCRIPTION_BYTES`] before allocating or
/// parsing (review 333 #1980).
fn read_bounded_description(path: &Path) -> Result<String, Error> {
    use host_fs::OpenOptionsExt as _;
    let file = host_fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    read_description(file, meta.is_file(), meta.len(), path.display())
}

fn read_description(
    file: impl std::io::Read,
    regular: bool,
    len: u64,
    path: impl std::fmt::Display,
) -> Result<String, Error> {
    use std::io::Read as _;
    if !regular {
        anyhow::bail!("{} is not a regular file", path);
    }
    if len > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!(
            "{} exceeds {} byte description limit ({} bytes)",
            path,
            crate::MAX_DESCRIPTION_BYTES,
            len
        );
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(crate::MAX_DESCRIPTION_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::MAX_DESCRIPTION_BYTES {
        anyhow::bail!("{} grew past {} byte description limit", path, crate::MAX_DESCRIPTION_BYTES);
    }
    String::from_utf8(bytes).with_context(|| format!("decoding {} as UTF-8", path))
}

/// The description of the cell whose directory is `cell_dir`.
pub(crate) fn cell_file(cell_dir: &Path) -> Result<CellFile, Error> {
    let text = read_bounded_description(&cell_dir.join(DESCRIPTION))
        .with_context(|| format!("reading {}'s description", cell_dir.display()))?;
    CellFile::parse(&text)
}
