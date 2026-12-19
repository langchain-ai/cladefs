// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cells in the host's directories, as both of cladefs's host stacks keep them: the images
//! [`Storage`](crate::Storage) mounts, and the cells [`OpenCell`](crate::OpenCell) serves a
//! guest. Either makes, opens, forks and deletes its cells here, so that both do it alike. Neither
//! collects them: what their segments hold that no extent is in leaves with the segments, once
//! acknowledged in the bucket, whose collector takes it back (TASK-165.8).
//!
//! Every cell directory keeps its cell in a bucket, which its description names (TASK-165.6): one
//! made on a host of cladefs's system, this host's (`CLADEFSD_BUCKET`); one made elsewhere, as an
//! image of the cladefs CLI's or a test's is, a file bucket of its own, beside its directory, which
//! its forks share ([`create`]). Opening a cell directory opens its bucket ([`Opened`]), the one
//! this process has of that URL ([`bucket`]). A cell directory made by older code, of an older
//! format, is refused (`local_cell::Format`), opened or deleted alike: nothing reads or converts
//! it.
//!
//! A cell directory holds its cell alone. Forks, versions and deletions are the bucket's
//! (TASK-165.7): a fork is a commit of its parent's naming the child, made once its segment is
//! acknowledged, which gives the child its record; the child's directory is made only then, a
//! cell directory of its own taking the child's state from the bucket ([`fork`]).

use crate::error::{Errno, Error};
use crate::faults::failpoint;
use anyhow::Context as _;
use bucket_cell::Bucket as _;
use bucket_cell::cell;
use bucket_cell::layout::{CellId, Child};
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use local_cell::upload::{self, Failure, Uploader};
use local_cell::{Description, HostDir, LocalCell, Making, Options, Recovering};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The size of the blocks cells' extents are read and written in. Their capacities are multiples
/// of it.
pub const BLOCK_SIZE: u32 = 4096;

/// The default tenant (TASK-364), of the cells made for no tenant of the host's: the cladefs
/// CLI's images, an ungranted caller's cells, public bases, tests'. Its cells with writers alone
/// fork into other tenants' cells ([`may_fork_into`], TASK-395.9).
pub const DEFAULT_TENANT: u64 = bucket_cell::layout::DEFAULT_TENANT;

/// cladefs: whether a fork of `parent` by `uploader`, its uploader, may make a new cell of
/// `tenant`'s (TASK-395.9): `EACCES` if `parent` has a writer and `cell` is another tenant's than
/// its own, unless its own is the default tenant's ([`DEFAULT_TENANT`]), as the daemon's own cells
/// and public bases are. Inheritance across tenants is the default tenant's and shared versions'
/// alone: a fork of a version is checked at the read of the head naming the version its child's
/// making makes instead (`lifecycle::finish_point_fork`, TASK-395.7).
pub fn may_fork_into(
    parent: CellId,
    uploader: &Uploader<HostDir>,
    tenant: u64,
) -> Result<(), Error> {
    let own = parent.tenant;
    if uploader.is_at_version() || own == DEFAULT_TENANT || own == tenant {
        return Ok(());
    }
    let refused = format!(
        "forking cell {parent} to a cell of tenant {tenant}: a cell with a writer forks to \
         another tenant's cell only from the default tenant's"
    );
    Err(Error::new(anyhow::Error::new(Errno::EACCES).context(refused)))
}

/// The cell of a new cell of `tenant`'s, of `bucket`: the cell's ID and its cell's one no
/// other cell of the bucket has, nor will (`bucket_cell::objectid`), so that cells made apart,
/// and the forks of one, mint extent IDs of their own (backlog doc-4), which a host's cache of
/// extents keys them by (TASK-364). A cell's ID is its cell's: no caller names a new one.
pub async fn new_cell(bucket: &RoutedBucket, tenant: u64) -> Result<CellId, Failure> {
    let id = bucket.new_objectid().await?;
    Ok(CellId { tenant, id })
}

/// A new cell of `tenant`'s, of the bucket at `url` on `host`, as [`new_cell`] gives it.
#[cfg(all(target_os = "linux", not(madsim)))]
pub async fn new_cell_at_on(host: &crate::Host, url: &str, tenant: u64) -> Result<CellId, Failure> {
    new_cell(&*bucket_loaded_on(host, url).await?, tenant).await
}

/// A cell of a new cell of the default tenant's, of a random ID no allocator gave: for tests
/// that write a cell's objects themselves, as no cell does, or name a fork's child
/// (`OpenCell::fork_to`).
#[cfg(any(test, feature = "testing"))]
pub fn new_alone() -> CellId {
    named(DEFAULT_TENANT)
}

/// A new cell of `tenant`'s, of a random ID no allocator gives (`bucket_cell::objectid::named`).
#[cfg(any(test, feature = "testing"))]
pub fn named(tenant: u64) -> CellId {
    CellId { tenant, id: bucket_cell::objectid::named() }
}

/// A child of a fork of `parent`, of a random ID no allocator gave, for tests that name it
/// (`OpenCell::fork_to`): of a new cell of its tenant's. Random, not next to its parent's: an
/// allocator gives the IDs of its block in order, the next to another cell.
#[cfg(any(test, feature = "testing"))]
pub fn fork_child(parent: CellId) -> CellId {
    named(parent.tenant)
}

/// The cell a new cell directory is made of (TASK-364).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellOf {
    /// A new cell of the tenant's, its ID its bucket's to give ([`new_cell`]).
    New(u64),
    /// A cell the bucket has (`ENOENT` otherwise), which the cell directory takes as it opens, or
    /// reads, if a version.
    Taken(CellId),
    /// The cell of an ID given, made unless the bucket has it: a new one, its ID the bucket's
    /// already ([`new_cell_at_on`]), as the FUSE mount's are, or one a test chose, no allocator's, for
    /// tests that write extents of a cell they name, or take it again.
    Named(CellId),
    /// cladefs: a new cell, its ID its bucket's allocator gave it just now ([`new_cell`]), so that
    /// no head of it is anywhere: made as [`CellOf::New`] makes one, with no read of its head
    /// (board 16305), as a daemon makes a cell in its canonical directory, named before it is made.
    Minted(CellId),
}

/// What the name of the directory beside a cell's that is its own file bucket ends with, where no
/// host's bucket is ([`create`]): beside it, not in it, as its forks keep their cells there,
/// which outlive it.
const OWN_BUCKET: &str = ".bucket";

/// The fencing token a copy of a cell never placed takes its cell with where no placement names
/// one, as for the cladefs CLI's images ([`token`]): the first placement's.
const FIRST_PLACEMENT: u64 = 1;

#[derive(Default)]
struct BucketsState {
    buckets: BTreeMap<String, Arc<RoutedBucket>>,
    gates_loaded: BTreeSet<String>,
    home_gates_initialized: bool,
    pollers: BTreeMap<String, bucket_cell::gates::Poller>,
    foreign_poll_cursor: Option<String>,
}

/// Explicit per-host bucket registry and versions-made map (board 10962), replacing `BUCKETS` and
/// `VERSIONS_MADE` `node_local!` statics.
pub struct State {
    /// The buckets this host keeps cells in, by their URLs: one each, which every cell naming it
    /// shares, along with per-URL format-gate load/poll tracking (board 15226, review 288).
    buckets: Mutex<BucketsState>,
    /// Home bucket URL configured on this host (from TOML `[bucket].url`, board 15645).
    home_bucket: Mutex<Option<String>>,
    /// Shared filtered bucket-option snapshot reused by every bucket opened on this host
    /// (board 9684).
    registered: std::sync::OnceLock<Arc<bucket_cell::object_bucket::Registered>>,
    /// cladefs: the cells this host made versions of, by the version (cell and ID).
    versions_made: Mutex<BTreeMap<(CellId, u64), PathBuf>>,
    /// cladefs: shared per-host storage-version ratchet attached to the host's home bucket
    /// (doc-28).
    ratchet: Arc<formats::Ratchet>,
    /// cladefs: shared per-host concurrency limiter across all routed buckets' mirror copies
    /// (board 15097, review 318 #1840).
    mirror_limiter: bucket_cell::mirror::MirrorLimiter,
    /// cladefs: the host's stop, which every bucket it keeps hears (board 18482).
    stopping: bucket_cell::routed::Stopping,
}

impl State {
    /// All URLs opened by this host use the same operator configuration, and hear the host's
    /// stop (board 18482).
    pub fn routed(&self, bucket: RoutedBucket) -> RoutedBucket {
        bucket.with_mirror_limiter(self.mirror_limiter.clone()).with_stopping(self.stopping.clone())
    }

    pub fn new(ratchet: Arc<formats::Ratchet>) -> Self {
        Self {
            buckets: Mutex::new(BucketsState::default()),
            home_bucket: Mutex::new(None),
            registered: std::sync::OnceLock::new(),
            versions_made: Mutex::new(BTreeMap::new()),
            ratchet,
            mirror_limiter: bucket_cell::mirror::MirrorLimiter::default(),
            stopping: bucket_cell::routed::Stopping::default(),
        }
    }

    pub(crate) fn set_home_bucket(&self, url: String) {
        *self.home_bucket.lock().unwrap() = Some(url);
    }

    pub(crate) fn home_bucket(&self) -> Option<String> {
        self.home_bucket.lock().unwrap().clone()
    }

    pub(crate) fn set_registered(&self, registered: Arc<bucket_cell::object_bucket::Registered>) {
        // Once initialized, keep the first registration.
        let _ = self.registered.set(registered);
    }

    fn registered(&self) -> Arc<bucket_cell::object_bucket::Registered> {
        self.registered
            .get_or_init(|| Arc::new(bucket_cell::object_bucket::Registered::from_env()))
            .clone()
    }
}

/// cladefs: tells every bucket `host` keeps, and every one it opens from now on, that `host` stops,
/// as its daemon drains (board 18482): what waits on another host's progress through them, as a
/// fork's read of a parent another host is taking, gives up from then on, rather than holding the
/// drain ([`bucket_cell::Bucket::stopping`]).
pub fn stop_buckets_on(host: &crate::Host) {
    host.host_cells().stopping.stop();
}

/// The bucket at `url` in `state`.
pub fn bucket_in(state: &State, url: &str) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_opened_in(state, url, |resolve, url| resolve.open_url(url))
}

/// The bucket at `url` on `host` ([`ObjectBucket::from_url`]): `host`'s, made if it has none yet.
pub fn bucket_on(host: &crate::Host, url: &str) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_in(host.host_cells(), url)
}

/// Async version of [`bucket_on`] that awaits the target bucket's `formats` gate load directly on
/// the caller's executor without blocking threads or deadlocking `madsim`'s scheduler (board
/// 15226, review 288 finding 1650).
pub async fn bucket_loaded_on(host: &crate::Host, url: &str) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_loaded_in(host.host_cells(), url, |resolve, url| resolve.open_url(url)).await
}

/// The bucket at `url` ([`ObjectBucket::from_url`]): this process's, made if it has none yet.
#[cfg(not(madsim))]
pub fn bucket(url: &str) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_on(crate::Host::process(), url)
}

/// cladefs: the bucket numbered `number` at `url` on `host`.
#[cfg(not(madsim))]
pub fn bucket_of_on(
    host: &crate::Host,
    url: &str,
    number: u16,
) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_opened_in(host.host_cells(), url, |resolve, url| resolve.open_url_numbered(url, number))
}

/// cladefs: the bucket numbered `number` at `url`, as [`bucket`] has it: opened with that bucket's
/// own options, its credentials (`CLADEFSD_BUCKET_<number>_*`,
/// [`bucket_cell::object_bucket::numbered_options`]), unless this process opened it already
/// (board 5550).
#[cfg(not(madsim))]
pub fn bucket_of(url: &str, number: u16) -> anyhow::Result<Arc<RoutedBucket>> {
    bucket_of_on(crate::Host::process(), url, number)
}

/// Runs an async bucket gate probe synchronously from `bucket_opened_in` outside `madsim` without
/// panicking on single-threaded tokio runtimes or outside tokio.
#[cfg(not(madsim))]
fn block_on_gate_load<F, T>(fut: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                Ok(rt.block_on(fut))
            })
            .join()
            .map_err(|_| anyhow::anyhow!("loading bucket format gates panicked"))?
    })
}

/// Async loader for `state`'s bucket at `url`: probes `formats` into a fresh local `Ratchet`
/// BEFORE touching `state.ratchet` or inserting into `state.buckets`, so losing concurrent opens
/// never roll back the live ratchet (review 288 #1652) and typed `bucket_cell::Error`s remain in
/// the error chain for errno mapping (review 288 #1654).
async fn bucket_loaded_in(
    state: &State,
    url: &str,
    open: impl FnOnce(&bucket_cell::object_bucket::Registered, &str) -> Result<ObjectBucket, String>,
) -> anyhow::Result<Arc<RoutedBucket>> {
    let existing = {
        let guard = state.buckets.lock().unwrap();
        match guard.buckets.get(url) {
            Some(bucket) if guard.gates_loaded.contains(url) => return Ok(bucket.clone()),
            Some(bucket) => Some(bucket.clone()),
            None => None,
        }
    };
    let is_home = state.home_bucket().or_else(host_bucket_url).as_deref() == Some(url);
    if let Some(existing) = existing {
        let probe = formats::Ratchet::current();
        bucket_cell::gates::load_once_or_empty(&*existing.own(), &probe).await.map_err(|err| {
            anyhow::Error::new(err).context(format!("loading format gates for bucket {url}"))
        })?;
        let loaded = probe.snapshot();
        let mut guard = state.buckets.lock().unwrap();
        if !guard.gates_loaded.contains(url) {
            if is_home {
                if !guard.home_gates_initialized {
                    state.ratchet.load(loaded).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                    guard.home_gates_initialized = true;
                } else {
                    state.ratchet.advance(loaded).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                }
                let existing_ratchet = existing.ratchet();
                if !std::ptr::eq(existing_ratchet, state.ratchet.as_ref()) {
                    existing_ratchet.load(state.ratchet.snapshot()).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                }
            } else {
                existing.ratchet().load(loaded).map_err(|err| {
                    anyhow::Error::new(bucket_cell::Error::from(err))
                        .context(format!("loading format gates for bucket {url}"))
                })?;
            }
            guard.gates_loaded.insert(url.to_owned());
        }
        return Ok(existing);
    }
    let resolve = state.registered();
    let mut bucket = open(&resolve, url).map_err(anyhow::Error::msg)?;
    bucket_cell::gates::load_once_or_empty(&bucket, bucket.ratchet()).await.map_err(|err| {
        anyhow::Error::new(err).context(format!("loading format gates for bucket {url}"))
    })?;
    let loaded = bucket.ratchet().snapshot();
    let mut guard = state.buckets.lock().unwrap();
    if let Some(existing) = guard.buckets.get(url).cloned() {
        // If a concurrent synchronous caller (e.g. `bucket_opened_in` under `madsim`) inserted an
        // unchecked handle while our probe was in flight, install our validated gate into it
        // before returning (review 290 finding 1672).
        if !guard.gates_loaded.contains(url) {
            if is_home {
                if !guard.home_gates_initialized {
                    state.ratchet.load(loaded).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                    guard.home_gates_initialized = true;
                } else {
                    state.ratchet.advance(loaded).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                }
                let existing_ratchet = existing.ratchet();
                if !std::ptr::eq(existing_ratchet, state.ratchet.as_ref()) {
                    existing_ratchet.load(state.ratchet.snapshot()).map_err(|err| {
                        anyhow::Error::new(bucket_cell::Error::from(err))
                            .context(format!("loading format gates for bucket {url}"))
                    })?;
                }
            } else {
                existing.ratchet().load(loaded).map_err(|err| {
                    anyhow::Error::new(bucket_cell::Error::from(err))
                        .context(format!("loading format gates for bucket {url}"))
                })?;
            }
            guard.gates_loaded.insert(url.to_owned());
        }
        return Ok(existing);
    }
    if is_home {
        if !guard.home_gates_initialized {
            state.ratchet.load(loaded).map_err(|err| {
                anyhow::Error::new(bucket_cell::Error::from(err))
                    .context(format!("loading format gates for bucket {url}"))
            })?;
            guard.home_gates_initialized = true;
        } else {
            state.ratchet.advance(loaded).map_err(|err| {
                anyhow::Error::new(bucket_cell::Error::from(err))
                    .context(format!("loading format gates for bucket {url}"))
            })?;
        }
        bucket = bucket.with_ratchet(state.ratchet.clone());
    }
    let routed = Arc::new(state.routed(bucket.routed(resolve)));
    guard.buckets.insert(url.to_owned(), routed.clone());
    guard.gates_loaded.insert(url.to_owned());
    Ok(routed)
}

/// `state`'s bucket at `url`, `open` opening it if it has none yet. Outside `madsim`, loads the
/// target bucket's own `formats` gate synchronously via [`bucket_loaded_in`]; under `madsim`,
/// avoids blocking the single-threaded simulator scheduler (home gates are loaded asynchronously
/// by `boot::load_format_gates`, and async callers use [`bucket_loaded_on`]; review 288 #1650).
fn bucket_opened_in(
    state: &State,
    url: &str,
    open: impl FnOnce(&bucket_cell::object_bucket::Registered, &str) -> Result<ObjectBucket, String>
    + Send,
) -> anyhow::Result<Arc<RoutedBucket>> {
    #[cfg(not(madsim))]
    {
        if let Some(bucket) = state.buckets.lock().unwrap().buckets.get(url) {
            return Ok(bucket.clone());
        }
        block_on_gate_load(bucket_loaded_in(state, url, open))?
    }
    #[cfg(madsim)]
    {
        if let Some(bucket) = state.buckets.lock().unwrap().buckets.get(url) {
            return Ok(bucket.clone());
        }
        let resolve = state.registered();
        let mut bucket = open(&resolve, url).map_err(anyhow::Error::msg)?;
        if state.home_bucket().or_else(host_bucket_url).as_deref() == Some(url) {
            bucket = bucket.with_ratchet(state.ratchet.clone());
        }
        let routed = Arc::new(state.routed(bucket.routed(resolve)));
        let mut guard = state.buckets.lock().unwrap();
        Ok(guard.buckets.entry(url.to_owned()).or_insert(routed).clone())
    }
}

/// cladefs: returns `host`'s cached home bucket at `url`, or opens a fresh handle wired to
/// `host`'s home [`formats::Ratchet`] WITHOUT running a synchronous `formats` probe or inserting
/// it into `host`'s bucket map yet (board 16544): daemon boot uses this to fetch `formats`,
/// `identity`, and `buckets` concurrently in one async wave before registering the validated
/// handle via [`install_home_bucket_on`].
pub fn open_home_bucket_handle_on(
    host: &crate::Host,
    url: &str,
) -> anyhow::Result<Arc<RoutedBucket>> {
    let state = host.host_cells();
    if let Some(bucket) = state.buckets.lock().unwrap().buckets.get(url) {
        return Ok(bucket.clone());
    }
    let resolve = state.registered();
    let bucket =
        resolve.open_url(url).map_err(anyhow::Error::msg)?.with_ratchet(state.ratchet.clone());
    Ok(Arc::new(state.routed(bucket.routed(resolve))))
}

/// cladefs: installs an already-validated home bucket handle `bucket` and its `gates` into
/// `host`'s bucket cache under the buckets lock, using the same initialize-once / monotonic
/// advance discipline as [`bucket_loaded_in`] so a delayed warm-up can never lower an active host
/// ratchet (board 16544, review 826 #4881). Returns the canonical cached bucket handle and the
/// effective host [`formats::Gates`] snapshot.
pub fn install_home_bucket_on(
    host: &crate::Host,
    url: &str,
    bucket: Arc<RoutedBucket>,
    gates: formats::Gates,
) -> Result<(Arc<RoutedBucket>, formats::Gates), bucket_cell::Error> {
    let state = host.host_cells();
    let mut guard = state.buckets.lock().unwrap();
    if !guard.home_gates_initialized {
        state.ratchet.load(gates)?;
        guard.home_gates_initialized = true;
    } else {
        state.ratchet.advance(gates)?;
    }
    let effective = state.ratchet.snapshot();
    let installed = guard.buckets.entry(url.to_owned()).or_insert(bucket).clone();
    let bucket_ratchet = bucket_cell::Bucket::ratchet(&*installed);
    if !std::ptr::eq(bucket_ratchet, state.ratchet.as_ref()) {
        bucket_ratchet.load(effective)?;
    }
    guard.gates_loaded.insert(url.to_owned());
    Ok((installed, effective))
}

/// cladefs: whether `url` already has its format gates loaded on `host` (board 16544).
pub fn has_loaded_gates_on(host: &crate::Host, url: &str) -> bool {
    host.host_cells().buckets.lock().unwrap().gates_loaded.contains(url)
}

/// cladefs: marks `url` (the host's home bucket) as having its format gates loaded into
/// `host.bucket_host().ratchet()` by daemon boot (`cladefsd::boot::load_format_gates`), so later
/// opens on `url` (including during bucket outages in regional simulations) reuse the already
/// loaded home ratchet without issuing a redundant single-shot probe (review 288 #1650/#1652).
pub fn mark_home_gates_loaded_on(host: &crate::Host, url: &str) {
    let mut guard = host.host_cells().buckets.lock().unwrap();
    guard.home_gates_initialized = true;
    guard.gates_loaded.insert(url.to_owned());
}

/// Shared wall-clock budget for single-shot foreign `formats` polling so stalled foreign endpoints
/// cannot accumulate delays ahead of root `events` polling (review 290 #1663, review 291 #1681).
const FOREIGN_GATES_POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Maximum foreign buckets polled concurrently per tick, rotated fairly via `foreign_poll_cursor`
/// so stalled endpoints cannot starve healthy URLs behind them (review 291 finding 1681).
const FOREIGN_GATES_POLL_BATCH: usize = 16;

/// cladefs: polls non-home cached buckets' `formats` objects concurrently within one shared
/// bounded time budget (rotating fairly when more than [`FOREIGN_GATES_POLL_BATCH`] foreign URLs
/// are cached) and advances each bucket's independent [`formats::Ratchet`] so live operator
/// ratchets take effect without daemon restarts or stalling root `events` (review 288 #1653,
/// review 290 #1663, review 291 #1681).
pub async fn poll_cached_gates_on(host: &crate::Host) {
    let home = host_bucket_url_on(host);
    let targets: Vec<(String, Arc<ObjectBucket>, bucket_cell::gates::Poller)> = {
        let mut guard = host.host_cells().buckets.lock().unwrap();
        let mut by_key: std::collections::BTreeMap<String, Arc<ObjectBucket>> =
            std::collections::BTreeMap::new();
        for (url, bucket) in &guard.buckets {
            if home.as_deref() != Some(url.as_str()) {
                by_key.insert(url.clone(), bucket.own());
            }
            for (number, member) in bucket.resolved_members() {
                by_key.insert(format!("{url}#member/{number}"), member);
            }
        }
        let keys: Vec<String> = by_key.keys().cloned().collect();
        if keys.is_empty() {
            guard.foreign_poll_cursor = None;
            return;
        }
        let batch_len = keys.len().min(FOREIGN_GATES_POLL_BATCH);
        let start = guard
            .foreign_poll_cursor
            .as_deref()
            .and_then(|cursor| keys.iter().position(|u| u.as_str() > cursor))
            .unwrap_or(0);
        let selected: Vec<String> =
            keys.iter().cycle().skip(start).take(batch_len).cloned().collect();
        guard.foreign_poll_cursor =
            if keys.len() > FOREIGN_GATES_POLL_BATCH { selected.last().cloned() } else { None };
        selected
            .into_iter()
            .filter_map(|key| {
                let bucket = by_key.remove(&key)?;
                let poller = guard.pollers.remove(&key).unwrap_or_default();
                Some((key, bucket, poller))
            })
            .collect()
    };
    let polls = targets.into_iter().map(|(url, bucket, mut poller)| async move {
        match poller.poll_once(&*bucket).await {
            Ok(Some(gates)) => match bucket_cell::Bucket::ratchet(&*bucket).advance(gates) {
                Ok(true) => {
                    log::info!(
                        "cladefs: advanced format gates for {url} (storage={}, fxfs={})",
                        gates.storage,
                        gates.removed_fxfs
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    log::error!("cladefs: format gates for {url} incompatible with build: {err}");
                }
            },
            Ok(None) => {}
            Err(err) => {
                log::warn!("cladefs: polling format gates for {url}: {err}");
            }
        }
        host.host_cells().buckets.lock().unwrap().pollers.insert(url, poller);
    });
    if tokio::time::timeout(FOREIGN_GATES_POLL_TIMEOUT, futures::future::join_all(polls))
        .await
        .is_err()
    {
        log::warn!(
            "cladefs: polling foreign format gates timed out after {FOREIGN_GATES_POLL_TIMEOUT:?}"
        );
    }
}

/// cladefs: the bucket numbered `number`, as `host` whose bucket is at `home` reaches it.
#[cfg(not(madsim))]
pub async fn bucket_numbered_on(
    host: &crate::Host,
    home: &str,
    number: u16,
) -> Result<Arc<ObjectBucket>, Failure> {
    let ours = bucket_loaded_on(host, home).await?;
    let identity = bucket_cell::identity::get(&*ours).await?;
    if identity.is_some_and(|identity| identity.number == number) {
        return Ok(ours.own().clone());
    }
    Ok(ours.numbered(number).await?)
}

/// cladefs: the bucket numbered `number`, as the host whose bucket is at `home` reaches it
/// (TASK-633.3, backlog doc-23): `home` itself, if of that number; else the bucket its requests of
/// that number's cells go to ([`RoutedBucket::numbered`]): the registry in `home`'s root, or the
/// root bucket's, records it; opened with its own options, and refused unless its identity is the
/// one recorded (`Error::Mismatched`). `NoBucket` if no registry records it.
#[cfg(not(madsim))]
pub async fn bucket_numbered(home: &str, number: u16) -> Result<Arc<ObjectBucket>, Failure> {
    bucket_numbered_on(crate::Host::process(), home, number).await
}

/// cladefs: the URLs of the buckets `host` opened, for tests counting them (board 8443).
#[cfg(any(test, feature = "testing"))]
pub fn buckets_opened_on(host: &crate::Host) -> Vec<String> {
    host.host_cells().buckets.lock().unwrap().buckets.keys().cloned().collect()
}

/// cladefs: what the decoded states of the cells `host`'s buckets keep hold.
pub fn decoded_held_on(host: &crate::Host) -> bucket_cell::recovery::Held {
    let guard = host.host_cells().buckets.lock().unwrap();
    (guard.buckets.values())
        .filter_map(|bucket| bucket_cell::Bucket::decoded(&**bucket))
        .map(bucket_cell::recovery::Decoded::held)
        .fold(bucket_cell::recovery::Held::default(), std::ops::Add::add)
}

/// cladefs: estimated bytes of idle decoded states retained strongly across `host`'s buckets
/// (board 11554).
pub fn decoded_kept_bytes_on(host: &crate::Host) -> u64 {
    let guard = host.host_cells().buckets.lock().unwrap();
    (guard.buckets.values())
        .filter_map(|bucket| bucket_cell::Bucket::decoded(&**bucket))
        .map(bucket_cell::recovery::Decoded::kept_bytes)
        .sum()
}

/// cladefs: evicts strong idle decoded states across `host`'s buckets until at most `target` bytes
/// remain, returning the total bytes evicted (board 11554).
pub fn evict_decoded_on(host: &crate::Host, target: u64) -> u64 {
    let buckets: Vec<Arc<RoutedBucket>> =
        host.host_cells().buckets.lock().unwrap().buckets.values().cloned().collect();
    let mut left = target;
    let mut evicted = 0;
    for bucket in buckets {
        let Some(decoded) = bucket_cell::Bucket::decoded(&*bucket) else { continue };
        let kept = decoded.kept_bytes();
        if kept > left {
            evicted += decoded.evict_to(left);
        }
        left = left.saturating_sub(decoded.kept_bytes());
    }
    evicted
}

/// Makes `bucket` `host`'s of `url`, before any cell naming it opens. For the host's configured
/// home bucket, leaves `gates_loaded` unset until daemon boot (`load_format_gates`) or an async
/// loader probes/syncs its `formats` ratchet (review 290 finding 1673).
#[cfg(any(test, feature = "testing", madsim))]
pub fn use_bucket_on(host: &crate::Host, url: &str, bucket: Arc<RoutedBucket>) {
    let mut guard = host.host_cells().buckets.lock().unwrap();
    let had = guard.buckets.entry(url.to_owned()).or_insert_with(|| bucket.clone());
    assert!(Arc::ptr_eq(had, &bucket), "this host has another bucket at {url}");
    if host_bucket_url_on(host).as_deref() != Some(url) {
        guard.gates_loaded.insert(url.to_owned());
    }
}

/// Makes `bucket` this process's of `url`, before any cell naming it opens, as the tests do the
/// buckets they put themselves in front of, and the simulation the bucket its hosts share; unless
/// it is already, the same.
#[cfg(all(test, not(madsim)))]
pub fn use_bucket(url: &str, bucket: Arc<RoutedBucket>) {
    use_bucket_on(crate::Host::process(), url, bucket);
}

/// cladefs: the URL of `host`'s home bucket: what [`crate::Host::configure`] set (from TOML
/// `[bucket].url`), else [`host_bucket_url`] (including the process host outside madsim, board 17751).
pub fn host_bucket_url_on(host: &crate::Host) -> Option<String> {
    if let Some(url) = host.home_bucket_url() {
        return Some(url);
    }
    host_bucket_url()
}

/// cladefs: the URL of this host's bucket, if it is a host of cladefs's system: what a test made
/// it ([`use_host_bucket`]), then the process host's home bucket outside madsim, then
/// `CLADEFSD_BUCKET`.
pub fn host_bucket_url() -> Option<String> {
    #[cfg(test)]
    if let Some(url) = HOST_BUCKET.lock().unwrap().clone() {
        return Some(url);
    }
    #[cfg(not(madsim))]
    if let Some(url) = crate::Host::process().home_bucket_url() {
        return Some(url);
    }
    env_bucket_url()
}

fn env_bucket_url() -> Option<String> {
    // Unset, or not UTF-8, which no URL is: none.
    node_local::env::var("CLADEFSD_BUCKET").ok().filter(|url| !url.is_empty())
}

/// cladefs: the host's bucket's URL as a test made it ([`use_host_bucket`]).
#[cfg(test)]
static HOST_BUCKET: Mutex<Option<String>> = Mutex::new(None);

/// cladefs: makes `url` this host's bucket's, before `CLADEFSD_BUCKET`: as a test whose threads
/// may read the environment already makes it, where setting the variable would race their reads
/// (`std::env::set_var`'s safety, TASK-444.16).
#[cfg(test)]
pub fn use_host_bucket(url: String) {
    *HOST_BUCKET.lock().unwrap() = Some(url);
}

/// The URL of the bucket a cell made at `path` on `host` keeps its cells in: `host`'s home
/// bucket if configured, else a file bucket of the cell's own.
pub fn bucket_for_on(host: &crate::Host, path: &Path) -> anyhow::Result<String> {
    bucket_named(host_bucket_url_on(host), path)
}

/// The URL of the bucket a cell made at `path`, a directory, keeps its cells in: this host's,
/// if it is a host of cladefs's system ([`host_bucket_url`], as [`crate::bucket::Host`] has
/// it); else a file bucket of the cell's own ([`bucket_named`]).
pub fn bucket_for(path: &Path) -> anyhow::Result<String> {
    bucket_named(host_bucket_url(), path)
}

/// The URL of the bucket a cell made at `path`, a directory, keeps its cell in, on the host
/// whose bucket's URL is `host`, if it is one: that; or a file bucket of the cell's own, beside
/// its directory ([`OWN_BUCKET`]), which its forks share, and which outlives it.
fn bucket_named(host: Option<String>, path: &Path) -> anyhow::Result<String> {
    if let Some(url) = host {
        return Ok(url);
    }
    let path = upload::blocking(|| -> std::io::Result<PathBuf> {
        match host_fs::canonicalize(path) {
            Ok(path) => Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match (path.parent(), path.file_name()) {
                    (Some(parent), Some(name)) => {
                        let parent =
                            if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
                        Ok(host_fs::canonicalize(parent)?.join(name))
                    }
                    _ => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    })?;
    let name = path.file_name().ok_or_else(|| anyhow::anyhow!("{} has no name", path.display()))?;
    let own = path.with_file_name(format!("{}{OWN_BUCKET}", name.to_string_lossy()));
    let url = url::Url::from_directory_path(&own)
        .map_err(|()| anyhow::anyhow!("{} names no file bucket", own.display()))?;
    Ok(url.to_string())
}

/// Whether `local` keeps its cell in a file bucket no host's collector collects: one made beside
/// a cell directory, where no host's bucket was ([`bucket_named`]), its own or that of the
/// cell it was forked from, which its forks share.
pub fn keeps_own_bucket(local: &LocalCell<HostDir>) -> bool {
    let url = local.bucket().unwrap_or_default();
    url.starts_with("file:") && url.trim_end_matches('/').ends_with(OWN_BUCKET)
}

/// The fencing token configured on `host`, else [`token`] (board 17751).
pub fn token_on(host: &crate::Host) -> Result<u64, Failure> {
    if let Some(token) = host.configured_token() {
        return Ok(token);
    }
    token()
}

/// The fencing token copies of cells never placed take their cells with where this process
/// opens them as no host's daemon does, as [`crate::Storage`] does: this host's placement's, if it
/// is a host of cladefs's system (`CLADEFSD_TOKEN`, [`crate::bucket::host_token`]); else the
/// first placement's. So the daemon and the cladefs CLI on one host take each other's cells.
pub fn token() -> Result<u64, Failure> {
    #[cfg(not(madsim))]
    if let Some(token) = crate::bucket::process_token() {
        return Ok(token);
    }
    match node_local::env::var_os("CLADEFSD_TOKEN").filter(|token| !token.is_empty()) {
        Some(_) => crate::bucket::host_token(),
        None => Ok(FIRST_PLACEMENT),
    }
}

/// How a cell `host` opens where no host's daemon serves it keeps its cell in its bucket.
pub fn keeping_on(host: &crate::Host) -> Result<upload::Options, Failure> {
    let fetching = Some(crate::bucket::fetching_on(host));
    Ok(upload::Options { token: token_on(host)?, fetching, ..Default::default() })
}

/// How a cell this process opens where no host's daemon serves it keeps its cell in its bucket:
/// its uploader's options, as a copy never placed takes its cell's head here ([`token`]).
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn keeping() -> Result<upload::Options, Failure> {
    keeping_on(crate::Host::process())
}

/// A cell directory opened ([`open`]), with the bucket its description names, which its cell is
/// kept in, and its uploader, which took the cell's head, or holds its version (TASK-165.9).
pub struct Opened {
    pub local: Arc<LocalCell<HostDir>>,
    pub bucket: Arc<RoutedBucket>,
    pub uploader: Uploader<HostDir>,
    /// True only when this creation won the conditional bucket head creation (`keys::make`
    /// returned `true`), so failure cleanup knows whether `path` owns the bucket head without
    /// re-reading `unmade` from disk (board 15718, review 437 #2761/#2762).
    pub owned_bucket_child: bool,
    /// `(dev, ino)` of the directory created by this maker, used to bind failure cleanup so a
    /// concurrent replacement at `path` is never removed or marked unmade (review 439 #2794).
    pub created_dir_inode: Option<(u64, u64)>,
    /// The random writer `holder` ID used when taking the bucket head, so owned failure retirement
    /// only retires a head still owned by this creator (review 439 #2793).
    pub holder: u64,
    /// The fencing token used when opening/taking this cell.
    pub token: u64,
}

impl Opened {
    /// The cell, whose maker made it whole (TASK-196): opening it opens it from now on.
    pub fn made(&self) -> anyhow::Result<()> {
        self.local.made()
    }

    /// cladefs: places this already-open cell at `token` through its held directory lock
    /// (review 869 finding 5100).
    pub fn place(&self, host: &crate::Host, token: u64) -> anyhow::Result<()> {
        local_cell::place_open_cell(host.local(), &self.local, token, false)?;
        Ok(())
    }

    /// cladefs: closes it, its uploader stopped (`Uploader::close`), and returns once nothing of it
    /// holds the cell open, which may be opened again at once (TASK-685.3).
    pub async fn close(self) {
        let Opened { local, bucket, uploader, .. } = self;
        // Mark closing before any `.await` so concurrent openers wait, stop the uploader while
        // `local` is still open so final uploads finish, then close `local` asynchronously so
        // `LocalCell::drop` never blocks an async worker thread.
        local.closing();
        uploader.close().await;
        if let Err(err) = local.close().await {
            log::error!("cladefs: closing an extent store: {err:#}");
        }
        drop((local, bucket));
    }

    /// cladefs: its close ([`Opened::close`]), the cell marked closing now, so that an opening of
    /// it after waits for it: for a caller that lets it close behind, as a cell made here closes
    /// once its head is created (board 16305).
    pub fn closing(self) -> futures::future::BoxFuture<'static, ()> {
        use futures::FutureExt as _;
        self.local.closing();
        self.close().boxed()
    }
}

/// The bucket the cell directory at `path` names on `host`, if its description is there.
pub fn bucket_at_on(host: &crate::Host, path: &Path) -> anyhow::Result<Option<Arc<RoutedBucket>>> {
    match local_cell::host_bucket(path) {
        Ok(Some(url)) => Ok(Some(bucket_on(host, &url)?)),
        Ok(None) => Ok(None),
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Async version of [`bucket_at_on`] that awaits [`bucket_loaded_on`] so writer entry points such
/// as `delete_on` always observe the destination bucket's `formats` gate even under `madsim`
/// (review 290 finding 1672).
pub async fn bucket_at_loaded_on(
    host: &crate::Host,
    path: &Path,
) -> anyhow::Result<Option<Arc<RoutedBucket>>> {
    let path = path.to_owned();
    let url = host_fs::blocking_async(move || match local_cell::host_bucket(&path) {
        Ok(url) => Ok(url),
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
        {
            // When `store` was already renamed to `store.deleted` (board 16430 / interrupted
            // deletion), fall back to the bucket URL recorded in `store.deleted` so deletion
            // resume resolves the cell's bucket even without a default daemon bucket.
            match local_cell::host_deleted_bucket_cell(&path) {
                Ok(Some((_, _, _, url))) => Ok(url),
                Ok(None) => Ok(None),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    })
    .await?;
    match url {
        Some(url) => Ok(Some(bucket_loaded_on(host, &url).await?)),
        None => Ok(None),
    }
}

/// The options cells are opened with: their extents hold at most what the guest's device says
/// one does (doc-4's `max_extent`).
pub fn options() -> Options {
    Options { max_extent: crate::OpenCell::MAX_EXTENT, ..Options::default() }
}

/// Makes a new cell at `path` on `host`, whole, as made.
pub async fn create_on(
    host: &crate::Host,
    path: &Path,
    capacity: u64,
    of: CellOf,
    kind: cell::Kind,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    let opened = create_unmade_on(host, path, capacity, of, kind, None, keeping).await?;
    let expected_cell = opened.local.description().cell;
    let expected_inode = opened.created_dir_inode;
    let bucket = Arc::clone(&opened.bucket);
    let owned_head = opened
        .owned_bucket_child
        .then_some(bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder: opened.holder });
    let token = opened.token;
    if let Err(err) = host_fs::blocking_async(|| opened.made()).await {
        opened.close().await;
        // Its making's last step failing may have left it looking made (`UNMADE` gone, not
        // durably): retire any owned head before discarding the local directory, and bind cleanup
        // to `(expected_inode, expected_cell)` so a concurrent replacement at `path` is never
        // removed or marked unmade (board 5668, review 437 #2762, review 439 #2793/#2794/#2797).
        retire_and_discard_created_on(
            host,
            path,
            Some(&bucket),
            Some(expected_cell),
            token,
            expected_inode,
            owned_head,
        )
        .await;
        return Err(err.into());
    }
    Ok(opened)
}

#[cfg(all(test, not(madsim)))]
pub async fn create(
    path: &Path,
    capacity: u64,
    of: CellOf,
    kind: cell::Kind,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    create_on(crate::Host::process(), path, capacity, of, kind, keeping).await
}

/// Makes a new cell at `path` on `host`, unmade until its maker says it is whole.
pub async fn create_unmade_on(
    host: &crate::Host,
    path: &Path,
    capacity: u64,
    of: CellOf,
    kind: cell::Kind,
    bucket: Option<&str>,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    create_unmade_with_kind_on(host, path, capacity, of, Some(kind), bucket, keeping).await
}

/// Like [`create_unmade_on`], but when `of` is [`CellOf::Taken`] and `expected_kind` is `None`,
/// recovers the cell's stored kind from its bucket head rather than requiring the caller to know
/// it up front (hotbed review 292 finding 1703).
pub async fn create_unmade_with_kind_on(
    host: &crate::Host,
    path: &Path,
    capacity: u64,
    of: CellOf,
    expected_kind: Option<cell::Kind>,
    bucket: Option<&str>,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    create_unmade_with_kind_staged_on(
        host,
        path,
        None,
        capacity,
        of,
        expected_kind,
        bucket,
        keeping,
    )
    .await
}

/// Like [`create_unmade_with_kind_on`], optionally staging the initial directory (`UNMADE`,
/// `store`, `description`) at `path` and atomically renaming it to `publish_to` BEFORE opening
/// `LocalCell` / `HostDir` (board 16873). Preserves review 341 #2028 crash-safety (never exposing
/// an unmarked partial directory at `publish_to`) while returning an already-open [`Opened`] bound
/// directly to the canonical `publish_to` path.
#[allow(clippy::too_many_arguments)]
pub async fn create_unmade_with_kind_staged_on(
    host: &crate::Host,
    path: &Path,
    publish_to: Option<&Path>,
    capacity: u64,
    of: CellOf,
    expected_kind: Option<cell::Kind>,
    bucket: Option<&str>,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    let mut created_dir = false;
    let mut active_path: &Path = path;
    let mut created_dir_inode: Option<(u64, u64)> = None;
    let mut created_bucket: Option<Arc<RoutedBucket>> = None;
    let mut created_cell: Option<CellId> = None;
    let mut created_owned_head: Option<bucket_cell::lifecycle::UnmadeHead> = None;
    let keeping_token = keeping.token;
    let create_dir = || async {
        host_fs::blocking_async(|| {
            local_cell::create_cell_dir_inode(path)
                .map_err(|err| Failure::local(err, format!("creating {}", path.display())))
        })
        .await
    };
    let made = async {
        match of {
            CellOf::New(_) | CellOf::Minted(_) => {
                created_dir_inode = create_dir().await?;
                created_dir = true;
            }
            CellOf::Named(_) | CellOf::Taken(_) => {
                // Check the directory entry itself with `symlink_metadata` (not `exists`, which
                // follows symlinks) so dangling symlinks still fail `AlreadyExists` immediately
                // before consulting the bucket (board 14867, hotbed review 261).
                let check_target = publish_to.unwrap_or(path);
                match host_fs::blocking_async(|| {
                    for p in [path, check_target] {
                        match host_fs::symlink_metadata(p) {
                            Ok(_) => {
                                return Err(Failure::local(
                                    std::io::Error::from(std::io::ErrorKind::AlreadyExists),
                                    format!("creating {}", p.display()),
                                ));
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => {
                                return Err(Failure::local(
                                    err,
                                    format!("a stat of {}", p.display()),
                                ));
                            }
                        }
                    }
                    Ok(())
                })
                .await
                {
                    Ok(()) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        let url =
            bucket.map_or_else(|| bucket_for_on(host, path), |bucket| Ok(bucket.to_owned()))?;
        let bucket = bucket_loaded_on(host, &url).await?;
        created_bucket = Some(Arc::clone(&bucket));
        let check_disk_gate = |kind: cell::Kind| -> Result<(), Failure> {
            if kind == cell::Kind::Disk {
                let storage = bucket.ratchet().storage();
                if storage < bucket_cell::layout::STORAGE_DISK_KIND {
                    return Err(Failure::Bucket(bucket_cell::Error::FormatGated {
                        family: "storage",
                        needed: bucket_cell::layout::STORAGE_DISK_KIND,
                        gated: storage,
                    }));
                }
            }
            Ok(())
        };
        if let Some(kind) = expected_kind {
            check_disk_gate(kind)?;
        }
        // cladefs: a new cell's head is made by its first opening, in its final form, taken
        // (`upload::First::Root`, board 16305): no request of the bucket's before the cell opens
        // but its ID's, which the host's allocator block gives.
        let mut root = None;
        let (cell, kind, initial_head, owned_bucket_child) = match of {
            CellOf::New(tenant) => {
                let kind = expected_kind.unwrap_or(cell::Kind::Disk);
                check_disk_gate(kind)?;
                let cell = new_cell(&bucket, tenant).await?;
                root = Some(upload::First::Root {
                    owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
                });
                (cell, kind, None, true)
            }
            CellOf::Minted(cell) => {
                let kind = expected_kind.unwrap_or(cell::Kind::Disk);
                check_disk_gate(kind)?;
                root = Some(upload::First::Root {
                    owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
                });
                (cell, kind, None, true)
            }
            CellOf::Named(cell) => {
                let kind = expected_kind.unwrap_or(cell::Kind::Disk);
                check_disk_gate(kind)?;
                let wal_id = keeping.volume.as_ref().map(|v| v.id());
                match learn_taken(
                    &bucket,
                    cell,
                    (keeping.token, Some(kind), wal_id, keeping.force_drop_wal),
                )
                .await?
                {
                    Some(read) => {
                        // Head preconditions validated by the read before creating any directory on
                        // disk (board 14867) so stale, deleted, shredded, promoting, or wrong-kind
                        // cells fail immediately with zero local disk I/O or R2 recovery.
                        read.head()?;
                        created_dir_inode = create_dir().await?;
                        created_dir = true;
                        (cell, kind, Some(read), false)
                    }
                    None => {
                        created_dir_inode = create_dir().await?;
                        created_dir = true;
                        // Use the conditional `Start::Create` result from `keys::make` so a
                        // losing concurrent `Named` creator never marks another creator's bucket
                        // head as owned (review 437 #2761).
                        let created_head = make_keys_on(host, &bucket, cell).await?;
                        (cell, kind, None, created_head)
                    }
                }
            }
            CellOf::Taken(cell) => {
                let wal_id = keeping.volume.as_ref().map(|v| v.id());
                match learn_taken(
                    &bucket,
                    cell,
                    (keeping.token, expected_kind, wal_id, keeping.force_drop_wal),
                )
                .await?
                {
                    Some(read) => {
                        let Some(head) = read.head()? else {
                            return Err(bucket_cell::Error::NoCell.into());
                        };
                        let kind = expected_kind
                            .unwrap_or_else(|| head.kind.unwrap_or(cell::Kind::RemovedFxfs));
                        check_disk_gate(kind)?;
                        created_dir_inode = create_dir().await?;
                        created_dir = true;
                        (cell, kind, Some(read), false)
                    }
                    None => return Err(bucket_cell::Error::NoCell.into()),
                }
            }
        };
        created_cell = Some(cell);
        // Pre-generate and persist our non-zero taking `holder` into `UNMADE` BEFORE writing
        // `store` and BEFORE calling `head::take`, so a failure or crash after the epoch-1 take
        // (including Fast WAL activation or `made()` failure) still matches `OwnedBy { holder }`
        // and never wedges with `ESTALE`, while any other writer's take is still rejected (review
        // 444 #2813).
        let intended_holder = owned_bucket_child.then(next_holder);
        created_owned_head =
            intended_holder.map(|holder| bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder });
        let recovering = host_fs::blocking_async(|| -> Result<_, Failure> {
            let description = Description { block_size: BLOCK_SIZE, capacity, cell };
            if let Some(head) = created_owned_head {
                local_cell::create_host_owned_head_with_on(
                    host.local(),
                    path,
                    description,
                    &url,
                    kind,
                    head,
                    |_| Ok(()),
                )?;
            } else {
                local_cell::create_host_on(host.local(), path, description, &url, kind)?;
            }
            if let Some(final_path) = publish_to {
                host_fs::rename(path, final_path).map_err(|err| {
                    Failure::local(
                        err,
                        format!("publishing {} to {}", path.display(), final_path.display()),
                    )
                })?;
                active_path = final_path;
            }
            let parent = active_path.parent().filter(|parent| !parent.as_os_str().is_empty());
            let synced = host_fs::File::open(parent.unwrap_or(Path::new(".")))
                .and_then(|parent| parent.sync_all());
            synced.map_err(|err| Failure::local(err, "syncing a cell directory's parent"))?;
            Ok(LocalCell::recover_unmade(host_dir_on(host, active_path)?)?)
        })
        .await?;
        // Taking an existing cell (`initial_head.is_some()`) remains cancellable until the cell
        // opens; a newly created cell (`initial_head.is_none()`) has already allocated its bucket
        // head/keys and runs to completion (board 5599, board 14867).
        let mut opened = match (initial_head, root) {
            (Some(read), _) => {
                let first = upload::First::Read(Some(read));
                // Boxed, as each opening's large futures are (board 16216).
                let opening = opened_with_head_and_holder_on(
                    host,
                    recovering,
                    keeping,
                    first,
                    intended_holder,
                );
                Box::pin(opening).await?
            }
            (None, first) => {
                let first = first.unwrap_or(upload::First::Read(None));
                let opening = opened_with_head_and_holder_on(
                    host,
                    recovering,
                    keeping,
                    first,
                    intended_holder,
                );
                crate::caller::finish_to_end(Box::pin(opening)).await?
            }
        };
        opened.owned_bucket_child = owned_bucket_child;
        opened.created_dir_inode = created_dir_inode;
        Ok(opened)
    };
    // Leave nothing half made behind. Retire any newly minted root head matching our pre-persisted
    // `created_owned_head` before discarding the local directory via descriptor-bound cleanup
    // (review 439 #2797, review 444 #2813/#2814). Boxed (board 16379): a making's future is large,
    // and every making of a cell, a create's or a take's, is wrapped in several more.
    let made = Box::pin(made).await;
    if made.is_err() && created_dir {
        let retiring = retire_and_discard_created_on(
            host,
            active_path,
            created_bucket.as_deref(),
            created_cell,
            keeping_token,
            created_dir_inode,
            created_owned_head,
        );
        Box::pin(retiring).await;
    }
    made
}

#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub async fn create_unmade(
    path: &Path,
    capacity: u64,
    of: CellOf,
    kind: cell::Kind,
    bucket: Option<&str>,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    create_unmade_on(crate::Host::process(), path, capacity, of, kind, bucket, keeping).await
}

/// A new cell made on `host`, a root, its KEK from the host's pool, before its cell first opens.
/// Returns `true` iff this call created the bucket head via conditional `Start::Create` (review
/// 437 #2761).
async fn make_keys_on(
    host: &crate::Host,
    bucket: &RoutedBucket,
    cell: CellId,
) -> Result<bool, Failure> {
    let kms = crate::bucket::kms_on(host)?;
    Ok(bucket_cell::keys::make(
        bucket,
        &kms,
        cell,
        node_local::sim_random_u64().unwrap_or_else(rand::random),
    )
    .await?)
}

/// Reads `cell`'s head to check whether the bucket holds it, returning the [`head::Read`] so the
/// opening immediately after reuses it instead of issuing a second head GET (board 6017). Stops
/// waiting with [`Failure::Cancelled`] if its control call's caller gave up (board 14867).
async fn learn_taken(
    bucket: &RoutedBucket,
    cell: CellId,
    (token, kind, wal, force_drop_wal): (u64, Option<cell::Kind>, Option<[u8; 16]>, bool),
) -> Result<Option<bucket_cell::head::Read>, Failure> {
    // Refused by what its record says before any state of it is read: a stale, deleted, shredded,
    // promoting, foreign-WAL-held, or wrong-kind cell's take one GET (board 14867, doc-33, board
    // 16717).
    let takeable = |head: &bucket_cell::layout::Head| -> Result<(), bucket_cell::Error> {
        bucket_cell::head::check_takeable_for(cell, head, token, kind, false, wal, force_drop_wal)
            .map(drop)
    };
    let read = bucket_cell::head::read_unless(bucket, cell, takeable);
    let mut read = crate::caller::until_gone(read).await.ok_or(Failure::Cancelled)??;
    if let Err(bucket_cell::Error::WalHeld { wal: held, .. }) = read.head() {
        use bucket_cell::Bucket as _;
        if crate::caller::until_gone(bucket.wal_lost(held)).await.ok_or(Failure::Cancelled)?? {
            // A refusal has no joined state. Re-read, allowing only this UUID.
            let retry = bucket_cell::head::read_unless(bucket, cell, |head| {
                bucket_cell::head::check_takeable_for(
                    cell,
                    head,
                    token,
                    kind,
                    false,
                    wal,
                    head.wal == Some(held),
                )
                .map(drop)
            });
            read = crate::caller::until_gone(retry).await.ok_or(Failure::Cancelled)??;
        }
    }
    Ok(read.head()?.is_some().then_some(read))
}

/// Opens the cell directory at `path` on `host` as of its last commit, with the bucket it names.
pub async fn open_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    open_with_head_on(host, path, keeping, None).await
}

/// Inspects the closed bucket-backed cell at `path` on `host` strictly read-only without mutating
/// the local directory, taking its bucket head, or fencing an active writer/Fast WAL (board 16190,
/// review 719 #4428–#4431, review 724 #4453–#4461, board 16475).
///
/// Wraps both `closed_on` and `bucket_loaded_on` in [`crate::caller::until_gone`] so a cancelled
/// caller immediately releases the directory claim instead of waiting on an uncached bucket gate
/// load (`#4461`).
///
/// For a cell made on `host` whose background head making is still in flight (board 16305),
/// inspects the unborn state and local WAL directly under the read-only claim; if the making has
/// already settled, continues into read-only bucket inspection under the same claim without ever
/// opening the cell as a writer or fencing a live writer (board 16475).
pub async fn inspect_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
) -> Result<local_cell::InspectedMetadata, Failure> {
    inspect_with_bucket_on(host, path, keeping)
        .await?
        .map(|(meta, _)| meta)
        .ok_or_else(|| bucket_cell::Error::Stale.into())
}

/// Keeps the bucket selected by the claimed directory alongside its metadata so a
/// reader never resolves the directory a second time to decide where to pin.
/// None means a take remains mid-way and requires recovery.
pub async fn inspect_with_bucket_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
) -> Result<Option<(local_cell::InspectedMetadata, Arc<RoutedBucket>)>, Failure> {
    crate::caller::until_gone(closed_on(host, path)).await.ok_or(Failure::Cancelled)??;
    let claimed = host_fs::blocking_async(|| -> Result<_, Failure> {
        Ok(LocalCell::claim_read_only(host_dir_on(host, path)?)?)
    })
    .await?;
    let url = claimed.bucket().map(str::to_owned);
    let url = url.ok_or_else(|| Failure::msg(format!("{} names no bucket", path.display())))?;
    let bucket = crate::caller::until_gone(bucket_loaded_on(host, &url))
        .await
        .ok_or(Failure::Cancelled)?
        .with_context(|| format!("opening the bucket {url}"))?;
    let runtime = crate::bucket::runtime_on(host)?;
    let meta = upload::inspect_for_read_on(
        claimed,
        Some(host.local()),
        bucket.clone(),
        keeping,
        &runtime,
        crate::caller::cancelled(),
    )
    .await?;
    Ok(meta.map(|meta| (meta, bucket)))
}

/// Like [`open_on`], passing an already-fetched [`bucket_cell::head::Read`] to the uploader so
/// callers that already read the head (such as `cladefsd::cells::opened_version`) avoid a
/// redundant bucket GET (board 15702).
pub async fn open_with_head_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
    initial_head: Option<bucket_cell::head::Read>,
) -> Result<Opened, Failure> {
    // cladefs: a close of it on this host waited for first, holding no thread (doc-24).
    closed_on(host, path).await?;
    let recovered = host_fs::blocking_async(|| -> Result<_, Failure> {
        Ok(LocalCell::recover(host_dir_on(host, path)?)?)
    })
    .await;
    match recovered {
        Ok(recovering) => {
            // If opening a freshly forked `OwnedUntaken` child directory for the first time (e.g.
            // under `defer_durability_on` in `OPEN_FORK`), bind the intended non-zero taking
            // `holder` in `UNMADE` before `head::take` so a crash or error after the epoch-1 take
            // can still retire our own take without matching any other host's writer (review 444
            // #2812).
            let intended_holder = host_fs::blocking_async(|| -> Result<Option<u64>, Failure> {
                match local_cell::unmade_ownership_host(path) {
                    Ok(local_cell::UnmadeOwnership::OwnedUntaken) => {
                        let holder = next_holder();
                        local_cell::mark_unmade_owned_head_on(
                            path,
                            bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder },
                        )
                        .map_err(|err| {
                            Failure::local(err, format!("recording holder at {}", path.display()))
                        })?;
                        Ok(Some(holder))
                    }
                    Ok(_) => Ok(None),
                    Err(err) => Err(Failure::local(
                        err,
                        format!("reading unmade marker at {}", path.display()),
                    )),
                }
            })
            .await?;
            let first = upload::First::Read(initial_head);
            opened_with_head_and_holder_on(host, recovering, keeping, first, intended_holder).await
        }
        Err(recover_err) => Err(recover_err),
    }
}

#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub async fn open(path: &Path, keeping: upload::Options) -> Result<Opened, Failure> {
    open_on(crate::Host::process(), path, keeping).await
}

/// cladefs: returns once no cell of the directory at `path` is closing on `host`, stopping early
/// with [`Failure::Cancelled`] if its control call's caller gave up (board 14867).
async fn closed_on(host: &crate::Host, path: &Path) -> Result<(), Failure> {
    let waited = crate::caller::until_gone(local_cell::closed_on(host.local(), path))
        .await
        .ok_or(Failure::Cancelled)?;
    waited.map_err(|err| Failure::local(err, format!("{}", path.display())))
}

/// The host directory of the cell at `path` on `host`.
fn host_dir_on(host: &crate::Host, path: &Path) -> Result<HostDir, Failure> {
    HostDir::new_on(host.local(), path)
        .map_err(|err| Failure::local(err, format!("{}", path.display())))
}

/// Opens the cell directory at `path` on `host`, dropping its WAL if another writer diverged.
pub async fn take_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    take_with_head_on(host, path, keeping, None).await
}

/// Like [`take_on`], forwarding an already-fetched [`bucket_cell::head::Read`] on the initial
/// open attempt (board 15702).
pub async fn take_with_head_on(
    host: &crate::Host,
    path: &Path,
    keeping: upload::Options,
    initial_head: Option<bucket_cell::head::Read>,
) -> Result<Opened, Failure> {
    match open_with_head_on(host, path, keeping.clone(), initial_head).await {
        Err(Failure::Bucket(bucket_cell::Error::Diverged)) => {
            let recovering = host_fs::blocking_async(|| -> Result<_, Failure> {
                let mut recovering = LocalCell::recover(host_dir_on(host, path)?)?;
                log::warn!(
                    "cladefs: dropping {}'s write-ahead log: another writer moved cell {} past it",
                    path.display(),
                    recovering.cell()
                );
                recovering.drop_wal()?;
                Ok(recovering)
            })
            .await?;
            opened_on(host, recovering, keeping).await
        }
        opened => opened,
    }
}

fn next_holder() -> u64 {
    loop {
        let holder: u64 = node_local::sim_random_u64().unwrap_or_else(rand::random);
        if holder != 0 {
            return holder;
        }
    }
}

/// The cell `recovering` recovered, opened on `host` with its uploader as `keeping` says.
async fn opened_on(
    host: &crate::Host,
    recovering: Recovering<HostDir>,
    keeping: upload::Options,
) -> Result<Opened, Failure> {
    opened_with_head_and_holder_on(host, recovering, keeping, upload::First::Read(None), None).await
}

/// Like [`opened_on`], its head found as `first` says (board 16305), using a
/// caller-supplied non-zero `holder` when given (so newly created roots and forks persist their
/// intended taking holder in `UNMADE` before `head::take`; review 444 #2812/#2813).
async fn opened_with_head_and_holder_on(
    host: &crate::Host,
    recovering: Recovering<HostDir>,
    keeping: upload::Options,
    first: upload::First,
    intended_holder: Option<u64>,
) -> Result<Opened, Failure> {
    let url = recovering.bucket().map(str::to_owned);
    let path = || recovering_path(&recovering);
    let url = url.ok_or_else(|| Failure::msg(format!("{} names no bucket", path())))?;
    let bucket =
        bucket_loaded_on(host, &url).await.with_context(|| format!("opening the bucket {url}"))?;
    let runtime = crate::bucket::runtime_on(host)?;
    let holder: u64 = intended_holder.filter(|&h| h != 0).unwrap_or_else(next_holder);
    let token = keeping.token;
    let holding = (holder, keeping);
    let opening = upload::open_first_cancellable(
        recovering,
        options(),
        bucket.clone(),
        holding,
        &runtime,
        first,
        crate::caller::cancelled(),
    );
    // Boxed (board 16379): every opening of a cell, of every kind, waits on it, each wrapper of
    // which held it inline, copied frame by frame onto the stack of what polls it.
    let (local, uploader) = Box::pin(opening).await?;
    Ok(Opened {
        local,
        bucket,
        uploader,
        owned_bucket_child: false,
        created_dir_inode: None,
        holder,
        token,
    })
}

/// cladefs: resumes the making of the cell at `path` on `host`, made here, if its directory keeps
/// one ([`local_cell::making_record`], board 18522), its host's daemon having stopped before it
/// ended: what a daemon's boot does of each cell directory holding a making record. Whether it kept
/// one.
pub async fn resume_making_on(host: &crate::Host, path: &Path) -> Result<bool, Failure> {
    let recovering = host_fs::blocking_async(|| -> Result<_, Failure> {
        Ok(LocalCell::recover(host_dir_on(host, path)?)?)
    })
    .await?;
    let url = recovering.bucket().map(str::to_owned);
    let url = url.ok_or_else(|| Failure::msg(format!("{} names no bucket", path.display())))?;
    let bucket =
        bucket_loaded_on(host, &url).await.with_context(|| format!("opening the bucket {url}"))?;
    let runtime = crate::bucket::runtime_on(host)?;
    upload::resume_making_on(recovering, bucket, &runtime).await
}

/// The path of the directory `recovering` is of, for what fails of it.
fn recovering_path(recovering: &Recovering<HostDir>) -> String {
    format!("cell {}'s cell directory", recovering.cell())
}

/// Whether `path` is a directory a cell's making, or a fork's, left unmade on `host`: a `stat`
/// that fails, its error, neither (board 14795).
pub fn unmade_on(host: &crate::Host, path: &Path) -> std::io::Result<bool> {
    local_cell::unmade_host_on(host.local(), path)
}

/// Removes what a making that failed left at `path` on `host` (for non-bucket-owned temporary or
/// ephemeral directories without a separately tracked inode).
pub fn discard_on(host: &crate::Host, path: &Path) {
    if let Err(err) = local_cell::remove_unmade_local_only_on(host.local(), path) {
        log::warn!("cladefs: removing {}, which a making left: {err:#}", path.display());
        if !local_cell::local_removed_despite_error(&err) {
            local_cell::left_unmade_on(host.local(), path);
        }
    }
}

/// Retires any newly minted owned bucket head (matching `owned_head`) before discarding the local
/// directory at `path` via descriptor-bound cleanup, preserving the owned unmade directory on disk
/// if bucket retirement fails transiently while `store` exists so retries can still retire the
/// bucket head (review 439 #2793/#2794/#2797, review 444 #2814/#2815).
pub async fn retire_and_discard_created_on(
    host: &crate::Host,
    path: &Path,
    bucket: Option<&RoutedBucket>,
    expected_cell: Option<CellId>,
    token: u64,
    expected_inode: Option<(u64, u64)>,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
) {
    if let (Some(head_kind), Some(bucket), Some(cell)) = (owned_head, bucket, expected_cell) {
        match crate::caller::finish_to_end(bucket_cell::lifecycle::delete_unmade_child(
            bucket,
            cell,
            bucket.random_u64(),
            token,
            head_kind,
        ))
        .await
        {
            Ok(_) => {}
            Err(bucket_cell::Error::Stale) => {
                // Another writer already took or promoted this cell in the bucket: leave the live
                // bucket head untouched and proceed to descriptor-bound local-only cleanup (never
                // writing `store.deleted`; review 444 #2812/#2815).
                log::warn!(
                    "cladefs: abandoned created cell {cell} at {} already owned by another writer; \
                     leaving bucket head intact",
                    path.display()
                );
            }
            Err(err) => {
                log::warn!(
                    "cladefs: retiring abandoned created cell {cell} at {}: {err:#}",
                    path.display()
                );
                // On a transient bucket error, preserve our verified directory with `owned_head`
                // via its open descriptor when `store` exists so a later retry (or boot staging
                // reaper) can still retire the bucket head (review 439 #2797, review 444 #2814).
                let preserved = host_fs::blocking_async(|| {
                    local_cell::preserve_created_unmade_with_store_on(
                        host.local(),
                        path,
                        expected_inode,
                        expected_cell,
                        head_kind,
                    )
                })
                .await;
                if preserved {
                    return;
                }
            }
        }
    }
    host_fs::blocking_async(|| {
        discard_created_on(host, path, expected_inode, expected_cell, owned_head);
    })
    .await;
}

/// Removes what a cell creation that failed left at `path` on `host` via descriptor-bound cleanup
/// bound to `(expected_inode, expected_cell)`, so a concurrent replacement at `path` is never
/// removed or marked unmade and `store.deleted` is never written (board 15718, review 437
/// #2762/#2763, review 439 #2794, review 444 #2814/#2815).
pub fn discard_created_on(
    host: &crate::Host,
    path: &Path,
    expected_inode: Option<(u64, u64)>,
    expected_cell: Option<CellId>,
    owned_head: Option<bucket_cell::lifecycle::UnmadeHead>,
) {
    local_cell::discard_created_unmade_dir_on(
        host.local(),
        path,
        expected_inode,
        expected_cell,
        owned_head,
    );
}

/// Forks `local`, a cell at a version, to `child` on `host`.
pub async fn fork_on(
    host: &crate::Host,
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
) -> Result<(), Error> {
    fork_with_on(
        host,
        ChildBase::local(local)?,
        ForkSource::Local(local, uploader),
        path,
        child,
        prepare,
        |child, inheriting| uploader.forked(child, inheriting),
    )
    .await
}

/// cladefs: forks the version the cell `local` is at, whose uploader is `uploader`, to `child`, made
/// on this host (board 16305, doc-33 "Cells made off the bucket path", the spec's `"localFork"`):
/// its directory made at `path` as [`fork_on`] makes it, `prepare` giving it what it inherits, placed
/// at `token` if given, and opened at once on the version's state as this host holds it, kept as
/// `keeping` says ([`upload::First::Fork`]): its fork's protocol in the background, nothing of it
/// uploaded before its head is made. Returns its opening. Refused before anything is made as
/// `fork_on` refuses; its directory removed if its opening fails, nothing of it in the bucket then.
pub async fn fork_local_on(
    host: &crate::Host,
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    (path, child, token): (&Path, Child, Option<u64>),
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
    keeping: upload::Options,
) -> Result<Opened, Error> {
    may_fork_into(local.description().cell, uploader, child.cell.tenant)?;
    let fork = uploader.local_fork(child).await?;
    fork_local_with_on(host, ChildBase::local(local)?, (path, child, token), prepare, keeping, fork)
        .await
}

/// cladefs: forks an uploaded scratch version `version` of the writable cell `local`, whose
/// uploader is `uploader`, to `child` made on this host (board 16541): when the writer retains
/// `version`'s in-memory state, opens the child at `path` immediately on that state and runs the
/// fork's bucket protocol in the background ([`upload::First::Fork`]), holding `scratch` pinned
/// until the protocol completes and then releasing `version` into the parent's background drop
/// queue. Falls back to synchronous `fork_with_on` (returning `Ok(None)`) while keeping `scratch`
/// continuously pinned if the writer did not retain an in-memory snapshot for `version` (review
/// 897 #5259).
pub async fn fork_local_version_on(
    host: &crate::Host,
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    (version, path, child, token): (u64, &Path, Child, Option<u64>),
    scratch: upload::ScratchVersionHold,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
    keeping: upload::Options,
) -> Result<Option<Opened>, Error> {
    if let Err(err) = may_fork_into(local.description().cell, uploader, child.cell.tenant) {
        if let Err(failure) = uploader.drop_held_scratch_version(scratch).await {
            log::error!(
                "cladefs: live fork of {:?} to {:?} refused and its version {version:x} was not \
                 dropped: {failure}",
                local.description().cell,
                child.cell,
            );
        }
        return Err(err);
    }
    let fork = match uploader.local_fork_version(version, child, scratch).await {
        Ok(upload::LocalForkAttempt::Local(fork)) => fork,
        Ok(upload::LocalForkAttempt::Fallback(scratch)) => {
            let forked = fork_with_on(
                host,
                ChildBase::local(local)?,
                ForkSource::Local(local, uploader),
                path,
                child,
                prepare,
                |child, inheriting| uploader.fork_version(version, child, inheriting),
            )
            .await;
            if forked.is_ok() {
                // Dropping `scratch` atomically moves `version` from `pending_drops.held` into
                // `pending_drops.queued` with no unguarded window (review 897 #5259).
                drop(scratch);
                return Ok(None);
            }
            if let Err(failure) = uploader.drop_held_scratch_version(scratch).await {
                log::error!(
                    "cladefs: fallback live fork of {:?} to {:?} failed and its version \
                     {version:x} was not dropped: {failure}",
                    local.description().cell,
                    child.cell,
                );
            }
            return Err(forked.unwrap_err());
        }
        Err((err, scratch)) => {
            if let Err(failure) = uploader.drop_held_scratch_version(scratch).await {
                log::error!(
                    "cladefs: live fork of {:?} to {:?} failed before starting local fork and its \
                     version {version:x} was not dropped: {failure}",
                    local.description().cell,
                    child.cell,
                );
            }
            return Err(err.into());
        }
    };
    fork_local_with_on(host, ChildBase::local(local)?, (path, child, token), prepare, keeping, fork)
        .await
        .map(Some)
}

/// Shared local child directory creation and unborn opening used by [`fork_local_on`] and
/// [`fork_local_version_on`] (boards 16305, 16541).
pub(crate) async fn fork_local_with_on(
    host: &crate::Host,
    base: ChildBase,
    (path, child, token): (&Path, Child, Option<u64>),
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
    keeping: upload::Options,
    fork: upload::LocalFork,
) -> Result<Opened, Error> {
    let created_inode = host_fs::blocking_async(|| local_cell::create_cell_dir_inode(path))
        .await
        .map_err(|err| match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            Error::new(anyhow::Error::new(err).context(Errno::EEXIST))
        }
        _ => Error::new(anyhow::Error::new(err).context(format!("creating {}", path.display()))),
    })?;
    let cell = child.cell;
    let opened = async {
        host_fs::blocking_async(|| -> anyhow::Result<()> {
            make_child_on(host, base, path, cell, prepare)
                .with_context(|| format!("forking to cell {cell}: making its cell directory"))?;
            if let Some(token) = token {
                local_cell::place_host_on(host.local(), path, token, false)?;
            }
            Ok(())
        })
        .await
        .map_err(Error::new)?;
        let recovering = host_fs::blocking_async(|| -> Result<_, Failure> {
            Ok(LocalCell::recover(host_dir_on(host, path)?)?)
        })
        .await?;
        let keeping = upload::Options { token: token.unwrap_or(keeping.token), ..keeping };
        let first = upload::First::Fork(Box::new(fork));
        let opening = opened_with_head_and_holder_on(host, recovering, keeping, first, None);
        // Boxed (board 16216): an opening's future is large.
        Ok::<_, Error>(Box::pin(opening).await?)
    }
    .await;
    if opened.is_err() {
        host_fs::blocking_async(|| discard_created_on(host, path, created_inode, None, None)).await;
    }
    opened
}

/// Only real children need a directory. A named parent supplies these
/// fields directly from the recovered cut and the host bucket.
pub(crate) struct ChildBase {
    pub capacity: u64,
    pub url: String,
    pub kind: bucket_cell::cell::Kind,
}

impl ChildBase {
    fn local(local: &LocalCell<HostDir>) -> Result<Self, Error> {
        Ok(Self {
            capacity: local.description().capacity,
            url: local.bucket().ok_or(Errno::EINVAL)?.to_owned(),
            kind: local.kind().ok_or(Errno::EINVAL)?,
        })
    }
}

pub(crate) enum ForkSource<'a> {
    Local(&'a LocalCell<HostDir>, &'a Uploader<HostDir>),
    Named(&'a upload::VersionSource),
}

impl ForkSource<'_> {
    async fn unfork(&self, host: &crate::Host, child: Child) -> Result<(), Failure> {
        match self {
            Self::Local(_, uploader) => uploader.unfork(child).await,
            Self::Named(source) => {
                bucket_cell::lifecycle::delete_fork(
                    &**source.bucket(),
                    child.cell,
                    child.owner,
                    (next_holder(), token_on(host)?),
                )
                .await?;
                Ok(())
            }
        }
    }
}

/// Shared bucket-fork and local child directory creation used by both at-version forks
/// ([`fork_on`]) and direct version forks of writable cells ([`fork_through_on`]).
pub(crate) async fn fork_with_on<F>(
    host: &crate::Host,
    base: ChildBase,
    source: ForkSource<'_>,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
    record: impl FnOnce(Child, bucket_cell::keys::Inheriting) -> F,
) -> Result<(), Error>
where
    F: std::future::Future<Output = Result<(), Failure>>,
{
    let inheriting = match source {
        ForkSource::Local(local, uploader) => {
            may_fork_into(local.description().cell, uploader, child.cell.tenant)?;
            uploader.inheriting(child).await?
        }
        ForkSource::Named(version) => version.inheriting(child).await?,
    };
    let created_inode = host_fs::blocking_async(|| local_cell::create_cell_dir_inode(path))
        .await
        .map_err(|err| match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            Error::new(anyhow::Error::new(err).context(Errno::EEXIST))
        }
        _ => Error::new(anyhow::Error::new(err).context(format!("creating {}", path.display()))),
    })?;
    let cell = child.cell;
    let failed = |err| fork_failure(cell, err);
    let mut pre_write_refusal = false;
    let made = match record(child, inheriting).await {
        Err(err) => {
            pre_write_refusal =
                matches!(err, Failure::Bucket(bucket_cell::Error::FormatGated { .. }));
            Err(failed(err))
        }
        Ok(()) => {
            host_fs::blocking_async(|| -> anyhow::Result<()> {
                failpoint!("fork::recorded");
                make_child_on(host, base, path, cell, prepare).with_context(|| {
                    format!("forking to cell {cell}: making its cell directory")
                })?;
                failpoint!("fork::made");
                Ok(())
            })
            .await
        }
    };
    let Err(err) = made else { return Ok(()) };
    // Leave nothing half made behind: discard our created directory via descriptor-bound cleanup
    // first (TASK-609: a failed fork leaves no directory on a live host, and a crash during
    // `unfork` leaves no empty directory without `store`), then unfork in the bucket unless the
    // fork was refused before any bucket write (review 453 #2903: never tombstone an unwritten
    // child ID on `FormatGated`).
    if pre_write_refusal {
        host_fs::blocking_async(|| {
            discard_created_on(host, path, created_inode, None, None);
        })
        .await;
    } else {
        host_fs::blocking_async(|| {
            discard_created_on(
                host,
                path,
                created_inode,
                Some(cell),
                Some(bucket_cell::lifecycle::UnmadeHead::Untaken),
            );
        })
        .await;
        if let Err(why) = source.unfork(host, child).await {
            log::warn!("cladefs: leaving cell {cell}, whose fork failed: {why}");
        }
    }
    Err(Error::new(err))
}

/// cladefs: the cell directory at `path`, of `cell`, made the version `version` on `host`.
pub fn made_version_on(
    host: &crate::Host,
    cell: CellId,
    version: u64,
    path: &Path,
    named: &BTreeSet<u64>,
) {
    let mut made = host.host_cells().versions_made.lock().unwrap();
    made.retain(|&(of, id), _| of != cell || named.contains(&id));
    if named.contains(&version) {
        made.insert((cell, version), path.to_owned());
    }
}

/// cladefs: the versions `ids` of `cell` were dropped on `host`.
pub fn dropped_versions_on(host: &crate::Host, cell: CellId, ids: &BTreeSet<u64>) {
    host.host_cells()
        .versions_made
        .lock()
        .unwrap()
        .retain(|&(of, id), _| of != cell || !ids.contains(&id));
}

/// Relocates any existing `versions_made` records for `cell` whose recorded source path is
/// `from` to `to` without recreating removed entries or pruning newer versions (board 15967,
/// review 515 #3300).
pub fn move_version_source_on(host: &crate::Host, cell: CellId, from: &Path, to: &Path) {
    let mut made = host.host_cells().versions_made.lock().unwrap();
    for (&(of, _), path) in made.iter_mut() {
        if of == cell && path == from {
            *path = to.to_owned();
        }
    }
}

/// cladefs: how many versions it says this process made, which the tests bound.
#[cfg(test)]
pub fn versions_made() -> usize {
    crate::Host::process().host_cells().versions_made.lock().unwrap().len()
}

/// cladefs: where the cell `host` made the version `version` of `cell` of is, if it did.
pub fn version_made_of_on(host: &crate::Host, cell: CellId, version: u64) -> Option<PathBuf> {
    host.host_cells().versions_made.lock().unwrap().get(&(cell, version)).cloned()
}

/// Forks `local`, its cell's version `version` made and uploaded, directly in the bucket to
/// `child` on `host`, without materializing a temporary version directory on disk (board 11701).
pub async fn fork_through_on(
    host: &crate::Host,
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    version: u64,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
) -> Result<(), Error> {
    let forked = fork_with_on(
        host,
        ChildBase::local(local)?,
        ForkSource::Local(local, uploader),
        path,
        child,
        prepare,
        |child, inheriting| uploader.fork_version(version, child, inheriting),
    )
    .await;
    // On success, drop the fork's scratch version asynchronously on the uploader loop so `ForkCell`
    // does not wait on the drop's bucket state write and confirmation GET (board 16542). On
    // failure, drop it synchronously before returning the error (TASK-609).
    if forked.is_ok() {
        uploader.drop_versions_background(std::collections::BTreeSet::from([version]));
        return Ok(());
    }
    let dropped = uploader.drop_versions(&std::collections::BTreeSet::from([version])).await;
    if let Err(failure) = dropped {
        log::error!(
            "cladefs: fork of {:?} to {:?} failed and its version {version:x} was not dropped: \
             {failure}",
            local.description().cell,
            child.cell,
        );
    }
    forked
}

#[cfg(test)]
pub async fn fork_through(
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    version: u64,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
) -> Result<(), Error> {
    fork_through_on(crate::Host::process(), local, uploader, version, path, child, prepare).await
}

/// cladefs: the error of a fork to `cell` that failed with `err`: `EEXIST` for an ID another cell
/// has, `ENOENT` for a version deleted, `EACCES` for another tenant's version not shared; and
/// `ESTALE` for an ephemeral fork of a host whose incarnation was decommissioned (board 8519).
fn fork_failure(cell: CellId, err: Failure) -> anyhow::Error {
    match err {
        Failure::Bucket(bucket_cell::Error::IdTaken(_)) => taken(cell),
        Failure::VersionDropped => anyhow::Error::new(Errno::ENOENT)
            .context(format!("forking to cell {cell}: the version was deleted")),
        // cladefs: another tenant's version, not shared (TASK-395.7).
        Failure::Bucket(refused @ bucket_cell::Error::NotShared(_)) => {
            anyhow::Error::new(Errno::EACCES).context(format!("forking to cell {cell}: {refused}"))
        }
        Failure::Bucket(refused @ bucket_cell::Error::Decommissioned(_)) => {
            anyhow::Error::new(Errno::ESTALE).context(format!("forking to cell {cell}: {refused}"))
        }
        Failure::Bucket(gated @ bucket_cell::Error::FormatGated { .. }) => {
            anyhow::Error::new(gated).context(format!("forking to cell {cell}"))
        }
        err => anyhow::anyhow!("forking to cell {cell}: {err}"),
    }
}

/// cladefs: forks `local`, at a version, to `child`, an ephemeral cell on `host`.
pub async fn fork_ephemeral_on(
    host_ctx: &crate::Host,
    local: &LocalCell<HostDir>,
    uploader: &Uploader<HostDir>,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
) -> Result<(), Error> {
    may_fork_into(local.description().cell, uploader, child.cell.tenant)?;
    if !uploader.is_at_version() {
        return Err(Errno::EINVAL.into());
    }
    fork_ephemeral_from(
        host_ctx,
        ChildBase::local(local)?,
        &uploader.version_source(),
        path,
        child,
        prepare,
    )
    .await
}

pub(crate) async fn fork_ephemeral_from(
    host_ctx: &crate::Host,
    ChildBase { capacity, url, kind }: ChildBase,
    uploader: &upload::VersionSource,
    path: &Path,
    child: Child,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()> + Send,
) -> Result<(), Error> {
    let origin = uploader.origin();
    let host = crate::ephemeral_host::host_on(host_ctx)?;
    let inheriting = uploader.inheriting(child).await?;
    make_dir(path)?;
    let cell = child.cell;
    let _ephemeral_guard = crate::halt::begin_ephemeral_on(host_ctx, cell);
    let entry = crate::ephemeral_host::Entry {
        child: cell,
        origin,
        path: path.to_owned(),
        bucket: url,
        epoch: 0,
        migrating: None,
    };
    let made = match host.note(&entry).await {
        Err(err) => Err(err),
        Ok(()) => match uploader.forked_ephemeral(child, inheriting, host.incarnation()).await {
            Err(err) => Err(fork_failure(cell, err)),
            Ok((checkpoint, ring)) => {
                host_fs::blocking_async(|| -> anyhow::Result<()> {
                    let description = Description { block_size: BLOCK_SIZE, capacity, cell };
                    local_cell::create_host_ephemeral_on(
                        host_ctx.local(),
                        path,
                        description,
                        &entry.bucket,
                        kind,
                        &checkpoint,
                        ring.try_encrypting()?,
                        |making| {
                            prepare(making)?;
                            durable_in_parent(making, path);
                            Ok(())
                        },
                    )
                    .with_context(|| {
                        format!("forking to ephemeral cell {cell}: its cell directory")
                    })?;
                    local_cell::made_host_on(host_ctx.local(), path)?;
                    Ok(())
                })
                .await
            }
        },
    };
    let Err(err) = made else { return Ok(()) };
    log::warn!("cladefs: forking ephemeral cell {cell} at {}: {err:#}", path.display());
    host_fs::blocking_async(|| discard_on(host_ctx, path)).await;
    if let Err(why) = host.retire(&entry).await {
        log::warn!("cladefs: retiring ephemeral cell {cell}'s reference, its fork failed: {why:#}");
    }
    Err(Error::new(err))
}

/// cladefs: makes the directory at `path` for a fork's cell: `EEXIST` if anything is there.
fn make_dir(path: &Path) -> Result<(), Error> {
    upload::blocking(|| local_cell::create_cell_dir(path)).map_err(|err| match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            Error::new(anyhow::Error::new(err).context(Errno::EEXIST))
        }
        _ => Error::new(anyhow::Error::new(err).context(format!("creating {}", path.display()))),
    })
}

/// cladefs: creates a standalone (parentless) host-local ephemeral cell of `kind` and `capacity`
/// bytes for `tenant` at `path` on `host`, unmade until the caller marks it whole: encrypted under
/// a tenant-wrapped cell KEK via the host's KMS, writing nothing to the bucket and holding no
/// bucket reference or `CLADEFSD_EPHEMERAL` journal entry.
pub async fn create_ephemeral_unmade_on(
    host: &crate::Host,
    path: &Path,
    capacity: u64,
    tenant: u64,
    kind: cell::Kind,
    keeping: &upload::Options,
) -> Result<(Arc<LocalCell<HostDir>>, Arc<RoutedBucket>, bucket_cell::keys::RingHold), Failure> {
    let url = bucket_for_on(host, path)?;
    let bucket =
        bucket_loaded_on(host, &url).await.with_context(|| format!("opening the bucket {url}"))?;
    if kind == cell::Kind::Disk {
        let storage = bucket.ratchet().storage();
        if storage < bucket_cell::layout::STORAGE_DISK_KIND {
            return Err(Failure::Bucket(bucket_cell::Error::FormatGated {
                family: "storage",
                needed: bucket_cell::layout::STORAGE_DISK_KIND,
                gated: storage,
            }));
        }
    }
    let cell = new_cell(&bucket, tenant).await?;
    let storage = bucket_cell::Bucket::storage_for(&*bucket, cell).await?;
    let _ephemeral_guard = crate::halt::begin_ephemeral_on(host, cell);
    let runtime = crate::bucket::runtime_on(host)?;
    let (checkpoint, ring, ring_hold) = upload::create_standalone_ephemeral(
        &*bucket,
        &runtime,
        cell,
        capacity,
        node_local::sim_random_u64().unwrap_or_else(rand::random),
    )
    .await?;
    host_fs::blocking_async(|| local_cell::create_cell_dir(path))
        .await
        .map_err(|err| Failure::local(err, format!("creating {}", path.display())))?;
    let made = host_fs::blocking_async(|| -> anyhow::Result<LocalCell<HostDir>> {
        let description = Description { block_size: BLOCK_SIZE, capacity, cell };
        local_cell::create_host_ephemeral_on(
            host.local(),
            path,
            description,
            &url,
            kind,
            &checkpoint,
            ring.try_encrypting()?,
            |making| {
                durable_in_parent(making, path);
                Ok(())
            },
        )
        .with_context(|| {
            format!("creating standalone ephemeral cell {cell}: its cell directory")
        })?;
        let mut recovering = LocalCell::recover_unmade(host_dir_on(host, path)?)?;
        recovering.with_bucket_storage(storage);
        let opening = local_cell::EphemeralOpening {
            parent: None,
            keys: ring,
            cache: keeping.cache.clone(),
            held: keeping.held.clone(),
        };
        recovering.open_ephemeral(options(), opening)
    })
    .await;
    match made {
        Ok(local) => Ok((Arc::new(local), bucket, ring_hold)),
        Err(err) => {
            host_fs::blocking_async(|| discard_on(host, path)).await;
            Err(Failure::from(err))
        }
    }
}

/// cladefs: creates a standalone (parentless) host-local ephemeral cell at `path` on `host`,
/// marked whole (`made`).
pub async fn create_ephemeral_on(
    host: &crate::Host,
    path: &Path,
    capacity: u64,
    tenant: u64,
    kind: cell::Kind,
    keeping: &upload::Options,
) -> Result<(Arc<LocalCell<HostDir>>, Arc<RoutedBucket>, bucket_cell::keys::RingHold), Failure> {
    let (local, bucket, ring_hold) =
        create_ephemeral_unmade_on(host, path, capacity, tenant, kind, keeping).await?;
    if let Err(err) = host_fs::blocking_async(|| local.made()).await {
        // Error path: best-effort close before discarding the unmade directory.
        let _ = local.close().await;
        drop((local, bucket, ring_hold));
        host_fs::blocking_async(|| discard_on(host, path)).await;
        return Err(Failure::from(err));
    }
    Ok((local, bucket, ring_hold))
}

/// cladefs: opens the ephemeral cell at `path` on `host`.
pub async fn open_ephemeral_on(
    host: &crate::Host,
    path: &Path,
    keeping: &upload::Options,
) -> Result<
    (
        Arc<LocalCell<HostDir>>,
        Arc<RoutedBucket>,
        bucket_cell::keys::RingHold,
        Option<upload::Forked>,
    ),
    Failure,
> {
    closed_on(host, path).await?;
    // cladefs (board 15089, review 318 #1838, review 319 #1846-#1849, review 323 #1896):
    // before claiming or settling the directory, verify ephemeral ownership. Forked ephemeral
    // cells (`local-checkpoint` naming a parent origin) require an active `ephemeral_host`
    // journal with a non-migrating entry for `cell` so neither an unaccepted `Receiving` cell
    // nor a host started without `CLADEFSD_EPHEMERAL` (or with a fresh journal) can open a
    // cell owned by another host; standalone ephemeral cells (`parent().is_none()`) remain
    // openable without a journal. Only inspect `local-checkpoint` (through `HostDir`'s
    // direct-I/O path) when the journal has no entry for `cell`, avoiding extra checkpoint
    // reads on the normal owned-cell path. Fail closed on description, checkpoint, or journal
    // I/O errors (board 14722).
    let peeked_cell = host_fs::blocking_async(|| -> Result<Option<CellId>, Failure> {
        let dir = host_dir_on(host, path)?;
        match LocalCell::peek_bucket(&dir) {
            Ok((cell, _)) => Ok(Some(cell)),
            Err(err)
                if err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    })
    .await?;
    if let Some(cell) = peeked_cell {
        match crate::ephemeral_host::host_on(host) {
            Ok(eph) => match eph.entry(cell).await? {
                Some(entry)
                    if host_fs::blocking_async(|| same_dir(&entry.path, path))
                        .await
                        .map_err(anyhow::Error::from)? =>
                {
                    if entry.migrating.is_some() {
                        return Err(Failure::from(anyhow::Error::new(Errno::EBUSY)));
                    }
                }
                Some(_) => {
                    return Err(Failure::from(anyhow::Error::new(Errno::EBUSY)));
                }
                None => {
                    if host_fs::blocking_async(|| -> Result<bool, Failure> {
                        let dir = host_dir_on(host, path)?;
                        Ok(is_forked_ephemeral(&dir)?)
                    })
                    .await?
                    {
                        return Err(Failure::from(anyhow::Error::new(Errno::EBUSY)));
                    }
                }
            },
            // host_on returns ENOTSUP only when no ephemeral journal is configured.
            Err(_) => {
                if host_fs::blocking_async(|| -> Result<bool, Failure> {
                    let dir = host_dir_on(host, path)?;
                    Ok(is_forked_ephemeral(&dir)?)
                })
                .await?
                {
                    return Err(Failure::from(anyhow::Error::new(Errno::EBUSY)));
                }
            }
        }
    }
    let recovering = host_fs::blocking_async(|| -> Result<_, Failure> {
        let dir = host_dir_on(host, path)?;
        Ok(LocalCell::recover(dir)?)
    })
    .await?;
    let _ephemeral_guard = crate::halt::begin_ephemeral_on(host, recovering.cell());
    let url = recovering.bucket().map(str::to_owned);
    let url = url.ok_or_else(|| Failure::msg(format!("{} names no bucket", path.display())))?;
    let bucket =
        bucket_loaded_on(host, &url).await.with_context(|| format!("opening the bucket {url}"))?;
    let runtime = crate::bucket::runtime_on(host)?;
    let held = (keeping.cache.clone(), keeping.held.clone());
    let opened = upload::open_ephemeral_cancellable(
        recovering,
        options(),
        bucket.clone(),
        &runtime,
        held,
        crate::caller::cancelled(),
    );
    let (local, keys, forked) = opened.await?;
    Ok((local, bucket, keys, forked))
}

/// Whether the ephemeral cell directory `dir` was forked from a parent version
/// (`local-checkpoint` names a parent origin), read through `HostDir`'s direct-I/O, no-follow
/// regular-file path so large checkpoints stay within the daemon's memory policy and symlinks or
/// missing checkpoints cannot be classified as standalone (board 15089, review 323 #1896, review
/// 326 #1922/#1923).
fn is_forked_ephemeral(dir: &HostDir) -> anyhow::Result<bool> {
    Ok(local_cell::LocalCheckpoint::read(dir)?.parent().is_some())
}

/// cladefs: whether the cell directory at `path` is an ephemeral cell's (doc-25, TASK-698.3): no
/// description there is none, which what opens it next says its own way; one that fails to read
/// fails, never taken for a cell kept in the bucket (board 14795).
pub fn is_ephemeral(path: &Path) -> Result<bool, Error> {
    match local_cell::host_ephemeral(path) {
        Ok(ephemeral) => Ok(ephemeral),
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(false)
        }
        Err(err) => Err(Error::new(err)),
    }
}

/// The error of a fork to `cell`, whose ID another cell has in the bucket.
fn taken(cell: CellId) -> anyhow::Error {
    let refused = format!("forking to cell {cell}: another cell has its ID");
    anyhow::Error::new(Errno::EEXIST).context(refused)
}

/// Makes the cell directory of `cell` on `host`.
fn make_child_on(
    host: &crate::Host,
    ChildBase { capacity, url, kind }: ChildBase,
    path: &Path,
    cell: CellId,
    prepare: impl FnOnce(&mut Making<'_, HostDir>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let description = Description { block_size: BLOCK_SIZE, capacity, cell };
    // cladefs: in a span of its own, its files and directories synced on the host's disk, which a
    // fork's caller waits for: a disk that stalls a sync shows as what the fork waited for (board
    // 16616).
    let span = bucket_cell::trace::Span::start("store.make_child");
    span.set_cell(cell);
    span.run(|| {
        local_cell::create_host_owned_with_on(host.local(), path, description, &url, kind, |m| {
            prepare(m)?;
            durable_in_parent(m, path);
            Ok(())
        })?;
        local_cell::made_host_on(host.local(), path)?;
        Ok(())
    })
}

/// cladefs: has `making`, of the cell directory at `path`, make the directory's entry in its parent
/// durable with the rest of it (board 7420): a fork's, which its maker made.
fn durable_in_parent(making: &mut Making<'_, HostDir>, path: &Path) {
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new(".")).to_owned();
    making.also("the cell directory's parent", move || host_fs::File::open(&parent)?.sync_all());
}

/// Whether `a` and `b` refer to the same directory (either lexically equal or matching `(dev,
/// ino)`). Propagates non-`NotFound` metadata errors so a transient stat failure never masquerades
/// as a different directory (review 331 #1960).
fn same_dir(a: &Path, b: &Path) -> std::io::Result<bool> {
    if a == b {
        return Ok(true);
    }
    use host_fs::MetadataExt as _;
    let ma = match host_fs::metadata(a) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let mb = match host_fs::metadata(b) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

/// Maps `local_cell::TombstonedDir` I/O contention errors (`WouldBlock` / `EBUSY`) to
/// `Errno::EBUSY` while preserving other errors.
fn map_tombstone_err(err: anyhow::Error) -> Error {
    let is_busy = err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            io.kind() == std::io::ErrorKind::WouldBlock || io.raw_os_error() == Some(libc::EBUSY)
        })
    });
    if is_busy { Error::new(err.context(Errno::EBUSY)) } else { Error::new(err) }
}

/// Whether deletion should also delete the cell's bucket branch (board 15630, review 405 #2477).
#[derive(Clone, Copy)]
pub enum DeleteTarget<'a> {
    /// Local-only drop (`DropCell`): removes the local directory without deleting the bucket
    /// branch.
    LocalOnly,
    /// Full deletion (`DeleteCell`, `Storage::delete_on`): deletes the bucket branch (preferring
    /// any bucket URL recorded in `store`/`store.deleted`, else this fallback bucket) and never
    /// reports `Ok(DeleteOutcome::Deleted)` on an unmarked directory lacking metadata.
    Bucket(Option<&'a RoutedBucket>),
}

/// Outcome of [`delete_on_target`] distinguishing complete deletion from local cleanup of an
/// unmarked directory whose metadata was already gone (hotbed review 405 #2474).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// Both the bucket branch (when requested) and the local directory were deleted.
    Deleted,
    /// The local unmarked directory was removed, but neither `store` nor `store.deleted` remained
    /// to delete any bucket branch: callers should clear path-local state and return `ENOENT`.
    LocalRemovedMissingMetadata,
}

/// Finishes retiring an ephemeral fork whose `store` has been renamed to `store.deleted`:
/// 1. Syncs `dir` so the `store -> store.deleted` rename is durable before the bucket reference
///    can disappear (review 339 #2020).
/// 2. Retires the bucket reference while the journal entry is still present.
/// 3. Removes `local-checkpoint` and syncs `dir` before forgetting the journal entry so later
///    retries can distinguish completed retirement from pending retirement even without the
///    original journal (review 339 #2021).
/// 4. Unlinks the journal entry.
async fn retire_deleted_ephemeral(
    dir: &Path,
    eph: &crate::ephemeral_host::Host,
    existing: &crate::ephemeral_host::Entry,
) -> anyhow::Result<()> {
    host_fs::aio::sync_dir(dir).await?;
    eph.retire_reference(existing).await?;
    host_fs::blocking_async(|| local_cell::remove_local_checkpoint_host(dir)).await?;
    eph.forget(existing.child).await?;
    Ok(())
}

/// Returns the parent [`bucket_cell::layout::Origin`] of `path` (whose `store` is already absent /
/// renamed to `store.deleted`) if it still carries a `local-checkpoint` naming a parent, read
/// directly via `HostDir` without requiring `store` (review 339 #2021, review 341 #2029).
fn deleted_ephemeral_parent_origin(
    host: &crate::Host,
    path: &Path,
) -> anyhow::Result<Option<bucket_cell::layout::Origin>> {
    let dir = local_cell::HostDir::new_on(host.local(), path)?;
    match local_cell::LocalCheckpoint::read(&dir) {
        Ok(cp) => Ok(cp.parent().map(|parent| bucket_cell::layout::Origin {
            parent: parent.cell,
            at: parent.at,
            epoch: parent.epoch,
        })),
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
}

/// Deletes the cell directory at `path` on `host`, which nothing has open.
pub async fn delete_on(
    host_ctx: &crate::Host,
    path: &Path,
    bucket: Option<&RoutedBucket>,
    token: impl Fn() -> Result<u64, Failure>,
) -> Result<(), Error> {
    let target = match bucket {
        Some(bucket) => DeleteTarget::Bucket(Some(bucket)),
        None => DeleteTarget::LocalOnly,
    };
    match delete_on_target(host_ctx, path, target, token).await? {
        DeleteOutcome::Deleted => Ok(()),
        DeleteOutcome::LocalRemovedMissingMetadata => Err(Errno::ENOENT.into()),
    }
}

/// Deletes the cell directory at `path` on `host` with explicit bucket-delete intent
/// ([`DeleteTarget`]) and distinguishes complete deletion from local cleanup of an unmarked
/// directory lacking metadata ([`DeleteOutcome`]; board 15630, hotbed review 405 #2474, #2477).
pub async fn delete_on_target(
    host_ctx: &crate::Host,
    path: &Path,
    target: DeleteTarget<'_>,
    token: impl Fn() -> Result<u64, Failure>,
) -> Result<DeleteOutcome, Error> {
    let bucket = match target {
        DeleteTarget::LocalOnly => None,
        DeleteTarget::Bucket(bucket) => bucket,
    };
    // cladefs: an ephemeral cell's reference retired, its note forgotten (doc-25, TASK-698.3);
    // standalone (parentless) ephemeral cells hold no bucket reference or journal entry.
    // If a promotion was prepared and aborted earlier (`PROMOTE_PREPARED_MARKER` /
    // `PROMOTING_MARKER`), end any unpromoted bucket `Head` (`end == 0`) first so `cladefs-gc`
    // reclaims its pre-copied segments and clone reference (board 14975).
    if host_fs::blocking_async(|| is_ephemeral(path)).await? {
        delete_with_on(host_ctx, path, async |dir, cell| {
            let not_found = |err: &anyhow::Error| {
                err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                })
            };
            let unmade =
                host_fs::blocking_async(|| local_cell::unmade_host_on(host_ctx.local(), dir))
                    .await
                    .map_err(anyhow::Error::from)?;
            // 1. Check journal ownership FIRST — before any bucket writes (`delete_unpromoted`)
            //    and even when an `unmade` fork is missing `local-checkpoint` (board 15089,
            //    review 323 #1893, review 331 #1959-#1961):
            //    - Migrating at `dir`: refuse with `EBUSY`.
            //    - Owned at `dir`: retire it below after `delete_unpromoted`.
            //    - Owned/migrating at another path: refuse with `EBUSY` (or remove only the local
            //      `unmade` dir without touching the bucket or journal).
            //    - Absent (`None`): standalone cell, or retry after `delete::cell` whose reference
            //      was already retired; remove only the local directory without touching journal
            //      or bucket for a forked cell.
            let (journal_err, owned_entry) = match crate::ephemeral_host::host_on(host_ctx) {
                Ok(eph) => {
                    let existing =
                        eph.entry(cell).await.map_err(|err| Failure::msg(format!("{err:#}")))?;
                    match existing {
                        Some(existing)
                            if host_fs::blocking_async(|| same_dir(&existing.path, dir))
                                .await
                                .map_err(anyhow::Error::from)? =>
                        {
                            if existing.migrating.is_some() {
                                return Err(Failure::Local(Arc::new(
                                    anyhow::Error::new(Errno::EBUSY).context(format!(
                                        "ephemeral cell {cell} at {} is migrating",
                                        dir.display()
                                    )),
                                )));
                            }
                            (None, Some((eph, existing)))
                        }
                        Some(_) if unmade => return Ok(()),
                        Some(existing) => {
                            return Err(Failure::Local(Arc::new(
                                anyhow::Error::new(Errno::EBUSY).context(format!(
                                    "ephemeral cell {cell} is owned at {}, not {}",
                                    existing.path.display(),
                                    dir.display()
                                )),
                            )));
                        }
                        None => (None, None),
                    }
                }
                Err(errno) => (Some(errno), None),
            };
            let checkpoint = match host_fs::blocking_async(|| {
                local_cell::host_local_checkpoint_on(host_ctx.local(), dir)
            })
            .await
            {
                Ok(Some(checkpoint)) => Some(checkpoint),
                Ok(None) if unmade => None,
                Err(err) if unmade && not_found(&err) => None,
                Ok(None) => {
                    return Err(Failure::msg(format!("{} has no checkpoint", dir.display())));
                }
                Err(err) => return Err(err.into()),
            };
            let standalone = checkpoint.as_ref().is_some_and(|c| c.parent().is_none());
            // An intact (`!unmade`) forked ephemeral cell without a matching owned journal entry
            // (fresh journal or `CLADEFSD_EPHEMERAL` unset) must not be deleted: interrupted
            // deletions commit `store -> store.deleted` before retiring the journal entry and
            // resume through the `store.deleted` branch below (review 337 #2006/#2007).
            if owned_entry.is_none() && !standalone && !unmade {
                if let Some(errno) = journal_err {
                    return Err(Failure::Local(Arc::new(
                        anyhow::Error::new(Errno::EBUSY).context(format!(
                            "deleting ephemeral cell {cell}: no CLADEFSD_EPHEMERAL: {errno}"
                        )),
                    )));
                }
                return Err(Failure::Local(Arc::new(anyhow::Error::new(Errno::EBUSY).context(
                    format!(
                        "ephemeral fork {cell} at {} has no owning journal entry",
                        dir.display()
                    ),
                ))));
            }
            // 2. Clean up any unpromoted staged bucket head (ONLY for cells owned here: owned
            //    journal entry or standalone cell, review 331 #1959) and refuse deleting if
            //    already promoted (`end > 0`, board 15065).
            let (has_prepared, has_promoting) =
                host_fs::blocking_async(|| -> anyhow::Result<(bool, bool)> {
                    Ok((
                        host_fs::exists(dir.join(local_cell::PROMOTE_PREPARED_MARKER))?,
                        host_fs::exists(dir.join(local_cell::PROMOTING_MARKER))?,
                    ))
                })
                .await?;
            if (owned_entry.is_some() || standalone)
                && (has_prepared || has_promoting)
                && let Some(checkpoint) = checkpoint.as_ref()
            {
                let promote_keys = upload::ephemeral_promote_keys(checkpoint)?;
                let opened_bucket = match bucket {
                    Some(_) => None,
                    None => match host_fs::blocking_async(|| local_cell::host_bucket(dir)).await? {
                        Some(url) => Some(
                            bucket_loaded_on(host_ctx, &url)
                                .await
                                .with_context(|| format!("opening bucket {url}"))?,
                        ),
                        None => None,
                    },
                };
                let target_bucket = bucket.or(opened_bucket.as_deref());
                match target_bucket {
                    Some(target_bucket) => {
                        let holder = bucket_cell::Bucket::random_u64(target_bucket);
                        let ended = bucket_cell::lifecycle::delete_unpromoted(
                            target_bucket,
                            cell,
                            promote_keys.owner,
                            holder,
                        )
                        .await?;
                        if !ended && bucket_cell::head::live(target_bucket, cell).await?.is_some() {
                            // A live bucket head remains (`end > 0` — already promoted, or owned
                            // by another live head). Refuse deleting the ephemeral directory
                            // mid-flip so the promoted bucket cell is never orphaned or lost;
                            // retrying `PromoteEphemeralCell` finishes the local flip cleanly
                            // (board 15065).
                            return Err(Failure::Local(Arc::new(
                                anyhow::Error::new(Errno::EBUSY).context(format!(
                                    "cell {cell} at {} already has a live promoted bucket head",
                                    dir.display()
                                )),
                            )));
                        }
                    }
                    None if has_promoting => {
                        return Err(Failure::Local(Arc::new(
                            anyhow::Error::new(Errno::EBUSY).context(format!(
                                "cell {cell} at {} has PROMOTING_MARKER and no bucket to verify",
                                dir.display()
                            )),
                        )));
                    }
                    None => {}
                }
            }
            // 3. Durably commit `store -> store.deleted` BEFORE retiring the parent reference,
            //    then unlink `local-checkpoint` before forgetting the journal entry so a failure
            //    or crash never leaves a fork openable without its parent reference or confuses
            //    pending retirement with finished retirement (review 337 #2006/#2007, review 339
            //    #2020/#2021).
            if let Some((eph, existing)) = owned_entry {
                host_fs::blocking_async(|| local_cell::commit_delete_host(dir))
                    .await
                    .map_err(anyhow::Error::from)?;
                retire_deleted_ephemeral(dir, &eph, &existing)
                    .await
                    .map_err(|err| Failure::msg(format!("{err:#}")))?;
            }
            Ok(())
        })
        .await?;
        return Ok(DeleteOutcome::Deleted);
    }
    // Retry of an ephemeral deletion whose `store` was already renamed to `store.deleted` before
    // retirement or `remove_cell_dir_on` finished: complete any pending journal/reference
    // retirement for this directory before finishing directory removal, refusing to delete if
    // `local-checkpoint` still names a parent and no matching owning journal entry is available
    // (review 337 #2006/#2007, review 339 #2020/#2021).
    let described = host_fs::blocking_async(|| host_fs::exists(path.join(local_cell::DESCRIPTION)))
        .await
        .map_err(Error::new)?;
    if !described
        && let Some((cell, bucket_url)) =
            host_fs::blocking_async(|| local_cell::host_deleted_ephemeral_cell(path))
                .await
                .map_err(Error::new)?
    {
        let mut owned_incarnation = None;
        let mut retired_from_journal = false;
        if let Ok(eph) = crate::ephemeral_host::host_on(host_ctx) {
            owned_incarnation = Some(eph.incarnation());
            let existing = eph.entry(cell).await.map_err(Error::new)?;
            if let Some(existing) = existing
                && host_fs::blocking_async(|| same_dir(&existing.path, path))
                    .await
                    .map_err(Error::new)?
            {
                if existing.migrating.is_some() {
                    return Err(Errno::EBUSY.into());
                }
                retire_deleted_ephemeral(path, &eph, &existing).await.map_err(Error::new)?;
                retired_from_journal = true;
            }
        }
        // If no matching owning journal entry retired this directory, check whether
        // `local-checkpoint` still names a parent. If so, query the bucket:
        // - If any ephemeral GC reference for `(origin, cell)` still exists in the bucket,
        //   retirement is genuinely pending on another/original journal -> refuse with `EBUSY`
        //   (review 339 #2021).
        // - If no ephemeral GC reference exists in the bucket (e.g. upgraded after an older
        //   daemon retired the journal entry and renamed `store -> store.deleted` before
        //   removing `local-checkpoint`), clean up any residual index entry for this incarnation
        //   and allow directory removal to complete (review 341 #2029).
        if !retired_from_journal
            && let Some(origin) =
                host_fs::blocking_async(|| deleted_ephemeral_parent_origin(host_ctx, path))
                    .await
                    .map_err(Error::new)?
        {
            // Always prefer the bucket URL recorded in `store.deleted` over any caller-supplied
            // fallback bucket (e.g. `DeleteCell`'s default bucket after `store` was renamed away)
            // so we never check the wrong bucket for an active reference (review 342 #2048).
            let opened_bucket = match bucket_url {
                Some(url) => Some(
                    bucket_loaded_on(host_ctx, &url)
                        .await
                        .with_context(|| format!("opening bucket {url}"))
                        .map_err(Error::new)?,
                ),
                None => None,
            };
            let Some(target_bucket) = opened_bucket.as_deref().or(bucket) else {
                return Err(Error::new(anyhow::Error::new(Errno::EBUSY).context(format!(
                    "ephemeral fork {cell} at {} has pending checkpoint and no bucket URL",
                    path.display()
                ))));
            };
            let has_ref =
                bucket_cell::lifecycle::has_ephemeral_reference(target_bucket, origin, cell)
                    .await
                    .map_err(|err| Error::new(bucket_cell::Error::from(err)))?;
            if has_ref {
                return Err(Error::new(anyhow::Error::new(Errno::EBUSY).context(format!(
                    "ephemeral fork {cell} at {} still has an active bucket reference",
                    path.display()
                ))));
            }
            if let Some(incarnation) = owned_incarnation {
                bucket_cell::lifecycle::unrefer_ephemeral(target_bucket, origin, incarnation, cell)
                    .await
                    .map_err(|err| Error::new(bucket_cell::Error::from(err)))?;
            }
        }
        delete_with_known_on(host_ctx, path, Some(cell), async |_, _| Ok(())).await?;
        return Ok(DeleteOutcome::Deleted);
    }
    // Board 15630: when `DeleteCell`, `DropCell`, or `Storage::delete_on` resumes an interrupted
    // deletion whose `store` is already absent (renamed to `store.deleted` or unlinked), hold an
    // exclusively locked, descriptor-bound `TombstonedDir` (`flock` + in-process claim +
    // `openat`/`unlinkat` + parent-locked `rmdir`) across bucket I/O and local removal for BOTH
    // `DeleteTarget::Bucket` and `DeleteTarget::LocalOnly` so no concurrent retry can bypass the
    // lock or damage a replacement cell directory (hotbed review 404 #2462, review 405 #2472–#2477,
    // review 406 #2478–#2483).
    if !described {
        return delete_tombstoned_on(host_ctx, path, target, &token).await;
    }
    // Live non-ephemeral cell: delete through `delete_live_with_on`, which reads `LiveCellMeta`
    // (`cell`, `version`, `bucket`, `token`) coherently from the single claimed directory fd
    // rather than re-reading by pathname (hotbed review 406 #2480, review 407 #2488). If `store`
    // vanished before claim (`Ok(false)`), fall through to `delete_tombstoned_on` rather than
    // skipping bucket deletion on a tombstoned directory.
    let deleted_live = delete_live_with_on(host_ctx, path, async |dir, meta| match target {
        DeleteTarget::LocalOnly => Ok(()),
        DeleteTarget::Bucket(fallback_bucket) => {
            if meta.version.is_some() {
                return Ok(());
            }
            let opened_bucket = match meta.bucket {
                Some(url) => Some(
                    bucket_loaded_on(host_ctx, &url)
                        .await
                        .with_context(|| format!("opening bucket {url}"))?,
                ),
                None => None,
            };
            let Some(target_bucket) = opened_bucket.as_deref().or(fallback_bucket) else {
                return Err(Failure::Local(Arc::new(anyhow::Error::new(Errno::EIO).context(
                    format!(
                        "bucket-backed cell {} at {} has no bucket URL",
                        meta.cell,
                        dir.display()
                    ),
                ))));
            };
            let token = meta.token.map_or_else(&token, Ok)?;
            local_cell::upload::delete_cell(target_bucket, meta.cell, token).await
        }
    })
    .await?;
    if !deleted_live {
        return delete_tombstoned_on(host_ctx, path, target, &token).await;
    }
    Ok(DeleteOutcome::Deleted)
}

async fn delete_tombstoned_on(
    host_ctx: &crate::Host,
    path: &Path,
    target: DeleteTarget<'_>,
    token: &impl Fn() -> Result<u64, Failure>,
) -> Result<DeleteOutcome, Error> {
    let Some(tombstoned) =
        host_fs::blocking_async(|| local_cell::TombstonedDir::lock_on(host_ctx.local(), path))
            .await
            .map_err(map_tombstone_err)?
    else {
        return Err(Errno::ENOENT.into());
    };
    let kind =
        host_fs::blocking_async(|| tombstoned.deleted_kind()).await.map_err(map_tombstone_err)?;
    match kind {
        local_cell::DeletedKind::Ephemeral(_, _) => {
            // An ephemeral tombstone appeared after our initial check; refuse `EBUSY` so the
            // caller retries through the ephemeral retirement path.
            Err(Errno::EBUSY.into())
        }
        local_cell::DeletedKind::Bucket { cell, token: placed, version, bucket: bucket_url } => {
            // Read and validate any `delete.bucket` intent directly through the locked
            // `TombstonedDir` descriptor so local-only removal cannot erase an uncompleted bucket
            // deletion intent and bucket deletion honors its persisted target bucket & token
            // (review 866 findings 5093, 5094).
            let intent = host_fs::blocking_async(|| tombstoned.delete_bucket_intent())
                .await
                .map_err(map_tombstone_err)?;
            if let Some(ref intent) = intent {
                let valid = version.is_none()
                    && intent.cell == cell
                    && placed.is_none_or(|t| intent.token == t)
                    && bucket_url.as_deref().is_none_or(|b| intent.bucket.as_deref() == Some(b));
                if !valid {
                    return Err(Error::new(anyhow::Error::new(Errno::EIO).context(format!(
                        "mismatched delete.bucket intent in {} for tombstoned cell {cell}",
                        path.display()
                    ))));
                }
                if matches!(target, DeleteTarget::LocalOnly) {
                    return Err(Errno::EBUSY.into());
                }
            }
            if let DeleteTarget::Bucket(fallback_bucket) = target
                && version.is_none()
            {
                let effective_url = bucket_url
                    .as_deref()
                    .or_else(|| intent.as_ref().and_then(|i| i.bucket.as_deref()));
                let opened_bucket = match effective_url {
                    Some(url) => Some(
                        bucket_loaded_on(host_ctx, url)
                            .await
                            .with_context(|| format!("opening bucket {url}"))
                            .map_err(Error::new)?,
                    ),
                    None => None,
                };
                let Some(target_bucket) = opened_bucket.as_deref().or(fallback_bucket) else {
                    return Err(Error::new(anyhow::Error::new(Errno::EIO).context(format!(
                        "tombstoned bucket cell {cell} at {} has no bucket URL",
                        path.display()
                    ))));
                };
                let token = placed
                    .or_else(|| intent.as_ref().map(|i| i.token))
                    .map_or_else(token, Ok)
                    .map_err(Error::from)?;
                local_cell::upload::delete_cell(target_bucket, cell, token).await.map_err(
                    |failure| match crate::bucket::errno(&failure) {
                        Some(errno) => Error::new(anyhow::Error::from(failure).context(errno)),
                        None => Error::from(failure),
                    },
                )?;
            }
            let removed = host_fs::blocking_async(move || {
                tombstoned.remove(host_ctx.local(), local_cell::ExpectedTombstone::BucketCell(cell))
            })
            .await;
            if removed.is_ok()
                || removed.as_ref().is_err_and(local_cell::local_removed_despite_error)
            {
                // cladefs: clear version bookkeeping even when parent sync fails after `rmdir`
                // (hotbed review 405 #2473, review 406 #2483).
                host_ctx.host_cells().versions_made.lock().unwrap().retain(|_, of| of != path);
                // Reclaim what is free now. No caller needs the reclaimed count.
                let _ = host_ctx.cache().evict_owned_cell(cell, None);
            }
            removed.map_err(map_tombstone_err)?;
            Ok(DeleteOutcome::Deleted)
        }
        local_cell::DeletedKind::None => {
            let unmade = host_fs::blocking_async(|| tombstoned.unmade_marked(host_ctx.local()))
                .await
                .map_err(Error::new)?;
            let removed = host_fs::blocking_async(move || {
                tombstoned.remove(host_ctx.local(), local_cell::ExpectedTombstone::NoneOnly)
            })
            .await;
            if removed.is_ok()
                || removed.as_ref().is_err_and(local_cell::local_removed_despite_error)
            {
                host_ctx.host_cells().versions_made.lock().unwrap().retain(|_, of| of != path);
            }
            removed.map_err(map_tombstone_err)?;
            Ok(if matches!(target, DeleteTarget::LocalOnly) || unmade {
                DeleteOutcome::Deleted
            } else {
                DeleteOutcome::LocalRemovedMissingMetadata
            })
        }
    }
}

/// Clears path-local version bookkeeping and owned cache entries after removing a tombstoned cell
/// directory directly through `local_cell::TombstonedDir` (board 16430, review 859 finding 5025).
pub fn forget_removed_cell_on(host: &crate::Host, path: &Path, cell: CellId) {
    host.host_cells().versions_made.lock().unwrap().retain(|_, of| of != path);
    // Best-effort cache eviction after directory removal; cache cleanup errors are non-fatal.
    let _ = host.cache().evict_owned_cell(cell, None);
}

fn map_delete_host_err(err: anyhow::Error) -> Error {
    // Its errno, if deleting the cell elsewhere failed with one: `ESTALE` for a cell a later
    // placement holds, or `EBUSY` for a cell whose bucket head is already promoted (board 15065),
    // or `TombstonedDir` contention (`WouldBlock` / `EBUSY`).
    let failure = err.chain().find_map(|cause| cause.downcast_ref::<Failure>());
    let errno = failure.and_then(|failure| {
        crate::bucket::errno(failure).or_else(|| match failure {
            Failure::Local(inner) => {
                inner.chain().find_map(|cause| cause.downcast_ref::<Errno>()).copied()
            }
            _ => None,
        })
    });
    match errno {
        Some(errno) => Error::new(err.context(errno)),
        None => map_tombstone_err(err),
    }
}

async fn delete_live_with_on(
    host: &crate::Host,
    path: &Path,
    elsewhere: impl AsyncFnOnce(&Path, local_cell::LiveCellMeta) -> Result<(), Failure>,
) -> Result<bool, Error> {
    if !host_fs::blocking_async(|| host_fs::exists(path)).await.map_err(Error::new)? {
        return Err(Errno::ENOENT.into());
    }
    let cell_id = std::sync::Mutex::new(None);
    let deleting = async |meta: local_cell::LiveCellMeta| -> anyhow::Result<()> {
        *cell_id.lock().unwrap() = Some(meta.cell);
        failpoint!("delete::elsewhere");
        Ok(elsewhere(path, meta).await?)
    };
    let deleted = local_cell::delete_live_host_on(host.local(), path, deleting).await;
    if matches!(deleted, Ok(true))
        || deleted.as_ref().is_err_and(local_cell::local_removed_despite_error)
    {
        host.host_cells().versions_made.lock().unwrap().retain(|_, of| of != path);
        if let Some(cell) = *cell_id.lock().unwrap() {
            // Reclaim what is free now. No caller needs the reclaimed count.
            let _ = host.cache().evict_owned_cell(cell, None);
        }
    }
    deleted.map_err(map_delete_host_err)
}

#[cfg(all(test, not(madsim)))]
pub async fn delete(
    path: &Path,
    bucket: Option<&RoutedBucket>,
    token: impl Fn() -> Result<u64, Failure>,
) -> Result<(), Error> {
    delete_on(crate::Host::process(), path, bucket, token).await
}

/// Deletes the cell directory at `path` on `host`, `elsewhere` deleting its cell where else it is
/// kept.
pub async fn delete_with_on(
    host: &crate::Host,
    path: &Path,
    elsewhere: impl AsyncFnOnce(&Path, CellId) -> Result<(), Failure>,
) -> Result<(), Error> {
    delete_with_known_on(host, path, None, elsewhere).await
}

/// Like [`delete_with_on`], carrying an optional `known_cell` ID (e.g. from an ephemeral
/// tombstone) so sole-owned extents are evicted from `ExtentCache` even when resuming a deletion
/// whose `store` description was already renamed away before `delete_host_on` runs (board 15816,
/// review 461 #2944).
async fn delete_with_known_on(
    host: &crate::Host,
    path: &Path,
    known_cell: Option<CellId>,
    elsewhere: impl AsyncFnOnce(&Path, CellId) -> Result<(), Failure>,
) -> Result<(), Error> {
    if !host_fs::blocking_async(|| host_fs::exists(path)).await.map_err(Error::new)? {
        return Err(Errno::ENOENT.into());
    }
    let cell_id = std::sync::Mutex::new(None);
    let deleting = async |cell| -> anyhow::Result<()> {
        *cell_id.lock().unwrap() = Some(cell);
        failpoint!("delete::elsewhere");
        Ok(elsewhere(path, cell).await?)
    };
    let deleted = local_cell::delete_host_on(host.local(), path, deleting).await;
    if deleted.is_ok() || deleted.as_ref().is_err_and(local_cell::local_removed_despite_error) {
        // cladefs: what it made versions of is gone (TASK-610), even if syncing the parent
        // directory failed after `rmdir` (hotbed review 406 #2483).
        host.host_cells().versions_made.lock().unwrap().retain(|_, of| of != path);
        if let Some(cell) = (*cell_id.lock().unwrap()).or(known_cell) {
            // Reclaim what is free now. No caller needs the reclaimed count.
            let _ = host.cache().evict_owned_cell(cell, None);
        }
    }
    deleted.map_err(map_delete_host_err)
}
