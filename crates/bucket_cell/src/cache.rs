// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A host's copies of objects of its bucket (doc-7, Reading: the NVMe cache; doc-14): of the
//! parts it fetched, and of whole objects it wrote, adopted once the bucket has them
//! ([`Cache::adopt`]). Each object's is a sparse file of its size, at its key, holding its tail,
//! which says where its parts are stored, and those of its parts kept, as stored, compressed or
//! not, at their offsets, the rest holes. Those read least recently are evicted, by punching holes,
//! an object's tail with its last part, so that they take no more than its limit: its budget, if it
//! has one, and what the disk governor leaves it of its filesystem ([`Cache::set_limit`], backlog
//! doc-22), which it gives back as the cells, or the host, need it. They are copies of what is in
//! the bucket, so none is data the bucket lacks. What it keeps, it counts on its filesystem's disk
//! ([`HostDisk::cache`]), its fills in flight too.
//!
//! The files are all the cache keeps: one opened finds what an earlier one kept in them
//! ([`Cache::open`]), so that a host's restart refetches nothing it had. Its index is rebuilt from
//! their tails alone, each checked against its CRCs, a file whose tail fails going whole; an
//! object's parts kept are those its file holds data for, not holes, none of them read: a restart
//! with hundreds of GiB cached reads their tails, not the parts behind them (board 14702). Some it
//! counts so are no parts: one a crash tore, one shorter than a block, whose punch freed nothing,
//! and, on APFS, which fills with zeros the holes near what is written, those never written. And
//! what it gives, it checks: a tail against its CRCs, a part against the one its tail gives,
//! dropping what fails. So whatever a crash left of a write, torn or lost, and whatever an
//! eviction left of a part, reads as not kept, never as other bytes, and is fetched again by its
//! reader. One cache at a time has a directory.

use crate::host_disk::HostDisk;
use crate::object;
use extent_frame::{Frame, Parts, TRAILER};
use host_fs::aio::{self, File};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};

/// The number an object's tail is kept by, among its parts, which count from 0: its footer, table
/// and trailer, after its parts, which a fetcher of another of the host's cells reads here rather
/// than from the bucket (TASK-92.22), and without which none of its parts can be read.
const TAIL: u64 = u64::MAX;

mod files;
mod health;
mod index;
mod shard;

use files::*;
pub use health::*;
use index::*;
use shard::*;

/// Number of per-key lock stripes coordinating `Cache::adopt` and `Cache::settle_superseding`
/// across the full mark/drop/unmark lifecycle (review 354 #2082).
const MARKER_LOCK_STRIPES: usize = 64;

fn new_marker_locks() -> Box<[AsyncMutex<()>; MARKER_LOCK_STRIPES]> {
    Box::new(std::array::from_fn(|_| AsyncMutex::new(())))
}

/// The cache's lock is held only to change what it keeps, not across its files' I/O: a part's
/// write, or its eviction, is done outside it, the part busy meanwhile, and an object's file
/// removed, or replaced by one adopted, so too, the object's key removing; neither is kept or read
/// until done (TASK-92.21).
///
/// Supports JBOD across one or more independent [`Shard`]s (each on its own directory /
/// [`HostDisk`]): bucket fetches distribute across healthy shards by capacity-weighted rendezvous
/// hashing, while adoptions (`adopt`) route directly to the shard on the source file's filesystem
/// so `rename(2)` never crosses filesystems (`EXDEV`), and lookups check shard indices in memory.
#[derive(Debug)]
pub struct Cache {
    shards: Vec<Shard>,
    /// Total budget across all shards (`u64::MAX` when governed by disk headroom alone).
    total_budget: u64,
    /// When `true`, this cache was explicitly configured on separate mount(s) (e.g., local NVMe
    /// `part_cache_dirs` separate from durable EBS/PVC `cells/`): cell directories on other
    /// filesystems are allowed and seed the cache from upload buffers instead of `rename(2)`
    /// (board 17308).
    cross_device: bool,
    /// Striped per-key locks held across `Cache::adopt`'s mark/rename/drop/settle sequence and
    /// `Cache::settle_superseding`'s check/unmark sequence so concurrent settlement cannot unlink
    /// a fresh adoption's marker before superseded peer copies are dropped (review 354 #2082).
    /// Lock order: `marker_locks[stripe]` -> `Shard::kept` -> `Shard::pending_forgets`.
    marker_locks: Box<[AsyncMutex<()>; MARKER_LOCK_STRIPES]>,
    /// cladefs: what it kept as it opened ([`Cache::opened_holdings`]).
    #[cfg(madsim)]
    opened: Holdings,
}

/// Deferred and in-flight unlinks for a [`Shard`].
#[derive(Debug, Default)]
struct PendingForgets {
    /// Keys waiting for [`Shard::drain_superseded`] to unlink.
    queued: HashSet<String>,
    /// Keys currently being unlinked in [`Shard::drain_superseded`] (ref-counted for concurrent
    /// drains), kept visible to [`Shard::pending`] until durable unlink completes so concurrent
    /// recovery cannot clear a peer's superseding marker early (review 353 #2078).
    in_flight: HashMap<String, usize>,
    /// Subset of pending keys specifically superseded by a peer shard's newer [`Cache::adopt`]
    /// (as opposed to local eviction/CRC-forget `EIO` retries or local invalidation), so recovery
    /// knows this shard's own marker is obsolete without letting a local `Shard::evict` failure
    /// erase an authoritative marker (review 357 #2107).
    superseded_by_peer: HashSet<String>,
}

impl PendingForgets {
    fn insert(&mut self, key: String, superseded_by_peer: bool) {
        if superseded_by_peer {
            self.superseded_by_peer.insert(key.clone());
        }
        self.queued.insert(key);
    }

    fn contains(&self, key: &str) -> bool {
        self.queued.contains(key) || self.in_flight.contains_key(key)
    }

    fn is_superseded_by_peer(&self, key: &str) -> bool {
        self.superseded_by_peer.contains(key)
    }

    #[cfg(madsim)]
    fn is_empty(&self) -> bool {
        self.queued.is_empty() && self.in_flight.is_empty()
    }
}

fn decrement_refcount(map: &mut HashMap<String, usize>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        if *count <= 1 {
            map.remove(key);
        } else {
            *count -= 1;
        }
    }
}

/// Computes a weighted rendezvous score in `(0, +inf)` for `(disk_id, key)` with `weight >= 1`.
/// Using `-weight / ln(u)` for uniform `u in (0, 1)` picks shard `k` with exact probability
/// `weight_k / sum(weight)` and moves the minimal fraction of keys when shards are added/removed.
fn weighted_score(disk_id: u64, weight: u64, key: &str) -> f64 {
    let mut hasher = Sha256::new();
    hasher.update(disk_id.to_le_bytes());
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let h = u64::from_le_bytes(digest[..8].try_into().expect("sha256 has 32 bytes"));
    let u = ((h >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    -(weight.max(1) as f64) / u.ln()
}

/// Apportions `total` proportionally to `weights`, assigning any remainder to the largest shards
/// so the sum equals `total` (unless `total == u64::MAX`, in which case every shard gets
/// `u64::MAX`).
fn apportion(total: u64, weights: &[u64]) -> Vec<u64> {
    let n = weights.len();
    if n == 0 {
        return Vec::new();
    }
    if total == u64::MAX {
        return vec![u64::MAX; n];
    }
    let sum: u128 = weights.iter().map(|&w| u128::from(w.max(1))).sum();
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|&w| ((u128::from(total) * u128::from(w.max(1))) / sum) as u64)
        .collect();
    let mut rem = total.saturating_sub(shares.iter().copied().sum::<u64>());
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(weights[i]));
    for i in order {
        if rem == 0 {
            break;
        }
        shares[i] = shares[i].saturating_add(1);
        rem -= 1;
    }
    shares
}

impl Cache {
    /// The cache in `dir` on the process's default host outside `madsim` ([`Cache::open_on`]).
    #[cfg(not(madsim))]
    pub async fn open(dir: &Path, budget: u64) -> io::Result<Self> {
        Self::open_on(crate::Host::process(), dir, budget).await
    }

    /// The cache in `dir` on `host`, keeping at most `budget` bytes of objects (`u64::MAX`, none),
    /// and what the disk governor leaves it, once it says ([`Cache::set_limit`]): what an earlier
    /// one kept, read from its files, those that fail their checks removed, then evicted, those
    /// read least recently first, as far as `budget` needs; and its directory of cells at versions
    /// emptied (legacy cleanup). Fails while another cache has the directory.
    pub async fn open_on(host: &crate::Host, dir: &Path, budget: u64) -> io::Result<Self> {
        Self::open_all_on(host, &[dir.to_owned()], budget).await
    }

    /// Opens a JBOD part cache across one or more directories `dirs` on `host`, keeping at most
    /// `budget` bytes of objects across all shards combined (`u64::MAX` for unlimited, governed
    /// per-filesystem by the disk governor). When `budget` is finite, it is apportioned across
    /// shards proportionally to each shard's filesystem size. Refuses an empty list or duplicate
    /// directories. When multiple directories are configured and a subset fail with a disk I/O
    /// error at startup, the failing shards start `Offline` so the host still boots in degraded
    /// JBOD mode and re-initializes them when probes succeed (board 15027); a single-directory
    /// cache or a JBOD cache where every directory fails still returns the error.
    pub async fn open_all_on(
        host: &crate::Host,
        dirs: &[PathBuf],
        budget: u64,
    ) -> io::Result<Self> {
        Self::open_all_on_mode(host, dirs, budget, false).await
    }

    /// Like [`Cache::open_all_on`], explicitly marking the cache as living on separate mount(s)
    /// from durable `cells/` directories (e.g., local ephemeral NVMe `[disk].part_cache_dirs`
    /// paired with durable EBS/PVC `[[disks]]`; board 17308).
    pub async fn open_all_on_cross_device(
        host: &crate::Host,
        dirs: &[PathBuf],
        budget: u64,
    ) -> io::Result<Self> {
        Self::open_all_on_mode(host, dirs, budget, true).await
    }

    async fn open_all_on_mode(
        host: &crate::Host,
        dirs: &[PathBuf],
        budget: u64,
        cross_device: bool,
    ) -> io::Result<Self> {
        if dirs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "part cache requires at least one directory",
            ));
        }
        let mut seen_raw = HashSet::new();
        let mut seen_dirs = HashSet::new();
        let mut seen_devs = HashSet::new();
        let mut shards = Vec::with_capacity(dirs.len());
        let mut first_io_err: Option<io::Error> = None;
        for dir in dirs {
            if !seen_raw.insert(dir.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{}: duplicate part cache directory", dir.display()),
                ));
            }
            let opened = async {
                aio::create_dir_all(dir).await?;
                let canonical = aio::canonicalize(dir).await?;
                if !seen_dirs.insert(canonical.clone()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{}: duplicate part cache directory", dir.display()),
                    ));
                }
                let shard = Shard::open_on(host, dir, u64::MAX).await?;
                Ok((canonical, shard))
            }
            .await;
            match opened {
                Ok((_, shard)) => {
                    if let Some(dev) = shard.files.disk().dev()
                        && !seen_devs.insert(dev)
                    {
                        log::warn!(
                            "cladefs: part cache directory {} shares filesystem {dev:#x} with another shard",
                            dir.display()
                        );
                    }
                    shards.push(shard);
                }
                Err(err) if dirs.len() > 1 && is_disk_io_error(&err) => {
                    log::error!(
                        "cladefs: part cache shard {} offline at startup ({err}); continuing in degraded JBOD mode",
                        dir.display()
                    );
                    first_io_err.get_or_insert(err);
                    shards.push(Shard::open_offline(host.disks.clone(), dir, u64::MAX));
                }
                Err(err) => return Err(err),
            }
        }
        let healthy: Vec<u64> = shards
            .iter()
            .filter(|s| s.is_initialized())
            .map(|s| s.disk_size.load(Ordering::Relaxed))
            .collect();
        if healthy.is_empty() {
            return Err(first_io_err
                .unwrap_or_else(|| io::Error::other("all part cache shards failed to open")));
        }
        // Apportion budgets giving offline shards the average healthy disk size so healthy shards
        // stay within their normal share and offline shards inherit the expected budget on return.
        let avg_healthy = (healthy.iter().map(|&w| u128::from(w.max(1))).sum::<u128>()
            / healthy.len() as u128)
            .max(1) as u64;
        let weights: Vec<u64> =
            shards
                .iter()
                .map(|s| {
                    if s.is_initialized() {
                        s.disk_size.load(Ordering::Relaxed)
                    } else {
                        avg_healthy
                    }
                })
                .collect();
        let budgets = apportion(budget, &weights);
        let cache = Self {
            shards,
            total_budget: budget,
            cross_device,
            marker_locks: new_marker_locks(),
            #[cfg(madsim)]
            opened: Holdings::default(),
        };
        cache.drop_superseded_found().await?;
        // If any shard booted offline, its `superseding/` directory could not be scanned at
        // startup; drop pre-boot cached objects on the online shards rather than risk serving
        // stale entries superseded while the offline shard was last healthy (review 352 #2071).
        if cache.shards.iter().any(|s| !s.is_initialized()) {
            for shard in cache.shards.iter().filter(|s| s.is_initialized()) {
                shard.invalidate_all().await;
            }
        }
        for (shard, &shard_budget) in cache.shards.iter().zip(&budgets) {
            shard.budget.store(shard_budget, Ordering::Relaxed);
        }
        // Snapshot what the cache found on disk after dropping corrupt/superseded entries and
        // before `set_budget` runs: `Files::found` (`SEEK_DATA`) counts unwritten/punched parts
        // that share a 4 KiB block with a kept tail, which can push the walked total past a tight
        // budget and make `set_budget` evict unrelated older parts (boards 19242, 19248).
        #[cfg(madsim)]
        let opened = cache.holdings();
        for (shard, shard_budget) in cache.shards.iter().zip(budgets) {
            if shard.is_initialized() {
                shard.set_budget(shard_budget).await?;
            }
        }
        #[cfg(madsim)]
        let cache = Self { opened, ..cache };
        Ok(cache)
    }

    /// Drops the copies that adoptions superseded, as their shards' markers say, which an earlier
    /// cache put off or failed to remove: its restart finds their files, indexed anew, beside the
    /// adopted objects (board 14755).
    async fn drop_superseded_found(&self) -> io::Result<()> {
        self.drop_superseded_found_including(None).await.map(|_| ())
    }

    /// Reconciles superseding markers across initialized non-offline shards (plus an optional
    /// newly initialized shard `include_offline` that is still held `Offline` until reconciliation
    /// completes; board 15150). Queues superseded keys onto uninitialized shards via `may_hold`,
    /// and returns every marker key processed so callers can settle markers once `include_offline`
    /// transitions out of `Offline` (review 352 #2073).
    async fn drop_superseded_found_including(
        &self,
        include_offline: Option<usize>,
    ) -> io::Result<Vec<String>> {
        self.drop_superseded_found_including_with_hook(include_offline, |_| {}).await
    }

    async fn drop_superseded_found_including_with_hook(
        &self,
        include_offline: Option<usize>,
        mut after_list: impl FnMut(usize),
    ) -> io::Result<Vec<String>> {
        let mut first_err: Option<io::Error> = None;
        let mut processed = Vec::new();
        for (at, shard) in self.shards.iter().enumerate() {
            if !shard.is_initialized() || (shard.health.is_offline() && include_offline != Some(at))
            {
                continue;
            }
            let keys = match shard.superseding().await {
                Ok(keys) => keys,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    continue;
                }
            };
            after_list(at);
            for key in keys {
                let _marker_guard = self.marker_lock(&key).lock().await;
                // Re-check under `marker_lock` that `shard` still carries this marker on disk and
                // was not superseded by a peer's newer adoption; surface metadata errors so
                // recovery retries rather than acting on an unverified marker (review 355 #2090,
                // review 356 #2100, #2101, review 357 #2107).
                match shard.has_superseding_marker(&key).await {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                }
                // Only treat `shard`'s marker as obsolete when a peer's newer `Cache::adopt`
                // specifically superseded `shard` (`is_superseded_by_peer`), NEVER on an ordinary
                // local failed unlink from `Shard::evict` / `Shard::forget` (review 357 #2107).
                if shard.is_superseded_by_peer(&key) {
                    shard.unmark_superseding(&key).await;
                    continue;
                }
                let mut drop_self = false;
                let mut peer_err = false;
                for (other_at, other) in self.shards.iter().enumerate() {
                    if other_at == at {
                        continue;
                    }
                    let other_accessible = other.is_initialized()
                        && (!other.health.is_offline() || include_offline == Some(other_at));
                    if other_accessible && !other.is_superseded_by_peer(&key) {
                        match other.has_superseding_marker(&key).await {
                            Ok(true) => {
                                // Both `shard` and `other` carry unresolved superseding markers
                                // for `key` (e.g., after a restart where two disks each adopted
                                // `key` while another disk was offline). Markers carry no
                                // ordering, so drop BOTH copies to force a safe cache miss rather
                                // than risk electing the older copy (review 357 #2106).
                                drop_self = true;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                                peer_err = true;
                                continue;
                            }
                        }
                    }
                    if !other.may_hold(&key) {
                        continue;
                    }
                    let defer = other.health.is_offline() && include_offline != Some(other_at);
                    other.drop_superseded(&key, defer).await;
                }
                if drop_self && shard.may_hold(&key) {
                    shard.drop_superseded(&key, false).await;
                }
                if !peer_err {
                    self.settle_superseding_locked(&key).await;
                    processed.push(key);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(processed),
        }
    }

    fn marker_lock(&self, key: &str) -> &AsyncMutex<()> {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        &self.marker_locks[(h as usize) % MARKER_LOCK_STRIPES]
    }

    /// Removes the markers of `key` ([`SUPERSEDING`]) once no shard has a copy it superseded
    /// pending, serialized with `Cache::adopt(key)` via `marker_lock(key)` across the full check
    /// and unlink so settlement cannot unlink a fresh adoption's marker (review 354 #2082).
    async fn settle_superseding(&self, key: &str) {
        let _marker_guard = self.marker_lock(key).lock().await;
        self.settle_superseding_locked(key).await;
    }

    /// Inner marker settlement; caller must hold `self.marker_lock(key)`.
    async fn settle_superseding_locked(&self, key: &str) {
        if self
            .shards
            .iter()
            .any(|shard| shard.pending(key) || !shard.is_initialized() || !shard.is_reconciled())
        {
            return;
        }
        for shard in &self.shards {
            if !shard.is_initialized() {
                continue;
            }
            if shard.health.is_offline() {
                shard.needs_marker_settle.store(true, Ordering::Release);
            } else {
                shard.unmark_superseding(key).await;
            }
        }
    }

    /// Scans shard `at`'s `superseding/` directory and settles any markers whose superseded copies
    /// have already drained. Clears `needs_marker_settle` BEFORE scanning so any concurrent failed
    /// `unmark_superseding` or offline skip during or after the scan re-sets it and is never lost
    /// (review 353 #2080, review 354 #2085).
    async fn settle_shard_markers(&self, at: usize) {
        self.settle_shard_markers_with_hook(at, || {}).await;
    }

    async fn settle_shard_markers_with_hook(&self, at: usize, after_list: impl FnOnce()) {
        self.shards[at].needs_marker_settle.store(false, Ordering::SeqCst);
        match self.shards[at].superseding().await {
            Ok(keys) => {
                after_list();
                for key in keys {
                    self.settle_superseding(&key).await;
                }
            }
            Err(err) => {
                self.shards[at].needs_marker_settle.store(true, Ordering::Release);
                self.shards[at].health.on_io_error(&self.shards[at].files.dir, &err);
                log::warn!(
                    "cladefs: scanning superseding markers on shard {at} for settlement: {err}"
                );
            }
        }
    }

    /// Unlinks what was put off on shard `at` ([`Shard::drain_superseded`]), and settles the
    /// markers of what that leaves nothing pending of.
    async fn drain(&self, at: usize) {
        for key in self.shards[at].drain_superseded().await {
            self.settle_superseding(&key).await;
        }
    }

    /// Post-probe recovery hook: if `at` just completed cold initialization from an offline boot,
    /// reconciles superseding markers across shards, invalidates unverified cold-walked entries if
    /// any peer shard's markers could not be read (review 352 #2071), publishes
    /// `ColdState::Budgeting` before enforcing its budget/governed limit (review 354 #2084),
    /// drains deferred forgets, publishes `ColdState::Ready`, transitions shard `at` out of
    /// `Offline`, and settles processed markers (board 15150, review 352 #2073, board 19242).
    async fn on_shard_recovered(&self, at: usize, initialized_now: bool) {
        self.on_shard_recovered_with_hook(at, initialized_now, || {}).await;
    }

    async fn on_shard_recovered_with_hook(
        &self,
        at: usize,
        initialized_now: bool,
        after_budget: impl FnOnce(),
    ) {
        if initialized_now {
            let processed = match self.drop_superseded_found_including(Some(at)).await {
                Ok(keys) => keys,
                Err(err) => {
                    log::warn!(
                        "cladefs: reconciling superseded copies after shard {at} recovery: {err}"
                    );
                    return;
                }
            };
            if self.shards[at].cold_state(Ordering::Acquire) < ColdState::Budgeting {
                let any_peer_unscanned = self
                    .shards
                    .iter()
                    .enumerate()
                    .any(|(i, s)| i != at && (!s.is_initialized() || s.health.is_offline()));
                if any_peer_unscanned {
                    self.shards[at].invalidate_all().await;
                }
                // Publish `Budgeting` (`SeqCst`, making `is_reconciled() == true`) BEFORE
                // `set_budget` while shard `at` is still `Offline`: paired with `SeqCst`
                // `governed.store` -> `is_reconciled()` in `set_limit` / `set_limit_on`, no
                // concurrent limit update can slip past recovery's budget pass (review 354 #2084).
                self.shards[at].set_cold_state(ColdState::Budgeting, Ordering::SeqCst);
            }
            let budget = self.shards[at].budget.load(Ordering::Relaxed);
            if let Err(err) = self.shards[at].set_budget(budget).await {
                // Keep the shard `Offline` in `ColdState::Budgeting` so the next probe retries
                // budget eviction rather than exposing an over-budget shard as `Returning`
                // (board 19242).
                log::warn!("cladefs: applying budget after shard {at} recovery: {err}");
                return;
            }
            after_budget();
            self.drain(at).await;
            self.shards[at].set_cold_state(ColdState::Ready, Ordering::Release);
            self.shards[at].health.on_io_success();
            for key in processed {
                self.settle_superseding(&key).await;
            }
            return;
        }
        self.drain(at).await;
        self.settle_shard_markers(at).await;
    }

    /// Ranks shard indices for `key` by weighted rendezvous score (highest first), skipping
    /// `Offline` shards (or non-`Online` shards when `online_only` is set).
    fn ranked_shards(&self, key: &str, online_only: bool) -> Vec<usize> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            let ok = s.is_initialized()
                && if online_only { s.health.is_online() } else { !s.health.is_offline() };
            return if ok { vec![0] } else { Vec::new() };
        }
        let mut scored: Vec<(usize, f64)> = self
            .shards
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.is_initialized()
                    && if online_only { s.health.is_online() } else { !s.health.is_offline() }
            })
            .map(|(i, s)| (i, weighted_score(s.disk_id(), s.weight(), key)))
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored.into_iter().map(|(i, _)| i).collect()
    }

    /// cladefs: keeps no more than `bytes` of objects across all shards combined, nor its budget,
    /// from now on, evicting what was read least recently down to that at once. Returns what it
    /// keeps then.
    pub async fn set_limit(&self, bytes: u64) -> io::Result<u64> {
        if self.shards.len() == 1 {
            return self.shards[0].set_limit(bytes).await;
        }
        let weights: Vec<u64> =
            self.shards.iter().map(|s| s.disk_size.load(Ordering::Relaxed)).collect();
        let limits = apportion(bytes, &weights);
        let mut total = 0u64;
        for (shard, limit) in self.shards.iter().zip(limits) {
            // Store `governed` (`SeqCst`) BEFORE reading `cold_state` (`SeqCst`), paired with
            // `on_shard_recovered` storing `ColdState::Budgeting` (`SeqCst`) BEFORE `set_budget`,
            // so neither side can miss the handoff (review 353 #2077, review 354 #2084, review
            // 1581 #6571). For an initialized shard still awaiting reconciliation (eviction
            // deferred), return its actual resident bytes retained now (review 355 #2091, review
            // 356 #2102).
            shard.governed.store(limit, Ordering::SeqCst);
            match shard.cold_state(Ordering::SeqCst) {
                ColdState::Budgeting | ColdState::Ready => {
                    total += shard.set_limit(limit).await?;
                }
                ColdState::Reconciling => {
                    total += shard.bytes();
                }
                ColdState::Uninitialized => {}
            }
        }
        Ok(total)
    }

    /// cladefs: governs the part-cache shard(s) living on `disk`, setting their governed limit to
    /// `bytes` (what `disk`'s cells leave of its allowance, doc-22), capped by any per-disk
    /// `cache_cap`, and updating `disk_size` to the disk's effective capped capacity for weighted
    /// JBOD placement. Returns `Ok(None)` if no shard lives on `disk`.
    pub async fn set_limit_on(
        &self,
        disk: &Arc<HostDisk>,
        bytes: u64,
        disk_size: u64,
    ) -> io::Result<Option<u64>> {
        let matching: Vec<&Shard> =
            self.shards.iter().filter(|s| Arc::ptr_eq(&s.files.disk(), disk)).collect();
        if matching.is_empty() {
            return Ok(None);
        }
        let capped_bytes = match disk.cache_cap() {
            Some(cap) => bytes.min(cap),
            None => bytes,
        };
        let effective_weight = match disk.cache_cap() {
            Some(cap) => disk.effective_capacity(disk_size).min(cap),
            None => disk.effective_capacity(disk_size),
        };
        let n = matching.len() as u64;
        let per = if capped_bytes == u64::MAX { u64::MAX } else { capped_bytes / n };
        let mut kept = 0u64;
        for shard in matching {
            if effective_weight > 0 {
                shard.disk_size.store(effective_weight, Ordering::Relaxed);
            }
            shard.governed.store(per, Ordering::SeqCst);
            if shard.is_reconciled() {
                kept += shard.set_limit(per).await?;
            } else {
                kept += shard.bytes();
            }
        }
        Ok(Some(kept))
    }

    /// Re-probes any `Suspect`, `Offline`, or `Returning` shards so recovered disks rejoin
    /// automatically. Probes are rate-limited per shard and dispatched off the governor thread so
    /// a wedged drive never stalls governance of healthy disks.
    pub async fn probe_unhealthy(self: &Arc<Self>) {
        struct ProbeGuard<'a>(&'a ShardHealthState);
        impl Drop for ProbeGuard<'_> {
            fn drop(&mut self) {
                self.0.finish_probe();
            }
        }

        let now = Instant::now();
        for idx in 0..self.shards.len() {
            // An online disk whose unlink of a superseded copy, failed removal, or marker
            // settlement failed: retried as it is governed (review 353 #2080).
            if self.shards[idx].health.is_online() {
                if !self.shards[idx].pending_forgets.lock().unwrap().queued.is_empty() {
                    self.drain(idx).await;
                }
                if self.shards[idx].needs_marker_settle.load(Ordering::Acquire) {
                    self.settle_shard_markers(idx).await;
                }
            }
            if !self.shards[idx].health.try_begin_probe(now) {
                continue;
            }
            #[cfg(not(madsim))]
            {
                let cache = Arc::clone(self);
                let spawned = std::thread::Builder::new()
                    .name(format!("cache shard probe {idx}"))
                    .spawn(move || {
                        let _guard = ProbeGuard(&cache.shards[idx].health);
                        futures::executor::block_on(async {
                            if let Some(initialized_now) = cache.shards[idx].probe().await {
                                cache.on_shard_recovered(idx, initialized_now).await;
                            }
                        });
                    });
                if let Err(err) = spawned {
                    self.shards[idx].health.finish_probe();
                    log::warn!("cladefs: spawning part cache shard {idx} probe thread: {err}");
                }
            }
            #[cfg(madsim)]
            {
                let _guard = ProbeGuard(&self.shards[idx].health);
                if let Some(initialized_now) = self.shards[idx].probe().await {
                    self.on_shard_recovered(idx, initialized_now).await;
                }
            }
        }
    }

    /// Runtime health state of each shard paired with its [`HostDisk`], for metrics.
    pub fn shard_states(&self) -> Vec<(Arc<HostDisk>, ShardHealth)> {
        self.shards.iter().map(|s| (s.files.disk(), s.health.get())).collect()
    }

    #[cfg(test)]
    pub(crate) fn path(&self, key: &str) -> PathBuf {
        for shard in &self.shards {
            if shard.has_key(key) {
                return shard.files.path(key);
            }
        }
        let idx = self.ranked_shards(key, false).into_iter().next().unwrap_or(0);
        self.shards[idx].files.path(key)
    }

    /// The first shard's directory where the cache keeps its objects.
    pub fn dir(&self) -> &Path {
        &self.shards[0].files.dir
    }

    /// All shard object directories.
    pub fn dirs(&self) -> Vec<&Path> {
        self.shards.iter().map(|s| s.files.dir.as_path()).collect()
    }

    /// Human-readable display of the cache's shard directories (`:`-separated when multiple).
    pub fn dirs_display(&self) -> String {
        self.shards.iter().map(|s| s.files.dir.display().to_string()).collect::<Vec<_>>().join(":")
    }

    /// The tail of the object at `key`, if it is kept on any shard, checked against its CRCs: one
    /// that fails is dropped, its object with it.
    pub async fn tail(&self, key: &str) -> io::Result<Option<object::Tail>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.tail(key).await;
        }
        let ranked = self.ranked_shards(key, false);
        let mut last_err = None;
        for idx in ranked {
            let shard = &self.shards[idx];
            if !shard.has_key(key) {
                continue;
            }
            match shard.tail(key).await {
                Ok(Some(tail)) => return Ok(Some(tail)),
                Ok(None) => {}
                // Preserve non-disk errors over disk I/O errors so a failing secondary shard
                // cannot mask an unexpected error like `EISDIR` on another shard (review 319
                // #1854).
                Err(err) => {
                    if last_err.as_ref().is_none_or(is_disk_io_error) || !is_disk_io_error(&err) {
                        last_err = Some(err);
                    }
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(None),
        }
    }

    /// Whether part `part` of the object at `key` is kept on any non-offline shard, as the cache's
    /// index has it: reading nothing of its file, nor counting it read, as [`Cache::part`] does.
    pub fn holds(&self, key: &str, part: u64) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized() && !s.health.is_offline() && s.holds(key, part);
        }
        self.shards
            .iter()
            .any(|s| s.is_initialized() && !s.health.is_offline() && s.holds(key, part))
    }

    /// Whether both the object's tail and `part` are kept on any non-offline shard, guaranteeing a
    /// local part-cache read without fetching from the bucket or peers (board 15816).
    pub fn holds_readable_part(&self, key: &str, part: u64) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized()
                && !s.health.is_offline()
                && s.holds_readable_part(key, part);
        }
        self.shards.iter().any(|s| {
            s.is_initialized() && !s.health.is_offline() && s.holds_readable_part(key, part)
        })
    }

    /// Whether any of its shards takes parts now: initialized, online, its disk taking writes.
    /// Until one does (as a host's cache comes up, or while its disk is offline), what is fetched
    /// only to be kept here is fetched for nothing (board 16982).
    pub fn fills(&self) -> bool {
        self.shards.iter().any(|shard| shard.allows_fills())
    }

    /// Whether the cache's index holds any stored part of the object at `key`, on any non-offline
    /// shard, without touching disk: what a whole-object GET would fetch again (board 16968).
    pub fn holds_any(&self, key: &str) -> bool {
        self.shards.iter().any(|s| s.is_initialized() && !s.health.is_offline() && s.holds_any(key))
    }

    /// Whether the cache's index holds the tail and every stored part of the object at `key`
    /// without touching disk (board 15561).
    pub fn holds_all(&self, key: &str) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized() && !s.health.is_offline() && s.holds_all(key);
        }
        self.shards.iter().any(|s| s.is_initialized() && !s.health.is_offline() && s.holds_all(key))
    }

    /// The stored bytes of part `part` of the object at `key`, if it is kept, and they pass the CRC
    /// its tail, kept with it, gives: one that fails is dropped.
    pub async fn part(&self, key: &str, part: u64) -> io::Result<Option<Vec<u8>>> {
        Ok(self.part_meta(key, part).await?.map(extent_frame::Checked::into_inner))
    }

    /// Like [`Cache::part`], also returning the `Stored` metadata from the cache's tail whose CRC
    /// was verified so callers can confirm it matches their own tail before skipping CRC
    /// (review 492 #3096).
    pub async fn part_meta(
        &self,
        key: &str,
        part: u64,
    ) -> io::Result<Option<extent_frame::Checked<Vec<u8>>>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.part_meta(key, part).await;
        }
        let mut last_err = None;
        for shard in self.shards_with(key) {
            match shard.part_meta(key, part).await {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(err) => keep_worse(&mut last_err, err),
            }
        }
        last_err.map_or(Ok(None), Err)
    }

    /// Reads part `part` of `key` into a reused direct-I/O bounce buffer, verifies the CRC from
    /// the cache's tail, and invokes `f` on the checked bytes in place without allocating an
    /// intermediate `Vec<u8>` (board 2530 / TASK-567, review 492 #3097).
    pub async fn with_part<R>(
        &self,
        key: &str,
        part: u64,
        mut f: impl FnMut(extent_frame::CheckedMut<'_>) -> R,
    ) -> io::Result<Option<R>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.with_part(key, part, f).await;
        }
        let mut last_err = None;
        for shard in self.shards_with(key) {
            match shard.with_part(key, part, &mut f).await {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(err) => keep_worse(&mut last_err, err),
            }
        }
        last_err.map_or(Ok(None), Err)
    }

    /// The shards that may hold `key`, in the order a read tries them ([`Cache::ranked_shards`]):
    /// a plain iterator, each caller awaiting its read in a loop of its own, so that its future is
    /// `Send` for every lifetime, as one through an async closure taking the shard would not be.
    fn shards_with<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Shard> + 'a {
        let ranked = self.ranked_shards(key, false);
        ranked.into_iter().map(|idx| &self.shards[idx]).filter(move |shard| shard.has_key(key))
    }

    /// Drops part `part` of `key` from whichever shard holds it (e.g. after AEAD/GMAC
    /// authentication detects a corrupted/poisoned entry; review 473 #2983).
    pub async fn forget_part(&self, key: &str, part: u64) -> io::Result<()> {
        let mut last_err = None;
        for shard in &self.shards {
            if !shard.is_initialized() || shard.health.is_offline() || !shard.has_key(key) {
                continue;
            }
            if let Err(err) = shard.forget_part(key, part).await {
                last_err = Some(err);
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Keeps `tail`, the tail of the object at `key`, as read, evicting what was read least
    /// recently to make room. Across JBOD shards, tries healthy shards in weighted rendezvous
    /// order so a full or failing shard transparently fails over to the next healthy shard.
    pub async fn keep_tail(&self, key: &str, tail: &object::Tail) -> io::Result<()> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(());
            }
            self.shards[0].keep_tail(key, tail).await?;
            return Ok(());
        }
        // If any writable non-offline shard already holds `key`, update/touch it in place rather
        // than duplicating across shards.
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                shard.keep_tail(key, tail).await?;
                return Ok(());
            }
        }
        let mut ranked = self.ranked_shards(key, true);
        if ranked.is_empty() {
            ranked = self.ranked_shards(key, false);
        }
        let mut last_err = None;
        for idx in ranked {
            if !self.shards[idx].allows_fills() {
                continue;
            }
            match self.shards[idx].keep_tail(key, tail).await {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(err) => last_err = Some(err),
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Drops any cached tail and parts for `key` across every shard (used when a checkpoint object
    /// was rewritten in place by `sweep-storage` and a cached tail became stale).
    pub async fn invalidate_object(&self, key: &str) {
        for shard in &self.shards {
            if shard.is_initialized() && shard.has_key(key) {
                shard.drop_superseded(key, false).await;
            }
        }
    }

    /// Keeps `bytes`, the stored bytes of part `part` of the object at `key`, on the shard that
    /// holds its tail.
    pub async fn keep_part(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<()> {
        self.keep_part_checked(key, part, bytes).await?;
        Ok(())
    }

    /// Like [`Cache::keep_part`], returning `Ok(true)` only when the part was newly written and
    /// settled on disk (review 372 #2212/#2219).
    pub async fn keep_part_checked(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<bool> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(false);
            }
            return self.shards[0].keep_part(key, part, bytes).await;
        }
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                return shard.keep_part(key, part, bytes).await;
            }
        }
        Ok(false)
    }

    /// Keeps `bytes` (already CRC-checked against `verified`) as part `part` of `key`, re-keeping
    /// `tail` first if the cache dropped `key`'s tail while it stayed in fetcher memory (board
    /// 2528 / TASK-566, board 2530 / TASK-567).
    pub(crate) async fn keep_part_verified(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        verified: &extent_frame::Stored,
        tail: &object::Tail,
    ) -> io::Result<bool> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(false);
            }
            return self.shards[0]
                .keep_part_inner(key, part, bytes, Some(verified), Some(tail))
                .await;
        }
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                if shard.keep_part_inner(key, part, bytes, Some(verified), Some(tail)).await? {
                    return Ok(true);
                }
                // If `shard` still holds `key`, the part was already present/busy/didn't fit;
                // only fail over to `keep_tail` when `key` was evicted from `shard` concurrently.
                if shard.has_key(key) {
                    return Ok(false);
                }
            }
        }
        self.keep_tail(key, tail).await?;
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                return shard.keep_part_inner(key, part, bytes, Some(verified), None).await;
            }
        }
        Ok(false)
    }

    /// Returns whether both the aggregate cache and the destination shard for `key` (or all
    /// writable shards when `key` is `None`) remain strictly below `max_pct`% of capacity even
    /// after adding `extra_bytes` of speculative hydration writes (review 372 #2216).
    pub fn has_headroom(&self, key: Option<&str>, max_pct: u64, extra_bytes: u64) -> bool {
        let cap = self.capacity();
        if cap == 0 {
            return false;
        }
        if self.bytes().saturating_add(extra_bytes).saturating_mul(100)
            >= cap.saturating_mul(max_pct)
        {
            return false;
        }
        if let Some(key) = key
            && self.shards.len() > 1
        {
            let target =
                self.shards.iter().find(|s| s.allows_fills() && s.has_key(key)).or_else(|| {
                    self.ranked_shards(key, true)
                        .into_iter()
                        .map(|idx| &self.shards[idx])
                        .find(|s| s.allows_fills())
                });
            let Some(shard) = target else {
                return false;
            };
            let sc = shard.capacity();
            if sc == 0
                || shard.bytes().saturating_add(extra_bytes).saturating_mul(100)
                    >= sc.saturating_mul(max_pct)
            {
                return false;
            }
        }
        true
    }

    /// Takes the object framed whole in the file at `from`, on one of the cache's filesystems, as
    /// the one at `key`, by renaming it onto the shard living on `from`'s filesystem (never
    /// crossing filesystems with `EXDEV`), evicting what was read least recently there to make
    /// room. If another shard held an earlier copy of `key`, it is forgotten there.
    pub async fn adopt(&self, key: &str, from: &Path) -> io::Result<bool> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(false);
            }
            return s.adopt(key, from).await;
        }
        use host_fs::MetadataExt as _;
        let from_dev = aio::metadata(from).await?.dev();
        let mut candidates: Vec<usize> = self
            .shards
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.is_initialized()
                    && s.files.disk().dev() == Some(from_dev)
                    && !s.health.is_offline()
            })
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        // When multiple shards share one filesystem (e.g. unit tests on one tempdir), pick by
        // weighted rendezvous score; on JBOD production hosts there is one shard per filesystem.
        candidates.sort_by(|&a, &b| {
            let sa = weighted_score(self.shards[a].disk_id(), self.shards[a].weight(), key);
            let sb = weighted_score(self.shards[b].disk_id(), self.shards[b].weight(), key);
            sb.total_cmp(&sa).then_with(|| a.cmp(&b))
        });
        let target = candidates[0];
        // The copies the adoption supersedes go durably: marked before it, so that a restart
        // before their files are gone drops them rather than finding them again (board 14755).
        // Hold `marker_lock(key)` across holder discovery, marking, rename, peer drops, and
        // settlement so concurrent `settle_superseding(key)` cannot unlink a fresh adoption's
        // marker before peer copies are dropped or queued (review 353 #2078, review 354 #2082).
        let _marker_guard = self.marker_lock(key).lock().await;
        let holders: Vec<usize> = (0..self.shards.len())
            .filter(|&i| i != target && self.shards[i].may_hold(key))
            .collect();
        if !holders.is_empty() {
            self.shards[target].mark_superseding(key).await?;
        }
        let result = self.shards[target].adopt(key, from).await;
        if matches!(result, Ok(true)) {
            self.shards[target].pending_forgets.lock().unwrap().superseded_by_peer.remove(key);
            for &i in &holders {
                // Never block a healthy disk's WAL adoption on an offline disk's unlink: put off
                // until the shard passes health probes.
                self.shards[i]
                    .drop_superseded_by_peer(key, self.shards[i].health.is_offline())
                    .await;
            }
            // Clear any obsolete superseding markers for `key` on online peers now that
            // `target`'s newer adoption (and marker, when holders existed) is durable, so
            // concurrent recovery cannot act on a peer's stale listing (review 355 #2090).
            for (i, shard) in self.shards.iter().enumerate() {
                if i != target && shard.is_initialized() && !shard.health.is_offline() {
                    shard.unmark_superseding(key).await;
                }
            }
        }
        if !holders.is_empty() {
            self.settle_superseding_locked(key).await;
        }
        result
    }

    /// Drops the object at `key`: one whose copy failed its CRCs.
    pub async fn forget(&self, key: &str) -> io::Result<()> {
        let mut done = Ok(());
        for shard in &self.shards {
            if shard.has_key(key) {
                done = done.and(shard.forget(key).await);
            }
        }
        done
    }

    /// cladefs: the disk of the first initialized shard's filesystem (doc-22).
    pub fn disk(&self) -> Arc<HostDisk> {
        self.shards.iter().find(|s| s.is_initialized()).unwrap_or(&self.shards[0]).files.disk()
    }

    /// cladefs: all host disks backing this cache's initialized JBOD shards.
    pub fn disks(&self) -> Vec<Arc<HostDisk>> {
        self.shards.iter().filter(|s| s.is_initialized()).map(|s| s.files.disk()).collect()
    }

    /// Whether any initialized shard of this cache lives on the filesystem `dev` (`st_dev`),
    /// allowing zero-copy `rename(2)` adoption from cell directories on `dev`.
    pub fn has_disk(&self, dev: u64) -> bool {
        self.shards.iter().any(|s| s.is_initialized() && s.files.disk().dev() == Some(dev))
    }

    /// Whether this cache was explicitly configured on separate mount(s) from cell directories
    /// (e.g., local NVMe `part_cache_dirs` paired with EBS/PVC `cells/`; board 17308).
    pub fn allows_cross_device(&self) -> bool {
        self.cross_device
    }

    /// Whether a cell directory on filesystem `dev` is compatible with this cache (either shares a
    /// filesystem with a shard for zero-copy `rename(2)`, or the cache was explicitly configured in
    /// cross-device mode so uploads seed it from RAM buffers; board 17308).
    pub fn accepts_cell_dev(&self, dev: u64) -> bool {
        self.cross_device || self.has_disk(dev)
    }

    /// Seeds a complete framed object's tail and parts directly from RAM into the cache (used when
    /// `cell_dir` lives on EBS/PVC and `part-cache` lives on separate local NVMe so uploaded
    /// objects stay warm on NVMe with zero EBS reads and zero cross-FS `rename`; board 17308).
    pub async fn keep_framed_object(&self, key: &str, framed: &[u8]) -> io::Result<bool> {
        let len = framed.len() as u64;
        if len < extent_frame::TRAILER {
            return Ok(false);
        }
        let trailer_start = (len - extent_frame::TRAILER) as usize;
        let frame = extent_frame::Frame::of_trailer(&framed[trailer_start..])
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        let tail_range = frame.tail();
        if tail_range.end > len || tail_range.start > tail_range.end {
            return Ok(false);
        }
        let tail_bytes = framed[tail_range.start as usize..tail_range.end as usize].to_vec();
        let tail = object::Tail::of(key, tail_bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        self.keep_tail(key, &tail).await?;
        for (idx, stored) in tail.parts.stored.iter().enumerate() {
            let start = stored.offset as usize;
            let Some(end) = start.checked_add(stored.len as usize) else {
                return Ok(false);
            };
            let Some(slice) = framed.get(start..end) else {
                return Ok(false);
            };
            // Best-effort per-part cache fill: `keep_part_checked` returns `Ok(false)` when a part
            // is already cached or does not fit the shard budget.
            let _ = self.keep_part_checked(key, idx as u64, slice).await?;
        }
        Ok(true)
    }

    /// How many bytes the shard(s) on `disk` currently hold, or `None` if no initialized shard is
    /// on `disk`.
    pub fn bytes_on(&self, disk: &Arc<HostDisk>) -> Option<u64> {
        let mut found = false;
        let mut sum = 0u64;
        for shard in &self.shards {
            if shard.is_initialized() && Arc::ptr_eq(&shard.files.disk(), disk) {
                found = true;
                sum += shard.bytes();
            }
        }
        found.then_some(sum)
    }

    /// The most bytes of objects it keeps across all shards combined: its budget, or what the disk
    /// governor leaves them, the less.
    pub fn capacity(&self) -> u64 {
        let sum = self.shards.iter().fold(0u64, |acc, s| acc.saturating_add(s.capacity()));
        self.total_budget.min(sum)
    }

    /// How many bytes of objects are kept across all shards combined.
    pub fn bytes(&self) -> u64 {
        self.shards.iter().map(Shard::bytes).sum()
    }

    /// cladefs: the bytes it wrote to its disks since it opened, all shards' files together: each
    /// object's tail and parts it keeps, whether a fetch read them or an upload seeded them
    /// ([`Cache::keep_framed_object`]), in the blocks the disk takes of each write
    /// ([`crate::direct::written`]). What the extent daemon's stats say of its cache, which
    /// `scripts/budgets.py` allows its kernel to have written for it (board 17485).
    pub fn written(&self) -> u64 {
        self.shards.iter().map(|shard| shard.files.written.load(Ordering::Relaxed)).sum()
    }

    /// cladefs: what each shard keeps that an opening of its directory finds again (board 15001):
    /// `None` for a shard that booted offline and has not finished cold recovery yet
    /// (`Uninitialized`, `Reconciling`, or `Budgeting`; board 19242), else its objects' keys
    /// with the parts of each it keeps (`TAIL` among them) and each part's byte range in its file;
    /// but no part being written or punched, nor an object forgotten or being removed, which no
    /// opening finds as kept. With the bytes they hold, none while any shard is not ready, has
    /// pending forgets, or has a part/object busy. Not where in their order of use each is, which
    /// an opening has from their files' times.
    #[cfg(madsim)]
    pub fn holdings(&self) -> Holdings {
        let mut busy = false;
        let initialized: Vec<bool> = self.shards.iter().map(Shard::is_initialized).collect();
        let budgets: Vec<u64> =
            self.shards.iter().map(|shard| shard.budget.load(Ordering::Relaxed)).collect();
        let shards = (self.shards.iter())
            .map(|shard| {
                if !shard.is_ready() {
                    busy = true;
                    return None;
                }
                let kept = {
                    let index = shard.kept.lock().unwrap();
                    busy |= !index.removing.is_empty();
                    let mut out = BTreeMap::new();
                    for (key, object) in &index.objects {
                        busy |= object.forgotten || !object.busy.is_empty();
                        if object.forgotten || index.removing.contains(key) || !object.readable() {
                            continue;
                        }
                        let parts = object
                            .kept
                            .keys()
                            .copied()
                            .filter(|part| !object.busy.contains_key(part))
                            .map(|part| (part, object.place(part)))
                            .collect();
                        out.insert(key.clone(), parts);
                    }
                    out
                };
                busy |= !shard.pending_forgets.lock().unwrap().is_empty();
                Some(kept)
            })
            .collect();
        let bytes = (!busy).then(|| self.bytes());
        Holdings { shards, initialized, budgets, bytes }
    }

    /// cladefs: what it kept as it opened ([`Cache::holdings`]): what it found on its disks, those
    /// failing their checks or superseded removed, before initial `set_budget` eviction and before
    /// it read, fetched or adopted anything (boards 19027, 19242). What a fresh daemon's cache
    /// finds of what an earlier one left, whatever `set_budget` (on `SEEK_DATA` shared-block
    /// inflation) or the daemon's boot then evicts or adopts.
    #[cfg(madsim)]
    pub fn opened_holdings(&self) -> &Holdings {
        &self.opened
    }
}

/// cladefs: what a cache keeps ([`Cache::holdings`]): of each shard, in order, `None` while booted
/// offline and not yet finished cold recovery, else the parts of each object kept with their byte
/// ranges, by its key; whether each shard has walked its disk (`is_initialized`); each shard's
/// configured budget; and the bytes they hold, if no shard is recovering or busy.
#[cfg(madsim)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holdings {
    pub shards: Vec<Option<BTreeMap<String, BTreeMap<u64, Range<u64>>>>>,
    pub initialized: Vec<bool>,
    pub budgets: Vec<u64>,
    pub bytes: Option<u64>,
}
