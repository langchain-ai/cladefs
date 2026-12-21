// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Opening and maintaining one disk shard of the part cache.

use super::*;

/// Cold-startup recovery stage of a [`Shard`]: monotonic progression for a shard that booted
/// offline (board 15027, board 15150, review 354 #2084, board 19242). A shard opened healthy at
/// startup enters [`ColdState::Ready`] directly; a shard that boots offline advances through
/// `Uninitialized -> Reconciling -> Budgeting -> Ready` while staying `Offline` until both
/// superseding reconciliation and initial budget enforcement succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(super) enum ColdState {
    /// Booted offline: disk has not been locked, walked, or registered yet.
    Uninitialized = 0,
    /// `Shard::initialize` walked the disk into `kept`, but superseding reconciliation and
    /// initial budget enforcement have not completed yet (`set_limit` defers eviction).
    Reconciling = 1,
    /// Superseding reconciliation (and any unscanned-peer invalidation) succeeded; initial
    /// `set_budget` is in progress or awaiting retry after I/O error. Published with `SeqCst`
    /// before `set_budget` as the Dekker barrier paired with `set_limit` / `set_limit_on`'s
    /// `SeqCst` `governed.store` (review 354 #2084).
    Budgeting = 2,
    /// Cold initialization, superseding reconciliation, initial `set_budget`, and initial drain
    /// are all complete. Normal runtime health transitions apply and `holdings()` exposes the
    /// shard's index.
    Ready = 3,
}

impl ColdState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Uninitialized,
            1 => Self::Reconciling,
            2 => Self::Budgeting,
            _ => Self::Ready,
        }
    }
}

/// One disk shard of a [`Cache`]: its own directory, [`HostDisk`], sparse files, in-memory LRU
/// index, persistent disk ID, and runtime health state.
#[derive(Debug)]
pub(super) struct Shard {
    /// Host disk registry so an offline-at-boot shard can register its [`HostDisk`] when probed
    /// back online (board 15027).
    pub(super) disks: crate::host_disk::Disks,
    /// Shard root directory (parent of `cladefs-parts/`, `cladefs-versions/`, `cladefs-superseding/`).
    pub(super) root: PathBuf,
    pub(super) files: Files,
    /// Persistent random non-zero ID stored in `<root>/.disk-id`, keeping rendezvous hashing
    /// stable even if configured paths are reordered (`0` until an offline-at-boot shard initializes).
    pub(super) disk_id: AtomicU64,
    /// Monotonic [`ColdState`] governing offline-at-boot initialization, superseding
    /// reconciliation, and initial budget enforcement before the shard leaves `Offline`.
    pub(super) cold_state: AtomicU8,
    /// Last sampled filesystem size in bytes, used as placement weight for heterogeneous JBOD.
    pub(super) disk_size: AtomicU64,
    /// The most it keeps, its budget, if it has one.
    pub(super) budget: AtomicU64,
    /// The most the disk governor leaves it ([`Shard::set_limit`]): `u64::MAX` until it says.
    pub(super) governed: AtomicU64,
    pub(super) kept: Mutex<Index>,
    /// Notified as an object's tail being written settles, or is given up: what a
    /// part of it waits for rather than being dropped ([`Shard::tail_settled`], board 16982).
    pub(super) settled: Notify,
    /// cladefs: beside its files, on their filesystem, the cells at versions its host opens of its
    /// own (legacy cleanup, board 6589).
    pub(super) versions: PathBuf,
    /// cladefs: beside its files, the keys of objects it adopted while other shards held earlier
    /// copies of them ([`SUPERSEDING`]): what makes those copies' removal outlive a restart.
    pub(super) superseding: PathBuf,
    /// Runtime disk health state for JBOD failover.
    pub(super) health: ShardHealthState,
    /// The keys of files dropped from the index whose unlinks are pending: superseded copies on an
    /// offline or failing shard (board 14755), or failed-write/corrupt removals that hit `EIO`
    /// (board 15049). Each stays `removing` in its index, so nothing is kept at its key here,
    /// until a drain unlinks it ([`Shard::drain_superseded`]). Stored with O(1) `HashSet` lookup
    /// (review 352 #2074) and in-flight drain tracking (review 353 #2078).
    pub(super) pending_forgets: Mutex<PendingForgets>,
    /// Whether this shard may hold settled `superseding/` markers that could not be removed while
    /// it was offline or experiencing directory I/O errors; retried on governor passes even after
    /// the shard returns to `Online` (review 353 #2080).
    pub(super) needs_marker_settle: AtomicBool,
    /// The directory, locked, so that no other cache opens it while this one has it (`None` while
    /// an offline-at-boot shard awaits initialization).
    pub(super) lock: AsyncMutex<Option<aio::Flock>>,
}

impl Shard {
    pub(super) async fn open_on(host: &crate::Host, dir: &Path, budget: u64) -> io::Result<Self> {
        let versions = dir.join(VERSIONS);
        let superseding = dir.join(SUPERSEDING);
        let parts_dir = dir.join(FILES);
        aio::create_dir_all(&parts_dir).await?;
        aio::create_dir_all(&superseding).await?;
        let flock = lock(&parts_dir).await?;
        let disk_id = load_or_create_disk_id(dir).await?;
        // What an earlier cache's host left of its cells at versions, which it alone had: they
        // hold nothing of their own.
        match aio::remove_dir_all(&versions).await {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        let files = Files::new_on(host, parts_dir).await?;
        let disk = files.disk();
        let sample_size = disk.sample().map_or(1, |s| s.size.max(1));
        let mut found = Vec::new();
        files.walk(Path::new(""), &mut found).await?;
        // By when each was written last: it was read then, if not since.
        found.sort_by_key(|(_, found)| found.modified);
        let mut kept = Index::new(disk);
        for (key, found) in found {
            kept.take(found.bytes());
            kept.insert(&key, found);
        }
        let shard = Self {
            disks: host.disks.clone(),
            root: dir.to_owned(),
            files,
            disk_id: AtomicU64::new(disk_id),
            cold_state: AtomicU8::new(ColdState::Ready as u8),
            disk_size: AtomicU64::new(sample_size),
            budget: AtomicU64::new(budget),
            governed: AtomicU64::new(u64::MAX),
            kept: Mutex::new(kept),
            settled: Notify::new(),
            versions,
            superseding,
            health: ShardHealthState::new(),
            pending_forgets: Mutex::new(PendingForgets::default()),
            needs_marker_settle: AtomicBool::new(false),
            lock: AsyncMutex::new(Some(flock)),
        };
        shard.set_limit(u64::MAX).await?;
        Ok(shard)
    }

    /// Creates an offline placeholder shard for a JBOD cache directory whose disk is dead at boot
    /// (board 15027). The shard serves no reads or fills until [`Shard::probe`] finds the disk
    /// healthy and runs [`Shard::initialize`].
    pub(super) fn open_offline(disks: crate::host_disk::Disks, dir: &Path, budget: u64) -> Self {
        let versions = dir.join(VERSIONS);
        let superseding = dir.join(SUPERSEDING);
        let parts_dir = dir.join(FILES);
        let files = Files::offline(parts_dir);
        let kept = Index::new(files.disk());
        Self {
            disks,
            root: dir.to_owned(),
            files,
            disk_id: AtomicU64::new(0),
            cold_state: AtomicU8::new(ColdState::Uninitialized as u8),
            disk_size: AtomicU64::new(1),
            budget: AtomicU64::new(budget),
            governed: AtomicU64::new(u64::MAX),
            kept: Mutex::new(kept),
            settled: Notify::new(),
            versions,
            superseding,
            health: ShardHealthState::offline(),
            pending_forgets: Mutex::new(PendingForgets::default()),
            needs_marker_settle: AtomicBool::new(false),
            lock: AsyncMutex::new(None),
        }
    }

    pub(super) fn cold_state(&self, order: Ordering) -> ColdState {
        ColdState::from_u8(self.cold_state.load(order))
    }

    pub(super) fn set_cold_state(&self, state: ColdState, order: Ordering) {
        self.cold_state.store(state as u8, order);
    }

    pub(super) fn is_initialized(&self) -> bool {
        self.cold_state(Ordering::Acquire) >= ColdState::Reconciling
    }

    pub(super) fn is_reconciled(&self) -> bool {
        self.cold_state(Ordering::SeqCst) >= ColdState::Budgeting
    }

    pub(super) fn is_ready(&self) -> bool {
        self.cold_state(Ordering::Acquire) == ColdState::Ready
    }

    pub(super) fn disk_id(&self) -> u64 {
        self.disk_id.load(Ordering::Relaxed)
    }

    /// Completes one-time on-disk initialization for a shard that booted offline (board 15027).
    /// Returns `Ok(true)` if this call initialized it, `Ok(false)` if already initialized.
    pub(super) async fn initialize(&self) -> io::Result<bool> {
        let mut lock_slot = self.lock.lock().await;
        if self.is_initialized() {
            return Ok(false);
        }
        aio::create_dir_all(&self.files.dir).await?;
        aio::create_dir_all(&self.superseding).await?;
        let flock = lock(&self.files.dir).await?;
        let disk_id = load_or_create_disk_id(&self.root).await?;
        match aio::remove_dir_all(&self.versions).await {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        bypassed(&self.files.dir).await?;
        let disk = HostDisk::of_disks_async(&self.disks, &self.files.dir).await?;
        let sample_size = disk.sample().map_or(1, |s| s.size.max(1));
        let mut found = Vec::new();
        self.files.walk(Path::new(""), &mut found).await?;
        found.sort_by_key(|(_, found)| found.modified);
        // Snapshot `pending_forgets` and build the new `Index` off-lock with O(1) `HashSet`
        // lookups so healthy-shard adoptions never stall on a linear scan during recovery
        // (board 15150, review 352 #2074).
        let pending_snap: HashSet<String> = self.pending_forgets.lock().unwrap().queued.clone();
        let mut built = Index::new(disk.clone());
        for (key, found) in found {
            if pending_snap.contains(&key) {
                built.removing.insert(key);
            } else {
                built.take(found.bytes());
                built.insert(&key, found);
            }
        }
        self.files.set_disk(disk);
        self.disk_id.store(disk_id, Ordering::Relaxed);
        self.disk_size.store(sample_size, Ordering::Relaxed);
        *lock_slot = Some(flock);
        {
            // Keep lock order `kept -> pending_forgets`, apply any forgets queued after
            // `pending_snap`, and publish `initialized` while holding both locks so concurrent
            // `drop_superseded` calls either queue before this check or observe `initialized` and
            // forget directly from `kept`.
            let mut kept = self.kept.lock().unwrap();
            let pending = self.pending_forgets.lock().unwrap();
            *kept = built;
            for key in pending.queued.difference(&pending_snap) {
                kept.drop_for_supersede(key);
                kept.removing.insert(key.clone());
            }
            self.set_cold_state(ColdState::Reconciling, Ordering::Release);
        }
        log::info!(
            "cladefs: initialized previously offline part cache shard {}",
            self.root.display()
        );
        Ok(true)
    }

    pub(super) async fn set_budget(&self, budget: u64) -> io::Result<u64> {
        self.budget.store(budget, Ordering::Relaxed);
        let evicted = self.kept.lock().unwrap().evict_toward(self.capacity());
        self.evict(evicted).await?;
        Ok(self.bytes())
    }

    pub(super) async fn set_limit(&self, bytes: u64) -> io::Result<u64> {
        self.governed.store(bytes, Ordering::SeqCst);
        let evicted = self.kept.lock().unwrap().evict_toward(self.capacity());
        self.evict(evicted).await?;
        Ok(self.bytes())
    }

    pub(super) fn weight(&self) -> u64 {
        let allowance = self.files.disk().allowance();
        if allowance < u64::MAX {
            allowance.max(1)
        } else {
            self.disk_size.load(Ordering::Relaxed).max(1)
        }
    }

    pub(super) fn record_io<T>(&self, res: io::Result<T>) -> io::Result<T> {
        match &res {
            Ok(_) => self.health.on_io_success(),
            Err(err) => self.health.on_io_error(&self.files.dir, err),
        }
        res
    }

    /// Probes its disk, if it isn't online. Returns `Some(initialized_now)` when the probe finds
    /// the shard no longer offline (so that what was put off on it can be done, and a shard that
    /// booted offline runs post-initialization cleanup).
    pub(super) async fn probe(&self) -> Option<bool> {
        if self.health.is_online() {
            return None;
        }
        let path = self.root.join(PROBE_FILE);
        let res = async {
            aio::create_dir_all(&self.root).await?;
            let block = crate::direct::DIRECT_BLOCK as usize;
            let mut wbuf = crate::direct::Buffer::new(block);
            wbuf.bytes_mut().fill(0x5a);
            {
                let file = aio::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&path)
                    .await?;
                crate::direct::aio::bypass(&file, &path).await?;
                file.write_all_at(wbuf.bytes(), 0).await?;
                file.sync_all().await?;
            }
            let mut rbuf = crate::direct::Buffer::new(block);
            {
                let file = aio::File::open(&path).await?;
                crate::direct::aio::bypass(&file, &path).await?;
                file.read_exact_at(rbuf.bytes_mut(), 0).await?;
            }
            // Best-effort cleanup of the temporary probe file; probe outcome is decided by the
            // direct-I/O read-back check and logged on error below.
            if let Err(err) = aio::remove_file(&path).await {
                log::warn!("cladefs: removing probe file {}: {err}", path.display());
            }
            if rbuf.bytes() != wbuf.bytes() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "probe mismatch"));
            }
            if !self.is_initialized() {
                return self.initialize().await;
            }
            Ok(!self.is_ready())
        }
        .await;
        match res {
            Ok(true) => {
                // Keep a freshly initialized / unreconciled shard `Offline` until
                // `Cache::on_shard_recovered` reconciles superseding markers and drains deferred
                // forgets so concurrent reads never observe stale copies (board 15150).
                Some(true)
            }
            Ok(false) => {
                self.health.on_io_success();
                (!self.health.is_offline()).then_some(false)
            }
            Err(err) => {
                self.health.on_probe_error(&self.files.dir, &err);
                log::warn!(
                    "cladefs: part cache shard {} health probe failed: {err}",
                    self.root.display()
                );
                None
            }
        }
    }

    pub(super) fn queue_pending_forget(&self, key: &str) {
        self.pending_forgets.lock().unwrap().insert(key.to_owned(), false);
    }

    pub(super) fn queue_pending_forget_inner(&self, key: &str, superseded_by_peer: bool) {
        self.pending_forgets.lock().unwrap().insert(key.to_owned(), superseded_by_peer);
    }

    /// Drops every currently indexed key on this shard and unlinks its file (queuing into
    /// `pending_forgets` if unlink fails), advancing `Index::epoch` so any concurrent eviction
    /// rollback cannot restore a stale entry after invalidation (review 352 #2071, review 353
    /// #2077).
    pub(super) async fn invalidate_all(&self) {
        let keys: Vec<String> = {
            let mut kept = self.kept.lock().unwrap();
            kept.epoch = kept.epoch.wrapping_add(1);
            kept.objects.keys().cloned().collect()
        };
        for key in keys {
            self.drop_superseded(&key, false).await;
        }
    }

    /// Drops its copy of the object at `key` during reconciliation or local invalidation: from its
    /// index at once, and its file now, unless `defer` (an offline disk's unlink never blocks a
    /// healthy disk's adoption). One put off, or whose unlink fails, or busy (its file goes once
    /// done), stays `removing` and pending until a drain ([`Shard::drain_superseded`]). Returns
    /// whether nothing of it is left to do.
    pub(super) async fn drop_superseded(&self, key: &str, defer: bool) -> bool {
        self.drop_superseded_inner(key, defer, false).await
    }

    /// Drops its copy of the object at `key` because a peer shard just completed a newer
    /// [`Cache::adopt`], tagging any deferred/pending forget with `superseded_by_peer` so
    /// recovery knows this shard's own superseding marker is obsolete (review 357 #2107).
    pub(super) async fn drop_superseded_by_peer(&self, key: &str, defer: bool) -> bool {
        self.drop_superseded_inner(key, defer, true).await
    }

    pub(super) async fn drop_superseded_inner(
        &self,
        key: &str,
        defer: bool,
        by_peer: bool,
    ) -> bool {
        if !self.is_initialized() {
            self.queue_pending_forget_inner(key, by_peer);
            // Re-check `initialized` after queuing in case `Shard::initialize` raced and finished
            // scanning `pending_forgets` before our push (board 15150).
            if !self.is_initialized() {
                return false;
            }
        }
        let (unlink, busy, in_flight_remove) = {
            let mut kept = self.kept.lock().unwrap();
            let unlink = kept.drop_for_supersede(key);
            let busy = kept.objects.contains_key(key);
            // If a whole-object eviction is already unlinking `key` (`removing` without `objects`),
            // mark it superseded so eviction rollback cannot resurrect the stale copy on `EIO` and
            // queue a durable drain so the peer's marker stays until durable unlink finishes
            // (review 354 #2083).
            let in_flight_remove = !unlink && !busy && kept.removing.contains(key);
            if in_flight_remove {
                kept.superseded.insert(key.to_owned());
            }
            (unlink, busy, in_flight_remove)
        };
        if unlink && !defer {
            struct CancelGuard<'a> {
                shard: &'a Shard,
                key: &'a str,
                by_peer: bool,
                armed: bool,
            }
            impl Drop for CancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        self.shard.queue_pending_forget_inner(self.key, self.by_peer);
                    }
                }
            }
            let mut guard = CancelGuard { shard: self, key, by_peer, armed: true };
            match self.files.remove_durably(key).await {
                Err(err) => {
                    guard.armed = false;
                    self.health.on_io_error(&self.files.dir, &err);
                    log::warn!("cladefs: removing the superseded copy of {key}: {err}");
                }
                Ok(()) => {
                    guard.armed = false;
                    let mut kept = self.kept.lock().unwrap();
                    kept.removing.remove(key);
                    kept.superseded.remove(key);
                    return true;
                }
            }
        } else if !unlink && !busy && !in_flight_remove {
            return true;
        }
        self.queue_pending_forget_inner(key, by_peer);
        false
    }

    /// Unlinks the files of the superseded copies pending ([`Shard::drop_superseded`]) that it can:
    /// those still busy, or whose unlink fails, stay pending. Keeps in-flight unlinks visible to
    /// [`Shard::pending`] until durable removal completes so concurrent recovery cannot clear a
    /// peer's superseding marker prematurely (review 353 #2078). Returns the keys of those gone.
    pub(super) async fn drain_superseded(&self) -> Vec<String> {
        if !self.is_initialized() {
            return Vec::new();
        }
        let batch = {
            let mut pending = self.pending_forgets.lock().unwrap();
            let batch = std::mem::take(&mut pending.queued);
            for key in &batch {
                *pending.in_flight.entry(key.clone()).or_default() += 1;
            }
            batch
        };
        struct DrainGuard<'a> {
            shard: &'a Shard,
            remaining: std::collections::VecDeque<String>,
            current: Option<String>,
        }
        impl Drop for DrainGuard<'_> {
            fn drop(&mut self) {
                if self.current.is_none() && self.remaining.is_empty() {
                    return;
                }
                let mut pending = self.shard.pending_forgets.lock().unwrap();
                for key in self.current.take().into_iter().chain(self.remaining.drain(..)) {
                    pending.queued.insert(key.clone());
                    decrement_refcount(&mut pending.in_flight, &key);
                }
            }
        }
        let mut guard =
            DrainGuard { shard: self, remaining: batch.into_iter().collect(), current: None };
        let mut gone = Vec::new();
        while let Some(key) = guard.remaining.pop_front() {
            let busy = {
                let mut kept = self.kept.lock().unwrap();
                // Busy: forgotten, its file goes once done (`Index::release`); kept anew; or owned
                // by an in-flight `Evicted::Remove` inside `Shard::evict` (review 355 #2089).
                // Either way its marker stays until a later drain, or the next opening.
                if kept.objects.contains_key(&key) || kept.evicting.contains(&key) {
                    true
                } else {
                    kept.removing.insert(key.clone());
                    false
                }
            };
            if busy {
                let mut pending = self.pending_forgets.lock().unwrap();
                pending.queued.insert(key.clone());
                decrement_refcount(&mut pending.in_flight, &key);
                continue;
            }
            guard.current = Some(key);
            let res = self.files.remove_durably(guard.current.as_deref().unwrap()).await;
            let key = guard.current.take().unwrap();
            match res {
                Err(err) => {
                    self.health.on_io_error(&self.files.dir, &err);
                    log::warn!("cladefs: removing the superseded copy of {key}: {err}");
                    let mut pending = self.pending_forgets.lock().unwrap();
                    pending.queued.insert(key.clone());
                    decrement_refcount(&mut pending.in_flight, &key);
                }
                Ok(()) => {
                    {
                        let mut kept = self.kept.lock().unwrap();
                        kept.removing.remove(&key);
                        kept.superseded.remove(&key);
                    }
                    let mut pending = self.pending_forgets.lock().unwrap();
                    decrement_refcount(&mut pending.in_flight, &key);
                    if !pending.contains(&key) {
                        pending.superseded_by_peer.remove(&key);
                    }
                    gone.push(key);
                }
            }
        }
        gone
    }

    /// Whether any unlink of `key` is pending here (superseded copy or local failed unlink).
    pub(super) fn pending(&self, key: &str) -> bool {
        self.pending_forgets.lock().unwrap().contains(key)
    }

    /// Whether `key` is specifically pending deletion because a peer shard superseded this shard
    /// via [`Cache::adopt`] (review 357 #2107).
    pub(super) fn is_superseded_by_peer(&self, key: &str) -> bool {
        self.pending_forgets.lock().unwrap().is_superseded_by_peer(key)
    }

    /// Marks, durably, that the object it is adopting at `key` supersedes other shards' copies.
    pub(super) async fn mark_superseding(&self, key: &str) -> io::Result<()> {
        let path = self.superseding.join(marker_name(key));
        let marked = async {
            let file = aio::OpenOptions::new().write(true).create(true).open(&path).await?;
            file.sync_all().await?;
            aio::sync_dir(&self.superseding).await
        }
        .await;
        self.record_io(marked)
    }

    /// Removes its marker of `key`, if it has one: what a stale one costs is a refetch. On
    /// non-`NotFound` error, marks `needs_marker_settle` so a later governor pass retries it
    /// (review 353 #2080).
    pub(super) async fn unmark_superseding(&self, key: &str) {
        let path = self.superseding.join(marker_name(key));
        if let Err(err) = aio::remove_file(&path).await
            && err.kind() != io::ErrorKind::NotFound
        {
            self.needs_marker_settle.store(true, Ordering::Release);
            log::warn!("cladefs: removing {}: {err}", path.display());
        }
    }

    /// Whether this shard still carries a superseding marker for `key` on disk; returns I/O errors
    /// rather than assuming presence (review 355 #2090, review 356 #2101).
    pub(super) async fn has_superseding_marker(&self, key: &str) -> io::Result<bool> {
        let path = self.superseding.join(marker_name(key));
        match aio::metadata(&path).await {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// The keys it marked superseding ([`Shard::mark_superseding`]), those of names no marker's
    /// removed.
    pub(super) async fn superseding(&self) -> io::Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut entries = aio::read_dir(&self.superseding).await?;
        while let Some(entry) = entries.next_entry().await? {
            match entry.file_name().to_str().and_then(marker_key) {
                Some(key) => keys.push(key),
                None => {
                    log::warn!("cladefs: removing {}: no marker", entry.path().display());
                    aio::remove_file(entry.path()).await?;
                }
            }
        }
        Ok(keys)
    }

    pub(super) fn has_key(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.contains_key(key)
    }

    /// Whether this shard holds `key`, is removing it, or booted offline and has not been walked
    /// yet (so its disk may hold an earlier copy of `key` that must be superseded on recovery).
    pub(super) fn may_hold(&self, key: &str) -> bool {
        if !self.is_initialized() {
            return true;
        }
        let kept = self.kept.lock().unwrap();
        kept.objects.contains_key(key) || kept.removing.contains(key)
    }

    pub(super) fn holds(&self, key: &str, part: u64) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| object.kept.contains_key(&part))
    }

    /// Whether both the object's tail (`readable()`) and `part` are kept in this shard's index,
    /// guaranteeing a local cache hit without touching disk or fetching the tail (board 15816).
    pub(super) fn holds_readable_part(&self, key: &str, part: u64) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects
            .get(key)
            .is_some_and(|object| object.readable() && object.kept.contains_key(&part))
    }

    pub(super) fn holds_any(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| !object.kept.is_empty())
    }

    pub(super) fn holds_all(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| {
            object.readable()
                && (0..object.parts.stored.len() as u64).all(|part| object.kept.contains_key(&part))
        })
    }

    pub(super) async fn tail(&self, key: &str) -> io::Result<Option<object::Tail>> {
        let (place, frame) = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get(key).filter(|object| object.readable()) else {
                return Ok(None);
            };
            let found = (object.place(TAIL), object.parts.frame);
            kept.touch(key, TAIL);
            found
        };
        let Some(bytes) = self.read(key, place).await? else { return Ok(None) };
        match object::Tail::of(key, bytes) {
            Ok(tail) if tail.parts.frame == frame => Ok(Some(tail)),
            checked => {
                let failed =
                    checked.err().map_or("its frame changed".into(), |err| err.to_string());
                log::warn!("cladefs: the tail of {key} in the cache: {failed}");
                self.forget(key).await?;
                Ok(None)
            }
        }
    }

    pub(super) fn kept_part(&self, key: &str, part: u64) -> Option<extent_frame::Stored> {
        let mut kept = self.kept.lock().unwrap();
        let object = kept.objects.get(key)?;
        let &stored = object.parts.stored.get(part as usize)?;
        object.kept.get(&part)?;
        kept.touch(key, part);
        Some(stored)
    }

    /// The stored bytes of part `part` of the object at `key` along with the `Stored` descriptor
    /// from the cache's tail whose CRC was verified.
    pub(super) async fn part_meta(
        &self,
        key: &str,
        part: u64,
    ) -> io::Result<Option<extent_frame::Checked<Vec<u8>>>> {
        let Some(stored) = self.kept_part(key, part) else { return Ok(None) };
        let Some(bytes) = self.read(key, stored.range()).await? else { return Ok(None) };
        let bytes = match stored.check_vec(bytes) {
            Ok(checked) => return Ok(Some(checked)),
            Err((_, bytes)) => bytes,
        };
        self.bad_part(key, part, bytes.iter().all(|&byte| byte == 0)).await?;
        Ok(None)
    }

    pub(super) async fn bad_part(&self, key: &str, part: u64, all_zeros: bool) -> io::Result<()> {
        // Zeros are where no part is, a hole its filesystem reads as data (APFS fills those near
        // a write): what an opening counts kept unread, not a part gone bad.
        match all_zeros {
            true => log::debug!("cladefs: part {part} of {key} in the cache is zeros"),
            false => log::warn!("cladefs: part {part} of {key} in the cache failed its CRC"),
        }
        self.forget_part(key, part).await
    }

    /// Reads part `part` of `key` into a reused direct-I/O bounce buffer, verifies the CRC from
    /// the cache's tail (forgetting the part if corrupt), and passes the checked bytes to `f` in
    /// place without allocating an intermediate `Vec<u8>` (board 2530 / TASK-567, review 492
    /// #3097).
    pub(super) async fn with_part<R>(
        &self,
        key: &str,
        part: u64,
        f: impl FnOnce(extent_frame::CheckedMut<'_>) -> R,
    ) -> io::Result<Option<R>> {
        let Some(stored) = self.kept_part(key, part) else { return Ok(None) };
        let mut callback = Some(f);
        let outcome = self
            .read_with(key, stored.range(), |bytes| {
                if let Ok(checked) = stored.check_mut(bytes) {
                    Ok((callback.take().unwrap())(checked))
                } else {
                    Err(bytes.iter().all(|&byte| byte == 0))
                }
            })
            .await?;
        match outcome {
            Some(Ok(result)) => Ok(Some(result)),
            Some(Err(all_zeros)) => {
                self.bad_part(key, part, all_zeros).await?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    pub(super) async fn read(&self, key: &str, place: Range<u64>) -> io::Result<Option<Vec<u8>>> {
        self.finish_read(key, self.files.read(key, place).await).await
    }

    pub(super) async fn read_with<R>(
        &self,
        key: &str,
        place: Range<u64>,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> io::Result<Option<R>> {
        self.finish_read(key, self.files.read_with(key, place, f).await).await
    }

    pub(super) async fn finish_read<R>(
        &self,
        key: &str,
        result: io::Result<R>,
    ) -> io::Result<Option<R>> {
        match result {
            Ok(value) => {
                self.health.on_io_success();
                Ok(Some(value))
            }
            Err(err)
                if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof) =>
            {
                self.forget(key).await?;
                Ok(None)
            }
            Err(err) => {
                self.health.on_io_error(&self.files.dir, &err);
                Err(err)
            }
        }
    }

    /// Keeps `tail` on this shard. Returns `Ok(true)` if kept (or already kept/busy), `Ok(false)`
    /// if `tail` did not fit this shard's capacity (allowing JBOD failover to another shard).
    pub(super) async fn keep_tail(&self, key: &str, tail: &object::Tail) -> io::Result<bool> {
        let len = tail.bytes.len() as u64;
        if len > self.capacity() {
            return Ok(false);
        }
        let evicted_stale = {
            let mut kept = self.kept.lock().unwrap();
            if let Some(object) = kept.objects.get(key)
                && object.parts != tail.parts
                && object.busy.is_empty()
            {
                Vec::from_iter(kept.evict_object(key))
            } else {
                Vec::new()
            }
        };
        if !evicted_stale.is_empty() {
            self.evict(evicted_stale).await?;
        }
        let (fits, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            match kept.objects.get(key) {
                Some(object) if object.readable() && object.parts == tail.parts => {
                    kept.touch(key, TAIL);
                    return Ok(true);
                }
                // Being written, or forgotten; or another object, parts of it busy.
                Some(_) => return Ok(true),
                None if kept.removing.contains(key) => return Ok(true),
                None => {}
            }
            kept.objects.insert(key.to_owned(), Object::writing(tail.parts.clone(), TAIL));
            let (mut fits, mut evicted) = kept.make_room(self.capacity(), len);
            if fits {
                kept.take(len);
                // Publish `disk.cache` before re-checking both per-shard capacity AND aggregate
                // `disk.cache` across sibling shards sharing the same `HostDisk` (Dekker exclusion
                // with concurrent sibling-shard fills; review 578 #3721).
                std::sync::atomic::fence(Ordering::SeqCst);
                if kept.bytes > self.capacity() || kept.disk.cache.get() > kept.disk.spare() {
                    kept.give(len);
                    fits = false;
                }
            }
            if fits {
                kept.disk.cache_writing.add(len);
            } else {
                evicted.extend(kept.freed(key, TAIL));
            }
            (fits, evicted)
        };
        if !fits {
            self.settled.notify_waiters();
            self.evict(evicted).await?;
            return Ok(false);
        }
        let mut write_guard = WriteCancelGuard { shard: self, key, part: TAIL, armed: true };
        let frame = tail.parts.frame;
        let written = match self.evict(evicted).await {
            Ok(()) => match self.files.create(key, frame.size()).await {
                Ok(()) => self.files.write(key, frame.tail().start, &tail.bytes).await,
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        };
        write_guard.armed = false;
        self.record_io(self.settle(key, TAIL, written).await)?;
        Ok(true)
    }

    /// Keeps `bytes` as part `part` of `key`, returning `Ok(true)` iff the part was newly written
    /// and settled on disk, or `Ok(false)` if already present, busy, mismatched with the cached
    /// tail generation (checked in both debug and release builds, review 372 #2212/#2219), or
    /// unable to fit.
    pub(super) async fn keep_part(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<bool> {
        self.keep_part_inner(key, part, bytes, None, None).await
    }

    /// Core implementation of [`Shard::keep_part`]:
    /// - When `tail` is `Some` and the cache evicted or forgot `key`'s tail (or never had room for
    ///   it while it stayed in fetcher RAM), re-keeps `tail` first before storing `part` (board
    ///   2528 / TASK-566).
    /// - When `verified` matches the cached tail's [`extent_frame::Stored`] entry, skips the
    ///   redundant CRC32 check because the caller already verified `bytes` against the exact same
    ///   `Stored` metadata (board 2530 / TASK-567).
    pub(super) async fn keep_part_inner(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        verified: Option<&extent_frame::Stored>,
        tail: Option<&object::Tail>,
    ) -> io::Result<bool> {
        let lookup = || {
            let kept = self.kept.lock().unwrap();
            match kept.objects.get(key) {
                Some(object) if object.readable() => {
                    (true, object.parts.stored.get(part as usize).copied())
                }
                _ => (false, None),
            }
        };
        // Its tail being written by another reader of it, which `keep_tail` leaves be: waited for,
        // rather than this part dropped, its bytes fetched for nothing (board 16982).
        self.tail_settled(key).await;
        let stored = match lookup() {
            (true, Some(stored)) => stored,
            (true, None) => return Ok(false),
            (false, _) => {
                let Some(tail) = tail else { return Ok(false) };
                if !self.keep_tail(key, tail).await? {
                    return Ok(false);
                }
                self.tail_settled(key).await;
                match lookup() {
                    (true, Some(stored)) => stored,
                    _ => return Ok(false),
                }
            }
        };
        let len_usize = usize::try_from(stored.len).unwrap_or(usize::MAX);
        if bytes.len() != len_usize {
            log::warn!(
                "cladefs: skipping part {part} of {key}: buffer len {} != cached tail stored len {}",
                bytes.len(),
                stored.len
            );
            return Ok(false);
        }
        let slice = bytes;
        if verified != Some(&stored) && stored.check(slice).is_err() {
            log::warn!(
                "cladefs: skipping part {part} of {key}: CRC/length mismatch with cached tail"
            );
            return Ok(false);
        }
        let len = stored.len;
        if len > self.capacity() {
            return Ok(false);
        }
        let (fits, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get_mut(key) else { return Ok(false) };
            if !object.readable()
                || object.parts.stored.get(part as usize) != Some(&stored)
                || object.kept.contains_key(&part)
                || object.busy.contains_key(&part)
            {
                return Ok(false);
            }
            object.busy.insert(part, Busy::Writing);
            let (mut fits, mut evicted) = kept.make_room(self.capacity(), len);
            if fits {
                kept.take(len);
                std::sync::atomic::fence(Ordering::SeqCst);
                if kept.bytes > self.capacity() || kept.disk.cache.get() > kept.disk.spare() {
                    kept.give(len);
                    fits = false;
                }
            }
            if fits {
                kept.disk.cache_writing.add(len);
            } else {
                evicted.extend(kept.freed(key, part));
            }
            (fits, evicted)
        };
        if !fits {
            self.evict(evicted).await?;
            return Ok(false);
        }
        let mut write_guard = WriteCancelGuard { shard: self, key, part, armed: true };
        let written = match self.evict(evicted).await {
            Ok(()) => self.files.write(key, stored.offset, slice).await,
            Err(err) => Err(err),
        };
        write_guard.armed = false;
        self.record_io(self.settle(key, part, written).await)?;
        Ok(true)
    }

    /// Waits while the object at `key`'s tail is being written: by another writer of it, whose
    /// write settles or is given up outside this one, which holds nothing meanwhile.
    pub(super) async fn tail_settled(&self, key: &str) {
        loop {
            let notified = self.settled.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let writing = {
                let index = self.kept.lock().unwrap();
                index.objects.get(key).is_some_and(|object| {
                    !object.readable() && matches!(object.busy.get(&TAIL), Some(Busy::Writing))
                })
            };
            if !writing {
                return;
            }
            notified.await;
        }
    }

    pub(super) async fn settle(
        &self,
        key: &str,
        part: u64,
        written: io::Result<()>,
    ) -> io::Result<()> {
        let gone = self.kept.lock().unwrap().written(key, part, written.is_ok());
        if part == TAIL {
            self.settled.notify_waiters();
        }
        if let Err(err) = self.evict(Vec::from_iter(gone)).await {
            log::warn!("cladefs: removing {key} from the cache: {err}");
        }
        written
    }

    pub(super) async fn adopt(&self, key: &str, from: &Path) -> io::Result<bool> {
        let found = self.files.found(from, key).await?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: no object", from.display()))
        })?;
        let len = found.bytes();
        if len > self.capacity() {
            return Ok(false);
        }
        let (fits, replaced, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            let replaced = match kept.objects.get(key) {
                _ if kept.removing.contains(key) => return Ok(false),
                Some(object) if !object.busy.is_empty() => return Ok(false),
                // Its file goes with the rename, which replaces it; keep its state so a failed
                // eviction or rename restores it rather than dropping an object still on disk
                // (board 15049).
                Some(_) => kept.take_idle_object(key),
                None => {
                    kept.removing.insert(key.to_owned());
                    None
                }
            };
            let (mut fits, evicted) = kept.make_room(self.capacity(), len);
            if fits {
                kept.take(len);
                std::sync::atomic::fence(Ordering::SeqCst);
                if kept.bytes > self.capacity() || kept.disk.cache.get() > kept.disk.spare() {
                    kept.give(len);
                    fits = false;
                }
            }
            if !fits {
                if let Some((parts, kept_parts)) = replaced {
                    kept.restore_object(key, parts, kept_parts);
                } else {
                    kept.removing.remove(key);
                }
                (false, None, evicted)
            } else {
                (true, replaced, evicted)
            }
        };
        if !fits {
            self.evict(evicted).await?;
            return Ok(false);
        }
        struct AdoptCancelGuard<'a> {
            shard: &'a Shard,
            key: &'a str,
            len: u64,
            armed: bool,
        }
        impl Drop for AdoptCancelGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.shard.kept.lock().unwrap().give(self.len);
                    // Leave `key` in `kept.removing` and queue a durable forget so any file left
                    // on disk (whether rename finished or not) is cleaned up safely.
                    self.shard.queue_pending_forget(self.key);
                }
            }
        }
        let mut adopt_guard = AdoptCancelGuard { shard: self, key, len, armed: true };
        let renamed = match self.evict(evicted).await {
            Ok(()) => self.files.rename(from, key).await,
            Err(err) => Err(err),
        };
        let prune_failed = if renamed.is_err() && replaced.is_none() {
            self.files.prune_empty_parents(&self.files.path(key)).await.is_err()
        } else {
            false
        };
        adopt_guard.armed = false;
        let mut kept = self.kept.lock().unwrap();
        match renamed {
            Ok(()) => {
                kept.removing.remove(key);
                kept.insert(key, found);
                self.health.on_io_success();
                Ok(true)
            }
            Err(err) => {
                kept.give(len);
                if let Some((parts, kept_parts)) = replaced {
                    kept.restore_object(key, parts, kept_parts);
                } else if prune_failed {
                    drop(kept);
                    self.queue_pending_forget(key);
                } else {
                    kept.removing.remove(key);
                }
                self.health.on_io_error(&self.files.dir, &err);
                Err(err)
            }
        }
    }

    pub(super) async fn forget(&self, key: &str) -> io::Result<()> {
        let gone = self.kept.lock().unwrap().forget(key);
        self.evict(Vec::from_iter(gone)).await
    }

    pub(super) async fn forget_part(&self, key: &str, part: u64) -> io::Result<()> {
        let evicted = {
            let mut kept = self.kept.lock().unwrap();
            match kept.objects.get(key) {
                Some(object) if object.kept.contains_key(&part) => kept.evict(key, part),
                _ => return Ok(()),
            }
        };
        self.evict(Vec::from_iter(evicted)).await
    }

    pub(super) fn capacity(&self) -> u64 {
        let base = self.budget.load(Ordering::Relaxed).min(self.governed.load(Ordering::SeqCst));
        let capped = match self.files.disk().cache_cap() {
            Some(cap) => base.min(cap),
            None => base,
        };
        capped.min(self.files.disk().spare())
    }

    pub(super) fn allows_fills(&self) -> bool {
        self.is_initialized() && !self.health.is_offline() && self.files.disk().accepts_writes()
    }

    pub(super) fn bytes(&self) -> u64 {
        self.kept.lock().unwrap().bytes
    }

    pub(super) async fn evict(&self, evicted: Vec<Evicted>) -> io::Result<()> {
        struct EvictGuard<'a> {
            shard: &'a Shard,
            queue: std::collections::VecDeque<Evicted>,
            current: Option<Evicted>,
        }
        impl Drop for EvictGuard<'_> {
            fn drop(&mut self) {
                if self.current.is_none() && self.queue.is_empty() {
                    return;
                }
                let mut to_forget = Vec::new();
                {
                    let mut kept = self.shard.kept.lock().unwrap();
                    let mut pending: std::collections::VecDeque<Evicted> =
                        self.current.take().into_iter().chain(self.queue.drain(..)).collect();
                    while let Some(item) = pending.pop_front() {
                        match item {
                            Evicted::Punch { key, part, .. } => {
                                if let Some(gone) = kept.restore_punched(&key, part) {
                                    pending.push_back(gone);
                                }
                            }
                            Evicted::Remove { key, .. } => {
                                kept.evicting.remove(&key);
                                kept.superseded.remove(&key);
                                to_forget.push(key);
                            }
                        }
                    }
                }
                for key in to_forget {
                    self.shard.queue_pending_forget(&key);
                }
            }
        }

        let present = |done: io::Result<()>| match done {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            done => done,
        };
        let mut done = Ok(());
        let mut guard = EvictGuard {
            shard: self,
            queue: std::collections::VecDeque::from(evicted),
            current: None,
        };
        while let Some(next) = guard.queue.pop_front() {
            guard.current = Some(next);
            match guard.current.as_ref().unwrap() {
                Evicted::Punch { key, part, place } => {
                    let (key, part, place) = (key.clone(), *part, place.clone());
                    let res = present(self.files.punch(&key, place).await);
                    guard.current = None;
                    match res {
                        Ok(()) => {
                            let gone = self.kept.lock().unwrap().freed(&key, part);
                            guard.queue.extend(gone);
                        }
                        Err(err) => {
                            self.health.on_io_error(&self.files.dir, &err);
                            done = done.and(Err(err));
                            let gone = self.kept.lock().unwrap().restore_punched(&key, part);
                            guard.queue.extend(gone);
                        }
                    }
                }
                Evicted::Remove { key, .. } => {
                    let key = key.clone();
                    // Pin the parent directory inode BEFORE unlinking so concurrent directory
                    // pruning + recreation cannot redirect the subsequent fsync onto a replacement
                    // directory inode (review 394 #2397).
                    let res = match self.files.open_parent_for_remove(&key).await {
                        Ok(pinned) => match present(self.files.remove_file(&key).await) {
                            Ok(()) => Ok(pinned),
                            Err(err) => Err(err),
                        },
                        Err(err) => Err(err),
                    };
                    match res {
                        Ok(pinned) => {
                            // Sync the pinned parent directory inode and surviving ancestors
                            // before clearing `kept.removing` so an ordinary eviction cannot
                            // appear gone to a peer `Cache::adopt` before its unlink is durable
                            // across power loss (board 15553, review 394 #2397).
                            let synced = match self.files.sync_removed_parent(&key, pinned).await {
                                Ok(()) => {
                                    self.files.prune_empty_parents(&self.files.path(&key)).await
                                }
                                Err(err) => Err(err),
                            };
                            guard.current = None;
                            if let Err(err) = synced {
                                self.health.on_io_error(&self.files.dir, &err);
                                done = done.and(Err(err));
                                {
                                    let mut kept = self.kept.lock().unwrap();
                                    kept.evicting.remove(&key);
                                    kept.superseded.remove(&key);
                                }
                                self.queue_pending_forget(&key);
                            } else {
                                let mut kept = self.kept.lock().unwrap();
                                kept.evicting.remove(&key);
                                // If superseded while eviction was in flight, keep `removing`
                                // until `drain_superseded` performs durable removal (review 354
                                // #2083, review 355 #2089).
                                if !kept.superseded.remove(&key) {
                                    kept.removing.remove(&key);
                                }
                            }
                        }
                        Err(err) => {
                            let rollback = match guard.current.take() {
                                Some(Evicted::Remove { rollback, .. }) => rollback,
                                _ => None,
                            };
                            self.health.on_io_error(&self.files.dir, &err);
                            done = done.and(Err(err));
                            if let Some((epoch, parts, kept_parts)) = rollback {
                                let mut kept = self.kept.lock().unwrap();
                                kept.evicting.remove(&key);
                                let was_superseded = kept.superseded.remove(&key);
                                if kept.epoch == epoch && !was_superseded {
                                    kept.restore_object(&key, parts, kept_parts);
                                } else {
                                    // Invalidated or superseded while eviction was in flight: do
                                    // not resurrect the stale entry; leave it `removing` and retry
                                    // unlink (review 353 #2077, review 354 #2083, review 355
                                    // #2089).
                                    drop(kept);
                                    self.queue_pending_forget(&key);
                                }
                            } else {
                                // Leave `key` in `kept.removing` and queue a retry so the file is
                                // unlinked once the disk recovers (board 15049).
                                {
                                    let mut kept = self.kept.lock().unwrap();
                                    kept.evicting.remove(&key);
                                    kept.superseded.remove(&key);
                                }
                                self.queue_pending_forget(&key);
                            }
                        }
                    }
                }
            }
        }
        done
    }
}

/// Releases an in-flight part/tail write reservation if an async `keep_tail` / `keep_part_inner`
/// future is cancelled across an `.await` point before [`Shard::settle`] runs.
pub(super) struct WriteCancelGuard<'a> {
    pub(super) shard: &'a Shard,
    pub(super) key: &'a str,
    pub(super) part: u64,
    pub(super) armed: bool,
}

impl Drop for WriteCancelGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let gone = {
            let mut kept = self.shard.kept.lock().unwrap();
            let gone = kept.written(self.key, self.part, false);
            if let Some(Evicted::Remove { ref key, .. }) = gone {
                kept.evicting.remove(key);
                kept.superseded.remove(key);
            }
            gone
        };
        if self.part == TAIL {
            self.shard.settled.notify_waiters();
        }
        if let Some(Evicted::Remove { key, .. }) = gone {
            self.shard.queue_pending_forget(&key);
        }
    }
}

/// cladefs: what a shard kept, its files, stays on its disk, which another opening of it counts
/// anew.
impl Drop for Shard {
    fn drop(&mut self) {
        let kept = self.kept.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = kept.bytes;
        kept.give(bytes);
    }
}
