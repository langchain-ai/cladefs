// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-wide single flight and bucket retention for named versions.
//! An upgraded weak pointer reserves a use before admission. Once the last
//! use drops, a new open always publishes a fresh, disjoint reference.

use crate::Daemon;
use crate::cells::{CellError, error_of};
use crate::storage::{daemon_bucket_on, part_cache};
use bucket_cell::layout::{self, Head, Origin};
use bucket_cell::object_bucket::RoutedBucket;
use bucket_cell::{bucket, lifecycle};
use cladefs_core::ephemeral_host::Readers;
use cladefs_core::read_only::VersionReader;
use cladefs_core::{CellId, Errno};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

type Key = (CellId, u64);
type Slot = Arc<AsyncMutex<Weak<VersionReader>>>;

#[derive(Default)]
pub(super) struct Versions {
    slots: Mutex<BTreeMap<Key, Slot>>,
    readers: OnceCell<Arc<Generation>>,
    publications: Arc<Publications>,
    retired: std::sync::atomic::AtomicBool,
    recovering: std::sync::OnceLock<tokio::sync::Semaphore>,
}

fn reader_dir(daemon: &Daemon) -> (Option<std::path::PathBuf>, Option<u64>) {
    match cladefs_core::ephemeral_host::host_on(&daemon.host) {
        Ok(host) => (Some(host.readers_dir()), Some(host.incarnation())),
        // host_on returns ENOTSUP only when the host has no ephemeral journal.
        Err(_) => (
            daemon.disk_pool().and_then(|pool| {
                pool.disks().first()?.cells_dir.parent().map(|dir| dir.join("readers"))
            }),
            None,
        ),
    }
}

fn failed(err: impl std::fmt::Display) -> CellError {
    CellError { errno: Errno::EIO, reason: Some(err.to_string()) }
}

struct Generation {
    current: AsyncMutex<Arc<Readers>>,
    // Zero blocks publication while retirement is incomplete, including
    // after a partial write of tombstones to the registry.
    published: std::sync::atomic::AtomicU64,
}

impl Generation {
    async fn acquire(&self) -> Result<Arc<Readers>, CellError> {
        let guard = self.current.lock().await;
        if self.published.load(Ordering::Acquire) == 0 {
            return Err(Errno::EIO.into());
        }
        Ok(guard.clone())
    }

    async fn clean(&self, work: &Publications, bucket: &RoutedBucket) -> Result<(), CellError> {
        let inc = self.published.load(Ordering::Acquire);
        if inc != 0 {
            work.scan(bucket, inc).await?;
            if work.debt.load(Ordering::Relaxed) == 0 {
                return Ok(());
            }
        }
        // A missing PUT may never land. Only retire its index when we can
        // fence the *whole* incarnation against any late arrival. Each
        // publication holds an Arc from before dispatch through last use.
        let mut guard = self.current.lock().await;
        let Some(idle) = Arc::get_mut(&mut guard) else { return Ok(()) };
        self.published.store(0, Ordering::Release);
        idle.replace(bucket).await.map_err(failed)?;
        self.published.store(idle.incarnation, Ordering::Release);
        work.debt.store(0, Ordering::Relaxed);
        log::info!(
            "cladefsd: reader incarnation {}",
            cladefs_core::ephemeral_host::said(idle.incarnation)
        );
        Ok(())
    }
}

impl Versions {
    pub(super) fn incarnation(&self) -> Option<u64> {
        self.readers.get().map(|r| r.published.load(Ordering::Acquire)).filter(|&id| id != 0)
    }

    async fn initialize(&self, daemon: &Arc<Daemon>) -> Result<&Arc<Generation>, CellError> {
        self.readers
            .get_or_try_init(|| async {
                let bucket = daemon_bucket_on(daemon)?;
                let (dir, primary) = reader_dir(daemon);
                let readers = Readers::open(dir, &bucket, primary).await.map_err(failed)?;
                log::info!(
                    "cladefsd: reader incarnation {}",
                    cladefs_core::ephemeral_host::said(readers.incarnation)
                );
                let readers = Arc::new(Generation {
                    published: std::sync::atomic::AtomicU64::new(readers.incarnation),
                    current: AsyncMutex::new(Arc::new(readers)),
                });
                let weak = Arc::downgrade(&readers);
                let work = self.publications.clone();
                drop(daemon.spawn(async move {
                    let mut delay = 60;
                    loop {
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        let Some(held) = weak.upgrade() else { break };
                        delay = match held.clean(&work, &bucket).await {
                            Ok(()) => 60,
                            Err(err) => {
                                log::warn!("cladefsd: scanning released versions: {err}");
                                (2 * delay).min(900)
                            }
                        };
                    }
                }));
                Ok(readers)
            })
            .await
    }

    pub(super) fn bytes(&self, daemon: &Daemon) -> u64 {
        let slots = self.slots.lock().unwrap().len() as u64;
        let layers = daemon
            .bucket
            .get()
            .and_then(|bucket| bucket_cell::Bucket::decoded(&**bucket))
            .map_or(0, bucket_cell::recovery::Decoded::reader_bytes);
        layers.saturating_add(slots.saturating_mul(std::mem::size_of::<(
            Key,
            VersionReader,
            Reference,
        )>() as u64))
    }

    pub(super) fn stats(&self) -> String {
        format!(
            "reader_incarnation={} reader_references={} reader_release_in_flight={} reader_index_pending={}",
            self.incarnation().unwrap_or(0),
            self.publications.active.lock().unwrap().len(),
            self.publications.releasing.load(Ordering::Relaxed),
            self.publications.debt.load(Ordering::Relaxed)
        )
    }

    pub(super) fn retire(&self, daemon: &Arc<Daemon>) {
        if self.retired.swap(true, Ordering::SeqCst) {
            return;
        }
        log::error!("cladefsd: live version reader host was retired, disconnecting readers");
        let slots: Vec<_> = self.slots.lock().unwrap().values().cloned().collect();
        let host = daemon.clone();
        drop(daemon.spawn(async move {
            for slot in slots {
                if let Some(reader) = slot.lock().await.upgrade() {
                    reader.retire();
                }
            }
            crate::export::stop_versions(&host).await;
            crate::mounted::unmount_all(&host).await;
        }));
    }

    /// If the previous daemon ever published, retire it even if no one
    /// opens a version after restart. Bucket trouble only delays readers.
    pub(super) fn recover_on_boot(daemon: &Arc<Daemon>) {
        let (selected, primary) = reader_dir(daemon);
        let Some(selected) = selected else { return };
        // A degraded boot can choose a different disk. Inspect every
        // configured root, including offline disks as they return, before
        // forgetting where an old reader might have published.
        let mut dirs = std::collections::BTreeSet::from([selected.clone()]);
        if let Some(pool) = daemon.disk_pool() {
            for cache in pool.part_cache_dirs() {
                if let Some(root) = cache.parent() {
                    dirs.insert(root.join("readers"));
                }
            }
        }
        for dir in dirs {
            let active = dir == selected;
            let weak = Arc::downgrade(daemon);
            drop(daemon.spawn(async move {
                let mut delay = 1;
                loop {
                    let Some(host) = weak.upgrade() else { return };
                    let recovery = async {
                        if !host_fs::blocking_async(|| host_fs::exists(&dir))
                            .await
                            .map_err(failed)?
                        {
                            return Ok::<_, CellError>(());
                        }
                        if active {
                            host.versions.initialize(&host).await?;
                        } else {
                            let bucket = daemon_bucket_on(&host)?;
                            Readers::retire_at(&dir, &bucket, primary).await.map_err(failed)?;
                        }
                        Ok(())
                    };
                    match recovery.await {
                        Ok(()) => return,
                        Err(err) => {
                            log::warn!("cladefsd: recovering readers in {}: {err}", dir.display())
                        }
                    }
                    drop(host);
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(300);
                }
            }));
        }
    }

    fn slot(&self, key: Key) -> Result<Slot, CellError> {
        let mut slots = self.slots.lock().unwrap();
        if let Some(slot) = slots.get(&key) {
            if Arc::strong_count(slot) > 1024 {
                return Err(Errno::EBUSY.into());
            }
            return Ok(slot.clone());
        }
        slots.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot.try_lock().map_or(true, |reader| reader.strong_count() != 0)
        });
        if slots.len() >= 4096 {
            return Err(Errno::EBUSY.into());
        }
        Ok(slots.entry(key).or_default().clone())
    }

    pub(super) async fn open(
        &self,
        daemon: &Arc<Daemon>,
        key: Key,
        tenant: Option<u64>,
    ) -> Result<Arc<VersionReader>, CellError> {
        let (cell, version) = key;
        let slot = self.slot(key)?;
        let mut weak = slot.lock().await;
        if self.retired.load(Ordering::SeqCst) {
            return Err(Errno::ESTALE.into());
        }
        // A revoked ring cannot be revived. Once the KMS has recovered,
        // a fresh publication can recover keys without disturbing old readers.
        let existing = weak.upgrade().filter(|reader| !reader.is_halted());
        let (head, origin) = admitted(daemon, key, tenant, existing.is_none()).await?;
        if let Some(reader) = existing {
            if reader.origin() != origin || Some(reader.kind()) != head.kind {
                return Err(Errno::ESTALE.into());
            }
            if self.retired.load(Ordering::SeqCst) {
                return Err(Errno::ESTALE.into());
            }
            reader.info()?;
            return Ok(reader);
        }
        // Bound concurrent ring construction and replay scratch independently
        // of the number of mounted versions or callers joining a hit.
        let _permit = self
            .recovering
            .get_or_init(|| tokio::sync::Semaphore::new(16))
            .acquire()
            .await
            .map_err(failed)?;
        let bucket = daemon_bucket_on(daemon)?;
        let readers = self.initialize(daemon).await?.acquire().await?;
        let hold = Reference::publish(daemon, bucket.clone(), readers, origin).await?;
        // Survey reads the head before listing references. If this check
        // still sees the name, every survey missing it must see our PUT.
        let (checked, current) = admitted(daemon, key, tenant, false).await?;
        if origin != current || checked.kind != head.kind {
            return Err(Errno::ESTALE.into());
        }
        let reader = VersionReader::recover(
            daemon.host.clone(),
            bucket,
            cell,
            version,
            checked,
            part_cache(daemon)?,
            hold,
        )
        .await
        .map_err(|err| error_of(format_args!("reading version {version:x} of {cell}"), err))?;
        if self.retired.load(Ordering::SeqCst) {
            return Err(Errno::ESTALE.into());
        }
        let reader = Arc::new(reader);
        *weak = Arc::downgrade(&reader);
        Ok(reader)
    }
}

async fn admitted(
    daemon: &Arc<Daemon>,
    (cell, version): Key,
    tenant: Option<u64>,
    sync_local: bool,
) -> Result<(Head, Origin), CellError> {
    let foreign = tenant.is_some_and(|t| t != cell.tenant);
    let absent = if foreign { Errno::EACCES } else { Errno::ENOENT };
    if cladefs_core::bucket::is_forgotten_on(&daemon.host, cell)
        || tenant.is_some_and(|tenant| {
            cladefs_core::bucket::is_forgotten_on(&daemon.host, CellId { tenant, id: 0 })
        })
    {
        return Err(Errno::EACCES.into());
    }
    let mut head = crate::cells::read_head(&crate::cells::read_trusted(daemon, cell).await?)?;
    if sync_local && !foreign && head.as_ref().and_then(|h| h.version(version)).is_none() {
        crate::cells::upload_pending(daemon, cell, version).await?;
        head = crate::cells::read_head(&crate::cells::read_trusted(daemon, cell).await?)?;
    }
    let head = head.filter(|h| !h.deleted()).ok_or(absent)?;
    if head.shredded {
        return Err(Errno::EACCES.into());
    }
    let named = head.version(version).ok_or(absent)?;
    if layout::crosses(cell, tenant.unwrap_or(cell.tenant)) && !named.shared {
        return Err(Errno::EACCES.into());
    }
    let origin = Origin { parent: cell, at: named.at, epoch: named.epoch };
    Ok((head, origin))
}

/// Never reuse the child position, even for two successive opens of
/// exactly the same origin. It belongs to the source tenant so shredding
/// an unrelated consumer cannot retire a shared reference.
struct Reference {
    daemon: Weak<Daemon>,
    bucket: Arc<RoutedBucket>,
    readers: Arc<Readers>,
    origin: Origin,
    id: CellId,
    publications: Arc<Publications>,
    confirmed: bool,
}

impl Reference {
    async fn publish(
        daemon: &Arc<Daemon>,
        bucket: Arc<RoutedBucket>,
        readers: Arc<Readers>,
        origin: Origin,
    ) -> Result<Arc<Self>, CellError> {
        let id = cladefs_core::host_cell::new_cell(&bucket, origin.parent.tenant)
            .await
            .map_err(failed)?;
        let incarnation = readers.incarnation;
        let mut owner = Self {
            daemon: Arc::downgrade(daemon),
            bucket,
            readers,
            origin,
            id,
            publications: daemon.versions.publications.clone(),
            confirmed: false,
        };
        owner.publications.members.lock().unwrap().insert(layout::ephemeral_bucket(origin.parent));
        owner.publications.active.lock().unwrap().insert(id);
        let index = layout::ephemeral_index(incarnation, origin.parent, origin.at, id);
        owner.bucket.create_reader_reference(&index).await.map_err(failed)?;
        let key = layout::ephemeral_reference(origin.parent, origin.at, incarnation, id);
        owner.bucket.create_reader_reference(&key).await.map_err(failed)?;
        owner.confirmed = true;
        if lifecycle::decommissioned(&*owner.bucket, incarnation, origin.parent)
            .await
            .map_err(failed)?
        {
            return Err(Errno::ESTALE.into());
        }
        Ok(Arc::new(owner))
    }
}

/// One registration per distinct publication, never per user. Deregistration
/// is final. A paginated scan can race publication, so lookup must happen
/// *after* listing. No request is made under this mutex.
#[derive(Default)]
struct Publications {
    active: Mutex<std::collections::BTreeSet<CellId>>,
    members: Mutex<std::collections::BTreeSet<u16>>,
    debt: std::sync::atomic::AtomicU64,
    releasing: std::sync::atomic::AtomicUsize,
}

impl Publications {
    async fn scan(&self, bucket: &RoutedBucket, inc: u64) -> Result<(), CellError> {
        use bucket_cell::Bucket as _;
        let members = self.members.lock().unwrap().clone();
        let mut pending = 0u64;
        for member in members {
            let prefix = layout::ephemeral_indexes(member, inc);
            let mut after = None;
            loop {
                let page = bucket::Page { after: after.as_deref(), max: 128 };
                let listing = bucket.list_delimited(&prefix, page).await.map_err(failed)?;
                for entry in listing.objects {
                    let Some((found, parent, at, child)) = layout::ephemeral_indexed(&entry.key)
                    else {
                        continue;
                    };
                    if found != inc
                        || child.tenant != parent.tenant
                        || entry.key != layout::ephemeral_index(inc, parent, at, child)
                        || self.active.lock().unwrap().contains(&child)
                    {
                        continue;
                    }
                    let key = layout::ephemeral_reference(parent, at, inc, child);
                    // A negative observation cannot exclude a late PUT.
                    if bucket::head(bucket, &key).await.map_err(failed)?.is_none() {
                        pending = pending.saturating_add(1);
                        continue;
                    }
                    // Both keys use (parent, at) alone. No epoch is encoded.
                    let origin = Origin { parent, at, epoch: 0 };
                    lifecycle::unrefer_ephemeral(bucket, origin, inc, child)
                        .await
                        .map_err(failed)?;
                }
                if listing.next.is_none() {
                    break;
                }
                if listing.next == after {
                    return Err(failed("reader index listing did not advance"));
                }
                after = listing.next;
            }
        }
        self.debt.store(pending, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        self.publications.active.lock().unwrap().remove(&self.id);
        // The scanner owns unanswered PUTs and excess release work. Bound
        // outstanding deletes even if a whole rack closes during an outage.
        if !self.confirmed {
            return;
        }
        let Some(daemon) = self.daemon.upgrade() else { return };
        let work = self.publications.clone();
        if work
            .releasing
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < 64).then_some(n + 1))
            .is_err()
        {
            return;
        }
        let (bucket, readers, origin, id) =
            (self.bucket.clone(), self.readers.clone(), self.origin, self.id);
        let cleanup = daemon.cleanup_work.track();
        drop(daemon.spawn(async move {
            let _cleanup = cleanup;
            if let Err(err) =
                lifecycle::unrefer_ephemeral(&*bucket, origin, readers.incarnation, id).await
            {
                log::warn!(
                    "cladefsd: releasing reader reference {id}, retrying from its index: {err}"
                );
            }
            work.releasing.fetch_sub(1, Ordering::Relaxed);
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cancelled open left only its index. A negative HEAD cannot prove the
    /// create failed. Once the other reader lets go, a tombstone makes even
    /// a late PUT safe to reap without restarting the daemon.
    #[test]
    fn named_reader_fences_an_unanswered_put_only_when_idle() {
        crate::tests::host();
        let daemon = Daemon::process();
        daemon.block_on(async {
            let bucket = daemon_bucket_on(daemon).unwrap();
            let generation = daemon.versions.initialize(daemon).await.unwrap();
            let held = generation.acquire().await.unwrap();
            let old = held.incarnation;
            let work = &daemon.versions.publications;
            let parent = cladefs_core::host_cell::new_cell(&bucket, 7).await.unwrap();
            let child = cladefs_core::host_cell::new_cell(&bucket, 7).await.unwrap();
            let index = layout::ephemeral_index(old, parent, 42, child);
            let key = layout::ephemeral_reference(parent, 42, old, child);
            work.members.lock().unwrap().insert(layout::ephemeral_bucket(parent));
            bucket.create_reader_reference(&index).await.unwrap();
            generation.clean(work, &bucket).await.unwrap();
            assert!(bucket::head(&*bucket, &index).await.unwrap().is_some());
            assert!(!lifecycle::decommissioned(&*bucket, old, parent).await.unwrap());
            drop(held);
            generation.clean(work, &bucket).await.unwrap();
            assert_ne!(generation.acquire().await.unwrap().incarnation, old);
            assert!(lifecycle::decommissioned(&*bucket, old, parent).await.unwrap());
            assert!(bucket::head(&*bucket, &index).await.unwrap().is_none());
            bucket.create_reader_reference(&key).await.unwrap();
            bucket_cell::collector::collect_cell(&*bucket, parent, 77).await.unwrap();
            assert!(bucket::head(&*bucket, &key).await.unwrap().is_none());
        });
    }
}
