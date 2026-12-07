// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's bucket and part-cache handles, owned by [`Daemon`], separated from cell
//! lifecycle and registry (`super::cells`).

use crate::Daemon;
use bucket_cell::cache::Cache;
use bucket_cell::object_bucket::RoutedBucket;
use cladefs_core::Errno;
use std::path::PathBuf;
use std::sync::Arc;

/// What `daemon` did with its bucket so far, if it made it (`metrics`).
pub(super) fn bucket_stats(daemon: &Daemon) -> Option<bucket_cell::object_bucket::Stats> {
    daemon.bucket.get().map(|bucket| bucket.stats())
}

/// cladefs: what `daemon` asked of each bucket, its own and those of other buckets' cells
/// (TASK-633.4), by number (`metrics`).
pub(super) fn bucket_stats_by_bucket(
    daemon: &Daemon,
) -> Vec<(u16, bucket_cell::object_bucket::Stats)> {
    daemon.bucket.get().map(|bucket| bucket.stats_by_bucket()).unwrap_or_default()
}

/// cladefs: the host's configured home bucket (`[bucket].url`), which `daemon`'s cells are kept
/// in: `EIO` if it names none, as the daemon's host must (`crate::bucket::Host`, TASK-45).
pub(crate) fn daemon_bucket_on(daemon: &Arc<Daemon>) -> Result<Arc<RoutedBucket>, Errno> {
    if let Some(bucket) = daemon.bucket.get() {
        return Ok(bucket.clone());
    }
    let host = cladefs_core::bucket::Host::from_host(&daemon.host).map_err(|err| {
        log::error!("cladefsd: {err}");
        Errno::EIO
    })?;
    let bucket = cladefs_core::host_cell::bucket_on(&daemon.host, &host.bucket).map_err(|err| {
        log::error!("cladefsd: bucket.url: {err:#}");
        Errno::EIO
    })?;
    Ok(daemon
        .bucket
        .get_or_init(|| {
            crate::telemetry::watch_stats(Arc::downgrade(daemon), Arc::downgrade(&bucket));
            bucket
        })
        .clone())
}

/// cladefs: installs an already-opened and validated home bucket handle on `daemon` (board 16544)
/// and starts its stats watcher once, returning the canonical handle.
pub(crate) fn install_daemon_bucket_on(
    daemon: &Arc<Daemon>,
    bucket: Arc<RoutedBucket>,
) -> Arc<RoutedBucket> {
    daemon
        .bucket
        .get_or_init(|| {
            crate::telemetry::watch_stats(Arc::downgrade(daemon), Arc::downgrade(&bucket));
            bucket
        })
        .clone()
}

/// Whether the cells opened upload only when something waits for an upload
/// ([`uploads_when_asked`]).
#[cfg(test)]
static UPLOADS_WHEN_ASKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Has the cells opened from now on upload only when something waits for an upload (a fork, a
/// sync, a commit stalled at the lag's bound, the cell closing), never as their interval runs
/// out, as `bucket::fork_faults`' cells do. For tests that set a failpoint to fail once for one
/// cell's work: failpoints are the process's, and another cell's uploader, woken by its
/// interval, would pass it first (TASK-157).
#[cfg(test)]
pub(super) fn uploads_when_asked() {
    UPLOADS_WHEN_ASKED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// How long `daemon`'s cells' durable commits wait at most before uploading (`[bucket].upload_interval_secs`,
/// or the uploader's default; in a test that asked for it, until something waits for an upload).
pub(super) fn upload_interval_on(daemon: &Daemon) -> std::time::Duration {
    #[cfg(test)]
    if UPLOADS_WHEN_ASKED.load(std::sync::atomic::Ordering::Relaxed) {
        return std::time::Duration::MAX;
    }
    daemon
        .default_upload_interval
        .get()
        .copied()
        .unwrap_or_else(|| local_cell::upload::Options::default().interval)
}

/// Whether closed segments wake cell uploaders immediately without waiting for `upload_interval`:
/// true in production, false when a test paused background uploads via [`uploads_when_asked`].
pub(super) fn upload_closed() -> bool {
    #[cfg(test)]
    if UPLOADS_WHEN_ASKED.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    true
}

/// Makes `bucket` `daemon`'s, before any cell opens: for tests that put themselves between the
/// daemon's cells and their objects.
#[cfg(any(test, madsim))]
pub(super) fn use_bucket_on(daemon: &Arc<Daemon>, bucket: impl Into<Arc<RoutedBucket>>) {
    let bucket = bucket.into();
    let url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host)
        .unwrap_or_else(|| "memory:///cells".to_owned());
    cladefs_core::host_cell::use_bucket_on(&daemon.host, &url, bucket.clone());
    assert!(daemon.bucket.set(bucket.clone()).is_ok(), "the daemon has its bucket already");
    crate::telemetry::watch_stats(Arc::downgrade(daemon), Arc::downgrade(&bucket));
}

/// cladefs: `daemon`'s part cache, if it opened one ([`part_cache`]): opening none.
pub(super) fn opened_cache(daemon: &Daemon) -> Option<Arc<Cache>> {
    daemon.part_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone().flatten()
}

/// cladefs: `daemon`'s part cache, if it opened one (`open_part_cache_with`): never reads legacy
/// `CLADEFSD_PART_CACHE` environment variables (board 15645).
pub(super) fn part_cache(daemon: &Daemon) -> Result<Option<Arc<Cache>>, Errno> {
    Ok(opened_cache(daemon))
}

/// Default uncapped part-cache capacity for tests opening a part cache directly.
#[cfg(test)]
pub(super) const DEFAULT_PART_CACHE_BYTES: u64 = u64::MAX;

/// Opens `daemon`'s part cache explicitly over `dirs` with aggregate `capacity` (used by TOML
/// `boot_with_config` via `DiskPool`).
pub(super) fn open_part_cache_with(
    daemon: &Daemon,
    dirs: &[PathBuf],
    capacity: u64,
) -> Result<Option<Arc<Cache>>, String> {
    let mut opened = daemon.part_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(cache) = &*opened {
        return Ok(cache.clone());
    }
    if dirs.is_empty() {
        return Ok(opened.insert(None).clone());
    }
    let cache = local_cell::upload::blocking(|| {
        Cache::open_all_on(daemon.host.bucket_host(), dirs, capacity)
    })
    .map_err(|err| {
        let shown = dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(":");
        format!("part cache ({shown}): {err}")
    })?;
    Ok(opened.insert(Some(Arc::new(cache))).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cladefs: opening the part cache once via `open_part_cache_with` shares one locked cache
    /// across concurrent cells (TASK-67).
    #[test]
    fn cells_opened_at_once_share_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        open_part_cache_with(&daemon, &[dir.path().to_owned()], u64::MAX).unwrap();
        let at_once = std::sync::Barrier::new(16);
        let caches: Vec<_> = std::thread::scope(|scope| {
            let opening: Vec<_> = (0..16)
                .map(|_| {
                    let daemon = &daemon;
                    let at_once = &at_once;
                    scope.spawn(move || {
                        at_once.wait();
                        part_cache(daemon)
                    })
                })
                .collect();
            opening.into_iter().map(|opening| opening.join().unwrap()).collect()
        });
        let first = caches[0].clone().expect("a cache").expect("configured cache");
        for cache in caches {
            let cache = cache.expect("a cache").expect("configured cache");
            assert!(Arc::ptr_eq(&cache, &first), "two caches of one directory");
        }
        assert_eq!(first.capacity(), u64::MAX, "a cache with no budget");
    }

    /// TASK-406.1: the daemon's cache keeps no more than `[disk].cache_cap`.
    #[test]
    fn the_cache_takes_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        open_part_cache_with(&daemon, &[dir.path().to_owned()], 256 << 20).unwrap();
        let cache = part_cache(&daemon).expect("a cache").expect("configured cache");
        assert_eq!(cache.capacity(), 256 << 20);
    }
}
