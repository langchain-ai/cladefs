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

/// How long `daemon`'s cells' durable commits wait at most before uploading (`[bucket].upload_interval_secs`,
/// or the uploader's default).
pub(super) fn upload_interval_on(daemon: &Daemon) -> std::time::Duration {
    daemon
        .default_upload_interval
        .get()
        .copied()
        .unwrap_or_else(|| local_cell::upload::Options::default().interval)
}

/// Whether closed segments wake cell uploaders immediately without waiting for `upload_interval`.
pub(super) fn upload_closed() -> bool {
    true
}

/// Makes `bucket` `daemon`'s, before any cell opens: for tests that put themselves between the
/// daemon's cells and their objects.
#[cfg(any(test, madsim))]
pub(super) fn use_bucket_on(daemon: &Arc<Daemon>, bucket: impl Into<Arc<RoutedBucket>>) {
    let bucket = Arc::new(daemon.host.host_cells().routed(bucket.into().for_host()));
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
/// `boot_with_config` via `DiskPool` or explicit `[disk].part_cache_dirs`).
pub(super) async fn open_part_cache_with(
    daemon: &Daemon,
    dirs: &[PathBuf],
    capacity: u64,
    cross_device: bool,
) -> Result<Option<Arc<Cache>>, String> {
    {
        let mut opened =
            daemon.part_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cache) = &*opened {
            return Ok(cache.clone());
        }
        if dirs.is_empty() {
            return Ok(opened.insert(None).clone());
        }
    }
    let cache = if cross_device {
        Cache::open_all_on_cross_device(daemon.host.bucket_host(), dirs, capacity).await
    } else {
        Cache::open_all_on(daemon.host.bucket_host(), dirs, capacity).await
    }
    .map_err(|err| {
        let shown = dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(":");
        format!("part cache ({shown}): {err}")
    })?;
    let mut opened = daemon.part_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = &*opened {
        return Ok(existing.clone());
    }
    Ok(opened.insert(Some(Arc::new(cache))).clone())
}
