// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's bucket and part-cache handles, owned by [`Daemon`], separated from cell
//! lifecycle and registry (`super::cells`).

use crate::Daemon;
use bucket_cell::any_bucket::AnyBucket;
use bucket_cell::cache::Cache;
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use cladefs_core::Errno;
use futures::future::{BoxFuture, FutureExt as _};
use local_cell::fast_wal::{DEFAULT_LARGE_EXTENT, FastWalConfig, FastWalOpener};
use local_cell::fast_wal_shared::StreamVersion;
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

/// Opener for cross-AZ fast WAL buckets named in a prior epoch's `head.fast_wal.active` (doc-29).
/// Validates every URL against the host's explicit allowlist (`[fast_wal].bucket` plus optional
/// `[fast_wal].allowed_buckets`) before opening or probing so a corrupted or hostile cold head
/// can never direct takeover to an untrusted endpoint or local path.
struct UrlFastWalOpener {
    allowed: Vec<String>,
}

impl FastWalOpener for UrlFastWalOpener {
    fn is_allowed(&self, url: &str) -> Result<(), String> {
        if self.allowed.iter().any(|allowed| allowed == url) {
            return Ok(());
        }
        Err(format!(
            "refusing untrusted fast WAL bucket {url:?} from cell head (add to \
             [fast_wal].allowed_buckets for cross-AZ takeover)"
        ))
    }

    fn allowed(&self) -> Vec<String> {
        self.allowed.clone()
    }

    fn open(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
        if let Err(msg) = self.is_allowed(url) {
            return async move { Err(msg) }.boxed();
        }
        let url = url.to_owned();
        async move {
            let bucket = Arc::new(ObjectBucket::from_url(&url)?);
            bucket.probed_append(node_local::sim_random_u64().unwrap_or_else(rand::random)).await?;
            Ok(Arc::new(AnyBucket::new(bucket)))
        }
        .boxed()
    }

    fn open_read_only(&self, url: &str) -> BoxFuture<'static, Result<Arc<AnyBucket>, String>> {
        if let Err(msg) = self.is_allowed(url) {
            return async move { Err(msg) }.boxed();
        }
        let url = url.to_owned();
        async move {
            let bucket = Arc::new(ObjectBucket::from_url(&url)?);
            Ok(Arc::new(AnyBucket::new(bucket)))
        }
        .boxed()
    }
}

/// Parses `[fast_wal]` TOML settings into `(bucket_url, large_extent_bytes, allowed_buckets)`.
pub fn fast_wal_from_config(
    cfg: &cladefs_config::FastWalSectionConfig,
) -> Result<Option<(String, u64, Vec<String>)>, String> {
    let bucket = cfg.bucket.as_deref().filter(|url| !url.is_empty()).map(str::to_owned);
    let large_extent = match cfg.large_extent_bytes {
        None => DEFAULT_LARGE_EXTENT,
        Some(_) if bucket.is_none() => {
            return Err("fast_wal.large_extent_bytes is set, but fast_wal.bucket names no bucket"
                .to_owned());
        }
        Some(bytes) if bytes.bytes() == 0 => {
            return Err("fast_wal.large_extent_bytes must be positive".to_owned());
        }
        Some(bytes) => bytes.bytes(),
    };
    let mut allowed: Vec<String> = bucket.iter().cloned().collect();
    // cladefs: a GCS Rapid bucket appends over gRPC (doc-34), but an append or a create there may
    // land in part, which a takeover can't yet recover past: acknowledged commits could be lost
    // until board 16546 makes the fast WAL bound and tolerate them (review 784 #4673).
    // By the URL's scheme as `url::Url` reads it, as the bucket is opened by: in any case
    // (review 792 #4730).
    let gcs = bucket
        .iter()
        .chain(&cfg.allowed_buckets)
        .find(|url| url::Url::parse(url.trim()).is_ok_and(|url| url.scheme() == "gs"));
    if let Some(url) = gcs {
        return Err(format!(
            "fast_wal: {url}: a GCS fast WAL bucket waits on board 16546 (appends that land in \
             part); use an S3 Express One Zone bucket"
        ));
    }
    if !cfg.allowed_buckets.is_empty() {
        if bucket.is_none() {
            return Err(
                "fast_wal.allowed_buckets is set, but fast_wal.bucket names no bucket".to_owned()
            );
        }
        for entry in cfg.allowed_buckets.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if !allowed.iter().any(|existing| existing == entry) {
                allowed.push(entry.to_owned());
            }
        }
    }
    Ok(bucket.map(|url| (url, large_extent, allowed)))
}

/// Opens and append-probes `daemon`'s fast WAL bucket at boot from TOML `[fast_wal]`, failing
/// hard if the backend does not honor offset-checked appends (doc-29, board 15645).
pub(super) async fn open_fast_wal(
    daemon: &Daemon,
    cfg: &cladefs_config::FastWalSectionConfig,
) -> Result<Option<(FastWalConfig, u64)>, String> {
    if let Some(found) = daemon
        .fast_wal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active
        .as_ref()
        .map(|inner| inner.as_ref().map(|s| (s.config.clone(), s.large_extent)))
    {
        return Ok(found);
    }
    let Some((url, large_extent, allowed)) = fast_wal_from_config(cfg)? else {
        daemon.fast_wal.lock().unwrap_or_else(std::sync::PoisonError::into_inner).active =
            Some(None);
        return Ok(None);
    };
    let bucket = Arc::new(
        ObjectBucket::from_url(&url).map_err(|err| format!("fast_wal.bucket: {url}: {err}"))?,
    );
    bucket
        .probed_append(node_local::sim_random_u64().unwrap_or_else(rand::random))
        .await
        .map_err(|err| format!("fast_wal.bucket: {url}: {err}"))?;
    let bucket = Arc::new(AnyBucket::new(bucket));
    let mut config =
        FastWalConfig::new(url.clone(), bucket.clone(), Arc::new(UrlFastWalOpener { allowed }));
    // cladefs: a hub of each stream format, `fast wal` v2 for the cells of buckets at `storage` 5,
    // v3 for those at 6 (doc-33, board 16189), each its own incarnation's streams; their drivers
    // run as one, done when both are.
    let mut drivers = Vec::new();
    for version in [StreamVersion::V2, StreamVersion::V3] {
        let incarnation = node_local::sim_random_u64().unwrap_or_else(rand::random).max(1);
        let clock: local_cell::upload::Clock = Arc::new(|d| Box::pin(tokio::time::sleep(d)));
        let (shared_hub, shared_driver) = local_cell::fast_wal_shared::SharedFastWalHub::new(
            incarnation,
            version,
            url.clone(),
            bucket.clone(),
            local_cell::fast_wal::DEFAULT_MAX_WRITER_APPENDS,
            local_cell::fast_wal::DEFAULT_MAX_SEGMENT_BYTES,
            clock,
        );
        drivers.push(shared_driver);
        config = config.with_shared(shared_hub);
    }
    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    // Install hub + completion watch receiver atomically under one lock BEFORE spawning so
    // concurrent `open_fast_wal` / `stop_fast_wal` callers never leak a driver or await the wrong
    // handle (Hotbed review 624 #3942, review 724 #4465).
    let (installed, result) = {
        let mut slot = daemon.fast_wal.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = &slot.active {
            (false, existing.as_ref().map(|s| (s.config.clone(), s.large_extent)))
        } else {
            let value = Some((config.clone(), large_extent));
            slot.active = Some(Some(crate::daemon::FastWalState {
                config,
                large_extent,
                driver_done: Some(done_rx),
            }));
            (true, value)
        }
    };
    if installed {
        crate::run::Runtime::of(daemon).spawn(async move {
            futures::future::join_all(drivers.into_iter().map(|driver| driver.run())).await;
            // The daemon's stop awaits this; none waiting, nothing to tell.
            let _ = done_tx.send(true);
        });
    } else {
        drop((drivers, done_tx));
    }
    Ok(result)
}

/// Returns `daemon`'s fast WAL configuration, opened at boot from TOML `[fast_wal]` (or injected
/// via `Daemon::use_fast_wal`).
pub(super) fn fast_wal_config(daemon: &Daemon) -> Result<Option<(FastWalConfig, u64)>, Errno> {
    Ok(daemon
        .fast_wal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active
        .as_ref()
        .and_then(|inner| inner.as_ref())
        .map(|s| (s.config.clone(), s.large_extent)))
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

    /// doc-29: a persisted `head.fast_wal.active.bucket` URL is untrusted until matched against the
    /// daemon's configured allowlist (`[fast_wal].bucket` + `[fast_wal].allowed_buckets`).
    #[test]
    fn url_fast_wal_opener_refuses_untrusted_bucket_urls() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let opener = UrlFastWalOpener {
            allowed: vec![
                "s3://fast-az1--use1-az4--x-s3".to_owned(),
                "s3://fast-az2--use1-az5--x-s3".to_owned(),
            ],
        };
        assert!(
            opener
                .is_allowed("file:///tmp/untrusted-fast-wal")
                .unwrap_err()
                .contains("refusing untrusted fast WAL bucket")
        );
        assert!(opener.is_allowed("s3://fast-az2--use1-az5--x-s3").is_ok());
        let err = rt
            .block_on(opener.open("file:///tmp/untrusted-fast-wal"))
            .err()
            .expect("untrusted local file URL must be refused");
        assert!(err.contains("refusing untrusted fast WAL bucket"), "err={err}");
        let err = rt
            .block_on(opener.open("s3://other-zone--use1-az6--x-s3"))
            .err()
            .expect("unlisted zonal bucket URL must be refused");
        assert!(err.contains("[fast_wal].allowed_buckets"), "err={err}");

        // Verify `fast_wal_from_config` parses the allowlist and deduplicates the primary bucket.
        let cfg = cladefs_config::FastWalSectionConfig {
            bucket: Some("s3://fast-az1--use1-az4--x-s3".to_owned()),
            allowed_buckets: vec![
                "s3://fast-az1--use1-az4--x-s3".to_owned(),
                " s3://fast-az2--use1-az5--x-s3 ".to_owned(),
                String::new(),
            ],
            large_extent_bytes: None,
        };
        let parsed = fast_wal_from_config(&cfg).unwrap().unwrap();
        assert_eq!(parsed.0, "s3://fast-az1--use1-az4--x-s3");
        assert_eq!(parsed.1, DEFAULT_LARGE_EXTENT);
        assert_eq!(
            parsed.2,
            vec![
                "s3://fast-az1--use1-az4--x-s3".to_owned(),
                "s3://fast-az2--use1-az5--x-s3".to_owned(),
            ]
        );
    }
}
