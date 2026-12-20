// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Upload runtime, host bucket runtime pool, retry-once initializer ([`Retried`]), and default
//! upload memory budget sizing.

use super::*;

/// Minimum / baseline bytes of objects a host's uploads hold at once: its budget's
/// ([`Runtime::uploads`]).
pub const UPLOAD_BYTES: u64 = 512 << 20;

/// Maximum automatic default upload memory budget on large hosts when `[bucket].upload_memory` is
/// not explicitly configured (board 17253): 4 GiB lets a 128–768 GiB host keep tens of large
/// segments uploading concurrently while staying <= 0.5–3% of host RAM under the single memory
/// budget.
pub const MAX_DEFAULT_UPLOAD_BYTES: u64 = 4 << 30;

/// Computes the default host-wide upload memory budget from available host/daemon memory
/// (board 17253): `host_memory / 32`, clamped to [`UPLOAD_BYTES`]..=[`MAX_DEFAULT_UPLOAD_BYTES`].
/// Preserves the legacy 512 MiB default on hosts <= 16 GiB RAM (and small-RAM tests) while scaling
/// up to 4 GiB on 128+ GiB hosts.
pub fn default_upload_memory_for(host_memory: u64) -> u64 {
    (host_memory / 32).clamp(UPLOAD_BYTES, MAX_DEFAULT_UPLOAD_BYTES)
}

/// What a host gives its cells' uploaders: the runtime they run on, sized by the host, not by
/// how many cells it serves, as each waits on object storage mostly, and does its disk work in
/// `block_in_place`, which leaves the runtime's threads to the others (TASK-34); and the budget of
/// the PUTs of objects they upload, each holding its object's bytes while it goes, bounded in
/// bytes, [`UPLOAD_BYTES`], so that a host whose cells are far behind holds no more than these
/// at once, whatever their number (TASK-79.19), and in number.
///
/// cladefs: and the keys it encrypts and reads under (TASK-411.3): its KMS, if it has one, and the
/// keys its fetchers share, which each cell's are held in while it is open.
#[derive(Clone)]
pub struct Runtime {
    pub handle: tokio::runtime::Handle,
    pub uploads: Arc<Budget>,
    pub keys: keys::Host,
}

/// How many cells' uploaders run on `host`, as it changes: what an extent daemon's drain
/// waits to see none of (cladefs TASK-141.4).
pub fn uploaders_on(host: &crate::Host) -> tokio::sync::watch::Receiver<usize> {
    host.uploaders.subscribe()
}

/// Runs `future` to its end on the calling thread in the context of `host`'s bucket runtime
/// ([`bucket_runtime_on`]).
#[allow(clippy::disallowed_methods, reason = "an outermost entry's wait, as above")]
pub fn block_on_host<F: std::future::Future>(
    host: &crate::Host,
    future: F,
) -> Result<F::Output, Failure> {
    crate::blocks!("upload::block_on");
    let runtime = bucket_runtime_on(host)?;
    // Never reached under madsim, whose one thread `blocks!` refuses to block.
    #[cfg(madsim)]
    return Ok(runtime.block_on(future));
    #[cfg(not(madsim))]
    match tokio::runtime::Handle::try_current().map(|current| current.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => {
            Ok(tokio::task::block_in_place(|| runtime.block_on(future)))
        }
        _ => Ok(runtime.block_on(future)),
    }
}

/// Runs `future` to its end on the process's default host's bucket runtime outside `madsim`
/// ([`block_on_host`]).
#[cfg(not(madsim))]
pub fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, Failure> {
    block_on_host(crate::Host::process(), future)
}

/// Under `madsim`, [`block_on`] panics immediately via `crate::blocks!` (tested by
/// `local_cell/tests/madsim.rs`).
#[cfg(madsim)]
pub fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, Failure> {
    drop(future);
    crate::blocks!("upload::block_on");
    unreachable!()
}

/// cladefs: runs `future` to its end as [`block_on_host`] does, panicking if the runtime can't be
/// made.
pub fn wait_on_host<F: std::future::Future>(host: &crate::Host, future: F) -> F::Output {
    block_on_host(host, future).expect("the bucket runtime")
}

/// cladefs: runs `future` to its end on the process's default host's bucket runtime outside
/// `madsim` ([`wait_on_host`]).
#[cfg(not(madsim))]
pub fn wait_on<F: std::future::Future>(future: F) -> F::Output {
    wait_on_host(crate::Host::process(), future)
}

/// Owns the bucket runtime so it can shut down outside an async worker.
pub(super) struct BuiltRuntime {
    pub(super) runtime: Option<tokio::runtime::Runtime>,
}

impl BuiltRuntime {
    pub(super) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("bucket runtime alive until drop")
    }
}

#[cfg(not(madsim))]
impl Drop for BuiltRuntime {
    fn drop(&mut self) {
        // Dropping a `Host` inside an async context (for example an embedded daemon dropped inside
        // a Tokio runtime or `#[tokio::test]`, board 15907 / review 503 #3187) must not panic in
        // `tokio::runtime::Runtime::drop`; outside a runtime, keep blocking shutdown.
        if tokio::runtime::Handle::try_current().is_ok()
            && let Some(runtime) = self.runtime.take()
        {
            runtime.shutdown_background();
        }
    }
}

/// Per-host bucket Tokio runtime holder, owned by [`crate::Host`].
pub(crate) struct BucketRuntime(Retried<BuiltRuntime>);

impl BucketRuntime {
    pub(crate) const fn new() -> Self {
        Self(Retried::new())
    }
}

/// Computes the worker thread count for the `cladefs bucket` Tokio runtime from host CPU count and
/// an optional `CLADEFSD_BUCKET_THREADS` override (board 15560).
///
/// Preserves the legacy `cpus.clamp(2, 8)` sizing on small hosts (<= 8 cores) so idle RSS and
/// thread budgets stay unchanged, and scales sublinearly (`8 + (cpus - 8) / 2`, capped at 32) on
/// larger multi-core hosts so parallel AEAD decryption, zstd decompression, and `block_in_place`
/// `PartCache` I/O do not starve async bucket/peer networking.
pub fn bucket_runtime_threads_for(cpus: usize, env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override {
        match raw.trim().parse::<usize>() {
            Ok(n) if n >= 1 => return n.clamp(1, 64),
            _ => {
                log::warn!(
                    "cladefs: ignoring invalid CLADEFSD_BUCKET_THREADS={raw:?} (expected integer 1..=64)"
                );
            }
        }
    }
    if cpus <= 8 { cpus.clamp(2, 8) } else { (8 + (cpus - 8) / 2).clamp(2, 32) }
}

/// Worker thread count chosen for the `cladefs bucket` Tokio runtime on `host` (board 15560).
pub fn bucket_runtime_threads_on(host: &crate::Host) -> usize {
    let configured = host.bucket_threads.load(std::sync::atomic::Ordering::Relaxed);
    if configured > 0 {
        return configured.clamp(1, 64);
    }
    bucket_runtime_threads()
}

/// Worker thread count chosen for the `cladefs bucket` Tokio runtime on this host (board 15560).
pub fn bucket_runtime_threads() -> usize {
    let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    bucket_runtime_threads_for(cpus, None)
}

/// cladefs: `host`'s bucket runtime (TASK-34, TASK-449's review, board 15560): every cell's
/// uploader and fetches on `host`, so that one runtime serves every connection to `host`'s
/// buckets. Made at its first need; a making that fails, a thread not spawned, is made anew at the
/// next.
pub(super) fn built_bucket_runtime_on(host: &crate::Host) -> Result<&BuiltRuntime, Failure> {
    host.bucket_runtime.0.get_or_make(|| {
        failing!("upload::bucket_runtime");
        let threads = bucket_runtime_threads_on(host);
        let mut building = tokio::runtime::Builder::new_multi_thread();
        building.worker_threads(threads).thread_name("cladefs bucket");
        // TASK-685.1: madsim's runtime starts no threads of its own.
        #[cfg(not(madsim))]
        building
            .max_blocking_threads(crate::host::FLUSH_TURNS.max(threads.saturating_mul(2)))
            .on_thread_start(crate::shared::prepare_thread);
        let runtime = building
            .enable_all()
            .build()
            .map_err(|err| Failure::local(err, "the bucket runtime"))?;
        Ok(BuiltRuntime { runtime: Some(runtime) })
    })
}

pub fn bucket_runtime_on(host: &crate::Host) -> Result<&tokio::runtime::Runtime, Failure> {
    Ok(built_bucket_runtime_on(host)?.runtime())
}

/// cladefs: the process's default host's bucket runtime outside `madsim` ([`bucket_runtime_on`]).
#[cfg(not(madsim))]
pub fn bucket_runtime() -> Result<&'static tokio::runtime::Runtime, Failure> {
    bucket_runtime_on(crate::Host::process())
}

/// cladefs: a value made at its first need and kept once made, a making that fails keeping
/// nothing: the next need makes it anew (TASK-449's review), one making at a time.
pub(super) struct Retried<T> {
    pub(super) made: std::sync::OnceLock<T>,
    pub(super) making: Mutex<()>,
}

impl<T> Retried<T> {
    const fn new() -> Self {
        Self { made: std::sync::OnceLock::new(), making: Mutex::new(()) }
    }

    pub(super) fn get_or_make<E>(&self, make: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        if let Some(made) = self.made.get() {
            return Ok(made);
        }
        let _making = self.making.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(made) = self.made.get() {
            return Ok(made);
        }
        let made = make()?;
        Ok(self.made.get_or_init(|| made))
    }
}
