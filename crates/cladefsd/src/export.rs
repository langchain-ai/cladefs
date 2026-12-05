// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: remote filesystem exports (`Serve9p`, `ServeNfs`; boards 16073, 16074).
//!
//! Exposes a `Kind::Disk` cell — either the live cell (`version == 0`, writable or read-only) or
//! an immutable version (`version != 0`, always read-only via a temporary O(1) ephemeral fork) —
//! remotely over TCP (plain TCP by default, or mutual TLS when `tls_dir` is configured).
//!
//! Each export runs inside an out-of-process `unkernel` worker (`serve-export-worker.mjs`)
//! connected to a single-cell-scoped VM Unix socket (`Daemon::serve_vm_socket_for_cell`), sharing
//! this daemon's DAX page cache (`ExtentCache` + tenant arena FDs) while isolating XFS parsing
//! inside the Wasm sandbox.

use crate::{Daemon, cells};
use cladefs_config::{Serve9pConfig, ServeNfsConfig};
use cladefs_core::{CellId, Errno};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Remote filesystem protocol served by an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Protocol {
    /// 9P2000.L served by `cladefs-9pd` inside the `unkernel` guest over `AF_VSOCK`.
    NineP,
    /// NFSv4 (v4.0/v4.1/v4.2) served by Linux `knfsd` (`cladefs-nfsd`) inside the `unkernel`
    /// guest over loopback TCP port 2049.
    Nfs4,
}

impl Protocol {
    pub(crate) fn as_worker_str(self) -> &'static str {
        match self {
            Self::NineP => "9p",
            Self::Nfs4 => "nfs4",
        }
    }

    #[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel worker runs under madsim"))]
    pub(crate) fn default_guest_port(self) -> u32 {
        match self {
            Self::NineP => 5640,
            Self::Nfs4 => 2049,
        }
    }
}

/// Uniquely identifies an active export slot: `(cell, version, protocol)`.
/// `version == 0` names the live cell; `version != 0` names an immutable version.
pub(crate) type Key = (CellId, u64, Protocol);

/// Summary of an active export returned by [`serve`] and [`list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exported {
    pub key: Key,
    pub address: String,
    pub read_only: bool,
    pub tls: bool,
    pub connections: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub errors: u64,
}

/// Live traffic counters shared between an export's listener/proxy and `List9pExports`.
#[derive(Default)]
pub(crate) struct Counters {
    pub connections: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub errors: AtomicU64,
}

/// Parameters handed to [`Backend::start`] once `cladefsd` has prepared the cell-scoped VM socket.
#[derive(Clone, Debug)]
#[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel worker runs under madsim"))]
pub(crate) struct Spec {
    pub key: Key,
    /// The cell opened by the worker (live cell when `version == 0`, or temporary ephemeral fork
    /// when `version != 0`).
    pub effective_cell: CellId,
    pub read_only: bool,
    pub listen_addr: String,
    pub vm_socket: PathBuf,
    pub bridge_socket: PathBuf,
    pub tls_dir: Option<PathBuf>,
    pub max_connections: u32,
}

/// Runtime backend that launches and bridges export workers (real `unkernel` or scripted test
/// double).
pub(crate) trait Backend: Send + Sync + 'static {
    fn available(&self, protocol: Protocol) -> bool;
    fn start(&self, spec: Spec) -> Result<Box<dyn Export>, Errno>;
}

/// One live export instance managed by [`State`].
pub(crate) trait Export: Send + Sync + 'static {
    fn address(&self) -> String;
    fn read_only(&self) -> bool;
    fn tls(&self) -> bool;
    fn counters(&self) -> &Counters;
    fn failed(&self) -> Option<Errno>;
    /// Stops the export: returns `EBUSY` if clients are connected and `!force`.
    fn stop(&mut self, force: bool) -> Result<(), Errno>;
}

struct Unavailable;

impl Backend for Unavailable {
    fn available(&self, _: Protocol) -> bool {
        false
    }

    fn start(&self, _: Spec) -> Result<Box<dyn Export>, Errno> {
        Err(Errno::ENOTSUP)
    }
}

#[derive(Default)]
struct Configs {
    nine_p: Option<Serve9pConfig>,
    nfs4: Option<ServeNfsConfig>,
}

/// Daemon-wide remote export registry, configuration, and backend.
pub(crate) struct State {
    slots: Mutex<BTreeMap<Key, Slot>>,
    configs: Mutex<Configs>,
    backend: Mutex<Arc<dyn Backend>>,
    /// Temporary immutable-version export forks whose deletion failed transiently (e.g. `EBUSY`)
    /// and must stay registered in `DiskPool` until deletion succeeds (review 575 #3693).
    pending_fork_deletes: Mutex<Vec<(CellId, PathBuf)>>,
}

type Slot = Arc<tokio::sync::Mutex<Option<ActiveExport>>>;
type Held = tokio::sync::OwnedMutexGuard<Option<ActiveExport>>;

struct ActiveExport {
    export: Box<dyn Export>,
    #[cfg(not(madsim))]
    _vm_socket: Option<crate::VmSocketGuard>,
    temp_dir: Option<PathBuf>,
    temp_fork: Option<(CellId, PathBuf)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            configs: Mutex::new(Configs::default()),
            backend: Mutex::new(Arc::new(Unavailable)),
            pending_fork_deletes: Mutex::default(),
        }
    }
}

impl State {
    /// Installs `[serve_9p]` and `[serve_nfs]` configuration at daemon boot.
    pub(crate) fn configure(&self, serve_9p: Serve9pConfig, serve_nfs: ServeNfsConfig) {
        let any_enabled = serve_9p.enabled || serve_nfs.enabled;
        {
            let mut configs = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
            configs.nine_p = serve_9p.enabled.then_some(serve_9p.clone());
            configs.nfs4 = serve_nfs.enabled.then_some(serve_nfs.clone());
        }
        #[cfg(not(madsim))]
        {
            let backend: Arc<dyn Backend> = if any_enabled {
                Arc::new(real::UnkernelBackend::new(serve_9p, serve_nfs))
            } else {
                Arc::new(Unavailable)
            };
            *self.backend.lock().unwrap_or_else(PoisonError::into_inner) = backend;
        }
        #[cfg(madsim)]
        let _ = any_enabled;
    }

    fn protocol_settings(&self, protocol: Protocol) -> (String, u32, Option<PathBuf>) {
        let configs = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
        match protocol {
            Protocol::NineP => {
                let cfg = configs.nine_p.as_ref();
                let listen = cfg.map_or(Serve9pConfig::DEFAULT_LISTEN, Serve9pConfig::listen);
                let max_conns = cfg
                    .and_then(|c| c.max_connections)
                    .unwrap_or(Serve9pConfig::DEFAULT_MAX_CONNECTIONS);
                let tls_dir = cfg.and_then(|c| c.tls_dir.clone());
                (listen.to_owned(), max_conns, tls_dir)
            }
            Protocol::Nfs4 => {
                let cfg = configs.nfs4.as_ref();
                let listen = cfg.map_or(ServeNfsConfig::DEFAULT_LISTEN, ServeNfsConfig::listen);
                let max_conns = cfg
                    .and_then(|c| c.max_connections)
                    .unwrap_or(ServeNfsConfig::DEFAULT_MAX_CONNECTIONS);
                let tls_dir = cfg.and_then(|c| c.tls_dir.clone());
                (listen.to_owned(), max_conns, tls_dir)
            }
        }
    }

    fn backend(&self) -> Arc<dyn Backend> {
        Arc::clone(&self.backend.lock().unwrap_or_else(PoisonError::into_inner))
    }

    #[cfg(test)]
    pub(crate) fn use_backend(&self, backend: Arc<dyn Backend>) {
        *self.backend.lock().unwrap_or_else(PoisonError::into_inner) = backend;
    }

    async fn hold(&self, key: Key, make: bool) -> Option<(Slot, Held)> {
        loop {
            let slot = {
                let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
                match make {
                    true => Arc::clone(slots.entry(key).or_default()),
                    false => Arc::clone(slots.get(&key)?),
                }
            };
            let held = Arc::clone(&slot).lock_owned().await;
            if self.is_slot(key, &slot) {
                return Some((slot, held));
            }
        }
    }

    fn is_slot(&self, key: Key, slot: &Slot) -> bool {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.get(&key).is_some_and(|kept| Arc::ptr_eq(kept, slot))
    }

    fn forget(&self, key: Key, slot: &Slot, held: &Option<ActiveExport>) {
        if held.is_some() {
            return;
        }
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots.get(&key).is_some_and(|kept| Arc::ptr_eq(kept, slot)) {
            slots.remove(&key);
        }
    }

    fn all(&self) -> Vec<(Key, Slot)> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.iter().map(|(k, s)| (*k, Arc::clone(s))).collect()
    }
}

impl ActiveExport {
    fn summary(&self, key: Key) -> Exported {
        let c = self.export.counters();
        Exported {
            key,
            address: self.export.address(),
            read_only: self.export.read_only(),
            tls: self.export.tls(),
            // Read with Acquire to match the AcqRel increments/decrements on active connections.
            connections: c.connections.load(Ordering::Acquire),
            bytes_sent: c.bytes_sent.load(Ordering::Relaxed),
            bytes_received: c.bytes_received.load(Ordering::Relaxed),
            errors: c.errors.load(Ordering::Relaxed),
        }
    }
}

/// Starts (or returns an existing idempotent) remote export for `key`.
pub(crate) async fn serve(
    daemon: &Arc<Daemon>,
    key: Key,
    read_only: bool,
    listen_override: Option<String>,
) -> Result<Exported, cells::CellError> {
    if key.0.id == 0 {
        return Err(Errno::EINVAL.into());
    }
    let read_only = read_only || key.1 != 0;
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let task = daemon.spawn(async move {
        let _cleanup = cleanup;
        let (slot, mut active) = work.exports.hold(key, true).await.expect("slot created");
        let res = serve_held(&work, key, read_only, listen_override, &mut active).await;
        work.exports.forget(key, &slot, &active);
        res
    });
    task.await.unwrap_or_else(|err| {
        log::error!("cladefsd: serving export: {err}");
        Err(Errno::EIO.into())
    })
}

async fn serve_held(
    daemon: &Arc<Daemon>,
    key: Key,
    read_only: bool,
    listen_override: Option<String>,
    slot: &mut Option<ActiveExport>,
) -> Result<Exported, cells::CellError> {
    if let Some(errno) = slot.as_ref().and_then(|a| a.export.failed()) {
        log::warn!(
            "cladefsd: export {:?} of {} (version {:x}) failed ({errno}): restarting",
            key.2,
            key.0,
            key.1
        );
        let _ = tear_down(daemon, slot, true).await;
    }
    let _ = retry_pending_fork_deletes(daemon).await;
    if let Some(existing) = slot.as_ref() {
        if existing.export.read_only() != read_only {
            return Err(Errno::EBUSY.into());
        }
        return Ok(existing.summary(key));
    }
    if crate::drain::draining(daemon) {
        return Err(Errno::EBUSY.into());
    }
    let started = start_now(daemon, key, read_only, listen_override).await?;
    let summary = slot.insert(started).summary(key);
    if crate::drain::draining(daemon) {
        let _ = tear_down(daemon, slot, true).await;
        return Err(Errno::EBUSY.into());
    }
    Ok(summary)
}

/// Stops an active export (`EBUSY` while clients are connected unless `force`).
pub(crate) async fn stop(daemon: &Arc<Daemon>, key: Key, force: bool) -> Result<(), Errno> {
    if key.0.id == 0 {
        return Err(Errno::EINVAL);
    }
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let task = daemon.spawn(async move {
        let _cleanup = cleanup;
        let (slot, mut active) = work.exports.hold(key, false).await.ok_or(Errno::ENOENT)?;
        let res = tear_down(&work, &mut active, force).await;
        work.exports.forget(key, &slot, &active);
        res
    });
    task.await.unwrap_or_else(|err| {
        log::error!("cladefsd: stopping export: {err}");
        Err(Errno::EIO)
    })
}

/// Lists all active exports matching `protocol`.
pub(crate) fn list(daemon: &Daemon, protocol: Protocol) -> Vec<Exported> {
    daemon
        .exports
        .all()
        .into_iter()
        .filter(|(key, _)| key.2 == protocol)
        .filter_map(|(key, slot)| {
            let guard = slot.try_lock().ok()?;
            let active = guard.as_ref().filter(|a| a.export.failed().is_none())?;
            Some(active.summary(key))
        })
        .collect()
}

/// Stops every active export cleanly during daemon drain (called *before* VM sockets close so
/// `unkernel` workers can commit dirty pages cleanly).
pub(crate) async fn stop_all(daemon: &Arc<Daemon>) -> usize {
    let mut failed = 0;
    for (key, _) in daemon.exports.all() {
        match stop(daemon, key, true).await {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(errno) => {
                log::error!(
                    "cladefsd: draining: stopping {:?} export of {} (version {:x}): {errno}",
                    key.2,
                    key.0,
                    key.1
                );
                failed += 1;
            }
        }
    }
    failed += retry_pending_fork_deletes(daemon).await;
    failed
}

/// Number of active exports across all protocols.
pub(crate) fn count(daemon: &Daemon) -> usize {
    daemon.exports.all().len()
}

async fn tear_down(
    daemon: &Arc<Daemon>,
    slot: &mut Option<ActiveExport>,
    force: bool,
) -> Result<(), Errno> {
    let Some(mut active) = slot.take() else {
        return Err(Errno::ENOENT);
    };
    let stopped = cells::blocking(move || {
        let res = active.export.stop(force);
        Ok((active, res))
    })
    .await;
    match stopped {
        Ok((active, Ok(()))) => {
            cleanup_resources(daemon, active).await;
            Ok(())
        }
        Ok((active, Err(errno))) => {
            // Preserve the live export only when a non-forced stop refused due to active clients
            // and the worker is still healthy. If teardown ran and failed (e.g. unmount or disk
            // commit failure, review 575 #3684), still release sockets/temp-dir/forks while
            // propagating the durability error to `Stop*` and `drain`.
            if !force && errno == Errno::EBUSY && active.export.failed().is_none() {
                *slot = Some(active);
            } else {
                cleanup_resources(daemon, active).await;
            }
            Err(errno)
        }
        Err(errno) => Err(errno),
    }
}

async fn cleanup_resources(daemon: &Arc<Daemon>, active: ActiveExport) {
    let ActiveExport {
        export,
        #[cfg(not(madsim))]
        _vm_socket,
        temp_dir,
        temp_fork,
    } = active;
    // Drop export first, then the cell-scoped VM socket, then delete any temporary ephemeral fork.
    drop(export);
    #[cfg(not(madsim))]
    drop(_vm_socket);
    if let Some((fork_id, fork_path)) = temp_fork {
        delete_temp_fork_or_queue(daemon, fork_id, fork_path).await;
    }
    if let Some(dir) = temp_dir {
        // Real host temp directory for private worker sockets, outside the simulation.
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Retries deletion of a temporary immutable-version export fork on transient `EBUSY`, keeping the
/// cell registered in `DiskPool` and queued for retry if deletion still fails (review 575 #3693).
async fn delete_temp_fork_or_queue(daemon: &Arc<Daemon>, fork_id: CellId, fork_path: PathBuf) {
    if try_delete_temp_fork(daemon, fork_id, &fork_path).await {
        return;
    }
    daemon
        .exports
        .pending_fork_deletes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((fork_id, fork_path));
}

async fn try_delete_temp_fork(daemon: &Arc<Daemon>, fork_id: CellId, fork_path: &PathBuf) -> bool {
    for attempt in 0..20u32 {
        match cells::delete(daemon, fork_path.clone()).await {
            Ok(()) | Err(Errno::ENOENT) => {
                if let Some(pool) = daemon.disk_pool() {
                    pool.forget_cell(fork_id);
                }
                return true;
            }
            Err(Errno::EBUSY) if attempt < 19 => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(errno) => {
                log::warn!(
                    "cladefsd: deleting temporary export fork {fork_id} failed ({errno}); \
                     keeping fork registered for retry"
                );
                return false;
            }
        }
    }
    false
}

async fn retry_pending_fork_deletes(daemon: &Arc<Daemon>) -> usize {
    let pending = {
        let mut guard =
            daemon.exports.pending_fork_deletes.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            return 0;
        }
        std::mem::take(&mut *guard)
    };
    let mut still_pending = Vec::new();
    for (fork_id, fork_path) in pending {
        if !try_delete_temp_fork(daemon, fork_id, &fork_path).await {
            still_pending.push((fork_id, fork_path));
        }
    }
    let remaining = still_pending.len();
    if !still_pending.is_empty() {
        daemon
            .exports
            .pending_fork_deletes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(still_pending);
    }
    remaining
}

async fn start_now(
    daemon: &Arc<Daemon>,
    key: Key,
    read_only: bool,
    listen_override: Option<String>,
) -> Result<ActiveExport, cells::CellError> {
    let backend = daemon.exports.backend();
    if !backend.available(key.2) {
        return Err(Errno::ENOTSUP.into());
    }
    let (default_listen, max_connections, tls_dir) = daemon.exports.protocol_settings(key.2);
    let listen_addr = listen_override.filter(|s| !s.is_empty()).unwrap_or(default_listen);

    // Prepare temporary runtime directory for private Unix sockets (`vm.sock` + `bridge.sock`).
    let runtime_dir = make_export_dir(key)?;
    let vm_socket = runtime_dir.join("vm.sock");
    let bridge_socket = runtime_dir.join("bridge.sock");

    // For `version != 0`, create an O(1) temporary ephemeral fork so immutable versions can be
    // exported read-only without mutating or conflicting with the live cell.
    let (effective_cell, temp_fork) = if key.1 != 0 {
        let Some(pool) = daemon.disk_pool().cloned() else {
            // Real host temp directory, outside the simulation.
            let _ = std::fs::remove_dir_all(&runtime_dir);
            return Err(Errno::ENOTSUP.into());
        };
        let disk = match pool.pick_disk() {
            Ok(d) => d,
            Err(errno) => {
                // Real host temp directory, outside the simulation.
                let _ = std::fs::remove_dir_all(&runtime_dir);
                return Err(errno.into());
            }
        };
        let dest_tenant = key.0.tenant;
        let tenant_dir = match cells::blocking(move || {
            crate::disks::DiskPool::ensure_tenant_dir(&disk, dest_tenant)
        })
        .await
        {
            Ok(dir) => dir,
            Err(errno) => {
                // Real host temp directory, outside the simulation.
                let _ = std::fs::remove_dir_all(&runtime_dir);
                return Err(errno.into());
            }
        };
        let explicit_tenant = (dest_tenant != 0).then_some(dest_tenant);
        match cells::fork_ephemeral_of_version_in(daemon, key.0, key.1, tenant_dir, explicit_tenant)
            .await
        {
            Ok((fork_id, fork_path)) => {
                pool.register_cell(fork_id, fork_path.clone());
                (fork_id, Some((fork_id, fork_path)))
            }
            Err(err) => {
                // Real host temp directory, outside the simulation.
                let _ = std::fs::remove_dir_all(&runtime_dir);
                return Err(err);
            }
        }
    } else {
        (key.0, None)
    };

    // Bind a per-export VM socket scoped strictly to `effective_cell` (only when a disk pool is
    // present; scripted unit tests without a disk pool skip the real Unix socket).
    #[cfg(not(madsim))]
    let vm_guard = if daemon.disk_pool().is_some() {
        match daemon.serve_vm_socket_for_cell(effective_cell, vm_socket.clone(), None, None).await {
            Ok(guard) => Some(guard),
            Err(errno) => {
                cleanup_temp_fork(daemon, temp_fork).await;
                // Real host temp directory, outside the simulation.
                let _ = std::fs::remove_dir_all(&runtime_dir);
                return Err(errno.into());
            }
        }
    } else {
        None
    };

    let spec = Spec {
        key,
        effective_cell,
        read_only,
        listen_addr,
        vm_socket,
        bridge_socket,
        tls_dir,
        max_connections,
    };
    let started = cells::blocking(move || backend.start(spec)).await;
    match started {
        Ok(export) => Ok(ActiveExport {
            export,
            #[cfg(not(madsim))]
            _vm_socket: vm_guard,
            temp_dir: Some(runtime_dir),
            temp_fork,
        }),
        Err(errno) => {
            #[cfg(not(madsim))]
            drop(vm_guard);
            cleanup_temp_fork(daemon, temp_fork).await;
            // Real host temp directory, outside the simulation.
            let _ = std::fs::remove_dir_all(&runtime_dir);
            Err(errno.into())
        }
    }
}

async fn cleanup_temp_fork(daemon: &Arc<Daemon>, temp_fork: Option<(CellId, PathBuf)>) {
    if let Some((fork_id, fork_path)) = temp_fork {
        delete_temp_fork_or_queue(daemon, fork_id, fork_path).await;
    }
}

fn make_export_dir(key: Key) -> Result<PathBuf, Errno> {
    #[cfg(unix)]
    {
        // Real host temp directory metadata check, outside the simulation.
        use std::os::unix::ffi::OsStringExt as _;
        use std::os::unix::fs::MetadataExt as _;

        // Atomic exclusive `0o700` directory creation via `mkdtemp(3)` + `lstat` ownership/mode
        // verification before binding private worker sockets (review 575 #3685).
        let template =
            std::env::temp_dir().join(format!("cladefs-export-{}-XXXXXX", key.2.as_worker_str()));
        let mut bytes = template.into_os_string().into_vec();
        bytes.push(0);
        // SAFETY: `bytes` is a mutable NUL-terminated template ending in `XXXXXX`.
        let ptr = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
        if ptr.is_null() {
            let raw = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            return Err(Errno::from_raw(raw));
        }
        bytes.pop();
        let dir = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        // Real host temp directory verification, outside the simulation.
        let meta = std::fs::symlink_metadata(&dir).map_err(|_| Errno::EIO)?;
        // SAFETY: `geteuid` has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_dir() || meta.uid() != euid || (meta.mode() & 0o7777) != 0o700 {
            // Real host temp directory cleanup, outside the simulation.
            let _ = std::fs::remove_dir(&dir);
            return Err(Errno::EACCES);
        }
        Ok(dir)
    }
    #[cfg(not(unix))]
    {
        let _ = key;
        Err(Errno::ENOTSUP)
    }
}

#[cfg(not(madsim))]
mod real {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI32};
    use std::time::{Duration, Instant};

    const START_TIMEOUT: Duration = Duration::from_secs(60);
    const STOP_TIMEOUT: Duration = Duration::from_secs(15);
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_WORKER_REPLY_BYTES: usize = 64 * 1024;

    /// Serializes client connection admission with non-forced `Stop*` idle checks (review 575
    /// #3691).
    struct Admission {
        accepting: bool,
        active_conns: u64,
    }

    pub(super) struct WorkerRpcError {
        pub(super) errno: Errno,
        pub(super) message: String,
    }

    impl std::fmt::Display for WorkerRpcError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} ({})", self.message, self.errno)
        }
    }

    /// Bounded non-blocking incremental JSON-line reader for worker stdout (review 575 #3692).
    pub(super) struct LineReader {
        stdout: ChildStdout,
        buf: Vec<u8>,
    }

    impl LineReader {
        pub(super) fn new(stdout: ChildStdout) -> Result<Self, Errno> {
            set_fd_nonblocking(stdout.as_raw_fd())?;
            Ok(Self { stdout, buf: Vec::new() })
        }

        pub(super) fn read_line_timeout(
            &mut self,
            timeout: Duration,
        ) -> Result<String, WorkerRpcError> {
            let deadline = Instant::now() + timeout;
            let fd = self.stdout.as_raw_fd();
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
                    return String::from_utf8(line_bytes).map_err(|e| WorkerRpcError {
                        errno: Errno::EIO,
                        message: format!("worker stdout is not UTF-8: {e}"),
                    });
                }
                if self.buf.len() >= MAX_WORKER_REPLY_BYTES {
                    return Err(WorkerRpcError {
                        errno: Errno::EIO,
                        message: format!(
                            "worker reply exceeded {MAX_WORKER_REPLY_BYTES} bytes without newline"
                        ),
                    });
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(WorkerRpcError {
                        errno: Errno::ETIMEDOUT,
                        message: format!("timed out waiting for worker reply after {timeout:?}"),
                    });
                }
                let ms = rem.as_millis().min(200) as libc::c_int;
                let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
                let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(WorkerRpcError { errno: errno_of(&err), message: err.to_string() });
                }
                if rc == 0 {
                    continue;
                }
                loop {
                    let room = MAX_WORKER_REPLY_BYTES.saturating_sub(self.buf.len());
                    if room == 0 {
                        return Err(WorkerRpcError {
                            errno: Errno::EIO,
                            message: format!(
                                "worker reply exceeded {MAX_WORKER_REPLY_BYTES} bytes without newline"
                            ),
                        });
                    }
                    let want = room.min(chunk.len());
                    match self.stdout.read(&mut chunk[..want]) {
                        Ok(0) => {
                            if !self.buf.is_empty() {
                                let tail = std::mem::take(&mut self.buf);
                                return String::from_utf8(tail).map_err(|e| WorkerRpcError {
                                    errno: Errno::EIO,
                                    message: format!("worker stdout is not UTF-8: {e}"),
                                });
                            }
                            return Err(WorkerRpcError {
                                errno: Errno::EIO,
                                message: "worker closed stdout before replying".to_owned(),
                            });
                        }
                        Ok(n) => {
                            self.buf.extend_from_slice(&chunk[..n]);
                            if self.buf.contains(&b'\n') {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(WorkerRpcError {
                                errno: errno_of(&e),
                                message: e.to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    fn set_fd_nonblocking(fd: libc::c_int) -> Result<(), Errno> {
        // SAFETY: `fcntl(F_GETFL)` on a valid descriptor has no preconditions.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(errno_of(&std::io::Error::last_os_error()));
        }
        // SAFETY: `fcntl(F_SETFL)` with `O_NONBLOCK` on a valid descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(errno_of(&std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) struct UnkernelBackend {
        serve_9p: Serve9pConfig,
        serve_nfs: ServeNfsConfig,
        handshake_timeout: Duration,
        start_timeout: Duration,
        stop_timeout: Duration,
    }

    impl UnkernelBackend {
        pub(super) fn new(serve_9p: Serve9pConfig, serve_nfs: ServeNfsConfig) -> Self {
            Self {
                serve_9p,
                serve_nfs,
                handshake_timeout: HANDSHAKE_TIMEOUT,
                start_timeout: START_TIMEOUT,
                stop_timeout: STOP_TIMEOUT,
            }
        }

        #[cfg(test)]
        pub(super) fn with_timeouts(
            mut self,
            handshake: Duration,
            start: Duration,
            stop: Duration,
        ) -> Self {
            self.handshake_timeout = handshake;
            self.start_timeout = start;
            self.stop_timeout = stop;
            self
        }
    }

    impl Backend for UnkernelBackend {
        fn available(&self, protocol: Protocol) -> bool {
            match protocol {
                Protocol::NineP => self.serve_9p.enabled,
                Protocol::Nfs4 => self.serve_nfs.enabled,
            }
        }

        fn start(&self, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            let (section, runtime, guest_9pd_bin, guest_nfsd_bin, nfs_threads) = match spec.key.2 {
                Protocol::NineP => {
                    let bin = self.serve_9p.guest_9pd_bin.clone().ok_or_else(|| {
                        log::error!("cladefsd: serve_9p.guest_9pd_bin is required");
                        Errno::ENOTSUP
                    })?;
                    ("serve_9p", &self.serve_9p.runtime, Some(bin), None, None)
                }
                Protocol::Nfs4 => {
                    let bin = self.serve_nfs.guest_nfsd_bin.clone().ok_or_else(|| {
                        log::error!("cladefsd: serve_nfs.guest_nfsd_bin is required");
                        Errno::ENOTSUP
                    })?;
                    (
                        "serve_nfs",
                        &self.serve_nfs.runtime,
                        None,
                        Some(bin),
                        Some(self.serve_nfs.threads()),
                    )
                }
            };

            let tls_cfg = match &spec.tls_dir {
                Some(dir) => Some(load_mtls_server_config(dir).map_err(|err| {
                    log::error!("cladefsd: loading {section} mTLS from {}: {err}", dir.display());
                    Errno::EINVAL
                })?),
                None => None,
            };

            let node_bin = runtime.node_bin.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.node_bin is required");
                Errno::ENOTSUP
            })?;
            let unkernel_dir = runtime.unkernel_dir.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.unkernel_dir is required");
                Errno::ENOTSUP
            })?;
            let kernel = runtime.kernel.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.kernel is required");
                Errno::ENOTSUP
            })?;
            let initrd = runtime.initrd.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.initrd is required");
                Errno::ENOTSUP
            })?;
            let worker_script = runtime.worker_script.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.worker_script is required");
                Errno::ENOTSUP
            })?;

            // Bind TCP listener before spawning worker so invalid bind addresses fail immediately.
            let listener = TcpListener::bind(&spec.listen_addr).map_err(|err| {
                log::warn!("cladefsd: binding export listener {}: {err}", spec.listen_addr);
                errno_of(&err)
            })?;
            let bound_addr = listener.local_addr().map_err(|err| errno_of(&err))?.to_string();
            listener.set_nonblocking(true).map_err(|err| errno_of(&err))?;

            let mut cmd = Command::new(&node_bin);
            cmd.arg(&worker_script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            if let Some(addon) = &runtime.addon_path {
                cmd.env("CLADEFS_NODE_DAX_ADDON", addon);
            }
            let mut child = cmd.spawn().map_err(|err| {
                log::error!("cladefsd: spawning unkernel export worker: {err}");
                errno_of(&err)
            })?;
            let mut stdin = child.stdin.take().ok_or(Errno::EIO)?;
            let mut stdout = LineReader::new(child.stdout.take().ok_or(Errno::EIO)?)?;

            let start_req = serde_json::json!({
                "id": 1,
                "op": "start",
                "params": {
                    "protocol": spec.key.2.as_worker_str(),
                    "unkernelDir": unkernel_dir.to_string_lossy(),
                    "kernel": kernel.to_string_lossy(),
                    "initrd": initrd.to_string_lossy(),
                    "memoryMiB": runtime.memory_mib.unwrap_or(512),
                    "cladefsSocket": spec.vm_socket.to_string_lossy(),
                    "tenant": spec.effective_cell.tenant.to_string(),
                    "cell": spec.effective_cell.id.to_string(),
                    "readOnly": spec.read_only,
                    "bridgeSocket": spec.bridge_socket.to_string_lossy(),
                    "guest9pdBin": guest_9pd_bin.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "guestNfsdBin": guest_nfsd_bin.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "nfsThreads": nfs_threads,
                    "guestPort": spec.key.2.default_guest_port(),
                }
            });
            if let Err(err) = worker_rpc(&mut stdin, &mut stdout, &start_req, self.start_timeout) {
                log::error!("cladefsd: unkernel export start failed: {err}");
                let _ = child.kill();
                let _ = child.wait();
                // Preserve typed errno reported by the worker (e.g. `EBUSY` when the live cell is
                // already open in a VM; review 575 #3705).
                return Err(err.errno);
            }

            let counters = Arc::new(Counters::default());
            let admission = Arc::new(Mutex::new(Admission { accepting: true, active_conns: 0 }));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let failed = Arc::new(AtomicI32::new(0));
            let has_tls = tls_cfg.is_some();
            let handshake_timeout = self.handshake_timeout;

            let accept_thread = {
                let counters = Arc::clone(&counters);
                let admission = Arc::clone(&admission);
                let stop_flag = Arc::clone(&stop_flag);
                let bridge_socket = spec.bridge_socket.clone();
                let max_conns = u64::from(spec.max_connections);
                // Real host accept-loop thread for unkernel TCP proxy, outside the simulation.
                std::thread::Builder::new()
                    .name(format!("export-{}", spec.key.2.as_worker_str()))
                    .spawn(move || {
                        run_accept_loop(
                            listener,
                            bridge_socket,
                            tls_cfg,
                            max_conns,
                            handshake_timeout,
                            counters,
                            admission,
                            stop_flag,
                        );
                    })
                    .map_err(|err| {
                        let _ = child.kill();
                        let _ = child.wait();
                        errno_of(&err)
                    })?
            };

            Ok(Box::new(LiveExport {
                address: bound_addr,
                read_only: spec.read_only,
                tls: has_tls,
                counters,
                admission,
                stop_flag,
                stop_timeout: self.stop_timeout,
                failed,
                accept_thread: Some(accept_thread),
                worker: Mutex::new(Some(WorkerProc { child, stdin, stdout })),
            }))
        }
    }

    struct WorkerProc {
        child: Child,
        stdin: ChildStdin,
        stdout: LineReader,
    }

    struct LiveExport {
        address: String,
        read_only: bool,
        tls: bool,
        counters: Arc<Counters>,
        admission: Arc<Mutex<Admission>>,
        stop_flag: Arc<AtomicBool>,
        stop_timeout: Duration,
        failed: Arc<AtomicI32>,
        accept_thread: Option<std::thread::JoinHandle<()>>,
        worker: Mutex<Option<WorkerProc>>,
    }

    impl Export for LiveExport {
        fn address(&self) -> String {
            self.address.clone()
        }

        fn read_only(&self) -> bool {
            self.read_only
        }

        fn tls(&self) -> bool {
            self.tls
        }

        fn counters(&self) -> &Counters {
            &self.counters
        }

        fn failed(&self) -> Option<Errno> {
            let raw = self.failed.load(Ordering::Acquire);
            if raw != 0 {
                return Some(Errno::from_raw(raw));
            }
            if let Ok(mut guard) = self.worker.try_lock()
                && let Some(proc) = guard.as_mut()
                && matches!(proc.child.try_wait(), Ok(Some(_)))
            {
                self.failed.store(Errno::EIO.raw(), Ordering::Release);
                return Some(Errno::EIO);
            }
            None
        }

        fn stop(&mut self, force: bool) -> Result<(), Errno> {
            // Atomically check active clients and close admission so a racing accept cannot sneak
            // past an unforced `Stop*` check (review 575 #3691).
            {
                let mut adm = self.admission.lock().unwrap_or_else(PoisonError::into_inner);
                if !force && adm.active_conns > 0 {
                    return Err(Errno::EBUSY);
                }
                adm.accepting = false;
                self.stop_flag.store(true, Ordering::Release);
            }
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
            let worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take();
            let mut stop_err: Option<Errno> = None;
            if let Some(mut proc) = worker {
                let stop_req = serde_json::json!({ "id": 2, "op": "stop", "params": {} });
                if let Err(err) =
                    worker_rpc(&mut proc.stdin, &mut proc.stdout, &stop_req, self.stop_timeout)
                {
                    log::error!("cladefsd: graceful stop of unkernel export worker failed: {err}");
                    stop_err = Some(err.errno);
                    let _ = proc.child.kill();
                }
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match proc.child.try_wait() {
                        Ok(Some(status)) => {
                            if !status.success() {
                                log::error!(
                                    "cladefsd: unkernel export worker exited unsuccessfully: {status}"
                                );
                                stop_err.get_or_insert(Errno::EIO);
                            }
                            break;
                        }
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        _ => {
                            let _ = proc.child.kill();
                            let _ = proc.child.wait();
                            stop_err.get_or_insert(Errno::EIO);
                            break;
                        }
                    }
                }
            }
            // Propagate durability/unmount/commit failures to `Stop*` and `drain` instead of
            // returning `Ok(())` (review 575 #3684).
            if let Some(errno) = stop_err {
                self.failed.store(errno.raw(), Ordering::Release);
                return Err(errno);
            }
            Ok(())
        }
    }

    impl Drop for LiveExport {
        fn drop(&mut self) {
            let _ = self.stop(true);
        }
    }

    fn parse_worker_errno(val: Option<&serde_json::Value>) -> Errno {
        let Some(val) = val else {
            return Errno::EIO;
        };
        if let Some(raw) = val.as_i64()
            && let Ok(code) = i32::try_from(raw)
            && code > 0
        {
            return Errno::from_raw(code);
        }
        match val.as_str() {
            Some("EBUSY") => Errno::EBUSY,
            Some("ENOENT") => Errno::ENOENT,
            Some("EACCES") => Errno::EACCES,
            Some("EPERM") => Errno::EPERM,
            Some("EINVAL") => Errno::EINVAL,
            Some("ENOSPC") => Errno::ENOSPC,
            Some("ENOTSUP" | "EOPNOTSUPP") => Errno::ENOTSUP,
            Some("EROFS") => Errno::EROFS,
            Some("EEXIST") => Errno::EEXIST,
            Some("ETIMEDOUT") => Errno::ETIMEDOUT,
            Some("EIO") => Errno::EIO,
            _ => Errno::EIO,
        }
    }

    pub(super) fn worker_rpc(
        stdin: &mut ChildStdin,
        stdout: &mut LineReader,
        req: &serde_json::Value,
        timeout: Duration,
    ) -> Result<(), WorkerRpcError> {
        let mut line = serde_json::to_string(req)
            .map_err(|e| WorkerRpcError { errno: Errno::EINVAL, message: e.to_string() })?;
        line.push('\n');
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| WorkerRpcError { errno: errno_of(&e), message: e.to_string() })?;
        stdin
            .flush()
            .map_err(|e| WorkerRpcError { errno: errno_of(&e), message: e.to_string() })?;

        let resp = stdout.read_line_timeout(timeout)?;
        let parsed: serde_json::Value = serde_json::from_str(resp.trim()).map_err(|e| {
            WorkerRpcError { errno: Errno::EIO, message: format!("bad worker JSON: {e}") }
        })?;
        if parsed.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            return Ok(());
        }
        let msg = parsed
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown worker error")
            .to_owned();
        let errno = parse_worker_errno(parsed.get("errno"));
        Err(WorkerRpcError { errno, message: msg })
    }

    #[allow(clippy::too_many_arguments, reason = "internal worker accept loop")]
    fn run_accept_loop(
        listener: TcpListener,
        bridge_socket: PathBuf,
        tls_cfg: Option<Arc<rustls::ServerConfig>>,
        max_conns: u64,
        handshake_timeout: Duration,
        counters: Arc<Counters>,
        admission: Arc<Mutex<Admission>>,
        stop_flag: Arc<AtomicBool>,
    ) {
        let mut conns = Vec::new();
        while !stop_flag.load(Ordering::Acquire) {
            let mut pfd =
                libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc <= 0 {
                continue;
            }
            let Ok((tcp, _)) = listener.accept() else {
                continue;
            };
            {
                let mut adm = admission.lock().unwrap_or_else(PoisonError::into_inner);
                if !adm.accepting {
                    drop(tcp);
                    break;
                }
                if adm.active_conns >= max_conns {
                    counters.errors.fetch_add(1, Ordering::Relaxed);
                    drop(tcp);
                    continue;
                }
                adm.active_conns += 1;
                counters.connections.store(adm.active_conns, Ordering::Release);
            }
            let _ = tcp.set_nodelay(true);
            let bridge_socket = bridge_socket.clone();
            let tls_cfg = tls_cfg.clone();
            let conn_counters = Arc::clone(&counters);
            let conn_admission = Arc::clone(&admission);
            let stop_conn = Arc::clone(&stop_flag);
            // Real host per-connection proxy thread for unkernel TCP bridge, outside the simulation.
            if let Ok(handle) =
                std::thread::Builder::new().name("export-conn".into()).spawn(move || {
                    struct ConnGuard(Arc<Mutex<Admission>>, Arc<Counters>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            let mut adm = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                            adm.active_conns = adm.active_conns.saturating_sub(1);
                            self.1.connections.store(adm.active_conns, Ordering::Release);
                        }
                    }
                    let _guard = ConnGuard(conn_admission, Arc::clone(&conn_counters));
                    if let Err(err) = proxy_connection(
                        tcp,
                        &bridge_socket,
                        tls_cfg,
                        handshake_timeout,
                        &conn_counters,
                        &stop_conn,
                    ) {
                        log::debug!("cladefsd: export client proxy ended: {err}");
                    }
                })
            {
                conns.push(handle);
            } else {
                let mut adm = admission.lock().unwrap_or_else(PoisonError::into_inner);
                adm.active_conns = adm.active_conns.saturating_sub(1);
                counters.connections.store(adm.active_conns, Ordering::Release);
            }
            conns.retain(|h: &std::thread::JoinHandle<()>| !h.is_finished());
        }
        for handle in conns {
            let _ = handle.join();
        }
    }

    fn proxy_connection(
        mut tcp: TcpStream,
        bridge_socket: &Path,
        tls_cfg: Option<Arc<rustls::ServerConfig>>,
        handshake_timeout: Duration,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        tcp.set_nonblocking(true)?;
        match tls_cfg {
            None => {
                let unix = UnixStream::connect(bridge_socket)?;
                unix.set_nonblocking(true)?;
                proxy_plain(tcp, unix, counters, stop_flag)
            }
            Some(cfg) => {
                let mut conn = rustls::ServerConnection::new(cfg)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                conn.set_buffer_limit(Some(256 * 1024));
                // Complete and authenticate the mTLS handshake within `handshake_timeout` BEFORE
                // opening the guest bridge socket (review 575 #3690).
                complete_tls_handshake(
                    &mut tcp,
                    &mut conn,
                    handshake_timeout,
                    counters,
                    stop_flag,
                )?;
                let unix = UnixStream::connect(bridge_socket)?;
                unix.set_nonblocking(true)?;
                proxy_tls(tcp, unix, conn, counters, stop_flag)
            }
        }
    }

    fn complete_tls_handshake(
        tcp: &mut TcpStream,
        conn: &mut rustls::ServerConnection,
        timeout: Duration,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        let deadline = Instant::now() + timeout;
        while conn.is_handshaking() {
            if stop_flag.load(Ordering::Acquire) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "export stopping during TLS handshake",
                ));
            }
            while conn.wants_write() {
                match conn.write_tls(tcp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                counters.errors.fetch_add(1, Ordering::Relaxed);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "mTLS handshake timed out",
                ));
            }
            let events = (if conn.wants_read() { libc::POLLIN } else { 0 })
                | (if conn.wants_write() { libc::POLLOUT } else { 0 });
            let mut pfd = libc::pollfd { fd: tcp.as_raw_fd(), events, revents: 0 };
            let ms = rem.as_millis().min(50) as libc::c_int;
            // SAFETY: `pfd` is a valid single-element `pollfd` array.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                continue;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                match conn.read_tls(tcp) {
                    Ok(0) => {
                        counters.errors.fetch_add(1, Ordering::Relaxed);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "EOF during mTLS handshake",
                        ));
                    }
                    Ok(_) => {
                        conn.process_new_packets().map_err(|e| {
                            counters.errors.fetch_add(1, Ordering::Relaxed);
                            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                        })?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        // Flush any final handshake flight (e.g. TLS 1.3 Finished/NewSessionTicket) while ready.
        while conn.wants_write() {
            match conn.write_tls(tcp) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn proxy_plain(
        mut tcp: TcpStream,
        mut unix: UnixStream,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        let mut t2u: Vec<u8> = Vec::new();
        let mut u2t: Vec<u8> = Vec::new();
        let mut t2u_off = 0usize;
        let mut u2t_off = 0usize;
        let mut tcp_eof = false;
        let mut unix_eof = false;
        let mut scratch = vec![0u8; 64 * 1024];

        while !stop_flag.load(Ordering::Acquire) {
            if tcp_eof && t2u_off == t2u.len() && unix_eof && u2t_off == u2t.len() {
                break;
            }
            let mut pfds = [
                libc::pollfd {
                    fd: tcp.as_raw_fd(),
                    events: (if !tcp_eof && t2u_off == t2u.len() { libc::POLLIN } else { 0 })
                        | (if u2t_off < u2t.len() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
                libc::pollfd {
                    fd: unix.as_raw_fd(),
                    events: (if !unix_eof && u2t_off == u2t.len() { libc::POLLIN } else { 0 })
                        | (if t2u_off < t2u.len() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid two-element `pollfd` array for this call.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 50) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                continue;
            }

            if !tcp_eof
                && t2u_off == t2u.len()
                && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match tcp.read(&mut scratch) {
                    Ok(0) => {
                        tcp_eof = true;
                        let _ = unix.shutdown(Shutdown::Write);
                    }
                    Ok(n) => {
                        t2u.clear();
                        t2u.extend_from_slice(&scratch[..n]);
                        t2u_off = 0;
                        counters.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if t2u_off < t2u.len() {
                match unix.write(&t2u[t2u_off..]) {
                    Ok(n) => {
                        t2u_off += n;
                        if t2u_off == t2u.len() {
                            t2u.clear();
                            t2u_off = 0;
                            if tcp_eof {
                                let _ = unix.shutdown(Shutdown::Write);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if !unix_eof
                && u2t_off == u2t.len()
                && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match unix.read(&mut scratch) {
                    Ok(0) => {
                        unix_eof = true;
                        let _ = tcp.shutdown(Shutdown::Write);
                    }
                    Ok(n) => {
                        u2t.clear();
                        u2t.extend_from_slice(&scratch[..n]);
                        u2t_off = 0;
                        counters.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if u2t_off < u2t.len() {
                match tcp.write(&u2t[u2t_off..]) {
                    Ok(n) => {
                        u2t_off += n;
                        if u2t_off == u2t.len() {
                            u2t.clear();
                            u2t_off = 0;
                            if unix_eof {
                                let _ = tcp.shutdown(Shutdown::Write);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    fn proxy_tls(
        mut tcp: TcpStream,
        mut unix: UnixStream,
        mut conn: rustls::ServerConnection,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        let mut to_unix: Vec<u8> = Vec::new();
        let mut to_unix_off = 0usize;
        let mut to_tls: Vec<u8> = Vec::new();
        let mut to_tls_off = 0usize;
        let mut scratch = vec![0u8; 64 * 1024];
        let mut tcp_closed = false;
        let mut unix_eof = false;
        let mut unix_shutdown = false;
        let mut sent_close_notify = false;
        let mut tcp_shutdown = false;

        // Drain any early application data decrypted during the final handshake flight.
        loop {
            match conn.reader().read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    to_unix.extend_from_slice(&scratch[..n]);
                    counters.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }

        while !stop_flag.load(Ordering::Acquire) {
            // 1. Feed pending plaintext into rustls with backpressure (never `write_all`; #3689).
            while to_tls_off < to_tls.len() {
                match conn.writer().write(&to_tls[to_tls_off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        to_tls_off += n;
                        if to_tls_off == to_tls.len() {
                            to_tls.clear();
                            to_tls_off = 0;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            if unix_eof && to_tls_off == to_tls.len() && !sent_close_notify {
                conn.send_close_notify();
                sent_close_notify = true;
            }
            // 2. Drain encrypted TLS records to TCP.
            while conn.wants_write() {
                match conn.write_tls(&mut tcp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            // 3. Propagate half-closes in both directions once pending bytes drain (#3688).
            if sent_close_notify && !conn.wants_write() && !tcp_shutdown {
                let _ = tcp.shutdown(Shutdown::Write);
                tcp_shutdown = true;
            }
            if tcp_closed && to_unix_off == to_unix.len() && !unix_shutdown {
                let _ = unix.shutdown(Shutdown::Write);
                unix_shutdown = true;
            }
            if unix_shutdown && tcp_shutdown {
                break;
            }

            let can_read_unix = !unix_eof && to_tls_off == to_tls.len() && !conn.wants_write();
            let mut pfds = [
                libc::pollfd {
                    fd: tcp.as_raw_fd(),
                    events: (if !tcp_closed && conn.wants_read() && to_unix_off == to_unix.len() {
                        libc::POLLIN
                    } else {
                        0
                    }) | (if conn.wants_write() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
                libc::pollfd {
                    fd: unix.as_raw_fd(),
                    events: (if can_read_unix { libc::POLLIN } else { 0 })
                        | (if to_unix_off < to_unix.len() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid two-element `pollfd` array for this call.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 50) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                continue;
            }
            if !tcp_closed
                && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match conn.read_tls(&mut tcp) {
                    Ok(0) => tcp_closed = true,
                    Ok(_) => {
                        let io_state = conn.process_new_packets().map_err(|e| {
                            counters.errors.fetch_add(1, Ordering::Relaxed);
                            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                        })?;
                        loop {
                            match conn.reader().read(&mut scratch) {
                                Ok(0) => {
                                    if io_state.peer_has_closed() {
                                        tcp_closed = true;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    to_unix.extend_from_slice(&scratch[..n]);
                                    counters.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                        if io_state.peer_has_closed() {
                            tcp_closed = true;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if to_unix_off < to_unix.len() {
                match unix.write(&to_unix[to_unix_off..]) {
                    Ok(n) => {
                        to_unix_off += n;
                        if to_unix_off == to_unix.len() {
                            to_unix.clear();
                            to_unix_off = 0;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if can_read_unix
                && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match unix.read(&mut scratch) {
                    Ok(0) => unix_eof = true,
                    Ok(n) => {
                        to_tls.clear();
                        to_tls.extend_from_slice(&scratch[..n]);
                        to_tls_off = 0;
                        counters.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn load_mtls_server_config(dir: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let ca_path = dir.join("ca.crt");
        // Real host mTLS credential files, outside the simulation.
        let cert_path = if std::fs::metadata(dir.join("server.crt")).is_ok() {
            dir.join("server.crt")
        } else {
            dir.join("peer.crt")
        };
        // Real host mTLS key files, outside the simulation.
        let key_path = if std::fs::metadata(dir.join("server.key")).is_ok() {
            dir.join("server.key")
        } else {
            dir.join("peer.key")
        };

        let mut roots = rustls::RootCertStore::empty();
        for cert in
            CertificateDer::pem_file_iter(&ca_path).map_err(|e| format!("{ca_path:?}: {e}"))?
        {
            let cert = cert.map_err(|e| format!("{ca_path:?}: {e}"))?;
            roots.add(cert).map_err(|e| format!("CA root: {e}"))?;
        }
        let certs = CertificateDer::pem_file_iter(&cert_path)
            .map_err(|e| format!("{cert_path:?}: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{cert_path:?}: {e}"))?;
        let key =
            PrivateKeyDer::from_pem_file(&key_path).map_err(|e| format!("{key_path:?}: {e}"))?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| format!("client verifier: {e}"))?;

        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS versions: {e}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("server cert: {e}"))?;
        Ok(Arc::new(config))
    }

    fn errno_of(err: &std::io::Error) -> Errno {
        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct ScriptedExport {
        address: String,
        read_only: bool,
        tls: bool,
        counters: Arc<Counters>,
        failed: Arc<Mutex<Option<Errno>>>,
        stopped: Arc<AtomicBool>,
    }

    impl Export for ScriptedExport {
        fn address(&self) -> String {
            self.address.clone()
        }
        fn read_only(&self) -> bool {
            self.read_only
        }
        fn tls(&self) -> bool {
            self.tls
        }
        fn counters(&self) -> &Counters {
            &self.counters
        }
        fn failed(&self) -> Option<Errno> {
            *self.failed.lock().unwrap()
        }
        fn stop(&mut self, force: bool) -> Result<(), Errno> {
            if !force && self.counters.connections.load(Ordering::Acquire) > 0 {
                return Err(Errno::EBUSY);
            }
            self.stopped.store(true, Ordering::Release);
            Ok(())
        }
    }

    struct ScriptedBackend {
        allow_9p: bool,
        allow_nfs: bool,
        starts: AtomicU64,
        last_counters: Mutex<Option<Arc<Counters>>>,
        last_failed: Mutex<Option<Arc<Mutex<Option<Errno>>>>>,
        last_stopped: Mutex<Option<Arc<AtomicBool>>>,
    }

    impl Default for ScriptedBackend {
        fn default() -> Self {
            Self {
                allow_9p: true,
                allow_nfs: true,
                starts: AtomicU64::new(0),
                last_counters: Mutex::new(None),
                last_failed: Mutex::new(None),
                last_stopped: Mutex::new(None),
            }
        }
    }

    impl Backend for ScriptedBackend {
        fn available(&self, protocol: Protocol) -> bool {
            match protocol {
                Protocol::NineP => self.allow_9p,
                Protocol::Nfs4 => self.allow_nfs,
            }
        }
        fn start(&self, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            let n = self.starts.fetch_add(1, Ordering::Relaxed) + 1;
            let counters = Arc::new(Counters::default());
            let failed = Arc::new(Mutex::new(None));
            let stopped = Arc::new(AtomicBool::new(false));
            *self.last_counters.lock().unwrap() = Some(Arc::clone(&counters));
            *self.last_failed.lock().unwrap() = Some(Arc::clone(&failed));
            *self.last_stopped.lock().unwrap() = Some(Arc::clone(&stopped));
            Ok(Box::new(ScriptedExport {
                address: format!("127.0.0.1:{}", 19000 + n),
                read_only: spec.read_only,
                tls: spec.tls_dir.is_some(),
                counters,
                failed,
                stopped,
            }))
        }
    }

    #[tokio::test]
    async fn unconfigured_returns_enotsup() {
        let daemon = Daemon::new();
        for protocol in [Protocol::NineP, Protocol::Nfs4] {
            let err = serve(&daemon, (CellId { tenant: 0, id: 7 }, 0, protocol), false, None)
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOTSUP);
        }
    }

    #[tokio::test]
    async fn nfs_and_9p_coexist_with_independent_availability_and_slots() {
        let daemon = Daemon::new();
        let only_9p = Arc::new(ScriptedBackend { allow_nfs: false, ..ScriptedBackend::default() });
        daemon.exports.use_backend(Arc::clone(&only_9p) as Arc<dyn Backend>);

        let cell = CellId { tenant: 0, id: 19 };
        let nfs_err = serve(&daemon, (cell, 0, Protocol::Nfs4), false, None).await.unwrap_err();
        assert_eq!(nfs_err.errno, Errno::ENOTSUP);

        // Enabling both protocols allows independent slots for the same cell, filtered by protocol.
        let both = Arc::new(ScriptedBackend::default());
        daemon.exports.use_backend(Arc::clone(&both) as Arc<dyn Backend>);

        let nine_p = serve(&daemon, (cell, 0, Protocol::NineP), true, None).await.unwrap();
        let nfs = serve(&daemon, (cell, 0, Protocol::Nfs4), false, None).await.unwrap();
        assert_ne!(nine_p.address, nfs.address);
        assert!(nine_p.read_only);
        assert!(!nfs.read_only);
        assert_eq!(list(&daemon, Protocol::NineP).len(), 1);
        assert_eq!(list(&daemon, Protocol::Nfs4).len(), 1);
        assert_eq!(count(&daemon), 2);

        // Idempotent NFS serve and conflicting mode check.
        let nfs_again = serve(&daemon, (cell, 0, Protocol::Nfs4), false, None).await.unwrap();
        assert_eq!(nfs_again.address, nfs.address);
        let conflict = serve(&daemon, (cell, 0, Protocol::Nfs4), true, None).await.unwrap_err();
        assert_eq!(conflict.errno, Errno::EBUSY);

        // Active client blocks non-forced NFS stop, force stops it cleanly.
        let counters = both.last_counters.lock().unwrap().clone().unwrap();
        counters.connections.store(1, Ordering::Release);
        assert_eq!(stop(&daemon, (cell, 0, Protocol::Nfs4), false).await, Err(Errno::EBUSY));
        assert_eq!(stop(&daemon, (cell, 0, Protocol::Nfs4), true).await, Ok(()));
        assert!(list(&daemon, Protocol::Nfs4).is_empty());
        assert_eq!(list(&daemon, Protocol::NineP).len(), 1);

        // Drain stops remaining exports cleanly.
        assert_eq!(stop_all(&daemon).await, 0);
        assert_eq!(count(&daemon), 0);
    }

    #[tokio::test]
    async fn idempotent_serve_ebusy_on_connections_and_restarts_after_failure() {
        let daemon = Daemon::new();
        let backend = Arc::new(ScriptedBackend::default());
        daemon.exports.use_backend(Arc::clone(&backend) as Arc<dyn Backend>);

        let key = (CellId { tenant: 0, id: 42 }, 0, Protocol::NineP);
        let first = serve(&daemon, key, false, None).await.unwrap();
        assert_eq!(first.address, "127.0.0.1:19001");
        assert!(!first.read_only);

        // Idempotent repeat returns the same export without starting a second worker.
        let again = serve(&daemon, key, false, None).await.unwrap();
        assert_eq!(again.address, first.address);
        assert_eq!(backend.starts.load(Ordering::Relaxed), 1);

        // Conflicting read_only mode is refused with EBUSY.
        let conflict = serve(&daemon, key, true, None).await.unwrap_err();
        assert_eq!(conflict.errno, Errno::EBUSY);

        // Active client connection blocks non-forced stop with EBUSY.
        let counters = backend.last_counters.lock().unwrap().clone().unwrap();
        counters.connections.store(1, Ordering::Release);
        assert_eq!(stop(&daemon, key, false).await, Err(Errno::EBUSY));
        assert_eq!(list(&daemon, Protocol::NineP).len(), 1);

        // A failed worker is hidden from list and cleanly restarted on the next serve.
        *backend.last_failed.lock().unwrap().as_ref().unwrap().lock().unwrap() = Some(Errno::EIO);
        assert!(list(&daemon, Protocol::NineP).is_empty());

        let restarted = serve(&daemon, key, false, None).await.unwrap();
        assert_eq!(restarted.address, "127.0.0.1:19002");
        assert_eq!(backend.starts.load(Ordering::Relaxed), 2);

        // Drain stops every export cleanly.
        assert_eq!(stop_all(&daemon).await, 0);
        assert_eq!(count(&daemon), 0);
        assert!(backend.last_stopped.lock().unwrap().as_ref().unwrap().load(Ordering::Acquire));
    }

    #[cfg(not(madsim))]
    fn peer_tls_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cladefs/tests/peer-tls")
    }

    #[cfg(not(madsim))]
    fn load_test_mtls_client_config(dir: &std::path::Path) -> Arc<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(dir.join("ca.crt")).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let certs: Vec<_> = CertificateDer::pem_file_iter(dir.join("peer.crt"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("peer.key")).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .unwrap(),
        )
    }

    #[cfg(not(madsim))]
    fn mock_9p_config(script: PathBuf, tls_dir: Option<PathBuf>) -> Serve9pConfig {
        Serve9pConfig {
            enabled: true,
            listen: Some("127.0.0.1:0".to_owned()),
            tls_dir,
            max_connections: Some(8),
            guest_9pd_bin: Some(PathBuf::from("/bin/true")),
            runtime: cladefs_config::UnkernelRuntimeConfig {
                node_bin: Some(PathBuf::from("python3")),
                unkernel_dir: Some(PathBuf::from("/tmp")),
                kernel: Some(PathBuf::from("/bin/true")),
                initrd: Some(PathBuf::from("/bin/true")),
                worker_script: Some(script),
                addon_path: None,
                memory_mib: Some(128),
            },
        }
    }

    /// Review 575 `#3688`, `#3689`, `#3690`, `#3691`, `#3707`: tests the real `UnkernelBackend`
    /// mTLS TCP listener, stalled-handshake rejection before opening the guest bridge, large
    /// bidirectional transfer across `rustls` buffer limits, non-forced `EBUSY`, and clean
    /// `close_notify` half-close shutdown without hanging.
    #[cfg(not(madsim))]
    #[tokio::test]
    async fn real_backend_mtls_roundtrip_backpressure_and_clean_unmount_half_close() {
        use std::io::{Read as _, Write as _};
        use std::net::{Shutdown, TcpStream};
        use std::time::{Duration, Instant};

        let tmp = tempfile::tempdir().unwrap();
        let accepted_log = tmp.path().join("accepted.txt");
        let worker_py = tmp.path().join("echo_worker.py");
        std::fs::write(
            &worker_py,
            format!(
                r#"import json, os, socket, sys, threading
log_path = {log:?}
srv = None
stop_ev = threading.Event()
def handle(c):
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)
        c.shutdown(socket.SHUT_WR)
    except Exception:
        pass
    finally:
        c.close()
def accept_loop(s):
    s.settimeout(0.05)
    while not stop_ev.is_set():
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with open(log_path, "a") as f:
            f.write("accepted\n")
        threading.Thread(target=handle, args=(c,), daemon=True).start()
for line in sys.stdin:
    req = json.loads(line)
    if req["op"] == "start":
        sock_path = req["params"]["bridgeSocket"]
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(16)
        threading.Thread(target=accept_loop, args=(srv,), daemon=True).start()
        print(json.dumps({{"id": req["id"], "ok": True}}), flush=True)
    elif req["op"] == "stop":
        stop_ev.set()
        if srv is not None:
            srv.close()
        print(json.dumps({{"id": req["id"], "ok": True}}), flush=True)
        sys.exit(0)
"#,
                log = accepted_log.to_string_lossy()
            ),
        )
        .unwrap();

        let tls_dir = peer_tls_dir();
        let cfg_9p = mock_9p_config(worker_py, Some(tls_dir.clone()));
        let daemon = Daemon::new();
        daemon.exports.configure(cfg_9p.clone(), ServeNfsConfig::default());
        daemon.exports.use_backend(Arc::new(
            real::UnkernelBackend::new(cfg_9p, ServeNfsConfig::default()).with_timeouts(
                Duration::from_millis(350),
                Duration::from_secs(10),
                Duration::from_secs(5),
            ),
        ));

        let key = (CellId { tenant: 0, id: 101 }, 0, Protocol::NineP);
        let exported = serve(&daemon, key, false, None).await.unwrap();
        assert!(exported.tls);

        // 1. Stalled unauthenticated TCP client must time out without opening the guest bridge
        // (`#3690`).
        let _stalled = TcpStream::connect(&exported.address).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let active = list(&daemon, Protocol::NineP);
            if active.len() == 1 && active[0].connections == 0 && active[0].errors >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "stalled TLS handshake did not time out: {active:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !accepted_log.exists(),
            "guest bridge socket must not be opened before mTLS authentication"
        );
        drop(_stalled);

        // 2. Authenticated mTLS client transfers >384 KiB (exceeding 256 KiB rustls buffer limit;
        // `#3689`), then sends `close_notify` and waits for clean half-close shutdown (`#3688`).
        let client_cfg = load_test_mtls_client_config(&tls_dir);
        let addr = exported.address.clone();
        let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let client_task = tokio::task::spawn_blocking(move || {
            let mut tcp = TcpStream::connect(&addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let sni = rustls::pki_types::ServerName::try_from("cladefs-peer".to_owned()).unwrap();
            let mut tls = rustls::ClientConnection::new(client_cfg, sni).unwrap();
            let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
            let payload: Vec<u8> = (0..(384 * 1024)).map(|i| (i % 251) as u8).collect();
            let mut received = Vec::with_capacity(payload.len());
            let mut sent = 0usize;
            let mut buf = vec![0u8; 16 * 1024];
            // Interleave writes and reads so the echo server doesn't block on a full socket.
            while sent < payload.len() {
                let chunk_end = (sent + 32 * 1024).min(payload.len());
                stream.write_all(&payload[sent..chunk_end]).unwrap();
                stream.flush().unwrap();
                sent = chunk_end;
                while received.len() < sent {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0, "unexpected EOF while echoing mTLS payload");
                    received.extend_from_slice(&buf[..n]);
                }
            }
            assert_eq!(received, payload);
            let _ = connected_tx.send(());
            release_rx.recv().unwrap();
            // Send TLS `close_notify` + half-close write side, mimicking `mount-9p` unmount.
            stream.conn.send_close_notify();
            while stream.conn.wants_write() {
                stream.conn.write_tls(stream.sock).unwrap();
            }
            stream.sock.shutdown(Shutdown::Write).unwrap();
            // Must observe clean EOF from the server without hanging (`#3688`).
            let mut tail = [0u8; 64];
            let n = stream.read(&mut tail).unwrap();
            assert_eq!(n, 0, "expected clean EOF after close_notify");
        });

        connected_rx.await.unwrap();
        // While client is connected, non-forced stop must return EBUSY (`#3691`).
        assert_eq!(stop(&daemon, key, false).await, Err(Errno::EBUSY));
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), client_task)
            .await
            .expect("mTLS client unmount hung")
            .unwrap();

        // Wait briefly for server connection guard to drop back to 0, then non-forced stop succeeds.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let active = list(&daemon, Protocol::NineP);
            if active.len() == 1 && active[0].connections == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "connection counter did not drop to 0: {active:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stop(&daemon, key, false).await, Ok(()));
        assert_eq!(count(&daemon), 0);
    }

    /// Review 575 `#3684`, `#3685`, `#3692`, `#3705`: verifies exclusive `0o700` temp-dir
    /// creation, typed worker `errno` propagation (`EBUSY`), bounded partial-reply timeouts, and
    /// `Stop9p` reporting `Err(Errno::EIO)` when worker commit/stop fails.
    #[cfg(not(madsim))]
    #[tokio::test]
    async fn real_backend_preserves_errno_reports_commit_failure_and_bounds_rpc() {
        use std::os::unix::fs::MetadataExt as _;
        use std::time::{Duration, Instant};

        // `#3685`: exclusive `0o700` runtime directory owned by current UID.
        let dir = make_export_dir((CellId { tenant: 0, id: 1 }, 0, Protocol::NineP)).unwrap();
        let meta = std::fs::symlink_metadata(&dir).unwrap();
        // SAFETY: `geteuid` has no preconditions.
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(meta.mode() & 0o7777, 0o700);
        std::fs::remove_dir(&dir).unwrap();

        let tmp = tempfile::tempdir().unwrap();

        // `#3705`: worker returns typed `EBUSY` on start -> `serve` returns `Errno::EBUSY`.
        let busy_py = tmp.path().join("busy_worker.py");
        std::fs::write(
            &busy_py,
            "import json, sys\nreq = json.loads(sys.stdin.readline())\n\
             print(json.dumps({'id': req['id'], 'ok': False, 'error': 'busy', 'errno': 'EBUSY'}), flush=True)\n",
        )
        .unwrap();
        let daemon = Daemon::new();
        let cfg = mock_9p_config(busy_py, None);
        daemon.exports.configure(cfg.clone(), ServeNfsConfig::default());
        let err = serve(&daemon, (CellId { tenant: 0, id: 201 }, 0, Protocol::NineP), false, None)
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EBUSY);

        // `#3692`: partial line without newline stalls -> `LineReader` times out cleanly.
        let stall_py = tmp.path().join("stall_worker.py");
        std::fs::write(
            &stall_py,
            "import sys, time\nsys.stdin.readline()\nsys.stdout.write('{\"id\":1,\"ok\":')\n\
             sys.stdout.flush()\ntime.sleep(30)\n",
        )
        .unwrap();
        let cfg = mock_9p_config(stall_py, None);
        daemon.exports.configure(cfg.clone(), ServeNfsConfig::default());
        daemon.exports.use_backend(Arc::new(
            real::UnkernelBackend::new(cfg, ServeNfsConfig::default()).with_timeouts(
                Duration::from_secs(1),
                Duration::from_millis(300),
                Duration::from_secs(1),
            ),
        ));
        let began = Instant::now();
        let err = serve(&daemon, (CellId { tenant: 0, id: 202 }, 0, Protocol::NineP), false, None)
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::ETIMEDOUT);
        assert!(began.elapsed() < Duration::from_secs(5), "partial reply stalled past timeout");

        // `#3684`: worker fails `stop` commit -> `stop` reports `Err(Errno::EIO)` and cleans slot.
        let fail_stop_py = tmp.path().join("fail_stop_worker.py");
        std::fs::write(
            &fail_stop_py,
            "import json, sys\nfor line in sys.stdin:\n  req = json.loads(line)\n  \
             if req['op'] == 'start':\n    print(json.dumps({'id': req['id'], 'ok': True}), flush=True)\n  \
             elif req['op'] == 'stop':\n    print(json.dumps({'id': req['id'], 'ok': False, 'error': 'commit failed', 'errno': 'EIO'}), flush=True)\n    sys.exit(1)\n",
        )
        .unwrap();
        let cfg = mock_9p_config(fail_stop_py, None);
        daemon.exports.configure(cfg.clone(), ServeNfsConfig::default());
        let key = (CellId { tenant: 0, id: 203 }, 0, Protocol::NineP);
        let _ = serve(&daemon, key, false, None).await.unwrap();
        assert_eq!(stop(&daemon, key, true).await, Err(Errno::EIO));
        assert_eq!(count(&daemon), 0);
    }

    /// Review 575 `#3683`, `#3707`: verifies `drain_daemon` keeps the export worker's real
    /// cell-scoped VM storage socket alive until `export::stop_all` finishes its final commit,
    /// then reopens the cell and verifies the persisted bytes.
    #[cfg(not(madsim))]
    #[test]
    fn drain_keeps_vm_storage_socket_alive_until_export_commits_persisted_bytes() {
        use std::time::Duration;

        struct VmSocketExport {
            client: Option<crate::client::CellClient>,
            counters: Counters,
            payload: &'static [u8],
        }

        impl Export for VmSocketExport {
            fn address(&self) -> String {
                "127.0.0.1:19999".to_owned()
            }
            fn read_only(&self) -> bool {
                false
            }
            fn tls(&self) -> bool {
                false
            }
            fn counters(&self) -> &Counters {
                &self.counters
            }
            fn failed(&self) -> Option<Errno> {
                None
            }
            fn stop(&mut self, _force: bool) -> Result<(), Errno> {
                if let Some(client) = self.client.take() {
                    // Must succeed while `drain_daemon` is running (`#3683`).
                    client.commit(Some(self.payload))?;
                }
                Ok(())
            }
        }

        struct VmSocketBackend(&'static [u8]);

        impl Backend for VmSocketBackend {
            fn available(&self, protocol: Protocol) -> bool {
                protocol == Protocol::NineP
            }
            fn start(&self, spec: Spec) -> Result<Box<dyn Export>, Errno> {
                let conn = crate::client::DaemonConnection::connect(&spec.vm_socket)
                    .map_err(|err| err.errno().unwrap_or(Errno::EIO))?;
                let client = conn
                    .open_cell(spec.effective_cell)
                    .map_err(|err| err.errno().unwrap_or(Errno::EIO))?;
                client.commit(Some(b"before-drain"))?;
                Ok(Box::new(VmSocketExport {
                    client: Some(client),
                    counters: Counters::default(),
                    payload: self.0,
                }))
            }
        }

        crate::tests::host();
        let tmp = tempfile::tempdir().unwrap();
        let disk_root = tmp.path().join("disk0");
        let eph_dir = tmp.path().join("ephemeral");
        let expected = b"persisted-during-drain-3683";

        let (cell_dir, host) = {
            let daemon = Daemon::new();
            let _eph = cladefs_core::ephemeral_host::open_on(&daemon.host, &eph_dir).unwrap();
            let pool = Arc::new(
                crate::disks::DiskPool::from_roots(
                    daemon.host.bucket_host(),
                    std::slice::from_ref(&disk_root),
                )
                .unwrap(),
            );
            daemon.disk_pool.set(Arc::clone(&pool)).ok().unwrap();
            let tenant_dir =
                crate::disks::DiskPool::ensure_tenant_dir(&pool.disks()[0], 0).unwrap();
            let cell_dir = tenant_dir.join("cell-drain-test");

            daemon.block_on(async {
                let cell_id = crate::cells::create(
                    &daemon,
                    cell_dir.clone(),
                    1 << 22,
                    CellId { tenant: 0, id: 0 },
                    (None, bucket_cell::cell::Kind::Disk, None, None, true),
                )
                .await
                .unwrap();
                pool.register_cell(cell_id, cell_dir.clone());

                daemon.exports.use_backend(Arc::new(VmSocketBackend(expected)));
                let key = (cell_id, 0, Protocol::NineP);
                let _ = serve(&daemon, key, false, None).await.unwrap();

                // Drain must keep the cell-scoped VM socket alive while `export::stop_all` commits!
                crate::drain::drain_daemon(&daemon, Duration::from_secs(10)).await.unwrap();
                assert_eq!(count(&daemon), 0);
            });
            (cell_dir, Arc::clone(&daemon.host))
        };

        // Reopen the cell from disk in a fresh daemon sharing the test host and verify the bytes
        // committed during drain persisted cleanly.
        let verify_daemon = Daemon::with_host(host);
        verify_daemon.block_on(async {
            let reopened =
                crate::cells::open_cell_at(&verify_daemon, &cell_dir, None, None).await.unwrap();
            assert_eq!(reopened.root().unwrap().as_slice(), expected);
            cladefs_core::open_cell::release(Arc::new(reopened)).await;
        });
    }
}
