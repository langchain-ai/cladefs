// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: remote filesystem exports (`Serve9p`, `ServeNfs`; boards 16073, 16074, 16258).
//!
//! Exposes a `Kind::Disk` cell — either the live cell (`version == 0`, writable or read-only) or
//! an immutable version (`version != 0`, read-only through a protected reader) —
//! remotely over TCP (plain TCP by default, or mutual TLS when `tls_dir` is configured).
//!
//! Each export spawns the standalone GPL-2.0 `cladefs-unkernel-dax` AOT `wasm2c` subprocess
//! (`unkernel_host::W2cProcessVm::boot_dax`) over a per-export scoped VM Unix socket (`SCM_RIGHTS`
//! read-only tenant slab arenas `mmap(MAP_FIXED | MAP_PRIVATE)` into `wasm2c`'s `memory64` DAX
//! window), whose kernel runs the guest program fused into it (`cladefs-guest 9pd --init-xfs` or
//! `cladefs-guest nfsd --init-xfs`) — zero V8, zero Node.js, zero BusyBox, and zero GPL-2.0 linkage
//! into `cladefsd`.
//!
//! The helper runs sandboxed (board 17372; `unkernel_host::w2c`): no inherited environment,
//! seccomp before its guest boots, and killed with this daemon. An export whose helper exits or
//! whose guest stops answering fails, and is torn down at once, releasing its VM socket and
//! version pin (board 17375), for the next `Serve*` to start afresh.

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

    #[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel runtime runs under madsim"))]
    pub(crate) fn default_guest_port(self) -> u32 {
        match self {
            Self::NineP => 5640,
            Self::Nfs4 => 2049,
        }
    }

    #[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel runtime runs under madsim"))]
    pub(crate) fn shutdown_vsock_port(self) -> u32 {
        match self {
            Self::NineP => 5641,
            Self::Nfs4 => 2050,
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

/// Live traffic counters shared between an export's listener/proxy and `List*Exports`.
#[derive(Default)]
pub(crate) struct Counters {
    pub connections: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub errors: AtomicU64,
}

/// Input to a remote filesystem server. A named image never opens the live cell.
#[derive(Clone)]
#[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel runtime runs under madsim"))]
pub(crate) struct Spec {
    pub key: Key,
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "inspected by named-reader export tests; live backend accesses the pinned version via vm_socket"
        )
    )]
    pub version: Option<Arc<cladefs_core::read_only::VersionReader>>,
    pub read_only: bool,
    pub listen_addr: String,
    /// Populated when [`Backend::needs_vm_socket`] returns `true`.
    pub vm_socket: Option<PathBuf>,
    pub tls_dir: Option<PathBuf>,
    pub max_connections: u32,
    /// What the export calls once it fails by itself (see [`Reaper`]).
    pub reaper: Reaper,
}

/// Tears an export down once it fails by itself (its helper exited, its guest stopped answering),
/// which its backend calls as it finds the failure: the failed slot would otherwise stay, hidden
/// from `List*Exports` but counted, holding its VM socket and version pin until the next
/// `Serve*` of its key (board 17375).
#[derive(Clone)]
pub(crate) struct Reaper(Arc<dyn Fn() + Send + Sync>);

impl Reaper {
    /// Reaps `key`'s export of `daemon`, on the daemon's runtime, if it has failed by then.
    fn of(daemon: &Arc<Daemon>, key: Key) -> Self {
        let daemon = Arc::downgrade(daemon);
        Self(Arc::new(move || {
            // A daemon gone has torn its exports down already.
            let Some(daemon) = daemon.upgrade() else {
                return;
            };
            let work = Arc::clone(&daemon);
            let cleanup = daemon.cleanup_work.track();
            // Nobody awaits the reap; it logs its own failure.
            drop(daemon.spawn(async move {
                let _cleanup = cleanup;
                reap(&work, key).await;
            }));
        }))
    }

    #[cfg_attr(madsim, allow(dead_code, reason = "no real unkernel runtime runs under madsim"))]
    pub(crate) fn reap(&self) {
        (self.0)()
    }
}

/// Tears down `key`'s export if it has failed: what `Serve*` would before starting it again.
async fn reap(daemon: &Arc<Daemon>, key: Key) {
    let Some((slot, mut held)) = daemon.exports.hold(key, false).await else {
        return;
    };
    // A `Serve*` that restarted the export first leaves a healthy one, which stays.
    if let Some(errno) = held.as_ref().and_then(|a| a.export.failed()) {
        log::warn!(
            "cladefsd: export {:?} of {} (version {:x}) failed ({errno}): tearing it down",
            key.2,
            key.0,
            key.1
        );
        // A failed export's teardown fails as its runtime did; its resources are released anyway.
        if let Err(errno) = tear_down(daemon, &mut held, true).await {
            log::warn!("cladefsd: tearing down failed export {key:?}: {errno}");
        }
    }
    daemon.exports.forget(key, &slot, &held);
}

/// Runtime backend that launches and bridges exports (out-of-process `cladefs-unkernel-dax` or test double).
pub(crate) trait Backend: Send + Sync + 'static {
    fn available(&self, protocol: Protocol) -> bool;
    /// Whether `start_now` must bind a per-export VM Unix socket. In-process backends open the
    /// daemon's `OpenCell` directly and leave this `false`.
    fn needs_vm_socket(&self) -> bool {
        false
    }
    fn start(&self, daemon: &Arc<Daemon>, spec: Spec) -> Result<Box<dyn Export>, Errno>;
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

    fn start(&self, _: &Arc<Daemon>, _: Spec) -> Result<Box<dyn Export>, Errno> {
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
}

type Slot = Arc<tokio::sync::Mutex<Option<ActiveExport>>>;
type Held = tokio::sync::OwnedMutexGuard<Option<ActiveExport>>;

struct ActiveExport {
    export: Box<dyn Export>,
    #[cfg(not(madsim))]
    vm_socket: Option<crate::VmSocketGuard>,
    temp_dir: Option<PathBuf>,
    _version: Option<Arc<cladefs_core::read_only::VersionReader>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            configs: Mutex::new(Configs::default()),
            backend: Mutex::new(Arc::new(Unavailable)),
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

    /// Whether `key` has a slot, a failed export's included.
    #[cfg(all(test, target_os = "linux", not(madsim)))]
    pub(crate) fn holds(&self, key: Key) -> bool {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner).contains_key(&key)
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
    // Convert task failure into an error for the caller below.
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
        // Failed cleanup remains pending for a later retry.
        let _ = tear_down(daemon, slot, true).await;
    }

    if let Some(existing) = slot.as_ref() {
        if existing.export.read_only() != read_only {
            return Err(Errno::EBUSY.into());
        }
        if key.1 != 0 {
            let current = cells::pin_version(daemon, (key.0, key.1)).await?;
            if !existing._version.as_ref().is_some_and(|old| Arc::ptr_eq(old, &current)) {
                return Err(Errno::ESTALE.into());
            }
        }
        return Ok(existing.summary(key));
    }
    if crate::drain::draining(daemon) {
        return Err(Errno::EBUSY.into());
    }
    let started = start_now(daemon, key, read_only, listen_override).await?;
    let summary = slot.insert(started).summary(key);
    if crate::drain::draining(daemon) {
        // Failed cleanup remains pending for a later retry.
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
    // Convert task failure into an error for the caller below.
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
            // A busy slot is skipped by this nonblocking inspection.
            let guard = slot.try_lock().ok()?;
            let active = guard.as_ref().filter(|a| a.export.failed().is_none())?;
            Some(active.summary(key))
        })
        .collect()
}

/// Stops every active export cleanly during daemon drain (called *before* VM sockets and disk
/// pools close so in-process exports can flush and commit dirty DAX pages cleanly).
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
            // and the runtime is still healthy. If teardown ran and failed (e.g. unmount or disk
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

async fn cleanup_resources(_daemon: &Arc<Daemon>, active: ActiveExport) {
    let ActiveExport {
        export,
        #[cfg(not(madsim))]
        vm_socket,
        temp_dir,
        _version,
    } = active;
    // Keep the reference through guest shutdown and DAX teardown.
    drop(export);
    // Wait for the per-export VM socket listener thread and every accepted connection to finish
    // tearing down so their `Tenant` / `VersionReader` handles and any mapped DAX pages are
    // fully released before dropping `_version` or returning from `stop` (board 17360; during
    // daemon drain, `stop_all` bounds this wait with `within`).
    #[cfg(not(madsim))]
    if let Some(vm_socket) = vm_socket {
        vm_socket.close_and_drain().await;
    }
    drop(_version);
    if let Some(dir) = temp_dir {
        // Real host temp directory for optional test sockets, outside the simulation.
        let _ = std::fs::remove_dir_all(&dir);
    }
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

    let version = if key.1 == 0 {
        None
    } else {
        let reader = cells::pin_version(daemon, (key.0, key.1)).await?;
        if reader.kind() != local_cell::Kind::Disk {
            return Err(Errno::EINVAL.into());
        }
        Some(reader)
    };

    let (runtime_dir, vm_socket) = if backend.needs_vm_socket() {
        let dir = make_export_dir(key)?;
        let sock = dir.join("vm.sock");
        (Some(dir), Some(sock))
    } else {
        (None, None)
    };

    #[cfg(not(madsim))]
    let vm_guard = if let Some(sock) = &vm_socket {
        let bind_res = if let Some(ref reader) = version {
            daemon.serve_vm_socket_for_version(Arc::clone(reader), sock.clone(), None, None).await
        } else if daemon.disk_pool().is_some() {
            daemon
                .serve_vm_socket_for_cells(
                    vec![crate::VmCellGrant { version: 0, cell: key.0, read_only }],
                    sock.clone(),
                    None,
                    None,
                    None,
                )
                .await
        } else {
            Err(Errno::ENOTSUP)
        };
        match bind_res {
            Ok(guard) => Some(guard),
            Err(errno) => {
                remove_opt_dir(&runtime_dir);
                return Err(errno.into());
            }
        }
    } else {
        None
    };

    let spec = Spec {
        key,
        version: version.clone(),
        read_only,
        listen_addr,
        vm_socket,
        tls_dir,
        max_connections,
        reaper: Reaper::of(daemon, key),
    };
    let daemon_for_start = Arc::clone(daemon);
    let started = cells::blocking(move || backend.start(&daemon_for_start, spec)).await;
    match started {
        Ok(export) => Ok(ActiveExport {
            export,
            #[cfg(not(madsim))]
            vm_socket: vm_guard,
            temp_dir: runtime_dir,
            _version: version,
        }),
        Err(errno) => {
            #[cfg(not(madsim))]
            if let Some(vm_socket) = vm_guard {
                vm_socket.close_and_drain().await;
            }
            remove_opt_dir(&runtime_dir);
            Err(errno.into())
        }
    }
}

fn remove_opt_dir(dir: &Option<PathBuf>) {
    if let Some(d) = dir {
        // Real host temp directory cleanup, outside the simulation.
        let _ = std::fs::remove_dir_all(d);
    }
}

fn make_export_dir(key: Key) -> Result<PathBuf, Errno> {
    #[cfg(unix)]
    {
        // Real host temp directory metadata check, outside the simulation.
        use std::os::unix::ffi::OsStringExt as _;
        use std::os::unix::fs::MetadataExt as _;

        // Atomic exclusive `0o700` directory creation via `mkdtemp(3)` + `lstat` ownership/mode
        // verification before binding private sockets (review 575 #3685).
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
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, AtomicI32};
    use std::time::{Duration, Instant};
    use unkernel_host::{VsockStream, W2cDaxProcessConfig, W2cProcessVm};

    const READY_TIMEOUT: Duration = Duration::from_secs(30);
    const GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
    pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    const HEALTH_INTERVAL: Duration = Duration::from_secs(2);
    const MAX_CONSOLE_TAIL: usize = 8192;
    /// Maximum bytes accepted for an export guest's single-line shutdown reply (`"OK\n"` or
    /// `"ERR:...\n"`). Bounds heap growth in `cladefsd` if a compromised guest streams endless
    /// non-newline bytes on teardown (board 19202).
    const MAX_SHUTDOWN_REPLY_BYTES: usize = 1024;

    /// Serializes client connection admission with non-forced `Stop*` idle checks (review 575
    /// #3691).
    struct Admission {
        accepting: bool,
        active_conns: u64,
    }

    /// Non-blocking guest transport multiplexed against client TCP/mTLS sockets via `poll(2)`.
    pub(super) trait GuestStream: Send + 'static {
        fn rx_poll(&self) -> (libc::c_int, libc::c_short);
        fn tx_poll(&self) -> (libc::c_int, libc::c_short);
        fn try_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
        fn try_write(&mut self, buf: &[u8]) -> std::io::Result<usize>;
        fn shutdown_write(&mut self) -> std::io::Result<()>;
    }

    impl GuestStream for UnixStream {
        fn rx_poll(&self) -> (libc::c_int, libc::c_short) {
            (self.as_raw_fd(), libc::POLLIN)
        }

        fn tx_poll(&self) -> (libc::c_int, libc::c_short) {
            (self.as_raw_fd(), libc::POLLOUT)
        }

        fn try_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read(buf)
        }

        fn try_write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write(buf)
        }

        fn shutdown_write(&mut self) -> std::io::Result<()> {
            self.shutdown(Shutdown::Write)
        }
    }

    impl GuestStream for VsockStream {
        fn rx_poll(&self) -> (libc::c_int, libc::c_short) {
            #[cfg(target_os = "linux")]
            {
                (self.rx_poll_fd().unwrap_or(-1), libc::POLLIN)
            }
            #[cfg(not(target_os = "linux"))]
            {
                (-1, 0)
            }
        }

        fn tx_poll(&self) -> (libc::c_int, libc::c_short) {
            #[cfg(target_os = "linux")]
            {
                (self.tx_poll_fd().unwrap_or(-1), libc::POLLIN)
            }
            #[cfg(not(target_os = "linux"))]
            {
                (-1, 0)
            }
        }

        fn try_read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            VsockStream::try_read(self, buf)
        }

        fn try_write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            VsockStream::try_write(self, buf)
        }

        fn shutdown_write(&mut self) -> std::io::Result<()> {
            VsockStream::shutdown_write(self);
            Ok(())
        }
    }

    /// Lifecycle handle for the underlying guest runtime owned by [`LiveExport`].
    pub(super) trait ExportRuntime: Send + Sync + 'static {
        fn check_failed(&self) -> Option<Errno>;
        fn shutdown(&mut self, read_only: bool) -> Result<(), Errno>;
    }

    pub(super) struct UnkernelBackend {
        serve_9p: Serve9pConfig,
        serve_nfs: ServeNfsConfig,
        handshake_timeout: Duration,
        ready_timeout: Duration,
    }

    impl UnkernelBackend {
        pub(super) fn new(serve_9p: Serve9pConfig, serve_nfs: ServeNfsConfig) -> Self {
            Self {
                serve_9p,
                serve_nfs,
                handshake_timeout: HANDSHAKE_TIMEOUT,
                ready_timeout: READY_TIMEOUT,
            }
        }
    }

    impl Backend for UnkernelBackend {
        fn available(&self, protocol: Protocol) -> bool {
            match protocol {
                Protocol::NineP => self.serve_9p.enabled,
                Protocol::Nfs4 => self.serve_nfs.enabled,
            }
        }

        fn needs_vm_socket(&self) -> bool {
            true
        }

        fn start(&self, _daemon: &Arc<Daemon>, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            let (section, runtime, nfs_threads) = match spec.key.2 {
                Protocol::NineP => ("serve_9p", &self.serve_9p.runtime, None),
                Protocol::Nfs4 => {
                    ("serve_nfs", &self.serve_nfs.runtime, Some(self.serve_nfs.threads()))
                }
            };

            let helper_path = runtime.kernel.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.kernel (cladefs-unkernel-dax binary) is required");
                Errno::ENOTSUP
            })?;
            let vm_socket = spec.vm_socket.clone().ok_or_else(|| {
                log::error!("cladefsd: missing per-export VM socket for {}", spec.key.0);
                Errno::EIO
            })?;

            let tls_cfg = match &spec.tls_dir {
                Some(dir) => Some(load_mtls_server_config(dir).map_err(|err| {
                    log::error!("cladefsd: loading {section} mTLS from {}: {err}", dir.display());
                    Errno::EINVAL
                })?),
                None => None,
            };

            // Bind TCP listener first so invalid bind addresses fail before spawning the helper.
            let listener = TcpListener::bind(&spec.listen_addr).map_err(|err| {
                log::warn!("cladefsd: binding export listener {}: {err}", spec.listen_addr);
                errno_of(&err)
            })?;
            listener.set_nonblocking(true).map_err(|err| errno_of(&err))?;

            let guest_port = spec.key.2.default_guest_port();
            let shutdown_port = spec.key.2.shutdown_vsock_port();
            let ro_flag = if spec.read_only { " --read-only" } else { "" };
            let (cmdline, ready_needle) = match spec.key.2 {
                Protocol::NineP => (
                    format!(
                        "console=hvc0 kw.smp=boot -- 9pd --init-xfs /dev/kwdax0 --root /mnt/cell --vsock {guest_port} --shutdown-vsock {shutdown_port}{ro_flag}"
                    ),
                    format!("cladefs-9pd: ready vsock:{guest_port}"),
                ),
                Protocol::Nfs4 => (
                    format!(
                        "console=hvc0 kw.smp=boot -- nfsd --init-xfs /dev/kwdax0 --root /mnt/cell --port {guest_port} --vsock {guest_port} --shutdown-vsock {shutdown_port} --threads {}{ro_flag}",
                        nfs_threads.unwrap_or(ServeNfsConfig::DEFAULT_THREADS),
                    ),
                    format!("cladefs-nfsd: ready tcp:127.0.0.1:{guest_port}"),
                ),
            };

            let ready = Arc::new(ConsoleReadySignal::new(ready_needle));
            let mut proc_cfg =
                W2cDaxProcessConfig::for_vm_socket(helper_path, vm_socket, spec.key.0.to_string());
            proc_cfg.read_only = spec.read_only;
            proc_cfg.read_only_cell = spec.key.1 != 0;
            proc_cfg.cmdline = Some(cmdline);
            proc_cfg.memory_mib = u64::from(runtime.memory_mib.unwrap_or(256));
            proc_cfg.cpus = runtime.cpus.unwrap_or(2).clamp(1, 32);
            let ready_sink = Arc::clone(&ready);
            proc_cfg.console_sink = Some(Arc::new(move |chunk| ready_sink.push(chunk)));
            let helper_log = Mutex::new(HelperLog::new(Instant::now()));
            let protocol = spec.key.2;
            let cell = spec.key.0;
            proc_cfg.diagnostics_sink = Some(Arc::new(move |chunk| {
                let lines = helper_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(chunk, Instant::now());
                for line in lines {
                    log::warn!("cladefsd: {protocol:?} export helper of {cell}: {line}");
                }
            }));

            let vm = Arc::new(W2cProcessVm::boot_dax(proc_cfg).map_err(|err| {
                log::error!("cladefsd: spawning cladefs-unkernel-dax for {}: {err:#}", spec.key.0);
                Errno::EIO
            })?);

            if let Err(err) = ready.wait(&vm, self.ready_timeout) {
                log::error!(
                    "cladefsd: unkernel {:?} export startup failed for {}: {err:#}",
                    spec.key.2,
                    spec.key.0
                );
                // Undo partial startup while preserving the original error.
                let _ = vm.stop();
                return Err(Errno::EIO);
            }

            let open_vm = Arc::clone(&vm);
            let open_guest: Arc<dyn Fn() -> std::io::Result<VsockStream> + Send + Sync> =
                Arc::new(move || {
                    open_vm
                        .connect_vsock(guest_port, GUEST_CONNECT_TIMEOUT)
                        .map_err(|err| std::io::Error::other(format!("{err:#}")))
                });

            let health_vm = Arc::clone(&vm);
            let protocol = spec.key.2;
            let liveness = Mutex::new(Liveness::new(Instant::now()));
            let health_check: Arc<dyn Fn() -> Option<Errno> + Send + Sync> = Arc::new(move || {
                if let Some(ex) = health_vm.exit_result() {
                    log::error!(
                        "cladefsd: unkernel {:?} helper exited unexpectedly ({:?}: {})",
                        protocol,
                        ex.kind,
                        ex.reason
                    );
                    return Some(Errno::EIO);
                }
                let mut liveness = liveness.lock().unwrap_or_else(PoisonError::into_inner);
                let hung = liveness.hung(Instant::now(), || probe(&health_vm, guest_port));
                hung.then(|| {
                    log::error!(
                        "cladefsd: unkernel {protocol:?} guest answered no probe for \
                         {LIVENESS_GRACE:?}: taking it for hung"
                    );
                    Errno::ETIMEDOUT
                })
            });

            let runtime = Box::new(SubprocessVmRuntime { vm: Arc::clone(&vm), shutdown_port });

            start_live_export(
                listener,
                spec.key.2.as_worker_str(),
                spec.read_only,
                tls_cfg,
                u64::from(spec.max_connections),
                self.handshake_timeout,
                open_guest,
                Some(health_check),
                runtime,
                spec.reaper,
            )
        }
    }

    /// How often an export probes that its guest answers.
    const LIVENESS_INTERVAL: Duration = Duration::from_secs(10);
    /// How long a probe waits for the guest's answer.
    const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
    /// How long a guest may answer no probe before it is taken for hung: longer than a demand
    /// fault waits out storage trouble, so that a guest stalled on storage either answers again
    /// or gives up and exits first.
    const LIVENESS_GRACE: Duration =
        unkernel_host::dax::FAULT_RETRY_BUDGET.saturating_add(Duration::from_secs(30));

    /// Opens a vsock connection to the guest's server port and closes it, on a thread of its own
    /// so that a guest slow to answer stalls neither the accept loop nor a stop: whether it
    /// connected is the answer. It holds the helper only while it connects.
    fn probe(vm: &Arc<W2cProcessVm>, port: u32) -> std::sync::mpsc::Receiver<bool> {
        let (answer, answered) = std::sync::mpsc::channel();
        let vm = Arc::downgrade(vm);
        // Real host probe thread of the real unkernel backend, outside the simulation. A probe
        // that can't start answers nothing this round, as a hung guest wouldn't.
        let _ = std::thread::Builder::new().name("export-liveness".into()).spawn(move || {
            let connected = vm
                .upgrade()
                .is_some_and(|vm| vm.connect_vsock(port, LIVENESS_PROBE_TIMEOUT).is_ok());
            // The export may have gone, and its liveness with it.
            let _ = answer.send(connected);
        });
        answered
    }

    /// Whether an export's guest still answers (board 17372). Its helper alive is not enough: a
    /// guest kernel looping in a crafted image's code burns a CPU and serves nothing, and only
    /// this daemon's death would otherwise end it. A probe ([`probe`]) connects to the guest's
    /// server port: the guest kernel answers the handshake itself, without the server's help, as
    /// long as it runs.
    struct Liveness {
        probed: Instant,
        answered: Instant,
        /// The probe out, if one is: never two at once.
        pending: Option<std::sync::mpsc::Receiver<bool>>,
    }

    impl Liveness {
        fn new(now: Instant) -> Self {
            Self { probed: now, answered: now, pending: None }
        }

        /// Takes in the answer of the probe out, if it came, starts one with `probe` once
        /// [`LIVENESS_INTERVAL`] has passed since the last and none is out, and says whether the
        /// guest has answered none for [`LIVENESS_GRACE`].
        fn hung(
            &mut self,
            now: Instant,
            probe: impl FnOnce() -> std::sync::mpsc::Receiver<bool>,
        ) -> bool {
            if let Some(pending) = &self.pending {
                match pending.try_recv() {
                    Ok(connected) => {
                        if connected {
                            self.answered = now;
                        }
                        self.pending = None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => self.pending = None,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
            }
            if self.pending.is_none()
                && now.saturating_duration_since(self.probed) >= LIVENESS_INTERVAL
            {
                self.probed = now;
                self.pending = Some(probe());
            }
            now.saturating_duration_since(self.answered) >= LIVENESS_GRACE
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A helper's lines come out whole however its chunks cut them, each cut to the cap, at
        /// most the burst of them a window whatever floods in, the rest counted once a window
        /// past; a line left unended logs nothing.
        #[test]
        fn a_helpers_log_is_whole_lines_capped_per_window() {
            let start = Instant::now();
            let mut log = HelperLog::new(start);
            assert!(log.push(b"cladefs-unkernel-dax: WA", start).is_empty());
            assert_eq!(
                log.push(b"RN: waiting\npartial", start),
                ["cladefs-unkernel-dax: WARN: waiting"]
            );
            let long = vec![b'x'; 3 * MAX_CONSOLE_TAIL];
            let cut = log.push(&[&long[..], b"\n"].concat(), start);
            assert_eq!(cut.len(), 1);
            assert_eq!(cut[0].len(), MAX_CONSOLE_TAIL, "the partial line and the long one, cut");
            let flood = b"spam\n".repeat(10_000);
            let logged = log.push(&flood, start);
            assert_eq!(logged.len() as u32, HELPER_LOG_BURST - 2);
            let later = start + HELPER_LOG_WINDOW;
            let dropped = 10_000 - (HELPER_LOG_BURST - 2) as usize;
            assert_eq!(
                log.push(b"after\n", later),
                [format!("dropped {dropped} lines over the rate"), "after".to_owned()]
            );
        }

        fn answer(connected: bool) -> std::sync::mpsc::Receiver<bool> {
            let (tx, rx) = std::sync::mpsc::channel();
            tx.send(connected).unwrap();
            rx
        }

        /// A probe starts once an interval and never while one is out; its answer counts once it
        /// is in; a guest is hung exactly once the grace has passed since its last answer, a
        /// probe still out included.
        #[test]
        fn a_guest_is_hung_only_after_the_grace_without_an_answer() {
            let start = Instant::now();
            let at = |secs: u64| start + Duration::from_secs(secs);
            let mut liveness = Liveness::new(start);
            assert!(!liveness.hung(at(1), || panic!("probed before the interval")));
            let interval = LIVENESS_INTERVAL.as_secs();
            let grace = LIVENESS_GRACE.as_secs();
            let mut t = interval;
            while t < grace {
                assert!(!liveness.hung(at(t), || answer(false)), "hung at {t}s");
                t += interval;
            }
            assert!(liveness.hung(at(t), || answer(false)), "not hung at {t}s");
            // An answer counts once it is in, at the next check.
            assert!(liveness.hung(at(t + interval), || answer(true)));
            assert!(!liveness.hung(at(t + 2 * interval), || answer(false)));
            // A probe that never answers is the only one out until it does.
            let (_silent, out) = std::sync::mpsc::channel();
            assert!(!liveness.hung(at(t + 3 * interval), || out));
            assert!(!liveness.hung(at(t + 4 * interval), || panic!("probed while one is out")));
            assert!(liveness.hung(at(t + 2 * interval + grace), || panic!("probed twice")));
        }

        fn feed_chunks(
            data: &[u8],
            chunk_size: usize,
        ) -> impl FnMut(&mut [u8]) -> std::io::Result<usize> + '_ {
            let mut offset = 0usize;
            move |dst: &mut [u8]| {
                if offset >= data.len() {
                    return Ok(0);
                }
                let take = (data.len() - offset).min(dst.len()).min(chunk_size);
                dst[..take].copy_from_slice(&data[offset..offset + take]);
                offset += take;
                Ok(take)
            }
        }

        /// The guest's shutdown reply is untrusted input: valid `"OK\n"` (even split across
        /// chunks or up to the exact byte cap) succeeds, error lines report the guest error, and
        /// any endless or oversized stream without `\n` aborts promptly within
        /// [`MAX_SHUTDOWN_REPLY_BYTES`] without growing `reply` past the cap (board 19202).
        #[test]
        fn shutdown_reply_is_bounded_and_validates_ok_line() {
            // Happy paths: single chunk, byte-by-byte, CRLF, and EOF-terminated `"OK"`.
            read_shutdown_reply(feed_chunks(b"OK\n", 64)).unwrap();
            read_shutdown_reply(feed_chunks(b"OK\n", 1)).unwrap();
            read_shutdown_reply(feed_chunks(b"OK\r\n", 64)).unwrap();
            read_shutdown_reply(feed_chunks(b"OK", 64)).unwrap();

            // Guest error line and empty EOF fail with the guest-error diagnostic.
            let err = read_shutdown_reply(feed_chunks(b"ERR:16\n", 64)).unwrap_err();
            assert!(err.to_string().contains("ERR:16"), "unexpected err: {err:#}");
            assert!(read_shutdown_reply(feed_chunks(b"", 64)).is_err());

            // Non-UTF-8 reply fails cleanly without panicking.
            assert!(read_shutdown_reply(feed_chunks(b"\xff\xfe\n", 64)).is_err());

            // Transport I/O error propagates immediately.
            let err = read_shutdown_reply(|_| {
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))
            })
            .unwrap_err();
            assert!(err.to_string().contains("timed out"), "unexpected err: {err:#}");

            // Exact limit ending in `\n`: accepted by the reader (both OK and non-OK).
            let mut exact_ok = vec![b' '; MAX_SHUTDOWN_REPLY_BYTES - 3];
            exact_ok.extend_from_slice(b"OK\n");
            assert_eq!(exact_ok.len(), MAX_SHUTDOWN_REPLY_BYTES);
            read_shutdown_reply(feed_chunks(&exact_ok, 64)).unwrap();
            read_shutdown_reply(feed_chunks(&exact_ok, 1)).unwrap();

            let mut exact_err = vec![b'e'; MAX_SHUTDOWN_REPLY_BYTES - 1];
            exact_err.push(b'\n');
            assert_eq!(exact_err.len(), MAX_SHUTDOWN_REPLY_BYTES);
            let err = read_shutdown_reply(feed_chunks(&exact_err, 64)).unwrap_err();
            assert!(
                err.to_string().contains("guest clean shutdown/umount failed"),
                "exact-limit error line should reach reply validation, got: {err:#}"
            );

            // Exact limit + 1 ending in `\n`: rejected at the size cap before reading past it.
            let mut over_ok = vec![b' '; MAX_SHUTDOWN_REPLY_BYTES - 2];
            over_ok.extend_from_slice(b"OK\n");
            assert_eq!(over_ok.len(), MAX_SHUTDOWN_REPLY_BYTES + 1);
            let mut read_so_far = 0usize;
            let err = read_shutdown_reply(|dst| {
                if read_so_far >= over_ok.len() {
                    return Ok(0);
                }
                let take = (over_ok.len() - read_so_far).min(dst.len());
                dst[..take].copy_from_slice(&over_ok[read_so_far..read_so_far + take]);
                read_so_far += take;
                Ok(take)
            })
            .unwrap_err();
            assert!(
                read_so_far <= MAX_SHUTDOWN_REPLY_BYTES,
                "read {read_so_far} bytes past cap {MAX_SHUTDOWN_REPLY_BYTES}"
            );
            assert!(
                err.to_string().contains("exceeded"),
                "expected size-limit error, got: {err:#}"
            );

            // Hostile endless stream of non-newline bytes (64-byte, 13-byte, and 1-byte chunks):
            // must abort within `MAX_SHUTDOWN_REPLY_BYTES` instead of accumulating unboundedly.
            for chunk_size in [64usize, 13, 1] {
                let mut total_read = 0usize;
                let err = read_shutdown_reply(|dst| {
                    // Safety ceiling so a regression fails the assertion fast instead of OOMing.
                    if total_read >= 64 * 1024 {
                        return Ok(0);
                    }
                    let take = dst.len().min(chunk_size);
                    dst[..take].fill(b'A');
                    total_read += take;
                    Ok(take)
                })
                .unwrap_err();
                assert!(
                    total_read <= MAX_SHUTDOWN_REPLY_BYTES,
                    "chunk_size={chunk_size}: read {total_read} bytes from endless guest stream (cap {MAX_SHUTDOWN_REPLY_BYTES})"
                );
                assert!(
                    err.to_string().contains("exceeded"),
                    "chunk_size={chunk_size}: expected size-limit error, got: {err:#}"
                );
            }
        }
    }

    struct ConsoleReadyState {
        ready: bool,
        tail: String,
    }

    /// The most lines of a helper's own (its stderr: a demand fault waiting out storage, or
    /// failing for good; its guest's trap) an export logs each [`HELPER_LOG_WINDOW`], the rest
    /// counted: a compromised helper can't flood the daemon's log, which every tenant's share.
    const HELPER_LOG_BURST: u32 = 20;
    const HELPER_LOG_WINDOW: Duration = Duration::from_secs(60);

    /// The helper's own lines to log, from its stderr, which has a pipe of its own: no guest
    /// writes it, nor cuts into its lines (`W2cDaxProcessConfig::diagnostics_sink`).
    struct HelperLog {
        line: Vec<u8>,
        window: Instant,
        logged: u32,
        dropped: u64,
    }

    impl HelperLog {
        fn new(now: Instant) -> Self {
            Self { line: Vec::new(), window: now, logged: 0, dropped: 0 }
        }

        /// Takes in `chunk` and returns what to log of the lines it ends: each line, cut to
        /// [`MAX_CONSOLE_TAIL`] bytes, up to [`HELPER_LOG_BURST`] a window, and once a window
        /// past one that dropped some, how many it dropped.
        fn push(&mut self, chunk: &[u8], now: Instant) -> Vec<String> {
            let mut out = Vec::new();
            for &b in chunk {
                if b != b'\n' {
                    if self.line.len() < MAX_CONSOLE_TAIL {
                        self.line.push(b);
                    }
                    continue;
                }
                if now.saturating_duration_since(self.window) >= HELPER_LOG_WINDOW {
                    if self.dropped > 0 {
                        out.push(format!("dropped {} lines over the rate", self.dropped));
                    }
                    self.window = now;
                    self.logged = 0;
                    self.dropped = 0;
                }
                if self.logged < HELPER_LOG_BURST {
                    self.logged += 1;
                    out.push(String::from_utf8_lossy(&self.line).trim_end().to_owned());
                } else {
                    self.dropped += 1;
                }
                self.line.clear();
            }
            out
        }
    }

    struct ConsoleReadySignal {
        needle: String,
        state: Mutex<ConsoleReadyState>,
        cv: Condvar,
    }

    impl ConsoleReadySignal {
        fn new(needle: String) -> Self {
            Self {
                needle,
                state: Mutex::new(ConsoleReadyState { ready: false, tail: String::new() }),
                cv: Condvar::new(),
            }
        }

        fn push(&self, chunk: &[u8]) {
            let text = String::from_utf8_lossy(chunk);
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.tail.push_str(&text);
            if st.tail.len() > MAX_CONSOLE_TAIL {
                let mut cut = st.tail.len() - MAX_CONSOLE_TAIL;
                while !st.tail.is_char_boundary(cut) {
                    cut += 1;
                }
                st.tail.drain(..cut);
            }
            if !st.ready && st.tail.contains(&self.needle) {
                st.ready = true;
                self.cv.notify_all();
            }
        }

        fn wait(&self, vm: &W2cProcessVm, timeout: Duration) -> anyhow::Result<()> {
            let deadline = Instant::now() + timeout;
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if st.ready {
                    return Ok(());
                }
                if let Some(ex) = vm.exit_result() {
                    let tail = st.tail.clone();
                    drop(st);
                    anyhow::bail!(
                        "cladefs-unkernel-dax exited before ready ({:?}: {}): {}",
                        ex.kind,
                        ex.reason,
                        tail.trim()
                    );
                }
                let now = Instant::now();
                if now >= deadline {
                    let tail = st.tail.clone();
                    drop(st);
                    anyhow::bail!(
                        "export guest did not report ready within {timeout:?}: {}",
                        tail.trim()
                    );
                }
                let slice = deadline.saturating_duration_since(now).min(Duration::from_millis(10));
                let (guard, _) =
                    self.cv.wait_timeout(st, slice).unwrap_or_else(PoisonError::into_inner);
                st = guard;
            }
        }
    }

    /// Reads a single newline-terminated shutdown reply line (up to [`MAX_SHUTDOWN_REPLY_BYTES`]
    /// bytes) from the untrusted export guest and checks that it equals `"OK"`.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn read_shutdown_reply(
        mut read_chunk: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
    ) -> anyhow::Result<()> {
        let mut reply = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let Some(remaining) = MAX_SHUTDOWN_REPLY_BYTES.checked_sub(reply.len()) else {
                anyhow::bail!(
                    "guest shutdown reply exceeded {MAX_SHUTDOWN_REPLY_BYTES} bytes without newline"
                );
            };
            let read_len = remaining.min(buf.len());
            let Some(dst) = buf.get_mut(..read_len) else {
                anyhow::bail!("guest shutdown reply read buffer overflow");
            };
            let n = read_chunk(dst)?;
            if n == 0 {
                break;
            }
            let Some(chunk) = dst.get(..n) else {
                anyhow::bail!("guest shutdown reply read returned out-of-bounds length {n}");
            };
            if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                if let Some(line_part) = chunk.get(..nl) {
                    reply.extend_from_slice(line_part);
                }
                break;
            }
            let Some(total) = reply.len().checked_add(chunk.len()) else {
                anyhow::bail!(
                    "guest shutdown reply exceeded {MAX_SHUTDOWN_REPLY_BYTES} bytes without newline"
                );
            };
            if total >= MAX_SHUTDOWN_REPLY_BYTES {
                anyhow::bail!(
                    "guest shutdown reply exceeded {MAX_SHUTDOWN_REPLY_BYTES} bytes without newline"
                );
            }
            reply.extend_from_slice(chunk);
        }
        let text = String::from_utf8_lossy(&reply);
        if text.trim() != "OK" {
            anyhow::bail!("guest clean shutdown/umount failed: {:?}", text.trim());
        }
        Ok(())
    }

    struct SubprocessVmRuntime {
        vm: Arc<W2cProcessVm>,
        shutdown_port: u32,
    }

    impl ExportRuntime for SubprocessVmRuntime {
        fn check_failed(&self) -> Option<Errno> {
            self.vm.exit_result().map(|_| Errno::EIO)
        }

        fn shutdown(&mut self, _read_only: bool) -> Result<(), Errno> {
            let mut unmount_err: Option<anyhow::Error> = None;

            if let Some(ex) = self.vm.exit_result() {
                unmount_err = Some(anyhow::anyhow!(
                    "cladefs-unkernel-dax exited before clean unmount of /mnt/cell ({:?}: {})",
                    ex.kind,
                    ex.reason
                ));
            } else {
                let teardown: anyhow::Result<()> = (|| {
                    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
                    let stream = self.vm.connect_vsock(
                        self.shutdown_port,
                        GUEST_CONNECT_TIMEOUT.min(SHUTDOWN_TIMEOUT),
                    )?;
                    read_shutdown_reply(|buf| stream.read_timeout(buf, Some(deadline)))
                })();
                if let Err(err) = teardown {
                    unmount_err = Some(err);
                }
            }

            let stop_res = self.vm.stop();

            if let Some(err) = unmount_err {
                log::error!("cladefsd: export teardown failed: {err:#}");
                return Err(Errno::EIO);
            }
            if let Err(err) = stop_res {
                log::error!("cladefsd: export helper stop failed: {err:#}");
                return Err(Errno::EIO);
            }
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments, reason = "live export wiring")]
    pub(super) fn start_live_export<G: GuestStream>(
        listener: TcpListener,
        proto_name: &str,
        read_only: bool,
        tls_cfg: Option<Arc<rustls::ServerConfig>>,
        max_conns: u64,
        handshake_timeout: Duration,
        open_guest: Arc<dyn Fn() -> std::io::Result<G> + Send + Sync>,
        health_check: Option<Arc<dyn Fn() -> Option<Errno> + Send + Sync>>,
        runtime: Box<dyn ExportRuntime>,
        reaper: Reaper,
    ) -> Result<Box<dyn Export>, Errno> {
        let bound_addr = listener.local_addr().map_err(|err| errno_of(&err))?.to_string();
        let counters = Arc::new(Counters::default());
        let admission = Arc::new(Mutex::new(Admission { accepting: true, active_conns: 0 }));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicI32::new(0));
        let has_tls = tls_cfg.is_some();

        let accept_thread = {
            let counters = Arc::clone(&counters);
            let admission = Arc::clone(&admission);
            let stop_flag = Arc::clone(&stop_flag);
            let failed_flag = Arc::clone(&failed);
            let loop_reaper = reaper.clone();
            // Real host accept-loop thread for in-process unkernel TCP proxy, outside the simulation.
            match std::thread::Builder::new().name(format!("export-{proto_name}")).spawn(
                move || {
                    run_accept_loop(
                        listener,
                        open_guest,
                        health_check,
                        tls_cfg,
                        max_conns,
                        handshake_timeout,
                        counters,
                        admission,
                        stop_flag,
                        failed_flag,
                        loop_reaper,
                    );
                },
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    let mut rt = runtime;
                    // Undo partial startup while preserving the original error.
                    let _ = rt.shutdown(true);
                    return Err(errno_of(&err));
                }
            }
        };

        Ok(Box::new(LiveExport {
            address: bound_addr,
            read_only,
            tls: has_tls,
            counters,
            admission,
            stop_flag,
            failed,
            accept_thread: Some(accept_thread),
            runtime: Mutex::new(Some(runtime)),
            reaper,
        }))
    }

    struct LiveExport {
        address: String,
        read_only: bool,
        tls: bool,
        counters: Arc<Counters>,
        admission: Arc<Mutex<Admission>>,
        stop_flag: Arc<AtomicBool>,
        failed: Arc<AtomicI32>,
        accept_thread: Option<std::thread::JoinHandle<()>>,
        runtime: Mutex<Option<Box<dyn ExportRuntime>>>,
        /// Called by whichever of the accept loop and [`Export::failed`] finds the failure
        /// first: the accept loop stops once `failed()` has.
        reaper: Reaper,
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
            if let Ok(guard) = self.runtime.try_lock()
                && let Some(rt) = guard.as_ref()
                && let Some(errno) = rt.check_failed()
            {
                self.failed.store(errno.raw(), Ordering::Release);
                self.stop_flag.store(true, Ordering::Release);
                // The accept loop, stopping now, won't: a reap of a slot already torn down finds
                // nothing to do.
                self.reaper.reap();
                return Some(errno);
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
                // Joining for teardown. A panicked worker has already stopped.
                let _ = handle.join();
            }
            let runtime = self.runtime.lock().unwrap_or_else(PoisonError::into_inner).take();
            let stop_err = runtime.and_then(|mut rt| rt.shutdown(self.read_only).err());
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
            // Drop has no caller to receive a teardown error.
            let _ = self.stop(true);
        }
    }

    #[allow(clippy::too_many_arguments, reason = "internal export accept loop")]
    fn run_accept_loop<G: GuestStream>(
        listener: TcpListener,
        open_guest: Arc<dyn Fn() -> std::io::Result<G> + Send + Sync>,
        health_check: Option<Arc<dyn Fn() -> Option<Errno> + Send + Sync>>,
        tls_cfg: Option<Arc<rustls::ServerConfig>>,
        max_conns: u64,
        handshake_timeout: Duration,
        counters: Arc<Counters>,
        admission: Arc<Mutex<Admission>>,
        stop_flag: Arc<AtomicBool>,
        failed: Arc<AtomicI32>,
        reaper: Reaper,
    ) {
        let mut conns = Vec::new();
        let mut last_health = Instant::now();
        while !stop_flag.load(Ordering::Acquire) {
            if let Some(check) = &health_check
                && last_health.elapsed() >= HEALTH_INTERVAL
            {
                last_health = Instant::now();
                if let Some(errno) = check() {
                    failed.store(errno.raw(), Ordering::Release);
                    stop_flag.store(true, Ordering::Release);
                    // Its slot goes now, not at the next `Serve*` (board 17375): the reap waits
                    // for this thread, which `LiveExport::stop` joins, after the loop below.
                    reaper.reap();
                    break;
                }
            }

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
            // A socket tuning hint only. The connection remains usable.
            let _ = tcp.set_nodelay(true);
            let open_guest = Arc::clone(&open_guest);
            let tls_cfg = tls_cfg.clone();
            let conn_counters = Arc::clone(&counters);
            let conn_admission = Arc::clone(&admission);
            let stop_conn = Arc::clone(&stop_flag);
            // Real host per-connection proxy thread for in-process unkernel TCP bridge, outside the simulation.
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
                        open_guest.as_ref(),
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
            // Joining for teardown. A panicked worker has already stopped.
            let _ = handle.join();
        }
    }

    fn proxy_connection<G: GuestStream>(
        mut tcp: TcpStream,
        open_guest: &(dyn Fn() -> std::io::Result<G> + Send + Sync),
        tls_cfg: Option<Arc<rustls::ServerConfig>>,
        handshake_timeout: Duration,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        tcp.set_nonblocking(true)?;
        match tls_cfg {
            None => {
                let guest = open_guest()?;
                proxy_plain(tcp, guest, counters, stop_flag)
            }
            Some(cfg) => {
                let mut conn = rustls::ServerConnection::new(cfg)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                conn.set_buffer_limit(Some(256 * 1024));
                // Complete and authenticate the mTLS handshake within `handshake_timeout` BEFORE
                // opening any guest stream (review 575 #3690).
                complete_tls_handshake(
                    &mut tcp,
                    &mut conn,
                    handshake_timeout,
                    counters,
                    stop_flag,
                )?;
                let guest = open_guest()?;
                proxy_tls(tcp, guest, conn, counters, stop_flag)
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

    fn proxy_plain<G: GuestStream>(
        mut tcp: TcpStream,
        mut guest: G,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        let mut t2g: Vec<u8> = Vec::new();
        let mut g2t: Vec<u8> = Vec::new();
        let mut t2g_off = 0usize;
        let mut g2t_off = 0usize;
        let mut tcp_eof = false;
        let mut guest_eof = false;
        let mut scratch = vec![0u8; 64 * 1024];
        let (guest_rx_fd, guest_rx_ev) = guest.rx_poll();
        let (guest_tx_fd, guest_tx_ev) = guest.tx_poll();

        while !stop_flag.load(Ordering::Acquire) {
            if tcp_eof && t2g_off == t2g.len() && guest_eof && g2t_off == g2t.len() {
                break;
            }
            let want_read_guest = !guest_eof && g2t_off == g2t.len();
            let want_write_guest = t2g_off < t2g.len();
            let mut pfds = [
                libc::pollfd {
                    fd: tcp.as_raw_fd(),
                    events: (if !tcp_eof && t2g_off == t2g.len() { libc::POLLIN } else { 0 })
                        | (if g2t_off < g2t.len() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
                libc::pollfd {
                    fd: if want_read_guest { guest_rx_fd } else { -1 },
                    events: if want_read_guest { guest_rx_ev } else { 0 },
                    revents: 0,
                },
                libc::pollfd {
                    fd: if want_write_guest { guest_tx_fd } else { -1 },
                    events: if want_write_guest { guest_tx_ev } else { 0 },
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid three-element `pollfd` array for this call.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 50) };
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
                && t2g_off == t2g.len()
                && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match tcp.read(&mut scratch) {
                    Ok(0) => {
                        tcp_eof = true;
                        // The peer may already have disconnected during teardown.
                        let _ = guest.shutdown_write();
                    }
                    Ok(n) => {
                        t2g.clear();
                        t2g.extend_from_slice(&scratch[..n]);
                        t2g_off = 0;
                        counters.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if t2g_off < t2g.len() {
                match guest.try_write(&t2g[t2g_off..]) {
                    Ok(n) => {
                        t2g_off += n;
                        if t2g_off == t2g.len() {
                            t2g.clear();
                            t2g_off = 0;
                            if tcp_eof {
                                // The peer may already have disconnected during teardown.
                                let _ = guest.shutdown_write();
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if want_read_guest
                && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match guest.try_read(&mut scratch) {
                    Ok(0) => {
                        guest_eof = true;
                        // The peer may already have disconnected during teardown.
                        let _ = tcp.shutdown(Shutdown::Write);
                    }
                    Ok(n) => {
                        g2t.clear();
                        g2t.extend_from_slice(&scratch[..n]);
                        g2t_off = 0;
                        counters.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if g2t_off < g2t.len() {
                match tcp.write(&g2t[g2t_off..]) {
                    Ok(n) => {
                        g2t_off += n;
                        if g2t_off == g2t.len() {
                            g2t.clear();
                            g2t_off = 0;
                            if guest_eof {
                                // The peer may already have disconnected during teardown.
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

    fn proxy_tls<G: GuestStream>(
        mut tcp: TcpStream,
        mut guest: G,
        mut conn: rustls::ServerConnection,
        counters: &Counters,
        stop_flag: &AtomicBool,
    ) -> std::io::Result<()> {
        let mut to_guest: Vec<u8> = Vec::new();
        let mut to_guest_off = 0usize;
        let mut to_tls: Vec<u8> = Vec::new();
        let mut to_tls_off = 0usize;
        let mut scratch = vec![0u8; 64 * 1024];
        let mut tcp_closed = false;
        let mut guest_eof = false;
        let mut guest_shutdown = false;
        let mut sent_close_notify = false;
        let mut tcp_shutdown = false;
        let (guest_rx_fd, guest_rx_ev) = guest.rx_poll();
        let (guest_tx_fd, guest_tx_ev) = guest.tx_poll();

        // Drain any early application data decrypted during the final handshake flight.
        loop {
            match conn.reader().read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    to_guest.extend_from_slice(&scratch[..n]);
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
            if guest_eof && to_tls_off == to_tls.len() && !sent_close_notify {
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
                // The peer may already have disconnected during teardown.
                let _ = tcp.shutdown(Shutdown::Write);
                tcp_shutdown = true;
            }
            if tcp_closed && to_guest_off == to_guest.len() && !guest_shutdown {
                // The peer may already have disconnected during teardown.
                let _ = guest.shutdown_write();
                guest_shutdown = true;
            }
            if guest_shutdown && tcp_shutdown {
                break;
            }

            let can_read_guest = !guest_eof && to_tls_off == to_tls.len() && !conn.wants_write();
            let want_write_guest = to_guest_off < to_guest.len();
            let mut pfds = [
                libc::pollfd {
                    fd: tcp.as_raw_fd(),
                    events: (if !tcp_closed && conn.wants_read() && to_guest_off == to_guest.len() {
                        libc::POLLIN
                    } else {
                        0
                    }) | (if conn.wants_write() { libc::POLLOUT } else { 0 }),
                    revents: 0,
                },
                libc::pollfd {
                    fd: if can_read_guest { guest_rx_fd } else { -1 },
                    events: if can_read_guest { guest_rx_ev } else { 0 },
                    revents: 0,
                },
                libc::pollfd {
                    fd: if want_write_guest { guest_tx_fd } else { -1 },
                    events: if want_write_guest { guest_tx_ev } else { 0 },
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid three-element `pollfd` array for this call.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 50) };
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
                                    to_guest.extend_from_slice(&scratch[..n]);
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
            if to_guest_off < to_guest.len() {
                match guest.try_write(&to_guest[to_guest_off..]) {
                    Ok(n) => {
                        to_guest_off += n;
                        if to_guest_off == to_guest.len() {
                            to_guest.clear();
                            to_guest_off = 0;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if can_read_guest
                && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            {
                match guest.try_read(&mut scratch) {
                    Ok(0) => guest_eof = true,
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

/// The Linux test binary has no guest kernel. Substitute only the guest end
/// of the stream, retaining Serve9p admission, live TCP proxy, and Stop9p.
#[cfg(all(test, target_os = "linux", not(madsim)))]
pub(crate) mod testing {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::Sender;

    pub(crate) struct Guest(pub CellId, pub Sender<UnixStream>);

    impl Backend for Guest {
        fn available(&self, protocol: Protocol) -> bool {
            protocol == Protocol::NineP
        }

        fn start(&self, _: &Arc<Daemon>, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            assert_eq!(spec.key.0, self.0);
            let listener = std::net::TcpListener::bind(spec.listen_addr).unwrap();
            listener.set_nonblocking(true).unwrap();
            let send = self.1.clone();
            real::start_live_export(
                listener,
                "9p",
                spec.read_only,
                None,
                u64::from(spec.max_connections),
                real::HANDSHAKE_TIMEOUT,
                Arc::new(move || {
                    let (host, guest) = UnixStream::pair()?;
                    host.set_nonblocking(true)?;
                    send.send(guest).map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                    Ok(host)
                }),
                None,
                Box::new(Guest(self.0, self.1.clone())),
                spec.reaper,
            )
        }
    }

    impl real::ExportRuntime for Guest {
        fn check_failed(&self) -> Option<Errno> {
            None
        }
        fn shutdown(&mut self, _: bool) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// A backend of version exports that fail once `fail` is set, as an export's helper exiting
    /// or its guest hanging does: through the live export's health check. It keeps what each
    /// export held, for a test to see it released.
    #[derive(Default)]
    pub(crate) struct Failing {
        pub fail: Arc<std::sync::atomic::AtomicBool>,
        pub versions: Mutex<Vec<std::sync::Weak<cladefs_core::read_only::VersionReader>>>,
        pub sockets: Mutex<Vec<std::path::PathBuf>>,
    }

    struct Failed(Arc<std::sync::atomic::AtomicBool>);

    impl Backend for Failing {
        fn available(&self, _: Protocol) -> bool {
            true
        }

        fn needs_vm_socket(&self) -> bool {
            true
        }

        fn start(&self, _: &Arc<Daemon>, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            let version = spec.version.as_ref().expect("a version export");
            self.versions.lock().unwrap().push(Arc::downgrade(version));
            self.sockets.lock().unwrap().push(spec.vm_socket.clone().expect("its VM socket"));
            let listener = std::net::TcpListener::bind(spec.listen_addr).unwrap();
            listener.set_nonblocking(true).unwrap();
            let fail = Arc::clone(&self.fail);
            real::start_live_export(
                listener,
                "9p",
                spec.read_only,
                None,
                u64::from(spec.max_connections),
                real::HANDSHAKE_TIMEOUT,
                Arc::new(|| -> std::io::Result<UnixStream> {
                    Err(std::io::ErrorKind::ConnectionRefused.into())
                }),
                Some(Arc::new(move || {
                    fail.load(std::sync::atomic::Ordering::Acquire).then_some(Errno::EIO)
                })),
                Box::new(Failed(Arc::clone(&self.fail))),
                spec.reaper,
            )
        }
    }

    impl real::ExportRuntime for Failed {
        fn check_failed(&self) -> Option<Errno> {
            self.0.load(std::sync::atomic::Ordering::Acquire).then_some(Errno::EIO)
        }

        /// As a helper that exited: its teardown fails.
        fn shutdown(&mut self, _: bool) -> Result<(), Errno> {
            self.check_failed().map_or(Ok(()), Err)
        }
    }
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use shuttle::{future::block_on, thread};

    #[test]
    fn a_waiting_export_cannot_reuse_a_slot_removed_during_stop() {
        shuttle::check_random(
            || {
                let state = Arc::new(State::default());
                let key = (CellId { tenant: 1, id: 2 }, 0, Protocol::NineP);
                let (stopping, held) = block_on(state.hold(key, true)).unwrap();
                let restart = {
                    let state = state.clone();
                    thread::spawn(move || block_on(state.hold(key, true)).unwrap())
                };
                thread::yield_now();
                state.forget(key, &stopping, &held);
                drop(held);
                let (current, guard) = restart.join().unwrap();
                assert!(!Arc::ptr_eq(&stopping, &current));
                assert!(state.is_slot(key, &current));
                state.forget(key, &current, &guard);
                drop(guard);
                assert!(block_on(state.hold(key, false)).is_none());
            },
            32,
        );
    }
}
