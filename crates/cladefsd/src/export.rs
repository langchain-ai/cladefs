// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: remote filesystem exports (`Serve9p`, `ServeNfs`; boards 16073, 16074, 16258).
//!
//! Exposes a `Kind::Disk` cell — either the live cell (`version == 0`, writable or read-only) or
//! an immutable version (`version != 0`, read-only through a protected reader) —
//! remotely over TCP (plain TCP by default, or mutual TLS when `tls_dir` is configured).
//!
//! Each export runs `unkernel` (Linux 7.3 Wasm64 + `kwemu` JIT) **in-process** over patched V8
//! (`unkernel_host` + `v8_wasm`), mapping this daemon's sealed tenant slab arenas directly into
//! V8's `memory64` DAX window (`crate::export_dax::InProcessDaxDisk`) with zero Node.js
//! subprocesses, zero `.mjs` workers, zero `SCM_RIGHTS` VM sockets, and zero bridge Unix sockets.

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
    pub version: Option<Arc<cladefs_core::read_only::VersionReader>>,
    pub read_only: bool,
    pub listen_addr: String,
    /// Populated only when [`Backend::needs_vm_socket`] returns `true`.
    #[cfg_attr(not(test), allow(dead_code, reason = "only used by test VM-socket backend"))]
    pub vm_socket: Option<PathBuf>,
    pub tls_dir: Option<PathBuf>,
    pub max_connections: u32,
}

/// Runtime backend that launches and bridges exports (in-process `unkernel_host` or test double).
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
    _vm_socket: Option<crate::VmSocketGuard>,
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

/// Disconnect only named exports on reader-host retirement.
pub(crate) async fn stop_versions(daemon: &Arc<Daemon>) {
    for (key, _) in daemon.exports.all() {
        if key.1 != 0
            && let Err(err) = stop(daemon, key, true).await
            && err != Errno::ENOENT
        {
            log::error!("cladefsd: stopping retired version export {key:?}: {err}");
        }
    }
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
        _vm_socket,
        temp_dir,
        _version,
    } = active;
    // Keep the reference through guest shutdown and DAX teardown.
    drop(export);
    #[cfg(not(madsim))]
    drop(_vm_socket);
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

    let (runtime_dir, vm_socket) = if version.is_none() && backend.needs_vm_socket() {
        let dir = make_export_dir(key)?;
        let sock = dir.join("vm.sock");
        (Some(dir), Some(sock))
    } else {
        (None, None)
    };

    #[cfg(not(madsim))]
    let vm_guard = if let (Some(sock), true) = (&vm_socket, daemon.disk_pool().is_some()) {
        match daemon.serve_vm_socket_for_cell(key.0, sock.clone(), None, None).await {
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
    };
    let daemon_for_start = Arc::clone(daemon);
    let started = cells::blocking(move || backend.start(&daemon_for_start, spec)).await;
    match started {
        Ok(export) => Ok(ActiveExport {
            export,
            #[cfg(not(madsim))]
            _vm_socket: vm_guard,
            temp_dir: runtime_dir,
            _version: version,
        }),
        Err(errno) => {
            #[cfg(not(madsim))]
            drop(vm_guard);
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
    use crate::export_dax::InProcessDaxDisk;
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicI32};
    use std::time::{Duration, Instant};
    use unkernel_host::{UnkernelVm, VmConfig, VsockStream};

    const START_TIMEOUT: Duration = Duration::from_secs(60);
    const READY_TIMEOUT: Duration = Duration::from_secs(15);
    const GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    const HEALTH_INTERVAL: Duration = Duration::from_secs(2);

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
        start_timeout: Duration,
        ready_timeout: Duration,
    }

    impl UnkernelBackend {
        pub(super) fn new(serve_9p: Serve9pConfig, serve_nfs: ServeNfsConfig) -> Self {
            Self {
                serve_9p,
                serve_nfs,
                handshake_timeout: HANDSHAKE_TIMEOUT,
                start_timeout: START_TIMEOUT,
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

        fn start(&self, daemon: &Arc<Daemon>, spec: Spec) -> Result<Box<dyn Export>, Errno> {
            if !v8_wasm::is_available() {
                log::error!("cladefsd: in-process V8 is not linked in this build");
                return Err(Errno::ENOTSUP);
            }

            let (section, runtime, guest_bin_path, nfs_threads) = match spec.key.2 {
                Protocol::NineP => {
                    let bin = self.serve_9p.guest_9pd_bin.clone().ok_or_else(|| {
                        log::error!("cladefsd: serve_9p.guest_9pd_bin is required");
                        Errno::ENOTSUP
                    })?;
                    ("serve_9p", &self.serve_9p.runtime, bin, None)
                }
                Protocol::Nfs4 => {
                    let bin = self.serve_nfs.guest_nfsd_bin.clone().ok_or_else(|| {
                        log::error!("cladefsd: serve_nfs.guest_nfsd_bin is required");
                        Errno::ENOTSUP
                    })?;
                    ("serve_nfs", &self.serve_nfs.runtime, bin, Some(self.serve_nfs.threads()))
                }
            };

            let kernel_path = runtime.kernel.clone().ok_or_else(|| {
                log::error!("cladefsd: {section}.kernel is required");
                Errno::ENOTSUP
            })?;

            let tls_cfg = match &spec.tls_dir {
                Some(dir) => Some(load_mtls_server_config(dir).map_err(|err| {
                    log::error!("cladefsd: loading {section} mTLS from {}: {err}", dir.display());
                    Errno::EINVAL
                })?),
                None => None,
            };

            // Bind TCP listener first so invalid bind addresses fail before booting the VM.
            let listener = TcpListener::bind(&spec.listen_addr).map_err(|err| {
                log::warn!("cladefsd: binding export listener {}: {err}", spec.listen_addr);
                errno_of(&err)
            })?;
            listener.set_nonblocking(true).map_err(|err| errno_of(&err))?;

            // Real host kernel artifact read, outside the simulation.
            let kernel_bytes = std::fs::read(&kernel_path).map_err(|err| {
                log::error!("cladefsd: reading {section}.kernel {}: {err}", kernel_path.display());
                errno_of(&err)
            })?;
            let initrd_bytes = match &runtime.initrd {
                // Real host initrd artifact read, outside the simulation.
                Some(path) => Some(std::fs::read(path).map_err(|err| {
                    log::error!("cladefsd: reading {section}.initrd {}: {err}", path.display());
                    errno_of(&err)
                })?),
                None => None,
            };
            // Real host guest binary read, outside the simulation.
            let guest_bin_bytes = std::fs::read(&guest_bin_path).map_err(|err| {
                log::error!(
                    "cladefsd: reading {section} guest binary {}: {err}",
                    guest_bin_path.display()
                );
                errno_of(&err)
            })?;

            let disk = InProcessDaxDisk::open(
                daemon,
                spec.key.0,
                spec.key.2,
                spec.read_only,
                spec.version.clone(),
            )?;
            let mut cfg = VmConfig::new(kernel_bytes);
            // Export guests run stock Linux 9pd/knfsd and do not need guest-driven Wasm JIT
            // compilation inside the shared multi-tenant daemon (board 17172).
            cfg.jit = false;
            cfg.initrd = initrd_bytes;
            cfg.cmdline = Some("console=hvc0 rdinit=/init".to_owned());
            cfg.memory_mib = u64::from(runtime.memory_mib.unwrap_or(512));
            cfg.dax.push(Box::new(disk));

            let vm = Arc::new(UnkernelVm::boot(cfg).map_err(|err| {
                log::error!("cladefsd: booting in-process unkernel for {}: {err:#}", spec.key.0);
                Errno::EIO
            })?);

            let guest_port = spec.key.2.default_guest_port();
            let guest_pid = match setup_guest(
                &vm,
                spec.key.2,
                spec.read_only,
                &guest_bin_bytes,
                guest_port,
                nfs_threads.unwrap_or(ServeNfsConfig::DEFAULT_THREADS),
                self.start_timeout,
                self.ready_timeout,
            ) {
                Ok(pid) => pid,
                Err(err) => {
                    log::error!(
                        "cladefsd: in-process unkernel {:?} setup failed for {}: {err:#}",
                        spec.key.2,
                        spec.key.0
                    );
                    // Undo partial startup while preserving the original error.
                    let _ = vm.stop(false);
                    return Err(Errno::EIO);
                }
            };

            let open_vm = Arc::clone(&vm);
            let protocol = spec.key.2;
            let open_guest: Arc<dyn Fn() -> std::io::Result<VsockStream> + Send + Sync> =
                Arc::new(move || {
                    let res = match protocol {
                        Protocol::NineP => open_vm.connect_vsock(guest_port, GUEST_CONNECT_TIMEOUT),
                        Protocol::Nfs4 => {
                            open_vm.connect_guest_tcp(guest_port as u16, GUEST_CONNECT_TIMEOUT)
                        }
                    };
                    res.map_err(|err| std::io::Error::other(format!("{err:#}")))
                });

            let health_vm = Arc::clone(&vm);
            let probe_errors = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let health_check: Arc<dyn Fn() -> Option<Errno> + Send + Sync> = Arc::new(move || {
                const MAX_CONSECUTIVE_PROBE_ERRORS: u32 = 5;
                if let Some(ex) = health_vm.exit_result() {
                    log::error!(
                        "cladefsd: in-process unkernel {:?} guest exited unexpectedly ({:?}: {})",
                        protocol,
                        ex.kind,
                        ex.reason
                    );
                    return Some(Errno::EIO);
                }
                match probe_guest_pid(&health_vm, guest_pid, Duration::from_secs(5)) {
                    GuestPidState::Alive => {
                        probe_errors.store(0, Ordering::Relaxed);
                        None
                    }
                    GuestPidState::Dead => {
                        let log_file = match protocol {
                            Protocol::NineP => "/tmp/cladefs-9pd.log",
                            Protocol::Nfs4 => "/tmp/cladefs-nfsd.log",
                        };
                        let tail = health_vm
                            .exec(
                                "sh",
                                &["-c", &format!("tail -n 20 {log_file} 2>/dev/null || true")],
                                None,
                                Duration::from_secs(2),
                            )
                            .map(|o| o.stdout_lossy())
                            .unwrap_or_default();
                        log::error!(
                            "cladefsd: in-process unkernel {:?} helper pid {guest_pid} exited unexpectedly{}",
                            protocol,
                            if tail.trim().is_empty() {
                                String::new()
                            } else {
                                format!(":\n{}", tail.trim())
                            }
                        );
                        Some(Errno::EIO)
                    }
                    GuestPidState::ProbeError(err) => {
                        // Distinguish transient kwtty timeouts under heavy single-vCPU load from
                        // definite helper exit (review 686 #4309).
                        let count = probe_errors.fetch_add(1, Ordering::Relaxed) + 1;
                        log::warn!(
                            "cladefsd: in-process unkernel {:?} health probe for pid {guest_pid} \
                             failed ({count}/{MAX_CONSECUTIVE_PROBE_ERRORS}): {err:#}",
                            protocol
                        );
                        if count >= MAX_CONSECUTIVE_PROBE_ERRORS {
                            log::error!(
                                "cladefsd: in-process unkernel {:?} guest unresponsive after \
                                 {count} consecutive health probe failures",
                                protocol
                            );
                            Some(Errno::EIO)
                        } else {
                            None
                        }
                    }
                }
            });

            let runtime = Box::new(InProcessVmRuntime { vm: Arc::clone(&vm), protocol, guest_pid });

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
            )
        }
    }

    #[allow(clippy::too_many_arguments, reason = "guest bootstrap parameters")]
    fn setup_guest(
        vm: &UnkernelVm,
        protocol: Protocol,
        read_only: bool,
        guest_bin_bytes: &[u8],
        guest_port: u32,
        nfs_threads: u16,
        start_timeout: Duration,
        ready_timeout: Duration,
    ) -> anyhow::Result<u32> {
        // Mount XFS with `nodev,nosuid` so guest-side special inodes never expose devices or
        // privileged bits inside the unkernel sandbox (review 575 #3686).
        let mount_opts = if read_only {
            "ro,norecovery,dax=always,nodev,nosuid"
        } else {
            "dax=always,discard,nodev,nosuid"
        };
        exec_checked(
            vm,
            "mount cell xfs",
            "sh",
            &[
                "-c",
                &format!(
                    "mkdir -p /mnt/cell && mount -t xfs -o {mount_opts} /dev/kwdax0 /mnt/cell"
                ),
            ],
            None,
            start_timeout,
        )?;

        let guest_bin_path = match protocol {
            Protocol::NineP => "/opt/cladefs-export/cladefs-9pd",
            Protocol::Nfs4 => "/opt/cladefs-export/cladefs-nfsd",
        };
        let expected_len = guest_bin_bytes.len();
        let install_out = exec_checked(
            vm,
            "install guest export binary",
            "sh",
            &[
                "-c",
                &format!(
                    "mkdir -p /opt/cladefs-export && cat > {guest_bin_path} && chmod 0755 {guest_bin_path} && wc -c < {guest_bin_path}"
                ),
            ],
            Some(guest_bin_bytes),
            start_timeout,
        )?;
        let written_len: usize = install_out.stdout_lossy().trim().parse().map_err(|e| {
            anyhow::anyhow!(
                "invalid uploaded size for {guest_bin_path} {:?}: {e}",
                install_out.stdout_lossy()
            )
        })?;
        if written_len != expected_len {
            anyhow::bail!(
                "truncated upload for {guest_bin_path}: wrote {written_len} bytes, expected {expected_len}"
            );
        }

        let ro_flag = if read_only { " --read-only" } else { "" };
        match protocol {
            Protocol::NineP => {
                // Ignore SIGHUP and detach stdin so `kwtty`'s pipe-session teardown can never race
                // with `sh` exiting and kill the freshly forked background server before it boots.
                let cmd = format!(
                    "(trap '' HUP; exec {guest_bin_path} --root /mnt/cell --vsock {guest_port}{ro_flag} </dev/null >/tmp/cladefs-9pd.log 2>&1) & echo $!"
                );
                let out = exec_checked(
                    vm,
                    "start cladefs-9pd",
                    "sh",
                    &["-c", &cmd],
                    None,
                    start_timeout,
                )?;
                let pid: u32 = out.stdout_lossy().trim().parse().map_err(|e| {
                    anyhow::anyhow!("invalid cladefs-9pd pid {:?}: {e}", out.stdout_lossy())
                })?;
                wait_for_9p_ready(vm, guest_port, pid, ready_timeout)?;
                Ok(pid)
            }
            Protocol::Nfs4 => {
                let cmd = format!(
                    "(trap '' HUP; exec {guest_bin_path} --root /mnt/cell --port {guest_port} --threads {nfs_threads}{ro_flag} </dev/null >/tmp/cladefs-nfsd.log 2>&1) & echo $!"
                );
                let out = exec_checked(
                    vm,
                    "start cladefs-nfsd",
                    "sh",
                    &["-c", &cmd],
                    None,
                    start_timeout,
                )?;
                let pid: u32 = out.stdout_lossy().trim().parse().map_err(|e| {
                    anyhow::anyhow!("invalid cladefs-nfsd pid {:?}: {e}", out.stdout_lossy())
                })?;
                wait_for_nfs_ready(vm, guest_port as u16, pid, ready_timeout)?;
                Ok(pid)
            }
        }
    }

    fn exec_checked(
        vm: &UnkernelVm,
        label: &str,
        program: &str,
        args: &[&str],
        input: Option<&[u8]>,
        timeout: Duration,
    ) -> anyhow::Result<unkernel_host::ExecOutput> {
        let out = vm.exec(program, args, input, timeout)?;
        if !out.success() {
            let detail =
                if !out.stderr.is_empty() { out.stderr_lossy() } else { out.stdout_lossy() };
            anyhow::bail!(
                "{label} failed (exit={:?}, signal={:?}): {}",
                out.exit_code,
                out.signal,
                detail.trim()
            );
        }
        Ok(out)
    }

    enum GuestPidState {
        Alive,
        Dead,
        ProbeError(anyhow::Error),
    }

    fn probe_guest_pid(vm: &UnkernelVm, pid: u32, timeout: Duration) -> GuestPidState {
        match vm.exec("sh", &["-c", &format!("kill -0 {pid} 2>/dev/null")], None, timeout) {
            Ok(o) if o.success() => GuestPidState::Alive,
            Ok(_) => GuestPidState::Dead,
            Err(err) => GuestPidState::ProbeError(err),
        }
    }

    fn read_guest_log(vm: &UnkernelVm, path: &str) -> String {
        let log = vm
            .exec(
                "sh",
                &["-c", &format!("cat {path} 2>/dev/null || true")],
                None,
                Duration::from_secs(2),
            )
            .map(|o| o.stdout_lossy().trim().to_owned())
            .unwrap_or_default();
        if !log.is_empty() {
            return log;
        }
        vm.exec(
            "sh",
            &[
                "-c",
                "echo '[empty log]'; ls -la /opt/cladefs-export /tmp 2>&1; dmesg | tail -n 10 2>&1 || true",
            ],
            None,
            Duration::from_secs(2),
        )
        .map(|o| o.stdout_lossy().trim().to_owned())
        .unwrap_or_default()
    }

    fn wait_for_9p_ready(
        vm: &UnkernelVm,
        port: u32,
        pid: u32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut last_err = None;
        let mut attempts = 0u32;
        while Instant::now() < deadline {
            if let Some(ex) = vm.exit_result() {
                anyhow::bail!(
                    "guest kernel exited before cladefs-9pd ready ({:?}: {})",
                    ex.kind,
                    ex.reason
                );
            }
            match vm.connect_vsock(port, Duration::from_secs(1)) {
                Ok(probe) => {
                    drop(probe);
                    return Ok(());
                }
                Err(err) => {
                    last_err = Some(err);
                    attempts += 1;
                    if attempts.is_multiple_of(5)
                        && matches!(
                            probe_guest_pid(vm, pid, Duration::from_secs(3)),
                            GuestPidState::Dead
                        )
                    {
                        let log = read_guest_log(vm, "/tmp/cladefs-9pd.log");
                        anyhow::bail!(
                            "cladefs-9pd exited prematurely before becoming ready: {log}"
                        );
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        let log = read_guest_log(vm, "/tmp/cladefs-9pd.log");
        anyhow::bail!(
            "cladefs-9pd did not become ready on vsock:{port} within {timeout:?}{}{}",
            last_err.map_or(String::new(), |e| format!(" ({e:#})")),
            if log.is_empty() { String::new() } else { format!(": {log}") }
        );
    }

    fn wait_for_nfs_ready(
        vm: &UnkernelVm,
        port: u16,
        pid: u32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut last_err = None;
        let mut logged_ready = false;
        while Instant::now() < deadline {
            if let Some(ex) = vm.exit_result() {
                anyhow::bail!(
                    "guest kernel exited before cladefs-nfsd ready ({:?}: {})",
                    ex.kind,
                    ex.reason
                );
            }
            if !logged_ready {
                let check = vm.exec(
                    "sh",
                    &["-c", r#"grep -q "cladefs-nfsd: ready" /tmp/cladefs-nfsd.log 2>/dev/null"#],
                    None,
                    Duration::from_secs(2),
                );
                if check.is_ok_and(|o| o.success()) {
                    logged_ready = true;
                } else if matches!(
                    probe_guest_pid(vm, pid, Duration::from_secs(3)),
                    GuestPidState::Dead
                ) {
                    let log = read_guest_log(vm, "/tmp/cladefs-nfsd.log");
                    anyhow::bail!("cladefs-nfsd exited prematurely before becoming ready: {log}");
                }
            }
            if logged_ready {
                match vm.connect_guest_tcp(port, Duration::from_secs(1)) {
                    Ok(probe) => {
                        drop(probe);
                        return Ok(());
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let log = read_guest_log(vm, "/tmp/cladefs-nfsd.log");
        anyhow::bail!(
            "cladefs-nfsd did not become ready on tcp:127.0.0.1:{port} within {timeout:?}{}{}",
            last_err.map_or(String::new(), |e| format!(" ({e:#})")),
            if log.is_empty() { String::new() } else { format!(": {log}") }
        );
    }

    fn wait_for_pid_exit(vm: &UnkernelVm, pid: u32, label: &str) -> anyhow::Result<()> {
        // Poll `kill -0` because `vm.exec` runs in a separate shell that is not the parent of the
        // background server process (review 575 #3694).
        let script = format!(
            "kill -TERM {pid} 2>/dev/null || true; \
             i=0; while kill -0 {pid} 2>/dev/null; do \
               if [ \"$i\" -ge 50 ]; then break; fi; \
               i=$((i + 1)); sleep 0.1; \
             done; \
             if kill -0 {pid} 2>/dev/null; then \
               kill -KILL {pid} 2>/dev/null || true; \
               j=0; while kill -0 {pid} 2>/dev/null; do \
                 if [ \"$j\" -ge 20 ]; then echo \"{label} pid {pid} did not exit\" >&2; exit 1; fi; \
                 j=$((j + 1)); sleep 0.1; \
               done; \
             fi"
        );
        exec_checked(
            vm,
            &format!("stop {label}"),
            "sh",
            &["-c", &script],
            None,
            Duration::from_secs(15),
        )?;
        Ok(())
    }

    struct InProcessVmRuntime {
        vm: Arc<UnkernelVm>,
        protocol: Protocol,
        guest_pid: u32,
    }

    impl ExportRuntime for InProcessVmRuntime {
        fn check_failed(&self) -> Option<Errno> {
            self.vm.exit_result().map(|_| Errno::EIO)
        }

        fn shutdown(&mut self, read_only: bool) -> Result<(), Errno> {
            let mut unmount_err: Option<anyhow::Error> = None;
            let mut clean_unmount = false;

            if let Some(ex) = self.vm.exit_result() {
                // Guest kernel already exited before we could cleanly stop and unmount `/mnt/cell`
                // (review 587 #3744, review 588 #3749).
                unmount_err = Some(anyhow::anyhow!(
                    "guest kernel exited before clean unmount of /mnt/cell ({:?}: {})",
                    ex.kind,
                    ex.reason
                ));
            } else {
                let teardown: anyhow::Result<()> = (|| {
                    match self.protocol {
                        Protocol::NineP => {
                            wait_for_pid_exit(&self.vm, self.guest_pid, "cladefs-9pd")?;
                        }
                        Protocol::Nfs4 => {
                            wait_for_pid_exit(&self.vm, self.guest_pid, "cladefs-nfsd")?;
                            // Belt-and-suspenders: ensure knfsd threads are stopped and sunrpc
                            // export caches flushed so `umount /mnt/cell` never sees EBUSY.
                            // Propagate any failure when `/proc/fs/nfsd/threads` exists
                            // (review 588 #3753).
                            exec_checked(
                                &self.vm,
                                "flush knfsd threads and caches",
                                "sh",
                                &[
                                    "-c",
                                    "if [ -e /proc/fs/nfsd/threads ]; then \
                                       err=0; \
                                       if ! echo 0 > /proc/fs/nfsd/threads; then err=1; fi; \
                                       ts=$(( $(date +%s) + 1 )); \
                                       for c in nfsd.export nfsd.fh auth.unix.ip; do \
                                         if ! echo \"$ts\" > \"/proc/net/rpc/$c/flush\"; then err=1; fi; \
                                       done; \
                                       exit \"$err\"; \
                                     fi",
                                ],
                                None,
                                Duration::from_secs(10),
                            )?;
                        }
                    }

                    // Require an ordinary non-lazy `umount /mnt/cell` (retrying briefly for
                    // transient EBUSY while kernel references drain); never fall back to
                    // `umount -l` and report clean commit (review 575 #3694).
                    exec_checked(
                        &self.vm,
                        "umount and sync cell",
                        "sh",
                        &[
                            "-c",
                            "sync; \
                             i=0; until umount /mnt/cell; do \
                               if [ \"$i\" -ge 20 ]; then exit 1; fi; \
                               i=$((i + 1)); sleep 0.1; \
                             done; \
                             sync",
                        ],
                        None,
                        Duration::from_secs(15),
                    )?;
                    Ok(())
                })();
                match teardown {
                    Ok(()) => clean_unmount = true,
                    Err(err) => unmount_err = Some(err),
                }
            }

            // Only allow committing dirty DAX pages once the guest filesystem unmounted cleanly
            // and the guest kernel did not panic (#3694, #3749).
            let commit_dax = !read_only
                && clean_unmount
                && unmount_err.is_none()
                && self.vm.exit_result().is_none();
            let stop_res = self.vm.stop(commit_dax);

            if let Some(err) = unmount_err {
                log::error!("cladefsd: in-process export teardown failed: {err:#}");
                return Err(Errno::EIO);
            }
            if let Err(err) = stop_res {
                log::error!("cladefsd: in-process export DAX commit/stop failed: {err:#}");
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
