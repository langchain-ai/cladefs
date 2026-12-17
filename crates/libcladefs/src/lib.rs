// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! libcladefs: cladefs's extent daemon, for a process to embed (board 13471).
//!
//! machined and libmachine run one [`Daemon`] in their own process, shared by every VM the process
//! runs; `cladefsd` is a thin binary over the same daemon. A daemon serves cells from its storage
//! (local disks, a bucket behind them), its pages and caches under one memory budget:
//!
//! - [`Daemon::start`] boots one from a [`Config`], [`Daemon::stop`] drains it.
//! - [`Daemon::open`], [`Daemon::create`] and [`Daemon::fork`] give a device its cell's
//!   [`CellClient`], connected in this process: no listener, no path. The client is what an extent
//!   device serves its guest from (`virtio_extent`'s backend). [`Daemon::connect`] gives a device
//!   that opens its cell itself (`virtio_extent::Device::connected`) a connection of its own.
//! - [`Daemon::create_embedded`] and [`Daemon::open_embedded`] open a cell in this process with no
//!   VM-process wire at all, for a cell no guest uses, as a SQLite database's (board 13909).
//! - [`Daemon::control_service`] is the daemon's control API (the Cladefsd gRPC service, health,
//!   and the Mount service of its FUSE mount, Linux's), for the process to serve on an endpoint of
//!   its own. The daemon mounts cells only if built to, with this crate's `mount` feature, as
//!   cladefsd's binary is (board 14536): without it, as an embedder has it unless it asks, the
//!   daemon links no FUSE, refuses a `[mount]` configured, and its Mount service refuses every
//!   call, each saying why.
//! - [`Daemon::serve_vm_processes`] and [`Daemon::serve_vm_process`] serve VM processes over
//!   cladefs's VM-process wire, as cladefsd does: helper processes the process starts, each
//!   connecting with [`CellClient::connect`], or over a socket it was handed with
//!   [`DaemonConnection::over`] (on macOS a process runs one VM, board 13460).
//!
//! What waits for the daemon's runtime is `async` ([`Daemon::start`], [`Daemon::stop`],
//! [`Daemon::control_service`]): awaited on any executor, the process's own runtime included, or
//! on none (`futures::executor::block_on`). A [`CellClient`]'s calls block their thread, as a
//! device's worker's do.
//!
//! One daemon a process, for the process's life: its configuration is the process's (below); a
//! second [`Daemon::new`] fails; and it is never dropped, its runtime with it, which no executor's
//! task could drop. Stopped (drained), or its boot failed, it serves no more, and the process runs
//! no other.
//!
//! cladefs: outside the simulation, whose daemons are booted by it (doc-24).

#![cfg(not(madsim))]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]
// cladefs: its daemon wrappers hold cladefsd's cell futures, which nest deeper than the default.
#![recursion_limit = "256"]

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub use cladefs_core::{CellId, CellVersion, Errno, Error, Result};
#[cfg(unix)]
pub use cladefs_wire::memory_backend::{PersistedMemory, PersistedMemoryError};
pub use cladefs_wire::{CellClient, DaemonConnection};
pub use cladefsd::control::unix_channel;
pub use cladefsd::embedded::{EmbeddedCell, Kind};
pub use cladefsd::external::{ExternalDaemon, ExternalHealthWatch, ExternalVmSocketGuard};
/// Raises the process's limit of open files to the most it may, as [`Daemon::boot`] does: for a
/// process serving VMs beside an external daemon, whose relays and sockets take descriptors too.
pub use cladefsd::raise_open_files_limit;
/// The gRPC health service crate, for embedders and external-daemon clients serving health.
pub use cladefsd::tonic_health;
pub use cladefsd::{ServedMemory, VmCellGrant, VmSocketGuard};
/// The gRPC crate [`Daemon::control_service`]'s routes are of, for the process's server.
pub use tonic;

/// What a daemon serves from: cladefsd's configuration, its TOML file's (`cladefsd --config`), or
/// built here. An embedded daemon needs no socket: `daemon.vm_socket` and `daemon.control_socket`
/// are served if set, as cladefsd serves them; unset, the process serves what it wants through
/// [`Daemon::serve_vm_processes`] and [`Daemon::control_service`].
#[derive(Clone)]
pub struct Config {
    inner: cladefs_config::Config,
    extra_env: Vec<(String, String)>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env_keys: Vec<&str> = self.extra_env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("Config")
            .field("inner", &self.inner)
            .field("extra_env_keys", &env_keys)
            .finish()
    }
}

impl Config {
    /// The configuration that TOML `text` says, as cladefsd reads its file.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        cladefs_config::Config::from_toml_str(text).map(Self::from_config).map_err(config_error)
    }

    /// The configuration in the TOML file at `path`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        cladefs_config::Config::from_toml_file(path.as_ref())
            .map(Self::from_config)
            .map_err(config_error)
    }

    /// Wraps a parsed [`cladefs_config::Config`] directly.
    pub fn from_config(config: cladefs_config::Config) -> Self {
        Self { inner: config, extra_env: Vec::new() }
    }

    /// Attaches per-daemon `(NAME, VALUE)` credential/option overrides (for example from a
    /// `secrets/cladefsd.env` file) without mutating the process environment.
    pub fn with_env_vars(mut self, vars: impl IntoIterator<Item = (String, String)>) -> Self {
        self.extra_env.extend(vars);
        self
    }

    /// Borrows the underlying [`cladefs_config::Config`].
    pub fn inner(&self) -> &cladefs_config::Config {
        &self.inner
    }

    /// One local disk at `dir`, holding the cells, the part cache and the tenants' sockets, and a
    /// bucket of local files in it (`dir/bucket`), the host's token 1: a developer's machine's,
    /// whose bucket no other host shares. Its keys need a KMS ([`Config::kms`]) or a master key
    /// ([`Config::master_key_file`]).
    pub fn local(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(format!("file://{}", dir.join("bucket").display()));
        config.daemon.token = Some(1);
        config.daemon.tenants_dir = Some(dir.join("tenants"));
        config.disk.part_cache = true;
        config.disks.push(cladefs_config::DiskEntryConfig {
            id: None,
            path: dir.join("disk"),
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: Default::default(),
            durable: false,
            wal_dir: None,
        });
        Self::from_config(config)
    }

    /// Cells uploaded to the bucket at `url` (`s3://`, `gs://`, `file://`, ...).
    pub fn bucket(mut self, url: impl Into<String>) -> Self {
        self.inner.bucket.url = Some(url.into());
        self
    }

    /// The KMS at `url` encrypting every tenant's keys.
    pub fn kms(mut self, url: impl Into<String>) -> Self {
        self.inner.kms.url = Some(url.into());
        self
    }

    /// The master key in the file at `path` encrypting every tenant's keys, where no KMS does.
    pub fn master_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.inner.kms.master_key_file = Some(path.into());
        self
    }

    /// The memory the daemon's pages and caches may hold, all told: its one budget. Unset, the
    /// daemon's governor sizes it from the host's memory as that changes.
    pub fn memory(mut self, bytes: u64) -> Self {
        self.inner.memory.bytes = Some(cladefs_config::ByteSize(bytes));
        self
    }

    /// Per-VM clean private DAX page target (bytes) when reclaiming under host or VM-cgroup memory
    /// pressure (default: 2 GiB; 0 reclaims eagerly after every commit).
    pub fn disk_private_bytes(mut self, bytes: u64) -> Self {
        self.inner.memory.disk_private_bytes = Some(cladefs_config::ByteSize(bytes));
        self
    }

    /// The bytes each disk keeps free, which the daemon's cells never fill: unless said, on macOS
    /// 8 GiB, elsewhere max(5%, 4 GiB) of the disk (`DiskHeadroom::resolve`).
    pub fn disk_headroom(mut self, bytes: u64) -> Self {
        self.inner.disk.headroom =
            Some(cladefs_config::HeadroomSpec(cladefs_config::DiskHeadroom::Bytes(bytes)));
        self
    }

    /// The most bytes of parts the disks' part cache holds.
    pub fn cache_cap(mut self, bytes: u64) -> Self {
        self.inner.disk.cache_cap = Some(cladefs_config::ByteSize(bytes));
        self
    }

    /// Where the sockets of the tenants the control API grants go: `daemon.tenants_dir`, or
    /// beside the control socket, as cladefsd's, or in the first disk's directory.
    fn tenants(&self) -> Option<PathBuf> {
        let config = &self.inner;
        (config.daemon.tenants_dir.clone())
            .or_else(|| config.daemon.control_socket.as_ref().map(|c| c.with_file_name("tenants")))
            .or_else(|| config.disks.first().map(|disk| disk.path.join("tenants")))
    }
}

fn config_error(why: String) -> Error {
    Error::new(anyhow::anyhow!("libcladefs: {why}"))
}

/// The daemon of this process, once made, kept for the process's life. The process's: one daemon
/// is embedded in a process, whose environment its configuration is
/// (`node_local::env::set_embedded_vars`), and its runtime is never dropped (see the crate's docs).
static PROCESS: OnceLock<Daemon> = OnceLock::new();

/// cladefs's extent daemon, embedded in this process (see the crate's docs). Each clone is the
/// same daemon.
#[derive(Clone)]
pub struct Daemon {
    daemon: Arc<cladefsd::Daemon>,
    /// Once it booted (it boots once): where the sockets of the tenants its control API grants go,
    /// if its configuration names one ([`Config::tenants`]).
    booted: Arc<OnceLock<Option<PathBuf>>>,
    /// Set to `true` only after `boot` / `boot_from_env` completes successfully.
    ready: Arc<std::sync::atomic::AtomicBool>,
}

impl Daemon {
    /// Returns this process's embedded daemon if one has already been created.
    pub fn current() -> Option<Self> {
        PROCESS.get().cloned()
    }

    /// Returns whether this daemon finished booting successfully.
    pub fn is_booted(&self) -> bool {
        self.ready.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Boots a daemon serving from `config` ([`Daemon::new`], then [`Daemon::boot`]).
    pub async fn start(config: Config) -> Result<Self, Error> {
        let daemon = Self::new()?;
        daemon.boot(config).await?;
        Ok(daemon)
    }

    /// This process's daemon, booted nothing yet ([`Daemon::boot`]): no thread started, so that a
    /// process may block the signals it takes on a thread of its own first, as cladefsd does.
    /// Fails if this process made one already.
    pub fn new() -> Result<Self, Error> {
        let daemon =
            Self { daemon: cladefsd::Daemon::new(), booted: Arc::default(), ready: Arc::default() };
        PROCESS.set(daemon.clone()).map_err(|_| {
            Error::new(anyhow::anyhow!(
                "libcladefs: this process has its daemon already: one a process"
            ))
        })?;
        Ok(daemon)
    }

    /// Boots the daemon to serve from `config`: its disks, part cache and bucket opened, its
    /// memory budget set, its governor started, and the sockets `config` names served; and this
    /// process's limit of open files raised to the most it may be, as the daemon keeps every
    /// cell's files open. Never sets the process's environment, so a process running threads may
    /// call it.
    pub async fn boot(&self, config: Config) -> Result<(), Error> {
        self.booting(config.tenants())?;
        let daemon = Arc::clone(&self.daemon);
        self.daemon
            .run(
                async move { daemon.boot_embedded_with_vars(config.inner, config.extra_env).await },
            )
            .await
            .map_err(Error::new)?;
        self.ready.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Drains the daemon within `within`: every cell closed, its commits uploaded, no more served,
    /// as cladefsd drains before it exits. What it could not drain in time it names in its error.
    /// It serves nothing after, and the process runs no other daemon.
    pub async fn stop(self, within: Duration) -> Result<(), Error> {
        let draining = Arc::clone(&self.daemon);
        let drained = self.daemon.run(async move { draining.drain(within).await }).await;
        drained.map_err(|left| {
            Error::new(anyhow::anyhow!("not drained within {}s: {left}", within.as_secs()))
        })
    }

    /// The existing managed cell `cell`, opened for a device, connected in this process.
    pub fn open(&self, cell: CellId) -> Result<CellClient, Error> {
        self.connect()?.open_cell(cell)
    }

    /// A new managed cell of `tenant`'s, of `capacity` bytes, on a disk the daemon picks, opened
    /// for a device: its ID is the client's ([`CellClient::cell`]).
    pub fn create(&self, tenant: u64, capacity: u64) -> Result<CellClient, Error> {
        self.connect()?.create_cell(tenant, capacity)
    }

    /// A new managed cell of `tenant`'s, forked from the version `from`, of `capacity` bytes,
    /// opened for a device.
    pub fn fork(&self, tenant: u64, from: CellVersion, capacity: u64) -> Result<CellClient, Error> {
        self.connect()?.open_forked_cell(tenant, from, capacity)
    }

    /// A new managed cell of `tenant`'s, holding `kind`, of `capacity` bytes, on a disk the daemon
    /// picks, open in this process with no VM-process wire (board 13909): for a cell nothing in a
    /// guest uses, as a SQLite database's. Its device ([`EmbeddedCell::device`]) holds it open, and
    /// closes it as it goes.
    pub async fn create_embedded(
        &self,
        tenant: u64,
        capacity: u64,
        kind: Kind,
    ) -> Result<Arc<EmbeddedCell>, Error> {
        let made = self.daemon.create_embedded(tenant, capacity, kind).await;
        made.map_err(|errno| Error::new(anyhow::Error::new(errno).context("making a cell")))
    }

    /// The existing managed cell `cell`, open in this process as [`Daemon::create_embedded`]'s is.
    pub async fn open_embedded(&self, cell: CellId) -> Result<Arc<EmbeddedCell>, Error> {
        let opened = self.daemon.open_embedded(cell).await;
        opened.map_err(|errno| {
            Error::new(anyhow::Error::new(errno).context(format!("opening cell {cell}")))
        })
    }

    /// A new managed cell of `tenant`'s, forked from `from` with `capacity` bytes, open in this
    /// process with no VM-process wire.
    pub async fn fork_embedded(
        &self,
        tenant: u64,
        from: CellVersion,
        capacity: u64,
    ) -> Result<Arc<EmbeddedCell>, Error> {
        let forked = self.daemon.fork_embedded(tenant, from, capacity).await;
        forked.map_err(|errno| {
            Error::new(anyhow::Error::new(errno).context(format!("forking cell version {from:?}")))
        })
    }

    /// Runs `future` to completion on the daemon's runtime from a synchronous thread.
    pub fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.daemon.block_on(future)
    }

    /// Imports an OCI image layout, tar archive, host directory, or raw disk image into a new
    /// managed `F_DISK` `block_device::BlockDevice` cell formatted as `options.fs` (XFS, ext4, or
    /// raw).
    pub async fn import_disk(
        &self,
        tenant: u64,
        capacity: u64,
        image: impl AsRef<Path>,
        reference: Option<&str>,
        options: cladefsd::DiskImportOptions,
    ) -> Result<(CellId, Option<u64>), Error> {
        let (daemon, image) = (Arc::clone(&self.daemon), image.as_ref().to_owned());
        let reference = reference.map(str::to_owned);
        self.daemon
            .run(async move {
                Box::pin(daemon.import_disk(tenant, capacity, image, reference, options)).await
            })
            .await
            .map_err(Error::new)
    }

    /// Returns the logical capacity in bytes of the existing managed cell `cell`.
    pub async fn cell_capacity(&self, cell: CellId) -> std::result::Result<u64, Errno> {
        let daemon = Arc::clone(&self.daemon);
        self.daemon.run(async move { daemon.cell_capacity(cell).await }).await
    }

    /// Creates a host-local standalone ephemeral `Kind::Memory` cell of `capacity` bytes under
    /// `tenant` on the daemon's managed disk pool (zero bucket uploads), preserving the exact
    /// underlying [`Errno`] on failure.
    pub async fn create_ephemeral_memory_cell(
        &self,
        tenant: u64,
        capacity: u64,
    ) -> std::result::Result<CellId, Errno> {
        let daemon = Arc::clone(&self.daemon);
        self.daemon
            .run(async move { daemon.create_ephemeral_memory_cell(tenant, capacity).await })
            .await
    }

    /// Serves an existing managed `Kind::Memory` cell over Firecracker's `Mappings` Unix socket
    /// at `socket`, owned by `(uid, gid)`, returning a [`ServedMemory`] handle that allows
    /// cancelling an unconnected listener or waiting for its open cell reference to drop before
    /// deleting an ephemeral cell. Dropping this future also cancels an
    /// unclaimed listener. The daemon task owns the cancellation guard even
    /// if it finishes opening the cell after its caller goes away.
    pub async fn serve_memory(
        &self,
        cell: CellId,
        socket: impl AsRef<Path>,
        uid: u32,
        gid: u32,
    ) -> std::result::Result<ServedMemory, Errno> {
        let daemon = Arc::clone(&self.daemon);
        let socket = socket.as_ref().to_owned();
        self.daemon.run(async move { daemon.serve_memory_cell(cell, socket, uid, gid).await }).await
    }

    /// Serves VM processes connecting to `socket` scoped exclusively to the single managed cell
    /// `cell` under its owning tenant (sharing that tenant's arena and DAX windows), mode `0600`
    /// owned by `(uid, gid)`. Dropping the returned [`VmSocketGuard`] stops the listener, unlinks
    /// `socket`, and joins its thread (drop off Tokio worker threads).
    pub async fn serve_vm_cell(
        &self,
        cell: CellId,
        socket: impl AsRef<Path>,
        uid: u32,
        gid: u32,
    ) -> std::result::Result<VmSocketGuard, Errno> {
        self.serve_vm_cells(
            vec![VmCellGrant { version: 0, cell, read_only: false }],
            socket,
            Some(uid),
            Some(gid),
            None,
        )
        .await
    }

    /// Serves VM processes connecting to `socket` scoped exclusively to the authorized managed
    /// cells in `cells` (all belonging to the same tenant, sharing that tenant's arena and DAX
    /// windows, and enforcing per-cell `read_only` with `EROFS`), mode `0600` owned by
    /// `(uid, gid)` when given or this process's user otherwise. When `peer_pid` is `Some(pid)`,
    /// only connections whose OS peer PID matches `pid` are accepted. Dropping the returned
    /// [`VmSocketGuard`] stops the listener, unlinks `socket`, and joins its thread (drop off
    /// Tokio worker threads).
    pub async fn serve_vm_cells(
        &self,
        cells: Vec<VmCellGrant>,
        socket: impl AsRef<Path>,
        uid: Option<u32>,
        gid: Option<u32>,
        peer_pid: Option<u32>,
    ) -> std::result::Result<VmSocketGuard, Errno> {
        let daemon = Arc::clone(&self.daemon);
        let socket = socket.as_ref().to_owned();
        self.daemon
            .run(async move {
                daemon.serve_vm_socket_for_cells(cells, socket, uid, gid, peer_pid).await
            })
            .await
    }

    /// Deletes the managed cell `cell` from this host (and its bucket if persistent).
    pub async fn delete_cell(&self, cell: CellId) -> std::result::Result<(), Errno> {
        let daemon = Arc::clone(&self.daemon);
        self.daemon.run(async move { daemon.delete_managed_cell(cell).await }).await
    }

    /// The daemon's control API, the Cladefsd gRPC service, health and its FUSE mount's Mount
    /// (which refuses every call unless the daemon is built with `mount`), for
    /// the process to serve on an endpoint of its own
    /// (`tonic::transport::Server::builder().add_routes(..)`), as cladefsd serves its control
    /// socket. The sockets of the tenants it grants go in `daemon.tenants_dir`, or the first
    /// disk's `tenants`.
    pub async fn control_service(&self) -> Result<tonic::service::Routes, Error> {
        let tenants = self.booted.get().cloned().flatten().ok_or_else(|| {
            Error::new(anyhow::anyhow!(
                "libcladefs: no directory for tenants' sockets: booted from no configuration \
                 naming disks or daemon.tenants_dir"
            ))
        })?;
        let daemon = Arc::clone(&self.daemon);
        self.daemon
            .run(async move { daemon.control_routes(tenants).await })
            .await
            .map_err(Error::new)
    }

    /// Serves VM processes connecting to a new socket at `socket`, which only this process's user
    /// may connect to, over cladefs's VM-process wire, until the daemon stops.
    pub fn serve_vm_processes(&self, socket: impl AsRef<Path>) -> Result<(), Error> {
        self.daemon.serve_vm_socket(socket.as_ref()).map_err(Error::new)
    }

    /// Serves the VM process `child` (`std::process::Child::id`) at the other end of `stream`, an
    /// end of a socket pair this process handed the VM process it started, as one connecting to
    /// [`Daemon::serve_vm_processes`]'s socket is served: the daemon watches `child`, the process
    /// the socket says being this one. `child` must not be reaped (`wait`ed for) before its
    /// connection ends, so that its pid names it alone.
    pub fn serve_vm_process(&self, stream: UnixStream, child: u32) -> Result<(), Error> {
        let child =
            libc::pid_t::try_from(child).map_err(|err| Error::new(anyhow::Error::new(err)))?;
        self.daemon
            .serve_vm_process(stream, child)
            .map_err(|err| Error::new(anyhow::Error::new(err)))
    }

    /// Says the daemon boots, its tenants' sockets in `tenants`, if any: refused if it booted
    /// before; and raises this process's limit of open files.
    fn booting(&self, tenants: Option<PathBuf>) -> Result<(), Error> {
        if self.booted.set(tenants).is_err() {
            return Err(Error::new(anyhow::anyhow!("libcladefs: the daemon booted already")));
        }
        cladefsd::raise_open_files_limit().map_err(|err| {
            Error::new(anyhow::Error::new(err).context("raising the limit of open files"))
        })
    }

    /// A new connection of this process's to the daemon, in memory, for a device to open a cell
    /// over ([`DaemonConnection::open`] and the like): one a cell, as a cell's client owns its
    /// connection.
    pub fn connect(&self) -> Result<DaemonConnection, Error> {
        let stream = self.daemon.connect_in_process().map_err(|err| {
            Error::new(anyhow::Error::new(err).context("connecting to the embedded daemon"))
        })?;
        DaemonConnection::over(stream)
    }
}
