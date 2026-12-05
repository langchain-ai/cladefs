// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Process-global embedded `libcladefs::Daemon` and external `cladefsd` Unix-socket `BlockDevice`
//! cell lifecycle.
//!
//! [`DiskBackend`] abstracts both modes so `cladefs_node_dax` can run either in-process (embedded
//! `libcladefs::Daemon`) or connected to a shared host `cladefsd` Unix socket alongside HVF / KVM
//! VMs, mapping the exact same shared host arena page cache zero-copy into V8 `memory64`.

use anyhow::{Context, Result, bail, ensure};
use block_device::BlockDevice;
use cladefs_core::pages::ArenaId;
use cladefs_core::{CellId, CellVersion, OpenCell};
use cladefs_wire::{CellClient, DaemonConnection, DaemonDevice};
use cladefsd::{DiskFs, DiskImportOptions};
use libcladefs::{Config, Daemon, EmbeddedCell, Kind};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage_device::DeviceHolder;

/// Default embedded daemon memory budget when none is specified (256 MiB, non-governed so it
/// boots cleanly on macOS as well as Linux).
const DEFAULT_DAEMON_MEMORY_BYTES: u64 = 256 << 20;

/// Maximum blocks per `BlockDevice` extent (512 * 4 KiB = 2 MiB, staying under `local_cell`'s
/// 4 MiB large-extent threshold, matching `cladefsd` `F_DISK`).
const MAX_EXTENT_BLOCKS: u32 = 512;

/// Tracks the process's active embedded daemon handle and whether it has been stopped.
static DAEMON_STATE: Mutex<DaemonSlot> = Mutex::new(DaemonSlot::Unstarted);

/// Optional process-wide default external `cladefsd` Unix socket path (set via `connectDaemon`).
static EXTERNAL_SOCKET: Mutex<Option<PathBuf>> = Mutex::new(None);

enum DaemonSlot {
    Unstarted,
    Running(Daemon),
    BootFailed(String),
    Stopped,
}

/// Options for starting a local embedded daemon.
#[derive(Debug, Clone)]
pub struct LocalDaemonOptions {
    pub dir: PathBuf,
    pub memory_bytes: Option<u64>,
    pub master_key_file: Option<PathBuf>,
    pub kms_url: Option<String>,
    pub disk_headroom_bytes: Option<u64>,
    pub cache_cap_bytes: Option<u64>,
}

/// Ensures a local 32-byte random master key file exists at `path` (mode 0600).
fn ensure_local_master_key(path: &Path) -> Result<PathBuf> {
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)
            .with_context(|| format!("creating daemon dir {}", parent.display()))?;
    }
    match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(mut file) => {
            let mut key = [0u8; 32];
            std::fs::File::open("/dev/urandom")
                .context("opening /dev/urandom for local master key")?
                .read_exact(&mut key)
                .context("reading 32 random bytes for local master key")?;
            file.write_all(&key).context("writing local master key")?;
            file.sync_all().context("syncing local master key")?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(err).with_context(|| format!("creating master key {}", path.display()));
        }
    }
    Ok(path.to_path_buf())
}

/// Starts or reuses this process's embedded `libcladefs::Daemon` from a local directory.
pub fn start_local(opts: LocalDaemonOptions) -> Result<Daemon> {
    let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*slot {
        DaemonSlot::Running(daemon) => return Ok(daemon.clone()),
        DaemonSlot::BootFailed(reason) => {
            bail!("cladefs daemon failed to boot earlier in this process: {reason}")
        }
        DaemonSlot::Stopped => bail!("cladefs daemon in this process was already stopped"),
        DaemonSlot::Unstarted => {}
    }
    if let Some(existing) = Daemon::current() {
        ensure!(
            existing.is_booted(),
            "cladefs daemon exists in this process but has not finished booting"
        );
        *slot = DaemonSlot::Running(existing.clone());
        return Ok(existing);
    }

    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&opts.dir)
        .with_context(|| format!("creating daemon dir {}", opts.dir.display()))?;

    let mut config =
        Config::local(&opts.dir).memory(opts.memory_bytes.unwrap_or(DEFAULT_DAEMON_MEMORY_BYTES));
    if let Some(kms) = opts.kms_url {
        config = config.kms(kms);
    } else if let Some(key_file) = opts.master_key_file {
        config = config.master_key_file(key_file);
    } else if std::env::var_os("CLADEFS_KMS").is_none()
        && std::env::var_os("CLADEFS_MASTER_KEY").is_none()
        && std::env::var_os("CLADEFS_MASTER_KEY_FILE").is_none()
    {
        let key_path = ensure_local_master_key(&opts.dir.join("master.key"))?;
        config = config.master_key_file(key_path);
    }
    if let Some(headroom) = opts.disk_headroom_bytes {
        config = config.disk_headroom(headroom);
    }
    if let Some(cache_cap) = opts.cache_cap_bytes {
        config = config.cache_cap(cache_cap);
    }

    let daemon = match futures::executor::block_on(Daemon::start(config)) {
        Ok(daemon) => daemon,
        Err(err) => {
            let msg = format!("starting local cladefs daemon: {err:#}");
            *slot = DaemonSlot::BootFailed(msg.clone());
            bail!("{msg}");
        }
    };
    *slot = DaemonSlot::Running(daemon.clone());
    Ok(daemon)
}

/// Starts or reuses this process's embedded `libcladefs::Daemon` from a TOML config file.
pub fn start_from_file(path: &Path) -> Result<Daemon> {
    let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*slot {
        DaemonSlot::Running(daemon) => return Ok(daemon.clone()),
        DaemonSlot::BootFailed(reason) => {
            bail!("cladefs daemon failed to boot earlier in this process: {reason}")
        }
        DaemonSlot::Stopped => bail!("cladefs daemon in this process was already stopped"),
        DaemonSlot::Unstarted => {}
    }
    if let Some(existing) = Daemon::current() {
        ensure!(
            existing.is_booted(),
            "cladefs daemon exists in this process but has not finished booting"
        );
        *slot = DaemonSlot::Running(existing.clone());
        return Ok(existing);
    }
    let config = Config::from_file(path)
        .map_err(|err| anyhow::anyhow!("loading cladefs config {}: {err:#}", path.display()))?;
    let daemon = match futures::executor::block_on(Daemon::start(config)) {
        Ok(daemon) => daemon,
        Err(err) => {
            let msg = format!("starting cladefs daemon from {}: {err:#}", path.display());
            *slot = DaemonSlot::BootFailed(msg.clone());
            bail!("{msg}");
        }
    };
    *slot = DaemonSlot::Running(daemon.clone());
    Ok(daemon)
}

/// Exposes this process's embedded `libcladefs::Daemon` on a VM-process Unix socket so external
/// VMs (HVF, KVM, or other Node `unkernel` sandboxes) share its exact page cache.
pub fn serve_vm_socket(socket: &Path) -> Result<()> {
    let daemon = running()?;
    daemon
        .serve_vm_processes(socket)
        .map_err(|err| anyhow::anyhow!("serving VM processes on {}: {err:#}", socket.display()))
}

/// Sets the process-default external `cladefsd` Unix socket path.
pub fn connect_socket(socket: PathBuf) -> Result<()> {
    ensure!(socket.exists(), "cladefsd socket does not exist: {}", socket.display());
    *EXTERNAL_SOCKET.lock().unwrap_or_else(|e| e.into_inner()) = Some(socket);
    Ok(())
}

/// Clears the process-default external `cladefsd` Unix socket path.
pub fn disconnect_socket() {
    *EXTERNAL_SOCKET.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Returns the currently configured process-default external `cladefsd` Unix socket, if any.
pub fn connected_socket() -> Option<PathBuf> {
    EXTERNAL_SOCKET.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Returns the process's running embedded daemon, or an error if not started.
pub fn running() -> Result<Daemon> {
    let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*slot {
        DaemonSlot::Running(daemon) => Ok(daemon.clone()),
        DaemonSlot::BootFailed(reason) => {
            bail!("cladefs daemon failed to boot in this process: {reason}")
        }
        DaemonSlot::Stopped => bail!("cladefs daemon in this process has been stopped"),
        DaemonSlot::Unstarted => {
            if let Some(existing) = Daemon::current()
                && existing.is_booted()
            {
                *slot = DaemonSlot::Running(existing.clone());
                Ok(existing)
            } else {
                bail!(
                    "cladefs daemon has not been started yet; call startDaemon() or connectDaemon() first"
                )
            }
        }
    }
}

/// Returns whether the process daemon is currently running.
pub fn is_running() -> bool {
    let slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    matches!(&*slot, DaemonSlot::Running(_))
}

/// Drains and stops the process's embedded daemon.
pub fn stop(within: Duration) -> Result<()> {
    let daemon = {
        let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
        match std::mem::replace(&mut *slot, DaemonSlot::Stopped) {
            DaemonSlot::Running(daemon) => daemon,
            DaemonSlot::Unstarted => {
                *slot = DaemonSlot::Unstarted;
                return Ok(());
            }
            DaemonSlot::BootFailed(reason) => {
                *slot = DaemonSlot::BootFailed(reason);
                return Ok(());
            }
            DaemonSlot::Stopped => return Ok(()),
        }
    };
    futures::executor::block_on(daemon.stop(within))
        .map_err(|err| anyhow::anyhow!("stopping cladefs daemon: {err:#}"))
}

fn fd_ino(fd: std::os::fd::RawFd) -> Option<u64> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fstat` writes to `st` for an open file descriptor `fd`.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } == 0 {
        // SAFETY: `fstat` returned 0, so `st` is initialized.
        let st = unsafe { st.assume_init() };
        Some(st.st_ino)
    } else {
        None
    }
}

/// Backing storage seam for a DAX disk: either an in-process embedded [`EmbeddedCell`] or an
/// external `cladefsd` [`CellClient`] over a shared Unix socket (sharing the host arena page cache
/// with HVF / KVM / other `unkernel` VMs).
pub enum DiskBackend {
    Embedded { daemon: Daemon, cell: Arc<EmbeddedCell>, blocks: Arc<BlockDevice>, read_only: bool },
    External { client: Arc<CellClient>, blocks: Arc<BlockDevice>, socket: PathBuf, read_only: bool },
}

impl DiskBackend {
    /// Opens a [`BlockDevice`] over an [`EmbeddedCell`], initializing its logical size to
    /// `initial_size` if the cell is brand new (`blocks.size() == 0`). When `read_only` is true
    /// and `initial_size` is `None`, opens via [`BlockDevice::open_read_only`] to avoid writer
    /// recovery mutations.
    pub fn from_embedded(
        daemon: Daemon,
        cell: Arc<EmbeddedCell>,
        initial_size: Option<u64>,
        read_only: bool,
    ) -> Result<Self> {
        let device = cell.cached_device().context("creating cached OpenCellDevice")?;
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let opened_read_only = read_only && initial_size.is_none();
        let blocks = if opened_read_only {
            BlockDevice::open_read_only(DeviceHolder::new(device), opts)
                .context("opening read-only BlockDevice over embedded cell")?
        } else {
            BlockDevice::open(DeviceHolder::new(device), opts)
                .context("opening BlockDevice over embedded cell")?
        };
        if !read_only {
            // Match cladefsd F_DISK compaction threshold to minimize read-back churn on random writes.
            blocks.set_sparse_denom(8);
            let current = blocks.size()?;
            if current == 0
                && let Some(size) = initial_size
            {
                ensure!(
                    size > 0 && size.is_multiple_of(4096),
                    "initial disk size must be a positive multiple of 4096"
                );
                blocks.resize(size)?;
                blocks.flush()?;
            }
        }
        Ok(Self::Embedded { daemon, cell, blocks, read_only: opened_read_only })
    }

    /// Opens a [`BlockDevice`] over an external `cladefsd` [`CellClient`] (`DaemonDevice`),
    /// initializing its logical size to `initial_size` if brand new (`blocks.size() == 0`).
    pub fn from_external(
        client: Arc<CellClient>,
        socket: PathBuf,
        initial_size: Option<u64>,
        read_only: bool,
    ) -> Result<Self> {
        let device =
            DaemonDevice::new(Arc::clone(&client)).context("creating DaemonDevice over client")?;
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let opened_read_only = read_only && initial_size.is_none();
        let blocks = if opened_read_only {
            BlockDevice::open_read_only(DeviceHolder::new(device), opts)
                .context("opening read-only BlockDevice over external cladefsd cell")?
        } else {
            BlockDevice::open(DeviceHolder::new(device), opts)
                .context("opening BlockDevice over external cladefsd cell")?
        };
        if !read_only {
            blocks.set_sparse_denom(8);
            let current = blocks.size()?;
            if current == 0
                && let Some(size) = initial_size
            {
                ensure!(
                    size > 0 && size.is_multiple_of(4096),
                    "initial disk size must be a positive multiple of 4096"
                );
                blocks.resize(size)?;
                blocks.flush()?;
            }
        }
        Ok(Self::External { client, blocks, socket, read_only: opened_read_only })
    }

    pub fn cell_id(&self) -> CellId {
        match self {
            Self::Embedded { cell, .. } => cell.id(),
            Self::External { client, .. } => CellId { tenant: client.tenant(), id: client.cell() },
        }
    }

    pub fn blocks(&self) -> &Arc<BlockDevice> {
        match self {
            Self::Embedded { blocks, .. } | Self::External { blocks, .. } => blocks,
        }
    }

    pub fn open_cell(&self) -> Option<&Arc<OpenCell>> {
        match self {
            Self::Embedded { cell, .. } => Some(cell.open_cell()),
            Self::External { .. } => None,
        }
    }

    pub fn daemon(&self) -> Option<&Daemon> {
        match self {
            Self::Embedded { daemon, .. } => Some(daemon),
            Self::External { .. } => None,
        }
    }

    pub fn client(&self) -> Option<&Arc<CellClient>> {
        match self {
            Self::Embedded { .. } => None,
            Self::External { client, .. } => Some(client),
        }
    }

    pub fn is_external(&self) -> bool {
        matches!(self, Self::External { .. })
    }

    pub fn socket(&self) -> Option<&Path> {
        match self {
            Self::Embedded { .. } => None,
            Self::External { socket, .. } => Some(socket.as_path()),
        }
    }

    /// Returns the sorted, deduplicated kernel inode numbers (`st_ino`) of this cell's physical
    /// memory arena FDs. Identical `st_ino` values across two VMs (e.g. an HVF/KVM VM and an
    /// `unkernel` Node VM) prove both map the exact same `cladefsd` host page-cache arena.
    pub fn arena_inos(&self) -> Vec<u64> {
        let mut inos = Vec::new();
        match self {
            Self::Embedded { cell, .. } => {
                if let Some(fd) = cell.open_cell().host.slabs().arena_fd(ArenaId::DEFAULT)
                    && let Some(ino) = fd_ino(fd.as_raw_fd())
                {
                    inos.push(ino);
                }
            }
            Self::External { client, .. } => {
                if let Some(ino) = fd_ino(client.physical_memory().as_raw_fd()) {
                    inos.push(ino);
                }
                if let Some(ino) = fd_ino(client.public_memory().as_raw_fd()) {
                    inos.push(ino);
                }
            }
        }
        inos.sort_unstable();
        inos.dedup();
        inos
    }

    pub fn make_version(&self, keep_last: Option<u32>) -> Result<CellVersion> {
        match self {
            Self::Embedded { cell, blocks, read_only, .. } => {
                if !*read_only {
                    // Ensure all buffered BlockDevice mutations are flushed before snapshotting.
                    blocks.flush().context("flushing BlockDevice before make_version")?;
                }
                futures::executor::block_on(cell.make_version(keep_last))
                    .map_err(|errno| anyhow::anyhow!("making cell version: {errno}"))
            }
            Self::External { client, blocks, read_only, .. } => {
                ensure!(
                    keep_last.is_none(),
                    "keepLast retention is not supported over external cladefsd connections"
                );
                if !*read_only {
                    blocks.flush().context("flushing BlockDevice before external make_version")?;
                    // Seal any uncommitted dying frees left by BlockDevice::flush so `cladefsd`
                    // sees `open_cell.is_quiescent() == true` before minting the immutable version.
                    client
                        .commit(None)
                        .map_err(|errno| anyhow::anyhow!("committing external cell: {errno}"))?;
                }
                client
                    .make_version()
                    .map_err(|errno| anyhow::anyhow!("making external cell version: {errno}"))
            }
        }
    }

    /// Ensures the backing cell's capacity covers `disk_size` plus the required CoW / B-tree
    /// reserve (`disk_cell_capacity(disk_size)`): grows an embedded cell automatically, or refuses
    /// an external cell whose fixed capacity lacks the reserve (boards 15833, 15854).
    pub fn ensure_capacity_for(&self, disk_size: u64) -> Result<()> {
        let required_cap = cladefs_core::memory::disk_cell_capacity(disk_size);
        match self {
            Self::Embedded { daemon, cell, .. } => {
                let open_cell = cell.open_cell();
                let info = open_cell
                    .info()
                    .map_err(|errno| anyhow::anyhow!("reading cell info for resize: {errno}"))?;
                if required_cap > info.capacity {
                    daemon.block_on(open_cell.set_capacity(required_cap)).map_err(|errno| {
                        anyhow::anyhow!("growing cell capacity to {required_cap}: {errno}")
                    })?;
                }
                Ok(())
            }
            Self::External { client, .. } => {
                let cap = client.capacity();
                ensure!(
                    required_cap <= cap,
                    "newSize ({disk_size}) requires cell capacity {required_cap} including CoW \
                     reserve, exceeding external cladefsd cell capacity ({cap})"
                );
                Ok(())
            }
        }
    }

    pub fn close(&self) -> Result<()> {
        match self {
            Self::Embedded { blocks, .. } | Self::External { blocks, .. } => {
                blocks.close().context("closing BlockDevice")
            }
        }
    }
}

fn resolve_socket(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(s) = explicit { Some(s.to_path_buf()) } else { connected_socket() }
}

/// Creates a new `Kind::Disk` cell on either an external `cladefsd` Unix socket (if `socket` or
/// `connect_socket` is set) or the embedded daemon, and opens its `BlockDevice`.
pub fn create_disk_cell_with_socket(
    socket: Option<&Path>,
    tenant: u64,
    capacity: u64,
    disk_size: u64,
) -> Result<DiskBackend> {
    ensure!(
        disk_size > 0 && disk_size.is_multiple_of(4096),
        "disk_size must be a positive multiple of 4096"
    );
    ensure!(capacity >= disk_size, "cell capacity ({capacity}) must be >= disk_size ({disk_size})");
    // Provision at least `disk_cell_capacity(disk_size)` so both embedded and external disks carry
    // the CoW / B-tree headroom required for writes and compaction (board 15854).
    let cell_capacity = capacity.max(cladefs_core::memory::disk_cell_capacity(disk_size));
    if let Some(sock) = resolve_socket(socket) {
        let client = DaemonConnection::connect(&sock)
            .map_err(|err| {
                anyhow::anyhow!("connecting to cladefsd at {}: {err:#}", sock.display())
            })?
            .create_disk_cell(tenant, cell_capacity)
            .map_err(|err| anyhow::anyhow!("creating external disk cell: {err:#}"))?;
        return DiskBackend::from_external(Arc::new(client), sock, Some(disk_size), false);
    }
    let daemon = running()?;
    let cell =
        futures::executor::block_on(daemon.create_embedded(tenant, cell_capacity, Kind::Disk))
            .map_err(|err| anyhow::anyhow!("creating disk cell: {err:#}"))?;
    DiskBackend::from_embedded(daemon, cell, Some(disk_size), false)
}

/// Creates a new `Kind::Disk` cell using the default backend (external socket if connected, else
/// embedded daemon).
pub fn create_disk_cell(tenant: u64, capacity: u64, disk_size: u64) -> Result<DiskBackend> {
    create_disk_cell_with_socket(None, tenant, capacity, disk_size)
}

/// Opens an existing `Kind::Disk` cell on an external `cladefsd` Unix socket or embedded daemon.
pub fn open_disk_cell_with_socket(
    socket: Option<&Path>,
    cell_id: CellId,
    read_only: bool,
) -> Result<DiskBackend> {
    if let Some(sock) = resolve_socket(socket) {
        let client = DaemonConnection::connect(&sock)
            .with_context(|| format!("connecting to cladefsd at {}", sock.display()))?
            .open_cell(cell_id)
            .with_context(|| format!("opening external disk cell {cell_id}"))?;
        return DiskBackend::from_external(Arc::new(client), sock, None, read_only);
    }
    let daemon = running()?;
    let cell = futures::executor::block_on(daemon.open_embedded(cell_id))
        .with_context(|| format!("opening disk cell {cell_id}"))?;
    DiskBackend::from_embedded(daemon, cell, None, read_only)
}

/// Opens an existing `Kind::Disk` cell using the default backend.
pub fn open_disk_cell(cell_id: CellId) -> Result<DiskBackend> {
    open_disk_cell_with_socket(None, cell_id, false)
}

/// Forks an immutable `CellVersion` into a new writable `BlockDevice` cell on an external
/// `cladefsd` Unix socket or the embedded daemon.
pub fn fork_disk_cell_with_socket(
    socket: Option<&Path>,
    tenant: u64,
    from: CellVersion,
    capacity: u64,
    read_only: bool,
) -> Result<DiskBackend> {
    if let Some(sock) = resolve_socket(socket) {
        let client = DaemonConnection::connect(&sock)
            .map_err(|err| {
                anyhow::anyhow!("connecting to cladefsd at {}: {err:#}", sock.display())
            })?
            .open_forked_cell(tenant, from, capacity)
            .map_err(|err| anyhow::anyhow!("forking external disk cell from {from:?}: {err:#}"))?;
        return DiskBackend::from_external(Arc::new(client), sock, None, read_only);
    }
    let daemon = running()?;
    let cell = futures::executor::block_on(daemon.fork_embedded(tenant, from, capacity))
        .map_err(|err| anyhow::anyhow!("forking disk cell from {from:?}: {err:#}"))?;
    DiskBackend::from_embedded(daemon, cell, None, read_only)
}

/// Forks an immutable `CellVersion` into a new writable `BlockDevice` cell using the default
/// backend.
pub fn fork_disk_cell(tenant: u64, from: CellVersion, capacity: u64) -> Result<DiskBackend> {
    fork_disk_cell_with_socket(None, tenant, from, capacity, false)
}

/// Imports an OCI layout, tar archive, host directory, or raw sparse disk image into a new
/// managed `Kind::Disk` cell on the embedded daemon.
pub fn import_disk_cell(
    tenant: u64,
    capacity: u64,
    image: &Path,
    reference: Option<&str>,
    fs: &str,
    make_version: bool,
    ephemeral: bool,
) -> Result<(CellId, Option<u64>)> {
    let disk_fs = match fs.to_ascii_lowercase().as_str() {
        "raw" => DiskFs::Raw,
        "xfs" => DiskFs::Xfs,
        "ext4" => DiskFs::Ext4,
        other => bail!("unsupported disk filesystem '{other}' (expected 'raw', 'xfs', or 'ext4')"),
    };
    let daemon = running()?;
    let options = DiskImportOptions { fs: disk_fs, make_version, ephemeral };
    futures::executor::block_on(daemon.import_disk(tenant, capacity, image, reference, options))
        .map_err(|err| anyhow::anyhow!("importing disk image {}: {err:#}", image.display()))
}
