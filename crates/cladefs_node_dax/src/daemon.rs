// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Process-global embedded `libcladefs::Daemon` and `BlockDevice` cell lifecycle.
//!
//! Keeps a clean [`DiskBackend`] seam so connecting to an external `cladefsd` over
//! `cladefs_wire::CellClient` can be added without reshaping the DAX layer.

use anyhow::{Context, Result, bail, ensure};
use block_device::BlockDevice;
use cladefs_core::{CellId, CellVersion, OpenCell};
use cladefsd::{DiskFs, DiskImportOptions};
use libcladefs::{Config, Daemon, EmbeddedCell, Kind};
use std::io::{Read as _, Write as _};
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

/// Tracks the process's active daemon handle and whether it has been stopped.
static DAEMON_STATE: Mutex<DaemonSlot> = Mutex::new(DaemonSlot::Unstarted);

enum DaemonSlot {
    Unstarted,
    Running(Daemon),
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
        DaemonSlot::Stopped => bail!("cladefs daemon in this process was already stopped"),
        DaemonSlot::Unstarted => {}
    }
    if let Some(existing) = Daemon::current() {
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

    let daemon = futures::executor::block_on(Daemon::start(config))
        .map_err(|err| anyhow::anyhow!("starting local cladefs daemon: {err:#}"))?;
    *slot = DaemonSlot::Running(daemon.clone());
    Ok(daemon)
}

/// Starts or reuses this process's embedded `libcladefs::Daemon` from a TOML config file.
pub fn start_from_file(path: &Path) -> Result<Daemon> {
    let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*slot {
        DaemonSlot::Running(daemon) => return Ok(daemon.clone()),
        DaemonSlot::Stopped => bail!("cladefs daemon in this process was already stopped"),
        DaemonSlot::Unstarted => {}
    }
    if let Some(existing) = Daemon::current() {
        *slot = DaemonSlot::Running(existing.clone());
        return Ok(existing);
    }
    let config = Config::from_file(path)
        .map_err(|err| anyhow::anyhow!("loading cladefs config {}: {err:#}", path.display()))?;
    let daemon = futures::executor::block_on(Daemon::start(config)).map_err(|err| {
        anyhow::anyhow!("starting cladefs daemon from {}: {err:#}", path.display())
    })?;
    *slot = DaemonSlot::Running(daemon.clone());
    Ok(daemon)
}

/// Returns the process's running embedded daemon, or an error if not started.
pub fn running() -> Result<Daemon> {
    let mut slot = DAEMON_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*slot {
        DaemonSlot::Running(daemon) => Ok(daemon.clone()),
        DaemonSlot::Stopped => bail!("cladefs daemon in this process has been stopped"),
        DaemonSlot::Unstarted => {
            if let Some(existing) = Daemon::current() {
                *slot = DaemonSlot::Running(existing.clone());
                Ok(existing)
            } else {
                bail!("cladefs daemon has not been started yet; call startDaemon() first")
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
            DaemonSlot::Stopped => return Ok(()),
        }
    };
    futures::executor::block_on(daemon.stop(within))
        .map_err(|err| anyhow::anyhow!("stopping cladefs daemon: {err:#}"))
}

/// Backing storage seam for a DAX disk.
///
/// Today this runs directly in-process against an embedded [`EmbeddedCell`] (zero-copy arena
/// `mmap` via `OpenCell` + `BlockDevice`). External `cladefsd` support over
/// `cladefs_wire::CellClient` can be added as a second variant here.
pub enum DiskBackend {
    Embedded { daemon: Daemon, cell: Arc<EmbeddedCell>, blocks: Arc<BlockDevice> },
}

impl DiskBackend {
    /// Opens a [`BlockDevice`] over an [`EmbeddedCell`], initializing its logical size to
    /// `initial_size` if the cell is brand new (`blocks.size() == 0`).
    pub fn from_embedded(
        daemon: Daemon,
        cell: Arc<EmbeddedCell>,
        initial_size: Option<u64>,
    ) -> Result<Self> {
        let device = cell.cached_device().context("creating cached OpenCellDevice")?;
        let blocks = BlockDevice::open(
            DeviceHolder::new(device),
            block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
        )
        .context("opening BlockDevice over embedded cell")?;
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
        Ok(Self::Embedded { daemon, cell, blocks })
    }

    pub fn cell_id(&self) -> CellId {
        match self {
            Self::Embedded { cell, .. } => cell.id(),
        }
    }

    pub fn blocks(&self) -> &Arc<BlockDevice> {
        match self {
            Self::Embedded { blocks, .. } => blocks,
        }
    }

    pub fn open_cell(&self) -> &Arc<OpenCell> {
        match self {
            Self::Embedded { cell, .. } => cell.open_cell(),
        }
    }

    pub fn daemon(&self) -> &Daemon {
        match self {
            Self::Embedded { daemon, .. } => daemon,
        }
    }

    pub fn make_version(&self, keep_last: Option<u32>) -> Result<CellVersion> {
        match self {
            Self::Embedded { cell, blocks, .. } => {
                // Ensure all buffered BlockDevice mutations are flushed before snapshotting.
                blocks.flush().context("flushing BlockDevice before make_version")?;
                futures::executor::block_on(cell.make_version(keep_last))
                    .map_err(|errno| anyhow::anyhow!("making cell version: {errno}"))
            }
        }
    }

    pub fn close(&self) -> Result<()> {
        match self {
            Self::Embedded { blocks, .. } => blocks.close().context("closing BlockDevice"),
        }
    }
}

/// Creates a new `Kind::Disk` cell on the embedded daemon and opens its `BlockDevice`.
pub fn create_disk_cell(tenant: u64, capacity: u64, disk_size: u64) -> Result<DiskBackend> {
    ensure!(
        disk_size > 0 && disk_size.is_multiple_of(4096),
        "disk_size must be a positive multiple of 4096"
    );
    ensure!(capacity >= disk_size, "cell capacity ({capacity}) must be >= disk_size ({disk_size})");
    let daemon = running()?;
    let cell = futures::executor::block_on(daemon.create_embedded(tenant, capacity, Kind::Disk))
        .map_err(|err| anyhow::anyhow!("creating disk cell: {err:#}"))?;
    DiskBackend::from_embedded(daemon, cell, Some(disk_size))
}

/// Opens an existing `Kind::Disk` cell on the embedded daemon.
pub fn open_disk_cell(cell_id: CellId) -> Result<DiskBackend> {
    let daemon = running()?;
    let cell = futures::executor::block_on(daemon.open_embedded(cell_id))
        .map_err(|err| anyhow::anyhow!("opening disk cell {cell_id}: {err:#}"))?;
    DiskBackend::from_embedded(daemon, cell, None)
}

/// Forks an immutable `CellVersion` into a new writable embedded `BlockDevice` cell.
pub fn fork_disk_cell(tenant: u64, from: CellVersion, capacity: u64) -> Result<DiskBackend> {
    let daemon = running()?;
    let cell = futures::executor::block_on(daemon.fork_embedded(tenant, from, capacity))
        .map_err(|err| anyhow::anyhow!("forking disk cell from {from:?}: {err:#}"))?;
    DiskBackend::from_embedded(daemon, cell, None)
}

/// Imports an OCI layout, tar archive, host directory, or raw sparse disk image into a new
/// managed `Kind::Disk` cell.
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
