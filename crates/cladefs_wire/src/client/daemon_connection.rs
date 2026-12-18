// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Connecting to the extent daemon and choosing the cell to open.

use super::*;

/// cladefs: a VM process's connection to its extent daemon, which opens a cell over it, once: a
/// [`CellClient`]. What the VM process does once the daemon goes is said of it before the
/// cell opens ([`DaemonConnection::on_lost`]), so that a daemon going as it opens the cell, as
/// one killed while the cell recovers from its bucket does, is told of as one going later is,
/// rather than as the open's failure (TASK-232).
pub struct DaemonConnection {
    /// Its client, until a cell opened over it takes it.
    client: Option<Arc<Client>>,
}

impl DaemonConnection {
    /// A connection to the daemon listening at `socket`.
    pub fn connect(socket: impl AsRef<Path>) -> Result<Self, Error> {
        let socket_path = socket.as_ref();
        let stream =
            UnixStream::connect(socket_path).map_err(|err| {
                Error::new(anyhow::Error::new(err).context(format!(
                    "connecting to the extent daemon at {}",
                    socket_path.display()
                )))
            })?;
        #[cfg(not(target_os = "linux"))]
        let shm_prefix = macos_app_group_shm_prefix(socket_path);
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                client: Some(
                    Client::start_with_shm_prefix(stream, shm_prefix).map_err(Error::new)?,
                ),
            })
        }
        #[cfg(target_os = "linux")]
        {
            Self::over(stream)
        }
    }

    /// A connection to the daemon at the other end of `stream`.
    pub fn over(stream: UnixStream) -> Result<Self, Error> {
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                client: Some(Client::start_with_shm_prefix(stream, None).map_err(Error::new)?),
            })
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self { client: Some(Client::start(stream).map_err(Error::new)?) })
        }
    }

    /// Has `lost` called once the daemon goes, closing the connection: at once if it went already;
    /// before what was asked of it then fails, a cell's open included. Nothing is served from then
    /// on, a cell's window's faults included, and it doesn't connect again: a VMM stops its VM,
    /// which can't go on, visibly to its host (TASK-50.2), as it creates the VM too (TASK-232).
    /// Called once, of the connection and its cell ([`CellClient::on_daemon_lost`]).
    pub fn on_lost(&self, lost: impl Fn() + Send + Sync + 'static) {
        self.client().lost.listen(Box::new(lost));
    }

    /// The existing cell at `cell_dir` (`ENOENT` if it doesn't exist): used to reopen a released
    /// cell on a paused VM or open a cell handed over by live migration.
    pub fn open_existing(self, cell_dir: impl AsRef<Path>) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::Existing)
    }

    /// The cell at `cell_dir`, created as a disk cell (`Kind::Disk`) with `capacity` bytes if it
    /// doesn't exist.
    pub fn open(self, cell_dir: impl AsRef<Path>, capacity: u64) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::Create(capacity, Kind::Disk))
    }

    /// Read an existing managed disk without taking it when the bucket holds its commits.
    pub fn open_disk_read_only(self, cell: cladefs_core::CellId) -> Result<CellClient, Error> {
        self.opening(Path::new(&cell.to_string()), Opening::ReadOnlyDisk)
    }

    /// Attach an immutable uploaded disk version without opening the live cell.
    pub fn open_disk_version(
        self,
        cell: impl AsRef<Path>,
        version: u64,
    ) -> Result<CellClient, Error> {
        self.opening(cell.as_ref(), Opening::DiskVersion(version))
    }

    /// Opens an existing managed cell `cell` by its `(tenant, cell)` ID without passing a host
    /// directory (hotbed question 547).
    pub fn open_cell(self, cell: cladefs_core::CellId) -> Result<CellClient, Error> {
        self.opening(Path::new(&cell.to_string()), Opening::Existing)
    }

    /// cladefs: opens the existing managed cell `cell` by its ID, as [`DaemonConnection::open_cell`]
    /// does, only if it is a SQLite cell (`EINVAL` otherwise, board 16904): what a SQLite VFS opens,
    /// which would read a cell of another kind, a VM's disk or memory, as a database.
    pub fn open_sqlite_cell(self, cell: cladefs_core::CellId) -> Result<CellClient, Error> {
        self.opening(Path::new(&cell.to_string()), Opening::ExistingSqlite)
    }

    /// cladefs: opens the SQLite cell `cell` strictly read-only at its latest uploaded bucket
    /// state, requiring no local placement or fencing token and writing nothing to the cell's head
    /// (board 16957). Refuses non-SQLite cells (`EINVAL`).
    pub fn open_sqlite_cell_read_only(
        self,
        cell: cladefs_core::CellId,
    ) -> Result<CellClient, Error> {
        self.opening(Path::new(&cell.to_string()), Opening::ReadOnlySqlite)
    }

    /// Creates and opens a new managed disk cell (`Kind::Disk`) for `tenant` with `capacity` bytes
    /// on a disk chosen automatically by the daemon (hotbed question 547).
    pub fn create_cell(self, tenant: u64, capacity: u64) -> Result<CellClient, Error> {
        let target = cladefs_core::CellId { tenant, id: 0 }.to_string();
        self.opening(Path::new(&target), Opening::Create(capacity, Kind::Disk))
    }

    /// Creates and opens a new managed memory cell for `tenant` with `capacity` bytes on a disk
    /// chosen automatically by the daemon (hotbed question 547).
    pub fn create_memory_cell(self, tenant: u64, capacity: u64) -> Result<CellClient, Error> {
        let target = cladefs_core::CellId { tenant, id: 0 }.to_string();
        self.opening(Path::new(&target), Opening::Create(capacity, Kind::Memory))
    }

    /// Forks version `from` into a new managed cell for `tenant` on a disk chosen automatically by
    /// the daemon (hotbed question 547).
    pub fn open_forked_cell(
        self,
        tenant: u64,
        from: CellVersion,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        let target = cladefs_core::CellId { tenant, id: 0 }.to_string();
        let CellVersion { tenant: from_tenant, cell, version } = from;
        self.opening(
            Path::new(&target),
            Opening::ForkOf { tenant: from_tenant, cell, version, capacity },
        )
    }

    /// cladefs: the cell at `cell_dir`, as [`DaemonConnection::open`] has it, made, if it doesn't
    /// exist, a SQLite cell, which the sqlite_cladefs VFS alone opens, rather
    /// than an Fxfs one (TASK-364).
    pub fn open_sqlite(
        self,
        cell_dir: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::Create(capacity, Kind::Sqlite))
    }

    /// cladefs: the cell at `cell_dir`, as [`DaemonConnection::open`] has it, made, if it doesn't
    /// exist, a memory cell, a VM's memory (TASK-456.2), rather than an Fxfs one.
    pub fn open_memory(
        self,
        cell_dir: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::Create(capacity, Kind::Memory))
    }

    /// cladefs: creates (or reopens) a standalone host-local ephemeral memory cell at `cell_dir`
    /// with `capacity` bytes (zero bucket uploads).
    pub fn open_memory_ephemeral(
        self,
        cell_dir: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::CreateEphemeral(capacity, Kind::Memory))
    }

    /// cladefs: creates (or reopens) a standalone host-local ephemeral block-device disk cell
    /// (`Kind::Disk`) at `cell_dir` with `capacity` bytes (zero bucket uploads).
    pub fn open_disk_ephemeral(
        self,
        cell_dir: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        self.opening(cell_dir.as_ref(), Opening::CreateEphemeral(capacity, Kind::Disk))
    }

    /// cladefs: reopens an existing host-local ephemeral memory cell at `cell_dir` in place
    /// (`ENOENT` if missing, `EINVAL` if not an ephemeral memory cell, `EEXIST` if `expected` is
    /// given and differs from the cell on disk).
    pub fn open_ephemeral_memory_existing(
        self,
        cell_dir: impl AsRef<Path>,
        expected: Option<CellId>,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        let (tenant, cell) = match expected {
            Some(CellId { tenant, id }) => (tenant, id),
            None => (0, 0),
        };
        self.opening(cell_dir.as_ref(), Opening::ExistingEphemeralMemory { tenant, cell, capacity })
    }

    /// cladefs: reopens an existing host-local ephemeral cell at `cell_dir` in place for a local
    /// VM snapshot restore, verifying its `(tenant, cell)` ID and latest commit `committed`
    /// (`ENOENT` if missing, `EINVAL` if not ephemeral, `EEXIST` if modified or replaced).
    pub fn open_ephemeral_at_commit(
        self,
        cell_dir: impl AsRef<Path>,
        cell: CellId,
        committed: u64,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        self.opening(
            cell_dir.as_ref(),
            Opening::LocalEphemeral { tenant: cell.tenant, cell: cell.id, committed, capacity },
        )
    }

    /// The cell at `cell_dir`, of `capacity` bytes, forked from the version `from` if it doesn't
    /// exist: of a VM restored from a snapshot (TASK-39.1), on any host. cladefs: the daemon opens
    /// the version once for the restores of one snapshot here, and keeps it open for them
    /// (TASK-92.5).
    pub fn open_forked(
        self,
        cell_dir: impl AsRef<Path>,
        from: CellVersion,
        capacity: u64,
    ) -> Result<CellClient, Error> {
        let CellVersion { tenant, cell, version } = from;
        self.opening(cell_dir.as_ref(), Opening::ForkOf { tenant, cell, version, capacity })
    }

    /// The cell at `cell_dir`, opened as `opening` says. cladefs: by a daemon of this VM process's
    /// wire version alone, which takes every request there is (TASK-141.3): one of another, or
    /// that refuses any of what opening asks, the connection is closed on, failing; and one that
    /// goes as the cell opens fails it saying so (TASK-232).
    pub fn opening(mut self, cell_dir: &Path, opening: Opening) -> Result<CellClient, Error> {
        let client = self.client.take().expect("a connection opens one cell");
        CellClient::open(client.clone(), cell_dir, opening)
            .map_err(|err| client.open_failed(err, cell_dir))
    }

    fn client(&self) -> &Client {
        self.client.as_ref().expect("a connection opens one cell")
    }
}

impl Drop for DaemonConnection {
    /// Closes it, if no cell was opened over it.
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            client.close();
        }
    }
}

/// Extracts a macOS App Group identifier (`<TeamID>.<group>`) from a socket path living inside
/// `.../Group Containers/<group>/...` when `<group>/<8+ hex chars>` fits inside `PSHMNAMLEN` (31).
#[cfg(not(target_os = "linux"))]
fn macos_app_group_shm_prefix(socket: &Path) -> Option<String> {
    let mut saw_group_containers = false;
    for comp in socket.components() {
        let Some(part) = comp.as_os_str().to_str() else {
            saw_group_containers = false;
            continue;
        };
        if saw_group_containers {
            // Require at least 8 random hex digits plus `/` within macOS's 31-byte `PSHMNAMLEN`.
            if !part.is_empty()
                && part.len() <= 22
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
            {
                return Some(part.to_owned());
            }
            return None;
        }
        if part == "Group Containers" {
            saw_group_containers = true;
        }
    }
    None
}
