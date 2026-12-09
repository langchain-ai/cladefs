// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A database on a cell the host's extent daemon serves (TASK-300): its reads, and its window's
//! pages, are the daemon's cache's, the one copy of each extent every cell and VM it serves
//! shares; its writes and commits are the daemon's requests, as a VM's are.
//!
//! The window is a DAX window in this process's memory, as a VM process's is (doc-13): the daemon
//! maps its cache's pages there, read-only, and this process's faults there go to it, through
//! userfaultfd. So a page SQLite reads in place is the cache's page itself (or, on a host whose
//! pages are larger than 4 KiB such as 16 KiB arm64, a direct or composed host page in the
//! daemon's budgeted slabs).
//!
//! Or, embedded, a database on a cell of this process's own daemon ([`create_embedded`], board
//! 13909): the open cell itself, with no connection, window or thread of its own, as a process
//! holding many databases needs.
//!
//! Or a VFS's databases, the SQLite cells the daemon serves, each by a name granted for it
//! ([`Cells`], boards 16879 and 16904): what a SQLite that loads this crate as an extension opens
//! (`extension`).

use crate::vfs::Databases;
use crate::{Database, Options};
use anyhow::{Context as _, Error, ensure};
use block_device::{Contents, Run, Window};
use cladefs::{CellClient, CellId, DaemonDevice, MappingContents, WindowMapping};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use storage_device::{Device, DeviceHolder};

/// The database on the cell at `cell_dir` that the daemon listening at `socket` serves, made with
/// `capacity` bytes if it doesn't exist, its file mapped into a window of `window` bytes of this
/// process's address space, which takes memory only as the daemon maps its pages there: where the
/// host's pages fit the cell's blocks, unmapped elsewhere (see the module docs).
pub fn open(
    socket: &Path,
    cell_dir: &Path,
    capacity: u64,
    window: u64,
    options: Options,
) -> Result<Arc<Database>, Error> {
    // A SQLite cell, if the daemon makes it (TASK-364): one the FUSE mounts of its
    // cell leave be, as no filesystem's.
    let opened = cladefs::DaemonConnection::connect(socket)
        .and_then(|daemon| daemon.open_sqlite(cell_dir, capacity));
    let cell = opened.map_err(Error::new).with_context(|| {
        format!("opening {} on the daemon at {}", cell_dir.display(), socket.display())
    })?;
    over(Arc::new(cell), window, options)
}

/// The database on `cell`, a SQLite cell already open on the daemon (as a caller that made it by
/// ID, `libcladefs::Daemon::create_embedded`, has it), mapped as [`open`] maps it.
///
/// Refused on a host whose pages no window of the cell's blocks maps (`window_fits_host`): a
/// database there would read every page from the daemon over the socket, a copy of each in
/// SQLite's cache, rather than the daemon's cache's in place, which it once did, saying so only at
/// the info level (board 16879).
pub fn over(cell: Arc<CellClient>, window: u64, options: Options) -> Result<Arc<Database>, Error> {
    let block = u64::from(cladefs::Storage::BLOCK_SIZE);
    cladefs::pages::window_fits_host(block, cladefs::pages::page_size())
        .map_err(Error::new)
        .context(
            "a SQLite cell's database reads the daemon's pages in a window, which none maps",
        )?;
    // The window first, holding the cell alone: one whose making fails lets the cell go, then
    // its memory (`Drop`). The device after it, which a block device drops before its window,
    // opened or not (block_device's `Window`): so that a failed opening unmaps the window too,
    // which the device's hold on the cell kept mapped for the process's life (board 8551).
    let window = DaemonWindow::new(cell, window)?;
    let read_only = window.cell().is_read_only();
    let device = DeviceHolder::new(DaemonDevice::new(window.cell.clone().expect("a cell"))?);
    assert_eq!(device.block_size() as u64, block, "a daemon cell's blocks");
    match read_only {
        true => Database::open_mapped_read_only(device, Box::new(window), options),
        false => Database::open_mapped(device, Box::new(window), options),
    }
}

/// Opens the existing SQLite cell `cell` strictly read-only at its latest uploaded bucket state on
/// the daemon listening at `socket` (board 16957): requires no placement or fencing token and
/// writes nothing to the cell's head.
pub fn open_cell_read_only(
    socket: &Path,
    cell: CellId,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let (_, database) = open_cell(socket, cell, true, options)?;
    Ok(database)
}

/// The database on the existing SQLite cell `cell` that the daemon listening at `socket` serves,
/// mapped as [`open`] maps it, into a window as large as the cell's capacity; and its opening, told
/// if the daemon goes. A cell of another kind is refused (`EINVAL`). When `read_only`, opens the
/// cell's latest uploaded bucket state without placing it or taking a fencing token (board 16957).
fn open_cell(
    socket: &Path,
    cell: CellId,
    read_only: bool,
    options: Options,
) -> Result<(Opened, Arc<Database>), Error> {
    let opened = cladefs::DaemonConnection::connect(socket).and_then(|daemon| match read_only {
        true => daemon.open_sqlite_cell_read_only(cell),
        false => daemon.open_sqlite_cell(cell),
    });
    let client = opened.map_err(Error::new).with_context(|| {
        let mode = if read_only { " read-only" } else { "" };
        format!("opening SQLite cell {cell}{mode} on the daemon at {}", socket.display())
    })?;
    let lost = Arc::new(AtomicBool::new(false));
    let told = lost.clone();
    client.on_daemon_lost(move || told.store(true, Ordering::Release));
    let window = client.capacity().next_multiple_of(cladefs::pages::page_size());
    let database = over(Arc::new(client), window, options)?;
    Ok((Opened { database: Arc::downgrade(&database), lost }, database))
}

/// The databases on SQLite cells the daemon serves, as one VFS serves them ([`Databases`], board
/// 16879), each by a name granted for it ([`Cells::grant`]): the cell, and the socket of the daemon
/// its tenant's processes connect to, are the grant's, never the SQL's.
///
/// **Names are capabilities** (board 16904). A name is 128 random bits in base 32 (26 of
/// `base32_id`'s digits, Crockford's, lower case, the repository's spelling of IDs), which the
/// program that granted it opens by (`file:NAME?vfs=cladefs`); one not granted is refused. So SQL a
/// connection runs reaches no cell but those whose names it is given: an `ATTACH` or `VACUUM INTO`
/// naming another cell, by its ID or a name made up, opens nothing. Its journals are named after it
/// (`NAME-journal`).
///
/// A cell is opened once in the process, however many connections open its database: the first
/// opens it, the others find it; and opened again once it lost its daemon (a restart), whatever
/// connections still hold it. The last to close it lets the cell go on this host, as a VM process
/// does as it goes, waiting for no bucket: its commits durable on the host's disk, uploaded
/// behind. Another host takes the cell only once `SyncCell` has returned, after that close: sooner,
/// it reads the bucket without the commits not uploaded yet, which are lost.
pub struct Cells {
    options: Options,
    /// The cells granted, by name, and their names.
    grants: Mutex<Grants>,
    /// A slot for each name something opens, has open or closes.
    cells: Mutex<HashMap<String, Arc<Slot>>>,
}

/// What [`Cells::grant`] / [`Cells::grant_read_only`] granted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Grant {
    socket: PathBuf,
    cell: CellId,
    read_only: bool,
}

/// The cells granted: each by its name, and each name by its cell, so that a cell granted again
/// keeps its name.
#[derive(Default)]
struct Grants {
    by_name: HashMap<String, Grant>,
    names: HashMap<Grant, String>,
}

/// A cell's opening, which opening its database and closing it hold the slot through, one at a
/// time: so that a database is never closed under one opening it, nor opened twice.
#[derive(Default)]
struct Slot(Mutex<Opened>);

/// A cell's opening in the process: its database, while connections have it open, and whether
/// its daemon went (`CellClient::on_daemon_lost`), closing the connection.
#[derive(Default)]
struct Opened {
    database: Weak<Database>,
    lost: Arc<AtomicBool>,
}

impl Opened {
    /// The database open, unless its daemon went, or was restarted: such a database fails what
    /// its connections ask from then on.
    fn live(&self) -> Option<Arc<Database>> {
        let lost = self.lost.load(Ordering::Acquire);
        self.database.upgrade().filter(|_| !lost)
    }
}

/// A new name: 128 bits of the kernel's randomness, two IDs' worth, written as two padded IDs are
/// (`base32_id::Padded`, 13 digits each): 26 digits of base 32, Crockford's, lower case, which no
/// URI, file name or shell quotes, and which hold no `-`, which journals' names add.
fn random_name() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    let mut filled = 0;
    while filled < bytes.len() {
        let rest = &mut bytes[filled..];
        // SAFETY: `rest` is `rest.len()` writable bytes.
        let got = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if got < 0 {
            let error = std::io::Error::last_os_error();
            // Interrupted before any byte: asked again, as getrandom(2) says to.
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(Error::new(error).context("drawing a name's random bits"));
            }
            continue;
        }
        filled += usize::try_from(got).expect("a count of bytes got, not negative");
    }
    let (high, low) = bytes.split_at(8);
    let id = |half: &[u8]| u64::from_le_bytes(half.try_into().expect("eight bytes"));
    Ok(format!("{}{}", base32_id::Padded(id(high)), base32_id::Padded(id(low))))
}

impl Cells {
    /// The cells' databases, opened with `options`.
    pub fn new(options: Options) -> Self {
        Self { options, grants: Mutex::default(), cells: Mutex::default() }
    }

    /// The name the database on SQLite cell `cell`, which the daemon listening at `socket` serves,
    /// opens by from now on (`file:NAME?vfs=cladefs`): a new one, or the one it was granted, if it
    /// was. The name is what lets SQL open the cell: give it to no SQL but the connections that are
    /// to reach the cell.
    pub fn grant(&self, socket: &Path, cell: CellId) -> Result<String, Error> {
        self.grant_with(socket, cell, false)
    }

    /// Grants SQLite cell `cell` on the daemon at `socket` for strictly read-only opens at its
    /// latest uploaded bucket state, requiring no placement or fencing token (board 16957).
    ///
    /// Returns a distinct capability name from [`Cells::grant`]; granting the same `(socket, cell)`
    /// read-only again returns the same read-only name.
    pub fn grant_read_only(&self, socket: &Path, cell: CellId) -> Result<String, Error> {
        self.grant_with(socket, cell, true)
    }

    fn grant_with(&self, socket: &Path, cell: CellId, read_only: bool) -> Result<String, Error> {
        let grant = Grant { socket: socket.to_owned(), cell, read_only };
        let mut grants = self.grants.lock().unwrap();
        if let Some(name) = grants.names.get(&grant) {
            return Ok(name.clone());
        }
        let name = random_name()?;
        grants.by_name.insert(name.clone(), grant.clone());
        grants.names.insert(grant, name.clone());
        Ok(name)
    }

    /// No longer opens a database by `name`, a name [`Cells::grant`] gave: whether it had. The
    /// connections that have it open keep it.
    pub fn revoke(&self, name: &str) -> bool {
        let mut grants = self.grants.lock().unwrap();
        let Some(grant) = grants.by_name.remove(name) else { return false };
        grants.names.remove(&grant);
        true
    }

    /// `name`'s slot, made if it has none.
    fn slot(&self, name: &str) -> Arc<Slot> {
        self.cells.lock().unwrap().entry(name.to_owned()).or_default().clone()
    }

    /// Forgets `name`'s slot, `slot`, if nothing else holds it and its database is gone: both who
    /// open a cell and who close it take its slot from the map, under its lock, so that none does
    /// meanwhile.
    fn forget(&self, name: &str, slot: Arc<Slot>) {
        let mut cells = self.cells.lock().unwrap();
        if Arc::strong_count(&slot) == 2 && slot.0.lock().unwrap().database.strong_count() == 0 {
            cells.remove(name);
        }
    }

    /// The database granted as `name`, under `slot`, opened once more: opening its cell if nothing
    /// has it open, or what has it lost its daemon. The connections holding a database that lost
    /// its daemon fail at their next lock, before any journal of theirs is opened, so that none
    /// reaches the journals of the new opening, which go by the same names.
    fn open_in(&self, slot: &Slot, name: &str) -> Result<Arc<Database>, Error> {
        let mut opened = slot.0.lock().unwrap();
        let database = match opened.live() {
            Some(database) => database,
            None => {
                // Revoked since `open` looked: as if it had been before.
                let granted = self.grants.lock().unwrap().by_name.get(name).cloned();
                let Grant { socket, cell, read_only } = granted.ok_or(NotGranted)?;
                let (opening, database) = open_cell(&socket, cell, read_only, self.options)?;
                *opened = opening;
                database
            }
        };
        database.open_database(name)?;
        Ok(database)
    }
}

/// The error of opening a database by a name [`Cells::grant`] did not give, or took back.
#[derive(Debug, thiserror::Error)]
#[error(
    "no cell is granted by this name: a database of the VFS opens by a name its program granted"
)]
pub struct NotGranted;

/// The name a database's file, or one of its journals, is: a granted name, then, a journal's, a `-`
/// and what SQLite adds (`-journal`), as base 32's digits have no `-`.
fn name_of(file: &str) -> &str {
    file.split_once('-').map_or(file, |(name, _)| name)
}

impl Databases for Cells {
    fn open(&self, name: &str) -> Result<Arc<Database>, Error> {
        // A name granted, and its name alone: a journal's refused as a main database's, and a name
        // revoked, though connections have its database open still.
        if name_of(name) != name || !self.grants.lock().unwrap().by_name.contains_key(name) {
            return Err(NotGranted.into());
        }
        let slot = self.slot(name);
        let opened = self.open_in(&slot, name);
        self.forget(name, slot);
        opened
    }

    fn close(&self, database: Arc<Database>) -> Result<(), Error> {
        let name = database.name().expect("a database opened has its name");
        let slot = self.slot(&name);
        {
            let mut opened = slot.0.lock().unwrap();
            database.close_database();
            // The slot's opening, or one that lost its daemon, which a new opening replaced.
            let current = opened.database.ptr_eq(&Arc::downgrade(&database));
            if database.opens() == 0 && current {
                // The last: its window and cell go with it, under the slot, the connection shut
                // down, which the daemon sees hung up at once: the next to open the cell waits for
                // it to let the cell go, rather than being refused (`EBUSY`).
                *opened = Opened::default();
                drop(database);
            }
        }
        self.forget(&name, slot);
        Ok(())
    }

    fn find(&self, file: &str) -> Option<Arc<Database>> {
        let slot = self.cells.lock().unwrap().get(name_of(file))?.clone();
        slot.0.lock().unwrap().database.upgrade()
    }
}

/// cladefs: a database on a new SQLite cell of `tenant`'s, of `capacity` bytes, on a disk of this
/// process's own daemon, open in its process with no VM-process wire (`cladefsd::embedded`, board
/// 13909): no socket, window or thread of its own, its reads the open cell's. The cell's ID, and
/// the database, which holds the cell open until it is closed and dropped.
pub fn create_embedded(
    daemon: &Arc<cladefs::cladefsd::Daemon>,
    tenant: u64,
    capacity: u64,
    options: Options,
) -> Result<(cladefs::CellId, Arc<Database>), Error> {
    use cladefs::cladefsd::embedded::Kind;
    let made = futures::executor::block_on(daemon.create_embedded(tenant, capacity, Kind::Sqlite));
    let cell = made.map_err(Error::new).context("making an embedded SQLite cell")?;
    let id = cell.id();
    Ok((id, over_embedded(cell, options)?))
}

/// cladefs: the database on the existing SQLite cell `cell`, kept on a disk of this process's own
/// daemon, open in its process as [`create_embedded`]'s is.
pub fn open_embedded(
    daemon: &Arc<cladefs::cladefsd::Daemon>,
    cell: cladefs::CellId,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let opened = futures::executor::block_on(daemon.open_embedded(cell));
    let opened = opened.map_err(Error::new).with_context(|| format!("opening cell {cell}"))?;
    over_embedded(opened, options)
}

/// The database on `cell`'s device, which holds the cell from then on.
fn over_embedded(
    cell: Arc<cladefs::cladefsd::embedded::EmbeddedCell>,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let device = cell.device()?;
    drop(cell);
    Database::open(DeviceHolder::new(device), options)
}

/// A cell's DAX window in this process's memory. See the module docs.
pub struct DaemonWindow {
    /// The cell, which goes before the memory does.
    cell: Option<Arc<CellClient>>,
    memory: NonNull<u8>,
    size: u64,
}

// SAFETY: the memory is the daemon's to change, through the cell, whose requests may come from
// any thread; this process only reads it.
unsafe impl Send for DaemonWindow {}
// SAFETY: as Send's: shared, this process only reads the memory, which the daemon changes.
unsafe impl Sync for DaemonWindow {}

impl DaemonWindow {
    /// `cell`'s window, in `size` bytes of new address space.
    pub fn new(cell: Arc<CellClient>, size: u64) -> Result<Self, Error> {
        // SAFETY: new anonymous memory, which the window takes over.
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        ensure!(
            memory != libc::MAP_FAILED,
            "mapping {size} bytes for the window: {}",
            std::io::Error::last_os_error()
        );
        let memory = NonNull::new(memory.cast::<u8>()).expect("a mapping");
        let window = Self { cell: Some(cell), memory, size };
        // A writer's window copies on write, of one private page at least; a read-only open takes
        // a non-copying read-only window (private_max = 0, board 16957). In-process SQLite windows
        // opt out of parking unresolved daemon-loss faults so loss fails promptly even when an
        // embedder registers an `on_lost` notification callback (board 2610, review 483 #3047).
        let private_max = if window.cell().is_read_only() { 0 } else { 1 };
        // SAFETY: the memory is this window's alone, and outlives the cell (`Drop`).
        unsafe {
            window.cell().create_in_process_dax_window_in_host_memory(
                memory,
                size,
                None,
                private_max,
            )
        }
        .map_err(Error::new)
        .context("creating the window")?;
        Ok(window)
    }

    fn cell(&self) -> &CellClient {
        self.cell.as_ref().expect("a cell until dropped")
    }
}

impl Window for DaemonWindow {
    fn memory(&self) -> (NonNull<u8>, u64) {
        (self.memory, self.size)
    }

    fn map(&self, _device: &dyn Device, runs: &[Run]) -> Result<(), Error> {
        let mappings: Vec<_> = (runs.iter())
            .map(|run| WindowMapping {
                window_offset: run.at,
                len: run.len,
                contents: match run.contents {
                    Contents::Extent { extent, offset } => {
                        MappingContents::Extent { extent, offset }
                    }
                    Contents::Zeros => MappingContents::Zeros,
                },
            })
            .collect();
        self.cell().map_many(&mappings).map_err(Error::new).context("mapping the window")
    }

    fn unmap(&self, at: u64, len: u64) -> Result<(), Error> {
        self.cell().unmap(at, len).map_err(Error::new).context("unmapping the window")
    }

    fn is_lost(&self) -> bool {
        self.cell().daemon_lost()
    }
}

impl Drop for DaemonWindow {
    fn drop(&mut self) {
        // The memory goes once the cell, whose fault thread serves it, has: unless something
        // holds the cell still, when the memory stays, as the cell may yet map it. Nothing does
        // where its holders go before it, as `open`'s do, and a block device's.
        match Arc::try_unwrap(self.cell.take().expect("a cell")) {
            Ok(cell) => drop(cell),
            // Held still: a bug of its holders'; its memory stays mapped for the cell.
            Err(_) => {
                log::error!("sqlite_cladefs: a window's cell outlives it: its memory stays mapped");
                return;
            }
        }
        // SAFETY: the window's memory, which nothing uses with the cell gone.
        unsafe { libc::munmap(self.memory.as_ptr().cast(), self.size as usize) };
    }
}
