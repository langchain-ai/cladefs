// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A SQLite cell's database: its file is a block device (TASK-456.1, board 5790), with what SQLite
//! needs besides of a VFS: its lock levels on the file, and its journals and temporary files.
//!
//! **One database.** A cell holds one database, its block device's contents. SQLite opens it by
//! a name, and the first name it opens it by is the database's for as long as the
//! [`Database`] lives: another, a second database's (`ATTACH`, or a connection opening another
//! file), is refused ([`OneDatabase`]), as it would open the same blocks as another database.
//! The name is not kept on the cell: opened again, the database is opened by any name.
//!
//! **Memory files.** Journals and temporary files live in memory: the database's file changes
//! only at its commits, whole, so that no crash needs a journal to roll it back.
//!
//! **Commits.** A transaction is committed as SQLite syncs the database's file, finishes commit
//! phase two (`SQLITE_FCNTL_COMMIT_PHASETWO`, including under `locking_mode=EXCLUSIVE` with
//! `synchronous=OFF`, board 8400), or lowers a write lock: the block device's flush.

use crate::locks::{Level, Locks};
use anyhow::{Error, bail};
use block_device::{BlockDevice, Options, Window};
use extent_device::{DeviceHolder, ExtentId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Upper bound on recycled in-memory rollback journal capacity so a giant one-off transaction does
/// not pin memory indefinitely while typical transactions reuse their buffer with zero allocation.
const MAX_RECYCLED_JOURNAL_CAP: usize = 4 << 20;

/// A file in memory, a journal or a temporary file.
pub type MemoryFile = Arc<Mutex<Vec<u8>>>;

/// The error of opening a journal that isn't there.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the database holds no file {0}")]
pub struct NotFound(pub String);

/// The error of opening a second database on a cell, which holds one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a SQLite cell holds one database, opened as {held}: {refused} would be a second")]
pub struct OneDatabase {
    pub held: String,
    pub refused: String,
}

/// The error of writing to a database opened strictly read-only (board 16957).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("database is opened read-only")]
pub struct ReadOnly;

enum Backend {
    Local(Arc<BlockDevice>),
    #[cfg(all(target_os = "linux", not(madsim)))]
    Daemon(Arc<crate::daemon::DaemonBlock>),
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(blocks) => f.debug_tuple("Local").field(blocks).finish(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Self::Daemon(_) => f.write_str("Daemon(DaemonBlock)"),
        }
    }
}

/// What SQLite holds of the database besides its file and locks, under one lock.
#[derive(Default)]
struct Held {
    /// The name SQLite first opened the database by, which alone opens it.
    name: Option<String>,
    /// How many connections have it open.
    opens: usize,
    /// The journals, by name. Temporary files have none.
    memory: HashMap<String, MemoryFile>,
    /// Recycled journal buffer retained across transactions to avoid per-transaction allocation.
    recycled_journal: Option<Vec<u8>>,
    /// Global active-journal counter for lock-free `xAccess` negative hints on daemon VFS cells.
    #[cfg(all(target_os = "linux", not(madsim)))]
    journal_tracker: Option<Arc<crate::daemon::FastJournalTracker>>,
}

/// A SQLite cell's database. See the module docs.
pub struct Database {
    backend: Backend,
    locks: Locks,
    held: Mutex<Held>,
}

impl Drop for Database {
    fn drop(&mut self) {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            let held = self.held.get_mut().unwrap_or_else(|e| e.into_inner());
            if let Some(tracker) = &held.journal_tracker {
                for _ in 0..held.memory.len() {
                    tracker.dec();
                }
            }
        }
    }
}

impl Database {
    pub(crate) fn new(blocks: Arc<BlockDevice>) -> Arc<Self> {
        Arc::new(Self {
            backend: Backend::Local(blocks),
            locks: Locks::default(),
            held: Mutex::default(),
        })
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(crate) fn from_daemon(daemon: Arc<crate::daemon::DaemonBlock>) -> Arc<Self> {
        Arc::new(Self {
            backend: Backend::Daemon(daemon),
            locks: Locks::default(),
            held: Mutex::default(),
        })
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(crate) fn set_journal_tracker(&self, tracker: Arc<crate::daemon::FastJournalTracker>) {
        let mut held = self.held.lock().unwrap();
        for _ in 0..held.memory.len() {
            tracker.inc();
        }
        held.journal_tracker = Some(tracker);
    }

    /// The database on `device`, made empty if the device's root is.
    pub fn open(device: DeviceHolder, options: Options) -> Result<Arc<Self>, Error> {
        Ok(Self::new(BlockDevice::open(device, options)?))
    }

    /// The database on `device`, as [`Database::open`] opens it, its file mapped into `window`.
    pub fn open_mapped(
        device: DeviceHolder,
        window: Box<dyn Window>,
        options: Options,
    ) -> Result<Arc<Self>, Error> {
        Ok(Self::new(BlockDevice::open_mapped(device, window, options)?))
    }

    /// Opens a read-only view of the last committed database on `device`, mutating nothing
    /// (board 16957).
    pub fn open_read_only(device: DeviceHolder, options: Options) -> Result<Arc<Self>, Error> {
        Ok(Self::new(BlockDevice::open_read_only(device, options)?))
    }

    /// Opens a read-only view of the last committed database on `device`, mapped into `window`
    /// without mutating or flushing `device` (board 16957).
    pub fn open_mapped_read_only(
        device: DeviceHolder,
        window: Box<dyn Window>,
        options: Options,
    ) -> Result<Arc<Self>, Error> {
        Ok(Self::new(BlockDevice::open_mapped_read_only(device, window, options)?))
    }

    /// Whether the database was opened strictly read-only.
    pub fn is_read_only(&self) -> bool {
        match &self.backend {
            Backend::Local(blocks) => blocks.is_read_only(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.is_read_only(),
        }
    }

    /// The block/sector size of the underlying storage.
    pub fn block_size(&self) -> u64 {
        match &self.backend {
            Backend::Local(blocks) => u64::from(blocks.device().block_size()),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.block_size(),
        }
    }

    /// Closes the device: every commit is durable already.
    pub fn close(&self) -> Result<(), Error> {
        match &self.backend {
            Backend::Local(blocks) => blocks.close(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.close(),
        }
    }

    /// The block device the database's file is (only available for local `BlockDevice` databases).
    pub fn blocks(&self) -> &BlockDevice {
        match &self.backend {
            Backend::Local(blocks) => blocks,
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(_) => {
                panic!("Database::blocks() is unavailable on daemon-managed block-image databases")
            }
        }
    }

    /// The extent device (only available for local `BlockDevice` databases).
    pub fn device(&self) -> &DeviceHolder {
        self.blocks().device()
    }

    /// The extents it holds, in order (only available for local `BlockDevice` databases).
    pub fn extents(&self) -> Result<Vec<ExtentId>, Error> {
        self.blocks().extents()
    }

    /// The name SQLite first opened the database by, which alone opens it, if it was opened.
    pub fn name(&self) -> Option<String> {
        self.held.lock().unwrap().name.clone()
    }

    /// How many connections have the database open.
    pub fn opens(&self) -> usize {
        self.held.lock().unwrap().opens
    }

    /// Opens the database as `name`: the name it was first opened by, if any, else its name from
    /// now on. [`OneDatabase`] for another.
    pub fn open_database(&self, name: &str) -> Result<(), Error> {
        self.check()?;
        let mut held = self.held.lock().unwrap();
        match &held.name {
            Some(database) if database != name => {
                bail!(OneDatabase { held: database.clone(), refused: name.to_owned() })
            }
            Some(_) => {}
            None => held.name = Some(name.to_owned()),
        }
        held.opens += 1;
        Ok(())
    }

    /// Closes the database, opened once more than closed.
    pub fn close_database(&self) {
        let mut held = self.held.lock().unwrap();
        held.opens = held.opens.checked_sub(1).expect("the database open");
    }

    /// Where the `len` bytes of the database's file at `offset` are in the window, if it maps them
    /// as they read: for SQLite to read in place until it gives them back ([`Database::unfetch`]).
    #[inline]
    pub fn fetch(&self, offset: u64, len: u64) -> Result<Option<*const u8>, Error> {
        match &self.backend {
            Backend::Local(blocks) => blocks.fetch(offset, len),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.fetch(offset, len),
        }
    }

    /// Whether the database's file is mapped into a window, which SQLite's reads in place need
    /// ([`Database::fetch`]).
    pub fn is_mapped(&self) -> bool {
        match &self.backend {
            Backend::Local(blocks) => blocks.is_mapped(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.is_mapped(),
        }
    }

    /// How many times SQLite fetched pages to read in place ([`Database::fetch`]).
    pub fn fetched(&self) -> u64 {
        match &self.backend {
            Backend::Local(blocks) => blocks.fetched(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.fetched(),
        }
    }

    /// Gives back a page fetched ([`Database::fetch`]).
    #[inline]
    pub fn unfetch(&self) {
        match &self.backend {
            Backend::Local(blocks) => blocks.unfetch(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.unfetch(),
        }
    }

    /// Reads up to `len` bytes at `offset` directly into `dst`, avoiding pre-zeroing on
    /// daemon-backed DAX windows.
    ///
    /// # Safety
    /// `dst` must be valid for writes of `len` bytes and not alias this database's mapped window.
    #[inline]
    pub(crate) unsafe fn read_raw(
        &self,
        offset: u64,
        dst: *mut u8,
        len: usize,
    ) -> Result<usize, Error> {
        match &self.backend {
            Backend::Local(blocks) => {
                // SAFETY: `dst` holds `len` writable bytes; zero before forming `&mut [u8]` so
                // uninitialized caller pages never become an uninitialized Rust slice (TASK-444.4).
                let buf = unsafe {
                    std::ptr::write_bytes(dst, 0, len);
                    std::slice::from_raw_parts_mut(dst, len)
                };
                #[cfg(madsim)]
                return crate::simulation::wait(blocks.read_async(offset, buf));
                #[cfg(not(madsim))]
                blocks.read(offset, buf)
            }
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => {
                // SAFETY: forwarded from caller's `read_raw` contract.
                unsafe { daemon.read_raw(offset, dst, len) }
            }
        }
    }

    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        match &self.backend {
            Backend::Local(blocks) => {
                #[cfg(madsim)]
                return crate::simulation::wait(blocks.read_async(offset, buf));
                #[cfg(not(madsim))]
                blocks.read(offset, buf)
            }
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => {
                // SAFETY: `buf` is a live mutable slice disjoint from the daemon DAX window.
                unsafe { daemon.read_raw(offset, buf.as_mut_ptr(), buf.len()) }
            }
        }
    }

    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), Error> {
        if self.is_read_only() {
            bail!(ReadOnly);
        }
        match &self.backend {
            Backend::Local(blocks) => {
                #[cfg(madsim)]
                return crate::simulation::wait(blocks.write_async(offset, data));
                #[cfg(not(madsim))]
                blocks.write(offset, data)
            }
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.write(offset, data),
        }
    }

    pub fn truncate(&self, size: u64) -> Result<(), Error> {
        if self.is_read_only() {
            bail!(ReadOnly);
        }
        match &self.backend {
            Backend::Local(blocks) => {
                #[cfg(madsim)]
                return crate::simulation::wait(blocks.resize_async(size));
                #[cfg(not(madsim))]
                blocks.resize(size)
            }
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.truncate(size),
        }
    }

    #[inline]
    pub fn size(&self) -> Result<u64, Error> {
        match &self.backend {
            Backend::Local(blocks) => blocks.size(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.size(),
        }
    }

    /// Commits what changed in the database's file since its last commit, durably.
    pub fn sync(&self) -> Result<(), Error> {
        if self.is_read_only() {
            bail!(ReadOnly);
        }
        match &self.backend {
            Backend::Local(blocks) => {
                #[cfg(madsim)]
                return crate::simulation::wait(blocks.flush_async());
                #[cfg(not(madsim))]
                blocks.flush()
            }
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.sync(),
        }
    }

    /// Raises a connection's lock of the database, `held`, to `want`: whether it got there.
    #[inline]
    pub fn lock(&self, held: &mut Level, want: Level) -> Result<bool, Error> {
        self.check()?;
        if self.is_read_only() && want > Level::Shared {
            bail!(ReadOnly);
        }
        Ok(self.locks.lock(held, want))
    }

    /// Lowers a connection's lock of the database, `held`, to `want`, committing what it changed
    /// first if it was writing, unless the block device failed: SQLite syncs at a transaction's
    /// end unless told not to (`synchronous=OFF`), and the transaction is committed then.
    #[inline]
    pub fn unlock(&self, held: &mut Level, want: Level) -> Result<(), Error> {
        let committed = match !self.is_read_only() && *held > Level::Shared && self.check().is_ok()
        {
            true => self.sync(),
            false => Ok(()),
        };
        self.locks.unlock(held, want);
        committed
    }

    /// Whether a connection holds a lock of the database past shared.
    #[inline]
    pub fn reserved(&self) -> Result<bool, Error> {
        self.check()?;
        Ok(self.locks.reserved())
    }

    /// Whether file `name`, the database's or in memory, exists.
    pub fn exists(&self, name: &str) -> Result<bool, Error> {
        self.check()?;
        let held = self.held.lock().unwrap();
        Ok(held.memory.contains_key(name) || held.name.as_deref() == Some(name))
    }

    /// Deletes file `name`, in memory: whether it was there. The database's file is the cell's
    /// contents, which no delete takes.
    pub fn delete(&self, name: &str) -> Result<bool, Error> {
        self.check()?;
        let mut held = self.held.lock().unwrap();
        if held.name.as_deref() == Some(name) {
            bail!("deleting {name}, the database's file: a cell's contents are not deleted");
        }
        let Some(file) = held.memory.remove(name) else {
            return Ok(false);
        };
        #[cfg(all(target_os = "linux", not(madsim)))]
        if let Some(tracker) = &held.journal_tracker {
            tracker.dec();
        }
        if let Ok(mutex) = Arc::try_unwrap(file) {
            let mut buf = mutex.into_inner().unwrap_or_else(|e| e.into_inner());
            buf.clear();
            let cap = buf.capacity();
            if cap > 0
                && cap <= MAX_RECYCLED_JOURNAL_CAP
                && held.recycled_journal.as_ref().is_none_or(|cur| cur.capacity() < cap)
            {
                held.recycled_journal = Some(buf);
            }
        }
        Ok(true)
    }

    /// The journal `name`, made empty if it isn't there and `create`.
    pub fn memory_file(&self, name: &str, create: bool) -> Result<MemoryFile, Error> {
        self.check()?;
        let mut held = self.held.lock().unwrap();
        match held.memory.get(name) {
            Some(file) => Ok(file.clone()),
            None if create => {
                let buf = held.recycled_journal.take().unwrap_or_default();
                let file = Arc::new(Mutex::new(buf));
                held.memory.insert(name.to_owned(), file.clone());
                #[cfg(all(target_os = "linux", not(madsim)))]
                if let Some(tracker) = &held.journal_tracker {
                    tracker.inc();
                }
                Ok(file)
            }
            None => bail!(NotFound(name.to_owned())),
        }
    }

    /// Fails unless the block device is usable: what its users see as an error of their own.
    #[inline]
    pub fn check(&self) -> Result<(), Error> {
        match &self.backend {
            Backend::Local(blocks) => blocks.check(),
            #[cfg(all(target_os = "linux", not(madsim)))]
            Backend::Daemon(daemon) => daemon.check(),
        }
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database").field("backend", &self.backend).finish_non_exhaustive()
    }
}
