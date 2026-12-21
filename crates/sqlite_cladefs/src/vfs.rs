// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A SQLite cell's database as a SQLite VFS: its file is the cell's block device, by the name
//! SQLite first opens it by, and its journals and temporary files are memory (see `database`).
//!
//! **Databases.** A VFS serves the databases its [`Databases`] finds: one database alone
//! ([`register`]), whatever name SQLite opens it by, a second (`ATTACH`) refused, as a cell holds
//! one; or the cells of the host's daemon, each by a name granted for it (`daemon::Cells`, a
//! loadable extension's, board 16879). A database's journals are found by their names, which are
//! its name's.
//!
//! **SQLite.** The VFS calls SQLite through a [`Sqlite`], the functions of the SQLite it is
//! registered in: the copy this crate links, rusqlite's ([`Sqlite::linked`]), or, in a loadable
//! extension, the copy that loaded it (`extension`), so that a VFS registers where its caller's
//! connections look for it.
//!
//! With `PRAGMA mmap_size`, SQLite reads pages in place, in the block device's window, if it has
//! one, with nothing copied (`xFetch`); otherwise, or for pages changed since the last commit, it
//! reads them as it would without.
//!
//! A transaction is committed as SQLite syncs the database's file at its end (`xSync` or
//! `SQLITE_FCNTL_SYNC`), completes commit phase two (`SQLITE_FCNTL_COMMIT_PHASETWO`, which still
//! fires under `locking_mode=EXCLUSIVE` with `synchronous=OFF`, board 8400), or lowers a write
//! lock (`xUnlock`). WAL mode is refused: its log would be memory, which
//! a crash loses, and SQLite then keeps to the rollback journal; nor does the VFS give SQLite the
//! shared memory WAL mode needs otherwise. Randomness, sleeping and the time are the default VFS's.

use crate::database::{Database, MemoryFile, NotFound, OneDatabase, ReadOnly};
use crate::locks::Level;
use anyhow::{Context as _, Error, bail, ensure};
use block_device::Failed;
use rusqlite::ffi;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, Weak};

/// The longest name SQLite opens a file of the VFS by.
const MAX_PATHNAME: c_int = 512;

/// `sqlite3_vfs_find`.
pub(crate) type VfsFind = unsafe extern "C" fn(*const c_char) -> *mut ffi::sqlite3_vfs;
/// `sqlite3_vfs_register`.
pub(crate) type VfsRegister = unsafe extern "C" fn(*mut ffi::sqlite3_vfs, c_int) -> c_int;
/// `sqlite3_vfs_unregister`.
pub(crate) type VfsUnregister = unsafe extern "C" fn(*mut ffi::sqlite3_vfs) -> c_int;

/// The functions of SQLite's a VFS calls, of the SQLite it is registered in (see the module docs).
#[derive(Clone, Copy)]
pub struct Sqlite {
    pub(crate) vfs_find: VfsFind,
    pub(crate) vfs_register: VfsRegister,
    pub(crate) vfs_unregister: VfsUnregister,
}

impl Sqlite {
    /// The SQLite this crate links, rusqlite's, initialized.
    pub fn linked() -> Result<Self, Error> {
        // SAFETY: what SQLite asks before registering.
        let initialized = unsafe { ffi::sqlite3_initialize() };
        if initialized != ffi::SQLITE_OK {
            bail!("initializing SQLite: {initialized}");
        }
        Ok(Self {
            vfs_find: ffi::sqlite3_vfs_find,
            vfs_register: ffi::sqlite3_vfs_register,
            vfs_unregister: ffi::sqlite3_vfs_unregister,
        })
    }

    /// Whether a VFS named `name` is registered.
    pub fn has_vfs(&self, name: &CStr) -> bool {
        // SAFETY: a lookup of a C string's name.
        unsafe { !(self.vfs_find)(name.as_ptr()).is_null() }
    }
}

/// Where a VFS finds the databases SQLite opens on it, and lets them go.
pub trait Databases: Send + Sync + 'static {
    /// The database SQLite opens as the main database `name`, opened once more for it
    /// ([`Database::open_database`]), until it is given back to [`Databases::close`].
    fn open(&self, name: &str) -> Result<Arc<Database>, Error>;

    /// Closes `database` once, which [`Databases::open`] opened, for a connection that closed it.
    fn close(&self, database: Arc<Database>) -> Result<(), Error>;

    /// The database open whose file, or journal, is `name`, if any.
    fn find(&self, name: &str) -> Option<Arc<Database>>;

    /// Lock-free negative hint: returns `true` only when `name` is guaranteed to be a non-existent
    /// auxiliary file (such as a rollback journal), letting `xAccess` return `false` immediately.
    fn fast_journal_absent(&self, _name: &str) -> bool {
        false
    }
}

/// One database, which a [`Registration`] holds: every main database SQLite opens on its VFS is
/// it, by the name SQLite first opens it by, until the registration lets it go.
struct One(Weak<Database>);

impl Databases for One {
    fn open(&self, name: &str) -> Result<Arc<Database>, Error> {
        let database = self.0.upgrade().context("the VFS's database is gone")?;
        database.open_database(name)?;
        Ok(database)
    }

    fn close(&self, database: Arc<Database>) -> Result<(), Error> {
        database.close_database();
        Ok(())
    }

    fn find(&self, _name: &str) -> Option<Arc<Database>> {
        self.0.upgrade()
    }
}

/// What the VFS's functions find in it.
struct App {
    /// The databases it serves.
    databases: &'static dyn Databases,
    /// The default VFS, which randomness, sleeping and the time are of.
    default: *mut ffi::sqlite3_vfs,
}

/// A database registered as a SQLite VFS, until dropped, which only a database no connection has
/// open may be.
///
/// What SQLite is given of it, the VFS's struct, its name and its app, a few hundred bytes, it
/// keeps as long as the process: a connection SQLite opened on the VFS with none of its files open,
/// an in-memory database's, keeps calling the VFS once unregistered, as its clock (TASK-444.14).
/// Its database it holds only while the registration does, or a connection having it open: a
/// connection's opens of files once the database went are refused.
pub struct Registration {
    vfs: NonNull<ffi::sqlite3_vfs>,
    sqlite: Sqlite,
    database: Arc<Database>,
}

// SAFETY: `vfs` points to a struct of the process's life that nothing changes once registered,
// SQLite's lock aside, which `sqlite3_vfs_unregister` takes: any thread may unregister it.
unsafe impl Send for Registration {}
// SAFETY: a shared registration gives nothing of `vfs` to any thread.
unsafe impl Sync for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        let opens = self.database.opens();
        assert_eq!(opens, 0, "unregistering a database connections have open");
        // SAFETY: registered by `register`, and of the process's life; a connection still
        // holding it keeps calling it, which it then still serves.
        unsafe { (self.sqlite.vfs_unregister)(self.vfs.as_ptr()) };
    }
}

/// Registers `database` as the VFS `name` of the SQLite this crate links, which no other VFS is,
/// not as the default: a connection opens databases on it as
/// `rusqlite::Connection::open_with_flags_and_vfs` does.
pub fn register(name: &str, database: Arc<Database>) -> Result<Registration, Error> {
    let sqlite = Sqlite::linked()?;
    let one: &'static One = Box::leak(Box::new(One(Arc::downgrade(&database))));
    let vfs = install(&CString::new(name)?, sqlite, one)?;
    Ok(Registration { vfs, sqlite, database })
}

/// Registers the VFS `name` of `sqlite`, which no other VFS is, not as the default, serving the
/// databases `databases` finds, for the process's life, as a loadable extension's is (board
/// 16879).
pub fn register_permanently(
    name: &CStr,
    sqlite: Sqlite,
    databases: &'static dyn Databases,
) -> Result<(), Error> {
    install(name, sqlite, databases).map(drop)
}

/// Registers the VFS `name` of `sqlite`, serving `databases`: its struct, which SQLite keeps.
fn install(
    name: &CStr,
    sqlite: Sqlite,
    databases: &'static dyn Databases,
) -> Result<NonNull<ffi::sqlite3_vfs>, Error> {
    // SAFETY: a lookup of the default VFS.
    let default = unsafe { (sqlite.vfs_find)(std::ptr::null()) };
    ensure!(!default.is_null(), "SQLite has no default VFS, whose clock and randomness are ours");
    if sqlite.has_vfs(name) {
        bail!("a SQLite VFS named {name:?} is registered already");
    }
    // The process's, as a connection may keep calling the VFS after it is unregistered.
    let app: &'static App = Box::leak(Box::new(App { databases, default }));
    let name: &'static CStr = Box::leak(name.to_owned().into_boxed_c_str());
    let vfs = Box::leak(Box::new(ffi::sqlite3_vfs {
        iVersion: 2,
        szOsFile: size_of::<Handle>() as c_int,
        mxPathname: MAX_PATHNAME,
        pNext: std::ptr::null_mut(),
        zName: name.as_ptr(),
        pAppData: app as *const App as *mut c_void,
        xOpen: Some(x_open),
        xDelete: Some(x_delete),
        xAccess: Some(x_access),
        xFullPathname: Some(x_full_pathname),
        xDlOpen: None,
        xDlError: None,
        xDlSym: None,
        xDlClose: None,
        xRandomness: Some(x_randomness),
        xSleep: Some(x_sleep),
        xCurrentTime: Some(x_current_time),
        xGetLastError: Some(x_get_last_error),
        xCurrentTimeInt64: Some(x_current_time_int64),
        xSetSystemCall: None,
        xGetSystemCall: None,
        xNextSystemCall: None,
    }));
    // SAFETY: `vfs`, its name and its app are the process's, unchanged once registered.
    let registered = unsafe { (sqlite.vfs_register)(vfs, 0) };
    if registered != ffi::SQLITE_OK {
        bail!("registering the SQLite VFS {name:?}: {registered}");
    }
    Ok(NonNull::from(vfs))
}

/// What a connection has open.
enum Open {
    /// A main database, and where it was found, which it goes back to as it closes.
    Database {
        database: Arc<Database>,
        lock: Level,
        databases: &'static dyn Databases,
    },
    Memory(MemoryFile),
}

/// A file SQLite opened on the VFS: its `sqlite3_file`, then what it is.
#[repr(C)]
struct Handle {
    base: ffi::sqlite3_file,
    open: Open,
}

// The process shares this immutable table of callbacks. Each open file holds its own state.
static METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    // 3, for memory-mapped reads (`xFetch`); without shared memory, which WAL mode would need.
    iVersion: 3,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_unlock),
    xCheckReservedLock: Some(x_check_reserved_lock),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: Some(x_fetch),
    xUnfetch: Some(x_unfetch),
};

/// The VFS's app.
///
/// # Safety
///
/// `vfs` must be one [`register`] made.
unsafe fn app<'a>(vfs: *mut ffi::sqlite3_vfs) -> &'a App {
    // SAFETY: register set pAppData to an App of the process's life, which nothing changes.
    unsafe { &*((*vfs).pAppData as *const App) }
}

/// What `file` has open.
///
/// # Safety
///
/// `file` must be one `x_open` opened, not closed.
unsafe fn open<'a>(file: *mut ffi::sqlite3_file) -> &'a mut Open {
    // SAFETY: x_open made `file` a Handle; SQLite calls one file's methods one at a time, from the
    // connection holding it (its mutex, in serialized mode), so the reference is the only one.
    unsafe { &mut (*(file as *mut Handle)).open }
}

/// `name`, a C string SQLite passes (borrows without allocating for UTF-8 names).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string living for `'a`, or null.
unsafe fn name_of<'a>(name: *const c_char) -> Option<std::borrow::Cow<'a, str>> {
    match name.is_null() {
        true => None,
        // SAFETY: a C string, as the caller's contract says, not null.
        false => Some(unsafe { CStr::from_ptr(name) }.to_string_lossy()),
    }
}

/// The SQLite result of `result`: `code` if it failed, logged.
fn code_of(result: Result<(), Error>, code: c_int) -> c_int {
    match result {
        Ok(()) => ffi::SQLITE_OK,
        Err(error) => {
            log::error!("sqlite_cladefs: {error:#}");
            match () {
                () if error.is::<ReadOnly>() => ffi::SQLITE_READONLY,
                () if error.is::<NotFound>() || error.is::<OneDatabase>() => ffi::SQLITE_CANTOPEN,
                () if error.is::<Failed>() => ffi::SQLITE_IOERR,
                () => code,
            }
        }
    }
}

unsafe extern "C" fn x_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    // SAFETY: as SQLite calls it.
    let (app, name) = unsafe { (app(vfs), name_of(name)) };
    // SAFETY: `file`, room of szOsFile bytes SQLite gives x_open: no methods until it opens.
    unsafe { (*file).pMethods = std::ptr::null() };
    let opened = match name {
        _ if flags & ffi::SQLITE_OPEN_WAL != 0 => {
            log::warn!("sqlite_cladefs: WAL mode is refused: its log would be lost in a crash");
            return ffi::SQLITE_CANTOPEN;
        }
        Some(name) if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 => {
            let databases = app.databases;
            (databases.open(&name)).map(|database| Open::Database {
                database,
                lock: Level::None,
                databases,
            })
        }
        Some(name) if flags & ffi::SQLITE_OPEN_DELETEONCLOSE == 0 => {
            let create = flags & ffi::SQLITE_OPEN_CREATE != 0;
            let Some(database) = app.databases.find(&name) else {
                log::error!("sqlite_cladefs: {name}: no database it is a journal of is open");
                return ffi::SQLITE_CANTOPEN;
            };
            database.memory_file(&name, create).map(Open::Memory)
        }
        _ => Ok(Open::Memory(Arc::new(Mutex::new(Vec::new())))),
    };
    match opened {
        Ok(opened) => {
            let read_only =
                matches!(&opened, Open::Database { database, .. } if database.is_read_only());
            // SAFETY: SQLite gives `szOsFile` bytes, a handle's.
            unsafe {
                std::ptr::write(
                    file as *mut Handle,
                    Handle { base: ffi::sqlite3_file { pMethods: &METHODS }, open: opened },
                );
                if !out_flags.is_null() {
                    *out_flags = if read_only {
                        (flags & !(ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE))
                            | ffi::SQLITE_OPEN_READONLY
                    } else {
                        flags
                    };
                }
            }
            ffi::SQLITE_OK
        }
        Err(error) => code_of(Err(error), ffi::SQLITE_CANTOPEN),
    }
}

unsafe extern "C" fn x_delete(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    _sync_dir: c_int,
) -> c_int {
    // SAFETY: as SQLite calls it.
    let (app, name) = unsafe { (app(vfs), name_of(name)) };
    let name = name.as_deref().unwrap_or("");
    let Some(database) = app.databases.find(name) else { return ffi::SQLITE_IOERR_DELETE_NOENT };
    match database.delete(name) {
        Ok(true) => ffi::SQLITE_OK,
        Ok(false) => ffi::SQLITE_IOERR_DELETE_NOENT,
        Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_DELETE),
    }
}

unsafe extern "C" fn x_access(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    // SAFETY: as SQLite calls it.
    let (app, name) = unsafe { (app(vfs), name_of(name)) };
    let name = name.as_deref().unwrap_or("");
    if app.databases.fast_journal_absent(name) {
        // SAFETY: as SQLite calls it: `out` is its int.
        unsafe { *out = 0 };
        return ffi::SQLITE_OK;
    }
    // A file of no database open is not there: no database keeps any file but its own, and its
    // journals, in memory, while open.
    let exists = app.databases.find(name).map_or(Ok(false), |database| {
        if flags == ffi::SQLITE_ACCESS_READWRITE && database.is_read_only() {
            return Ok(false);
        }
        database.exists(name)
    });
    match exists {
        Ok(exists) => {
            // SAFETY: as SQLite calls it: `out` is its int.
            unsafe { *out = exists as c_int };
            ffi::SQLITE_OK
        }
        Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_ACCESS),
    }
}

unsafe extern "C" fn x_full_pathname(
    _vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    // SAFETY: as SQLite calls it: `out` holds `size` bytes.
    let name = unsafe { CStr::from_ptr(name) }.to_bytes_with_nul();
    if name.len() > size as usize {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: `name.len()` bytes, no more than `out`'s `size`; SQLite's buffer and the name don't
    // overlap.
    unsafe { std::ptr::copy_nonoverlapping(name.as_ptr() as *const c_char, out, name.len()) };
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_randomness(
    vfs: *mut ffi::sqlite3_vfs,
    len: c_int,
    out: *mut c_char,
) -> c_int {
    // SAFETY: the default VFS's, as SQLite calls it.
    unsafe {
        let default = app(vfs).default;
        (*default).xRandomness.unwrap()(default, len, out)
    }
}

unsafe extern "C" fn x_sleep(vfs: *mut ffi::sqlite3_vfs, micros: c_int) -> c_int {
    // SAFETY: the default VFS's, as SQLite calls it.
    unsafe {
        let default = app(vfs).default;
        (*default).xSleep.unwrap()(default, micros)
    }
}

unsafe extern "C" fn x_current_time(vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    // SAFETY: the default VFS's, as SQLite calls it.
    unsafe {
        let default = app(vfs).default;
        (*default).xCurrentTime.unwrap()(default, out)
    }
}

unsafe extern "C" fn x_current_time_int64(
    vfs: *mut ffi::sqlite3_vfs,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: the default VFS's, as SQLite calls it.
    unsafe {
        let default = app(vfs).default;
        (*default).xCurrentTimeInt64.unwrap()(default, out)
    }
}

unsafe extern "C" fn x_get_last_error(
    vfs: *mut ffi::sqlite3_vfs,
    len: c_int,
    out: *mut c_char,
) -> c_int {
    // SAFETY: the default VFS's, as SQLite calls it.
    unsafe {
        let default = app(vfs).default;
        (*default).xGetLastError.unwrap()(default, len, out)
    }
}

unsafe extern "C" fn x_close(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: SQLite closes what it opened once; its memory is SQLite's after.
    let handle = unsafe { std::ptr::read(file as *mut Handle) };
    if let Open::Database { database, lock, databases } = handle.open {
        let mut lock = lock;
        let unlocked = code_of(database.unlock(&mut lock, Level::None), ffi::SQLITE_IOERR_CLOSE);
        // Closed whatever unlocking said, which goes first: the file is closed either way.
        let closed = code_of(databases.close(database), ffi::SQLITE_IOERR_CLOSE);
        return if unlocked != ffi::SQLITE_OK { unlocked } else { closed };
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_read(
    file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    len: c_int,
    offset: ffi::sqlite3_int64,
) -> c_int {
    let len = len as usize;
    let dst = buf as *mut u8;
    // SAFETY: as SQLite calls it: `file` is one `x_open` opened, and `dst` holds `len` writable
    // bytes owned by SQLite disjoint from our DAX window and memory files.
    let read = match unsafe { open(file) } {
        Open::Database { database, .. } => {
            // SAFETY: SQLite passes `dst` valid for `len` writable bytes disjoint from our window.
            unsafe { database.read_raw(offset as u64, dst, len) }
        }
        Open::Memory(data) => {
            let data = data.lock().unwrap();
            let start = (offset as usize).min(data.len());
            let read = (data.len() - start).min(len);
            // SAFETY: `dst` holds `len >= read` writable bytes disjoint from `data`.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().add(start), dst, read) };
            Ok(read)
        }
    };
    match read {
        Ok(read) if read == len => ffi::SQLITE_OK,
        Ok(read) => {
            // SAFETY: `dst` holds `len` writable bytes; SQLite requires short reads to zero-fill
            // the unread tail `[read..len]`.
            unsafe { std::ptr::write_bytes(dst.add(read), 0, len - read) };
            ffi::SQLITE_IOERR_SHORT_READ
        }
        Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_READ),
    }
}

unsafe extern "C" fn x_write(
    file: *mut ffi::sqlite3_file,
    data: *const c_void,
    len: c_int,
    offset: ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: as SQLite calls it: `data` holds `len` bytes.
    let data = unsafe { std::slice::from_raw_parts(data as *const u8, len as usize) };
    // SAFETY: as SQLite calls it: a file x_open opened.
    let written = match unsafe { open(file) } {
        Open::Database { database, .. } => database.write(offset as u64, data),
        Open::Memory(file) => {
            let mut file = file.lock().unwrap();
            let off = offset as usize;
            let end = off + data.len();
            if off == file.len() {
                file.extend_from_slice(data);
            } else {
                if file.len() < end {
                    file.resize(end, 0);
                }
                file[off..end].copy_from_slice(data);
            }
            Ok(())
        }
    };
    code_of(written, ffi::SQLITE_IOERR_WRITE)
}

unsafe extern "C" fn x_truncate(file: *mut ffi::sqlite3_file, size: ffi::sqlite3_int64) -> c_int {
    // SAFETY: as SQLite calls it.
    let truncated = match unsafe { open(file) } {
        Open::Database { database, .. } => database.truncate(size as u64),
        Open::Memory(file) => {
            file.lock().unwrap().truncate(size as usize);
            Ok(())
        }
    };
    code_of(truncated, ffi::SQLITE_IOERR_TRUNCATE)
}

unsafe extern "C" fn x_sync(file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    // SAFETY: as SQLite calls it.
    match unsafe { open(file) } {
        Open::Database { database, .. } => code_of(database.sync(), ffi::SQLITE_IOERR_FSYNC),
        Open::Memory(_) => ffi::SQLITE_OK,
    }
}

unsafe extern "C" fn x_file_size(
    file: *mut ffi::sqlite3_file,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    // SAFETY: as SQLite calls it.
    let size = match unsafe { open(file) } {
        Open::Database { database, .. } => database.size(),
        Open::Memory(file) => Ok(file.lock().unwrap().len() as u64),
    };
    match size {
        Ok(size) => {
            // SAFETY: as SQLite calls it: `out` is its integer.
            unsafe { *out = size as ffi::sqlite3_int64 };
            ffi::SQLITE_OK
        }
        Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_FSTAT),
    }
}

unsafe extern "C" fn x_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    let want = Level::from_sqlite(level).expect("a lock level");
    // SAFETY: as SQLite calls it.
    match unsafe { open(file) } {
        Open::Database { database, lock, .. } => match database.lock(lock, want) {
            Ok(true) => ffi::SQLITE_OK,
            Ok(false) => ffi::SQLITE_BUSY,
            Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_LOCK),
        },
        Open::Memory(_) => ffi::SQLITE_OK,
    }
}

unsafe extern "C" fn x_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    let want = Level::from_sqlite(level).expect("a lock level");
    // SAFETY: as SQLite calls it.
    match unsafe { open(file) } {
        Open::Database { database, lock, .. } => {
            code_of(database.unlock(lock, want), ffi::SQLITE_IOERR_UNLOCK)
        }
        Open::Memory(_) => ffi::SQLITE_OK,
    }
}

unsafe extern "C" fn x_check_reserved_lock(file: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: as SQLite calls it.
    let reserved = match unsafe { open(file) } {
        Open::Database { database, .. } => database.reserved(),
        Open::Memory(_) => Ok(false),
    };
    match reserved {
        Ok(reserved) => {
            // SAFETY: as SQLite calls it: `out` is its int.
            unsafe { *out = reserved as c_int };
            ffi::SQLITE_OK
        }
        Err(error) => code_of(Err(error), ffi::SQLITE_IOERR_CHECKRESERVEDLOCK),
    }
}

unsafe extern "C" fn x_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    _arg: *mut c_void,
) -> c_int {
    // Flush on SQLITE_FCNTL_SYNC and SQLITE_FCNTL_COMMIT_PHASETWO so transactions committed under
    // locking_mode=EXCLUSIVE with synchronous=OFF (where SQLite omits both xSync and xUnlock) are
    // still flushed to the extent device before COMMIT returns (board 8400).
    match op {
        ffi::SQLITE_FCNTL_SYNC | ffi::SQLITE_FCNTL_COMMIT_PHASETWO => {
            // SAFETY: as SQLite calls it: a file x_open opened.
            match unsafe { open(file) } {
                Open::Database { database, .. } => {
                    code_of(database.sync(), ffi::SQLITE_IOERR_FSYNC)
                }
                Open::Memory(_) => ffi::SQLITE_NOTFOUND,
            }
        }
        _ => ffi::SQLITE_NOTFOUND,
    }
}

unsafe extern "C" fn x_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: as SQLite calls it.
    match unsafe { open(file) } {
        Open::Database { database, .. } => database.block_size() as c_int,
        Open::Memory(_) => 512,
    }
}

unsafe extern "C" fn x_device_characteristics(_file: *mut ffi::sqlite3_file) -> c_int {
    // A write damages nothing around it, and none is durable before the next, nor reordered:
    // nothing is durable until the commit.
    ffi::SQLITE_IOCAP_POWERSAFE_OVERWRITE
        | ffi::SQLITE_IOCAP_SAFE_APPEND
        | ffi::SQLITE_IOCAP_SEQUENTIAL
}

unsafe extern "C" fn x_fetch(
    file: *mut ffi::sqlite3_file,
    offset: ffi::sqlite3_int64,
    len: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: as SQLite calls it.
    let fetched = match unsafe { open(file) } {
        Open::Database { database, .. } => database.fetch(offset as u64, len as u64),
        Open::Memory(_) => Ok(None),
    };
    match fetched {
        Ok(fetched) => {
            // Read-only, as SQLite reads what it fetches, and copies what it changes.
            let at = fetched.map_or(std::ptr::null_mut(), |at| at as *mut c_void);
            // SAFETY: as SQLite calls it: `out` is its pointer.
            unsafe { *out = at };
            ffi::SQLITE_OK
        }
        Err(error) => {
            // SAFETY: as SQLite calls it: `out` is its pointer.
            unsafe { *out = std::ptr::null_mut() };
            code_of(Err(error), ffi::SQLITE_IOERR_MMAP)
        }
    }
}

unsafe extern "C" fn x_unfetch(
    file: *mut ffi::sqlite3_file,
    _offset: ffi::sqlite3_int64,
    page: *mut c_void,
) -> c_int {
    // SAFETY: as SQLite calls it. A page of none is SQLite asking for its mapping to go, which the
    // window keeps in step with the file whatever it holds.
    if let (Open::Database { database, .. }, false) = (unsafe { open(file) }, page.is_null()) {
        database.unfetch();
    }
    ffi::SQLITE_OK
}
