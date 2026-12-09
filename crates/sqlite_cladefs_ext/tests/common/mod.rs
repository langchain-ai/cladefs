// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What the extension's tests share: its library, loaded into this test's SQLite, rusqlite's, as a
//! program loads it into its own; a daemon's control API; databases opened on the VFS by URI.

#![allow(dead_code)]

use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest};
use rusqlite::{Connection, OpenFlags};
use std::ffi::{CStr, CString, c_char, c_int};
use std::path::{Path, PathBuf};

/// The extension's shared library: where Bazel's build says (`SQLITE_CLADEFS_EXT`), or, in Cargo's,
/// where Cargo built the package's library for its tests: beside this test in `deps/`, Cargo's
/// layout of old, or, in its build directory's layout, in another of the package's units
/// (`build/sqlite_cladefs_ext/<hash>/`, this test's own among them, CI's runs of 2026-12-08), or
/// uplifted above them; the newest, should several builds have left one.
pub fn library() -> PathBuf {
    const FILE: &str = "libsqlite_cladefs_ext.so";
    if let Some(path) = std::env::var_os("SQLITE_CLADEFS_EXT") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().unwrap();
    let here = exe.parent().unwrap();
    let mut found: Vec<PathBuf> = here.ancestors().take(5).map(|dir| dir.join(FILE)).collect();
    if let Some(units) = here.parent().and_then(Path::parent)
        && let Ok(entries) = std::fs::read_dir(units)
    {
        for unit in entries.map(|entry| entry.unwrap().path()) {
            found.extend(["out", "deps"].map(|dir| unit.join(dir).join(FILE)));
        }
    }
    let newest = found
        .iter()
        .filter_map(|path| Some((std::fs::metadata(path).ok()?.modified().ok()?, path)))
        .max()
        .map(|(_, path)| path.clone());
    newest.unwrap_or_else(|| {
        panic!("no {FILE} in {found:?}, as Cargo builds it, and SQLITE_CLADEFS_EXT names none")
    })
}

/// Loads the extension into this test's SQLite, by `entry`, or by its default entry point.
pub fn load(entry: Option<&str>) {
    let loader = Connection::open_in_memory().unwrap();
    // SAFETY: the extension's library, built with this test.
    unsafe {
        loader.load_extension_enable().unwrap();
        loader.load_extension(library(), entry).unwrap();
    }
}

/// A new cell of the default tenant's of `kind`, as a program makes one (CreateCell); or, given
/// `cell`, the cell kept in the daemon's bucket, taken (CreateCell's `cell`).
pub fn make_cell(
    control: &cladefs::testing::Control,
    kind: CellKind,
    cell: Option<cladefs::CellId>,
) -> cladefs::CellId {
    let request = CreateCellRequest {
        capacity: 1 << 30,
        kind: kind as i32,
        tenant: cell.map_or(0, |cell| cell.tenant),
        cell: cell.map_or(0, |cell| cell.id),
        ..Default::default()
    };
    let made = control.call(async |client| client.create_cell(request).await).unwrap();
    cladefs::CellId { tenant: made.tenant, id: made.cell }
}

/// A new SQLite cell, or the one kept in the bucket taken, as [`make_cell`] makes it.
pub fn sqlite_cell(
    control: &cladefs::testing::Control,
    cell: Option<cladefs::CellId>,
) -> cladefs::CellId {
    make_cell(control, CellKind::Sqlite, cell)
}

/// The library's function `symbol`, as a program finds it once SQLite loaded the library.
fn function(symbol: &CStr) -> *mut std::ffi::c_void {
    let path = CString::new(library().into_os_string().into_encoded_bytes()).unwrap();
    // SAFETY: the library SQLite loaded already (`RTLD_NOLOAD`), which stays loaded for good.
    let library = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    assert!(!library.is_null(), "the extension's library is not loaded: load it first");
    // SAFETY: a lookup of a C string in a library loaded.
    let found = unsafe { libc::dlsym(library, symbol.as_ptr()) };
    assert!(!found.is_null(), "the library has no {symbol:?}");
    found
}

/// Calls `symbol` (either `sqlite_cladefs_grant` or `sqlite_cladefs_grant_readonly`) and returns
/// the granted capability name, or its errno.
fn grant_by(symbol: &CStr, socket: &Path, cell: &str) -> Result<String, i32> {
    type Grant = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_char, usize) -> c_int;
    // SAFETY: `sqlite_cladefs_grant` / `sqlite_cladefs_grant_readonly` match this C signature
    // (include/sqlite_cladefs.h).
    let grant = unsafe { std::mem::transmute::<*mut std::ffi::c_void, Grant>(function(symbol)) };
    let socket = CString::new(socket.as_os_str().as_encoded_bytes()).unwrap();
    let cell = CString::new(cell).unwrap();
    let mut name = [0 as c_char; 27];
    // SAFETY: C strings, and room of `name.len()` bytes.
    match unsafe { grant(socket.as_ptr(), cell.as_ptr(), name.as_mut_ptr(), name.len()) } {
        0 => {
            // SAFETY: a C string `grant` wrote.
            Ok(unsafe { CStr::from_ptr(name.as_ptr()) }.to_str().unwrap().to_owned())
        }
        errno => Err(errno),
    }
}

/// The name `sqlite_cladefs_grant` gives SQLite cell `cell` of the daemon at `socket`, or its errno.
pub fn grant(socket: &Path, cell: &str) -> Result<String, i32> {
    grant_by(c"sqlite_cladefs_grant", socket, cell)
}

/// The read-only capability name `sqlite_cladefs_grant_readonly` gives SQLite cell `cell` of the
/// daemon at `socket`, or its errno (board 16957).
pub fn grant_readonly(socket: &Path, cell: &str) -> Result<String, i32> {
    grant_by(c"sqlite_cladefs_grant_readonly", socket, cell)
}

/// Takes back `name` (`sqlite_cladefs_revoke`): 0, or its errno.
pub fn revoke(name: &str) -> i32 {
    type Revoke = unsafe extern "C" fn(*const c_char) -> c_int;
    // SAFETY: the library's `sqlite_cladefs_revoke`, of this type (include/sqlite_cladefs.h).
    let revoke = unsafe {
        std::mem::transmute::<*mut std::ffi::c_void, Revoke>(function(c"sqlite_cladefs_revoke"))
    };
    let name = CString::new(name).unwrap();
    // SAFETY: a C string.
    unsafe { revoke(name.as_ptr()) }
}

/// The database `name` on the VFS `cladefs` (`file:NAME?vfs=cladefs`), reading in place.
pub fn open(name: &str) -> rusqlite::Result<Connection> {
    open_uri(&format!("file:{name}?vfs=cladefs"))
}

/// The database `name` on the VFS `cladefs` opened read-only (`file:NAME?vfs=cladefs&mode=ro`).
pub fn open_ro(name: &str) -> rusqlite::Result<Connection> {
    let uri = format!("file:{name}?vfs=cladefs&mode=ro");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(&uri, flags)?;
    connection.execute_batch("PRAGMA mmap_size = 1073741824")?;
    Ok(connection)
}

/// The database at `uri`, reading in place.
pub fn open_uri(uri: &str) -> rusqlite::Result<Connection> {
    let connection = Connection::open_with_flags(uri, OpenFlags::default())?;
    connection.execute_batch("PRAGMA mmap_size = 1073741824")?;
    Ok(connection)
}

/// How many rows the log holds.
pub fn rows(connection: &Connection) -> rusqlite::Result<i64> {
    connection.query_row("SELECT count(*) FROM log", [], |row| row.get(0))
}
