// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: sqlite_cladefs as a SQLite loadable extension (board 16879), the shared library
//! `libsqlite_cladefs_ext.so`, which any program's SQLite loads (`sqlite3_load_extension`, a Go
//! program's through cgo among them) to register the VFS `cladefs` in it, permanently: its
//! databases are the cells the host's running daemon serves, by ID, opened as a VM process opens
//! them, their pages the daemon's cache's, mapped into the program's memory
//! (`sqlite_cladefs::extension`).
//!
//! The program grants it each cell through C functions no SQL calls (`sqlite_cladefs_grant`,
//! `sqlite_cladefs_revoke`, `include/sqlite_cladefs.h`), and opens the cell's database by the name
//! a grant gives, which no SQL can make up (board 16904):
//!
//! ```text
//! file:NAME?vfs=cladefs
//! ```
//!
//! It speaks the daemon's own wire, which is not frozen: the library goes with the cladefsd it
//! was built with.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "linux")]
use std::ffi::{c_char, c_int, c_void};

/// The entry point SQLite looks for in an extension it is given no entry point's name for.
///
/// # Safety
///
/// As SQLite calls an extension's entry point: `message` where it takes an error's message, `api`
/// its functions.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sqlite3_extension_init(
    _db: *mut c_void,
    message: *mut *mut c_char,
    api: *const c_void,
) -> c_int {
    // SAFETY: as the caller promises.
    unsafe { sqlite_cladefs::extension::init(api, message) }
}

/// The entry point SQLite names after the library's file, `libsqlite_cladefs_ext.so`: `sqlite3_`,
/// the letters of its name after `lib` and before the first `.`, then `_init`; for a program that
/// names it, or links several extensions.
///
/// # Safety
///
/// As [`sqlite3_extension_init`]'s.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sqlite3_sqlitecladefsext_init(
    _db: *mut c_void,
    message: *mut *mut c_char,
    api: *const c_void,
) -> c_int {
    // SAFETY: as the caller promises.
    unsafe { sqlite_cladefs::extension::init(api, message) }
}

/// Grants a SQLite cell of the host's daemon to the VFS, writing the name its database opens by
/// (`include/sqlite_cladefs.h`, `sqlite_cladefs::extension::grant`).
///
/// # Safety
///
/// `socket` and `cell` must be C strings, and `name` hold `len` writable bytes.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sqlite_cladefs_grant(
    socket: *const c_char,
    cell: *const c_char,
    name: *mut c_char,
    len: usize,
) -> c_int {
    // SAFETY: as the caller promises.
    unsafe { sqlite_cladefs::extension::grant(socket, cell, name, len) }
}

/// Grants a SQLite cell of the host's daemon to the VFS for strictly read-only opens at its latest
/// uploaded bucket state, requiring no placement or fencing token (`include/sqlite_cladefs.h`,
/// `sqlite_cladefs::extension::grant_readonly`, board 16957).
///
/// # Safety
///
/// `socket` and `cell` must be C strings, and `name` hold `len` writable bytes.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sqlite_cladefs_grant_readonly(
    socket: *const c_char,
    cell: *const c_char,
    name: *mut c_char,
    len: usize,
) -> c_int {
    // SAFETY: as the caller promises.
    unsafe { sqlite_cladefs::extension::grant_readonly(socket, cell, name, len) }
}

/// Takes back a name [`sqlite_cladefs_grant`] gave (`include/sqlite_cladefs.h`).
///
/// # Safety
///
/// `name` must be a C string.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sqlite_cladefs_revoke(name: *const c_char) -> c_int {
    // SAFETY: as the caller promises.
    unsafe { sqlite_cladefs::extension::revoke(name) }
}
