// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The raw system calls the server makes, typed. `syscall()` is variadic and reads each argument
// as a `long`: where an `int` is narrower than a `long` and variadic arguments are in memory at
// their own sizes (wasm64, the fused guest's target), an argument passed as an `int` puts every
// later one out of place. So each wrapper here passes all its arguments as `long`s, which is
// right on every target.

use libc::{c_char, c_int, c_long, c_uint, c_void};

/// `statx(2)`.
///
/// # Safety
///
/// `path` is NUL-terminated and `buf` holds a `struct statx` (256 bytes).
pub(crate) unsafe fn statx(
    dirfd: c_int,
    path: *const c_char,
    flags: c_int,
    mask: c_uint,
    buf: *mut c_void,
) -> c_long {
    // SAFETY: the caller's.
    unsafe {
        libc::syscall(
            libc::SYS_statx,
            c_long::from(dirfd),
            path as c_long,
            c_long::from(flags),
            c_long::from(mask),
            buf as c_long,
        )
    }
}

/// `renameat2(2)`.
///
/// # Safety
///
/// Both names are NUL-terminated.
pub(crate) unsafe fn renameat2(
    olddirfd: c_int,
    oldpath: *const c_char,
    newdirfd: c_int,
    newpath: *const c_char,
    flags: c_uint,
) -> c_long {
    // SAFETY: the caller's.
    unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            c_long::from(olddirfd),
            oldpath as c_long,
            c_long::from(newdirfd),
            newpath as c_long,
            c_long::from(flags),
        )
    }
}

/// `getdents64(2)`.
///
/// # Safety
///
/// `buf` has room for `len` bytes.
pub(crate) unsafe fn getdents64(fd: c_int, buf: *mut u8, len: usize) -> c_long {
    // SAFETY: the caller's.
    unsafe { libc::syscall(libc::SYS_getdents64, c_long::from(fd), buf as c_long, len as c_long) }
}

/// `copy_file_range(2)`.
///
/// # Safety
///
/// Both offsets point to `loff_t`s (or are null).
pub(crate) unsafe fn copy_file_range(
    fd_in: c_int,
    off_in: *mut i64,
    fd_out: c_int,
    off_out: *mut i64,
    len: usize,
    flags: c_uint,
) -> c_long {
    // SAFETY: the caller's.
    unsafe {
        libc::syscall(
            libc::SYS_copy_file_range,
            c_long::from(fd_in),
            off_in as c_long,
            c_long::from(fd_out),
            off_out as c_long,
            len as c_long,
            c_long::from(flags),
        )
    }
}
