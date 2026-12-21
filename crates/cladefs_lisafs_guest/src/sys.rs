// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The raw system calls the server makes, typed.
//
// On wasm64 fused guests (`CONFIG_KW_UNIKERNEL`), call the kernel's direct exact-arity
// `kw_sys_<name>` entrypoints directly instead of variadic `libc::syscall()`: this avoids
// `kw_uk_syscall` / `sys_call_table` indirect dispatch and keeps `wasm-ld` from pulling
// `libuk_dynsys.a` (linked lazily after `program_local.o`). On other Linux targets, pass every
// argument widened to `c_long` through `libc::syscall()`.

use libc::{c_char, c_int, c_long, c_uint, c_void};

#[cfg(target_arch = "wasm64")]
mod direct {
    use libc::{c_int, c_long, c_ulong};

    unsafe extern "C" {
        pub(super) fn kw_sys_statx(
            dirfd: c_long,
            path: c_long,
            flags: c_long,
            mask: c_long,
            buf: c_long,
        ) -> c_long;
        pub(super) fn kw_sys_renameat2(
            olddirfd: c_long,
            oldpath: c_long,
            newdirfd: c_long,
            newpath: c_long,
            flags: c_long,
        ) -> c_long;
        pub(super) fn kw_sys_getdents64(fd: c_long, buf: c_long, len: c_long) -> c_long;
        pub(super) fn kw_sys_copy_file_range(
            fd_in: c_long,
            off_in: c_long,
            fd_out: c_long,
            off_out: c_long,
            len: c_long,
            flags: c_long,
        ) -> c_long;
    }

    /// Mirrors musl's `__syscall_ret`: converts `-4095..=-1` kernel errnos into `errno` + `-1`.
    #[inline]
    pub(super) fn syscall_ret(r: c_long) -> c_long {
        if (r as c_ulong) > (-4096isize as c_ulong) {
            // SAFETY: `__errno_location` returns the current thread's errno slot.
            unsafe {
                *libc::__errno_location() = (-r) as c_int;
            }
            -1
        } else {
            r
        }
    }
}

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
    #[cfg(target_arch = "wasm64")]
    {
        // SAFETY: the caller's.
        direct::syscall_ret(unsafe {
            direct::kw_sys_statx(
                c_long::from(dirfd),
                path as c_long,
                c_long::from(flags),
                c_long::from(mask),
                buf as c_long,
            )
        })
    }
    #[cfg(not(target_arch = "wasm64"))]
    {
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
    #[cfg(target_arch = "wasm64")]
    {
        // SAFETY: the caller's.
        direct::syscall_ret(unsafe {
            direct::kw_sys_renameat2(
                c_long::from(olddirfd),
                oldpath as c_long,
                c_long::from(newdirfd),
                newpath as c_long,
                c_long::from(flags),
            )
        })
    }
    #[cfg(not(target_arch = "wasm64"))]
    {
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
}

/// `getdents64(2)`.
///
/// # Safety
///
/// `buf` has room for `len` bytes.
pub(crate) unsafe fn getdents64(fd: c_int, buf: *mut u8, len: usize) -> c_long {
    #[cfg(target_arch = "wasm64")]
    {
        // SAFETY: the caller's.
        direct::syscall_ret(unsafe {
            direct::kw_sys_getdents64(c_long::from(fd), buf as c_long, len as c_long)
        })
    }
    #[cfg(not(target_arch = "wasm64"))]
    {
        // SAFETY: the caller's.
        unsafe {
            libc::syscall(libc::SYS_getdents64, c_long::from(fd), buf as c_long, len as c_long)
        }
    }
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
    #[cfg(target_arch = "wasm64")]
    {
        // SAFETY: the caller's.
        direct::syscall_ret(unsafe {
            direct::kw_sys_copy_file_range(
                c_long::from(fd_in),
                off_in as c_long,
                c_long::from(fd_out),
                off_out as c_long,
                len as c_long,
                c_long::from(flags),
            )
        })
    }
    #[cfg(not(target_arch = "wasm64"))]
    {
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
}
