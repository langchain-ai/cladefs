// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux wire constants and Linux-to-host POSIX errno translation.
//!
//! `lisafsd`, the fused guest's LISAFS server, runs inside the Linux `unkernel` guest and speaks
//! Linux ABI flag values and Linux errno numbers on the wire. This module isolates all cross-OS
//! constant translation so the macOS host never passes Darwin `O_*` / `AT_*` flags or
//! misinterprets Linux errno numbers.

// Architecture-independent Linux open / unlink / xattr / mode constants.
pub const LINUX_O_RDONLY: u32 = 0o0000_0000;
pub const LINUX_O_WRONLY: u32 = 0o0000_0001;
pub const LINUX_O_RDWR: u32 = 0o0000_0002;
pub const LINUX_O_TRUNC: u32 = 0o0000_1000;

pub const LINUX_AT_REMOVEDIR: u32 = 0x200;

pub const LINUX_XATTR_CREATE: u32 = 0x1;
pub const LINUX_XATTR_REPLACE: u32 = 0x2;

pub const LINUX_RENAME_NOREPLACE: u32 = 1 << 0;
pub const LINUX_RENAME_EXCHANGE: u32 = 1 << 1;

pub const POSIX_S_IFMT: u16 = 0o170_000;
pub const POSIX_S_IFIFO: u16 = 0o010_000;
pub const POSIX_S_IFCHR: u16 = 0o020_000;
pub const POSIX_S_IFDIR: u16 = 0o040_000;
pub const POSIX_S_IFBLK: u16 = 0o060_000;
pub const POSIX_S_IFREG: u16 = 0o100_000;
pub const POSIX_S_IFLNK: u16 = 0o120_000;
pub const POSIX_S_IFSOCK: u16 = 0o140_000;

// Linux errno numbers that differ from Darwin/macOS.
const LINUX_EPERM: i32 = 1;
const LINUX_ENOENT: i32 = 2;
const LINUX_EINTR: i32 = 4;
const LINUX_EIO: i32 = 5;
const LINUX_ENXIO: i32 = 6;
const LINUX_E2BIG: i32 = 7;
const LINUX_EBADF: i32 = 9;
const LINUX_EAGAIN: i32 = 11;
const LINUX_ENOMEM: i32 = 12;
const LINUX_EACCES: i32 = 13;
const LINUX_EFAULT: i32 = 14;
const LINUX_EBUSY: i32 = 16;
const LINUX_EEXIST: i32 = 17;
const LINUX_EXDEV: i32 = 18;
const LINUX_ENODEV: i32 = 19;
const LINUX_ENOTDIR: i32 = 20;
const LINUX_EISDIR: i32 = 21;
const LINUX_EINVAL: i32 = 22;
const LINUX_ENFILE: i32 = 23;
const LINUX_EMFILE: i32 = 24;
const LINUX_ENOTTY: i32 = 25;
const LINUX_EFBIG: i32 = 27;
const LINUX_ENOSPC: i32 = 28;
const LINUX_ESPIPE: i32 = 29;
const LINUX_EROFS: i32 = 30;
const LINUX_EMLINK: i32 = 31;
const LINUX_EPIPE: i32 = 32;
const LINUX_ERANGE: i32 = 34;
const LINUX_EDEADLK: i32 = 35;
const LINUX_ENAMETOOLONG: i32 = 36;
const LINUX_ENOLCK: i32 = 37;
const LINUX_ENOSYS: i32 = 38;
const LINUX_ENOTEMPTY: i32 = 39;
const LINUX_ELOOP: i32 = 40;
const LINUX_ENODATA: i32 = 61;
const LINUX_EOVERFLOW: i32 = 75;
const LINUX_EILSEQ: i32 = 84;
const LINUX_EOPNOTSUPP: i32 = 95;
const LINUX_ESTALE: i32 = 116;
const LINUX_EDQUOT: i32 = 122;

/// Translates a Linux errno from the LISAFS guest wire into the host OS's POSIX errno.
///
/// On macOS, Linux `ENODATA` (61) maps to `ENOATTR` (93), which FSKit and Darwin xattr callers
/// expect when an extended attribute is absent.
pub fn linux_errno_to_host(linux_errno: i32) -> i32 {
    match linux_errno {
        LINUX_EPERM => libc::EPERM,
        LINUX_ENOENT => libc::ENOENT,
        LINUX_EINTR => libc::EINTR,
        LINUX_EIO => libc::EIO,
        LINUX_ENXIO => libc::ENXIO,
        LINUX_E2BIG => libc::E2BIG,
        LINUX_EBADF => libc::EBADF,
        LINUX_EAGAIN => libc::EAGAIN,
        LINUX_ENOMEM => libc::ENOMEM,
        LINUX_EACCES => libc::EACCES,
        LINUX_EFAULT => libc::EFAULT,
        LINUX_EBUSY => libc::EBUSY,
        LINUX_EEXIST => libc::EEXIST,
        LINUX_EXDEV => libc::EXDEV,
        LINUX_ENODEV => libc::ENODEV,
        LINUX_ENOTDIR => libc::ENOTDIR,
        LINUX_EISDIR => libc::EISDIR,
        LINUX_EINVAL => libc::EINVAL,
        LINUX_ENFILE => libc::ENFILE,
        LINUX_EMFILE => libc::EMFILE,
        LINUX_ENOTTY => libc::ENOTTY,
        LINUX_EFBIG => libc::EFBIG,
        LINUX_ENOSPC => libc::ENOSPC,
        LINUX_ESPIPE => libc::ESPIPE,
        LINUX_EROFS => libc::EROFS,
        LINUX_EMLINK => libc::EMLINK,
        LINUX_EPIPE => libc::EPIPE,
        LINUX_ERANGE => libc::ERANGE,
        LINUX_EDEADLK => libc::EDEADLK,
        LINUX_ENAMETOOLONG => libc::ENAMETOOLONG,
        LINUX_ENOLCK => libc::ENOLCK,
        LINUX_ENOSYS => libc::ENOSYS,
        LINUX_ENOTEMPTY => libc::ENOTEMPTY,
        LINUX_ELOOP => libc::ELOOP,
        LINUX_ENODATA => {
            #[cfg(target_os = "macos")]
            {
                libc::ENOATTR
            }
            #[cfg(not(target_os = "macos"))]
            {
                libc::ENODATA
            }
        }
        LINUX_EOVERFLOW => libc::EOVERFLOW,
        LINUX_EILSEQ => libc::EILSEQ,
        LINUX_EOPNOTSUPP => libc::EOPNOTSUPP,
        LINUX_ESTALE => libc::ESTALE,
        LINUX_EDQUOT => libc::EDQUOT,
        _ => libc::EIO,
    }
}
