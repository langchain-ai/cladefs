// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux errno values, used across cladefs's host, wire, and guest protocols.

use std::fmt;

/// A Linux errno value, as a guest's Linux kernel understands it.
///
/// Values are Linux's on every host, including macOS, whose own differ: an extent-store device
/// sends them to the guest as they are.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Errno(i32);

macro_rules! errnos {
    ($($(#[$doc:meta])* $name:ident = $value:literal,)*) => {
        impl Errno {
            $($(#[$doc])* pub const $name: Self = Self($value);)*

            /// The symbolic name of the value, such as `"ENOENT"`, if it is one of the above.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

// From Linux's `include/uapi/asm-generic/errno-base.h` and `errno.h`.
errnos! {
    /// Operation not permitted.
    EPERM = 1,
    /// No such file or directory.
    ENOENT = 2,
    /// Interrupted system call.
    EINTR = 4,
    /// I/O error.
    EIO = 5,
    /// Argument list too long: an extended attribute's value is larger than a filesystem keeps.
    E2BIG = 7,
    /// Bad file number.
    EBADF = 9,
    /// Try again.
    EAGAIN = 11,
    /// Out of memory.
    ENOMEM = 12,
    /// Permission denied.
    EACCES = 13,
    /// Device or resource busy.
    EBUSY = 16,
    /// File exists.
    EEXIST = 17,
    /// Cross-device link.
    EXDEV = 18,
    /// No such device.
    ENODEV = 19,
    /// Not a directory.
    ENOTDIR = 20,
    /// Is a directory.
    EISDIR = 21,
    /// Invalid argument.
    EINVAL = 22,
    /// File table overflow: the host's descriptors run out.
    ENFILE = 23,
    /// Too many open files.
    EMFILE = 24,
    /// File too large.
    EFBIG = 27,
    /// No space left on device.
    ENOSPC = 28,
    /// Read-only file system.
    EROFS = 30,
    /// Too many links: cladefs, a cell's versions past the most it names (doc-18, TASK-570).
    EMLINK = 31,
    /// Broken pipe.
    EPIPE = 32,
    /// Math result not representable: a buffer too small for what it is to hold.
    ERANGE = 34,
    /// File name too long.
    ENAMETOOLONG = 36,
    /// Function not implemented.
    ENOSYS = 38,
    /// Directory not empty.
    ENOTEMPTY = 39,
    /// No data available: a node has no extended attribute of a name.
    ENODATA = 61,
    /// Protocol error.
    EPROTO = 71,
    /// Not a data message: data whose checksum doesn't match, as ext4's and XFS's `EFSBADCRC`.
    EBADMSG = 74,
    /// Value too large for defined data type.
    EOVERFLOW = 75,
    /// Message too long: cladefs, an answer of the extent daemon's control API past the most it
    /// sends (board 8581).
    EMSGSIZE = 90,
    /// Protocol not supported.
    EPROTONOSUPPORT = 93,
    /// Operation not supported.
    ENOTSUP = 95,
    /// Address already in use.
    EADDRINUSE = 98,
    /// Network is unreachable.
    ENETUNREACH = 101,
    /// Software caused connection abort.
    ECONNABORTED = 103,
    /// Connection reset by peer.
    ECONNRESET = 104,
    /// No buffer space available.
    ENOBUFS = 105,
    /// Transport endpoint is not connected.
    ENOTCONN = 107,
    /// Connection timed out.
    ETIMEDOUT = 110,
    /// Connection refused.
    ECONNREFUSED = 111,
    /// Stale handle: a later placement of a store holds its cell (TASK-39.7).
    ESTALE = 116,
    /// Structure needs cleaning: metadata found inconsistent, as ext4's and XFS's `EFSCORRUPTED`.
    EUCLEAN = 117,
}

impl Errno {
    /// The errno with Linux value `raw`.
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// The Linux value.
    pub const fn raw(self) -> i32 {
        self.0
    }
}

impl fmt::Debug for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "Errno({name})"),
            None => write!(f, "Errno({})", self.0),
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} (errno {})", self.0),
            None => write!(f, "errno {}", self.0),
        }
    }
}

impl std::error::Error for Errno {}
