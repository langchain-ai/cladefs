// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unix socket peer credentials and listener options.

use std::io;
use std::os::fd::AsRawFd;

/// The memory backend requires the exact option size. VM sockets use the kernel's result
/// with any bytes it didn't supply left at their initial values.
#[derive(Clone, Copy)]
pub(crate) enum Length {
    Kernel,
    #[cfg(not(madsim))]
    Exact,
}

fn option<T: Copy>(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    mut value: T,
    length: Length,
) -> io::Result<T> {
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: The typed callers below supply initialized integer fields matching the option,
    // valid for every bit pattern. The kernel writes at most the size of that buffer.
    let rc = unsafe {
        libc::getsockopt(socket.as_raw_fd(), level, name, (&raw mut value).cast(), &mut len)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    match length {
        #[cfg(not(madsim))]
        Length::Exact if len as usize != size_of::<T>() => {
            Err(io::Error::other(format!("socket option {name}: {len} bytes")))
        }
        _ => Ok(value),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn pid(socket: &impl AsRawFd, length: Length) -> io::Result<libc::pid_t> {
    let cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    Ok(option(socket, libc::SOL_SOCKET, libc::SO_PEERCRED, cred, length)?.pid)
}

#[cfg(target_os = "macos")]
pub(crate) fn pid(socket: &impl AsRawFd, length: Length) -> io::Result<libc::pid_t> {
    option(socket, libc::SOL_LOCAL, libc::LOCAL_PEERPID, 0, length)
}

#[cfg(all(target_os = "linux", not(madsim)))]
pub(crate) fn pidfd(socket: &impl AsRawFd, length: Length) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let fd = option(socket, libc::SOL_SOCKET, libc::SO_PEERPIDFD, -1, length)?;
    // SAFETY: SO_PEERPIDFD returned a new descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(all(target_os = "macos", not(madsim)))]
pub(crate) fn token(socket: &impl AsRawFd) -> io::Result<[u32; 8]> {
    const LOCAL_PEERTOKEN: libc::c_int = 6; // sys/un.h
    option(socket, libc::SOL_LOCAL, LOCAL_PEERTOKEN, [0; 8], Length::Exact)
}

#[cfg(not(madsim))]
pub(crate) fn integer(socket: &impl AsRawFd, name: libc::c_int) -> io::Result<libc::c_int> {
    option(socket, libc::SOL_SOCKET, name, 0, Length::Kernel)
}
