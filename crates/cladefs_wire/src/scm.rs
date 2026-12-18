// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Passing descriptors with the first bytes of a Unix stream frame.

// Memory-backend descriptors are host memfds outside the simulation.
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// The extent protocol retries interrupted calls here. The memory backend returns control
/// to its caller on every interruption so nonblocking calls can check their deadline.
#[derive(Clone, Copy)]
enum Protocol {
    Extent,
    Memory,
}

/// cladefs: what every `sendmsg` of a connection's asks: that a connection whose other end went
/// fail it (`EPIPE`) rather than signal the process (`SIGPIPE`), which ends one that doesn't
/// ignore it; on macOS, which has no such flag, the socket says so once ([`crate::wire::no_sigpipe`]).
#[cfg(target_os = "linux")]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(target_os = "linux"))]
const SEND_FLAGS: libc::c_int = 0;

/// cladefs: what every `recvmsg` of a connection's asks: its descriptors close-on-exec as they
/// come, on Linux; on macOS each once it came ([`recv`]).
#[cfg(target_os = "linux")]
const RECEIVE_FLAGS: libc::c_int = libc::MSG_CMSG_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const RECEIVE_FLAGS: libc::c_int = 0;

/// cladefs: has the descriptor `fd`, just received, close on exec (macOS: [`recv`]).
#[cfg(not(target_os = "linux"))]
fn close_on_exec(fd: RawFd) -> io::Result<()> {
    // SAFETY: Sets a flag of a descriptor this process owns.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Send the first available bytes of an extent message or batch, with its descriptors.
pub fn send(
    stream: &UnixStream,
    parts: &[&[u8]],
    fds: &[BorrowedFd<'_>],
    nonblocking: bool,
) -> io::Result<usize> {
    assert!(fds.len() <= crate::wire::MAX_FDS, "too many descriptors for a message");
    let mut iov: Vec<libc::iovec> = (parts.iter())
        .map(|part| libc::iovec { iov_base: part.as_ptr() as *mut _, iov_len: part.len() })
        .collect();
    let flags = SEND_FLAGS | if nonblocking { libc::MSG_DONTWAIT } else { 0 };
    send_iov(stream, &mut iov, fds.iter().map(AsRawFd::as_raw_fd), flags, Protocol::Extent)
}

pub(crate) fn send_memory(
    stream: &UnixStream,
    bytes: &[u8],
    fds: &[RawFd],
    flags: libc::c_int,
) -> io::Result<usize> {
    assert!(fds.len() <= crate::memory_backend::MAX_FDS, "{} descriptors in a frame", fds.len());
    #[cfg(not(target_os = "macos"))]
    let flags = flags | libc::MSG_NOSIGNAL;
    let mut iov = [libc::iovec { iov_base: bytes.as_ptr() as *mut _, iov_len: bytes.len() }];
    send_iov(stream, &mut iov, fds.iter().copied(), flags, Protocol::Memory)
}

fn send_iov(
    stream: &UnixStream,
    iov: &mut [libc::iovec],
    fds: impl ExactSizeIterator<Item = RawFd>,
    flags: libc::c_int,
    protocol: Protocol,
) -> io::Result<usize> {
    let len = (fds.len() * size_of::<RawFd>()) as u32;
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(len) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: A zeroed msghdr is a valid empty one.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iov.len() as _;
    if len != 0 {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg`'s control buffer has room for one header and the descriptors.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(len) as _;
            let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
            for (index, fd) in fds.enumerate() {
                std::ptr::write_unaligned(data.add(index), fd);
            }
        }
    }
    #[cfg(target_os = "macos")]
    if matches!(protocol, Protocol::Memory) {
        let on: libc::c_int = 1;
        // SAFETY: Sets an option of the stream's socket from `on`, which outlives the call.
        let set = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if set < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    loop {
        // SAFETY: `msg` points at live buffers for the call.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, flags) };
        if sent >= 0 {
            return Ok(sent as usize);
        }
        let err = io::Error::last_os_error();
        if matches!(protocol, Protocol::Memory) || err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Receive bytes and descriptors for the extent protocol.
pub fn recv(
    stream: &UnixStream,
    bytes: &mut [u8],
    nonblocking: bool,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let flags = RECEIVE_FLAGS | if nonblocking { libc::MSG_DONTWAIT } else { 0 };
    receive(stream, bytes, flags, Protocol::Extent, crate::wire::MAX_FDS)
}

pub(crate) fn recv_memory(
    stream: &UnixStream,
    bytes: &mut [u8],
    flags: libc::c_int,
) -> io::Result<(usize, Vec<File>)> {
    #[cfg(not(target_os = "macos"))]
    let flags = flags | libc::MSG_CMSG_CLOEXEC;
    receive(stream, bytes, flags, Protocol::Memory, crate::memory_backend::MAX_FDS)
}

/// Receives what of `bytes` one `recvmsg` does, and the descriptors that came with them.
/// cladefs: each close-on-exec: as it comes on Linux (`MSG_CMSG_CLOEXEC`); on macOS, which has no
/// such flag, once it came, a moment in which a thread of this process's forking and executing
/// another program would leak it to that program.
fn receive<F: From<OwnedFd>>(
    stream: &UnixStream,
    bytes: &mut [u8],
    flags: libc::c_int,
    protocol: Protocol,
    max_fds: usize,
) -> io::Result<(usize, Vec<F>)> {
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE((max_fds * size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: A zeroed msghdr is a valid empty one.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    let received = loop {
        // SAFETY: `msg` points at live buffers for the call.
        let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, flags) };
        if received >= 0 {
            break received as usize;
        }
        let err = io::Error::last_os_error();
        if matches!(protocol, Protocol::Memory) || err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };
    let mut fds = Vec::new();
    // SAFETY: The kernel filled in `msg`'s control buffer, which the macros walk.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len as usize - header) / size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for index in 0..count {
                    let raw = std::ptr::read_unaligned(data.add(index));
                    fds.push(F::from(OwnedFd::from_raw_fd(raw)));
                    #[cfg(not(target_os = "linux"))]
                    match protocol {
                        Protocol::Extent => close_on_exec(raw)?,
                        Protocol::Memory => {
                            #[cfg(target_os = "macos")]
                            // Preserve the memory backend's unchecked result until board 17925.
                            let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((received, fds))
}
