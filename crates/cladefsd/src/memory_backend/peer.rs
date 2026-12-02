// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The VM process at the other end of a memory backend's socket.
//!
//! On Linux, by a pidfd taken as it connected (`SO_PEERPIDFD`): what reads its memory names it by
//! its PID, which, the process gone, another may take; so each such read is checked after, against
//! the pidfd, which names it alone, and a read of a process gone is thrown away.
//!
//! On macOS (board 15017), which has no pidfds, by its socket peer audit token
//! (`LOCAL_PEERTOKEN`), capturing the connecting process's PID and PID version atomically from the
//! socket. Nothing reads its memory or sends a PID-directed signal there: macOS cannot atomically
//! check a PID version during `kill(2)`, so a persist past its deadline shuts down the backend
//! socket instead (review 242 finding 1262).

#[cfg(target_os = "linux")]
pub(super) use linux::Peer;
#[cfg(target_os = "macos")]
pub(super) use macos::Peer;

#[cfg(target_os = "linux")]
mod linux {
    use super::getsockopt;
    use std::fs::{File, OpenOptions};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::FileExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    /// `SO_PEERPIDFD` (`include/uapi/asm-generic/socket.h`).
    const SO_PEERPIDFD: libc::c_int = 77;

    /// A VM process, connected.
    pub(in super::super) struct Peer {
        pid: libc::pid_t,
        pidfd: Arc<OwnedFd>,
        /// `/proc/<pid>/mem` opened at connect and verified against `pidfd`, pinning the peer's
        /// original `mm_struct` so writes can never target a recycled PID.
        mem: Option<Arc<File>>,
    }

    impl Peer {
        /// The process that connected `stream`.
        pub fn of(stream: &UnixStream) -> std::io::Result<Self> {
            let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
            getsockopt(stream, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred)?;
            let mut pidfd: libc::c_int = -1;
            getsockopt(stream, libc::SOL_SOCKET, SO_PEERPIDFD, &mut pidfd)?;
            // SAFETY: The descriptor the kernel just made, this process's alone.
            let pidfd = Arc::new(unsafe { OwnedFd::from_raw_fd(pidfd) });
            let mem = OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/proc/{}/mem", cred.pid))
                .ok()
                .map(Arc::new);
            let peer = Self { pid: cred.pid, pidfd, mem };
            peer.check()?;
            Ok(peer)
        }

        /// It again: shares its pidfd and mm-pinned `/proc/<pid>/mem`, for another thread.
        pub fn try_clone(&self) -> std::io::Result<Self> {
            Ok(Self { pid: self.pid, pidfd: self.pidfd.clone(), mem: self.mem.clone() })
        }

        /// Whether an mm-pinned `/proc/<pid>/mem` handle is available for safe direct memory
        /// reads/writes.
        pub fn has_mem(&self) -> bool {
            self.mem.is_some()
        }

        /// Writes `buf` into the peer's pinned `mm_struct` at `addr` (never targets a recycled
        /// PID). `/proc/<pid>/mem` (`access_remote_vm` without `FAULT_FLAG_ALLOW_RETRY`) returns
        /// `EIO` on an unpopulated `userfaultfd` `Entry::Lazy` page (e.g. right after snapshot
        /// restore); on `EIO`, fault the page(s) in via `process_vm_readv` and retry once on the
        /// pinned `mm_struct`.
        pub fn write_mem(&self, addr: u64, buf: &[u8]) -> std::io::Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let Some(mem) = self.mem.as_ref() else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "peer /proc/<pid>/mem unavailable",
                ));
            };
            match mem.write_all_at(buf, addr) {
                Ok(()) => Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EIO) => {
                    // Fault in first and (if spanning a page) last byte via `process_vm_readv`,
                    // which sets `FAULT_FLAG_ALLOW_RETRY` and resolves `Entry::Lazy` via UFFD.
                    let mut byte = [0u8; 1];
                    self.read(addr, &mut byte)?;
                    if buf.len() > 1 {
                        let last = addr
                            .checked_add((buf.len() - 1) as u64)
                            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
                        self.read(last, &mut byte)?;
                    }
                    mem.write_all_at(buf, addr)
                }
                Err(err) => Err(err),
            }
        }

        /// Fails if the process is gone (`ESRCH`): what was read of its PID since may be another's.
        /// A zombie holds its PID still, which no other takes.
        pub fn check(&self) -> std::io::Result<()> {
            self.signal(0)
        }

        /// Kills it, through its pidfd, which a PID recycled doesn't fool.
        pub fn kill(&self) -> std::io::Result<()> {
            self.signal(libc::SIGKILL)
        }

        /// Whether the connected peer is this process itself (in-process unit tests).
        pub fn is_self(&self) -> bool {
            self.pid as u32 == std::process::id()
        }

        fn signal(&self, signal: libc::c_int) -> std::io::Result<()> {
            // SAFETY: pidfd_send_signal, of `signal` (none only checks), on the pidfd it holds.
            let sent = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.pidfd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if sent < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        /// Its pagemap, opened, checked to be its own.
        pub fn pagemap(&self) -> std::io::Result<File> {
            let pagemap = File::open(format!("/proc/{}/pagemap", self.pid))?;
            self.check()?;
            Ok(pagemap)
        }

        /// Reads its memory at `addr` into `buf`, all of it, checked to be its own.
        pub fn read(&self, addr: u64, buf: &mut [u8]) -> std::io::Result<()> {
            self.read_vectored(&[(addr, buf.len())], buf)
        }

        /// Gathers multiple remote `(addr, len)` ranges into contiguous `buf` in a single
        /// `process_vm_readv` call (plus one `pidfd` liveness check). `buf.len()` must equal the
        /// sum of `len`s and `ranges.len()` must be within `IOV_MAX`.
        pub fn read_vectored(
            &self,
            ranges: &[(u64, usize)],
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            if ranges.is_empty() {
                return Ok(());
            }
            const STACK_IOV: usize = 64;
            let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            let read = if ranges.len() <= STACK_IOV {
                let mut stack =
                    [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; STACK_IOV];
                for (dst, &(addr, len)) in stack.iter_mut().zip(ranges.iter()) {
                    *dst = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: len };
                }
                // SAFETY: Reads into `buf`, which outlives the call, from the process's memory.
                unsafe {
                    libc::process_vm_readv(
                        self.pid,
                        &local,
                        1,
                        stack.as_ptr(),
                        ranges.len() as libc::c_ulong,
                        0,
                    )
                }
            } else {
                let remote: Vec<libc::iovec> = ranges
                    .iter()
                    .map(|&(addr, len)| libc::iovec {
                        iov_base: addr as *mut libc::c_void,
                        iov_len: len,
                    })
                    .collect();
                // SAFETY: Reads into `buf`, which outlives the call, from the process's memory.
                unsafe {
                    libc::process_vm_readv(
                        self.pid,
                        &local,
                        1,
                        remote.as_ptr(),
                        remote.len() as libc::c_ulong,
                        0,
                    )
                }
            };
            if read < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if read as usize != buf.len() {
                return Err(std::io::Error::other(format!(
                    "{read} bytes of {} read across {} ranges",
                    buf.len(),
                    ranges.len(),
                )));
            }
            self.check()
        }

        /// What names it among all processes ever (`window::peer_identity`).
        pub fn identity(&self) -> std::io::Result<super::super::window::PeerIdentity> {
            super::super::window::peer_identity(&self.pidfd)
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::getsockopt;
    use std::os::unix::net::UnixStream;

    /// `SOL_LOCAL` and `LOCAL_PEERTOKEN` (`sys/un.h`).
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERTOKEN: libc::c_int = 6;

    /// A VM process, connected: its PID and PID version sampled atomically from its socket's
    /// `audit_token_t` (`LOCAL_PEERTOKEN`).
    #[derive(Clone, Copy)]
    pub(in super::super) struct Peer {
        #[allow(
            dead_code,
            reason = "recorded for diagnostics; macOS does not signal by numeric PID"
        )]
        pid: libc::pid_t,
        #[allow(
            dead_code,
            reason = "recorded for diagnostics; macOS does not signal by numeric PID"
        )]
        pidversion: libc::c_int,
    }

    impl Peer {
        /// The process that connected `stream`, via `LOCAL_PEERTOKEN` (`audit_token_t`:
        /// `val[5]` = pid, `val[7]` = pidversion).
        pub fn of(stream: &UnixStream) -> std::io::Result<Self> {
            let mut token = [0u32; 8];
            getsockopt(stream, SOL_LOCAL, LOCAL_PEERTOKEN, &mut token)?;
            Ok(Self { pid: token[5] as libc::pid_t, pidversion: token[7] as libc::c_int })
        }

        /// What names it among all processes ever: none on macOS, which serves no windows (board
        /// 15017).
        pub fn identity(&self) -> std::io::Result<super::super::window::PeerIdentity> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }
}

fn getsockopt<T>(
    stream: &std::os::unix::net::UnixStream,
    level: libc::c_int,
    option: libc::c_int,
    value: &mut T,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: Fills `value`, as large as `len` says, from the socket's option.
    let got = unsafe {
        libc::getsockopt(stream.as_raw_fd(), level, option, (value as *mut T).cast(), &mut len)
    };
    if got < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len as usize != size_of::<T>() {
        return Err(std::io::Error::other(format!("socket option {option}: {len} bytes")));
    }
    Ok(())
}
