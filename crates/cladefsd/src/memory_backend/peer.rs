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
    // VM memory backend opens Linux /proc/<pid>/mem and pagemap outside the simulation.
    use std::fs::{File, OpenOptions};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::FileExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    /// `SO_PEERPIDFD` (`include/uapi/asm-generic/socket.h`).
    const SO_PEERPIDFD: libc::c_int = 77;

    /// A VM process, connected.
    #[derive(Clone)]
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
                // Optional process memory handle. Peer identity is checked separately.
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

        /// The peer's PID (for diagnostics).
        pub fn pid(&self) -> libc::pid_t {
            self.pid
        }

        /// Whether the connected peer is this process itself (in-process unit tests).
        pub fn is_self(&self) -> bool {
            self.pid as u32 == std::process::id()
        }

        /// Non-blocking check for whether the peer has already exited (`pidfd` readable with
        /// `POLLIN` or `pidfd_send_signal(0)` returning `ESRCH`). Used by the eager-VM exit fence
        /// as a fallback if reactor registration transiently fails (hotbed review 428 #2678).
        pub fn has_exited(&self) -> bool {
            let mut pfd =
                libc::pollfd { fd: self.pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Single valid `pollfd` over our owned `pidfd`.
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                return true;
            }
            matches!(self.check(), Err(err) if err.raw_os_error() == Some(libc::ESRCH))
        }

        /// cladefs: whether it has exited, as [`Peer::has_exited`] says, without taking anything
        /// another thread's [`Peer::exited`] waits on: a pidfd's poll takes nothing (board 17483).
        pub fn gone(&self) -> bool {
            self.has_exited()
        }

        /// Waits asynchronously until the peer process has exited (its `pidfd` becomes readable),
        /// verifying actual exit state after each wakeup so spurious reactor readiness can never
        /// release arena reservations early (board 15421, hotbed review 429 #2692).
        pub async fn exited(&self) -> std::io::Result<()> {
            use std::os::fd::AsFd as _;
            if self.has_exited() {
                return Ok(());
            }
            // SAFETY: `self.pidfd` is owned by `self` and stays open until `AsyncFd` drops and
            // deregisters it from the reactor.
            let exited = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    self.pidfd.as_fd(),
                    tokio::io::Interest::READABLE,
                )
            }?;
            loop {
                let mut guard = exited.readable().await?;
                if self.has_exited() {
                    return Ok(());
                }
                guard.clear_ready();
            }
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
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// `SOL_LOCAL` and `LOCAL_PEERTOKEN` (`sys/un.h`).
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERTOKEN: libc::c_int = 6;

    /// A VM process, connected: its PID and PID version sampled atomically from its socket's
    /// `audit_token_t` (`LOCAL_PEERTOKEN`), plus an `EVFILT_PROC | NOTE_EXIT` kqueue for
    /// out-of-process peers so eager arena mappings stay pinned until process exit (board 15421).
    #[derive(Clone)]
    pub(in super::super) struct Peer {
        pid: libc::pid_t,
        #[allow(
            dead_code,
            reason = "recorded for diagnostics; macOS does not signal by numeric PID"
        )]
        pidversion: libc::c_int,
        exits: Option<Arc<OwnedFd>>,
        exited: Arc<AtomicBool>,
    }

    fn watch_exit(pid: libc::pid_t) -> std::io::Result<Option<OwnedFd>> {
        // SAFETY: `kqueue()` allocates a fresh descriptor owned here.
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: Fresh descriptor returned by `kqueue()`.
        let kq = unsafe { OwnedFd::from_raw_fd(kq) };
        let change = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: Registers one `EVFILT_PROC` watch on our own kqueue descriptor.
        let ret = unsafe {
            libc::kevent(kq.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null())
        };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(kq))
    }

    impl Peer {
        /// The process that connected `stream`, via `LOCAL_PEERTOKEN` (`audit_token_t`:
        /// `val[5]` = pid, `val[7]` = pidversion).
        pub fn of(stream: &UnixStream) -> std::io::Result<Self> {
            let mut token = [0u32; 8];
            getsockopt(stream, SOL_LOCAL, LOCAL_PEERTOKEN, &mut token)?;
            let pid = token[5] as libc::pid_t;
            let pidversion = token[7] as libc::c_int;
            if pid as u32 == std::process::id() {
                return Ok(Self {
                    pid,
                    pidversion,
                    exits: None,
                    exited: Arc::new(AtomicBool::new(false)),
                });
            }
            match watch_exit(pid)? {
                Some(kq) => Ok(Self {
                    pid,
                    pidversion,
                    exits: Some(Arc::new(kq)),
                    exited: Arc::new(AtomicBool::new(false)),
                }),
                None => Ok(Self {
                    pid,
                    pidversion,
                    exits: None,
                    exited: Arc::new(AtomicBool::new(true)),
                }),
            }
        }

        pub fn pid(&self) -> libc::pid_t {
            self.pid
        }

        pub fn is_self(&self) -> bool {
            self.pid as u32 == std::process::id()
        }

        /// Non-blocking check verifying an actual `EVFILT_PROC | NOTE_EXIT` event from our
        /// kqueue (caching confirmation once consumed because the watch is `EV_ONESHOT`; hotbed
        /// review 429 #2692).
        pub fn has_exited(&self) -> bool {
            if self.exited.load(Ordering::Acquire) {
                return true;
            }
            let Some(exits) = &self.exits else {
                return false;
            };
            let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: `libc::kevent` is plain old data.
            let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
            // SAFETY: Non-blocking poll of one event from our owned kqueue descriptor.
            let ret =
                unsafe { libc::kevent(exits.as_raw_fd(), std::ptr::null(), 0, &mut ev, 1, &zero) };
            if ret > 0 && ev.filter == libc::EVFILT_PROC && (ev.fflags & libc::NOTE_EXIT) != 0 {
                self.exited.store(true, Ordering::Release);
                return true;
            }
            false
        }

        /// cladefs: whether it has exited, without taking its kqueue's one exit event, which
        /// [`Peer::exited`]'s waiter would then never see (board 17483, hotbed review 1152): what
        /// [`Peer::has_exited`] took already, or no process of its PID left. A process exited but
        /// unreaped, or its PID taken again, reads as here: as a VM process its memory backend
        /// has yet to see gone.
        pub fn gone(&self) -> bool {
            if self.exited.load(Ordering::Acquire) {
                return true;
            }
            // SAFETY: Signal 0 checks for the process, sending nothing.
            let ret = unsafe { libc::kill(self.pid, 0) };
            ret != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }

        pub async fn exited(&self) -> std::io::Result<()> {
            if self.has_exited() {
                return Ok(());
            }
            let Some(exits) = &self.exits else {
                return Ok(());
            };
            // SAFETY: `exits` stays open until `AsyncFd` drops and deregisters from the reactor.
            let waited = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    exits.as_fd(),
                    tokio::io::Interest::READABLE,
                )
            }?;
            loop {
                let mut guard = waited.readable().await?;
                if self.has_exited() {
                    return Ok(());
                }
                guard.clear_ready();
            }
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
