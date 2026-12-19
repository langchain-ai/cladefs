// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The userfaultfd a VM process hands its memory backend: the faults it reads, and the pages it
//! installs, protects and wakes (`include/uapi/linux/userfaultfd.h`).
//!
//! The memory backend reaches it through [`Userfaultfd`] alone, so that a simulated VM's can stand
//! in for a VM process's (board 17735). [`Kernel`] is the kernel's: each call an ioctl on the
//! descriptor the VM process handed over.

// VM userfaultfd descriptor runs outside the simulation.
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};

const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_PAGEFAULT_FLAG_WP: u64 = 1 << 1;
const UFFD_PAGEFAULT_FLAG_MINOR: u64 = 1 << 2;

const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | (0xaa << 8) | nr
}
const IOC_READ: u64 = 2;
const IOC_READ_WRITE: u64 = 3;
const UFFDIO_REGISTER: u64 = ioc(IOC_READ_WRITE, 0x00, size_of::<Register>());
const UFFDIO_UNREGISTER: u64 = ioc(IOC_READ, 0x01, size_of::<Range>());
const UFFDIO_WAKE: u64 = ioc(IOC_READ, 0x02, size_of::<Range>());
const UFFDIO_COPY: u64 = ioc(IOC_READ_WRITE, 0x03, size_of::<Copy>());
const UFFDIO_ZEROPAGE: u64 = ioc(IOC_READ_WRITE, 0x04, size_of::<ZeroPage>());
const UFFDIO_WRITEPROTECT: u64 = ioc(IOC_READ_WRITE, 0x06, size_of::<WriteProtect>());
const UFFDIO_CONTINUE: u64 = ioc(IOC_READ_WRITE, 0x07, size_of::<Continue>());
/// `UFFDIO_REGISTER_MODE_WP`.
const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
/// `UFFDIO_COPY_MODE_DONTWAKE`: install the copy without waking parked fault waiters (caller wakes
/// explicitly via [`Userfaultfd::wake`] only after final health checks succeed; review 398 finding
/// 2431).
const UFFDIO_COPY_MODE_DONTWAKE: u64 = 1 << 0;
/// `UFFDIO_COPY_MODE_WP`: the page installed write-protected.
const UFFDIO_COPY_MODE_WP: u64 = 1 << 1;
/// `UFFDIO_CONTINUE_MODE_DONTWAKE`: install the file page without waking parked fault waiters.
const UFFDIO_CONTINUE_MODE_DONTWAKE: u64 = 1 << 0;
/// `UFFDIO_CONTINUE_MODE_WP`: the file page installed write-protected.
const UFFDIO_CONTINUE_MODE_WP: u64 = 1 << 1;
/// `UFFDIO_WRITEPROTECT_MODE_WP`: arm write-protection (clear when 0).
const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Range {
    start: u64,
    len: u64,
}

#[repr(C)]
struct Register {
    range: Range,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
struct Copy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

#[repr(C)]
struct ZeroPage {
    range: Range,
    mode: u64,
    zeropage: i64,
}

#[repr(C)]
struct WriteProtect {
    range: Range,
    mode: u64,
}

#[repr(C)]
struct Continue {
    range: Range,
    mode: u64,
    mapped: i64,
}

/// `struct uffd_msg`, of a page fault.
#[repr(C)]
#[derive(Default)]
struct Msg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    flags: u64,
    address: u64,
    ptid: u32,
    reserved4: u32,
}

const _: () = assert!(size_of::<Msg>() == 32);

/// A page fault: where, whether write-protect, and whether minor (the page in the file, not in
/// the page table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Fault {
    pub address: u64,
    pub wp: bool,
    pub minor: bool,
}

/// What waiting on a userfaultfd came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Next {
    /// A page fault.
    Fault(Fault),
    /// The other descriptor waited on is readable.
    Also,
    /// Nothing: the time ran out, or the event was another's.
    Nothing,
}

/// How a page is installed ([`Userfaultfd::copy_with`], [`Userfaultfd::continue_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Install {
    /// Write-protected, so that a store to it faults (`UFFDIO_*_MODE_WP`): in a range registered
    /// so, a disk's, whose writes the kernel tracks (board 14870).
    pub protected: bool,
    /// Waking what waits on it, which retries its access; when not, the caller wakes it with
    /// [`Userfaultfd::wake`] once its final checks pass (`UFFDIO_*_MODE_DONTWAKE`, review 398
    /// finding 2431).
    pub wake: bool,
}

/// A VM's userfaultfd: the faults on its guest memory the backend reads, and the pages it installs,
/// protects and wakes, as `include/uapi/linux/userfaultfd.h` says.
pub(super) trait Userfaultfd: Send + Sync {
    /// The next page fault, waiting up to `timeout_ms` for one, or for `also` to be readable, if
    /// given. Other events (such as `UFFD_EVENT_REMAP`) are passed over as [`Next::Nothing`].
    fn next(&self, timeout_ms: i32, also: Option<BorrowedFd<'_>>) -> io::Result<Next>;

    /// Maps the kernel zero page into a missing anonymous range and wakes waiters.
    fn zero(&self, start: u64, len: u64) -> io::Result<()>;

    /// Installs a private copy of `bytes` at `start` (`UFFDIO_COPY`): `EEXIST` of a page there
    /// already.
    fn copy_with(&self, start: u64, bytes: &[u8], install: Install) -> io::Result<()>;

    /// Installs the file's pages at `start`, `len` bytes, read-only in a private mapping, a store
    /// copying them in the kernel (`UFFDIO_CONTINUE`): `EEXIST` of a page there already.
    fn continue_with(&self, start: u64, len: u64, install: Install) -> io::Result<()>;

    /// Sets (`protected`) or clears write-protection on the `len` bytes at `start`, waking what
    /// waited on a write-protect fault when clearing (board 14870).
    fn writeprotect(&self, start: u64, len: u64, protected: bool) -> io::Result<()>;

    /// Registers `[start, start + len)` in the VM's address space for write-protection faults
    /// (`UFFDIO_REGISTER_MODE_WP`): used a while to freeze an unregistered `Entry::Zeros` range
    /// for cold-node reclaim or an over-budget discard's collapse.
    fn register_wp(&self, start: u64, len: u64) -> io::Result<()>;

    /// Unregisters `[start, start + len)`, so that skipped `Entry::Zeros` ranges regain full THP
    /// eligibility.
    fn unregister(&self, start: u64, len: u64) -> io::Result<()>;

    /// Wakes what faulted on the `len` bytes at `start`, which retries its access.
    fn wake(&self, start: u64, len: u64) -> io::Result<()>;

    /// Installs a private copy of `bytes` at `start`, waking what waits on it; write-protected if
    /// `protected`, in a range registered so: a disk's, whose writes the kernel tracks (board
    /// 14870), where an unprotected copy would be taken for one the guest wrote.
    fn copy(&self, start: u64, bytes: &[u8], protected: bool) -> io::Result<()> {
        self.copy_with(start, bytes, Install { protected, wake: true })
    }

    /// [`Userfaultfd::copy`], waking nothing: what waits stays parked until the caller calls
    /// [`Userfaultfd::wake`] after its final health checks (review 398 finding 2431).
    fn copy_dontwake(&self, start: u64, bytes: &[u8], protected: bool) -> io::Result<()> {
        self.copy_with(start, bytes, Install { protected, wake: false })
    }

    /// Installs the file's pages at `start`, `len` bytes, waking what waits on them;
    /// write-protected if `protected`, so a disk's first store faults and marks the page dirty
    /// (board 14870).
    fn continue_(&self, start: u64, len: u64, protected: bool) -> io::Result<()> {
        self.continue_with(start, len, Install { protected, wake: true })
    }

    /// [`Userfaultfd::continue_`], waking nothing: what waits stays parked until the caller calls
    /// [`Userfaultfd::wake`] after its final health checks (review 398 finding 2431).
    fn continue_dontwake(&self, start: u64, len: u64, protected: bool) -> io::Result<()> {
        self.continue_with(start, len, Install { protected, wake: false })
    }
}

/// Sentinel [`Userfaultfd`] returned after a `Faults` VM's userfaultfd has been closed early on
/// peer exit (`Filling::Closed`), so any subsequent `uffd()` call fails cleanly with `EPIPE`
/// instead of panicking in `unreachable!` (review 1513 #6419).
pub(super) struct Closed;

impl Closed {
    fn err() -> io::Error {
        io::Error::from_raw_os_error(libc::EPIPE)
    }
}

impl Userfaultfd for Closed {
    fn next(&self, _timeout_ms: i32, _also: Option<BorrowedFd<'_>>) -> io::Result<Next> {
        Err(Self::err())
    }

    fn zero(&self, _start: u64, _len: u64) -> io::Result<()> {
        Err(Self::err())
    }

    fn copy_with(&self, _start: u64, _bytes: &[u8], _install: Install) -> io::Result<()> {
        Err(Self::err())
    }

    fn continue_with(&self, _start: u64, _len: u64, _install: Install) -> io::Result<()> {
        Err(Self::err())
    }

    fn writeprotect(&self, _start: u64, _len: u64, _protected: bool) -> io::Result<()> {
        Err(Self::err())
    }

    fn register_wp(&self, _start: u64, _len: u64) -> io::Result<()> {
        Err(Self::err())
    }

    fn unregister(&self, _start: u64, _len: u64) -> io::Result<()> {
        Err(Self::err())
    }

    fn wake(&self, _start: u64, _len: u64) -> io::Result<()> {
        Err(Self::err())
    }
}

/// A VM process's userfaultfd, handed over: the kernel's.
pub(super) struct Kernel {
    file: File,
    /// Whether `preadv2(..., RWF_NOWAIT)` is supported on this userfaultfd (Linux 6.10+, where
    /// `userfaultfd` implements `->read_iter` and sets `FMODE_NOWAIT`). Cleared once `EOPNOTSUPP`
    /// is observed so older kernels (Linux 6.7–6.9) fall back to `read(2)` using `O_NONBLOCK`
    /// without paying an extra failing syscall on every event (board 15444).
    rwf_nowait: AtomicBool,
}

impl Kernel {
    /// `file`, checked to be a userfaultfd: its anonymous inode's.
    pub fn new(file: File) -> io::Result<Self> {
        let fd = format!("/proc/self/fd/{}", file.as_raw_fd());
        // Inspecting procfs fd target for userfaultfd validation runs outside the simulation.
        let is = std::fs::read_link(fd)?;
        if is.as_os_str() != "anon_inode:[userfaultfd]" {
            return Err(io::Error::other(format!("{} in place of a userfaultfd", is.display())));
        }
        Ok(Self { file, rwf_nowait: AtomicBool::new(true) })
    }

    /// Reads one `uffd_msg` without blocking: prefers `preadv2(..., RWF_NOWAIT)` on Linux 6.10+,
    /// falling back on `EOPNOTSUPP` to `read(2)` after verifying `O_NONBLOCK` is still set.
    fn read_msg(&self, msg: &mut Msg) -> io::Result<usize> {
        let fd = self.file.as_raw_fd();
        if self.rwf_nowait.load(Ordering::Relaxed) {
            let mut iov =
                libc::iovec { iov_base: (msg as *mut Msg).cast(), iov_len: size_of::<Msg>() };
            // SAFETY: Reads one message, plain data, as large as the kernel writes one, at once.
            let read = unsafe { libc::preadv2(fd, &mut iov, 1, -1, libc::RWF_NOWAIT) };
            if read >= 0 {
                return Ok(read as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EOPNOTSUPP) {
                return Err(err);
            }
            self.rwf_nowait.store(false, Ordering::Relaxed);
        }
        // SAFETY: Reads the open file description's status flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::other("the userfaultfd was made blocking"));
        }
        // SAFETY: Reads one message, plain data, as large as the kernel writes one, at once.
        let read = unsafe { libc::read(fd, (msg as *mut Msg).cast(), size_of::<Msg>()) };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(read as usize)
    }

    fn ioctl(&self, request: u64, arg: *mut libc::c_void) -> io::Result<()> {
        // SAFETY: An ioctl of the userfaultfd's, with the argument its request takes.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), request as _, arg) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Userfaultfd for Kernel {
    /// The descriptor's file is the VM process's too, which may make it blocking: a poll of it
    /// fails then, at once, which ends the VM. On Linux 6.10+, `preadv2(..., RWF_NOWAIT)` reads
    /// without waiting regardless of `O_NONBLOCK` so no read waits for ever even if the VM process
    /// clears `O_NONBLOCK` after `poll`; on older kernels where `RWF_NOWAIT` returns `EOPNOTSUPP`,
    /// it falls back to `read(2)` after re-checking `O_NONBLOCK` via `fcntl(F_GETFL)` (board
    /// 15444).
    fn next(&self, timeout_ms: i32, also: Option<BorrowedFd<'_>>) -> io::Result<Next> {
        let pollfd = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut polls =
            [pollfd(self.file.as_raw_fd()), pollfd(also.map_or(-1, |fd| fd.as_raw_fd()))];
        // SAFETY: Polls the descriptors it is given; a negative one is passed over.
        match unsafe { libc::poll(polls.as_mut_ptr(), 2, timeout_ms) } {
            0 => return Ok(Next::Nothing),
            polled if polled < 0 => {
                let err = io::Error::last_os_error();
                return match err.kind() {
                    io::ErrorKind::Interrupted => Ok(Next::Nothing),
                    _ => Err(err),
                };
            }
            _ => {}
        }
        if polls[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("the userfaultfd polls as an error: made blocking"));
        }
        if polls[0].revents & libc::POLLIN == 0 {
            return Ok(if polls[1].revents != 0 { Next::Also } else { Next::Nothing });
        }
        let mut msg = Msg::default();
        let read = match self.read_msg(&mut msg) {
            Ok(read) => read,
            // Woken before it was read, read by the VM process, or interrupted by a signal.
            Err(err)
                if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) =>
            {
                return Ok(Next::Nothing);
            }
            Err(err) => return Err(err),
        };
        if read != size_of::<Msg>() || msg.event != UFFD_EVENT_PAGEFAULT {
            return Ok(Next::Nothing);
        }
        let wp = msg.flags & UFFD_PAGEFAULT_FLAG_WP != 0;
        let minor = msg.flags & UFFD_PAGEFAULT_FLAG_MINOR != 0;
        Ok(Next::Fault(Fault { address: msg.address, wp, minor }))
    }

    fn zero(&self, start: u64, len: u64) -> io::Result<()> {
        let mut arg = ZeroPage { range: Range { start, len }, mode: 0, zeropage: 0 };
        self.ioctl(UFFDIO_ZEROPAGE, (&mut arg as *mut ZeroPage).cast())
    }

    fn copy_with(&self, start: u64, bytes: &[u8], install: Install) -> io::Result<()> {
        let mut mode = 0;
        if !install.wake {
            mode |= UFFDIO_COPY_MODE_DONTWAKE;
        }
        if install.protected {
            mode |= UFFDIO_COPY_MODE_WP;
        }
        let mut arg =
            Copy { dst: start, src: bytes.as_ptr() as u64, len: bytes.len() as u64, mode, copy: 0 };
        self.ioctl(UFFDIO_COPY, (&mut arg as *mut Copy).cast())
    }

    fn continue_with(&self, start: u64, len: u64, install: Install) -> io::Result<()> {
        let mut mode = 0;
        if !install.wake {
            mode |= UFFDIO_CONTINUE_MODE_DONTWAKE;
        }
        if install.protected {
            mode |= UFFDIO_CONTINUE_MODE_WP;
        }
        let mut arg = Continue { range: Range { start, len }, mode, mapped: 0 };
        self.ioctl(UFFDIO_CONTINUE, (&mut arg as *mut Continue).cast())
    }

    fn writeprotect(&self, start: u64, len: u64, protected: bool) -> io::Result<()> {
        let mut arg = WriteProtect {
            range: Range { start, len },
            mode: if protected { UFFDIO_WRITEPROTECT_MODE_WP } else { 0 },
        };
        self.ioctl(UFFDIO_WRITEPROTECT, (&mut arg as *mut WriteProtect).cast())
    }

    fn register_wp(&self, start: u64, len: u64) -> io::Result<()> {
        let mut arg =
            Register { range: Range { start, len }, mode: UFFDIO_REGISTER_MODE_WP, ioctls: 0 };
        self.ioctl(UFFDIO_REGISTER, (&mut arg as *mut Register).cast())
    }

    fn unregister(&self, start: u64, len: u64) -> io::Result<()> {
        let mut arg = Range { start, len };
        self.ioctl(UFFDIO_UNREGISTER, (&mut arg as *mut Range).cast())
    }

    fn wake(&self, start: u64, len: u64) -> io::Result<()> {
        let mut arg = Range { start, len };
        self.ioctl(UFFDIO_WAKE, (&mut arg as *mut Range).cast())
    }
}
