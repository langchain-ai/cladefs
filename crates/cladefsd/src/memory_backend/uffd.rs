// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The userfaultfd a VM process hands its memory backend: the faults it reads, and the pages it
//! installs, each by an ioctl on the descriptor (`include/uapi/linux/userfaultfd.h`).

use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd};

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
const UFFDIO_WRITEPROTECT: u64 = ioc(IOC_READ_WRITE, 0x06, size_of::<WriteProtect>());
const UFFDIO_CONTINUE: u64 = ioc(IOC_READ_WRITE, 0x07, size_of::<Continue>());
/// `UFFDIO_REGISTER_MODE_WP`.
const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
/// `UFFDIO_COPY_MODE_WP`: the page installed write-protected.
const UFFDIO_COPY_MODE_WP: u64 = 1 << 1;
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

/// A VM process's userfaultfd, handed over.
pub(super) struct Uffd(File);

impl Uffd {
    /// `file`, checked to be a userfaultfd: its anonymous inode's.
    pub fn new(file: File) -> std::io::Result<Self> {
        let fd = format!("/proc/self/fd/{}", file.as_raw_fd());
        let is = std::fs::read_link(fd)?;
        if is.as_os_str() != "anon_inode:[userfaultfd]" {
            return Err(std::io::Error::other(format!(
                "{} in place of a userfaultfd",
                is.display()
            )));
        }
        Ok(Self(file))
    }

    /// The next page fault, waiting up to `timeout_ms` for one, or for `also` to be readable,
    /// if given. Firecracker requests no events but faults.
    ///
    /// The descriptor's file is the VM process's too, which may make it blocking: a poll of it
    /// fails then, at once, which ends the VM; and the read waits for nothing, whatever its flags
    /// (`RWF_NOWAIT`), so that no read waits for ever on a VM process gone, holding its memory.
    pub fn next(&self, timeout_ms: i32, also: Option<BorrowedFd<'_>>) -> std::io::Result<Next> {
        let pollfd = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut polls = [pollfd(self.0.as_raw_fd()), pollfd(also.map_or(-1, |fd| fd.as_raw_fd()))];
        // SAFETY: Polls the descriptors it is given; a negative one is passed over.
        match unsafe { libc::poll(polls.as_mut_ptr(), 2, timeout_ms) } {
            0 => return Ok(Next::Nothing),
            polled if polled < 0 => {
                let err = std::io::Error::last_os_error();
                return match err.kind() {
                    std::io::ErrorKind::Interrupted => Ok(Next::Nothing),
                    _ => Err(err),
                };
            }
            _ => {}
        }
        if polls[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(std::io::Error::other("the userfaultfd polls as an error: made blocking"));
        }
        if polls[0].revents & libc::POLLIN == 0 {
            return Ok(if polls[1].revents != 0 { Next::Also } else { Next::Nothing });
        }
        let mut msg = Msg::default();
        let mut iov =
            libc::iovec { iov_base: (&mut msg as *mut Msg).cast(), iov_len: size_of::<Msg>() };
        // SAFETY: Reads one message, plain data, as large as the kernel writes one, at once.
        let read = unsafe { libc::preadv2(self.0.as_raw_fd(), &mut iov, 1, -1, libc::RWF_NOWAIT) };
        if read < 0 {
            let err = std::io::Error::last_os_error();
            return match err.kind() {
                // Woken before it was read, or read by the VM process.
                std::io::ErrorKind::WouldBlock => Ok(Next::Nothing),
                _ => Err(err),
            };
        }
        if read as usize != size_of::<Msg>() || msg.event != UFFD_EVENT_PAGEFAULT {
            return Ok(Next::Nothing);
        }
        let wp = msg.flags & UFFD_PAGEFAULT_FLAG_WP != 0;
        let minor = msg.flags & UFFD_PAGEFAULT_FLAG_MINOR != 0;
        Ok(Next::Fault(Fault { address: msg.address, wp, minor }))
    }

    /// Installs the file's pages at `start`, `len` bytes, read-only in a private mapping (a store
    /// copies them in the kernel), waking what waits on them: `EEXIST` of a page there already.
    /// Write-protected if `protected`, so a disk's first store faults and marks the page dirty
    /// (board 14870).
    pub fn continue_(&self, start: u64, len: u64, protected: bool) -> std::io::Result<()> {
        let mut arg = Continue {
            range: Range { start, len },
            mode: if protected { UFFDIO_CONTINUE_MODE_WP } else { 0 },
            mapped: 0,
        };
        self.ioctl(UFFDIO_CONTINUE, (&mut arg as *mut Continue).cast())
    }

    /// Registers `[start, start + len)` in the VM's address space for `UFFDIO_REGISTER_MODE_WP`
    /// (used temporarily when freezing an unregistered `Entry::Zeros` range for cold-node reclaim
    /// or over-budget discard collapse).
    pub fn register_wp(&self, start: u64, len: u64) -> std::io::Result<()> {
        let mut arg =
            Register { range: Range { start, len }, mode: UFFDIO_REGISTER_MODE_WP, ioctls: 0 };
        self.ioctl(UFFDIO_REGISTER, (&mut arg as *mut Register).cast())
    }

    /// Unregisters `[start, start + len)` from userfaultfd so skipped `Entry::Zeros` ranges
    /// regain full THP eligibility.
    pub fn unregister(&self, start: u64, len: u64) -> std::io::Result<()> {
        let mut arg = Range { start, len };
        self.ioctl(UFFDIO_UNREGISTER, (&mut arg as *mut Range).cast())
    }

    /// Sets (`protected`) or clears write-protection on the `len` bytes at `start`, waking what
    /// waited on a write-protect fault when clearing (board 14870).
    pub fn writeprotect(&self, start: u64, len: u64, protected: bool) -> std::io::Result<()> {
        let mut arg = WriteProtect {
            range: Range { start, len },
            mode: if protected { UFFDIO_WRITEPROTECT_MODE_WP } else { 0 },
        };
        self.ioctl(UFFDIO_WRITEPROTECT, (&mut arg as *mut WriteProtect).cast())
    }

    /// Installs a private copy of `bytes` at `start`, waking what waits on it; write-protected if
    /// `protected`, in a range registered so: a disk's, whose writes the kernel tracks (board
    /// 14870), where an unprotected copy would be taken for one the guest wrote.
    pub fn copy(&self, start: u64, bytes: &[u8], protected: bool) -> std::io::Result<()> {
        let mut arg = Copy {
            dst: start,
            src: bytes.as_ptr() as u64,
            len: bytes.len() as u64,
            mode: if protected { UFFDIO_COPY_MODE_WP } else { 0 },
            copy: 0,
        };
        self.ioctl(UFFDIO_COPY, (&mut arg as *mut Copy).cast())
    }

    /// Wakes what faulted on the `len` bytes at `start`, which retries its access.
    pub fn wake(&self, start: u64, len: u64) -> std::io::Result<()> {
        let mut arg = Range { start, len };
        self.ioctl(UFFDIO_WAKE, (&mut arg as *mut Range).cast())
    }

    fn ioctl(&self, request: u64, arg: *mut libc::c_void) -> std::io::Result<()> {
        // SAFETY: An ioctl of the userfaultfd's, with the argument its request takes.
        if unsafe { libc::ioctl(self.0.as_raw_fd(), request as _, arg) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}
