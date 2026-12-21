// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The userfaultfd a VM process hands its memory backend: the faults it reads, and the pages it
//! installs, protects and wakes (`include/uapi/linux/userfaultfd.h`).
//!
//! The memory backend reaches it through [`Userfaultfd`] alone, so that a simulated VM's can stand
//! in for a VM process's (board 17735). [`Kernel`] is the kernel's: each call an ioctl on the
//! descriptor the VM process handed over.

use super::error::Error;
use cladefs_core::pages::page_size;
use std::collections::VecDeque;
// VM userfaultfd descriptor runs outside the simulation.
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_EVENT_FORK: u8 = 0x13;
const UFFD_PAGEFAULT_FLAG_WP: u64 = 1 << 1;
const UFFD_PAGEFAULT_FLAG_MINOR: u64 = 1 << 2;

/// Maximum page faults buffered while draining userfaultfd events (`UFFD_FEATURE_EVENT_REMAP`)
/// during a handshake, live `Map` wait, or `EAGAIN` retry.
pub(super) const MAX_PENDING_FAULTS: usize = 4096;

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

/// `struct uffd_msg` pagefault payload (`arg.pagefault`).
#[repr(C)]
#[derive(Clone, Copy)]
struct PagefaultArg {
    flags: u64,
    address: u64,
    ptid: u32,
    reserved4: u32,
}

/// `struct uffd_msg` event-specific union (`arg`).
#[repr(C)]
#[derive(Clone, Copy)]
union MsgArg {
    pagefault: PagefaultArg,
    fork_ufd: u32,
}

/// `struct uffd_msg` (`include/uapi/linux/userfaultfd.h`).
#[repr(C)]
struct Msg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg: MsgArg,
}

impl Default for Msg {
    fn default() -> Self {
        Self {
            event: 0,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            arg: MsgArg { pagefault: PagefaultArg { flags: 0, address: 0, ptid: 0, reserved4: 0 } },
        }
    }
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
    /// A non-pagefault event (e.g. `UFFD_EVENT_REMAP`, `UFFD_EVENT_REMOVE`, `UFFD_EVENT_UNMAP`,
    /// `UFFD_EVENT_FORK`) was read and acknowledged in the kernel.
    Event,
    /// The other descriptor waited on is readable.
    Also,
    /// Nothing was ready (timeout, `WouldBlock`, or `Interrupted`).
    Nothing,
}

/// Outcome of a single `UFFDIO_ZEROPAGE`, `UFFDIO_COPY`, or `UFFDIO_CONTINUE` ioctl.
///
/// Linux's `userfaultfd_{copy,zeropage,continue}` returns `-EAGAIN` both when no pages were
/// installed (`ctx->mmap_changing != 0` or a transient page-table race, leaving the output count
/// `<= 0`) and when a multi-page request stopped partway through (`0 < count < len`, with the
/// installed prefix already woken unless `DONTWAKE` was set). Exposing the exact outcome forces
/// every caller through [`Ops`] (or explicit progress/event-drain handling) rather than discarding
/// the kernel's partial count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FillOutcome {
    /// The whole requested range was installed.
    Done,
    /// `EAGAIN` with `copied` bytes installed (`0 <= copied < len`, page-aligned). When
    /// `copied == 0`, the caller must drain pending userfaultfd events before retrying.
    Again { copied: u64 },
    /// `EEXIST`: the first page of the range was already present (0 bytes installed).
    Exists,
}

/// How a page is installed ([`Userfaultfd::copy_once`], [`Userfaultfd::continue_once`]).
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
    /// The next message on the userfaultfd, waiting up to `timeout_ms` for one, or for `also` to
    /// be readable, if given. Non-pagefault events (`UFFD_EVENT_REMAP`, etc.) return
    /// [`Next::Event`] so callers draining events on `EAGAIN` know an event was acknowledged.
    fn next(&self, timeout_ms: i32, also: Option<BorrowedFd<'_>>) -> io::Result<Next>;

    /// Issues one `UFFDIO_ZEROPAGE` ioctl mapping the kernel zero page into `[start, start + len)`
    /// and waking waiters, preserving the kernel's `zeropage` progress count on `EAGAIN`.
    fn zero_once(&self, start: u64, len: u64) -> io::Result<FillOutcome>;

    /// Issues one `UFFDIO_COPY` ioctl installing a private copy of `bytes` at `start`, preserving
    /// the kernel's `copy` progress count on `EAGAIN`.
    fn copy_once(&self, start: u64, bytes: &[u8], install: Install) -> io::Result<FillOutcome>;

    /// Issues one `UFFDIO_CONTINUE` ioctl installing the file's pages at `[start, start + len)`,
    /// preserving the kernel's `mapped` progress count on `EAGAIN`.
    fn continue_once(&self, start: u64, len: u64, install: Install) -> io::Result<FillOutcome>;

    /// Issues one `UFFDIO_WRITEPROTECT` ioctl setting (`protected`) or clearing write-protection on
    /// `[start, start + len)`. Returns `Ok(true)` when applied, or `Ok(false)` on `EAGAIN`
    /// (`ctx->mmap_changing != 0`, zero pages modified).
    fn writeprotect_once(&self, start: u64, len: u64, protected: bool) -> io::Result<bool>;

    /// Registers `[start, start + len)` in the VM's address space for write-protection faults
    /// (`UFFDIO_REGISTER_MODE_WP`): used a while to freeze an unregistered `Entry::Zeros` range
    /// for cold-node reclaim or an over-budget discard's collapse.
    fn register_wp(&self, start: u64, len: u64) -> io::Result<()>;

    /// Unregisters `[start, start + len)`, so that skipped `Entry::Zeros` ranges regain full THP
    /// eligibility.
    fn unregister(&self, start: u64, len: u64) -> io::Result<()>;

    /// Wakes what faulted on the `len` bytes at `start`, which retries its access.
    fn wake(&self, start: u64, len: u64) -> io::Result<()>;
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

    fn zero_once(&self, _start: u64, _len: u64) -> io::Result<FillOutcome> {
        Err(Self::err())
    }

    fn copy_once(&self, _start: u64, _bytes: &[u8], _install: Install) -> io::Result<FillOutcome> {
        Err(Self::err())
    }

    fn continue_once(&self, _start: u64, _len: u64, _install: Install) -> io::Result<FillOutcome> {
        Err(Self::err())
    }

    fn writeprotect_once(&self, _start: u64, _len: u64, _protected: bool) -> io::Result<bool> {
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

/// Converts a raw `UFFDIO_{ZEROPAGE,COPY,CONTINUE}` ioctl result and its output counter
/// (`zeropage`, `copy`, or `mapped`) into a [`FillOutcome`].
fn finish_fill(res: io::Result<()>, count: i64, len: u64) -> io::Result<FillOutcome> {
    match res {
        Ok(()) => Ok(FillOutcome::Done),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(FillOutcome::Exists),
        Err(err) if err.raw_os_error() == Some(libc::EAGAIN) => {
            if count <= 0 {
                return Ok(FillOutcome::Again { copied: 0 });
            }
            let copied = count as u64;
            if !copied.is_multiple_of(page_size()) {
                return Err(io::Error::other(format!(
                    "userfaultfd reported unaligned partial count {copied}"
                )));
            }
            if copied >= len {
                return Ok(FillOutcome::Done);
            }
            Ok(FillOutcome::Again { copied })
        }
        Err(err) => Err(err),
    }
}

/// Resilient userfaultfd operation driver: resumes partial `EAGAIN` progress from the kernel's
/// reported byte count, drains pending non-cooperative events (preserving queued page faults in
/// `pending_faults`) on zero-progress `EAGAIN`, handles `EEXIST` without overwriting present
/// pages, and enforces cancellation/peer-gone/deadline bounds.
pub(super) struct Ops<'a> {
    uffd: &'a dyn Userfaultfd,
    pending_faults: &'a mut VecDeque<Fault>,
    deadline: Instant,
    check_stop: &'a mut dyn FnMut() -> Result<(), Error>,
}

impl<'a> Ops<'a> {
    pub(super) fn new(
        uffd: &'a dyn Userfaultfd,
        pending_faults: &'a mut VecDeque<Fault>,
        deadline: Instant,
        check_stop: &'a mut dyn FnMut() -> Result<(), Error>,
    ) -> Self {
        Self { uffd, pending_faults, deadline, check_stop }
    }

    fn push_fault(&mut self, fault: Fault) -> Result<(), Error> {
        if self.pending_faults.len() >= MAX_PENDING_FAULTS {
            return Err(Error::protocol(format!(
                "too many pending faults ({MAX_PENDING_FAULTS}) while draining userfaultfd"
            )));
        }
        self.pending_faults.push_back(fault);
        Ok(())
    }

    /// Maximum messages drained in one non-blocking sweep before yielding back to the retry loop
    /// so a hostile VMM flooding `UFFD_EVENT_REMOVE`/`REMAP` cannot hold the backend thread past
    /// `self.deadline` or ignore daemon drain / peer-gone.
    const MAX_DRAIN_PER_SWEEP: usize = 256;

    /// Non-blockingly drains queued messages from `self.uffd`, preserving page faults in
    /// `self.pending_faults` so no vCPU is lost and returning `true` if at least one non-fault
    /// event (`UFFD_EVENT_REMAP`, etc.) was acknowledged.
    fn drain_events(&mut self) -> Result<bool, Error> {
        let mut saw_event = false;
        for _ in 0..Self::MAX_DRAIN_PER_SWEEP {
            (self.check_stop)()?;
            if Instant::now() >= self.deadline {
                return Err(Error::io(
                    "userfaultfd EAGAIN timed out",
                    io::Error::from_raw_os_error(libc::EAGAIN),
                ));
            }
            match self
                .uffd
                .next(0, None)
                .map_err(|err| Error::io("draining userfaultfd events", err))?
            {
                Next::Fault(fault) => self.push_fault(fault)?,
                Next::Event => saw_event = true,
                Next::Also | Next::Nothing => break,
            }
        }
        Ok(saw_event)
    }

    /// Serves any pending userfaultfd events that caused zero-progress `EAGAIN` (e.g.
    /// `ctx->mmap_changing > 0` during `mremap`) and waits briefly for the kernel state to clear,
    /// stopping immediately if the daemon drains, the peer goes away, or `self.deadline` expires.
    pub(super) fn wait_for_eagain_clear(
        &mut self,
        zero_progress_retries: &mut u32,
    ) -> Result<(), Error> {
        (self.check_stop)()?;
        let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(Error::io(
                "userfaultfd EAGAIN timed out",
                io::Error::from_raw_os_error(libc::EAGAIN),
            ));
        };
        let saw_event = self.drain_events()?;
        *zero_progress_retries = zero_progress_retries.saturating_add(1);
        if saw_event || *zero_progress_retries <= 4 {
            // Yield so either a just-unblocked VMM thread finishes `atomic_dec(&ctx->mmap_changing)`
            // or a transient page-table race (`pte_offset_map_lock == NULL`) clears without a 1 ms
            // poll stall.
            std::thread::yield_now();
            return Ok(());
        }
        let backoff_ms = (1u64 << (*zero_progress_retries - 5).min(4)).min(10);
        let wait_ms =
            remaining.min(Duration::from_millis(backoff_ms)).as_millis().clamp(1, 10) as i32;
        match self
            .uffd
            .next(wait_ms, None)
            .map_err(|err| Error::io("waiting for userfaultfd events", err))?
        {
            Next::Fault(fault) => {
                self.push_fault(fault)?;
                // `userfaultfd_ctx_read` delivers `fault_pending_wqh` before `event_wqh`, so a
                // pending `UFFD_EVENT_REMAP` may sit right behind this fault.
                let _saw_more = self.drain_events()?;
                std::thread::yield_now();
            }
            Next::Event => {
                let _saw_more = self.drain_events()?;
                std::thread::yield_now();
            }
            Next::Also | Next::Nothing => {}
        }
        Ok(())
    }

    /// Maps the kernel zero page across `[start, start + len)`, resuming from partial `EAGAIN`
    /// counts, draining pending events on zero-progress `EAGAIN`, waking already-present (`EEXIST`)
    /// pages, and splitting across adjacent VMAs if a multi-page request returns `ENOENT`.
    pub(super) fn zero(&mut self, start: u64, len: u64, what: &str) -> Result<(), Error> {
        let ps = page_size();
        if !len.is_multiple_of(ps) {
            return Err(Error::internal(format!(
                "{what}: unaligned zero length {len} at {start:#x}"
            )));
        }
        let mut done = 0u64;
        let mut zero_progress_retries = 0u32;
        let mut single_page = false;
        while done < len {
            let remaining = len - done;
            let step = if single_page { ps } else { remaining };
            let cur = start + done;
            match self.uffd.zero_once(cur, step) {
                Ok(FillOutcome::Done) => {
                    done += step;
                    zero_progress_retries = 0;
                }
                Ok(FillOutcome::Again { copied }) if copied > 0 => {
                    if copied > step || !copied.is_multiple_of(ps) {
                        return Err(Error::internal(format!(
                            "{what}: invalid partial zero count {copied} of {step} at {cur:#x}"
                        )));
                    }
                    done += copied;
                    zero_progress_retries = 0;
                }
                Ok(FillOutcome::Again { .. }) => {
                    self.wait_for_eagain_clear(&mut zero_progress_retries)?;
                }
                Ok(FillOutcome::Exists) => {
                    // `UFFDIO_ZEROPAGE` always wakes (mode=0); `-EEXIST` returns before
                    // `wake_userfault`, so wake any thread parked on this page.
                    self.uffd.wake(cur, ps).map_err(|err| Error::io(what.to_owned(), err))?;
                    done += ps;
                    zero_progress_retries = 0;
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) && step > ps => {
                    single_page = true;
                }
                Err(err) => return Err(Error::io(what.to_owned(), err)),
            }
        }
        Ok(())
    }

    /// Copies `bytes` into `[start, start + bytes.len())`, resuming from partial `EAGAIN` counts,
    /// draining pending events on zero-progress `EAGAIN`, skipping already-present (`EEXIST`)
    /// pages (waking them when `install.wake` is true), and splitting across adjacent VMAs if a
    /// multi-page request returns `ENOENT`.
    pub(super) fn copy(
        &mut self,
        start: u64,
        bytes: &[u8],
        install: Install,
        what: &str,
    ) -> Result<(), Error> {
        let ps = page_size();
        let ps_usize = ps as usize;
        if !bytes.len().is_multiple_of(ps_usize) {
            return Err(Error::internal(format!(
                "{what}: unaligned copy length {} at {start:#x}",
                bytes.len()
            )));
        }
        let mut done = 0usize;
        let mut zero_progress_retries = 0u32;
        let mut single_page = false;
        while done < bytes.len() {
            let remaining = bytes.len() - done;
            let step = if single_page { ps_usize } else { remaining };
            let cur = start + done as u64;
            match self.uffd.copy_once(cur, &bytes[done..done + step], install) {
                Ok(FillOutcome::Done) => {
                    done += step;
                    zero_progress_retries = 0;
                }
                Ok(FillOutcome::Again { copied }) if copied > 0 => {
                    let copied_usize = usize::try_from(copied).unwrap_or(usize::MAX);
                    if copied_usize > step || !copied.is_multiple_of(ps) {
                        return Err(Error::internal(format!(
                            "{what}: invalid partial copy count {copied} of {step} at {cur:#x}"
                        )));
                    }
                    done += copied_usize;
                    zero_progress_retries = 0;
                }
                Ok(FillOutcome::Again { .. }) => {
                    self.wait_for_eagain_clear(&mut zero_progress_retries)?;
                }
                Ok(FillOutcome::Exists) => {
                    if install.wake {
                        self.uffd.wake(cur, ps).map_err(|err| Error::io(what.to_owned(), err))?;
                    }
                    done += ps_usize;
                    zero_progress_retries = 0;
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) && step > ps_usize => {
                    single_page = true;
                }
                Err(err) => return Err(Error::io(what.to_owned(), err)),
            }
        }
        Ok(())
    }

    /// Sets (`protected`) or clears write-protection on `[start, start + len)`, draining pending
    /// userfaultfd events and retrying if `ctx->mmap_changing != 0` returns `EAGAIN`.
    pub(super) fn writeprotect(
        &mut self,
        start: u64,
        len: u64,
        protected: bool,
        what: &str,
    ) -> Result<(), Error> {
        let mut zero_progress_retries = 0u32;
        loop {
            match self.uffd.writeprotect_once(start, len, protected) {
                Ok(true) => return Ok(()),
                Ok(false) => self.wait_for_eagain_clear(&mut zero_progress_retries)?,
                Err(err) => return Err(Error::io(what.to_owned(), err)),
            }
        }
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
        if read != size_of::<Msg>() {
            return Ok(Next::Nothing);
        }
        if msg.event == UFFD_EVENT_FORK {
            // SAFETY: Kernel populated `arg.fork.ufd` for `UFFD_EVENT_FORK`, installing a new fd in
            // our table; close it so an untrusted VMM enabling `EVENT_FORK` cannot leak fds.
            let child_fd = unsafe { msg.arg.fork_ufd } as libc::c_int;
            if child_fd >= 0 {
                // SAFETY: `child_fd` was just allocated by `resolve_userfault_fork` for this event.
                unsafe { libc::close(child_fd) };
            }
            return Ok(Next::Event);
        }
        if msg.event != UFFD_EVENT_PAGEFAULT {
            return Ok(Next::Event);
        }
        // SAFETY: Kernel populated `arg.pagefault` for `UFFD_EVENT_PAGEFAULT`.
        let pf = unsafe { msg.arg.pagefault };
        let wp = pf.flags & UFFD_PAGEFAULT_FLAG_WP != 0;
        let minor = pf.flags & UFFD_PAGEFAULT_FLAG_MINOR != 0;
        Ok(Next::Fault(Fault { address: pf.address, wp, minor }))
    }

    fn zero_once(&self, start: u64, len: u64) -> io::Result<FillOutcome> {
        let mut arg = ZeroPage { range: Range { start, len }, mode: 0, zeropage: 0 };
        let res = self.ioctl(UFFDIO_ZEROPAGE, (&mut arg as *mut ZeroPage).cast());
        finish_fill(res, arg.zeropage, len)
    }

    fn copy_once(&self, start: u64, bytes: &[u8], install: Install) -> io::Result<FillOutcome> {
        let mut mode = 0;
        if !install.wake {
            mode |= UFFDIO_COPY_MODE_DONTWAKE;
        }
        if install.protected {
            mode |= UFFDIO_COPY_MODE_WP;
        }
        let len = bytes.len() as u64;
        let mut arg = Copy { dst: start, src: bytes.as_ptr() as u64, len, mode, copy: 0 };
        let res = self.ioctl(UFFDIO_COPY, (&mut arg as *mut Copy).cast());
        finish_fill(res, arg.copy, len)
    }

    fn continue_once(&self, start: u64, len: u64, install: Install) -> io::Result<FillOutcome> {
        let mut mode = 0;
        if !install.wake {
            mode |= UFFDIO_CONTINUE_MODE_DONTWAKE;
        }
        if install.protected {
            mode |= UFFDIO_CONTINUE_MODE_WP;
        }
        let mut arg = Continue { range: Range { start, len }, mode, mapped: 0 };
        let res = self.ioctl(UFFDIO_CONTINUE, (&mut arg as *mut Continue).cast());
        finish_fill(res, arg.mapped, len)
    }

    fn writeprotect_once(&self, start: u64, len: u64, protected: bool) -> io::Result<bool> {
        let mut arg = WriteProtect {
            range: Range { start, len },
            mode: if protected { UFFDIO_WRITEPROTECT_MODE_WP } else { 0 },
        };
        match self.ioctl(UFFDIO_WRITEPROTECT, (&mut arg as *mut WriteProtect).cast()) {
            Ok(()) => Ok(true),
            Err(err) if err.raw_os_error() == Some(libc::EAGAIN) => Ok(false),
            Err(err) => Err(err),
        }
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
