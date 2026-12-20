// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A DAX window's second stage in host memory that a hypervisor follows, such as the memory
//! backing a KVM memory slot, whose faults userfaultfd reports.
//!
//! Nothing here is particular to a VMM: any whose hypervisor maps guest memory from host memory
//! and follows the host's mappings of it can hand the memory over.
//!
//! KVM maps a guest's memory from the host memory backing its memory slot, and follows changes to
//! the host's mappings. On arm64 it reports a fault it cannot resolve there only as `EFAULT`, with
//! no address, so the memory must never fault that way. What the window has not mapped, or maps
//! read-only, is instead registered with userfaultfd, which stops the faulting thread (a vCPU, or
//! KVM on its behalf) and reports the address:
//!
//! - An unmapped page is anonymous memory registered for missing faults.
//! - A mapped page maps the window's page again, read-write, from physical memory
//!   (a memfd, which the process that owns the kernel may share with this one), registered for
//!   write-protect faults, and write-protected, as the window maps every page read-only.
//!
//! cladefs: a page the window maps is installed so as the guest first touches it, not as the window
//! maps it (backlog doc-13: a `MAP` names pages, their first touch installs them): until then it
//! is left out, as a page past the budget is (below), which a fault installs as the window names
//! it then, under the lock the window's changes take. So a change of a page never touched takes
//! nothing away, and flushes nothing; a page the guest writes to first, made private, has its
//! private copy put in place of nothing (TASK-276.6). Only what the guest asks for to read next
//! (doc-4's `MAP_PREFAULT`, [`UffdSecondStage::prefault`]) is installed ahead of its accesses.
//!
//! A fault thread passes the faults to the window, which maps the page (and so maps it here), and
//! wakes the faulting thread. It resolves faults concurrently, as futures it polls as they make
//! progress, so that a fault waiting for Fxfs's pager does not hold up the others. A fault the
//! window cannot resolve is fatal: the faulting thread cannot go on.
//!
//! A fault's access is not always the guest's. x86 KVM hands a fault it cannot resolve without
//! waiting, as it cannot one userfaultfd reports, to a worker that faults the page in for writing
//! (`async_pf_execute`), and lets the vCPU retry its own access once the page is in. So a write to
//! a page a window that doesn't copy on write maps, read-only, is resolved as a read, and the page
//! made read-only here, so that the worker's write fails and the vCPU's own access decides.
//!
//! cladefs: a window that copies on write (backlog doc-13) makes a page private for a store
//! instruction, here, a copy of the page the window names there, read from its arena under the
//! lock the window's changes take (doc-26), which a load mustn't: the worker's write, of a page not
//! here, is a load's as much as a store's. So a fault for writing is the guest's if it write-protected the page here,
//! as a load of a page here takes no fault, and if the faulting thread is one of the guest's own
//! (its vCPUs', [`guest_thread_started`]); a worker's write is resolved as a load, the page made
//! read-only here so that the worker's write fails: of a page not here, and of one write-protected
//! here, as the page a vCPU's load found not here may be installed before the worker runs, by
//! another fault, a probe or a map (TASK-191). A guest makes a page private before it writes to it
//! (doc-13), so no write of its comes through a worker. The vCPU's own access decides: a load is
//! made; a write fails, `KVM_RUN` with `EFAULT`, and the VMM, which retries it, says so
//! ([`guest_access_failed`]), which lifts the restrictions such writes made: the write, retried,
//! write-protected here now, faults as one.
//!
//! Nor is a fault always for a page the guest still maps. While the worker faults the page in, the
//! vCPU runs on, taking the guest's interrupts, and the guest may unmap the page meanwhile; once the worker is done, KVM faults the page
//! again itself, before the vCPU next runs (`kvm_arch_async_page_ready`). A fault on a page the
//! window maps nothing at withholds the page, which is made inaccessible here, so that the fault
//! fails with `EFAULT`, which KVM drops. The guest's own access, made only to pages it maps, would
//! fail as KVM's run of the vCPU does, which the VMM gives up on. The window gives the page back
//! when it maps it anew (`SecondStage::window_mapped`): the kernel maps a page here only once a
//! fault brings it in, which a page withheld would never take.
//!
//! A page restricted by a fault, made read-only for a write the window refuses or withheld, is
//! restricted by the fault thread beside the window's own changes to the memory: only between
//! them, and only as the page was when it faulted. Restricted midway through a change, it would
//! leave memory accessible that is not yet registered; restricted once the page has changed, it
//! would refuse the new page's writes, or withhold a page mapped.
//!
//! Changing a page's mapping here replaces its memory, which takes several system calls, and a
//! fault between them finds memory not yet registered. Until it is registered, new memory is
//! inaccessible, or read-only where a write would go untracked, so that such a fault fails with
//! `EFAULT` rather than resolving wrongly: a page of zeros faulted in, or a write not dirtying its
//! page. A VMM must then let the guest retry its access, as cladefs's Firecracker retries a vCPU's
//! `KVM_RUN` that fails with `EFAULT` for a moment, giving up on one that keeps failing
//! ([`AccessFailures`](crate::AccessFailures)).
//!
//! Each run of pages mapped here, consecutive pages of one arena's memory, is a mapping of the
//! process's own, of which Linux allows `vm.max_map_count` (65,530 by default); a window's pages
//! scattered over its arenas would take one each (TASK-12). The process's windows share a budget
//! of runs installed, half of what the process may map beyond what it keeps for itself
//! ([`Mappings`]), each an equal share of it; a page a fault restricts, read-only or withheld,
//! splitting the mapping it is in as a run does, counts as one. Before a change that may take
//! more, the stage makes room in its share: it leaves out the runs installed or faulted on longest
//! ago, memory registered for missing faults again, whose pages it remembers, and installs one
//! again, as it was, when the guest faults on it, without the window; and then, if it must, lifts
//! the restrictions made longest ago, which a fault on the page makes again. The window's mappings
//! are unchanged. cladefs: each window's budget the whole process's once, a VM process with two,
//! its memory's and an extent device's, could take twice what it may map, and restrictions and
//! the runs a `MAP_PREFAULT` installs counted only after the fact, if at all, a guest's accesses
//! could take its VM process past it, which the kernel refuses with `ENOMEM`, and the stage
//! panics for (board 8493).
//!
//! cladefs: the private pages of a window that copies on write (backlog doc-13) are none of those
//! runs. Its memory where nothing is installed is not anonymous but its private memory
//! ([`PrivateMemory`]): an object as large as the window, laid out as the window is, mapped shared
//! at the window's offsets, of which only the private pages are filled, so that the rest faults as
//! anonymous memory would. A page made private is filled there, its source's bytes written to the
//! object, and the memory around it mapped over the run installed at it, if one is: it merges with
//! the memory around it, however many private pages there are, one mapping between two runs
//! installed; a trim never leaves it out, as it leaves out runs alone. A private page that goes is
//! emptied once nothing maps it any more: its memory, written as the object's and never through a
//! mapping, has no page table entry but where the window maps it, which the change takes away with
//! the rest, so that emptying it flushes no TLB (TASK-276.6). Each held its own mapping of an
//! arena's page once, and a VM writing more pages than the budget had them left out and installed
//! again by the thousand, the fault thread trimming in place of serving faults (r544: 110,857
//! private pages against a budget of some 30,000 runs).
//!
//! The userfaultfd must handle faults taken in the kernel, such as KVM's. It is made through
//! `/dev/userfaultfd` alone, which the process needs read and write access to: never by the system
//! call, `userfaultfd(2)`, which the `vm.unprivileged_userfaultfd` sysctl would allow, as the VMM's
//! seccomp filter refuses it, killing the process for it, where a device it cannot open is an error
//! saying so (TASK-308).

use super::{Access, Anew, Faults, Prefault, Private, SecondStage};
use crate::error::{Errno, Error, Result};
use crate::pages::page_size;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
// Userfaultfd runs VMM guest memory handling outside the simulation.
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, Wake, Waker};

#[cfg(feature = "shuttle")]
use shuttle::sync::Mutex;
#[cfg(not(feature = "shuttle"))]
use std::sync::Mutex;

mod ioctl;
mod pages;
mod rules;
mod syscalls;

use ioctl::*;
use pages::*;
use rules::*;

pub use ioctl::userfaultfd_accessible;
#[cfg(test)]
pub use pages::host_max_map_count;
pub use pages::{Mappings, TakenCounts, budget};
pub use rules::{
    Rules, describe_windows, guest_access_failed, guest_thread, guest_thread_ended,
    guest_thread_started,
};
pub use syscalls::{HostMemory, Memories, Memory, Syscalls};

/// A DAX window's second stage in host memory that a hypervisor follows. See the module docs.
pub struct UffdSecondStage<H: HostMemory = Syscalls> {
    base: usize,
    size: usize,
    /// Logical sub-page alignment in bytes (normally [`super::map_unit()`], 4 KiB). When smaller
    /// than the host page size (e.g. 4 KiB on a 16 KiB arm64 host), private state is tracked per
    /// `unit`-sized sub-page in [`PageChanges::private_mask`].
    unit: usize,
    /// What changes the memory: system calls, but in tests.
    host: H,
    /// Physical memory, which the window's pages are mapped from.
    memories: Memories,
    /// The hypervisor, told of the pages mapped here, if it maps them ahead of the guest.
    prefault: Option<Arc<dyn Prefault>>,
    /// What the window has done to each page here, held while it makes a change: a page a fault
    /// restricts, as a write the window refuses makes it read-only, waits for a change being made,
    /// and is restricted only if it hasn't changed since the fault.
    pages: Mutex<Pages>,
    /// cladefs: the mappings its process's windows share (see the module docs, board 8493).
    mappings: Arc<Mappings>,
    /// The runs of pages, and the pages a fault restricted, it keeps at most: its share of the
    /// mappings, which it is told as windows come and go, under its pages' lock
    /// ([`Mappings::share`]).
    share: AtomicUsize,
    /// cladefs: what tells of its share once it changed, its VM process's daemon, as the daemon's
    /// metrics show it (board 10098): told outside the mappings' lock ([`Share::told`]).
    on_shared: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// cladefs: the changes that took access away from pages it had installed (TASK-91.16).
    taken: Taken,
    /// cladefs: its window's private memory, if the window copies on write (backlog doc-13): a
    /// worker's write of a page not here is resolved as a load then (see the module docs).
    private: OnceLock<PrivateMemory>,
    /// cladefs: the runs of private pages it made, each at once, their pages, and the nanoseconds
    /// they took it (TASK-164.10, [`Self::private_costs`]).
    copies: [AtomicU64; 3],
    /// cladefs: whether every write is the guest's, a VM's memory's window's
    /// ([`Self::writes_are_guests`]).
    process_writes: std::sync::atomic::AtomicBool,
    /// cladefs: when it was made, which its pages' last changes are told from
    /// ([`describe_windows`]).
    start: std::time::Instant,
    /// cladefs: what it is doing to its memory, if anything, and since when
    /// ([`describe_windows`]).
    busy: Busy,
}

/// cladefs: the private memory of a window that copies on write (backlog doc-13; see the module
/// docs): a memory object of the window's size, the window's memory where nothing is installed, at
/// the window's offsets, which holds the private pages alone. Its pages are filled as the object's
/// ([`HostMemory::fill`]), mapped only where the window maps them: filled through a mapping of
/// its own, `UFFDIO_COPY` into it, each page had a page table entry there, which emptying it took
/// a TLB flush of every CPU of the process's to take away, beside the window's (TASK-276.6).
pub struct PrivateMemory {
    fd: OwnedFd,
    /// How many private pages it holds at most, the VM's `private_max` (doc-26): a write past them
    /// is refused, and its VM stops.
    most: u64,
}

impl UffdSecondStage {
    /// Takes over the `size` bytes of host memory at `base`, replacing them with memory whose
    /// faults userfaultfd reports, as nothing is mapped yet: the window's pages are mapped there
    /// from `phys`, physical memory. `prefault`, if any, is told of the pages mapped
    /// there. It keeps as many runs of pages installed as its share of what a process the host
    /// lets make `max_map_count` mappings may keep, with its other windows ([`Mappings`]).
    ///
    /// # Safety
    ///
    /// The memory must be a page-aligned mapping that nothing else in the process uses.
    pub unsafe fn new(
        base: usize,
        size: u64,
        memories: Memories,
        prefault: Option<Arc<dyn Prefault>>,
        max_map_count: Option<u64>,
    ) -> Result<Arc<Self>, Error> {
        let mappings = Mappings::process(max_map_count);
        // SAFETY: As the caller promises.
        let stage = unsafe { Self::with_mappings(base, size, memories, prefault, mappings) }?;
        log::info!(
            "cladefs: a DAX window of {size} bytes keeps at most {} runs of pages installed, its \
             share of its process's windows', the host letting a process make {} mappings",
            stage.budget(),
            max_map_count.map_or_else(|| "any number of".to_owned(), |max| max.to_string())
        );
        Ok(stage)
    }

    /// As [`new`](Self::new), keeping its share of `mappings`.
    ///
    /// # Safety
    ///
    /// As [`new`](Self::new).
    pub unsafe fn with_mappings(
        base: usize,
        size: u64,
        memories: Memories,
        prefault: Option<Arc<dyn Prefault>>,
        mappings: Arc<Mappings>,
    ) -> Result<Arc<Self>, Error> {
        let host = Syscalls::open()?;
        // SAFETY: As the caller promises.
        unsafe { Self::with_host(base, size, host, memories, prefault, mappings) }
    }

    /// As [`new`](Self::new), for a window of this process's kernel, as tests have it.
    ///
    /// # Safety
    ///
    /// As [`new`](Self::new).
    #[cfg(test)]
    pub unsafe fn in_process(
        base: usize,
        size: u64,
        prefault: Option<Arc<dyn Prefault>>,
    ) -> Result<Arc<Self>, Error> {
        // SAFETY: As the caller promises.
        unsafe { Self::new(base, size, Memories::InProcess, prefault, host_max_map_count()) }
    }

    #[cfg(test)]
    pub unsafe fn in_process_with_unit(
        base: usize,
        size: u64,
        unit: usize,
        prefault: Option<Arc<dyn Prefault>>,
    ) -> Result<Arc<Self>, Error> {
        let mappings = Mappings::process(host_max_map_count());
        let host = Syscalls::open()?;
        // SAFETY: As the caller promises.
        unsafe {
            Self::with_host_and_unit(
                base,
                size,
                unit,
                host,
                Memories::InProcess,
                prefault,
                mappings,
            )
        }
    }

    /// cladefs: the runs of its window's private pages, by their offsets in the window, in order:
    /// the private memory's pages filled (`SEEK_DATA`, `SEEK_HOLE`), which only private pages are.
    /// None for a window that copies nothing. A VM's memory's snapshot writes them (TASK-456.3).
    pub fn private_runs(&self) -> Result<Vec<std::ops::Range<u64>>> {
        let Some(private) = self.private.get() else { return Ok(Vec::new()) };
        let fd = private.fd.as_raw_fd();
        let size = self.size as libc::off_t;
        let mut runs = Vec::new();
        let mut at: libc::off_t = 0;
        while at < size {
            // SAFETY: Plain system calls on the private memory's descriptor.
            let data = unsafe { libc::lseek(fd, at, libc::SEEK_DATA) };
            if data < 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    // No data past `at`.
                    Some(libc::ENXIO) => break,
                    _ => return Err(Errno::EIO),
                }
            }
            // SAFETY: As above.
            let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
            if hole < 0 {
                return Err(Errno::EIO);
            }
            runs.push(data as u64..(hole.min(size)) as u64);
            at = hole;
        }
        Ok(runs)
    }

    /// Serves the faults on the memory with `window`, on a thread of its own, until the returned
    /// thread is dropped.
    pub fn serve(self: &Arc<Self>, window: Arc<dyn Faults>) -> Result<FaultThread, Error> {
        assert_eq!(window.size(), self.size as u64, "the window is not the second stage's size");
        let stop = Arc::new(event_fd()?);
        let wake = Arc::new(EventFdWaker(event_fd()?));
        // cladefs: a guest's access failing, said to every stage (`guest_access_failed`).
        let lift = Arc::new(Lift::new()?);
        LIFTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(lift.clone());
        let thread_stop = stop.clone();
        let (stage, thread_lift) = (self.clone(), lift.clone());
        let thread = crate::thread::spawn("dax faults", move || {
            stage.serve_faults(&*window, &thread_stop, wake, &thread_lift)
        });
        let thread = match thread {
            Ok(thread) => thread,
            Err(err) => {
                forget_lift(&lift);
                return Err(Error::new(err));
            }
        };
        // cladefs: told of by a vCPU whose access keeps failing (`describe_windows`).
        let mut serving = SERVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        serving.retain(|stage| stage.strong_count() > 0);
        serving.push(Arc::downgrade(self));
        Ok(FaultThread { stop, lift, thread: Some(thread) })
    }

    /// Passes the memory's faults to `window` until `stop` is signalled. Faults are resolved
    /// concurrently: each is a future, which this thread polls once `wake`, its waker, signals that
    /// it can make progress, as when Fxfs's pager supplies the page it waits for. cladefs: and
    /// lifts what workers' writes restricted as `lift` is signalled ([`guest_access_failed`]).
    fn serve_faults(&self, window: &dyn Faults, stop: &File, wake: Arc<EventFdWaker>, lift: &Lift) {
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let mut faults = FuturesUnordered::new();
        let mut fds = [
            libc::pollfd { fd: self.host.uffd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.0.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: lift.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        loop {
            // Make what progress the faults can, and then wait for new faults or for a fault's
            // waker.
            while let Poll::Ready(Some(())) = faults.poll_next_unpin(&mut cx) {}
            self.busy.serving.store(0, Ordering::Relaxed);
            // SAFETY: `fds` is an array of `pollfd`s of its length.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            self.busy.serving.store(self.now() + 1, Ordering::Relaxed);
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                assert_eq!(err.kind(), std::io::ErrorKind::Interrupted, "poll userfaultfd: {err}");
                continue;
            }
            if fds[1].revents != 0 {
                return;
            }
            if fds[2].revents != 0 {
                wake.reset();
            }
            if fds[3].revents != 0 {
                lift.serve(|| self.lift_worker_restrictions());
            }
            while let Some(msg) = self.read_event() {
                if msg.event == UFFD_EVENT_PAGEFAULT {
                    faults.push(self.resolve(window, msg.address as usize, msg.flags, msg.ptid));
                }
            }
        }
    }

    /// Reads the next event, if there is one.
    fn read_event(&self) -> Option<UffdMsg> {
        let mut msg = std::mem::MaybeUninit::<UffdMsg>::uninit();
        // SAFETY: Reads one message into `msg`, which is its size.
        let read = unsafe {
            libc::read(self.host.uffd.as_raw_fd(), msg.as_mut_ptr().cast(), size_of::<UffdMsg>())
        };
        if read < 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "read userfaultfd: {err}");
            return None;
        }
        assert_eq!(read as usize, size_of::<UffdMsg>(), "short read of a userfaultfd message");
        // SAFETY: The kernel wrote a whole message.
        Some(unsafe { msg.assume_init() })
    }
}

impl<H: HostMemory> UffdSecondStage<H> {
    /// As [`new`](UffdSecondStage::new), changing the memory with `host`.
    ///
    /// # Safety
    ///
    /// As [`new`](UffdSecondStage::new), if `host` changes it.
    pub unsafe fn with_host(
        base: usize,
        size: u64,
        host: H,
        memories: Memories,
        prefault: Option<Arc<dyn Prefault>>,
        mappings: Arc<Mappings>,
    ) -> Result<Arc<Self>, Error> {
        let unit = super::map_unit() as usize;
        // SAFETY: As the caller promises.
        unsafe { Self::with_host_and_unit(base, size, unit, host, memories, prefault, mappings) }
    }

    pub unsafe fn with_host_and_unit(
        base: usize,
        size: u64,
        unit: usize,
        host: H,
        memories: Memories,
        prefault: Option<Arc<dyn Prefault>>,
        mappings: Arc<Mappings>,
    ) -> Result<Arc<Self>, Error> {
        let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
        let page_size = page_size() as usize;
        if !base.is_multiple_of(page_size)
            || size == 0
            || !size.is_multiple_of(page_size)
            || unit == 0
            || !page_size.is_multiple_of(unit)
            || (page_size / unit) as u64 > crate::pages::MAX_SUBPAGES
        {
            return Err(Error::msg("DAX window memory must be whole pages"));
        }
        let pages = WindowPages::new(size / page_size).map_err(Error::new)?;
        let for_workers = Vec::new();
        let pages = Mutex::new(Pages {
            pages,
            runs: BTreeMap::new(),
            restrictions: 0,
            anon_runs: 0,
            wp_partials: 0,
            restricted_order: VecDeque::new(),
            clock: 0,
            released: false,
            for_workers,
            private: 0,
        });
        let taken = Taken::default();
        let stage = Arc::new(Self {
            base,
            size,
            unit,
            host,
            memories,
            prefault,
            pages,
            mappings: mappings.clone(),
            // Told its share as it joins, below.
            share: AtomicUsize::new(2),
            on_shared: OnceLock::new(),
            taken,
            private: OnceLock::new(),
            copies: Default::default(),
            process_writes: std::sync::atomic::AtomicBool::new(false),
            start: std::time::Instant::now(),
            busy: Busy::default(),
        });
        stage.leave_out_untouched();
        let shares: Weak<dyn Share> = Arc::downgrade(&stage) as Weak<dyn Share>;
        mappings.join(shares);
        Ok(stage)
    }

    /// Number of logical `unit`-sized sub-pages per host page (1 on 4 KiB hosts, 4 on 16 KiB).
    fn subpages(&self) -> usize {
        page_size() as usize / self.unit
    }

    /// Bitmask with every logical sub-page of a host page set.
    fn all_subpages_mask(&self) -> u16 {
        ((1u32 << self.subpages()) - 1) as u16
    }

    /// Bitmask of the logical sub-pages of host page `at` covered by window byte range
    /// `start_off..end_off` (both multiples of `self.unit`).
    fn subpage_mask(&self, at: usize, start_off: usize, end_off: usize) -> u16 {
        let ps = page_size() as usize;
        let page_start = at * ps;
        let page_end = page_start + ps;
        let lo = (start_off.max(page_start) - page_start) / self.unit;
        let hi = (end_off.min(page_end) - page_start) / self.unit;
        debug_assert!(lo < hi && hi <= self.subpages());
        (((1u32 << (hi - lo)) - 1) << lo) as u16
    }

    /// Replaces the VMA of one host page at `addr` with unfilled anonymous memory registered for
    /// missing faults, without touching [`PrivateMemory`]: used when a partially-private host page
    /// becomes stale so the next access traps into userfaultfd to refresh its non-private
    /// sub-pages.
    fn mark_stale_vma(&self, addr: usize) {
        let page_size = page_size() as usize;
        let writable = libc::PROT_READ | libc::PROT_WRITE;
        let prot = if rules().register_before_accessible { libc::PROT_NONE } else { writable };
        self.host.map(addr, page_size, prot, Memory::Anonymous);
        self.host.register(addr, page_size, UFFDIO_REGISTER_MODE_MISSING);
        self.host.protect(addr, page_size, writable);
    }

    /// Maps `base_memory` (`PrivateMemory`) back at host page `addr`, write-protected when
    /// `want_wp` is true (so a subsequent guest write on a partially-private `MemoryCell` page
    /// traps into userfaultfd and promotes `private_mask`), and wakes any waiting fault thread.
    fn map_private_vma(&self, addr: usize, want_wp: bool) {
        let page_size = page_size() as usize;
        let writable = libc::PROT_READ | libc::PROT_WRITE;
        if want_wp {
            self.host.map(addr, page_size, libc::PROT_READ, self.base_memory(addr));
            self.host.register(
                addr,
                page_size,
                UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_WP,
            );
            if !rules().write_protect_before_writable {
                self.host.protect(addr, page_size, writable);
            }
            self.host.write_protect(addr, page_size);
            if rules().write_protect_before_writable {
                self.host.protect(addr, page_size, writable);
            }
        } else {
            self.host.map(addr, page_size, writable, self.base_memory(addr));
            self.host.register(addr, page_size, UFFDIO_REGISTER_MODE_MISSING);
        }
        self.host.wake(addr, page_size);
    }

    /// cladefs: leaves the whole window out, as a window that maps nothing yet and faults nothing
    /// yet, made or about to copy on write, is: its pages' changes as they begin, each mapping
    /// nothing, none written, where an unmap of the window counted a change of each page, which
    /// took the whole window's changes' memory, 768 MiB of a 64 GiB window's (TASK-227).
    fn leave_out_untouched(&self) {
        debug_assert!(
            self.pages.lock().unwrap().runs.is_empty(),
            "a window left out untouched maps runs"
        );
        self.leave_out(self.base, self.size);
    }

    /// cladefs: its window copies on write (backlog doc-13), from now on, holding `most` private
    /// pages at most, one at least, as many as it has pages at most (doc-26: the VM process bounds
    /// them, not the daemon): told before the window is made, as it faults nothing before then.
    /// Its memory, all of it, is its private memory from now on, none of it filled, which faults
    /// as the anonymous memory it replaces did (see the module docs).
    pub fn copy_on_write(&self, most: u64) -> Result<(), Error> {
        let pages = (self.size as u64) / page_size();
        if most == 0 || most > pages {
            return Err(Error::new(Errno::EINVAL));
        }
        let fd = self.host.private_memory(self.size).map_err(Error::new)?;
        if self.private.set(PrivateMemory { fd, most }).is_err() {
            return Err(Error::msg("the window copies on write already"));
        }
        self.leave_out_untouched();
        Ok(())
    }

    /// The runs of pages it keeps installed at most, with the pages a fault restricted: its share
    /// of its process's windows' ([`Mappings`]). cladefs: which its VM process tells the daemon of
    /// (TASK-111.5), as the window is made, and again as it changes ([`Self::on_shared`]).
    pub fn budget(&self) -> usize {
        self.share.load(Ordering::Relaxed)
    }

    /// cladefs: has `told` called each time it is told its share anew from now on, as another
    /// window of its process comes or goes ([`Mappings`]): outside the mappings' lock, and any of
    /// its own (board 10098). Once.
    pub fn on_shared(&self, told: impl Fn() + Send + Sync + 'static) {
        let set = self.on_shared.set(Box::new(told));
        assert!(set.is_ok(), "a window's share told of twice over");
    }

    /// cladefs: the runs of pages it has installed now, each a mapping of the process's, which
    /// [`budget`](Self::budget) bounds (TASK-111.5).
    pub fn installed(&self) -> u64 {
        self.pages.lock().unwrap().runs.len() as u64
    }

    /// cladefs: how many of its pages are private (backlog doc-13): none unless it copies on write.
    /// A snapshot of its VM is refused while any is (doc-26), and its daemon's metrics show them.
    pub fn private_pages(&self) -> u64 {
        self.pages.lock().unwrap().private
    }

    /// cladefs: the runs of private pages it made so far, each at once, their pages, and the
    /// nanoseconds they took it, which its VM process tells the daemon of (`STAGE_PRIVATE_COUNTS`,
    /// TASK-164.10).
    pub fn private_costs(&self) -> [u64; 3] {
        self.copies.each_ref().map(|count| count.load(Ordering::Relaxed))
    }

    /// cladefs: makes every write the guest's, whoever's: a VM's memory's window (TASK-456.3),
    /// which the VMM's threads write too, restoring devices and emulating them, and whose pages its
    /// memory cell installs ahead of the guest's touches, a tree node of them as its first page
    /// faults (`memory_cell`): a load of a page installed takes no fault here, KVM finding it
    /// present, so a write that faults is the guest's but on that first page, which KVM may hand to
    /// x86's asynchronous page fault worker, whose fault is a write whatever the vCPU's access, a
    /// load's too (docs/research/kvm-async-pf-and-shared-guest-memory.md). That page is made
    /// private, at most one of each node's, rather than restricted for the worker until the vCPU's
    /// own access says what it was: lifted at any vCPU's failure, restrictions raced the worker's
    /// retry, which made nearly every page a guest touched private, and left a write refused until
    /// its VMM gave up (exit 159).
    pub fn writes_are_guests(&self) {
        self.process_writes.store(true, Ordering::Relaxed);
    }

    /// cladefs: whether thread `thread`'s write is the guest's: its own, or any write of a VM's
    /// memory's window's ([`Self::writes_are_guests`]).
    fn guest_writes(&self, thread: u32) -> bool {
        is_guests(thread) || self.process_writes.load(Ordering::Relaxed)
    }

    /// cladefs: whether its window copies on write (backlog doc-13).
    pub fn copying(&self) -> bool {
        self.private.get().is_some()
    }

    /// cladefs: the time from its start, in nanoseconds.
    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    /// cladefs: the memory where the window installs nothing, at `addr`: its private memory, if it
    /// copies on write (see the module docs), or anonymous memory.
    fn base_memory(&self, addr: usize) -> Memory {
        match self.private.get() {
            Some(private) => {
                let offset = (addr - self.base) as u64;
                Memory::File { fd: private.fd.as_raw_fd(), offset, shared: true }
            }
            None => Memory::Anonymous,
        }
    }

    /// cladefs: empties the private pages of `runs`, ranges of pages that went: the memory around
    /// them, mapped there anew, faults again, as their private memory is unfilled.
    fn empty_private(&self, runs: &[std::ops::Range<usize>]) {
        let Some(private) = self.private.get() else { return };
        if !rules().private_emptied_as_it_goes {
            return;
        }
        let page_size = page_size() as usize;
        for run in runs {
            let offset = (run.start * page_size) as u64;
            self.host.punch(private.fd.as_raw_fd(), offset, run.len() * page_size);
        }
    }

    /// cladefs: takes away from the memory of the `len` bytes at `addr` what a change of them ends,
    /// `taking` ([`Pages::take_away`]), leaving each page as one left out is: memory where nothing
    /// is installed, accessible, registered for missing faults, unfilled. What maps nothing taken
    /// takes nothing: a page never touched since the window named it, as it installs nothing then
    /// ([`SecondStage::map`]), changes with no system call at all.
    ///
    /// Pages installed are left out with the rest, in one `mmap`, which flushes their TLB entries
    /// once, and the private pages among them emptied after it, while nothing maps them, which
    /// flushes nothing (see the module docs); a run of private pages with nothing installed is
    /// emptied in place, the window's memory there already, one flush. Each emptied before the
    /// `mmap`, as they once were, took a flush of its own, and of the mapping it was filled through
    /// another: a guest's `UNMAP` of a range of private pages scattered among pages installed, as
    /// a fork's database's are, took two TLB flushes a private page (TASK-276.6).
    fn take_away(&self, addr: usize, len: usize, taking: Taking) {
        let Taking { installed, private, protected, newly_staled, keep_stale, stale_ended } =
            taking;
        let page_size = page_size() as usize;
        if keep_stale.is_empty() {
            if installed || private.len() > 1 || stale_ended {
                self.leave_out_emptying(addr, len, &private);
                return;
            }
            self.empty_private(&private);
            for at in protected {
                let writable = libc::PROT_READ | libc::PROT_WRITE;
                self.host.protect(self.base + at * page_size, page_size, writable);
            }
            return;
        }
        // At least one host page in `addr..addr+len` remains stale (partially private): never
        // overwrite its unfilled anonymous VMA with `base_memory` (`PrivateMemory`).
        let range = self.page_range(addr, len);
        let mut at = range.start;
        while at < range.end {
            if keep_stale.binary_search(&at).is_ok() {
                at += 1;
                continue;
            }
            let sub_start = at;
            while at < range.end && keep_stale.binary_search(&at).is_err() {
                at += 1;
            }
            let sub_private: Vec<std::ops::Range<usize>> = private
                .iter()
                .filter_map(|run| {
                    let s = run.start.max(sub_start);
                    let e = run.end.min(at);
                    (s < e).then_some(s..e)
                })
                .collect();
            let sub_addr = self.base + sub_start * page_size;
            let sub_len = (at - sub_start) * page_size;
            if installed || sub_private.len() > 1 || stale_ended {
                self.leave_out_emptying(sub_addr, sub_len, &sub_private);
            } else {
                self.empty_private(&sub_private);
                for &p in &protected {
                    if (sub_start..at).contains(&p) {
                        let writable = libc::PROT_READ | libc::PROT_WRITE;
                        self.host.protect(self.base + p * page_size, page_size, writable);
                    }
                }
            }
        }
        for at in newly_staled {
            self.mark_stale_vma(self.base + at * page_size);
        }
    }

    /// The index of the page at `addr`, and of the pages of the `len` bytes there.
    fn page_range(&self, addr: usize, len: usize) -> std::ops::Range<usize> {
        let page_size = page_size() as usize;
        let first = (addr - self.base) / page_size;
        first..first + len.div_ceil(page_size)
    }

    /// Makes the window's change to the `len` bytes at `addr`: `record`s it in the pages, and
    /// makes it to the memory with `change`, given what `record` returns, holding the pages' lock,
    /// and counts it for each page, which is withheld no more: the change replaces its memory.
    /// cladefs: returns whether it did: not once the memory was let go of ([`Self::release`]).
    /// First makes room in its share for `room` runs more, as many as the change may split
    /// (board 8493): one each of the ranges it takes away, a run reaching past both its ends.
    fn change<T>(
        &self,
        addr: usize,
        len: usize,
        room: usize,
        record: impl FnOnce(&mut Pages) -> T,
        change: impl FnOnce(T),
    ) -> bool {
        let mut pages = self.pages.lock().unwrap();
        if pages.released {
            return false;
        }
        self.trim(&mut pages, room, None);
        let now = self.now();
        let recorded = record(&mut pages);
        for page in &mut pages.pages[self.page_range(addr, len)] {
            page.changed = now;
        }
        if !rules().restrict_between_changes {
            drop(pages);
            change(recorded);
            return true;
        }
        self.made_locked(&mut pages, addr, len, now, || change(recorded));
        true
    }

    /// cladefs: makes `change` to the memory of the `len` bytes at `addr`, holding the pages'
    /// lock, recorded already, counting it for each page, which is withheld no more, as
    /// [`Self::change`] does.
    fn made_locked(
        &self,
        pages: &mut Pages,
        addr: usize,
        len: usize,
        now: u64,
        change: impl FnOnce(),
    ) {
        pages.update(self.page_range(addr, len), |pages| {
            for page in pages {
                page.made = page.made.wrapping_add(1);
                page.withheld = false;
            }
        });
        let _busy = self.busy.doing(Doing::Change, now);
        change();
    }

    /// cladefs: lets go of the memory, as the connection to the daemon whose pages it maps goes,
    /// after which the daemon frees them, for other VMs' extents (TASK-79.8): all of it replaced
    /// with memory nothing accesses, whose faults userfaultfd reports not, the guest's or this
    /// process's; and no change made to it from now on, as the thread receiving from the daemon
    /// may still make those it sent before it went.
    pub fn release(&self) -> bool {
        let mut pages = self.pages.lock().unwrap();
        pages.released = true;
        // cladefs: each page mapping nothing, as a window's pages begin: memory of zeros again,
        // where writing each page's changes took the whole window's (TASK-227). Its changes
        // counted from 0 again, a fault that saw others finds them changed.
        let len = pages.pages.len();
        match WindowPages::new(len) {
            Ok(fresh) => {
                (
                    pages.pages,
                    pages.private,
                    pages.restrictions,
                    pages.anon_runs,
                    pages.wp_partials,
                ) = (fresh, 0, 0, 0, 0);
                pages.runs.clear();
                pages.for_workers.clear();
                pages.restricted_order.clear();
            }
            Err(err) => {
                log::warn!("cladefs: a released DAX window's pages, anew: {err}: each changed");
                pages.update(0..len, |pages| {
                    pages.iter_mut().for_each(|page| {
                        (
                            page.mapped,
                            page.restricted,
                            page.private_mask,
                            page.mapped_mask,
                            page.stale,
                            page.anon_vma,
                            page.wp_partial,
                        ) = (None, false, 0, 0, false, false, false)
                    })
                });
                pages.private = 0;
            }
        }
        self.host.map(self.base, self.size, libc::PROT_NONE, Memory::Anonymous);
        true
    }

    /// What a fault finds of the page at `addr`, which a restriction of the page checks: the
    /// changes the window has made to it, as the rules have restrictions check them.
    fn seen(&self, addr: usize) -> Option<u32> {
        let page = self.page_range(addr, 1).start;
        rules().restrict_between_changes.then(|| self.pages.lock().unwrap().pages[page].made)
    }

    /// Restricts the page at `addr` to `prot`, for a fault the window did not resolve, and so
    /// withholds it if it is made inaccessible: unless the window changed it since it had made
    /// `seen` changes to it, whose new memory the access finds when it retries. Without `seen`, at
    /// once. cladefs: in room made for it in its share, as it splits the mapping it is in
    /// (board 8493).
    fn restrict(&self, addr: usize, seen: Option<u32>, prot: libc::c_int) {
        let page_size = page_size() as usize;
        let page = self.page_range(addr, 1).start;
        let withheld = prot == libc::PROT_NONE;
        let offset = (addr - self.base) as u64;
        let mut pages = self.pages.lock().unwrap();
        let made = pages.pages[page].made;
        if pages.released || seen.is_some_and(|seen| made != seen) {
            return;
        }
        self.trim(&mut pages, 1, Some(page));
        self.host.protect(addr, page_size, prot);
        Self::restricted(&mut pages, page, |page| {
            page.withheld = withheld;
            page.restricted = prot == libc::PROT_READ;
            page.for_worker = false;
        });
        let what = if withheld { "withheld" } else { "restricted to reads" };
        changed_protection(what, offset, made, seen);
    }

    /// cladefs: restricts page `at` with `restrict`, which a fault's restriction of it makes: listed
    /// to be lifted, oldest first, if it restricted nothing before ([`Self::trim`]). The list keeps
    /// pages lifted since until it is twice as long as there are restricted, and each but once.
    fn restricted(pages: &mut Pages, at: usize, restrict: impl FnOnce(&mut PageChanges)) {
        let before = pages.pages[at].restricts();
        pages.update(at..at + 1, |page| restrict(&mut page[0]));
        if before || !pages.pages[at].restricts() {
            return;
        }
        pages.restricted_order.push_back(at);
        if pages.restricted_order.len() > 2 * pages.restrictions + 64 {
            let (mut listed, mut order) = (BTreeSet::new(), VecDeque::new());
            for &at in pages.restricted_order.iter().rev() {
                if pages.pages[at].restricts() && listed.insert(at) {
                    order.push_front(at);
                }
            }
            pages.restricted_order = order;
        }
    }

    /// cladefs: restricts the page at `addr` to reads for a worker's write, resolved as a load, on
    /// a window that copies on write (see the module docs), if the window maps it here, read-only,
    /// so that the worker's write fails; until a guest's access fails ([`guest_access_failed`]). A
    /// private page takes the write.
    fn restrict_for_worker(&self, addr: usize) {
        if !rules().worker_writes_restricted {
            return;
        }
        let page_size = page_size() as usize;
        let at = self.page_range(addr, 1).start;
        let mut pages = self.pages.lock().unwrap();
        let installed = pages.pages[at].mapped.is_some_and(|mapped| mapped.installed());
        if pages.released || !installed {
            return;
        }
        // cladefs: in room made for it in its share, its page's run kept (board 8493).
        self.trim(&mut pages, 1, Some(at));
        self.host.protect(addr, page_size, libc::PROT_READ);
        let Pages { pages: all, for_workers, .. } = &mut *pages;
        // Pages unrestricted since stay listed till a lift, of which a VM may take none: dropped
        // once the list is as long as the window, each page listed once while it is restricted.
        if for_workers.len() >= all.len() {
            for_workers.retain(|&at| all[at].restricted && all[at].for_worker);
        }
        if !(all[at].restricted && all[at].for_worker) {
            for_workers.push(at);
        }
        Self::restricted(&mut pages, at, |page| (page.restricted, page.for_worker) = (true, true));
        let (offset, made) = ((addr - self.base) as u64, pages.pages[at].made);
        changed_protection("restricted to reads for a worker's write", offset, made, None);
    }

    /// cladefs: lifts the restrictions made for workers' writes ([`Self::restrict_for_worker`]), as
    /// a guest's access failed ([`guest_access_failed`]): the page is writable here again, and
    /// write-protected still, so that a write to it faults to the window.
    pub fn lift_worker_restrictions(&self) {
        if !rules().failures_lift_worker_restrictions {
            return;
        }
        let page_size = page_size() as usize;
        let mut pages = self.pages.lock().unwrap();
        if pages.released {
            return;
        }
        for at in std::mem::take(&mut pages.for_workers) {
            let page = pages.pages[at];
            if !(page.restricted && page.for_worker) {
                continue;
            }
            pages.update(at..at + 1, |page| {
                (page[0].restricted, page[0].for_worker) = (false, false)
            });
            let writable = libc::PROT_READ | libc::PROT_WRITE;
            self.host.protect(self.base + at * page_size, page_size, writable);
            let offset = (at * page_size) as u64;
            changed_protection("lifted, a guest's access having failed", offset, page.made, None);
        }
    }

    /// cladefs: the changes made so far that took access away from pages installed, by how
    /// ([`Taken`]).
    pub fn taken(&self) -> TakenCounts {
        let taken = &self.taken;
        [&taken.overwritten, &taken.left_out].map(|count| count.load(Ordering::Relaxed))
    }

    /// cladefs: counts a change that took access away from pages installed, `count` by how.
    fn took(count: &AtomicU64, took: bool) {
        if took {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The size of the memory: its window's, as a test's window in it takes it
    /// ([`Dax::in_host_memory`](crate::dax::Dax::in_host_memory)), or a VM process's of the
    /// extent daemon's.
    pub fn size(&self) -> u64 {
        self.size as u64
    }

    /// Resolves the fault at host address `address` described by `flags`, and wakes the faulting
    /// thread.
    pub async fn resolve(&self, window: &dyn Faults, address: usize, flags: u64, thread: u32) {
        let page_size = page_size() as usize;
        let addr = address - address % page_size;
        let offset = (addr - self.base) as u64;
        let access = if flags & (UFFD_PAGEFAULT_FLAG_WRITE | UFFD_PAGEFAULT_FLAG_WP) != 0 {
            Access::Write
        } else {
            Access::Read
        };
        // A write to a page mapped here read-only is the guest's: KVM faults loads of pages mapped
        // here without userfaultfd. A fault on a page not mapped here may be for writing whatever
        // the guest's access (see the module docs), and resolves that page alone.
        let guest_write = flags & UFFD_PAGEFAULT_FLAG_WP != 0;
        // cladefs: a worker's write, on a window that copies on write, which a load may have made,
        // is resolved as a load, and the page restricted to reads here once it is (see the module
        // docs): of a page not here, and of one here, write-protected, which the vCPU's load found
        // not here, and another fault, a probe or a map installed before the worker ran. That one,
        // taken as the guest's, made a private page the guest never counted, and its frozen VM's
        // snapshot was refused (TASK-191, GCE r685, r686, r688).
        let for_worker = access == Access::Write && self.copying() && !self.guest_writes(thread);
        // cladefs: a write of the guest's own, on a window that copies on write, is copied here,
        // from what the window names at the page, under the lock its changes take (doc-26, spec
        // rule copyUnderLock): the page made private in place of nothing if it isn't here, rather
        // than installed first, to be stored to and replaced by its private copy, a TLB flush
        // (backlog doc-13: a write's first touch, TASK-276.6). No probe follows: the guest's
        // writes there take private pages whether their pages are here or not, a fault either way,
        // and the probe, made once the faulting thread is woken, installed the pages after it
        // read-only for a moment (`install`) as that thread stored on to them, which a vCPU's VMM
        // retries and a thread of the host's dies of: SIGSEGV in
        // snapshots_after_private_pages_are_rebound_restore_their_bytes, 3 runs in 500.
        // If a private host page is stale (non-private sub-pages changed by MAP/UNMAP, or
        // coalesced by trim), refresh its non-private sub-pages from the daemon before mapping
        // PrivateMemory back in.
        let promote_on_write = access == Access::Write && self.copying() && !for_worker;
        if self.is_stale(addr) {
            self.refresh_stale(window, addr, promote_on_write).await;
            if for_worker {
                self.restrict_for_worker(addr);
            }
            self.host.wake(addr, page_size);
            return;
        }
        if access == Access::Write && self.copying() && !for_worker {
            self.copy_for(window, addr, thread).await;
            self.host.wake(addr, page_size);
            return;
        }
        // A page the window maps, left out past the budget, or named and never touched, is
        // installed, as the window names it, without the window; any other fault is the window's
        // to resolve.
        let reinstalled = match if guest_write { Reinstalled::Miss } else { self.reinstall(addr) } {
            Reinstalled::Done => true,
            Reinstalled::Stale => {
                self.refresh_stale(window, addr, promote_on_write).await;
                if for_worker {
                    self.restrict_for_worker(addr);
                }
                self.host.wake(addr, page_size);
                return;
            }
            Reinstalled::Miss => false,
        };
        if !reinstalled {
            self.resolve_through(window, addr, access, for_worker, thread).await;
            // cladefs: what the window named for the fault installed now, which the access,
            // retried, finds, rather than faulting again to install it (TASK-276.6).
            if !guest_write && matches!(self.reinstall(addr), Reinstalled::Stale) {
                self.refresh_stale(window, addr, promote_on_write).await;
                if for_worker {
                    self.restrict_for_worker(addr);
                }
                self.host.wake(addr, page_size);
                return;
            }
        }
        // Before the worker retries its write, however its page came to be here. cladefs: one
        // installed again, as it was, write-protected, and left writable, took the retried write
        // as the guest's, which copied the page for a load, uncounted by the guest, past its
        // private pages: a jailed VM process, its budget the default's for want of /proc, left out
        // pages by the thousand, 21,396 copied so, and the guest's writes were refused (GCE r582,
        // TASK-170).
        if for_worker {
            self.restrict_for_worker(addr);
        }
        self.host.wake(addr, page_size);
        // A write to a page not mapped here may start a run a sequential writer writes to: the
        // pages after it are mapped read-only, the next read in if need be, so that writes to them
        // fault as writes, which dirty runs of pages, and loads do not fault at all. Past the file,
        // or the window, there is nothing to map. cladefs: a probe, whose page the guest may not
        // map, which the window refuses then without telling of it as of the guest's access; on a
        // window that copies on write, a worker's write alone, which a run of loads makes.
        let next = offset + page_size as u64;
        // cladefs: the next page, if any, probed ahead on writes as above.
        if !reinstalled && !guest_write && access == Access::Write && next < window.size() {
            match window.probe(next).await {
                // cladefs: installed, as the window names it now (TASK-276.6).
                Ok(()) => {
                    // Best-effort read-ahead probe: a miss or stale page resolves on the next access.
                    let _ = self.reinstall(addr + page_size);
                }
                Err(Errno::ENOENT | Errno::EINVAL) => {}
                Err(err) => log::warn!("mapping DAX window offset {next:#x} ahead: {err}"),
            }
        }
    }

    /// Resolves the fault at `addr`, an `access` of `thread`'s, through `window`, as
    /// [`resolve`](Self::resolve) does all but a page left out, and a guest's write on a window
    /// that copies on write: a worker's write as a load, `for_worker`. A fault the window refuses
    /// restricts the page as the access found it; one it can't resolve aborts the process, as its
    /// faulting thread can't go on.
    async fn resolve_through(
        &self,
        window: &dyn Faults,
        addr: usize,
        access: Access,
        for_worker: bool,
        thread: u32,
    ) {
        let offset = (addr - self.base) as u64;
        // The page as the access found it, which a fault the window does not resolve restricts.
        let seen = self.seen(addr);
        // cladefs: a write to a window that doesn't copy on write, a test's, is refused, as
        // every page is mapped read-only: here, where the window names the page; once it has read
        // it in, where it names nothing yet, as the window is asked only to read (doc-26).
        let resolved = match access == Access::Write && !for_worker && self.named(addr) {
            true => Err(Errno::EACCES),
            false => match window.fault_page(offset).await {
                Ok(()) if access == Access::Write && !for_worker && self.named(addr) => {
                    Err(Errno::EACCES)
                }
                resolved => resolved,
            },
        };
        let resolved = match resolved {
            // Where the window refuses a write, the page is mapped read-only: make it read-only
            // here too, so that the write fails in the kernel rather than faulting here again. A
            // write from the guest then fails as KVM's would.
            Err(Errno::EACCES) if access == Access::Write => {
                refused("a write to a page the window maps read-only", offset, thread);
                if rules().refused_write_read_only {
                    self.restrict(addr, seen, libc::PROT_READ);
                }
                Ok(())
            }
            // Where the window maps nothing, the fault is KVM's, for a page the guest has
            // unmapped (see the module docs): it is withheld, so that the fault fails.
            Err(Errno::ENOENT) => {
                refused("an access to a page the window maps nothing at", offset, thread);
                self.restrict(addr, seen, libc::PROT_NONE);
                Ok(())
            }
            resolved => resolved,
        };
        if let Err(err) = resolved {
            self.unresolved(window, offset, access, err).await;
        }
    }

    /// cladefs: the fault at `offset`, an `access`, which `window` failed with `err`: the process
    /// waits to stop, if what resolves the faults went; else it aborts, as its faulting thread
    /// can't go on.
    async fn unresolved(&self, window: &dyn Faults, offset: u64, access: Access, err: Errno) {
        // cladefs: failed as what resolves the window's faults went, the daemon: the VM process is
        // stopping, CladefsdLost, as its device was told, and its faulting thread waits for that,
        // which aborting would beat, the VM dying of SIGABRT, where a VM whose daemon goes exits
        // 158 (doc-12; fxfs-guest-soak, GCE r830 round 27; TASK-231).
        if window.lost() {
            log::warn!("DAX window fault at offset {offset:#x} unresolved: the extent daemon went");
            std::future::pending::<()>().await;
        }
        let why = format!("unresolved DAX window fault at offset {offset:#x} ({access:?}): {err}");
        log::error!("{why}");
        // cladefs: on standard error too, which a process without a logger, a test's, keeps: its
        // abort said nothing else (TASK-100).
        eprintln!("cladefs: {why}");
        std::process::abort();
    }

    /// cladefs: whether the window names something at the page at `addr`, here.
    fn named(&self, addr: usize) -> bool {
        let at = self.page_range(addr, 1).start;
        self.pages.lock().unwrap().pages[at].mapped.is_some()
    }

    /// cladefs: whether the page at `addr` is a stale partially-private host page whose
    /// non-private sub-pages must be refreshed before mapping [`PrivateMemory`] back in.
    fn is_stale(&self, addr: usize) -> bool {
        let at = self.page_range(addr, 1).start;
        let pages = self.pages.lock().unwrap();
        let page = &pages.pages[at];
        !pages.released && page.is_private() && page.stale
    }

    /// cladefs: refreshes the non-private sub-pages of a stale partially-private host page at
    /// `addr` from what the daemon maps there (bringing it in through `window` if not yet named),
    /// preserving every private sub-page in [`PrivateMemory`], and remaps [`PrivateMemory`] back
    /// into the host VMA.
    async fn refresh_stale(&self, window: &dyn Faults, addr: usize, promote_on_write: bool) {
        let page_size = page_size() as usize;
        let at = self.page_range(addr, 1).start;
        let offset = (addr - self.base) as u64;
        let all_mask = self.all_subpages_mask();
        loop {
            {
                let mut pages = self.pages.lock().unwrap();
                if pages.released || !pages.pages[at].is_private() {
                    return;
                }
                if !pages.pages[at].stale {
                    // Refreshed in place by `STAGE_MAP` while we waited; if its VMA is still
                    // `Memory::Anonymous`, remap `PrivateMemory` now so the access completes.
                    if pages.pages[at].anon_vma {
                        self.restore_coalesced_private(&mut pages, at, promote_on_write);
                    }
                    return;
                }
                if pages.pages[at].private_mask == all_mask {
                    self.apply_stale_refresh(&mut pages, at, None, false);
                    return;
                }
                if let Some(mapped) = pages.pages[at].mapped {
                    let mut bytes = vec![0u8; page_size];
                    self.read_page(mapped.phys, &mut bytes);
                    self.apply_stale_refresh(&mut pages, at, Some(&bytes), promote_on_write);
                    return;
                }
            }
            match window.fault_page(offset).await {
                Ok(()) => {}
                Err(Errno::ENOENT) => {
                    let mut pages = self.pages.lock().unwrap();
                    if pages.released || !pages.pages[at].is_private() {
                        return;
                    }
                    if !pages.pages[at].stale {
                        if pages.pages[at].anon_vma {
                            self.restore_coalesced_private(&mut pages, at, promote_on_write);
                        }
                        return;
                    }
                    if pages.pages[at].mapped.is_none() {
                        self.apply_stale_refresh(&mut pages, at, None, promote_on_write);
                        return;
                    }
                }
                Err(err) => return self.unresolved(window, offset, Access::Read, err).await,
            }
        }
    }

    /// Restores a fresh private host page at `at` whose VMA was temporarily replaced with
    /// `Memory::Anonymous` (either by [`Self::coalesce_anon_vmas`] or after an in-place
    /// `PrivateMemory` refresh): reserves VMA budget first (`trim`), then remaps [`PrivateMemory`]
    /// directly without any daemon round-trip (review 102 findings 349 & 350).
    fn restore_coalesced_private(&self, pages: &mut Pages, at: usize, promote_on_write: bool) {
        self.trim(pages, 1, Some(at));
        let page_size = page_size() as usize;
        let addr = self.base + at * page_size;
        let all_mask = self.all_subpages_mask();
        let mask = pages.pages[at].private_mask;
        let process_writes = self.process_writes.load(Ordering::Relaxed);
        let next_mask = if promote_on_write && process_writes {
            let mapped = pages.pages[at].mapped_mask;
            mask | if mapped != 0 { mapped } else { all_mask }
        } else {
            mask
        };
        let want_wp = process_writes && next_mask != all_mask;
        let now = self.now();
        pages.update(at..at + 1, |page| {
            page[0].anon_vma = false;
            page[0].private_mask = next_mask;
            page[0].wp_partial = want_wp;
            page[0].restricted = false;
            page[0].changed = now;
        });
        self.made_locked(pages, addr, page_size, now, || {
            self.map_private_vma(addr, want_wp);
        });
    }

    /// Overwrites only the non-private sub-pages of host page `at` in [`PrivateMemory`] from
    /// `fresh` (or zeros if `None`, when all non-private sub-pages are unmapped), clears `stale`,
    /// and maps [`PrivateMemory`] back in place of the unfilled anonymous VMA.
    ///
    /// On a `process_writes` window (`MemoryCell`, which has no `PRIVATE` RPC and relies on
    /// write faults), a write fault promotes `private_mask` to all mapped sub-pages while a read
    /// fault maps `PrivateMemory` write-protected (`wp_partial = true`) so any subsequent store
    /// to a reclaimed sub-page traps and promotes `private_mask`.
    fn apply_stale_refresh(
        &self,
        pages: &mut Pages,
        at: usize,
        fresh: Option<&[u8]>,
        promote_on_write: bool,
    ) {
        // Reserve VMA budget before splitting any coalesced anonymous span (review 102 finding 350).
        self.trim(pages, 1, Some(at));
        let page_size = page_size() as usize;
        let addr = self.base + at * page_size;
        let page_offset = (at * page_size) as u64;
        let private = self.private.get().expect("a stale page of a window that doesn't copy");
        let fd = private.fd.as_raw_fd();
        let all_mask = self.all_subpages_mask();
        let mask = pages.pages[at].private_mask;
        let process_writes = self.process_writes.load(Ordering::Relaxed);
        let next_mask = if promote_on_write && process_writes {
            let mapped = pages.pages[at].mapped_mask;
            mask | if mapped != 0 { mapped } else { all_mask }
        } else {
            mask
        };
        let want_wp = process_writes && next_mask != all_mask;
        let zeros = fresh.is_none().then(|| vec![0u8; self.unit]);
        let now = self.now();
        pages.update(at..at + 1, |page| {
            page[0].stale = false;
            page[0].anon_vma = false;
            page[0].private_mask = next_mask;
            page[0].wp_partial = want_wp;
            page[0].mapped = None;
            page[0].restricted = false;
            page[0].changed = now;
        });
        self.made_locked(pages, addr, page_size, now, || {
            for slot in 0..self.subpages() {
                if mask & (1u16 << slot) != 0 {
                    continue;
                }
                let within = slot * self.unit;
                let bytes = match fresh {
                    Some(buf) => &buf[within..within + self.unit],
                    None => zeros.as_deref().unwrap(),
                };
                self.host.write_subpage(fd, page_offset + within as u64, bytes);
            }
            self.map_private_vma(addr, want_wp);
        });
    }

    /// cladefs: the guest's write to the page at `addr`, of `thread`'s, on a window that copies on
    /// write (doc-26): the page copied here ([`Self::copy`]), once `window` has read it in, a read,
    /// where it names nothing yet, and again if it is evicted or unmapped meanwhile; refused past
    /// the window's private pages, as one where the window maps nothing is, which its VM stops for.
    async fn copy_for(&self, window: &dyn Faults, addr: usize, thread: u32) {
        let offset = (addr - self.base) as u64;
        loop {
            let seen = self.seen(addr);
            match self.copy(addr) {
                Copied::Private => return,
                Copied::Stale => {
                    self.refresh_stale(window, addr, true).await;
                    return;
                }
                Copied::Past => {
                    refused("a write past the window's private pages", offset, thread);
                    if rules().refused_write_read_only {
                        self.restrict(addr, seen, libc::PROT_READ);
                    }
                    return;
                }
                Copied::Unnamed => {}
            }
            match window.fault_page(offset).await {
                Ok(()) => {}
                Err(Errno::ENOENT) => {
                    refused("an access to a page the window maps nothing at", offset, thread);
                    self.restrict(addr, seen, libc::PROT_NONE);
                    return;
                }
                Err(err) => return self.unresolved(window, offset, Access::Write, err).await,
            }
        }
    }

    /// cladefs: makes the page at `addr` private for a guest's write (doc-26), unless it is
    /// already: its private memory filled with what the page the window names there holds, read
    /// from its arena, and mapped writable in its place ([`Self::privatize_masked`]), all under
    /// the pages' lock, which the window's changes take: a change taking the page away, an evict
    /// whose acknowledgement the daemon frees it after, comes after the copy (spec rule
    /// copyUnderLock). Not past the window's private pages, nor of a page it names nothing at.
    fn copy(&self, addr: usize) -> Copied {
        let page_size = page_size() as usize;
        let at = self.page_range(addr, 1).start;
        let most = self.private.get().expect("a window that copies on write").most;
        let all_mask = self.all_subpages_mask();
        let mut pages = self.pages.lock().unwrap();
        if pages.released {
            return Copied::Private;
        }
        if pages.pages[at].is_private() {
            if pages.pages[at].stale {
                return Copied::Stale;
            }
            if pages.pages[at].anon_vma {
                self.restore_coalesced_private(&mut pages, at, true);
                return Copied::Private;
            }
            if pages.pages[at].wp_partial {
                let mapped = pages.pages[at].mapped_mask;
                pages.update(at..at + 1, |page| {
                    page[0].private_mask |= if mapped != 0 { mapped } else { all_mask };
                    page[0].wp_partial = false;
                });
                self.host.write_unprotect(addr, page_size);
            }
            return Copied::Private;
        }
        let Some(mapped) = pages.pages[at].mapped else { return Copied::Unnamed };
        if pages.private >= most {
            return Copied::Past;
        }
        let mut bytes = vec![0u8; page_size];
        if !rules().copy_under_lock {
            // Read with the lock let go, as a change may take the page away meanwhile.
            drop(pages);
            self.read_page(mapped.phys, &mut bytes);
            pages = self.pages.lock().unwrap();
            if pages.released {
                return Copied::Private;
            }
            if pages.pages[at].is_private() {
                if pages.pages[at].stale {
                    return Copied::Stale;
                }
                if pages.pages[at].anon_vma {
                    self.restore_coalesced_private(&mut pages, at, true);
                    return Copied::Private;
                }
                if pages.pages[at].wp_partial {
                    let mapped_mask = pages.pages[at].mapped_mask;
                    pages.update(at..at + 1, |page| {
                        page[0].private_mask |=
                            if mapped_mask != 0 { mapped_mask } else { all_mask };
                        page[0].wp_partial = false;
                    });
                    self.host.write_unprotect(addr, page_size);
                }
                return Copied::Private;
            }
            if pages.private >= most {
                return Copied::Past;
            }
        } else {
            self.read_page(mapped.phys, &mut bytes);
        }
        // A write fault carries only the host-page address, so mark every mapped sub-page private
        // (never unmapped sub-pages, which would otherwise leak `private_pages()` on UNMAP).
        let mask = pages.pages[at].mapped_mask;
        if mask == 0 {
            return Copied::Unnamed;
        }
        self.privatize_masked(&mut pages, at, &bytes, &[mask]);
        drop(pages);
        if let Some(prefault) = &self.prefault {
            prefault.prefault((addr - self.base) as u64, page_size as u64);
        }
        Copied::Private
    }

    /// cladefs: reads the page at `phys`, which the window names, into `bytes`: the shared zeros
    /// page's too, a page of the default arena as any other (doc-26).
    fn read_page(&self, phys: crate::pages::PhysLocation, bytes: &mut [u8]) {
        let (fd, _) = self.memories.fd(phys.arena).expect("a window's page is of its arenas");
        read_at(fd, bytes, phys.offset);
    }

    /// cladefs: makes the pages from page `first` on private, one for each page of `bytes`, which
    /// they hold, with the pages' lock held (`pages`): their private memory filled, then mapped in
    /// place of what was there, as the memory around them is, with which it merges (see the module
    /// docs), accessible as soon as it is, as nothing about them faults any more. None of them is
    /// private yet.
    ///
    /// The run at once (TASK-164.10): one fill, one map, registration and wake, where a page each
    /// took them all, a `PRIVATE`'s pages 65 us each nested, the VM process's receiving thread a
    /// fifth of a CPU in the kernel under a forked pgbench (GCE r649). And a run with no page
    /// installed, withheld or restricted maps nothing: the memory there is its private memory,
    /// accessible and registered for missing faults, as a page left out is, which its filling
    /// makes the page's; the map over it unmapped it only to map it again, as the pages a guest
    /// writes and never read, a database's log's, are. Pages the window names are installed only
    /// as the guest first touches them ([`SecondStage::map`]), so a run the guest writes before it
    /// reads it is such a run: no `mmap`, and no TLB flush (TASK-276.6).
    fn privatize_masked(&self, pages: &mut Pages, first: usize, bytes: &[u8], masks: &[u16]) {
        let start = std::time::Instant::now();
        // cladefs: room for the run it may split (board 8493).
        self.trim(pages, 1, None);
        let page_size = page_size() as usize;
        let range = first..first + bytes.len() / page_size;
        debug_assert_eq!(range.len(), masks.len());
        let (addr, len) = (self.base + first * page_size, bytes.len());
        let offset = (addr - self.base) as u64;
        let private = self.private.get().expect("a private page of a window that doesn't copy");
        Self::took(&self.taken.overwritten, pages.any_installed(range.clone()));
        let changes = &pages.pages[range.clone()];
        assert!(
            !changes.iter().any(|page| page.is_private()),
            "DAX window offset {offset:#x}, {len:#x} bytes, made private again"
        );
        // As a fault saw it, before the change gives back what was withheld.
        let in_place = changes.iter().all(|page| {
            !page.withheld
                && !page.restricted
                && !page.anon_vma
                && !page.wp_partial
                && !page.mapped.is_some_and(|mapped| mapped.installed())
        });
        pages.update(range.clone(), |pages| {
            for (page, &mask) in pages.iter_mut().zip(masks) {
                debug_assert_ne!(mask, 0);
                (
                    page.mapped,
                    page.restricted,
                    page.private_mask,
                    page.stale,
                    page.anon_vma,
                    page.wp_partial,
                ) = (None, false, mask, false, false, false);
            }
        });
        pages.private += range.len() as u64;
        let now = self.now();
        for page in &mut pages.pages[range] {
            page.changed = now;
        }
        self.made_locked(pages, addr, len, now, || {
            let (memory, writable) = (self.base_memory(addr), libc::PROT_READ | libc::PROT_WRITE);
            let fd = private.fd.as_raw_fd();
            if rules().private_filled_before_mapped {
                self.host.fill(fd, offset, bytes);
            }
            if !in_place {
                self.host.map(addr, len, writable, memory);
                self.host.register(addr, len, UFFDIO_REGISTER_MODE_MISSING);
            }
            if !rules().private_filled_before_mapped {
                self.host.fill(fd, offset, bytes);
            }
            // What faulted on them meanwhile finds them now.
            self.host.wake(addr, len);
        });
        let [runs, made, ns] = &self.copies;
        runs.fetch_add(1, Ordering::Relaxed);
        made.fetch_add((len / page_size) as u64, Ordering::Relaxed);
        ns.fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }

    /// cladefs: makes the `len` bytes at `offset` private now, as the guest's writes to each of
    /// their pages would ([`Self::copy`]), mapped writable, so for the guest ahead of its accesses:
    /// doc-13's `PRIVATE`, a `write(2)`'s pages, served here (doc-26), where the daemon made them
    /// once, a round trip each. `ENOMEM`, nothing made private, if they would take the window past
    /// its private pages or eviction keeps them from being named together; `EINVAL` for a window
    /// that doesn't copy on write, a range not within it, or one with a page `window` maps nothing at.
    ///
    /// Accepts `self.unit`-aligned ranges (4 KiB on both 4 KiB and 16 KiB hosts): on hosts with
    /// larger pages, sets only the requested sub-page bits in [`PageChanges::private_mask`], and
    /// refreshes any stale non-private sub-pages first.
    pub async fn make_private(
        &self,
        window: &dyn Faults,
        offset: u64,
        len: u64,
    ) -> Result<(), Errno> {
        let page_size = page_size();
        let unit = self.unit as u64;
        let most = self.private.get().ok_or(Errno::EINVAL)?.most;
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if len == 0
            || !offset.is_multiple_of(unit)
            || !len.is_multiple_of(unit)
            || end > self.size as u64
        {
            return Err(Errno::EINVAL);
        }
        let h_start = offset - offset % page_size;
        let h_end = end.next_multiple_of(page_size);
        let range = self.page_range(self.base + h_start as usize, (h_end - h_start) as usize);
        let (start_off, end_off) = (offset as usize, end as usize);
        let all_mask = self.all_subpages_mask();
        // A range can span more parts than the cache can hold. Retry transient evictions without
        // letting such a request fault the same pages indefinitely.
        const NAME_ATTEMPTS: usize = 4;
        for _ in 0..NAME_ATTEMPTS {
            for at in range.clone() {
                let req = self.subpage_mask(at, start_off, end_off);
                let needs_fault = {
                    let pages = self.pages.lock().unwrap();
                    if pages.released {
                        false
                    } else {
                        let page = &pages.pages[at];
                        // If sub-page presence is already known and excludes any requested slot,
                        // refuse immediately without faulting or leaking private bits.
                        if (page.mapped_mask != 0 || page.is_private())
                            && (page.mapped_mask & req) != req
                        {
                            return Err(Errno::EINVAL);
                        }
                        (!page.is_private() && page.mapped.is_none())
                            || (page.is_private()
                                && page.stale
                                && page.private_mask != all_mask
                                && page.mapped.is_none())
                    }
                };
                if needs_fault {
                    match window.fault_page(at as u64 * page_size).await {
                        Ok(()) => {}
                        Err(Errno::ENOENT) => return Err(Errno::EINVAL),
                        Err(err) => return Err(err),
                    }
                }
            }
            let mut pages = self.pages.lock().unwrap();
            if pages.released {
                return Ok(());
            }
            for at in range.clone() {
                let req = self.subpage_mask(at, start_off, end_off);
                if (pages.pages[at].mapped_mask & req) != req {
                    return Err(Errno::EINVAL);
                }
            }
            let needed_new =
                pages.pages[range.clone()].iter().filter(|page| !page.is_private()).count() as u64;
            if pages.private + needed_new > most {
                return Err(Errno::ENOMEM);
            }
            let any_unnamed = pages.pages[range.clone()].iter().any(|page| {
                (!page.is_private() && page.mapped.is_none())
                    || (page.is_private()
                        && page.stale
                        && page.private_mask != all_mask
                        && page.mapped.is_none())
            });
            if any_unnamed {
                continue;
            }
            // Keep the lock from the budget check through every run, so a write fault cannot
            // consume pages promised to this request.
            let mut runs: Vec<(usize, Vec<u8>, Vec<u16>)> = Vec::new();
            for at in range.clone() {
                let mask = self.subpage_mask(at, start_off, end_off);
                let page = pages.pages[at];
                if page.is_private() {
                    if page.stale {
                        if page.private_mask == all_mask {
                            self.apply_stale_refresh(&mut pages, at, None, false);
                        } else {
                            let mapped =
                                page.mapped.expect("the stale page is named under the lock");
                            let mut bytes = vec![0u8; page_size as usize];
                            self.read_page(mapped.phys, &mut bytes);
                            self.apply_stale_refresh(&mut pages, at, Some(&bytes), false);
                        }
                        pages.pages[at].private_mask |= mask;
                    } else if page.anon_vma {
                        pages.pages[at].private_mask |= mask;
                        self.restore_coalesced_private(&mut pages, at, false);
                    } else {
                        pages.pages[at].private_mask |= mask;
                    }
                    if pages.pages[at].wp_partial
                        && (!self.process_writes.load(Ordering::Relaxed)
                            || pages.pages[at].private_mask == all_mask)
                    {
                        pages.update(at..at + 1, |page| page[0].wp_partial = false);
                        self.host.write_unprotect(
                            self.base + at * page_size as usize,
                            page_size as usize,
                        );
                    }
                    continue;
                }
                let mapped = page.mapped.expect("the page is named under the lock");
                let mut bytes = vec![0u8; page_size as usize];
                self.read_page(mapped.phys, &mut bytes);
                match runs.last_mut() {
                    Some((first, run, masks)) if *first + masks.len() == at => {
                        run.extend_from_slice(&bytes);
                        masks.push(mask);
                    }
                    _ => runs.push((at, bytes, vec![mask])),
                }
            }
            for (first, bytes, masks) in &runs {
                self.privatize_masked(&mut pages, *first, bytes, masks);
            }
            drop(pages);
            if let Some(prefault) = &self.prefault {
                for (first, bytes, _) in &runs {
                    prefault.prefault(*first as u64 * page_size, bytes.len() as u64);
                }
            }
            return Ok(());
        }
        Err(Errno::ENOMEM)
    }

    /// cladefs: maps the pages of the `len` bytes at `offset` for the guest ahead of its accesses,
    /// as the guest asks for the pages it maps to read (doc-4's `MAP_PREFAULT`): those the window
    /// names and none installed yet are installed now, as their first faults would install them
    /// ([`Self::reinstall`]), in runs of memory following on; then each page installed, or private,
    /// is mapped for the guest (`Prefault`): each one's first access otherwise takes the hypervisor
    /// a fault, which nested virtualization makes dear (TASK-112.1), and a page not installed, a
    /// userfaultfd fault besides (backlog doc-13: a `MAP` names pages, their first touch installs
    /// them, TASK-276.6). Pages the window hasn't named are left to the guest's faults, which this
    /// mustn't wait for: what waits for the daemon's replies may be holding them up. Nothing
    /// outside the second stage is mapped, nor for the guest without a `Prefault`.
    pub fn prefault(&self, offset: u64, len: u64) {
        let page_size = page_size() as usize;
        let end = offset.saturating_add(len).min(self.size as u64);
        if offset >= end {
            return;
        }
        let (first, last) = (offset as usize / page_size, (end as usize).div_ceil(page_size));
        let runs: Vec<std::ops::Range<usize>> = {
            let mut pages = self.pages.lock().unwrap();
            if pages.released {
                return;
            }
            // The runs to install: pages named, left out, not private, that a fault would install
            // as they are.
            let named = |page: &PageChanges| {
                !page.withheld
                    && !page.restricted
                    && !page.is_private()
                    && page.mapped.is_some_and(|mapped| !mapped.installed())
            };
            let follows = |before: &PageChanges, page: &PageChanges| {
                matches!((before.mapped, page.mapped), (Some(before), Some(page))
                    if before.phys.arena == page.phys.arena
                        && before.phys.offset + page_size as u64 == page.phys.offset)
            };
            let mut installs: Vec<std::ops::Range<usize>> = Vec::new();
            for at in (first..last).filter(|&at| named(&pages.pages[at])) {
                match installs.last_mut() {
                    Some(run)
                        if run.end == at && follows(&pages.pages[at - 1], &pages.pages[at]) =>
                    {
                        run.end = at + 1
                    }
                    _ => installs.push(at..at + 1),
                }
            }
            // cladefs: each in room made for it in its share, and no more of them than seven eighths
            // of it, the rest left to the guest's faults: installed all, then trimmed, a call over
            // a guest's pages named scattered, the range and the names its own, took the process
            // past the mappings it may make, and on, installing what it then left out (board
            // 8493).
            let share = self.share.load(Ordering::Relaxed);
            installs.truncate(share - share / 8);
            if !installs.is_empty() {
                let used = pages.tick();
                for run in installs {
                    self.trim(&mut pages, 1, Some(run.start));
                    let now = self.now();
                    let _busy = self.busy.doing(Doing::Reinstall, now);
                    let phys = pages.pages[run.start].mapped.expect("a page named").phys;
                    pages.update(run.clone(), |pages| {
                        for page in pages {
                            page.made = page.made.wrapping_add(1);
                            page.changed = now;
                            page.anon_vma = false;
                            page.wp_partial = false;
                            if let Some(mapped) = &mut page.mapped {
                                (mapped.installed, mapped.used) = (1, used);
                            }
                        }
                    });
                    let addr = self.base + run.start * page_size;
                    self.install(addr, run.len() * page_size, self.memory(phys));
                }
            }
            // cladefs: private pages too, their memory filled here (backlog doc-13), unless stale
            // or currently coalesced into an anonymous VMA.
            let mapped = |page: &PageChanges| {
                !page.withheld
                    && ((page.is_private() && !page.stale && !page.anon_vma)
                        || page.mapped.is_some_and(|mapped| mapped.installed()))
            };
            let mut runs: Vec<std::ops::Range<usize>> = Vec::new();
            for at in (first..last).filter(|&at| mapped(&pages.pages[at])) {
                match runs.last_mut() {
                    Some(run) if run.end == at => run.end = at + 1,
                    _ => runs.push(at..at + 1),
                }
            }
            runs
        };
        let Some(prefault) = &self.prefault else { return };
        for run in runs {
            let (offset, len) = ((run.start * page_size) as u64, (run.len() * page_size) as u64);
            prefault.prefault(offset, len);
        }
    }

    /// The host address of the `len` bytes at `offset`, as a length in host terms.
    fn addr(&self, offset: u64, len: u64) -> (usize, usize) {
        let (offset, len) = (offset as usize, len as usize);
        assert!(offset <= self.size && len <= self.size - offset, "out of the second stage");
        (self.base + offset, len)
    }
    /// Overwrites non-private sub-pages of partially-private host pages directly in
    /// [`PrivateMemory`] from `phys` (when `STAGE_MAP` already has the backing page in hand),
    /// remapping `PrivateMemory` back in place of any stale anonymous VMA without leaving extra
    /// VMAs behind.
    fn apply_in_place_refreshes(
        &self,
        refreshes: &[(usize, crate::pages::PhysLocation, u16, bool, bool)],
    ) {
        let Some(private) = self.private.get() else { return };
        let fd = private.fd.as_raw_fd();
        let ps = page_size() as usize;
        let mut buf = vec![0u8; ps];
        for &(at, phys, mask, remap_vma, want_wp) in refreshes {
            self.read_page(phys, &mut buf);
            let page_offset = (at * ps) as u64;
            for slot in 0..self.subpages() {
                if mask & (1u16 << slot) != 0 {
                    continue;
                }
                let within = slot * self.unit;
                self.host.write_subpage(
                    fd,
                    page_offset + within as u64,
                    &buf[within..within + self.unit],
                );
            }
            if remap_vma {
                self.map_private_vma(self.base + at * ps, want_wp);
            }
        }
    }
}

impl<H: HostMemory> SecondStage for UffdSecondStage<H> {
    /// cladefs: names the pages, installing none (backlog doc-13: a `MAP` names pages, their first
    /// touch installs them, TASK-276.6): what was there is taken away ([`Self::take_away`]),
    /// and each page left out, as the window names it, for its first fault to install
    /// ([`Self::reinstall`]), or a `PRIVATE` to fill in place, or the guest's asking to read it
    /// next to install ahead ([`Self::prefault`]). Installed as it was mapped, every page mapped
    /// took an `mmap` there, and a page the guest then stored to without reading it, a write's,
    /// took another over it, its TLB flushed on every CPU of the process's and the guest's.
    /// cladefs: a fully-private page there stays, named nothing (doc-26, spec rule mapsKeepPrivate);
    /// a partially-private page refreshes its non-private sub-pages in place directly from `phys`,
    /// collapsing any stale anonymous VMA back into `PrivateMemory`.
    fn map(&self, offset: u64, phys: crate::pages::PhysLocation, len: u64) {
        let (addr, len) = self.addr(offset, len);
        let range = self.page_range(addr, len);
        let page_size = page_size();
        let all_mask = self.all_subpages_mask();
        let process_writes = self.process_writes.load(Ordering::Relaxed);
        let keeps = if rules().maps_keep_private { Private::Keep } else { Private::End };
        let name = |pages: &mut Pages| {
            let used = pages.tick();
            let taking = pages.take_away_bytes(
                offset as usize,
                offset as usize + len,
                keeps,
                self.unit,
                all_mask,
                false,
            );
            Self::took(&self.taken.left_out, taking.installed);
            let mut refreshes = Vec::new();
            let mut wp_added = false;
            pages.update(range.clone(), |pages| {
                for (idx, page) in pages.iter_mut().enumerate() {
                    if page.private_mask == all_mask && rules().maps_keep_private {
                        continue;
                    }
                    let at = range.start + idx;
                    let offset = phys.offset + idx as u64 * page_size;
                    let phys = crate::pages::PhysLocation { arena: phys.arena, offset };
                    if page.is_partially_private(all_mask) {
                        let mask = page.private_mask;
                        page.stale = false;
                        page.mapped = None;
                        page.restricted = false;
                        if page.anon_vma {
                            // Keep an existing anonymous VMA intact so `map()` never splits a
                            // coalesced span past the VMA budget; `PrivateMemory` is updated in
                            // place below and remapped lazily on the next touch.
                            page.wp_partial = false;
                            refreshes.push((at, phys, mask, false, false));
                        } else {
                            let want_wp = process_writes && mask != all_mask;
                            let remap_vma = page.wp_partial != want_wp;
                            wp_added |= want_wp && !page.wp_partial;
                            page.wp_partial = want_wp;
                            refreshes.push((at, phys, mask, remap_vma, want_wp));
                        }
                        continue;
                    }
                    // Direct callers (e.g. unit tests) that call `map()` without `window_mapped()`
                    // still mark the full host page present in `mapped_mask`.
                    if page.mapped_mask == 0 {
                        page.mapped_mask = all_mask;
                    }
                    // Left installed as it was, past the rule, what a fault installs next is it.
                    let installed = u8::from(page.mapped.is_some_and(|m| m.installed()));
                    let installed = if taking.installed { 0 } else { installed };
                    page.mapped = Some(Mapped { phys, installed, used });
                    page.restricted = false;
                }
            });
            if wp_added && self.trim_for_stale(pages) {
                for refresh in &mut refreshes {
                    if pages.pages[refresh.0].anon_vma {
                        refresh.3 = false;
                    }
                }
            }
            (taking, refreshes)
        };
        self.change(addr, len, 1, name, |(taking, refreshes)| {
            self.take_away(addr, len, taking);
            self.apply_in_place_refreshes(&refreshes);
        });
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) {
        let ps = page_size();
        let (start_off, end_off) = (offset as usize, (offset + len) as usize);
        let h_start = offset - offset % ps;
        let h_end = (offset + len).next_multiple_of(ps);
        let (h_addr, h_len) = self.addr(h_start, h_end - h_start);
        let range = self.page_range(h_addr, h_len);
        let all_mask = self.all_subpages_mask();
        let forget = |pages: &mut Pages| {
            let mut taking =
                pages.take_away_bytes(start_off, end_off, private, self.unit, all_mask, true);
            Self::took(&self.taken.left_out, taking.installed);
            pages.update(range, |pages| {
                pages.iter_mut().for_each(|page| (page.mapped, page.restricted) = (None, false))
            });
            if !taking.newly_staled.is_empty() && self.trim_for_stale(pages) {
                taking.newly_staled.clear();
            }
            taking
        };
        self.change(h_addr, h_len, 1, forget, |taking| self.take_away(h_addr, h_len, taking));
    }

    /// cladefs: the window's change of a range it mapped, made at once (TASK-91.16): each map of
    /// the very pages installed where it maps them, as a `MAP` of what a range maps already, leaves
    /// them in place, the memory staying; every other page of the range is taken away
    /// ([`Self::take_away`]), the pages a map covers named, installed as they are first touched
    /// ([`SecondStage::map`]), the rest mapping nothing. Made in steps, each page would be left
    /// out, then named again: an unmap of the old memory, flushing the host's TLBs and the
    /// hypervisor's mappings, then the guest's accesses faulting the pages in again.
    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) {
        let ps = page_size();
        let all_mask = self.all_subpages_mask();
        let process_writes = self.process_writes.load(Ordering::Relaxed);
        // board 11673: handle both host-page-aligned and sub-page (`self.unit`-aligned) remaps
        // atomically under the same `self.pages` lock so concurrent `make_private` never observes
        // cleared `mapped_mask` bits between unmap and `Anew::Mapped`/`Anew::Map`.
        let (start_off, end_off) = (offset as usize, (offset + len) as usize);
        let h_start = offset - offset % ps;
        let h_end = (offset + len).next_multiple_of(ps);
        let (addr, h_len) = self.addr(h_start, h_end - h_start);
        let range = self.page_range(addr, h_len);
        let page_size = ps as usize;
        let maps: Vec<(usize, usize, crate::pages::PhysLocation)> = (anew.iter())
            .filter_map(|anew| match *anew {
                Anew::Map { offset, phys, len } => {
                    let (addr, len) = self.addr(offset, len);
                    Some((addr, len, phys))
                }
                Anew::Mapped { .. } => None,
            })
            .collect();
        let record = |pages: &mut Pages| {
            let used = pages.tick();
            // The pages a map leaves in place, as they are.
            let mut kept = vec![false; range.len()];
            for &(addr, len, phys) in &maps {
                let mapping = self.page_range(addr, len);
                if pages.installed_at(mapping.clone(), phys) {
                    kept[mapping.start - range.start..mapping.end - range.start].fill(true);
                    pages.update(mapping, |pages| {
                        for page in pages {
                            if let Some(mapped) = &mut page.mapped {
                                mapped.used = used;
                            }
                        }
                    });
                }
            }
            // Pages covered by a subsequent `Anew::Map` in this batch will be refreshed in place
            // if partially private, so `take_away_bytes` need not split their VMA with Anonymous.
            let mut mapped_by_anew = vec![false; range.len()];
            for &(m_addr, m_len, _) in &maps {
                let m = self.page_range(m_addr, m_len);
                mapped_by_anew[m.start - range.start..m.end - range.start].fill(true);
            }
            // Snapshot prior VMA state before `take_away_bytes` marks partially-private pages
            // stale so `Anew::Map` below preserves already-anonymous VMAs without splitting a
            // coalesced span and avoids redundant remaps on already-mapped `PrivateMemory` pages.
            let was_anon: Vec<bool> =
                pages.pages[range.clone()].iter().map(|p| p.anon_vma).collect();
            let was_wp: Vec<bool> =
                pages.pages[range.clone()].iter().map(|p| p.wp_partial).collect();
            // Each run of the rest taken away, and its pages mapping nothing, until named anew.
            let mut taken: Vec<(std::ops::Range<usize>, Taking)> = Vec::new();
            let mut at = range.start;
            while at < range.end {
                if kept[at - range.start] {
                    // Even when a host page's installed backing stays in place, a `Private::End`
                    // remap must clear `mapped_mask` over the remapped byte range so unmapped
                    // sub-pages are not retained in `mapped_mask` after `Anew::Mapped` runs
                    // (board 15176).
                    if matches!(private, Private::End) {
                        let mask = self.subpage_mask(
                            at,
                            start_off.max(at * page_size),
                            end_off.min((at + 1) * page_size),
                        );
                        // `mapped_mask` is not indexed by `Pages::runs`, so mutate directly under
                        // the lock without rebuilding run ranges per page (review 282 finding 1627).
                        pages.pages[at].mapped_mask &= !mask;
                    }
                    at += 1;
                    continue;
                }
                let start = at;
                while at < range.end && !kept[at - range.start] {
                    at += 1;
                }
                let run_start = (start * page_size).max(start_off);
                let run_end = (at * page_size).min(end_off);
                let mut taking =
                    pages.take_away_bytes(run_start, run_end, private, self.unit, all_mask, true);
                Self::took(&self.taken.left_out, taking.installed);
                pages.update(start..at, |pages| {
                    pages.iter_mut().for_each(|page| (page.mapped, page.restricted) = (None, false))
                });
                // Remove from `newly_staled` any page that an `Anew::Map` below will immediately
                // refresh in place (avoiding a pointless Anonymous VMA round-trip).
                taking.newly_staled.retain(|&p| !mapped_by_anew[p - range.start]);
                taken.push((start..at, taking));
            }
            // Apply `Anew::Mapped` and `Anew::Map` atomically in wire order under the same lock,
            // preventing any TOCTOU race with concurrent `make_private` calls.
            let gives_back = rules().mapping_gives_back_withheld;
            let mut extra_withheld = Vec::new();
            let mut extra_staled = Vec::new();
            let mut refreshes = Vec::new();
            let mut wp_added = false;
            for entry in anew {
                match *entry {
                    Anew::Mapped { offset: m_off, len: m_len } => {
                        let (m_start_off, m_end_off) = (m_off as usize, (m_off + m_len) as usize);
                        let h_s = m_off - m_off % ps;
                        let h_e = (m_off + m_len).next_multiple_of(ps);
                        let (m_addr, m_hlen) = self.addr(h_s, h_e - h_s);
                        let m_range = self.page_range(m_addr, m_hlen);
                        pages.update(m_range.clone(), |slice| {
                            for (idx, page) in slice.iter_mut().enumerate() {
                                let p = m_range.start + idx;
                                let mask = self.subpage_mask(p, m_start_off, m_end_off);
                                page.mapped_mask |= mask;
                                page.made = page.made.wrapping_add(1);
                                if gives_back && page.withheld {
                                    page.withheld = false;
                                    extra_withheld.push(p);
                                }
                                if page.is_partially_private(all_mask)
                                    && !mapped_by_anew[p - range.start]
                                {
                                    if !page.anon_vma {
                                        extra_staled.push(p);
                                    }
                                    page.stale = true;
                                    page.anon_vma = true;
                                    page.wp_partial = false;
                                }
                            }
                        });
                    }
                    Anew::Map { offset: m_off, phys, len: m_len } => {
                        let (m_addr, m_len) = self.addr(m_off, m_len);
                        let mapping = self.page_range(m_addr, m_len);
                        if kept[mapping.start - range.start] {
                            // Direct callers that pass `Anew::Map` without `Anew::Mapped` still
                            // mark the full host page present in `mapped_mask`.
                            pages.update(mapping, |slice| {
                                for page in slice {
                                    if page.mapped_mask == 0 {
                                        page.mapped_mask = all_mask;
                                    }
                                }
                            });
                            continue;
                        }
                        pages.update(mapping.clone(), |slice| {
                            for (idx, page) in slice.iter_mut().enumerate() {
                                if page.private_mask == all_mask && rules().maps_keep_private {
                                    continue;
                                }
                                let p = mapping.start + idx;
                                let p_offset = phys.offset + (idx * page_size) as u64;
                                let p_phys =
                                    crate::pages::PhysLocation { offset: p_offset, ..phys };
                                if page.is_partially_private(all_mask) {
                                    let mask = page.private_mask;
                                    page.stale = false;
                                    page.mapped = None;
                                    page.restricted = false;
                                    if was_anon[p - range.start] {
                                        page.anon_vma = true;
                                        page.wp_partial = false;
                                        refreshes.push((p, p_phys, mask, false, false));
                                    } else {
                                        let want_wp = process_writes && mask != all_mask;
                                        let prev_wp = was_wp[p - range.start];
                                        let remap_vma = prev_wp != want_wp;
                                        wp_added |= want_wp && !prev_wp;
                                        page.anon_vma = false;
                                        page.wp_partial = want_wp;
                                        refreshes.push((p, p_phys, mask, remap_vma, want_wp));
                                    }
                                    continue;
                                }
                                if page.mapped_mask == 0 {
                                    page.mapped_mask = all_mask;
                                }
                                page.mapped = Some(Mapped { phys: p_phys, installed: 0, used });
                            }
                        });
                    }
                }
            }
            if (wp_added
                || !extra_staled.is_empty()
                || taken.iter().any(|(_, t)| !t.newly_staled.is_empty()))
                && self.trim_for_stale(pages)
            {
                extra_staled.clear();
                for (_, t) in &mut taken {
                    t.newly_staled.clear();
                }
                for refresh in &mut refreshes {
                    if pages.pages[refresh.0].anon_vma {
                        refresh.3 = false;
                    }
                }
            }
            (taken, extra_withheld, extra_staled, refreshes)
        };
        // The ranges it takes away: between the maps it leaves in place, one more than they.
        let room = maps.len() + 1;
        self.change(
            addr,
            h_len,
            room,
            record,
            |(taken, extra_withheld, extra_staled, refreshes)| {
                for (run, taking) in taken {
                    let addr = self.base + run.start * page_size;
                    self.take_away(addr, run.len() * page_size, taking);
                }
                for at in extra_withheld {
                    let addr = self.base + at * page_size;
                    self.host.protect(addr, page_size, libc::PROT_READ | libc::PROT_WRITE);
                }
                for at in extra_staled {
                    self.mark_stale_vma(self.base + at * page_size);
                }
                self.apply_in_place_refreshes(&refreshes);
            },
        );
    }

    fn window_mapped(&self, offset: u64, len: u64) {
        let ps = page_size();
        let (start_off, end_off) = (offset as usize, (offset + len) as usize);
        let h_start = offset - offset % ps;
        let h_end = (offset + len).next_multiple_of(ps);
        let (addr, h_len) = self.addr(h_start, h_end - h_start);
        let page_size = ps as usize;
        let range = self.page_range(addr, h_len);
        let all_mask = self.all_subpages_mask();
        let mut pages = self.pages.lock().unwrap();
        if pages.released {
            return;
        }
        // Each page counts the mapping as a change, so that a fault that found nothing there
        // before withholds nothing now. A page withheld is unmapped memory, registered for
        // missing faults, made accessible again. A partially-private page that is not yet stale
        // becomes stale so newly mapped non-private sub-pages refresh on next access.
        let gives_back = rules().mapping_gives_back_withheld;
        let withheld: Vec<usize> =
            range.clone().filter(|&at| gives_back && pages.pages[at].withheld).collect();
        let mut staled = Vec::new();
        pages.update(range.clone(), |slice| {
            for (idx, page) in slice.iter_mut().enumerate() {
                let at = range.start + idx;
                page.mapped_mask |= self.subpage_mask(at, start_off, end_off);
                page.made = page.made.wrapping_add(1);
                page.withheld &= !gives_back;
                if page.is_partially_private(all_mask) {
                    if !page.anon_vma {
                        staled.push(at);
                    }
                    page.stale = true;
                    page.anon_vma = true;
                    page.wp_partial = false;
                }
            }
        });
        for at in withheld {
            let addr = self.base + at * page_size;
            self.host.protect(addr, page_size, libc::PROT_READ | libc::PROT_WRITE);
        }
        let coalesced = !staled.is_empty() && self.trim_for_stale(&mut pages);
        if !coalesced {
            for &at in &staled {
                self.mark_stale_vma(self.base + at * page_size);
            }
        }
    }
}

use super::read_at;

impl<H: HostMemory> UffdSecondStage<H> {
    /// The memory of the page at `phys`, which the window maps read-only. Not mapped for the guest
    /// ahead of its accesses (`Prefault`) but those it asks for ([`Self::prefault`]):
    /// mapped for it, the hypervisor's pre-fault took a fifth of the VM process's time changing the
    /// window, and its pages, in the host's page tables, made each later unmap of them flush the
    /// host's and the hypervisor's TLBs on every CPU (TASK-109).
    fn memory(&self, phys: crate::pages::PhysLocation) -> Memory {
        // A page of an arena the window may not map is the daemon's error, which the guest must
        // not get past.
        let (fd, read_only) =
            self.memories.fd(phys.arena).expect("a window's page is of its arenas");
        // Memory this process holds read-only, the default arena's, public bases' pages, is mapped
        // private: userfaultfd tracks writes to a mapping that may be made writable alone, and a
        // write to a private one could only copy the page into this process, which the window
        // never lets it make, as it write-protects every page it maps. Its loads read the very
        // pages.
        Memory::File { fd, offset: phys.offset, shared: !read_only }
    }

    /// Installs `memory` at the `len` bytes at `addr`, which the window maps read-only.
    fn install(&self, addr: usize, len: usize, memory: Memory) {
        let writable = libc::PROT_READ | libc::PROT_WRITE;
        let prot = if rules().map_with_window_protection { libc::PROT_READ } else { writable };
        self.host.map(addr, len, prot, memory);
        // Writes are tracked by write-protecting the page, rather than by its protection, whose
        // faults userfaultfd does not report. The new mapping is read-only until it is
        // write-protected, so that a write meanwhile fails rather than going untracked.
        self.host.register(addr, len, UFFDIO_REGISTER_MODE_WP);
        // Mapped writable already, it needs no protection changed (TASK-26.18.3).
        let make_writable = prot != writable;
        if make_writable && !rules().write_protect_before_writable {
            self.host.protect(addr, len, writable);
        }
        self.host.write_protect(addr, len);
        if make_writable && rules().write_protect_before_writable {
            self.host.protect(addr, len, writable);
        }
    }

    /// Leaves the `len` bytes at `addr` out: memory registered for missing faults. cladefs: its
    /// private memory, of a window that copies on write, unfilled there.
    fn leave_out(&self, addr: usize, len: usize) {
        self.leave_out_emptying(addr, len, &[]);
    }

    /// As [`Self::leave_out`], cladefs: emptying the private pages of `private`, runs of its pages,
    /// once the memory there is mapped anew, inaccessible, and before it is accessible again: with
    /// nothing mapping them then, as their own mapping went with the `mmap`, emptying them flushes
    /// no TLB (see the module docs, TASK-276.6).
    fn leave_out_emptying(&self, addr: usize, len: usize, private: &[std::ops::Range<usize>]) {
        // The new memory is inaccessible until it is registered, so that an access meanwhile fails
        // rather than faulting in a page of zeros.
        let writable = libc::PROT_READ | libc::PROT_WRITE;
        let prot = if rules().register_before_accessible { libc::PROT_NONE } else { writable };
        self.host.map(addr, len, prot, self.base_memory(addr));
        self.empty_private(private);
        self.host.register(addr, len, UFFDIO_REGISTER_MODE_MISSING);
        self.host.protect(addr, len, writable);
    }

    /// Makes room in its share for `room` more runs or restrictions, with its pages' lock held
    /// (`pages`): while what it holds and they are more than its share, leaves out the runs
    /// installed or faulted on longest ago, then lifts the restrictions made longest ago, down to
    /// seven eighths of its share less `room`, so that it is not done at each change. Never page
    /// `keep`'s run, nor its restriction, which a fault waits on: left out, or lifted, the fault's
    /// access, retried, would fault again, for good. cladefs: a restriction lifted, the page
    /// faults to the window once more, which restricts it again (board 8493); a trim looks at the
    /// runs alone, where it walked every page of the window to find them, 16.7M of a 64 GiB
    /// window's, holding the lock every fault takes (board 8495).
    fn trim(&self, pages: &mut Pages, room: usize, keep: Option<usize>) {
        let share = self.share.load(Ordering::Relaxed);
        if pages.released || pages.held().saturating_add(room) <= share {
            return;
        }
        let low = (share - share / 8).saturating_sub(room);
        let now = self.now();
        let _busy = self.busy.doing(Doing::Trim, now);
        let page_size = page_size() as usize;
        let kept = keep.and_then(|keep| pages.run_of(keep));
        let mut runs: Vec<(u64, usize)> = (pages.runs.iter())
            .filter(|&(&start, _)| Some(start) != kept)
            .map(|(&start, run)| (run.used, start))
            .collect();
        runs.sort_unstable();
        for (_, start) in runs {
            if pages.held() <= low {
                break;
            }
            // Leaving out another run leaves this one as it was.
            let end = pages.runs[&start].end;
            pages.update(start..end, |pages| {
                for page in pages {
                    page.made = page.made.wrapping_add(1);
                    page.changed = now;
                    if let Some(mapped) = &mut page.mapped {
                        mapped.installed = 0;
                        page.restricted = false;
                    }
                }
            });
            Self::took(&self.taken.left_out, true);
            self.leave_out(self.base + start * page_size, (end - start) * page_size);
        }
        let mut kept_restricted = false;
        while pages.held() > low {
            let Some(at) = pages.restricted_order.pop_front() else { break };
            if Some(at) == keep {
                kept_restricted = true;
                continue;
            }
            let page = pages.pages[at];
            if !page.restricts() {
                continue;
            }
            pages.update(at..at + 1, |page| {
                (page[0].withheld, page[0].restricted, page[0].for_worker) = (false, false, false)
            });
            let writable = libc::PROT_READ | libc::PROT_WRITE;
            self.host.protect(self.base + at * page_size, page_size, writable);
            let offset = (at * page_size) as u64;
            changed_protection("lifted, its window's share full", offset, page.made, None);
        }
        if kept_restricted && let Some(keep) = keep {
            pages.restricted_order.push_front(keep);
        }
        self.coalesce_anon_vmas(pages, room, keep);
    }

    /// Trims runs and restrictions, then coalesces stale anonymous VMAs if `held() > share`;
    /// returns `true` when `anon_vma`/`wp_partial` spans were just coalesced into an anonymous VMA
    /// (so callers can skip per-page `mark_stale_vma` calls).
    fn trim_for_stale(&self, pages: &mut Pages) -> bool {
        let share = self.share.load(Ordering::Relaxed);
        if pages.released || pages.held() <= share {
            return false;
        }
        // Evict clean runs and restrictions first via `trim`, then check whether coalescing is
        // still needed (or already happened inside `trim`).
        let before = pages.anon_runs + pages.wp_partials;
        self.trim(pages, 0, None);
        pages.anon_runs + pages.wp_partials < before
    }

    /// Coalesces disjoint `anon_vma`/`wp_partial` runs into at most one anonymous VMA per side of
    /// `keep` when `held() + room > share`, bounding kernel VMAs even under thousands of
    /// non-adjacent stale or write-protected partial pages (board 8493 / review 100 finding 344 /
    /// review 102 findings 349 & 350).
    ///
    /// Crucially, `page.stale` is NOT set on fresh private pages swept into the coalesced span:
    /// their [`PrivateMemory`] still holds up-to-date bytes for every sub-page while their daemon
    /// PTE may remain resident, so their next touch remaps [`PrivateMemory`] directly via
    /// [`Self::restore_coalesced_private`] without calling the daemon.
    fn coalesce_anon_vmas(&self, pages: &mut Pages, room: usize, keep: Option<usize>) {
        let share = self.share.load(Ordering::Relaxed);
        if pages.held().saturating_add(room) <= share || (pages.anon_runs + pages.wp_partials) <= 1
        {
            return;
        }
        let page_size = page_size() as usize;
        let first_anon = pages.pages.iter().position(|p| p.anon_vma || p.wp_partial);
        let last_anon = pages.pages.iter().rposition(|p| p.anon_vma || p.wp_partial);
        let (Some(first), Some(last)) = (first_anon, last_anon) else { return };
        let skip = keep.map(|k| match pages.run_of(k) {
            Some(start) => start..pages.runs[&start].end,
            None => k..k + 1,
        });
        let mut spans = Vec::with_capacity(2);
        let total_end = last + 1;
        match skip {
            Some(s) if s.start < total_end && s.end > first => {
                if first < s.start {
                    spans.push(first..s.start);
                }
                if s.end < total_end {
                    spans.push(s.end..total_end);
                }
            }
            _ => spans.push(first..total_end),
        }
        let writable = libc::PROT_READ | libc::PROT_WRITE;
        let prot = if rules().register_before_accessible { libc::PROT_NONE } else { writable };
        for span in spans {
            pages.update(span.clone(), |slice| {
                for page in slice {
                    page.anon_vma = true;
                    page.wp_partial = false;
                    page.restricted = false;
                    page.withheld = false;
                    if let Some(mapped) = &mut page.mapped {
                        mapped.installed = 0;
                    }
                }
            });
            let addr = self.base + span.start * page_size;
            let len = span.len() * page_size;
            self.host.map(addr, len, prot, Memory::Anonymous);
            self.host.register(addr, len, UFFDIO_REGISTER_MODE_MISSING);
            self.host.protect(addr, len, writable);
        }
    }

    /// Installs the page at `addr`, if the window maps it and it is left out, with those left out
    /// around it whose memory follows on from it, as the window names them, and returns whether it
    /// did. A page installed is counted as used. cladefs: left out past the budget, or named and
    /// never installed yet (backlog doc-13: a `MAP` names pages, their first touch installs them,
    /// TASK-276.6), under the lock the window's changes take: a change since the fault found the
    /// page is what is installed. A private page needs nothing: filled, its fault came before it
    /// was, and its access finds it now.
    fn reinstall(&self, addr: usize) -> Reinstalled {
        let page_size = page_size() as usize;
        let at = self.page_range(addr, 1).start;
        let mut pages = self.pages.lock().unwrap();
        if pages.pages[at].is_private() {
            if pages.pages[at].stale {
                return Reinstalled::Stale;
            }
            if pages.pages[at].anon_vma {
                self.restore_coalesced_private(&mut pages, at, false);
            }
            return Reinstalled::Done;
        }
        let used = pages.tick();
        let Some(mapped) = pages.pages[at].mapped else { return Reinstalled::Miss };
        if mapped.installed() {
            pages.update(at..at + 1, |page| {
                if let Some(mapped) = &mut page[0].mapped {
                    mapped.used = used;
                }
            });
            return Reinstalled::Miss;
        }
        // cladefs: in room made for it in its share, as it may install a run more (board 8493).
        self.trim(&mut pages, 1, Some(at));
        let phys = mapped.phys;
        // The pages around it left out with it, of memory following on, as far as a chunk's.
        let left_out_with = |page: &PageChanges, distance: i64| {
            !page.is_private()
                && page.mapped.is_some_and(|other| {
                    !other.installed()
                        && other.phys.arena == phys.arena
                        && other.phys.offset as i64 - phys.offset as i64
                            == distance * page_size as i64
                })
        };
        const MOST: usize = 512;
        let mut start = at;
        while start > 0
            && at - start < MOST
            && left_out_with(&pages.pages[start - 1], start as i64 - 1 - at as i64)
        {
            start -= 1;
        }
        let mut end = at + 1;
        while end < pages.pages.len()
            && end - start < MOST
            && left_out_with(&pages.pages[end], end as i64 - at as i64)
        {
            end += 1;
        }
        let first = crate::pages::PhysLocation {
            arena: phys.arena,
            offset: phys.offset - ((at - start) * page_size) as u64,
        };
        // cladefs: with the rule turned off, installed as the fault found it, its lock let go of
        // meanwhile, whatever a change made of the pages since.
        if !rules().install_as_named_now {
            drop(pages);
            pages = self.pages.lock().unwrap();
        }
        let now = self.now();
        pages.update(start..end, |pages| {
            for page in pages {
                page.made = page.made.wrapping_add(1);
                page.changed = now;
                page.anon_vma = false;
                page.wp_partial = false;
                if let Some(mapped) = &mut page.mapped {
                    mapped.installed = 1;
                    mapped.used = used;
                }
            }
        });
        let len = (end - start) * page_size;
        let _busy = self.busy.doing(Doing::Reinstall, now);
        self.install(self.base + start * page_size, len, self.memory(first));
        Reinstalled::Done
    }

    /// cladefs: what it holds at window offset `offset` and around it, and what it is doing: for a
    /// vCPU whose access keeps failing to tell of ([`describe_windows`]). Waits for its pages'
    /// lock no more than a moment, as what holds it may be what holds the vCPU up.
    fn describe_page(&self, offset: u64) -> String {
        let now = self.now();
        let ago = |at: u64| std::time::Duration::from_nanos(now.saturating_sub(at));
        let (doing, since) = self.busy.now();
        let doing = match doing {
            Doing::Nothing => "nothing".to_owned(),
            doing => format!("{doing:?} for {:?}", ago(since)),
        };
        let serving = match self.busy.serving.load(Ordering::Relaxed) {
            0 => "waiting for faults".to_owned(),
            since => format!("busy for {:?}", ago(since - 1)),
        };
        let mut said = format!(
            "the second stage at {:#x}, {} bytes, is doing {doing}; its fault thread is {serving}",
            self.base, self.size
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        let pages = loop {
            match self.pages.try_lock() {
                Ok(pages) => break Some(pages),
                // Held past the deadline: none, as the caller takes it.
                Err(_) if std::time::Instant::now() >= deadline => break None,
                // Held still: tried again.
                Err(_) => std::hint::spin_loop(),
            }
        };
        let Some(pages) = pages else {
            said.push_str("; its pages' lock stayed held for 100ms");
            return said;
        };
        let count = |what: fn(&PageChanges) -> bool| pages.pages.iter().filter(|p| what(p)).count();
        let installed = |page: &PageChanges| page.mapped.is_some_and(|mapped| mapped.installed());
        let left_out = |page: &PageChanges| page.mapped.is_some_and(|mapped| !mapped.installed());
        said.push_str(&format!(
            "; {} runs installed of a budget of {}, {} pages installed, {} left out, {} private, \
             {} withheld, {} restricted ({} for workers' writes)",
            pages.runs.len(),
            self.budget(),
            count(installed),
            count(left_out),
            count(|page| page.is_private()),
            count(|page| page.withheld),
            count(|page| page.restricted),
            count(|page| page.restricted && page.for_worker),
        ));
        let at = (offset / page_size()) as usize;
        if let Some(page) = pages.pages.get(at) {
            let state = match page.mapped {
                _ if page.is_private() => format!(
                    "private(mask={:#x}{})",
                    page.private_mask,
                    if page.stale { ", stale" } else { "" }
                ),
                Some(mapped) => format!(
                    "{} of {:?} at {:#x}",
                    if mapped.installed() { "installed" } else { "left out" },
                    mapped.phys.arena,
                    mapped.phys.offset
                ),
                None => "nothing mapped".to_owned(),
            };
            said.push_str(&format!(
                "; offset {offset:#x}: {state}{}{}{}, changed {} times, last {:?} ago",
                if page.withheld { ", withheld" } else { "" },
                if page.restricted { ", restricted to reads" } else { "" },
                if page.restricted && page.for_worker { " for a worker's write" } else { "" },
                page.made,
                ago(page.changed),
            ));
        }
        said
    }
}

impl<H: HostMemory> Share for UffdSecondStage<H> {
    fn shared(&self, share: usize) {
        let mut pages = self.pages.lock().unwrap();
        self.share.store(share, Ordering::Relaxed);
        self.trim(&mut pages, 0, None);
    }

    fn told(&self) {
        if let Some(told) = self.on_shared.get() {
            told();
        }
    }
}

impl<H: HostMemory> Drop for UffdSecondStage<H> {
    /// cladefs: its share goes to the windows left (board 8493).
    fn drop(&mut self) {
        self.mappings.leave();
    }
}

/// The thread serving a second stage's faults, which stops when this is dropped.
pub struct FaultThread {
    stop: Arc<File>,
    /// cladefs: what it polls for a guest's access failing ([`guest_access_failed`]).
    lift: Arc<Lift>,
    thread: Option<crate::thread::Thread<()>>,
}

impl Drop for FaultThread {
    fn drop(&mut self) {
        forget_lift(&self.lift);
        (&*self.stop).write_all(&1u64.to_ne_bytes()).expect("stop the fault thread");
        if let Err(panic) = self.thread.take().unwrap().join() {
            std::panic::resume_unwind(panic);
        }
    }
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests;
