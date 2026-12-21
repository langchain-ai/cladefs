// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Memory-ordering rules for Shuttle verification, vCPU thread registry, worker-restriction lifts,
//! and serving-stage diagnostics.

use super::*;

/// cladefs: what a second stage is doing to its memory, holding its pages' lock, and since when, in
/// nanoseconds from its start: what a vCPU whose access keeps failing tells of
/// ([`describe_windows`]).
#[derive(Default)]
pub(super) struct Busy {
    pub(super) doing: AtomicU8,
    pub(super) since: AtomicU64,
    /// When its fault thread began resolving the faults and lifting the restrictions it is on
    /// now, one past, or none while it waits for more: the lifts a vCPU's failing access asks for
    /// wait for it (`guest_access_failed`).
    pub(super) serving: AtomicU64,
}

/// cladefs: what [`Busy`] says a second stage is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Doing {
    Nothing = 0,
    /// A change the window made.
    Change = 1,
    /// Leaving out the runs installed or faulted on longest ago.
    Trim = 2,
    /// Installing a page left out again, for a fault.
    Reinstall = 3,
}

impl Doing {
    pub(super) fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Change,
            2 => Self::Trim,
            3 => Self::Reinstall,
            _ => Self::Nothing,
        }
    }
}

impl Busy {
    /// Says the stage does `doing` from `since`, until what it returns is dropped: under its
    /// pages' lock, so that nothing else says otherwise meanwhile.
    pub(super) fn doing(&self, doing: Doing, since: u64) -> Busied<'_> {
        self.since.store(since, Ordering::Relaxed);
        self.doing.store(doing as u8, Ordering::Relaxed);
        Busied(self)
    }

    /// What the stage is doing, and since when.
    pub(super) fn now(&self) -> (Doing, u64) {
        let doing = Doing::from_code(self.doing.load(Ordering::Relaxed));
        (doing, self.since.load(Ordering::Relaxed))
    }
}

/// cladefs: a stage's [`Busy`] doing something, until dropped.
pub(super) struct Busied<'a>(pub(super) &'a Busy);

impl Drop for Busied<'_> {
    fn drop(&mut self) {
        self.0.doing.store(Doing::Nothing as u8, Ordering::Relaxed);
    }
}

/// cladefs: the threads whose faults are the guest's own accesses, its vCPUs'
/// ([`guest_thread_started`]), by their IDs, as userfaultfd reports them.
// Outside the simulation: userfaultfd serves VMs, which no simulated host runs.
pub(super) static GUEST_THREADS: std::sync::RwLock<Vec<u32>> = std::sync::RwLock::new(Vec::new());

/// cladefs: the calling thread's accesses to guest memory are the guest's own, as a vCPU's are: a
/// fault of it for writing, on a window that copies on write, is the guest's (backlog doc-13). A
/// VMM calls it on each vCPU's thread as it starts. Any other thread's, as x86 KVM's asynchronous
/// page fault's worker's, may be for a load.
pub fn guest_thread_started() {
    // SAFETY: Plain system call.
    let thread = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    guest_thread(thread);
}

/// cladefs: the calling thread, which [`guest_thread_started`] said is a vCPU's, is no more: it
/// exits. Its ID is the kernel's to reuse, for any thread, a worker's of KVM's whose faults may be
/// loads among them, and a process that runs many VMs one after another, as libmachine's does, would
/// keep every one it ever ran otherwise (board 13067's review).
pub fn guest_thread_ended() {
    // SAFETY: Plain system call.
    let thread = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    let mut threads = GUEST_THREADS.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(at) = threads.iter().position(|&each| each == thread) {
        threads.swap_remove(at);
    }
}

/// cladefs: thread `thread`'s accesses are the guest's own ([`guest_thread_started`]).
pub fn guest_thread(thread: u32) {
    GUEST_THREADS.write().unwrap_or_else(std::sync::PoisonError::into_inner).push(thread);
}

/// cladefs: whether thread `thread`'s accesses are the guest's own.
pub(super) fn is_guests(thread: u32) -> bool {
    GUEST_THREADS.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&thread)
}

/// cladefs: the lifts of the stages serving faults ([`guest_access_failed`]), each its fault
/// thread's while it runs.
// Outside the simulation: userfaultfd serves VMs, which no simulated host runs.
pub(super) static LIFTS: std::sync::Mutex<Vec<Arc<Lift>>> = std::sync::Mutex::new(Vec::new());

/// cladefs: how long a guest's access failing waits for the fault threads' lifts at most
/// ([`guest_access_failed`]): less than a run of failures' gap (`AccessFailures::IN_A_ROW`), so
/// that a fault thread slow to lift leaves the VMM retrying the access, one run of failures.
pub(super) const LIFT_PATIENCE: std::time::Duration = std::time::Duration::from_millis(5);

/// cladefs: a fault thread's lifts of what its stage restricted for workers' writes, which a
/// guest's access failing asks for, and waits for ([`guest_access_failed`]).
pub(super) struct Lift {
    /// What the fault thread polls, signalled at each ask.
    pub(super) fd: File,
    /// The asks made so far.
    pub(super) asked: AtomicU64,
    /// The asks the fault thread has lifted for, all those made before its last lift began.
    pub(super) lifted: std::sync::Mutex<u64>,
    pub(super) done: std::sync::Condvar,
}

impl Lift {
    pub(super) fn new() -> Result<Self, Error> {
        let (asked, lifted) = (AtomicU64::new(0), std::sync::Mutex::new(0));
        Ok(Self { fd: event_fd()?, asked, lifted, done: std::sync::Condvar::new() })
    }

    /// Asks the fault thread to lift: the ask's number, which [`Self::wait`] waits for.
    pub(super) fn ask(&self) -> u64 {
        let ask = self.asked.fetch_add(1, Ordering::AcqRel) + 1;
        // A write fails with `EAGAIN` only if the counter would overflow, when it is signalled.
        let _ = (&self.fd).write(&1u64.to_ne_bytes());
        ask
    }

    /// Waits until the fault thread has lifted for ask `ask`, or `deadline` has passed.
    pub(super) fn wait(&self, ask: u64, deadline: std::time::Instant) {
        let mut lifted = self.lifted.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *lifted < ask {
            let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return;
            };
            lifted = (self.done.wait_timeout(lifted, left))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// On the fault thread, signalled: lifts with `lift`, for the asks made before it began.
    pub(super) fn serve(&self, lift: impl FnOnce()) {
        let mut count = [0u8; 8];
        // A read fails with `EAGAIN` only if nothing signalled it since the last.
        let _ = (&self.fd).read(&mut count);
        let asked = self.asked.load(Ordering::Acquire);
        lift();
        let mut lifted = self.lifted.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifted = (*lifted).max(asked);
        self.done.notify_all();
    }
}

/// cladefs: a guest's access failed, as `KVM_RUN` does with `EFAULT`, which the VMM retries: each
/// stage lifts the restrictions it made for workers' writes, on windows that copy on write, so that
/// the access, a write, retried, faults to the window (see the module docs). Called on a vCPU's
/// thread: it signals the fault threads, which lift them, and waits until they have, for
/// [`LIFT_PATIENCE`] at most. It waited for nothing once, and the vCPU, retrying at once, failed
/// again and again until the fault thread had lifted: 140 times a write after a worker's write,
/// 357 while a lift walked every page of the window (TASK-187,
/// `a_write_after_a_workers_write_waits_for_one_lift`).
pub fn guest_access_failed() {
    let lifts: Vec<Arc<Lift>> =
        LIFTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let asks: Vec<u64> = lifts.iter().map(|lift| lift.ask()).collect();
    let deadline = std::time::Instant::now() + LIFT_PATIENCE;
    for (lift, ask) in lifts.iter().zip(asks) {
        lift.wait(ask, deadline);
    }
}

/// The rules of the order in which the second stage changes its memory, each of which its Shuttle
/// tests show to be needed by turning it off (TASK-44.3).
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// A page mapped here is read-only until its writes are tracked.
    pub map_with_window_protection: bool,
    /// A page mapped here is write-protected before it is made writable.
    pub write_protect_before_writable: bool,
    /// Memory unmapped here is inaccessible until it is registered for missing faults.
    pub register_before_accessible: bool,
    /// A write the window refuses makes its page read-only here.
    pub refused_write_read_only: bool,
    /// A refused write's page is made read-only, and a page withheld inaccessible, between the
    /// window's changes to the memory, and only if the page hasn't changed since the fault; a page
    /// withheld is recorded so, to be given back.
    pub restrict_between_changes: bool,
    /// A page withheld is given back when the window maps it anew.
    pub mapping_gives_back_withheld: bool,
    /// cladefs: a worker's write of a page not here, on a window that copies on write, resolved as
    /// a load, makes the page read-only here, so that the worker's write, retried, fails rather
    /// than copying it for a load (backlog doc-13).
    pub worker_writes_restricted: bool,
    /// cladefs: a guest's access failing lifts what workers' writes restricted, so that a write,
    /// retried, faults to the window.
    pub failures_lift_worker_restrictions: bool,
    /// cladefs: a private page is filled before its memory is mapped in place of what was there, so
    /// that the memory is never accessible unfilled before it is registered (backlog doc-13).
    pub private_filled_before_mapped: bool,
    /// cladefs: a private page that goes is emptied, so that the memory around it, mapped there
    /// anew, faults again rather than holding the private page for good.
    pub private_emptied_as_it_goes: bool,
    /// cladefs: a change of pages installed takes their memory away, left out, for their next touch
    /// to install as the window names them then (backlog doc-13: a `MAP` names pages, their first
    /// touch installs them), rather than leaving what the window mapped before (TASK-276.6).
    pub changes_take_away_installed: bool,
    /// cladefs: a page left out is installed as the window names it as it is installed, under the
    /// lock its changes take, not as a fault found it before a change since (TASK-276.6).
    pub install_as_named_now: bool,
    /// cladefs: a guest's write copies the page the window names there under the pages' lock, which
    /// the change taking the page away takes, so that the copy comes before the unmap's
    /// acknowledgement, and the daemon frees the page only after it (doc-26, spec rule
    /// copyUnderLock).
    pub copy_under_lock: bool,
    /// cladefs: the host's own unmaps, an eviction's or a free's (`STAGE_KEEP_PRIVATE`), leave the
    /// private pages there (doc-26, spec rule evictionKeepsPrivate).
    pub host_changes_keep_private: bool,
    /// cladefs: a page the window maps where a private page is leaves it private (doc-26, spec rule
    /// mapsKeepPrivate): after an eviction left it, the window maps the rest of the part over it.
    pub maps_keep_private: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        map_with_window_protection: true,
        write_protect_before_writable: true,
        register_before_accessible: true,
        refused_write_read_only: true,
        restrict_between_changes: true,
        mapping_gives_back_withheld: true,
        worker_writes_restricted: true,
        failures_lift_worker_restrictions: true,
        private_filled_before_mapped: true,
        private_emptied_as_it_goes: true,
        changes_take_away_installed: true,
        install_as_named_now: true,
        copy_under_lock: true,
        host_changes_keep_private: true,
        maps_keep_private: true,
    };
}

#[cfg(not(feature = "shuttle"))]
pub(super) fn rules() -> Rules {
    Rules::ALL
}

#[cfg(feature = "shuttle")]
pub(super) static RULES: std::sync::Mutex<Rules> = std::sync::Mutex::new(Rules::ALL);

#[cfg(feature = "shuttle")]
pub(super) fn rules() -> Rules {
    *RULES.lock().unwrap()
}

/// cladefs: the second stages serving faults ([`UffdSecondStage::serve`]), which a vCPU whose
/// access keeps failing tells of ([`describe_windows`]).
// Outside the simulation: userfaultfd serves VMs, which no simulated host runs.
pub(super) static SERVING: std::sync::Mutex<Vec<Weak<UffdSecondStage>>> =
    std::sync::Mutex::new(Vec::new());

/// cladefs: what the DAX windows' second stages serving faults hold and are doing, for a vCPU whose
/// access keeps failing, `KVM_RUN` with `EFAULT`, which says no more, to tell of: of each, what it
/// holds and does, and, of the one whose memory host address `addr` is in, if given, the page
/// there: its window offset, and whether it is installed, left out, withheld, restricted or
/// private, and when it last changed. Waits for no stage more than a moment.
pub fn describe_windows(addr: Option<usize>) -> String {
    let serving: Vec<Arc<UffdSecondStage>> = (SERVING.lock())
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    if serving.is_empty() {
        return "no DAX window's second stage serves faults".to_owned();
    }
    let said: Vec<String> = (serving.iter())
        .map(|stage| {
            let memory = stage.base..stage.base + stage.size;
            let offset = match addr.filter(|addr| memory.contains(addr)) {
                Some(addr) => (addr - stage.base) as u64,
                // None of its pages.
                None => u64::MAX,
            };
            stage.describe_page(offset - offset % page_size())
        })
        .collect();
    said.join("; and ")
}

/// cladefs: a fault thread polls `lift` no more ([`LIFTS`]).
pub(super) fn forget_lift(lift: &Arc<Lift>) {
    let mut lifts = LIFTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    lifts.retain(|registered| !Arc::ptr_eq(registered, lift));
}
