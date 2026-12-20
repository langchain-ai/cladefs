// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-page change state, installed-run tracking, process-wide VMA mapping budget, and diagnostic
//! logging for refused faults and protection changes.

use super::*;

/// cladefs: the changes a second stage made that took access away from pages it had installed, by
/// how: memory installed over theirs, or theirs left out. Each flushes the host's TLBs of the
/// process's threads and the hypervisor's of the guest's vCPUs, interrupting them, which those
/// that took access from no installed page needn't (TASK-91.16).
#[derive(Default)]
pub(super) struct Taken {
    pub(super) overwritten: AtomicU64,
    pub(super) left_out: AtomicU64,
}

/// cladefs: as [`Taken`] counts them: installed over, left out.
pub type TakenCounts = [u64; 2];

/// How many mappings a VM process keeps for itself beside its window's: Firecracker's, its
/// libraries', guest memory's, its threads' stacks'.
pub(super) const MAPPINGS_RESERVED: usize = 4096;

/// The runs of pages a process's second stages keep installed at most, all of them together, in a
/// process the host lets make `max_map_count` mappings, if it limits them
/// (`pages::max_map_count`): half of those beyond [`MAPPINGS_RESERVED`], counted once, as each
/// run, a mapping of its own, splits the memory around it, a mapping too ([`Mappings`]). cladefs:
/// told the limit, as a VM process in a jail without /proc can't read it, which once had it budget
/// by Linux's default, a seventeenth of the hosts' (TASK-172).
pub fn budget(max_map_count: Option<u64>) -> usize {
    let Some(max) = max_map_count else {
        return usize::MAX / 2;
    };
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    (max.saturating_sub(MAPPINGS_RESERVED) / 2).max(1)
}

/// cladefs: the mappings a process's DAX windows share (board 8493): a budget of runs of pages
/// installed, and of pages a fault restricted, each splitting the mapping it is in as a run does
/// ([`budget`]), of which each window keeps an equal share at most, two at least: the run a fault
/// installs, and the restriction it makes of its page, which a window keeps however small its
/// share, as its fault waits on them. Each window's budget the process's whole once, a VM
/// process's memory's window beside its extent device's could take twice what the process may
/// map. An equal share, not a pool: a guest's accesses through one window can't leave out what
/// another keeps installed (hotbed question 485).
pub struct Mappings {
    /// The runs, and restrictions, its windows keep at most, all of them together.
    pub(super) total: AtomicUsize,
    /// Its windows, each told its share as one comes or goes.
    pub(super) windows: std::sync::Mutex<Vec<Weak<dyn Share>>>,
}

/// cladefs: a window's second stage, as the mappings its process's windows share tell it of its
/// share of them ([`Mappings`]).
pub(super) trait Share: Send + Sync {
    /// Its share is `share` from now on: if it keeps more, it leaves out runs, and lifts
    /// restrictions, down to it.
    fn shared(&self, share: usize);

    /// cladefs: its share changed ([`Share::shared`]), told once the mappings' lock is let go: what
    /// it does may take locks a window's leaving takes after it (board 10098).
    fn told(&self);
}

impl Mappings {
    /// Mappings of `total` runs and restrictions at most, which no window shares yet.
    pub fn new(total: usize) -> Arc<Self> {
        let total = AtomicUsize::new(total);
        Arc::new(Self { total, windows: std::sync::Mutex::new(Vec::new()) })
    }

    /// This process's, which every window of a VM process shares
    /// ([`UffdSecondStage::new`]): of the smallest budget its windows were told of, by the
    /// `max_map_count` their daemons said ([`budget`]).
    pub(super) fn process(max_map_count: Option<u64>) -> Arc<Self> {
        // Outside the simulation: userfaultfd serves VMs, which no simulated host runs; and the
        // process's, as what it shares is the process's mappings.
        static PROCESS: OnceLock<Arc<Mappings>> = OnceLock::new();
        let mappings = PROCESS.get_or_init(|| Self::new(budget(None))).clone();
        mappings.total.fetch_min(budget(max_map_count), Ordering::Relaxed);
        mappings
    }

    /// Each window's share, of `windows` windows: an equal part of the total, two at least.
    pub(super) fn share(&self, windows: usize) -> usize {
        (self.total.load(Ordering::Relaxed) / windows.max(1)).max(2)
    }

    /// `window` shares them from now on: each window, it too, told its share anew.
    pub(super) fn join(&self, window: Weak<dyn Share>) {
        self.reshare(Some(window));
    }

    /// A window went: each left told its share anew.
    pub(super) fn leave(&self) {
        self.reshare(None);
    }

    /// Tells each window its share, `joining` one of them: holding the windows' lock, so that
    /// two windows coming at once tell each the share of both. The windows told are let go of
    /// only once the lock is, as the last of one would take it again, leaving.
    pub(super) fn reshare(&self, joining: Option<Weak<dyn Share>>) {
        let live: Vec<Arc<dyn Share>>;
        {
            let mut windows =
                self.windows.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            windows.retain(|window| window.strong_count() > 0);
            windows.extend(joining);
            live = windows.iter().filter_map(Weak::upgrade).collect();
            let share = self.share(live.len());
            for window in &live {
                window.shared(share);
            }
        }
        // cladefs: each tells of its share as it is now, which another reshare may have changed
        // since: the last told is the last made (board 10098).
        for window in &live {
            window.told();
        }
        drop(live);
    }
}

/// Logs a fault the window refused, `what` at window offset `offset`, of `thread`: each of the
/// first thousand, a run's few, and every power of two after: a vCPU whose access stays refused
/// for a second stops its VM with only `EFAULT` to say so, from `KVM_RUN` (TASK-99, TASK-101).
pub(super) fn refused(what: &str, offset: u64, thread: u32) {
    // Outside the simulation: userfaultfd serves VMs, which no simulated host runs.
    static REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 1000 || count.is_power_of_two() {
        // cladefs: whose, by the VMM's own registry of its vCPU threads, as a jailed VMM has no
        // /proc to name a thread by, and a thread gone is named nothing (TASK-167).
        let whose = if is_guests(thread) { "a vCPU" } else { "not a vCPU" };
        log::warn!(
            "cladefs: the DAX window refused {what}, at offset {offset:#x}, by thread {thread} ({}, \
             {whose}) ({count} so far)",
            thread_name(thread)
        );
    }
}

/// cladefs: the name of thread `thread`, as the kernel has it: whether a fault the window refused
/// was a vCPU's, the guest's own access, a device's, the VMM's on its behalf, or a kernel thread's,
/// as KVM's asynchronous page faults are, a vCPU's access faulted in for it as its guest goes on
/// (TASK-44.12): this process's threads, then any. cladefs: "gone" only if /proc is there to say
/// so: a jailed VMM has none, where every thread would read as gone (TASK-172).
pub(super) fn thread_name(thread: u32) -> String {
    // Reading procfs thread diagnostics runs outside the simulation.
    if !std::path::Path::new("/proc/self").exists() {
        return "unnamed: no /proc".to_owned();
    }
    // Unread: the thread gone, as the name says; procfs access is outside the simulation.
    [format!("/proc/self/task/{thread}/comm"), format!("/proc/{thread}/comm")]
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok())
        .map_or_else(|| "gone".to_owned(), |name| name.trim_end().to_owned())
}

/// cladefs: logs a restriction of a page at window offset `offset` to reads, or its lifting,
/// `what`, as its changes stood (`made`, and what the fault saw, `seen`), each of the first
/// thousand and every power of two after: which side was wrong, the window or the guest, when a
/// write stays refused (TASK-102).
pub(super) fn changed_protection(what: &str, offset: u64, made: u32, seen: Option<u32>) {
    // Outside the simulation: userfaultfd serves VMs, which no simulated host runs.
    static CHANGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = CHANGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 1000 || count.is_power_of_two() {
        log::warn!("cladefs: DAX window offset {offset:#x} {what} (made {made}, seen {seen:?})");
    }
}

/// What the window has done to a page of a second stage, as the faults on it see it, and what it
/// maps there.
#[derive(Clone, Copy, Default)]
pub(super) struct PageChanges {
    /// The changes it has made to the page, and its mappings of it anew.
    pub(super) made: u32,
    /// Whether a fault that found nothing mapped there withheld the page, which the window's
    /// mapping it anew gives back.
    pub(super) withheld: bool,
    /// cladefs: whether a fault whose write the window refused made the page read-only here, which
    /// its memory replaced does away with (TASK-102).
    pub(super) restricted: bool,
    /// cladefs: whether it was restricted for a worker's write, on a window that copies on write,
    /// which a guest's access failing lifts ([`guest_access_failed`]): meaningful while
    /// `restricted`.
    pub(super) for_worker: bool,
    /// cladefs: whether non-private sub-pages of this private host page need refreshing
    /// from the daemon's [`Self::mapped`] before its private memory is mapped back in; while true,
    /// the host VMA at this page is unfilled anonymous memory registered for missing faults.
    pub(super) stale: bool,
    /// Whether this host page's VMA is currently unfilled `Memory::Anonymous` (either because it
    /// is `stale` or because `trim()` coalesced multiple stale VMAs into one anonymous span).
    pub(super) anon_vma: bool,
    /// Whether this partially-private host page in a `process_writes` window (`MemoryCell`) is
    /// mapped write-protected in [`PrivateMemory`] so the next guest write faults and promotes
    /// `private_mask` to all mapped sub-pages.
    pub(super) wp_partial: bool,
    /// Bitmask of logical `unit`-sized sub-pages currently mapped by the daemon in this host page.
    pub(super) mapped_mask: u16,
    /// cladefs: bitmask of logical `unit`-sized sub-pages that are private (backlog doc-13):
    /// non-zero means this host page is filled in [`PrivateMemory`]. When `private_mask == 0`,
    /// the host page is not private. On 4 KiB hosts (`subpages == 1`), only bit 0 is used.
    pub(super) private_mask: u16,
    /// cladefs: when the window last changed it, in nanoseconds from the stage's start: what a vCPU
    /// whose access keeps failing tells of ([`describe_windows`]).
    pub(super) changed: u64,
    /// What the window maps at the page, if anything (for a stale partially-private page, kept
    /// left-out with `installed == 0` so the next fault can refresh its non-private sub-pages).
    pub(super) mapped: Option<Mapped>,
}

impl PageChanges {
    /// Whether any sub-page of this host page is private in [`PrivateMemory`].
    pub(super) fn is_private(&self) -> bool {
        self.private_mask != 0
    }

    /// Whether some, but not all, sub-pages of this host page are private.
    pub(super) fn is_partially_private(&self, all_mask: u16) -> bool {
        self.private_mask != 0 && self.private_mask != all_mask
    }

    /// cladefs: whether a fault restricted it, withheld or read-only, so that it splits the
    /// mapping it is in, as a run does (board 8493).
    pub(super) fn restricts(&self) -> bool {
        self.withheld || self.restricted
    }

    /// cladefs: when it was installed or faulted on last, if it is installed.
    pub(super) fn used_installed(&self) -> Option<u64> {
        self.mapped.filter(Mapped::installed).map(|mapped| mapped.used.get())
    }
}

/// A page the window maps here, read-only: its memory, whether it is installed in host memory or
/// left out, and when it was installed or faulted on last. cladefs: `Option<Mapped>`'s `None` is
/// zero bytes, `used`'s 0, which no tick of the clock is, so that a window's pages, zeroed memory
/// to begin with ([`WindowPages`]), each map nothing; `installed` a byte rather than a bool, whose
/// spare values would hold `None` instead (TASK-227).
#[derive(Clone, Copy)]
pub(super) struct Mapped {
    pub(super) phys: crate::pages::PhysLocation,
    /// 1 if installed in host memory, 0 if left out ([`Mapped::installed`]).
    pub(super) installed: u8,
    pub(super) used: std::num::NonZeroU64,
}

impl Mapped {
    /// Whether it is installed in host memory, rather than left out.
    pub(super) fn installed(&self) -> bool {
        self.installed != 0
    }
}

/// cladefs: a window's pages' changes, one for each of its pages, in anonymous memory of their own,
/// zeros until written, which is what a page that nothing changed nor maps is
/// ([`PageChanges::default`], [`Mapped`]): the memory a window takes here is the pages the guest
/// reached's, not the window's size's. As a `Vec` made with each page's default, a 64 GiB window's
/// took 48 bytes a page, 768 MiB, as the VM process began (TASK-227).
pub(super) struct WindowPages {
    pub(super) pages: NonNull<PageChanges>,
    pub(super) len: usize,
}

// SAFETY: The memory is the value's alone, as a Vec's is.
unsafe impl Send for WindowPages {}
// SAFETY: as a Box<[PageChanges]>'s: `&self` only reads it (Deref), writes take `&mut self`
// (DerefMut), and PageChanges is plain data.
unsafe impl Sync for WindowPages {}

impl WindowPages {
    /// Changes for `len` pages, each its default, none of their memory touched.
    pub(super) fn new(len: usize) -> std::io::Result<Self> {
        let bytes = Self::bytes(len)?;
        if bytes == 0 {
            return Ok(Self { pages: NonNull::dangling(), len });
        }
        let (prot, flags) =
            (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        // SAFETY: Anonymous memory of its own, zeros, which is each page's default.
        let memory = unsafe { libc::mmap(std::ptr::null_mut(), bytes, prot, flags, -1, 0) };
        if memory == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        let pages = NonNull::new(memory.cast()).expect("mmap returns no null mapping");
        Ok(Self { pages, len })
    }

    pub(super) fn bytes(len: usize) -> std::io::Result<usize> {
        len.checked_mul(size_of::<PageChanges>())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOMEM))
    }
}

impl std::ops::Deref for WindowPages {
    type Target = [PageChanges];

    fn deref(&self) -> &[PageChanges] {
        // SAFETY: `len` pages' changes, zeros or written since, each valid as zeros are
        // ([`PageChanges::default`]'s bytes).
        unsafe { std::slice::from_raw_parts(self.pages.as_ptr(), self.len) }
    }
}

impl std::ops::DerefMut for WindowPages {
    fn deref_mut(&mut self) -> &mut [PageChanges] {
        // SAFETY: As `deref`, the memory this value's alone.
        unsafe { std::slice::from_raw_parts_mut(self.pages.as_ptr(), self.len) }
    }
}

impl Drop for WindowPages {
    fn drop(&mut self) {
        let bytes = Self::bytes(self.len).unwrap_or(0);
        if bytes > 0 {
            // SAFETY: The memory `new` mapped, which nothing refers to once this goes.
            unsafe { libc::munmap(self.pages.as_ptr().cast(), bytes) };
        }
    }
}

/// A second stage's pages, and the runs of them installed.
pub(super) struct Pages {
    pub(super) pages: WindowPages,
    /// The runs of pages installed: consecutive pages of one arena's memory, each a mapping, by
    /// their first pages. cladefs: kept as the pages change ([`Pages::update`]), so that a trim
    /// looks at the runs alone, where it walked every page of the window, 16.7M of a 64 GiB
    /// window's, holding the lock every fault takes (board 8495).
    pub(super) runs: BTreeMap<usize, Run>,
    /// cladefs: how many of its pages a fault restricted, withheld or read-only, each splitting
    /// the mapping it is in as a run does ([`PageChanges::restricts`], board 8493).
    pub(super) restrictions: usize,
    /// Maximal contiguous runs of pages currently mapped as unfilled `Memory::Anonymous`
    /// (`PageChanges::anon_vma`), counted toward `held()` so stale VMAs stay within the VMA budget.
    pub(super) anon_runs: usize,
    /// Partially-private host pages on `process_writes` (`MemoryCell`) windows mapped
    /// write-protected (`PageChanges::wp_partial`), each splitting adjacent `PrivateMemory` VMAs
    /// and therefore counted toward `held()`.
    pub(super) wp_partials: usize,
    /// cladefs: the pages a fault restricted, the first restricted first, some unrestricted
    /// since: what a trim lifts, as it must, the oldest first ([`UffdSecondStage::trim`]).
    pub(super) restricted_order: VecDeque<usize>,
    /// Counts installations and faults, the ones longest ago left out first.
    pub(super) clock: u64,
    /// cladefs: whether the memory was let go of ([`UffdSecondStage::release`]): nothing changes
    /// it from now on.
    pub(super) released: bool,
    /// cladefs: the pages restricted for workers' writes, some perhaps unrestricted since, which a
    /// guest's access failing lifts ([`UffdSecondStage::lift_worker_restrictions`]): each of a
    /// vCPU's `KVM_RUN`s failing lifts them, thousands a second while the guest strays, which a
    /// look at every page of the window took the fault thread from serving faults for (TASK-187).
    pub(super) for_workers: Vec<usize>,
    /// cladefs: how many of its pages are private (backlog doc-13), which [`PrivateMemory`]'s
    /// `most` bounds (doc-26).
    pub(super) private: u64,
}

/// cladefs: a run of pages installed ([`Pages::runs`]): the page past its last, and when it was
/// installed or faulted on last, the latest of its pages', or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub(super) end: usize,
    pub(super) used: u64,
}

impl Pages {
    /// Whether page `at` starts a run installed: it is installed, and its memory doesn't follow
    /// on from its predecessor's, installed.
    pub(super) fn starts_run(&self, at: usize) -> bool {
        let Some(Mapped { phys, installed: 1, .. }) = self.pages[at].mapped else {
            return false;
        };
        let follows = at > 0
            && matches!(self.pages[at - 1].mapped, Some(Mapped { phys: before, installed: 1, .. })
                if before.arena == phys.arena && before.offset + page_size() == phys.offset);
        !follows
    }

    /// cladefs: whether page `at` is installed, following on from the run its predecessor is in.
    pub(super) fn continues_run(&self, at: usize) -> bool {
        self.pages[at].mapped.is_some_and(|mapped| mapped.installed()) && !self.starts_run(at)
    }

    /// cladefs: the first page of the run page `at` is in, if it is installed.
    pub(super) fn run_of(&self, at: usize) -> Option<usize> {
        let (&start, run) = self.runs.range(..=at).next_back()?;
        (run.end > at).then_some(start)
    }

    /// cladefs: the runs installed, the pages restricted, the anonymous stale runs, and the
    /// write-protected partial pages: what its mappings take of its share (board 8493).
    pub(super) fn held(&self) -> usize {
        self.runs.len() + self.restrictions + self.anon_runs + self.wp_partials
    }

    /// Changes the pages of `range` with `change`, keeping the runs installed, the count of pages
    /// restricted, the count of anonymous stale runs, and the count of write-protected partial
    /// pages as they are after it. cladefs: a page
    /// starts a run, or follows on in one, by itself and its predecessor alone, so only at the
    /// pages of `range` and the one after it can a run start or end anew: the runs there, and the
    /// one before it reaching them, are taken out, and made again from what those pages are now,
    /// as far as the run the page after it was in reaches, if it follows on still. A run taken out
    /// keeps when it was used last, as do runs it splits into, the latest of their pages' perhaps
    /// earlier: those left out first are left out later, never sooner (board 8495).
    pub(super) fn update(
        &mut self,
        range: std::ops::Range<usize>,
        change: impl FnOnce(&mut [PageChanges]),
    ) {
        let (first, end) = (range.start, range.end);
        if first == end {
            return change(&mut self.pages[range]);
        }
        let count = |pages: &[PageChanges]| pages.iter().filter(|page| page.restricts()).count();
        let count_wp = |pages: &[PageChanges]| pages.iter().filter(|page| page.wp_partial).count();
        let restricted = count(&self.pages[range.clone()]);
        let wp_before = count_wp(&self.pages[range.clone()]);
        let last = end.min(self.pages.len() - 1);
        let anon_starts = |pages: &[PageChanges]| -> usize {
            (first..=last)
                .filter(|&i| pages[i].anon_vma && (i == 0 || !pages[i - 1].anon_vma))
                .count()
        };
        let before_anon = anon_starts(&self.pages);
        let mut old: Vec<(usize, Run)> = Vec::new();
        if let Some((&start, &run)) = self.runs.range(..first).next_back()
            && run.end >= first
        {
            old.push((start, run));
        }
        old.extend(self.runs.range(first..=end).map(|(&start, &run)| (start, run)));
        for (start, _) in &old {
            self.runs.remove(start);
        }
        change(&mut self.pages[range.clone()]);
        self.restrictions = self.restrictions - restricted + count(&self.pages[range.clone()]);
        self.wp_partials = self.wp_partials - wp_before + count_wp(&self.pages[range]);
        self.anon_runs = self.anon_runs - before_anon + anon_starts(&self.pages);
        // The run reaching the range from before it, if it still does.
        let mut open =
            old.first().filter(|(start, _)| *start < first).map(|&(start, run)| (start, run.used));
        for at in first..=last {
            let used = self.pages[at].used_installed().unwrap_or(0);
            if let Some((_, latest)) = open.as_mut()
                && self.continues_run(at)
            {
                *latest = (*latest).max(used);
                continue;
            }
            if let Some((start, used)) = open.take() {
                self.runs.insert(start, Run { end: at, used });
            }
            if self.starts_run(at) {
                open = Some((at, used));
            }
        }
        let Some((start, latest)) = open else { return };
        // On past the range's last page, as far as the run that page was in before, unchanged.
        let run = match old.iter().find(|(start, run)| *start <= last && run.end > last) {
            Some(&(_, run)) if last == end => Run { end: run.end, used: run.used.max(latest) },
            _ => Run { end: last + 1, used: latest },
        };
        self.runs.insert(start, run);
    }

    /// The next tick of the clock, never 0.
    pub(super) fn tick(&mut self) -> std::num::NonZeroU64 {
        self.clock += 1;
        std::num::NonZeroU64::new(self.clock).expect("the clock ticks from 1")
    }

    /// cladefs: whether a page of `range` is installed, which a change taking it away flushes.
    pub(super) fn any_installed(&self, range: std::ops::Range<usize>) -> bool {
        self.pages[range].iter().any(|page| page.mapped.is_some_and(|mapped| mapped.installed()))
    }

    /// cladefs: what a change of window byte range `start_off..end_off` takes away from its memory
    /// ([`UffdSecondStage::take_away`]): its pages installed, its private pages whose private
    /// sub-pages all end (to be emptied), its partially-private pages that become stale (whose
    /// VMA must become unfilled anonymous memory until refreshed), its already-stale pages to skip
    /// remapping to `PrivateMemory`, and those it made inaccessible or read-only and installed
    /// nothing at, which it gives back.
    pub(super) fn take_away_bytes(
        &mut self,
        start_off: usize,
        end_off: usize,
        private: Private,
        unit: usize,
        all_mask: u16,
        mark_partial_stale: bool,
    ) -> Taking {
        let ps = page_size() as usize;
        let range = start_off / ps..end_off.div_ceil(ps);
        let installed = self.any_installed(range.clone()) && rules().changes_take_away_installed;
        let protected = (range.clone())
            .filter(|&at| {
                let page = &self.pages[at];
                (page.withheld || page.restricted)
                    && !page.is_private()
                    && !page.mapped.is_some_and(|mapped| mapped.installed())
            })
            .collect();
        let ends = private == Private::End || !rules().host_changes_keep_private;
        let mut private_runs: Vec<std::ops::Range<usize>> = Vec::new();
        let mut newly_staled: Vec<usize> = Vec::new();
        let mut keep_stale: Vec<usize> = Vec::new();
        let mut stale_ended = false;
        let mut ended_private = 0u64;
        self.update(range.clone(), |slice| {
            for (idx, page) in slice.iter_mut().enumerate() {
                let at = range.start + idx;
                let clear_mask = if ends {
                    let page_start = at * ps;
                    let page_end = page_start + ps;
                    let lo = (start_off.max(page_start) - page_start) / unit;
                    let hi = (end_off.min(page_end) - page_start) / unit;
                    (((1u32 << (hi - lo)) - 1) << lo) as u16
                } else {
                    0
                };
                if ends {
                    page.mapped_mask &= !clear_mask;
                }
                if !page.is_private() {
                    if page.anon_vma {
                        stale_ended = true;
                        page.anon_vma = false;
                    }
                    continue;
                }
                if ends {
                    let remain = page.private_mask & !clear_mask;
                    if remain == 0 {
                        stale_ended |= std::mem::take(&mut page.stale);
                        stale_ended |= std::mem::take(&mut page.anon_vma);
                        stale_ended |= std::mem::take(&mut page.wp_partial);
                        page.private_mask = 0;
                        ended_private += 1;
                        match private_runs.last_mut() {
                            Some(run) if run.end == at => run.end = at + 1,
                            _ => private_runs.push(at..at + 1),
                        }
                    } else {
                        page.private_mask = remain;
                        if mark_partial_stale {
                            if !page.anon_vma {
                                newly_staled.push(at);
                            }
                            page.stale = true;
                            page.anon_vma = true;
                            page.wp_partial = false;
                            keep_stale.push(at);
                        } else if page.anon_vma || page.wp_partial {
                            // Preserve existing `PrivateMemory` + `UFFDIO_REGISTER_MODE_WP` VMAs
                            // when `leave_out_emptying` runs on neighbouring installed pages
                            // (board 15175).
                            keep_stale.push(at);
                        }
                    }
                } else if page.is_partially_private(all_mask) {
                    if mark_partial_stale {
                        if !page.anon_vma {
                            newly_staled.push(at);
                        }
                        page.stale = true;
                        page.anon_vma = true;
                        page.wp_partial = false;
                        keep_stale.push(at);
                    } else if page.anon_vma || page.wp_partial {
                        keep_stale.push(at);
                    }
                } else if page.anon_vma {
                    keep_stale.push(at);
                }
            }
        });
        self.private -= ended_private;
        Taking {
            installed,
            private: private_runs,
            protected,
            newly_staled,
            keep_stale,
            stale_ended,
        }
    }

    /// cladefs: whether the pages of `range` are each installed, in one run of memory from `phys`
    /// on, none restricted by a fault: what a map of the very same pages there leaves in place
    /// (TASK-91.16).
    pub(super) fn installed_at(
        &self,
        range: std::ops::Range<usize>,
        phys: crate::pages::PhysLocation,
    ) -> bool {
        self.pages[range].iter().enumerate().all(|(at, page)| {
            let offset = phys.offset + at as u64 * page_size();
            !page.restricted
                && page.mapped.is_some_and(|mapped| {
                    mapped.installed()
                        && mapped.phys == (crate::pages::PhysLocation { offset, ..phys })
                })
        })
    }
}

/// cladefs: what a change takes away from the memory of the pages it changes, which their memory
/// must hold no more once it is made ([`Pages::take_away_bytes`]), as the window's mapping of them
/// ends.
pub(super) struct Taking {
    /// Whether a page of them is installed.
    pub(super) installed: bool,
    /// The runs of private pages among them whose private sub-pages all ended, to be emptied.
    pub(super) private: Vec<std::ops::Range<usize>>,
    /// The pages among them installed nothing at, private or not, that a fault made inaccessible,
    /// withheld, or read-only, to be made accessible again.
    pub(super) protected: Vec<usize>,
    /// Partially-private host pages that just became stale: their VMA must become unfilled
    /// anonymous memory registered for missing faults (preserving [`PrivateMemory`]).
    pub(super) newly_staled: Vec<usize>,
    /// All host pages in the range that remain stale after the change (newly or previously): must
    /// not be remapped back to `base_memory` (`PrivateMemory`) by `leave_out_emptying`.
    pub(super) keep_stale: Vec<usize>,
    /// Whether a previously stale private host page ended completely and must be remapped back to
    /// `base_memory` (unfilled `PrivateMemory`) rather than only punched in place.
    pub(super) stale_ended: bool,
}

/// cladefs: what a guest's write to a page found, on a window that copies on write
/// ([`UffdSecondStage::copy`], doc-26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Copied {
    /// The page is private: made so now, or before.
    Private,
    /// Partially private and stale: non-private sub-pages must be refreshed first.
    Stale,
    /// Past the window's private pages: the write is refused.
    Past,
    /// The window names nothing there yet: to read in first.
    Unnamed,
}

/// Result of attempting to reinstall a page on fault ([`UffdSecondStage::reinstall`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reinstalled {
    /// Installed (or already private and fresh): the access can be retried.
    Done,
    /// Partially private and stale: caller must refresh non-private sub-pages.
    Stale,
    /// Not named by the window (or already installed): fault must go to the window.
    Miss,
}

/// How many mappings the host lets a test's process make, which a test, with /proc, reads.
#[cfg(test)]
pub fn host_max_map_count() -> Option<u64> {
    crate::pages::max_map_count().expect("the host's vm.max_map_count")
}
