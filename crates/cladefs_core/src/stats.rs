// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What serving cells costs this process, counted since it started, and what its VM
//! processes' changes to their windows cost them, as they told it: the extent daemon's, which it
//! reports to whoever asks ([`crate::cladefsd::stats`]), for benchmarks to compare.
//! Counters only grow; a measurement is the difference of two readings ([`Stats::since`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// The counters, as read at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// `MAP` requests.
    pub maps: u64,
    /// The nanoseconds `MAP` requests took.
    pub map_ns: u64,
    /// Guest faults on DAX windows resolved.
    pub faults: u64,
    /// The nanoseconds the faults took.
    pub fault_ns: u64,
    /// The pager's reads of sealed extents' data into the extent cache.
    pub page_ins: u64,
    /// The bytes page-ins read from the local cell.
    pub page_in_bytes: u64,
    /// The bytes page-ins fetched from object storage.
    pub fetched_bytes: u64,
    /// `READ` requests.
    pub reads: u64,
    /// The bytes `READ` requests read.
    pub read_bytes: u64,
    /// Of those, the bytes read straight from the local cell or object storage: of open extents.
    /// Sealed extents' are read through the extent cache, whose page-ins count what it reads of
    /// them (TASK-32).
    pub read_stored_bytes: u64,
    /// cladefs: parts of extents fetched into the host's cache ahead of forks' guests, as their
    /// versions' read evidence predicted them, not found kept (TASK-702.3).
    pub prefetches: u64,
    /// The parts of extents stored compressed decompressed (`local_cell::unpacks`).
    pub unpacks: u64,
    /// The changes to their DAX windows the extent daemon sent its VM processes, which they made
    /// (`cladefsd::client`'s stage operations: maps, unmaps, private pages), as they told it
    /// (`cladefsd::wire::STAGE_COUNTS`, TASK-91.16). An unmap and the maps a VM process makes with
    /// it at once (`dax::SecondStage::remap`), and adjacent unmaps joined, count as one.
    pub stage_ops: u64,
    /// The nanoseconds they took the VM processes.
    pub stage_ns: u64,
    /// Commits: `COMMIT` requests, and `WRITE`s' barriers and commits.
    pub commits: u64,
    /// The nanoseconds they took, all of them.
    pub commit_ns: u64,
    /// Of those, committing the cell.
    pub commit_store_ns: u64,
    /// Of those, waiting for object storage: for the upload of a durable commit, or for the
    /// uploads to come within the lag an ordered one allows.
    pub commit_wait_ns: u64,
    /// The segments cells closed and framed (`local_cell::segment_closes`).
    pub segment_closes: u64,
    /// The nanoseconds closing them took.
    pub segment_close_ns: u64,
    /// cladefs: the maps of pages the extent daemon sent its VM processes' windows
    /// (`cladefsd::wire::STAGE_MAP`): one for each run of consecutive pages of the kernel's
    /// physical memory that a window maps, so that more of them for as many bytes,
    /// `stage_map_bytes`, say that memory is more fragmented (TASK-108.1).
    pub stage_maps: u64,
    /// The bytes they mapped.
    pub stage_map_bytes: u64,
    /// cladefs: the VM processes' changes to their windows that took access away from pages they
    /// had installed, as they told the daemon (`cladefsd::wire::STAGE_COUNTS`): each flushes the
    /// host's TLBs and the hypervisor's, interrupting the guest's vCPUs (TASK-91.16). Memory
    /// installed over theirs, as a map over a range mapped makes it.
    pub stage_overwrites: u64,
    /// Theirs left out, as an unmap, or what a map anew leaves uncovered, makes it.
    pub stage_leave_outs: u64,
    /// cladefs: the extent cache's passes letting go of extents past its bound (TASK-109.2).
    pub cache_trims: u64,
    /// The nanoseconds they took, under the cache's lock.
    pub cache_trim_ns: u64,
    /// Of `faults`, the writes refused: to a window that doesn't copy on write, or past its private
    /// pages.
    pub fault_refusals: u64,
    /// Of `faults`, those that waited for the pager to read their pages in.
    pub fault_waits: u64,
    /// cladefs: of the maps of pages the windows made (`stage_maps`), the runs of pages consecutive
    /// in the window and present together that they were made of: as many as the maps, a window
    /// maps short runs as its pages are short of each other; fewer, as the pages are apart in
    /// physical memory (TASK-131.1).
    pub stage_segments: u64,
    /// cladefs: of the VM processes' stage operations (`stage_ops`), the runs of private pages they
    /// made, each at once (`dax::SecondStage::make_private`), as they told the daemon
    /// (`cladefsd::wire::STAGE_COUNTS`, TASK-164.10).
    pub stage_private_runs: u64,
    /// The private pages those runs made.
    pub stage_private_pages: u64,
    /// The nanoseconds they took the VM processes.
    pub stage_private_ns: u64,
    /// cladefs: the `PRIVATE` requests the VM processes made, as they told the daemon
    /// (`cladefsd::wire::STAGE_PRIVATE_COUNTS`), and the nanoseconds they waited for the replies:
    /// what the daemon's part of them and their stage operations leave of the guest's wait is the
    /// VM process's own, and the socket's (TASK-164.10).
    pub vm_private_requests: u64,
    /// The nanoseconds they waited for those replies.
    pub vm_private_request_ns: u64,
    /// cladefs: the units of their versions forks' boots' predictions held, each boot's counted as
    /// its prediction is read: less `predicted_read`, what they predicted their guests have not
    /// read yet, while their windows go on, as `predicted_unread` says only as they end (board
    /// 16968: a container's host gone before).
    pub predicted_units: u64,
    /// cladefs: of the units of their versions forks' guests read in their boots' first seconds
    /// (`evidence::RECORDED_FOR`), those their versions' evidence predicted (TASK-702.3).
    pub predicted_read: u64,
    /// The units predicted that they did not read in them.
    pub predicted_unread: u64,
    /// The units they read that were not predicted.
    pub read_unpredicted: u64,
    /// cladefs: the parts of extents forks read into memory ahead of their guests, of what their
    /// versions' evidence predicted, from the host's cache once fetched into it (board 6225).
    pub prefetch_page_ins: u64,
}

/// The counters, in the order of [`Stats`]' fields.
#[derive(Clone, Copy)]
pub enum Counter {
    Maps,
    MapNs,
    Faults,
    FaultNs,
    PageIns,
    PageInBytes,
    FetchedBytes,
    Reads,
    ReadBytes,
    ReadStoredBytes,
    Prefetches,
    StageOps,
    StageNs,
    Commits,
    CommitNs,
    CommitStoreNs,
    CommitWaitNs,
    StageMaps,
    StageMapBytes,
    StageOverwrites,
    StageLeaveOuts,
    CacheTrims,
    CacheTrimNs,
    FaultRefusals,
    FaultWaits,
    StageSegments,
    StagePrivateRuns,
    StagePrivatePages,
    StagePrivateNs,
    VmPrivateRequests,
    VmPrivateRequestNs,
    PredictedUnits,
    PredictedRead,
    PredictedUnread,
    ReadUnpredicted,
    PrefetchPageIns,
}

/// The counters [`Counter`] names, which this module keeps.
const COUNTED: usize = 36;

/// The counters a reading holds: those it keeps, and the extent store's.
const COUNTERS: usize = COUNTED + 3;

// The process's count, every simulated host's together, as a process's metrics are.
static COUNTS: [AtomicU64; COUNTED] = [const { AtomicU64::new(0) }; COUNTED];

/// Adds `value` to `counter`.
pub fn add(counter: Counter, value: u64) {
    COUNTS[counter as usize].fetch_add(value, Ordering::Relaxed);
}

/// Counts an operation in `count`, and the nanoseconds since `start` in `ns`.
pub fn count_since(count: Counter, ns: Counter, start: Instant) {
    add(count, 1);
    add_since(ns, start);
}

/// Adds the nanoseconds since `start` to `ns`.
pub fn add_since(ns: Counter, start: Instant) {
    add(ns, start.elapsed().as_nanos() as u64);
}

/// The counters as of now.
pub fn stats() -> Stats {
    let count = |counter: Counter| COUNTS[counter as usize].load(Ordering::Relaxed);
    Stats {
        maps: count(Counter::Maps),
        map_ns: count(Counter::MapNs),
        faults: count(Counter::Faults),
        fault_ns: count(Counter::FaultNs),
        page_ins: count(Counter::PageIns),
        page_in_bytes: count(Counter::PageInBytes),
        fetched_bytes: count(Counter::FetchedBytes),
        reads: count(Counter::Reads),
        read_bytes: count(Counter::ReadBytes),
        read_stored_bytes: count(Counter::ReadStoredBytes),
        prefetches: count(Counter::Prefetches),
        unpacks: local_cell::unpacks(),
        stage_ops: count(Counter::StageOps),
        stage_ns: count(Counter::StageNs),
        commits: count(Counter::Commits),
        commit_ns: count(Counter::CommitNs),
        commit_store_ns: count(Counter::CommitStoreNs),
        commit_wait_ns: count(Counter::CommitWaitNs),
        segment_closes: local_cell::segment_closes().0,
        segment_close_ns: local_cell::segment_closes().1,
        stage_maps: count(Counter::StageMaps),
        stage_map_bytes: count(Counter::StageMapBytes),
        stage_overwrites: count(Counter::StageOverwrites),
        stage_leave_outs: count(Counter::StageLeaveOuts),
        cache_trims: count(Counter::CacheTrims),
        cache_trim_ns: count(Counter::CacheTrimNs),
        fault_refusals: count(Counter::FaultRefusals),
        fault_waits: count(Counter::FaultWaits),
        stage_segments: count(Counter::StageSegments),
        stage_private_runs: count(Counter::StagePrivateRuns),
        stage_private_pages: count(Counter::StagePrivatePages),
        stage_private_ns: count(Counter::StagePrivateNs),
        vm_private_requests: count(Counter::VmPrivateRequests),
        vm_private_request_ns: count(Counter::VmPrivateRequestNs),
        predicted_units: count(Counter::PredictedUnits),
        predicted_read: count(Counter::PredictedRead),
        predicted_unread: count(Counter::PredictedUnread),
        read_unpredicted: count(Counter::ReadUnpredicted),
        prefetch_page_ins: count(Counter::PrefetchPageIns),
    }
}

impl Stats {
    /// The counters, in their fields' order: how the extent daemon sends them.
    pub fn words(&self) -> [u64; COUNTERS] {
        [
            self.maps,
            self.map_ns,
            self.faults,
            self.fault_ns,
            self.page_ins,
            self.page_in_bytes,
            self.fetched_bytes,
            self.reads,
            self.read_bytes,
            self.read_stored_bytes,
            self.prefetches,
            self.unpacks,
            self.stage_ops,
            self.stage_ns,
            self.commits,
            self.commit_ns,
            self.commit_store_ns,
            self.commit_wait_ns,
            self.segment_closes,
            self.segment_close_ns,
            self.stage_maps,
            self.stage_map_bytes,
            self.stage_overwrites,
            self.stage_leave_outs,
            self.cache_trims,
            self.cache_trim_ns,
            self.fault_refusals,
            self.fault_waits,
            self.stage_segments,
            self.stage_private_runs,
            self.stage_private_pages,
            self.stage_private_ns,
            self.vm_private_requests,
            self.vm_private_request_ns,
            self.predicted_units,
            self.predicted_read,
            self.predicted_unread,
            self.read_unpredicted,
            self.prefetch_page_ins,
        ]
    }

    /// The counters `words` holds, in their fields' order; those it lacks are 0.
    pub fn of_words(words: &[u64]) -> Self {
        let word = |at: usize| words.get(at).copied().unwrap_or(0);
        Self {
            maps: word(0),
            map_ns: word(1),
            faults: word(2),
            fault_ns: word(3),
            page_ins: word(4),
            page_in_bytes: word(5),
            fetched_bytes: word(6),
            reads: word(7),
            read_bytes: word(8),
            read_stored_bytes: word(9),
            prefetches: word(10),
            unpacks: word(11),
            stage_ops: word(12),
            stage_ns: word(13),
            commits: word(14),
            commit_ns: word(15),
            commit_store_ns: word(16),
            commit_wait_ns: word(17),
            segment_closes: word(18),
            segment_close_ns: word(19),
            stage_maps: word(20),
            stage_map_bytes: word(21),
            stage_overwrites: word(22),
            stage_leave_outs: word(23),
            cache_trims: word(24),
            cache_trim_ns: word(25),
            fault_refusals: word(26),
            fault_waits: word(27),
            stage_segments: word(28),
            stage_private_runs: word(29),
            stage_private_pages: word(30),
            stage_private_ns: word(31),
            vm_private_requests: word(32),
            vm_private_request_ns: word(33),
            predicted_units: word(34),
            predicted_read: word(35),
            predicted_unread: word(36),
            read_unpredicted: word(37),
            prefetch_page_ins: word(38),
        }
    }

    /// What was counted between `earlier` and this.
    pub fn since(&self, earlier: &Self) -> Self {
        let (now, then) = (self.words(), earlier.words());
        let words: [u64; COUNTERS] = std::array::from_fn(|at| now[at].saturating_sub(then[at]));
        Self::of_words(&words)
    }

    /// The counters by the names benchmarks report them by.
    pub fn named(&self) -> [(&'static str, u64); COUNTERS] {
        let words = self.words();
        let names = [
            "maps",
            "map-ns",
            "faults",
            "fault-ns",
            "page-ins",
            "page-in-bytes",
            "fetched-bytes",
            "reads",
            "read-bytes",
            "read-stored-bytes",
            "prefetches",
            "unpacks",
            "stage-ops",
            "stage-ns",
            "commits",
            "commit-ns",
            "commit-store-ns",
            "commit-wait-ns",
            "segment-closes",
            "segment-close-ns",
            "stage-maps",
            "stage-map-bytes",
            "stage-overwrites",
            "stage-leave-outs",
            "cache-trims",
            "cache-trim-ns",
            "fault-refusals",
            "fault-waits",
            "stage-segments",
            "stage-private-runs",
            "stage-private-pages",
            "stage-private-ns",
            "vm-private-requests",
            "vm-private-request-ns",
            "predicted-units",
            "predicted-read",
            "predicted-unread",
            "read-unpredicted",
            "prefetch-page-ins",
        ];
        std::array::from_fn(|at| (names[at], words[at]))
    }
}
