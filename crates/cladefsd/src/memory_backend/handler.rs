// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! One VM's memory backend: its memory cell's image served as the VM's guest memory, lazily
//! through its userfaultfd, or eagerly to a VM process with none. See the module docs
//! ([`super`]).

#[cfg(target_os = "linux")]
use super::pagemap;
use super::peer::Peer;
use super::protocol::{self, Entry, FromVmm, GuestRegion, PrivatePages, ToVmm};
#[cfg(target_os = "linux")]
use super::uffd::{Fault, Next, Uffd};
use super::window;
use crate::embedded::EmbeddedCell;
use crate::server::Tenant;
use block_device::{BlockDevice, Contents};
use cladefs_core::cache::CachedExtent;
use cladefs_core::dax::Source;
use cladefs_core::open_cell::OpenCell;
use cladefs_core::pages::page_size;
use cladefs_core::slabs::{ArenaId, PhysLocation};
use cladefs_core::{CellVersion, Errno, ExtentId};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::net::Shutdown;
use std::ops::Range;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd};
use std::os::fd::{AsRawFd, RawFd};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Condvar;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::mpsc::TryRecvError;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc as async_mpsc;

/// How long a map waits for Firecracker's answer before the VM is taken for gone.
const ANSWER: Duration = Duration::from_secs(30);

/// Maximum concurrent asynchronous cold UFFD page-ins per VM (board 15558). Bounds runtime
/// task and channel memory under a fast/hostile multi-vCPU guest while allowing deep parallel
/// overlap across cold `BlockDevice` nodes.
#[cfg(target_os = "linux")]
const MAX_INFLIGHT_COLD_FAULTS: usize = 64;

/// Maximum distinct cold UFFD faults deferred in memory while `inflight_faults` is at
/// [`MAX_INFLIGHT_COLD_FAULTS`] so hot faults continue serving without blocking (review 380 #2296).
#[cfg(target_os = "linux")]
const MAX_DEFERRED_COLD_FAULTS: usize = 256;

/// Maximum concurrent background sequential lookahead tasks per attached `F_DISK` (board 15559).
#[cfg(target_os = "linux")]
const MAX_LOOKAHEAD_INFLIGHT: usize = 2;

/// Hard byte cap warmed by one sequential `BlockDevice` node lookahead trigger (board 15559).
#[cfg(target_os = "linux")]
const MAX_LOOKAHEAD_BYTES: u64 = 8 << 20;

/// Hard distinct physical part cap warmed by one sequential `BlockDevice` node lookahead trigger
/// (applies to both metadata and data reads so fragmented disks cannot burst hundreds of small
/// storage reads inside 8 MiB; review 389 finding 2359).
#[cfg(target_os = "linux")]
const MAX_LOOKAHEAD_PARTS: usize = 8;

/// Shared progress tracker between [`DiskLookahead`] and its active background workers so
/// overlapping workers reserve disjoint windows, record only their actually completed node ranges,
/// and never skip an unfinished hole left by an earlier worker that hit budget or was suppressed
/// (review 387 #2337, review 389 #2360).
#[derive(Default)]
struct LookaheadProgress {
    generation: u64,
    next_worker: u64,
    /// Active in-flight worker reservations `(worker_id, range)` (at most `MAX_LOOKAHEAD_INFLIGHT`).
    active: Vec<(u64, Range<u64>)>,
    /// Sorted, non-overlapping coalesced node ranges already completed in this sequential run.
    completed: Vec<Range<u64>>,
}

impl LookaheadProgress {
    /// Returns the first maximal contiguous uncovered sub-range inside `want` not already
    /// covered by `completed` or any `active` worker.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn first_uncovered(&mut self, want: Range<u64>) -> Range<u64> {
        // Prune completed ranges strictly behind the current sequential horizon.
        self.completed.retain(|r| r.end > want.start);
        if want.is_empty() {
            return 0..0;
        }
        let mut covered: Vec<Range<u64>> = self
            .completed
            .iter()
            .chain(self.active.iter().map(|(_, r)| r))
            .filter(|r| r.end > want.start && r.start < want.end)
            .map(|r| r.start.max(want.start)..r.end.min(want.end))
            .collect();
        covered.sort_by_key(|r| r.start);
        let mut cursor = want.start;
        for r in covered {
            if r.start > cursor {
                return cursor..r.start;
            }
            cursor = cursor.max(r.end);
            if cursor >= want.end {
                return 0..0;
            }
        }
        cursor..want.end
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn insert_completed(&mut self, mut range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.completed.len() + 1);
        let mut inserted = false;
        for existing in self.completed.drain(..) {
            if existing.end < range.start {
                out.push(existing);
            } else if range.end < existing.start {
                if !inserted {
                    out.push(range.clone());
                    inserted = true;
                }
                out.push(existing);
            } else {
                range.start = range.start.min(existing.start);
                range.end = range.end.max(existing.end);
            }
        }
        if !inserted {
            out.push(range);
        }
        self.completed = out;
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn finish_worker(&mut self, generation: u64, worker_id: u64, completed: Range<u64>) {
        if self.generation != generation {
            return;
        }
        self.active.retain(|(id, _)| *id != worker_id);
        self.insert_completed(completed);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.active.clear();
        self.completed.clear();
    }
}

/// Sequential logical-node lookahead tracker for `RegionKind::Disk` (board 15559).
/// Doubles the lookahead window (`1 -> 2 -> 4 -> 8` nodes) on consecutive sequential node faults
/// (`node == prev + 1`) and resets on non-sequential jumps.
#[derive(Default)]
struct DiskLookahead {
    last_node: Option<u64>,
    window: u64,
    hot_window: u64,
    progress: Arc<Mutex<LookaheadProgress>>,
}

impl DiskLookahead {
    const MAX_WINDOW: u64 = 8;
    /// Maximum contiguous sequential hot disk nodes batched into a single `ToVmm::Map` +
    /// `UFFDIO_CONTINUE` pass (8 × 680 KiB ≈ 5.3 MiB, matched to `MAX_WINDOW` so sequential hot
    /// batches never outrun background lookahead on cold WAN scans; board 15654).
    #[cfg(target_os = "linux")]
    const MAX_HOT_MAP_NODES: u64 = 8;

    /// Returns the maximum number of contiguous hot nodes to batch when a fault lands on `node`,
    /// without mutating sequential state: `1` on first touch or scattered seeks, ramping
    /// `2 -> 4 -> 8 -> 16` along sequential continuation (board 15654).
    #[cfg(target_os = "linux")]
    fn peek_hot_batch_limit(&self, node: u64) -> usize {
        if self.last_node.is_some_and(|prev| node == prev.saturating_add(1)) {
            (self.hot_window.saturating_mul(2)).clamp(2, Self::MAX_HOT_MAP_NODES) as usize
        } else {
            1
        }
    }

    /// Advances sequential observation for a demand fault mapping logical nodes
    /// `first_node..=last_node` (within `0..max_nodes`) and returns the candidate range of
    /// subsequent logical nodes to warm into `ExtentCache` without reserving it until admission
    /// succeeds ([`Self::admit_window`]; review 380 #2303, board 15654).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn plan_fault_range(&mut self, first_node: u64, last_node: u64, max_nodes: u64) -> Range<u64> {
        let sequential = self.last_node.is_some_and(|prev| first_node == prev.saturating_add(1));
        self.last_node = Some(last_node);
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if !sequential {
            self.window = 0;
            self.hot_window = 1;
            progress.reset();
            return 0..0;
        }
        self.window =
            if self.window == 0 { 1 } else { self.window.saturating_mul(2).min(Self::MAX_WINDOW) };
        #[cfg(target_os = "linux")]
        {
            self.hot_window = (self.hot_window.saturating_mul(2)).clamp(2, Self::MAX_HOT_MAP_NODES);
        }
        let want_start = last_node.saturating_add(1);
        let want_end = want_start.saturating_add(self.window).min(max_nodes);
        if want_start >= want_end {
            return 0..0;
        }
        progress.first_uncovered(want_start..want_end)
    }

    #[cfg(test)]
    fn plan_fault(&mut self, node: u64, max_nodes: u64) -> Range<u64> {
        self.plan_fault_range(node, node, max_nodes)
    }

    /// Reserves `range` as actively in flight after governor and concurrency checks pass,
    /// returning `(generation, worker_id)` so the worker removes its reservation and records only
    /// its completed sub-range on exit (review 387 #2337, review 389 #2360).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn admit_window(&mut self, range: Range<u64>) -> (u64, u64) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        let worker_id = progress.next_worker;
        progress.next_worker = progress.next_worker.wrapping_add(1);
        progress.active.push((worker_id, range));
        (progress.generation, worker_id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn reset(&mut self) {
        self.last_node = None;
        self.window = 0;
        self.hot_window = 0;
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        progress.reset();
    }
}

/// Default high-water cap on clean private anonymous pages retained in a VM process's `F_DISK`
/// DAX window before cold committed nodes are reclaimed back to `Entry::Lazy` (and re-faulted as
/// shared arena mappings on later reads).
const DEFAULT_DISK_PRIVATE_BYTES: u64 = 2 << 30;

/// Maximum private-page bytes verified and reclaimed in one incremental UFFD-WP batch inside
/// `step_reclaim_disk_private` (board 15790, board 15796, board 16619): keeps each individual
/// pause to a few milliseconds while `Vm::run` yields to faults, swaps, and commits between
/// batches.
#[cfg(target_os = "linux")]
const MAX_RECLAIM_BYTES_PER_BATCH: u64 = 16 << 20;

/// Hard cap on total candidate node span bytes `(end - start)` verified in one incremental
/// UFFD-WP batch so scan-time sparse nodes that are subsequently dirtied before
/// `execute_reclaim_batch` runs cannot inflate a single batch's verification work past ~16 MiB
/// (review 842 #4938).
#[cfg(target_os = "linux")]
const MAX_RECLAIM_SPAN_BYTES_PER_BATCH: u64 = 16 << 20;

/// Maximum materialized virtual-address bytes scanned per `Vm::run` turn when building an
/// incremental background `F_DISK` reclaim pass, preventing a multi-GiB `PAGEMAP_SCAN` from
/// monopolizing the VM event loop (review 842 #4937).
#[cfg(target_os = "linux")]
const MAX_RECLAIM_SCAN_BYTES_PER_TURN: u64 = 64 << 20;

/// Maximum grace window to defer a `ReclaimState::Draining` batch while a single `Ordered` flush
/// on the same disk is actively holding `BlockDevice`'s lock (`s.in_flight == Some(disk_id)`).
/// Avoids pausing guest `fsync()` behind a transient slow flush while guaranteeing continuous
/// `Ordered` writeback can never starve clean-page reclaim under memory pressure (review 849
/// #4970, review 851 #4990).
#[cfg(target_os = "linux")]
const MAX_RECLAIM_FLUSH_DEFER: Duration = Duration::from_millis(250);

/// Maximum coldest candidate nodes retained in memory per incremental `ReclaimScan` pass: covers
/// >5.5 GiB of real 680 KiB `BlockDevice` nodes (exceeding `MAX_RECLAIM_BATCHES_PER_PASS *
/// MAX_RECLAIM_SPAN_BYTES_PER_BATCH = 4 GiB`) while keeping final candidate sorting O(1)-bounded
/// on `Vm::run` regardless of disk size (review 849 #4972).
#[cfg(target_os = "linux")]
const MAX_RECLAIM_PASS_CANDIDATES: usize = 8192;

/// Maximum cold nodes verified and reclaimed in one incremental UFFD-WP batch inside
/// `step_reclaim_disk_private` (board 15790, board 15796, board 16619).
#[cfg(target_os = "linux")]
const MAX_RECLAIM_NODES_PER_BATCH: usize = 512;

/// Maximum incremental UFFD-WP batches executed in a single background reclaim pass before
/// re-scanning via `PAGEMAP_SCAN` (board 15796, board 16619): `256 * 16 MiB = 4 GiB` per pass so
/// heavy parallel writes drain back below `DEFAULT_DISK_PRIVATE_BYTES` without unbounded RSS growth
/// while bounding work on a 100%-modified region.
#[cfg(target_os = "linux")]
const MAX_RECLAIM_BATCHES_PER_PASS: usize = 256;

/// Maximum contiguous byte span read in a single `process_vm_readv` + `BlockDevice::read_no_fill`
/// pair inside [`verify_reclaim_candidates`], matching `block_device`'s 2 MiB `TRANSFER_PIECE`
/// extent-coalescing chunk (board 16619).
#[cfg(target_os = "linux")]
const RECLAIM_VERIFY_CHUNK: u64 = 2 << 20;

/// Maximum consecutive busy `Vm::run` turns before checking whether a pressured disk needs an
/// incremental background reclaim batch, preventing continuous faulting from starving memory
/// reclaim under genuine host or cgroup pressure (board 16619).
#[cfg(target_os = "linux")]
const RECLAIM_BUSY_TURN_CADENCE: u32 = 32;

/// Steady-state cadence for measuring actual private anonymous RSS via `PAGEMAP_SCAN` (accounting
/// for 2 MiB THP folios and unreported `mmap(MAP_SHARED)` stores).
#[cfg(target_os = "linux")]
const RSS_SCAN_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(target_os = "linux")]
fn rss_scan_interval() -> Duration {
    #[cfg(feature = "failpoints")]
    {
        static OVERRIDE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
        *OVERRIDE.get_or_init(|| {
            std::env::var("CLADEFS_RSS_SCAN_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_millis)
                .unwrap_or(RSS_SCAN_INTERVAL)
        })
    }
    #[cfg(not(feature = "failpoints"))]
    {
        RSS_SCAN_INTERVAL
    }
}

/// Shortened reclaim cadence used while a prior reclaim pass made progress yet private anonymous
/// RSS remained above the reclaim target (board 15790), preventing unbounded private-page growth
/// under sustained write bursts.
#[cfg(target_os = "linux")]
const RSS_SCAN_BACKLOG_INTERVAL: Duration = Duration::from_millis(50);

/// Fast-path VQ commit byte threshold that forces an immediate reclaim check without waiting for
/// [`RSS_SCAN_INTERVAL`] (board 15790).
#[cfg(target_os = "linux")]
const RSS_RECLAIM_FAST_BYTES: u64 = 64 << 20;

/// Maximum dirty byte span for a single asynchronous `Ordered` `F_DISK` commit (board 15487).
/// Larger single commits stream synchronously in `PERSIST_CHUNK` pieces to avoid large temporary
/// allocations.
#[cfg(target_os = "linux")]
const MAX_ASYNC_DISK_COMMIT_BYTES: usize = 4 << 20;
/// High-water cap on buffered + in-flight bytes queued for asynchronous `Ordered` `F_DISK` flushes
/// per VM. Bounds daemon memory under a fast/hostile guest by applying backpressure in
/// `commit_disk` while still serving `userfaultfd` faults.
#[cfg(target_os = "linux")]
const MAX_QUEUED_DISK_COMMIT_BYTES: usize = 32 << 20;

/// Maximum number of queued asynchronous `Ordered` `F_DISK` commits per VM before backpressure.
#[cfg(target_os = "linux")]
const MAX_QUEUED_DISK_COMMITS: usize = 256;

/// Maximum time the async flush worker lingers from the oldest queued `Ordered` commit to coalesce
/// consecutive guest fsyncs into one `BlockDevice::flush()` before flushing anyway (board 15519;
/// stays well inside `doc-12`'s 50 ms `local_lag` budget and is bypassed immediately on any
/// fence/drain/backpressure/close).
#[cfg(target_os = "linux")]
const DISK_FLUSH_COALESCE_WINDOW: Duration = Duration::from_millis(5);

/// Queued dirty byte threshold that triggers an immediate coalesced `BlockDevice::flush()` without
/// waiting for [`DISK_FLUSH_COALESCE_WINDOW`] (board 15519).
#[cfg(target_os = "linux")]
const DISK_FLUSH_COALESCE_BYTES: usize = 2 << 20;

/// Queued commit count threshold that triggers an immediate coalesced `BlockDevice::flush()`
/// without waiting for [`DISK_FLUSH_COALESCE_WINDOW`] (board 15519).
#[cfg(target_os = "linux")]
const DISK_FLUSH_COALESCE_COMMITS: usize = 64;

/// Minimum adaptive group-commit linger window for concurrent `Fsync::FastWal` disk commits
/// (mirrors `local_cell::fast_wal::MIN_LINGER`, doc-29).
#[cfg(target_os = "linux")]
const FAST_WAL_ADAPTIVE_MIN_LINGER: Duration = Duration::from_micros(250);

/// Maximum adaptive group-commit linger window for concurrent `Fsync::FastWal` disk commits.
#[cfg(target_os = "linux")]
const FAST_WAL_ADAPTIVE_MAX_LINGER: Duration = Duration::from_millis(1);

/// Maximum capacity of a single pooled async-commit snapshot buffer kept for reuse.
#[cfg(target_os = "linux")]
const MAX_POOLED_DISK_BUF_BYTES: usize = 1 << 20;

/// Maximum aggregate retained capacity across all pooled async-commit snapshot buffers per VM so
/// 64 small coalesced buffers reuse without pinning 64 MiB when idle (review 325).
#[cfg(target_os = "linux")]
const MAX_POOLED_DISK_BUF_TOTAL_BYTES: usize = 8 << 20;

/// Maximum number of pooled async-commit snapshot buffers retained per VM.
#[cfg(target_os = "linux")]
const MAX_POOLED_DISK_BUFS: usize = 64;

/// How long an idle VM's [`CommitWorker`] retains pooled async-commit buffers and scratch
/// vectors after its last disk commit before releasing them back to the allocator so parked or
/// LLM-waiting VMs do not pin megabytes of idle commit scratch in `cladefsd`.
#[cfg(target_os = "linux")]
const COMMIT_IDLE_SHRINK_DELAY: Duration = Duration::from_secs(2);

/// How long a VM's memory backend waits for its VM process, how long a persist may take, how many
/// mappings it lists, and how many private disk window bytes it retains before reclaiming clean
/// committed nodes: past the first, the backend lets its memory cell go; past the second, the VM
/// process is killed, its snapshot failing, rather than held paused for ever; the third, its
/// [`Budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub connect: Duration,
    pub persist: Duration,
    pub mappings: Budget,
    /// High-water cap (bytes) on private anonymous pages in an `F_DISK` window before cold clean
    /// nodes are reclaimed back to `Entry::Lazy` after a commit.
    pub disk_private_bytes: u64,
    /// When `true` (the production default when `disk_private_bytes > 0`), `reclaim_disk_private`
    /// waits for host or VM-cgroup memory pressure before reclaiming clean private DAX pages down
    /// to `disk_private_bytes`. When `false` (e.g. `disk_private_bytes == 0` or failpoint/unit
    /// tests), reclaim enforces `disk_private_bytes` unconditionally (board 15816).
    pub disk_private_reclaim_on_pressure: bool,
    /// Optional per-batch node cap override for testing multi-batch `reclaim_disk_private`
    /// without allocating >128 MiB in a unit test (board 15796).
    #[cfg(test)]
    pub(crate) reclaim_batch_nodes: Option<usize>,
    /// Optional per-pass batch cap override for testing forward progress across repeated capped
    /// reclaim passes on a fast-path-only disk (review 842 #4944).
    #[cfg(test)]
    pub(crate) reclaim_max_batches_per_pass: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        #[cfg(feature = "failpoints")]
        let env_override =
            std::env::var("CLADEFS_DISK_PRIVATE_BYTES").ok().and_then(|v| v.parse::<u64>().ok());
        #[cfg(not(feature = "failpoints"))]
        let env_override: Option<u64> = None;
        let disk_private_bytes = env_override.unwrap_or(DEFAULT_DISK_PRIVATE_BYTES);
        let disk_private_reclaim_on_pressure = env_override.is_none() && disk_private_bytes > 0;
        Self {
            connect: Duration::from_secs(60),
            persist: Duration::from_secs(120),
            mappings: Budget::host(),
            disk_private_bytes,
            disk_private_reclaim_on_pressure,
            #[cfg(test)]
            reclaim_batch_nodes: None,
            #[cfg(test)]
            reclaim_max_batches_per_pass: None,
        }
    }
}

/// How much of a VM's private memory a persist reads at a time.
const PERSIST_CHUNK: usize = 1 << 20;

/// A socket listened at for a VM process: its listener, and the path it is at, which goes once the
/// VM process connects.
pub struct Listening {
    pub listener: UnixListener,
    pub socket: std::path::PathBuf,
}

/// Serves the memory of the one VM process that connects to `listening`, its tenant `tenant`'s,
/// from `cell`, a memory cell the daemon holds as its writer (`embedded::embed_at`), on a thread
/// of its own, until the VM process goes, or the daemon drains: what the thread came to. It waits
/// for its VM process, and its persists take, as `limits` say.
pub fn serve(
    listening: Listening,
    tenant: Arc<Tenant>,
    cell: Arc<EmbeddedCell>,
    limits: Limits,
) -> std::thread::JoinHandle<Result<(), String>> {
    serve_with_diffs(listening, tenant, cell, limits, None)
}

/// [`serve`], overlaying `diffs` onto guest RAM inside `Vm::connect` only after the VM's
/// handshake RAM length is verified against `diffs` (hotbed review 259 finding 1411).
pub fn serve_with_diffs(
    listening: Listening,
    tenant: Arc<Tenant>,
    cell: Arc<EmbeddedCell>,
    limits: Limits,
    diffs: Option<DiffOverlay>,
) -> std::thread::JoinHandle<Result<(), String>> {
    serve_with_diffs_cancellable(listening, tenant, cell, limits, diffs, None)
}

/// [`serve_with_diffs`], additionally aborting `accept_within` promptly when `cancel` is set so an
/// embedder can tear down an unconnected listener without connecting to or unlinking by pathname
/// (review 447 findings #2852, #2853).
pub fn serve_with_diffs_cancellable(
    listening: Listening,
    tenant: Arc<Tenant>,
    cell: Arc<EmbeddedCell>,
    limits: Limits,
    diffs: Option<DiffOverlay>,
    cancel: Option<Arc<AtomicBool>>,
) -> std::thread::JoinHandle<Result<(), String>> {
    // cladefs: outside the simulation: a VM's memory, served on threads of its own (doc-24).
    std::thread::Builder::new()
        .name("cladefsd memory".into())
        .spawn(move || {
            let id = cell.id();
            let connected = Vm::connect(listening, tenant, cell, limits, diffs, cancel.as_deref());
            let served = connected.and_then(|vm| vm.run());
            if let Err(err) = &served {
                log::error!("cladefsd: serving the memory of cell {id}: {err}");
            }
            served
        })
        .expect("a thread for a VM's memory")
}

/// Test helper identical to [`serve`] that records both `started_at` and `finished_at` inside
/// the serving thread immediately around `Vm::connect` / `Vm::run`, eliminating client-vs-server
/// and observer-thread scheduling skew from deadline assertions (review 291 #1686, review 294
/// #1716).
#[cfg(all(test, target_os = "linux"))]
pub(super) fn serve_timed(
    listening: Listening,
    tenant: Arc<Tenant>,
    cell: Arc<EmbeddedCell>,
    limits: Limits,
) -> std::thread::JoinHandle<(Result<(), String>, Instant, Instant)> {
    std::thread::Builder::new()
        .name("cladefsd memory".into())
        .spawn(move || {
            let id = cell.id();
            let started_at = Instant::now();
            let connected = Vm::connect(listening, tenant, cell, limits, None, None);
            let served = connected.and_then(|vm| vm.run());
            let finished_at = Instant::now();
            if let Err(err) = &served {
                log::error!("cladefsd: serving the memory of cell {id}: {err}");
            }
            (served, started_at, finished_at)
        })
        .expect("a thread for a VM's memory")
}

/// A piece of a region a file entry maps: of a placed part of an extent.
struct Piece {
    len: u64,
    cached: Arc<CachedExtent>,
    /// The extent's page the piece starts at.
    page: u64,
    /// Where that page is, in its arena: the part's home, or its slab, as it was placed.
    at: PhysLocation,
    /// Of a window's piece, the placements of the window entry it is of, which its pieces hold
    /// together: unplaced once none maps them. Guest memory's pieces' are their node's.
    placed: Option<Arc<Placed>>,
}

/// What a region lays out by offset, a run of bytes each: cut where a change starts and ends.
trait Span: Sized {
    fn len(&self) -> u64;
    /// It cut `at` bytes in, whole pages: its head, and its tail.
    fn split(self, at: u64) -> (Self, Self);
}

impl Span for Piece {
    fn len(&self) -> u64 {
        self.len
    }

    fn split(self, at: u64) -> (Self, Self) {
        let ps = page_size();
        debug_assert!(at.is_multiple_of(ps) && 0 < at && at < self.len);
        let tail = Piece {
            len: self.len - at,
            cached: self.cached.clone(),
            page: self.page + at / ps,
            at: PhysLocation { arena: self.at.arena, offset: self.at.offset + at },
            placed: self.placed.clone(),
        };
        (Piece { len: at, ..self }, tail)
    }
}

/// Takes `at..end` out of `spans`: each within it gone; one reaching past an end cut there, what
/// is outside kept as a span of its own.
fn cut<S: Span>(spans: &mut BTreeMap<u64, S>, at: u64, end: u64) {
    if let Some((&start, span)) = spans.range(..at).next_back()
        && start + span.len() > at
    {
        let (head, rest) = spans.remove(&start).expect("the span found").split(at - start);
        spans.insert(start, head);
        spans.insert(at, rest);
    }
    let within: Vec<u64> = spans.range(at..end).map(|(start, _)| *start).collect();
    for start in within {
        let span = spans.remove(&start).expect("the span found");
        if start + span.len() > end {
            let (_, tail) = span.split(end - start);
            spans.insert(end, tail);
        }
    }
}

/// How many mappings a VM process keeps for itself beside those its memory backend lists:
/// Firecracker's, its libraries', its threads' stacks' (as `dax::uffd`'s windows reserve).
const MAPPINGS_RESERVED: u64 = 4096;

/// The mappings a VM's memory backend lists at most (board 14703), of a VM process the host lets
/// make `max_map_count` (`vm.max_map_count`, if it limits them): all but [`MAPPINGS_RESERVED`],
/// half its guest memory's, half its windows'. Neither takes the other's: a guest mapping many
/// extents through its window leaves its memory's room, and a fragmented image its windows'.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub memory: usize,
    pub windows: usize,
}

impl Budget {
    /// The budget of a VM process the host lets make `max_map_count` mappings, if it limits them.
    pub fn of(max_map_count: Option<u64>) -> Self {
        let share = max_map_count.map_or(u64::MAX / 2, |max| max.saturating_sub(MAPPINGS_RESERVED));
        let share = usize::try_from(share).unwrap_or(usize::MAX / 2).max(2);
        Self { memory: share - share / 2, windows: share / 2 }
    }

    /// This host's.
    pub fn host() -> Self {
        Self::of(cladefs_core::pages::max_map_count().unwrap_or_else(|err| {
            let default = cladefs_core::pages::DEFAULT_MAX_MAP_COUNT;
            log::warn!("cladefsd: the host's vm.max_map_count: {err}: budgeting by {default}");
            Some(default)
        }))
    }
}

/// What kind of VMA a [`Layout`] span represents in the VM process.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VmaKind {
    /// Inaccessible `Entry::None`: adjacent mappings merge in the kernel.
    None,
    /// UFFD-registered mapping (`Entry::Lazy` or `Entry::File`).
    Uffd,
    /// Unregistered anonymous `Entry::Zeros` (THP-eligible via `MADV_HUGEPAGE`).
    UnregisteredZeros,
}

/// The mappings a region's entries make in the VM process, as Firecracker maps each entry, by
/// where each starts: its length and [`VmaKind`]. What the budget counts (board 14703): at most
/// the VM process's mappings there, as its kernel merges more neighbours than these. Neighbours of
/// nothing (`VmaKind::None`) are one: inaccessible anonymous memory no page was ever faulted into,
/// of the same flags, which the kernel merges.
#[derive(Default)]
struct Layout(BTreeMap<u64, (u64, VmaKind)>);

/// A change to a layout, to undo it.
enum Step {
    Removed(u64, (u64, VmaKind)),
    Inserted(u64),
}

impl Layout {
    /// Lays out an entry of `len` bytes at `at` with `kind`, over what was there: what it did, in
    /// `steps`.
    fn put(&mut self, at: u64, len: u64, kind: VmaKind, steps: &mut Vec<Step>) {
        let end = at + len;
        self.split_at(at, steps);
        self.split_at(end, steps);
        let within: Vec<(u64, (u64, VmaKind))> =
            self.0.range(at..end).map(|(&at, &mapping)| (at, mapping)).collect();
        for (start, mapping) in within {
            self.remove(start, mapping, steps);
        }
        let (mut at, mut len) = (at, len);
        if kind == VmaKind::None {
            if let Some((&before, &(before_len, VmaKind::None))) = self.0.range(..at).next_back()
                && before + before_len == at
            {
                self.remove(before, (before_len, VmaKind::None), steps);
                (at, len) = (before, before_len + len);
            }
            if let Some(&(after_len, VmaKind::None)) = self.0.get(&(at + len)) {
                self.remove(at + len, (after_len, VmaKind::None), steps);
                len += after_len;
            }
        }
        self.0.insert(at, (len, kind));
        steps.push(Step::Inserted(at));
    }

    fn remove(&mut self, at: u64, mapping: (u64, VmaKind), steps: &mut Vec<Step>) {
        self.0.remove(&at);
        steps.push(Step::Removed(at, mapping));
    }

    /// Cuts the mapping across `at` there, if one is.
    fn split_at(&mut self, at: u64, steps: &mut Vec<Step>) {
        if let Some((&start, &(len, kind))) = self.0.range(..at).next_back()
            && start + len > at
        {
            self.remove(start, (len, kind), steps);
            self.0.insert(start, (at - start, kind));
            steps.push(Step::Inserted(start));
            self.0.insert(at, (start + len - at, kind));
            steps.push(Step::Inserted(at));
        }
    }

    /// Returns coalesced sub-ranges of `range` that are currently `VmaKind::UnregisteredZeros`.
    #[cfg(target_os = "linux")]
    fn unregistered_zeros_in(&self, range: Range<u64>) -> Vec<Range<u64>> {
        let mut out: Vec<Range<u64>> = Vec::new();
        let mut push = |start: u64, end: u64| {
            let s = start.max(range.start);
            let e = end.min(range.end);
            if s < e {
                match out.last_mut() {
                    Some(last) if last.end == s => last.end = e,
                    _ => out.push(s..e),
                }
            }
        };
        if let Some((&start, &(len, kind))) = self.0.range(..range.start).next_back()
            && kind == VmaKind::UnregisteredZeros
        {
            push(start, start + len);
        }
        for (&start, &(len, kind)) in self.0.range(range.start..range.end) {
            if kind == VmaKind::UnregisteredZeros {
                push(start, start + len);
            }
        }
        out
    }

    /// Returns true if `offset` lies inside a `VmaKind::UnregisteredZeros` span.
    #[cfg(target_os = "linux")]
    fn is_unregistered_zeros(&self, offset: u64) -> bool {
        self.enclosing_unregistered_zeros(offset).is_some()
    }

    /// Returns true if `offset` is not covered by any mapped span or lies inside a `VmaKind::None`
    /// span (for example, a detached disk window or unmapped window tail; board 15292, review 283
    /// finding 1634).
    #[cfg(target_os = "linux")]
    fn is_unmapped(&self, offset: u64) -> bool {
        self.0
            .range(..=offset)
            .next_back()
            .is_none_or(|(&start, &(len, kind))| offset >= start + len || kind == VmaKind::None)
    }

    /// Returns the enclosing `VmaKind::UnregisteredZeros` span if `offset` lies inside one.
    #[cfg(target_os = "linux")]
    fn enclosing_unregistered_zeros(&self, offset: u64) -> Option<Range<u64>> {
        self.0.range(..=offset).next_back().and_then(|(&start, &(len, kind))| {
            (kind == VmaKind::UnregisteredZeros && offset < start + len)
                .then_some(start..start + len)
        })
    }

    /// Undoes `steps`, the last made of it.
    fn undo(&mut self, steps: Vec<Step>) {
        for step in steps.into_iter().rev() {
            match step {
                Step::Inserted(at) => drop(self.0.remove(&at)),
                Step::Removed(at, mapping) => drop(self.0.insert(at, mapping)),
            }
        }
    }
}

/// A map being made: its entries, the descriptors they name, the pieces its file entries map, and
/// what it placed.
#[derive(Default)]
struct Listing {
    entries: Vec<Entry>,
    fds: Vec<RawFd>,
    /// Each arena's descriptor, by its index in `fds`.
    arenas: HashMap<ArenaId, usize>,
    pieces: Vec<(u64, Piece)>,
    placed: Placed,
}

impl Listing {
    fn push_entry_coalesced(entries: &mut Vec<Entry>, entry: Entry) {
        match (entries.last_mut(), &entry) {
            (
                Some(Entry::File {
                    fd: prev_fd,
                    file_offset: prev_file_off,
                    offset: prev_off,
                    len: prev_len,
                }),
                Entry::File { fd, file_offset, offset, len },
            ) if *prev_fd == *fd
                && prev_off.checked_add(*prev_len) == Some(*offset)
                && prev_file_off.checked_add(*prev_len) == Some(*file_offset) =>
            {
                *prev_len = prev_len.checked_add(*len).expect("coalesced file entry length");
            }
            (
                Some(Entry::Zeros { offset: prev_off, len: prev_len }),
                Entry::Zeros { offset, len },
            ) if prev_off.checked_add(*prev_len) == Some(*offset) => {
                *prev_len = prev_len.checked_add(*len).expect("coalesced zeros entry length");
            }
            _ => entries.push(entry),
        }
    }

    /// Coalesces adjacent contiguous `Entry::File` (same `fd`, contiguous `offset` and
    /// `file_offset`) and `Entry::Zeros` (contiguous `offset`) entries to minimize `ToVmm::Map`
    /// `mremap` + `UFFDIO_REGISTER` + KVM MMU invalidation round-trips while keeping `pieces`
    /// untouched for exact per-extent installation and retirement tracking (board 15654).
    fn coalesce_entries(&mut self) {
        if self.entries.len() <= 1 {
            return;
        }
        let mut out = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            Self::push_entry_coalesced(&mut out, entry);
        }
        self.entries = out;
    }

    /// Appends another node's `Listing` (`entries`, `fds`/`arenas`, `pieces`) into `self`,
    /// remapping arena fds and coalescing adjacent `Entry::File`/`Entry::Zeros` across the node
    /// boundary while returning `other.placed` separately so per-node `Placed` ownership stays
    /// exact for future single-node discard or reclaim (board 15654).
    #[cfg(target_os = "linux")]
    fn append_node_listing(&mut self, other: Listing) -> Placed {
        let Listing { entries, fds, arenas, pieces, placed } = other;
        let mut fd_remap: Vec<usize> = vec![0; fds.len()];
        for (arena, old_idx) in arenas {
            let new_idx = *self.arenas.entry(arena).or_insert_with(|| {
                self.fds.push(fds[old_idx]);
                self.fds.len() - 1
            });
            fd_remap[old_idx] = new_idx;
        }
        for entry in entries {
            let mapped = match entry {
                Entry::File { fd, file_offset, offset, len } => {
                    Entry::File { fd: fd_remap[fd], file_offset, offset, len }
                }
                other => other,
            };
            Self::push_entry_coalesced(&mut self.entries, mapped);
        }
        self.pieces.extend(pieces);
        placed
    }
}

/// The parts a node's map, or a window's entry, placed, each a run of an extent's pages, and
/// whether its placement pins it: unplaced as it goes, once nothing maps them.
#[derive(Default)]
struct Placed(Mutex<Vec<(Arc<CachedExtent>, Range<u64>, bool)>>);

impl Placed {
    fn add(&self, cached: Arc<CachedExtent>, pages: Range<u64>, pinned: bool) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((cached, pages, pinned));
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }
}

/// How long a disconnected out-of-process `Filling::Eager` VM is given to exit cleanly after its
/// memory backend socket closes before `SIGKILL` is sent via its `pidfd` so its pinned arena
/// offsets can be safely reclaimed (board 15421).
#[cfg(target_os = "linux")]
const EAGER_EXIT_GRACE: Duration = Duration::from_secs(5);

impl Drop for Placed {
    fn drop(&mut self) {
        let placed = self.0.get_mut().unwrap_or_else(PoisonError::into_inner);
        for (cached, pages, pinned) in placed.drain(..) {
            match pinned {
                true => cached.unplace_pinned(pages),
                false => cached.unplace(pages),
            }
        }
    }
}

/// A region of the VM's memory, as served.
struct Region {
    described: GuestRegion,
    /// The pieces file entries map, by their offsets in the region.
    pieces: BTreeMap<u64, Piece>,
    /// The mappings its entries make, which the budget counts.
    layout: Layout,
    /// Where its bytes are in the memory cell's image ([`image_layout`]).
    image_at: u64,
    /// Role-specific state: guest RAM, extent window, or attached `F_DISK` block device
    /// (board 15316). Making the three mutually exclusive in the type prevents a live disk window
    /// from ever carrying dual disk+extent-mapped state.
    kind: RegionKind,
}

/// Role-specific state for a [`Region`] (board 15316).
enum RegionKind {
    /// Guest RAM backed by the VM's memory cell at [`Region::image_at`].
    GuestRam {
        /// The image's nodes mapped, by index, and the parts each placed.
        nodes: HashMap<u64, Placed>,
    },
    /// A pmem window with no disk currently attached.
    Unattached,
    /// A pmem window attached as its cell's `F_DISK` block device (board 14870).
    Disk(Disk),
}

/// Drops `cell` synchronously when another strong reference still exists (preserving exact
/// `Arc::strong_count` immediately after `detach_disk`, board 15524), or if this was the final
/// strong reference, marks it closing synchronously and closes it asynchronously on `runtime` so
/// `OpenCell::drop` never blocks or panics on a non-async thread (board 15747).
fn release_cell_async(runtime: &tokio::runtime::Handle, cell: Arc<OpenCell>) {
    if let Some(owned) = Arc::into_inner(cell) {
        owned.mark_closing();
        drop(runtime.spawn(owned.close()));
    }
}

/// An `Arc<OpenCell>` handle that always releases the final reference asynchronously on `runtime`
/// via [`release_cell_async`] rather than running `OpenCell::drop` synchronously (board 15747).
#[derive(Clone)]
struct AsyncCell {
    cell: Option<Arc<OpenCell>>,
    runtime: tokio::runtime::Handle,
}

impl AsyncCell {
    fn new(cell: Arc<OpenCell>, runtime: tokio::runtime::Handle) -> Self {
        Self { cell: Some(cell), runtime }
    }

    fn as_arc(&self) -> &Arc<OpenCell> {
        self.cell.as_ref().expect("AsyncCell live until drop")
    }
}

impl std::ops::Deref for AsyncCell {
    type Target = OpenCell;

    fn deref(&self) -> &OpenCell {
        self.as_arc()
    }
}

impl Drop for AsyncCell {
    fn drop(&mut self) {
        if let Some(cell) = self.cell.take() {
            release_cell_async(&self.runtime, cell);
        }
    }
}

/// Pairs an `Arc<BlockDevice>` with an [`AsyncCell`] keeping its `OpenCell` alive until AFTER
/// `blocks` drops (board 15747).
///
/// Field declaration order is load-bearing: `blocks` (`OpenCellDevice` -> `Arc<OpenCell>`) drops
/// first while `cell` still holds a strong reference, then `cell` drops and closes the cell
/// asynchronously on `runtime` if it was the final strong reference.
#[derive(Clone)]
struct CellBlocks {
    blocks: Arc<BlockDevice>,
    cell: AsyncCell,
}

impl CellBlocks {
    fn new(blocks: Arc<BlockDevice>, cell: AsyncCell) -> Self {
        Self { blocks, cell }
    }

    fn blocks(&self) -> &Arc<BlockDevice> {
        &self.blocks
    }

    fn cell(&self) -> &Arc<OpenCell> {
        self.cell.as_arc()
    }

    #[cfg(target_os = "linux")]
    fn async_cell(&self) -> &AsyncCell {
        &self.cell
    }
}

impl std::ops::Deref for CellBlocks {
    type Target = BlockDevice;

    fn deref(&self) -> &BlockDevice {
        &self.blocks
    }
}

/// Pairs a [`block_device::PinnedRuns`] lease (which owns an `Arc<BlockDevice>`) with an
/// [`AsyncCell`] so `_lease` always drops before `_cell`, preventing a lease dropped after `Disk`
/// (e.g. in an aborted cold-fault task, `deferred_cold_faults`, or `cold_done_rx`) from dropping
/// the final `Arc<OpenCell>` synchronously (board 15747).
#[cfg(target_os = "linux")]
struct PinnedLease {
    _lease: block_device::PinnedRuns,
    _cell: AsyncCell,
}

#[cfg(target_os = "linux")]
impl PinnedLease {
    fn new(lease: block_device::PinnedRuns, cell: AsyncCell) -> Self {
        Self { _lease: lease, _cell: cell }
    }
}

/// Incremental `PAGEMAP_SCAN` phase of a background `F_DISK` private-page reclaim pass, bounded
/// to [`MAX_RECLAIM_SCAN_BYTES_PER_TURN`] of materialized VA per `Vm::run` turn and retaining only
/// the coldest [`MAX_RECLAIM_PASS_CANDIDATES`] nodes incrementally in a bounded max-heap so the
/// final turn never allocates or sorts a whole-disk collection (review 842 #4937/#4939, review 849
/// #4972/#4975).
#[cfg(target_os = "linux")]
struct ReclaimScan {
    /// `disk.lru_gen` when scanning started; nodes dirtied/modified at a higher generation are
    /// skipped as freshly hot (review 842 #4944).
    scan_lru_gen: u64,
    /// `disk.vq_fast_commit_gen` captured BEFORE scanning began so an empty scan never erases a
    /// concurrent fast-path VQ commit (review 842 #4939).
    start_vq_gen: u64,
    /// Next disk byte offset inside `0..disk_size` to scan.
    cursor_offset: u64,
    disk_size: u64,
    nb: u64,
    total_private_pages: u64,
    /// Accumulator for the highest node index seen so far (handles a single node straddling a
    /// 64 MiB scan-slice boundary without keeping a whole-disk map).
    current_node: Option<(u64, u64)>,
    /// Bounded max-heap of the coldest `<= MAX_RECLAIM_PASS_CANDIDATES` candidates
    /// `(last_gen, node, pages)`; `peek()` is the hottest retained entry so eviction is O(log K)
    /// and `into_sorted_vec()` yields coldest-first order in O(K log K).
    coldest: std::collections::BinaryHeap<(u64, u64, u64)>,
    /// True if more than `MAX_RECLAIM_PASS_CANDIDATES` eligible nodes were observed.
    truncated: bool,
    work_ns: u64,
}

#[cfg(target_os = "linux")]
impl ReclaimScan {
    fn push_candidate(&mut self, node: u64, pages: u64, last_gen: u64, cap: usize) {
        if pages == 0 || cap == 0 {
            return;
        }
        let item = (last_gen, node, pages);
        if self.coldest.len() < cap {
            self.coldest.push(item);
        } else if let Some(&top) = self.coldest.peek() {
            self.truncated = true;
            if (last_gen, node) < (top.0, top.1) {
                let _ = self.coldest.pop();
                self.coldest.push(item);
            }
        }
    }

    fn flush_current_node(&mut self, disk: &Disk, cap: usize) {
        let Some((node, pages)) = self.current_node.take() else {
            return;
        };
        let start = node * self.nb;
        let end = ((node + 1) * self.nb).min(self.disk_size);
        if start >= end || disk.is_lazy(start) || disk.dirty.range(start..end).next().is_some() {
            return;
        }
        let last_gen = disk.node_last_gen.get(&node).copied().unwrap_or(0);
        self.push_candidate(node, pages, last_gen, cap);
    }

    /// Removes already-scanned candidates overlapping `node_range` (on `discard_disk`) without
    /// resetting `cursor_offset`, keeping scan progress intact across disjoint discards (review
    /// 849 #4975).
    fn prune_nodes(&mut self, node_range: Range<u64>) {
        if let Some((node, pages)) = self.current_node
            && node_range.contains(&node)
        {
            self.current_node = None;
            self.total_private_pages = self.total_private_pages.saturating_sub(pages);
        }
        if self.coldest.is_empty() {
            return;
        }
        let mut removed_pages = 0u64;
        let kept: Vec<(u64, u64, u64)> = self
            .coldest
            .drain()
            .filter(|&(_, node, pages)| {
                if node_range.contains(&node) {
                    removed_pages = removed_pages.saturating_add(pages);
                    false
                } else {
                    true
                }
            })
            .collect();
        self.total_private_pages = self.total_private_pages.saturating_sub(removed_pages);
        self.coldest = std::collections::BinaryHeap::from(kept);
    }
}

/// Incremental background `F_DISK` private-page reclaim pass state held on [`Disk`] across
/// `Vm::run` turns so multi-GiB reclaim runs in small bounded UFFD-WP batches without stalling
/// guest `fsync()` commits or vCPU faults (board 16619).
#[cfg(target_os = "linux")]
struct ReclaimPass {
    /// `disk.lru_gen` when `PAGEMAP_SCAN` started; nodes touched at a higher generation between
    /// batches are skipped as freshly hot (review 842 #4944).
    scan_lru_gen: u64,
    /// Coldest-first `(last_gen, node, private_pages)` candidates from the incremental scan.
    candidates: Vec<(u64, u64, u64)>,
    cursor: usize,
    remaining: u64,
    target: u64,
    truncated: bool,
    /// When this draining pass first deferred waiting for an active in-flight flush on the same
    /// disk (`s.in_flight == Some(disk_id)`), bounded by [`MAX_RECLAIM_FLUSH_DEFER`] so continuous
    /// writeback can never starve reclaim (review 851 #4990).
    flush_defer_since: Option<Instant>,
    batches_done: usize,
    reclaimed_nodes: u64,
    reclaimed_pages: u64,
    /// Cumulative active reclaim time (initial `PAGEMAP_SCAN` + executed batches), excluding
    /// yield intervals between batches.
    work_ns: u64,
}

#[cfg(target_os = "linux")]
impl ReclaimPass {
    fn flush_defer_expired(&self) -> bool {
        self.flush_defer_since.is_some_and(|t| t.elapsed() >= MAX_RECLAIM_FLUSH_DEFER)
    }

    /// Removes unvisited candidates overlapping `node_range` (on `discard_disk`) without resetting
    /// `cursor` (review 849 #4975).
    fn prune_nodes(&mut self, node_range: Range<u64>) {
        if self.cursor >= self.candidates.len() {
            return;
        }
        let mut removed_pages = 0u64;
        let mut write = self.cursor;
        for read in self.cursor..self.candidates.len() {
            let item @ (_, node, pages) = self.candidates[read];
            if node_range.contains(&node) {
                removed_pages = removed_pages.saturating_add(pages);
            } else {
                self.candidates[write] = item;
                write += 1;
            }
        }
        self.candidates.truncate(write);
        self.remaining = self.remaining.saturating_sub(removed_pages);
    }
}

/// Two-phase state machine for incremental background `F_DISK` private-page reclaim (board 16619,
/// review 842 #4937).
#[cfg(target_os = "linux")]
enum ReclaimState {
    Scanning(ReclaimScan),
    Draining(ReclaimPass),
}

/// Active UFFD-WP write-freeze state on [`Vm`] while a background reclaim batch is verifying on
/// [`DiskReclaimPool`], respected automatically by [`Vm::fault`] and [`Vm::fault_sync`] so every
/// fault loop (`Vm::run`, `run_copy_task`, `wait_for_flush_condition`, `wait_for_vq_reply`)
/// preserves disk `index`'s freeze while unrelated disks and disjoint ranges keep committing
/// (board 15781, review 842 #4936, board 16661, board 16673).
#[cfg(target_os = "linux")]
struct ReclaimWpState {
    base: u64,
    protect_ranges: Vec<Range<u64>>,
    deferred_wp: Vec<Fault>,
}

/// Top-level asynchronous `F_DISK` reclaim verification job in flight on [`DiskReclaimPool`] for
/// one disk region while `Vm::run` continues serving faults, swaps, unrelated-disk commits, and
/// disjoint same-disk commits (board 16661, board 16673).
#[cfg(target_os = "linux")]
struct ActiveReclaimVerify {
    index: usize,
    disk_id: u64,
    base: u64,
    pass: ReclaimPass,
    started: Instant,
    max_batches: usize,
    done_rx: Receiver<Result<ReclaimVerified, String>>,
}

/// Request targeting the disk with an active [`ActiveReclaimVerify`] that conflicts with its
/// UFFD-WP write freeze (or arrived behind an already-parked conflicting request on that same
/// disk), parked in FIFO order until verification finishes so unrelated disks' slow-path VQ and
/// stream commits never stall behind it (review 857 #5008).
#[cfg(target_os = "linux")]
enum DeferredReclaimOp {
    VqSlow(VqSlowCommit),
    Window(window::Request),
}

/// Effective discard overlay returned by [`Vm::effective_pending_discards`], borrowing either
/// `disk.pending_discards` or `CommitWorker`'s precomputed `Arc<[Range<u64>]>` summary with zero
/// heap allocation in the common case (review 857 #5009).
enum EffectiveDiscards<'a> {
    Borrowed(&'a [Range<u64>]),
    #[cfg(target_os = "linux")]
    Shared(Arc<[Range<u64>]>),
    #[cfg(target_os = "linux")]
    Owned(Vec<Range<u64>>),
}

impl std::ops::Deref for EffectiveDiscards<'_> {
    type Target = [Range<u64>];

    fn deref(&self) -> &[Range<u64>] {
        match self {
            Self::Borrowed(slice) => slice,
            #[cfg(target_os = "linux")]
            Self::Shared(arc) => arc,
            #[cfg(target_os = "linux")]
            Self::Owned(vec) => vec,
        }
    }
}

/// A window that is its cell's block device, byte for byte (doc-4's `F_DISK`, board 14870): served
/// from the cell's image (contiguous unregistered `Entry::Zeros` for all-hole spans with 2 MiB
/// THP, `Entry::Lazy` for populated nodes mapped on demand). Guest dirty pages are tracked by the
/// guest driver and sent via `VIRTIO_EXTENT_COMMIT_DIRTY` (zero UFFD-WP faults on commits);
/// snapshot/quiesce commits scan all non-lazy spans via `PAGEMAP_SCAN`.
struct Disk {
    /// Monotonic per-VM disk identity so async commit queue entries and errors never cross between
    /// a detached disk and a newly attached disk on the same window region (board 15487).
    #[cfg(target_os = "linux")]
    id: u64,
    /// `BlockDevice` paired with its [`AsyncCell`] so `blocks` (`OpenCellDevice` ->
    /// `Arc<OpenCell>`) always drops before `cell`, releasing the final `OpenCell` asynchronously
    /// on `runtime` (board 15747).
    blocks: CellBlocks,
    /// The disk image's nodes mapped, by index, and the parts each placed.
    nodes: HashMap<u64, Placed>,
    /// Sorted, disjoint byte ranges within `0..size` that are currently mapped as `Entry::Lazy`
    /// (unmaterialized). Every `node_bytes`-aligned node is either 100% lazy (in `lazy_ranges`)
    /// or 100% mapped (initial `Entry::Zeros`, `map_node`, or `materialize_disk_node`).
    lazy_ranges: Vec<Range<u64>>,
    /// Current logical size of the disk in bytes (whole host pages, `<= region.described.size`).
    size: u64,
    /// When true, mutations (`commit`, `discard`, `resize`, and direct `F_COMMIT_VQ` flushes)
    /// are refused with `EROFS`.
    read_only: bool,
    /// Window byte offsets (page-aligned) of pages that hit a transient WP fault during reclaim
    /// or discard-collapse (empty in normal operation).
    dirty: BTreeSet<u64>,
    /// Last `lru_gen` at which each image node had committed writes, WP faults, or skipped
    /// uncommitted modifications, for LRU victim ordering during reclaim (O(nodes), never per-page).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    node_last_gen: HashMap<u64, u64>,
    /// High-water page budget before clean private nodes are reclaimed after a commit.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    private_budget_pages: u64,
    /// Last time actual private anonymous RSS was measured via `PAGEMAP_SCAN`.
    #[cfg(target_os = "linux")]
    last_rss_scan: Option<Instant>,
    /// True when the last reclaim pass made progress yet remained above `target`, shortening the
    /// cooldown to [`RSS_SCAN_BACKLOG_INTERVAL`] until RSS drops below `target` (board 15790).
    #[cfg(target_os = "linux")]
    reclaim_backlog: bool,
    /// Committed bytes accumulated since the last RSS scan so heavy write bursts trigger reclaim
    /// promptly without waiting for [`RSS_SCAN_INTERVAL`] (board 15790).
    #[cfg(target_os = "linux")]
    committed_bytes_since_rss_scan: u64,
    /// Monotonic count of slow-path commits (`commit_disk_at`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    commit_gen: u64,
    /// Monotonic LRU generation stored in `node_last_gen`, incremented on slow-path commits, WP
    /// faults, and reclaim batches that encounter uncommitted modified nodes so a modified prefix
    /// on a fast-path-only disk (`commit_gen == 0`) always ages past unvisited clean tail nodes
    /// (review 842 #4944).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    lru_gen: u64,
    /// Monotonic counter incremented by `CommitVqWorker` on every `Plan::Fast` enqueue so
    /// background reclaim selects fast-path-only disks and an unpaused empty scan never erases a
    /// concurrent fast-path commit (board 15816, review 461 #2933, review 842 #4939).
    #[cfg(target_os = "linux")]
    vq_fast_commit_gen: Arc<AtomicU64>,
    /// Highest `vq_fast_commit_gen` observed by a completed empty reclaim scan (`total_private_pages
    /// == 0`); `next_reclaim_disk` stays eligible whenever `vq_fast_commit_gen >
    /// empty_scan_vq_gen` (review 842 #4939).
    #[cfg(target_os = "linux")]
    empty_scan_vq_gen: u64,
    /// Bytes committed on the `CommitVqWorker` fast path since the last RSS scan, shared directly
    /// with `CommitVqWorker` so fast-path `fsync()` never diverts to `Plan::Slow` just to trigger
    /// reclaim (board 16619).
    #[cfg(target_os = "linux")]
    vq_fast_bytes_since_rss_scan: Arc<AtomicU64>,
    /// Active incremental background reclaim state (`Scanning` or `Draining`), if any (board
    /// 16619, review 842 #4937).
    #[cfg(target_os = "linux")]
    reclaim_state: Option<ReclaimState>,
    /// Sorted, disjoint byte ranges discarded via `discard_disk` since the last commit so lazy
    /// faults on unmaterialized nodes see zeros without flushing `blocks` (review 265 finding
    /// 1462).
    pending_discards: Vec<Range<u64>>,
    /// Whether a commit failed: each later commit is refused (`EIO`) rather than lose writes
    /// unsaid.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    failed: bool,
    /// Host-side sequential logical-node lookahead state (board 15559).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    lookahead: DiskLookahead,
    /// Tracks active background lookahead tasks and their handles so `detach_disk` can abort and
    /// fence until every upgraded `Arc<BlockDevice>` / `Arc<OpenCell>` has dropped (review 380
    /// finding 2299).
    #[cfg(target_os = "linux")]
    lookahead_tracker: Arc<LookaheadTracker>,
    /// Set to `true` on `detach_disk`, `discard_disk`, `resize_disk`, or `Disk::drop` so any
    /// in-flight background lookahead task stops immediately without extending cell lifetimes.
    #[cfg(target_os = "linux")]
    lookahead_cancel: Arc<AtomicBool>,
    /// Commit breakdown, logged once as the disk goes.
    stats: DiskStats,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LookaheadTracker {
    state: Mutex<LookaheadTrackerState>,
    idle: Condvar,
    /// Detach-only cancellation token for off-path deferred dying-extent reclamation (set ONLY in
    /// `abort_and_wait`, NEVER in `cancel_and_reset_lookahead`/`abort_all`, so `discard_disk` /
    /// `resize_disk` canceling lookahead cannot cancel or strand reclamation; review 396 #2414).
    reclaim_cancel: Arc<AtomicBool>,
    #[cfg(test)]
    notify_base: AtomicU64,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LookaheadTrackerState {
    /// Active lookahead async tasks that may hold upgraded `Arc<BlockDevice>` / `Arc<OpenCell>`:
    /// `abort_and_wait` fences until `tasks == 0 && !reclaim_active` before `detach_disk` replies
    /// (review 380 #2299, review 395 #2403/#2405).
    tasks: usize,
    /// Single-flight reservation for off-path deferred dying-extent reclamation on this disk so
    /// concurrent demand faults / lookahead exits coalesce onto at most one blocking reclaimer
    /// without consuming lookahead `tasks` or `credits` (review 395 findings 2403, 2404, 2405).
    reclaim_active: bool,
    /// Set when another caller notices deferred dying work while a reclaim worker is already
    /// active, so the exiting worker runs one bounded follow-up pass without losing a wakeup.
    reclaim_pending: bool,
    /// Set during `abort_and_wait` so exiting workers never spawn new reclaimers while
    /// `detach_disk` is draining.
    draining: bool,
    /// Active concurrency credits spanning both the lookahead task AND every dispatched pager
    /// `read_part` fill (which holds no `BlockDevice` / `OpenCell`), so aborting/resetting cannot
    /// release the concurrency slot until in-flight pager fills actually complete (review 387
    /// finding 2336).
    credits: usize,
    handles: Vec<tokio::task::JoinHandle<()>>,
    /// Handle of the single-flight reclaim worker, kept separate from lookahead `handles` so
    /// `abort_all()` (`discard_disk` / `resize_disk`) only aborts lookahead tasks (review 396
    /// finding 2414).
    reclaim_handle: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl LookaheadTracker {
    #[cfg(test)]
    fn set_notify_base(&self, base: u64) {
        self.notify_base.store(base, Ordering::Release);
    }

    fn try_enter(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        if state.draining
            || state.tasks >= MAX_LOOKAHEAD_INFLIGHT
            || state.credits >= MAX_LOOKAHEAD_INFLIGHT
        {
            return false;
        }
        state.tasks += 1;
        state.credits += 1;
        true
    }

    /// Registers a non-blocking auxiliary disk task (e.g. `attach_disk` resident radix-tree
    /// metadata pre-warming, board 15654) that must be aborted and joined before `detach_disk`
    /// returns without consuming a `MAX_LOOKAHEAD_INFLIGHT` pager credit.
    fn enter_aux_task(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        if state.draining {
            return false;
        }
        state.tasks += 1;
        true
    }

    fn register_handle(&self, handle: tokio::task::JoinHandle<()>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        state.handles.push(handle);
    }

    fn leave_task(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.tasks = state.tasks.saturating_sub(1);
        if state.tasks == 0 && !state.reclaim_active {
            self.idle.notify_all();
        }
    }

    fn leave_credit(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.credits = state.credits.saturating_sub(1);
    }

    /// Schedules at most one background blocking worker per disk to reclaim deferred dying extents
    /// off the demand-fault critical path (`reclaim_active` single-flight + `reclaim_pending`
    /// coalescing; review 393 #2377, review 395 #2403/#2404/#2405, review 396 #2413/#2414/#2415).
    /// The spawned worker owns its `Arc<BlockDevice>` inside `ReclaimTaskGuard` and explicitly
    /// drops it BEFORE clearing `reclaim_active` and notifying `idle`.
    fn schedule_reclaim_if_needed(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        blocks: &Arc<BlockDevice>,
    ) {
        if self.reclaim_cancel.load(Ordering::Acquire) || !blocks.has_deferred_dying() {
            return;
        }
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.draining {
                return;
            }
            if state.reclaim_active {
                state.reclaim_pending = true;
                return;
            }
            state.reclaim_active = true;
            state.reclaim_pending = false;
        }
        self.spawn_reclaim_worker(runtime, Arc::clone(blocks));
    }

    fn spawn_reclaim_worker(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        blocks: Arc<BlockDevice>,
    ) {
        struct ReclaimTaskGuard {
            tracker: Arc<LookaheadTracker>,
            runtime: tokio::runtime::Handle,
            blocks: Option<Arc<BlockDevice>>,
            weak_blocks: std::sync::Weak<BlockDevice>,
        }
        impl Drop for ReclaimTaskGuard {
            fn drop(&mut self) {
                // Drop `Arc<BlockDevice>` (and its `OpenCell` ref) FIRST before ever clearing
                // `reclaim_active` and notifying `idle` (review 395 finding 2405).
                drop(self.blocks.take());
                loop {
                    let should_retry = {
                        let mut state =
                            self.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                        if state.reclaim_pending
                            && !state.draining
                            && !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                        {
                            // Keep `reclaim_active = true` across the handoff so `abort_and_wait`
                            // never observes idle while the follow-up worker is being spawned.
                            state.reclaim_pending = false;
                            true
                        } else {
                            state.reclaim_active = false;
                            state.reclaim_pending = false;
                            if state.tasks == 0 {
                                self.tracker.idle.notify_all();
                            }
                            false
                        }
                    };
                    if !should_retry {
                        return;
                    }
                    let next = self.weak_blocks.upgrade().filter(|b| {
                        !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                            && b.has_deferred_dying()
                    });
                    if let Some(next_blocks) = next {
                        self.tracker.spawn_reclaim_worker(&self.runtime, next_blocks);
                        return;
                    }
                    // Loop back under the tracker mutex instead of clearing `reclaim_pending`
                    // unconditionally, so any last-snapshot notification arriving during
                    // `has_deferred_dying()` is observed rather than erased (review 396 #2415).
                }
            }
        }
        let weak_blocks = Arc::downgrade(&blocks);
        let guard = ReclaimTaskGuard {
            tracker: Arc::clone(self),
            runtime: runtime.clone(),
            blocks: Some(blocks),
            weak_blocks,
        };
        // cladefs: outside the simulation: memory_backend is not built under madsim (doc-24).
        let handle = runtime.spawn_blocking(move || {
            // Closure captures ONLY `guard` (no separate `Arc<BlockDevice>`), guaranteeing
            // `ReclaimTaskGuard::drop` always drops `blocks` before signalling idle.
            let guard = guard;
            loop {
                {
                    let mut state =
                        guard.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.reclaim_pending = false;
                }
                let Some(blocks) = guard.blocks.as_ref() else {
                    break;
                };
                blocks.reclaim_deferred_dying(&guard.tracker.reclaim_cancel);
                if guard.tracker.reclaim_cancel.load(Ordering::Acquire) {
                    break;
                }
                // Re-run ONLY when a caller explicitly signalled `reclaim_pending` (never on
                // `blocks.has_deferred_dying()`, so a persistently failing `free()` batch exits
                // cleanly instead of spinning; review 396 finding 2413).
                let more = {
                    let state = guard.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    !state.draining && state.reclaim_pending
                };
                if !more {
                    break;
                }
            }
            drop(guard);
        });
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.reclaim_handle = Some(handle);
    }

    fn abort_all(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for handle in state.handles.drain(..) {
            handle.abort();
        }
    }

    fn abort_and_wait(&self) -> bool {
        self.reclaim_cancel.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.draining = true;
        for handle in state.handles.drain(..) {
            handle.abort();
        }
        if let Some(handle) = state.reclaim_handle.take() {
            handle.abort();
        }
        #[cfg(test)]
        if state.tasks > 0 || state.reclaim_active {
            test_hooks::notify_detach_waiting_for_lookahead(
                self.notify_base.load(Ordering::Acquire),
            );
        }
        while state.tasks > 0 || state.reclaim_active {
            state = self.idle.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        // Sample task/reclaim activity under the EXACT same `MutexGuard` before unlocking so a
        // test removing only the `while` loop above is guaranteed to observe `true` regardless of
        // worker scheduling (review 398 finding 2432).
        let active_after_wait = state.tasks > 0 || state.reclaim_active;
        state.draining = false;
        active_after_wait
    }
}

impl Disk {
    #[cfg(target_os = "linux")]
    fn cancel_and_reset_lookahead(&mut self) {
        self.lookahead.reset();
        self.lookahead_cancel.store(true, Ordering::Release);
        self.lookahead_tracker.abort_all();
        self.lookahead_cancel = Arc::new(AtomicBool::new(false));
    }

    /// Cancels all lookahead tasks, aborts their futures, and blocks until every task guard has
    /// dropped (guaranteeing no upgraded `Arc<BlockDevice>` or `Arc<OpenCell>` survives past
    /// `detach_disk`; review 380 finding 2299). Returns whether any task/reclaim remained active
    /// under the tracker mutex on exit (always `false`).
    #[cfg(target_os = "linux")]
    fn stop_and_wait_lookahead(&mut self) -> bool {
        self.lookahead.reset();
        self.lookahead_cancel.store(true, Ordering::Release);
        self.lookahead_tracker.abort_and_wait()
    }
    fn is_lazy(&self, offset: u64) -> bool {
        let idx = self.lazy_ranges.partition_point(|r| r.end <= offset);
        self.lazy_ranges.get(idx).is_some_and(|r| r.contains(&offset))
    }

    /// Returns `true` iff every byte in non-empty `range` is currently covered by `lazy_ranges`
    /// (unmaterialized `Entry::Lazy`, never an initial unregistered `Entry::Zeros` span or already
    /// mapped node; board 15654).
    #[cfg(target_os = "linux")]
    fn is_range_lazy(&self, range: Range<u64>) -> bool {
        if range.is_empty() {
            return false;
        }
        let mut cur = range.start;
        let idx = self.lazy_ranges.partition_point(|r| r.end <= cur);
        for r in &self.lazy_ranges[idx..] {
            if r.start > cur {
                return false;
            }
            cur = r.end;
            if cur >= range.end {
                return true;
            }
        }
        false
    }

    fn add_lazy(&mut self, range: Range<u64>) {
        add_range(&mut self.lazy_ranges, range);
    }

    fn remove_lazy(&mut self, range: Range<u64>) {
        sub_range(&mut self.lazy_ranges, range);
    }

    #[cfg(target_os = "linux")]
    fn next_lru_gen(&mut self) -> u64 {
        self.lru_gen = self.lru_gen.saturating_add(1);
        self.lru_gen
    }

    #[cfg(target_os = "linux")]
    fn note_touched_node(&mut self, node: u64, generation: u64) {
        let entry = self.node_last_gen.entry(node).or_insert(0);
        *entry = (*entry).max(generation);
    }

    #[cfg(target_os = "linux")]
    fn note_touched_runs(&mut self, runs: &[Range<u64>], nb: u64, generation: u64) {
        for run in runs {
            if run.is_empty() {
                continue;
            }
            for node in run.start / nb..run.end.div_ceil(nb) {
                self.note_touched_node(node, generation);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn rss_scan_due(&self) -> bool {
        let bytes = self
            .committed_bytes_since_rss_scan
            .saturating_add(self.vq_fast_bytes_since_rss_scan.load(Ordering::Acquire));
        if bytes >= RSS_RECLAIM_FAST_BYTES {
            return true;
        }
        let interval =
            if self.reclaim_backlog { RSS_SCAN_BACKLOG_INTERVAL } else { rss_scan_interval() };
        self.last_rss_scan.is_none_or(|t| t.elapsed() >= interval)
    }
}

#[derive(Default)]
struct DiskStats {
    commits: u64,
    pages: u64,
    wp_faults: u64,
    wp_ns: u64,
    read_ns: u64,
    write_ns: u64,
    flush_ns: u64,
    reclaimed_nodes: u64,
    reclaimed_pages: u64,
    reclaim_ns: u64,
    hot_maps: u64,
    hot_nodes: u64,
    hot_entries: u64,
    send_map_ns: u64,
    install_ns: u64,
}

impl DiskStats {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    fn add(&mut self, other: &Self) {
        self.commits += other.commits;
        self.pages += other.pages;
        self.wp_faults += other.wp_faults;
        self.wp_ns += other.wp_ns;
        self.read_ns += other.read_ns;
        self.write_ns += other.write_ns;
        self.flush_ns += other.flush_ns;
        self.reclaimed_nodes += other.reclaimed_nodes;
        self.reclaimed_pages += other.reclaimed_pages;
        self.reclaim_ns += other.reclaim_ns;
        self.hot_maps += other.hot_maps;
        self.hot_nodes += other.hot_nodes;
        self.hot_entries += other.hot_entries;
        self.send_map_ns += other.send_map_ns;
        self.install_ns += other.install_ns;
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        let _ = self.stop_and_wait_lookahead();
        let s = &self.stats;
        if s.hot_maps > 0 {
            log::info!(
                "cladefsd: disk hot maps={}, nodes={}, entries={}, send_map={:.1}ms, install={:.1}ms",
                s.hot_maps,
                s.hot_nodes,
                s.hot_entries,
                s.send_map_ns as f64 / 1e6,
                s.install_ns as f64 / 1e6,
            );
        }
        if s.commits > 0 {
            let f = self.blocks.flush_stats();
            log::info!(
                "cladefsd: disk {} commits, {} pages ({} wp faults, reclaimed {} nodes / {} pages in {:.1}ms): \
                 wp {:.1}ms, read {:.1}ms, write {:.1}ms, flush {:.1}ms \
                 (flushes={}, journal={}, sparse_chunks={}, plan_sparse={:.1}ms, plan_rest={:.1}ms, write_commit={:.1}ms, free={:.1}ms, apply={:.1}ms)",
                s.commits,
                s.pages,
                s.wp_faults,
                s.reclaimed_nodes,
                s.reclaimed_pages,
                s.reclaim_ns as f64 / 1e6,
                s.wp_ns as f64 / 1e6,
                s.read_ns as f64 / 1e6,
                s.write_ns as f64 / 1e6,
                s.flush_ns as f64 / 1e6,
                f.flushes,
                f.journal_flushes,
                f.sparse_chunks,
                f.plan_sparse_ns as f64 / 1e6,
                f.plan_rest_ns as f64 / 1e6,
                f.write_commit_ns as f64 / 1e6,
                f.free_ns as f64 / 1e6,
                f.apply_ns as f64 / 1e6,
            );
        }
    }
}

impl Region {
    fn new(described: GuestRegion) -> Self {
        let image_at = described.offset;
        let kind = if described.pmem_id.is_some() {
            RegionKind::Unattached
        } else {
            RegionKind::GuestRam { nodes: HashMap::new() }
        };
        Self { described, image_at, pieces: BTreeMap::new(), layout: Layout::default(), kind }
    }

    fn is_window(&self) -> bool {
        self.described.pmem_id.is_some()
    }

    /// Whether its pages are an image's, served a node at a time: guest memory's, or a disk's.
    fn of_an_image(&self) -> bool {
        matches!(self.kind, RegionKind::GuestRam { .. } | RegionKind::Disk(_))
    }

    fn disk(&self) -> Option<&Disk> {
        match &self.kind {
            RegionKind::Disk(disk) => Some(disk),
            RegionKind::GuestRam { .. } | RegionKind::Unattached => None,
        }
    }

    fn disk_mut(&mut self) -> Option<&mut Disk> {
        match &mut self.kind {
            RegionKind::Disk(disk) => Some(disk),
            RegionKind::GuestRam { .. } | RegionKind::Unattached => None,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn nodes(&self) -> Option<&HashMap<u64, Placed>> {
        match &self.kind {
            RegionKind::GuestRam { nodes } => Some(nodes),
            RegionKind::Disk(disk) => Some(&disk.nodes),
            RegionKind::Unattached => None,
        }
    }

    fn nodes_mut(&mut self) -> Option<&mut HashMap<u64, Placed>> {
        match &mut self.kind {
            RegionKind::GuestRam { nodes } => Some(nodes),
            RegionKind::Disk(disk) => Some(&mut disk.nodes),
            RegionKind::Unattached => None,
        }
    }
}

/// A persist's deadline: on Linux, kills the VM process atomically through its pidfd if not
/// dropped in time; on macOS, where `kill(2)` cannot guard against PID reuse, shuts down the
/// backend socket so the persist unblocks and the VMM exits on backend loss (review 242 finding
/// 1262).
struct Deadline(#[allow(dead_code, reason = "dropped, it lets the watch go")] mpsc::Sender<()>);

impl Deadline {
    fn arm(
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] peer: &Peer,
        writer: &Arc<Mutex<UnixStream>>,
        deadline: Duration,
    ) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        let peer = peer.try_clone()?;
        let socket = writer.lock().unwrap().try_clone()?;
        let (armed, watch) = mpsc::channel::<()>();
        // cladefs: outside the simulation: a VM's memory, served on threads of its own (doc-24).
        std::thread::Builder::new().name("cladefsd persist deadline".into()).spawn(move || {
            if watch.recv_timeout(deadline) == Err(RecvTimeoutError::Timeout) {
                log::error!("cladefsd: a VM's persist passed its deadline, {deadline:?}: ended");
                #[cfg(target_os = "linux")]
                if let Err(err) = peer.kill() {
                    log::error!("cladefsd: killing a VM process past its persist: {err}");
                }
                let _ = socket.shutdown(Shutdown::Both);
            }
        })?;
        Ok(Self(armed))
    }
}

/// What the reader rings as it passes an event on, or goes: a pipe, which the fault thread waits
/// on with its faults, so that a persist starts at once; a pipe, not an eventfd, as macOS has
/// none.
pub(super) struct Bell {
    read: OwnedFd,
    write: OwnedFd,
}

impl Bell {
    pub(super) fn new() -> std::io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: Makes a pipe into `fds`, whose two descriptors this process owns at once.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: The descriptors just made.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [&read, &write] {
            // SAFETY: Sets flags of a descriptor it owns.
            let set = unsafe {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) < 0
            };
            if set {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Self { read, write })
    }

    pub(super) fn ring(&self) {
        // SAFETY: Writes a byte to the pipe it owns. Full, it is rung already.
        unsafe { libc::write(self.write.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
    }

    /// What waits for it to ring.
    #[cfg(target_os = "linux")]
    fn fd(&self) -> BorrowedFd<'_> {
        self.read.as_fd()
    }

    /// Waits for it to ring, at most `timeout_ms`, and silences it.
    fn wait(&self, timeout_ms: i32) -> std::io::Result<()> {
        let mut poll = libc::pollfd { fd: self.read.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: Polls the descriptor it owns.
        if unsafe { libc::poll(&mut poll, 1, timeout_ms) } < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        self.answer();
        Ok(())
    }

    /// Silences it.
    fn answer(&self) {
        let mut rung = [0u8; 64];
        // SAFETY: Reads what was rung into `rung`, which outlives each call; empty, nothing.
        while unsafe { libc::read(self.read.as_raw_fd(), rung.as_mut_ptr().cast(), rung.len()) } > 0
        {
        }
    }
}

/// How the VM process's memory is filled (`protocol`'s module docs, board 15017).
enum Filling {
    /// Through its userfaultfd, Firecracker's on Linux: listed lazy, its faults served here, its
    /// private pages read here at a persist.
    #[cfg(target_os = "linux")]
    Faults(Uffd),
    /// A VM process with no userfaultfd (libmachine-firecracker's, on macOS): every region listed
    /// resolved before it may start, so that nothing faults; its private pages read by it, and
    /// sent with its persist.
    Eager,
}

/// A persist asked: optional request correlation ID (review 555 #3580) plus the private pages a VM
/// process with no userfaultfd sent with it.
struct PersistAsked {
    id: Option<u64>,
    private: Option<(PrivatePages, File)>,
}

/// Outcome of a failed persist step: `Recoverable` rolls back `self.blocks` and reports an error
/// JSON while keeping the VM running; `Fatal` tears down the backend so the VM cannot resume with
/// corrupted memory (board 15170).
enum PersistError {
    Recoverable(String),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Fatal(String),
}

/// What the reader passes on of the VM process's frames.
enum Event {
    /// Firecracker's answer to a map, by its ID.
    Answer(u64, Result<(), String>),
    /// Persist guest memory: device state is saved, the vCPUs paused.
    Persist(PersistAsked),
    /// Direct `F_DISK` commit virtqueue control request (`F_COMMIT_VQ`).
    CommitQueue(CommitQueueControl),
}

/// Control request from the VMM for a direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "commit vq needs Linux"))]
enum CommitQueueControl {
    Attach {
        id: u64,
        device: String,
        size: u16,
        desc_table: u64,
        avail_ring: u64,
        used_ring: u64,
        next_avail: u16,
        next_used: u16,
        kick_fd: File,
        call_fd: File,
    },
    Sync {
        id: u64,
        device: String,
    },
    Detach {
        id: u64,
        device: String,
    },
}

/// One validated, non-pmem guest RAM span for lock-free GPA->HVA translation on `CommitVqWorker`.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct RamSpan {
    gpa: u64,
    hva: u64,
    len: u64,
}

/// Snapshot of an attached disk's fast-path commit state shared between `Vm` and `CommitVqWorker`.
/// Held only for brief in-memory checks (never across remote peer memory accesses).
#[cfg(target_os = "linux")]
struct VqDiskState {
    disk_id: u64,
    blocks: CellBlocks,
    region_base: u64,
    disk_size: u64,
    lazy_ranges: Vec<Range<u64>>,
    /// True iff fast-path async enqueue is eligible (`!failed && pending_discards.is_empty() &&
    /// dirty.is_empty() && private_budget_pages > 0`).
    fast_allowed: bool,
    /// Shared monotonic generation incremented by `CommitVqWorker` on `Plan::Fast` enqueues so
    /// background reclaim detects fast-path-only disks without losing concurrent commits to an
    /// empty scan (review 461 #2933, review 842 #4939).
    vq_fast_commit_gen: Arc<AtomicU64>,
    /// Shared byte counter incremented by `CommitVqWorker` on `Plan::Fast` enqueues so `Vm::run`
    /// detects heavy write bursts without forcing `CommitVqWorker` onto `Plan::Slow` (board 16619).
    vq_fast_bytes_since_rss_scan: Arc<AtomicU64>,
    flush: Arc<FlushShared>,
}

/// Per-queue fast-path coordination state shared between `Vm` and `CommitVqWorker`.
#[cfg(target_os = "linux")]
struct VqDiskFastPath {
    /// Incremented on every disk state mutation, pause, resume, range protection update, or revoke.
    epoch: u64,
    /// True while `Vm` is executing a whole-disk barrier op (resize, discard, vsock commit,
    /// persist).
    paused: bool,
    /// Sorted, disjoint byte ranges currently frozen by an active background reclaim verification
    /// (or parked range-scoped window commits) on this disk (board 16673, review 864 #5069).
    /// Fast-path `F_COMMIT_VQ` commits whose dirty runs do not overlap `reclaim_protected` (and
    /// when `!barrier_parked`) continue immediately without waiting for verification.
    reclaim_protected: Vec<Range<u64>>,
    /// True while a device-wide window barrier (`DetachDisk`, `Discard`, `ResizeDisk`, `Disk`,
    /// full snapshot `Commit`, or `sync: true` `Commit`) is parked in `Vm::deferred_reclaim_ops`
    /// for this region, forcing `CommitVqWorker` onto `Plan::Slow` so fast-path commits cannot
    /// overtake an already-admitted device barrier (review 864 #5069).
    barrier_parked: bool,
    /// True once `DetachDisk` detached this queue's disk: permanently invalidates the queue until
    /// a fresh `AttachCommitQueue`.
    revoked: bool,
    /// Monotonic `Disk::id` bound at attach or first commit; prevents a replacement disk from
    /// receiving work from a prior disk's queue.
    bound_disk_id: Option<u64>,
    active: Option<VqDiskState>,
}

/// Slow-path commit forwarded from `CommitVqWorker` to `Vm` (when paused, queue full, pending
/// discards, large commit, budget 0, or epoch changed mid-copy).
#[cfg(target_os = "linux")]
struct VqSlowCommit {
    region_index: usize,
    expected_disk_id: Option<u64>,
    runs: Vec<Range<u64>>,
    answer: mpsc::SyncSender<Result<(), Errno>>,
    /// Per-worker wakeup pipe rung after sending on `answer` so `CommitVqWorker` can await slow
    /// completions non-blockingly while continuing to service `VqWorkerCtrl::Barrier` (review 858
    /// #5012).
    reply_bell: Arc<Bell>,
}

#[cfg(target_os = "linux")]
impl VqSlowCommit {
    fn reply(self, outcome: Result<(), Errno>) {
        let _ = self.answer.send(outcome);
        self.reply_bell.ring();
    }
}

/// Error returned by [`VqWorkerCtrl::Detach`], distinguishing a peer VMM that has already exited
/// from a genuine ring/protocol failure on a live VM (board 15816).
#[cfg(target_os = "linux")]
enum VqDetachError {
    PeerExited,
    Broken(String),
}

/// Outcome of [`Vm::revoke_commit_queue`] (board 15816).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RevokeOutcome {
    /// No queue was attached, or the queue detached cleanly and its indices were preserved.
    Clean,
    /// The VMM process has already exited; the worker was stopped cleanly without failing teardown.
    PeerExited,
    /// Revocation failed while the VMM was still alive; `vq_broken` is set.
    Failed,
}

/// Control messages sent from `Vm` to a per-queue `CommitVqWorker` thread.
#[cfg(target_os = "linux")]
enum VqWorkerCtrl {
    /// Wait for any in-flight fast-path copy/enqueue to complete (does not drain new avail
    /// entries). When `wait_durable` is `true`, also waits for all pending Fast WAL durability
    /// completions; `false` is used by background reclaim so a slow Fast WAL flush on a disjoint
    /// range cannot stall or time out the VM backend (review 852 #4992).
    Barrier { wait_durable: bool, reply: mpsc::SyncSender<Result<(), String>> },
    /// Drain all currently available ring entries and report
    /// `(next_avail, next_used, dirty_pages, dirty_all)` without exiting.
    Sync { reply: mpsc::SyncSender<Result<(u16, u16, Vec<u64>, bool), String>> },
    /// Drain all currently available ring entries, report
    /// `(next_avail, next_used, dirty_pages, dirty_all)`, and exit the worker thread.
    Detach { reply: mpsc::SyncSender<Result<(u16, u16, Vec<u64>, bool), VqDetachError>> },
    /// Exit immediately without draining (used on `DetachDisk` revoke and `Vm::drop`).
    Stop,
}

/// Handle owned by `Vm` for an attached direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
/// The queue runs on its own dedicated `CommitVqWorker` thread so `Vm` never performs remote
/// peer memory accesses on the UFFD fault-serving thread.
#[cfg(target_os = "linux")]
struct CommitQueueHandle {
    region_index: usize,
    device: String,
    ctrl_tx: mpsc::Sender<VqWorkerCtrl>,
    ctrl_bell: Arc<Bell>,
    reply_bell: Arc<Bell>,
    fast_path: Arc<Mutex<VqDiskFastPath>>,
    stop_flag: Arc<AtomicBool>,
    /// Held by `write_vq_completion` across guest memory writes; once locked and set to `true`
    /// during stop/revocation, no old worker can still be writing into or start writing into guest
    /// memory.
    publish_gate: Arc<Mutex<bool>>,
    stopped: bool,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl CommitQueueHandle {
    /// Signals the worker to exit without ever touching a peer-shared fd or blocking on its join
    /// (uses only our daemon-private `ctrl_bell`, immune to a peer clearing `O_NONBLOCK`).
    fn signal_stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut gate) = self.publish_gate.try_lock() {
            *gate = true;
        }
        {
            let mut fp = self.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.revoked = true;
            fp.active = None;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
        let _ = self.ctrl_tx.send(VqWorkerCtrl::Stop);
        self.ctrl_bell.ring();
    }

    fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }
}

#[cfg(target_os = "linux")]
impl Drop for CommitQueueHandle {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.thread.take() {
            let deadline = Instant::now() + Duration::from_millis(200);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                log::error!(
                    "cladefsd: detaching unresponsive commit-vq worker for {:?} on drop",
                    self.device
                );
            }
        }
    }
}

/// Independent limits on what a connecting VM process may declare in its handshake (review 242
/// finding 1260): bounds layout size and region count regardless of what the peer sends.
const MAX_HANDSHAKE_REGIONS: usize = 64;
const MAX_HANDSHAKE_RAM_BYTES: u64 = 1 << 40;

/// Per-daemon registry of active `ServeMemory` handlers keyed by canonical cell directory path,
/// enabling `PromoteEphemeralCell` to swap an open ephemeral `Kind::Memory` cell to bucket-backed
/// without disconnecting Firecracker.
pub(crate) struct LiveBackends {
    next_id: AtomicU64,
    entries: Mutex<HashMap<PathBuf, LiveBackendHandle>>,
}

impl LiveBackends {
    pub(crate) fn new() -> Self {
        Self { next_id: AtomicU64::new(1), entries: Mutex::new(HashMap::new()) }
    }

    pub(crate) fn get(&self, path: &std::path::Path) -> Option<LiveBackendHandle> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).get(path).cloned()
    }

    fn register(
        &self,
        daemon: &Arc<crate::Daemon>,
        path: PathBuf,
        tx: mpsc::Sender<SwapRequest>,
        bell: Arc<Bell>,
        arena: Arc<cladefs_core::pages::Arena>,
    ) -> LiveGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = LiveBackendHandle { id, tx, bell, arena };
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).insert(path.clone(), handle);
        LiveGuard { daemon: Arc::clone(daemon), path, id }
    }

    fn unregister(&self, path: &std::path::Path, id: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.get(path).is_some_and(|entry| entry.id == id) {
            entries.remove(path);
        }
    }
}

struct LiveGuard {
    daemon: Arc<crate::Daemon>,
    path: PathBuf,
    id: u64,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.daemon.memory_backends.unregister(&self.path, self.id);
    }
}

#[derive(Clone)]
pub(crate) struct LiveBackendHandle {
    id: u64,
    tx: mpsc::Sender<SwapRequest>,
    bell: Arc<Bell>,
    arena: Arc<cladefs_core::pages::Arena>,
}

/// Shared two-phase ownership slot between `LiveBackendHandle::pause_for_swap_within` and
/// `Vm::handle_swap` (review 550 #3556). Strictly linearizes timeout/cancellation against handoff
/// so `handle_swap` never parks without a coordinator that will either resume or abort it.
enum SwapSlotState {
    /// Coordinator is waiting for `handle_swap` to hand over its `EmbeddedCell`.
    Pending(Option<tokio::sync::oneshot::Sender<Arc<EmbeddedCell>>>),
    /// Coordinator timed out or was cancelled BEFORE `handle_swap` committed to parking;
    /// `handle_swap` keeps/restores its live handle and never waits on `reopen`.
    Cancelled,
    /// `handle_swap` sent its `EmbeddedCell` on the oneshot and is now parked on `reopen`.
    /// Coordinator MUST send a `ReopenCell` (returning the original `embedded` if abandoning).
    HandedOver,
}

struct SwapRequest {
    slot: Arc<Mutex<SwapSlotState>>,
    reopen: tokio::sync::oneshot::Receiver<ReopenCell>,
}

/// Ensures that even if `pause_for_swap_within` is cancelled, timed out, or dropped mid-await,
/// `slot` is atomically marked `Cancelled` (if still pending) or any concurrently handed-over
/// `EmbeddedCell` is returned immediately on `reopen` so the live VM never disconnects (review 550
/// #3556).
struct SwapWaitGuard {
    slot: Arc<Mutex<SwapSlotState>>,
    released_rx: Option<tokio::sync::oneshot::Receiver<Arc<EmbeddedCell>>>,
    reopen_tx: Option<tokio::sync::oneshot::Sender<ReopenCell>>,
    completed: bool,
}

impl SwapWaitGuard {
    fn abandon(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        let handed_over = {
            let mut state = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            match &mut *state {
                SwapSlotState::Pending(tx) => {
                    tx.take();
                    *state = SwapSlotState::Cancelled;
                    false
                }
                SwapSlotState::Cancelled => false,
                SwapSlotState::HandedOver => true,
            }
        };
        if handed_over
            && let Some(mut rx) = self.released_rx.take()
            && let Ok(embedded) = rx.try_recv()
            && let Some(reopen) = self.reopen_tx.take()
        {
            let (ack_tx, _ack_rx) = tokio::sync::oneshot::channel();
            let _ = reopen.send(ReopenCell { embedded: Ok(embedded), ack: ack_tx });
        }
    }
}

impl Drop for SwapWaitGuard {
    fn drop(&mut self) {
        self.abandon();
    }
}

struct ReopenCell {
    embedded: Result<Arc<EmbeddedCell>, String>,
    ack: tokio::sync::oneshot::Sender<Result<(), String>>,
}

/// Maximum time `PromoteEphemeralCell` waits for a live `ServeMemory` handler to park for a
/// cutover swap before failing with `EBUSY` (review 541 #3503).
const SWAP_PAUSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Active pause held by `PromoteEphemeralCell` while a live `ServeMemory` handler has handed over
/// its `EmbeddedCell` (and its continuous `CellTable` `Hold`) and waits for the reopened cell.
pub(crate) struct PausedBackend {
    arena: Arc<cladefs_core::pages::Arena>,
    embedded: Option<Arc<EmbeddedCell>>,
    reopen: Option<tokio::sync::oneshot::Sender<ReopenCell>>,
}

impl LiveBackendHandle {
    /// Asks the live `ServeMemory` handler to hand over its `EmbeddedCell` and park until
    /// [`PausedBackend::resume`] or [`PausedBackend::abort`] is called, bounded by
    /// [`SWAP_PAUSE_TIMEOUT`] and caller cancellation (review 541 #3502, #3503, review 550 #3556).
    ///
    /// Returns `Ok(None)` if the handler exited before accepting the swap, `Err(Errno::EBUSY)` if
    /// the handler did not acknowledge before the deadline, or `Err(Errno::ECONNABORTED)` if the
    /// caller cancelled.
    pub(crate) async fn pause_for_swap(&self) -> Result<Option<PausedBackend>, Errno> {
        self.pause_for_swap_within(SWAP_PAUSE_TIMEOUT).await
    }

    pub(crate) async fn pause_for_swap_within(
        &self,
        wait: Duration,
    ) -> Result<Option<PausedBackend>, Errno> {
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        let (reopen_tx, reopen_rx) = tokio::sync::oneshot::channel();
        let slot = Arc::new(Mutex::new(SwapSlotState::Pending(Some(released_tx))));
        if self.tx.send(SwapRequest { slot: Arc::clone(&slot), reopen: reopen_rx }).is_err() {
            return Ok(None);
        }
        let mut guard = SwapWaitGuard {
            slot,
            released_rx: Some(released_rx),
            reopen_tx: Some(reopen_tx),
            completed: false,
        };
        self.bell.ring();
        let rx = guard.released_rx.as_mut().expect("just set");
        let waited = cladefs_core::caller::until_gone(tokio::time::timeout(wait, rx)).await;
        match waited {
            None => {
                guard.abandon();
                Err(Errno::ECONNABORTED)
            }
            Some(Err(_elapsed)) => {
                guard.abandon();
                Err(Errno::EBUSY)
            }
            Some(Ok(Err(_closed))) => {
                guard.completed = true;
                Ok(None)
            }
            Some(Ok(Ok(embedded))) => {
                guard.completed = true;
                Ok(Some(PausedBackend {
                    arena: Arc::clone(&self.arena),
                    embedded: Some(embedded),
                    reopen: guard.reopen_tx.take(),
                }))
            }
        }
    }
}

impl PausedBackend {
    pub(crate) fn arena(&self) -> &Arc<cladefs_core::pages::Arena> {
        &self.arena
    }

    /// Takes the handed-over [`EmbeddedCell`] so the caller can release it while retaining its
    /// `CellTable` `Hold` continuously across cutover (review 541 #3502).
    pub(crate) fn take_embedded(&mut self) -> Option<Arc<EmbeddedCell>> {
        self.embedded.take()
    }

    /// Hands `embedded` back to the parked `ServeMemory` handler and waits until it has reopened
    /// `BlockDevice` and rebound all cached memory extents.
    pub(crate) async fn resume(mut self, embedded: Arc<EmbeddedCell>) -> Result<(), String> {
        let Some(reopen) = self.reopen.take() else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if reopen.send(ReopenCell { embedded: Ok(embedded), ack: ack_tx }).is_err() {
            return Ok(());
        }
        match ack_rx.await {
            Ok(res) => res,
            // Handler exited concurrently while finishing the swap.
            Err(_) => Ok(()),
        }
    }

    /// Wakes the parked `ServeMemory` handler with a fatal error when the cell cannot be reopened
    /// (for example after an uncertain bucket head swap with `PROMOTING_MARKER` still on disk).
    pub(crate) fn abort(mut self, reason: String) {
        if let Some(reopen) = self.reopen.take() {
            let (ack_tx, _ack_rx) = tokio::sync::oneshot::channel();
            let _ = reopen.send(ReopenCell { embedded: Err(reason), ack: ack_tx });
        }
    }
}

/// The live memory cell handles owned by [`Vm`]. Field declaration order is load-bearing:
/// `blocks` (which holds `OpenCellDevice` -> `Arc<OpenCell>` + `Arc<EmbeddedCell>`) drops first,
/// then `cell`, then `embedded` (which triggers `EmbeddedCell::drop` and releases `daemon.table`).
struct MemoryHandle {
    blocks: Arc<BlockDevice>,
    cell: Arc<OpenCell>,
    embedded: Arc<EmbeddedCell>,
}

/// Kind of asynchronous cold UFFD work running off the `Vm::run` thread (board 15558, review 380).
#[cfg(target_os = "linux")]
enum ColdWork {
    /// Already-mapped pieces waiting on `ExtentCache::bring_in`. When requeued from
    /// `apply_nodes_listing`, `leases` keep `BlockDevice::active_runs > 0` through installation
    /// without ever remapping an already-published node (review 395 #2399/#2402, review 396
    /// #2408, board 15654).
    BringIn { installs: Vec<(u64, u64)>, leases: Vec<PinnedLease> },
    /// Unmapped image node whose tree lookup, extent open, `place`, and `bring_in` (or
    /// over-budget disk materialization) run off the `Vm::run` thread (finding 2297).
    PrepareNode {
        node: u64,
        disk_id: Option<u64>,
        range: Range<u64>,
        from_to: Range<u64>,
        node_bytes: u64,
    },
    /// Already-materialized anonymous disk page evicted by `MADV_DONTNEED`, read off-thread.
    ReadBackingPage { offset: u64, disk_id: Option<u64> },
}

/// Payload produced by an asynchronous cold UFFD worker task.
#[cfg(target_os = "linux")]
enum ColdOutcome {
    BroughtIn,
    /// Unpinned `BringIn` on an already-mapped image node received `Errno::ENOENT` (concurrent
    /// `BlockDevice` flush freed the mapped extent); `finish_cold_fault_inner` falls back to
    /// reading the authoritative page from `BlockDevice` (board 15793).
    BringInNotFound,
    PreparedListing {
        listing: Listing,
        tree_epoch: u64,
        lease: PinnedLease,
    },
    PreparedMaterialized {
        bytes: Vec<u8>,
        tree_epoch: u64,
    },
    BackingPage {
        bytes: Vec<u8>,
        tree_epoch: u64,
    },
}

/// Exact deferred continuation queued when `inflight_faults` is at [`MAX_INFLIGHT_COLD_FAULTS`]
/// so multi-page post-`send_map` refills keep their remaining installs, snapshot lease, and full
/// wake range while pre-admission demand faults preserve whether lookahead already observed them
/// (review 389 findings 2351 & 2362, review 395 findings 2399 & 2402).
#[cfg(target_os = "linux")]
enum DeferredWork {
    Fault { fault: Fault, lookahead_observed: bool },
    BringIn { index: usize, installs: Vec<(u64, u64)>, leases: Vec<PinnedLease> },
}

#[cfg(target_os = "linux")]
struct DeferredColdFault {
    wake: Range<u64>,
    admitted_at: Instant,
    work: DeferredWork,
}

/// Explicit resolution outcome of [`Vm::fault_inner`] so deferred replay records latency without
/// inferring status from unrelated queue lengths and wakes any portion of the original deferred
/// wake range not covered by a replacement task (review 389 #2363, review 393 #2372).
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
enum FaultOutcome {
    /// Synchronously resolved and woken (`Some(range)` is the range woken, `None` when no range
    /// needed waking such as a WP unprotect).
    Resolved(Option<Range<u64>>),
    /// Handed off to a newly spawned async cold task or deferred queue covering `Range<u64>`.
    Pending(Range<u64>),
    /// Coalesced onto an already in-flight or deferred cold fault covering `Range<u64>`.
    Coalesced(Range<u64>),
    /// Aborted because the VM disconnected (`self.gone`).
    Disconnected,
}

/// Explicit completion outcome of [`Vm::finish_cold_fault`] / [`Vm::finish_cold_fault_inner`] so
/// nested drains never lose a terminal disconnect signal (review 389 finding 2356).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColdFinishOutcome {
    /// Fault completed, installed, and woken (and latency recorded).
    Done,
    /// Follow-up async task took ownership of `admitted_at`.
    Requeued,
    /// VM disconnected during nested drain; remaining tasks were aborted.
    Disconnected,
}

/// An asynchronous cold userfaultfd fault running on `Vm::runtime` so `Vm::run` stays free to
/// serve hot faults and overlap independent cold nodes concurrently (board 15558).
#[cfg(target_os = "linux")]
struct PendingColdFault {
    index: usize,
    wake: Range<u64>,
    work: ColdWork,
    admitted_at: Instant,
    handle: tokio::task::JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl PendingColdFault {
    /// Coalesces strictly by effective wake range so a 1-page `BringIn` or `ReadBackingPage` can
    /// never swallow a sibling page's fault in the same node (review 387 finding 2324).
    fn covers(&self, index: usize, address: u64) -> bool {
        self.index == index && self.wake.contains(&address)
    }
}

/// Completion message sent by a spawned cold-fault task back to `Vm::run`.
#[cfg(target_os = "linux")]
struct ColdFaultDone {
    id: u64,
    result: Result<ColdOutcome, String>,
}

/// One VM's memory, served.
struct Vm {
    /// Unregisters this handler from `daemon.memory_backends` before `swaps` and `memory` drop.
    /// Registered only after handshake completes (`ToVmm::Ready` sent) right before `Vm::run()`
    /// starts polling `swaps`, so a concurrent `PromoteEphemeralCell` during handshake fails fast
    /// with `EBUSY` instead of stalling behind an unstarted event loop (board 15775).
    _live_guard: Option<LiveGuard>,
    /// Incoming live promotion swap requests from `PromoteEphemeralCell`.
    swaps: Receiver<SwapRequest>,
    /// Frames to the VM process, from this thread and the reader.
    writer: Arc<Mutex<UnixStream>>,
    filling: Filling,
    /// Slow-path commits forwarded from `CommitVqWorker` threads to `Vm`. Unbounded because each
    /// worker has at most one in-flight `pending_slow` request at a time, so `send` can never
    /// block a worker from answering `VqWorkerCtrl::Barrier` (review 858 #5012). Dropped before
    /// `commit_queues` so any waiting worker unblocks immediately on teardown.
    #[cfg(target_os = "linux")]
    vq_slow_tx: mpsc::Sender<VqSlowCommit>,
    #[cfg(target_os = "linux")]
    vq_slow_rx: Receiver<VqSlowCommit>,
    /// Conflicting slow-path VQ and window requests parked while an [`ActiveReclaimVerify`] job
    /// runs on that same disk (dropped before `commit_queues` so any waiting `CommitVqWorker`
    /// unblocks immediately on teardown; review 857 #5008).
    #[cfg(target_os = "linux")]
    deferred_reclaim_ops: std::collections::VecDeque<DeferredReclaimOp>,
    /// Attached direct `F_DISK` commit virtqueues (`F_COMMIT_VQ`). Dropped after `Vm::drop`
    /// signals stop and after `filling` closes `uffd` (unblocking any worker fault on a hostile
    /// peer), and before `committer` drains `FlushWorker`.
    #[cfg(target_os = "linux")]
    commit_queues: Vec<CommitQueueHandle>,
    /// Persistent worker threads for disk commits (board 14870, board 15487), spawned lazily on
    /// first disk attach. Dropped after `Vm::drop` shuts down the socket, after `filling` closes
    /// the userfaultfd, and after `commit_queues` stop, so joining the copy worker cannot block on
    /// a stuck `peer.read`, while the flush worker still drains every already-snapshotted async
    /// `Ordered` commit before `regions` drops `Disk`s.
    #[cfg(target_os = "linux")]
    committer: Option<CommitWorker>,
    /// Per-VM handle for background `F_DISK` private-page reclaim verification on
    /// [`DiskReclaimPool`], dropped after `filling` closes `uffd` so any in-flight verification
    /// finishes before `regions` drops `Disk`s (board 16619).
    #[cfg(target_os = "linux")]
    reclaim_worker: ReclaimWorker,
    /// In-flight asynchronous `F_DISK` reclaim verification job polled by `Vm::run` so unrelated
    /// commits (both VQ and stream) and disjoint same-disk commits proceed without waiting for
    /// verification I/O (board 16661, board 16673).
    #[cfg(target_os = "linux")]
    active_reclaim: Option<ActiveReclaimVerify>,
    /// Active UFFD-WP write-freeze ranges while reclaim verification runs, consulted automatically
    /// by [`Vm::fault`] and [`Vm::fault_sync`] (review 842 #4936, board 16661).
    #[cfg(target_os = "linux")]
    reclaim_wp: Option<ReclaimWpState>,
    /// Consecutive busy `Vm::run` turns since checking background disk reclaim eligibility
    /// (board 16619).
    #[cfg(target_os = "linux")]
    turns_since_reclaim_check: u32,
    /// Round-robin starting region index for [`Vm::next_reclaim_disk`] so a continuously-due first
    /// disk cannot starve later disks on the same VM (review 849 #4974).
    #[cfg(target_os = "linux")]
    next_reclaim_region: usize,
    /// In-flight asynchronous cold UFFD faults running on `self.runtime` (board 15558).
    #[cfg(target_os = "linux")]
    inflight_faults: HashMap<u64, PendingColdFault>,
    /// Cold faults deferred when `inflight_faults` is at [`MAX_INFLIGHT_COLD_FAULTS`] so `Vm::run`
    /// keeps serving hot faults without blocking (review 380 finding 2296). Stores the effective
    /// wake range alongside each fault so deduplication never swallows sibling pages (review 387
    /// finding 2324).
    #[cfg(target_os = "linux")]
    deferred_cold_faults: std::collections::VecDeque<DeferredColdFault>,
    #[cfg(target_os = "linux")]
    cold_done_tx: mpsc::Sender<ColdFaultDone>,
    #[cfg(target_os = "linux")]
    cold_done_rx: Receiver<ColdFaultDone>,
    regions: Vec<Region>,
    /// Open memory cell handles; `None` only while parked inside [`Vm::handle_swap`].
    memory: Option<MemoryHandle>,
    /// What the async reader task passes on: Firecracker's answers to maps, and persists.
    events: async_mpsc::Receiver<Event>,
    /// Changes to its windows, from its extent devices' streams ([`window::Window::map`]).
    /// `Option` so `Vm::drop` drains and closes it early while releasing every `Request::cell`
    /// asynchronously (board 15747).
    windows: Option<Receiver<window::Request>>,
    /// Window requests already pulled ahead of a coalesced `Commit` batch, served in FIFO order.
    pending_windows: std::collections::VecDeque<window::Request>,
    /// Bounded low-priority queue of fire-and-forget `Window::prefault` hints (board 15132).
    prefaults: window::PrefaultQueue,
    /// Its windows, registered for its streams to find, while it serves them.
    registered: Option<window::Registered>,
    /// What the reader rings as it passes one on.
    bell: Arc<Bell>,
    /// A persist that came as a map waited for its answer: served after.
    persist_due: Option<PersistAsked>,
    /// At most one direct commit virtqueue control event that arrived while waiting for a map
    /// answer (bounded to one outstanding RPC so a hostile peer cannot accumulate FDs).
    commit_queue_due: Option<CommitQueueControl>,
    /// Faults read from `uffd` while waiting for a live `Map` answer (`UFFD_FEATURE_EVENT_REMAP`):
    /// served as soon as the map completes.
    #[cfg(target_os = "linux")]
    pending_faults: std::collections::VecDeque<Fault>,
    next_id: u64,
    /// Whether the VM process went, which the reader says.
    gone: Arc<AtomicBool>,
    /// The VM process, whose memory a persist reads.
    peer: Peer,
    /// How long a persist may take.
    persist_deadline: Duration,
    /// Active handshake deadline while `Vm::connect` runs (`list_resolved`, `restore_windows`,
    /// `ToVmm::Ready`), cleared once `Ready` is sent (review 281 finding 1610).
    handshake_deadline: Option<(Instant, Duration)>,
    /// The mappings it lists at most.
    budget: Budget,
    /// High-water cap (bytes) on private anonymous pages in an `F_DISK` window.
    disk_private_bytes: u64,
    /// Whether `reclaim_disk_private` waits for host/cgroup memory pressure before reclaiming down
    /// to `disk_private_bytes` (board 15816).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    disk_private_reclaim_on_pressure: bool,
    /// Bounded-age cache of `governor::pid_cgroup_pressured(self.peer.pid())` (250 ms TTL) so
    /// commit/idle loops do not resample `/proc/<pid>/cgroup` + cgroupfs on every tick (review
    /// 461 #2935).
    #[cfg(target_os = "linux")]
    cgroup_pressure_cache: Option<(Instant, bool)>,
    /// Optional per-batch node cap override for unit-testing multi-batch reclaim (board 15796).
    #[cfg(test)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    reclaim_batch_nodes: Option<usize>,
    /// Optional per-pass batch cap override for unit-testing cross-pass reclaim progress (review
    /// 842 #4944).
    #[cfg(test)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "disks need userfaultfd"))]
    reclaim_max_batches_per_pass: Option<usize>,
    /// Whether it said its guest memory passed its budget: said once.
    over_budget: bool,
    /// Devices whose direct commit virtqueue failed a prior detach/sync; subsequent sync/detach
    /// calls refuse until a fresh attach clears the entry.
    #[cfg(target_os = "linux")]
    failed_commit_queues: std::collections::HashSet<String>,
    /// Final `(next_avail, next_used, dirty_pages, dirty_all)` preserved when a backend-initiated
    /// `DetachDisk` revokes an attached commit queue before the VMM syncs/detaches it.
    #[cfg(target_os = "linux")]
    revoked_commit_queues: HashMap<String, (u16, u16, BTreeSet<u64>, bool)>,
    /// Set by any `CommitVqWorker` on a fatal ring/notification error so `Vm::run` terminates the
    /// backend cleanly rather than stranding a waiting guest.
    #[cfg(target_os = "linux")]
    vq_broken: Arc<AtomicBool>,
    /// Reusable dirty-run scratch buffer for `commit_disk` (kept on `Vm` rather than inside
    /// `CommitWorker` so `self.committer` stays borrowed across fault loops).
    #[cfg(target_os = "linux")]
    commit_runs_buf: Vec<Range<u64>>,
    /// Next per-VM monotonic `Disk::id`.
    #[cfg(target_os = "linux")]
    next_disk_id: u64,
    /// Set to `true` in `Vm::drop` before aborting cold tasks so aborted guards do not ring `bell`
    /// during teardown, while real task panics still deliver an error completion (findings 2295 &
    /// 2310).
    #[cfg(target_os = "linux")]
    cold_cancelled: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    next_cold_id: u64,
    /// Pinned `Placed` guards for arena mappings sent to a `Filling::Eager` VM, recorded before
    /// `send_map` and fenced in `Vm::drop` until the peer process exits so a disconnected eager VM
    /// retaining `MAP_PRIVATE` arena VMAs can never observe reused slab offsets (board 15421).
    eager_pinned: Vec<Placed>,
    /// Kept near the end so `regions`, `commit_queues`, `committer`, and `memory` can spawn
    /// asynchronous `OpenCell::close()` tasks during teardown while the daemon runtime is live.
    runtime: tokio::runtime::Handle,
    /// Kept last so `Daemon` (and its Tokio runtime) outlives every field dropped above.
    tenant: Arc<Tenant>,
}

impl Vm {
    /// Takes the VM process that connects to `listener`: its handshake, its userfaultfd if it has
    /// one, its memory cell opened (a new one, empty, made its memory of zeros), its regions listed
    /// (lazy, or resolved to a VM process with no userfaultfd), and it told it may start.
    fn connect(
        listening: Listening,
        tenant: Arc<Tenant>,
        embedded: Arc<EmbeddedCell>,
        limits: Limits,
        diffs: Option<DiffOverlay>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, String> {
        let Listening { listener, socket } = listening;
        let connect_deadline = Instant::now() + limits.connect;
        let accepted =
            accept_within(&listener, connect_deadline, limits.connect, tenant.daemon(), cancel);
        if accepted.is_err() {
            remove_socket(&socket);
        }
        let stream = accepted?;
        // One connection a socket: its path goes with its listener.
        drop(listener);
        remove_socket(&socket);
        let peer = Peer::of(&stream).map_err(|err| format!("the VM process connected: {err}"))?;
        let (handshake, fds) =
            recv_within::<FromVmm>(&stream, connect_deadline, limits.connect, tenant.daemon())?;
        let FromVmm::Handshake { regions } = handshake else {
            return Err(format!("{handshake:?} in place of a handshake"));
        };
        let filling = match fds.len() {
            0 => Filling::Eager,
            #[cfg(target_os = "linux")]
            1 => Filling::Faults(
                Uffd::new(fds.into_iter().next().expect("one descriptor"))
                    .map_err(|err| format!("its userfaultfd: {err}"))?,
            ),
            n => return Err(format!("{n} descriptors with the handshake")),
        };
        if matches!(filling, Filling::Eager) && regions.iter().any(|r| r.pmem_id.is_some()) {
            // Its windows' extents come and go as the guest maps them, its faults served here.
            return Err("windows for a VM process with no userfaultfd (board 15017)".into());
        }
        if regions.len() > MAX_HANDSHAKE_REGIONS {
            return Err(format!(
                "{} regions in the handshake, past the limit of {MAX_HANDSHAKE_REGIONS}",
                regions.len()
            ));
        }
        let ps = page_size();
        for region in &regions {
            let aligned = |n: u64| n.is_multiple_of(ps);
            let size = region.size as u64;
            if size == 0
                || !aligned(region.base_host_virt_addr)
                || !aligned(size)
                || !aligned(region.offset)
                || region.page_size as u64 != ps
                || region.base_host_virt_addr.checked_add(size).is_none()
                || region.offset.checked_add(size).is_none()
            {
                return Err(format!("{region:?} is not of whole host pages"));
            }
            if let Some(gpa) = region.guest_phys_addr
                && (!aligned(gpa) || gpa.checked_add(size).is_none())
            {
                return Err(format!("{region:?} has invalid guest_phys_addr {gpa:#x}"));
            }
        }
        // Reject overlapping guest physical address ranges when declared.
        let mut gpa_ranges: Vec<(u64, u64)> = regions
            .iter()
            .filter_map(|r| r.guest_phys_addr.map(|gpa| (gpa, gpa + r.size as u64)))
            .collect();
        gpa_ranges.sort_unstable();
        if gpa_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("overlapping guest physical address ranges in handshake".into());
        }
        // Reject overlapping host virtual address ranges or guest RAM image offsets (board 15066).
        let mut virt_ranges: Vec<(u64, u64)> = regions
            .iter()
            .map(|r| (r.base_host_virt_addr, r.base_host_virt_addr + r.size as u64))
            .collect();
        virt_ranges.sort_unstable();
        if virt_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("overlapping host virtual address ranges in handshake".into());
        }
        let mut ram_ranges: Vec<(u64, u64)> = regions
            .iter()
            .filter(|r| r.pmem_id.is_none())
            .map(|r| (r.offset, r.offset + r.size as u64))
            .collect();
        ram_ranges.sort_unstable();
        if ram_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("overlapping guest RAM offsets in handshake".into());
        }
        let mut ram_end = 0u64;
        for r in regions.iter().filter(|r| r.pmem_id.is_none()) {
            let end = r
                .offset
                .checked_add(r.size as u64)
                .ok_or_else(|| format!("{r:?} overflows guest RAM end"))?;
            ram_end = ram_end.max(end);
        }
        let mut seen_pmem = std::collections::HashSet::new();
        let mut total_at = ram_end;
        for r in &regions {
            if let Some(id) = r.pmem_id.as_deref() {
                if id.is_empty() || id.len() > 255 {
                    return Err(format!(
                        "handshake window ID {id:?} has invalid length {}",
                        id.len()
                    ));
                }
                if !seen_pmem.insert(id) {
                    return Err(format!("duplicate pmem_id {id:?} in handshake"));
                }
                total_at = total_at
                    .checked_add(r.size as u64)
                    .ok_or_else(|| format!("handshake window {id:?} overflows image layout"))?;
            }
        }
        let end = regions
            .iter()
            .filter(|r| r.pmem_id.is_none())
            .map(|r| r.offset + r.size as u64)
            .max()
            .unwrap_or(0);
        if end > MAX_HANDSHAKE_RAM_BYTES {
            return Err(format!(
                "handshake guest RAM ends at {end:#x}, past the limit of {MAX_HANDSHAKE_RAM_BYTES:#x}"
            ));
        }
        if let Some(overlay) = &diffs
            && end != overlay.len
        {
            return Err(format!(
                "handshake guest RAM ends at {end:#x}, expected {:#x} from diff_files",
                overlay.len
            ));
        }
        let runtime = tenant.daemon().runtime().handle().clone();
        let cell = embedded.open_cell().clone();
        let blocks = open_blocks(&embedded)?;
        let image = blocks.size().map_err(|err| format!("its image's size: {err:#}"))?;
        let ram = || regions.iter().filter(|r| r.pmem_id.is_none());
        if image == 0 && end > 0 {
            // A new memory cell, a booting VM's: made its memory, of zeros.
            blocks.resize(end).map_err(|err| format!("its image made {end} bytes: {err:#}"))?;
            blocks.flush().map_err(|err| format!("its image made {end} bytes: {err:#}"))?;
        } else if let Some(past) = ram().find(|r| r.offset + r.size as u64 > image) {
            return Err(format!("{past:?} is past its image, of {image} bytes"));
        }
        if let Some(overlay) = diffs {
            apply_diff_overlay(&blocks, &overlay)
                .map_err(|errno| format!("applying diff_files: {errno:?}"))?;
        }
        let writer = Arc::new(Mutex::new(stream.try_clone().map_err(|err| err.to_string())?));
        let (requests, windows) = mpsc::channel();
        let (swaps_tx, swaps) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let (cold_done_tx, cold_done_rx) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let (vq_slow_tx, vq_slow_rx) = mpsc::channel();
        let bell = Arc::new(Bell::new().map_err(|err| format!("a pipe: {err}"))?);
        let cell_key = crate::cells::cell_dir_key(cell.path());
        let mut vm = Self {
            tenant,
            _live_guard: None,
            swaps,
            memory: Some(MemoryHandle { blocks, cell, embedded }),
            writer: writer.clone(),
            filling,
            regions: regions.into_iter().map(Region::new).collect(),
            events: async_mpsc::channel(1).1,
            windows: Some(windows),
            pending_windows: std::collections::VecDeque::new(),
            prefaults: Arc::default(),
            registered: None,
            bell,
            persist_due: None,
            commit_queue_due: None,
            #[cfg(target_os = "linux")]
            vq_slow_tx,
            #[cfg(target_os = "linux")]
            vq_slow_rx,
            #[cfg(target_os = "linux")]
            deferred_reclaim_ops: std::collections::VecDeque::new(),
            #[cfg(target_os = "linux")]
            pending_faults: std::collections::VecDeque::new(),
            next_id: 0,
            gone: Arc::default(),
            peer,
            persist_deadline: limits.persist,
            handshake_deadline: Some((connect_deadline, limits.connect)),
            budget: limits.mappings,
            disk_private_bytes: limits.disk_private_bytes,
            disk_private_reclaim_on_pressure: limits.disk_private_reclaim_on_pressure,
            #[cfg(target_os = "linux")]
            cgroup_pressure_cache: None,
            #[cfg(test)]
            reclaim_batch_nodes: limits.reclaim_batch_nodes,
            #[cfg(test)]
            reclaim_max_batches_per_pass: limits.reclaim_max_batches_per_pass,
            over_budget: false,
            runtime,
            #[cfg(target_os = "linux")]
            commit_queues: Vec::new(),
            #[cfg(target_os = "linux")]
            failed_commit_queues: std::collections::HashSet::new(),
            #[cfg(target_os = "linux")]
            revoked_commit_queues: HashMap::new(),
            #[cfg(target_os = "linux")]
            vq_broken: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            committer: None,
            #[cfg(target_os = "linux")]
            reclaim_worker: ReclaimWorker::new(),
            #[cfg(target_os = "linux")]
            active_reclaim: None,
            #[cfg(target_os = "linux")]
            reclaim_wp: None,
            #[cfg(target_os = "linux")]
            turns_since_reclaim_check: 0,
            #[cfg(target_os = "linux")]
            next_reclaim_region: 0,
            #[cfg(target_os = "linux")]
            commit_runs_buf: Vec::new(),
            #[cfg(target_os = "linux")]
            next_disk_id: 1,
            #[cfg(target_os = "linux")]
            inflight_faults: HashMap::new(),
            #[cfg(target_os = "linux")]
            deferred_cold_faults: std::collections::VecDeque::new(),
            eager_pinned: Vec::new(),
            #[cfg(target_os = "linux")]
            cold_cancelled: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "linux")]
            next_cold_id: 1,
            #[cfg(target_os = "linux")]
            cold_done_tx,
            #[cfg(target_os = "linux")]
            cold_done_rx,
        };
        // Its regions listed before anything reads its socket but this thread: guest memory's
        // all-hole top-level spans as contiguous `Entry::Zeros` (avoiding per-node UFFD faults and
        // VMA fragmentation on fresh boots and unused restored RAM; board 15224) and populated
        // spans as `Entry::Lazy`; windows as `Entry::None`. Filled eagerly, they are listed
        // resolved once the reader passes on its answers, below.
        let lazy = !matches!(vm.filling, Filling::Eager);
        let mut remaining_ram =
            vm.regions.iter().filter(|r| !r.is_window() && r.described.size > 0).count();
        for index in (0..vm.regions.len()).filter(|_| lazy) {
            let entries = match vm.regions[index].described.pmem_id {
                None => {
                    if vm.regions[index].described.size > 0 {
                        remaining_ram -= 1;
                    }
                    let available =
                        vm.budget.memory.saturating_sub(vm.mappings(false) + remaining_ram);
                    vm.initial_ram_entries(index, available)?
                }
                Some(_) => {
                    let len = vm.regions[index].described.size as u64;
                    vec![Entry::None { offset: 0, len }]
                }
            };
            vm.lay_out(index, &entries);
            let id = vm.next_id();
            send_within(
                &stream,
                &ToVmm::Map { id, region: index, entries },
                &[],
                connect_deadline,
                limits.connect,
                vm.tenant.daemon(),
            )?;
            match vm.recv_handshake_within::<FromVmm>(&stream, connect_deadline, limits.connect)?.0
            {
                FromVmm::Mapped { id: answered } if answered == id => {}
                answer => return Err(format!("{answer:?} in answer to listing region {index}")),
            }
        }
        // Its windows found by its streams before any vCPU runs, so before any guest asks.
        let lens: HashMap<String, u64> = (vm.regions.iter())
            .filter_map(|r| Some((r.described.pmem_id.clone()?, r.described.size as u64)))
            .collect();
        if !lens.is_empty() {
            let identity = (vm.peer.identity())
                .map_err(|err| format!("the VM process of its windows: {err}"))?;
            let window = window::Window::new(lens, requests, vm.prefaults.clone(), vm.bell.clone());
            let registered = vm
                .tenant
                .memory_windows()
                .register(identity, window)
                .map_err(|err| format!("registering the VM process's windows: {err}"))?;
            vm.registered = Some(registered.ok_or("its VM process has another memory backend")?);
        }
        vm.events = read_on(&vm.runtime, stream, vm.gone.clone(), vm.bell.clone())?;
        if !lazy {
            vm.list_resolved()?;
        }
        // Register in `daemon.memory_backends` after every handshake `Map`/`Mapped` exchange has
        // completed (so a stalled handshake still fails fast with `EBUSY`; board 15775) and BEFORE
        // sending `ToVmm::Ready` so any caller observing `ToVmm::Ready` is guaranteed to see the
        // live backend registered instead of racing into the quiesced `hold_for_promote` `EBUSY`
        // path (board 16182, comment 16211). If `send_within` fails, `vm` drops immediately and
        // unregisters `_live_guard` and `swaps`.
        vm._live_guard = Some(vm.tenant.daemon().memory_backends.register(
            vm.tenant.daemon(),
            cell_key,
            swaps_tx,
            vm.bell.clone(),
            vm.tenant.memory_arena().clone(),
        ));
        {
            let writer = vm.writer.lock().unwrap();
            send_within(
                &writer,
                &ToVmm::Ready,
                &[],
                connect_deadline,
                limits.connect,
                vm.tenant.daemon(),
            )?;
        }
        vm.handshake_deadline = None;
        Ok(vm)
    }

    /// Receives a framed handshake response from `stream` before `deadline` while draining the
    /// userfaultfd on Linux so a VMM applying initial `ToVmm::Map` entries via atomic `mremap`
    /// under `UFFD_FEATURE_EVENT_REMAP` cannot deadlock in `userfaultfd_event_wait_completion`
    /// (board 15775).
    fn recv_handshake_within<T: serde::de::DeserializeOwned + protocol::Message>(
        &mut self,
        stream: &UnixStream,
        deadline: Instant,
        within: Duration,
    ) -> Result<(T, Vec<File>), String> {
        #[cfg(target_os = "linux")]
        const MAX_PENDING_FAULTS: usize = 4096;

        let daemon = self.tenant.daemon();
        #[cfg(target_os = "linux")]
        let filling = &self.filling;
        #[cfg(target_os = "linux")]
        let pending_faults = &mut self.pending_faults;

        protocol::recv_nonblocking::<T>(stream, |need_poll| {
            if !need_poll {
                return check_within(deadline, within, daemon);
            }
            #[cfg(target_os = "linux")]
            if let Filling::Faults(uffd) = filling {
                loop {
                    check_within(deadline, within, daemon)?;
                    let left = deadline.saturating_duration_since(Instant::now());
                    let wait = left.min(Duration::from_millis(50)).as_millis().max(1) as i32;
                    match uffd
                        .next(wait, Some(stream.as_fd()))
                        .map_err(|e| format!("its faults during handshake: {e}"))?
                    {
                        Next::Fault(fault) => {
                            if pending_faults.len() >= MAX_PENDING_FAULTS {
                                return Err(format!(
                                    "too many pending faults ({MAX_PENDING_FAULTS}) during handshake"
                                ));
                            }
                            pending_faults.push_back(fault);
                        }
                        Next::Also => {
                            check_within(deadline, within, daemon)?;
                            return Ok(());
                        }
                        Next::Nothing => {}
                    }
                }
            }
            poll_stream_within(stream, libc::POLLIN, deadline, within, daemon)
        })
    }

    fn memory(&self) -> &MemoryHandle {
        self.memory.as_ref().expect("memory cell is attached outside handle_swap")
    }

    fn cell(&self) -> &Arc<OpenCell> {
        &self.memory().cell
    }

    fn blocks(&self) -> &Arc<BlockDevice> {
        &self.memory().blocks
    }

    /// Lists guest RAM region `index` at handshake: contiguous `Entry::Zeros` for all-hole
    /// top-level spans (so fresh boots and untouched restored RAM take zero UFFD faults and avoid
    /// per-node VMA fragmentation; board 15224), and `Entry::Lazy` for populated spans.
    fn initial_ram_entries(&self, index: usize, max_entries: usize) -> Result<Vec<Entry>, String> {
        let region = &self.regions[index];
        initial_entries_for(
            self.blocks(),
            region.image_at,
            region.described.size as u64,
            max_entries,
        )
    }

    /// Lays out `entries` over region `index`, as Firecracker will map them: what it did, to undo.
    fn lay_out(&mut self, index: usize, entries: &[Entry]) -> Vec<Step> {
        let layout = &mut self.regions[index].layout;
        let mut steps = Vec::new();
        for entry in entries {
            let kind = match *entry {
                Entry::None { .. } => VmaKind::None,
                Entry::Zeros { .. } => VmaKind::UnregisteredZeros,
                Entry::File { .. } | Entry::Lazy { .. } => VmaKind::Uffd,
            };
            let (Entry::File { offset, len, .. }
            | Entry::Zeros { offset, len }
            | Entry::None { offset, len }
            | Entry::Lazy { offset, len }) = *entry;
            layout.put(offset, len, kind, &mut steps);
        }
        steps
    }

    /// The mappings its regions' entries make: its windows', or its guest memory's.
    fn mappings(&self, windows: bool) -> usize {
        (self.regions.iter())
            .filter(|region| region.is_window() == windows)
            .map(|region| region.layout.0.len())
            .sum()
    }

    /// Returns sorted, disjoint discard ranges that must be overlaid on reads of `disk.blocks`:
    /// uncommitted `disk.pending_discards` plus any committed-but-unflushed `Ordered` discards in
    /// `CommitWorker` (net of subsequent queued writes; board 16673, review 857 #5009). Callers
    /// must snapshot this BEFORE reading `disk.blocks` so a concurrent async discard flush
    /// finishing mid-read cannot retire the overlay after stale pre-discard bytes were read
    /// (review 857 #5006).
    fn effective_pending_discards(&self, index: usize) -> EffectiveDiscards<'_> {
        let Some(disk) = self.regions[index].disk() else {
            return EffectiveDiscards::Borrowed(&[]);
        };
        #[cfg(target_os = "linux")]
        if let Some(worker) = self.committer.as_ref()
            && let Some(queued) = worker.pending_discards(disk.id)
        {
            if disk.pending_discards.is_empty() {
                return EffectiveDiscards::Shared(queued);
            }
            let mut merged = queued.to_vec();
            union_ranges_bulk(&mut merged, &disk.pending_discards);
            return EffectiveDiscards::Owned(merged);
        }
        EffectiveDiscards::Borrowed(&disk.pending_discards)
    }

    /// Lists region `index`'s `from..to` as the image holds it (a window's part of it, there): each
    /// run of data its extent's part, placed, held by `placed` if given (a window's), else by the
    /// listing; a hole, zeros.
    fn list_image(
        &self,
        listing: &mut Listing,
        index: usize,
        range: Range<u64>,
        placed: Option<&Arc<Placed>>,
    ) -> Result<(u64, block_device::PinnedRuns), String> {
        let ps = page_size();
        let (image, from) = self.image_of(index);
        let cell = image.cell();
        let record_reads = self.regions[index].disk().is_some() && cell.records_reads();
        let began = record_reads.then(Instant::now);
        let start = from + range.start;
        // Capture uncommitted + unflushed async discards BEFORE reading `runs_pinned` so an async
        // discard finishing mid-read cannot drop the overlay after stale runs were read (review
        // 857 #5006).
        let pending_discards = self.effective_pending_discards(index);
        // Pin the snapshot across `list_extent` and caller's `send_map` + `install` so concurrent
        // `Ordered` / VQ compactions cannot free an extent before installation completes (review
        // 395 findings 2399 & 2400).
        let (runs, epoch, lease) = image
            .blocks()
            .runs_pinned(start, range.end - range.start)
            .map_err(|err| format!("{err:#}"))?;
        for (raw_run, raw_contents) in runs {
            for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                let offset = run.start - from;
                let len = run.end - run.start;
                if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                    return Err(format!(
                        "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                        offset + len
                    ));
                }
                let (extent, at) = match contents {
                    None | Some(Contents::Zeros) => {
                        listing.entries.push(Entry::Zeros { offset, len });
                        continue;
                    }
                    Some(Contents::Extent { extent, offset: at }) => {
                        if !at.is_multiple_of(ps) {
                            return Err(format!(
                                "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                            ));
                        }
                        (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                    }
                };
                if let Some(began) = began {
                    cell.guest_read(extent, at, len, began);
                }
                (self.list_extent(listing, cell, extent, at, len, offset, placed))
                    .map_err(|errno| format!("{extent:?} at {at:#x}: {errno:?}"))?;
            }
        }
        listing.coalesce_entries();
        Ok((epoch, lease))
    }

    /// The image region `index`'s bytes are read from, paired with its cell, and where in it the
    /// region starts: a disk's, from its start (board 14870); else its memory cell's, at the
    /// region's place in its layout.
    fn image_of(&self, index: usize) -> (CellBlocks, u64) {
        let region = &self.regions[index];
        match &region.kind {
            RegionKind::Disk(disk) => (disk.blocks.clone(), 0),
            RegionKind::GuestRam { .. } | RegionKind::Unattached => (
                CellBlocks::new(
                    self.blocks().clone(),
                    AsyncCell::new(self.cell().clone(), self.runtime.clone()),
                ),
                region.image_at,
            ),
        }
    }

    /// Installs the pages extent device `device`'s window maps from `at`, `len` bytes, its
    /// pieces', ahead of the guest's touches: a hint, which fails changing nothing (logged), and
    /// ends nothing.
    fn prefault(&self, device: &str, at: u64, len: u64) -> Result<(), Errno> {
        let index = self.window_of(device).ok_or(Errno::ENOENT)?;
        let (ps, size) = (page_size(), self.regions[index].described.size as u64);
        let whole = at.is_multiple_of(ps) && len.is_multiple_of(ps);
        if !whole || at.checked_add(len).is_none_or(|end| end > size) {
            return Err(Errno::EINVAL);
        }
        self.install(index, at, len).map_err(|err| {
            log::warn!("cladefsd: prefaulting a window's {len} bytes at {at:#x}: {err}");
            Errno::EIO
        })
    }

    /// Makes extent device `device`'s window the block device of `cell`, the cell the device serves
    /// (board 14870): its image opened, sized to `min(cell.capacity, window_len)` if new, of zeros,
    /// and the window listed lazy over `0..size`, its nodes mapped as the guest touches them, as
    /// guest memory's are. What its stream asks before it serves any of its guest's requests; asked
    /// again, returns the attached size. `EBUSY` if the window is another cell's disk already, or
    /// maps extents; `EINVAL` if the image is past the window or not whole pages; `EIO` if the
    /// image can't be opened or made.
    /// Resolves `device` to its region index and verifies it holds an attached `F_DISK` owned by
    /// `cell` (board 15316). Missing window -> `ENOENT`; non-disk window -> `EINVAL`; foreign
    /// cell -> `EBUSY`.
    fn disk_mut(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
    ) -> Result<(usize, &mut Disk), Errno> {
        let index = self.window_of(device).ok_or(Errno::ENOENT)?;
        match &mut self.regions[index].kind {
            RegionKind::Disk(disk) => {
                if !Arc::ptr_eq(disk.blocks.cell(), cell) {
                    return Err(Errno::EBUSY);
                }
                Ok((index, disk))
            }
            RegionKind::Unattached | RegionKind::GuestRam { .. } => Err(Errno::EINVAL),
        }
    }

    fn attach_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        read_only: bool,
    ) -> Result<Result<u64, Errno>, String> {
        bucket_cell::buggify::probe("fdisk_attach");
        if matches!(self.filling, Filling::Eager) {
            return Ok(Err(Errno::ENOTSUP));
        }
        let Some(index) = self.window_of(device) else {
            return Ok(Err(Errno::ENOENT));
        };
        let region = &self.regions[index];
        match &region.kind {
            RegionKind::Disk(disk) => {
                return Ok(
                    if Arc::ptr_eq(disk.blocks.cell(), cell) && disk.read_only == read_only {
                        Ok(disk.size)
                    } else {
                        Err(Errno::EBUSY)
                    },
                );
            }
            RegionKind::Unattached => {}
            RegionKind::GuestRam { .. } => return Ok(Err(Errno::EINVAL)),
        }
        let window_len = region.described.size as u64;
        let ps = page_size();
        let how = crate::disk_image::Opening {
            read_only,
            window: window_len,
            unit: ps,
            max_cached_nodes: Some(DISK_CELL_MAX_CACHED_NODES),
        };
        let opened = cladefs_fs::OpenCellDevice::new_cached(cell.clone(), None)
            .and_then(|device| crate::disk_image::open(cell, device, how));
        let (blocks, size) = match opened {
            Ok((blocks, size)) if how.fits(size) => (blocks, size),
            Ok((_, size)) => {
                log::warn!(
                    "cladefsd: a disk's image of {size} bytes, not whole {ps}-byte pages within \
                     its window's {window_len}"
                );
                return Ok(Err(Errno::EINVAL));
            }
            Err(err) => {
                return Ok(Err(crate::disk_image::errno_of(
                    &err,
                    format_args!("cell {}", cell.cell()),
                )));
            }
        };
        #[cfg(target_os = "linux")]
        if self.committer.is_none() {
            self.committer = Some(CommitWorker::spawn(&self.peer)?);
        }
        let available = self.budget.windows.saturating_sub(self.mappings(true));
        let entries = initial_entries_for(&blocks, 0, size, available.max(1))?;
        let lazy_ranges: Vec<Range<u64>> = entries
            .iter()
            .filter_map(|e| match *e {
                Entry::Lazy { offset, len } => Some(offset..offset + len),
                _ => None,
            })
            .collect();
        #[cfg(target_os = "linux")]
        let disk_id = {
            let id = self.next_disk_id;
            self.next_disk_id = self.next_disk_id.wrapping_add(1).max(1);
            id
        };
        let private_budget_pages = self.disk_private_bytes / ps;
        let disk = Disk {
            #[cfg(target_os = "linux")]
            id: disk_id,
            blocks: CellBlocks::new(blocks, AsyncCell::new(cell.clone(), self.runtime.clone())),
            nodes: HashMap::new(),
            lazy_ranges,
            size,
            read_only,
            dirty: BTreeSet::new(),
            node_last_gen: HashMap::new(),
            private_budget_pages,
            #[cfg(target_os = "linux")]
            last_rss_scan: (private_budget_pages > 0).then(Instant::now),
            #[cfg(target_os = "linux")]
            reclaim_backlog: false,
            #[cfg(target_os = "linux")]
            committed_bytes_since_rss_scan: 0,
            commit_gen: 0,
            lru_gen: 0,
            #[cfg(target_os = "linux")]
            vq_fast_commit_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "linux")]
            empty_scan_vq_gen: 0,
            #[cfg(target_os = "linux")]
            vq_fast_bytes_since_rss_scan: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "linux")]
            reclaim_state: None,
            pending_discards: Vec::new(),
            failed: false,
            lookahead: DiskLookahead::default(),
            #[cfg(target_os = "linux")]
            lookahead_tracker: Arc::new(LookaheadTracker::default()),
            #[cfg(target_os = "linux")]
            lookahead_cancel: Arc::new(AtomicBool::new(false)),
            stats: DiskStats::default(),
        };
        self.regions[index].kind = RegionKind::Disk(disk);
        drop(self.lay_out(index, &entries));
        self.send_map(index, entries, &[])?;
        #[cfg(target_os = "linux")]
        {
            self.refresh_vq_fast_path(index);
            self.spawn_disk_tree_warm(index);
        }
        Ok(Ok(size))
    }

    /// Grows extent device `device`'s attached disk to `new_size` bytes (whole host pages,
    /// `<= window_len`): commits the resized [`BlockDevice`] root and exposes `old_size..new_size`
    /// in the VM's window without disturbing any already-mapped or dirty pages below `old_size`.
    fn resize_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        new_size: u64,
        set_cell_capacity: bool,
    ) -> Result<Result<(), Errno>, String> {
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        bucket_cell::buggify::probe("fdisk_resize");
        #[cfg(target_os = "linux")]
        {
            if self.active_reclaim.as_ref().is_some_and(|a| a.index == index) {
                self.settle_active_reclaim()?;
            }
            self.pause_commit_queue(index)?;
            if !self.drain_inflight_faults()? {
                self.resume_commit_queue(index);
                return Ok(Err(Errno::EIO));
            }
            self.drain_disk(index)?;
            debug_assert!(self.inflight_faults.is_empty() && self.deferred_cold_faults.is_empty());
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.cancel_and_reset_lookahead();
            }
        }
        let result = self.resize_disk_inner(index, cell, new_size, set_cell_capacity);
        #[cfg(target_os = "linux")]
        self.resume_commit_queue(index);
        result
    }

    fn resize_disk_inner(
        &mut self,
        index: usize,
        cell: &Arc<OpenCell>,
        new_size: u64,
        set_cell_capacity: bool,
    ) -> Result<Result<(), Errno>, String> {
        let ps = page_size();
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        if disk.read_only {
            return Ok(Err(Errno::EROFS));
        }
        if disk.failed {
            return Ok(Err(Errno::EIO));
        }
        let old_size = disk.size;
        let window_len = self.regions[index].described.size as u64;
        if new_size == 0 || new_size > window_len || !new_size.is_multiple_of(ps) {
            return Ok(Err(Errno::EINVAL));
        }
        if new_size < old_size {
            return Ok(Err(Errno::ENOTSUP));
        }
        if new_size == old_size {
            return Ok(Ok(()));
        }
        // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree headroom
        // above `new_size`, board 15833) so flushing a full disk across a block-tree height
        // boundary cannot hit `ENOSPC` under the old quota, while the `BlockDevice` root commit
        // atomically persists both `new_size` and the new cell capacity together (board 15661,
        // hotbed review 428 #2676).
        let current_cap = cell.info().map(|info| info.capacity).unwrap_or(0);
        let target_cap = cladefs_core::memory::disk_cell_capacity(new_size).max(current_cap);
        let growth = match cell.stage_capacity_growth(target_cap) {
            Ok(guard) => guard,
            Err(errno) => return Ok(Err(errno)),
        };
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        #[cfg(target_os = "linux")]
        if let Some(state) = disk.reclaim_state.take() {
            finish_reclaim_state(disk, state, ps);
        }
        bucket_cell::buggify::maybe_yield_sync("mem::resize_disk_flush");
        // `disk.blocks` contains only committed state (`pending_discards` are applied only during
        // `commit_disk`), so flushing `resize` persists `new_size` and (when requested by
        // `ResizeCell` or when growing past the current quota) the CoW-padded cell capacity
        // atomically in one commit without shrinking a larger pre-provisioned cell on internal
        // disk-only resizes (board 15269, board 15661, board 15833, hotbed review 429 #2689,
        // review 437 #2770).
        let resized = disk.blocks.resize(new_size).and_then(|()| {
            if set_cell_capacity || growth.is_some() {
                disk.blocks.flush_with_capacity(target_cap)
            } else {
                disk.blocks.flush()
            }
        });
        drop(growth);
        if let Err(err) = resized {
            log::error!("cladefsd: resizing a disk to {new_size} bytes: {err:#}");
            disk.failed = true;
            return Ok(Err(Errno::EIO));
        }
        let nb = node_bytes(&disk.blocks);
        let tail_node = old_size / nb;
        let tail_lazy = disk.is_lazy(tail_node * nb);
        let mut entries = Vec::with_capacity(2);
        let mut added_lazy: Option<Range<u64>> = None;
        if !old_size.is_multiple_of(nb) && tail_lazy {
            // `tail_node` is currently `Entry::Lazy` up to `old_size`: keep the rest of
            // `tail_node` lazy so a later fault in `tail_node` never overwrites guest writes
            // in its grown tail, then map everything past `tail_node` as contiguous zeros.
            let tail_end = ((tail_node + 1) * nb).min(new_size);
            entries.push(Entry::Lazy { offset: old_size, len: tail_end - old_size });
            added_lazy = Some(old_size..tail_end);
            if tail_end < new_size {
                entries.push(Entry::Zeros { offset: tail_end, len: new_size - tail_end });
            }
        } else {
            entries.push(Entry::Zeros { offset: old_size, len: new_size - old_size });
        }
        drop(self.lay_out(index, &entries));
        self.send_map(index, entries, &[])?;
        let disk = self.regions[index].disk_mut().expect("disk checked above");
        if let Some(lazy) = added_lazy {
            disk.add_lazy(lazy);
        }
        disk.size = new_size;
        Ok(Ok(()))
    }

    /// Commits extent device `device`'s disk (board 14870, board 15487, board 16673):
    /// - For guest-tracked `Ordered` commits (`guest_runs: Some(_)`, `!sync`, `!waits_for_fast_wal`,
    ///   and `private_budget_pages > 0`), snapshots dirty pages out of guest RAM via `CopyWorker`
    ///   (streaming >4 MiB commits in bounded 4 MiB chunks with atomic single-`flush()` grouping,
    ///   and carrying any `pending_discards` on chunk 0), appends to the bounded async coalescing
    ///   queue, and replies immediately without draining unrelated cold faults or waiting on
    ///   `BlockDevice::flush()`.
    /// - Otherwise (`guest_runs: None` snapshot/quiesce, `sync: true` for `COMMIT_UPLOADED`,
    ///   `waits_for_fast_wal`, or `private_budget_pages == 0`), drains any queued async commits for
    ///   this disk first and streams + flushes synchronously.
    /// `EINVAL` if the window is no disk, `EBUSY` if `cell` does not own it, `EIO` if the image
    /// fails to be written, which fails the disk.
    #[cfg(not(target_os = "linux"))]
    fn commit_disk(
        &mut self,
        _device: &str,
        _cell: &Arc<OpenCell>,
        _guest_runs: Option<Vec<Range<u64>>>,
        _sync: bool,
    ) -> Result<Result<(), Errno>, String> {
        Ok(Err(Errno::ENOTSUP))
    }

    #[cfg(target_os = "linux")]
    fn commit_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        guest_runs: Option<Vec<Range<u64>>>,
        sync: bool,
    ) -> Result<Result<(), Errno>, String> {
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        self.pause_commit_queue(index)?;
        let res = self.commit_disk_at(index, guest_runs, sync);
        self.resume_commit_queue(index);
        res
    }

    #[cfg(target_os = "linux")]
    fn commit_disk_at(
        &mut self,
        index: usize,
        guest_runs: Option<Vec<Range<u64>>>,
        sync: bool,
    ) -> Result<Result<(), Errno>, String> {
        /// Claims above this size are intersected with `PAGEMAP_SCAN` so a hostile guest claiming
        /// an untouched multi-GiB zero span cannot trigger unbounded reads or allocations.
        const LARGE_DIRTY_CLAIM_BYTES: u64 = 4 << 20;

        let ps = page_size();
        let (read_only, initial_budget) = {
            let Some(disk) = self.regions[index].disk() else {
                return Ok(Err(Errno::EINVAL));
            };
            (disk.read_only, disk.private_budget_pages)
        };
        if read_only {
            return Ok(Err(Errno::EROFS));
        }
        let needs_reclaim_settle =
            self.commit_conflicts_with_active_reclaim(index, guest_runs.as_deref(), sync);
        bucket_cell::buggify::probe(if sync { "fdisk_commit_sync" } else { "fdisk_commit_async" });
        bucket_cell::buggify::probe("fdisk_commit");
        if needs_reclaim_settle {
            self.settle_active_reclaim()?;
        }
        // Only snapshot/quiesce commits, explicit `sync` barriers, and eager zero-budget reclaim
        // need to drain unrelated in-flight cold faults before proceeding; guest-tracked commits
        // (`guest_runs: Some(_)`) only touch already-materialized pages (lazy in-flight faults are
        // excluded by `disk.lazy_ranges`; board 16673).
        if (guest_runs.is_none() || sync || initial_budget == 0) && !self.drain_inflight_faults()? {
            return Ok(Err(Errno::EIO));
        }
        self.harvest_disk_outcomes(index)?;
        let (
            disk_id,
            blocks,
            disk_size,
            nb,
            dirty,
            mut pending_discards,
            budget,
            waits_for_fast_wal,
        ) = {
            let Some(disk) = self.regions[index].disk_mut() else {
                return Ok(Err(Errno::EINVAL));
            };
            if disk.failed {
                return Ok(Err(Errno::EIO));
            }
            let blocks = disk.blocks.clone();
            let nb = node_bytes(&blocks);
            (
                disk.id,
                blocks,
                disk.size,
                nb,
                std::mem::take(&mut disk.dirty),
                disk.pending_discards.clone(),
                disk.private_budget_pages,
                disk.blocks.cell().waits_for_fast_wal(),
            )
        };
        let described = self.regions[index].described.clone();
        if self.committer.is_none() {
            self.committer = Some(CommitWorker::spawn(&self.peer)?);
        }
        let mut runs = std::mem::take(&mut self.commit_runs_buf);
        runs.clear();
        let base = described.base_host_virt_addr;
        let is_guest_runs = guest_runs.is_some();
        let wp_ns = match guest_runs {
            Some(raw_runs) => {
                let disk = self.regions[index].disk().expect("disk verified above");
                normalize_guest_dirty_runs(
                    raw_runs,
                    &dirty,
                    &disk.lazy_ranges,
                    disk_size,
                    ps,
                    &mut runs,
                );
                let total_claimed: u64 =
                    runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
                let elapsed = if total_claimed > LARGE_DIRTY_CLAIM_BYTES {
                    let t0 = Instant::now();
                    let pagemap =
                        self.peer.pagemap().map_err(|err| format!("its pagemap: {err}"))?;
                    let mut filtered: Vec<Range<u64>> = Vec::new();
                    for r in runs.drain(..) {
                        let found =
                            pagemap::private_runs(&pagemap, base + r.start, base + r.end)
                                .map_err(|err| format!("filtering claimed dirty runs: {err}"))?;
                        for pr in found {
                            let s = pr.start - base;
                            let e = pr.end - base;
                            match filtered.last_mut() {
                                Some(last) if last.end == s => last.end = e,
                                _ => filtered.push(s..e),
                            }
                        }
                    }
                    runs = filtered;
                    t0.elapsed().as_nanos() as u64
                } else {
                    0
                };
                if !runs.is_empty()
                    && let Some(disk) = self.regions[index].disk_mut()
                {
                    let touch_gen = disk.next_lru_gen();
                    disk.note_touched_runs(&runs, nb, touch_gen);
                }
                elapsed
            }
            None => {
                // Snapshot / quiesce commit (`Request::Version` / `Mappings { quiescent }` /
                // host-side `Window::commit`): scan all non-lazy spans via `PAGEMAP_SCAN` to
                // capture any uncommitted or un-msynced `mmap` private pages too.
                let t0 = Instant::now();
                let scanned = self.scan_materialized_private(index, disk_size)?;
                let elapsed = t0.elapsed().as_nanos() as u64;
                merge_dirty_runs(&scanned, &dirty, disk_size, ps, &mut runs);
                if !runs.is_empty()
                    && let Some(disk) = self.regions[index].disk_mut()
                {
                    let touch_gen = disk.next_lru_gen();
                    disk.note_touched_runs(&runs, nb, touch_gen);
                }
                elapsed
            }
        };
        let total_bytes: u64 = runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
        let can_async = disk_commit_can_async(is_guest_runs, sync, waits_for_fast_wal, budget);
        if can_async {
            if runs.is_empty() && pending_discards.is_empty() {
                self.commit_runs_buf = runs;
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Err("a disk gone as it committed".into());
                };
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.stats.commits += 1;
                disk.stats.wp_ns += wp_ns;
                crate::metrics::record_disk_commit(0, wp_ns, 0, 0, 0);
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                return Ok(Ok(()));
            }
            if runs.is_empty() {
                self.commit_runs_buf = runs;
                self.wait_for_flush_condition(|s| {
                    s.queue.len() < MAX_QUEUED_DISK_COMMITS
                        || (s.queue.is_empty() && s.in_flight.is_none())
                })?;
                self.harvest_disk_outcomes(index)?;
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Err("a disk gone as it committed".into());
                };
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                let Some(worker) = self.committer.as_ref() else {
                    disk.failed = true;
                    return Ok(Err(Errno::EIO));
                };
                let enqueued = worker.enqueue(QueuedCommit {
                    disk_id,
                    blocks,
                    discards: pending_discards,
                    slices: Vec::new(),
                    bytes: Vec::new(),
                    flush: true,
                    abort_staged: false,
                })?;
                if !enqueued {
                    self.harvest_disk_outcomes(index)?;
                    if let Some(disk) = self.regions[index].disk_mut() {
                        disk.failed = true;
                    }
                    return Ok(Err(Errno::EIO));
                }
                disk.pending_discards.clear();
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.stats.commits += 1;
                disk.stats.wp_ns += wp_ns;
                crate::metrics::record_disk_commit(0, wp_ns, 0, 0, 0);
                if disk.failed {
                    return Ok(Err(Errno::EIO));
                }
                return Ok(Ok(()));
            }
            let chunks: Vec<Vec<Range<u64>>> = if total_bytes <= MAX_ASYNC_DISK_COMMIT_BYTES as u64
            {
                vec![runs]
            } else {
                let split = split_runs_into_chunks(&runs, MAX_ASYNC_DISK_COMMIT_BYTES as u64);
                self.commit_runs_buf = runs;
                split
            };
            let num_chunks = chunks.len();
            let mut total_read_ns = 0u64;
            for (ci, chunk_runs) in chunks.into_iter().enumerate() {
                let chunk_bytes: u64 =
                    chunk_runs.iter().map(|r| r.end - r.start).fold(0u64, u64::saturating_add);
                let chunk_len = chunk_bytes as usize;
                let is_last = ci + 1 == num_chunks;
                self.wait_for_flush_condition(|s| {
                    (s.queued_bytes.saturating_add(s.in_flight_bytes).saturating_add(chunk_len)
                        <= MAX_QUEUED_DISK_COMMIT_BYTES
                        && s.queue.len() < MAX_QUEUED_DISK_COMMITS)
                        || (s.queue.is_empty() && s.in_flight.is_none())
                })?;
                let buf = self
                    .committer
                    .as_ref()
                    .expect("commit worker spawned above")
                    .take_buf(chunk_len);
                let done =
                    self.run_copy_task(CopyTask::Snapshot { base, runs: chunk_runs, buf })?;
                let (snapshotted, returned_runs) = match done {
                    Some((CopyOutcome::Snapshot(res), runs)) => (res, runs),
                    Some((_, _)) => {
                        unreachable!("snapshot task returned unexpected outcome")
                    }
                    None => (Err("it panicked".into()), Vec::new()),
                };
                if num_chunks == 1 {
                    self.commit_runs_buf = returned_runs;
                }
                self.harvest_disk_outcomes(index)?;
                let Some(disk) = self.regions[index].disk_mut() else {
                    if ci > 0
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.abort_partial_commit(
                            disk_id,
                            blocks.clone(),
                            "disk disappeared mid-commit".into(),
                        );
                    }
                    return Err("a disk gone as it committed".into());
                };
                if disk.failed {
                    if let Ok((_, bytes, _)) = snapshotted
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.recycle_buf(bytes);
                    }
                    if ci > 0
                        && let Some(worker) = self.committer.as_ref()
                    {
                        worker.abort_partial_commit(
                            disk_id,
                            blocks.clone(),
                            "disk failed mid-commit".into(),
                        );
                    }
                    return Ok(Err(Errno::EIO));
                }
                let (slices, bytes, read_ns) = match snapshotted {
                    Ok(snap) => snap,
                    Err(err) => {
                        log::error!("cladefsd: reading dirty disk pages, failing disk: {err}");
                        disk.failed = true;
                        if let Some(worker) = self.committer.as_ref() {
                            worker.abort_partial_commit(disk_id, blocks.clone(), err);
                        }
                        return Ok(Err(Errno::EIO));
                    }
                };
                total_read_ns = total_read_ns.saturating_add(read_ns);
                let Some(worker) = self.committer.as_ref() else {
                    disk.failed = true;
                    return Ok(Err(Errno::EIO));
                };
                let chunk_discards =
                    if ci == 0 { std::mem::take(&mut pending_discards) } else { Vec::new() };
                let had_discards = !chunk_discards.is_empty();
                // Check worker panic and per-disk failure atomically under the enqueue lock so a
                // flush failure racing between `harvest_disk_outcomes` and `enqueue` cannot
                // acknowledge a snapshot that `flush_thread` will subsequently discard (review 325).
                let enqueued = worker.enqueue(QueuedCommit {
                    disk_id,
                    blocks: blocks.clone(),
                    discards: chunk_discards,
                    slices,
                    bytes,
                    flush: is_last,
                    abort_staged: false,
                })?;
                if !enqueued {
                    self.harvest_disk_outcomes(index)?;
                    if let Some(disk) = self.regions[index].disk_mut() {
                        disk.failed = true;
                    }
                    return Ok(Err(Errno::EIO));
                }
                if had_discards {
                    disk.pending_discards.clear();
                }
            }
            let Some(disk) = self.regions[index].disk_mut() else {
                return Err("a disk gone as it committed".into());
            };
            disk.commit_gen = disk.commit_gen.saturating_add(1);
            disk.stats.commits += 1;
            disk.stats.pages += total_bytes / ps;
            disk.stats.wp_ns += wp_ns;
            disk.stats.read_ns += total_read_ns;
            disk.committed_bytes_since_rss_scan =
                disk.committed_bytes_since_rss_scan.saturating_add(total_bytes);
            crate::metrics::record_disk_commit(total_bytes, wp_ns, total_read_ns, 0, 0);
            if disk.failed {
                return Ok(Err(Errno::EIO));
            }
            return Ok(Ok(()));
        }

        // Synchronous path: drain any earlier queued async commits for this disk first so every
        // earlier commit lands before this barrier, then stream and flush synchronously.
        self.drain_disk(index)?;
        if self.regions[index].disk().is_some_and(|disk| disk.failed) {
            self.commit_runs_buf = runs;
            return Ok(Err(Errno::EIO));
        }
        let done = self.run_copy_task(CopyTask::SyncCommit {
            blocks,
            base,
            runs,
            discards: pending_discards,
            wp_ns,
        })?;
        let (committed, returned_runs) = match done {
            Some((CopyOutcome::Sync(res), runs)) => (res, runs),
            Some((_, _)) => {
                unreachable!("sync commit task returned unexpected outcome")
            }
            None => (Err("it panicked".into()), Vec::new()),
        };
        self.commit_runs_buf = returned_runs;
        let Some(disk) = self.regions[index].disk_mut() else {
            return Err("a disk gone as it committed".into());
        };
        let eager_reclaim = match committed {
            Ok(stats) => {
                disk.commit_gen = disk.commit_gen.saturating_add(1);
                disk.pending_discards.clear();
                disk.stats.add(&stats);
                disk.committed_bytes_since_rss_scan =
                    disk.committed_bytes_since_rss_scan.saturating_add(total_bytes);
                // Only `disk_private_bytes == 0` (eager reclaim mode) runs reclaim synchronously
                // inside `commit_disk_at`; budgeted disks reclaim incrementally off the `fsync()`
                // reply path on `Vm::run` (board 16619).
                disk.private_budget_pages == 0
            }
            Err(err) => {
                log::error!("cladefsd: committing a disk, which fails from now on: {err}");
                disk.failed = true;
                return Ok(Err(Errno::EIO));
            }
        };
        if eager_reclaim {
            if self.active_reclaim.is_some() {
                self.settle_active_reclaim()?;
            }
            self.reclaim_disk_private_sync(index)?;
        }
        if self.regions[index].disk().is_some_and(|disk| disk.failed) {
            return Ok(Err(Errno::EIO));
        }
        Ok(Ok(()))
    }

    /// Drains and harvests async flush outcomes for every attached disk from a disconnected
    /// `CommitWorker` before discarding it so another disk's flush failure is never erased if a
    /// fresh worker is later spawned (board 15528, review 343).
    #[cfg(target_os = "linux")]
    fn discard_dead_committer(&mut self) {
        let Some(worker) = self.committer.take() else {
            return;
        };
        // Mark the dead committer closed before draining so any already-staged partial prefix
        // (`unflushed_group`) rolls back via `BlockDevice::abort_staged()` and its outcome is
        // harvested before discarding the worker (review 858 #5014).
        worker.close_and_drain_blocking();
        for i in 0..self.regions.len() {
            let Some(disk_id) = self.regions[i].disk().map(|d| d.id) else {
                continue;
            };
            match worker.take_outcome(disk_id) {
                Ok(Some(outcome)) => {
                    if let Some(disk) = self.regions[i].disk_mut() {
                        disk.stats.add(&outcome.stats);
                        if let Some(err) = outcome.error {
                            log::error!(
                                "cladefsd: async committing disk {disk_id}, failing disk: {err}"
                            );
                            disk.failed = true;
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    if let Some(disk) = self.regions[i].disk_mut() {
                        disk.failed = true;
                    }
                }
            }
        }
        drop(worker);
    }

    /// Runs `task` on the VM's persistent copy worker while continuing to serve `userfaultfd`
    /// faults (so `process_vm_readv` on unpopulated pages can never deadlock). Returns `Ok(None)`
    /// if the copy worker disconnected/panicked.
    #[cfg(target_os = "linux")]
    fn run_copy_task(
        &mut self,
        task: CopyTask,
    ) -> Result<Option<(CopyOutcome, Vec<Range<u64>>)>, String> {
        let Some(worker) = self.committer.as_ref() else {
            return Ok(None);
        };
        let bell = worker.copy_bell.clone();
        bell.answer();
        if !worker.submit_copy(task) {
            self.discard_dead_committer();
            return Ok(None);
        }
        loop {
            while let Some(fault) = self.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            let recv = match self.committer.as_ref() {
                Some(worker) => worker.try_recv_copy(),
                None => return Ok(None),
            };
            match recv {
                Ok(done) => return Ok(Some(done)),
                Err(TryRecvError::Disconnected) => {
                    self.discard_dead_committer();
                    return Ok(None);
                }
                Err(TryRecvError::Empty) => {}
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Nothing) => {}
                Err(err) => return Err(format!("its faults: {err}")),
            }
        }
    }

    /// Runs [`verify_reclaim_candidates`] on [`DiskReclaimPool`] (isolated from [`DiskCopyPool`],
    /// board 16619) synchronously for eager `disk_private_bytes == 0` reclaim while continuing to
    /// serve `userfaultfd` faults via [`Vm::fault_sync`] (which honors `self.reclaim_wp`; board
    /// 15781, review 842 #4936).
    #[cfg(target_os = "linux")]
    fn run_reclaim_verify_task(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        blocks: CellBlocks,
        base: u64,
        chosen: Vec<(u64, u64, u64, u64)>,
        pending_discards: Vec<Range<u64>>,
    ) -> Result<Option<Result<ReclaimVerified, String>>, String> {
        let peer = self.peer.clone();
        let (bell, done_rx) = self.reclaim_worker.submit(
            pool,
            permit,
            peer,
            blocks,
            base,
            chosen,
            pending_discards,
        )?;
        loop {
            while let Some(fault) = self.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            match done_rx.try_recv() {
                Ok(res) => return Ok(Some(res)),
                Err(TryRecvError::Disconnected) => return Ok(None),
                Err(TryRecvError::Empty) => {}
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Nothing) => {}
                Err(err) => return Err(format!("its faults: {err}")),
            }
        }
    }

    /// Waits for `pred` on the async flush worker's shared state while continuing to serve
    /// `userfaultfd` faults synchronously (respecting any active `self.reclaim_wp` write freeze via
    /// [`Vm::fault_sync`]; review 380 findings 2292 & 2294, review 387 finding 2325, review 842
    /// #4936).
    #[cfg(target_os = "linux")]
    fn wait_for_flush_condition<F>(&mut self, pred: F) -> Result<(), String>
    where
        F: FnMut(&FlushState) -> bool,
    {
        let Some(shared) = self.committer.as_ref().map(CommitWorker::flush_shared) else {
            return Ok(());
        };
        wait_for_flush_with(&shared, pred, |bell| {
            while let Some(fault) = self.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Nothing) => {}
                Err(err) => return Err(format!("its faults: {err}")),
            }
            Ok(())
        })
    }

    /// Applies any completed async flush stats/errors for disk region `index`.
    #[cfg(target_os = "linux")]
    fn harvest_disk_outcomes(&mut self, index: usize) -> Result<(), String> {
        let Some(worker) = self.committer.as_ref() else {
            return Ok(());
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        let Some(outcome) = worker.take_outcome(disk_id)? else {
            return Ok(());
        };
        if let Some(disk) = self.regions[index].disk_mut() {
            disk.stats.add(&outcome.stats);
            if let Some(err) = outcome.error {
                log::error!("cladefsd: async committing disk {disk_id}, failing disk: {err}");
                disk.failed = true;
            }
        }
        Ok(())
    }

    /// Returns true if disk region `index` currently has queued, in-flight, or staged partial
    /// async commits.
    #[cfg(target_os = "linux")]
    fn has_pending_disk_commits(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_pending(disk_id)
    }

    /// Returns true if disk region `index` currently has an entry queued or in flight in
    /// `CommitWorker` (excluding already-staged `unflushed_group` chunks that are already visible
    /// in `BlockDevice::read`, so nested faults inside a multi-chunk `commit_disk_at` can drain
    /// without deadlocking; review 857 #5004).
    #[cfg(target_os = "linux")]
    fn has_queued_or_inflight_disk_commits(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_queued_or_inflight(disk_id)
    }

    /// Returns true if disk region `index` currently has an active in-flight async flush running
    /// on `DiskFlushPool` (`s.in_flight == Some(disk_id)`).
    #[cfg(target_os = "linux")]
    fn has_inflight_disk_flush(&self, index: usize) -> bool {
        let Some(worker) = self.committer.as_ref() else {
            return false;
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return false;
        };
        worker.has_in_flight(disk_id)
    }

    /// Returns sorted, disjoint byte ranges covered by any in-flight or queued async commits for
    /// disk region `index` so reclaim can skip only conflicting ranges without blocking on
    /// continuous writeback elsewhere on the disk (review 851 #4990).
    #[cfg(target_os = "linux")]
    fn pending_disk_commit_ranges(&self, index: usize) -> Vec<Range<u64>> {
        let Some(worker) = self.committer.as_ref() else {
            return Vec::new();
        };
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Vec::new();
        };
        worker.pending_ranges(disk_id)
    }

    /// Drains all queued and in-flight async commits for disk region `index` (while serving
    /// `userfaultfd` faults) and harvests their stats and error state.
    #[cfg(target_os = "linux")]
    fn drain_disk(&mut self, index: usize) -> Result<(), String> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight != Some(disk_id)
                && !s.unflushed_group.contains_key(&disk_id)
                && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        })?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all ALREADY-ENQUEUED and in-flight entries for disk region `index` into
    /// `BlockDevice` WITHOUT waiting for `unflushed_group` (which only clears when a suspended
    /// multi-chunk `commit_disk_at` below us on the stack enqueues its final `flush: true` chunk;
    /// review 857 #5004). Used by `install_backing_page_sync` before `blocks.read(...)`.
    #[cfg(target_os = "linux")]
    fn drain_disk_queued(&mut self, index: usize) -> Result<(), String> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight != Some(disk_id) && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        })?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all queued and in-flight async commits for disk region `index` WITHOUT servicing
    /// `userfaultfd` or `pending_faults`, used when the VMM peer process has already exited during
    /// `detach_disk` (board 15816, review 461 #2942).
    #[cfg(target_os = "linux")]
    fn drain_disk_no_uffd(&mut self, index: usize) -> Result<(), String> {
        let Some(disk_id) = self.regions[index].disk().map(|d| d.id) else {
            return Ok(());
        };
        let Some(worker) = self.committer.as_ref() else {
            return Ok(());
        };
        let shared = worker.flush.clone();
        wait_for_flush_with(
            &shared,
            |s| {
                s.in_flight != Some(disk_id)
                    && !s.unflushed_group.contains_key(&disk_id)
                    && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
            },
            |bell| {
                let _ = bell.wait(100);
                Ok(())
            },
        )?;
        self.harvest_disk_outcomes(index)
    }

    /// Drains all queued and in-flight async commits across every attached disk (while serving
    /// `userfaultfd` faults) and harvests their outcomes.
    #[cfg(target_os = "linux")]
    fn drain_all_disks(&mut self) -> Result<(), String> {
        if self.committer.is_none() {
            return Ok(());
        }
        self.wait_for_flush_condition(|s| {
            s.in_flight.is_none() && s.unflushed_group.is_empty() && s.queue.is_empty()
        })?;
        for index in 0..self.regions.len() {
            if self.regions[index].disk().is_some() {
                self.harvest_disk_outcomes(index)?;
            }
        }
        Ok(())
    }

    /// Drains any remaining async commits blocking on the flush worker when the VM process has
    /// already gone (`self.gone == true`), harvesting final stats before `Disk::drop` logs them.
    #[cfg(target_os = "linux")]
    fn finish_disk_commits(&mut self) {
        let Some(worker) = self.committer.as_ref() else {
            return;
        };
        worker.drain_blocking();
        for index in 0..self.regions.len() {
            let _ = self.harvest_disk_outcomes(index);
        }
    }

    /// Probes `chosen` `Entry::Lazy` replacements against `self.budget.windows`, returning
    /// `(kept, dropped)` where `kept` is guaranteed not to exceed `self.budget.windows` without
    /// modifying `self.regions[index].layout`.
    #[cfg(target_os = "linux")]
    fn fit_reclaim_budget(
        &mut self,
        index: usize,
        chosen: Vec<(u64, u64, u64, u64)>,
    ) -> (Vec<(u64, u64, u64, u64)>, Vec<(u64, u64, u64, u64)>) {
        if chosen.is_empty() {
            return (chosen, Vec::new());
        }
        let (probe, _) = lazy_entries_for(&chosen);
        let steps = self.lay_out(index, &probe);
        let within = self.mappings(true) <= self.budget.windows;
        self.regions[index].layout.undo(steps);
        if within {
            return (chosen, Vec::new());
        }
        // Group into contiguous spans and keep only spans that fit within `budget.windows`.
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        let mut all_steps = Vec::new();
        let mut i = 0;
        while i < chosen.len() {
            let mut j = i + 1;
            while j < chosen.len() && chosen[j - 1].2 == chosen[j].1 {
                j += 1;
            }
            let span_entry =
                [Entry::Lazy { offset: chosen[i].1, len: chosen[j - 1].2 - chosen[i].1 }];
            let steps = self.lay_out(index, &span_entry);
            if self.mappings(true) <= self.budget.windows {
                all_steps.extend(steps);
                kept.extend_from_slice(&chosen[i..j]);
            } else {
                self.regions[index].layout.undo(steps);
                dropped.extend_from_slice(&chosen[i..j]);
            }
            i = j;
        }
        self.regions[index].layout.undo(all_steps);
        (kept, dropped)
    }

    /// Whether host memory or this VM's own cgroup is currently under memory pressure warranting
    /// `F_DISK` private-page reclaim (board 15816).
    #[cfg(target_os = "linux")]
    fn disk_private_reclaim_pressured(&mut self) -> bool {
        if crate::governor::disk_reclaim_pressured_on(self.tenant.daemon()) {
            return true;
        }
        if self.peer.is_self() {
            return false;
        }
        const CGROUP_PRESSURE_TTL: Duration = Duration::from_millis(250);
        let now = Instant::now();
        if let Some((at, pressured)) = self.cgroup_pressure_cache
            && now.saturating_duration_since(at) < CGROUP_PRESSURE_TTL
        {
            return pressured;
        }
        let pressured = crate::governor::pid_cgroup_pressured(self.peer.pid());
        self.cgroup_pressure_cache = Some((now, pressured));
        pressured
    }

    /// Waits fairly for a capacity-bounded [`DiskReclaimPermit`] (used only by synchronous eager
    /// `private_budget_pages == 0` reclaim) via a cancellable FIFO waiter woken through `Bell`
    /// alongside UFFD faults, so neither background VMs nor fault stalls can starve an eager
    /// `fsync()` or leak a permit on error (review 849 #4976, review 851 #4991).
    #[cfg(target_os = "linux")]
    fn wait_for_reclaim_permit(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
    ) -> Result<DiskReclaimPermit, String> {
        let bell = self.reclaim_worker.ensure_bell()?;
        bell.answer();
        let mut waiter = match pool.acquire_or_register_waiter(bell.clone()) {
            Ok(permit) => return Ok(permit),
            Err(waiter) => waiter,
        };
        loop {
            if let Some(permit) = waiter.try_take() {
                return Ok(permit);
            }
            while let Some(fault) = self.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Nothing) => {}
                Err(err) => return Err(format!("its faults: {err}")),
            }
        }
    }

    /// Executes one bounded UFFD-WP verify-and-remap batch for `chosen` victim nodes on disk
    /// region `index`, assuming disk `index`'s commit queue is paused and `inflight_faults` +
    /// disk `index`'s async flush queue are empty.
    ///
    /// Returns `(reclaimed_nodes, reclaimed_pages, stop_pass)` where `stop_pass` is `true` only
    /// when the disk failed or the verification worker disconnected (an unfittable batch returns
    /// `stop_pass = false` so the pass can advance to later reclaimable candidates; review 849
    /// #4973).
    #[cfg(target_os = "linux")]
    fn execute_reclaim_batch(
        &mut self,
        index: usize,
        mut chosen: Vec<(u64, u64, u64, u64)>,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
    ) -> Result<(u64, u64, bool), String> {
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let (chosen, dropped) = self.fit_reclaim_budget(index, chosen);
        if !dropped.is_empty()
            && let Some(disk) = self.regions[index].disk_mut()
        {
            let skip_gen = disk.next_lru_gen();
            for (node, _, _, _) in dropped {
                disk.note_touched_node(node, skip_gen);
            }
        }
        if chosen.is_empty() {
            // Advance past this unfittable batch rather than stopping the entire pass so later
            // candidates that fit 1-for-1 within `budget.windows` are still reclaimed (review 849
            // #4973).
            return Ok((0, 0, false));
        }
        let Some(blocks) =
            self.regions[index].disk().filter(|d| !d.failed).map(|d| d.blocks.clone())
        else {
            return Ok((0, 0, true));
        };
        let pending_discards = self.effective_pending_discards(index).to_vec();
        let base = self.regions[index].described.base_host_virt_addr;
        // Freeze candidate victim nodes with UFFD-WP before verifying via `pagemap` + `peer.read`
        // (on `DiskReclaimPool`, off the `Vm::run` UFFD thread and isolated from `DiskCopyPool`;
        // board 15781, board 16619) that every present/swapped anonymous page matches the
        // committed `BlockDevice` image. Any uncommitted `pwrite` or un-msynced `mmap(MAP_SHARED)`
        // write causes the node to be skipped and unprotected, while any post-WP write stalls in
        // UFFD until `mremap(Entry::Lazy)` + `uffd.wake` retries it on the new lazy VMA.
        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        for r in &protect_ranges {
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                self.uffd()
                    .register_wp(base + uz.start, uz.end - uz.start)
                    .map_err(|err| format!("registering reclaim {:#x}: {err}", base + uz.start))?;
            }
            self.uffd()
                .writeprotect(base + r.start, r.end - r.start, true)
                .map_err(|err| format!("protecting reclaim {:#x}: {err}", base + r.start))?;
        }
        self.reclaim_wp = Some(ReclaimWpState { base, protect_ranges, deferred_wp: Vec::new() });
        let verify_result =
            self.run_reclaim_verify_task(pool, permit, blocks, base, chosen, pending_discards);
        let ReclaimWpState { protect_ranges, deferred_wp, .. } =
            self.reclaim_wp.take().expect("reclaim_wp set above");
        let verified = match verify_result {
            Ok(Some(Ok(verified))) => verified,
            other => {
                // Best-effort release of UFFD-WP before propagating or skipping so no guest vCPU
                // stays wedged on `protect_ranges`.
                for r in &protect_ranges {
                    let _ = self.uffd().writeprotect(base + r.start, r.end - r.start, false);
                    for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                        let _ = self.uffd().unregister(base + uz.start, uz.end - uz.start);
                    }
                }
                for fault in deferred_wp.into_iter().rev() {
                    self.pending_faults.push_front(fault);
                }
                return match other {
                    Ok(Some(Err(err))) => Err(err),
                    Ok(None) => Ok((0, 0, true)),
                    Err(err) => Err(err),
                    Ok(Some(Ok(_))) => unreachable!(),
                };
            }
        };
        let mut clean = verified.clean;
        let mut skipped = Vec::with_capacity(verified.modified.len());
        if !verified.modified.is_empty() {
            let modified_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
            for (node, range) in verified.modified {
                if let (Some(disk), Some(touch_gen)) =
                    (self.regions[index].disk_mut(), modified_gen)
                {
                    disk.note_touched_node(node, touch_gen);
                }
                skipped.push(range);
            }
        }
        // Re-check `fit_reclaim_budget` unconditionally whenever `!clean.is_empty()`: skipping
        // dirty victims may split a contiguous range, AND a concurrent sync fault on another disk
        // during `run_reclaim_verify_task` may have consumed window VMA budget (review 842 #4936,
        // review 849 #4973).
        if !clean.is_empty() {
            let (fit, over_budget) = self.fit_reclaim_budget(index, clean);
            clean = fit;
            if !over_budget.is_empty() {
                let skip_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
                for (node, start, end, _) in over_budget {
                    if let (Some(disk), Some(touch_gen)) =
                        (self.regions[index].disk_mut(), skip_gen)
                    {
                        disk.note_touched_node(node, touch_gen);
                    }
                    skipped.push(start..end);
                }
            }
        }
        for r in &skipped {
            self.uffd()
                .writeprotect(base + r.start, r.end - r.start, false)
                .map_err(|err| format!("unprotecting skipped {:#x}: {err}", base + r.start))?;
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                self.uffd().unregister(base + uz.start, uz.end - uz.start).map_err(|err| {
                    format!("unregistering skipped {:#x}: {err}", base + uz.start)
                })?;
            }
        }
        let mut reclaimed_pages = 0u64;
        let reclaimed_nodes = clean.len() as u64;
        if !clean.is_empty() {
            let (entries, ranges) = lazy_entries_for(&clean);
            bucket_cell::buggify::probe("fdisk_reclaim_ran");
            drop(self.lay_out(index, &entries));
            self.send_map(index, entries, &[])?;
            let region = &mut self.regions[index];
            for &(node, start, end, page_count) in &clean {
                cut(&mut region.pieces, start, end);
                if let Some(disk) = region.disk_mut() {
                    drop(disk.nodes.remove(&node));
                    disk.add_lazy(start..end);
                    disk.node_last_gen.remove(&node);
                }
                reclaimed_pages += page_count;
            }
            for fault in deferred_wp.into_iter().rev() {
                self.pending_faults.push_front(fault);
            }
            // Any WP fault queued while `send_map` ran for a reclaimed range is stale. `mremap`
            // with `MREMAP_FIXED` does not wake threads sleeping in `ctx->fault_wqh` /
            // `fault_pending_wqh`, so wake every reclaimed range explicitly so faulting vCPUs retry
            // on the new `Entry::Lazy` VMA instead of hanging forever.
            self.pending_faults.retain(|fault| {
                if !fault.wp {
                    return true;
                }
                let Some(off) = fault.address.checked_sub(base) else {
                    return true;
                };
                !ranges.iter().any(|r| r.contains(&off))
            });
            for r in &ranges {
                self.uffd()
                    .wake(base + r.start, r.end - r.start)
                    .map_err(|err| format!("waking reclaimed {:#x}: {err}", base + r.start))?;
            }
        } else {
            for fault in deferred_wp.into_iter().rev() {
                self.pending_faults.push_front(fault);
            }
        }
        Ok((reclaimed_nodes, reclaimed_pages, false))
    }

    /// Eager synchronous reclaim used only when `disk.private_budget_pages == 0` (every clean
    /// private node reclaimed before `commit_disk_at` returns).
    #[cfg(target_os = "linux")]
    fn reclaim_disk_private_sync(&mut self, index: usize) -> Result<(), String> {
        let t0 = Instant::now();
        let ps = page_size();
        let (nb, disk_size, start_vq_gen) = {
            let Some(disk) = self.regions[index].disk_mut() else {
                return Ok(());
            };
            disk.last_rss_scan = Some(t0);
            disk.committed_bytes_since_rss_scan = 0;
            disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
            let start_vq_gen = disk.vq_fast_commit_gen.load(Ordering::Acquire);
            (node_bytes(&disk.blocks), disk.size, start_vq_gen)
        };
        let priv_runs = self.scan_materialized_private(index, disk_size)?;
        let mut total_private_pages = 0u64;
        let mut node_pages: HashMap<u64, u64> = HashMap::new();
        for r in priv_runs {
            let mut at = r.start;
            while at < r.end {
                let node = at / nb;
                let node_end = ((node + 1) * nb).min(r.end);
                let pages = (node_end - at) / ps;
                total_private_pages += pages;
                *node_pages.entry(node).or_default() += pages;
                at = node_end;
            }
        }
        if total_private_pages == 0 {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_backlog = false;
                disk.empty_scan_vq_gen = disk.empty_scan_vq_gen.max(start_vq_gen);
            }
            self.refresh_vq_fast_path(index);
            return Ok(());
        }
        // Fence: drain any queued async `Ordered` commits on disk `index` before reading
        // `blocks.read_no_fill(...)` and arming `protect_ranges` (board 15781, review 842 #4936).
        bucket_cell::buggify::maybe_yield_sync("mem::reclaim_disk_private");
        self.drain_disk(index)?;
        let Some(disk) = self.regions[index].disk() else {
            return Ok(());
        };
        if disk.failed {
            return Ok(());
        }
        let mut chosen: Vec<(u64, u64, u64, u64)> = node_pages
            .into_iter()
            .filter_map(|(node, pages)| {
                let start = node * nb;
                let end = ((node + 1) * nb).min(disk_size);
                if start >= end
                    || disk.is_lazy(start)
                    || disk.dirty.range(start..end).next().is_some()
                {
                    return None;
                }
                Some((node, start, end, pages))
            })
            .collect();
        if chosen.is_empty() {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_backlog = false;
            }
            self.refresh_vq_fast_path(index);
            return Ok(());
        }
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let pool = DiskReclaimPool::global()?;
        let permit = self.wait_for_reclaim_permit(&pool)?;
        let res = self.execute_reclaim_batch(index, chosen, &pool, permit);
        let (reclaimed_nodes, reclaimed_pages, early_err) = match res {
            Ok((nodes, pages, _)) => (nodes, pages, None),
            Err(err) => (0, 0, Some(err)),
        };
        if let Some(disk) = self.regions[index].disk_mut() {
            let elapsed = t0.elapsed().as_nanos() as u64;
            disk.last_rss_scan = Some(Instant::now());
            if reclaimed_nodes > 0 {
                disk.stats.reclaimed_nodes += reclaimed_nodes;
                disk.stats.reclaimed_pages += reclaimed_pages;
                disk.stats.reclaim_ns += elapsed;
                crate::metrics::record_disk_reclaim(reclaimed_nodes, reclaimed_pages * ps, elapsed);
            }
            disk.reclaim_backlog = false;
        }
        self.refresh_vq_fast_path(index);
        if let Some(err) = early_err {
            return Err(err);
        }
        Ok(())
    }

    /// Selects the next disk eligible for incremental background private-page reclaim on `Vm::run`,
    /// preferring a disk that already has a ready [`ReclaimState`] in progress and rotating across
    /// attached disks starting at `self.next_reclaim_region` so a continuously-due first disk
    /// cannot starve later disks and a draining disk waiting on cold faults or pending flushes
    /// does not block other disks (board 16619, review 849 #4970/#4974).
    #[cfg(target_os = "linux")]
    fn next_reclaim_disk(&self) -> Option<usize> {
        let n = self.regions.len();
        if n == 0 {
            return None;
        }
        let start = self.next_reclaim_region % n;
        let has_cold_faults =
            !self.inflight_faults.is_empty() || !self.deferred_cold_faults.is_empty();
        for off in 0..n {
            let idx = (start + off) % n;
            if let Some(d) = self.regions[idx].disk()
                && !d.failed
                && d.private_budget_pages > 0
            {
                let ready = match &d.reclaim_state {
                    Some(ReclaimState::Scanning(_)) => true,
                    Some(ReclaimState::Draining(pass)) => {
                        !has_cold_faults
                            && (!self.has_inflight_disk_flush(idx)
                                || pass.flush_defer_since.is_none()
                                || pass.flush_defer_expired())
                    }
                    None => false,
                };
                if ready {
                    return Some(idx);
                }
            }
        }
        for off in 0..n {
            let idx = (start + off) % n;
            if self.regions[idx].disk().is_some_and(|d| {
                !d.failed
                    && d.private_budget_pages > 0
                    && d.reclaim_state.is_none()
                    && (d.commit_gen > 0
                        || d.vq_fast_commit_gen.load(Ordering::Acquire) > d.empty_scan_vq_gen)
                    && d.rss_scan_due()
            }) {
                return Some(idx);
            }
        }
        None
    }

    /// True when any non-failed disk currently has an in-progress [`ReclaimState`] or an
    /// asynchronous verification job in flight on [`DiskReclaimPool`] (review 842 #4936,
    /// review 849 #4970, board 16661).
    #[cfg(target_os = "linux")]
    fn has_active_reclaim(&self) -> bool {
        self.active_reclaim.is_some()
            || self.regions.iter().any(|r| {
                r.disk().is_some_and(|d| {
                    !d.failed && d.private_budget_pages > 0 && d.reclaim_state.is_some()
                })
            })
    }

    /// Best-effort releases UFFD-WP on `wp.protect_ranges`, clears `fp.reclaim_protected`, and
    /// re-queues `wp.deferred_wp` onto `self.pending_faults` so no guest vCPU stays wedged if a
    /// reclaim batch aborts or errors.
    #[cfg(target_os = "linux")]
    fn release_reclaim_wp_and_vq(&mut self, index: usize, base: u64, wp: ReclaimWpState) {
        let ReclaimWpState { protect_ranges, deferred_wp, .. } = wp;
        for r in &protect_ranges {
            let _ = self.uffd().writeprotect(base + r.start, r.end - r.start, false);
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                let _ = self.uffd().unregister(base + uz.start, uz.end - uz.start);
            }
        }
        self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
        for fault in deferred_wp.into_iter().rev() {
            self.pending_faults.push_front(fault);
        }
    }

    /// True when committing `guest_runs`/`sync` on disk `index` conflicts with an active
    /// [`ActiveReclaimVerify`] on that same disk and must wait for it to finish (board 16661,
    /// board 16673, review 857 #5008).
    #[cfg(target_os = "linux")]
    fn commit_conflicts_with_active_reclaim(
        &self,
        index: usize,
        guest_runs: Option<&[Range<u64>]>,
        sync: bool,
    ) -> bool {
        let Some(active) = self.active_reclaim.as_ref() else {
            return false;
        };
        if active.index != index {
            return false;
        }
        let Some(disk) = self.regions[index].disk() else {
            return false;
        };
        if guest_runs.is_none()
            || sync
            || disk.private_budget_pages == 0
            || !disk.pending_discards.is_empty()
        {
            return true;
        }
        let Some(wp) = self.reclaim_wp.as_ref() else {
            return true;
        };
        let ps = page_size();
        if disk.dirty.iter().any(|&p| ranges_overlap(&wp.protect_ranges, p..p.saturating_add(ps))) {
            return true;
        }
        guest_runs
            .is_some_and(|rs| rs.iter().any(|r| ranges_overlap(&wp.protect_ranges, r.clone())))
    }

    /// True when `slow` should be parked in `self.deferred_reclaim_ops` instead of stalling
    /// `Vm::run` on `settle_active_reclaim`, preserving strict FIFO ordering on the reclaiming
    /// disk while letting unrelated disks proceed immediately (review 857 #5008).
    #[cfg(target_os = "linux")]
    fn vq_slow_conflicts_with_active_reclaim(&self, slow: &VqSlowCommit) -> bool {
        let Some(active) = self.active_reclaim.as_ref() else {
            return false;
        };
        if slow.region_index != active.index {
            return false;
        }
        if !self.deferred_reclaim_ops.is_empty() {
            return true;
        }
        let Some(disk) = self.regions.get(active.index).and_then(|r| r.disk()) else {
            return false;
        };
        if slow.expected_disk_id.is_some_and(|id| id != disk.id)
            || disk.read_only
            || disk.failed
            || disk.blocks.cell().halted().is_some()
        {
            return false;
        }
        self.commit_conflicts_with_active_reclaim(active.index, Some(&slow.runs), false)
    }

    /// True when window request `req` should be parked in `self.deferred_reclaim_ops` until the
    /// active reclaim verification on its disk completes (review 857 #5008).
    #[cfg(target_os = "linux")]
    fn window_conflicts_with_active_reclaim(&self, req: &window::Request) -> bool {
        let Some(active) = self.active_reclaim.as_ref() else {
            return false;
        };
        if self.window_of(&req.device) != Some(active.index) {
            return false;
        }
        if matches!(req.change, window::Change::DetachDisk) && self.peer.has_exited() {
            return false;
        }
        if !self.deferred_reclaim_ops.is_empty() {
            return true;
        }
        let Some(disk) = self.regions[active.index].disk() else {
            return false;
        };
        if !Arc::ptr_eq(disk.blocks.cell(), &req.cell) {
            return false;
        }
        match &req.change {
            window::Change::Disk { .. } => false,
            window::Change::ResizeDisk { .. }
            | window::Change::Discard { .. }
            | window::Change::DetachDisk => true,
            window::Change::Commit { runs, sync } => {
                if disk.read_only || disk.failed {
                    return false;
                }
                self.commit_conflicts_with_active_reclaim(active.index, runs.as_deref(), *sync)
            }
        }
    }

    /// True when `change` is a device-wide window barrier that must block same-disk `Plan::Fast`
    /// VQ commits while parked in `self.deferred_reclaim_ops` (review 864 #5069).
    #[cfg(target_os = "linux")]
    fn window_is_device_barrier(change: &window::Change) -> bool {
        !matches!(change, window::Change::Commit { runs: Some(_), sync: false })
    }

    /// Recomputes `fp.barrier_parked` (and clears `fp.reclaim_protected` once no reclaim or parked
    /// range-scoped window commit remains for a queue) after replaying or discarding entries from
    /// `self.deferred_reclaim_ops` (review 864 #5069).
    #[cfg(target_os = "linux")]
    fn refresh_vq_parked_barriers(&self) {
        let active_index = self.active_reclaim.as_ref().map(|a| a.index);
        for q in &self.commit_queues {
            let has_barrier = self.deferred_reclaim_ops.iter().any(|op| {
                matches!(
                    op,
                    DeferredReclaimOp::Window(req)
                        if self.window_of(&req.device) == Some(q.region_index)
                            && Self::window_is_device_barrier(&req.change)
                )
            });
            let clear_ranges = active_index != Some(q.region_index)
                && !self.deferred_reclaim_ops.iter().any(|op| {
                    matches!(
                        op,
                        DeferredReclaimOp::Window(req)
                            if self.window_of(&req.device) == Some(q.region_index)
                                && matches!(
                                    req.change,
                                    window::Change::Commit { runs: Some(_), sync: false }
                                )
                    )
                });
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            let mut changed = false;
            if fp.barrier_parked != has_barrier {
                fp.barrier_parked = has_barrier;
                changed = true;
            }
            if clear_ranges && !fp.reclaim_protected.is_empty() {
                fp.reclaim_protected.clear();
                changed = true;
            }
            if changed {
                fp.epoch = fp.epoch.wrapping_add(1);
            }
        }
    }

    /// Parks a conflicting request in `self.deferred_reclaim_ops`, publishes any parked device
    /// barrier (or range-scoped commit spans) to the region's VQ fast path so later `Plan::Fast`
    /// commits cannot overtake it (review 864 #5069), and notifies test hooks deterministically
    /// (review 857 #5008, review 858 #5017).
    #[cfg(target_os = "linux")]
    fn park_deferred_reclaim_op(&mut self, op: DeferredReclaimOp) {
        if let DeferredReclaimOp::Window(ref req) = op
            && let Some(region_index) = self.window_of(&req.device)
            && let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index)
        {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if Self::window_is_device_barrier(&req.change) {
                fp.barrier_parked = true;
                fp.epoch = fp.epoch.wrapping_add(1);
            } else if let window::Change::Commit { runs: Some(runs), sync: false } = &req.change {
                if !runs.is_empty() {
                    union_ranges_bulk(&mut fp.reclaim_protected, runs);
                    fp.epoch = fp.epoch.wrapping_add(1);
                }
            }
        }
        #[cfg(test)]
        let notify_base = self.active_reclaim.as_ref().map(|a| a.base);
        self.deferred_reclaim_ops.push_back(op);
        #[cfg(test)]
        if let Some(base) = notify_base {
            test_hooks::notify_reclaim_op_parked(base);
        }
    }

    /// Rejects any parked slow-path VQ requests for `region_index` sitting in
    /// `self.deferred_reclaim_ops` while preserving FIFO order for all other parked entries,
    /// ensuring `revoke_commit_queue` / `join_stopped_commit_queue` never wait on a parked slow
    /// request belonging to the revoked worker (review 858 #5012).
    #[cfg(target_os = "linux")]
    fn reject_deferred_vq_slow_for_region(&mut self, region_index: usize, errno: Errno) {
        if self.deferred_reclaim_ops.is_empty() {
            return;
        }
        let mut kept = std::collections::VecDeque::with_capacity(self.deferred_reclaim_ops.len());
        while let Some(op) = self.deferred_reclaim_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) if slow.region_index == region_index => {
                    slow.reply(Err(errno));
                }
                other => kept.push_back(other),
            }
        }
        self.deferred_reclaim_ops = kept;
    }

    /// Drains all parked conflicting requests in FIFO order once `self.active_reclaim` has
    /// finished (used before global barriers such as `persist`, `handle_swap`, and commit-queue
    /// control so a parked `CommitVqWorker` unblocks before `VqWorkerCtrl::Sync`/`Detach`;
    /// review 857 #5008, review 858 #5012).
    #[cfg(target_os = "linux")]
    fn drain_deferred_reclaim_ops(&mut self) -> Result<(), String> {
        debug_assert!(self.active_reclaim.is_none());
        while let Some(op) = self.deferred_reclaim_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) => self.serve_vq_slow_commit(slow)?,
                DeferredReclaimOp::Window(req) => self.serve_window(req)?,
            }
            self.refresh_vq_parked_barriers();
        }
        Ok(())
    }

    /// Drops an active async reclaim job on a confirmed dead peer (without issuing UFFD/map RPCs)
    /// and closes `userfaultfd` BEFORE waiting for the verification worker thread to exit and drop
    /// its `CellBlocks`/`Peer` handles so a worker blocked inside `process_vm_readv` ->
    /// `handle_userfault` on the dead peer's `mm` unblocks immediately instead of deadlocking
    /// `detach_disk` (board 15524, board 16661, review 864 #5068).
    #[cfg(target_os = "linux")]
    fn discard_active_reclaim_on_dead_peer(&mut self) {
        self.gone.store(true, Ordering::Release);
        let _ = std::mem::replace(&mut self.filling, Filling::Eager);
        self.pending_faults.clear();
        let active_index = self.active_reclaim.take().map(|a| a.index);
        if let Some(index) = active_index {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
        }
        self.reclaim_wp = None;
        self.reclaim_worker.wait_idle();
        // `self.gone` is now true so `Vm::run` will exit immediately after this dead-peer detach
        // replies; fail parked and buffered window requests and release their `Arc<OpenCell>`
        // handles BEFORE replying to `detach_disk` instead of holding them until `Vm::drop`
        // (review 867 #5096).
        while let Some(op) = self.deferred_reclaim_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) => {
                    let err = if active_index == Some(slow.region_index) {
                        Errno::EINVAL
                    } else {
                        Errno::EIO
                    };
                    slow.reply(Err(err));
                }
                DeferredReclaimOp::Window(req) => {
                    release_cell_async(&self.runtime, req.cell);
                    let _ = req.answer.send(Err(Errno::EIO));
                }
            }
        }
        while let Some(req) = self.pending_windows.pop_front() {
            release_cell_async(&self.runtime, req.cell);
            let _ = req.answer.send(Err(Errno::EIO));
        }
        self.refresh_vq_parked_barriers();
    }

    /// Non-blocking poll for a completed top-level asynchronous [`ActiveReclaimVerify`] job on
    /// `Vm::run`. Returns `Ok(true)` when a completed verification was harvested and applied.
    #[cfg(target_os = "linux")]
    fn poll_active_reclaim(&mut self) -> Result<bool, String> {
        let result = {
            let Some(active) = self.active_reclaim.as_ref() else {
                return Ok(false);
            };
            match active.done_rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Disconnected) => None,
                Err(TryRecvError::Empty) => return Ok(false),
            }
        };
        let active = self.active_reclaim.take().expect("active_reclaim checked Some above");
        let wp = self.reclaim_wp.take().expect("reclaim_wp set whenever active_reclaim is Some");
        self.finish_active_reclaim(active, wp, result)?;
        Ok(true)
    }

    /// Synchronously waits for any active asynchronous [`ActiveReclaimVerify`] job to finish
    /// (while servicing UFFD faults via `fault_sync` respecting `self.reclaim_wp`), applies its
    /// remap/unprotect, and drains any parked conflicting ops before a conflicting barrier
    /// operation proceeds (board 16661, board 16673, review 857 #5008).
    #[cfg(target_os = "linux")]
    fn settle_active_reclaim(&mut self) -> Result<(), String> {
        if let Some(active) = self.active_reclaim.take() {
            let bell = self.bell.clone();
            let waited: Result<Option<Result<ReclaimVerified, String>>, String> = (|| loop {
                while let Some(fault) = self.pending_faults.pop_front() {
                    self.fault_sync(fault)?;
                }
                match active.done_rx.try_recv() {
                    Ok(res) => return Ok(Some(res)),
                    Err(TryRecvError::Disconnected) => return Ok(None),
                    Err(TryRecvError::Empty) => {}
                }
                if self.peer.has_exited() {
                    return Err("peer exited while settling active reclaim".into());
                }
                match self.uffd().next(100, Some(bell.fd())) {
                    Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                    Ok(Next::Also) => bell.answer(),
                    Ok(Next::Nothing) => {}
                    Err(err) => return Err(format!("its faults: {err}")),
                }
            })();
            // Re-ring `self.bell` so any unrelated event that shared `self.bell` while we settled
            // is still observed promptly by `Vm::run`.
            bell.ring();
            let wp =
                self.reclaim_wp.take().expect("reclaim_wp set whenever active_reclaim is Some");
            let verify_result = match waited {
                Ok(res) => res,
                Err(err) => {
                    self.release_reclaim_wp_and_vq(active.index, active.base, wp);
                    return Err(err);
                }
            };
            self.finish_active_reclaim(active, wp, verify_result)?;
        }
        self.drain_deferred_reclaim_ops()
    }

    /// Completes an asynchronous [`ActiveReclaimVerify`] batch: unprotects modified/over-budget
    /// nodes, remaps clean nodes to `Entry::Lazy`, atomically updates `CommitVqWorker`'s cached
    /// `lazy_ranges` and clears `reclaim_protected`, wakes deferred WP faults, and advances or
    /// finishes the disk's [`ReclaimPass`] (board 16661, board 16673).
    #[cfg(target_os = "linux")]
    fn finish_active_reclaim(
        &mut self,
        active: ActiveReclaimVerify,
        wp: ReclaimWpState,
        verify_result: Option<Result<ReclaimVerified, String>>,
    ) -> Result<(), String> {
        let ActiveReclaimVerify { index, disk_id, base, mut pass, started, max_batches, .. } =
            active;
        let ps = page_size();
        let still_same_disk =
            self.regions[index].disk().is_some_and(|d| d.id == disk_id && !d.failed);
        if !still_same_disk {
            self.release_reclaim_wp_and_vq(index, base, wp);
            return Ok(());
        }
        let verified = match verify_result {
            Some(Ok(verified)) => verified,
            other => {
                self.release_reclaim_wp_and_vq(index, base, wp);
                pass.work_ns = pass.work_ns.saturating_add(started.elapsed().as_nanos() as u64);
                pass.batches_done += 1;
                if let Some(disk) = self.regions[index].disk_mut() {
                    finish_reclaim_pass(disk, pass, ps);
                }
                self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
                return match other {
                    Some(Err(err)) => Err(err),
                    None => Ok(()),
                    Some(Ok(_)) => unreachable!(),
                };
            }
        };
        let ReclaimWpState { deferred_wp, .. } = wp;
        let mut clean = verified.clean;
        let mut skipped = Vec::with_capacity(verified.modified.len());
        if !verified.modified.is_empty() {
            let modified_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
            for (node, range) in verified.modified {
                if let (Some(disk), Some(touch_gen)) =
                    (self.regions[index].disk_mut(), modified_gen)
                {
                    disk.note_touched_node(node, touch_gen);
                }
                skipped.push(range);
            }
        }
        // Re-check `fit_reclaim_budget` unconditionally whenever `!clean.is_empty()`: skipping
        // dirty victims may split a contiguous range, AND concurrent faults/commits while
        // verification ran asynchronously may have consumed window VMA budget (review 842 #4936,
        // review 849 #4973, board 16661).
        if !clean.is_empty() {
            let (fit, over_budget) = self.fit_reclaim_budget(index, clean);
            clean = fit;
            if !over_budget.is_empty() {
                let skip_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
                for (node, start, end, _) in over_budget {
                    if let (Some(disk), Some(touch_gen)) =
                        (self.regions[index].disk_mut(), skip_gen)
                    {
                        disk.note_touched_node(node, touch_gen);
                    }
                    skipped.push(start..end);
                }
            }
        }
        for r in &skipped {
            if let Err(err) = self
                .uffd()
                .writeprotect(base + r.start, r.end - r.start, false)
                .map_err(|err| format!("unprotecting skipped {:#x}: {err}", base + r.start))
            {
                self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                for fault in deferred_wp.into_iter().rev() {
                    self.pending_faults.push_front(fault);
                }
                return Err(err);
            }
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                if let Err(err) = self
                    .uffd()
                    .unregister(base + uz.start, uz.end - uz.start)
                    .map_err(|err| format!("unregistering skipped {:#x}: {err}", base + uz.start))
                {
                    self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                    for fault in deferred_wp.into_iter().rev() {
                        self.pending_faults.push_front(fault);
                    }
                    return Err(err);
                }
            }
        }
        let mut reclaimed_pages = 0u64;
        let reclaimed_nodes = clean.len() as u64;
        if !clean.is_empty() {
            let (entries, ranges) = lazy_entries_for(&clean);
            bucket_cell::buggify::probe("fdisk_reclaim_ran");
            drop(self.lay_out(index, &entries));
            if let Err(err) = self.send_map(index, entries, &[]) {
                self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                for fault in deferred_wp.into_iter().rev() {
                    self.pending_faults.push_front(fault);
                }
                return Err(err);
            }
            let region = &mut self.regions[index];
            for &(node, start, end, page_count) in &clean {
                cut(&mut region.pieces, start, end);
                if let Some(disk) = region.disk_mut() {
                    drop(disk.nodes.remove(&node));
                    disk.add_lazy(start..end);
                    disk.node_last_gen.remove(&node);
                }
                reclaimed_pages += page_count;
            }
            // Atomically record reclaimed `ranges` in `CommitVqWorker`'s cached `lazy_ranges` AND
            // clear `reclaim_protected` under one lock so no fast-path commit can race the remap.
            self.clear_vq_reclaim_protected_and_add_lazy(index, &ranges);
            for fault in deferred_wp.into_iter().rev() {
                self.pending_faults.push_front(fault);
            }
            self.pending_faults.retain(|fault| {
                if !fault.wp {
                    return true;
                }
                let Some(off) = fault.address.checked_sub(base) else {
                    return true;
                };
                !ranges_overlap(&ranges, off..off.saturating_add(1))
            });
            for r in &ranges {
                self.uffd()
                    .wake(base + r.start, r.end - r.start)
                    .map_err(|err| format!("waking reclaimed {:#x}: {err}", base + r.start))?;
            }
        } else {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            for fault in deferred_wp.into_iter().rev() {
                self.pending_faults.push_front(fault);
            }
        }
        pass.work_ns = pass.work_ns.saturating_add(started.elapsed().as_nanos() as u64);
        pass.batches_done += 1;
        pass.reclaimed_nodes += reclaimed_nodes;
        pass.reclaimed_pages += reclaimed_pages;
        pass.remaining = pass.remaining.saturating_sub(reclaimed_pages);
        if let Some(disk) = self.regions[index].disk_mut() {
            let keep_going = !disk.failed
                && pass.remaining > pass.target
                && pass.cursor < pass.candidates.len()
                && pass.batches_done < max_batches;
            if keep_going {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            } else {
                finish_reclaim_pass(disk, pass, ps);
            }
        }
        if self.regions[index].disk().is_none_or(|d| d.reclaim_state.is_none()) {
            self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
        }
        // Unblock any WP faults deferred on skipped nodes immediately instead of waiting across
        // multiple `Vm::run` turns, without synchronously blocking on non-WP cold missing faults
        // that may have arrived behind them during `send_map`.
        while self.pending_faults.front().is_some_and(|fault| fault.wp) {
            let fault = self.pending_faults.pop_front().expect("checked front");
            self.fault_sync(fault)?;
        }
        Ok(())
    }

    /// Advances background private-page reclaim on disk region `index` by either one bounded
    /// `PAGEMAP_SCAN` slice ([`MAX_RECLAIM_SCAN_BYTES_PER_TURN`]) or starting one bounded
    /// asynchronous UFFD-WP verification batch on [`DiskReclaimPool`] with range-scoped
    /// `fp.reclaim_protected` (never pausing disjoint `F_COMMIT_VQ` commits on the same disk or
    /// blocking `Vm::run` for unrelated-disk commits; board 16619, board 16661, board 16673).
    #[cfg(target_os = "linux")]
    fn step_reclaim_disk_private(&mut self, index: usize) -> Result<bool, String> {
        if self.active_reclaim.is_some() || !self.deferred_reclaim_ops.is_empty() {
            return Ok(false);
        }
        let ps = page_size();
        let Some((budget_pages, is_draining)) = self.regions[index]
            .disk()
            .filter(|d| !d.failed && d.private_budget_pages > 0)
            .map(|d| {
                (d.private_budget_pages, matches!(d.reclaim_state, Some(ReclaimState::Draining(_))))
            })
        else {
            return Ok(false);
        };
        if self.disk_private_reclaim_on_pressure && !self.disk_private_reclaim_pressured() {
            if let Some(disk) = self.regions[index].disk_mut() {
                if let Some(state) = disk.reclaim_state.take() {
                    finish_reclaim_state(disk, state, ps);
                }
                disk.last_rss_scan = Some(Instant::now());
                disk.committed_bytes_since_rss_scan = 0;
                disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
                disk.reclaim_backlog = false;
            }
            self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
            return Ok(false);
        }
        if !is_draining {
            let t_scan = Instant::now();
            let mut scan = {
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Ok(false);
                };
                match disk.reclaim_state.take() {
                    Some(ReclaimState::Scanning(scan)) => scan,
                    Some(ReclaimState::Draining(pass)) => {
                        disk.reclaim_state = Some(ReclaimState::Draining(pass));
                        return Ok(false);
                    }
                    None => {
                        let start_vq_gen = disk.vq_fast_commit_gen.load(Ordering::Acquire);
                        disk.committed_bytes_since_rss_scan = 0;
                        disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
                        ReclaimScan {
                            scan_lru_gen: disk.lru_gen,
                            start_vq_gen,
                            cursor_offset: 0,
                            disk_size: disk.size,
                            nb: node_bytes(&disk.blocks),
                            total_private_pages: 0,
                            current_node: None,
                            coldest: std::collections::BinaryHeap::new(),
                            truncated: false,
                            work_ns: 0,
                        }
                    }
                }
            };
            let (priv_runs, next_offset) = self.scan_materialized_private_step(
                index,
                scan.cursor_offset,
                scan.disk_size,
                MAX_RECLAIM_SCAN_BYTES_PER_TURN,
            )?;
            {
                let Some(disk) = self.regions[index].disk() else {
                    return Ok(false);
                };
                if disk.failed {
                    return Ok(false);
                }
                for r in priv_runs {
                    let mut at = r.start;
                    while at < r.end {
                        let node = at / scan.nb;
                        let node_end = ((node + 1) * scan.nb).min(r.end);
                        let pages = (node_end - at) / ps;
                        scan.total_private_pages += pages;
                        match scan.current_node {
                            Some((cur, ref mut cur_pages)) if cur == node => {
                                *cur_pages += pages;
                            }
                            _ => {
                                scan.flush_current_node(disk, MAX_RECLAIM_PASS_CANDIDATES);
                                scan.current_node = Some((node, pages));
                            }
                        }
                        at = node_end;
                    }
                }
                scan.cursor_offset = next_offset;
                if scan.cursor_offset >= scan.disk_size {
                    scan.flush_current_node(disk, MAX_RECLAIM_PASS_CANDIDATES);
                }
            }
            scan.work_ns = scan.work_ns.saturating_add(t_scan.elapsed().as_nanos() as u64);
            if scan.cursor_offset < scan.disk_size {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.reclaim_state = Some(ReclaimState::Scanning(scan));
                }
                return Ok(true);
            }
            // Scan reached `disk_size`: either finish immediately if within budget, or sort the
            // bounded top-K heap (`<= MAX_RECLAIM_PASS_CANDIDATES`) and yield once to `Vm::run`
            // before starting batch 1 (review 849 #4972).
            if scan.total_private_pages <= budget_pages {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.last_rss_scan = Some(Instant::now());
                    disk.reclaim_backlog = false;
                    if scan.total_private_pages == 0 {
                        disk.empty_scan_vq_gen = disk.empty_scan_vq_gen.max(scan.start_vq_gen);
                    }
                }
                self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
                return Ok(true);
            }
            let candidates = scan.coldest.into_sorted_vec();
            if candidates.is_empty() {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.last_rss_scan = Some(Instant::now());
                    disk.reclaim_backlog = false;
                }
                self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
                return Ok(true);
            }
            let target = budget_pages - budget_pages / 4;
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(ReclaimPass {
                    scan_lru_gen: scan.scan_lru_gen,
                    candidates,
                    cursor: 0,
                    remaining: scan.total_private_pages,
                    target,
                    truncated: scan.truncated,
                    flush_defer_since: None,
                    batches_done: 0,
                    reclaimed_nodes: 0,
                    reclaimed_pages: 0,
                    work_ns: scan.work_ns,
                }));
            }
            return Ok(true);
        }

        // Defer draining while cold UFFD faults (anywhere on the VM) are outstanding so we never
        // hold a `DiskReclaimPool` permit waiting on an unrelated disk's storage read (review 849
        // #4970).
        if !self.inflight_faults.is_empty() || !self.deferred_cold_faults.is_empty() {
            return Ok(false);
        }

        // Briefly defer while an active flush on disk `index` holds `BlockDevice`'s lock (up to
        // `MAX_RECLAIM_FLUSH_DEFER`), avoiding stalls behind a transient slow flush without letting
        // continuous writeback starve clean-page reclaim (review 849 #4970, review 851 #4990).
        if self.has_inflight_disk_flush(index) {
            if let Some(disk) = self.regions[index].disk_mut()
                && let Some(ReclaimState::Draining(pass)) = disk.reclaim_state.as_mut()
                && !pass.flush_defer_expired()
            {
                if pass.flush_defer_since.is_none() {
                    pass.flush_defer_since = Some(Instant::now());
                }
                return Ok(false);
            }
        }

        // Acquire a `DiskReclaimPool` worker permit BEFORE fencing `reclaim_protected` or arming
        // UFFD-WP so a saturated pool never disrupts guest `fsync()` (review 842 #4936).
        let pool = DiskReclaimPool::global()?;
        let Some(permit) = pool.try_acquire_permit() else {
            #[cfg(test)]
            test_hooks::notify_reclaim_permit_busy(
                self.regions[index].described.base_host_virt_addr,
            );
            return Ok(false);
        };

        self.harvest_disk_outcomes(index)?;
        let Some(mut pass) =
            self.regions[index].disk_mut().and_then(|d| match d.reclaim_state.take() {
                Some(ReclaimState::Draining(pass)) => Some(pass),
                other => {
                    d.reclaim_state = other;
                    None
                }
            })
        else {
            return Ok(false);
        };
        pass.flush_defer_since = None;
        let t_batch = Instant::now();
        #[cfg(test)]
        let max_nodes = self.reclaim_batch_nodes.unwrap_or(MAX_RECLAIM_NODES_PER_BATCH).max(1);
        #[cfg(not(test))]
        let max_nodes = MAX_RECLAIM_NODES_PER_BATCH;
        #[cfg(test)]
        let max_batches =
            self.reclaim_max_batches_per_pass.unwrap_or(MAX_RECLAIM_BATCHES_PER_PASS).max(1);
        #[cfg(not(test))]
        let max_batches = MAX_RECLAIM_BATCHES_PER_PASS;
        let max_pages = (MAX_RECLAIM_BYTES_PER_BATCH / ps).max(1);
        let saved_cursor = pass.cursor;
        let pre_pending_ranges = self.pending_disk_commit_ranges(index);
        let mut skipped_pending_flush = 0usize;
        let mut chosen: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut disk_ok = false;
        if let Some(disk) = self.regions[index].disk()
            && !disk.failed
        {
            disk_ok = true;
            let nb = node_bytes(&disk.blocks);
            let disk_size = disk.size;
            let scan_lru_gen = pass.scan_lru_gen;
            chosen = select_reclaim_batch(
                &mut pass,
                nb,
                disk_size,
                max_nodes,
                max_pages,
                MAX_RECLAIM_SPAN_BYTES_PER_BATCH,
                |node, start, end| {
                    if disk.is_lazy(start)
                        || disk.dirty.range(start..end).next().is_some()
                        || disk.node_last_gen.get(&node).copied().unwrap_or(0) > scan_lru_gen
                    {
                        return false;
                    }
                    if ranges_overlap(&pre_pending_ranges, start..end) {
                        skipped_pending_flush += 1;
                        return false;
                    }
                    true
                },
            );
        }
        if disk_ok && chosen.is_empty() && skipped_pending_flush > 0 {
            pass.cursor = saved_cursor;
            if self.has_inflight_disk_flush(index) {
                pass.flush_defer_since = Some(Instant::now());
            }
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            }
            return Ok(false);
        }
        if !disk_ok || chosen.is_empty() {
            if let Some(disk) = self.regions[index].disk_mut() {
                finish_reclaim_pass(disk, pass, ps);
            }
            self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
            return Ok(true);
        }
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let (mut chosen, dropped) = self.fit_reclaim_budget(index, chosen);
        if !dropped.is_empty()
            && let Some(disk) = self.regions[index].disk_mut()
        {
            let skip_gen = disk.next_lru_gen();
            for (node, _, _, _) in dropped {
                disk.note_touched_node(node, skip_gen);
            }
        }
        if chosen.is_empty() {
            pass.work_ns = pass.work_ns.saturating_add(t_batch.elapsed().as_nanos() as u64);
            pass.batches_done += 1;
            if let Some(disk) = self.regions[index].disk_mut() {
                let keep_going = !disk.failed
                    && pass.remaining > pass.target
                    && pass.cursor < pass.candidates.len()
                    && pass.batches_done < max_batches;
                if keep_going {
                    disk.reclaim_state = Some(ReclaimState::Draining(pass));
                } else {
                    finish_reclaim_pass(disk, pass, ps);
                }
            }
            if self.regions[index].disk().is_none_or(|d| d.reclaim_state.is_none()) {
                self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
            }
            return Ok(true);
        }

        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        // Range-scoped commit-queue fence (board 16673): installs `fp.reclaim_protected` without
        // pausing disjoint `Plan::Fast` commits on disk `index`, then fences any already-mid-copy
        // fast-path commit via `VqWorkerCtrl::Barrier { wait_durable: false }`.
        if let Err(err) = self.fence_commit_queue_reclaim_ranges(index, protect_ranges.clone()) {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Err(err);
        }

        bucket_cell::buggify::maybe_yield_sync("mem::reclaim_disk_private");
        if let Err(err) = self.harvest_disk_outcomes(index) {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Err(err);
        }
        if !self.inflight_faults.is_empty() || !self.deferred_cold_faults.is_empty() {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            pass.cursor = saved_cursor;
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            }
            return Ok(false);
        }
        // Re-check `chosen` against post-fence `pending_ranges`, `lazy_ranges`, `dirty`, and
        // `node_last_gen` in case an in-flight fast commit completed right before the fence.
        let post_pending_ranges = self.pending_disk_commit_ranges(index);
        let mut post_skipped_pending = 0usize;
        let scan_lru_gen = pass.scan_lru_gen;
        let disk_still_ok = self.regions[index].disk().is_some_and(|d| !d.failed);
        if disk_still_ok {
            let disk = self.regions[index].disk().expect("disk verified above");
            chosen.retain(|&(node, start, end, _)| {
                if disk.is_lazy(start)
                    || disk.dirty.range(start..end).next().is_some()
                    || disk.node_last_gen.get(&node).copied().unwrap_or(0) > scan_lru_gen
                {
                    return false;
                }
                if ranges_overlap(&post_pending_ranges, start..end) {
                    post_skipped_pending += 1;
                    return false;
                }
                true
            });
        } else {
            chosen.clear();
        }
        if !chosen.is_empty() {
            let (fit, dropped) = self.fit_reclaim_budget(index, chosen);
            chosen = fit;
            if !dropped.is_empty()
                && let Some(disk) = self.regions[index].disk_mut()
            {
                let skip_gen = disk.next_lru_gen();
                for (node, _, _, _) in dropped {
                    disk.note_touched_node(node, skip_gen);
                }
            }
        }
        if chosen.is_empty() {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            if disk_still_ok && post_skipped_pending > 0 {
                pass.cursor = saved_cursor;
                if self.has_inflight_disk_flush(index) {
                    pass.flush_defer_since = Some(Instant::now());
                }
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.reclaim_state = Some(ReclaimState::Draining(pass));
                }
                return Ok(false);
            }
            if let Some(disk) = self.regions[index].disk_mut() {
                finish_reclaim_pass(disk, pass, ps);
            }
            self.next_reclaim_region = (index + 1) % self.regions.len().max(1);
            return Ok(true);
        }

        // Recompute `protect_ranges` if post-fence filtering shrank `chosen`, and shrink
        // `fp.reclaim_protected` in place (subset of already-fenced ranges, no new barrier needed).
        protect_ranges.clear();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        self.set_vq_reclaim_protected(index, protect_ranges.clone());

        let Some((disk_id, blocks)) =
            self.regions[index].disk().filter(|d| !d.failed).map(|d| (d.id, d.blocks.clone()))
        else {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Ok(false);
        };
        let pending_discards = self.effective_pending_discards(index).to_vec();
        let base = self.regions[index].described.base_host_virt_addr;
        let mut armed = 0usize;
        for r in &protect_ranges {
            let mut arm_err: Option<String> = None;
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                if let Err(err) = self
                    .uffd()
                    .register_wp(base + uz.start, uz.end - uz.start)
                    .map_err(|err| format!("registering reclaim {:#x}: {err}", base + uz.start))
                {
                    arm_err = Some(err);
                    break;
                }
            }
            if arm_err.is_none()
                && let Err(err) = self
                    .uffd()
                    .writeprotect(base + r.start, r.end - r.start, true)
                    .map_err(|err| format!("protecting reclaim {:#x}: {err}", base + r.start))
            {
                arm_err = Some(err);
            }
            if let Some(err) = arm_err {
                for prev in &protect_ranges[..=armed] {
                    let _ =
                        self.uffd().writeprotect(base + prev.start, prev.end - prev.start, false);
                    for uz in self.regions[index].layout.unregistered_zeros_in(prev.clone()) {
                        let _ = self.uffd().unregister(base + uz.start, uz.end - uz.start);
                    }
                }
                self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                return Err(err);
            }
            armed += 1;
        }
        self.reclaim_wp = Some(ReclaimWpState { base, protect_ranges, deferred_wp: Vec::new() });
        let peer = self.peer.clone();
        let done_rx = self.reclaim_worker.submit_with_bell(
            &pool,
            permit,
            peer,
            blocks,
            base,
            chosen,
            pending_discards,
            self.bell.clone(),
        );
        self.active_reclaim = Some(ActiveReclaimVerify {
            index,
            disk_id,
            base,
            pass,
            started: t_batch,
            max_batches,
            done_rx,
        });
        Ok(true)
    }

    /// Discards `len` bytes at `at` of extent device `device`'s disk (board 14870), whole pages:
    /// its image's, which reads zeros there from then on, and the window's, zeros too where the
    /// guest touched it; where it hasn't, its nodes, listed lazy still, map the image's zeros as
    /// it does. Not committed: the next commit is.
    fn discard_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
        at: u64,
        len: u64,
    ) -> Result<Result<(), Errno>, String> {
        bucket_cell::buggify::probe("fdisk_discard");
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(errno) => return Ok(Err(errno)),
        };
        // Fence: settle any active reclaim on this disk, pause commit queue, and drain queued async
        // `Ordered` commits before staging a discard so an earlier commit cannot overwrite a later
        // discard in `BlockDevice`.
        #[cfg(target_os = "linux")]
        {
            if self.active_reclaim.as_ref().is_some_and(|a| a.index == index) {
                self.settle_active_reclaim()?;
            }
            #[cfg(test)]
            test_hooks::notify_discard_barrier_entered(
                self.regions[index].described.base_host_virt_addr,
            );
            self.pause_commit_queue(index)?;
            if !self.drain_inflight_faults()? {
                self.resume_commit_queue(index);
                return Ok(Err(Errno::EIO));
            }
            self.drain_disk(index)?;
            debug_assert!(self.inflight_faults.is_empty() && self.deferred_cold_faults.is_empty());
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.cancel_and_reset_lookahead();
            }
        }
        let result = self.discard_disk_inner(index, at, len);
        #[cfg(target_os = "linux")]
        self.resume_commit_queue(index);
        result
    }

    fn discard_disk_inner(
        &mut self,
        index: usize,
        at: u64,
        len: u64,
    ) -> Result<Result<(), Errno>, String> {
        let ps = page_size();
        let disk = self.regions[index].disk_mut().expect("disk verified above");
        let size = disk.size;
        if disk.read_only {
            return Ok(Err(Errno::EROFS));
        }
        if disk.failed {
            return Ok(Err(Errno::EIO));
        }
        let end = at.checked_add(len).filter(|&end| end <= size);
        let Some(end) = end.filter(|_| len > 0 && at.is_multiple_of(ps) && len.is_multiple_of(ps))
        else {
            return Ok(Err(Errno::EINVAL));
        };
        let node_bytes = node_bytes(&disk.blocks);
        // Prune only candidates overlapping `at..end` from any in-progress reclaim scan/pass so
        // repeated disjoint trims never reset scan or drain progress (review 849 #4975).
        #[cfg(target_os = "linux")]
        if let Some(state) = disk.reclaim_state.as_mut() {
            let discarded_nodes = at / node_bytes..end.div_ceil(node_bytes);
            match state {
                ReclaimState::Scanning(scan) => scan.prune_nodes(discarded_nodes),
                ReclaimState::Draining(pass) => pass.prune_nodes(discarded_nodes),
            }
        }
        bucket_cell::buggify::maybe_yield_sync("mem::discard_disk");
        bucket_cell::buggify::probe("fdisk_discard");
        // Keep uncommitted discards out of `disk.blocks` until `commit_disk` (recording them in
        // `disk.pending_discards` and overlaying them on reads) so an online `resize_disk` can
        // durably flush `new_size` without committing uncommitted discards ahead of uncommitted
        // guest writes (board 15269, board 15661).
        let mut entries: Vec<Entry> = Vec::new();
        let mut affected_nodes: Vec<u64> = Vec::new();
        for node in at / node_bytes..end.div_ceil(node_bytes) {
            if disk.is_lazy(node * node_bytes) {
                continue;
            }
            affected_nodes.push(node);
            let (from, to) = ((node * node_bytes).max(at), ((node + 1) * node_bytes).min(end));
            match entries.last_mut() {
                Some(Entry::Zeros { offset, len }) if *offset + *len == from => *len += to - from,
                _ => entries.push(Entry::Zeros { offset: from, len: to - from }),
            }
        }
        let mut collapsed = false;
        if !entries.is_empty() {
            let steps = self.lay_out(index, &entries);
            #[cfg(target_os = "linux")]
            if self.mappings(true) > self.budget.windows {
                // Splitting materialized `F_DISK` nodes with `Entry::Zeros` would exceed
                // `budget.windows` (board 15264): undo the split and collapse the affected nodes
                // back into `Entry::Lazy` (reinstalling any surviving dirty pages via `uffd.copy`)
                // without flushing `disk.blocks` or adding VMAs.
                self.regions[index].layout.undo(steps);
                self.collapse_discarded_nodes(index, &affected_nodes, at..end, node_bytes, size)?;
                collapsed = true;
            } else {
                drop(steps);
                self.send_map(index, entries, &[])?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (&affected_nodes, &mut collapsed);
                drop(steps);
                self.send_map(index, entries, &[])?;
            }
        }
        let region = &mut self.regions[index];
        if !collapsed {
            cut(&mut region.pieces, at, end);
        }
        if let Some(disk) = region.disk_mut() {
            disk.dirty.retain(|&page| !(at..end).contains(&page));
            add_range(&mut disk.pending_discards, at..end);
        }
        Ok(Ok(()))
    }

    /// Collapses materialized `F_DISK` `nodes` affected by an uncommitted `discard` (`at..end`)
    /// back into `Entry::Lazy` VMAs when splitting them with `Entry::Zeros` would exceed
    /// `self.budget.windows` (board 15264). Clean nodes become lazy (re-faulting lazily later via
    /// `map_node` / `materialize_disk_node`); nodes with surviving dirty pages outside `discard`
    /// are frozen, snapshotted before the atomic `Entry::Lazy` `mremap`, and reinstalled into the
    /// single anonymous VMA via `uffd.copy`.
    #[cfg(target_os = "linux")]
    fn collapse_discarded_nodes(
        &mut self,
        index: usize,
        nodes: &[u64],
        discard: Range<u64>,
        node_bytes: u64,
        disk_size: u64,
    ) -> Result<(), String> {
        let ps = page_size();
        let base = self.regions[index].described.base_host_virt_addr;
        let blocks = self.regions[index].disk().expect("disk checked by caller").blocks.clone();

        // Preflight `lazy_entries` against `budget.windows`: if collapsing only `nodes` splits an
        // enclosing `UnregisteredZeros` VMA past `budget.windows`, expand `collapse_nodes` to
        // replace that entire enclosing VMA with one `Entry::Lazy` (0 net VMAs added).
        let mut collapse_nodes: BTreeSet<u64> = nodes.iter().copied().collect();
        let max_node = disk_size.div_ceil(node_bytes);
        let probe: Vec<Entry> = {
            let items: Vec<(u64, u64, u64, u64)> = collapse_nodes
                .iter()
                .filter_map(|&n| {
                    let s = n * node_bytes;
                    let e = ((n + 1) * node_bytes).min(disk_size);
                    (s < e).then_some((n, s, e, 0))
                })
                .collect();
            lazy_entries_for(&items).0
        };
        let steps = self.lay_out(index, &probe);
        let over_budget = self.mappings(true) > self.budget.windows;
        self.regions[index].layout.undo(steps);
        if over_budget {
            for &node in nodes {
                if let Some(uz) =
                    self.regions[index].layout.enclosing_unregistered_zeros(node * node_bytes)
                {
                    let first = uz.start / node_bytes;
                    let last = uz.end.div_ceil(node_bytes).min(max_node);
                    collapse_nodes.extend(first..last);
                }
            }
        }
        let collapse_nodes: Vec<u64> = collapse_nodes.into_iter().collect();

        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &node in &collapse_nodes {
            let start = node * node_bytes;
            let end = ((node + 1) * node_bytes).min(disk_size);
            if start < end {
                match protect_ranges.last_mut() {
                    Some(last) if last.end == start => last.end = end,
                    _ => protect_ranges.push(start..end),
                }
            }
        }
        for r in &protect_ranges {
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                self.uffd()
                    .register_wp(base + uz.start, uz.end - uz.start)
                    .map_err(|err| format!("registering collapse {:#x}: {err}", base + uz.start))?;
            }
            self.uffd()
                .writeprotect(base + r.start, r.end - r.start, true)
                .map_err(|err| format!("protecting collapse {:#x}: {err}", base + r.start))?;
        }
        let pagemap = self.peer.pagemap().map_err(|err| format!("its pagemap: {err}"))?;

        struct DirtyNode {
            node: u64,
            start: u64,
            end: u64,
            bytes: Vec<u8>,
        }

        let mut clean_nodes: Vec<(u64, u64, u64)> = Vec::new();
        let mut dirty_nodes: Vec<DirtyNode> = Vec::new();
        let mut lazy_entries: Vec<Entry> = Vec::new();
        let mut lazy_ranges: Vec<Range<u64>> = Vec::new();

        for &node in &collapse_nodes {
            let start = node * node_bytes;
            let end = ((node + 1) * node_bytes).min(disk_size);
            if start >= end {
                continue;
            }
            match lazy_entries.last_mut() {
                Some(Entry::Lazy { offset, len }) if *offset + *len == start => {
                    *len += end - start;
                    lazy_ranges.last_mut().expect("lazy_ranges mirrors lazy_entries").end = end;
                }
                _ => {
                    lazy_entries.push(Entry::Lazy { offset: start, len: end - start });
                    lazy_ranges.push(start..end);
                }
            }
            let mut surviving_dirty: std::collections::BTreeSet<u64> = self.regions[index]
                .disk()
                .expect("disk checked by caller")
                .dirty
                .range(start..end)
                .copied()
                .filter(|p| !discard.contains(p))
                .collect();
            let priv_runs = pagemap::private_runs(&pagemap, base + start, base + end)
                .map_err(|err| format!("scanning collapse node {node}: {err}"))?;
            for pr in priv_runs {
                for addr in (pr.start..pr.end).step_by(ps as usize) {
                    let off = addr - base;
                    if !discard.contains(&off) {
                        surviving_dirty.insert(off);
                    }
                }
            }
            if surviving_dirty.is_empty() {
                clean_nodes.push((node, start, end));
                continue;
            }
            let len = (end - start) as usize;
            let mut bytes = vec![0u8; len];
            let read = blocks
                .read(start, &mut bytes)
                .map_err(|err| format!("reading disk node at {start:#x}: {err:#}"))?;
            if read != len {
                return Err(format!("{read} bytes of disk node at {start:#x}, of {len}"));
            }
            let pending_discards = self.effective_pending_discards(index);
            if !pending_discards.is_empty() {
                zero_discarded_bytes(start, &mut bytes, &pending_discards);
            }
            zero_discarded_bytes(start, &mut bytes, std::slice::from_ref(&discard));
            for &page in &surviving_dirty {
                let within = (page - start) as usize;
                let addr = base + page;
                self.peer
                    .read(addr, &mut bytes[within..within + ps as usize])
                    .map_err(|err| format!("reading its memory at {addr:#x}: {err}"))?;
            }
            dirty_nodes.push(DirtyNode { node, start, end, bytes });
        }

        if lazy_entries.is_empty() {
            return Ok(());
        }
        drop(self.lay_out(index, &lazy_entries));
        self.send_map(index, lazy_entries, &[])?;

        for &(node, start, end) in &clean_nodes {
            let region = &mut self.regions[index];
            cut(&mut region.pieces, start, end);
            if let Some(disk) = region.disk_mut() {
                drop(disk.nodes.remove(&node));
                disk.add_lazy(start..end);
                disk.node_last_gen.remove(&node);
            }
        }

        for dirty in dirty_nodes {
            let len = (dirty.end - dirty.start) as usize;
            for off in (0..len).step_by(ps as usize) {
                let page_off = dirty.start + off as u64;
                let address = base + page_off;
                match self.uffd().copy(address, &dirty.bytes[off..off + ps as usize], false) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(err) => return Err(format!("installing disk page {address:#x}: {err}")),
                }
            }
            let region = &mut self.regions[index];
            cut(&mut region.pieces, dirty.start, dirty.end);
            if let Some(disk) = region.disk_mut() {
                drop(disk.nodes.insert(dirty.node, Placed::default()));
                disk.remove_lazy(dirty.start..dirty.end);
            }
        }

        // Drop stale pre-`mremap` WP faults and wake any vCPUs sleeping in `fault_wqh` on the
        // replaced ranges so they retry on the new `Entry::Lazy` VMA.
        self.pending_faults.retain(|fault| {
            if !fault.wp {
                return true;
            }
            let Some(off) = fault.address.checked_sub(base) else {
                return true;
            };
            !lazy_ranges.iter().any(|r| r.contains(&off))
        });
        for r in &lazy_ranges {
            self.uffd()
                .wake(base + r.start, r.end - r.start)
                .map_err(|err| format!("waking collapsed {:#x}: {err}", base + r.start))?;
        }
        Ok(())
    }

    /// Detaches extent device `device`'s attached disk (for `release_cell` live migration or
    /// connection teardown): verifies `cell` matches the attached disk, remaps the disk pmem
    /// region to `Entry::None`, and transitions `region.kind` back to an empty `Window` (dropping
    /// `Disk`, its `nodes`, and `region.pieces`) so no `OpenCell` or `Placed` reference remains
    /// held by the memory backend. Idempotent if no disk is attached.
    fn detach_disk(
        &mut self,
        device: &str,
        cell: &Arc<OpenCell>,
    ) -> Result<Result<(), Errno>, String> {
        bucket_cell::buggify::probe("fdisk_detach");
        let index = match self.disk_mut(device, cell) {
            Ok((index, _)) => index,
            Err(Errno::ENOENT | Errno::EINVAL) => return Ok(Ok(())),
            Err(errno) => return Ok(Err(errno)),
        };
        // Fence: revoke any direct commit virtqueue on this region, drain in-flight cold faults,
        // stop and join all lookahead tasks (so no upgraded `Arc<BlockDevice>` or `Arc<OpenCell>`
        // survives past detach; review 380 finding 2299), and drain queued async `Ordered` commits
        // before dropping `Disk` and replying.
        #[cfg(all(test, target_os = "linux"))]
        let mut active_after_fence = false;
        #[cfg(target_os = "linux")]
        let mut peer_exited = {
            let mut discarded_dead_peer = false;
            if self.active_reclaim.as_ref().is_some_and(|a| a.index == index) {
                if self.peer.has_exited() {
                    self.discard_active_reclaim_on_dead_peer();
                    discarded_dead_peer = true;
                } else if let Err(err) = self.settle_active_reclaim() {
                    if self.peer.has_exited() {
                        self.discard_active_reclaim_on_dead_peer();
                        discarded_dead_peer = true;
                    } else {
                        return Err(err);
                    }
                }
            }
            let mut peer_exited = match self.revoke_commit_queue(index) {
                RevokeOutcome::Failed => {
                    return Err("commit queue revocation failed".into());
                }
                RevokeOutcome::PeerExited => true,
                RevokeOutcome::Clean => {
                    if self.vq_broken.load(Ordering::Acquire) {
                        return Err("commit queue revocation failed".into());
                    }
                    discarded_dead_peer || self.peer.has_exited()
                }
            };
            if peer_exited {
                // Set `gone` for every confirmed peer exit, even when no direct commit queue was
                // attached (review 462 #2947), and abort + join cold fault tasks and discard
                // queued `ColdOutcome` leases before replying (review 462 #2946).
                self.gone.store(true, Ordering::Release);
                self.abort_and_drain_cold_faults();
            } else {
                match self.drain_inflight_faults() {
                    Ok(true) => {}
                    Ok(false) => {
                        if self.peer.has_exited() {
                            peer_exited = true;
                            self.gone.store(true, Ordering::Release);
                            self.abort_and_drain_cold_faults();
                        } else {
                            return Ok(Err(Errno::EIO));
                        }
                    }
                    Err(err) => {
                        // A UFFD copy/wake error caused by the peer exiting mid-drain switches to
                        // dead-peer local teardown instead of failing before dropping Disk
                        // (review 462 #2945).
                        if self.peer.has_exited() {
                            peer_exited = true;
                            self.gone.store(true, Ordering::Release);
                            self.abort_and_drain_cold_faults();
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            if let Some(disk) = self.regions[index].disk_mut() {
                let active = disk.stop_and_wait_lookahead();
                #[cfg(test)]
                {
                    active_after_fence = active;
                }
                #[cfg(not(test))]
                let _ = active;
            }
            if !peer_exited && self.peer.has_exited() {
                peer_exited = true;
                self.gone.store(true, Ordering::Release);
                self.abort_and_drain_cold_faults();
            }
            let disk_id = self.regions[index].disk().map(|d| d.id);
            if peer_exited {
                // Clear stale queued guest faults and drain the local flush worker without
                // servicing UFFD against a dead process (review 461 #2942).
                self.pending_faults.clear();
                self.drain_disk_no_uffd(index)?;
            } else if let Err(err) = self.drain_disk(index) {
                // If the peer exited mid-flush while `drain_disk` serviced UFFD faults, drop
                // queued faults and finish draining the local flush worker without UFFD so genuine
                // flush worker errors are preserved while dead-peer fault errors do not abort
                // teardown (review 462 #2945).
                if self.peer.has_exited() {
                    peer_exited = true;
                    self.gone.store(true, Ordering::Release);
                    self.pending_faults.clear();
                    self.drain_disk_no_uffd(index)?;
                } else {
                    return Err(err);
                }
            }
            debug_assert!(self.inflight_faults.is_empty() && self.deferred_cold_faults.is_empty());
            if let (Some(disk_id), Some(worker)) = (disk_id, self.committer.as_ref()) {
                worker.forget_disk(disk_id);
            }
            peer_exited
        };
        let window_len = self.regions[index].described.size as u64;
        #[cfg(target_os = "linux")]
        {
            if !peer_exited && self.peer.has_exited() {
                peer_exited = true;
                self.gone.store(true, Ordering::Release);
            }
        }
        #[cfg(target_os = "linux")]
        let skip_send_map = peer_exited;
        #[cfg(not(target_os = "linux"))]
        let skip_send_map = false;
        if !skip_send_map {
            let entries = vec![Entry::None { offset: 0, len: window_len }];
            drop(self.lay_out(index, &entries));
            if let Err(err) = self.send_map(index, entries, &[]) {
                #[cfg(target_os = "linux")]
                if self.peer.has_exited() {
                    peer_exited = true;
                    self.gone.store(true, Ordering::Release);
                } else {
                    return Err(err);
                }
                #[cfg(not(target_os = "linux"))]
                return Err(err);
            }
        }
        let region = &mut self.regions[index];
        region.kind = RegionKind::Unattached;
        region.pieces.clear();
        // Prune any faults drained into `pending_faults` while `send_map` waited for `Mapped` and
        // wake any thread still sleeping in `handle_userfault` on the detached window: the region
        // is now `Entry::None` (unregistered from userfaultfd), so issuing `UFFDIO_WRITEPROTECT`
        // on those stale faults would fail with `ENOENT` and kill the VM's memory backend, while
        // `mmap(MAP_FIXED)` alone does not wake threads already parked in `fault_wqh` (board
        // 15292).
        #[cfg(target_os = "linux")]
        {
            let base = self.regions[index].described.base_host_virt_addr;
            self.pending_faults.retain(|fault| !(base..base + window_len).contains(&fault.address));
            if !peer_exited
                && window_len > 0
                && let Filling::Faults(uffd) = &self.filling
            {
                let _ = uffd.wake(base, window_len);
            }
            #[cfg(test)]
            test_hooks::notify_detach_reply_boundary(
                base,
                active_after_fence,
                Arc::strong_count(cell),
            );
        }
        Ok(Ok(()))
    }

    /// The region of extent device `device`'s window, if the VM has one.
    fn window_of(&self, device: &str) -> Option<usize> {
        self.regions.iter().position(|r| r.described.pmem_id.as_deref() == Some(device))
    }

    /// Builds the validated, non-pmem guest RAM span table for lock-free GPA->HVA translation on
    /// `CommitVqWorker`.
    #[cfg(target_os = "linux")]
    fn ram_spans(&self) -> Vec<RamSpan> {
        self.regions
            .iter()
            .filter(|r| r.described.pmem_id.is_none())
            .filter_map(|r| {
                Some(RamSpan {
                    gpa: r.described.guest_phys_addr?,
                    hva: r.described.base_host_virt_addr,
                    len: r.described.size as u64,
                })
            })
            .collect()
    }

    /// Publishes the current `Disk` fast-path snapshot for `region_index` into any attached
    /// non-revoked commit queue on that region, bumping `epoch` so any concurrent mid-copy worker
    /// revalidates before enqueueing. When `unpause` is true, clears `fp.paused = false`
    /// atomically under the same lock after updating `fp.active` so a worker can never observe
    /// `paused == false` with stale `fast_allowed` (e.g. after `discard_disk`).
    #[cfg(target_os = "linux")]
    fn build_vq_disk_state(&mut self, region_index: usize) -> Result<Option<VqDiskState>, String> {
        let flush = if self.regions[region_index].disk().is_some() {
            if self.committer.is_none() {
                self.committer = Some(CommitWorker::spawn(&self.peer)?);
            }
            self.committer.as_ref().map(CommitWorker::flush_shared)
        } else {
            None
        };
        Ok(self.regions[region_index].disk().and_then(|disk| {
            let flush = flush?;
            let fast_allowed = !disk.failed
                && !disk.read_only
                && disk.pending_discards.is_empty()
                && disk.dirty.is_empty()
                && disk.private_budget_pages > 0;
            Some(VqDiskState {
                disk_id: disk.id,
                blocks: disk.blocks.clone(),
                region_base: self.regions[region_index].described.base_host_virt_addr,
                disk_size: disk.size,
                lazy_ranges: disk.lazy_ranges.clone(),
                fast_allowed,
                vq_fast_commit_gen: disk.vq_fast_commit_gen.clone(),
                vq_fast_bytes_since_rss_scan: disk.vq_fast_bytes_since_rss_scan.clone(),
                flush,
            })
        }))
    }

    #[cfg(target_os = "linux")]
    fn update_vq_fast_path(&mut self, region_index: usize, unpause: bool) -> Result<(), String> {
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        let state = self.build_vq_disk_state(region_index)?;
        let mut fp =
            self.commit_queues[q_idx].fast_path.lock().unwrap_or_else(PoisonError::into_inner);
        fp.epoch = fp.epoch.wrapping_add(1);
        if fp.revoked {
            fp.active = None;
            if unpause {
                fp.paused = false;
            }
            return Ok(());
        }
        if let Some(ref s) = state
            && fp.bound_disk_id.is_some_and(|bound| bound != s.disk_id)
        {
            fp.active = None;
            if unpause {
                fp.paused = false;
            }
            return Ok(());
        }
        fp.active = state;
        if unpause {
            fp.paused = false;
        }
        Ok(())
    }

    /// Disables the VQ fast path for `region_index` BEFORE releasing a newly WP-dirtied page so
    /// subsequent guest flushes go through `Vm`'s slow path and drain `disk.dirty`.
    #[cfg(target_os = "linux")]
    fn disable_vq_fast_path(&self, region_index: usize) {
        if let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(s) = fp.active.as_mut() {
                s.fast_allowed = false;
            }
            fp.epoch = fp.epoch.wrapping_add(1);
        }
    }

    /// Removes `range` from the VQ fast-path's cached `lazy_ranges` BEFORE installing pages into
    /// the guest address space so a concurrent flush can never skip a newly materialized page.
    #[cfg(target_os = "linux")]
    fn clear_vq_lazy_range(&self, region_index: usize, range: Range<u64>) {
        if let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(s) = fp.active.as_mut() {
                sub_range(&mut s.lazy_ranges, range);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn refresh_vq_fast_path(&mut self, region_index: usize) {
        if let Err(err) = self.update_vq_fast_path(region_index, false) {
            log::error!("cladefsd: refreshing VQ fast path for region {region_index}: {err}");
        }
    }

    /// Pauses the fast path on `region_index`'s commit queue (if attached) and waits for any
    /// in-flight fast-path copy and pending Fast WAL durability completions to finish so `Vm` can
    /// safely execute a full barrier operation (`ResizeDisk`, `Discard`, `vsock commit_disk`, or
    /// `Persist`).
    #[cfg(target_os = "linux")]
    fn pause_commit_queue(&mut self, region_index: usize) -> Result<(), String> {
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        {
            let mut fp =
                self.commit_queues[q_idx].fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.paused = true;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_queues[q_idx].reply_bell.clone();
        if self.commit_queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Barrier { wait_durable: true, reply: reply_tx })
            .is_err()
        {
            return Ok(());
        }
        self.commit_queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        // `CommitVqWorker` answers `Barrier` without waiting on any `pending_slow` request, so
        // `wait_for_vq_reply` does not drain `vq_slow_rx` here (avoiding re-entrancy or parking a
        // conflicting slow request from the worker being fenced; review 858 #5012).
        match self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, false) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) | Err(err) => {
                self.vq_broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Installs `protect_ranges` into `region_index`'s commit-queue fast path WITHOUT setting
    /// `fp.paused = true` (so disjoint fast-path `fsync()`s on the same disk continue immediately),
    /// then runs a non-durability `VqWorkerCtrl::Barrier` to fence any already-mid-copy fast-path
    /// request (review 852 #4992, board 16673).
    #[cfg(target_os = "linux")]
    fn fence_commit_queue_reclaim_ranges(
        &mut self,
        region_index: usize,
        protect_ranges: Vec<Range<u64>>,
    ) -> Result<(), String> {
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        {
            let mut fp =
                self.commit_queues[q_idx].fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.reclaim_protected = protect_ranges;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_queues[q_idx].reply_bell.clone();
        if self.commit_queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Barrier { wait_durable: false, reply: reply_tx })
            .is_err()
        {
            return Ok(());
        }
        self.commit_queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        match self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, false) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) | Err(err) => {
                self.vq_broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Updates `fp.reclaim_protected` in place (used to shrink the protected range set after the
    /// initial fence filtered out candidates touched by a racing fast-path commit).
    #[cfg(target_os = "linux")]
    fn set_vq_reclaim_protected(&self, region_index: usize, protect_ranges: Vec<Range<u64>>) {
        if let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.reclaim_protected = protect_ranges;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
    }

    /// Atomically adds any newly reclaimed `lazy_ranges` into `region_index`'s fast-path cache and
    /// clears `fp.reclaim_protected` under one lock after `send_map(Entry::Lazy)` completes
    /// (board 16673).
    #[cfg(target_os = "linux")]
    fn clear_vq_reclaim_protected_and_add_lazy(
        &self,
        region_index: usize,
        added_lazy: &[Range<u64>],
    ) {
        if let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index) {
            // Preserve protection over any range-scoped window commits still queued in
            // `deferred_reclaim_ops` for this region (leaving `fp.barrier_parked` intact until
            // those parked barriers actually execute; review 864 #5069).
            let mut remaining_parked_ranges: Vec<Range<u64>> = Vec::new();
            for op in &self.deferred_reclaim_ops {
                if let DeferredReclaimOp::Window(req) = op
                    && self.window_of(&req.device) == Some(region_index)
                    && let window::Change::Commit { runs: Some(runs), sync: false } = &req.change
                {
                    union_ranges_bulk(&mut remaining_parked_ranges, runs);
                }
            }
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if !added_lazy.is_empty()
                && let Some(s) = fp.active.as_mut()
            {
                for r in added_lazy {
                    add_range(&mut s.lazy_ranges, r.clone());
                }
            }
            fp.reclaim_protected = remaining_parked_ranges;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
    }

    /// Atomically refreshes the fast-path snapshot and resumes `region_index`'s commit queue after
    /// a barrier operation.
    #[cfg(target_os = "linux")]
    fn resume_commit_queue(&mut self, region_index: usize) {
        if let Err(err) = self.update_vq_fast_path(region_index, true) {
            log::error!("cladefsd: resuming VQ fast path for region {region_index}: {err}");
            if let Some(q) = self.commit_queues.iter().find(|q| q.region_index == region_index) {
                let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
                fp.active = None;
                fp.paused = false;
                fp.epoch = fp.epoch.wrapping_add(1);
            }
        }
    }

    /// Stops and joins a `CommitQueueHandle` for an already-exited peer while draining any
    /// in-flight `vq_slow_rx` requests so a worker blocked on `ans_rx.recv()` unblocks and exits
    /// cleanly before `CommitQueueHandle::drop` runs (review 461 #2939).
    #[cfg(target_os = "linux")]
    fn join_stopped_commit_queue(&mut self, mut handle: CommitQueueHandle, region_index: usize) {
        self.reject_deferred_vq_slow_for_region(region_index, Errno::EINVAL);
        handle.signal_stop();
        let deadline = Instant::now() + ANSWER;
        while !handle.is_finished() && Instant::now() < deadline {
            while let Ok(slow) = self.vq_slow_rx.try_recv() {
                let err =
                    if slow.region_index == region_index { Errno::EINVAL } else { Errno::EIO };
                slow.reply(Err(err));
            }
            let _ = handle.reply_bell.wait(2);
        }
        while let Ok(slow) = self.vq_slow_rx.try_recv() {
            let err = if slow.region_index == region_index { Errno::EINVAL } else { Errno::EIO };
            slow.reply(Err(err));
        }
        drop(handle);
    }

    /// Permanently revokes and stops any commit queue attached to `region_index` (called on
    /// `DetachDisk` or queue replacement), preserving its final ring indices and dirty response
    /// pages in `revoked_commit_queues` so a later VMM `SyncCommitQueue`/`DetachCommitQueue`
    /// never sees fabricated zero indices. Drains both `pending_faults`/`uffd` and `vq_slow_rx`
    /// while waiting so revocation can never deadlock.
    #[cfg(target_os = "linux")]
    fn revoke_commit_queue(&mut self, region_index: usize) -> RevokeOutcome {
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.region_index == region_index)
        else {
            return RevokeOutcome::Clean;
        };
        let handle = self.commit_queues.remove(q_idx);
        {
            let mut fp = handle.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.revoked = true;
            fp.active = None;
            fp.epoch = fp.epoch.wrapping_add(1);
        }
        // Fail any slow-path commit for `region_index` that was parked in `deferred_reclaim_ops`
        // (e.g. behind a parked `DetachDisk`) before waiting on `VqWorkerCtrl::Detach` so the
        // target worker unblocks and drains cleanly (review 858 #5012).
        self.reject_deferred_vq_slow_for_region(region_index, Errno::EINVAL);
        if self.peer.has_exited() {
            self.join_stopped_commit_queue(handle, region_index);
            return RevokeOutcome::PeerExited;
        }
        let mut handle = handle;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let sent = handle.ctrl_tx.send(VqWorkerCtrl::Detach { reply: reply_tx }).is_ok();
        handle.ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let mut reply: Option<Result<(u16, u16, Vec<u64>, bool), VqDetachError>> = None;
        if sent {
            loop {
                match reply_rx.try_recv() {
                    Ok(res) => {
                        reply = Some(res);
                        break;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => break,
                    Err(mpsc::TryRecvError::Empty) => {}
                }
                while let Ok(slow) = self.vq_slow_rx.try_recv() {
                    if slow.region_index == region_index {
                        slow.reply(Err(Errno::EINVAL));
                    } else if self.vq_slow_conflicts_with_active_reclaim(&slow) {
                        self.park_deferred_reclaim_op(DeferredReclaimOp::VqSlow(slow));
                    } else if let Err(err) = self.serve_vq_slow_commit(slow) {
                        log::error!(
                            "cladefsd: slow commit failed during queue revocation on region \
                             {region_index}: {err}"
                        );
                        self.vq_broken.store(true, Ordering::Release);
                    }
                }
                if let Err(err) = self.drain_ready_cold_faults() {
                    log::error!(
                        "cladefsd: cold fault failed during queue revocation on region \
                         {region_index}: {err}"
                    );
                    self.vq_broken.store(true, Ordering::Release);
                }
                while let Some(fault) = self.pending_faults.pop_front() {
                    if let Err(err) = self.fault_sync(fault) {
                        log::error!(
                            "cladefsd: fault failed during queue revocation on region \
                             {region_index}: {err}"
                        );
                        self.vq_broken.store(true, Ordering::Release);
                    }
                }
                if Instant::now() >= deadline {
                    break;
                }
                if let Filling::Faults(uffd) = &self.filling
                    && let Ok(Next::Fault(fault)) = uffd.next(5, Some(handle.reply_bell.fd()))
                {
                    if let Err(err) = self.fault_sync(fault) {
                        log::error!(
                            "cladefsd: fault failed during queue revocation on region \
                             {region_index}: {err}"
                        );
                        self.vq_broken.store(true, Ordering::Release);
                    }
                } else {
                    let _ = handle.reply_bell.wait(5);
                }
            }
        }
        match reply {
            Some(Ok((next_avail, next_used, dirty_pages, dirty_all))) => {
                handle.stopped = true;
                let entry = self
                    .revoked_commit_queues
                    .entry(handle.device.clone())
                    .or_insert_with(|| (next_avail, next_used, BTreeSet::new(), false));
                entry.0 = next_avail;
                entry.1 = next_used;
                if dirty_all {
                    entry.2.clear();
                    entry.3 = true;
                } else if !entry.3 {
                    entry.2.extend(dirty_pages);
                }
                drop(handle);
                RevokeOutcome::Clean
            }
            Some(Err(VqDetachError::PeerExited)) => {
                self.join_stopped_commit_queue(handle, region_index);
                RevokeOutcome::PeerExited
            }
            other if self.peer.has_exited() => {
                let _ = other;
                self.join_stopped_commit_queue(handle, region_index);
                RevokeOutcome::PeerExited
            }
            other => {
                let reason = match other {
                    Some(Err(VqDetachError::Broken(err))) => err,
                    None => "worker exited or timed out without replying".to_owned(),
                    Some(Ok(_)) | Some(Err(VqDetachError::PeerExited)) => unreachable!(),
                };
                log::error!(
                    "cladefsd: revoked commit queue on region {region_index} ({:?}) did not \
                     detach cleanly: {reason}",
                    handle.device
                );
                self.failed_commit_queues.insert(handle.device.clone());
                self.revoked_commit_queues.remove(&handle.device);
                handle.signal_stop();
                self.quiesce_commit_queue_publish(&handle);
                let _ = handle.thread.take();
                self.vq_broken.store(true, Ordering::Release);
                RevokeOutcome::Failed
            }
        }
    }

    /// Acquires `handle.publish_gate` and marks it stopped while continuing to serve UFFD faults
    /// (including ready/deferred cold faults and buffered `pending_faults`) if an in-progress
    /// `write_vq_completion` faulted on a lazy guest page, guaranteeing that no old worker can
    /// write response/used bytes into guest memory after queue retirement (board 15725).
    #[cfg(target_os = "linux")]
    fn quiesce_commit_queue_publish(&mut self, handle: &CommitQueueHandle) {
        bucket_cell::buggify::maybe_yield_sync("mem::quiesce_commit_queue_publish");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match handle.publish_gate.try_lock() {
                Ok(mut stopped) => {
                    *stopped = true;
                    return;
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    *poisoned.into_inner() = true;
                    return;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        log::warn!(
                            "cladefsd: timed out quiescing in-progress commit queue completion \
                             write for {:?}",
                            handle.device
                        );
                        return;
                    }
                    // Pump already-completed cold faults, deferred cold faults, and buffered
                    // `pending_faults` before polling `uffd` so a `write_mem` parked on a fault
                    // already drained from `uffd` wakes immediately instead of stalling until the
                    // deadline (board 15725).
                    let mut made_progress = false;
                    match self.drain_ready_cold_faults() {
                        Ok(drained) => made_progress |= drained,
                        Err(err) => {
                            log::error!(
                                "cladefsd: cold fault failed while quiescing commit queue for \
                                 {:?}: {err}",
                                handle.device
                            );
                        }
                    }
                    if let Some(deferred) = self.deferred_cold_faults.pop_front() {
                        made_progress = true;
                        if let Err(err) = self.resolve_deferred_cold_fault_sync(deferred) {
                            log::error!(
                                "cladefsd: deferred cold fault failed while quiescing commit \
                                 queue for {:?}: {err}",
                                handle.device
                            );
                        }
                    }
                    if let Some(fault) = self.pending_faults.pop_front() {
                        made_progress = true;
                        if let Err(err) = self.fault_sync(fault) {
                            log::error!(
                                "cladefsd: fault failed while quiescing commit queue for {:?}: \
                                 {err}",
                                handle.device
                            );
                        }
                    }
                    if made_progress {
                        continue;
                    }
                    // Serve any newly arriving UFFD fault in case `write_mem` faulted on a lazy
                    // RAM page, and wake immediately on `self.bell` when an in-flight cold fault
                    // finishes.
                    match &self.filling {
                        Filling::Faults(uffd) => match uffd.next(1, Some(self.bell.fd())) {
                            Ok(Next::Fault(fault)) => {
                                if let Err(err) = self.fault_sync(fault) {
                                    log::error!(
                                        "cladefsd: fault failed while quiescing commit queue for \
                                         {:?}: {err}",
                                        handle.device
                                    );
                                }
                            }
                            Ok(Next::Also) => self.bell.answer(),
                            Ok(Next::Nothing) => {}
                            Err(err) => {
                                log::error!(
                                    "cladefsd: polling faults while quiescing commit queue for \
                                     {:?}: {err}",
                                    handle.device
                                );
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        },
                        Filling::Eager => std::thread::sleep(Duration::from_millis(1)),
                    }
                }
            }
        }
    }

    /// Waits for a reply from a `CommitVqWorker` control message while continuing to serve
    /// `userfaultfd` faults, `pending_faults`, and optionally `vq_slow_rx` requests so no cycle
    /// can ever deadlock.
    #[cfg(target_os = "linux")]
    fn wait_for_vq_reply<T>(
        &mut self,
        reply_rx: &Receiver<T>,
        reply_bell: &Arc<Bell>,
        deadline: Instant,
        serve_slow: bool,
    ) -> Result<T, String> {
        loop {
            let _ = self.drain_ready_cold_faults()?;
            while let Some(fault) = self.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            if serve_slow {
                while let Ok(slow) = self.vq_slow_rx.try_recv() {
                    if self.vq_slow_conflicts_with_active_reclaim(&slow) {
                        self.park_deferred_reclaim_op(DeferredReclaimOp::VqSlow(slow));
                    } else {
                        self.serve_vq_slow_commit(slow)?;
                    }
                }
            }
            match reply_rx.try_recv() {
                Ok(val) => return Ok(val),
                Err(TryRecvError::Disconnected) => {
                    return Err("commit virtqueue worker exited unexpectedly".into());
                }
                Err(TryRecvError::Empty) => {}
            }
            if crate::drain::draining(self.tenant.daemon()) {
                return Err("the daemon drains".into());
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err("commit virtqueue control operation timed out".into());
            };
            let wait_ms = (left.as_millis().min(50) as i32).max(1);
            match &self.filling {
                Filling::Faults(uffd) => {
                    match uffd
                        .next(wait_ms, Some(reply_bell.fd()))
                        .map_err(|e| format!("its faults while waiting on commit queue: {e}"))?
                    {
                        Next::Fault(fault) => self.fault_sync(fault)?,
                        Next::Also => reply_bell.answer(),
                        Next::Nothing => {}
                    }
                }
                Filling::Eager => {
                    reply_bell
                        .wait(wait_ms)
                        .map_err(|err| format!("commit queue reply bell: {err}"))?;
                }
            }
        }
    }

    /// Serves one slow-path `F_COMMIT_VQ` commit forwarded from a `CommitVqWorker` on `Vm`.
    #[cfg(target_os = "linux")]
    fn serve_vq_slow_commit(&mut self, req: VqSlowCommit) -> Result<(), String> {
        let VqSlowCommit { region_index, expected_disk_id, runs, answer, reply_bell } = req;
        let result = match self.regions.get_mut(region_index).and_then(|r| r.disk_mut()) {
            None => Ok(Err(Errno::EINVAL)),
            Some(disk) => {
                if expected_disk_id.is_some_and(|id| id != disk.id) {
                    Ok(Err(Errno::EINVAL))
                } else if let Some(errno) = disk.blocks.cell().halted() {
                    Ok(Err(errno))
                } else {
                    let ps = page_size();
                    let disk_size = disk.size;
                    let valid = runs.iter().all(|r| {
                        r.start < r.end
                            && r.start.is_multiple_of(ps)
                            && r.end.is_multiple_of(ps)
                            && r.end <= disk_size
                    });
                    if !valid {
                        Ok(Err(Errno::EINVAL))
                    } else {
                        let res = self.commit_disk_at(region_index, Some(runs), false);
                        self.refresh_vq_fast_path(region_index);
                        res
                    }
                }
            }
        };
        let (reply, ended) = match result {
            Ok(inner) => (inner, Ok(())),
            Err(err) => (Err(Errno::EIO), Err(err)),
        };
        let _ = answer.send(reply);
        reply_bell.ring();
        ended
    }

    /// Sends a commit-queue control reply with a bounded `ANSWER` write deadline.
    fn send_commit_queue_reply(&self, reply: &ToVmm) -> Result<(), String> {
        let deadline = Instant::now() + ANSWER;
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        send_within(&writer, reply, &[], deadline, ANSWER, self.tenant.daemon())
            .map_err(|err| format!("sending commit queue reply: {err}"))
    }

    /// Handles a VMM control message for a direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
    fn handle_commit_queue_control(&mut self, ctrl: CommitQueueControl) -> Result<(), String> {
        #[cfg(not(target_os = "linux"))]
        {
            let reply = match ctrl {
                CommitQueueControl::Attach { id, .. } => ToVmm::CommitQueueRefused {
                    id,
                    error: "direct commit virtqueues require Linux".into(),
                },
                CommitQueueControl::Sync { id, .. } | CommitQueueControl::Detach { id, .. } => {
                    ToVmm::CommitQueueState {
                        id,
                        next_avail: 0,
                        next_used: 0,
                        dirty_pages: Vec::new(),
                        dirty_all: false,
                    }
                }
            };
            return self.send_commit_queue_reply(&reply);
        }
        #[cfg(target_os = "linux")]
        {
            self.settle_active_reclaim()?;
            let reply = match ctrl {
                CommitQueueControl::Attach {
                    id,
                    device,
                    size,
                    desc_table,
                    avail_ring,
                    used_ring,
                    next_avail,
                    next_used,
                    kick_fd,
                    call_fd,
                } => match self.attach_commit_queue_inner(
                    device, size, desc_table, avail_ring, used_ring, next_avail, next_used,
                    kick_fd, call_fd,
                ) {
                    Ok(()) => ToVmm::CommitQueueAttached { id },
                    Err(error) => ToVmm::CommitQueueRefused { id, error },
                },
                CommitQueueControl::Sync { id, device } => {
                    match self.sync_commit_queue_inner(&device)? {
                        Ok((next_avail, next_used, dirty_pages, dirty_all)) => {
                            ToVmm::CommitQueueState {
                                id,
                                next_avail,
                                next_used,
                                dirty_pages,
                                dirty_all,
                            }
                        }
                        Err(error) => ToVmm::CommitQueueRefused { id, error },
                    }
                }
                CommitQueueControl::Detach { id, device } => {
                    match self.detach_commit_queue_inner(&device)? {
                        Ok((next_avail, next_used, dirty_pages, dirty_all)) => {
                            ToVmm::CommitQueueState {
                                id,
                                next_avail,
                                next_used,
                                dirty_pages,
                                dirty_all,
                            }
                        }
                        Err(error) => ToVmm::CommitQueueRefused { id, error },
                    }
                }
            };
            self.send_commit_queue_reply(&reply)
        }
    }

    #[cfg(target_os = "linux")]
    fn sync_commit_queue_inner(
        &mut self,
        device: &str,
    ) -> Result<Result<(u16, u16, Vec<u64>, bool), String>, String> {
        if self.failed_commit_queues.contains(device) {
            return Ok(Err(format!("commit queue for {device:?} previously failed")));
        }
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.device == device) else {
            if let Some((na, nu, dirty, all)) = self.revoked_commit_queues.get_mut(device) {
                let pages: Vec<u64> = std::mem::take(dirty).into_iter().collect();
                let was_all = std::mem::take(all);
                return Ok(Ok((*na, *nu, pages, was_all)));
            }
            return Ok(Err(format!("no commit queue attached for {device:?}")));
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_queues[q_idx].reply_bell.clone();
        if self.commit_queues[q_idx].ctrl_tx.send(VqWorkerCtrl::Sync { reply: reply_tx }).is_err() {
            self.failed_commit_queues.insert(device.to_owned());
            return Ok(Err(format!("commit queue for {device:?} is no longer running")));
        }
        self.commit_queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let res = self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, true)?;
        if res.is_err() {
            self.failed_commit_queues.insert(device.to_owned());
        }
        Ok(res)
    }

    #[cfg(target_os = "linux")]
    fn detach_commit_queue_inner(
        &mut self,
        device: &str,
    ) -> Result<Result<(u16, u16, Vec<u64>, bool), String>, String> {
        if self.failed_commit_queues.contains(device) {
            return Ok(Err(format!("commit queue for {device:?} previously failed")));
        }
        let Some(q_idx) = self.commit_queues.iter().position(|q| q.device == device) else {
            if let Some((na, nu, dirty, all)) = self.revoked_commit_queues.remove(device) {
                return Ok(Ok((na, nu, dirty.into_iter().collect(), all)));
            }
            return Ok(Err(format!("no commit queue attached for {device:?}")));
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_queues[q_idx].reply_bell.clone();
        if self.commit_queues[q_idx].ctrl_tx.send(VqWorkerCtrl::Detach { reply: reply_tx }).is_err()
        {
            self.failed_commit_queues.insert(device.to_owned());
            let _ = self.commit_queues.remove(q_idx);
            return Ok(Err(format!("commit queue for {device:?} exited before detach")));
        }
        self.commit_queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let res = self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, true);
        let mut handle = self.commit_queues.remove(q_idx);
        match res {
            Ok(Ok(state)) => {
                handle.stopped = true;
                drop(handle);
                Ok(Ok(state))
            }
            Ok(Err(err)) => {
                self.failed_commit_queues.insert(device.to_owned());
                handle.stopped = true;
                drop(handle);
                let msg = match err {
                    VqDetachError::PeerExited => "peer process exited".to_owned(),
                    VqDetachError::Broken(msg) => msg,
                };
                Ok(Err(msg))
            }
            Err(err) => {
                self.failed_commit_queues.insert(device.to_owned());
                handle.signal_stop();
                self.quiesce_commit_queue_publish(&handle);
                let _ = handle.thread.take();
                self.vq_broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn attach_commit_queue_inner(
        &mut self,
        device: String,
        size: u16,
        desc_table: u64,
        avail_ring: u64,
        used_ring: u64,
        next_avail: u16,
        next_used: u16,
        kick_fd: File,
        call_fd: File,
    ) -> Result<(), String> {
        const MAX_VQ_SIZE: u16 = 1024;
        if self.vq_broken.load(Ordering::Acquire) {
            return Err("memory backend commit virtqueue is broken".into());
        }
        if !self.peer.has_mem() {
            return Err("peer /proc/<pid>/mem unavailable for direct commit virtqueue".into());
        }
        if size == 0 || !size.is_power_of_two() || size > MAX_VQ_SIZE {
            return Err(format!("invalid commit queue size {size}"));
        }
        if !desc_table.is_multiple_of(16)
            || !avail_ring.is_multiple_of(2)
            || !used_ring.is_multiple_of(4)
        {
            return Err(format!(
                "unaligned commit queue rings (desc={desc_table:#x}, avail={avail_ring:#x}, \
                 used={used_ring:#x})"
            ));
        }
        let desc_bytes = u64::from(size) * 16;
        let avail_bytes = 4 + u64::from(size) * 2;
        let used_bytes = 4 + u64::from(size) * 8;
        let ram_spans = self.ram_spans();
        let desc_hva = translate_ram_gpa(&ram_spans, desc_table, desc_bytes).ok_or_else(|| {
            format!("commit queue desc_table {desc_table:#x}+{desc_bytes:#x} outside guest RAM")
        })?;
        let avail_hva =
            translate_ram_gpa(&ram_spans, avail_ring, avail_bytes).ok_or_else(|| {
                format!(
                    "commit queue avail_ring {avail_ring:#x}+{avail_bytes:#x} outside guest RAM"
                )
            })?;
        let used_hva = translate_ram_gpa(&ram_spans, used_ring, used_bytes).ok_or_else(|| {
            format!("commit queue used_ring {used_ring:#x}+{used_bytes:#x} outside guest RAM")
        })?;
        // Reject overlapping desc/avail/used ring structures.
        let mut ring_ranges = [
            (desc_table, desc_table + desc_bytes),
            (avail_ring, avail_ring + avail_bytes),
            (used_ring, used_ring + used_bytes),
        ];
        ring_ranges.sort_unstable();
        if ring_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("commit queue desc/avail/used rings overlap".into());
        }
        let Some(region_index) = self.window_of(&device) else {
            return Err(format!("commit queue device {device:?} has no pmem region"));
        };
        validate_and_prepare_eventfd(&kick_fd, "kick_fd")?;
        validate_and_prepare_eventfd(&call_fd, "call_fd")?;

        // Replace any prior queue on this region cleanly.
        match self.revoke_commit_queue(region_index) {
            RevokeOutcome::Clean => {
                if self.vq_broken.load(Ordering::Acquire) {
                    return Err(format!("replacing prior commit queue for {device:?} failed"));
                }
            }
            RevokeOutcome::PeerExited => {
                self.gone.store(true, Ordering::Release);
                return Ok(());
            }
            RevokeOutcome::Failed => {
                return Err(format!("replacing prior commit queue for {device:?} failed"));
            }
        }

        // Ensure the persistent `CommitWorker` is spawned and build the initial disk fast-path
        // snapshot BEFORE spawning `CommitVqWorker` so a pending kick on `kick_fd` immediately
        // sees the live disk state instead of `active == None`.
        if self.committer.is_none() {
            self.committer = Some(CommitWorker::spawn(&self.peer)?);
        }
        let initial_state = self.build_vq_disk_state(region_index)?;

        let peer = self.peer.try_clone().map_err(|err| format!("cloning peer for VQ: {err}"))?;
        let ctrl_bell = Arc::new(Bell::new().map_err(|err| format!("VQ ctrl bell: {err}"))?);
        let reply_bell = Arc::new(Bell::new().map_err(|err| format!("VQ reply bell: {err}"))?);
        let slow_reply_bell =
            Arc::new(Bell::new().map_err(|err| format!("VQ slow reply bell: {err}"))?);
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let bound_disk_id = initial_state.as_ref().map(|s| s.disk_id);
        let mut initial_reclaim_protected = self
            .reclaim_wp
            .as_ref()
            .filter(|_| self.active_reclaim.as_ref().is_some_and(|a| a.index == region_index))
            .map(|wp| wp.protect_ranges.clone())
            .unwrap_or_default();
        let mut initial_barrier_parked = false;
        for op in &self.deferred_reclaim_ops {
            if let DeferredReclaimOp::Window(req) = op
                && self.window_of(&req.device) == Some(region_index)
            {
                if Self::window_is_device_barrier(&req.change) {
                    initial_barrier_parked = true;
                } else if let window::Change::Commit { runs: Some(runs), sync: false } = &req.change
                {
                    union_ranges_bulk(&mut initial_reclaim_protected, runs);
                }
            }
        }
        let fast_path = Arc::new(Mutex::new(VqDiskFastPath {
            epoch: 0,
            paused: false,
            reclaim_protected: initial_reclaim_protected,
            barrier_parked: initial_barrier_parked,
            revoked: false,
            bound_disk_id,
            active: initial_state,
        }));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let publish_gate = Arc::new(Mutex::new(false));
        let worker_cfg = CommitVqWorkerConfig {
            region_index,
            peer,
            ram_spans,
            kick_fd,
            call_fd,
            size,
            desc_hva,
            avail_hva,
            used_hva,
            next_avail,
            next_used,
            ctrl_rx,
            ctrl_bell: ctrl_bell.clone(),
            reply_bell: reply_bell.clone(),
            slow_reply_bell,
            vm_bell: self.bell.clone(),
            vq_slow_tx: self.vq_slow_tx.clone(),
            fast_path: fast_path.clone(),
            vq_broken: self.vq_broken.clone(),
            stop_flag: stop_flag.clone(),
            publish_gate: publish_gate.clone(),
        };
        // cladefs: outside the simulation: a VM's commit queue, served on a thread of its own.
        let thread = std::thread::Builder::new()
            .name(format!("cladefsd commit-vq {device}"))
            .spawn(move || run_commit_vq_worker(worker_cfg))
            .map_err(|err| format!("spawning commit-vq worker: {err}"))?;
        self.failed_commit_queues.remove(&device);
        self.revoked_commit_queues.remove(&device);
        self.commit_queues.push(CommitQueueHandle {
            region_index,
            device,
            ctrl_tx,
            ctrl_bell,
            reply_bell,
            fast_path,
            stop_flag,
            publish_gate,
            stopped: false,
            thread: Some(thread),
        });
        Ok(())
    }

    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Maximum host pages installed by one low-priority prefault turn so a large prefault hint
    /// yields promptly to `Persist`, swaps, vCPU faults, and synchronous window requests
    /// (review 318 #1843).
    const PREFAULT_CHUNK_PAGES: u64 = 16;

    /// Serves its faults, and its persists, until the VM process goes, or the daemon drains, which
    /// lets its memory cell go: its socket shut as it goes, the VM process goes too.
    fn run(mut self) -> Result<(), String> {
        while !self.gone.load(Ordering::Acquire) {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err("the daemon drains".into());
            }
            #[cfg(target_os = "linux")]
            if self.vq_broken.load(Ordering::Acquire) {
                return Err("direct commit virtqueue failed".into());
            }
            #[cfg(target_os = "linux")]
            if self.drain_ready_cold_faults()? {
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.poll_active_reclaim()? {
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.active_reclaim.is_none()
                && let Some(op) = self.deferred_reclaim_ops.pop_front()
            {
                match op {
                    DeferredReclaimOp::VqSlow(slow) => self.serve_vq_slow_commit(slow)?,
                    DeferredReclaimOp::Window(req) => self.serve_window(req)?,
                }
                self.refresh_vq_parked_barriers();
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.inflight_faults.len() < MAX_INFLIGHT_COLD_FAULTS
                && let Some(deferred) = self.deferred_cold_faults.pop_front()
            {
                let DeferredColdFault { wake, admitted_at, work } = deferred;
                match work {
                    DeferredWork::Fault { fault, lookahead_observed } => {
                        match self.fault_inner(fault, true, admitted_at, lookahead_observed, false)
                        {
                            Ok(FaultOutcome::Resolved(woken)) => {
                                let wake_res = self.wake_uncovered(&wake, woken.as_ref());
                                crate::metrics::record_uffd_fault_queue(
                                    admitted_at.elapsed(),
                                    wake_res.is_err(),
                                );
                                wake_res?;
                            }
                            Ok(
                                FaultOutcome::Pending(covered) | FaultOutcome::Coalesced(covered),
                            ) => {
                                // Wake any sibling range inside `wake` not covered by the
                                // replacement task (e.g. a node mapped synchronously while
                                // deferred now spawning a single-page refill; review 393 #2372).
                                self.wake_uncovered(&wake, Some(&covered))?;
                            }
                            Ok(FaultOutcome::Disconnected) => {}
                            Err(err) => {
                                crate::metrics::record_uffd_fault_queue(
                                    admitted_at.elapsed(),
                                    true,
                                );
                                return Err(err);
                            }
                        }
                    }
                    DeferredWork::BringIn { index, installs, leases } => {
                        match self.try_install_all_or_requeue(
                            index,
                            installs,
                            wake.clone(),
                            admitted_at,
                            false,
                            leases,
                        ) {
                            Ok(FaultOutcome::Resolved(_)) => {
                                let wake_res = self
                                    .uffd()
                                    .wake(wake.start, wake.end - wake.start)
                                    .map_err(|err| format!("waking deferred faults: {err}"));
                                crate::metrics::record_uffd_fault_queue(
                                    admitted_at.elapsed(),
                                    wake_res.is_err(),
                                );
                                wake_res?;
                            }
                            Ok(
                                FaultOutcome::Pending(_)
                                | FaultOutcome::Coalesced(_)
                                | FaultOutcome::Disconnected,
                            ) => {}
                            Err(err) => {
                                crate::metrics::record_uffd_fault_queue(
                                    admitted_at.elapsed(),
                                    true,
                                );
                                return Err(err);
                            }
                        }
                    }
                }
                continue;
            }
            if let Ok(req) = self.swaps.try_recv() {
                self.handle_swap(req)?;
                continue;
            }
            let mut did_work = false;
            let mut persisted = false;
            if let Some(ctrl) = self.commit_queue_due.take() {
                self.handle_commit_queue_control(ctrl)?;
                did_work = true;
            }
            // Handle at most one queued `Persist`, then still give pending faults and one
            // synchronous window request a turn before taking the next `Persist` so a steady
            // stream of `Persist` frames cannot starve F_DISK commits (review 349 #2067,
            // board 15538).
            if let Some(asked) = self.persist_due.take() {
                self.persist(asked)?;
                did_work = true;
                persisted = true;
            } else {
                match self.events.try_recv() {
                    Ok(Event::Persist(asked)) => {
                        self.persist(asked)?;
                        did_work = true;
                        persisted = true;
                    }
                    Ok(Event::CommitQueue(ctrl)) => {
                        self.handle_commit_queue_control(ctrl)?;
                        did_work = true;
                    }
                    // Between maps, no answer is due.
                    Ok(Event::Answer(id, _)) => {
                        return Err(format!("an answer to map {id}, which none waited for"));
                    }
                    Err(
                        async_mpsc::error::TryRecvError::Empty
                        | async_mpsc::error::TryRecvError::Disconnected,
                    ) => {}
                }
            }
            if persisted
                && (self.gone.load(Ordering::Acquire)
                    || crate::drain::draining(self.tenant.daemon()))
            {
                continue;
            }
            // Serve at most one pending or newly arrived vCPU fault per turn so sustained
            // synchronous window traffic cannot starve vCPU faults (review 318 #1842), then
            // re-check swaps/`Persist` (at most once per turn) and serve at most one synchronous
            // window request before looping so heavy faulting or `Persist` bursts cannot starve
            // control or window work either.
            #[cfg(target_os = "linux")]
            let did_fault = if let Some(fault) = self.pending_faults.pop_front() {
                self.fault(fault)?;
                did_work = true;
                true
            } else if self.poll_fault()? {
                did_work = true;
                true
            } else {
                false
            };
            #[cfg(not(target_os = "linux"))]
            let did_fault = false;
            if did_fault {
                if self.gone.load(Ordering::Acquire) || crate::drain::draining(self.tenant.daemon())
                {
                    continue;
                }
                if let Ok(req) = self.swaps.try_recv() {
                    self.handle_swap(req)?;
                    continue;
                }
                if !persisted {
                    if let Some(asked) = self.persist_due.take() {
                        self.persist(asked)?;
                        persisted = true;
                    } else {
                        match self.events.try_recv() {
                            Ok(Event::Persist(asked)) => {
                                self.persist(asked)?;
                                persisted = true;
                            }
                            Ok(Event::CommitQueue(ctrl)) => {
                                self.handle_commit_queue_control(ctrl)?;
                            }
                            Ok(Event::Answer(id, _)) => {
                                return Err(format!(
                                    "an answer to map {id}, which none waited for"
                                ));
                            }
                            Err(
                                async_mpsc::error::TryRecvError::Empty
                                | async_mpsc::error::TryRecvError::Disconnected,
                            ) => {}
                        }
                    }
                    if persisted
                        && (self.gone.load(Ordering::Acquire)
                            || crate::drain::draining(self.tenant.daemon()))
                    {
                        continue;
                    }
                }
            }
            // Serve any slow-path commit forwarded from a `CommitVqWorker` thread, parking a
            // conflicting commit on the actively reclaiming disk so unrelated disks' slow-path and
            // stream commits never wait behind it (review 857 #5008).
            #[cfg(target_os = "linux")]
            if let Ok(slow) = self.vq_slow_rx.try_recv() {
                if self.vq_slow_conflicts_with_active_reclaim(&slow) {
                    self.park_deferred_reclaim_op(DeferredReclaimOp::VqSlow(slow));
                } else {
                    self.serve_vq_slow_commit(slow)?;
                }
                did_work = true;
            }
            // Serve one synchronous window request (coalescing consecutive `Commit`s for the same
            // `(device, cell)` into one barrier), then loop back so swaps, faults, and `Persist`
            // events are never starved by bursts of window requests (board 15132). Conflicting
            // requests on the disk with an active reclaim verification are parked in FIFO order
            // until verification completes (review 857 #5008).
            if let Some(request) = self
                .pending_windows
                .pop_front()
                .or_else(|| self.windows.as_ref().and_then(|w| w.try_recv().ok()))
            {
                #[cfg(target_os = "linux")]
                if self.window_conflicts_with_active_reclaim(&request) {
                    self.park_deferred_reclaim_op(DeferredReclaimOp::Window(request));
                } else {
                    self.serve_window(request)?;
                }
                #[cfg(not(target_os = "linux"))]
                self.serve_window(request)?;
                did_work = true;
            }
            if did_work {
                #[cfg(target_os = "linux")]
                self.maybe_step_reclaim_on_busy_turn()?;
                continue;
            }
            // No higher-priority work pending (and no cold UFFD faults waiting to wake): run at
            // most one bounded chunk of one prefault hint and requeue any remaining tail within
            // the bounded queue so even a large prefault range yields promptly to `Persist`,
            // swaps, faults, and sync window requests (review 318 #1843, board 15558).
            #[cfg(target_os = "linux")]
            let has_cold_faults =
                !self.inflight_faults.is_empty() || !self.deferred_cold_faults.is_empty();
            #[cfg(not(target_os = "linux"))]
            let has_cold_faults = false;
            #[cfg(target_os = "linux")]
            let has_active_verify =
                self.active_reclaim.is_some() || !self.deferred_reclaim_ops.is_empty();
            #[cfg(not(target_os = "linux"))]
            let has_active_verify = false;
            let hint = if has_cold_faults || has_active_verify {
                None
            } else {
                self.prefaults.lock().unwrap().pop_front()
            };
            if let Some(hint) = hint {
                let ps = page_size();
                let chunk = Self::PREFAULT_CHUNK_PAGES.saturating_mul(ps).max(ps);
                let step = if hint.len > chunk
                    && hint.at.is_multiple_of(ps)
                    && hint.len.is_multiple_of(ps)
                {
                    chunk
                } else {
                    hint.len
                };
                if self.prefault(&hint.device, hint.at, step).is_ok() && hint.len > step {
                    let mut queue = self.prefaults.lock().unwrap();
                    if queue.len() < window::MAX_PREFAULT_HINTS {
                        queue.push_front(window::PrefaultHint {
                            device: hint.device,
                            at: hint.at + step,
                            len: hint.len - step,
                        });
                    }
                }
                #[cfg(target_os = "linux")]
                self.maybe_step_reclaim_on_busy_turn()?;
                continue;
            }
            // Incremental background `F_DISK` private-page reclaim (board 15816, board 16619,
            // board 16661): runs at most one bounded scan slice or launches one async UFFD-WP
            // verification batch per turn and yields back to faults, swaps, commits, and `Persist`.
            // Disk eligibility is checked BEFORE sampling host/cgroup pressure so healthy VMs with
            // nothing due do zero procfs I/O (review 461 #2935).
            #[cfg(target_os = "linux")]
            if !has_cold_faults && !has_active_verify {
                self.turns_since_reclaim_check = 0;
                if let Some(index) = self.next_reclaim_disk()
                    && self.step_reclaim_disk_private(index)?
                {
                    continue;
                }
            }
            // All queues empty: block until a fault or bell wakeup arrives. Shorten the sleep
            // bound while a draining reclaim pass is waiting for a `DiskReclaimPool` permit
            // (review 842 #4936).
            #[cfg(target_os = "linux")]
            let wait_ms = {
                let base = rss_scan_interval().as_millis().clamp(1, 100) as i32;
                if self.has_active_reclaim() { base.min(25) } else { base }
            };
            #[cfg(not(target_os = "linux"))]
            let wait_ms = 100;
            let _ = self.wait_timeout(wait_ms)?;
        }
        #[cfg(target_os = "linux")]
        self.finish_disk_commits();
        Ok(())
    }

    /// Periodically advances incremental background `F_DISK` private-page reclaim by one bounded
    /// step even while `Vm::run` is continuously busy with faults, window requests, or prefault
    /// hints (board 16619, review 842 #4942).
    #[cfg(target_os = "linux")]
    fn maybe_step_reclaim_on_busy_turn(&mut self) -> Result<(), String> {
        if self.active_reclaim.is_some() || !self.deferred_reclaim_ops.is_empty() {
            return Ok(());
        }
        self.turns_since_reclaim_check = self.turns_since_reclaim_check.saturating_add(1);
        if self.turns_since_reclaim_check >= RECLAIM_BUSY_TURN_CADENCE {
            self.turns_since_reclaim_check = 0;
            if let Some(index) = self.next_reclaim_disk() {
                let _ = self.step_reclaim_disk_private(index)?;
            }
        }
        Ok(())
    }

    /// Maximum queued window requests inspected (or buffered in `pending_windows`) while
    /// coalescing consecutive `Commit`s in one turn so a large backlog of window requests cannot
    /// delay vCPU fault polling or `Persist` (review 319 #1852).
    const MAX_COMMIT_COALESCE_SCAN: usize = 32;

    /// Serves one synchronous window request, coalescing consecutive `Commit` requests for the
    /// same `(device, cell)` into one `commit_disk` barrier while preserving per-device ordering.
    fn serve_window(&mut self, mut request: window::Request) -> Result<(), String> {
        // Never coalesce from the live channel past any older parked same-device operation in
        // `deferred_reclaim_ops` (such as a parked `DetachDisk`, `Discard`, or `VqSlow`; review
        // 858 #5013).
        #[cfg(target_os = "linux")]
        let has_deferred_for_device = {
            let req_region = self.window_of(&request.device);
            self.deferred_reclaim_ops.iter().any(|op| match op {
                DeferredReclaimOp::Window(r) => r.device == request.device,
                DeferredReclaimOp::VqSlow(s) => req_region == Some(s.region_index),
            })
        };
        #[cfg(not(target_os = "linux"))]
        let has_deferred_for_device = false;
        if matches!(request.change, window::Change::Commit { .. })
            && !has_deferred_for_device
            && self.pending_windows.len() < Self::MAX_COMMIT_COALESCE_SCAN
            && self.pending_windows.iter().all(|r| r.device != request.device)
        {
            let mut extra_answers = Vec::new();
            let mut scanned = 0usize;
            while scanned < Self::MAX_COMMIT_COALESCE_SCAN
                && self.pending_windows.len() < Self::MAX_COMMIT_COALESCE_SCAN
                && let Some(Ok(next)) = self.windows.as_ref().map(Receiver::try_recv)
            {
                scanned += 1;
                #[cfg(target_os = "linux")]
                let conflicts_reclaim = self.window_conflicts_with_active_reclaim(&next);
                #[cfg(not(target_os = "linux"))]
                let conflicts_reclaim = false;
                if !conflicts_reclaim
                    && matches!(next.change, window::Change::Commit { .. })
                    && next.device == request.device
                    && Arc::ptr_eq(&next.cell, &request.cell)
                {
                    if let (
                        window::Change::Commit { runs: base_runs, sync: base_sync },
                        window::Change::Commit { runs: next_runs, sync: next_sync },
                    ) = (&mut request.change, next.change)
                    {
                        *base_sync |= next_sync;
                        match (base_runs.as_mut(), next_runs) {
                            (Some(a), Some(b)) => a.extend(b),
                            // Either request asks for a full snapshot/quiesce commit.
                            _ => *base_runs = None,
                        }
                    }
                    release_cell_async(&self.runtime, next.cell);
                    extra_answers.push(next.answer);
                } else {
                    let same_device = next.device == request.device;
                    self.pending_windows.push_back(next);
                    if same_device {
                        break;
                    }
                }
            }
            self.window_with_extra(request, extra_answers)
        } else {
            self.window(request)
        }
    }

    /// Temporarily releases this handler's memory cell handles so `PromoteEphemeralCell` can cut
    /// over the closed cell directory (ephemeral -> bucket-backed), then reattaches the reopened
    /// `EmbeddedCell` and rebinds every placed memory extent in the host's extent cache.
    fn handle_swap(&mut self, req: SwapRequest) -> Result<(), String> {
        bucket_cell::buggify::probe("mem_handle_swap");
        if matches!(
            *req.slot.lock().unwrap_or_else(PoisonError::into_inner),
            SwapSlotState::Cancelled
        ) {
            // Caller timed out or cancelled before we started draining; skip swap cleanly
            // (review 541 #3503, review 550 #3556).
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        self.settle_active_reclaim()?;
        #[cfg(target_os = "linux")]
        if !self.drain_inflight_faults()? {
            // VM disconnected during drain: drop `req` so `pause_for_swap` sees backend exit
            // without releasing `self.memory` while workers could still be unwinding (review 387
            // finding 2330).
            return Ok(());
        }
        if matches!(
            *req.slot.lock().unwrap_or_else(PoisonError::into_inner),
            SwapSlotState::Cancelled
        ) {
            return Ok(());
        }
        // Hold placement-aware cache identity for this cell BEFORE closing `self.memory` so an
        // unrelated closed cell's `forget()` cannot revoke our still-mapped `CachedExtent`s during
        // the pause, while a shred of this cell still revokes them and is caught on resume
        // (review 300 finding 1751).
        let placed = self.placed_memory_extents();
        let swap_hold = self.cell().hold_for_swap(&placed);
        // Drop `blocks` and `cell` first while keeping `embedded` alive so we hand its `CellTable`
        // `Hold` directly to `PromoteEphemeralCell` with zero ownership gap (review 541 #3502).
        let MemoryHandle { blocks, cell, embedded } =
            self.memory.take().expect("memory cell attached");
        drop(blocks);
        drop(cell);
        let handed = {
            let mut state = req.slot.lock().unwrap_or_else(PoisonError::into_inner);
            match &mut *state {
                SwapSlotState::Pending(tx) => match tx.take() {
                    Some(tx) => match tx.send(embedded) {
                        Ok(()) => {
                            *state = SwapSlotState::HandedOver;
                            Ok(())
                        }
                        Err(embedded) => Err(embedded),
                    },
                    None => Err(embedded),
                },
                SwapSlotState::Cancelled | SwapSlotState::HandedOver => Err(embedded),
            }
        };
        if let Err(embedded) = handed {
            // Caller timed out/cancelled before we committed to parking: restore our live handle
            // and keep the VM running without parking (review 541 #3503, review 550 #3556).
            let cell = embedded.open_cell().clone();
            let blocks = open_blocks(&embedded)?;
            self.memory = Some(MemoryHandle { blocks, cell, embedded });
            drop(swap_hold);
            return Ok(());
        }
        let ReopenCell { embedded, ack } = req
            .reopen
            .blocking_recv()
            .map_err(|_| "memory cell promotion ended before reopening cell".to_owned())?;
        let embedded = match embedded {
            Ok(embedded) => embedded,
            Err(err) => {
                let _ = ack.send(Err(err.clone()));
                return Err(err);
            }
        };
        let cell = embedded.open_cell().clone();
        let blocks = match open_blocks(&embedded) {
            Ok(blocks) => blocks,
            Err(err) => {
                let _ = ack.send(Err(err.clone()));
                return Err(err);
            }
        };
        self.memory = Some(MemoryHandle { blocks, cell, embedded });
        let rebound = self.rebind_memory_extents(&placed);
        drop(swap_hold);
        let _ = ack.send(rebound.clone());
        rebound
    }

    /// Collects every distinct [`CachedExtent`] currently referenced by guest RAM or restored
    /// `Mapped::Image` window pieces, deduplicated by `Arc` identity.
    fn placed_memory_extents(&self) -> Vec<Arc<CachedExtent>> {
        let mut seen: BTreeSet<usize> = BTreeSet::new();
        let mut placed: Vec<Arc<CachedExtent>> = Vec::new();
        let mut push = |cached: &Arc<CachedExtent>| {
            if seen.insert(Arc::as_ptr(cached) as usize) {
                placed.push(Arc::clone(cached));
            }
        };
        for region in &self.regions {
            match &region.kind {
                RegionKind::GuestRam { nodes } => {
                    for piece in region.pieces.values() {
                        push(&piece.cached);
                    }
                    for node in nodes.values() {
                        let items = node.0.lock().unwrap_or_else(PoisonError::into_inner);
                        for (cached, _, _) in items.iter() {
                            push(cached);
                        }
                    }
                }
                RegionKind::Disk(_) | RegionKind::Unattached => {}
            }
        }
        placed
    }

    /// Re-registers `self.cell()` on every `CachedExtent` still referenced by guest RAM or
    /// restored `Mapped::Image` window pieces so parts evicted after a live promotion swap page
    /// back in through the new bucket-backed `OpenCell` rather than the dropped ephemeral one,
    /// verifies that none of those placed entries was revoked or replaced during the pause
    /// (review 300 finding 1751), and updates any promoted tenant `piece.cached` handles to their
    /// live default-arena `CachedExtent` so future refills use the reopened cell while `Placed`
    /// retains the original handle for balanced `unplace`/`unplace_pinned` (hotbed review 409
    /// #2504).
    fn rebind_memory_extents(&mut self, placed: &[Arc<CachedExtent>]) -> Result<(), String> {
        let cell = self.cell().clone();
        let mut promoted_rebinds: HashMap<usize, Arc<CachedExtent>> = HashMap::new();
        for cached in placed {
            let extent = cached.extent();
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            let current = self
                .runtime
                .block_on(cell.rebind_cached(extent))
                .map_err(|errno| format!("rebinding cached memory extent {extent:?}: {errno:?}"))?;
            let live = if Arc::ptr_eq(&current, cached) {
                // `rebind_cached` matched `cached` directly; follow `current()` once in case a
                // public promotion occurred after `rebind_cached` released the cache lock (hotbed
                // review 410 #2516). Promotion already adopted `cell` from `cached`'s holders.
                current.current()
            } else {
                // Otherwise `current` must be the default-arena entry `cached` was promoted into.
                let expected = cached.current();
                if !Arc::ptr_eq(&current, &expected) {
                    return Err(format!(
                        "cached memory extent {extent:?} was revoked or replaced during live promotion"
                    ));
                }
                current
            };
            if cached.is_revoked() || live.is_revoked() {
                return Err(format!(
                    "cached memory extent {extent:?} was revoked or replaced during live promotion"
                ));
            }
            if !Arc::ptr_eq(cached, &live) {
                promoted_rebinds.insert(Arc::as_ptr(cached) as usize, live);
            }
        }
        if !promoted_rebinds.is_empty() {
            for region in &mut self.regions {
                if matches!(region.kind, RegionKind::GuestRam { .. }) {
                    for piece in region.pieces.values_mut() {
                        if let Some(promoted) =
                            promoted_rebinds.get(&(Arc::as_ptr(&piece.cached) as usize))
                        {
                            piece.cached = Arc::clone(promoted);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Waits a while for a fault, which it serves, or the reader's bell, which it silences: whether
    /// it served a fault.
    /// Polls `uffd` non-blockingly for one ready vCPU fault without draining the bell (review 318
    /// #1842).
    #[cfg(target_os = "linux")]
    fn poll_fault(&mut self) -> Result<bool, String> {
        match &self.filling {
            Filling::Faults(uffd) => {
                match uffd.next(0, None).map_err(|e| format!("its faults: {e}"))? {
                    Next::Fault(fault) => {
                        self.fault(fault)?;
                        Ok(true)
                    }
                    Next::Also | Next::Nothing => Ok(false),
                }
            }
            Filling::Eager => Ok(false),
        }
    }

    fn wait_timeout(&mut self, timeout_ms: i32) -> Result<bool, String> {
        match &self.filling {
            #[cfg(target_os = "linux")]
            Filling::Faults(uffd) => {
                match uffd
                    .next(timeout_ms, Some(self.bell.fd()))
                    .map_err(|e| format!("its faults: {e}"))?
                {
                    Next::Fault(fault) => {
                        self.fault(fault)?;
                        return Ok(true);
                    }
                    // Rung as the reader passed an event on: what shortens the wait for it.
                    Next::Also => self.bell.answer(),
                    Next::Nothing => {}
                }
            }
            // Nothing faults: what it waits for is the reader's.
            Filling::Eager => {
                self.bell.wait(timeout_ms).map_err(|err| format!("its bell: {err}"))?;
            }
        }
        Ok(false)
    }

    /// Its userfaultfd, which a VM process filled lazily has.
    #[cfg(target_os = "linux")]
    fn uffd(&self) -> &Uffd {
        match &self.filling {
            Filling::Faults(uffd) => uffd,
            Filling::Eager => unreachable!("a userfaultfd's call for a VM process with none"),
        }
    }

    /// Lists every node of its guest memory resolved, ahead of any touch, for a VM process with no
    /// userfaultfd, which nothing of its memory may be missing for (board 15017).
    fn list_resolved(&mut self) -> Result<(), String> {
        for index in 0..self.regions.len() {
            let described = &self.regions[index].described;
            if described.pmem_id.is_some() || described.size == 0 {
                continue;
            }
            let last = described.size as u64 - 1;
            for node in self.node_of(index, 0)..=self.node_of(index, last) {
                self.map_node(index, node)?;
            }
        }
        Ok(())
    }

    /// Checks `fault` against any active `self.reclaim_wp` UFFD-WP write freeze:
    /// - Returns `Some(None)` if `fault` is a `WP` fault inside `protect_ranges` (deferring it to
    ///   `reclaim_wp.deferred_wp` until the reclaim batch finishes `send_map(Entry::Lazy)` or
    ///   unprotects skipped ranges).
    /// - Returns `Some(Some(true))` if `fault` is a `MISSING`/`MINOR` fault inside
    ///   `protect_ranges` so the caller resolves it synchronously with `force_wp = true`.
    /// - Returns `None` if `fault` lies outside `protect_ranges` (or no freeze is active).
    #[cfg(target_os = "linux")]
    fn check_reclaim_wp(&mut self, fault: &Fault) -> Option<Option<bool>> {
        let in_protected = self.reclaim_wp.as_ref().is_some_and(|wp| {
            fault
                .address
                .checked_sub(wp.base)
                .is_some_and(|off| ranges_overlap(&wp.protect_ranges, off..off.saturating_add(1)))
        });
        if !in_protected {
            return None;
        }
        if fault.wp {
            self.reclaim_wp.as_mut().expect("checked Some above").deferred_wp.push(*fault);
            Some(None)
        } else {
            Some(Some(true))
        }
    }

    /// Resolves `fault`: of a lazy range of guest memory, the image's node around it mapped, its
    /// pages installed, and every fault on the node woken; of a node mapped, its page installed if
    /// a file entry maps it, and the fault woken. A fault this reads may be one woken already: a
    /// second of a node, before its map, on a page the map installed, or zeros.
    #[cfg(target_os = "linux")]
    fn fault(&mut self, fault: Fault) -> Result<(), String> {
        if let Some(action) = self.check_reclaim_wp(&fault) {
            if let Some(force_wp) = action {
                return self.fault_sync_wp(fault, force_wp);
            }
            return Ok(());
        }
        let _ = self.fault_inner(fault, true, Instant::now(), false, false)?;
        Ok(())
    }

    /// Synchronous variant of [`Vm::fault`] for nested wait loops (`run_copy_task`,
    /// `wait_for_flush_condition`, `wait_for_vq_reply`, `settle_active_reclaim`) so copy faults
    /// never deadlock waiting on `cold_done_rx` and barrier waits never admit new asynchronous
    /// cold faults (review 380 #2292 & #2294, board 16661).
    #[cfg(target_os = "linux")]
    fn fault_sync(&mut self, fault: Fault) -> Result<(), String> {
        if let Some(action) = self.check_reclaim_wp(&fault) {
            if let Some(force_wp) = action {
                return self.fault_sync_wp(fault, force_wp);
            }
            return Ok(());
        }
        let _ = self.fault_inner(fault, false, Instant::now(), true, false)?;
        Ok(())
    }

    /// Synchronous variant of [`Vm::fault`] that installs non-WP faults write-protected when
    /// `force_wp` is true, preserving a UFFD-WP freeze during `reclaim_disk_private` (board 15781).
    #[cfg(target_os = "linux")]
    fn fault_sync_wp(&mut self, fault: Fault, force_wp: bool) -> Result<(), String> {
        let _ = self.fault_inner(fault, false, Instant::now(), true, force_wp)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn fault_inner(
        &mut self,
        fault: Fault,
        allow_async: bool,
        admitted_at: Instant,
        lookahead_observed: bool,
        force_wp: bool,
    ) -> Result<FaultOutcome, String> {
        bucket_cell::buggify::maybe_yield_sync("mem::uffd_fault");
        let ps = page_size();
        let address = fault.address & !(ps - 1);
        let index = (self.regions.iter())
            .position(|r| {
                let base = r.described.base_host_virt_addr;
                (base..base + r.described.size as u64).contains(&address)
            })
            .ok_or_else(|| format!("a fault at {address:#x}, in no region"))?;
        let offset = address - self.regions[index].described.base_host_virt_addr;
        // A late-arriving stale fault on a detached window or unmapped `VmaKind::None` span
        // (unregistered from userfaultfd) has no VMA left to unprotect; wake any thread parked in
        // `handle_userfault` and drop the fault rather than failing with `ENOENT` and killing the
        // VM memory backend (board 15292, review 283 finding 1634).
        if self.regions[index].layout.is_unmapped(offset)
            || self.regions[index].disk().is_some_and(|disk| offset >= disk.size)
        {
            let _ = self.uffd().wake(address, ps);
            return Ok(FaultOutcome::Resolved(Some(address..address + ps)));
        }
        if fault.wp {
            let unregistered = self.regions[index].layout.is_unregistered_zeros(offset);
            if unregistered {
                // Stale WP fault from a briefly WP-protected `Entry::Zeros` range that has since
                // been unregistered (e.g. skipped during reclaim): already woken.
                let _ = self.uffd().wake(address, ps);
                return Ok(FaultOutcome::Resolved(Some(address..address + ps)));
            }
            let (stale_reclaimed, disk_dirtied) = {
                let region = &mut self.regions[index];
                if let Some(disk) = region.disk_mut() {
                    let node = offset / node_bytes(&disk.blocks);
                    if disk.is_lazy(offset) {
                        (true, false)
                    } else {
                        disk.dirty.insert(offset);
                        let next_gen = disk.next_lru_gen();
                        disk.note_touched_node(node, next_gen);
                        disk.stats.wp_faults += 1;
                        crate::metrics::record_disk_wp_fault();
                        (false, true)
                    }
                } else {
                    (false, false)
                }
            };
            if stale_reclaimed {
                // Stale WP fault queued before an atomic reclaim replaced this node with
                // `Entry::Lazy`: wake the waiter so it retries on the new `Entry::Lazy` VMA
                // (`UFFD_MISSING`) rather than sleeping forever on `fault_wqh`.
                self.uffd()
                    .wake(address, ps)
                    .map_err(|err| format!("waking stale wp fault at {address:#x}: {err}"))?;
                return Ok(FaultOutcome::Resolved(Some(address..address + ps)));
            }
            // Invalidate the VQ fast path BEFORE unprotecting the newly WP-dirtied page so no
            // concurrent fast flush with an empty or disjoint run list can acknowledge without
            // draining `disk.dirty`.
            if disk_dirtied {
                self.disable_vq_fast_path(index);
            }
            self.uffd()
                .writeprotect(address, ps, false)
                .map_err(|err| format!("unprotecting {address:#x}: {err}"))?;
            return Ok(FaultOutcome::Resolved(None));
        }
        if !self.regions[index].of_an_image() {
            // A window's: of a page a file entry maps, as its zeros and nothing fault nowhere.
            // One a change remapped since the fault finds its new mapping, woken.
            if allow_async {
                let wake = address..address + ps;
                if let Some(covered) = self.existing_cover_range(index, address) {
                    return Ok(FaultOutcome::Coalesced(covered));
                }
                let fetches = self.missing_piece_fetches(index, &[(offset, ps)]);
                if !fetches.is_empty() {
                    return self.admit_or_defer_bring_in(
                        index,
                        vec![(offset, ps)],
                        wake,
                        fetches,
                        admitted_at,
                        true,
                        Vec::new(),
                    );
                }
                match self.try_install_all_or_requeue(
                    index,
                    vec![(offset, ps)],
                    wake,
                    admitted_at,
                    true,
                    Vec::new(),
                )? {
                    FaultOutcome::Resolved(_) => {}
                    other => return Ok(other),
                }
            } else {
                self.install_dontwake_wp(index, offset, ps, force_wp)?;
            }
            self.uffd().wake(address, ps).map_err(|err| format!("waking a fault: {err}"))?;
            return Ok(FaultOutcome::Resolved(Some(address..address + ps)));
        }
        let node = self.node_of(index, offset);
        let woken = if self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node)) {
            if allow_async && let Some(covered) = self.existing_cover_range(index, address) {
                return Ok(FaultOutcome::Coalesced(covered));
            }
            let has_piece = self.has_live_piece(index, offset);
            if has_piece {
                if allow_async {
                    let wake = address..address + ps;
                    let fetches = self.missing_piece_fetches(index, &[(offset, ps)]);
                    if !fetches.is_empty() {
                        return self.admit_or_defer_bring_in(
                            index,
                            vec![(offset, ps)],
                            wake,
                            fetches,
                            admitted_at,
                            true,
                            Vec::new(),
                        );
                    }
                    match self.try_install_all_or_requeue(
                        index,
                        vec![(offset, ps)],
                        wake,
                        admitted_at,
                        true,
                        Vec::new(),
                    )? {
                        FaultOutcome::Resolved(_) => {}
                        other => return Ok(other),
                    }
                } else {
                    self.check_image_healthy(index, "installing image pages")?;
                    let stale = self.install_dontwake_wp_or_stale(index, offset, ps, force_wp)?;
                    if stale.is_some() {
                        // Board 15793: `piece.cached` was retired or concurrently freed while
                        // paging in; fall back to reading the authoritative page from
                        // `BlockDevice` via `UFFDIO_COPY`.
                        self.install_backing_page_sync(index, offset, force_wp)?;
                    } else {
                        self.check_image_healthy(index, "installing image pages")?;
                    }
                }
            } else if !self.regions[index].layout.is_unregistered_zeros(offset) {
                // Either the node was materialized directly into its `Entry::Lazy` anonymous VMA
                // (over-budget disk node or persist-time fault, review 281 finding 1611) and this
                // page was later discarded (`MADV_DONTNEED`), OR an already-mapped `Entry::File`
                // piece's extent was retired/freed by a later `BlockDevice` compaction and its
                // arena slab was evicted under host memory pressure (board 15793): copy the single
                // authoritative backing page rather than calling `map_node` over sibling
                // guest-written pages.
                if allow_async && !self.has_pending_disk_commits(index) {
                    return self.admit_or_defer_read_backing_page(
                        fault,
                        index,
                        offset,
                        address..address + ps,
                        admitted_at,
                    );
                }
                self.install_backing_page_sync(index, offset, force_wp)?;
            }
            address..address + ps
        } else if allow_async {
            if let Some(covered) = self.existing_cover_range(index, address) {
                return Ok(FaultOutcome::Coalesced(covered));
            }
            // Fast hot path: if every tree leaf, extent cache entry, and cache part covering this
            // node is already resident in memory, map, install, and wake synchronously in
            // microseconds. Otherwise prepare tree lookup, extent open, `place`, `bring_in` (and
            // over-budget materialization) completely off the `Vm::run` thread (board 15558,
            // review 380 finding 2297).
            match self.map_node_hot_or_async(fault, index, node, admitted_at, lookahead_observed)? {
                FaultOutcome::Resolved(Some(range)) => range,
                other => return Ok(other),
            }
        } else {
            self.map_node(index, node)?
        };
        let (start, len) = (woken.start, woken.end - woken.start);
        self.uffd().wake(start, len).map_err(|err| format!("waking faults: {err}"))?;
        self.maybe_spawn_deferred_reclaim(index);
        Ok(FaultOutcome::Resolved(Some(woken)))
    }

    /// The image's node holding region `index`'s byte `offset`.
    fn node_of(&self, index: usize, offset: u64) -> u64 {
        let (blocks, from) = self.image_of(index);
        (from + offset) / node_bytes(&blocks)
    }

    /// Maps image node `node`'s part of region `index` anew, over its lazy entry, or, in a
    /// persist, over its mapping: each run of the image's data its extent's part, placed, a hole
    /// zeros; then installs its pages ahead of the guest's touches. What the node's mapping
    /// placed before, it unplaces. Returns where it maps, in the VM process.
    ///
    /// Within its guest memory's budget (board 14703): a guest-memory node whose runs would pass
    /// it is written again first, whole, its bytes one run of new extents' (zeros too), which maps
    /// as a few file entries, one a part, rather than refused, or the VM ended. A disk node
    /// (`RegionKind::Disk`) is never rewritten on a read fault because `disk.blocks` may hold
    /// uncommitted `discard_disk` calls or in-flight/failed `commit_disk` state that only an
    /// explicit `commit_disk` may commit (board 15227). One that passes it still is mapped all the
    /// same, said once: the host's `vm.max_map_count` is too small for the VM.
    fn map_node(&mut self, index: usize, node: u64) -> Result<Range<u64>, String> {
        let described = self.regions[index].described.clone();
        let (blocks, image_start) = self.image_of(index);
        // A disk's mappings are its VM's windows' (board 14870).
        let windows = self.regions[index].is_window();
        let budget = if windows { self.budget.windows } else { self.budget.memory };
        let node_bytes = node_bytes(&blocks);
        let region_end = match self.regions[index].disk() {
            Some(disk) => image_start + disk.size,
            None => image_start + described.size as u64,
        };
        let start = (node * node_bytes).max(image_start);
        let end = ((node + 1) * node_bytes).min(region_end);
        if start >= end {
            return Err(format!(
                "node {node} range {start:#x}..{end:#x} lies outside region {index} ({image_start:#x}..{region_end:#x})"
            ));
        }
        let (from, to) = (start - image_start, end - image_start);
        let is_disk = self.regions[index].disk().is_some();
        loop {
            let mut listing = Listing::default();
            let (mut tree_epoch, mut lease) =
                self.list_image(&mut listing, index, from..to, None)?;
            let mut steps = self.lay_out(index, &listing.entries);
            if self.mappings(windows) > budget {
                #[cfg(target_os = "linux")]
                if is_disk {
                    // Keep disk mappings within `budget.windows` without ever calling `rewrite()` /
                    // `blocks.flush()` on `disk.blocks` (board 15227, review 265 finding 1463): undo
                    // the layout split and materialize the node's pages directly into the existing
                    // `Entry::Lazy` anonymous VMA via `uffd.copy(..., true)` (0 new VMAs, full
                    // UFFD-WP dirty tracking, and sees uncommitted `discard_disk` holes).
                    self.regions[index].layout.undo(steps);
                    drop(listing);
                    drop(lease);
                    self.materialize_disk_node(index, node, start..end, from)?;
                    self.maybe_spawn_deferred_reclaim(index);
                    let host = |at: u64| described.base_host_virt_addr + (at - image_start);
                    return Ok(host(start)..host(end));
                }
                if !is_disk {
                    self.regions[index].layout.undo(steps);
                    // What it placed, unplaced, before the node's runs change.
                    drop(listing);
                    drop(lease);
                    rewrite(&blocks, start..end)?;
                    listing = Listing::default();
                    (tree_epoch, lease) = self.list_image(&mut listing, index, from..to, None)?;
                    steps = self.lay_out(index, &listing.entries);
                }
                if self.mappings(windows) > budget
                    && !std::mem::replace(&mut self.over_budget, true)
                {
                    log::error!(
                        "cladefsd: a VM's {} maps {} runs, past its budget of {budget} \
                         (raise vm.max_map_count)",
                        if windows { "disk" } else { "guest memory" },
                        self.mappings(windows),
                    );
                }
            }
            self.check_image_healthy(index, &format!("mapping node {node}"))?;
            if is_disk
                && (tree_epoch != blocks.tree_epoch()
                    || listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired()))
            {
                self.regions[index].layout.undo(steps);
                drop(listing);
                drop(lease);
                continue;
            }
            drop(steps);
            let Listing { entries, fds, pieces, placed, .. } = listing;
            // For an eager VM process, page every pinned part in before sending the map so a
            // page-in failure never leaves the VM partially remapped (review 242 finding 1259).
            // Only move `placed` to `self.eager_pinned` if `send_map` fails (when the VM may have
            // applied part of the map before disconnecting); once `send_map` succeeds, the VM has
            // atomically replaced the node's mapping so `region.nodes` owns the active `placed`
            // and drops any superseded generation cleanly (board 15421, review 428 #2672).
            let eager = matches!(self.filling, Filling::Eager);
            if eager {
                self.page_in_pieces(&pieces)?;
            }
            // Clear `from..to` from the VQ fast-path's cached `lazy_ranges` BEFORE installing pages
            // into the guest address space so a concurrent flush can never skip newly writable
            // pages.
            #[cfg(target_os = "linux")]
            if is_disk {
                self.clear_vq_lazy_range(index, from..to);
            }
            if let Err(err) = self.send_map(index, entries, &fds) {
                if eager && !placed.is_empty() {
                    self.eager_pinned.push(placed);
                }
                return Err(err);
            }
            let region = &mut self.regions[index];
            cut(&mut region.pieces, from, to);
            let installs: Vec<(u64, u64)> =
                pieces.iter().map(|(offset, piece)| (*offset, piece.len)).collect();
            region.pieces.extend(pieces);
            // What it mapped before, mapped no more.
            if let Some(nodes) = region.nodes_mut() {
                drop(nodes.insert(node, placed));
            }
            if let Some(disk) = region.disk_mut() {
                disk.remove_lazy(from..to);
            }
            #[cfg(target_os = "linux")]
            if is_disk {
                self.refresh_vq_fast_path(index);
            }
            // Ahead of the guest's touches: bring in every distinct part of the node concurrently,
            // then install each piece's pages (batched per contiguous present run; board 15486),
            // while holding `lease` so no concurrent flush can free or retire them (review 395
            // findings 2399 & 2400).
            self.prefetch_pieces(index, &installs)?;
            self.check_image_healthy(index, &format!("installing node {node}"))?;
            for (offset, len) in installs {
                self.install_dontwake(index, offset, len)?;
            }
            self.check_image_healthy(index, &format!("mapping node {node}"))?;
            drop(lease);
            #[cfg(target_os = "linux")]
            self.maybe_spawn_deferred_reclaim(index);
            let host = |at: u64| described.base_host_virt_addr + (at - image_start);
            return Ok(host(start)..host(end));
        }
    }

    /// Materializes an over-budget fragmented `F_DISK` node directly into its existing
    /// `Entry::Lazy` anonymous VMA via `uffd.copy(..., true)` without adding VMAs or flushing
    /// `disk.blocks` (board 15227, review 265 findings 1462 & 1463).
    #[cfg(target_os = "linux")]
    fn materialize_disk_node(
        &mut self,
        index: usize,
        node: u64,
        range: Range<u64>,
        from: u64,
    ) -> Result<(), String> {
        self.check_image_healthy(index, &format!("materializing node {node}"))?;
        let (blocks, _) = self.image_of(index);
        // Snapshot effective discards BEFORE reading `blocks` so a concurrent async discard flush
        // retiring its overlay mid-read cannot expose pre-discard bytes (review 857 #5006).
        let pending_discards = self.effective_pending_discards(index);
        let len = (range.end - range.start) as usize;
        let mut bytes = vec![0u8; len];
        let read = blocks
            .read(range.start, &mut bytes)
            .map_err(|err| format!("reading disk node at {:#x}: {err:#}", range.start))?;
        if read != len {
            return Err(format!("{read} bytes of disk node at {:#x}, of {len}", range.start));
        }
        if !pending_discards.is_empty() {
            zero_discarded_bytes(range.start, &mut bytes, &pending_discards);
        }
        drop(pending_discards);
        // Re-check health after the blocking read before copying bytes into guest memory, and
        // again after copying before returning to wake (review 396 findings 2411 & 2412).
        self.check_image_healthy(index, &format!("materializing node {node}"))?;
        self.install_materialized_bytes(index, node, from, &bytes)?;
        self.check_image_healthy(index, &format!("materializing node {node}"))
    }

    /// Copies already-read bytes of an over-budget `F_DISK` node into its existing `Entry::Lazy`
    /// anonymous VMA and marks the node materialized without blocking on storage I/O.
    #[cfg(target_os = "linux")]
    fn install_materialized_bytes(
        &mut self,
        index: usize,
        node: u64,
        from: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        let ps = page_size();
        let len = bytes.len();
        let base = self.regions[index].described.base_host_virt_addr;
        // Clear `from..from + len` from the VQ fast-path's cached `lazy_ranges` BEFORE `UFFDIO_COPY`
        // makes the pages writable in guest memory so a concurrent flush cannot discard a write.
        self.clear_vq_lazy_range(index, from..from + len as u64);
        // Validate health AFTER `clear_vq_lazy_range` and use `UFFDIO_COPY_MODE_DONTWAKE` so no
        // parked reader is woken until the caller's final health check succeeds and calls
        // `uffd.wake(...)` (review 398 finding 2431).
        self.check_image_healthy(index, &format!("materializing node {node}"))?;
        // Fast path: install the whole node in one `UFFDIO_COPY` ioctl (`DONTWAKE`); fall back to
        // page-by-page if part of the range was already populated (`EEXIST`), crossed a VMA
        // boundary after a partial-node resize (`ENOENT`), or made partial progress (`EAGAIN`).
        match self.uffd().copy_dontwake(base + from, bytes, false) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EEXIST | libc::ENOENT | libc::EAGAIN)
                ) =>
            {
                for off in (0..len).step_by(ps as usize) {
                    self.check_image_healthy(index, &format!("materializing node {node}"))?;
                    let address = base + from + off as u64;
                    match self.uffd().copy_dontwake(address, &bytes[off..off + ps as usize], false)
                    {
                        Ok(()) => {}
                        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(err) => {
                            return Err(format!("installing disk page {address:#x}: {err}"));
                        }
                    }
                }
            }
            Err(err) => return Err(format!("installing disk node {:#x}: {err}", base + from)),
        }
        let region = &mut self.regions[index];
        cut(&mut region.pieces, from, from + len as u64);
        if let Some(disk) = region.disk_mut() {
            drop(disk.nodes.insert(node, Placed::default()));
            disk.remove_lazy(from..from + len as u64);
        }
        self.refresh_vq_fast_path(index);
        self.check_image_healthy(index, &format!("materializing node {node}"))
    }

    /// Lists `len` bytes of extent `extent` of `cell`'s, from its byte `at`, mapped at `offset` in
    /// a region: its parts placed, each a file entry of its arena, the pieces they map held by
    /// `placed` if a window's; what of `len` is past the extent, zeros.
    #[allow(clippy::too_many_arguments)]
    fn list_extent(
        &self,
        listing: &mut Listing,
        cell: &Arc<OpenCell>,
        extent: ExtentId,
        at: u64,
        len: u64,
        offset: u64,
        placed: Option<&Arc<Placed>>,
    ) -> Result<(), Errno> {
        let ps = page_size();
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        let (cached, within) = self.runtime.block_on(cell.extent_for_list(extent, at, len))?;
        // An extent ending inside a host page, as on a host of pages past 4 KiB: its last page
        // would be part extent and part zeros, which no entry maps, and the VM process would
        // refuse the map, ending the backend. Refused here, until such pages are composed in the
        // arena (board 14855).
        if !within.is_multiple_of(ps) {
            return Err(Errno::ENOTSUP);
        }
        if within > 0 {
            let pages = at / ps..(at + within).div_ceil(ps);
            // To a VM process with no userfaultfd, kept in memory as long as it maps them: nothing
            // would fault them in again (board 15017).
            let pinned = matches!(self.filling, Filling::Eager);
            let placements = match pinned {
                // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
                true => self.runtime.block_on(cached.place_pinned(pages.clone()))?,
                // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
                false => self.runtime.block_on(cached.place(pages.clone()))?,
            };
            match placed {
                Some(placed) => placed.add(cached.clone(), pages, pinned),
                None => listing.placed.add(cached.clone(), pages, pinned),
            }
            for placement in placements {
                let part = placement.pages.start * ps..placement.pages.end * ps;
                let (from, to) = (part.start.max(at), part.end.min(at + within));
                if from >= to {
                    continue;
                }
                let fd = match listing.arenas.get(&placement.at.arena) {
                    Some(fd) => *fd,
                    None => {
                        let Some(memory) = self.tenant.arena_memory(placement.at.arena) else {
                            log::error!("cladefsd: {extent:?} placed in another tenant's arena");
                            return Err(Errno::EIO);
                        };
                        listing.fds.push(memory.as_raw_fd());
                        listing.arenas.insert(placement.at.arena, listing.fds.len() - 1);
                        listing.fds.len() - 1
                    }
                };
                let file_offset = placement.at.offset + (from - part.start);
                let piece_offset = offset + (from - at);
                let len = to - from;
                listing.entries.push(Entry::File { fd, file_offset, offset: piece_offset, len });
                let piece = Piece {
                    len,
                    cached: cached.clone(),
                    page: from / ps,
                    at: PhysLocation { arena: placement.at.arena, offset: file_offset },
                    placed: placed.cloned(),
                };
                listing.pieces.push((piece_offset, piece));
            }
        }
        if within < len {
            listing.entries.push(Entry::Zeros { offset: offset + within, len: len - within });
        }
        Ok(())
    }

    /// Sends a single `ToVmm::Map` frame over region `index` and waits for Firecracker's answer,
    /// honouring the active handshake deadline during `Vm::connect` or `ANSWER` at runtime
    /// (review 281 finding 1610).
    fn send_map_frame(
        &mut self,
        index: usize,
        entries: Vec<Entry>,
        fds: &[RawFd],
    ) -> Result<(), String> {
        let id = self.next_id();
        let map = ToVmm::Map { id, region: index, entries };
        let (deadline, within) =
            self.handshake_deadline.unwrap_or_else(|| (Instant::now() + ANSWER, ANSWER));
        {
            let writer = self.writer.lock().unwrap();
            send_within(&writer, &map, fds, deadline, within, self.tenant.daemon())?;
        }
        self.answered(id, deadline)
    }

    /// Sends Firecracker a map of `entries` over region `index`, naming `fds`, and waits for it to
    /// be applied. Splits into multiple frames if expanded entries or referenced fds exceed the
    /// protocol frame bounds (`ToVmm::MAX`, `MAX_FDS`; review 268 finding 1481).
    fn send_map(&mut self, index: usize, entries: Vec<Entry>, fds: &[RawFd]) -> Result<(), String> {
        // Each `Entry::File` serializes to ~125 bytes of JSON at most; 200_000 entries stays well
        // under `ToVmm::MAX` (64 MiB).
        const MAX_ENTRIES_PER_FRAME: usize = 200_000;
        if entries.len() <= MAX_ENTRIES_PER_FRAME && fds.len() <= protocol::MAX_FDS {
            return self.send_map_frame(index, entries, fds);
        }
        let mut batch = Vec::new();
        let mut batch_fds: Vec<RawFd> = Vec::new();
        let mut fd_remap: HashMap<usize, usize> = HashMap::new();
        for entry in entries {
            let remapped = match entry {
                Entry::File { fd, file_offset, offset, len } => {
                    if !fd_remap.contains_key(&fd) && batch_fds.len() >= protocol::MAX_FDS {
                        self.send_map_frame(index, std::mem::take(&mut batch), &batch_fds)?;
                        batch_fds.clear();
                        fd_remap.clear();
                    }
                    let new_fd = *fd_remap.entry(fd).or_insert_with(|| {
                        batch_fds.push(fds[fd]);
                        batch_fds.len() - 1
                    });
                    Entry::File { fd: new_fd, file_offset, offset, len }
                }
                other => other,
            };
            batch.push(remapped);
            if batch.len() >= MAX_ENTRIES_PER_FRAME {
                self.send_map_frame(index, std::mem::take(&mut batch), &batch_fds)?;
                batch_fds.clear();
                fd_remap.clear();
            }
        }
        if !batch.is_empty() {
            self.send_map_frame(index, batch, &batch_fds)?;
        }
        Ok(())
    }

    /// Changes a window as `request` asks, and answers it: refused, with what refused it, if the
    /// change is of no window or not whole pages of it, or an extent fails to be placed, nothing
    /// changed then; failed with `EIO` if the VM process refuses the map, which ends the backend,
    /// as a map of guest memory refused does.
    fn window(&mut self, request: window::Request) -> Result<(), String> {
        self.window_with_extra(request, Vec::new())
    }

    fn window_with_extra(
        &mut self,
        request: window::Request,
        extra_answers: Vec<tokio::sync::oneshot::Sender<Result<u64, Errno>>>,
    ) -> Result<(), String> {
        let window::Request { device, cell, change, answer } = request;
        let cell = AsyncCell::new(cell, self.runtime.clone());
        let unit = |res: Result<Result<(), Errno>, String>| res.map(|inner| inner.map(|()| 0));
        let changed = match change {
            window::Change::Disk { read_only } => {
                self.attach_disk(&device, cell.as_arc(), read_only)
            }
            window::Change::ResizeDisk { new_size, set_cell_capacity } => {
                unit(self.resize_disk(&device, cell.as_arc(), new_size, set_cell_capacity))
            }
            window::Change::Commit { runs, sync } => {
                unit(self.commit_disk(&device, cell.as_arc(), runs, sync))
            }
            window::Change::Discard { at, len } => {
                unit(self.discard_disk(&device, cell.as_arc(), at, len))
            }
            window::Change::DetachDisk => unit(self.detach_disk(&device, cell.as_arc())),
        };
        let (answered, ended) = match changed {
            Ok(Ok(val)) => (Ok(val), Ok(())),
            Ok(Err(errno)) => (Err(errno), Ok(())),
            Err(err) => (Err(Errno::EIO), Err(err)),
        };
        // Drop `cell` before sending the reply so callers immediately checking `Arc::strong_count`
        // after `DetachDisk` never race this thread's local handle (board 15524), while releasing
        // asynchronously if the caller already closed concurrently (board 15747).
        drop(cell);
        // A stream gone, none waits for the answer.
        let _ = answer.send(answered);
        for extra in extra_answers {
            let _ = extra.send(answered);
        }
        ended
    }

    /// Waits for Firecracker's answer to map `id` until `deadline`. On Linux, drains the
    /// userfaultfd while waiting: an atomic `mremap` with `UFFD_FEATURE_EVENT_REMAP` blocks in
    /// Firecracker until its `UFFD_EVENT_REMAP` is read, and any concurrent page faults are queued
    /// in `pending_faults` up to `MAX_PENDING_FAULTS`.
    fn answered(&mut self, id: u64, deadline: Instant) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        const MAX_PENDING_FAULTS: usize = 4096;

        loop {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err("the daemon drains".into());
            }
            let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(format!("no answer to map {id}"));
            };
            match self.events.try_recv() {
                Ok(Event::Answer(answered, result)) if answered == id => return result,
                Ok(Event::Answer(answered, _)) => {
                    return Err(format!("an answer to map {answered}, waiting for {id}'s"));
                }
                // Served once this map is done; a second concurrent persist is a protocol violation.
                Ok(Event::Persist(asked)) => {
                    if self.persist_due.is_some() {
                        return Err("a second persist while one is already pending".into());
                    }
                    self.persist_due = Some(asked);
                    continue;
                }
                Ok(Event::CommitQueue(ctrl)) => {
                    if self.commit_queue_due.is_some() {
                        return Err(
                            "a second commit queue control request while one is already pending"
                                .into(),
                        );
                    }
                    self.commit_queue_due = Some(ctrl);
                    continue;
                }
                Err(async_mpsc::error::TryRecvError::Disconnected) => {
                    return Err("the VM process went".into());
                }
                Err(async_mpsc::error::TryRecvError::Empty) => {}
            }
            match &self.filling {
                #[cfg(target_os = "linux")]
                Filling::Faults(uffd) => {
                    let wait_ms = (left.as_millis().min(50) as i32).max(1);
                    match uffd
                        .next(wait_ms, Some(self.bell.fd()))
                        .map_err(|e| format!("its faults while waiting for map {id}: {e}"))?
                    {
                        Next::Fault(fault) => {
                            if self.pending_faults.len() >= MAX_PENDING_FAULTS {
                                return Err(format!(
                                    "too many pending faults ({MAX_PENDING_FAULTS}) while waiting for map {id}"
                                ));
                            }
                            #[cfg(test)]
                            let fault_addr = fault.address & !(page_size() - 1);
                            self.pending_faults.push_back(fault);
                            #[cfg(test)]
                            test_hooks::notify_pending_fault_queued(fault_addr);
                        }
                        Next::Also => self.bell.answer(),
                        Next::Nothing => {}
                    }
                }
                Filling::Eager => {
                    let wait_ms = (left.as_millis().min(50) as i32).max(1);
                    self.bell.wait(wait_ms).map_err(|err| format!("its bell: {err}"))?;
                }
            }
        }
    }

    /// Scans all non-lazy spans of disk region `index` via `PAGEMAP_SCAN` to collect every
    /// present/swapped private anonymous page run (used for snapshot / quiesce commits on
    /// `guest_dirty` disks and eager `budget == 0` reclaim).
    #[cfg(target_os = "linux")]
    fn scan_materialized_private(
        &self,
        index: usize,
        disk_size: u64,
    ) -> Result<Vec<Range<u64>>, String> {
        let (runs, _) = self.scan_materialized_private_step(index, 0, disk_size, u64::MAX)?;
        Ok(runs)
    }

    /// Scans non-lazy spans of disk region `index` starting at `from` up to `disk_size`, scanning
    /// at most `budget_bytes` of materialized virtual address space in this call and skipping lazy
    /// spans in O(log N) via `partition_point`. Returns `(private_runs, next_offset)` where
    /// `next_offset >= disk_size` means the scan reached the end of the disk (review 842 #4937).
    #[cfg(target_os = "linux")]
    fn scan_materialized_private_step(
        &self,
        index: usize,
        from: u64,
        disk_size: u64,
        budget_bytes: u64,
    ) -> Result<(Vec<Range<u64>>, u64), String> {
        let Some(disk) = self.regions[index].disk() else {
            return Ok((Vec::new(), disk_size));
        };
        if from >= disk_size {
            return Ok((Vec::new(), disk_size));
        }
        let budget = budget_bytes.max(page_size());
        let mut spans: Vec<Range<u64>> = Vec::new();
        let mut scanned = 0u64;
        let mut cursor = from;
        let start_idx = disk.lazy_ranges.partition_point(|r| r.end <= cursor);
        for lazy in &disk.lazy_ranges[start_idx..] {
            let l_start = lazy.start.min(disk_size);
            let l_end = lazy.end.min(disk_size);
            if cursor < l_start {
                let take = (l_start - cursor).min(budget - scanned);
                spans.push(cursor..cursor + take);
                cursor += take;
                scanned += take;
                if scanned >= budget {
                    break;
                }
            }
            if cursor < l_end {
                cursor = l_end;
            }
            if cursor >= disk_size {
                break;
            }
        }
        if scanned < budget && cursor < disk_size {
            let take = (disk_size - cursor).min(budget - scanned);
            spans.push(cursor..cursor + take);
            cursor += take;
        }
        // Advance `cursor` past any immediately following lazy ranges so an all-lazy tail finishes
        // in the same turn without an extra empty step.
        let tail_idx = disk.lazy_ranges.partition_point(|r| r.end <= cursor);
        for lazy in &disk.lazy_ranges[tail_idx..] {
            let l_start = lazy.start.min(disk_size);
            let l_end = lazy.end.min(disk_size);
            if l_start > cursor {
                break;
            }
            cursor = cursor.max(l_end);
            if cursor >= disk_size {
                break;
            }
        }
        if spans.is_empty() {
            return Ok((Vec::new(), cursor.min(disk_size)));
        }
        let base = self.regions[index].described.base_host_virt_addr;
        let pagemap = self.peer.pagemap().map_err(|err| format!("its pagemap: {err}"))?;
        let mut out: Vec<Range<u64>> = Vec::new();
        for span in spans {
            let found = pagemap::private_runs(&pagemap, base + span.start, base + span.end)
                .map_err(|err| format!("scanning disk private pages: {err}"))?;
            for r in found {
                let start = r.start - base;
                let end = r.end - base;
                match out.last_mut() {
                    Some(last) if last.end == start => last.end = end,
                    _ => out.push(start..end),
                }
            }
        }
        Ok((out, cursor.min(disk_size)))
    }

    /// Persists its guest memory, Firecracker having saved its device state, its vCPUs paused,
    /// and answers what came of it: the version made, or why none was. Its private pages written
    /// into the memory cell's image, the image committed, a version made of it (an ephemeral
    /// cell checkpointed); then each node they were in mapped anew, from the image, so that what
    /// was private is shared again. Failing before the remap, it leaves the VM as it was, its
    /// pages private still; a remap failing ends the VM, its memory then neither.
    ///
    /// Its windows' private pages are written into the image too, at each window's part of the
    /// layout, and the record of what its windows map with them ([`record`], board 14696), which
    /// a VM restored from the version maps its windows from; then each range of them mapped anew
    /// from the image, shared again, as its windows' budget allows.
    fn persist(&mut self, asked: PersistAsked) -> Result<(), String> {
        let _deadline = Deadline::arm(&self.peer, &self.writer, self.persist_deadline)
            .map_err(|err| format!("a persist's deadline: {err}"))?;
        // Pause attached direct commit queues, drain any in-flight cold faults, and drain queued
        // async `Ordered` disk commits before persist-time faults or `keep_private` scan memory or
        // read disk `BlockDevice`s.
        #[cfg(target_os = "linux")]
        let paused_regions: Vec<usize> =
            self.commit_queues.iter().map(|q| q.region_index).collect();
        #[cfg(target_os = "linux")]
        {
            self.settle_active_reclaim()?;
            for &ridx in &paused_regions {
                self.pause_commit_queue(ridx)?;
            }
            if !self.drain_inflight_faults()? {
                for ridx in paused_regions {
                    self.resume_commit_queue(ridx);
                }
                return Ok(());
            }
            self.drain_all_disks()?;
            let ps = page_size();
            for region in &mut self.regions {
                if let Some(disk) = region.disk_mut()
                    && let Some(state) = disk.reclaim_state.take()
                {
                    finish_reclaim_state(disk, state, ps);
                }
            }
        }
        let persisted = self.persist_inner(asked);
        #[cfg(target_os = "linux")]
        for ridx in paused_regions {
            self.resume_commit_queue(ridx);
        }
        persisted
    }

    fn persist_inner(&mut self, asked: PersistAsked) -> Result<(), String> {
        let PersistAsked { id, private } = asked;
        let committed = self.keep_private(private).and_then(|kept| {
            self.blocks().flush().map_err(|err| {
                PersistError::Recoverable(format!("committing its image: {err:#}"))
            })?;
            Ok(kept)
        });
        let result = match committed {
            Ok(kept) => {
                // `blocks.flush()` already committed the new image root. Even if `self.version()`
                // fails, finish remapping the persisted nodes so live VM mappings remain coherent
                // with the committed root on disk (board 15173, review 281 finding 1613).
                let version = self.version();
                for (index, node) in kept.nodes {
                    let woken = self.map_node(index, node)?;
                    #[cfg(target_os = "linux")]
                    if let Filling::Faults(uffd) = &self.filling {
                        uffd.wake(woken.start, woken.end - woken.start)
                            .map_err(|err| format!("waking persisted node {node}: {err}"))?;
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = woken;
                }
                match version {
                    Ok(version) => version,
                    Err(err) => {
                        log::error!("cladefsd: persisting a VM's memory: {err}");
                        serde_json::json!({ "error": err })
                    }
                }
            }
            Err(PersistError::Fatal(err)) => {
                log::error!("cladefsd: fatal error persisting a VM's memory: {err}");
                return Err(err);
            }
            Err(PersistError::Recoverable(err)) => {
                log::error!("cladefsd: persisting a VM's memory: {err}");
                // Discard any uncommitted writes, discards, staged batches, or resize staged on
                // `self.blocks` so a later persist cannot commit bytes from this failed attempt
                // and staged extents are freed promptly (review 242 finding 1261, board 15220).
                let _ = self.memory().blocks.abort_staged();
                let fresh = open_blocks(&self.memory().embedded)?;
                self.memory.as_mut().expect("memory cell attached").blocks = fresh;
                serde_json::json!({ "error": err })
            }
        };
        let persisted = ToVmm::Persisted { id, result };
        protocol::send(&self.writer.lock().unwrap(), &persisted, &[]).map_err(|err| err.to_string())
    }

    /// Writes its private pages into its image ([`Kept`]): read here, from a VM process whose faults
    /// are served here; sent with the persist by one with no userfaultfd, which must send them.
    fn keep_private(&mut self, asked: Option<(PrivatePages, File)>) -> Result<Kept, PersistError> {
        match (&self.filling, asked) {
            #[cfg(target_os = "linux")]
            (Filling::Faults(_), None) => self.keep_private_pages_serving_faults(),
            #[cfg(target_os = "linux")]
            (Filling::Faults(_), Some(_)) => Err(PersistError::Recoverable(
                "private pages sent by a VM process whose memory is read here".into(),
            )),
            (Filling::Eager, Some((pages, file))) => {
                keep_sent_pages(&self.regions, self.blocks(), pages, &file)
                    .map_err(PersistError::Recoverable)
            }
            (Filling::Eager, None) => Err(PersistError::Recoverable(
                "a persist without its private pages, from a VM process that sends them".into(),
            )),
        }
    }

    /// Resolves a UFFD fault observed during `persist()` using the real pre-persist backing bytes
    /// (never fabricated zeros and never reading uncommitted writes staged by `keep_private_pages`;
    /// board 15170, review 281 findings 1611, 1612, 1615).
    ///
    /// Returns `Ok(true)` if the fault touched a persisted region (guest RAM or non-disk window) so
    /// the persist returns a recoverable error, or `Ok(false)` for legitimate stale detached-window
    /// or disk events handled identically to `Vm::fault`.
    #[cfg(target_os = "linux")]
    fn resolve_persist_fault(
        &self,
        uffd: &Uffd,
        fault: Fault,
        clean_ram_blocks: &mut Option<Arc<BlockDevice>>,
        materialized_nodes: &mut Vec<(usize, u64, Range<u64>)>,
        disk_dirty: &mut Vec<(usize, u64, u64)>,
    ) -> Result<bool, String> {
        let ps = page_size();
        let address = fault.address & !(ps - 1);
        let index = (self.regions.iter())
            .position(|r| {
                let base = r.described.base_host_virt_addr;
                (base..base + r.described.size as u64).contains(&address)
            })
            .ok_or_else(|| format!("a fault at {address:#x}, in no region"))?;
        let offset = address - self.regions[index].described.base_host_virt_addr;
        // Stale fault on a detached window, `VmaKind::None` span, or beyond an attached disk's
        // size: ignore and wake, just like `Vm::fault` (board 15292, review 281 #1615, review 283
        // #1633 & #1634).
        if self.regions[index].layout.is_unmapped(offset)
            || self.regions[index].disk().is_some_and(|disk| offset >= disk.size)
        {
            let _ = uffd.wake(address, ps);
            return Ok(false);
        }
        if fault.wp {
            if self.regions[index].layout.is_unregistered_zeros(offset) {
                let _ = uffd.wake(address, ps);
                return Ok(false);
            }
            if let Some(disk) = self.regions[index].disk() {
                let node = offset / node_bytes(&disk.blocks);
                let already_materialized =
                    materialized_nodes.iter().any(|&(idx, n, _)| idx == index && n == node);
                if disk.is_lazy(offset) && !already_materialized {
                    uffd.wake(address, ps)
                        .map_err(|err| format!("waking stale wp fault at {address:#x}: {err}"))?;
                    return Ok(false);
                }
                disk_dirty.push((index, offset, node));
            }
            uffd.writeprotect(address, ps, false)
                .map_err(|err| format!("unprotecting {address:#x}: {err}"))?;
            return Ok(false);
        }
        let is_disk = self.regions[index].disk().is_some();
        let of_image = self.regions[index].of_an_image();
        let has_piece = if of_image {
            self.has_live_piece(index, offset)
        } else {
            self.regions[index]
                .pieces
                .range(..=offset)
                .next_back()
                .is_some_and(|(&piece_off, piece)| offset < piece_off + piece.len)
        };
        if has_piece {
            self.check_image_healthy(index, "installing persist fault pages")?;
            let stale = self.install_inner(uffd, index, offset, ps, true, true, false, of_image)?;
            if stale.is_none() {
                self.check_image_healthy(index, "installing persist fault pages")?;
                uffd.wake(address, ps).map_err(|err| format!("waking persist fault: {err}"))?;
                return Ok(!is_disk);
            }
            // Board 15793: piece retired/freed concurrently; fall through to reading the
            // authoritative backing page from `blocks` below.
        }
        if self.regions[index].of_an_image() {
            let (blocks, image_start, region_end) = match self.regions[index].disk() {
                Some(disk) => (disk.blocks.blocks().clone(), 0u64, disk.size),
                None => {
                    // Open a clean read-only view of the pre-persist committed root so we never
                    // read uncommitted writes staged onto `self.blocks` by `keep_private_pages`
                    // AND never run `BlockDevice::open` orphan recovery, which would free extents
                    // already staged by `keep_private_pages` (review 281 #1612, review 300 #1752).
                    let blocks = match clean_ram_blocks {
                        Some(b) => b.clone(),
                        None => {
                            let opened = open_blocks_read_only(&self.memory().embedded)?;
                            clean_ram_blocks.insert(opened).clone()
                        }
                    };
                    let image_start = self.regions[index].image_at;
                    (blocks, image_start, image_start + self.regions[index].described.size as u64)
                }
            };
            let nb = node_bytes(&blocks);
            let node = (image_start + offset) / nb;
            let already_node =
                self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                    || materialized_nodes.iter().any(|&(idx, n, _)| idx == index && n == node);
            if already_node {
                if !self.regions[index].layout.is_unregistered_zeros(offset) {
                    let pending_discards = self.effective_pending_discards(index);
                    let mut page = vec![0u8; ps as usize];
                    let read = blocks.read(image_start + offset, &mut page).map_err(|err| {
                        format!("reading backing page at {:#x}: {err:#}", image_start + offset)
                    })?;
                    if read != ps as usize {
                        return Err(format!(
                            "short read ({read} of {ps}) for backing page at {:#x}",
                            image_start + offset
                        ));
                    }
                    if !pending_discards.is_empty() {
                        zero_discarded_bytes(image_start + offset, &mut page, &pending_discards);
                    }
                    match uffd.copy(address, &page, false) {
                        Ok(()) => {}
                        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(err) => {
                            return Err(format!("installing backing page at {address:#x}: {err}"));
                        }
                    }
                }
                uffd.wake(address, ps).map_err(|err| format!("waking persist fault: {err}"))?;
                return Ok(!is_disk);
            }
            // Materialize the entire lazy node coherently and record it in `materialized_nodes` so
            // `self.regions[index].nodes` (and `disk.lazy_ranges`) are updated before resuming,
            // ensuring a later fault on a sibling page never calls `map_node` over guest writes
            // (review 281 finding 1611).
            let start = (node * nb).max(image_start);
            let end = ((node + 1) * nb).min(region_end);
            let Some(len_u64) = end.checked_sub(start).filter(|&n| n > 0) else {
                return Err(format!(
                    "persist fault node {node} range {start:#x}..{end:#x} lies outside region \
                     {index}"
                ));
            };
            let (from, to) = (start - image_start, end - image_start);
            let pending_discards = self.effective_pending_discards(index);
            let len = len_u64 as usize;
            let mut bytes = vec![0u8; len];
            let read = blocks
                .read(start, &mut bytes)
                .map_err(|err| format!("reading backing node at {start:#x}: {err:#}"))?;
            if read != len {
                return Err(format!("short read ({read} of {len}) for backing node at {start:#x}"));
            }
            if !pending_discards.is_empty() {
                zero_discarded_bytes(start, &mut bytes, &pending_discards);
            }
            let base = self.regions[index].described.base_host_virt_addr;
            match uffd.copy(base + from, &bytes, false) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EEXIST | libc::ENOENT | libc::EAGAIN)
                    ) =>
                {
                    for off in (0..len).step_by(ps as usize) {
                        let page_addr = base + from + off as u64;
                        match uffd.copy(page_addr, &bytes[off..off + ps as usize], false) {
                            Ok(()) => {}
                            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                            Err(err) => {
                                return Err(format!(
                                    "installing backing page at {page_addr:#x}: {err}"
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    return Err(format!("installing backing node at {:#x}: {err}", base + from));
                }
            }
            materialized_nodes.push((index, node, from..to));
            uffd.wake(base + from, len as u64)
                .map_err(|err| format!("waking persist fault: {err}"))?;
            return Ok(!is_disk);
        }
        Err(format!("fault on unmapped window page at {address:#x} during persist"))
    }

    /// [`keep_private_pages`], on a thread of its own, this one serving the faults its reads
    /// meet meanwhile: none, its vCPUs paused, unless the VM process discarded a page it had since
    /// its scan (`MADV_DONTNEED`) or a thread faulted concurrently, whose read would wait on the
    /// userfaultfd that only this thread serves. Each fault is resolved with its real pre-persist
    /// backing node so live VM RAM is never corrupted with zeros (board 15170); on any fatal UFFD
    /// error or unresolvable fault, the userfaultfd descriptor is closed before `join` so Linux
    /// `userfaultfd_release()` immediately unblocks any `process_vm_readv` in `keeping` for both
    /// external and same-process peers (review 281 #1614, review 283 #1635).
    #[cfg(target_os = "linux")]
    fn keep_private_pages_serving_faults(&mut self) -> Result<Kept, PersistError> {
        let ps = page_size();
        let mut uffd = match std::mem::replace(&mut self.filling, Filling::Eager) {
            Filling::Faults(uffd) => Some(uffd),
            Filling::Eager => unreachable!("keep_private_pages_serving_faults requires UFFD"),
        };
        let mut materialized_nodes: Vec<(usize, u64, Range<u64>)> = Vec::new();
        let mut disk_dirty: Vec<(usize, u64, u64)> = Vec::new();
        let abort = AtomicBool::new(false);
        let result = std::thread::scope(|scope| {
            let (peer, regions, blocks) = (&self.peer, &self.regions[..], &**self.blocks());
            let abort_ref = &abort;
            let keeping = scope.spawn(move || keep_private_pages(peer, regions, blocks, abort_ref));
            let mut faulted: Result<(), String> = Ok(());
            let mut fatal: Option<String> = None;
            let mut clean_ram_blocks: Option<Arc<BlockDevice>> = None;
            let abort_scan = |uffd: &mut Option<Uffd>, fault_addr: Option<u64>| {
                abort.store(true, Ordering::Release);
                // Unregister all UFFD ranges BEFORE closing our duplicate fd so the kernel wakes
                // any `process_vm_readv` sleeping in `handle_userfault` even when the VM process
                // retains its own original userfaultfd descriptor (which prevents
                // `userfaultfd_release()` on daemon close) or is a same-process test peer where
                // `peer.kill()` is skipped (review 283 #1635, review 286 #1644).
                if let Some(active) = uffd.take() {
                    for region in &self.regions {
                        let base = region.described.base_host_virt_addr;
                        let size = region.described.size as u64;
                        if active.unregister(base, size).is_err() {
                            for (&start, &(len, _)) in &region.layout.0 {
                                if len > 0 {
                                    let _ = active.unregister(base + start, len);
                                }
                            }
                        }
                    }
                    if let Some(addr) = fault_addr {
                        let _ = active.unregister(addr, ps);
                    }
                    drop(active);
                }
                if !self.peer.is_self() {
                    let _ = self.peer.kill();
                }
            };
            // No return while it runs: the scope would wait for it.
            while !keeping.is_finished() {
                let Some(active_uffd) = uffd.as_ref() else { break };
                let fault = match active_uffd.next(10, None) {
                    Ok(Next::Fault(fault)) => fault,
                    Ok(Next::Nothing | Next::Also) => continue,
                    Err(err) => {
                        fatal.get_or_insert_with(|| format!("its faults: {err}"));
                        abort_scan(&mut uffd, None);
                        break;
                    }
                };
                let address = fault.address & !(ps - 1);
                let at = format!("a fault at {address:#x} as its memory was persisted");
                match self.resolve_persist_fault(
                    active_uffd,
                    fault,
                    &mut clean_ram_blocks,
                    &mut materialized_nodes,
                    &mut disk_dirty,
                ) {
                    Ok(true) => {
                        faulted =
                            faulted.and(Err(format!("{at}: a page discarded since its scan")));
                    }
                    Ok(false) => {}
                    Err(err) => {
                        fatal.get_or_insert_with(|| format!("{at}, unresolvable: {err}"));
                        abort_scan(&mut uffd, Some(address));
                        break;
                    }
                }
            }
            let kept = keeping.join().map_err(|_| {
                PersistError::Fatal("keeping its private pages panicked".to_owned())
            })?;
            if let Some(err) = fatal {
                return Err(PersistError::Fatal(err));
            }
            faulted.and(kept).map_err(PersistError::Recoverable)
        });
        if let Some(active_uffd) = uffd {
            self.filling = Filling::Faults(active_uffd);
        }
        for (index, node, range) in materialized_nodes {
            let region = &mut self.regions[index];
            cut(&mut region.pieces, range.start, range.end);
            if let Some(nodes) = region.nodes_mut() {
                drop(nodes.insert(node, Placed::default()));
            }
            if let Some(disk) = region.disk_mut() {
                disk.remove_lazy(range);
            }
        }
        for (index, offset, node) in disk_dirty {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.dirty.insert(offset);
                let next_gen = disk.next_lru_gen();
                disk.note_touched_node(node, next_gen);
                disk.stats.wp_faults += 1;
                crate::metrics::record_disk_wp_fault();
            }
        }
        result
    }

    /// A version of its memory cell, made now; of an ephemeral cell, a checkpoint: what a persist
    /// answers, which `/snapshot/create` returns. Its cell, and the version (`CellVersion`'s
    /// fields), or 0 and what the checkpoint committed, ephemeral, as a memory cell's snapshot
    /// was answered before (`memory_cell`).
    fn version(&self) -> Result<serde_json::Value, String> {
        let cell = self.cell().cell();
        if self.cell().is_ephemeral() {
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            let committed = (self.runtime)
                .block_on(Box::pin(self.cell().quiesce_ephemeral()))
                .map_err(|err| format!("checkpointing its memory cell: {err:#}"))?;
            return Ok(serde_json::json!({
                "tenant": cell.tenant, "cell": cell.id, "version": 0,
                "committed": committed, "ephemeral": true,
            }));
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        let version = (self.runtime)
            .block_on(Box::pin(self.cell().make_version(None)))
            .map_err(|err| format!("making a version of its memory cell: {err:#}"))?;
        let version = CellVersion { tenant: cell.tenant, cell: cell.id, version };
        let mut result = serde_json::to_value(version).expect("a version as JSON");
        result["ephemeral"] = false.into();
        Ok(result)
    }

    /// Installs the `len` bytes at region `index`'s `offset`, of the pieces mapped there: each
    /// page's part paged in, then the page installed from its arena if the part is where its
    /// entry maps it, else a copy of its bytes; under the part's lock, which an eviction takes, so
    /// that nothing moves it between the look and the install (specs/placed-parts,
    /// checkUnderLock). A disk's copies are installed write-protected: they hold its image's bytes,
    /// not the guest's writes, which the kernel tracks there (board 14870).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "eager parts are paged in before send_map")
    )]
    fn install(&self, index: usize, offset: u64, len: u64) -> Result<(), String> {
        match &self.filling {
            #[cfg(target_os = "linux")]
            Filling::Faults(uffd) => self.install_with(uffd, index, offset, len, false),
            // Already paged in before `send_map` by `page_in_pieces`.
            Filling::Eager => Ok(()),
        }
    }

    /// Like [`Vm::install`], but uses `UFFDIO_CONTINUE_MODE_DONTWAKE` / `UFFDIO_COPY_MODE_DONTWAKE`
    /// so parked readers stay blocked until the caller finishes post-install health validation and
    /// explicitly invokes `uffd.wake(...)` (review 399 finding 2433).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "eager parts are paged in before send_map")
    )]
    fn install_dontwake(&self, index: usize, offset: u64, len: u64) -> Result<(), String> {
        self.install_dontwake_wp(index, offset, len, false)
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "eager parts are paged in before send_map")
    )]
    fn install_dontwake_wp(
        &self,
        index: usize,
        offset: u64,
        len: u64,
        wp: bool,
    ) -> Result<(), String> {
        match &self.filling {
            #[cfg(target_os = "linux")]
            Filling::Faults(uffd) => self.install_with_wp(uffd, index, offset, len, true, wp),
            // Already paged in before `send_map` by `page_in_pieces`.
            Filling::Eager => Ok(()),
        }
    }

    /// Returns true if `offset` in region `index` is covered by a piece whose cached extent has
    /// not been retired by `OpenCell::free` (board 15793).
    #[cfg(target_os = "linux")]
    fn has_live_piece(&self, index: usize, offset: u64) -> bool {
        self.regions[index].pieces.range(..=offset).next_back().is_some_and(
            |(&piece_off, piece)| offset < piece_off + piece.len && !piece.cached.is_retired(),
        )
    }

    /// Like [`Vm::install_dontwake_wp`], but on an already-mapped image node returns
    /// `Ok(Some((at, remaining_len)))` if a piece's cached extent is retired or `bring_in` fails
    /// with `Errno::ENOENT` so the caller can install the authoritative backing page from
    /// `BlockDevice` (board 15793).
    #[cfg(target_os = "linux")]
    fn install_dontwake_wp_or_stale(
        &self,
        index: usize,
        offset: u64,
        len: u64,
        wp: bool,
    ) -> Result<Option<(u64, u64)>, String> {
        let Filling::Faults(uffd) = &self.filling else {
            return Ok(None);
        };
        self.install_inner(uffd, index, offset, len, true, true, wp, true)
    }

    /// Synchronously reads one authoritative backing page at `offset` from region `index`'s
    /// `BlockDevice` (draining pending disk commits and overlaying `pending_discards`) and
    /// installs it via `UFFDIO_COPY_MODE_DONTWAKE` (optionally write-protected when `force_wp` is
    /// true). Used for both materialized anonymous nodes (review 281 finding 1611) and evicted
    /// pages whose `Entry::File` piece was retired/freed by `BlockDevice` compaction (board
    /// 15793).
    #[cfg(target_os = "linux")]
    fn install_backing_page_sync(
        &mut self,
        index: usize,
        offset: u64,
        force_wp: bool,
    ) -> Result<(), String> {
        let ps = page_size();
        let base = self.regions[index].described.base_host_virt_addr;
        let address = base + offset;
        #[cfg(test)]
        {
            let has_staged = self.regions[index].disk().is_some_and(|disk| {
                self.committer
                    .as_ref()
                    .is_some_and(|w| w.has_pending(disk.id) && !w.has_queued_or_inflight(disk.id))
            });
            test_hooks::notify_backing_page_sync(base, offset, has_staged);
        }
        // Drain only queued/in-flight entries (NOT `unflushed_group`) so a nested fault inside a
        // multi-chunk `commit_disk_at` cannot deadlock waiting for the suspended producer to
        // enqueue its final chunk (review 857 #5004). Any already-staged chunks are visible in
        // `blocks.read(...)` immediately after `BlockDevice::stage()`.
        if self.has_queued_or_inflight_disk_commits(index) {
            self.drain_disk_queued(index)?;
        }
        // Validate writeback/device/cell health AFTER `drain_disk` (which may harvest
        // `disk.failed` while returning `Ok(())`) and again around `copy_dontwake` before waking
        // the reader (review 398 findings 2430 & 2431).
        self.check_image_healthy(index, &format!("reading backing page at {offset:#x}"))?;
        let (blocks, from) = self.image_of(index);
        let mut page = vec![0u8; ps as usize];
        let read = blocks
            .read(from + offset, &mut page)
            .map_err(|err| format!("reading backing page at {:#x}: {err:#}", from + offset))?;
        if read != ps as usize {
            return Err(format!(
                "short read ({read} of {ps}) for backing page at {:#x}",
                from + offset
            ));
        }
        if let Some(disk) = self.regions[index].disk() {
            zero_discarded_bytes(from + offset, &mut page, &disk.pending_discards);
        }
        bucket_cell::buggify::probe("fdisk_retired_piece_recovered");
        self.check_image_healthy(index, &format!("installing backing page at {offset:#x}"))?;
        match self.uffd().copy_dontwake(address, &page, force_wp) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
            Err(err) => {
                return Err(format!("installing backing page at {address:#x}: {err}"));
            }
        }
        self.check_image_healthy(index, &format!("installing backing page at {offset:#x}"))?;
        Ok(())
    }

    /// Returns `bring_in` futures for every distinct part in `ranges` of region `index` that is
    /// not currently present in `ExtentCache` (board 15558). Empty when all pages are already hot
    /// in `ExtentCache`, allowing `Vm::fault` to install and wake synchronously without spawning.
    #[cfg(target_os = "linux")]
    fn missing_piece_fetches(
        &self,
        index: usize,
        ranges: &[(u64, u64)],
    ) -> Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>> {
        let ps = page_size();
        let region = &self.regions[index];
        let allow_ahead = region.disk().is_none_or(|d| d.lookahead.window > 0);
        let allow_local_ahead = crate::governor::lookahead_allowed_on(self.tenant.daemon());
        let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    let mut present = false;
                    piece.cached.each_present(page..page + 1, &mut |found| {
                        if found.page == page {
                            present = true;
                        }
                    });
                    if !present && seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                        fetches.push(if allow_ahead {
                            piece.cached.clone().bring_in(page)
                        } else if allow_local_ahead {
                            piece.cached.clone().bring_in_local_ahead(page)
                        } else {
                            piece.cached.clone().bring_in_exact(page)
                        });
                    }
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        fetches
    }

    /// Returns `bring_in` futures for every distinct part in `ranges` of region `index`
    /// unconditionally (used when `try_install_present` observed a concurrent eviction race so we
    /// always requeue asynchronously rather than calling sync `block_on`; review 387 #2332).
    #[cfg(target_os = "linux")]
    fn piece_bring_in_fetches(
        &self,
        index: usize,
        ranges: &[(u64, u64)],
    ) -> Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>> {
        let ps = page_size();
        let region = &self.regions[index];
        let allow_ahead = region.disk().is_none_or(|d| d.lookahead.window > 0);
        let allow_local_ahead = crate::governor::lookahead_allowed_on(self.tenant.daemon());
        let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    if seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                        fetches.push(if allow_ahead {
                            piece.cached.clone().bring_in(page)
                        } else if allow_local_ahead {
                            piece.cached.clone().bring_in_local_ahead(page)
                        } else {
                            piece.cached.clone().bring_in_exact(page)
                        });
                    }
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        fetches
    }

    /// Returns the effective `wake` range of any existing in-flight or deferred cold fault
    /// covering `(index, address)`, so duplicate vCPU faults coalesce without consuming another
    /// slot and deferred replays know the exact covered sub-range (review 380 #2296, review 387
    /// #2324, review 393 #2372).
    #[cfg(target_os = "linux")]
    fn existing_cover_range(&self, index: usize, address: u64) -> Option<Range<u64>> {
        if let Some(p) = self.inflight_faults.values().find(|p| p.covers(index, address)) {
            return Some(p.wake.clone());
        }
        self.deferred_cold_faults.iter().find(|d| d.wake.contains(&address)).map(|d| d.wake.clone())
    }

    /// Wakes every sub-range of `original` not covered by `covered` (zero syscalls when `covered`
    /// already spans all of `original`), ensuring a narrower replacement wake can never strand a
    /// sibling waiter that coalesced under `original` (review 389 #2351, review 393 #2372).
    #[cfg(target_os = "linux")]
    fn wake_uncovered(
        &self,
        original: &Range<u64>,
        covered: Option<&Range<u64>>,
    ) -> Result<(), String> {
        if original.is_empty() {
            return Ok(());
        }
        let Some(covered) = covered else {
            return self
                .uffd()
                .wake(original.start, original.end - original.start)
                .map_err(|err| format!("waking deferred faults: {err}"));
        };
        if covered.end <= original.start || covered.start >= original.end {
            return self
                .uffd()
                .wake(original.start, original.end - original.start)
                .map_err(|err| format!("waking deferred faults: {err}"));
        }
        if original.start < covered.start {
            self.uffd()
                .wake(original.start, covered.start - original.start)
                .map_err(|err| format!("waking deferred faults: {err}"))?;
        }
        if covered.end < original.end {
            self.uffd()
                .wake(covered.end, original.end - covered.end)
                .map_err(|err| format!("waking deferred faults: {err}"))?;
        }
        Ok(())
    }

    #[cfg(all(test, target_os = "linux"))]
    fn sync_vm_inflight_test_hook_count(&self, count: usize) {
        for region in &self.regions {
            test_hooks::set_vm_inflight(region.described.base_host_virt_addr, count);
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn sync_vm_inflight_test_hook(&self) {
        self.sync_vm_inflight_test_hook_count(self.inflight_faults.len());
    }

    /// Validates that an image-backed region's `BlockDevice` has not suffered a terminal root
    /// commit failure, its `OpenCell` has not halted, and no asynchronous `Ordered` writeback
    /// failure (`disk.failed` / `FlushShared::failed_disks` / panicked flush worker) has occurred
    /// (review 395 finding 2402, review 396 finding 2411).
    fn check_image_healthy(&self, index: usize, context: &str) -> Result<(), String> {
        if !self.regions[index].of_an_image() {
            return Ok(());
        }
        let (image, _) = self.image_of(index);
        if image.is_failed() {
            return Err(format!("block device failed before {context}"));
        }
        if let Some(errno) = image.cell().halted() {
            return Err(format!("cell halted before {context}: {errno:?}"));
        }
        #[cfg(target_os = "linux")]
        if let Some(disk) = self.regions[index].disk() {
            if disk.failed {
                return Err(format!("disk writeback failed before {context}"));
            }
            if let Some(committer) = self.committer.as_ref() {
                match committer.flush.check_disk_ok(disk.id) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(format!("disk writeback failed before {context}"));
                    }
                    Err(err) => {
                        return Err(format!("disk commit worker failed before {context}: {err}"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Non-blocking hot-path image listing: succeeds with `Ok(Some((listing, tree_epoch, lease)))`
    /// only when every radix-tree node, `ExtentCache` entry, and cache part covering `range` is
    /// already resident in memory (zero I/O, zero `home_of` wait, pinned via `PinnedRuns` so
    /// extents cannot be freed mid-open or mid-install; board 15558, review 380 #2297, review 393
    /// #2381, review 395 #2399/#2401).
    #[cfg(target_os = "linux")]
    fn try_list_image_hot(
        &self,
        index: usize,
        range: Range<u64>,
    ) -> Result<Option<(Listing, u64, PinnedLease)>, String> {
        let ps = page_size();
        let (image, from) = self.image_of(index);
        let cell = image.cell();
        let record_reads = self.regions[index].disk().is_some() && cell.records_reads();
        let began = record_reads.then(Instant::now);
        let start = from + range.start;
        // Capture effective discards BEFORE reading `try_runs_cached_pinned` (review 857 #5006).
        let pending_discards = self.effective_pending_discards(index);
        let Some((runs, tree_epoch, lease)) = image
            .blocks()
            .try_runs_cached_pinned(start, range.end - range.start)
            .map_err(|err| format!("{err:#}"))?
        else {
            return Ok(None);
        };
        let lease = PinnedLease::new(lease, image.async_cell().clone());
        let mut listing = Listing::default();
        for (raw_run, raw_contents) in runs {
            for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                let offset = run.start - from;
                let len = run.end - run.start;
                if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                    return Err(format!(
                        "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                        offset + len
                    ));
                }
                let (extent, at) = match contents {
                    None | Some(Contents::Zeros) => {
                        listing.entries.push(Entry::Zeros { offset, len });
                        continue;
                    }
                    Some(Contents::Extent { extent, offset: at }) => {
                        if !at.is_multiple_of(ps) {
                            return Err(format!(
                                "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                            ));
                        }
                        (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                    }
                };
                let Some((cached, within)) = cell
                    .try_extent_for_list_hot(extent, at, len)
                    .map_err(|errno| format!("{extent:?} at {at:#x}: {errno:?}"))?
                else {
                    return Ok(None);
                };
                if !within.is_multiple_of(ps) {
                    return Err(format!("{extent:?} at {at:#x}: {:?}", Errno::ENOTSUP));
                }
                if within > 0 {
                    let pages = at / ps..(at + within).div_ceil(ps);
                    let Some(placements) = cached
                        .try_place_if_present(pages.clone())
                        .map_err(|errno| format!("{extent:?} at {at:#x}: {errno:?}"))?
                    else {
                        return Ok(None);
                    };
                    listing.placed.add(cached.clone(), pages, false);
                    if let Some(began) = began {
                        cell.guest_read(extent, at, len, began);
                    }
                    for placement in placements {
                        let part = placement.pages.start * ps..placement.pages.end * ps;
                        let (p_from, p_to) = (part.start.max(at), part.end.min(at + within));
                        if p_from >= p_to {
                            continue;
                        }
                        let fd = match listing.arenas.get(&placement.at.arena) {
                            Some(fd) => *fd,
                            None => {
                                let Some(memory) = self.tenant.arena_memory(placement.at.arena)
                                else {
                                    log::error!(
                                        "cladefsd: {extent:?} placed in another tenant's arena"
                                    );
                                    return Err(format!("{extent:?} at {at:#x}: {:?}", Errno::EIO));
                                };
                                listing.fds.push(memory.as_raw_fd());
                                listing.arenas.insert(placement.at.arena, listing.fds.len() - 1);
                                listing.fds.len() - 1
                            }
                        };
                        let file_offset = placement.at.offset + (p_from - part.start);
                        let piece_offset = offset + (p_from - at);
                        let piece_len = p_to - p_from;
                        listing.entries.push(Entry::File {
                            fd,
                            file_offset,
                            offset: piece_offset,
                            len: piece_len,
                        });
                        let piece = Piece {
                            len: piece_len,
                            cached: cached.clone(),
                            page: p_from / ps,
                            at: PhysLocation { arena: placement.at.arena, offset: file_offset },
                            placed: None,
                        };
                        listing.pieces.push((piece_offset, piece));
                    }
                }
                if within < len {
                    listing
                        .entries
                        .push(Entry::Zeros { offset: offset + within, len: len - within });
                }
            }
        }
        listing.coalesce_entries();
        Ok(Some((listing, tree_epoch, lease)))
    }

    /// Returns `true` if any in-flight or deferred cold fault overlaps `wake` on `index`, so
    /// multi-node sequential hot batching never races with an already-queued cold preparation for
    /// a neighbour node (board 15654).
    #[cfg(target_os = "linux")]
    fn has_pending_fault_overlapping(&self, index: usize, wake: &Range<u64>) -> bool {
        if self
            .inflight_faults
            .values()
            .any(|p| p.index == index && p.wake.start < wake.end && wake.start < p.wake.end)
        {
            return true;
        }
        self.deferred_cold_faults.iter().any(|d| d.wake.start < wake.end && wake.start < d.wake.end)
    }

    /// Maps an unmapped image node synchronously if every tree leaf, extent, and cache part is
    /// already hot in memory; on sequential hot `F_DISK` reads, extends across contiguous unmapped
    /// hot nodes (up to `DiskLookahead::MAX_HOT_MAP_NODES`, bounded by mapping budget) into one
    /// coalesced `ToVmm::Map` + `try_install_all_or_requeue` pass (board 15654). Otherwise
    /// offloads tree lookup, extent open, `place`, `bring_in` (or over-budget disk
    /// materialization) onto `self.runtime` (board 15558, review 380 #2297).
    #[cfg(target_os = "linux")]
    fn map_node_hot_or_async(
        &mut self,
        fault: Fault,
        index: usize,
        node: u64,
        admitted_at: Instant,
        lookahead_observed: bool,
    ) -> Result<FaultOutcome, String> {
        let described = self.regions[index].described.clone();
        let (blocks, image_start) = self.image_of(index);
        let windows = self.regions[index].is_window();
        let budget = if windows { self.budget.windows } else { self.budget.memory };
        let node_bytes = node_bytes(&blocks);
        let region_end = match self.regions[index].disk() {
            Some(disk) => image_start + disk.size,
            None => image_start + described.size as u64,
        };
        let start = (node * node_bytes).max(image_start);
        let end = ((node + 1) * node_bytes).min(region_end);
        if start >= end {
            return Err(format!(
                "node {node} range {start:#x}..{end:#x} lies outside region {index} ({image_start:#x}..{region_end:#x})"
            ));
        }
        let (from, to) = (start - image_start, end - image_start);
        let host = |at: u64| described.base_host_virt_addr + (at - image_start);
        let wake = host(start)..host(end);

        let observe_single = |this: &mut Self| -> bool {
            if !lookahead_observed && this.regions[index].disk().is_some() {
                this.maybe_spawn_disk_lookahead_range(index, node, node, node_bytes);
                true
            } else {
                lookahead_observed
            }
        };

        if let Some((mut listing, tree_epoch, lease)) = self.try_list_image_hot(index, from..to)? {
            self.check_image_healthy(index, &format!("mapping node {node}"))?;
            if tree_epoch != blocks.tree_epoch()
                || listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
            {
                drop(listing);
                drop(lease);
                let observed = observe_single(self);
                return self.admit_or_defer_prepare_node(
                    Some((fault, observed)),
                    index,
                    node,
                    start..end,
                    from..to,
                    wake,
                    node_bytes,
                    false,
                    admitted_at,
                );
            }
            let mut steps = self.lay_out(index, &listing.entries);
            if self.mappings(windows) > budget {
                self.regions[index].layout.undo(steps);
                drop(listing);
                drop(lease);
                let observed = observe_single(self);
                if self.regions[index].disk().is_some() {
                    return self.admit_or_defer_prepare_node(
                        Some((fault, observed)),
                        index,
                        node,
                        start..end,
                        from..to,
                        wake,
                        node_bytes,
                        true,
                        admitted_at,
                    );
                }
                // Fence all in-flight cold preparations before `map_node` -> `rewrite()` mutates
                // the shared guest-RAM `BlockDevice` root (review 387 finding 2333).
                if !self.drain_inflight_faults()? {
                    return Ok(FaultOutcome::Disconnected);
                }
                if self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node)) {
                    return Ok(FaultOutcome::Resolved(Some(wake)));
                }
                return Ok(FaultOutcome::Resolved(Some(self.map_node(index, node)?)));
            }

            let first_placed = std::mem::take(&mut listing.placed);
            let mut nodes_placed: Vec<(u64, Placed)> = vec![(node, first_placed)];
            let mut leases: Vec<PinnedLease> = vec![lease];
            let mut batch_to = to;
            let mut batch_end = end;

            // Board 15654: on sequential hot `F_DISK` reads, batch contiguous unmapped lazy hot
            // nodes into one coalesced `ToVmm::Map` + install pass, staying strictly within
            // `budget` and never racing any in-flight/deferred cold fault or non-lazy span.
            let max_batch = if !lookahead_observed {
                self.regions[index].disk().map_or(1, |d| d.lookahead.peek_hot_batch_limit(node))
            } else {
                1
            };
            while nodes_placed.len() < max_batch {
                let next_node = node + nodes_placed.len() as u64;
                let next_start = (next_node * node_bytes).max(image_start);
                let next_end = ((next_node + 1) * node_bytes).min(region_end);
                if next_start >= next_end {
                    break;
                }
                let (next_from, next_to) = (next_start - image_start, next_end - image_start);
                let eligible = self.regions[index].disk().is_some_and(|d| {
                    !d.nodes.contains_key(&next_node) && d.is_range_lazy(next_from..next_to)
                });
                if !eligible {
                    break;
                }
                let next_wake = host(next_start)..host(next_end);
                if self.has_pending_fault_overlapping(index, &next_wake) {
                    break;
                }
                let Some((next_listing, next_epoch, next_lease)) =
                    self.try_list_image_hot(index, next_from..next_to)?
                else {
                    break;
                };
                if next_epoch != tree_epoch
                    || next_epoch != blocks.tree_epoch()
                    || next_listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
                {
                    drop(next_listing);
                    drop(next_lease);
                    break;
                }
                // Snapshot reversible fields so exceeding `budget` cleanly restores the prior
                // coalesced batch without leaking `next_placed` or `next_lease`.
                let prev_entries = listing.entries.clone();
                let prev_fds_len = listing.fds.len();
                let prev_arenas = listing.arenas.clone();
                let prev_pieces_len = listing.pieces.len();
                self.regions[index].layout.undo(steps);
                let next_placed = listing.append_node_listing(next_listing);
                let trial_steps = self.lay_out(index, &listing.entries);
                if self.mappings(windows) > budget {
                    self.regions[index].layout.undo(trial_steps);
                    listing.entries = prev_entries;
                    listing.fds.truncate(prev_fds_len);
                    listing.arenas = prev_arenas;
                    listing.pieces.truncate(prev_pieces_len);
                    steps = self.lay_out(index, &listing.entries);
                    drop(next_placed);
                    drop(next_lease);
                    break;
                }
                steps = trial_steps;
                nodes_placed.push((next_node, next_placed));
                leases.push(next_lease);
                batch_to = next_to;
                batch_end = next_end;
            }
            drop(steps);

            // Board 15559 + board 15654: advance sequential lookahead once across the exact
            // batched node span so lookahead stays ahead of `batch_end` rather than resetting.
            let batch_last = node + nodes_placed.len() as u64 - 1;
            if !lookahead_observed && self.regions[index].disk().is_some() {
                self.maybe_spawn_disk_lookahead_range(index, node, batch_last, node_bytes);
            }
            return self.apply_nodes_listing(
                index,
                nodes_placed,
                from..batch_to,
                host(start)..host(batch_end),
                listing,
                leases,
                admitted_at,
                true,
                true,
            );
        }

        let observed = observe_single(self);
        self.admit_or_defer_prepare_node(
            Some((fault, observed)),
            index,
            node,
            start..end,
            from..to,
            wake,
            node_bytes,
            false,
            admitted_at,
        )
    }

    /// Commits a prepared single-node `Listing` via [`Self::apply_nodes_listing`].
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn apply_node_listing(
        &mut self,
        index: usize,
        node: u64,
        from_to: Range<u64>,
        wake: Range<u64>,
        mut listing: Listing,
        lease: PinnedLease,
        admitted_at: Instant,
        allow_defer: bool,
    ) -> Result<FaultOutcome, String> {
        let placed = std::mem::take(&mut listing.placed);
        self.apply_nodes_listing(
            index,
            vec![(node, placed)],
            from_to,
            wake,
            listing,
            vec![lease],
            admitted_at,
            allow_defer,
            false,
        )
    }

    /// Commits one or more contiguous prepared node `Listing`s (`send_map`, `pieces`, `nodes`,
    /// `lazy_ranges`) while holding `leases: Vec<PinnedLease>` across both `send_map` and page
    /// installation (and any requeued `BringIn`), without ever remapping an already-published node
    /// (preserving private guest writes while keeping referenced extents pinned against concurrent
    /// compaction; review 380 #2298, review 389 #2351, review 395 #2399/#2401/#2402, review 396
    /// #2408/#2410/#2411, board 15654).
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn apply_nodes_listing(
        &mut self,
        index: usize,
        nodes_placed: Vec<(u64, Placed)>,
        from_to: Range<u64>,
        wake: Range<u64>,
        listing: Listing,
        leases: Vec<PinnedLease>,
        admitted_at: Instant,
        allow_defer: bool,
        is_hot: bool,
    ) -> Result<FaultOutcome, String> {
        let Listing { entries, fds, pieces, .. } = listing;
        let first_node = nodes_placed.first().map_or(0, |(n, _)| *n);
        let node_count = nodes_placed.len() as u64;
        let entry_count = entries.len() as u64;
        self.check_image_healthy(index, &format!("mapping node {first_node}"))?;
        // Clear `from_to` from the VQ fast-path's cached `lazy_ranges` BEFORE installing pages
        // into guest memory so a concurrent flush cannot discard a write to a newly mapped page.
        if self.regions[index].disk().is_some() {
            self.clear_vq_lazy_range(index, from_to.clone());
        }
        let map_started = Instant::now();
        self.send_map(index, entries, &fds)?;
        let send_map_ns = map_started.elapsed().as_nanos() as u64;
        let region = &mut self.regions[index];
        cut(&mut region.pieces, from_to.start, from_to.end);
        let installs: Vec<(u64, u64)> =
            pieces.iter().map(|(offset, piece)| (*offset, piece.len)).collect();
        region.pieces.extend(pieces);
        if let Some(nodes) = region.nodes_mut() {
            for (node, placed) in nodes_placed {
                drop(nodes.insert(node, placed));
            }
        }
        if let Some(disk) = region.disk_mut() {
            disk.remove_lazy(from_to);
            if is_hot {
                disk.stats.hot_maps = disk.stats.hot_maps.saturating_add(1);
                disk.stats.hot_nodes = disk.stats.hot_nodes.saturating_add(node_count);
                disk.stats.hot_entries = disk.stats.hot_entries.saturating_add(entry_count);
            }
            disk.stats.send_map_ns = disk.stats.send_map_ns.saturating_add(send_map_ns);
        }
        if self.regions[index].disk().is_some() {
            self.refresh_vq_fast_path(index);
        }
        let install_started = Instant::now();
        let outcome = self.try_install_all_or_requeue(
            index,
            installs,
            wake,
            admitted_at,
            allow_defer,
            leases,
        )?;
        let install_ns = install_started.elapsed().as_nanos() as u64;
        if let Some(disk) = self.regions[index].disk_mut() {
            disk.stats.install_ns = disk.stats.install_ns.saturating_add(install_ns);
        }
        Ok(outcome)
    }

    /// Attempts to install every `(offset, len)` range in `installs` using only already-present
    /// cache parts while keeping any `leases: Vec<PinnedRuns>` alive through installation and any
    /// requeued `BringIn`. Validates image health (`blocks.is_failed()`, `cell.halted()`,
    /// `disk.failed`, and `FlushShared::failed_disks`) before and after installation (review 380
    /// #2298, review 387 #2332, review 389 #2351, review 395 #2399/#2402, review 396 #2408/#2411).
    #[cfg(target_os = "linux")]
    fn try_install_all_or_requeue(
        &mut self,
        index: usize,
        installs: Vec<(u64, u64)>,
        wake: Range<u64>,
        admitted_at: Instant,
        allow_defer: bool,
        leases: Vec<PinnedLease>,
    ) -> Result<FaultOutcome, String> {
        self.check_image_healthy(index, "installing image pages")?;
        for (pos, &(offset, len)) in installs.iter().enumerate() {
            let mut cur_off = offset;
            let mut cur_len = len;
            let mut retries = 0u8;
            while let Some((rem_off, rem_len)) =
                self.try_install_present(index, cur_off, cur_len)?
            {
                let mut remaining = Vec::with_capacity(installs.len() - pos);
                remaining.push((rem_off, rem_len));
                remaining.extend_from_slice(&installs[pos + 1..]);
                // Board 15793: if an unpinned image-node install hits a piece whose extent was
                // retired after its slab was evicted, re-read the authoritative page through
                // `BlockDevice` instead of calling `bring_in` on the freed extent.
                if self.regions[index].of_an_image()
                    && leases.is_empty()
                    && remaining.len() == 1
                    && remaining[0].1 == page_size()
                    && !self.has_live_piece(index, remaining[0].0)
                {
                    let off = remaining[0].0;
                    if self.regions[index].layout.is_unmapped(off)
                        || self.regions[index].disk().is_some_and(|disk| off >= disk.size)
                        || self.regions[index].layout.is_unregistered_zeros(off)
                    {
                        break;
                    }
                    if allow_defer && !self.has_pending_disk_commits(index) {
                        let address = self.regions[index].described.base_host_virt_addr + off;
                        return self.admit_or_defer_read_backing_page(
                            Fault { address, wp: false, minor: false },
                            index,
                            off,
                            wake,
                            admitted_at,
                        );
                    }
                    if !allow_defer {
                        let pending_wake = wake.clone();
                        self.spawn_read_backing_page(index, off, wake, admitted_at);
                        return Ok(FaultOutcome::Pending(pending_wake));
                    }
                    self.install_backing_page_sync(index, off, false)?;
                    break;
                }
                let mut fetches = self.missing_piece_fetches(index, &remaining);
                if fetches.is_empty() && retries == 0 {
                    // Part raced back to present right after `try_install_present`; retry non-
                    // blocking install once before forcing an async `bring_in` requeue.
                    retries += 1;
                    cur_off = rem_off;
                    cur_len = rem_len;
                    continue;
                }
                if fetches.is_empty() {
                    fetches = self.piece_bring_in_fetches(index, &remaining);
                }
                if !fetches.is_empty() {
                    if allow_defer {
                        return self.admit_or_defer_bring_in(
                            index,
                            remaining,
                            wake,
                            fetches,
                            admitted_at,
                            true,
                            leases,
                        );
                    }
                    // Called from `finish_cold_fault` or `Vm::run` replay when
                    // `inflight_faults.len() < MAX_INFLIGHT_COLD_FAULTS`.
                    let pending_wake = wake.clone();
                    self.spawn_cold_bring_in(index, remaining, wake, fetches, admitted_at, leases);
                    return Ok(FaultOutcome::Pending(pending_wake));
                }
                // Piece disappeared concurrently (e.g. unmapped): nothing left to install here.
                break;
            }
        }
        self.check_image_healthy(index, "installing image pages")?;
        drop(leases);
        self.maybe_spawn_deferred_reclaim(index);
        Ok(FaultOutcome::Resolved(Some(wake)))
    }

    /// Checks capacity before admitting a new asynchronous cold fault. When `inflight_faults` is
    /// at [`MAX_INFLIGHT_COLD_FAULTS`], defers `defer_work` (alongside its effective `wake` range)
    /// into `deferred_cold_faults` (up to [`MAX_DEFERRED_COLD_FAULTS`]) without blocking `Vm::run`
    /// so unrelated hot faults proceed immediately (review 380 #2293 & #2296, review 387 #2324,
    /// review 389 #2351 & #2363, review 393 #2372).
    #[cfg(target_os = "linux")]
    fn ensure_cold_slot_or_defer(
        &mut self,
        defer_work: Option<DeferredWork>,
        wake: &Range<u64>,
        admitted_at: Instant,
    ) -> Result<FaultOutcome, String> {
        if self.inflight_faults.len() < MAX_INFLIGHT_COLD_FAULTS {
            return Ok(FaultOutcome::Resolved(None));
        }
        if let Some(work) = defer_work
            && self.deferred_cold_faults.len() < MAX_DEFERRED_COLD_FAULTS
        {
            self.deferred_cold_faults.push_back(DeferredColdFault {
                wake: wake.clone(),
                admitted_at,
                work,
            });
            return Ok(FaultOutcome::Pending(wake.clone()));
        }
        while self.inflight_faults.len() >= MAX_INFLIGHT_COLD_FAULTS {
            if !self.wait_one_cold_fault()? {
                return Ok(FaultOutcome::Disconnected);
            }
        }
        Ok(FaultOutcome::Resolved(None))
    }

    /// Spawns a cold fault task with panic/unwind safety (`ColdFaultGuard`) and tracked
    /// `JoinHandle` so task panics cannot strand vCPUs or barriers and VM teardown cancels
    /// outstanding waiter futures immediately (review 380 #2295 & #2310). Publishes in-flight
    /// counters BEFORE spawning the task so cross-thread observers never race task startup
    /// (review 387 finding 2343).
    #[cfg(target_os = "linux")]
    fn insert_cold_task<F>(
        &mut self,
        index: usize,
        wake: Range<u64>,
        work: ColdWork,
        admitted_at: Instant,
        task_fn: F,
    ) where
        F: FnOnce() -> futures::future::BoxFuture<'static, Result<ColdOutcome, String>>
            + Send
            + 'static,
    {
        struct ColdFaultGuard {
            id: u64,
            tx: mpsc::Sender<ColdFaultDone>,
            bell: Arc<Bell>,
            cancelled: Arc<AtomicBool>,
            sent: bool,
        }
        impl ColdFaultGuard {
            fn send(mut self, result: Result<ColdOutcome, String>) {
                self.sent = true;
                if self.tx.send(ColdFaultDone { id: self.id, result }).is_ok() {
                    self.bell.ring();
                }
            }
        }
        impl Drop for ColdFaultGuard {
            fn drop(&mut self) {
                if !self.sent
                    && !self.cancelled.load(Ordering::Acquire)
                    && self
                        .tx
                        .send(ColdFaultDone {
                            id: self.id,
                            result: Err("cold fault worker panicked".into()),
                        })
                        .is_ok()
                {
                    self.bell.ring();
                }
            }
        }

        let id = self.next_cold_id;
        self.next_cold_id = self.next_cold_id.wrapping_add(1).max(1);
        crate::metrics::inc_uffd_faults_in_flight();
        #[cfg(test)]
        self.sync_vm_inflight_test_hook_count(self.inflight_faults.len() + 1);
        let guard = ColdFaultGuard {
            id,
            tx: self.cold_done_tx.clone(),
            bell: self.bell.clone(),
            cancelled: Arc::clone(&self.cold_cancelled),
            sent: false,
        };
        let handle = self.runtime.spawn(async move {
            let result = task_fn().await;
            guard.send(result);
        });
        self.inflight_faults
            .insert(id, PendingColdFault { index, wake, work, admitted_at, handle });
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn admit_or_defer_bring_in(
        &mut self,
        index: usize,
        installs: Vec<(u64, u64)>,
        wake: Range<u64>,
        fetches: Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>>,
        admitted_at: Instant,
        allow_defer: bool,
        leases: Vec<PinnedLease>,
    ) -> Result<FaultOutcome, String> {
        if self.inflight_faults.len() < MAX_INFLIGHT_COLD_FAULTS {
            let pending_wake = wake.clone();
            self.spawn_cold_bring_in(index, installs, wake, fetches, admitted_at, leases);
            return Ok(FaultOutcome::Pending(pending_wake));
        }
        if allow_defer && self.deferred_cold_faults.len() < MAX_DEFERRED_COLD_FAULTS {
            self.deferred_cold_faults.push_back(DeferredColdFault {
                wake: wake.clone(),
                admitted_at,
                work: DeferredWork::BringIn { index, installs, leases },
            });
            return Ok(FaultOutcome::Pending(wake));
        }
        while self.inflight_faults.len() >= MAX_INFLIGHT_COLD_FAULTS {
            if !self.wait_one_cold_fault()? {
                return Ok(FaultOutcome::Disconnected);
            }
        }
        let pending_wake = wake.clone();
        self.spawn_cold_bring_in(index, installs, wake, fetches, admitted_at, leases);
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    fn spawn_cold_bring_in(
        &mut self,
        index: usize,
        installs: Vec<(u64, u64)>,
        wake: Range<u64>,
        fetches: Vec<futures::future::BoxFuture<'static, cladefs_core::error::Result<bool>>>,
        admitted_at: Instant,
        leases: Vec<PinnedLease>,
    ) {
        let allow_stale_fallback = self.regions[index].of_an_image() && leases.is_empty();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::BringIn { installs, leases },
            admitted_at,
            move || {
                Box::pin(async move {
                    match futures::future::try_join_all(fetches).await {
                        Ok(_) => Ok(ColdOutcome::BroughtIn),
                        Err(Errno::ENOENT) if allow_stale_fallback => {
                            Ok(ColdOutcome::BringInNotFound)
                        }
                        Err(errno) => Err(format!("paging in: {errno:?}")),
                    }
                })
            },
        );
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn admit_or_defer_prepare_node(
        &mut self,
        fault: Option<(Fault, bool)>,
        index: usize,
        node: u64,
        range: Range<u64>,
        from_to: Range<u64>,
        wake: Range<u64>,
        node_bytes: u64,
        materialize_only: bool,
        admitted_at: Instant,
    ) -> Result<FaultOutcome, String> {
        let defer = fault
            .map(|(fault, lookahead_observed)| DeferredWork::Fault { fault, lookahead_observed });
        match self.ensure_cold_slot_or_defer(defer, &wake, admitted_at)? {
            FaultOutcome::Resolved(_) => {}
            other => return Ok(other),
        }
        let (image, image_start) = self.image_of(index);
        let disk_id = self.regions[index].disk().map(|d| d.id);
        let allow_ahead = self.regions[index].disk().is_none_or(|d| d.lookahead.window > 0);
        let record_reads = disk_id.is_some() && image.cell().records_reads();
        let pending_discards: Vec<Range<u64>> = self
            .effective_pending_discards(index)
            .iter()
            .filter(|r| r.end > range.start && r.start < range.end)
            .cloned()
            .collect();
        let tenant = Arc::clone(&self.tenant);
        let task_range = range.clone();
        let pending_wake = wake.clone();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
            admitted_at,
            move || {
                Box::pin(async move {
                    if materialize_only {
                        // Pure async pinned read via `OpenCell::read` (no `spawn_blocking`, no
                        // blocking device mutex, extents pinned against concurrent flushes, full
                        // per-cell halt checks; review 387 #2329/#2331, review 389 #2352–2354).
                        let (bytes, tree_epoch) =
                            read_image_bytes_async(image, task_range, pending_discards).await?;
                        return Ok(ColdOutcome::PreparedMaterialized { bytes, tree_epoch });
                    }
                    let (listing, tree_epoch, lease) = prepare_node_listing(
                        tenant,
                        image,
                        task_range,
                        image_start,
                        pending_discards,
                        record_reads,
                        allow_ahead,
                    )
                    .await?;
                    Ok(ColdOutcome::PreparedListing { listing, tree_epoch, lease })
                })
            },
        );
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    fn admit_or_defer_read_backing_page(
        &mut self,
        fault: Fault,
        index: usize,
        offset: u64,
        wake: Range<u64>,
        admitted_at: Instant,
    ) -> Result<FaultOutcome, String> {
        let defer = Some(DeferredWork::Fault { fault, lookahead_observed: true });
        match self.ensure_cold_slot_or_defer(defer, &wake, admitted_at)? {
            FaultOutcome::Resolved(_) => {}
            other => return Ok(other),
        }
        let pending_wake = wake.clone();
        bucket_cell::buggify::probe("fdisk_retired_piece_recovered");
        self.spawn_read_backing_page(index, offset, wake, admitted_at);
        Ok(FaultOutcome::Pending(pending_wake))
    }

    #[cfg(target_os = "linux")]
    fn spawn_read_backing_page(
        &mut self,
        index: usize,
        offset: u64,
        wake: Range<u64>,
        admitted_at: Instant,
    ) {
        let ps = page_size();
        let (image, image_start) = self.image_of(index);
        let disk_id = self.regions[index].disk().map(|d| d.id);
        let read_range = image_start + offset..image_start + offset + ps;
        let pending_discards: Vec<Range<u64>> = self
            .effective_pending_discards(index)
            .iter()
            .filter(|r| r.end > read_range.start && r.start < read_range.end)
            .cloned()
            .collect();
        self.insert_cold_task(
            index,
            wake,
            ColdWork::ReadBackingPage { offset, disk_id },
            admitted_at,
            move || {
                Box::pin(async move {
                    let (bytes, tree_epoch) =
                        read_image_bytes_async(image, read_range, pending_discards).await?;
                    Ok(ColdOutcome::BackingPage { bytes, tree_epoch })
                })
            },
        );
    }

    /// Schedules single-flight deferred dying-extent reclamation off the demand-fault critical path
    /// on a blocking thread tracked by `Disk::lookahead_tracker` (cancelled and joined before
    /// `detach_disk` closes `BlockDevice`; review 393 #2377, review 395 #2403/#2405, review 396
    /// #2413/#2414/#2415).
    #[cfg(target_os = "linux")]
    fn maybe_spawn_deferred_reclaim(&self, index: usize) {
        let Some(disk) = self.regions[index].disk() else {
            return;
        };
        disk.lookahead_tracker.schedule_reclaim_if_needed(&self.runtime, disk.blocks.blocks());
    }

    /// Completes one finished asynchronous cold fault: validates mapping state, `tree_epoch`,
    /// device failure, cell halt, writeback failure, and extent retirement, applies any prepared
    /// mapping or materialized bytes, installs present pages (re-enqueuing on eviction race without
    /// blocking), wakes parked vCPUs, triggers off-path deferred reclamation if needed, and
    /// records the full admission-to-wake latency (board 15558, review 380 #2297/#2298/#2306,
    /// review 389 #2355/#2356, review 393 #2373/#2374/#2377/#2382, review 395 #2399/#2401/#2402,
    /// review 396 #2408/#2411/#2412).
    #[cfg(target_os = "linux")]
    fn finish_cold_fault(&mut self, done: ColdFaultDone) -> Result<ColdFinishOutcome, String> {
        let Some(pending) = self.inflight_faults.remove(&done.id) else {
            return Ok(if self.cold_cancelled.load(Ordering::Acquire) {
                ColdFinishOutcome::Disconnected
            } else {
                ColdFinishOutcome::Done
            });
        };
        crate::metrics::dec_uffd_faults_in_flight(1);
        #[cfg(test)]
        self.sync_vm_inflight_test_hook();
        let index = pending.index;
        let admitted_at = pending.admitted_at;
        let wake = pending.wake.clone();
        bucket_cell::buggify::maybe_yield_sync("mem::cold_fault_hydration");
        match self.finish_cold_fault_inner(pending, done.result) {
            Ok(ColdFinishOutcome::Done) => {
                let (start, len) = (wake.start, wake.end - wake.start);
                let wake_res =
                    self.uffd().wake(start, len).map_err(|err| format!("waking faults: {err}"));
                crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), wake_res.is_err());
                wake_res?;
                self.maybe_spawn_deferred_reclaim(index);
                Ok(ColdFinishOutcome::Done)
            }
            Ok(ColdFinishOutcome::Requeued) => {
                // Re-enqueued asynchronously (eviction race, stale epoch, or over-budget disk
                // materialization): the replacement task carries `admitted_at`. If the prior
                // snapshot lease was dropped on requeue, trigger deferred reclaim if eligible.
                self.maybe_spawn_deferred_reclaim(index);
                Ok(ColdFinishOutcome::Requeued)
            }
            Ok(ColdFinishOutcome::Disconnected) => Ok(ColdFinishOutcome::Disconnected),
            Err(err) => {
                crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), true);
                Err(err)
            }
        }
    }

    /// Inner completion handler returning [`ColdFinishOutcome`].
    #[cfg(target_os = "linux")]
    fn finish_cold_fault_inner(
        &mut self,
        pending: PendingColdFault,
        result: Result<ColdOutcome, String>,
    ) -> Result<ColdFinishOutcome, String> {
        let outcome = result?;
        let index = pending.index;
        match (pending.work, outcome) {
            (ColdWork::BringIn { installs, leases }, ColdOutcome::BroughtIn) => {
                match self.try_install_all_or_requeue(
                    index,
                    installs,
                    pending.wake,
                    pending.admitted_at,
                    false,
                    leases,
                )? {
                    FaultOutcome::Resolved(_) => Ok(ColdFinishOutcome::Done),
                    FaultOutcome::Pending(_) | FaultOutcome::Coalesced(_) => {
                        Ok(ColdFinishOutcome::Requeued)
                    }
                    FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                }
            }
            (ColdWork::BringIn { installs, leases }, ColdOutcome::BringInNotFound) => {
                drop(leases);
                self.check_image_healthy(index, "reading retired image page")?;
                // Board 15793: an unpinned `BringIn` on an already-mapped image node raced with
                // `BlockDevice` freeing the old extent. Re-read the faulting page via
                // `ReadBackingPage` (which acquires a `PinnedRuns` lease on the current tree): a
                // superseded extent recovers cleanly, while a genuinely missing live extent still
                // fails hard with `ENOENT`.
                let ps = page_size();
                if installs.len() == 1 && installs[0].1 == ps {
                    let offset = installs[0].0;
                    if self.regions[index].layout.is_unmapped(offset)
                        || self.regions[index].disk().is_some_and(|disk| offset >= disk.size)
                        || self.regions[index].layout.is_unregistered_zeros(offset)
                    {
                        return Ok(ColdFinishOutcome::Done);
                    }
                    self.spawn_read_backing_page(index, offset, pending.wake, pending.admitted_at);
                    return Ok(ColdFinishOutcome::Requeued);
                }
                Err(format!("paging in: {:?}", Errno::ENOENT))
            }
            (
                ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
                ColdOutcome::PreparedListing { listing, tree_epoch, lease },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches
                    || self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                {
                    drop(listing);
                    drop(lease);
                    return Ok(ColdFinishOutcome::Done);
                }
                // Validate that no terminal root-commit/writeback failure, cell halt, `rewrite()`,
                // or `Ordered` / VQ flush invalidated this snapshot BEFORE `send_map` publishes
                // the node, WITHOUT calling `drain_disk` on the VM thread (review 389 #2353/#2355,
                // review 393 #2373/#2382, review 395 #2399/#2401/#2402, review 396 #2408/#2411).
                if let Err(err) = self.check_image_healthy(index, &format!("mapping node {node}")) {
                    drop(listing);
                    drop(lease);
                    return Err(err);
                }
                let blocks = self.image_of(index).0;
                if tree_epoch != blocks.tree_epoch()
                    || listing.pieces.iter().any(|(_, piece)| piece.cached.is_retired())
                {
                    drop(listing);
                    drop(lease);
                    return match self.admit_or_defer_prepare_node(
                        None,
                        index,
                        node,
                        range,
                        from_to,
                        pending.wake,
                        node_bytes,
                        false,
                        pending.admitted_at,
                    )? {
                        FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                        _ => Ok(ColdFinishOutcome::Requeued),
                    };
                }
                let windows = self.regions[index].is_window();
                let budget = if windows { self.budget.windows } else { self.budget.memory };
                let steps = self.lay_out(index, &listing.entries);
                if self.mappings(windows) > budget {
                    self.regions[index].layout.undo(steps);
                    drop(listing);
                    drop(lease);
                    if self.regions[index].disk().is_some() {
                        return match self.admit_or_defer_prepare_node(
                            None,
                            index,
                            node,
                            range,
                            from_to,
                            pending.wake,
                            node_bytes,
                            true,
                            pending.admitted_at,
                        )? {
                            FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                            _ => Ok(ColdFinishOutcome::Requeued),
                        };
                    }
                    // Fence all other in-flight cold preparations before `map_node` -> `rewrite()`
                    // mutates the shared guest-RAM `BlockDevice` root (review 387 finding 2333,
                    // review 389 finding 2356).
                    if !self.drain_inflight_faults()? {
                        return Ok(ColdFinishOutcome::Disconnected);
                    }
                    if self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node)) {
                        return Ok(ColdFinishOutcome::Done);
                    }
                    let _ = self.map_node(index, node)?;
                    return Ok(ColdFinishOutcome::Done);
                }
                drop(steps);
                // Keep `lease` alive through `apply_node_listing` (`send_map` + install + any
                // requeued `BringIn`) without ever remapping after publication (review 395 #2399,
                // review 396 #2408).
                match self.apply_node_listing(
                    index,
                    node,
                    from_to,
                    pending.wake,
                    listing,
                    lease,
                    pending.admitted_at,
                    false,
                )? {
                    FaultOutcome::Resolved(_) => Ok(ColdFinishOutcome::Done),
                    FaultOutcome::Pending(_) | FaultOutcome::Coalesced(_) => {
                        Ok(ColdFinishOutcome::Requeued)
                    }
                    FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                }
            }
            (
                ColdWork::PrepareNode { node, disk_id, range, from_to, node_bytes },
                ColdOutcome::PreparedMaterialized { bytes, tree_epoch },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches
                    || self.regions[index].nodes().is_some_and(|nodes| nodes.contains_key(&node))
                {
                    return Ok(ColdFinishOutcome::Done);
                }
                self.check_image_healthy(index, &format!("materializing node {node}"))?;
                let blocks = self.image_of(index).0;
                if tree_epoch != blocks.tree_epoch() {
                    return match self.admit_or_defer_prepare_node(
                        None,
                        index,
                        node,
                        range,
                        from_to,
                        pending.wake,
                        node_bytes,
                        true,
                        pending.admitted_at,
                    )? {
                        FaultOutcome::Disconnected => Ok(ColdFinishOutcome::Disconnected),
                        _ => Ok(ColdFinishOutcome::Requeued),
                    };
                }
                self.install_materialized_bytes(index, node, from_to.start, &bytes)?;
                self.check_image_healthy(index, &format!("materializing node {node}"))?;
                Ok(ColdFinishOutcome::Done)
            }
            (
                ColdWork::ReadBackingPage { offset, disk_id },
                ColdOutcome::BackingPage { bytes: page, tree_epoch },
            ) => {
                let disk_matches = match disk_id {
                    Some(expected) => self.regions[index].disk().is_some_and(|d| d.id == expected),
                    None => self.regions[index].disk().is_none(),
                };
                if !disk_matches || self.regions[index].layout.is_unmapped(offset) {
                    return Ok(ColdFinishOutcome::Done);
                }
                self.check_image_healthy(
                    index,
                    &format!("installing backing page at {offset:#x}"),
                )?;
                let blocks = self.image_of(index).0;
                // If an `Ordered` flush committed a new tree epoch while we were reading, wake
                // without installing stale bytes so the guest re-faults cleanly against the new
                // root (and checks `has_pending_disk_commits`).
                if tree_epoch != blocks.tree_epoch() {
                    return Ok(ColdFinishOutcome::Done);
                }
                let address = self.regions[index].described.base_host_virt_addr + offset;
                match self.uffd().copy_dontwake(address, &page, false) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(err) => {
                        return Err(format!("installing backing page at {address:#x}: {err}"));
                    }
                }
                self.check_image_healthy(
                    index,
                    &format!("installing backing page at {offset:#x}"),
                )?;
                Ok(ColdFinishOutcome::Done)
            }
            _ => unreachable!("mismatched ColdWork and ColdOutcome"),
        }
    }

    /// Non-blockingly drains all already-completed asynchronous cold faults (board 15558).
    /// Returns `true` if at least one cold fault was completed.
    #[cfg(target_os = "linux")]
    fn drain_ready_cold_faults(&mut self) -> Result<bool, String> {
        let mut drained = false;
        while let Ok(done) = self.cold_done_rx.try_recv() {
            let outcome = self.finish_cold_fault(done)?;
            drained = true;
            if outcome == ColdFinishOutcome::Disconnected {
                break;
            }
        }
        Ok(drained)
    }

    /// Blocks until at least one in-flight cold fault completes (used for bounded overload
    /// backpressure and barrier draining; board 15558). Returns `Ok(true)` if one fault completed,
    /// or `Ok(false)` if the VM disconnected (`self.gone` or a nested drain aborted on
    /// disconnect; review 380 #2293, review 389 #2356).
    #[cfg(target_os = "linux")]
    fn wait_one_cold_fault(&mut self) -> Result<bool, String> {
        loop {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err("the daemon drains".into());
            }
            if let Ok(done) = self.cold_done_rx.try_recv() {
                return Ok(self.finish_cold_fault(done)? != ColdFinishOutcome::Disconnected);
            }
            if self.gone.load(Ordering::Acquire) || self.cold_cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            match self.cold_done_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(done) => {
                    return Ok(self.finish_cold_fault(done)? != ColdFinishOutcome::Disconnected);
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("cold fault completion channel closed".into());
                }
            }
        }
    }

    /// Synchronously resolves one [`DeferredColdFault`], preserving multi-page `BringIn`
    /// continuations, whole-node wake ranges, and end-to-end queue latency metrics.
    #[cfg(target_os = "linux")]
    fn resolve_deferred_cold_fault_sync(
        &mut self,
        deferred: DeferredColdFault,
    ) -> Result<(), String> {
        let DeferredColdFault { wake, admitted_at, work } = deferred;
        let res: Result<(), String> = match work {
            DeferredWork::Fault { fault, .. } => {
                match self.fault_inner(fault, false, admitted_at, true, false) {
                    Ok(FaultOutcome::Resolved(woken)) => self.wake_uncovered(&wake, woken.as_ref()),
                    Ok(_) => Ok(()),
                    Err(err) => Err(err),
                }
            }
            DeferredWork::BringIn { index, installs, leases } => (|| {
                let ps = page_size();
                let allow_stale = self.regions[index].of_an_image() && leases.is_empty();
                self.check_image_healthy(index, "installing deferred pages")?;
                for (offset, len) in installs {
                    if !allow_stale {
                        self.install_dontwake(index, offset, len)?;
                        continue;
                    }
                    let mut cur_off = offset;
                    let mut cur_len = len;
                    while cur_len > 0 {
                        let Some((stale_off, rem_len)) =
                            self.install_dontwake_wp_or_stale(index, cur_off, cur_len, false)?
                        else {
                            break;
                        };
                        if !self.regions[index].layout.is_unmapped(stale_off)
                            && !self.regions[index]
                                .disk()
                                .is_some_and(|disk| stale_off >= disk.size)
                            && !self.regions[index].layout.is_unregistered_zeros(stale_off)
                        {
                            self.install_backing_page_sync(index, stale_off, false)?;
                        }
                        cur_off = stale_off + ps;
                        cur_len = rem_len.saturating_sub(ps);
                    }
                }
                self.check_image_healthy(index, "installing deferred pages")?;
                drop(leases);
                self.maybe_spawn_deferred_reclaim(index);
                self.uffd()
                    .wake(wake.start, wake.end - wake.start)
                    .map_err(|err| format!("waking deferred faults: {err}"))
            })(),
        };
        crate::metrics::record_uffd_fault_queue(admitted_at.elapsed(), res.is_err());
        res
    }

    /// Barrier fence: waits for all in-flight asynchronous cold UFFD page-ins to install and wake,
    /// and synchronously resolves any deferred cold faults (preserving multi-page `BringIn`
    /// continuations and whole-node wake ranges, and recording their end-to-end queue latency;
    /// review 387 #2338, review 389 #2351 & #2356) before any state-mutating operation.
    /// Returns `Ok(true)` only when fully fenced with no disconnect, or `Ok(false)` if the VM
    /// disconnected (`self.gone` / `self.cold_cancelled`), aborting any remaining cold tasks.
    #[cfg(target_os = "linux")]
    fn drain_inflight_faults(&mut self) -> Result<bool, String> {
        bucket_cell::buggify::maybe_yield_sync("mem::drain_inflight_faults");
        if self.gone.load(Ordering::Acquire) || self.cold_cancelled.load(Ordering::Acquire) {
            self.abort_remaining_cold_faults();
            return Ok(false);
        }
        while !self.inflight_faults.is_empty() {
            if !self.wait_one_cold_fault()? {
                self.abort_remaining_cold_faults();
                return Ok(false);
            }
        }
        while let Some(deferred) = self.deferred_cold_faults.pop_front() {
            if self.gone.load(Ordering::Acquire) || self.cold_cancelled.load(Ordering::Acquire) {
                self.abort_remaining_cold_faults();
                return Ok(false);
            }
            self.resolve_deferred_cold_fault_sync(deferred)?;
        }
        if self.gone.load(Ordering::Acquire) || self.cold_cancelled.load(Ordering::Acquire) {
            self.abort_remaining_cold_faults();
            return Ok(false);
        }
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn abort_remaining_cold_faults(&mut self) {
        self.cold_cancelled.store(true, Ordering::Release);
        if !self.inflight_faults.is_empty() {
            let count = self.inflight_faults.len() as u64;
            for (_, pending) in self.inflight_faults.drain() {
                pending.handle.abort();
            }
            crate::metrics::dec_uffd_faults_in_flight(count);
            #[cfg(test)]
            self.sync_vm_inflight_test_hook();
        }
        self.deferred_cold_faults.clear();
    }

    /// Aborts every in-flight cold fault task, awaits their cancellation so held `CellBlocks` /
    /// `OpenCell` references drop, and drains any already-queued `ColdOutcome` results (whose
    /// `PinnedLease` holds `AsyncCell`) from `cold_done_rx` before `detach_disk` replies (review
    /// 462 #2946).
    #[cfg(target_os = "linux")]
    fn abort_and_drain_cold_faults(&mut self) {
        self.cold_cancelled.store(true, Ordering::Release);
        let mut handles = Vec::new();
        if !self.inflight_faults.is_empty() {
            let count = self.inflight_faults.len() as u64;
            for (_, pending) in self.inflight_faults.drain() {
                pending.handle.abort();
                handles.push(pending.handle);
            }
            crate::metrics::dec_uffd_faults_in_flight(count);
            #[cfg(test)]
            self.sync_vm_inflight_test_hook();
        }
        if !handles.is_empty() {
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            self.runtime.block_on(async {
                for handle in handles {
                    let _ = handle.await;
                }
            });
        }
        while self.cold_done_rx.try_recv().is_ok() {}
        self.deferred_cold_faults.clear();
    }

    /// Board 15654: non-blocking radix-tree metadata pre-warmer launched on `attach_disk`.
    /// Walks committed non-hole tree nodes (up to 2,048 leaves) reading ONLY blocks already
    /// resident in `ExtentCache` RAM (`try_extent_for_list_hot` + `try_read_present`), issuing
    /// zero WAN GETs / zero `PartCache` I/O / zero `ExtentCache` allocations, and fenced by
    /// `disk.lookahead_tracker` so `detach_disk` aborts and joins it before returning.
    #[cfg(target_os = "linux")]
    fn spawn_disk_tree_warm(&mut self, index: usize) {
        const MAX_WARM_LEAVES: usize = 2048;
        let daemon = Arc::clone(self.tenant.daemon());
        if !crate::governor::lookahead_allowed_on(&daemon) {
            return;
        }
        let Some(disk) = self.regions[index].disk() else {
            return;
        };
        if !disk.lookahead_tracker.enter_aux_task() {
            return;
        }
        let blocks = Arc::downgrade(disk.blocks.blocks());
        let cell = Arc::downgrade(disk.blocks.cell());
        let tracker = Arc::clone(&disk.lookahead_tracker);
        let cancel = Arc::clone(&disk.lookahead_cancel);
        let runtime = self.runtime.clone();

        struct TreeWarmGuard {
            tracker: Arc<LookaheadTracker>,
            runtime: tokio::runtime::Handle,
            blocks: std::sync::Weak<BlockDevice>,
        }
        impl Drop for TreeWarmGuard {
            fn drop(&mut self) {
                if !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                    && let Some(blocks) = self.blocks.upgrade()
                {
                    self.tracker.schedule_reclaim_if_needed(&self.runtime, &blocks);
                    drop(blocks);
                }
                self.tracker.leave_task();
            }
        }
        let guard = TreeWarmGuard {
            tracker: Arc::clone(&tracker),
            runtime: runtime.clone(),
            blocks: blocks.clone(),
        };
        let handle = self.runtime.spawn(async move {
            let _guard = guard;
            if cancel.load(Ordering::Acquire) || !crate::governor::lookahead_allowed_on(&daemon) {
                return;
            }
            let Some(blocks) = blocks.upgrade() else {
                return;
            };
            let cancel_ref = &cancel;
            let daemon_ref = &daemon;
            let cell_ref = &cell;
            let _ = blocks
                .warm_tree_async_with(
                    MAX_WARM_LEAVES,
                    || {
                        !cancel_ref.load(Ordering::Acquire)
                            && crate::governor::lookahead_allowed_on(daemon_ref)
                    },
                    move |extent, offset, block_len| {
                        let cell_c = cell_ref.clone();
                        async move {
                            let Some(cell) = cell_c.upgrade() else {
                                return Ok(None);
                            };
                            if cell.halted().is_some() {
                                return Ok(None);
                            }
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            let Ok(Some((cached, within))) =
                                cell.try_extent_for_list_hot(eid, offset, block_len as u64)
                            else {
                                return Ok(None);
                            };
                            if within < block_len as u64 {
                                return Ok(None);
                            }
                            let mut buf = vec![0u8; block_len].into_boxed_slice();
                            match cached.try_read_present(offset, &mut buf) {
                                Ok(true) => {}
                                Ok(false) | Err(_) => return Ok(None),
                            }
                            if cell.halted().is_some() {
                                return Ok(None);
                            }
                            Ok(Some(buf))
                        }
                    },
                )
                .await;
        });
        tracker.register_handle(handle);
    }

    /// Board 15559 + board 15654: on sequential `RegionKind::Disk` node faults
    /// (`first_node == prev + 1`), spawns a non-blocking bounded background task on `self.runtime`
    /// to warm the next `1 -> 2 -> 4 -> 8` logical `BlockDevice` nodes past `last_node` into
    /// `ExtentCache` across 2 MiB extent boundaries. Suppressed immediately under memory governor
    /// pressure, thrashing, or full conditions; uses unlocked [`BlockDevice::runs_async_with`] so
    /// cold tree metadata reads share the exact same 8 MiB / 8-part budget, credit guards, halt
    /// checks, and no-promotion policy as data reads; overlays `pending_discards`; tracks
    /// per-worker reservations and exact completed node boundaries; and joins task refs before
    /// `detach_disk` replies (review 380 #2299–2305, review 387 #2334–2337 & #2342, review 389
    /// #2357–2362 & #2365).
    #[cfg(target_os = "linux")]
    fn maybe_spawn_disk_lookahead_range(
        &mut self,
        index: usize,
        first_node: u64,
        last_node: u64,
        node_bytes: u64,
    ) {
        let daemon = Arc::clone(self.tenant.daemon());
        #[cfg(test)]
        let win_base = self.regions[index].described.base_host_virt_addr;
        let Some(disk) = self.regions[index].disk_mut() else {
            return;
        };
        #[cfg(test)]
        disk.lookahead_tracker.set_notify_base(win_base);
        let max_nodes = disk.size.div_ceil(node_bytes);
        let nodes = disk.lookahead.plan_fault_range(first_node, last_node, max_nodes);
        if nodes.is_empty() {
            return;
        }
        if !crate::governor::lookahead_allowed_on(&daemon) {
            crate::metrics::record_disk_lookahead_suppressed();
            return;
        }
        let start = nodes.start.saturating_mul(node_bytes);
        let raw_end = nodes.end.saturating_mul(node_bytes).min(disk.size);
        let len = raw_end.saturating_sub(start).min(MAX_LOOKAHEAD_BYTES);
        if len == 0 {
            return;
        }
        let window_end = start.saturating_add(len);
        // Clamp `planned_end` to the exact node range covered by `start..window_end` so a short
        // final disk node counts as completed when `run_end >= window_end` while any partial
        // truncation uses floor division (review 389 finding 2361).
        let planned_start = nodes.start;
        let planned_end = if window_end == raw_end {
            nodes.end
        } else {
            (window_end / node_bytes).min(nodes.end)
        };
        if planned_start >= planned_end {
            return;
        }
        // Bound concurrent lookahead tasks & active pager fills per disk
        // (`MAX_LOOKAHEAD_INFLIGHT = 2`); only reserve the window once admission succeeds.
        if !disk.lookahead_tracker.try_enter() {
            return;
        }
        let (generation, worker_id) = disk.lookahead.admit_window(planned_start..planned_end);
        let progress = Arc::clone(&disk.lookahead.progress);
        let pending_discards: Vec<Range<u64>> =
            match self.committer.as_ref().and_then(|w| w.pending_discards(disk.id)) {
                None => disk
                    .pending_discards
                    .iter()
                    .filter(|r| r.end > start && r.start < window_end)
                    .cloned()
                    .collect(),
                Some(queued) => {
                    let mut all_discards: Vec<Range<u64>> = queued
                        .iter()
                        .filter(|r| r.end > start && r.start < window_end)
                        .cloned()
                        .collect();
                    if !disk.pending_discards.is_empty() {
                        let extra: Vec<Range<u64>> = disk
                            .pending_discards
                            .iter()
                            .filter(|r| r.end > start && r.start < window_end)
                            .cloned()
                            .collect();
                        union_ranges_bulk(&mut all_discards, &extra);
                    }
                    all_discards
                }
            };
        let blocks = Arc::downgrade(disk.blocks.blocks());
        let cell = Arc::downgrade(disk.blocks.cell());
        let tracker = Arc::clone(&disk.lookahead_tracker);
        let cancel = Arc::clone(&disk.lookahead_cancel);
        let runtime = self.runtime.clone();

        // `LookaheadTaskGuard` is constructed OUTSIDE `async move` so even a pre-poll abort drops
        // `tasks`, removes its active reservation, and records only its actually completed nodes,
        // while binding `_task_guard` first inside the async block guarantees every upgraded
        // `Arc<BlockDevice>` / `Arc<OpenCell>` drops BEFORE `leave_task()` wakes `detach_disk`.
        // When exiting releases the last `active_runs` snapshot while deferred dying extents wait,
        // `Drop` schedules bounded single-flight reclamation BEFORE `leave_task()` (review 395
        // finding 2404).
        struct LookaheadTaskGuard {
            tracker: Arc<LookaheadTracker>,
            progress: Arc<Mutex<LookaheadProgress>>,
            runtime: tokio::runtime::Handle,
            blocks: std::sync::Weak<BlockDevice>,
            generation: u64,
            worker_id: u64,
            planned_start: u64,
            reached_node: Arc<AtomicU64>,
        }
        impl Drop for LookaheadTaskGuard {
            fn drop(&mut self) {
                let reached = self.reached_node.load(Ordering::Acquire);
                {
                    let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
                    progress.finish_worker(
                        self.generation,
                        self.worker_id,
                        self.planned_start..reached,
                    );
                }
                // Check the detach-only `reclaim_cancel` token (NOT the lookahead cancel token
                // replaced on `discard_disk`/`resize_disk`) so canceling lookahead while it holds
                // the last `active_runs` snapshot still schedules reclamation (review 396 #2414).
                if !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                    && let Some(blocks) = self.blocks.upgrade()
                {
                    self.tracker.schedule_reclaim_if_needed(&self.runtime, &blocks);
                    drop(blocks);
                }
                self.tracker.leave_task();
            }
        }
        // `LookaheadCreditGuard` holds NO `BlockDevice` or `OpenCell` — only `Arc<LookaheadTracker>`
        // — and is shared with every pager `read_part` spawned by `read_ahead_budgeted` (both
        // metadata and data), so cancelling/aborting lookahead cannot release the concurrency
        // credit until all spawned pager fills actually finish (review 387 #2336, review 389 #2357).
        struct LookaheadCreditGuard(Arc<LookaheadTracker>);
        impl Drop for LookaheadCreditGuard {
            fn drop(&mut self) {
                self.0.leave_credit();
            }
        }
        let reached_node = Arc::new(AtomicU64::new(planned_start));
        let task_guard = LookaheadTaskGuard {
            tracker: Arc::clone(&tracker),
            progress,
            runtime: runtime.clone(),
            blocks: blocks.clone(),
            generation,
            worker_id,
            planned_start,
            reached_node: Arc::clone(&reached_node),
        };
        let credit: Arc<dyn std::any::Any + Send + Sync> =
            Arc::new(LookaheadCreditGuard(Arc::clone(&tracker)));
        let tracker_for_task = Arc::clone(&tracker);
        let handle = self.runtime.spawn(async move {
            let _task_guard = task_guard;
            let _credit = Arc::clone(&credit);
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if !crate::governor::lookahead_allowed_on(&daemon) {
                crate::metrics::record_disk_lookahead_suppressed();
                return;
            }
            // Shared (remaining_bytes, remaining_parts) budget enforced atomically at admission
            // for BOTH cold radix-tree metadata blocks and data runs (review 389 #2357 & #2359).
            let budget = Arc::new(Mutex::new((MAX_LOOKAHEAD_BYTES, MAX_LOOKAHEAD_PARTS)));
            let runs = {
                let Some(blocks) = blocks.upgrade() else { return };
                #[cfg(test)]
                struct LookupCleanupGate(
                    Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
                );
                #[cfg(test)]
                impl Drop for LookupCleanupGate {
                    fn drop(&mut self) {
                        if let Some((cancelling_tx, finish_rx)) = self.0.take() {
                            let _ = cancelling_tx.send(());
                            let _ = finish_rx.recv();
                        }
                    }
                }
                #[cfg(test)]
                let _cleanup_gate =
                    if let Some((started_tx, release_rx, cancelling_tx, finish_rx)) =
                        test_hooks::take_lookahead_lookup_gate(win_base)
                    {
                        let gate = LookupCleanupGate(Some((cancelling_tx, finish_rx)));
                        let _ = started_tx.send(());
                        let _ = release_rx.await;
                        Some(gate)
                    } else {
                        None
                    };
                let cancel_ref = &cancel;
                let daemon_ref = &daemon;
                let cell_ref = &cell;
                let credit_ref = &credit;
                let budget_ref = &budget;
                let res = blocks
                    .runs_async_with(start, len, move |extent, offset, block_len| {
                        let cancel_c = Arc::clone(cancel_ref);
                        let daemon_c = Arc::clone(daemon_ref);
                        let cell_c = cell_ref.clone();
                        let credit_c = Arc::clone(credit_ref);
                        let budget_c = Arc::clone(budget_ref);
                        async move {
                            if cancel_c.load(Ordering::Acquire) {
                                return Ok(None);
                            }
                            if !crate::governor::lookahead_allowed_on(&daemon_c) {
                                crate::metrics::record_disk_lookahead_suppressed();
                                return Ok(None);
                            }
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            let cached = {
                                let Some(cell) = cell_c.upgrade() else { return Ok(None) };
                                match cell.extent_for_lookahead(eid, offset, block_len as u64) {
                                    Ok(Some((cached, within))) if within > 0 => {
                                        Some((cached, within))
                                    }
                                    _ => None,
                                }
                            };
                            let Some((cached, within)) = cached else { return Ok(None) };
                            let (mut rem_bytes, mut rem_parts) =
                                *budget_c.lock().unwrap_or_else(PoisonError::into_inner);
                            let (_, fully_warmed) = cached
                                .read_ahead_budgeted(
                                    offset,
                                    within,
                                    &mut rem_bytes,
                                    &mut rem_parts,
                                    Some(credit_c),
                                )
                                .await;
                            *budget_c.lock().unwrap_or_else(PoisonError::into_inner) =
                                (rem_bytes, rem_parts);
                            if !fully_warmed || cancel_c.load(Ordering::Acquire) {
                                return Ok(None);
                            }
                            let mut buf = vec![0u8; block_len].into_boxed_slice();
                            match cached.try_read_present(offset, &mut buf) {
                                Ok(true) => {}
                                Ok(false) | Err(_) => return Ok(None),
                            }
                            // Post-read halt check before parsing metadata from shared cache.
                            if cell_c.upgrade().is_none_or(|c| c.halted().is_some()) {
                                return Ok(None);
                            }
                            Ok(Some(buf))
                        }
                    })
                    .await;
                // Releasing `runs_async_with`'s `ActiveRunsGuard` may have dropped `active_runs`
                // to 0 while deferred dying extents are waiting; kick off bounded background
                // reclamation immediately without waiting for data prefetch to finish (review 395
                // finding 2404).
                tracker_for_task.schedule_reclaim_if_needed(&runtime, &blocks);
                match res {
                    Ok(Some(runs)) => runs,
                    Ok(None) | Err(_) => return,
                }
            };
            let (mut remaining_bytes, mut remaining_parts) =
                *budget.lock().unwrap_or_else(PoisonError::into_inner);
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if !crate::governor::lookahead_allowed_on(&daemon) {
                crate::metrics::record_disk_lookahead_suppressed();
                return;
            }
            // Overlay uncommitted `discard_disk` holes (finding 2304) and merge contiguous runs
            // per extent while tracking the exact logical `run_end` byte offset covered so far.
            let mut steps: Vec<(Option<(ExtentId, u64, u64)>, u64)> = Vec::new();
            for (raw_run, raw_contents) in runs {
                for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                    let run_len = run.end.saturating_sub(run.start);
                    if run_len == 0 {
                        continue;
                    }
                    match contents {
                        Some(Contents::Extent { extent, offset: at }) => {
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            if let Some((Some(last), last_end)) = steps.last_mut()
                                && last.0 == eid
                                && last.1.saturating_add(last.2) == at
                            {
                                last.2 = last.2.saturating_add(run_len);
                                *last_end = run.end;
                            } else {
                                steps.push((Some((eid, at, run_len)), run.end));
                            }
                        }
                        Some(Contents::Zeros) | None => {
                            steps.push((None, run.end));
                        }
                    }
                }
            }
            let completed_through = |run_end: u64| -> u64 {
                if run_end >= window_end {
                    planned_end
                } else {
                    (run_end / node_bytes).min(planned_end)
                }
            };
            for (entry, run_end) in steps {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                let Some((eid, at, run_len)) = entry else {
                    reached_node.store(completed_through(run_end), Ordering::Release);
                    continue;
                };
                if !crate::governor::lookahead_allowed_on(&daemon) {
                    crate::metrics::record_disk_lookahead_suppressed();
                    break;
                }
                // `extent_for_lookahead` never triggers unbudgeted tenant->public promotion moves
                // and holds `cell` only synchronously (review 387 #2335, review 389 #2358).
                let cached = {
                    let Some(cell) = cell.upgrade() else { break };
                    match cell.extent_for_lookahead(eid, at, run_len) {
                        Ok(Some((cached, within))) if within > 0 => Some((cached, within)),
                        _ => None,
                    }
                };
                let Some((cached, within)) = cached else {
                    break;
                };
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                if !crate::governor::lookahead_allowed_on(&daemon) {
                    crate::metrics::record_disk_lookahead_suppressed();
                    break;
                }
                // Atomically reserve phase-aware physical slab bytes AND part slots under
                // `cached.parts` lock as slots transition to `Filling`, attaching `credit` to
                // every spawned pager fill (review 387 #2334/#2336, review 389 #2359/#2361).
                let (filled, fully_warmed) = cached
                    .read_ahead_budgeted(
                        at,
                        within,
                        &mut remaining_bytes,
                        &mut remaining_parts,
                        Some(Arc::clone(&credit)),
                    )
                    .await;
                if filled > 0 {
                    crate::metrics::record_disk_lookahead_extent();
                }
                if !fully_warmed {
                    break;
                }
                reached_node.store(completed_through(run_end), Ordering::Release);
            }
        });
        tracker.register_handle(handle);
    }

    /// Brings in every distinct part spanned by `ranges` in region `index` concurrently so
    /// multi-extent and multi-part nodes read from local disk cache, peers, or object storage in
    /// parallel rather than serially page-by-page (board 15486).
    fn prefetch_pieces(&self, index: usize, ranges: &[(u64, u64)]) -> Result<(), String> {
        if matches!(self.filling, Filling::Eager) {
            return Ok(());
        }
        let ps = page_size();
        let region = &self.regions[index];
        let mut fetches = Vec::new();
        for &(offset, len) in ranges {
            let mut at = offset;
            while at < offset + len {
                let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                    at += ps;
                    continue;
                };
                if at >= piece_offset + piece.len {
                    at += ps;
                    continue;
                }
                let end = (offset + len).min(piece_offset + piece.len);
                let mut page = piece.page + (at - piece_offset) / ps;
                let end_page = piece.page + (end - piece_offset).div_ceil(ps);
                while page < end_page {
                    let step = piece.cached.brought_in_with(page);
                    fetches.push(piece.cached.clone().bring_in(page));
                    page = page.saturating_add(step);
                }
                at = end;
            }
        }
        if fetches.is_empty() {
            return Ok(());
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        self.runtime
            .block_on(futures::future::try_join_all(fetches))
            .map_err(|errno| format!("paging in: {errno:?}"))?;
        Ok(())
    }

    /// Pages in the parts that `pieces` map, each at its placement, for a VM process with no
    /// userfaultfd, whose kernel faults its pages in from them (board 15017): pinned as they were
    /// placed, they stay. Called before `send_map` so a page-in failure never leaves the VM
    /// partially remapped (review 242 finding 1259).
    fn page_in_pieces(&self, pieces: &[(u64, Piece)]) -> Result<(), String> {
        let ps = page_size();
        let mut fetches = Vec::new();
        for (_, piece) in pieces {
            let mut page = piece.page;
            let end_page = piece.page + piece.len.div_ceil(ps);
            while page < end_page {
                let step = piece.cached.brought_in_with(page);
                fetches.push(piece.cached.clone().bring_in(page));
                page = page.saturating_add(step);
            }
        }
        if fetches.is_empty() {
            return Ok(());
        }
        // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
        self.runtime
            .block_on(futures::future::try_join_all(fetches))
            .map_err(|errno| format!("paging in: {errno:?}"))?;
        Ok(())
    }

    /// Non-blocking variant of [`Vm::install_with`]: installs all already-present pages in
    /// `offset..offset + len` and returns `Ok(None)` when the entire range was installed, or
    /// `Ok(Some((at, remaining_len)))` as soon as a page's part is missing/evicted so the caller
    /// can re-enqueue it asynchronously without calling `block_on(bring_in)` on `Vm::run` (review
    /// 380 finding 2298).
    #[cfg(target_os = "linux")]
    fn try_install_present(
        &self,
        index: usize,
        offset: u64,
        len: u64,
    ) -> Result<Option<(u64, u64)>, String> {
        let Filling::Faults(uffd) = &self.filling else {
            return Ok(None);
        };
        self.install_inner(uffd, index, offset, len, false, true, false, false)
    }

    /// [`Vm::install`] / [`Vm::install_dontwake`] through `uffd`: fast-paths already-present runs
    /// and batches contiguous pages into one `UFFDIO_CONTINUE` ioctl per run (falling back
    /// page-by-page on `EEXIST`) rather than issuing one `block_on` and one ioctl per 4 KiB page
    /// (board 15486, review 399 finding 2433).
    #[cfg(target_os = "linux")]
    fn install_with(
        &self,
        uffd: &Uffd,
        index: usize,
        offset: u64,
        len: u64,
        dontwake: bool,
    ) -> Result<(), String> {
        self.install_with_wp(uffd, index, offset, len, dontwake, false)
    }

    #[cfg(target_os = "linux")]
    fn install_with_wp(
        &self,
        uffd: &Uffd,
        index: usize,
        offset: u64,
        len: u64,
        dontwake: bool,
        wp: bool,
    ) -> Result<(), String> {
        let missing = self.install_inner(uffd, index, offset, len, true, dontwake, wp, false)?;
        debug_assert!(missing.is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn install_inner(
        &self,
        uffd: &Uffd,
        index: usize,
        offset: u64,
        len: u64,
        allow_sync_refetch: bool,
        dontwake: bool,
        wp: bool,
        allow_stale_fallback: bool,
    ) -> Result<Option<(u64, u64)>, String> {
        let ps = page_size();
        let region = &self.regions[index];
        let base = region.described.base_host_virt_addr;
        let mut at = offset;
        while at < offset + len {
            let Some((&piece_offset, piece)) = region.pieces.range(..=at).next_back() else {
                at += ps;
                continue;
            };
            if at >= piece_offset + piece.len {
                at += ps;
                continue;
            }
            let end = (offset + len).min(piece_offset + piece.len);
            let pages_left = (end - at) / ps;
            let page = piece.page + (at - piece_offset) / ps;
            let expected = PhysLocation {
                arena: piece.at.arena,
                offset: piece.at.offset + (at - piece_offset),
            };
            let advanced = loop {
                let mut installed: Option<Result<u64, std::io::Error>> = None;
                piece.cached.each_present(page..page + pages_left, &mut |present| {
                    if installed.is_some() || present.page != page {
                        return;
                    }
                    let address = base + at;
                    let run_pages = present.count.min(pages_left);
                    let run_bytes = run_pages * ps;
                    installed = Some(
                        if let Some(slab) = present.slab
                            && present.at == expected
                        {
                            // In the VM's page tables from now on: punched as it is freed.
                            slab.list();
                            let do_continue = |addr: u64, bytes: u64| {
                                if dontwake {
                                    uffd.continue_dontwake(addr, bytes, wp)
                                } else {
                                    uffd.continue_(addr, bytes, wp)
                                }
                            };
                            match do_continue(address, run_bytes) {
                                Ok(()) => Ok(run_bytes),
                                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                                    if run_pages > 1 {
                                        let mut res = Ok(run_bytes);
                                        for off in (0..run_bytes).step_by(ps as usize) {
                                            match do_continue(address + off, ps) {
                                                Ok(()) => {}
                                                Err(e)
                                                    if e.raw_os_error() == Some(libc::EEXIST) => {}
                                                Err(e) => {
                                                    res = Err(e);
                                                    break;
                                                }
                                            }
                                        }
                                        res
                                    } else {
                                        Ok(ps)
                                    }
                                }
                                Err(err) => Err(err),
                            }
                        } else {
                            let mut bytes = vec![0; ps as usize];
                            present
                                .slab
                                .map_or(Err(std::io::ErrorKind::NotFound.into()), |slab| {
                                    slab.read(
                                        present.at.offset - slab.location().offset,
                                        &mut bytes,
                                    )
                                })
                                .and_then(|()| {
                                    let res = if dontwake {
                                        uffd.copy_dontwake(address, &bytes, wp)
                                    } else {
                                        uffd.copy(address, &bytes, wp)
                                    };
                                    match res {
                                        Ok(()) => Ok(ps),
                                        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                                            Ok(ps)
                                        }
                                        Err(err) => Err(err),
                                    }
                                })
                        },
                    );
                });
                match installed {
                    Some(Ok(bytes)) => break bytes,
                    Some(Err(err)) => return Err(format!("installing {:#x}: {err}", base + at)),
                    // Not yet present or evicted before the look: return remaining range when
                    // non-blocking (review 380 finding 2298), or page in synchronously on barrier
                    // / prefault paths.
                    None => {
                        if !allow_sync_refetch {
                            return Ok(Some((at, (offset + len) - at)));
                        }
                        if allow_stale_fallback && piece.cached.is_retired() {
                            return Ok(Some((at, (offset + len) - at)));
                        }
                        // cladefs: outside the simulation: a VM memory thread blocks on the
                        // runtime.
                        match self.runtime.block_on(piece.cached.clone().bring_in(page)) {
                            Ok(_) => {}
                            Err(Errno::ENOENT) if allow_stale_fallback => {
                                return Ok(Some((at, (offset + len) - at)));
                            }
                            Err(errno) => return Err(format!("paging in: {errno:?}")),
                        }
                    }
                }
            };
            at += advanced;
        }
        Ok(None)
    }
}

/// Prepares an unmapped image node off the `Vm::run` thread: pinned unlocked
/// `BlockDevice::runs_async_pinned` (preventing concurrent flushes from freeing extents before
/// `extent_for_list` / `place` / `bring_in` complete), discard overlay, `OpenCell::extent_for_list`,
/// `CachedExtent::place`, and concurrent `bring_in` for all missing parts (board 15558, review 380
/// #2297, review 389 #2352, #2353, #2355). Returns `(listing, tree_epoch)`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn prepare_node_listing(
    tenant: Arc<Tenant>,
    image: CellBlocks,
    range: Range<u64>,
    image_start: u64,
    pending_discards: Vec<Range<u64>>,
    record_reads: bool,
    allow_ahead: bool,
) -> Result<(Listing, u64, PinnedLease), String> {
    let ps = page_size();
    let began = record_reads.then(Instant::now);
    let (runs, tree_epoch, lease) = image
        .blocks()
        .runs_async_pinned(range.start, range.end - range.start)
        .await
        .map_err(|err| format!("{err:#}"))?;
    let lease = PinnedLease::new(lease, image.async_cell().clone());
    let cell = image.cell();
    let mut listing = Listing::default();
    for (raw_run, raw_contents) in runs {
        for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
            let offset = run.start - image_start;
            let len = run.end - run.start;
            if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                return Err(format!(
                    "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                    offset + len
                ));
            }
            let (extent, at) = match contents {
                None | Some(Contents::Zeros) => {
                    listing.entries.push(Entry::Zeros { offset, len });
                    continue;
                }
                Some(Contents::Extent { extent, offset: at }) => {
                    if !at.is_multiple_of(ps) {
                        return Err(format!(
                            "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                        ));
                    }
                    (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                }
            };
            if let Some(began) = began {
                cell.guest_read(extent, at, len, began);
            }
            let (cached, within) = cell
                .extent_for_list(extent, at, len)
                .await
                .map_err(|errno| format!("{extent:?} at {at:#x}: {errno:?}"))?;
            if !within.is_multiple_of(ps) {
                return Err(format!("{extent:?} at {at:#x}: {:?}", Errno::ENOTSUP));
            }
            if within > 0 {
                let pages = at / ps..(at + within).div_ceil(ps);
                let placements = cached
                    .place(pages.clone())
                    .await
                    .map_err(|errno| format!("{extent:?} at {at:#x}: {errno:?}"))?;
                listing.placed.add(cached.clone(), pages, false);
                for placement in placements {
                    let part = placement.pages.start * ps..placement.pages.end * ps;
                    let (p_from, p_to) = (part.start.max(at), part.end.min(at + within));
                    if p_from >= p_to {
                        continue;
                    }
                    let fd = match listing.arenas.get(&placement.at.arena) {
                        Some(fd) => *fd,
                        None => {
                            let Some(memory) = tenant.arena_memory(placement.at.arena) else {
                                log::error!(
                                    "cladefsd: {extent:?} placed in another tenant's arena"
                                );
                                return Err(format!("{extent:?} at {at:#x}: {:?}", Errno::EIO));
                            };
                            listing.fds.push(memory.as_raw_fd());
                            listing.arenas.insert(placement.at.arena, listing.fds.len() - 1);
                            listing.fds.len() - 1
                        }
                    };
                    let file_offset = placement.at.offset + (p_from - part.start);
                    let piece_offset = offset + (p_from - at);
                    let piece_len = p_to - p_from;
                    listing.entries.push(Entry::File {
                        fd,
                        file_offset,
                        offset: piece_offset,
                        len: piece_len,
                    });
                    let piece = Piece {
                        len: piece_len,
                        cached: cached.clone(),
                        page: p_from / ps,
                        at: PhysLocation { arena: placement.at.arena, offset: file_offset },
                        placed: None,
                    };
                    listing.pieces.push((piece_offset, piece));
                }
            }
            if within < len {
                listing.entries.push(Entry::Zeros { offset: offset + within, len: len - within });
            }
        }
    }
    listing.coalesce_entries();
    let allow_local_ahead = crate::governor::lookahead_allowed_on(tenant.daemon());
    let mut seen: BTreeSet<(usize, u64)> = BTreeSet::new();
    let mut fetches = Vec::new();
    for (_, piece) in &listing.pieces {
        let mut page = piece.page;
        let end_page = piece.page + piece.len.div_ceil(ps);
        while page < end_page {
            let step = piece.cached.brought_in_with(page);
            let mut present = false;
            piece.cached.each_present(page..page + 1, &mut |found| {
                if found.page == page {
                    present = true;
                }
            });
            if !present && seen.insert((Arc::as_ptr(&piece.cached) as usize, page)) {
                fetches.push(if allow_ahead {
                    piece.cached.clone().bring_in(page)
                } else if allow_local_ahead {
                    piece.cached.clone().bring_in_local_ahead(page)
                } else {
                    piece.cached.clone().bring_in_exact(page)
                });
            }
            page = page.saturating_add(step);
        }
    }
    if !fetches.is_empty() {
        futures::future::try_join_all(fetches)
            .await
            .map_err(|errno| format!("paging in: {errno:?}"))?;
    }
    Ok((listing, tree_epoch, lease))
}

/// Pure async unlocked image range reader for off-thread over-budget disk node materialization and
/// evicted backing-page refills: holds a [`block_device::PinnedRuns`] lease so concurrent
/// `Ordered` flushes cannot reclaim extents before they are read, and reads through
/// [`OpenCell::read`] so all pre- and post-read halt checks are preserved (review 387 #2329/#2331,
/// review 389 #2352, #2353, #2354, review 393 #2377). Returns `(bytes, tree_epoch)`.
#[cfg(target_os = "linux")]
async fn read_image_bytes_async(
    image: CellBlocks,
    range: Range<u64>,
    pending_discards: Vec<Range<u64>>,
) -> Result<(Vec<u8>, u64), String> {
    let len = (range.end - range.start) as usize;
    let mut bytes = vec![0u8; len];
    let (runs, tree_epoch, lease) = image
        .blocks()
        .runs_async_pinned(range.start, range.end - range.start)
        .await
        .map_err(|err| format!("reading image runs at {:#x}: {err:#}", range.start))?;
    let _lease = PinnedLease::new(lease, image.async_cell().clone());
    let cell = image.cell();
    for (raw_run, raw_contents) in runs {
        for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
            let Some(Contents::Extent { extent, offset: at }) = contents else {
                continue;
            };
            let dst_start = (run.start - range.start) as usize;
            let run_len = (run.end - run.start) as usize;
            if run_len == 0 {
                continue;
            }
            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
            cell.read(
                eid,
                at,
                &mut [cladefs_core::VolatileSliceMut::from(
                    &mut bytes[dst_start..dst_start + run_len],
                )],
            )
            .await
            .map_err(|errno| format!("reading {eid:?} at {at:#x}: {errno:?}"))?;
        }
    }
    Ok((bytes, tree_epoch))
}

impl Drop for Vm {
    /// Its placements ended, and its socket shut, which the reader holds too: the VM process
    /// sees its backend gone, and goes (Firecracker's `MemoryBackendLost`), rather than leave a
    /// vCPU waiting for ever on a fault no one serves.
    ///
    /// For an out-of-process `Filling::Eager` VM, pinned `Placed` arena reservations are fenced
    /// until the peer process exits (via `pidfd` on Linux, with `SIGKILL` after grace; via
    /// `kqueue` `NOTE_EXIT` on macOS) so a disconnected VM retaining `MAP_PRIVATE` arena VMAs can
    /// never fault in newly allocated plaintext from a reused slab offset (board 15421).
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            for queue in &mut self.commit_queues {
                queue.signal_stop();
            }
            // Drain parked reclaim ops and unread slow VQ requests before dropping `commit_queues`,
            // releasing any parked window's `Arc<OpenCell>` asynchronously on `self.runtime` and
            // waking waiting `CommitVqWorker` threads via `reply_bell` (review 858 #5012, #5015).
            while let Some(op) = self.deferred_reclaim_ops.pop_front() {
                match op {
                    DeferredReclaimOp::VqSlow(slow) => slow.reply(Err(Errno::EIO)),
                    DeferredReclaimOp::Window(req) => {
                        release_cell_async(&self.runtime, req.cell);
                        let _ = req.answer.send(Err(Errno::EIO));
                    }
                }
            }
            while let Ok(slow) = self.vq_slow_rx.try_recv() {
                slow.reply(Err(Errno::EIO));
            }
            self.abort_remaining_cold_faults();
            while self.cold_done_rx.try_recv().is_ok() {}
        }
        // Unregister windows and drain any queued window requests early, releasing every borrowed
        // `Arc<OpenCell>` asynchronously on `self.runtime` if its `GUEST_STREAM` caller already
        // closed concurrently (board 15747).
        drop(self.registered.take());
        while let Some(req) = self.pending_windows.pop_front() {
            release_cell_async(&self.runtime, req.cell);
            let _ = req.answer.send(Err(Errno::EIO));
        }
        if let Some(windows) = self.windows.take() {
            while let Ok(req) = windows.try_recv() {
                release_cell_async(&self.runtime, req.cell);
                let _ = req.answer.send(Err(Errno::EIO));
            }
            drop(windows);
        }
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = writer.shutdown(Shutdown::Both)
            && err.kind() != std::io::ErrorKind::NotConnected
        {
            log::error!("cladefsd: shutting a VM's memory backend socket: {err}");
        }
        drop(writer);
        if matches!(self.filling, Filling::Eager) && !self.peer.is_self() {
            let mut pinned = std::mem::take(&mut self.eager_pinned);
            for region in &mut self.regions {
                if let Some(nodes) = region.nodes_mut() {
                    for (_, placed) in nodes.drain() {
                        if !placed.is_empty() {
                            pinned.push(placed);
                        }
                    }
                }
            }
            if !pinned.is_empty() {
                fence_eager_pinned_until_exit(&self.runtime, &self.peer, pinned);
            }
        }
    }
}

/// Defers dropping `pinned` arena placements for a disconnected out-of-process `Filling::Eager`
/// VM until its process exits so no slab offset it mapped can be reused while its `MAP_PRIVATE`
/// VMAs may still exist (board 15421, hotbed review 428 #2678). Keeps ownership of `pinned` in a
/// retryable async fence (never calling `std::mem::forget`) so transient reactor registration
/// errors still enforce the `EAGER_EXIT_GRACE` kill deadline and reclaim reservations once exit is
/// observed.
fn fence_eager_pinned_until_exit(
    runtime: &tokio::runtime::Handle,
    peer: &Peer,
    pinned: Vec<Placed>,
) {
    if peer.has_exited() {
        return;
    }
    let peer = peer.clone();
    #[cfg(target_os = "linux")]
    {
        runtime.spawn(async move {
            let _held = pinned;
            let deadline = tokio::time::Instant::now() + EAGER_EXIT_GRACE;
            let mut killed = false;
            let mut logged_err = false;
            let mut logged_kill_warn = false;
            let mut logged_kill_err = false;
            const RETRY_INTERVAL: Duration = Duration::from_millis(100);
            loop {
                if peer.has_exited() {
                    return;
                }
                if !killed && tokio::time::Instant::now() >= deadline {
                    if !logged_kill_warn {
                        log::warn!(
                            "cladefsd: disconnected eager VM {} did not exit within \
                             {EAGER_EXIT_GRACE:?}; sending SIGKILL to reclaim pinned arena pages",
                            peer.pid()
                        );
                        logged_kill_warn = true;
                    }
                    match peer.kill() {
                        Ok(()) => {
                            killed = true;
                        }
                        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => {
                            return;
                        }
                        Err(err) => {
                            if !logged_kill_err {
                                log::error!(
                                    "cladefsd: killing disconnected eager VM {}: {err}; \
                                     retrying until exit",
                                    peer.pid()
                                );
                                logged_kill_err = true;
                            }
                            tokio::time::sleep(RETRY_INTERVAL).await;
                        }
                    }
                    continue;
                }
                if !killed {
                    match tokio::time::timeout_at(deadline, peer.exited()).await {
                        Ok(Ok(())) => return,
                        Ok(Err(err)) => {
                            if !logged_err {
                                log::warn!(
                                    "cladefsd: waiting for disconnected eager VM {} to exit: \
                                     {err}; retrying until exit",
                                    peer.pid()
                                );
                                logged_err = true;
                            }
                            let left =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            tokio::time::sleep(RETRY_INTERVAL.min(left)).await;
                        }
                        Err(_) => {
                            // Loop iteration above enforces `deadline` and sends `SIGKILL`.
                        }
                    }
                } else {
                    match peer.exited().await {
                        Ok(()) => return,
                        Err(err) => {
                            if !logged_err {
                                log::warn!(
                                    "cladefsd: waiting for killed eager VM {} to exit: {err}; \
                                     retrying until exit",
                                    peer.pid()
                                );
                                logged_err = true;
                            }
                            tokio::time::sleep(RETRY_INTERVAL).await;
                        }
                    }
                }
            }
        });
    }
    #[cfg(target_os = "macos")]
    {
        runtime.spawn(async move {
            let _held = pinned;
            let mut logged_err = false;
            const RETRY_INTERVAL: Duration = Duration::from_millis(100);
            loop {
                if peer.has_exited() {
                    return;
                }
                match peer.exited().await {
                    Ok(()) => return,
                    Err(err) => {
                        if !logged_err {
                            log::warn!(
                                "cladefsd: waiting for disconnected eager VM {} to exit: {err}; \
                                 retrying until exit",
                                peer.pid()
                            );
                            logged_err = true;
                        }
                        tokio::time::sleep(RETRY_INTERVAL).await;
                    }
                }
            }
        });
    }
}

/// Reads a length-prefixed JSON frame and any attached `SCM_RIGHTS` fds asynchronously from
/// `afd` without occupying a dedicated OS thread per VM.
async fn recv_from_vmm_async(
    afd: &AsyncFd<UnixStream>,
) -> Result<(FromVmm, Vec<File>), protocol::FrameError> {
    use protocol::Message as _;
    let mut header = [0u8; 4];
    let (mut got, fds) = loop {
        let mut guard = afd.readable().await.map_err(protocol::FrameError::Io)?;
        match protocol::try_recv_with_fds(afd.get_ref(), &mut header) {
            Ok((0, _)) => return Err(protocol::FrameError::Gone),
            Ok(res) => break res,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                guard.clear_ready();
                continue;
            }
            Err(err) => return Err(protocol::FrameError::Io(err)),
        }
    };
    async fn read_all(
        afd: &AsyncFd<UnixStream>,
        buf: &mut [u8],
    ) -> Result<(), protocol::FrameError> {
        let mut pos = 0;
        while pos < buf.len() {
            let mut guard = afd.readable().await.map_err(protocol::FrameError::Io)?;
            // SAFETY: Valid fd owned by `afd`; writes within `buf[pos..]`.
            let n = unsafe {
                libc::recv(
                    afd.as_raw_fd(),
                    buf[pos..].as_mut_ptr().cast(),
                    buf.len() - pos,
                    libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return Err(protocol::FrameError::Gone);
            }
            if n > 0 {
                pos += n as usize;
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(protocol::FrameError::Io(err));
        }
        Ok(())
    }
    if got < header.len() {
        read_all(afd, &mut header[got..]).await?;
        got = header.len();
    }
    debug_assert_eq!(got, 4);
    let len = u32::from_le_bytes(header) as usize;
    if len > FromVmm::MAX {
        return Err(protocol::FrameError::Size(len));
    }
    let mut body = vec![0u8; len];
    read_all(afd, &mut body).await?;
    let message = serde_json::from_slice(&body).map_err(protocol::FrameError::Message)?;
    Ok((message, fds))
}

/// Reads the VM process's frames as a lightweight Tokio task on `runtime`: its answers to maps,
/// persists, and commit-queue controls, passed on; the VM process going, said in `gone`. Bounded
/// to 4 queued frames so a VM process sending what was never asked holds up its own socket, not
/// the daemon's memory, without spawning a dedicated OS thread per VM.
fn read_on(
    runtime: &tokio::runtime::Handle,
    stream: UnixStream,
    gone: Arc<AtomicBool>,
    bell: Arc<Bell>,
) -> Result<async_mpsc::Receiver<Event>, String> {
    stream
        .set_nonblocking(true)
        .map_err(|err| format!("setting VM memory backend socket non-blocking: {err}"))?;
    let _enter = runtime.enter();
    // SAFETY: `AsyncFd` owns `stream`, so the descriptor stays open until `AsyncFd` drops
    // and deregisters it from the reactor.
    let afd = unsafe { AsyncFd::register_with_interest(stream, Interest::READABLE) }
        .map_err(|err| format!("registering VM memory backend socket with reactor: {err}"))?;
    let (events, passed) = async_mpsc::channel(4);
    runtime.spawn(async move {
        loop {
            let (message, mut fds) = match recv_from_vmm_async(&afd).await {
                Ok(received) => received,
                Err(protocol::FrameError::Gone) => break,
                Err(err) => {
                    log::error!("cladefsd: a VM's memory backend: {err}");
                    break;
                }
            };
            let event = match message {
                FromVmm::Mapped { id } => Event::Answer(id, Ok(())),
                FromVmm::MapRefused { id, error } => Event::Answer(id, Err(error)),
                FromVmm::Persist { id, private: None } if fds.is_empty() => {
                    Event::Persist(PersistAsked { id, private: None })
                }
                FromVmm::Persist { id, private: Some(pages) } if fds.len() == 1 => {
                    Event::Persist(PersistAsked { id, private: Some((pages, fds.remove(0))) })
                }
                FromVmm::Persist { .. } => {
                    log::error!("cladefsd: a VM's persist with {} descriptors", fds.len());
                    break;
                }
                FromVmm::AttachCommitQueue {
                    id,
                    device,
                    size,
                    desc_table,
                    avail_ring,
                    used_ring,
                    next_avail,
                    next_used,
                } if fds.len() == 2 => {
                    let kick_fd = fds.remove(0);
                    let call_fd = fds.remove(0);
                    Event::CommitQueue(CommitQueueControl::Attach {
                        id,
                        device,
                        size,
                        desc_table,
                        avail_ring,
                        used_ring,
                        next_avail,
                        next_used,
                        kick_fd,
                        call_fd,
                    })
                }
                FromVmm::AttachCommitQueue { .. } => {
                    log::error!(
                        "cladefsd: a VM's attach_commit_queue with {} descriptors",
                        fds.len()
                    );
                    break;
                }
                FromVmm::SyncCommitQueue { id, device } if fds.is_empty() => {
                    Event::CommitQueue(CommitQueueControl::Sync { id, device })
                }
                FromVmm::DetachCommitQueue { id, device } if fds.is_empty() => {
                    Event::CommitQueue(CommitQueueControl::Detach { id, device })
                }
                FromVmm::SyncCommitQueue { .. } | FromVmm::DetachCommitQueue { .. } => {
                    log::error!(
                        "cladefsd: a VM's commit queue control with {} descriptors",
                        fds.len()
                    );
                    break;
                }
                FromVmm::Handshake { .. } => {
                    log::error!("cladefsd: a VM's memory backend: a second handshake");
                    break;
                }
            };
            if events.send(event).await.is_err() {
                break;
            }
            bell.ring();
        }
        gone.store(true, Ordering::Release);
        bell.ring();
    });
    Ok(passed)
}

/// What a persist wrote of a VM's private pages into its image: the nodes of guest memory they
/// were in, by region.
struct Kept {
    nodes: BTreeSet<(usize, u64)>,
}

/// Writes the private pages of `peer`, the VM process whose memory `regions` are, into its memory
/// cell's image, `blocks`, an all-zero one as a hole, uncommitted. What it wrote.
#[cfg(target_os = "linux")]
fn keep_private_pages(
    peer: &Peer,
    regions: &[Region],
    blocks: &BlockDevice,
    abort: &AtomicBool,
) -> Result<Kept, String> {
    #[cfg(test)]
    if let Some(first) = regions.first() {
        test_hooks::notify_persist_scan_started(first.described.base_host_virt_addr);
    }
    let ps = page_size();
    let pagemap = peer.pagemap().map_err(|err| format!("its pagemap: {err}"))?;
    let mut kept = Kept { nodes: BTreeSet::new() };
    let mut buf = vec![0u8; PERSIST_CHUNK];
    // Stage every `DIFF_WINDOW` (16 MiB) of guest pages written so `BlockDevice`'s uncommitted
    // dirty-page map stays bounded even when persisting multi-GiB VMs, without publishing a root
    // before the persist finishes.
    let mut staged_bytes = 0u64;
    for (index, region) in regions.iter().enumerate() {
        if abort.load(Ordering::Acquire) {
            return Err("persist scan aborted".into());
        }
        // Pmem windows (attached disks or unattached) are not part of the VM's memory cell.
        if region.is_window() {
            continue;
        }
        let described = &region.described;
        let base = described.base_host_virt_addr;
        let runs = pagemap::private_runs(&pagemap, base, base + described.size as u64)
            .map_err(|err| format!("scanning its pagemap: {err}"))?;
        // A pagemap of a process gone scans as empty.
        peer.check().map_err(|err| format!("scanning its pagemap: {err}"))?;
        for run in runs {
            let mut at = run.start;
            while at < run.end {
                if abort.load(Ordering::Acquire) {
                    return Err("persist scan aborted".into());
                }
                let bytes = &mut buf[..(run.end - at).min(PERSIST_CHUNK as u64) as usize];
                (peer.read(at, bytes))
                    .map_err(|err| format!("reading its memory at {at:#x}: {err}"))?;
                if abort.load(Ordering::Acquire) {
                    return Err("persist scan aborted".into());
                }
                write_pages(blocks, region.image_at + (at - base), bytes, ps)?;
                at += bytes.len() as u64;
                staged_bytes += bytes.len() as u64;
                if staged_bytes >= DIFF_WINDOW {
                    blocks.stage().map_err(|err| format!("staging persisted memory: {err:#}"))?;
                    staged_bytes = 0;
                }
            }
            let node_of = |at: u64| (described.offset + (at - base)) / node_bytes(blocks);
            let nodes = node_of(run.start)..=node_of(run.end - 1);
            kept.nodes.extend(nodes.map(|node| (index, node)));
        }
    }
    Ok(kept)
}

/// Maximum number of diff files accepted in a single `ServeMemory` request.
const MAX_DIFF_FILES: usize = 64;

/// Window size for streaming `apply_diff_files` overlays: bounds both the per-window span map and
/// `BlockDevice`'s uncommitted dirty block heap to ~16 MiB before staging (hotbed review 254
/// finding 1376, board 15220).
pub(super) const DIFF_WINDOW: u64 = 16 << 20;

/// Validated sparse memory diff files opened in `ServeMemory` and applied inside `Vm::connect`
/// only after the VM's handshake guest RAM layout matches `len` (hotbed review 259 finding 1411).
#[derive(Debug)]
pub struct DiffOverlay {
    files: Vec<std::fs::File>,
    len: u64,
}

/// Opens and validates sparse memory diff files `diff_files` (oldest first, each matching the VM's
/// guest RAM length, up to the memory cell's image size) without mutating `embedded` (board 14631,
/// hotbed review 259 finding 1411).
///
/// Opens files with `O_NONBLOCK` before verifying `is_file()` so a FIFO never blocks `ServeMemory`,
/// and probes `SEEK_DATA` upfront so a filesystem rejecting sparse seeks fails with `ENOTSUP`.
pub fn open_diff_files(
    embedded: &Arc<EmbeddedCell>,
    diff_files: &[std::path::PathBuf],
) -> Result<Option<DiffOverlay>, Errno> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if diff_files.is_empty() {
        return Ok(None);
    }
    if diff_files.len() > MAX_DIFF_FILES {
        log::warn!("cladefsd: {} diff_files exceeds limit {MAX_DIFF_FILES}", diff_files.len());
        return Err(Errno::EINVAL);
    }
    let blocks = open_blocks_read_only(embedded).map_err(|err| {
        log::error!("cladefsd: opening memory cell read-only for diff_files: {err}");
        Errno::EIO
    })?;
    let ps = page_size();
    let image_size = blocks.size().map_err(|err| {
        log::error!("cladefsd: sizing memory cell for diff_files: {err:#}");
        Errno::EIO
    })?;
    if image_size == 0 || !image_size.is_multiple_of(ps) {
        log::warn!("cladefsd: diff_files on memory image of {image_size} bytes");
        return Err(Errno::EINVAL);
    }
    // Validate every diff file up front before writing anything to the cell.
    let mut files = Vec::with_capacity(diff_files.len());
    let mut diff_len: Option<u64> = None;
    for path in diff_files {
        // `O_NONBLOCK` prevents blocking indefinitely if `path` is a FIFO (hotbed review 254
        // finding 1377).
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                log::warn!("cladefsd: opening diff file {}: {err}", path.display());
                err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
            })?;
        let meta = file
            .metadata()
            .map_err(|err| err.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
        let len = meta.len();
        if !meta.is_file() || len == 0 || !len.is_multiple_of(ps) || len > image_size {
            log::warn!(
                "cladefsd: diff file {} is {len} bytes (file={}), image is {image_size}",
                path.display(),
                meta.is_file()
            );
            return Err(Errno::EINVAL);
        }
        if let Some(prev) = diff_len
            && prev != len
        {
            log::warn!(
                "cladefsd: diff file {} is {len} bytes, expected {prev} like earlier diffs",
                path.display()
            );
            return Err(Errno::EINVAL);
        }
        diff_len = Some(len);
        // Verify the underlying filesystem has reliable per-page `SEEK_DATA`/`SEEK_HOLE` support
        // (board 15219) and probe both `SEEK_DATA` and `SEEK_HOLE` upfront so unsupported mounts
        // (such as FUSE lacking `FUSE_LSEEK`, vfat, ramfs, or >page-size block filesystems) fail
        // with `ENOTSUP` before we mutate the cell (hotbed review 254 finding 1375).
        verify_sparse_filesystem(&file, ps)?;
        match sparse_seek(&file, 0, libc::SEEK_DATA) {
            Ok(data_start) => match sparse_seek(&file, data_start, libc::SEEK_HOLE) {
                Ok(_) => {}
                Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                    log::warn!(
                        "cladefsd: diff file {} filesystem does not support SEEK_HOLE: {err}",
                        path.display()
                    );
                    return Err(Errno::ENOTSUP);
                }
                Err(err) => {
                    log::warn!("cladefsd: probing SEEK_HOLE on {}: {err}", path.display());
                    return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
                }
            },
            Err(err) if err.raw_os_error() == Some(libc::ENXIO) => {}
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                log::warn!(
                    "cladefsd: diff file {} filesystem does not support SEEK_DATA: {err}",
                    path.display()
                );
                return Err(Errno::ENOTSUP);
            }
            Err(err) => {
                log::warn!("cladefsd: probing SEEK_DATA on {}: {err}", path.display());
                return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
            }
        }
        files.push(file);
    }
    Ok(Some(DiffOverlay { files, len: diff_len.expect("non-empty diff_files") }))
}

#[cfg(target_os = "linux")]
pub(super) const TMPFS_MAGIC: u64 = 0x0102_1994;
#[cfg(target_os = "linux")]
pub(super) const EXT4_SUPER_MAGIC: u64 = 0xef53;
#[cfg(target_os = "linux")]
pub(super) const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
#[cfg(target_os = "linux")]
pub(super) const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
#[cfg(target_os = "linux")]
pub(super) const F2FS_SUPER_MAGIC: u64 = 0xf2f5_2010;
#[cfg(target_os = "linux")]
pub(super) const BCACHEFS_SUPER_MAGIC: u64 = 0xca45_1a4e;
#[cfg(target_os = "linux")]
pub(super) const CLADEFS_MAGIC: u64 = 0x4678_4673;
#[cfg(all(target_os = "linux", test))]
pub(super) const ZFS_SUPER_MAGIC: u64 = 0x2fc1_2fc1;
#[cfg(all(target_os = "linux", test))]
pub(super) const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
#[cfg(all(target_os = "linux", test))]
pub(super) const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

/// Pure decision rule for [`verify_sparse_filesystem`] on Linux (board 15219, review 265 findings
/// 1458 & 1459): accepts only filesystems whose allocation unit is at most `ps` and whose kernel
/// driver implements exact `SEEK_DATA`/`SEEK_HOLE` without converting explicit all-zero writes
/// into holes (rejecting FUSE, OverlayFS, ZFS, vfat, ramfs, hugetlbfs, NFS, etc.).
#[cfg(target_os = "linux")]
pub(super) fn sparse_fs_supported(fs_type: u64, bsize: u64, frsize: u64, ps: u64) -> bool {
    let gran = bsize.max(frsize);
    if gran == 0 || gran > ps {
        return false;
    }
    matches!(
        fs_type,
        TMPFS_MAGIC
            | EXT4_SUPER_MAGIC
            | XFS_SUPER_MAGIC
            | BTRFS_SUPER_MAGIC
            | F2FS_SUPER_MAGIC
            | BCACHEFS_SUPER_MAGIC
            | CLADEFS_MAGIC
    )
}

/// Verifies that `file`'s filesystem provides reliable per-page `SEEK_DATA`/`SEEK_HOLE` hole
/// reporting before treating allocated zero bytes as explicit clears (board 15219).
#[cfg(target_os = "linux")]
fn verify_sparse_filesystem(file: &File, ps: u64) -> Result<(), Errno> {
    // SAFETY: Zeroed `statfs` filled by `fstatfs` on an open descriptor owned by `file`.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns the open descriptor and `stat` is valid for writes.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        log::warn!("cladefsd: fstatfs on diff file failed: {err}");
        return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
    }
    let fs_type = stat.f_type as u64;
    let bsize = if stat.f_bsize > 0 { stat.f_bsize as u64 } else { 0 };
    let frsize = if stat.f_frsize > 0 { stat.f_frsize as u64 } else { 0 };
    if !sparse_fs_supported(fs_type, bsize, frsize, ps) {
        log::warn!(
            "cladefsd: diff file on filesystem {fs_type:#x} (bsize={bsize}, frsize={frsize}, \
             ps={ps}) lacks verified per-page SEEK_DATA/SEEK_HOLE support"
        );
        return Err(Errno::ENOTSUP);
    }
    Ok(())
}

/// Verifies that `file`'s filesystem on macOS is APFS with allocation unit `<= ps`, where
/// `F_PUNCHHOLE` and `SEEK_DATA`/`SEEK_HOLE` track sparse diff holes (board 15219).
#[cfg(target_os = "macos")]
fn verify_sparse_filesystem(file: &File, ps: u64) -> Result<(), Errno> {
    // SAFETY: Zeroed `statfs` filled by `fstatfs` on an open descriptor owned by `file`.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns the open descriptor and `stat` is valid for writes.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut stat) } != 0 {
        let err = std::io::Error::last_os_error();
        log::warn!("cladefsd: fstatfs on diff file failed: {err}");
        return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw));
    }
    let bsize = u64::from(stat.f_bsize);
    // SAFETY: `f_fstypename` is a NUL-terminated fixed-size array populated by `fstatfs`.
    let fstype = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) }.to_string_lossy();
    if bsize == 0 || bsize > ps || fstype != "apfs" {
        log::warn!(
            "cladefsd: diff file on filesystem {fstype:?} (bsize={bsize}, ps={ps}) lacks \
             verified per-page SEEK_DATA/SEEK_HOLE support"
        );
        return Err(Errno::ENOTSUP);
    }
    Ok(())
}

/// Overlays a validated [`DiffOverlay`] onto `[0, overlay.len)` of `blocks` in bounded
/// `DIFF_WINDOW` slices after handshake RAM-length validation, staging intermediate windows
/// without committing the root and publishing the entire overlay through a single atomic
/// `blocks.flush()` (board 15220).
///
/// Any pre-commit error rolls back cleanly via `blocks.abort_staged()` so the base cell's
/// committed root remains untouched. A durability error at the final `commit_root` leaves the
/// outcome uncertain between the untouched base root and the complete overlay (never a partial
/// window-by-window overlay; review 265 finding 1461).
fn apply_diff_overlay(blocks: &BlockDevice, overlay: &DiffOverlay) -> Result<(), Errno> {
    let result = apply_diff_overlay_staged(blocks, overlay);
    if result.is_err() {
        if blocks.check().is_err() {
            log::error!(
                "cladefsd: diff_files final root commit failed with uncertain outcome; \
                 cell holds either the untouched base root or the complete overlay"
            );
        } else if let Err(err) = blocks.abort_staged() {
            log::error!("cladefsd: aborting staged diff_files overlay: {err:#}");
        }
    }
    result
}

/// Checks that `file` still has its validated length `expected_len` so a concurrent or post-open
/// page-aligned truncation is never misread as trailing sparse holes (review 265 finding 1466).
fn check_diff_len(file: &std::fs::File, expected_len: u64) -> Result<(), Errno> {
    let len = file
        .metadata()
        .map_err(|err| err.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?
        .len();
    if len != expected_len {
        log::error!("cladefsd: diff file length changed from {expected_len} to {len}");
        return Err(Errno::EIO);
    }
    Ok(())
}

fn apply_diff_overlay_staged(blocks: &BlockDevice, overlay: &DiffOverlay) -> Result<(), Errno> {
    use std::os::unix::fs::FileExt as _;
    let ps = page_size();
    let diff_len = overlay.len;
    // Stream in `DIFF_WINDOW` slices so both `spans` and `BlockDevice`'s uncommitted dirty map
    // stay bounded regardless of guest RAM size (hotbed review 254 finding 1376), while staging
    // intermediate windows without committing a root until all windows succeed (board 15220).
    let mut buf = vec![0u8; PERSIST_CHUNK];
    let mut win_start = 0u64;
    while win_start < diff_len {
        let win_end = win_start.saturating_add(DIFF_WINDOW).min(diff_len);
        let mut spans: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
        for (idx, file) in overlay.files.iter().enumerate() {
            for range in sparse_data_ranges_in(file, win_start, win_end, diff_len)? {
                let start = ((range.start / ps) * ps).max(win_start);
                let end = range.end.next_multiple_of(ps).min(win_end);
                if start >= end {
                    continue;
                }
                cut_span(&mut spans, start, end);
                spans.insert(start, (end - start, idx));
            }
        }
        if !spans.is_empty() {
            for (start, (len, idx)) in spans {
                let file = &overlay.files[idx];
                let mut at = start;
                let end = start + len;
                while at < end {
                    let chunk = &mut buf[..(end - at).min(PERSIST_CHUNK as u64) as usize];
                    file.read_exact_at(chunk, at).map_err(|err| {
                        log::error!("cladefsd: reading diff file at {at:#x}: {err}");
                        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
                    })?;
                    write_pages(blocks, at, chunk, ps).map_err(|err| {
                        log::error!("cladefsd: writing diff pages at {at:#x}: {err}");
                        Errno::EIO
                    })?;
                    at += chunk.len() as u64;
                }
            }
            if win_end < diff_len {
                blocks.stage().map_err(|err| {
                    log::error!("cladefsd: staging diff_files window at {win_start:#x}: {err:#}");
                    Errno::EIO
                })?;
            }
        }
        win_start = win_end;
    }
    // Revalidate every diff file's length right before committing so page-aligned truncation is
    // refused rather than published with stale base bytes in the missing tail (review 265 #1466).
    for file in &overlay.files {
        check_diff_len(file, diff_len)?;
    }
    blocks.flush().map_err(|err| {
        log::error!("cladefsd: committing diff_files overlay: {err:#}");
        Errno::EIO
    })?;
    Ok(())
}

fn sparse_seek(file: &std::fs::File, at: u64, whence: libc::c_int) -> std::io::Result<u64> {
    let offset =
        libc::off_t::try_from(at).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: Plain `lseek` on an open file descriptor owned by `file`.
    match unsafe { libc::lseek(file.as_raw_fd(), offset, whence) } {
        -1 => Err(std::io::Error::last_os_error()),
        found => Ok(found as u64),
    }
}

/// Allocated data ranges of `file` intersecting `[start, end)`, using `SEEK_DATA`/`SEEK_HOLE`
/// without falling back to `start..end` on `EINVAL`/`EOPNOTSUPP`, and checking `expected_len`
/// whenever `SEEK_DATA` returns `ENXIO` so page-aligned truncation is rejected.
fn sparse_data_ranges_in(
    file: &std::fs::File,
    start: u64,
    end: u64,
    expected_len: u64,
) -> Result<Vec<Range<u64>>, Errno> {
    let mut ranges = Vec::new();
    let mut at = start;
    while at < end {
        let data_start = match sparse_seek(file, at, libc::SEEK_DATA) {
            Ok(pos) if pos >= end => break,
            Ok(pos) => pos,
            Err(err) if err.raw_os_error() == Some(libc::ENXIO) => {
                check_diff_len(file, expected_len)?;
                break;
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                return Err(Errno::ENOTSUP);
            }
            Err(err) => return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)),
        };
        let data_end = match sparse_seek(file, data_start, libc::SEEK_HOLE) {
            Ok(pos) => pos.min(end),
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                return Err(Errno::ENOTSUP);
            }
            Err(err) => return Err(err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)),
        };
        if data_end <= data_start {
            break;
        }
        ranges.push(data_start..data_end);
        at = data_end;
    }
    Ok(ranges)
}

/// Coalesces sorted `(node, start, end, page_count)` items into contiguous `Entry::Lazy` entries
/// and matching offset ranges.
#[cfg(target_os = "linux")]
fn lazy_entries_for(nodes: &[(u64, u64, u64, u64)]) -> (Vec<Entry>, Vec<Range<u64>>) {
    let mut entries: Vec<Entry> = Vec::new();
    let mut ranges: Vec<Range<u64>> = Vec::new();
    for &(_, start, end, _) in nodes {
        match entries.last_mut() {
            Some(Entry::Lazy { offset, len }) if *offset + *len == start => {
                *len += end - start;
                ranges.last_mut().expect("ranges mirrors entries").end = end;
            }
            _ => {
                entries.push(Entry::Lazy { offset: start, len: end - start });
                ranges.push(start..end);
            }
        }
    }
    (entries, ranges)
}

/// Lists `len` bytes of `blocks` starting at `image_at`: contiguous `Entry::Zeros` for all-hole
/// top-level spans (so fresh boots, untouched restored RAM, and fresh disks take zero UFFD faults
/// and avoid per-node VMA fragmentation; board 15224), and `Entry::Lazy` for populated spans.
///
/// Every populated span is rounded outward to whole `node_bytes(blocks)` boundaries (clamped to
/// `image_at..image_at + len`), which are also whole host pages. That guarantees every
/// `Vm::map_node` unit is either 100% `Entry::Lazy` or 100% `Entry::Zeros`, so a later fault
/// inside a populated node can never `MAP_FIXED`-overwrite a guest write that landed in an
/// `Entry::Zeros` part of the same node.
fn initial_entries_for(
    blocks: &BlockDevice,
    image_at: u64,
    len: u64,
    max_entries: usize,
) -> Result<Vec<Entry>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let region_end = image_at + len;
    let nb = node_bytes(blocks);
    let ranges = blocks
        .populated_ranges(image_at, len)
        .map_err(|err| format!("its image's populated ranges: {err:#}"))?;
    let mut lazy_spans: Vec<Range<u64>> = Vec::new();
    for (range, has_data) in ranges {
        if !has_data || range.is_empty() {
            continue;
        }
        let first_node = range.start / nb;
        let last_node = (range.end - 1) / nb;
        let start = first_node.saturating_mul(nb).max(image_at) - image_at;
        let end = last_node.saturating_add(1).saturating_mul(nb).min(region_end) - image_at;
        if start >= end {
            continue;
        }
        if let Some(last) = lazy_spans.last_mut()
            && start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            lazy_spans.push(start..end);
        }
    }
    let mut entries = Vec::with_capacity(lazy_spans.len() * 2 + 1);
    let mut cursor = 0u64;
    for span in lazy_spans {
        if cursor < span.start {
            entries.push(Entry::Zeros { offset: cursor, len: span.start - cursor });
        }
        entries.push(Entry::Lazy { offset: span.start, len: span.end - span.start });
        cursor = span.end;
    }
    if cursor < len {
        entries.push(Entry::Zeros { offset: cursor, len: len - cursor });
    }
    if entries.len() > 1 && entries.len() > max_entries {
        return Ok(vec![Entry::Lazy { offset: 0, len }]);
    }
    Ok(entries)
}

/// Inserts `add` into sorted, disjoint `ranges`, merging overlapping or adjacent ranges.
fn add_range(ranges: &mut Vec<Range<u64>>, add: Range<u64>) {
    if add.is_empty() {
        return;
    }
    ranges.push(add);
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *ranges = merged;
}

/// Removes `sub` from sorted, disjoint `ranges`, splitting any range that straddles it.
fn sub_range(ranges: &mut Vec<Range<u64>>, sub: Range<u64>) {
    if sub.is_empty() || ranges.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(ranges.len() + 1);
    for r in ranges.drain(..) {
        if r.end <= sub.start || r.start >= sub.end {
            out.push(r);
        } else {
            if r.start < sub.start {
                out.push(r.start..sub.start);
            }
            if r.end > sub.end {
                out.push(sub.end..r.end);
            }
        }
    }
    *ranges = out;
}

/// Zeroes any subranges of `buf` (representing `[start, start + buf.len())`) covered by sorted,
/// disjoint uncommitted `discards` (board 15661).
#[cfg(target_os = "linux")]
fn zero_discarded_bytes(start: u64, buf: &mut [u8], discards: &[Range<u64>]) {
    if discards.is_empty() || buf.is_empty() {
        return;
    }
    let end = start.saturating_add(buf.len() as u64);
    let first = discards.partition_point(|d| d.end <= start);
    for d in &discards[first..] {
        if d.start >= end {
            break;
        }
        let z_start = (d.start.max(start) - start) as usize;
        let z_end = (d.end.min(end) - start) as usize;
        buf[z_start..z_end].fill(0);
    }
}

/// Overlays sorted, disjoint uncommitted discard ranges `discards` onto `(run, contents)`,
/// replacing discarded subranges of an extent with `Some(Contents::Zeros)` so lazy disk faults
/// see uncommitted `discard_disk` calls without flushing `disk.blocks` (review 265 finding 1462).
fn overlay_discards(
    run: Range<u64>,
    contents: Option<Contents>,
    discards: &[Range<u64>],
) -> Vec<(Range<u64>, Option<Contents>)> {
    let Some(Contents::Extent { extent, offset }) = contents else {
        return vec![(run, contents)];
    };
    if discards.is_empty() {
        return vec![(run, contents)];
    }
    let mut out = Vec::new();
    let mut at = run.start;
    let first = discards.partition_point(|d| d.end <= run.start);
    for d in &discards[first..] {
        if d.start >= run.end {
            break;
        }
        if d.start > at {
            out.push((
                at..d.start,
                Some(Contents::Extent { extent, offset: offset + (at - run.start) }),
            ));
        }
        let hole_start = d.start.max(at);
        let hole_end = d.end.min(run.end);
        if hole_end > hole_start {
            out.push((hole_start..hole_end, Some(Contents::Zeros)));
        }
        at = hole_end;
        if at >= run.end {
            break;
        }
    }
    if at < run.end {
        out.push((
            at..run.end,
            Some(Contents::Extent { extent, offset: offset + (at - run.start) }),
        ));
    }
    out
}

/// Removes `start..end` from `spans`, splitting any overlapping span around it.
fn cut_span(spans: &mut BTreeMap<u64, (u64, usize)>, start: u64, end: u64) {
    let first = spans.range(..=start).next_back().map_or(start, |(&at, _)| at);
    let overlapping: Vec<(u64, u64, usize)> = spans
        .range(first..end)
        .filter(|&(&at, &(len, _))| at + len > start)
        .map(|(&at, &(len, idx))| (at, len, idx))
        .collect();
    for (at, len, idx) in overlapping {
        spans.remove(&at);
        if at < start {
            spans.insert(at, (start - at, idx));
        }
        if at + len > end {
            spans.insert(end, (at + len - end, idx));
        }
    }
}

/// Maximum committed radix-tree nodes cached per VM `F_DISK` [`BlockDevice`].
/// Once a disk leaf node is mapped into the VM's pmem DAX window, reads bypass `BlockDevice`
/// entirely; keeping the default 4096-node (~22 MiB) cache duplicates ~3–4 MiB of identical base
/// rootfs leaf nodes per VM in `cladefsd`. 256 nodes (~1.3 MiB) keeps all upper internal levels
/// pinned for multi-GiB disks plus ~150 MiB of hot dirty leaf working set.
const DISK_CELL_MAX_CACHED_NODES: usize = 256;

/// Maximum committed radix-tree nodes cached per VM memory-cell [`BlockDevice`].
/// A forked zygote memory cell faults each image node once into its VMM region (`self.regions`),
/// so keeping the default 4096-node (~22 MiB) tree cache duplicates ~5–9 MiB of identical base
/// snapshot leaf nodes per VM in `cladefsd`. 64 nodes (~256 KiB) keeps all upper internal levels
/// hot for multi-GiB memory images while evicting already-mapped leaf nodes.
const MEMORY_CELL_MAX_CACHED_NODES: usize = 64;

/// Opens a fresh [`BlockDevice`] view over `embedded`'s cell, discarding any uncommitted writes
/// from an earlier handle.
pub(super) fn open_blocks(embedded: &Arc<EmbeddedCell>) -> Result<Arc<BlockDevice>, String> {
    let device =
        embedded.device().map_err(|err| format!("its memory cell as a device: {err:#}"))?;
    let blocks = BlockDevice::open(
        storage_device::DeviceHolder::new(device),
        block_device::Options::default(),
    )
    .map_err(|err| format!("its memory cell's image: {err:#}"))?;
    blocks.set_max_cached_nodes(MEMORY_CELL_MAX_CACHED_NODES);
    Ok(blocks)
}

/// Opens a read-only [`BlockDevice`] view of `embedded`'s last committed root without running
/// orphan recovery or flushing the cell, safe alongside active `BlockDevice::stage()` batches
/// (review 300 finding 1752, board 15626 #15627).
fn open_blocks_read_only(embedded: &Arc<EmbeddedCell>) -> Result<Arc<BlockDevice>, String> {
    let device =
        embedded.device().map_err(|err| format!("its memory cell as a device: {err:#}"))?;
    let blocks = BlockDevice::open_read_only(
        storage_device::DeviceHolder::new(device),
        block_device::Options::default(),
    )
    .map_err(|err| format!("its memory cell's committed image: {err:#}"))?;
    blocks.set_max_cached_nodes(MEMORY_CELL_MAX_CACHED_NODES);
    Ok(blocks)
}

/// Writes the private pages a VM process with no userfaultfd sent with its persist, `pages` runs
/// in `file` ([`protocol::PrivatePages`]), into its memory cell's image, `blocks`, as
/// [`keep_private_pages`] writes what it reads: each run within one region of guest memory, of
/// `regions`. Streams the run table in O(1) memory, validating every run before mutating `blocks`
/// (review 242 findings 1260, 1261). What it wrote.
fn keep_sent_pages(
    regions: &[Region],
    blocks: &BlockDevice,
    pages: PrivatePages,
    file: &File,
) -> Result<Kept, String> {
    let ps = page_size();
    let end =
        regions.iter().map(|r| r.described.offset + r.described.size as u64).max().unwrap_or(0);
    let region_of = |run: &Range<u64>| {
        (regions.iter().enumerate())
            .find(|(_, r)| {
                let start = r.described.offset;
                start <= run.start && run.end <= start + r.described.size as u64
            })
            .filter(|(_, r)| !r.is_window())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("private pages {run:#x?}, in no region of guest memory"),
                )
            })
    };
    // Pass 1: validate the entire run table in O(1) memory before touching `blocks`.
    protocol::for_each_private_run(file, pages, ps, end, |run, _| {
        region_of(&run)?;
        Ok(())
    })
    .map_err(|err| format!("its private pages: {err}"))?;

    // Pass 2: stream runs and write pages into `blocks`, staging every `DIFF_WINDOW` so
    // `BlockDevice`'s uncommitted dirty-page map stays bounded on large VMs.
    let mut kept = Kept { nodes: BTreeSet::new() };
    let mut buf = vec![0u8; PERSIST_CHUNK];
    let mut staged_bytes = 0u64;
    protocol::for_each_private_run(file, pages, ps, end, |run, mut from| {
        let (index, region) = region_of(&run)?;
        let mut at = run.start;
        while at < run.end {
            let bytes = &mut buf[..(run.end - at).min(PERSIST_CHUNK as u64) as usize];
            file.read_exact_at(bytes, from)?;
            write_pages(blocks, region.image_at + (at - region.described.offset), bytes, ps)
                .map_err(std::io::Error::other)?;
            at += bytes.len() as u64;
            from += bytes.len() as u64;
            staged_bytes += bytes.len() as u64;
            if staged_bytes >= DIFF_WINDOW {
                blocks.stage().map_err(std::io::Error::other)?;
                staged_bytes = 0;
            }
        }
        let node_of = |at: u64| at / node_bytes(blocks);
        let nodes = node_of(run.start)..=node_of(run.end - 1);
        kept.nodes.extend(nodes.map(|node| (index, node)));
        Ok(())
    })
    .map_err(|err| format!("its private pages: {err}"))?;
    Ok(kept)
}

/// The bytes of guest memory listed as one node: a block device tree node, rounded up to whole
/// host pages (as on 16 KiB hosts, where `BlockDevice::node_bytes` is 170 4 KiB blocks, not a
/// multiple of the host page size; board 15017).
fn node_bytes(blocks: &BlockDevice) -> u64 {
    blocks.node_bytes().next_multiple_of(page_size())
}

/// Work submitted to the copy stage of [`CommitWorker`] (board 14870, board 15487).
#[cfg(target_os = "linux")]
enum CopyTask {
    /// Snapshot dirty runs from guest RAM via `process_vm_readv` into `buf` for asynchronous
    /// coalesced `Ordered` flushing.
    Snapshot { base: u64, runs: Vec<Range<u64>>, buf: Vec<u8> },
    /// Stream dirty runs from guest RAM directly into `blocks` and flush synchronously (used for
    /// snapshot/quiesce commits, `COMMIT_UPLOADED`, pending discards, `private_budget_pages == 0`,
    /// or single commits larger than [`MAX_ASYNC_DISK_COMMIT_BYTES`]).
    SyncCommit {
        blocks: CellBlocks,
        base: u64,
        runs: Vec<Range<u64>>,
        discards: Vec<Range<u64>>,
        wp_ns: u64,
    },
}

/// Partitioned clean vs modified victim nodes returned by [`verify_reclaim_candidates`]
/// (board 15781, board 16619).
#[cfg(target_os = "linux")]
struct ReclaimVerified {
    clean: Vec<(u64, u64, u64, u64)>,
    modified: Vec<(u64, Range<u64>)>,
}

#[cfg(target_os = "linux")]
enum CopyOutcome {
    Snapshot(Result<(Vec<(u64, usize)>, Vec<u8>, u64), String>),
    Sync(Result<DiskStats, String>),
}

/// One guest `Ordered` commit (or one bounded chunk of a large `Ordered` commit) whose dirty pages
/// have already been copied out of guest RAM and are waiting to be coalesced and flushed into
/// `blocks` (board 15487, board 16673).
#[cfg(target_os = "linux")]
struct QueuedCommit<B = CellBlocks> {
    disk_id: u64,
    blocks: B,
    /// Uncommitted discard ranges captured at this commit boundary, applied before `slices` so
    /// post-discard writes survive while earlier pre-discard data is punched out (board 16673).
    discards: Vec<Range<u64>>,
    slices: Vec<(u64, usize)>,
    bytes: Vec<u8>,
    /// True when this entry ends a commit (normal single-chunk commit or the final chunk of a
    /// multi-chunk commit > `MAX_ASYNC_DISK_COMMIT_BYTES`). When false (and `!abort_staged`),
    /// `FlushDriver` stages the writes via `BlockDevice::stage()` to bound dirty RAM and recycles
    /// `bytes` immediately without calling `BlockDevice::flush()`, preserving single-flush
    /// atomicity for the whole commit (board 16673, review 857 #5007).
    flush: bool,
    /// Internal rollback sentinel enqueued by [`CommitWorker::abort_partial_commit`] when a
    /// multi-chunk commit fails mid-copy after an earlier chunk already started staging: calls
    /// `BlockDevice::abort_staged()` and clears `unflushed_group` without disturbing any earlier
    /// acknowledged commits (review 857 #5005).
    abort_staged: bool,
}

/// Staged writes and discards already written into `BlockDevice` by earlier `flush: false` chunks
/// of a large `Ordered` commit that is awaiting its final `flush: true` chunk (board 16673).
/// Retains `blocks` so worker shutdown (`s.closed`) can always run `BlockDevice::abort_staged()`
/// even if the producer exited before enqueueing another chunk (review 858 #5014).
#[cfg(target_os = "linux")]
struct UnflushedGroup<B = CellBlocks> {
    blocks: B,
    ranges: Vec<Range<u64>>,
    discards: Vec<Range<u64>>,
}

/// Completed async flush stats and sticky error for one disk, awaiting harvest by `Vm`.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct DiskOutcome {
    stats: DiskStats,
    error: Option<String>,
}

/// Per-disk adaptive group-commit linger tracker for `Fsync::FastWal` (`urgent`) commits:
/// - 0 ms linger when serial/idle (`!recent_concurrency`).
/// - Short EWMA-RTT linger (`(ewma_flush_us / 8).clamp(250 µs, 1 ms)`) when concurrent commits
///   have recently overlapped on this disk, coalescing trailing commits inside
///   [`flush_queued_batch`] (deduplicating hot overwritten pages before `BlockDevice::flush`) and
///   returning to 0 ms as soon as concurrency subsides.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
struct FastWalDiskBatcher {
    ewma_flush_us: u64,
    recent_concurrency: bool,
}

#[cfg(target_os = "linux")]
impl Default for FastWalDiskBatcher {
    fn default() -> Self {
        Self { ewma_flush_us: 2_000, recent_concurrency: false }
    }
}

#[cfg(target_os = "linux")]
impl FastWalDiskBatcher {
    fn linger(&self, cap: Duration) -> Option<Duration> {
        if !self.recent_concurrency {
            return None;
        }
        let target_us = (self.ewma_flush_us / 8).clamp(
            FAST_WAL_ADAPTIVE_MIN_LINGER.as_micros() as u64,
            FAST_WAL_ADAPTIVE_MAX_LINGER.as_micros() as u64,
        );
        let dur = Duration::from_micros(target_us).min(cap);
        if dur.is_zero() { None } else { Some(dur) }
    }

    fn note_concurrent(&mut self) {
        self.recent_concurrency = true;
    }

    fn observe(&mut self, batch_commits: usize, has_more_for_disk: bool, elapsed: Duration) {
        let sample_us = (elapsed.as_micros() as u64).max(100);
        self.ewma_flush_us = (self.ewma_flush_us.saturating_mul(3).saturating_add(sample_us)) / 4;
        self.recent_concurrency = batch_commits > 1 || has_more_for_disk;
    }
}

/// Shared state between `Vm` and the pooled async flush worker of [`CommitWorker`].
#[cfg(target_os = "linux")]
struct FlushState<B = CellBlocks> {
    /// Queued `(commit, enqueued_at, seq, urgent)` entries.
    queue: std::collections::VecDeque<(QueuedCommit<B>, Instant, u64, bool)>,
    queued_bytes: usize,
    urgent_flush: usize,
    urgent_queued: usize,
    fast_wal_batchers: HashMap<u64, FastWalDiskBatcher>,
    next_seq: u64,
    enqueued_seq: HashMap<u64, u64>,
    flushed_seq: HashMap<u64, u64>,
    #[cfg(test)]
    waiting_linger: bool,
    in_flight: Option<u64>,
    /// True when the currently `in_flight` batch ends with `flush == true` (so
    /// [`CommitWorker::abort_partial_commit`] distinguishes an in-flight complete commit from an
    /// in-flight partial chunk; review 857 #5005).
    in_flight_flushes: bool,
    in_flight_bytes: usize,
    /// Byte ranges written or discarded by the currently in-flight `FlushDriver` batch for
    /// `in_flight` disk, allowing range-scoped reclaim conflict checks without draining the entire
    /// flush queue (review 851 #4990, board 16673).
    in_flight_ranges: Vec<Range<u64>>,
    /// Per-commit `(discards, slice_ranges)` for the currently in-flight batch (populated only
    /// when `unflushed_group` or the batch carries discards) so concurrent cold reads overlay
    /// unflushed committed discards accurately (board 16673).
    in_flight_discard_ops: Vec<(Vec<Range<u64>>, Vec<Range<u64>>)>,
    /// Per-disk ranges and discards already written into `BlockDevice` by earlier `flush: false`
    /// chunks of an in-progress multi-chunk commit awaiting its final `flush: true` chunk
    /// (board 16673).
    unflushed_group: HashMap<u64, UnflushedGroup<B>>,
    /// Precomputed sorted, disjoint net pending discard ranges per disk across `unflushed_group`,
    /// `in_flight`, and `queue`, letting [`CommitWorker::pending_discards`] serve cold lookups in
    /// O(1) via `Arc::clone` without scanning or sorting under the flush mutex (review 857 #5009).
    cached_pending_discards: HashMap<u64, Arc<[Range<u64>]>>,
    outcomes: HashMap<u64, DiskOutcome>,
    /// Disks whose storage writeback failed on `FlushDriver` (remaining queued entries dropped).
    failed_disks: BTreeSet<u64>,
    /// Disks that refuse all new enqueues (includes `failed_disks` plus disks whose guest-memory
    /// copy failed mid-commit while earlier complete commits in `queue` must still flush cleanly;
    /// review 857 #5005).
    reject_new_enqueues: BTreeSet<u64>,
    buf_pool: Vec<Vec<u8>>,
    buf_pool_cap: usize,
    worker_active: bool,
    scheduled_ready: bool,
    delayed_deadline: Option<Instant>,
    idle_shrink_at: Option<Instant>,
    closed: bool,
    panicked: bool,
}

#[cfg(target_os = "linux")]
impl<B> Default for FlushState<B> {
    fn default() -> Self {
        Self {
            queue: std::collections::VecDeque::new(),
            queued_bytes: 0,
            urgent_flush: 0,
            urgent_queued: 0,
            fast_wal_batchers: HashMap::new(),
            next_seq: 1,
            enqueued_seq: HashMap::new(),
            flushed_seq: HashMap::new(),
            #[cfg(test)]
            waiting_linger: false,
            in_flight: None,
            in_flight_flushes: false,
            in_flight_bytes: 0,
            in_flight_ranges: Vec::new(),
            in_flight_discard_ops: Vec::new(),
            unflushed_group: HashMap::new(),
            cached_pending_discards: HashMap::new(),
            outcomes: HashMap::new(),
            failed_disks: BTreeSet::new(),
            reject_new_enqueues: BTreeSet::new(),
            buf_pool: Vec::new(),
            buf_pool_cap: 0,
            worker_active: false,
            scheduled_ready: false,
            delayed_deadline: None,
            idle_shrink_at: None,
            closed: false,
            panicked: false,
        }
    }
}

#[cfg(target_os = "linux")]
struct FlushShared<B = CellBlocks> {
    state: Mutex<FlushState<B>>,
    condvar: Condvar,
    bell: Arc<Bell>,
    /// Schedules this VM's flush driver on [`DiskFlushPool`] when urgency or queue state changes.
    wake_pool: OnceLock<Arc<dyn Fn() + Send + Sync>>,
    /// Dedicated per-VQ-worker wakeup pipes (stored as `Weak` and pruned on ring) so `Vm` drain
    /// waiters consuming `bell` or another disk's VQ worker can never steal a wakeup from a
    /// `CommitVqWorker` waiting for a durable Fast WAL flush.
    vq_bells: Mutex<Vec<std::sync::Weak<Bell>>>,
}

/// RAII guard registering an active drain/fence/backpressure waiter so the pooled flush worker
/// bypasses its coalescing linger window immediately (board 15519, review 327).
#[cfg(target_os = "linux")]
struct UrgentFlushGuard<'a, B = CellBlocks> {
    shared: &'a FlushShared<B>,
}

#[cfg(target_os = "linux")]
impl<B> Drop for UrgentFlushGuard<'_, B> {
    fn drop(&mut self) {
        let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.urgent_flush = s.urgent_flush.saturating_sub(1);
    }
}

#[cfg(target_os = "linux")]
enum TryEnqueue<B = CellBlocks> {
    Enqueued(u64),
    DiskFailed,
    QueueFull(QueuedCommit<B>),
}

#[cfg(target_os = "linux")]
impl<B> FlushShared<B> {
    fn notify_pool(&self) {
        if let Some(wake) = self.wake_pool.get() {
            wake();
        }
    }

    fn subscribe_vq_bell(&self) -> Result<Arc<Bell>, String> {
        let bell = Arc::new(Bell::new().map_err(|err| format!("a flush vq bell pipe: {err}"))?);
        let mut bells = self.vq_bells.lock().unwrap_or_else(PoisonError::into_inner);
        bells.retain(|w| w.strong_count() > 0);
        bells.push(Arc::downgrade(&bell));
        Ok(bell)
    }

    fn ring_all(&self) {
        self.bell.ring();
        let mut bells = self.vq_bells.lock().unwrap_or_else(PoisonError::into_inner);
        bells.retain(|w| match w.upgrade() {
            Some(b) => {
                b.ring();
                true
            }
            None => false,
        });
    }

    fn enter_urgent(&self) -> UrgentFlushGuard<'_, B> {
        {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.urgent_flush += 1;
            self.condvar.notify_all();
        }
        self.notify_pool();
        UrgentFlushGuard { shared: self }
    }

    fn take_buf(&self, min_cap: usize) -> Vec<u8> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut buf) = s.buf_pool.pop() {
            s.buf_pool_cap = s.buf_pool_cap.saturating_sub(buf.capacity());
            buf.clear();
            if buf.capacity() < min_cap {
                buf.reserve(min_cap - buf.len());
            }
            buf
        } else {
            Vec::with_capacity(min_cap)
        }
    }

    fn recycle_buf(&self, buf: Vec<u8>) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pool_cap = s.buf_pool_cap;
        recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, buf);
        s.buf_pool_cap = pool_cap;
    }

    /// Returns `Ok(true)` iff the flush worker is live (`!panicked && !closed`) and `disk_id` has
    /// no prior writeback or copy failure, so empty flushes cannot silently acknowledge an earlier
    /// failure.
    fn check_disk_ok(&self, disk_id: u64) -> Result<bool, String> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err("disk commit worker closed or panicked".into());
        }
        Ok(!s.failed_disks.contains(&disk_id) && !s.reject_new_enqueues.contains(&disk_id))
    }

    /// Returns `Ok(Ok(Some(seq)))` if `disk_id` has an un-flushed commit up to `seq`,
    /// `Ok(Ok(None))` if all commits for `disk_id` are already flushed, `Ok(Err(()))` if
    /// `disk_id` failed, or `Err` if the flush worker closed/panicked.
    fn pending_seq(&self, disk_id: u64) -> Result<Result<Option<u64>, ()>, String> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err("disk commit worker closed or panicked".into());
        }
        if s.failed_disks.contains(&disk_id) || s.reject_new_enqueues.contains(&disk_id) {
            return Ok(Err(()));
        }
        let enq = s.enqueued_seq.get(&disk_id).copied().unwrap_or(0);
        let flushed = s.flushed_seq.get(&disk_id).copied().unwrap_or(0);
        if enq > flushed { Ok(Ok(Some(enq))) } else { Ok(Ok(None)) }
    }

    /// Returns the highest flushed sequence for `disk_id`, or `Ok(Err(()))` if `disk_id` failed,
    /// or `Err` if the flush worker panicked or closed.
    fn poll_flushed_seq(&self, disk_id: u64) -> Result<Result<u64, ()>, String> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err("disk commit worker closed or panicked".into());
        }
        if s.failed_disks.contains(&disk_id) || s.reject_new_enqueues.contains(&disk_id) {
            return Ok(Err(()));
        }
        Ok(Ok(s.flushed_seq.get(&disk_id).copied().unwrap_or(0)))
    }

    /// Non-blocking bounded enqueue used by `CommitVqWorker` fast path: enqueues immediately if
    /// within backpressure limits, returns `QueueFull(commit)` if the caller should fall back to
    /// `Vm` backpressure waiting, or `DiskFailed` if `commit.disk_id` already failed.
    ///
    /// When `urgent` is true (`Fsync::FastWal`), marks the queued entry urgent so `flush_thread`
    /// bypasses `DISK_FLUSH_COALESCE_WINDOW` immediately while still coalescing any commits that
    /// arrive while a flush is already in flight.
    fn try_enqueue_bounded(
        &self,
        commit: QueuedCommit<B>,
        urgent: bool,
    ) -> Result<TryEnqueue<B>, String> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            let mut pool_cap = s.buf_pool_cap;
            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, commit.bytes);
            s.buf_pool_cap = pool_cap;
            return Err("disk commit worker closed or panicked".into());
        }
        if s.failed_disks.contains(&commit.disk_id)
            || s.reject_new_enqueues.contains(&commit.disk_id)
        {
            let mut pool_cap = s.buf_pool_cap;
            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, commit.bytes);
            s.buf_pool_cap = pool_cap;
            return Ok(TryEnqueue::DiskFailed);
        }
        let len = commit.bytes.len();
        let within_cap = (s.queued_bytes.saturating_add(s.in_flight_bytes).saturating_add(len)
            <= MAX_QUEUED_DISK_COMMIT_BYTES
            && s.queue.len() < MAX_QUEUED_DISK_COMMITS)
            || (s.queue.is_empty() && s.in_flight.is_none());
        if !within_cap {
            return Ok(TryEnqueue::QueueFull(commit));
        }
        let seq = s.next_seq;
        s.next_seq = s.next_seq.saturating_add(1);
        s.enqueued_seq.insert(commit.disk_id, seq);
        s.queued_bytes = s.queued_bytes.saturating_add(len);
        if urgent {
            if s.in_flight == Some(commit.disk_id)
                || s.queue.iter().any(|(c, _, _, _)| c.disk_id == commit.disk_id)
            {
                s.fast_wal_batchers.entry(commit.disk_id).or_default().note_concurrent();
            }
            s.urgent_queued += 1;
        }
        let is_partial = !commit.flush;
        s.update_cached_discards_on_enqueue(commit.disk_id, &commit.discards, &commit.slices);
        s.queue.push_back((commit, Instant::now(), seq, urgent));
        let should_schedule = urgent
            || is_partial
            || s.urgent_flush > 0
            || s.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
            || s.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
            || s.queue.len() == 1;
        drop(s);
        if should_schedule {
            self.notify_pool();
        }
        Ok(TryEnqueue::Enqueued(seq))
    }
}

/// Core waiter loop shared by `Vm::wait_for_flush_condition` and unit tests (board 15519,
/// board 15530): registers urgency via [`FlushShared::enter_urgent`] if `pred` is not already
/// satisfied, then waits via `wait_bell` until `pred` holds or the flush worker panics.
#[cfg(target_os = "linux")]
fn wait_for_flush_with<B, P, W>(
    shared: &FlushShared<B>,
    mut pred: P,
    mut wait_bell: W,
) -> Result<(), String>
where
    P: FnMut(&FlushState<B>) -> bool,
    W: FnMut(&Bell) -> Result<(), String>,
{
    shared.bell.answer();
    let mut _urgent: Option<UrgentFlushGuard<'_, B>> = None;
    loop {
        {
            let state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.panicked {
                return Err("disk commit worker panicked".into());
            }
            if pred(&state) {
                return Ok(());
            }
        }
        if _urgent.is_none() {
            _urgent = Some(shared.enter_urgent());
        }
        wait_bell(&shared.bell)?;
    }
}

#[cfg(target_os = "linux")]
impl<B> FlushState<B> {
    /// Returns how long `flush_thread` should wait in `wait_timeout` at `now` before flushing the
    /// front disk's batch, or `None` when a flush should proceed immediately.
    fn linger_remaining(&self, now: Instant, coalesce_window: Duration) -> Option<Duration> {
        if self.closed
            || self.urgent_flush > 0
            || self.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
            || self.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
        {
            return None;
        }
        let (front, since, _, front_urgent) = self.queue.front()?;
        if !front.flush {
            // Stream non-final chunks of a multi-chunk commit immediately into `BlockDevice` to
            // recycle their copy buffers without stalling on the 5 ms coalesce window.
            return None;
        }
        let window = if self.urgent_queued > 0 {
            if !*front_urgent {
                // Never delay an urgent Fast WAL commit behind a non-urgent disk's coalesce window.
                return None;
            }
            self.fast_wal_batchers.get(&front.disk_id).and_then(|b| b.linger(coalesce_window))?
        } else {
            coalesce_window
        };
        let deadline = *since + window;
        deadline.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Pops queued commits belonging to the front entry's disk into `batch`, preserving each
    /// surviving entry's original enqueue timestamp (board 15519, board 15530, review 345).
    ///
    /// Never mixes an `abort_staged` sentinel with normal commits, and when at least one normal
    /// commit ahead of any sentinel has `flush == true`, stops after the last such `flush == true`
    /// entry so a trailing incomplete multi-chunk commit (`flush == false`) is neither flushed
    /// prematurely nor allowed to suppress flushing completed commits ahead of it (board 16673,
    /// review 857 #5005). Returns `(disk_id, batch_bytes, max_seq, had_urgent)`.
    fn pop_target_batch(
        &mut self,
        batch: &mut Vec<QueuedCommit<B>>,
    ) -> Option<(u64, usize, u64, bool)> {
        let (front, _, _, _) = self.queue.front()?;
        let target = front.disk_id;
        if front.abort_staged {
            let (item, _, seq, urgent) = self.queue.pop_front().expect("checked front");
            let len = item.bytes.len();
            self.queued_bytes = self.queued_bytes.saturating_sub(len);
            if urgent {
                self.urgent_queued = self.urgent_queued.saturating_sub(1);
            }
            batch.clear();
            batch.push(item);
            return Some((target, len, seq, urgent));
        }
        let abort_pos = self
            .queue
            .iter()
            .enumerate()
            .find(|(_, (c, _, _, _))| c.disk_id == target && c.abort_staged)
            .map(|(i, _)| i);
        let scan_end = abort_pos.unwrap_or(self.queue.len());
        let last_flush_pos = self
            .queue
            .iter()
            .enumerate()
            .rev()
            .find(|&(i, (c, _, _, _))| i < scan_end && c.disk_id == target && c.flush)
            .map(|(i, _)| i);
        let take_limit = last_flush_pos.map_or(scan_end, |p| p + 1);
        batch.clear();
        let mut batch_bytes = 0usize;
        let mut max_seq = 0u64;
        let mut had_urgent = false;
        let mut kept = std::collections::VecDeque::with_capacity(self.queue.len());
        let mut idx = 0usize;
        while let Some((item, enqueued_at, seq, urgent)) = self.queue.pop_front() {
            let take = item.disk_id == target && idx < take_limit;
            idx += 1;
            if take {
                let len = item.bytes.len();
                self.queued_bytes = self.queued_bytes.saturating_sub(len);
                if urgent {
                    self.urgent_queued = self.urgent_queued.saturating_sub(1);
                    had_urgent = true;
                }
                batch_bytes = batch_bytes.saturating_add(len);
                max_seq = max_seq.max(seq);
                batch.push(item);
            } else {
                kept.push_back((item, enqueued_at, seq, urgent));
            }
        }
        self.queue = kept;
        Some((target, batch_bytes, max_seq, had_urgent))
    }

    /// Incrementally updates `cached_pending_discards` for `disk_id` on enqueue in O(N + M) bulk
    /// (O(1) no-op when `discards` is empty and `disk_id` has no cached pending discards; review
    /// 857 #5009).
    fn update_cached_discards_on_enqueue(
        &mut self,
        disk_id: u64,
        discards: &[Range<u64>],
        slices: &[(u64, usize)],
    ) {
        if discards.is_empty() && !self.cached_pending_discards.contains_key(&disk_id) {
            return;
        }
        let mut acc =
            self.cached_pending_discards.get(&disk_id).map(|a| a.to_vec()).unwrap_or_default();
        if !discards.is_empty() {
            union_ranges_bulk(&mut acc, discards);
        }
        if !acc.is_empty() && !slices.is_empty() {
            let slice_ranges: Vec<Range<u64>> = slices
                .iter()
                .filter(|&&(_, len)| len > 0)
                .map(|&(at, len)| at..at.saturating_add(len as u64))
                .collect();
            subtract_ranges_bulk(&mut acc, &slice_ranges);
        }
        if acc.is_empty() {
            self.cached_pending_discards.remove(&disk_id);
        } else {
            self.cached_pending_discards.insert(disk_id, Arc::from(acc));
        }
    }

    /// Recomputes `cached_pending_discards` for `disk_id` in O(N + M) bulk across
    /// `unflushed_group`, `in_flight_discard_ops`, and `queue` (O(1) removal in the common case
    /// where no discards remain for `disk_id`; review 857 #5009).
    fn recompute_cached_pending_discards(&mut self, disk_id: u64) {
        let has_group = self.unflushed_group.get(&disk_id).is_some_and(|g| !g.discards.is_empty());
        let has_in_flight =
            self.in_flight == Some(disk_id) && !self.in_flight_discard_ops.is_empty();
        let has_queued =
            self.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id && !c.discards.is_empty());
        if !has_group && !has_in_flight && !has_queued {
            self.cached_pending_discards.remove(&disk_id);
            return;
        }
        let mut out =
            self.unflushed_group.get(&disk_id).map(|g| g.discards.clone()).unwrap_or_default();
        if self.in_flight == Some(disk_id) {
            for (discards, slices) in &self.in_flight_discard_ops {
                if !discards.is_empty() {
                    union_ranges_bulk(&mut out, discards);
                }
                if !out.is_empty() && !slices.is_empty() {
                    subtract_ranges_bulk(&mut out, slices);
                }
            }
        }
        for (c, _, _, _) in &self.queue {
            if c.disk_id == disk_id {
                if !c.discards.is_empty() {
                    union_ranges_bulk(&mut out, &c.discards);
                }
                if !out.is_empty() && !c.slices.is_empty() {
                    let slice_ranges: Vec<Range<u64>> = c
                        .slices
                        .iter()
                        .filter(|&&(_, len)| len > 0)
                        .map(|&(at, len)| at..at.saturating_add(len as u64))
                        .collect();
                    subtract_ranges_bulk(&mut out, &slice_ranges);
                }
            }
        }
        if out.is_empty() {
            self.cached_pending_discards.remove(&disk_id);
        } else {
            self.cached_pending_discards.insert(disk_id, Arc::from(out));
        }
    }
}

#[cfg(target_os = "linux")]
fn recycle_buf_locked(pool: &mut Vec<Vec<u8>>, pool_cap: &mut usize, mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if pool.len() < MAX_POOLED_DISK_BUFS
        && cap <= MAX_POOLED_DISK_BUF_BYTES
        && pool_cap.saturating_add(cap) <= MAX_POOLED_DISK_BUF_TOTAL_BYTES
    {
        buf.clear();
        *pool_cap = pool_cap.saturating_add(cap);
        pool.push(buf);
    }
}

/// Number of shared worker threads in [`DiskCopyPool`] and [`DiskFlushPool`]: scales with host
/// CPUs (`2..=16`) instead of spawning two dedicated OS threads per VM.
#[cfg(target_os = "linux")]
fn disk_pool_threads() -> usize {
    std::thread::available_parallelism().map(usize::from).unwrap_or(4).clamp(2, 16)
}

#[cfg(target_os = "linux")]
type CopyWorkItem = Box<dyn FnOnce(&mut Vec<u8>) + Send>;

#[cfg(target_os = "linux")]
struct CopyShard {
    queue: Mutex<std::collections::VecDeque<CopyWorkItem>>,
    cv: Condvar,
}

/// Process-wide sharded worker pool for `F_DISK` copy tasks (`process_vm_readv` and streaming
/// sync commits): each VM pins to one shard so its copy tasks execute in strict FIFO order and
/// reuse the shard's scratch buffer without spawning an OS thread per VM.
#[cfg(target_os = "linux")]
struct DiskCopyPool {
    shards: Vec<Arc<CopyShard>>,
    next_shard: std::sync::atomic::AtomicUsize,
}

#[cfg(target_os = "linux")]
impl DiskCopyPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<DiskCopyPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let count = disk_pool_threads();
            let mut shards = Vec::with_capacity(count);
            for i in 0..count {
                let shard = Arc::new(CopyShard {
                    queue: Mutex::new(std::collections::VecDeque::new()),
                    cv: Condvar::new(),
                });
                let worker = shard.clone();
                // cladefs: outside the simulation: shared daemon pool for VM disk copies (doc-24).
                std::thread::Builder::new()
                    .name(format!("cladefsd disk copy {i}"))
                    .spawn(move || {
                        let mut scratch = Vec::new();
                        loop {
                            let job = {
                                let mut q =
                                    worker.queue.lock().unwrap_or_else(PoisonError::into_inner);
                                while q.is_empty() {
                                    if scratch.capacity() > 0 {
                                        let (guard, wait_res) = worker
                                            .cv
                                            .wait_timeout(q, COMMIT_IDLE_SHRINK_DELAY)
                                            .unwrap_or_else(PoisonError::into_inner);
                                        q = guard;
                                        if wait_res.timed_out() && q.is_empty() {
                                            scratch = Vec::new();
                                        }
                                    } else {
                                        q = worker
                                            .cv
                                            .wait(q)
                                            .unwrap_or_else(PoisonError::into_inner);
                                    }
                                }
                                q.pop_front().expect("checked non-empty")
                            };
                            job(&mut scratch);
                        }
                    })
                    .expect("spawning shared disk copy pool worker");
                shards.push(shard);
            }
            Self { shards, next_shard: std::sync::atomic::AtomicUsize::new(0) }
        })
    }

    fn assign_shard(&self) -> Arc<CopyShard> {
        let idx = self.next_shard.fetch_add(1, Ordering::Relaxed) % self.shards.len();
        self.shards[idx].clone()
    }
}

#[cfg(target_os = "linux")]
impl CopyShard {
    fn enqueue(&self, job: CopyWorkItem) {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.push_back(job);
        self.cv.notify_one();
    }
}

/// Number of shared worker threads in [`DiskReclaimPool`]: intentionally smaller than
/// [`DiskCopyPool`] (`2..=4`) so background `F_DISK` private-page verification cannot saturate all
/// host CPUs or starve latency-critical `Snapshot`/`SyncCommit` copy tasks (board 16619).
#[cfg(target_os = "linux")]
fn disk_reclaim_pool_threads() -> usize {
    (disk_pool_threads() / 2).clamp(2, 4)
}

#[cfg(target_os = "linux")]
type ReclaimWorkItem = Box<dyn FnOnce(&mut Vec<u8>, &mut Vec<u8>) + Send>;

#[cfg(target_os = "linux")]
struct PermitWaiter {
    id: u64,
    granted: bool,
    bell: Arc<Bell>,
}

#[cfg(target_os = "linux")]
struct ReclaimPoolState {
    queue: std::collections::VecDeque<ReclaimWorkItem>,
    active_permits: usize,
    capacity: usize,
    next_waiter_id: u64,
    /// FIFO waiters for synchronous eager reclaim (`private_budget_pages == 0`); freed permits
    /// hand off directly to the oldest ungranted waiter and ring its `Bell` before any background
    /// caller can take capacity (review 851 #4991).
    waiters: std::collections::VecDeque<PermitWaiter>,
    closed: bool,
}

#[cfg(target_os = "linux")]
fn release_permit_locked(s: &mut ReclaimPoolState) -> Option<Arc<Bell>> {
    for w in &mut s.waiters {
        if !w.granted {
            w.granted = true;
            return Some(Arc::clone(&w.bell));
        }
    }
    s.active_permits = s.active_permits.saturating_sub(1);
    None
}

/// Reservation of one worker slot on [`DiskReclaimPool`], acquired before
/// `step_reclaim_disk_private` pauses a disk's commit queue or arms UFFD-WP so a saturated pool
/// never stalls guest `fsync()` behind queued verification workers (review 842 #4936).
#[cfg(target_os = "linux")]
struct DiskReclaimPermit {
    state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl Drop for DiskReclaimPermit {
    fn drop(&mut self) {
        let bell_to_ring = {
            let (lock, cv) = &*self.state;
            let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let bell = release_permit_locked(&mut s);
            cv.notify_all();
            bell
        };
        if let Some(bell) = bell_to_ring {
            bell.ring();
        }
    }
}

/// Cancellable FIFO waiter registration on [`DiskReclaimPool`] for synchronous eager reclaim; if
/// dropped before [`PermitWaitGuard::try_take`] claims a granted permit (e.g. UFFD error or
/// unwind), automatically hands off or releases the permit so capacity can never leak (review 851
/// #4991).
#[cfg(target_os = "linux")]
struct PermitWaitGuard {
    state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
    id: u64,
    taken: bool,
}

#[cfg(target_os = "linux")]
impl PermitWaitGuard {
    fn try_take(&mut self) -> Option<DiskReclaimPermit> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let pos = s.waiters.iter().position(|w| w.id == self.id)?;
        if !s.waiters[pos].granted {
            return None;
        }
        let _ = s.waiters.remove(pos);
        self.taken = true;
        Some(DiskReclaimPermit { state: Arc::clone(&self.state) })
    }
}

#[cfg(target_os = "linux")]
impl Drop for PermitWaitGuard {
    fn drop(&mut self) {
        if self.taken {
            return;
        }
        let bell_to_ring = {
            let (lock, cv) = &*self.state;
            let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let was_granted = s
                .waiters
                .iter()
                .position(|w| w.id == self.id)
                .and_then(|pos| s.waiters.remove(pos))
                .is_some_and(|w| w.granted);
            if was_granted {
                let bell = release_permit_locked(&mut s);
                cv.notify_all();
                bell
            } else {
                None
            }
        };
        if let Some(bell) = bell_to_ring {
            bell.ring();
        }
    }
}

/// Process-wide dynamic worker pool dedicated exclusively to background `F_DISK` private-page
/// reclaim verification ([`verify_reclaim_candidates`]), isolated from [`DiskCopyPool`] so guest
/// `fsync()` snapshots and sync commits never head-of-line block behind reclaim verification
/// (board 16619).
#[cfg(target_os = "linux")]
struct DiskReclaimPool {
    state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl DiskReclaimPool {
    fn spawn_with<F>(count: usize, mut spawn: F) -> Result<Self, String>
    where
        F: FnMut(
            usize,
            Box<dyn FnOnce() + Send + 'static>,
        ) -> std::io::Result<std::thread::JoinHandle<()>>,
    {
        let state = Arc::new((
            Mutex::new(ReclaimPoolState {
                queue: std::collections::VecDeque::new(),
                active_permits: 0,
                capacity: count,
                next_waiter_id: 1,
                waiters: std::collections::VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let shared = Arc::clone(&state);
            let body: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
                let mut live_buf = Vec::new();
                let mut committed_buf = Vec::new();
                loop {
                    let job = {
                        let (lock, cv) = &*shared;
                        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        while s.queue.is_empty() && !s.closed {
                            if live_buf.capacity() > 0 || committed_buf.capacity() > 0 {
                                let (next_s, wait_res) = cv
                                    .wait_timeout(s, COMMIT_IDLE_SHRINK_DELAY)
                                    .unwrap_or_else(PoisonError::into_inner);
                                s = next_s;
                                if wait_res.timed_out() && s.queue.is_empty() && !s.closed {
                                    live_buf = Vec::new();
                                    committed_buf = Vec::new();
                                }
                            } else {
                                s = cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                            }
                        }
                        if s.closed && s.queue.is_empty() {
                            return;
                        }
                        s.queue.pop_front().expect("checked non-empty")
                    };
                    job(&mut live_buf, &mut committed_buf);
                }
            });
            match spawn(i, body) {
                Ok(handle) => handles.push(handle),
                Err(err) => {
                    {
                        let (lock, cv) = &*state;
                        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        s.closed = true;
                        cv.notify_all();
                    }
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(format!("spawning shared disk reclaim pool worker {i}: {err}"));
                }
            }
        }
        // Workers run for the daemon's lifetime once all `count` threads start cleanly.
        drop(handles);
        Ok(Self { state })
    }

    fn global() -> Result<Arc<Self>, String> {
        static POOL: Mutex<Option<Arc<DiskReclaimPool>>> = Mutex::new(None);
        let mut guard = POOL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pool) = guard.as_ref() {
            return Ok(Arc::clone(pool));
        }
        let count = disk_reclaim_pool_threads();
        // cladefs: outside the simulation: shared daemon pool for background F_DISK private-page
        // reclaim verification (board 16619, review 842 #4940).
        let pool = Arc::new(Self::spawn_with(count, |i, body| {
            std::thread::Builder::new().name(format!("cladefsd disk reclaim {i}")).spawn(body)
        })?);
        *guard = Some(Arc::clone(&pool));
        Ok(pool)
    }

    fn try_acquire_permit(&self) -> Option<DiskReclaimPermit> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if s.active_permits >= s.capacity || s.waiters.iter().any(|w| !w.granted) {
            return None;
        }
        s.active_permits += 1;
        Some(DiskReclaimPermit { state: Arc::clone(&self.state) })
    }

    /// Acquires a permit immediately when capacity is free and no earlier waiter is queued, or
    /// registers a cancellable FIFO waiter woken through `bell` on direct permit handoff (review
    /// 851 #4991).
    fn acquire_or_register_waiter(
        &self,
        bell: Arc<Bell>,
    ) -> Result<DiskReclaimPermit, PermitWaitGuard> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if s.active_permits < s.capacity && !s.waiters.iter().any(|w| !w.granted) {
            s.active_permits += 1;
            return Ok(DiskReclaimPermit { state: Arc::clone(&self.state) });
        }
        let id = s.next_waiter_id;
        s.next_waiter_id = s.next_waiter_id.wrapping_add(1).max(1);
        s.waiters.push_back(PermitWaiter { id, granted: false, bell });
        Err(PermitWaitGuard { state: Arc::clone(&self.state), id, taken: false })
    }

    fn enqueue(&self, job: ReclaimWorkItem) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        s.queue.push_back(job);
        cv.notify_one();
    }
}

/// Per-VM handle for submitting background `F_DISK` reclaim verification jobs to
/// [`DiskReclaimPool`] and fencing in-flight jobs on `Vm::drop` (after `filling` closes UFFD) so
/// no `CellBlocks` or `Peer` handle outlives `Vm` (board 16619).
#[cfg(target_os = "linux")]
struct ReclaimWorker {
    bell: Option<Arc<Bell>>,
    in_flight: Arc<(Mutex<usize>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl ReclaimWorker {
    fn new() -> Self {
        Self { bell: None, in_flight: Arc::new((Mutex::new(0), Condvar::new())) }
    }

    fn ensure_bell(&mut self) -> Result<Arc<Bell>, String> {
        match &self.bell {
            Some(bell) => Ok(bell.clone()),
            None => {
                let created = Arc::new(Bell::new().map_err(|err| format!("a pipe: {err}"))?);
                self.bell = Some(created.clone());
                Ok(created)
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "passes already-validated pool, permit, peer, blocks, base, candidates, discards, and bell"
    )]
    fn submit_with_bell(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        peer: Peer,
        blocks: CellBlocks,
        base: u64,
        chosen: Vec<(u64, u64, u64, u64)>,
        pending_discards: Vec<Range<u64>>,
        notify_bell: Arc<Bell>,
    ) -> Receiver<Result<ReclaimVerified, String>> {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        struct InFlightGuard(Arc<(Mutex<usize>, Condvar)>);
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                let mut count = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.0.1.notify_all();
                }
            }
        }
        {
            let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
            *count += 1;
        }
        // Construct `guard` immediately upon incrementing `in_flight` (after `pool` is already
        // initialized) so any early failure or unwind still decrements `in_flight` and
        // `ReclaimWorker::drop` can never hang (review 842 #4940).
        let guard = InFlightGuard(self.in_flight.clone());
        pool.enqueue(Box::new(move |live_buf, committed_buf| {
            let _guard = guard;
            let _permit = permit;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                verify_reclaim_candidates(
                    &peer,
                    &blocks,
                    base,
                    chosen,
                    &pending_discards,
                    live_buf,
                    committed_buf,
                )
            }));
            // Release `_permit` before signalling `done_tx`/`notify_bell` so the woken VM sees the
            // freed pool slot immediately, while `peer` and `blocks` were moved into `catch_unwind`
            // and are already dropped before `_guard` signals `in_flight == 0`.
            drop(_permit);
            if let Ok(outcome) = res {
                let _ = done_tx.send(outcome);
            }
            drop(done_tx);
            notify_bell.ring();
        }));
        done_rx
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "passes already-validated pool, permit, peer, blocks, base, candidates, and discards"
    )]
    fn submit(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        peer: Peer,
        blocks: CellBlocks,
        base: u64,
        chosen: Vec<(u64, u64, u64, u64)>,
        pending_discards: Vec<Range<u64>>,
    ) -> Result<(Arc<Bell>, Receiver<Result<ReclaimVerified, String>>), String> {
        let bell = self.ensure_bell()?;
        bell.answer();
        let done_rx = self.submit_with_bell(
            pool,
            permit,
            peer,
            blocks,
            base,
            chosen,
            pending_discards,
            bell.clone(),
        );
        Ok((bell, done_rx))
    }

    /// Waits for any in-flight verification worker to drop its `Peer`/`CellBlocks` references and
    /// finish (used on dead-peer `detach_disk` teardown so no `Arc<OpenCell>` outlives detach).
    fn wait_idle(&self) {
        let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
        while *count > 0 {
            count = self.in_flight.1.wait(count).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ReclaimWorker {
    fn drop(&mut self) {
        let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
        while *count > 0 {
            count = self.in_flight.1.wait(count).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Returns `true` iff `needle` overlaps any range in sorted, disjoint `sorted_disjoint`.
#[cfg(target_os = "linux")]
fn ranges_overlap(sorted_disjoint: &[Range<u64>], needle: Range<u64>) -> bool {
    if sorted_disjoint.is_empty() || needle.is_empty() {
        return false;
    }
    let idx = sorted_disjoint.partition_point(|r| r.end <= needle.start);
    sorted_disjoint.get(idx).is_some_and(|r| r.start < needle.end)
}

/// Selects the next bounded batch of victim nodes from `pass`, enforcing per-batch node count
/// (`max_nodes`), scan-time private page count (`max_pages`), and total candidate node span byte
/// cap (`max_span_bytes`) so scan-time sparse nodes dirtied later cannot inflate one batch's
/// verification work past ~16 MiB (review 842 #4938). Always admits at least one eligible node for
/// forward progress on large-page architectures.
#[cfg(target_os = "linux")]
fn select_reclaim_batch<F>(
    pass: &mut ReclaimPass,
    nb: u64,
    disk_size: u64,
    max_nodes: usize,
    max_pages: u64,
    max_span_bytes: u64,
    mut is_eligible: F,
) -> Vec<(u64, u64, u64, u64)>
where
    F: FnMut(u64, u64, u64) -> bool,
{
    let mut chosen_pages = 0u64;
    let mut chosen_span_bytes = 0u64;
    let mut chosen = Vec::new();
    while pass.cursor < pass.candidates.len()
        && chosen.len() < max_nodes
        && chosen_pages < max_pages
        && pass.remaining.saturating_sub(chosen_pages) > pass.target
    {
        let (_, node, page_count) = pass.candidates[pass.cursor];
        let start = node * nb;
        let end = ((node + 1) * nb).min(disk_size);
        if start >= end || !is_eligible(node, start, end) {
            pass.cursor += 1;
            continue;
        }
        let node_span = end - start;
        if !chosen.is_empty() && chosen_span_bytes.saturating_add(node_span) > max_span_bytes {
            break;
        }
        pass.cursor += 1;
        chosen.push((node, start, end, page_count));
        chosen_pages = chosen_pages.saturating_add(page_count);
        chosen_span_bytes = chosen_span_bytes.saturating_add(node_span);
    }
    chosen
}

/// Finalizes or aborts an in-progress [`ReclaimState`] on `disk` (board 16619, review 842 #4937).
#[cfg(target_os = "linux")]
fn finish_reclaim_state(disk: &mut Disk, state: ReclaimState, ps: u64) {
    match state {
        ReclaimState::Scanning(_) => {}
        ReclaimState::Draining(pass) => finish_reclaim_pass(disk, pass, ps),
    }
}

/// Records stats, metrics, scan timestamp, and backlog status when an incremental [`ReclaimPass`]
/// finishes or is cut short (board 16619).
#[cfg(target_os = "linux")]
fn finish_reclaim_pass(disk: &mut Disk, pass: ReclaimPass, ps: u64) {
    disk.last_rss_scan = Some(Instant::now());
    if pass.reclaimed_nodes > 0 {
        disk.stats.reclaimed_nodes += pass.reclaimed_nodes;
        disk.stats.reclaimed_pages += pass.reclaimed_pages;
        disk.stats.reclaim_ns += pass.work_ns;
        crate::metrics::record_disk_reclaim(
            pass.reclaimed_nodes,
            pass.reclaimed_pages * ps,
            pass.work_ns,
        );
    }
    disk.reclaim_backlog = pass.reclaimed_pages > 0
        && pass.remaining > pass.target
        && (pass.cursor < pass.candidates.len() || pass.truncated);
}

#[cfg(target_os = "linux")]
trait FlushDriver: Send + Sync {
    fn drive(self: Arc<Self>, coalesce_buf: &mut Vec<u8>);
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct FlushPoolState {
    ready: std::collections::VecDeque<std::sync::Weak<dyn FlushDriver>>,
    delayed: BTreeMap<(Instant, u64), std::sync::Weak<dyn FlushDriver>>,
    next_seq: u64,
}

/// Process-wide worker pool for asynchronous coalesced `F_DISK` flushes: preserves strict per-VM
/// batch serialization, 5 ms coalesce linger windows, urgent drain wakeups, and 2 s idle buffer
/// release without spawning an OS thread per VM.
#[cfg(target_os = "linux")]
struct DiskFlushPool {
    state: Arc<(Mutex<FlushPoolState>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl DiskFlushPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<DiskFlushPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let state = Arc::new((Mutex::new(FlushPoolState::default()), Condvar::new()));
            let count = disk_pool_threads();
            for i in 0..count {
                let shared = state.clone();
                // cladefs: outside the simulation: shared daemon pool for VM disk flushes (doc-24).
                std::thread::Builder::new()
                    .name(format!("cladefsd disk flush {i}"))
                    .spawn(move || {
                        let mut coalesce_buf = Vec::new();
                        loop {
                            let driver = {
                                let (lock, cv) = &*shared;
                                let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                                loop {
                                    let now = Instant::now();
                                    while let Some((&(at, _), drv)) = s.delayed.first_key_value() {
                                        if drv.strong_count() == 0 {
                                            s.delayed.pop_first();
                                        } else if at <= now {
                                            let (_, drv) = s
                                                .delayed
                                                .pop_first()
                                                .expect("first_key_value existed");
                                            s.ready.push_back(drv);
                                        } else {
                                            break;
                                        }
                                    }
                                    let mut ready_driver = None;
                                    while let Some(weak) = s.ready.pop_front() {
                                        if let Some(drv) = weak.upgrade() {
                                            ready_driver = Some(drv);
                                            break;
                                        }
                                    }
                                    if let Some(drv) = ready_driver {
                                        break drv;
                                    }
                                    let next_delay = s
                                        .delayed
                                        .first_key_value()
                                        .map(|(&(at, _), _)| at.saturating_duration_since(now));
                                    let wait_for = match (next_delay, coalesce_buf.capacity() > 0) {
                                        (Some(d), true) => Some(d.min(COMMIT_IDLE_SHRINK_DELAY)),
                                        (Some(d), false) => Some(d),
                                        (None, true) => Some(COMMIT_IDLE_SHRINK_DELAY),
                                        (None, false) => None,
                                    };
                                    match wait_for {
                                        Some(dur) => {
                                            let (guard, wait_res) = cv
                                                .wait_timeout(s, dur)
                                                .unwrap_or_else(PoisonError::into_inner);
                                            s = guard;
                                            if wait_res.timed_out()
                                                && s.ready.is_empty()
                                                && next_delay.is_none()
                                                && coalesce_buf.capacity() > 0
                                            {
                                                coalesce_buf = Vec::new();
                                            }
                                        }
                                        None => {
                                            s = cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                                        }
                                    }
                                }
                            };
                            driver.drive(&mut coalesce_buf);
                        }
                    })
                    .expect("spawning shared disk flush pool worker");
            }
            Self { state }
        })
    }

    fn schedule_ready(&self, driver: Arc<dyn FlushDriver>) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        s.ready.push_back(Arc::downgrade(&driver));
        cv.notify_one();
    }

    fn schedule_delayed(&self, at: Instant, driver: Arc<dyn FlushDriver>) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = s.next_seq;
        s.next_seq = s.next_seq.wrapping_add(1);
        s.delayed.insert((at, seq), Arc::downgrade(&driver));
        cv.notify_one();
    }
}

#[cfg(target_os = "linux")]
struct FlushDriverImpl<B, FF> {
    shared: Arc<FlushShared<B>>,
    run_flush: Mutex<FF>,
    coalesce_window: Duration,
    idle_shrink_delay: Duration,
}

#[cfg(target_os = "linux")]
impl<B, FF> FlushDriverImpl<B, FF>
where
    B: Send + 'static,
    FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> Result<DiskStats, String> + Send + 'static,
{
    fn schedule(self: &Arc<Self>) {
        let action = {
            let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if s.panicked || s.worker_active {
                return;
            }
            let now = Instant::now();
            let has_closed_staged = s.closed && !s.unflushed_group.is_empty();
            if !s.queue.is_empty() || has_closed_staged {
                let linger = if has_closed_staged {
                    None
                } else {
                    s.linger_remaining(now, self.coalesce_window)
                };
                match linger {
                    None => {
                        #[cfg(test)]
                        {
                            s.waiting_linger = false;
                        }
                        if s.scheduled_ready {
                            return;
                        }
                        s.scheduled_ready = true;
                        Some(None)
                    }
                    Some(rem) => {
                        #[cfg(test)]
                        {
                            s.waiting_linger = true;
                        }
                        let at = now + rem;
                        if s.scheduled_ready || s.delayed_deadline.is_some_and(|d| d <= at) {
                            return;
                        }
                        s.delayed_deadline = Some(at);
                        Some(Some(at))
                    }
                }
            } else if !s.closed
                && s.buf_pool_cap > 0
                && let Some(at) = s.idle_shrink_at
            {
                if at <= now {
                    if s.scheduled_ready {
                        return;
                    }
                    s.scheduled_ready = true;
                    Some(None)
                } else {
                    if s.scheduled_ready || s.delayed_deadline.is_some_and(|d| d <= at) {
                        return;
                    }
                    s.delayed_deadline = Some(at);
                    Some(Some(at))
                }
            } else {
                None
            }
        };
        match action {
            Some(None) => DiskFlushPool::global().schedule_ready(self.clone()),
            Some(Some(at)) => DiskFlushPool::global().schedule_delayed(at, self.clone()),
            None => {}
        }
    }
}

#[cfg(target_os = "linux")]
impl<B, FF> FlushDriver for FlushDriverImpl<B, FF>
where
    B: Send + 'static,
    FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> Result<DiskStats, String> + Send + 'static,
{
    fn drive(self: Arc<Self>, coalesce_buf: &mut Vec<u8>) {
        {
            let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.scheduled_ready = false;
            if s.delayed_deadline.is_some_and(|d| d <= Instant::now()) {
                s.delayed_deadline = None;
            }
            if s.worker_active || s.panicked {
                return;
            }
            s.worker_active = true;
        }
        let mut batch: Vec<QueuedCommit<B>> = Vec::new();
        let mut next_delay: Option<Instant> = None;
        loop {
            let (disk_id, max_seq, had_urgent, batch_flushes, batch_aborts) = {
                let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                if s.queue.is_empty() {
                    if s.closed
                        && let Some(&target) = s.unflushed_group.keys().next()
                    {
                        // Producer exited after earlier `flush: false` chunks already staged into
                        // `BlockDevice` with nothing left in `queue`: synthesize an `abort_staged`
                        // rollback using the saved `blocks` handle (review 858 #5014).
                        let group = s.unflushed_group.remove(&target).expect("key existed");
                        batch.clear();
                        batch.push(QueuedCommit {
                            disk_id: target,
                            blocks: group.blocks,
                            discards: Vec::new(),
                            slices: Vec::new(),
                            bytes: Vec::new(),
                            flush: false,
                            abort_staged: true,
                        });
                        s.in_flight = Some(target);
                        s.in_flight_flushes = false;
                        s.in_flight_bytes = 0;
                        s.in_flight_ranges.clear();
                        s.in_flight_discard_ops.clear();
                        (target, 0, false, false, true)
                    } else {
                        #[cfg(test)]
                        {
                            s.waiting_linger = false;
                        }
                        if s.buf_pool_cap > 0 {
                            if s.closed || s.idle_shrink_at.is_some_and(|at| at <= now) {
                                s.buf_pool.clear();
                                s.buf_pool.shrink_to_fit();
                                s.buf_pool_cap = 0;
                                s.idle_shrink_at = None;
                            } else if let Some(at) = s.idle_shrink_at {
                                s.delayed_deadline = Some(at);
                                next_delay = Some(at);
                            }
                        }
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    }
                } else {
                    if let Some(remaining) = s.linger_remaining(now, self.coalesce_window) {
                        #[cfg(test)]
                        {
                            s.waiting_linger = true;
                        }
                        let at = now + remaining;
                        s.delayed_deadline = Some(at);
                        next_delay = Some(at);
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    }
                    #[cfg(test)]
                    {
                        s.waiting_linger = false;
                    }
                    let Some((target, mut batch_bytes, max_seq, had_urgent)) =
                        s.pop_target_batch(&mut batch)
                    else {
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    };
                    if s.failed_disks.contains(&target) {
                        let mut pool_cap = s.buf_pool_cap;
                        for item in batch.drain(..) {
                            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                        }
                        s.buf_pool_cap = pool_cap;
                        if s.buf_pool_cap > 0 {
                            s.idle_shrink_at = Some(Instant::now() + self.idle_shrink_delay);
                        }
                        self.shared.condvar.notify_all();
                        drop(s);
                        self.shared.ring_all();
                        continue;
                    }
                    let mut batch_aborts = batch.len() == 1 && batch[0].abort_staged;
                    let batch_flushes = !batch_aborts && batch.last().is_some_and(|c| c.flush);
                    // On `CommitWorker::drop` (`s.closed`), no further chunks can ever arrive;
                    // discard any orphaned trailing `flush: false` chunks (converting to
                    // `abort_staged` if an earlier chunk already staged into `BlockDevice`).
                    if s.closed && !batch_flushes && !batch_aborts {
                        let mut pool_cap = s.buf_pool_cap;
                        if s.unflushed_group.contains_key(&target) {
                            for item in batch.drain(1..) {
                                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                            }
                            let bytes = std::mem::take(&mut batch[0].bytes);
                            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, bytes);
                            batch[0].discards.clear();
                            batch[0].slices.clear();
                            batch[0].abort_staged = true;
                            batch_aborts = true;
                            batch_bytes = 0;
                            s.buf_pool_cap = pool_cap;
                        } else {
                            for item in batch.drain(..) {
                                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                            }
                            s.buf_pool_cap = pool_cap;
                            s.recompute_cached_pending_discards(target);
                            self.shared.condvar.notify_all();
                            drop(s);
                            self.shared.ring_all();
                            continue;
                        }
                    }
                    s.in_flight = Some(target);
                    s.in_flight_flushes = batch_flushes;
                    s.in_flight_bytes = batch_bytes;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    if !batch_aborts {
                        let track_discards =
                            s.unflushed_group.get(&target).is_some_and(|g| !g.discards.is_empty())
                                || batch.iter().any(|c| !c.discards.is_empty());
                        for item in &batch {
                            for r in &item.discards {
                                if !r.is_empty() {
                                    s.in_flight_ranges.push(r.clone());
                                }
                            }
                            let mut slice_ranges = if track_discards {
                                Vec::with_capacity(item.slices.len())
                            } else {
                                Vec::new()
                            };
                            for &(at, len) in &item.slices {
                                if len > 0 {
                                    let r = at..at.saturating_add(len as u64);
                                    s.in_flight_ranges.push(r.clone());
                                    if track_discards {
                                        slice_ranges.push(r);
                                    }
                                }
                            }
                            if track_discards {
                                s.in_flight_discard_ops.push((item.discards.clone(), slice_ranges));
                            }
                        }
                    }
                    (target, max_seq, had_urgent, batch_flushes, batch_aborts)
                }
            };
            let batch_len = batch.len();
            let flush_started = Instant::now();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut f = self.run_flush.lock().unwrap_or_else(PoisonError::into_inner);
                (f)(coalesce_buf, &batch)
            }));
            let flush_elapsed = flush_started.elapsed();
            match res {
                Ok(res) => {
                    let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    let completed_ranges = std::mem::take(&mut s.in_flight_ranges);
                    let completed_discard_ops = std::mem::take(&mut s.in_flight_discard_ops);
                    // Only retain one `B` handle when this non-flushing batch may insert a new
                    // `unflushed_group` entry, and drop any unused handle BEFORE `notify_all()` /
                    // `drop(s)` / `ring_all()` so `drain_disk` / `detach_disk` can never observe a
                    // completed drain while `FlushDriver` still holds an `Arc<OpenCell>`
                    // (review 864 #5070).
                    let need_staged_blocks = !batch_aborts
                        && !batch_flushes
                        && res.is_ok()
                        && !s.failed_disks.contains(&disk_id)
                        && !s.unflushed_group.contains_key(&disk_id);
                    let mut staged_blocks: Option<B> = None;
                    let mut pool_cap = s.buf_pool_cap;
                    for item in batch.drain(..) {
                        recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                        if need_staged_blocks && staged_blocks.is_none() {
                            staged_blocks = Some(item.blocks);
                        }
                    }
                    s.buf_pool_cap = pool_cap;
                    if s.buf_pool_cap > 0 {
                        s.idle_shrink_at = Some(Instant::now() + self.idle_shrink_delay);
                    }
                    #[cfg(test)]
                    let mut staged_cell_key: Option<usize> = None;
                    match res {
                        Ok(stats) => {
                            if batch_aborts {
                                s.unflushed_group.remove(&disk_id);
                                s.recompute_cached_pending_discards(disk_id);
                            } else if batch_flushes {
                                s.outcomes.entry(disk_id).or_default().stats.add(&stats);
                                s.unflushed_group.remove(&disk_id);
                                let prev = s.flushed_seq.get(&disk_id).copied().unwrap_or(0);
                                s.flushed_seq.insert(disk_id, prev.max(max_seq));
                                if had_urgent {
                                    let has_more =
                                        s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id);
                                    s.fast_wal_batchers.entry(disk_id).or_default().observe(
                                        batch_len,
                                        has_more,
                                        flush_elapsed,
                                    );
                                }
                                s.recompute_cached_pending_discards(disk_id);
                            } else if !s.failed_disks.contains(&disk_id) {
                                s.outcomes.entry(disk_id).or_default().stats.add(&stats);
                                let group = match s.unflushed_group.entry(disk_id) {
                                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                                    std::collections::hash_map::Entry::Vacant(e) => {
                                        e.insert(UnflushedGroup {
                                            blocks: staged_blocks
                                                .take()
                                                .expect("non-empty batch carried blocks"),
                                            ranges: Vec::new(),
                                            discards: Vec::new(),
                                        })
                                    }
                                };
                                #[cfg(test)]
                                {
                                    staged_cell_key = (&group.blocks as &dyn std::any::Any)
                                        .downcast_ref::<CellBlocks>()
                                        .map(|b| Arc::as_ptr(b.cell()) as usize);
                                }
                                // Streamed chunks arrive in monotonically increasing offset order,
                                // so coalesce against the tail in O(batch) instead of re-sorting
                                // and reallocating all prior chunks under the flush mutex
                                // (`pending_ranges` normalizes on read; review 858 #5018).
                                for r in completed_ranges {
                                    if r.is_empty() {
                                        continue;
                                    }
                                    match group.ranges.last_mut() {
                                        Some(last)
                                            if r.start >= last.start && r.start <= last.end =>
                                        {
                                            last.end = last.end.max(r.end);
                                        }
                                        _ => group.ranges.push(r),
                                    }
                                }
                                for (discards, slices) in completed_discard_ops {
                                    if !discards.is_empty() {
                                        union_ranges_bulk(&mut group.discards, &discards);
                                    }
                                    if !group.discards.is_empty() && !slices.is_empty() {
                                        subtract_ranges_bulk(&mut group.discards, &slices);
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            s.failed_disks.insert(disk_id);
                            s.reject_new_enqueues.insert(disk_id);
                            s.unflushed_group.remove(&disk_id);
                            s.cached_pending_discards.remove(&disk_id);
                            let entry = s.outcomes.entry(disk_id).or_default();
                            if entry.error.is_none() {
                                entry.error = Some(err);
                            }
                            let mut kept = std::collections::VecDeque::with_capacity(s.queue.len());
                            let mut pool_cap = s.buf_pool_cap;
                            while let Some((item, enqueued_at, seq, urgent)) = s.queue.pop_front() {
                                if item.disk_id == disk_id {
                                    s.queued_bytes =
                                        s.queued_bytes.saturating_sub(item.bytes.len());
                                    if urgent {
                                        s.urgent_queued = s.urgent_queued.saturating_sub(1);
                                    }
                                    recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                                } else {
                                    kept.push_back((item, enqueued_at, seq, urgent));
                                }
                            }
                            s.buf_pool_cap = pool_cap;
                            s.queue = kept;
                        }
                    }
                    drop(staged_blocks);
                    self.shared.condvar.notify_all();
                    drop(s);
                    self.shared.ring_all();
                    #[cfg(test)]
                    if let Some(cell_key) = staged_cell_key {
                        test_hooks::notify_disk_unflushed_group_staged(cell_key);
                    }
                }
                Err(_) => {
                    let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.panicked = true;
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    s.unflushed_group.clear();
                    s.cached_pending_discards.clear();
                    s.queue.clear();
                    s.queued_bytes = 0;
                    s.urgent_queued = 0;
                    s.worker_active = false;
                    #[cfg(test)]
                    {
                        s.waiting_linger = false;
                    }
                    batch.clear();
                    self.shared.condvar.notify_all();
                    drop(s);
                    self.shared.ring_all();
                    return;
                }
            }
        }
        if let Some(at) = next_delay {
            DiskFlushPool::global().schedule_delayed(at, self);
        }
    }
}

/// Per-VM state for pooled copy tasks on one [`CopyShard`].
#[cfg(target_os = "linux")]
struct CopySlotState {
    in_flight: usize,
    closed: bool,
    panicked: bool,
}

/// Pooled two-stage worker handle for `F_DISK` commits (board 14870, board 15487):
/// 1. Submits copy tasks (`process_vm_readv` and streaming sync commits) to a pinned shard of
///    [`DiskCopyPool`] while `Vm` keeps serving `userfaultfd` faults.
/// 2. Schedules asynchronous coalesced [`QueuedCommit`] batches per `disk_id` on [`DiskFlushPool`],
///    draining every already-snapshotted commit on drop (even if the VMM is `SIGKILL`ed).
/// Zero dedicated OS threads are spawned per VM.
#[cfg(target_os = "linux")]
struct CommitWorker<J = CopyTask, O = CopyOutcome, B = CellBlocks> {
    copy_submit: Box<dyn Fn(J) -> bool + Send>,
    copy_state: Arc<(Mutex<CopySlotState>, Condvar)>,
    copy_done: Receiver<(O, Vec<Range<u64>>)>,
    copy_bell: Arc<Bell>,
    flush: Arc<FlushShared<B>>,
    /// Keeps the per-VM [`FlushDriverImpl`] alive until `CommitWorker::drop` finishes draining,
    /// while [`FlushShared::wake_pool`] holds only a `Weak` reference to avoid an `Arc` cycle.
    _flush_driver: Arc<dyn std::any::Any + Send + Sync>,
}

#[cfg(target_os = "linux")]
impl CommitWorker<CopyTask, CopyOutcome, CellBlocks> {
    fn spawn(peer: &Peer) -> Result<Self, String> {
        let peer = peer.try_clone().map_err(|err| format!("its VM process: {err}"))?;
        Self::spawn_with_handlers(
            move |scratch, task| match task {
                CopyTask::Snapshot { base, runs, buf } => {
                    let res = read_runs_snapshot(&peer, base, &runs, buf);
                    (CopyOutcome::Snapshot(res), runs)
                }
                CopyTask::SyncCommit { blocks, base, runs, discards, wp_ns } => {
                    let res = commit_runs(&peer, scratch, &blocks, base, &runs, &discards, wp_ns);
                    (CopyOutcome::Sync(res), runs)
                }
            },
            |coalesce_buf, batch| flush_queued_batch(batch, coalesce_buf),
        )
    }
}

#[cfg(target_os = "linux")]
impl<J: Send + 'static, O: Send + 'static, B: Send + 'static> CommitWorker<J, O, B> {
    fn spawn_with_handlers<FC, FF>(run_copy: FC, run_flush: FF) -> Result<Self, String>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> Result<DiskStats, String> + Send + 'static,
    {
        Self::spawn_with_handlers_window(run_copy, run_flush, DISK_FLUSH_COALESCE_WINDOW)
    }

    fn spawn_with_handlers_window<FC, FF>(
        run_copy: FC,
        run_flush: FF,
        coalesce_window: Duration,
    ) -> Result<Self, String>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> Result<DiskStats, String> + Send + 'static,
    {
        Self::spawn_with_handlers_timing(
            run_copy,
            run_flush,
            coalesce_window,
            COMMIT_IDLE_SHRINK_DELAY,
        )
    }

    fn spawn_with_handlers_timing<FC, FF>(
        run_copy: FC,
        run_flush: FF,
        coalesce_window: Duration,
        idle_shrink_delay: Duration,
    ) -> Result<Self, String>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> Result<DiskStats, String> + Send + 'static,
    {
        let copy_bell = Arc::new(Bell::new().map_err(|err| format!("a pipe: {err}"))?);
        let flush_bell = Arc::new(Bell::new().map_err(|err| format!("a pipe: {err}"))?);
        let (done_tx, done_rx) = mpsc::channel::<(O, Vec<Range<u64>>)>();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let copy_state = Arc::new((
            Mutex::new(CopySlotState { in_flight: 0, closed: false, panicked: false }),
            Condvar::new(),
        ));
        let shard = DiskCopyPool::global().assign_shard();
        let copy_fn = Arc::new(Mutex::new(run_copy));
        let submit_state = copy_state.clone();
        let submit_bell = copy_bell.clone();
        let submit_done = done_tx.clone();
        let copy_submit = Box::new(move |job: J| {
            {
                let mut s = submit_state.0.lock().unwrap_or_else(PoisonError::into_inner);
                if s.closed || s.panicked {
                    return false;
                }
                s.in_flight += 1;
            }
            let copy_fn = copy_fn.clone();
            let done_tx = submit_done.clone();
            let bell = submit_bell.clone();
            let state = submit_state.clone();
            shard.enqueue(Box::new(move |scratch| {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut f = copy_fn.lock().unwrap_or_else(PoisonError::into_inner);
                    (f)(scratch, job)
                }));
                match res {
                    Ok(output) => {
                        let tx = done_tx.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(tx) = tx.as_ref() {
                            let _ = tx.send(output);
                        }
                        drop(tx);
                        bell.ring();
                    }
                    Err(_) => {
                        // Drop `done_tx` before ringing `bell` so `try_recv_copy` immediately sees
                        // `Disconnected` when woken, matching the dedicated-thread exit order.
                        done_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
                        let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
                        s.panicked = true;
                        drop(s);
                        bell.ring();
                    }
                }
                let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
                s.in_flight = s.in_flight.saturating_sub(1);
                if s.in_flight == 0 {
                    state.1.notify_all();
                }
            }));
            true
        });

        let flush = Arc::new(FlushShared {
            state: Mutex::new(FlushState::default()),
            condvar: Condvar::new(),
            bell: flush_bell,
            wake_pool: OnceLock::new(),
            vq_bells: Mutex::new(Vec::new()),
        });
        let driver = Arc::new(FlushDriverImpl {
            shared: flush.clone(),
            run_flush: Mutex::new(run_flush),
            coalesce_window,
            idle_shrink_delay,
        });
        let weak_driver = Arc::downgrade(&driver);
        let _ = flush.wake_pool.set(Arc::new(move || {
            if let Some(drv) = weak_driver.upgrade() {
                drv.schedule();
            }
        }));

        Ok(Self {
            copy_submit,
            copy_state,
            copy_done: done_rx,
            copy_bell,
            flush,
            _flush_driver: driver,
        })
    }

    fn flush_shared(&self) -> Arc<FlushShared<B>> {
        self.flush.clone()
    }

    fn submit_copy(&self, job: J) -> bool {
        (self.copy_submit)(job)
    }

    fn try_recv_copy(&self) -> Result<(O, Vec<Range<u64>>), TryRecvError> {
        self.copy_done.try_recv()
    }

    fn take_buf(&self, min_cap: usize) -> Vec<u8> {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut buf) = s.buf_pool.pop() {
            s.buf_pool_cap = s.buf_pool_cap.saturating_sub(buf.capacity());
            if buf.capacity() < min_cap {
                buf.reserve(min_cap - buf.len());
            }
            buf
        } else {
            Vec::with_capacity(min_cap)
        }
    }

    fn recycle_buf(&self, buf: Vec<u8>) {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pool_cap = s.buf_pool_cap;
        recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, buf);
        s.buf_pool_cap = pool_cap;
    }

    /// Enqueues `commit` for asynchronous coalesced flushing. Returns `Ok(false)` (recycling
    /// `commit.bytes`) if `commit.disk_id` has already failed, or `Err` if the flush worker
    /// panicked, so `commit_disk` never acknowledges a snapshot that would be discarded (review
    /// 325).
    fn enqueue(&self, commit: QueuedCommit<B>) -> Result<bool, String> {
        self.enqueue_at(commit, Instant::now())
    }

    fn enqueue_at(&self, commit: QueuedCommit<B>, enqueued_at: Instant) -> Result<bool, String> {
        let should_schedule = {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            if s.panicked {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, commit.bytes);
                s.buf_pool_cap = pool_cap;
                return Err("disk commit worker panicked".into());
            }
            if s.failed_disks.contains(&commit.disk_id)
                || s.reject_new_enqueues.contains(&commit.disk_id)
            {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, commit.bytes);
                s.buf_pool_cap = pool_cap;
                return Ok(false);
            }
            let seq = s.next_seq;
            s.next_seq = s.next_seq.saturating_add(1);
            s.enqueued_seq.insert(commit.disk_id, seq);
            s.queued_bytes = s.queued_bytes.saturating_add(commit.bytes.len());
            let is_partial = !commit.flush;
            s.update_cached_discards_on_enqueue(commit.disk_id, &commit.discards, &commit.slices);
            s.queue.push_back((commit, enqueued_at, seq, false));
            is_partial
                || s.urgent_flush > 0
                || s.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
                || s.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
                || s.queue.len() == 1
        };
        if should_schedule {
            self.flush.notify_pool();
        }
        Ok(true)
    }

    /// Aborts ONLY the incomplete trailing partial multi-chunk commit for `disk_id` after a
    /// guest-memory copy error while preserving every earlier acknowledged `flush: true` commit
    /// ahead of it in `queue` (review 857 #5005). Refuses all subsequent new enqueues for
    /// `disk_id`, and enqueues an `abort_staged` sentinel whenever an earlier chunk of the
    /// aborted commit already staged (or is currently staging) into `BlockDevice`.
    fn abort_partial_commit(&self, disk_id: u64, blocks: B, err: String) {
        let should_schedule = {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.reject_new_enqueues.insert(disk_id);
            let entry = s.outcomes.entry(disk_id).or_default();
            if entry.error.is_none() {
                entry.error = Some(err);
            }
            let last_complete_pos = s
                .queue
                .iter()
                .enumerate()
                .rev()
                .find(|(_, (c, _, _, _))| c.disk_id == disk_id && c.flush)
                .map(|(i, _)| i);
            let mut kept = std::collections::VecDeque::with_capacity(s.queue.len());
            let mut pool_cap = s.buf_pool_cap;
            let mut idx = 0usize;
            while let Some((item, enqueued_at, seq, urgent)) = s.queue.pop_front() {
                let drop_partial = item.disk_id == disk_id
                    && !item.flush
                    && !item.abort_staged
                    && last_complete_pos.is_none_or(|limit| idx > limit);
                idx += 1;
                if drop_partial {
                    s.queued_bytes = s.queued_bytes.saturating_sub(item.bytes.len());
                    if urgent {
                        s.urgent_queued = s.urgent_queued.saturating_sub(1);
                    }
                    recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, item.bytes);
                } else {
                    kept.push_back((item, enqueued_at, seq, urgent));
                }
            }
            s.buf_pool_cap = pool_cap;
            s.queue = kept;
            let partial_started = !s.failed_disks.contains(&disk_id)
                && (s.unflushed_group.contains_key(&disk_id)
                    || (s.in_flight == Some(disk_id) && !s.in_flight_flushes));
            if partial_started {
                let seq = s.next_seq;
                s.next_seq = s.next_seq.saturating_add(1);
                s.queue.push_back((
                    QueuedCommit {
                        disk_id,
                        blocks,
                        discards: Vec::new(),
                        slices: Vec::new(),
                        bytes: Vec::new(),
                        flush: false,
                        abort_staged: true,
                    },
                    Instant::now(),
                    seq,
                    false,
                ));
            }
            s.recompute_cached_pending_discards(disk_id);
            self.flush.condvar.notify_all();
            partial_started || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        };
        self.flush.ring_all();
        if should_schedule {
            self.flush.notify_pool();
        }
    }

    fn take_outcome(&self, disk_id: u64) -> Result<Option<DiskOutcome>, String> {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked {
            return Err("disk commit worker panicked".into());
        }
        Ok(s.outcomes.remove(&disk_id))
    }

    /// Releases per-disk failure/outcome tracking for a detached disk ID so repeated attach/fail/
    /// detach cycles do not accumulate stale IDs (board 15531, review 343).
    fn forget_disk(&self, disk_id: u64) {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.failed_disks.remove(&disk_id);
        s.reject_new_enqueues.remove(&disk_id);
        s.unflushed_group.remove(&disk_id);
        s.cached_pending_discards.remove(&disk_id);
        s.outcomes.remove(&disk_id);
        s.enqueued_seq.remove(&disk_id);
        s.flushed_seq.remove(&disk_id);
        s.fast_wal_batchers.remove(&disk_id);
    }

    fn has_pending(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id)
            || s.unflushed_group.contains_key(&disk_id)
            || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
    }

    fn has_queued_or_inflight(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id) || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
    }

    fn has_in_flight(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id)
    }

    fn pending_ranges(&self, disk_id: u64) -> Vec<Range<u64>> {
        let mut ranges: Vec<Range<u64>> = Vec::new();
        {
            let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(group) = s.unflushed_group.get(&disk_id) {
                ranges.extend(group.ranges.iter().cloned());
            }
            if s.in_flight == Some(disk_id) {
                ranges.extend(s.in_flight_ranges.iter().cloned());
            }
            for (c, _, _, _) in &s.queue {
                if c.disk_id == disk_id {
                    for r in &c.discards {
                        if !r.is_empty() {
                            ranges.push(r.clone());
                        }
                    }
                    for &(at, len) in &c.slices {
                        if len > 0 {
                            ranges.push(at..at.saturating_add(len as u64));
                        }
                    }
                }
            }
        }
        merge_ranges_in_place(&mut ranges);
        ranges
    }

    /// Returns precomputed sorted, disjoint byte ranges that have been committed via `Ordered`
    /// discard commits in `CommitWorker` and not yet durably flushed to `BlockDevice` (net of any
    /// subsequent queued/in-flight writes; board 16673, review 857 #5009). O(1) under the flush
    /// mutex (`None` when no discards are pending; `Some(Arc)` clone otherwise).
    fn pending_discards(&self, disk_id: u64) -> Option<Arc<[Range<u64>]>> {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.cached_pending_discards.get(&disk_id).cloned()
    }

    fn drain_blocking(&self) {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.panicked && (s.in_flight.is_some() || !s.queue.is_empty()) {
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
            drop(s);
            self.flush.notify_pool();
            s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            while !s.panicked && (s.in_flight.is_some() || !s.queue.is_empty()) {
                s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
            }
            s.urgent_flush = s.urgent_flush.saturating_sub(1);
        }
    }
    /// Marks the flush worker closed and waits for every queued complete commit to flush AND every
    /// already-staged partial prefix (`unflushed_group`) to roll back via `abort_staged` (review
    /// 858 #5014).
    fn close_and_drain_blocking(&self) {
        {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
        }
        self.flush.notify_pool();
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !s.panicked
            && (s.worker_active
                || s.in_flight.is_some()
                || !s.queue.is_empty()
                || !s.unflushed_group.is_empty())
        {
            s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        s.urgent_flush = s.urgent_flush.saturating_sub(1);
    }
}

#[cfg(target_os = "linux")]
impl<J, O, B> Drop for CommitWorker<J, O, B> {
    fn drop(&mut self) {
        // Wait for any in-flight copy task for this VM first (after `Vm::drop` shut down the
        // socket and `filling` closed the userfaultfd), then mark closed and drain every
        // already-snapshotted `Ordered` commit (and abort any orphaned staged prefix) on
        // `DiskFlushPool` before `Vm` drops (review 858 #5014).
        {
            let mut s = self.copy_state.0.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            while s.in_flight > 0 {
                s = self.copy_state.1.wait(s).unwrap_or_else(PoisonError::into_inner);
            }
        }
        {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
        }
        self.flush.notify_pool();
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !s.panicked
            && (s.worker_active
                || s.in_flight.is_some()
                || !s.queue.is_empty()
                || !s.unflushed_group.is_empty())
        {
            s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        s.buf_pool.clear();
        s.buf_pool.shrink_to_fit();
        s.buf_pool_cap = 0;
    }
}

/// Snapshots `runs` from `peer` at `base` into `buf` via `process_vm_readv`, returning
/// `(slices, buf, read_ns)` for asynchronous coalesced flushing (board 15487).
#[cfg(target_os = "linux")]
fn read_runs_snapshot(
    peer: &Peer,
    base: u64,
    runs: &[Range<u64>],
    mut buf: Vec<u8>,
) -> Result<(Vec<(u64, usize)>, Vec<u8>, u64), String> {
    #[cfg(test)]
    test_hooks::wait_disk_copy_snapshot_gate(base, runs);
    const MAX_IOV: usize = 64;
    let total_bytes: usize =
        runs.iter().map(|run| (run.end - run.start) as usize).fold(0usize, usize::saturating_add);
    buf.resize(total_bytes, 0);
    let mut slices = Vec::with_capacity(runs.len());
    let mut remote = [(0u64, 0usize); MAX_IOV];
    let mut remote_len = 0usize;
    let mut off = 0usize;
    let mut batch_start = 0usize;
    let mut read_ns = 0u64;
    for run in runs {
        let len = (run.end - run.start) as usize;
        slices.push((run.start, len));
        remote[remote_len] = (base + run.start, len);
        remote_len += 1;
        off += len;
        if remote_len == MAX_IOV {
            let t = Instant::now();
            peer.read_vectored(&remote[..remote_len], &mut buf[batch_start..off])
                .map_err(|err| format!("reading its memory ({remote_len} runs): {err}"))?;
            read_ns += t.elapsed().as_nanos() as u64;
            remote_len = 0;
            batch_start = off;
        }
    }
    if remote_len > 0 {
        let t = Instant::now();
        peer.read_vectored(&remote[..remote_len], &mut buf[batch_start..off])
            .map_err(|err| format!("reading its memory ({remote_len} runs): {err}"))?;
        read_ns += t.elapsed().as_nanos() as u64;
    }
    Ok((slices, buf, read_ns))
}

/// Verifies candidate victim nodes for `F_DISK` private-page reclaim on [`DiskReclaimPool`]:
/// scans private runs via `pagemap::private_runs`, reads live pages via `process_vm_readv` and
/// committed pages via `BlockDevice::read_no_fill` in coalesced chunks up to
/// [`RECLAIM_VERIFY_CHUNK`] (2 MiB, matching `block_device`'s `TRANSFER_PIECE` extent-coalescing
/// unit) across contiguous nodes, and compares against the committed image accounting for
/// `pending_discards` (board 15781, board 16619).
#[cfg(target_os = "linux")]
fn verify_reclaim_candidates(
    peer: &Peer,
    blocks: &CellBlocks,
    base: u64,
    chosen: Vec<(u64, u64, u64, u64)>,
    pending_discards: &[Range<u64>],
    live_buf: &mut Vec<u8>,
    committed_buf: &mut Vec<u8>,
) -> Result<ReclaimVerified, String> {
    #[cfg(test)]
    test_hooks::wait_reclaim_verify_gate(base);
    let pagemap = peer.pagemap().map_err(|err| format!("its pagemap: {err}"))?;
    let mut clean = Vec::with_capacity(chosen.len());
    let mut modified = Vec::new();
    let mut node_modified = Vec::new();
    // Coalesce `PAGEMAP_SCAN`, `process_vm_readv`, and `BlockDevice::read_no_fill` across
    // contiguous `chosen` nodes (sorted ascending by node) instead of issuing one ioctl + read +
    // decompression per 64 KiB node (board 15790, board 16619).
    let mut i = 0usize;
    while i < chosen.len() {
        let span_start = chosen[i].1;
        let mut j = i + 1;
        while j < chosen.len() && chosen[j - 1].2 == chosen[j].1 {
            j += 1;
        }
        let span = &chosen[i..j];
        let span_end = span[span.len() - 1].2;
        let span_va_start = base + span_start;
        let span_va_end = base + span_end;
        let priv_runs =
            pagemap::private_runs(&pagemap, span_va_start, span_va_end).map_err(|err| {
                format!("scanning reclaim span {span_start:#x}..{span_end:#x}: {err}")
            })?;
        node_modified.clear();
        node_modified.resize(span.len(), false);
        let mut node_idx = 0usize;
        for run in priv_runs {
            let run_start = run.start.max(span_va_start);
            let run_end = run.end.min(span_va_end);
            let mut chunk_va = run_start;
            while chunk_va < run_end {
                while node_idx < span.len() && base + span[node_idx].2 <= chunk_va {
                    node_idx += 1;
                }
                if node_idx >= span.len() {
                    break;
                }
                let chunk_end = chunk_va.saturating_add(RECLAIM_VERIFY_CHUNK).min(run_end);
                // If the entire chunk falls inside a single node already proven modified by an
                // earlier run/chunk, skip redundant guest and storage reads for that node.
                if node_modified[node_idx] && base + span[node_idx].2 >= chunk_end {
                    chunk_va = chunk_end;
                    continue;
                }
                let len = (chunk_end - chunk_va) as usize;
                if live_buf.len() < len {
                    live_buf.resize(len, 0);
                }
                if committed_buf.len() < len {
                    committed_buf.resize(len, 0);
                }
                peer.read(chunk_va, &mut live_buf[..len])
                    .map_err(|err| format!("reading reclaim {chunk_va:#x}: {err}"))?;
                let off = chunk_va - base;
                let read = blocks
                    .read_no_fill(off, &mut committed_buf[..len])
                    .map_err(|err| format!("reading committed {off:#x}: {err:#}"))?;
                zero_discarded_bytes(off, &mut committed_buf[..read.min(len)], pending_discards);
                let mut k = node_idx;
                while k < span.len() && base + span[k].1 < chunk_end {
                    if !node_modified[k] {
                        let ov_start = chunk_va.max(base + span[k].1);
                        let ov_end = chunk_end.min(base + span[k].2);
                        let rel_start = (ov_start - chunk_va) as usize;
                        let rel_end = (ov_end - chunk_va) as usize;
                        if read < rel_end
                            || live_buf[rel_start..rel_end] != committed_buf[rel_start..rel_end]
                        {
                            node_modified[k] = true;
                        }
                    }
                    k += 1;
                }
                chunk_va = chunk_end;
            }
        }
        for (idx, &item @ (node, start, end, _)) in span.iter().enumerate() {
            if node_modified[idx] {
                modified.push((node, start..end));
            } else {
                clean.push(item);
            }
        }
        i = j;
    }
    Ok(ReclaimVerified { clean, modified })
}

/// Sorts and merges overlapping or adjacent byte ranges in place.
#[cfg(target_os = "linux")]
fn merge_ranges_in_place(ranges: &mut Vec<Range<u64>>) {
    if ranges.len() <= 1 {
        if ranges.first().is_some_and(Range::is_empty) {
            ranges.clear();
        }
        return;
    }
    ranges.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if r.is_empty() {
            continue;
        }
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *ranges = merged;
}

/// Unions `add` into sorted, disjoint `dst` in O(dst.len() + add.len()) when both slices are
/// already sorted and disjoint, falling back to a single sort-merge otherwise (review 857 #5009).
#[cfg(target_os = "linux")]
fn union_ranges_bulk(dst: &mut Vec<Range<u64>>, add: &[Range<u64>]) {
    if add.is_empty() {
        return;
    }
    let sorted_disjoint = |rs: &[Range<u64>]| {
        rs.iter().all(|r| r.start < r.end) && rs.windows(2).all(|w| w[0].end < w[1].start)
    };
    if sorted_disjoint(dst) && sorted_disjoint(add) {
        let mut merged = Vec::with_capacity(dst.len() + add.len());
        let (mut i, mut j) = (0usize, 0usize);
        let push = |out: &mut Vec<Range<u64>>, r: Range<u64>| match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        };
        while i < dst.len() && j < add.len() {
            if dst[i].start <= add[j].start {
                push(&mut merged, dst[i].clone());
                i += 1;
            } else {
                push(&mut merged, add[j].clone());
                j += 1;
            }
        }
        while i < dst.len() {
            push(&mut merged, dst[i].clone());
            i += 1;
        }
        while j < add.len() {
            push(&mut merged, add[j].clone());
            j += 1;
        }
        *dst = merged;
    } else {
        dst.extend(add.iter().filter(|r| r.start < r.end).cloned());
        merge_ranges_in_place(dst);
    }
}

/// Subtracts `sub` ranges from sorted, disjoint `dst` in O(dst.len() + sub.len()) when `sub` is
/// sorted (review 857 #5009).
#[cfg(target_os = "linux")]
fn subtract_ranges_bulk(dst: &mut Vec<Range<u64>>, sub: &[Range<u64>]) {
    if dst.is_empty() || sub.is_empty() {
        return;
    }
    let sorted_sub: std::borrow::Cow<'_, [Range<u64>]> =
        if sub.windows(2).all(|w| w[0].start <= w[1].start) {
            std::borrow::Cow::Borrowed(sub)
        } else {
            let mut v: Vec<Range<u64>> = sub.iter().filter(|r| r.start < r.end).cloned().collect();
            merge_ranges_in_place(&mut v);
            std::borrow::Cow::Owned(v)
        };
    // Fast-path O(1) skip when every subtracted range begins at or after the highest discard end
    // (common for later monotonically increasing chunks of a streamed commit; review 858 #5018).
    if let (Some(first_sub), Some(last_dst)) = (sorted_sub.first(), dst.last())
        && first_sub.start >= last_dst.end
    {
        return;
    }
    let mut out = Vec::with_capacity(dst.len());
    let mut j = 0usize;
    for r in dst.iter() {
        if r.start >= r.end {
            continue;
        }
        let mut cur = r.start;
        while j < sorted_sub.len() && sorted_sub[j].end <= cur {
            j += 1;
        }
        let mut k = j;
        while k < sorted_sub.len() && sorted_sub[k].start < r.end {
            let s = &sorted_sub[k];
            if s.start >= s.end {
                k += 1;
                continue;
            }
            if s.start > cur {
                out.push(cur..s.start);
            }
            if s.end >= r.end {
                cur = r.end;
                break;
            }
            cur = cur.max(s.end);
            k += 1;
        }
        if cur < r.end {
            out.push(cur..r.end);
        }
    }
    *dst = out;
}

/// Splits sorted, disjoint, page-aligned `runs` into chunks whose total byte length is at most
/// `max_chunk_bytes` (aligned to `page_size`) so arbitrarily large `Ordered` commits stream
/// through `CommitWorker` within bounded memory and flush atomically in one `BlockDevice::flush()`
/// (board 16673).
#[cfg(target_os = "linux")]
fn split_runs_into_chunks(runs: &[Range<u64>], max_chunk_bytes: u64) -> Vec<Vec<Range<u64>>> {
    let cap = max_chunk_bytes.max(page_size());
    let mut chunks: Vec<Vec<Range<u64>>> = Vec::new();
    let mut cur: Vec<Range<u64>> = Vec::new();
    let mut cur_bytes = 0u64;
    for r in runs {
        let mut at = r.start;
        while at < r.end {
            let room = cap - cur_bytes;
            if room == 0 {
                chunks.push(std::mem::take(&mut cur));
                cur_bytes = 0;
                continue;
            }
            let take = (r.end - at).min(room);
            cur.push(at..at + take);
            cur_bytes += take;
            at += take;
            if cur_bytes == cap {
                chunks.push(std::mem::take(&mut cur));
                cur_bytes = 0;
            }
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

/// Writes a contiguous sub-slice of discard-free [`QueuedCommit`]s into `blocks`, coalescing
/// overwritten pages across multiple commits up to `PERSIST_CHUNK`.
#[cfg(target_os = "linux")]
fn write_coalesced_commits(
    blocks: &CellBlocks,
    commits: &[QueuedCommit<CellBlocks>],
    coalesce_buf: &mut Vec<u8>,
    ps: u64,
) -> Result<(), String> {
    if commits.is_empty() {
        return Ok(());
    }
    let ps_usize = ps as usize;
    if commits.len() == 1 {
        let commit = &commits[0];
        let mut off = 0usize;
        for &(at, len) in &commit.slices {
            write_pages(blocks, at, &commit.bytes[off..off + len], ps)?;
            off += len;
        }
        return Ok(());
    }
    let mut latest: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for (bi, commit) in commits.iter().enumerate() {
        let mut off = 0usize;
        for &(at, len) in &commit.slices {
            for p in (0..len).step_by(ps_usize) {
                latest.insert(at + p as u64, (bi, off + p));
            }
            off += len;
        }
    }
    coalesce_buf.clear();
    let mut run_start = 0u64;
    let mut run_end = 0u64;
    for (disk_off, (bi, byte_off)) in latest {
        if !coalesce_buf.is_empty()
            && (disk_off != run_end || coalesce_buf.len() + ps_usize > PERSIST_CHUNK)
        {
            write_pages(blocks, run_start, coalesce_buf, ps)?;
            coalesce_buf.clear();
        }
        if coalesce_buf.is_empty() {
            run_start = disk_off;
            run_end = disk_off;
        }
        let Some(page) = commits[bi].bytes.get(byte_off..byte_off.saturating_add(ps_usize)) else {
            return Err(format!(
                "disk commit batch entry {bi} short page at {byte_off} (len {}, page {ps_usize})",
                commits[bi].bytes.len()
            ));
        };
        coalesce_buf.extend_from_slice(page);
        run_end += ps;
    }
    if !coalesce_buf.is_empty() {
        write_pages(blocks, run_start, coalesce_buf, ps)?;
        coalesce_buf.clear();
    }
    Ok(())
}

/// Coalesces `batch` of FIFO-ordered [`QueuedCommit`]s for one disk (applying any per-commit
/// `discards` in exact FIFO order before that commit's writes, and merging adjacent writes up to
/// `PERSIST_CHUNK`), staging non-final chunks via [`BlockDevice::stage`] to bound dirty daemon RAM
/// and flushing `BlockDevice` once at the end iff the final entry has `flush == true` (board
/// 15487, board 16673, review 857 #5005, #5007).
#[cfg(target_os = "linux")]
fn flush_queued_batch(
    batch: &[QueuedCommit<CellBlocks>],
    coalesce_buf: &mut Vec<u8>,
) -> Result<DiskStats, String> {
    if batch.is_empty() {
        return Ok(DiskStats::default());
    }
    let blocks = &batch[0].blocks;
    #[cfg(test)]
    test_hooks::wait_disk_flush_batch_gate(Arc::as_ptr(blocks.cell()) as usize);
    if batch.len() == 1 && batch[0].abort_staged {
        blocks.abort_staged().map_err(|err| format!("aborting staged disk commit: {err:#}"))?;
        return Ok(DiskStats::default());
    }
    let ps = page_size();
    let should_flush = batch.last().is_some_and(|c| c.flush);
    let t_write = Instant::now();
    let write_res: Result<(), String> = (|| {
        let mut seg_start = 0usize;
        for (i, commit) in batch.iter().enumerate() {
            if commit.discards.is_empty() {
                continue;
            }
            write_coalesced_commits(blocks, &batch[seg_start..i], coalesce_buf, ps)?;
            for range in &commit.discards {
                blocks
                    .discard(range.start, range.end - range.start)
                    .map_err(|err| format!("discarding {range:#x?} on disk: {err:#}"))?;
            }
            let mut off = 0usize;
            for &(at, len) in &commit.slices {
                write_pages(blocks, at, &commit.bytes[off..off + len], ps)?;
                off += len;
            }
            seg_start = i + 1;
        }
        write_coalesced_commits(blocks, &batch[seg_start..], coalesce_buf, ps)
    })();
    if let Err(err) = write_res {
        let _ = blocks.abort_staged();
        return Err(err);
    }
    if !should_flush {
        if let Err(err) = blocks.stage().map_err(|err| format!("staging its image: {err:#}")) {
            let _ = blocks.abort_staged();
            return Err(err);
        }
        let write_ns = t_write.elapsed().as_nanos() as u64;
        return Ok(DiskStats { write_ns, flush_ns: 0, ..DiskStats::default() });
    }
    let write_ns = t_write.elapsed().as_nanos() as u64;
    let flush_before = blocks.flush_stats();
    let t_flush = Instant::now();
    blocks.flush().map_err(|err| format!("committing its image: {err:#}"))?;
    let flush_ns = t_flush.elapsed().as_nanos() as u64;
    let flush_delta = blocks.flush_stats().saturating_sub(flush_before);
    crate::metrics::record_disk_flush_phases(write_ns, flush_ns, flush_delta);
    Ok(DiskStats { write_ns, flush_ns, ..DiskStats::default() })
}

/// Reads `runs` from `peer` at `base`, writes them into `blocks` (all-zero pages as holes), and
/// commits `blocks`, reusing `buf` across commits.
#[cfg(target_os = "linux")]
fn commit_runs(
    peer: &Peer,
    buf: &mut Vec<u8>,
    blocks: &BlockDevice,
    base: u64,
    runs: &[Range<u64>],
    discards: &[Range<u64>],
    wp_ns: u64,
) -> Result<DiskStats, String> {
    const MAX_IOV: usize = 64;
    let ps = page_size();
    let total_bytes: usize =
        runs.iter().map(|run| (run.end - run.start) as usize).fold(0usize, usize::saturating_add);
    let need = total_bytes.min(PERSIST_CHUNK);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let (mut pages, mut read_ns, mut write_ns) = (0u64, 0u64, 0u64);
    if !discards.is_empty() {
        let t = Instant::now();
        for range in discards {
            blocks
                .discard(range.start, range.end - range.start)
                .map_err(|err| format!("discarding {range:#x?} on disk: {err:#}"))?;
        }
        write_ns += t.elapsed().as_nanos() as u64;
    }
    let mut remote: Vec<(u64, usize)> = Vec::with_capacity(runs.len().min(MAX_IOV));
    let mut slices: Vec<(u64, usize)> = Vec::with_capacity(runs.len().min(MAX_IOV));
    let mut batch_len = 0usize;

    let flush_batch = |remote: &mut Vec<(u64, usize)>,
                       slices: &mut Vec<(u64, usize)>,
                       batch_len: &mut usize,
                       buf: &mut [u8],
                       read_ns: &mut u64,
                       write_ns: &mut u64|
     -> Result<(), String> {
        if *batch_len == 0 {
            return Ok(());
        }
        let bytes = &mut buf[..*batch_len];
        let t = Instant::now();
        peer.read_vectored(remote, bytes)
            .map_err(|err| format!("reading its memory ({} runs): {err}", remote.len()))?;
        *read_ns += t.elapsed().as_nanos() as u64;
        let t = Instant::now();
        let mut off = 0usize;
        for &(at, len) in slices.iter() {
            write_pages(blocks, at, &bytes[off..off + len], ps)?;
            off += len;
        }
        *write_ns += t.elapsed().as_nanos() as u64;
        remote.clear();
        slices.clear();
        *batch_len = 0;
        Ok(())
    };

    for run in runs {
        pages += (run.end - run.start) / ps;
        let mut at = run.start;
        while at < run.end {
            let chunk = ((run.end - at) as usize).min(PERSIST_CHUNK - batch_len);
            if chunk == 0 || remote.len() >= MAX_IOV {
                flush_batch(
                    &mut remote,
                    &mut slices,
                    &mut batch_len,
                    buf,
                    &mut read_ns,
                    &mut write_ns,
                )?;
                continue;
            }
            remote.push((base + at, chunk));
            slices.push((at, chunk));
            batch_len += chunk;
            at += chunk as u64;
            if batch_len == PERSIST_CHUNK || remote.len() == MAX_IOV {
                flush_batch(
                    &mut remote,
                    &mut slices,
                    &mut batch_len,
                    buf,
                    &mut read_ns,
                    &mut write_ns,
                )?;
            }
        }
    }
    flush_batch(&mut remote, &mut slices, &mut batch_len, buf, &mut read_ns, &mut write_ns)?;
    let flush_before = blocks.flush_stats();
    let t = Instant::now();
    blocks.flush().map_err(|err| format!("committing its image: {err:#}"))?;
    let flush_ns = t.elapsed().as_nanos() as u64;
    let flush_delta = blocks.flush_stats().saturating_sub(flush_before);
    crate::metrics::record_disk_commit(pages * ps, wp_ns, read_ns, write_ns, flush_ns);
    crate::metrics::record_disk_flush(flush_delta);
    Ok(DiskStats {
        commits: 1,
        pages,
        wp_faults: 0,
        wp_ns,
        read_ns,
        write_ns,
        flush_ns,
        ..DiskStats::default()
    })
}

/// The connection of the VM process `listener` listens for, which must come before `deadline`, the
/// daemon not draining meanwhile: so that a listening no VM process came to holds its memory cell
/// no longer.
fn accept_within(
    listener: &UnixListener,
    deadline: Instant,
    within: Duration,
    daemon: &crate::Daemon,
    cancel: Option<&AtomicBool>,
) -> Result<UnixStream, String> {
    let mut poll = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("memory listener cancelled before VM connected".into());
        }
        if crate::drain::draining(daemon) {
            return Err("the daemon drains".into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no VM process connected within {within:?}"));
        }
        let wait = left.min(Duration::from_millis(50)).as_millis() as i32;
        // SAFETY: Polls the listener's descriptor, which it holds.
        if unsafe { libc::poll(&mut poll, 1, wait) } > 0 {
            let (stream, _) = listener.accept().map_err(|err| format!("accepting: {err}"))?;
            return Ok(stream);
        }
    }
}

/// Checks that the daemon is not draining and `deadline` has not elapsed yet.
fn check_within(deadline: Instant, within: Duration, daemon: &crate::Daemon) -> Result<(), String> {
    if crate::drain::draining(daemon) {
        return Err("the daemon drains".into());
    }
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(format!("VM handshake timed out after {within:?}"));
    }
    Ok(())
}

/// Waits until `stream` is ready for `events`, aborting promptly if `deadline` expires or the
/// daemon begins draining (board 15085, review 281 #1609, review 283 #1636).
fn poll_stream_within(
    stream: &UnixStream,
    events: libc::c_short,
    deadline: Instant,
    within: Duration,
    daemon: &crate::Daemon,
) -> Result<(), String> {
    let mut poll = libc::pollfd { fd: stream.as_raw_fd(), events, revents: 0 };
    loop {
        check_within(deadline, within, daemon)?;
        let left = deadline.saturating_duration_since(Instant::now());
        let wait = left.min(Duration::from_millis(50)).as_millis().max(1) as i32;
        // SAFETY: Polls `stream`'s descriptor, which it owns for the duration of the call.
        let rc = unsafe { libc::poll(&mut poll, 1, wait) };
        if rc > 0 {
            check_within(deadline, within, daemon)?;
            return Ok(());
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("polling VM socket: {err}"));
            }
        }
    }
}

/// Receives a framed message from `stream` before `deadline`, preserving partial progress across
/// `WouldBlock` via `MSG_DONTWAIT` while strictly enforcing `deadline` and daemon drain checks on
/// every syscall step (board 15085, review 281 #1609, review 283 #1636).
fn recv_within<T: serde::de::DeserializeOwned + protocol::Message>(
    stream: &UnixStream,
    deadline: Instant,
    within: Duration,
    daemon: &crate::Daemon,
) -> Result<(T, Vec<File>), String> {
    protocol::recv_nonblocking::<T>(stream, |need_poll| {
        if need_poll {
            poll_stream_within(stream, libc::POLLIN, deadline, within, daemon)
        } else {
            check_within(deadline, within, daemon)
        }
    })
}

/// Sends a framed message on `stream` before `deadline`, preserving partial progress across
/// `WouldBlock` via `MSG_DONTWAIT` while strictly enforcing `deadline` and daemon drain checks on
/// every syscall step (board 15085, review 281 #1609 & #1610, review 283 #1636).
fn send_within<T: serde::Serialize + protocol::Message>(
    stream: &UnixStream,
    msg: &T,
    fds: &[RawFd],
    deadline: Instant,
    within: Duration,
    daemon: &crate::Daemon,
) -> Result<(), String> {
    protocol::send_nonblocking(stream, msg, fds, |need_poll| {
        if need_poll {
            poll_stream_within(stream, libc::POLLOUT, deadline, within, daemon)
        } else {
            check_within(deadline, within, daemon)
        }
    })
}

/// Validates that `fd` is a Linux `eventfd` (via `/proc/self/fd/<fd>`) and sets `O_NONBLOCK`
/// so reads/writes can never block indefinitely.
#[cfg(target_os = "linux")]
fn validate_and_prepare_eventfd(fd: &File, label: &str) -> Result<(), String> {
    let raw = fd.as_raw_fd();
    let target = std::fs::read_link(format!("/proc/self/fd/{raw}"))
        .map_err(|err| format!("inspecting {label}: {err}"))?;
    if target.as_os_str() != "anon_inode:[eventfd]" {
        return Err(format!("{label} is not an eventfd ({})", target.display()));
    }
    // SAFETY: Queries and updates `O_NONBLOCK` on our owned eventfd descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!("checking {label} flags: {}", std::io::Error::last_os_error()));
    }
    if flags & libc::O_NONBLOCK == 0 {
        // SAFETY: Sets `O_NONBLOCK` on our owned eventfd descriptor.
        if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(format!(
                "setting {label} non-blocking: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Translates `[gpa, gpa + len)` within validated non-pmem guest RAM spans into a host virtual
/// address (checked arithmetic, no wrap or split across regions).
#[cfg(target_os = "linux")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn translate_ram_gpa(spans: &[RamSpan], gpa: u64, len: u64) -> Option<u64> {
    if len == 0 {
        return None;
    }
    let end = gpa.checked_add(len)?;
    for span in spans {
        let span_end = span.gpa.checked_add(span.len)?;
        if gpa >= span.gpa && end <= span_end {
            let off = gpa.checked_sub(span.gpa)?;
            return span.hva.checked_add(off);
        }
    }
    None
}

/// Drains an `eventfd` counter via `preadv2(..., -1, RWF_NOWAIT)`, which enforces kernel-atomic
/// `IOCB_NOWAIT` in Linux's `eventfd_read` even if a hostile peer cleared `O_NONBLOCK` on the
/// shared open file description.
#[cfg(target_os = "linux")]
fn drain_eventfd_nowait(fd: RawFd) -> Result<(), String> {
    let mut count = 0u64;
    let iov = libc::iovec { iov_base: (&mut count as *mut u64).cast(), iov_len: 8 };
    // SAFETY: Single 8-byte `preadv2` with `RWF_NOWAIT` on our owned eventfd descriptor.
    let rc = unsafe { libc::preadv2(fd, &iov, 1, -1, libc::RWF_NOWAIT) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock
            && err.kind() != std::io::ErrorKind::Interrupted
        {
            return Err(format!("reading kick eventfd: {err}"));
        }
    }
    Ok(())
}

/// Signals an `eventfd` by writing `1u64` without blocking when already saturated: checks `POLLOUT`
/// with timeout 0 first (`POLLOUT` is set iff the eventfd counter is `< u64::MAX - 1`; if
/// `!POLLOUT`, a notification is already pending).
#[cfg(target_os = "linux")]
fn signal_eventfd_nonblocking(fd: RawFd) -> Result<(), String> {
    let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: Non-blocking readiness check on our owned eventfd descriptor.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc < 0 {
        return Err(format!("polling eventfd: {}", std::io::Error::last_os_error()));
    }
    if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return Err("eventfd reported POLLERR/POLLNVAL".into());
    }
    if (pfd.revents & libc::POLLOUT) == 0 {
        // Counter already saturated at `u64::MAX - 1`: notification is already pending.
        return Ok(());
    }
    let one = 1u64;
    // SAFETY: Writes 8-byte increment to our eventfd verified ready for POLLOUT.
    let wrc = unsafe { libc::write(fd, (&one as *const u64).cast(), 8) };
    if wrc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(format!("writing eventfd: {err}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct CommitVqWorkerConfig {
    region_index: usize,
    peer: Peer,
    ram_spans: Vec<RamSpan>,
    kick_fd: File,
    call_fd: File,
    size: u16,
    desc_hva: u64,
    avail_hva: u64,
    used_hva: u64,
    next_avail: u16,
    next_used: u16,
    ctrl_rx: Receiver<VqWorkerCtrl>,
    ctrl_bell: Arc<Bell>,
    reply_bell: Arc<Bell>,
    slow_reply_bell: Arc<Bell>,
    vm_bell: Arc<Bell>,
    vq_slow_tx: mpsc::Sender<VqSlowCommit>,
    fast_path: Arc<Mutex<VqDiskFastPath>>,
    vq_broken: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    publish_gate: Arc<Mutex<bool>>,
}

/// Whether `commit_disk_at` may acknowledge a guest-tracked `Ordered` disk commit asynchronously
/// via [`CommitWorker`] before `FlushWorker` runs `blocks.flush()` (including commits carrying
/// `pending_discards` or larger than `MAX_ASYNC_DISK_COMMIT_BYTES`, which stream in bounded 4 MiB
/// chunks with atomic single-flush grouping; board 16673). Must be `false` whenever
/// `waits_for_fast_wal` is true (`Fsync::FastWal`, doc-29) so the guest never receives an ack
/// before Fast WAL durability, and `false` for `sync` (`COMMIT_UPLOADED`), quiesce/snapshot
/// (`!is_guest_runs`), or eager reclaim (`budget == 0`).
#[cfg(target_os = "linux")]
fn disk_commit_can_async(
    is_guest_runs: bool,
    sync: bool,
    waits_for_fast_wal: bool,
    budget: u64,
) -> bool {
    is_guest_runs && !sync && !waits_for_fast_wal && budget > 0
}

/// Evaluates whether a deferred `CommitVqWorker` completion for `(disk_id, target_seq)` is ready
/// to be published to the guest: `None` while the durable flush is still in flight, `Some(0)` once
/// durable, or `Some(EIO)` if the disk or flush worker failed.
#[cfg(target_os = "linux")]
fn poll_pending_vq_completion<B>(
    flush: &FlushShared<B>,
    disk_id: u64,
    target_seq: u64,
) -> Option<u32> {
    match flush.poll_flushed_seq(disk_id) {
        Ok(Ok(flushed)) if flushed >= target_seq => Some(0),
        Ok(Ok(_)) => None,
        Ok(Err(())) | Err(_) => Some(Errno::EIO.raw().cast_unsigned()),
    }
}

/// Dedicated per-queue worker thread for direct `F_DISK` `COMMIT_DIRTY` virtqueues
/// (`F_COMMIT_VQ`). Runs completely off the `Vm` UFFD thread so peer memory accesses can never
/// deadlock the fault handler, uses mm-pinned `/proc/<pid>/mem` (`Peer::write_mem`) so writes can
/// never target a recycled PID, and enforces explicit acquire/release ring ordering.
#[cfg(target_os = "linux")]
fn run_commit_vq_worker(mut cfg: CommitVqWorkerConfig) {
    const LARGE_DIRTY_CLAIM_BYTES: u64 = 4 << 20;
    /// Cap distinct dirty response pages tracked per sync interval (a normal guest uses 1 page)
    /// so a hostile guest rotating response GPAs cannot grow memory or overflow the 64 MiB frame.
    const MAX_DIRTY_RESP_PAGES: usize = 4096;

    struct PendingVqCompletion {
        head: u16,
        resp_info: Option<(u64, u64)>,
        disk_id: u64,
        target_seq: u64,
        flush: Arc<FlushShared>,
    }

    /// One in-flight slow-path `VqSlowCommit` forwarded to `Vm` (at most one per worker at a time
    /// so virtqueue ordering is preserved while `VqWorkerCtrl::Barrier` can still be answered
    /// without blocking on `ans_rx.recv()`; review 858 #5012).
    struct PendingVqSlowCompletion {
        head: u16,
        resp_info: Option<(u64, u64)>,
        ans_rx: Receiver<Result<(), Errno>>,
    }

    let ps = page_size();
    let desc_len = usize::from(cfg.size) * 16;
    let avail_ring_len = usize::from(cfg.size) * 2;
    let mut ring_and_desc_buf = vec![0u8; avail_ring_len + desc_len];
    let mut req_buf: Vec<u8> = Vec::new();
    let mut raw_runs: Vec<Range<u64>> = Vec::new();
    let mut norm_runs: Vec<Range<u64>> = Vec::new();
    let empty_extra: BTreeSet<u64> = BTreeSet::new();
    let mut dirty_resp_pages: BTreeSet<u64> = BTreeSet::new();
    let mut dirty_all = false;
    let mut last_resp_page: Option<u64> = None;
    let mut last_reclaim_bell: Option<Instant> = None;
    let mut broken_err: Option<VqDetachError> = None;
    let mut pending_durable: std::collections::VecDeque<PendingVqCompletion> =
        std::collections::VecDeque::new();
    let mut pending_slow: Option<PendingVqSlowCompletion> = None;
    let mut cached_vq_bell: Option<(usize, Arc<Bell>)> = None;

    let peer_io_err = |peer: &Peer, context: &str, err: std::io::Error| -> VqDetachError {
        if err.raw_os_error() == Some(libc::ESRCH) || peer.has_exited() {
            VqDetachError::PeerExited
        } else {
            VqDetachError::Broken(format!("{context}: {err}"))
        }
    };

    let write_vq_completion = |cfg: &mut CommitVqWorkerConfig,
                               dirty_resp_pages: &mut BTreeSet<u64>,
                               dirty_all: &mut bool,
                               last_resp_page: &mut Option<u64>,
                               head: u16,
                               status: u32,
                               resp_info: Option<(u64, u64)>|
     -> Result<(), VqDetachError> {
        let publish_stopped = cfg.publish_gate.lock().unwrap_or_else(PoisonError::into_inner);
        if *publish_stopped || cfg.stop_flag.load(Ordering::Acquire) {
            return Err(VqDetachError::Broken(
                "commit queue stopped before publishing completion".into(),
            ));
        }
        let used_slot = u64::from(cfg.next_used % cfg.size);
        let used_elem_hva = cfg.used_hva + 4 + used_slot * 8;
        let written_len = if resp_info.is_some() { 4u32 } else { 0u32 };
        let mut elem_bytes = [0u8; 8];
        elem_bytes[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem_bytes[4..8].copy_from_slice(&written_len.to_le_bytes());

        // Write response payload & used element via mm-pinned `/proc/<pid>/mem`, then Release
        // fence, then publish `used.idx`.
        if let Some((resp_gpa, resp_hva)) = resp_info {
            if !*dirty_all {
                let record_page = |p: u64,
                                   set: &mut BTreeSet<u64>,
                                   overflow: &mut bool,
                                   last: &mut Option<u64>| {
                    if *last != Some(p) {
                        if set.len() >= MAX_DIRTY_RESP_PAGES && !set.contains(&p) {
                            *overflow = true;
                            set.clear();
                            *last = None;
                        } else {
                            set.insert(p);
                            *last = Some(p);
                        }
                    }
                };
                let page = resp_gpa & !(ps - 1);
                record_page(page, dirty_resp_pages, dirty_all, last_resp_page);
                if !*dirty_all
                    && let Some(end_page) = resp_gpa.checked_add(3).map(|e| e & !(ps - 1))
                    && end_page != page
                {
                    record_page(end_page, dirty_resp_pages, dirty_all, last_resp_page);
                }
            }
            cfg.peer
                .write_mem(resp_hva, &status.to_le_bytes())
                .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue response", err))?;
        }
        cfg.peer
            .write_mem(used_elem_hva, &elem_bytes)
            .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue used elem", err))?;
        if cfg.stop_flag.load(Ordering::Acquire) {
            return Err(VqDetachError::Broken(
                "commit queue stopped before publishing used.idx".into(),
            ));
        }
        std::sync::atomic::fence(Ordering::Release);
        cfg.next_used = cfg.next_used.wrapping_add(1);
        cfg.peer
            .write_mem(cfg.used_hva + 2, &cfg.next_used.to_le_bytes())
            .map_err(|err| peer_io_err(&cfg.peer, "writing commit queue used.idx", err))?;
        Ok(())
    };

    let clone_vq_err = |err: &VqDetachError| -> VqDetachError {
        match err {
            VqDetachError::PeerExited => VqDetachError::PeerExited,
            VqDetachError::Broken(msg) => VqDetachError::Broken(msg.clone()),
        }
    };

    let vq_err_string = |err: VqDetachError| -> String {
        match err {
            VqDetachError::PeerExited => "peer process exited".to_owned(),
            VqDetachError::Broken(msg) => msg,
        }
    };

    let drain_ready_durable =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>|
         -> Result<(), VqDetachError> {
            if let Some(err) = broken_err.as_ref() {
                return Err(clone_vq_err(err));
            }
            let mut completed_any = false;
            let res = (|| -> Result<(), VqDetachError> {
                while let Some(front) = pending_durable.front() {
                    let Some(status) =
                        poll_pending_vq_completion(&front.flush, front.disk_id, front.target_seq)
                    else {
                        break;
                    };
                    let done = pending_durable.pop_front().expect("checked front");
                    write_vq_completion(
                        cfg,
                        dirty_resp_pages,
                        dirty_all,
                        last_resp_page,
                        done.head,
                        status,
                        done.resp_info,
                    )?;
                    completed_any = true;
                }
                if completed_any {
                    signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                        VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                    })?;
                }
                Ok(())
            })();
            if let Err(ref err) = res {
                *broken_err = Some(clone_vq_err(err));
                if !matches!(err, VqDetachError::PeerExited) {
                    cfg.vq_broken.store(true, Ordering::Release);
                }
                cfg.vm_bell.ring();
            }
            res
        };

    let get_vq_bell = |cached: &mut Option<(usize, Arc<Bell>)>,
                       flush: &Arc<FlushShared>|
     -> Result<Arc<Bell>, String> {
        let key = Arc::as_ptr(flush) as usize;
        if let Some((cached_key, bell)) = cached
            && *cached_key == key
        {
            return Ok(bell.clone());
        }
        let bell = flush.subscribe_vq_bell()?;
        *cached = Some((key, bell.clone()));
        Ok(bell)
    };

    let wait_all_durable =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         cached_vq_bell: &mut Option<(usize, Arc<Bell>)>|
         -> Result<(), VqDetachError> {
            let deadline = Instant::now() + ANSWER;
            loop {
                if cfg.stop_flag.load(Ordering::Acquire) {
                    return Err(VqDetachError::Broken(
                        "commit queue stopped while waiting for durable flush".into(),
                    ));
                }
                drain_ready_durable(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                )?;
                let Some(flush) = pending_durable.front().map(|p| p.flush.clone()) else {
                    return Ok(());
                };
                if Instant::now() >= deadline {
                    let err = "timed out waiting for durable Fast WAL disk flush".to_owned();
                    *broken_err = Some(VqDetachError::Broken(err.clone()));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::Broken(err));
                }
                let bell = get_vq_bell(cached_vq_bell, &flush).map_err(VqDetachError::Broken)?;
                let mut polls = [
                    libc::pollfd { fd: bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd {
                        fd: cfg.ctrl_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: Polls owned live descriptors `bell` and `ctrl_bell`.
                let _ = unsafe { libc::poll(polls.as_mut_ptr(), 2, 10) };
                if polls[0].revents & libc::POLLIN != 0 {
                    bell.answer();
                }
                if polls[1].revents & libc::POLLIN != 0 {
                    cfg.ctrl_bell.answer();
                }
            }
        };

    let poll_pending_slow =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         pending_slow: &mut Option<PendingVqSlowCompletion>|
         -> Result<bool, VqDetachError> {
            if let Some(err) = broken_err.as_ref() {
                return Err(clone_vq_err(err));
            }
            let outcome = match pending_slow.as_ref() {
                None => return Ok(false),
                Some(slow) => match slow.ans_rx.try_recv() {
                    Ok(res) => res,
                    Err(TryRecvError::Disconnected) => {
                        if cfg.peer.has_exited() {
                            *pending_slow = None;
                            *broken_err = Some(VqDetachError::PeerExited);
                            cfg.vm_bell.ring();
                            return Err(VqDetachError::PeerExited);
                        }
                        Err(Errno::EIO)
                    }
                    Err(TryRecvError::Empty) => return Ok(false),
                },
            };
            if !pending_durable.is_empty() {
                drain_ready_durable(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                )?;
            }
            let done = pending_slow.take().expect("checked Some above");
            let status = match outcome {
                Ok(()) => 0u32,
                Err(errno) => errno.raw().cast_unsigned(),
            };
            let res = write_vq_completion(
                cfg,
                dirty_resp_pages,
                dirty_all,
                last_resp_page,
                done.head,
                status,
                done.resp_info,
            )
            .and_then(|()| {
                signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                    VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                })
            });
            if let Err(ref err) = res {
                *broken_err = Some(clone_vq_err(err));
                if !matches!(err, VqDetachError::PeerExited) {
                    cfg.vq_broken.store(true, Ordering::Release);
                }
                cfg.vm_bell.ring();
            }
            res.map(|()| true)
        };

    let wait_pending_slow =
        |cfg: &mut CommitVqWorkerConfig,
         broken_err: &mut Option<VqDetachError>,
         dirty_resp_pages: &mut BTreeSet<u64>,
         dirty_all: &mut bool,
         last_resp_page: &mut Option<u64>,
         pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
         pending_slow: &mut Option<PendingVqSlowCompletion>|
         -> Result<(), VqDetachError> {
            let deadline = Instant::now() + ANSWER;
            while pending_slow.is_some() {
                if cfg.stop_flag.load(Ordering::Acquire) {
                    return Err(if cfg.peer.has_exited() {
                        VqDetachError::PeerExited
                    } else {
                        VqDetachError::Broken(
                            "commit queue stopped while waiting for slow commit".into(),
                        )
                    });
                }
                if poll_pending_slow(
                    cfg,
                    broken_err,
                    dirty_resp_pages,
                    dirty_all,
                    last_resp_page,
                    pending_durable,
                    pending_slow,
                )? {
                    return Ok(());
                }
                if cfg.peer.has_exited() {
                    *pending_slow = None;
                    *broken_err = Some(VqDetachError::PeerExited);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::PeerExited);
                }
                if Instant::now() >= deadline {
                    let err = "timed out waiting for slow VQ commit completion".to_owned();
                    *broken_err = Some(VqDetachError::Broken(err.clone()));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    return Err(VqDetachError::Broken(err));
                }
                let mut polls = [
                    libc::pollfd {
                        fd: cfg.slow_reply_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: cfg.ctrl_bell.fd().as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: Polls owned live descriptors `slow_reply_bell` and `ctrl_bell`.
                let _ = unsafe { libc::poll(polls.as_mut_ptr(), 2, 10) };
                if polls[0].revents & libc::POLLIN != 0 {
                    cfg.slow_reply_bell.answer();
                }
                if polls[1].revents & libc::POLLIN != 0 {
                    cfg.ctrl_bell.answer();
                }
            }
            Ok(())
        };

    let mut drain_ring = |cfg: &mut CommitVqWorkerConfig,
                          broken_err: &mut Option<VqDetachError>,
                          dirty_resp_pages: &mut BTreeSet<u64>,
                          dirty_all: &mut bool,
                          last_resp_page: &mut Option<u64>,
                          pending_durable: &mut std::collections::VecDeque<PendingVqCompletion>,
                          pending_slow: &mut Option<PendingVqSlowCompletion>|
     -> Result<(), VqDetachError> {
        if let Some(err) = broken_err.as_ref() {
            return Err(clone_vq_err(err));
        }
        if pending_slow.is_some() {
            return Ok(());
        }
        let mut inner = || -> Result<(), VqDetachError> {
            // Drain kick eventfd counter with kernel-atomic `RWF_NOWAIT` (never blocks even if a
            // hostile peer cleared `O_NONBLOCK` on the shared open file description).
            drain_eventfd_nowait(cfg.kick_fd.as_raw_fd()).map_err(VqDetachError::Broken)?;

            // Step 1: Load 2-byte-aligned `avail.idx` separately via `process_vm_readv` (resolves
            // `Entry::Lazy` UFFD pages on snapshot restore and verifies `pidfd`), then Acquire
            // fence before reading `avail.ring` and `desc_table` in one vectored read.
            let mut avail_idx_bytes = [0u8; 2];
            cfg.peer
                .read(cfg.avail_hva + 2, &mut avail_idx_bytes)
                .map_err(|err| peer_io_err(&cfg.peer, "reading commit queue avail.idx", err))?;
            std::sync::atomic::fence(Ordering::Acquire);
            let avail_idx = u16::from_le_bytes(avail_idx_bytes);
            let pending = avail_idx.wrapping_sub(cfg.next_avail);
            if pending == 0 {
                return Ok(());
            }
            if usize::from(pending).saturating_add(pending_durable.len()) > usize::from(cfg.size) {
                return Err(VqDetachError::Broken(format!(
                    "commit queue in-flight entries ({pending} new + {} deferred) exceed queue \
                     size {}",
                    pending_durable.len(),
                    cfg.size
                )));
            }

            cfg.peer
                .read_vectored(
                    &[(cfg.avail_hva + 4, avail_ring_len), (cfg.desc_hva, desc_len)],
                    &mut ring_and_desc_buf,
                )
                .map_err(|err| peer_io_err(&cfg.peer, "reading commit queue rings", err))?;
            let (avail_ring_buf, desc_buf) = ring_and_desc_buf.split_at(avail_ring_len);

            enum VqStep {
                Immediate(Result<(), Errno>),
                Defer { disk_id: u64, target_seq: u64, flush: Arc<FlushShared> },
                Slow(Receiver<Result<(), Errno>>),
            }

            let mut completed_any = false;
            for _ in 0..pending {
                let ring_slot = usize::from(cfg.next_avail % cfg.size);
                let head_off = ring_slot * 2;
                let head =
                    u16::from_le_bytes([avail_ring_buf[head_off], avail_ring_buf[head_off + 1]]);

                let (step, resp_info) = match parse_vq_commit_chain(desc_buf, cfg.size, head) {
                    Ok(chain) => {
                        let resp_hva = translate_ram_gpa(&cfg.ram_spans, chain.resp_gpa, 4);
                        let mut out_hvas: Vec<(u64, usize)> =
                            Vec::with_capacity(chain.out_descs.len());
                        let mut out_ok = true;
                        for &(gpa, len) in &chain.out_descs {
                            match translate_ram_gpa(&cfg.ram_spans, gpa, len as u64) {
                                Some(hva) => out_hvas.push((hva, len)),
                                None => {
                                    out_ok = false;
                                    break;
                                }
                            }
                        }
                        if !out_ok || resp_hva.is_none() {
                            (
                                VqStep::Immediate(Err(Errno::EINVAL)),
                                resp_hva.map(|hva| (chain.resp_gpa, hva)),
                            )
                        } else {
                            req_buf.resize(chain.out_total, 0);
                            cfg.peer.read_vectored(&out_hvas, &mut req_buf).map_err(|err| {
                                peer_io_err(&cfg.peer, "reading commit queue payload", err)
                            })?;

                            let step: VqStep = (|| {
                                enum Plan {
                                    Done {
                                        disk_id: u64,
                                        flush: Arc<FlushShared>,
                                        sync_flush: bool,
                                    },
                                    Fast {
                                        epoch: u64,
                                        disk_id: u64,
                                        region_base: u64,
                                        blocks: CellBlocks,
                                        flush: Arc<FlushShared>,
                                        buf: Vec<u8>,
                                        total_bytes: u64,
                                        sync_flush: bool,
                                    },
                                    Slow {
                                        expected_disk_id: Option<u64>,
                                    },
                                }
                                let mut vq_fast_commit_gen_counter: Option<Arc<AtomicU64>> = None;
                                let mut vq_fast_bytes_counter: Option<Arc<AtomicU64>> = None;
                                let plan = {
                                    let mut fp = cfg
                                        .fast_path
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    if fp.revoked {
                                        return VqStep::Immediate(Err(Errno::EINVAL));
                                    }
                                    if let Some(s) = fp.active.as_ref() {
                                        let disk_id = s.disk_id;
                                        let halted = s.blocks.cell().halted();
                                        let sync_flush = s.blocks.cell().waits_for_fast_wal();
                                        let disk_size = s.disk_size;
                                        let fast_allowed = s.fast_allowed;
                                        vq_fast_commit_gen_counter =
                                            Some(s.vq_fast_commit_gen.clone());
                                        vq_fast_bytes_counter =
                                            Some(s.vq_fast_bytes_since_rss_scan.clone());
                                        let region_base = s.region_base;
                                        let lazy_ranges_empty = s.lazy_ranges.is_empty();
                                        let blocks = s.blocks.clone();
                                        let flush = s.flush.clone();
                                        if let Some(bound) = fp.bound_disk_id {
                                            if bound != disk_id {
                                                return VqStep::Immediate(Err(Errno::EINVAL));
                                            }
                                        } else {
                                            fp.bound_disk_id = Some(disk_id);
                                        }
                                        if let Some(errno) = halted {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        raw_runs.clear();
                                        if let Err(errno) = parse_vq_commit_req(
                                            &req_buf,
                                            disk_size,
                                            ps,
                                            &mut raw_runs,
                                        ) {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        if fp.paused || fp.barrier_parked || !fast_allowed {
                                            Plan::Slow { expected_disk_id: Some(disk_id) }
                                        } else {
                                            norm_runs.clear();
                                            let lazy = if lazy_ranges_empty {
                                                &[][..]
                                            } else {
                                                &fp.active.as_ref().expect("active").lazy_ranges[..]
                                            };
                                            normalize_guest_dirty_runs(
                                                raw_runs.clone(),
                                                &empty_extra,
                                                lazy,
                                                disk_size,
                                                ps,
                                                &mut norm_runs,
                                            );
                                            let overlaps_reclaim = !fp.reclaim_protected.is_empty()
                                                && norm_runs.iter().any(|r| {
                                                    ranges_overlap(&fp.reclaim_protected, r.clone())
                                                });
                                            let total_bytes: u64 = norm_runs
                                                .iter()
                                                .map(|r| r.end - r.start)
                                                .fold(0u64, u64::saturating_add);
                                            if total_bytes == 0 {
                                                Plan::Done { disk_id, flush, sync_flush }
                                            } else if !overlaps_reclaim
                                                && total_bytes <= MAX_ASYNC_DISK_COMMIT_BYTES as u64
                                                && total_bytes <= LARGE_DIRTY_CLAIM_BYTES
                                            {
                                                let buf = flush.take_buf(total_bytes as usize);
                                                Plan::Fast {
                                                    epoch: fp.epoch,
                                                    disk_id,
                                                    region_base,
                                                    blocks,
                                                    flush,
                                                    buf,
                                                    total_bytes,
                                                    sync_flush,
                                                }
                                            } else {
                                                Plan::Slow { expected_disk_id: Some(disk_id) }
                                            }
                                        }
                                    } else if fp.paused || fp.barrier_parked {
                                        raw_runs.clear();
                                        if let Err(errno) = parse_vq_commit_req(
                                            &req_buf,
                                            u64::MAX,
                                            ps,
                                            &mut raw_runs,
                                        ) {
                                            return VqStep::Immediate(Err(errno));
                                        }
                                        Plan::Slow { expected_disk_id: fp.bound_disk_id }
                                    } else {
                                        return VqStep::Immediate(Err(Errno::EINVAL));
                                    }
                                };

                                match plan {
                                    Plan::Done { disk_id, flush, sync_flush } => {
                                        if sync_flush {
                                            match flush.pending_seq(disk_id) {
                                                Ok(Ok(Some(target_seq))) => {
                                                    VqStep::Defer { disk_id, target_seq, flush }
                                                }
                                                Ok(Ok(None)) => {
                                                    crate::metrics::record_disk_commit(
                                                        0, 0, 0, 0, 0,
                                                    );
                                                    VqStep::Immediate(Ok(()))
                                                }
                                                Ok(Err(())) => VqStep::Immediate(Err(Errno::EIO)),
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefsd: VQ flush worker failed: {err}"
                                                    );
                                                    VqStep::Immediate(Err(Errno::EIO))
                                                }
                                            }
                                        } else {
                                            match flush.check_disk_ok(disk_id) {
                                                Ok(true) => {
                                                    crate::metrics::record_disk_commit(
                                                        0, 0, 0, 0, 0,
                                                    );
                                                    VqStep::Immediate(Ok(()))
                                                }
                                                Ok(false) => VqStep::Immediate(Err(Errno::EIO)),
                                                Err(err) => {
                                                    log::error!(
                                                        "cladefsd: VQ flush worker failed: {err}"
                                                    );
                                                    VqStep::Immediate(Err(Errno::EIO))
                                                }
                                            }
                                        }
                                    }
                                    Plan::Fast {
                                        epoch,
                                        disk_id,
                                        region_base,
                                        blocks,
                                        flush,
                                        buf,
                                        total_bytes,
                                        sync_flush,
                                    } => {
                                        let snap = read_runs_snapshot(
                                            &cfg.peer,
                                            region_base,
                                            &norm_runs,
                                            buf,
                                        );
                                        let (slices, bytes, read_ns) = match snap {
                                            Ok(s) => s,
                                            Err(err) => {
                                                log::error!(
                                                    "cladefsd: VQ reading dirty disk pages: {err}"
                                                );
                                                return VqStep::Immediate(Err(Errno::EIO));
                                            }
                                        };
                                        let still_valid = {
                                            let fp = cfg
                                                .fast_path
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner);
                                            if fp.revoked {
                                                flush.recycle_buf(bytes);
                                                return VqStep::Immediate(Err(Errno::EINVAL));
                                            }
                                            if let Some(s) = fp.active.as_ref()
                                                && let Some(errno) = s.blocks.cell().halted()
                                            {
                                                flush.recycle_buf(bytes);
                                                return VqStep::Immediate(Err(errno));
                                            }
                                            fp.epoch == epoch
                                                && !fp.paused
                                                && !fp.barrier_parked
                                                && fp.active.as_ref().is_some_and(|s| {
                                                    s.disk_id == disk_id && s.fast_allowed
                                                })
                                        };
                                        if !still_valid {
                                            flush.recycle_buf(bytes);
                                            cfg.slow_reply_bell.answer();
                                            let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                            let req = VqSlowCommit {
                                                region_index: cfg.region_index,
                                                expected_disk_id: Some(disk_id),
                                                runs: std::mem::take(&mut raw_runs),
                                                answer: ans_tx,
                                                reply_bell: cfg.slow_reply_bell.clone(),
                                            };
                                            if cfg.vq_slow_tx.send(req).is_err() {
                                                return VqStep::Immediate(Err(Errno::EIO));
                                            }
                                            cfg.vm_bell.ring();
                                            return VqStep::Slow(ans_rx);
                                        }
                                        match flush.try_enqueue_bounded(
                                            QueuedCommit {
                                                disk_id,
                                                blocks,
                                                discards: Vec::new(),
                                                slices,
                                                bytes,
                                                flush: true,
                                                abort_staged: false,
                                            },
                                            sync_flush,
                                        ) {
                                            Ok(TryEnqueue::Enqueued(target_seq)) => {
                                                if let Some(gen_counter) =
                                                    &vq_fast_commit_gen_counter
                                                {
                                                    gen_counter.fetch_add(1, Ordering::AcqRel);
                                                }
                                                if let Some(counter) = &vq_fast_bytes_counter {
                                                    let prev = counter
                                                        .fetch_add(total_bytes, Ordering::AcqRel);
                                                    if prev.saturating_add(total_bytes)
                                                        >= RSS_RECLAIM_FAST_BYTES
                                                        && last_reclaim_bell.is_none_or(|t| {
                                                            t.elapsed() >= RSS_SCAN_BACKLOG_INTERVAL
                                                        })
                                                    {
                                                        last_reclaim_bell = Some(Instant::now());
                                                        cfg.vm_bell.ring();
                                                    }
                                                }
                                                crate::metrics::record_disk_commit(
                                                    total_bytes,
                                                    0,
                                                    read_ns,
                                                    0,
                                                    0,
                                                );
                                                if sync_flush {
                                                    VqStep::Defer { disk_id, target_seq, flush }
                                                } else {
                                                    VqStep::Immediate(Ok(()))
                                                }
                                            }
                                            Ok(TryEnqueue::DiskFailed) => {
                                                VqStep::Immediate(Err(Errno::EIO))
                                            }
                                            Ok(TryEnqueue::QueueFull(commit)) => {
                                                flush.recycle_buf(commit.bytes);
                                                cfg.slow_reply_bell.answer();
                                                let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                                let req = VqSlowCommit {
                                                    region_index: cfg.region_index,
                                                    expected_disk_id: Some(disk_id),
                                                    runs: std::mem::take(&mut raw_runs),
                                                    answer: ans_tx,
                                                    reply_bell: cfg.slow_reply_bell.clone(),
                                                };
                                                if cfg.vq_slow_tx.send(req).is_err() {
                                                    return VqStep::Immediate(Err(Errno::EIO));
                                                }
                                                cfg.vm_bell.ring();
                                                VqStep::Slow(ans_rx)
                                            }
                                            Err(err) => {
                                                log::error!(
                                                    "cladefsd: VQ flush worker failed: {err}"
                                                );
                                                VqStep::Immediate(Err(Errno::EIO))
                                            }
                                        }
                                    }
                                    Plan::Slow { expected_disk_id } => {
                                        cfg.slow_reply_bell.answer();
                                        let (ans_tx, ans_rx) = mpsc::sync_channel(1);
                                        let req = VqSlowCommit {
                                            region_index: cfg.region_index,
                                            expected_disk_id,
                                            runs: std::mem::take(&mut raw_runs),
                                            answer: ans_tx,
                                            reply_bell: cfg.slow_reply_bell.clone(),
                                        };
                                        if cfg.vq_slow_tx.send(req).is_err() {
                                            return VqStep::Immediate(Err(Errno::EIO));
                                        }
                                        cfg.vm_bell.ring();
                                        VqStep::Slow(ans_rx)
                                    }
                                }
                            })();
                            (step, resp_hva.map(|hva| (chain.resp_gpa, hva)))
                        }
                    }
                    Err(errno) => (VqStep::Immediate(Err(errno)), None),
                };

                // Advance `next_avail` only after the request payload has been read and handled.
                cfg.next_avail = cfg.next_avail.wrapping_add(1);

                match step {
                    VqStep::Immediate(outcome) => {
                        let status = match outcome {
                            Ok(()) => 0u32,
                            Err(errno) => errno.raw().cast_unsigned(),
                        };
                        write_vq_completion(
                            cfg,
                            dirty_resp_pages,
                            dirty_all,
                            last_resp_page,
                            head,
                            status,
                            resp_info,
                        )?;
                        completed_any = true;
                    }
                    VqStep::Defer { disk_id, target_seq, flush } => {
                        pending_durable.push_back(PendingVqCompletion {
                            head,
                            resp_info,
                            disk_id,
                            target_seq,
                            flush,
                        });
                    }
                    VqStep::Slow(ans_rx) => {
                        *pending_slow = Some(PendingVqSlowCompletion { head, resp_info, ans_rx });
                        break;
                    }
                }
            }

            if completed_any {
                signal_eventfd_nonblocking(cfg.call_fd.as_raw_fd()).map_err(|err| {
                    VqDetachError::Broken(format!("signaling commit queue call_fd: {err}"))
                })?;
            }
            Ok(())
        };
        let res = inner();
        if let Err(ref err) = res {
            *broken_err = Some(clone_vq_err(err));
            // Always fail the VM's memory backend cleanly on a live ring/notification error
            // (including during `Sync`/`Detach`) so a failed snapshot cannot resume with a dead
            // worker; when the peer process has already exited (`ESRCH` / `has_exited()`), let
            // teardown finish cleanly without setting `vq_broken` (board 15816).
            if !matches!(err, VqDetachError::PeerExited) {
                cfg.vq_broken.store(true, Ordering::Release);
            }
            cfg.vm_bell.ring();
        }
        res
    };

    let mut need_drain_ring = false;
    loop {
        // Complete any durable Fast WAL flushes and answered slow-path commits before checking
        // control commands.
        if broken_err.is_none() && !pending_durable.is_empty() {
            let _ = drain_ready_durable(
                &mut cfg,
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
            );
        }
        if broken_err.is_none() && pending_slow.is_some() {
            match poll_pending_slow(
                &mut cfg,
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
                &mut pending_slow,
            ) {
                Ok(true) => need_drain_ring = true,
                Ok(false) => {}
                Err(VqDetachError::Broken(err)) => {
                    log::error!("cladefsd: commit virtqueue slow completion error: {err}");
                }
                Err(VqDetachError::PeerExited) => {}
            }
        }

        // Process any pending control commands first. `Barrier` never waits on `pending_slow`
        // (review 858 #5012), while `Sync`/`Detach` drain `pending_slow` and the full avail ring.
        let mut stop = false;
        while let Ok(ctrl) = cfg.ctrl_rx.try_recv() {
            match ctrl {
                VqWorkerCtrl::Barrier { wait_durable, reply } => {
                    let res = if wait_durable {
                        wait_all_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                            &mut cached_vq_bell,
                        )
                    } else {
                        drain_ready_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                        )
                    }
                    .map_err(vq_err_string);
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                }
                VqWorkerCtrl::Sync { reply } => {
                    need_drain_ring = false;
                    let res = (|| -> Result<(), VqDetachError> {
                        loop {
                            wait_pending_slow(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            drain_ring(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut pending_slow,
                            )?;
                            if pending_slow.is_none() {
                                break;
                            }
                        }
                        wait_all_durable(
                            &mut cfg,
                            &mut broken_err,
                            &mut dirty_resp_pages,
                            &mut dirty_all,
                            &mut last_resp_page,
                            &mut pending_durable,
                            &mut cached_vq_bell,
                        )
                    })()
                    .map(|()| {
                        let dirty: Vec<u64> = dirty_resp_pages.iter().copied().collect();
                        let all = dirty_all;
                        dirty_resp_pages.clear();
                        dirty_all = false;
                        last_resp_page = None;
                        (cfg.next_avail, cfg.next_used, dirty, all)
                    })
                    .map_err(vq_err_string);
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                }
                VqWorkerCtrl::Detach { reply } => {
                    need_drain_ring = false;
                    let res = if matches!(broken_err, Some(VqDetachError::PeerExited))
                        || cfg.peer.has_exited()
                    {
                        Err(VqDetachError::PeerExited)
                    } else {
                        (|| -> Result<(), VqDetachError> {
                            loop {
                                wait_pending_slow(
                                    &mut cfg,
                                    &mut broken_err,
                                    &mut dirty_resp_pages,
                                    &mut dirty_all,
                                    &mut last_resp_page,
                                    &mut pending_durable,
                                    &mut pending_slow,
                                )?;
                                drain_ring(
                                    &mut cfg,
                                    &mut broken_err,
                                    &mut dirty_resp_pages,
                                    &mut dirty_all,
                                    &mut last_resp_page,
                                    &mut pending_durable,
                                    &mut pending_slow,
                                )?;
                                if pending_slow.is_none() {
                                    break;
                                }
                            }
                            wait_all_durable(
                                &mut cfg,
                                &mut broken_err,
                                &mut dirty_resp_pages,
                                &mut dirty_all,
                                &mut last_resp_page,
                                &mut pending_durable,
                                &mut cached_vq_bell,
                            )
                        })()
                        .map(|()| {
                            let dirty: Vec<u64> = dirty_resp_pages.iter().copied().collect();
                            let all = dirty_all;
                            dirty_resp_pages.clear();
                            dirty_all = false;
                            last_resp_page = None;
                            (cfg.next_avail, cfg.next_used, dirty, all)
                        })
                    };
                    let _ = reply.send(res);
                    cfg.reply_bell.ring();
                    stop = true;
                    break;
                }
                VqWorkerCtrl::Stop => {
                    stop = true;
                    break;
                }
            }
        }
        if stop || cfg.stop_flag.load(Ordering::Acquire) {
            break;
        }
        if need_drain_ring && broken_err.is_none() && pending_slow.is_none() {
            need_drain_ring = false;
            if let Err(VqDetachError::Broken(err)) = drain_ring(
                &mut cfg,
                &mut broken_err,
                &mut dirty_resp_pages,
                &mut dirty_all,
                &mut last_resp_page,
                &mut pending_durable,
                &mut pending_slow,
            ) {
                log::error!("cladefsd: commit virtqueue error: {err}");
            }
            continue;
        }

        let flush_bell = if broken_err.is_none()
            && let Some(front_flush) = pending_durable.front().map(|p| p.flush.clone())
        {
            match get_vq_bell(&mut cached_vq_bell, &front_flush) {
                Ok(bell) => {
                    // Re-check durability after subscribing so a flush that completed before our
                    // first subscription cannot sleep until the poll timeout.
                    let _ = drain_ready_durable(
                        &mut cfg,
                        &mut broken_err,
                        &mut dirty_resp_pages,
                        &mut dirty_all,
                        &mut last_resp_page,
                        &mut pending_durable,
                    );
                    if broken_err.is_none() && !pending_durable.is_empty() {
                        Some(bell)
                    } else {
                        None
                    }
                }
                Err(err) => {
                    broken_err = Some(VqDetachError::Broken(err));
                    cfg.vq_broken.store(true, Ordering::Release);
                    cfg.vm_bell.ring();
                    None
                }
            }
        } else {
            None
        };
        let mut polls = [
            libc::pollfd {
                fd: if broken_err.is_none() && pending_slow.is_none() {
                    cfg.kick_fd.as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd { fd: cfg.ctrl_bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd {
                fd: if broken_err.is_none() {
                    flush_bell.as_ref().map_or(-1, |b| b.fd().as_raw_fd())
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if broken_err.is_none() && pending_slow.is_some() {
                    cfg.slow_reply_bell.fd().as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: Polls owned live descriptors (`kick_fd`, `ctrl_bell`, optional `flush.bell`,
        // optional `slow_reply_bell`; negative fds are ignored by POSIX `poll`).
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, 100) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            broken_err = Some(VqDetachError::Broken(format!("polling commit queue: {err}")));
            cfg.vq_broken.store(true, Ordering::Release);
            cfg.vm_bell.ring();
            continue;
        }
        if polls[1].revents & libc::POLLIN != 0 {
            cfg.ctrl_bell.answer();
        }
        if let Some(ref bell) = flush_bell
            && polls[2].fd >= 0
            && (polls[2].revents & libc::POLLIN) != 0
        {
            bell.answer();
        }
        if polls[3].fd >= 0 && (polls[3].revents & libc::POLLIN) != 0 {
            cfg.slow_reply_bell.answer();
        }
        if broken_err.is_none()
            && pending_slow.is_none()
            && polls[0].fd >= 0
            && (polls[0].revents & libc::POLLIN) != 0
        {
            need_drain_ring = true;
        }
    }
}

#[cfg(target_os = "linux")]
struct VqCommitChain {
    out_descs: Vec<(u64, usize)>,
    out_total: usize,
    resp_gpa: u64,
}

/// Walks and validates one Virtio 1.0 split-virtqueue descriptor chain for a direct `F_DISK`
/// `COMMIT_DIRTY` request (`F_COMMIT_VQ`). Untrusted guest descriptor table: checked arithmetic
/// and slice indexing only.
#[cfg(target_os = "linux")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_vq_commit_chain(desc_bytes: &[u8], size: u16, head: u16) -> Result<VqCommitChain, Errno> {
    const VRING_DESC_F_NEXT: u16 = 1;
    const VRING_DESC_F_WRITE: u16 = 2;
    const ALLOWED_DESC_FLAGS: u16 = VRING_DESC_F_NEXT | VRING_DESC_F_WRITE;
    const MAX_CHAIN_LEN: usize = 32;
    const REQ_HDR_LEN: usize = 8;
    const MAX_OUT_LEN: usize =
        REQ_HDR_LEN + cladefs_core::extent_requests::protocol::MAX_COMMIT_DIRTY_DATA;

    let mut out_descs: Vec<(u64, usize)> = Vec::new();
    let mut out_total = 0usize;
    let mut resp_gpa: Option<u64> = None;
    let mut idx = head;
    let mut steps = 0usize;
    loop {
        if steps >= MAX_CHAIN_LEN || idx >= size {
            return Err(Errno::EINVAL);
        }
        steps = steps.checked_add(1).ok_or(Errno::EINVAL)?;
        let byte_off = usize::from(idx).checked_mul(16).ok_or(Errno::EINVAL)?;
        let byte_end = byte_off.checked_add(16).ok_or(Errno::EINVAL)?;
        let entry = desc_bytes.get(byte_off..byte_end).ok_or(Errno::EINVAL)?;
        let addr = u64::from_le_bytes(
            entry.get(0..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let len = u32::from_le_bytes(
            entry.get(8..12).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let flags = u16::from_le_bytes(
            entry.get(12..14).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let next = u16::from_le_bytes(
            entry.get(14..16).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );

        if (flags & !ALLOWED_DESC_FLAGS) != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let len_usize = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        if flags & VRING_DESC_F_WRITE != 0 {
            if resp_gpa.is_some() || len_usize < 4 {
                return Err(Errno::EINVAL);
            }
            resp_gpa = Some(addr);
        } else {
            if resp_gpa.is_some() {
                return Err(Errno::EINVAL);
            }
            out_total = out_total.checked_add(len_usize).ok_or(Errno::EINVAL)?;
            if out_total > MAX_OUT_LEN {
                return Err(Errno::EINVAL);
            }
            out_descs.push((addr, len_usize));
        }
        if flags & VRING_DESC_F_NEXT == 0 {
            break;
        }
        idx = next;
    }
    let resp_gpa = resp_gpa.ok_or(Errno::EINVAL)?;
    if out_total < REQ_HDR_LEN {
        return Err(Errno::EINVAL);
    }
    Ok(VqCommitChain { out_descs, out_total, resp_gpa })
}

/// Validates and decodes an untrusted `F_COMMIT_VQ` OUT payload (`VqCommitReq` + `nr_runs`
/// `DirtyRun` entries) into `out_runs`, matching the vsock stream decoder's trust-boundary checks
/// (`len > 0`, host-page alignment, no overflow, and `end <= disk_size`).
#[cfg(target_os = "linux")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_vq_commit_req(
    bytes: &[u8],
    disk_size: u64,
    ps: u64,
    out_runs: &mut Vec<Range<u64>>,
) -> Result<(), Errno> {
    if ps == 0 {
        return Err(Errno::EINVAL);
    }
    let (hdr, body) = bytes.split_at_checked(8).ok_or(Errno::EINVAL)?;
    let flags = u32::from_le_bytes(
        hdr.get(0..4).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
    );
    let nr_runs = u32::from_le_bytes(
        hdr.get(4..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
    );
    if flags != cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY {
        return Err(Errno::EINVAL);
    }
    let expected_body = usize::try_from(nr_runs)
        .map_err(|_| Errno::EINVAL)?
        .checked_mul(16)
        .ok_or(Errno::EINVAL)?;
    if expected_body != body.len()
        || expected_body > cladefs_core::extent_requests::protocol::MAX_COMMIT_DIRTY_DATA
    {
        return Err(Errno::EINVAL);
    }
    out_runs.reserve(usize::try_from(nr_runs).map_err(|_| Errno::EINVAL)?);
    for chunk in body.chunks_exact(16) {
        let offset = u64::from_le_bytes(
            chunk.get(0..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let len = u64::from_le_bytes(
            chunk.get(8..16).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        if len == 0 || !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
            return Err(Errno::EINVAL);
        }
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if end > disk_size {
            return Err(Errno::EINVAL);
        }
        out_runs.push(offset..end);
    }
    Ok(())
}

/// Removes `socket`, a VM's memory socket, connected to, or given up on.
fn remove_socket(socket: &std::path::Path) {
    if let Err(err) = std::fs::remove_file(socket) {
        log::warn!("cladefsd: removing {}, a VM's memory socket: {err}", socket.display());
    }
}

/// Writes the bytes `range` of image `blocks` again, as they are, and commits them: one run of new
/// extents' blocks, its holes' zeros too, where the runs were many (board 14703).
fn rewrite(blocks: &BlockDevice, range: Range<u64>) -> Result<(), String> {
    let mut bytes = vec![0; (range.end - range.start) as usize];
    let read = (blocks.read(range.start, &mut bytes))
        .map_err(|err| format!("reading its image at {:#x}: {err:#}", range.start))?;
    if read != bytes.len() {
        return Err(format!("{read} bytes of its image at {:#x}, of {}", range.start, bytes.len()));
    }
    (blocks.write(range.start, &bytes))
        .and_then(|()| blocks.flush())
        .map_err(|err| format!("writing its image at {:#x} again: {err:#}", range.start))
}

/// Sorts, coalesces, clamps to `0..disk_size`, and subtracts `lazy_ranges` from `raw_runs` +
/// `extra_pages` so a hostile guest naming untouched `Entry::Lazy` ranges cannot trigger
/// page-ins during `commit_disk`.
#[cfg(target_os = "linux")]
fn normalize_guest_dirty_runs(
    mut raw_runs: Vec<Range<u64>>,
    extra_pages: &BTreeSet<u64>,
    lazy_ranges: &[Range<u64>],
    disk_size: u64,
    ps: u64,
    out: &mut Vec<Range<u64>>,
) {
    raw_runs.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(raw_runs.len());
    for r in raw_runs {
        let end = r.end.min(disk_size);
        if r.start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            merged.push(r.start..end);
        }
    }
    let mut combined = Vec::new();
    merge_dirty_runs(&merged, extra_pages, disk_size, ps, &mut combined);
    out.clear();
    let mut li = 0usize;
    for r in combined {
        let mut at = r.start;
        while li < lazy_ranges.len() && lazy_ranges[li].end <= at {
            li += 1;
        }
        let mut j = li;
        while at < r.end && j < lazy_ranges.len() && lazy_ranges[j].start < r.end {
            if at < lazy_ranges[j].start {
                let end = lazy_ranges[j].start.min(r.end);
                match out.last_mut() {
                    Some(last) if last.end == at => last.end = end,
                    _ => out.push(at..end),
                }
            }
            at = at.max(lazy_ranges[j].end);
            j += 1;
        }
        if at < r.end {
            match out.last_mut() {
                Some(last) if last.end == at => last.end = r.end,
                _ => out.push(at..r.end),
            }
        }
    }
}

/// Merges sorted non-overlapping `runs` and sorted `extra_pages` into coalesced runs clamped
/// to `0..disk_size`.
#[cfg(target_os = "linux")]
fn merge_dirty_runs(
    runs: &[Range<u64>],
    extra_pages: &BTreeSet<u64>,
    disk_size: u64,
    ps: u64,
    out: &mut Vec<Range<u64>>,
) {
    out.clear();
    let push = |out: &mut Vec<Range<u64>>, start: u64, end: u64| {
        let end = end.min(disk_size);
        if start >= end {
            return;
        }
        if let Some(last) = out.last_mut()
            && start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            out.push(start..end);
        }
    };
    let mut ki = runs.iter().peekable();
    let mut ei = extra_pages.iter().copied().peekable();
    loop {
        match (ki.peek(), ei.peek()) {
            (Some(kr), Some(&ep)) => {
                if kr.start <= ep {
                    let kr = ki.next().unwrap();
                    push(out, kr.start, kr.end);
                } else {
                    let ep = ei.next().unwrap();
                    push(out, ep, ep + ps);
                }
            }
            (Some(_), None) => {
                let kr = ki.next().unwrap();
                push(out, kr.start, kr.end);
            }
            (None, Some(_)) => {
                let ep = ei.next().unwrap();
                push(out, ep, ep + ps);
            }
            (None, None) => break,
        }
    }
}

/// Returns true if every byte in `page` is zero, checking 16-byte chunks at a time.
fn is_all_zero(page: &[u8]) -> bool {
    let mut chunks = page.chunks_exact(16);
    chunks.all(|c| u128::from_ne_bytes(c.try_into().unwrap()) == 0)
        && chunks.remainder().iter().all(|&b| b == 0)
}

/// Writes `bytes`, whole pages of `ps` bytes, at `offset` in `blocks`: runs of all-zero pages
/// discarded, holes, the rest written.
fn write_pages(blocks: &BlockDevice, offset: u64, bytes: &[u8], ps: u64) -> Result<(), String> {
    let ps = ps as usize;
    let zero = |page: usize| is_all_zero(&bytes[page * ps..(page + 1) * ps]);
    let pages = bytes.len() / ps;
    let mut page = 0;
    while page < pages {
        let zeros = zero(page);
        let mut end = page + 1;
        while end < pages && zero(end) == zeros {
            end += 1;
        }
        let (at, run) = (offset + (page * ps) as u64, &bytes[page * ps..end * ps]);
        let written =
            if zeros { blocks.discard(at, run.len() as u64) } else { blocks.write(at, run) };
        written.map_err(|err| format!("writing its image at {at:#x}: {err:#}"))?;
        page = end;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(super) mod test_hooks {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    type OnceHook = Box<dyn FnOnce() + Send>;

    static PENDING_FAULT_HOOKS: LazyLock<Mutex<HashMap<u64, OnceHook>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static PERSIST_SCAN_HOOKS: LazyLock<Mutex<HashMap<u64, OnceHook>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static DISCARD_BARRIER_HOOKS: LazyLock<Mutex<HashMap<u64, tokio::sync::oneshot::Sender<()>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static VM_INFLIGHT_FAULTS: LazyLock<Mutex<HashMap<u64, usize>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDiscardBarrierHook(u64);
    impl Drop for ClearDiscardBarrierHook {
        fn drop(&mut self) {
            DISCARD_BARRIER_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub(in crate::memory_backend) fn on_discard_barrier_entered(
        window_base: u64,
    ) -> (tokio::sync::oneshot::Receiver<()>, ClearDiscardBarrierHook) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        DISCARD_BARRIER_HOOKS.lock().unwrap().insert(window_base, tx);
        (rx, ClearDiscardBarrierHook(window_base))
    }

    pub(super) fn notify_discard_barrier_entered(window_base: u64) {
        if let Some(tx) = DISCARD_BARRIER_HOOKS.lock().unwrap().remove(&window_base) {
            let _ = tx.send(());
        }
    }

    type ReclaimVerifyGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    static RECLAIM_VERIFY_GATES: LazyLock<Mutex<HashMap<u64, ReclaimVerifyGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearReclaimVerifyGate(u64);
    impl Drop for ClearReclaimVerifyGate {
        fn drop(&mut self) {
            RECLAIM_VERIFY_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Blocks the first [`verify_reclaim_candidates`] call for `window_base` until the returned
    /// release sender is signalled (or dropped), allowing deterministic overlap tests between
    /// active reclaim verification and concurrent commits (review 842 #4936).
    pub(in crate::memory_backend) fn on_reclaim_verify_entered(
        window_base: u64,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>, ClearReclaimVerifyGate) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        RECLAIM_VERIFY_GATES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(window_base, (entered_tx, release_rx));
        (entered_rx, release_tx, ClearReclaimVerifyGate(window_base))
    }

    pub(super) fn wait_reclaim_verify_gate(window_base: u64) {
        let gate =
            RECLAIM_VERIFY_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&window_base);
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        }
    }

    type DiskFlushBatchGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    static DISK_FLUSH_BATCH_GATES: LazyLock<Mutex<HashMap<usize, DiskFlushBatchGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDiskFlushBatchGate(usize);
    impl Drop for ClearDiskFlushBatchGate {
        fn drop(&mut self) {
            DISK_FLUSH_BATCH_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Blocks the first [`super::flush_queued_batch`] call for `cell_key` (`Arc::as_ptr(&cell) as
    /// usize`) until the returned release sender is signalled (or dropped), letting integration
    /// tests prove async commit completion and unflushed discard visibility deterministically
    /// (review 857 #5010).
    pub(in crate::memory_backend) fn on_disk_flush_batch(
        cell_key: usize,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>, ClearDiskFlushBatchGate) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        DISK_FLUSH_BATCH_GATES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cell_key, (entered_tx, release_rx));
        (entered_rx, release_tx, ClearDiskFlushBatchGate(cell_key))
    }

    pub(super) fn wait_disk_flush_batch_gate(cell_key: usize) {
        let gate =
            DISK_FLUSH_BATCH_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&cell_key);
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        }
    }

    static RECLAIM_OP_PARKED_HOOKS: LazyLock<Mutex<HashMap<u64, std::sync::mpsc::Sender<()>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearReclaimOpParkedHook(u64);
    impl Drop for ClearReclaimOpParkedHook {
        fn drop(&mut self) {
            RECLAIM_OP_PARKED_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Notifies the returned receiver every time `Vm` parks a conflicting op in
    /// `deferred_reclaim_ops` for `window_base` while the guard stays alive (review 858 #5017).
    pub(in crate::memory_backend) fn on_reclaim_op_parked(
        window_base: u64,
    ) -> (std::sync::mpsc::Receiver<()>, ClearReclaimOpParkedHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        RECLAIM_OP_PARKED_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).insert(window_base, tx);
        (rx, ClearReclaimOpParkedHook(window_base))
    }

    pub(super) fn notify_reclaim_op_parked(window_base: u64) {
        if let Some(tx) =
            RECLAIM_OP_PARKED_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).get(&window_base)
        {
            let _ = tx.send(());
        }
    }

    static DISK_STAGE_DONE_HOOKS: LazyLock<Mutex<HashMap<usize, std::sync::mpsc::Sender<()>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDiskStageDoneHook(usize);
    impl Drop for ClearDiskStageDoneHook {
        fn drop(&mut self) {
            DISK_STAGE_DONE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Notifies the returned receiver once `FlushDriver` has recorded a staged `flush: false`
    /// batch into `FlushState::unflushed_group` for `cell_key` (review 858 #5016).
    pub(in crate::memory_backend) fn on_disk_unflushed_group_staged(
        cell_key: usize,
    ) -> (std::sync::mpsc::Receiver<()>, ClearDiskStageDoneHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        DISK_STAGE_DONE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).insert(cell_key, tx);
        (rx, ClearDiskStageDoneHook(cell_key))
    }

    pub(super) fn notify_disk_unflushed_group_staged(cell_key: usize) {
        if let Some(tx) =
            DISK_STAGE_DONE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&cell_key)
        {
            let _ = tx.send(());
        }
    }

    type DiskCopySnapshotGate = (u64, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    static DISK_COPY_SNAPSHOT_GATES: LazyLock<Mutex<HashMap<u64, DiskCopySnapshotGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDiskCopySnapshotGate(u64);
    impl Drop for ClearDiskCopySnapshotGate {
        fn drop(&mut self) {
            DISK_COPY_SNAPSHOT_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Blocks `read_runs_snapshot` for `window_base` when `runs` contains `target_offset` until
    /// the release sender fires, letting tests evict a page AFTER `pagemap::private_runs` selected
    /// it and BEFORE `process_vm_readv` reads it (review 858 #5016).
    pub(in crate::memory_backend) fn on_disk_copy_snapshot(
        window_base: u64,
        target_offset: u64,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>, ClearDiskCopySnapshotGate)
    {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        DISK_COPY_SNAPSHOT_GATES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(window_base, (target_offset, entered_tx, release_rx));
        (entered_rx, release_tx, ClearDiskCopySnapshotGate(window_base))
    }

    pub(super) fn wait_disk_copy_snapshot_gate(window_base: u64, runs: &[std::ops::Range<u64>]) {
        let gate = {
            let mut map = DISK_COPY_SNAPSHOT_GATES.lock().unwrap_or_else(|e| e.into_inner());
            let matches = map.get(&window_base).is_some_and(|(target, _, _)| {
                runs.iter().any(|r| r.start <= *target && *target < r.end)
            });
            if matches { map.remove(&window_base) } else { None }
        };
        if let Some((_, entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        }
    }

    static BACKING_PAGE_SYNC_HOOKS: LazyLock<
        Mutex<HashMap<(u64, u64), std::sync::mpsc::Sender<bool>>>,
    > = LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearBackingPageSyncHook(u64, u64);
    impl Drop for ClearBackingPageSyncHook {
        fn drop(&mut self) {
            BACKING_PAGE_SYNC_HOOKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(self.0, self.1));
        }
    }

    /// Notifies the returned receiver when `install_backing_page_sync` runs for
    /// `(window_base, target_offset)`, reporting whether the disk currently has a staged
    /// `unflushed_group` prefix with no queued/in-flight commits (review 858 #5016).
    pub(in crate::memory_backend) fn on_backing_page_sync(
        window_base: u64,
        target_offset: u64,
    ) -> (std::sync::mpsc::Receiver<bool>, ClearBackingPageSyncHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        BACKING_PAGE_SYNC_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((window_base, target_offset), tx);
        (rx, ClearBackingPageSyncHook(window_base, target_offset))
    }

    pub(super) fn notify_backing_page_sync(window_base: u64, offset: u64, has_staged: bool) {
        if let Some(tx) = BACKING_PAGE_SYNC_HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(window_base, offset))
        {
            let _ = tx.send(has_staged);
        }
    }

    static RECLAIM_PERMIT_BUSY_HOOKS: LazyLock<Mutex<HashMap<u64, std::sync::mpsc::Sender<()>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearReclaimPermitBusyHook(u64);
    impl Drop for ClearReclaimPermitBusyHook {
        fn drop(&mut self) {
            RECLAIM_PERMIT_BUSY_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Notifies the returned receiver the first time `step_reclaim_disk_private` for `window_base`
    /// observes `DiskReclaimPool::try_acquire_permit() == None` (review 849 #4977).
    pub(in crate::memory_backend) fn on_reclaim_permit_busy(
        window_base: u64,
    ) -> (std::sync::mpsc::Receiver<()>, ClearReclaimPermitBusyHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        RECLAIM_PERMIT_BUSY_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).insert(window_base, tx);
        (rx, ClearReclaimPermitBusyHook(window_base))
    }

    pub(super) fn notify_reclaim_permit_busy(window_base: u64) {
        if let Some(tx) =
            RECLAIM_PERMIT_BUSY_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&window_base)
        {
            let _ = tx.send(());
        }
    }

    /// Occupies every worker slot in [`super::DiskReclaimPool`] until the returned guard drops,
    /// letting tests verify that a saturated reclaim pool never pauses or stalls guest commits
    /// (review 842 #4936).
    pub(in crate::memory_backend) fn saturate_reclaim_pool_for_test() -> impl Drop {
        use std::sync::{Arc, Condvar, PoisonError};
        use std::time::Duration;

        struct ReleaseOnDrop {
            release: Arc<(Mutex<bool>, Condvar)>,
            done: Arc<(Mutex<usize>, Condvar)>,
            count: usize,
        }
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                {
                    let (mu, cv) = &*self.release;
                    *mu.lock().unwrap_or_else(PoisonError::into_inner) = true;
                    cv.notify_all();
                }
                let (mu, cv) = &*self.done;
                let g = mu.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = cv.wait_timeout_while(g, Duration::from_secs(5), |n| *n < self.count);
            }
        }
        let pool = super::DiskReclaimPool::global().expect("reclaim pool");
        let count = super::disk_reclaim_pool_threads();
        let entered = Arc::new((Mutex::new(0usize), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let done = Arc::new((Mutex::new(0usize), Condvar::new()));
        for _ in 0..count {
            let permit = pool.try_acquire_permit().expect("reclaim pool slot available in test");
            let entered_cb = Arc::clone(&entered);
            let release_cb = Arc::clone(&release);
            let done_cb = Arc::clone(&done);
            pool.enqueue(Box::new(move |_live, _committed| {
                let _permit = permit;
                {
                    let (mu, cv) = &*entered_cb;
                    let mut n = mu.lock().unwrap_or_else(PoisonError::into_inner);
                    *n += 1;
                    cv.notify_all();
                }
                {
                    let (mu, cv) = &*release_cb;
                    let mut open = mu.lock().unwrap_or_else(PoisonError::into_inner);
                    while !*open {
                        open = cv.wait(open).unwrap_or_else(PoisonError::into_inner);
                    }
                }
                drop(_permit);
                let (mu, cv) = &*done_cb;
                let mut n = mu.lock().unwrap_or_else(PoisonError::into_inner);
                *n += 1;
                cv.notify_all();
            }));
        }
        {
            let (mu, cv) = &*entered;
            let g = mu.lock().unwrap_or_else(PoisonError::into_inner);
            let (g2, _) = cv.wait_timeout_while(g, Duration::from_secs(5), |n| *n < count).unwrap();
            assert_eq!(*g2, count, "reclaim pool workers did not all enter saturation gate");
        }
        assert!(
            pool.try_acquire_permit().is_none(),
            "saturated reclaim pool must reject additional try_acquire_permit calls"
        );
        ReleaseOnDrop { release, done, count }
    }

    type LookupGate = (
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    );
    static LOOKAHEAD_LOOKUP_GATES: LazyLock<Mutex<HashMap<u64, LookupGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearLookaheadLookupGate(u64);
    impl Drop for ClearLookaheadLookupGate {
        fn drop(&mut self) {
            LOOKAHEAD_LOOKUP_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub(in crate::memory_backend) fn on_lookahead_lookup(
        window_base: u64,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
        ClearLookaheadLookupGate,
    ) {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (cancelling_tx, cancelling_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        LOOKAHEAD_LOOKUP_GATES
            .lock()
            .unwrap()
            .insert(window_base, (started_tx, release_rx, cancelling_tx, finish_rx));
        (started_rx, release_tx, cancelling_rx, finish_tx, ClearLookaheadLookupGate(window_base))
    }

    pub(super) fn take_lookahead_lookup_gate(window_base: u64) -> Option<LookupGate> {
        LOOKAHEAD_LOOKUP_GATES.lock().unwrap().remove(&window_base)
    }

    static DETACH_WAITING_FOR_LOOKAHEAD: LazyLock<
        Mutex<HashMap<u64, std::sync::mpsc::Sender<()>>>,
    > = LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDetachWaitingHook(u64);
    impl Drop for ClearDetachWaitingHook {
        fn drop(&mut self) {
            DETACH_WAITING_FOR_LOOKAHEAD.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Registers a positive acknowledgement fired inside `LookaheadTracker::abort_and_wait`
    /// only when `detach_disk` reaches the wait loop with an active lookahead/reclaim worker
    /// (`state.tasks > 0 || state.reclaim_active`; review 395 finding 2407).
    pub(in crate::memory_backend) fn on_detach_waiting_for_lookahead(
        window_base: u64,
    ) -> (std::sync::mpsc::Receiver<()>, ClearDetachWaitingHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        DETACH_WAITING_FOR_LOOKAHEAD.lock().unwrap().insert(window_base, tx);
        (rx, ClearDetachWaitingHook(window_base))
    }

    pub(super) fn notify_detach_waiting_for_lookahead(window_base: u64) {
        if window_base != 0
            && let Some(tx) = DETACH_WAITING_FOR_LOOKAHEAD.lock().unwrap().remove(&window_base)
        {
            let _ = tx.send(());
        }
    }

    static DETACH_REPLY_BOUNDARY: LazyLock<
        Mutex<HashMap<u64, std::sync::mpsc::Sender<(bool, usize)>>>,
    > = LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::memory_backend) struct ClearDetachReplyBoundaryHook(u64);
    impl Drop for ClearDetachReplyBoundaryHook {
        fn drop(&mut self) {
            DETACH_REPLY_BOUNDARY.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Observes `(active_after_fence, cell_refs_at_reply)` captured on the server thread right
    /// after `stop_and_wait_lookahead()` crosses the fence and right before `detach_disk` replies
    /// `Ok(Ok(()))`, proving deterministically that the server waited until every worker dropped
    /// its `BlockDevice` / `OpenCell` ref (review 396 finding 2417).
    pub(in crate::memory_backend) fn on_detach_reply_boundary(
        window_base: u64,
    ) -> (std::sync::mpsc::Receiver<(bool, usize)>, ClearDetachReplyBoundaryHook) {
        let (tx, rx) = std::sync::mpsc::channel();
        DETACH_REPLY_BOUNDARY.lock().unwrap().insert(window_base, tx);
        (rx, ClearDetachReplyBoundaryHook(window_base))
    }

    pub(super) fn notify_detach_reply_boundary(
        window_base: u64,
        active_after_fence: bool,
        cell_refs_at_reply: usize,
    ) {
        if window_base != 0
            && let Some(tx) = DETACH_REPLY_BOUNDARY.lock().unwrap().remove(&window_base)
        {
            let _ = tx.send((active_after_fence, cell_refs_at_reply));
        }
    }

    pub(super) fn set_vm_inflight(base: u64, count: usize) {
        let mut map = VM_INFLIGHT_FAULTS.lock().unwrap_or_else(|e| e.into_inner());
        if count == 0 {
            map.remove(&base);
        } else {
            map.insert(base, count);
        }
    }

    pub(in crate::memory_backend) fn vm_inflight_faults(base: u64) -> usize {
        VM_INFLIGHT_FAULTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&base)
            .copied()
            .unwrap_or(0)
    }

    pub(in crate::memory_backend) struct ClearPendingFaultHook(u64);
    impl Drop for ClearPendingFaultHook {
        fn drop(&mut self) {
            PENDING_FAULT_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub(in crate::memory_backend) fn on_pending_fault_queued(
        address: u64,
        hook: impl FnOnce() + Send + 'static,
    ) -> ClearPendingFaultHook {
        PENDING_FAULT_HOOKS.lock().unwrap().insert(address, Box::new(hook));
        ClearPendingFaultHook(address)
    }

    pub(super) fn notify_pending_fault_queued(address: u64) {
        let hook = PENDING_FAULT_HOOKS.lock().unwrap().remove(&address);
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(in crate::memory_backend) struct ClearPersistScanHook(u64);
    impl Drop for ClearPersistScanHook {
        fn drop(&mut self) {
            PERSIST_SCAN_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub(in crate::memory_backend) fn on_persist_scan_started(
        base: u64,
        hook: impl FnOnce() + Send + 'static,
    ) -> ClearPersistScanHook {
        PERSIST_SCAN_HOOKS.lock().unwrap().insert(base, Box::new(hook));
        ClearPersistScanHook(base)
    }

    pub(super) fn notify_persist_scan_started(base: u64) {
        let hook = PERSIST_SCAN_HOOKS.lock().unwrap().remove(&base);
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Focused test harness exposing [`Vm::quiesce_commit_queue_publish`] alongside real kernel
/// `userfaultfd` faults queued into `pending_faults`, `inflight_faults`, or
/// `deferred_cold_faults` (board 15725).
#[cfg(all(test, target_os = "linux"))]
pub(super) struct TestVm(Vm);

#[cfg(all(test, target_os = "linux"))]
impl TestVm {
    pub(super) fn connect(
        listening: Listening,
        tenant: Arc<Tenant>,
        embedded: Arc<EmbeddedCell>,
        limits: Limits,
    ) -> Result<Self, String> {
        Vm::connect(listening, tenant, embedded, limits, None, None).map(Self)
    }

    pub(super) fn ram_node_bytes(&self) -> u64 {
        node_bytes(self.0.blocks())
    }

    pub(super) fn clone_peer(&self) -> Result<Peer, String> {
        self.0.peer.try_clone().map_err(|err| err.to_string())
    }

    fn read_next_fault(&self, timeout: Duration) -> Result<Fault, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err("timed out waiting for uffd fault".into());
            };
            let wait_ms = (left.as_millis().min(50) as i32).max(1);
            match self.0.uffd().next(wait_ms, None) {
                Ok(Next::Fault(fault)) => return Ok(fault),
                Ok(Next::Nothing | Next::Also) => continue,
                Err(err) => return Err(format!("reading uffd fault: {err}")),
            }
        }
    }

    pub(super) fn queue_next_fault_into_pending(
        &mut self,
        timeout: Duration,
    ) -> Result<u64, String> {
        let fault = self.read_next_fault(timeout)?;
        let addr = fault.address;
        self.0.pending_faults.push_back(fault);
        Ok(addr)
    }

    pub(super) fn admit_next_fault_async(
        &mut self,
        timeout: Duration,
    ) -> Result<(u64, bool), String> {
        let fault = self.read_next_fault(timeout)?;
        let addr = fault.address;
        self.0.fault(fault)?;
        Ok((addr, !self.0.inflight_faults.is_empty()))
    }

    pub(super) fn queue_next_fault_into_deferred(
        &mut self,
        timeout: Duration,
    ) -> Result<u64, String> {
        let fault = self.read_next_fault(timeout)?;
        let ps = page_size();
        let page = fault.address & !(ps - 1);
        self.0.deferred_cold_faults.push_back(DeferredColdFault {
            wake: page..page + ps,
            admitted_at: Instant::now(),
            work: DeferredWork::Fault { fault, lookahead_observed: false },
        });
        Ok(fault.address)
    }

    pub(super) fn quiesce_publish_gate(
        &mut self,
        publish_gate: Arc<Mutex<bool>>,
    ) -> Result<(Duration, bool), String> {
        let (ctrl_tx, _ctrl_rx) = mpsc::channel();
        let ctrl_bell = Arc::new(Bell::new().map_err(|err| err.to_string())?);
        let reply_bell = Arc::new(Bell::new().map_err(|err| err.to_string())?);
        let fast_path = Arc::new(Mutex::new(VqDiskFastPath {
            epoch: 0,
            paused: false,
            reclaim_protected: Vec::new(),
            barrier_parked: false,
            revoked: true,
            bound_disk_id: None,
            active: None,
        }));
        let handle = CommitQueueHandle {
            region_index: 0,
            device: "test-vq".into(),
            ctrl_tx,
            ctrl_bell,
            reply_bell,
            fast_path,
            stop_flag: Arc::new(AtomicBool::new(true)),
            publish_gate: publish_gate.clone(),
            stopped: true,
            thread: None,
        };
        let started = Instant::now();
        self.0.quiesce_commit_queue_publish(&handle);
        let elapsed = started.elapsed();
        let stopped = publish_gate.try_lock().is_ok_and(|g| *g);
        Ok((elapsed, stopped))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(
    clippy::single_range_in_vec_init,
    reason = "a list of one page run is a list of runs, as the code under test takes"
)]
mod commit_worker_tests {
    use super::*;
    use std::thread::ThreadId;

    #[test]
    fn commit_worker_reuses_thread_buffer_and_runs() {
        let seen_threads: Arc<Mutex<Vec<(ThreadId, usize)>>> = Arc::default();
        let seen = seen_threads.clone();
        let worker = CommitWorker::<(u64, Vec<Range<u64>>), Result<DiskStats, String>, ()>::spawn_with_handlers(
            move |buf, (wp_ns, runs)| {
                let need = runs.iter().map(|r| (r.end - r.start) as usize).max().unwrap_or(0);
                if buf.len() < need {
                    buf.resize(need, 0);
                }
                seen.lock().unwrap().push((std::thread::current().id(), buf.capacity()));
                let res = Ok(DiskStats {
                    commits: 1,
                    pages: runs.len() as u64,
                    wp_faults: 0,
                    wp_ns,
                    read_ns: 0,
                    write_ns: 0,
                    flush_ns: 0,
                    ..DiskStats::default()
                });
                (res, runs)
            },
            |_, _| Ok(DiskStats::default()),
        )
        .unwrap();

        let mut prev_runs_cap = 0;
        let mut runs = Vec::new();
        for i in 1..=3u64 {
            runs.clear();
            runs.push(0..4096 * i);
            worker.copy_bell.answer();
            assert!(worker.submit_copy((i * 10, runs)));
            let (res, returned) = loop {
                match worker.try_recv_copy() {
                    Ok(done) => break done,
                    Err(TryRecvError::Empty) => worker.copy_bell.wait(1000).unwrap(),
                    Err(TryRecvError::Disconnected) => panic!("worker disconnected"),
                }
            };
            let stats = res.unwrap();
            assert_eq!(stats.commits, 1);
            assert_eq!(stats.pages, 1);
            assert_eq!(stats.wp_ns, i * 10);
            assert!(returned.capacity() >= prev_runs_cap);
            prev_runs_cap = returned.capacity();
            runs = returned;
        }

        let log = seen_threads.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].0, log[1].0);
        assert_eq!(log[1].0, log[2].0);
        assert!(log[2].1 >= 4096 * 3);
    }

    #[test]
    fn commit_worker_panic_rings_bell_and_disconnects() {
        let worker = CommitWorker::<Vec<Range<u64>>, (), ()>::spawn_with_handlers(
            |_, _| -> ((), Vec<Range<u64>>) {
                panic!("boom");
            },
            |_, _| Ok(DiskStats::default()),
        )
        .unwrap();
        worker.copy_bell.answer();
        assert!(worker.submit_copy(vec![0..4096]));
        loop {
            match worker.try_recv_copy() {
                Err(TryRecvError::Disconnected) => break,
                Err(TryRecvError::Empty) => worker.copy_bell.wait(1000).unwrap(),
                Ok(_) => panic!("expected disconnect after panic"),
            }
        }
    }

    #[test]
    fn async_flush_worker_coalesces_batches_drains_on_drop_and_isolates_errors() {
        use std::sync::Barrier;

        let ps = page_size() as usize;
        let gate = Arc::new(Barrier::new(2));
        let gate_worker = gate.clone();
        let batches: Arc<Mutex<Vec<(u64, Vec<Vec<(u64, u8)>>)>>> = Arc::default();
        let batches_worker = batches.clone();
        let first = Arc::new(AtomicBool::new(true));
        let first_worker = first.clone();

        let worker = CommitWorker::<(), (), ()>::spawn_with_handlers(
            |_, ()| ((), Vec::new()),
            move |_, batch| {
                let disk_id = batch[0].disk_id;
                if first_worker.swap(false, Ordering::AcqRel) {
                    // Hold batch 0 so commits 1..=3 queue up and coalesce into one batch.
                    gate_worker.wait();
                }
                if disk_id == 99 {
                    return Err("injected disk 99 error".into());
                }
                let recorded: Vec<Vec<(u64, u8)>> = batch
                    .iter()
                    .map(|c| {
                        let mut off = 0usize;
                        c.slices
                            .iter()
                            .map(|&(at, len)| {
                                let b = c.bytes[off];
                                off += len;
                                (at, b)
                            })
                            .collect()
                    })
                    .collect();
                batches_worker.lock().unwrap().push((disk_id, recorded));
                Ok(DiskStats { flush_ns: 42, ..DiskStats::default() })
            },
        )
        .unwrap();

        // Batch 0 blocks on `gate` while commits 1..=3 enqueue for disk 1.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x10; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        // Wait until commit 0 is in-flight so commits 1..=3 are guaranteed to coalesce.
        while {
            let s = worker.flush.state.lock().unwrap();
            s.in_flight != Some(1)
        } {
            std::thread::yield_now();
        }
        for (off, byte) in [(0u64, 0x20u8), (0, 0x30), (ps as u64, 0x40)] {
            assert!(
                worker
                    .enqueue(QueuedCommit {
                        disk_id: 1,
                        blocks: (),
                        discards: Vec::new(),
                        slices: vec![(off, ps)],
                        bytes: vec![byte; ps],
                        flush: true,
                        abort_staged: false,
                    })
                    .unwrap()
            );
        }
        // Also enqueue two commits for disk 99 (which fails) and one for disk 2 (which must still
        // succeed even after disk 99 fails).
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 99,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x99; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 99,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x9A; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 2,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x77; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        gate.wait();
        worker.drain_blocking();

        let err99 = worker.take_outcome(99).unwrap().expect("disk 99 outcome");
        assert!(err99.error.as_deref().is_some_and(|e| e.contains("injected")));
        // Enqueueing to a failed disk must return Ok(false) atomically rather than accepting a
        // snapshot that the worker would later discard (review 325).
        assert!(
            !worker
                .enqueue(QueuedCommit {
                    disk_id: 99,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x9B; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        // Forgetting a detached failed disk clears its failure tracking (board 15531, review 343).
        worker.forget_disk(99);
        assert!(!worker.flush.state.lock().unwrap().failed_disks.contains(&99));
        let ok1 = worker.take_outcome(1).unwrap().expect("disk 1 outcome");
        assert!(ok1.error.is_none());
        assert_eq!(ok1.stats.flush_ns, 84); // 2 flushes: batch 0 + coalesced batch (1,2,3)
        let ok2 = worker.take_outcome(2).unwrap().expect("disk 2 outcome");
        assert!(ok2.error.is_none());

        // Enqueue one final commit and immediately drop the worker without calling drain_blocking:
        // Drop must flush it before returning.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 2,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(ps as u64, ps)],
                    bytes: vec![0x88; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        drop(worker);

        let log = batches.lock().unwrap();
        assert_eq!(log[0], (1, vec![vec![(0, 0x10)]]));
        assert_eq!(log[1], (1, vec![vec![(0, 0x20)], vec![(0, 0x30)], vec![(ps as u64, 0x40)]]));
        assert_eq!(log[2], (2, vec![vec![(0, 0x77)]]));
        assert_eq!(log[3], (2, vec![vec![(ps as u64, 0x88)]]));
    }

    #[test]
    fn commit_worker_coalesce_window_batches_idle_burst_and_wakes_immediately_on_bypass() {
        // Use a fixed small synthetic payload so the count threshold is isolated regardless of
        // host page size (review 325).
        const SMALL: usize = 1024;

        let wait_linger = |shared: &Arc<FlushShared<()>>| {
            let start = Instant::now();
            while !shared.state.lock().unwrap().waiting_linger {
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "flush thread never entered timed linger wait"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        // 1. Long linger window (10 s): synchronize at timed-wait entry (`waiting_linger == true`)
        //    before exercising every bypass trigger so a broken condvar wakeup cannot be masked.
        let batch_lens = Arc::new(Mutex::new(Vec::<usize>::new()));
        let batch_lens_worker = batch_lens.clone();
        let worker = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            move |_, batch| {
                batch_lens_worker.lock().unwrap().push(batch.len());
                Ok(DiskStats { flush_ns: 1, ..DiskStats::default() })
            },
            Duration::from_secs(10),
        )
        .unwrap();
        let shared = worker.flush_shared();

        let wait_batches = |expected: usize| {
            let start = Instant::now();
            while batch_lens.lock().unwrap().len() < expected {
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "expected {expected} flushed batches without waiting for 10s linger"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        };

        // (a) Commit count threshold wakes out of timed linger and flushes without draining.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0x11; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_linger(&shared);
        for i in 1..DISK_FLUSH_COALESCE_COMMITS {
            assert!(
                worker
                    .enqueue(QueuedCommit {
                        disk_id: 1,
                        blocks: (),
                        discards: Vec::new(),
                        slices: vec![((i * SMALL) as u64, SMALL)],
                        bytes: vec![0x11; SMALL],
                        flush: true,
                        abort_staged: false,
                    })
                    .unwrap()
            );
        }
        wait_batches(1);

        // (b) Byte threshold wakes out of timed linger and flushes without draining.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0x20; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_linger(&shared);
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(SMALL as u64, DISK_FLUSH_COALESCE_BYTES)],
                    bytes: vec![0x22; DISK_FLUSH_COALESCE_BYTES],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_batches(2);

        // (c) `wait_for_flush_with` (the shared waiter loop called by `Vm::wait_for_flush_condition`
        //     for live disk fences and backpressure) registers urgency and wakes the flush thread
        //     out of timed linger via `Bell` immediately (board 15530, review 343).
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0x30; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_linger(&shared);
        let t_urgent = Instant::now();
        wait_for_flush_with(
            &shared,
            |s| s.in_flight != Some(1) && !s.queue.iter().any(|(c, _, _, _)| c.disk_id == 1),
            |bell| {
                // Use a 5 s wait timeout (> 2 s elapsed assertion) so a missing completion
                // `bell.ring()` fails the test rather than silently succeeding on timeout
                // (review 345).
                bell.wait(5000).map_err(|err| format!("bell wait: {err}"))?;
                bell.answer();
                Ok(())
            },
        )
        .unwrap();
        assert!(t_urgent.elapsed() < Duration::from_secs(2));
        assert_eq!(batch_lens.lock().unwrap().len(), 3);

        // (d) `drain_blocking()` wakes out of timed linger immediately.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0x33; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_linger(&shared);
        let t_drain = Instant::now();
        worker.drain_blocking();
        assert!(t_drain.elapsed() < Duration::from_secs(2));
        assert_eq!(batch_lens.lock().unwrap().len(), 4);

        // (e) `Drop` wakes out of timed linger and flushes immediately.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0x44; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        wait_linger(&shared);
        let t_drop = Instant::now();
        drop(worker);
        assert!(t_drop.elapsed() < Duration::from_secs(2));
        assert_eq!(
            batch_lens.lock().unwrap().as_slice(),
            &[DISK_FLUSH_COALESCE_COMMITS, 2, 1, 1, 1]
        );

        // 2. Buffer pool aggregate capacity cap: recycling 16 x 1 MiB buffers must retain at most
        //    MAX_POOLED_DISK_BUF_TOTAL_BYTES (8 MiB), while 64 x 32 KiB buffers all stay pooled.
        let pool_worker = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            |_, _| Ok(DiskStats::default()),
            Duration::ZERO,
        )
        .unwrap();
        for _ in 0..16 {
            pool_worker.recycle_buf(Vec::with_capacity(MAX_POOLED_DISK_BUF_BYTES));
        }
        {
            let s = pool_worker.flush.state.lock().unwrap();
            assert!(
                s.buf_pool_cap <= MAX_POOLED_DISK_BUF_TOTAL_BYTES,
                "pool retained {} bytes past cap {}",
                s.buf_pool_cap,
                MAX_POOLED_DISK_BUF_TOTAL_BYTES
            );
            assert_eq!(
                s.buf_pool.len(),
                MAX_POOLED_DISK_BUF_TOTAL_BYTES / MAX_POOLED_DISK_BUF_BYTES
            );
        }
        while !pool_worker.flush.state.lock().unwrap().buf_pool.is_empty() {
            let _ = pool_worker.take_buf(0);
        }
        assert_eq!(pool_worker.flush.state.lock().unwrap().buf_pool_cap, 0);
        for _ in 0..MAX_POOLED_DISK_BUFS {
            pool_worker.recycle_buf(Vec::with_capacity(32 << 10));
        }
        assert_eq!(pool_worker.flush.state.lock().unwrap().buf_pool.len(), MAX_POOLED_DISK_BUFS);
        drop(pool_worker);

        // 2b. Idle buffer release: after `idle_shrink_delay` with an empty queue, pooled buffers
        //     are released back to the allocator so idle VMs do not retain up to 8 MiB each.
        let idle_worker = CommitWorker::<(), (), ()>::spawn_with_handlers_timing(
            |_, ()| ((), Vec::new()),
            |_, _| Ok(DiskStats::default()),
            Duration::ZERO,
            Duration::from_millis(20),
        )
        .unwrap();
        assert!(
            idle_worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, 4096)],
                    bytes: vec![0x55; 4096],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let s = idle_worker.flush.state.lock().unwrap();
            if s.outcomes.contains_key(&1)
                && s.queue.is_empty()
                && s.in_flight.is_none()
                && s.buf_pool_cap == 0
                && s.buf_pool.is_empty()
            {
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(10));
        }
        {
            let s = idle_worker.flush.state.lock().unwrap();
            assert_eq!(s.buf_pool_cap, 0, "idle CommitWorker must release pooled buffers");
            assert!(s.buf_pool.is_empty());
        }
        drop(idle_worker);

        // 3. Controlled-time `FlushState::linger_remaining` multi-disk arithmetic (board 15530,
        //    review 343): removing expired disk 1 leaves disk 2 with its exact remaining window
        //    (neither inheriting disk 1's expired timestamp nor restarting a fresh full window).
        {
            let mut state = FlushState::<()>::default();
            let t0 = Instant::now();
            let window = Duration::from_millis(5);
            state.queue.push_back((
                QueuedCommit {
                    disk_id: 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0xA1; SMALL],
                    flush: true,
                    abort_staged: false,
                },
                t0,
                1,
                false,
            ));
            state.queue.push_back((
                QueuedCommit {
                    disk_id: 2,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0xB1; SMALL],
                    flush: true,
                    abort_staged: false,
                },
                t0 + Duration::from_millis(4),
                2,
                false,
            ));
            let at_5ms = t0 + Duration::from_millis(5);
            assert_eq!(state.linger_remaining(at_5ms, window), None);
            // Extract disk 1 using the production `pop_target_batch` path; surviving disk 2
            // (enqueued at t0 + 4ms) must keep its exact 4ms remaining at t0 + 5ms (review 345).
            let mut popped = Vec::new();
            assert_eq!(state.pop_target_batch(&mut popped), Some((1, SMALL, 1, false)));
            assert_eq!(popped.len(), 1);
            assert_eq!(
                state.linger_remaining(at_5ms, window),
                Some(Duration::from_millis(4)),
                "surviving disk 2 must keep its own enqueue timestamp (not expired and not reset)"
            );
            assert_eq!(state.linger_remaining(t0 + Duration::from_millis(9), window), None);
        }

        // 4. Live multi-disk worker with unwind-safe gate (no hang on panic) and 1 h window
        //    (board 15530, review 345): disk 1 (expired) flushes immediately while surviving
        //    disk 2 keeps its enqueue timestamp, enters timed linger, and coalesces a second
        //    disk-2 commit before drain.
        struct Gate {
            open: Mutex<bool>,
            cv: Condvar,
        }
        impl Gate {
            fn new() -> Self {
                Self { open: Mutex::new(false), cv: Condvar::new() }
            }
            fn wait(&self) {
                let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
                while !*open {
                    open = self.cv.wait(open).unwrap_or_else(PoisonError::into_inner);
                }
            }
            fn release(&self) {
                let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
                *open = true;
                self.cv.notify_all();
            }
        }
        struct ReleaseOnDrop(Arc<Gate>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        let gate = Arc::new(Gate::new());
        let gate_worker = gate.clone();
        let multi_flushed = Arc::new(Mutex::new(Vec::<(u64, usize)>::new()));
        let multi_flushed_worker = multi_flushed.clone();
        let multi = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            move |_, batch| {
                let disk_id = batch[0].disk_id;
                if disk_id == 10 {
                    gate_worker.wait();
                }
                multi_flushed_worker.lock().unwrap().push((disk_id, batch.len()));
                Ok(DiskStats { flush_ns: 1, ..DiskStats::default() })
            },
            Duration::from_secs(3600),
        )
        .unwrap();
        // Declared AFTER `multi` so if any assertion panics before `release()`, `ReleaseOnDrop`
        // opens the gate before `CommitWorker::drop` joins `flush_thread`.
        let release_gate = ReleaseOnDrop(gate.clone());
        let multi_shared = multi.flush_shared();
        assert!(
            multi
                .enqueue(QueuedCommit {
                    disk_id: 10,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, SMALL)],
                    bytes: vec![0xA0; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        {
            let _urgent = multi_shared.enter_urgent();
            while multi_shared.state.lock().unwrap().in_flight != Some(10) {
                std::thread::yield_now();
            }
        }
        let now = Instant::now();
        let expired = now.checked_sub(Duration::from_secs(7200)).unwrap_or(now);
        assert!(
            multi
                .enqueue_at(
                    QueuedCommit {
                        disk_id: 1,
                        blocks: (),
                        discards: Vec::new(),
                        slices: vec![(0, SMALL)],
                        bytes: vec![0xA1; SMALL],
                        flush: true,
                        abort_staged: false,
                    },
                    expired,
                )
                .unwrap()
        );
        assert!(
            multi
                .enqueue_at(
                    QueuedCommit {
                        disk_id: 2,
                        blocks: (),
                        discards: Vec::new(),
                        slices: vec![(0, SMALL)],
                        bytes: vec![0xB1; SMALL],
                        flush: true,
                        abort_staged: false,
                    },
                    now,
                )
                .unwrap()
        );
        drop(release_gate);
        wait_linger(&multi_shared);
        assert_eq!(multi_flushed.lock().unwrap().as_slice(), &[(10, 1), (1, 1)]);
        assert!(
            multi
                .enqueue(QueuedCommit {
                    disk_id: 2,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(SMALL as u64, SMALL)],
                    bytes: vec![0xB2; SMALL],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        multi.drain_blocking();
        assert_eq!(multi_flushed.lock().unwrap().as_slice(), &[(10, 1), (1, 1), (2, 2)]);
    }

    #[test]
    fn commit_worker_pools_threads_across_many_vms() {
        let copy_threads: Arc<Mutex<std::collections::HashSet<ThreadId>>> = Arc::default();
        let flush_threads: Arc<Mutex<std::collections::HashSet<ThreadId>>> = Arc::default();
        let mut workers = Vec::new();
        let mut weak_flushes = Vec::new();

        for i in 0..32u64 {
            let ct = copy_threads.clone();
            let ft = flush_threads.clone();
            let w = CommitWorker::<u64, u64, ()>::spawn_with_handlers_window(
                move |_, id| {
                    ct.lock().unwrap().insert(std::thread::current().id());
                    (id, Vec::new())
                },
                move |_, _| {
                    ft.lock().unwrap().insert(std::thread::current().id());
                    Ok(DiskStats::default())
                },
                Duration::ZERO,
            )
            .unwrap();
            weak_flushes.push(Arc::downgrade(&w.flush));
            w.copy_bell.answer();
            assert!(w.submit_copy(i));
            assert!(
                w.enqueue(QueuedCommit {
                    disk_id: i + 1,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, 4096)],
                    bytes: vec![0xAA; 4096],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
            );
            workers.push(w);
        }

        for (i, w) in workers.iter().enumerate() {
            let (id, _) = loop {
                match w.try_recv_copy() {
                    Ok(done) => break done,
                    Err(TryRecvError::Empty) => w.copy_bell.wait(1000).unwrap(),
                    Err(TryRecvError::Disconnected) => panic!("worker {i} disconnected"),
                }
            };
            assert_eq!(id, i as u64);
            w.drain_blocking();
        }

        let max_pool = disk_pool_threads();
        let copy_seen = copy_threads.lock().unwrap().len();
        let flush_seen = flush_threads.lock().unwrap().len();
        assert!(copy_seen >= 1 && copy_seen <= max_pool, "copy threads {copy_seen} > {max_pool}");
        assert!(
            flush_seen >= 1 && flush_seen <= max_pool,
            "flush threads {flush_seen} > {max_pool}"
        );

        drop(workers);
        // Ensure no Arc reference cycle keeps per-VM `FlushShared` alive after `CommitWorker`
        // drops.
        let deadline = Instant::now() + Duration::from_secs(2);
        while weak_flushes.iter().any(|w| w.strong_count() > 0) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        for (i, w) in weak_flushes.iter().enumerate() {
            assert_eq!(w.strong_count(), 0, "worker {i} leaked FlushShared Arc");
        }
    }

    #[test]
    fn normalize_guest_dirty_runs_sorts_merges_and_filters_unmaterialized_nodes() {
        let ps = 4096u64;
        let lazy_ranges = vec![4 * ps..8 * ps];
        let raw = vec![8 * ps..10 * ps, 2 * ps..6 * ps, 0..ps];
        let extra: BTreeSet<u64> = [ps, 10 * ps].into_iter().collect();
        let mut out: Vec<Range<u64>> = Vec::new();
        normalize_guest_dirty_runs(raw, &extra, &lazy_ranges, 12 * ps, ps, &mut out);
        // Node 0: [0..4*ps), Node 1 (lazy): filtered out, Node 2: [8*ps..11*ps).
        assert_eq!(out, vec![0..4 * ps, 8 * ps..11 * ps]);
    }

    #[test]
    fn merge_dirty_runs_merges_and_clamps() {
        let ps = 4096u64;
        let base = vec![0..2 * ps, 4 * ps..6 * ps, 9 * ps..12 * ps];
        let extra: BTreeSet<u64> = [2 * ps, 3 * ps, 5 * ps, 8 * ps, 11 * ps].into_iter().collect();
        let mut out: Vec<Range<u64>> = Vec::new();
        merge_dirty_runs(&base, &extra, 10 * ps, ps, &mut out);
        assert_eq!(out, vec![0..6 * ps, 8 * ps..10 * ps]);
    }

    /// board 15559 + review 380 #2303 + review 387 #2337 + review 389 #2360: `DiskLookahead`
    /// doubles `1 -> 2 -> 4 -> 8` on sequential logical node faults, tracks per-worker
    /// reservations independently so an overlapping second worker finishing first never skips a
    /// hole left when the first worker hits budget early, clamps to `max_nodes`, and resets on
    /// random jumps.
    #[test]
    fn disk_lookahead_ramps_dedups_clamps_and_resets() {
        let mut la = DiskLookahead::default();
        assert_eq!(la.plan_fault(0, 20), 0..0);
        let r1 = la.plan_fault(1, 20);
        assert_eq!(r1, 2..3); // window=1
        let (g1, w1) = la.admit_window(r1.clone());
        la.progress.lock().unwrap().finish_worker(g1, w1, r1);

        // Simulated suppression / task-cap rejection at node 2: do NOT call admit_window.
        let r2_rejected = la.plan_fault(2, 20);
        assert_eq!(r2_rejected, 3..5); // window=2
        // When capacity returns at node 3, node 4..8 is reserved by worker A.
        let r3 = la.plan_fault(3, 20);
        assert_eq!(r3, 4..8); // window=4
        let (g3, wa) = la.admit_window(r3.clone());
        // Overlapping worker B reserves 8..13 while worker A is still in flight.
        let r4 = la.plan_fault(4, 20);
        assert_eq!(r4, 8..13); // window=8, skips active 4..8
        let (g4, wb) = la.admit_window(r4.clone());
        assert_eq!(g3, g4);
        // Worker B finishes ALL of 8..13 first; worker A hits budget after completing only 4..6
        // (leaving hole 6..8; review 389 finding 2360).
        {
            let mut progress = la.progress.lock().unwrap();
            progress.finish_worker(g4, wb, 8..13);
            progress.finish_worker(g3, wa, 4..6);
        }
        // Next sequential fault at node 5 MUST warm the unfinished hole 6..8 (not skip past 13)!
        let r5 = la.plan_fault(5, 20);
        assert_eq!(r5, 6..8);
        let (g5, wc) = la.admit_window(r5.clone());
        la.progress.lock().unwrap().finish_worker(g5, wc, r5);
        // After 6..8 fills in, fault at node 6 sees 7..13 already completed and advances to 13..15.
        let r6 = la.plan_fault(6, 20);
        assert_eq!(r6, 13..15);
        let _ = la.admit_window(r6);

        // Non-sequential jump resets window and progress.
        assert_eq!(la.plan_fault(15, 20), 0..0);
        let r16 = la.plan_fault(16, 20);
        assert_eq!(r16, 17..18);
        let _ = la.admit_window(r16);
        // Clamped to max_nodes = 20.
        let r17 = la.plan_fault(17, 20);
        assert_eq!(r17, 18..20);
        let _ = la.admit_window(r17);
        assert_eq!(la.plan_fault(18, 20), 0..0);
        la.reset();
        assert_eq!(la.plan_fault(19, 20), 0..0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_vq_commit_chain_and_req_validate_untrusted_inputs() {
        fn put_desc(buf: &mut [u8], idx: usize, addr: u64, len: u32, flags: u16, next: u16) {
            let off = idx * 16;
            buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
            buf[off + 12..off + 14].copy_from_slice(&flags.to_le_bytes());
            buf[off + 14..off + 16].copy_from_slice(&next.to_le_bytes());
        }
        let mut table = vec![0u8; 64 * 16];
        // Valid 3-descriptor chain: OUT hdr (8B) -> OUT runs (32B) -> IN resp (4B).
        put_desc(&mut table, 0, 0x1000, 8, 1, 1);
        put_desc(&mut table, 1, 0x2000, 32, 1, 2);
        put_desc(&mut table, 2, 0x3000, 4, 2, 0);
        let chain = parse_vq_commit_chain(&table, 64, 0).unwrap();
        assert_eq!(chain.out_descs, vec![(0x1000, 8), (0x2000, 32)]);
        assert_eq!(chain.out_total, 40);
        assert_eq!(chain.resp_gpa, 0x3000);

        // Descriptor cycle must return EINVAL without hanging.
        put_desc(&mut table, 3, 0x1000, 8, 1, 3);
        assert_eq!(parse_vq_commit_chain(&table, 64, 3).err(), Some(Errno::EINVAL));

        // Out-of-bounds head must return EINVAL.
        assert_eq!(parse_vq_commit_chain(&table, 64, 64).err(), Some(Errno::EINVAL));

        // OUT after IN must return EINVAL.
        put_desc(&mut table, 4, 0x3000, 4, 3, 5);
        put_desc(&mut table, 5, 0x1000, 8, 0, 0);
        assert_eq!(parse_vq_commit_chain(&table, 64, 4).err(), Some(Errno::EINVAL));

        let ps = 4096u64;
        let disk_size = 16 * ps;
        let make_req = |runs: &[(u64, u64)]| {
            let mut req = Vec::new();
            req.extend_from_slice(
                &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
            );
            req.extend_from_slice(&(runs.len() as u32).to_le_bytes());
            for &(off, len) in runs {
                req.extend_from_slice(&off.to_le_bytes());
                req.extend_from_slice(&len.to_le_bytes());
            }
            req
        };

        // Valid VqCommitReq with 2 page-aligned runs within disk_size.
        let req = make_req(&[(0, ps), (2 * ps, ps)]);
        let mut runs = Vec::new();
        parse_vq_commit_req(&req, disk_size, ps, &mut runs).unwrap();
        assert_eq!(runs, vec![0..ps, 2 * ps..3 * ps]);

        // Unknown flags must fail.
        let mut bad_flags = req.clone();
        bad_flags[0] |= 0x80;
        assert_eq!(parse_vq_commit_req(&bad_flags, disk_size, ps, &mut runs), Err(Errno::EINVAL));

        // Zero-length run must fail.
        let bad_zero = make_req(&[(0, 0)]);
        assert_eq!(parse_vq_commit_req(&bad_zero, disk_size, ps, &mut runs), Err(Errno::EINVAL));

        // Unaligned offset or length must fail.
        let bad_off = make_req(&[(128, ps)]);
        assert_eq!(parse_vq_commit_req(&bad_off, disk_size, ps, &mut runs), Err(Errno::EINVAL));
        let bad_len = make_req(&[(0, ps - 1)]);
        assert_eq!(parse_vq_commit_req(&bad_len, disk_size, ps, &mut runs), Err(Errno::EINVAL));

        // Run past disk_size must fail.
        let bad_oob = make_req(&[(disk_size, ps)]);
        assert_eq!(parse_vq_commit_req(&bad_oob, disk_size, ps, &mut runs), Err(Errno::EINVAL));

        // Overflowing offset + len must fail.
        let bad_wrap = make_req(&[(u64::MAX - ps + 1, ps)]);
        assert_eq!(parse_vq_commit_req(&bad_wrap, disk_size, ps, &mut runs), Err(Errno::EINVAL));
    }

    /// Doc-29 Fast WAL on `F_DISK`: urgent commits bypass the 5 ms `DISK_FLUSH_COALESCE_WINDOW`,
    /// hold durability (`flushed_seq` < `target_seq`) until the gated flush finishes, wake
    /// subscribed private `vq_bell` pipes (verified via `POLLIN`, not timeout) even if
    /// `shared.bell` was consumed by another waiter, and propagate flush errors as `Ok(Err(()))`
    /// (mapped to `EIO`).
    #[cfg(target_os = "linux")]
    #[test]
    fn urgent_fast_wal_flush_bypasses_coalesce_window_and_tracks_flushed_seq() {
        struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let (mu, cv) = &*self.0;
                *mu.lock().unwrap_or_else(PoisonError::into_inner) = true;
                cv.notify_all();
            }
        }
        let wait_bell_pollin = |bell: &Bell, timeout_ms: i32| {
            let mut pfd =
                libc::pollfd { fd: bell.fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Polls owned live bell read descriptor.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            assert_eq!(
                rc, 1,
                "expected private vq_bell POLLIN within {timeout_ms} ms, got rc={rc}"
            );
            assert_ne!(pfd.revents & libc::POLLIN, 0, "expected POLLIN revents");
            bell.answer();
        };

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let flushed = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
        let entered_cb = Arc::clone(&entered);
        let release_cb = Arc::clone(&release);
        let flushed_cb = Arc::clone(&flushed);
        let worker = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            move |_, batch| {
                let disk_id = batch[0].disk_id;
                if disk_id == 8 {
                    return Err("injected fast-wal append failure".into());
                }
                {
                    let (mu, cv) = &*entered_cb;
                    *mu.lock().unwrap() = true;
                    cv.notify_all();
                }
                {
                    let (mu, cv) = &*release_cb;
                    let mut go = mu.lock().unwrap();
                    while !*go {
                        go = cv.wait(go).unwrap();
                    }
                }
                let mut total = Vec::new();
                for c in batch.iter() {
                    total.extend_from_slice(&c.bytes);
                }
                flushed_cb.lock().unwrap().push((disk_id, total));
                Ok(DiskStats::default())
            },
            Duration::from_secs(3600),
        )
        .unwrap();
        // Declared after `worker` so unwind releases the gate BEFORE `worker` drops and joins.
        let _release_guard = ReleaseOnDrop(Arc::clone(&release));
        let shared = worker.flush_shared();
        let vq_bell = shared.subscribe_vq_bell().unwrap();
        assert_eq!(shared.pending_seq(7), Ok(Ok(None)));

        let seq1 = match shared.try_enqueue_bounded(
            QueuedCommit {
                disk_id: 7,
                blocks: (),
                discards: Vec::new(),
                slices: vec![(0, 4)],
                bytes: vec![1, 2, 3, 4],
                flush: true,
                abort_staged: false,
            },
            true,
        ) {
            Ok(TryEnqueue::Enqueued(s)) => s,
            Ok(TryEnqueue::QueueFull(_)) => panic!("expected Enqueued, got QueueFull"),
            Ok(TryEnqueue::DiskFailed) => panic!("expected Enqueued, got DiskFailed"),
            Err(err) => panic!("expected Enqueued, got Err({err})"),
        };
        assert_eq!(seq1, 1);

        // Must enter flush immediately (bypassing 1 h coalesce window) because `urgent = true`.
        {
            let (mu, cv) = &*entered;
            let g = mu.lock().unwrap();
            let (g2, _) = cv.wait_timeout_while(g, Duration::from_secs(5), |&mut e| !e).unwrap();
            assert!(*g2, "urgent flush lingered behind coalesce window");
        }
        // Vsock commit path must never ack asynchronously when `waits_for_fast_wal` is true, or
        // for quiesce/sync/eager-budget commits (board 16673).
        assert!(disk_commit_can_async(true, false, false, 64));
        assert!(!disk_commit_can_async(true, false, true, 64));
        assert!(!disk_commit_can_async(false, false, false, 64));
        assert!(!disk_commit_can_async(true, true, false, 64));
        assert!(!disk_commit_can_async(true, false, false, 0));

        // While the flush is blocked in-flight, durability MUST NOT be reported yet and VQ
        // completion polling MUST return `None` (no early ack).
        assert_eq!(shared.poll_flushed_seq(7), Ok(Ok(0)));
        assert_eq!(shared.pending_seq(7), Ok(Ok(Some(seq1))));
        assert_eq!(poll_pending_vq_completion(&shared, 7, seq1), None);

        // Release the flush, drain `shared.bell` as a competing VM waiter would, and verify our
        // private `vq_bell` still receives an explicit `POLLIN` wakeup and completion becomes 0.
        {
            let (mu, cv) = &*release;
            *mu.lock().unwrap() = true;
            cv.notify_all();
        }
        shared.bell.wait(5000).unwrap();
        wait_bell_pollin(&vq_bell, 5000);
        assert_eq!(shared.poll_flushed_seq(7), Ok(Ok(seq1)));
        assert_eq!(shared.pending_seq(7), Ok(Ok(None)));
        assert_eq!(poll_pending_vq_completion(&shared, 7, seq1), Some(0));
        assert_eq!(*flushed.lock().unwrap(), vec![(7, vec![1, 2, 3, 4])]);
        assert_eq!(shared.state.lock().unwrap().urgent_queued, 0);

        // A failed flush on disk 8 must ring `vq_bell` and surface `EIO` to the VQ completion path.
        let seq2 = match shared.try_enqueue_bounded(
            QueuedCommit {
                disk_id: 8,
                blocks: (),
                discards: Vec::new(),
                slices: vec![(0, 4)],
                bytes: vec![9; 4],
                flush: true,
                abort_staged: false,
            },
            true,
        ) {
            Ok(TryEnqueue::Enqueued(s)) => s,
            _ => panic!("expected Enqueued for disk 8"),
        };
        assert_eq!(seq2, 2);
        wait_bell_pollin(&vq_bell, 5000);
        assert_eq!(shared.poll_flushed_seq(8), Ok(Err(())));
        assert_eq!(shared.pending_seq(8), Ok(Err(())));
        assert_eq!(
            poll_pending_vq_completion(&shared, 8, seq2),
            Some(Errno::EIO.raw().cast_unsigned())
        );
        drop(worker);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn urgent_fast_wal_adaptive_linger_coalesces_concurrent_commits_and_resets_when_serial() {
        let mut state: FlushState<()> = FlushState::default();
        let t0 = Instant::now();
        let cap = Duration::from_secs(1);

        // First serial urgent commit: recent_concurrency is false -> 0 ms linger.
        state.queue.push_back((
            QueuedCommit {
                disk_id: 7,
                blocks: (),
                discards: Vec::new(),
                slices: vec![(0, 4)],
                bytes: vec![1; 4],
                flush: true,
                abort_staged: false,
            },
            t0,
            1,
            true,
        ));
        state.urgent_queued = 1;
        state.queued_bytes = 4;
        assert_eq!(state.linger_remaining(t0, cap), None);

        // Concurrent overlap arms adaptive linger based on EWMA flush RTT (clamped to 250us..1ms).
        let batcher = state.fast_wal_batchers.entry(7).or_default();
        batcher.observe(2, false, Duration::from_millis(8));
        // EWMA = (2000*3 + 8000)/4 = 3500 us -> 3500/8 = 437 us.
        assert_eq!(state.linger_remaining(t0, cap), Some(Duration::from_micros(437)));

        // An explicit drain/fence (`urgent_flush > 0`) bypasses adaptive linger immediately.
        state.urgent_flush = 1;
        assert_eq!(state.linger_remaining(t0, cap), None);
        state.urgent_flush = 0;
        assert_eq!(state.linger_remaining(t0, cap), Some(Duration::from_micros(437)));

        // Once linger expires, flush proceeds immediately.
        assert_eq!(state.linger_remaining(t0 + Duration::from_millis(1), cap), None);

        // A non-urgent commit at the front of the queue never stalls a queued urgent commit behind it.
        state.queue.push_front((
            QueuedCommit {
                disk_id: 9,
                blocks: (),
                discards: Vec::new(),
                slices: vec![(0, 4)],
                bytes: vec![2; 4],
                flush: true,
                abort_staged: false,
            },
            t0,
            2,
            false,
        ));
        assert_eq!(state.linger_remaining(t0, cap), None);
        state.queue.pop_front();

        // When concurrency subsides (single-commit batch with no more queued for this disk),
        // recent_concurrency resets to false and linger drops immediately back to 0 ms.
        state.fast_wal_batchers.get_mut(&7).unwrap().observe(1, false, Duration::from_millis(8));
        assert_eq!(state.linger_remaining(t0, cap), None);
    }

    /// board 15654: `Listing::coalesce_entries` and `append_node_listing` merge contiguous
    /// `Entry::File` (same fd, contiguous offset + file_offset) and `Entry::Zeros` entries while
    /// preserving boundaries across different fds or non-contiguous file offsets.
    #[test]
    fn listing_coalesces_adjacent_file_and_zero_entries() {
        let mut listing = Listing {
            entries: vec![
                Entry::File { fd: 0, file_offset: 0x1000, offset: 0x0, len: 0x2000 },
                Entry::File { fd: 0, file_offset: 0x3000, offset: 0x2000, len: 0x3000 },
                // Non-contiguous file_offset: must NOT coalesce.
                Entry::File { fd: 0, file_offset: 0x9000, offset: 0x5000, len: 0x1000 },
                // Different fd: must NOT coalesce.
                Entry::File { fd: 1, file_offset: 0xa000, offset: 0x6000, len: 0x1000 },
                Entry::Zeros { offset: 0x7000, len: 0x2000 },
                Entry::Zeros { offset: 0x9000, len: 0x4000 },
            ],
            fds: vec![10, 20],
            arenas: HashMap::from([(ArenaId(1), 0), (ArenaId(2), 1)]),
            pieces: Vec::new(),
            placed: Placed::default(),
        };
        listing.coalesce_entries();
        assert_eq!(
            listing.entries,
            vec![
                Entry::File { fd: 0, file_offset: 0x1000, offset: 0x0, len: 0x5000 },
                Entry::File { fd: 0, file_offset: 0x9000, offset: 0x5000, len: 0x1000 },
                Entry::File { fd: 1, file_offset: 0xa000, offset: 0x6000, len: 0x1000 },
                Entry::Zeros { offset: 0x7000, len: 0x6000 },
            ]
        );

        #[cfg(target_os = "linux")]
        {
            // Appending a second node listing whose arena maps to the existing fd remaps and
            // coalesces across the node boundary.
            let next = Listing {
                entries: vec![
                    Entry::Zeros { offset: 0xd000, len: 0x2000 },
                    Entry::File { fd: 0, file_offset: 0x20000, offset: 0xf000, len: 0x4000 },
                ],
                fds: vec![20],
                arenas: HashMap::from([(ArenaId(2), 0)]),
                pieces: Vec::new(),
                placed: Placed::default(),
            };
            let _placed = listing.append_node_listing(next);
            assert_eq!(listing.fds, vec![10, 20]);
            assert_eq!(
                listing.entries,
                vec![
                    Entry::File { fd: 0, file_offset: 0x1000, offset: 0x0, len: 0x5000 },
                    Entry::File { fd: 0, file_offset: 0x9000, offset: 0x5000, len: 0x1000 },
                    Entry::File { fd: 1, file_offset: 0xa000, offset: 0x6000, len: 0x1000 },
                    Entry::Zeros { offset: 0x7000, len: 0x8000 },
                    Entry::File { fd: 1, file_offset: 0x20000, offset: 0xf000, len: 0x4000 },
                ]
            );
        }
    }

    /// Board 16619: saturating every worker in [`DiskReclaimPool`] must never head-of-line block
    /// a commit-path copy task running on [`DiskCopyPool`], and must reject new background permits
    /// until workers drain (review 842 #4936).
    #[cfg(target_os = "linux")]
    #[test]
    fn disk_reclaim_pool_does_not_head_of_line_block_disk_copy_pool() {
        let reclaim_threads = disk_reclaim_pool_threads();
        assert!((2..=4).contains(&reclaim_threads));
        let sat = test_hooks::saturate_reclaim_pool_for_test();

        // Submit a copy task on `DiskCopyPool` while every `DiskReclaimPool` thread is busy: it
        // must complete promptly without waiting for `DiskReclaimPool`.
        let worker = CommitWorker::<u64, u64, ()>::spawn_with_handlers(
            |_scratch, job| (job + 1, Vec::new()),
            |_buf, _batch| Ok(DiskStats::default()),
        )
        .unwrap();
        assert!(worker.submit_copy(41));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got = None;
        while Instant::now() < deadline {
            match worker.try_recv_copy() {
                Ok((val, _)) => {
                    got = Some(val);
                    break;
                }
                Err(TryRecvError::Empty) => {
                    let _ = worker.copy_bell.wait(50);
                    worker.copy_bell.answer();
                }
                Err(TryRecvError::Disconnected) => panic!("copy worker disconnected"),
            }
        }
        assert_eq!(
            got,
            Some(42),
            "DiskCopyPool copy task blocked behind saturated DiskReclaimPool"
        );
        drop(sat);
        let pool = DiskReclaimPool::global().unwrap();
        assert!(
            pool.try_acquire_permit().is_some(),
            "reclaim pool permit must be available again after saturation clears"
        );
    }

    /// Review 842 #4940: if spawning worker `i` in [`DiskReclaimPool`] fails partway through pool
    /// startup, already-spawned workers `0..i` are cleanly signalled to exit and joined, and an
    /// error is returned instead of panicking or leaking threads.
    #[cfg(target_os = "linux")]
    #[test]
    fn disk_reclaim_pool_spawn_failure_joins_partial_workers_and_returns_error() {
        let exited = Arc::new(AtomicU64::new(0));
        let exited_cb = Arc::clone(&exited);
        let res = DiskReclaimPool::spawn_with(3, move |i, body| {
            if i == 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated thread spawn failure",
                ));
            }
            let exited_inner = Arc::clone(&exited_cb);
            std::thread::Builder::new().name(format!("reclaim-fail-test-{i}")).spawn(move || {
                body();
                exited_inner.fetch_add(1, Ordering::AcqRel);
            })
        });
        assert!(res.is_err(), "partial pool spawn failure must return Err");
        assert_eq!(
            exited.load(Ordering::Acquire),
            2,
            "all already-spawned partial workers must exit and be joined on startup failure"
        );
    }

    /// Review 842 #4938: [`select_reclaim_batch`] bounds total candidate node span bytes by
    /// `MAX_RECLAIM_SPAN_BYTES_PER_BATCH` even when scan-time private page counts are tiny (1 page
    /// per 680 KiB node), while still admitting one oversized node for forward progress.
    #[cfg(target_os = "linux")]
    #[test]
    fn select_reclaim_batch_enforces_span_cap_and_forward_progress() {
        let nb: u64 = 170 * 4096; // 680 KiB real 4 KiB BlockDevice node
        let total_nodes: u64 = 512;
        let candidates: Vec<(u64, u64, u64)> = (0..total_nodes).map(|n| (0, n, 1)).collect();
        let mut pass = ReclaimPass {
            scan_lru_gen: 0,
            candidates,
            cursor: 0,
            remaining: total_nodes,
            target: 0,
            truncated: false,
            flush_defer_since: None,
            batches_done: 0,
            reclaimed_nodes: 0,
            reclaimed_pages: 0,
            work_ns: 0,
        };
        let chosen = select_reclaim_batch(
            &mut pass,
            nb,
            total_nodes * nb,
            MAX_RECLAIM_NODES_PER_BATCH,
            MAX_RECLAIM_BYTES_PER_BATCH / 4096,
            MAX_RECLAIM_SPAN_BYTES_PER_BATCH,
            |_, _, _| true,
        );
        let expected_nodes = (MAX_RECLAIM_SPAN_BYTES_PER_BATCH / nb) as usize;
        assert_eq!(chosen.len(), expected_nodes);
        assert_eq!(pass.cursor, expected_nodes, "cursor must stop before the first excluded node");
        let total_span: u64 = chosen.iter().map(|&(_, s, e, _)| e - s).sum();
        assert!(total_span <= MAX_RECLAIM_SPAN_BYTES_PER_BATCH);

        // Even if a single node exceeds `max_span_bytes` (e.g. 64 KiB page architectures), the
        // first eligible node is still admitted so reclaim makes forward progress.
        let oversized = select_reclaim_batch(
            &mut pass,
            32 << 20,
            total_nodes * (32 << 20),
            MAX_RECLAIM_NODES_PER_BATCH,
            MAX_RECLAIM_BYTES_PER_BATCH / 4096,
            MAX_RECLAIM_SPAN_BYTES_PER_BATCH,
            |_, _, _| true,
        );
        assert_eq!(oversized.len(), 1);
    }

    /// Review 849 #4972 & #4975: [`ReclaimScan`] retains at most `cap` coldest candidates in
    /// ascending `(last_gen, node)` order, and `prune_nodes` on both [`ReclaimScan`] and
    /// [`ReclaimPass`] removes discarded nodes without resetting scan/drain cursors.
    #[cfg(target_os = "linux")]
    #[test]
    fn reclaim_scan_top_k_and_discard_pruning_preserve_progress() {
        let mut scan = ReclaimScan {
            scan_lru_gen: 10,
            start_vq_gen: 1,
            cursor_offset: 64 << 20,
            disk_size: 256 << 20,
            nb: 170 * 4096,
            total_private_pages: 0,
            current_node: Some((99, 5)),
            coldest: std::collections::BinaryHeap::new(),
            truncated: false,
            work_ns: 0,
        };
        scan.total_private_pages = 5;
        for (node, last_gen, pages) in [(10, 5, 3), (2, 1, 4), (7, 1, 2), (4, 3, 6), (1, 0, 8)] {
            scan.total_private_pages += pages;
            scan.push_candidate(node, pages, last_gen, 3);
        }
        assert!(scan.truncated, "exceeding cap=3 must mark scan truncated");
        // Prune node 2 and current_node 99 (disjoint from cursor_offset and nodes 1 & 7).
        scan.prune_nodes(2..3);
        scan.prune_nodes(99..100);
        assert_eq!(scan.cursor_offset, 64 << 20, "discard pruning must preserve cursor_offset");
        assert!(scan.current_node.is_none());
        let sorted = scan.coldest.into_sorted_vec();
        assert_eq!(sorted, vec![(0, 1, 8), (1, 7, 2)]);

        // `ReclaimPass::prune_nodes` removes only unvisited nodes overlapping the discard range
        // while keeping `cursor` and already-visited prefix intact.
        let mut pass = ReclaimPass {
            scan_lru_gen: 10,
            candidates: vec![(0, 1, 8), (1, 5, 4), (1, 7, 2), (2, 9, 6)],
            cursor: 1,
            remaining: 12,
            target: 0,
            truncated: false,
            flush_defer_since: None,
            batches_done: 1,
            reclaimed_nodes: 1,
            reclaimed_pages: 8,
            work_ns: 0,
        };
        pass.prune_nodes(5..8);
        assert_eq!(pass.cursor, 1);
        assert_eq!(pass.remaining, 6);
        assert_eq!(&pass.candidates[pass.cursor..], &[(2, 9, 6)]);
    }

    /// Review 851 #4990: range-scoped pending commit filtering skips only conflicting nodes while
    /// reclaiming disjoint cold nodes even while continuous writeback keeps commits queued.
    #[cfg(target_os = "linux")]
    #[test]
    fn pending_commit_ranges_excludes_only_conflicting_nodes() {
        let nb: u64 = 170 * 4096;
        let pending = vec![10 * nb + 4096..11 * nb + 8192];
        assert!(!ranges_overlap(&pending, 0..nb));
        assert!(!ranges_overlap(&pending, 9 * nb..10 * nb));
        assert!(ranges_overlap(&pending, 10 * nb..11 * nb));
        assert!(ranges_overlap(&pending, 11 * nb..12 * nb));
        assert!(!ranges_overlap(&pending, 12 * nb..13 * nb));

        let mut pass = ReclaimPass {
            scan_lru_gen: 0,
            candidates: vec![(0, 0, 1), (0, 10, 1), (0, 11, 1), (0, 12, 1)],
            cursor: 0,
            remaining: 4,
            target: 0,
            truncated: false,
            flush_defer_since: None,
            batches_done: 0,
            reclaimed_nodes: 0,
            reclaimed_pages: 0,
            work_ns: 0,
        };
        let chosen = select_reclaim_batch(
            &mut pass,
            nb,
            20 * nb,
            MAX_RECLAIM_NODES_PER_BATCH,
            MAX_RECLAIM_BYTES_PER_BATCH / 4096,
            MAX_RECLAIM_SPAN_BYTES_PER_BATCH,
            |_node, start, end| !ranges_overlap(&pending, start..end),
        );
        let nodes: Vec<u64> = chosen.into_iter().map(|(n, _, _, _)| n).collect();
        assert_eq!(nodes, vec![0, 12]);
    }

    /// Review 851 #4991: eager permit waiters receive fair FIFO handoff + immediate `Bell` wakeup
    /// before background `try_acquire_permit` callers can steal freed capacity, and dropping a
    /// granted waiter without claiming it releases/hands off the slot without leaking capacity.
    #[cfg(target_os = "linux")]
    #[test]
    fn reclaim_pool_waiter_fair_handoff_bell_wakeup_and_cancel_drop() {
        let pool = DiskReclaimPool::spawn_with(1, |i, body| {
            std::thread::Builder::new().name(format!("reclaim-waiter-test-{i}")).spawn(body)
        })
        .unwrap();
        let p1 = pool.try_acquire_permit().expect("slot 0 free");
        let bell1 = Arc::new(Bell::new().unwrap());
        let mut w1 = match pool.acquire_or_register_waiter(bell1.clone()) {
            Ok(_) => panic!("pool at capacity must register waiter"),
            Err(w) => w,
        };
        assert!(pool.try_acquire_permit().is_none());

        // Release `p1`: `w1` must be granted directly and `bell1` rung immediately while background
        // `try_acquire_permit()` stays blocked from stealing the slot.
        drop(p1);
        let mut pfd = libc::pollfd { fd: bell1.read.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: Polls owned `bell1.read` fd.
        let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
        assert!(ready > 0, "permit handoff must ring waiter bell immediately");
        bell1.answer();
        assert!(
            pool.try_acquire_permit().is_none(),
            "background caller must not steal a slot handed off to an eager waiter"
        );
        let p2 = w1.try_take().expect("waiter must claim granted permit");

        // Register a second waiter, grant it by dropping `p2`, then cancel (drop) the waiter
        // without claiming: capacity must return cleanly to the pool.
        let bell2 = Arc::new(Bell::new().unwrap());
        let w2 = match pool.acquire_or_register_waiter(bell2) {
            Ok(_) => panic!("pool at capacity must register second waiter"),
            Err(w) => w,
        };
        drop(p2);
        drop(w2);
        assert!(
            pool.try_acquire_permit().is_some(),
            "dropping a granted PermitWaitGuard must release its permit back to the pool"
        );

        // Shut down the private test pool worker thread cleanly.
        {
            let (lock, cv) = &*pool.state;
            lock.lock().unwrap().closed = true;
            cv.notify_all();
        }
    }

    /// Board 16619: [`verify_reclaim_candidates`] coalesces reads across contiguous nodes up to
    /// [`RECLAIM_VERIFY_CHUNK`] (2 MiB) while accurately partitioning clean vs modified nodes
    /// across chunk boundaries, partial runs, and `pending_discards`.
    #[cfg(target_os = "linux")]
    #[test]
    fn verify_reclaim_candidates_coalesces_across_nodes_chunks_and_discards() {
        // SAFETY: nextest runs each test in its own process before daemon initialization reads the
        // environment (matching `memory_backend::tests::Versions::of_holes`).
        unsafe {
            std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
            std::env::set_var("CLADEFSD_TOKEN", "1");
        }
        let ps = page_size();
        let tenant = crate::server::default_tenant().unwrap();
        let runtime = tenant.daemon().runtime().handle().clone();
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("coalesced-verify-disk");

        // 40 x 64 KiB = 2.5 MiB (> 2 MiB `RECLAIM_VERIFY_CHUNK`), forcing two coalesced chunks.
        let nb: u64 = 16 * ps;
        let total_nodes: u64 = 40;
        let disk_size = total_nodes * nb;
        drop(
            runtime
                .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                    &disk_path,
                    cladefs_core::memory::memory_capacity(disk_size),
                    cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                    bucket_cell::cell::Kind::Disk,
                ))
                .unwrap(),
        );
        let embedded = runtime
            .block_on(crate::embedded::embed_at(
                tenant.daemon(),
                &disk_path,
                tenant.memory_arena().clone(),
            ))
            .unwrap();
        let raw_blocks = open_blocks(&embedded).unwrap();
        raw_blocks.resize(disk_size).unwrap();
        let mut seed = vec![0u8; disk_size as usize];
        for node in 0..total_nodes {
            let start = (node * nb) as usize;
            let fill = ((node as u8).wrapping_mul(17)).wrapping_add(1);
            seed[start..start + nb as usize].fill(fill);
        }
        raw_blocks.write(0, &seed).unwrap();
        raw_blocks.flush().unwrap();
        let cell = embedded.open_cell().clone();
        let blocks = CellBlocks::new(raw_blocks, AsyncCell::new(cell, runtime));

        // Create a `MAP_PRIVATE | MAP_ANONYMOUS` mapping holding our live disk pages.
        // SAFETY: Anonymous private mapping of `disk_size` bytes unmapped via RAII guard on drop.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                disk_size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        struct UnmapGuard(*mut libc::c_void, usize);
        impl Drop for UnmapGuard {
            fn drop(&mut self) {
                // SAFETY: Unmaps the exact mapping returned by `mmap` above.
                unsafe {
                    libc::munmap(self.0, self.1);
                }
            }
        }
        let _unmap = UnmapGuard(ptr, disk_size as usize);
        // SAFETY: `ptr` is valid and writable for `disk_size` bytes.
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), disk_size as usize) };
        for node in 0..total_nodes {
            let start = (node * nb) as usize;
            let fill = ((node as u8).wrapping_mul(17)).wrapping_add(1);
            slice[start..start + nb as usize].fill(fill);
        }

        // Introduce:
        // - modified node 0 (start of chunk 1)
        // - modified node 31 (last node of chunk 1, right at 2 MiB boundary)
        // - modified node 32 (first node of chunk 2, right past 2 MiB boundary)
        // - discarded-and-zeroed node 10 (live zeros match `pending_discards` -> must be clean)
        // - discarded-but-rewritten node 11 (non-zero live bytes disagree with `pending_discards`
        //   -> must be modified)
        slice[0] ^= 0xFF;
        slice[(31 * nb + nb - 1) as usize] ^= 0xFF;
        slice[(32 * nb) as usize] ^= 0xFF;
        slice[(10 * nb) as usize..(11 * nb) as usize].fill(0);
        let pending_discards = vec![10 * nb..12 * nb];

        let (sock_a, _sock_b) = UnixStream::pair().unwrap();
        let peer = Peer::of(&sock_a).unwrap();
        let chosen: Vec<(u64, u64, u64, u64)> =
            (0..total_nodes).map(|n| (n, n * nb, (n + 1) * nb, nb / ps)).collect();
        let mut live_buf = Vec::new();
        let mut committed_buf = Vec::new();
        let verified = verify_reclaim_candidates(
            &peer,
            &blocks,
            ptr as u64,
            chosen,
            &pending_discards,
            &mut live_buf,
            &mut committed_buf,
        )
        .unwrap();

        let modified_nodes: Vec<u64> = verified.modified.iter().map(|&(n, _)| n).collect();
        assert_eq!(modified_nodes, vec![0, 11, 31, 32]);
        assert_eq!(verified.clean.len(), (total_nodes as usize) - 4);
        assert!(verified.clean.iter().any(|&(n, _, _, _)| n == 10));
        assert!(
            live_buf.len() <= RECLAIM_VERIFY_CHUNK as usize
                && committed_buf.len() <= RECLAIM_VERIFY_CHUNK as usize,
            "verify buffers exceeded RECLAIM_VERIFY_CHUNK: live={} committed={}",
            live_buf.len(),
            committed_buf.len()
        );
    }

    /// Board 16673 + review 857 (#5005, #5007, #5009, #5011): verifies (a) `split_runs_into_chunks`
    /// bounds each chunk to `max_chunk_bytes` and `union_ranges_bulk`/`subtract_ranges_bulk` compute
    /// exact linear-time range set operations, (b) `FlushState::pop_target_batch` and `CommitWorker`
    /// stream `flush: false` chunks without lingering, without advancing `flushed_seq`, and while
    /// preserving `pending_ranges` / O(1) cached `pending_discards` across `unflushed_group`,
    /// `in_flight`, and `queue` until the final `flush: true` chunk completes, (c)
    /// `abort_partial_commit` preserves an earlier complete `flush: true` commit ahead of a failed
    /// partial chunk while rolling back an already-staged partial group via `abort_staged`, and (d)
    /// `flush_queued_batch` stages `flush: false` via `BlockDevice::stage()` (bounding dirty RAM
    /// without committing a root), rolls back via `abort_staged: true`, and applies `write ->
    /// discard -> write` in exact FIFO order on `flush: true`.
    #[cfg(target_os = "linux")]
    #[test]
    fn commit_worker_multi_chunk_atomic_flush_and_pending_discards() {
        let ps = page_size();
        let ps_usize = ps as usize;

        // (a) `split_runs_into_chunks`, `union_ranges_bulk`, and `subtract_ranges_bulk`.
        let split = split_runs_into_chunks(&[0..3 * ps, 10 * ps..14 * ps], 4 * ps);
        assert_eq!(split, vec![vec![0..3 * ps, 10 * ps..11 * ps], vec![11 * ps..14 * ps]]);
        let mut ranges = vec![0..2 * ps, 6 * ps..10 * ps];
        union_ranges_bulk(&mut ranges, &[2 * ps..4 * ps, 8 * ps..12 * ps]);
        assert_eq!(ranges, vec![0..4 * ps, 6 * ps..12 * ps]);
        subtract_ranges_bulk(&mut ranges, &[ps..3 * ps, 7 * ps..8 * ps, 11 * ps..14 * ps]);
        assert_eq!(ranges, vec![0..ps, 3 * ps..4 * ps, 6 * ps..7 * ps, 8 * ps..11 * ps]);

        // (b) `pop_target_batch` never combines a trailing `flush: false` partial commit with an
        //     already-complete `flush: true` commit ahead of it, and never lingers on `!flush`.
        let mut state = FlushState::<()>::default();
        let t0 = Instant::now();
        let cap = Duration::from_secs(10);
        state.queue.push_back((
            QueuedCommit {
                disk_id: 1,
                blocks: (),
                discards: Vec::new(),
                slices: vec![(0, ps_usize)],
                bytes: vec![0xA1; ps_usize],
                flush: true,
                abort_staged: false,
            },
            t0,
            1,
            false,
        ));
        state.queue.push_back((
            QueuedCommit {
                disk_id: 1,
                blocks: (),
                discards: vec![0..4 * ps],
                slices: vec![(ps, ps_usize)],
                bytes: vec![0xB1; ps_usize],
                flush: false,
                abort_staged: false,
            },
            t0,
            2,
            false,
        ));
        state.queued_bytes = 2 * ps_usize;
        let mut popped = Vec::new();
        assert_eq!(state.pop_target_batch(&mut popped), Some((1, ps_usize, 1, false)));
        assert_eq!(popped.len(), 1);
        assert!(popped[0].flush);
        // Remaining front is `!flush`, so `linger_remaining` must return `None` immediately.
        assert_eq!(state.linger_remaining(t0, cap), None);
        assert_eq!(state.pop_target_batch(&mut popped), Some((1, ps_usize, 2, false)));
        assert_eq!(popped.len(), 1);
        assert!(!popped[0].flush);

        // (c) Live `CommitWorker`: partial `flush: false` chunk stages without advancing
        //     `flushed_seq`, preserves net cached `pending_discards` and `pending_ranges`, and
        //     `flush: true` final chunk clears `unflushed_group` and advances `flushed_seq`.
        let seen_batches: Arc<Mutex<Vec<(u64, usize, bool, bool)>>> = Arc::default();
        let seen_cb = seen_batches.clone();
        let gate_disk8: Arc<Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>> = Arc::default();
        let gate_cb = gate_disk8.clone();
        let worker = CommitWorker::<(), (), ()>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            move |_, batch| {
                let disk_id = batch[0].disk_id;
                let flushes = batch.last().is_some_and(|c| c.flush);
                let aborts = batch.len() == 1 && batch[0].abort_staged;
                if disk_id == 8
                    && let Some((tx, rx)) = gate_cb.lock().unwrap().take()
                {
                    let _ = tx.send(());
                    let _ = rx.recv();
                }
                seen_cb.lock().unwrap().push((disk_id, batch.len(), flushes, aborts));
                Ok(DiskStats::default())
            },
            Duration::from_secs(3600),
        )
        .unwrap();
        let shared = worker.flush_shared();
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 5,
                    blocks: (),
                    discards: vec![0..4 * ps],
                    slices: vec![(ps, ps_usize)],
                    bytes: vec![0x11; ps_usize],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        // Wait until disk 5's partial chunk is actually staged in `unflushed_group` (review 857 #5011).
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut disk5_staged = false;
        while Instant::now() < deadline {
            let s = shared.state.lock().unwrap();
            if s.in_flight.is_none() && s.unflushed_group.contains_key(&5) {
                disk5_staged = true;
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(disk5_staged, "timed out waiting for disk 5 partial chunk to stage");
        assert_eq!(seen_batches.lock().unwrap().as_slice(), &[(5, 1, false, false)]);
        assert_eq!(shared.poll_flushed_seq(5), Ok(Ok(0)));
        assert!(worker.has_pending(5));
        assert!(!worker.has_queued_or_inflight(5));
        assert_eq!(worker.pending_ranges(5), vec![0..4 * ps]);
        // Discard `0..4*ps` minus write `ps..2*ps` leaves `[0..ps, 2*ps..4*ps]`.
        assert_eq!(worker.pending_discards(5).as_deref(), Some([0..ps, 2 * ps..4 * ps].as_slice()));

        // Enqueue final `flush: true` chunk overwriting `2*ps..3*ps` and drain.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 5,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(2 * ps, ps_usize)],
                    bytes: vec![0x22; ps_usize],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        worker.drain_blocking();
        assert_eq!(
            seen_batches.lock().unwrap().as_slice(),
            &[(5, 1, false, false), (5, 1, true, false)]
        );
        assert_eq!(shared.poll_flushed_seq(5), Ok(Ok(2)));
        assert!(!worker.has_pending(5));
        assert!(worker.pending_discards(5).is_none());

        // `abort_partial_commit` on an already-staged partial group (disk 6) synchronizes on
        // `unflushed_group` before aborting (review 857 #5011), runs an `abort_staged` sentinel
        // through `FlushDriver`, clears `unflushed_group`/`pending_discards`, and refuses later
        // enqueues.
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 6,
                    blocks: (),
                    discards: vec![0..2 * ps],
                    slices: Vec::new(),
                    bytes: Vec::new(),
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut disk6_staged = false;
        while Instant::now() < deadline {
            let s = shared.state.lock().unwrap();
            if s.in_flight.is_none() && s.unflushed_group.contains_key(&6) {
                disk6_staged = true;
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(disk6_staged, "timed out waiting for disk 6 partial chunk to stage");
        worker.abort_partial_commit(6, (), "injected mid-commit copy failure".into());
        worker.drain_blocking();
        assert!(!worker.has_pending(6));
        assert!(worker.pending_discards(6).is_none());
        assert_eq!(
            seen_batches.lock().unwrap().last().copied(),
            Some((6, 1, false, true)),
            "expected abort_staged sentinel to roll back disk 6"
        );
        assert!(
            !worker
                .enqueue(QueuedCommit {
                    disk_id: 6,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps_usize)],
                    bytes: vec![0x33; ps_usize],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );

        // Review 857 #5005: when an earlier acknowledged `flush: true` commit on disk 7 sits in
        // `queue` behind a busy flush on disk 8, aborting a later partial chunk on disk 7 must
        // drop ONLY the partial chunk and still flush the earlier complete commit durably.
        let (d8_entered_tx, d8_entered_rx) = mpsc::channel();
        let (d8_release_tx, d8_release_rx) = mpsc::channel();
        *gate_disk8.lock().unwrap() = Some((d8_entered_tx, d8_release_rx));
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 8,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps_usize)],
                    bytes: vec![0x88; ps_usize],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        d8_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("disk 8 did not enter flush gate");
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 7,
                    blocks: (),
                    discards: vec![0..ps],
                    slices: vec![(ps, ps_usize)],
                    bytes: vec![0x71; ps_usize],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 7,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps_usize)],
                    bytes: vec![0x72; ps_usize],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        worker.abort_partial_commit(7, (), "copy failure on chunk 2".into());
        // Aborting chunk 2 restores disk 7's net pending discards from the surviving `flush: true`
        // commit (`0..ps`, no longer subtracted by the aborted chunk 2 write at `0..ps`).
        assert_eq!(worker.pending_discards(7).as_deref(), Some([0..ps].as_slice()));
        let _ = d8_release_tx.send(());
        worker.drain_blocking();
        {
            let batches = seen_batches.lock().unwrap().clone();
            assert!(
                batches
                    .iter()
                    .any(|&(d, len, flushes, aborts)| d == 7 && len == 1 && flushes && !aborts),
                "earlier complete commit on disk 7 was dropped by abort_partial_commit: \
                 {batches:?}"
            );
            assert!(
                !batches.iter().any(|&(d, _, flushes, _)| d == 7 && !flushes),
                "partial chunk on disk 7 must not have been written: {batches:?}"
            );
        }
        assert!(worker.pending_discards(7).is_none());

        // Review 858 #5018 & #5014: stage multiple monotonically increasing fragmented `flush:
        // false` chunks on disk 9 (coalescing in linear time under the flush lock and reporting
        // exact merged `pending_ranges`), then drop `CommitWorker` while `queue` is empty and
        // confirm shutdown still runs `abort_staged: true` rollbacks for every remaining staged
        // prefix (both disk 8 and disk 9).
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 9,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(0, ps_usize), (2 * ps, ps_usize)],
                    bytes: vec![0x91; 2 * ps_usize],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 9,
                    blocks: (),
                    discards: Vec::new(),
                    slices: vec![(3 * ps, ps_usize), (5 * ps, ps_usize)],
                    bytes: vec![0x92; 2 * ps_usize],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut disk9_staged = false;
        while Instant::now() < deadline {
            let s = shared.state.lock().unwrap();
            if s.in_flight.is_none() && s.queue.is_empty() && s.unflushed_group.contains_key(&9) {
                disk9_staged = true;
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(disk9_staged, "timed out waiting for disk 9 fragmented prefix to stage");
        assert_eq!(
            worker.pending_ranges(9),
            vec![0..ps, 2 * ps..4 * ps, 5 * ps..6 * ps],
            "fragmented staged chunks must report exact merged pending_ranges (#5018)"
        );
        drop(worker);
        let batches = seen_batches.lock().unwrap().clone();
        assert!(
            batches.contains(&(9, 1, false, true)) && batches.contains(&(8, 1, false, true)),
            "CommitWorker::drop with empty queue must still run abort_staged on every staged \
             prefix (#5014): {batches:?}"
        );

        // (d) `flush_queued_batch` on a real `BlockDevice`: `flush: false` stages via
        //     `BlockDevice::stage()` (clearing dirty RAM into extents without committing a root),
        //     `abort_staged: true` rolls back staged extents cleanly, and `write -> discard ->
        //     write` + `flush: true` commits atomically (review 857 #5005, #5007).
        // SAFETY: Test-only initialization of default in-memory bucket env vars.
        unsafe {
            std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
            std::env::set_var("CLADEFSD_TOKEN", "1");
        }
        let tenant = crate::server::default_tenant().unwrap();
        let runtime = tenant.daemon().runtime().handle().clone();
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("queued-discard-batch");
        let disk_size = 8 * ps;
        drop(
            runtime
                .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                    &disk_path,
                    cladefs_core::memory::memory_capacity(disk_size),
                    cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                    bucket_cell::cell::Kind::Disk,
                ))
                .unwrap(),
        );
        let embedded = runtime
            .block_on(crate::embedded::embed_at(
                tenant.daemon(),
                &disk_path,
                tenant.memory_arena().clone(),
            ))
            .unwrap();
        let raw_blocks = open_blocks(&embedded).unwrap();
        raw_blocks.resize(disk_size).unwrap();
        raw_blocks.flush().unwrap();
        let blocks = CellBlocks::new(
            raw_blocks.clone(),
            AsyncCell::new(embedded.open_cell().clone(), runtime),
        );
        let mut coalesce_buf = Vec::new();
        let flushes_before = raw_blocks.flush_stats().flushes;
        let partial_stats = flush_queued_batch(
            &[QueuedCommit {
                disk_id: 1,
                blocks: blocks.clone(),
                discards: Vec::new(),
                slices: vec![(0, 2 * ps_usize)],
                bytes: vec![0xAA; 2 * ps_usize],
                flush: false,
                abort_staged: false,
            }],
            &mut coalesce_buf,
        )
        .unwrap();
        assert_eq!(partial_stats.flush_ns, 0);
        assert_eq!(
            raw_blocks.flush_stats().flushes,
            flushes_before,
            "flush: false must stage without calling BlockDevice::flush()"
        );
        assert!(
            raw_blocks
                .runs(0, 2 * ps)
                .unwrap()
                .into_iter()
                .any(|(_, c)| matches!(c, Some(Contents::Extent { .. }))),
            "flush: false must call BlockDevice::stage() so dirty blocks flush out of dirty_buf"
        );
        // Rolling back staged batch via `abort_staged: true` restores committed zeros.
        flush_queued_batch(
            &[QueuedCommit {
                disk_id: 1,
                blocks: blocks.clone(),
                discards: Vec::new(),
                slices: Vec::new(),
                bytes: Vec::new(),
                flush: false,
                abort_staged: true,
            }],
            &mut coalesce_buf,
        )
        .unwrap();
        assert_eq!(raw_blocks.flush_stats().flushes, flushes_before);
        assert!(
            raw_blocks
                .runs(0, 2 * ps)
                .unwrap()
                .into_iter()
                .all(|(_, c)| matches!(c, None | Some(Contents::Zeros))),
            "abort_staged must roll back staged extents to the prior committed root"
        );
        // Now stage chunk 0 (`0xAA` at `0..2*ps`), then finalize with discard+write+write.
        flush_queued_batch(
            &[QueuedCommit {
                disk_id: 1,
                blocks: blocks.clone(),
                discards: Vec::new(),
                slices: vec![(0, 2 * ps_usize)],
                bytes: vec![0xAA; 2 * ps_usize],
                flush: false,
                abort_staged: false,
            }],
            &mut coalesce_buf,
        )
        .unwrap();
        flush_queued_batch(
            &[
                QueuedCommit {
                    disk_id: 1,
                    blocks: blocks.clone(),
                    discards: vec![0..2 * ps],
                    slices: vec![(ps, ps_usize)],
                    bytes: vec![0xBB; ps_usize],
                    flush: true,
                    abort_staged: false,
                },
                QueuedCommit {
                    disk_id: 1,
                    blocks: blocks.clone(),
                    discards: Vec::new(),
                    slices: vec![(2 * ps, ps_usize)],
                    bytes: vec![0xCC; ps_usize],
                    flush: true,
                    abort_staged: false,
                },
            ],
            &mut coalesce_buf,
        )
        .unwrap();
        assert_eq!(raw_blocks.flush_stats().flushes, flushes_before + 1);
        let mut out = vec![0u8; 3 * ps_usize];
        raw_blocks.read(0, &mut out).unwrap();
        assert_eq!(&out[..ps_usize], vec![0u8; ps_usize].as_slice());
        assert_eq!(&out[ps_usize..2 * ps_usize], vec![0xBB; ps_usize].as_slice());
        assert_eq!(&out[2 * ps_usize..3 * ps_usize], vec![0xCC; ps_usize].as_slice());
    }

    /// Review 864 #5070: `FlushDriverImpl::drive` must drop every batch's `B` (`CellBlocks` /
    /// `Arc<OpenCell>`) handle BEFORE signalling `condvar.notify_all()` and releasing `state`,
    /// across normal flushes, `abort_staged`, flush errors, and flush panics, so `drain_disk` /
    /// `detach_disk` can never observe a completed drain while `FlushDriver` still holds a cell.
    #[test]
    fn commit_worker_drops_batch_blocks_before_waking_drain() {
        let ps = page_size() as usize;
        // (1) Normal `flush: true`, `abort_staged`, and `Err` outcomes drop `blocks` before wakeup.
        let worker = CommitWorker::<(), (), Arc<()>>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            |_, batch| {
                if batch[0].disk_id == 3 {
                    return Err("injected flush error".into());
                }
                Ok(DiskStats::default())
            },
            Duration::from_secs(3600),
        )
        .unwrap();

        let tok_flush = Arc::new(());
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 1,
                    blocks: tok_flush.clone(),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x11; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        worker.drain_blocking();
        assert_eq!(
            Arc::strong_count(&tok_flush),
            1,
            "FlushDriver still held blocks after waking drain on flush: true (#5070)"
        );

        let tok_abort = Arc::new(());
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 2,
                    blocks: tok_abort.clone(),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x22; ps],
                    flush: false,
                    abort_staged: false,
                })
                .unwrap()
        );
        let shared = worker.flush_shared();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let s = shared.state.lock().unwrap();
            if s.in_flight.is_none() && s.unflushed_group.contains_key(&2) {
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(2));
        }
        worker.abort_partial_commit(2, tok_abort.clone(), "abort test".into());
        worker.drain_blocking();
        assert_eq!(
            Arc::strong_count(&tok_abort),
            1,
            "FlushDriver still held blocks after waking drain on abort_staged (#5070)"
        );

        let tok_err = Arc::new(());
        assert!(
            worker
                .enqueue(QueuedCommit {
                    disk_id: 3,
                    blocks: tok_err.clone(),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x33; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        worker.drain_blocking();
        assert_eq!(
            Arc::strong_count(&tok_err),
            1,
            "FlushDriver still held blocks after waking drain on flush Err (#5070)"
        );
        drop(worker);

        // (2) Flush worker panic clears both `batch` and queued `blocks` before waking waiters.
        let panic_worker = CommitWorker::<(), (), Arc<()>>::spawn_with_handlers_window(
            |_, ()| ((), Vec::new()),
            |_, _batch| panic!("injected flush panic for #5070"),
            Duration::from_secs(3600),
        )
        .unwrap();
        let tok_panic = Arc::new(());
        assert!(
            panic_worker
                .enqueue(QueuedCommit {
                    disk_id: 4,
                    blocks: tok_panic.clone(),
                    discards: Vec::new(),
                    slices: vec![(0, ps)],
                    bytes: vec![0x44; ps],
                    flush: true,
                    abort_staged: false,
                })
                .unwrap()
        );
        panic_worker.drain_blocking();
        assert_eq!(
            Arc::strong_count(&tok_panic),
            1,
            "FlushDriver still held blocks after waking drain on flush panic (#5070)"
        );
        drop(panic_worker);
    }
}
