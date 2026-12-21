// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! One VM's memory backend: its memory cell's image served as the VM's guest memory, lazily
//! through its userfaultfd, or eagerly to a VM process with none. See the module docs
//! ([`super`]).

use super::error::Error;
#[cfg(target_os = "linux")]
use super::guest_memory::{GuestMemory, ProcessMemory};
use super::peer::Peer;
#[cfg(target_os = "linux")]
#[path = "disk_metrics.rs"]
mod disk_metrics;
#[cfg(target_os = "linux")]
#[path = "invariants.rs"]
mod invariants;
use super::protocol::{self, Entry, FromVmm, GuestRegion, PrivatePages, ToVmm};
#[cfg(target_os = "linux")]
use super::uffd::{self, Fault, Next, Userfaultfd};
use super::window;
use crate::embedded::EmbeddedCell;
use crate::server::Tenant;
#[cfg(target_os = "linux")]
use anyhow::Context as _;
use block_device::{BlockDevice, Contents};
use cladefs_core::cache::CachedExtent;
use cladefs_core::dax::Source;
#[cfg(target_os = "linux")]
use cladefs_core::dax::{RevocationFence, StageGen};
use cladefs_core::open_cell::OpenCell;
use cladefs_core::pages::page_size;
use cladefs_core::slabs::{ArenaId, PhysLocation};
use cladefs_core::{CellVersion, Errno, ExtentId};
#[cfg(target_os = "linux")]
use invariants::{LookaheadRead, PendingRanges, ReclaimGuard};
use std::collections::{BTreeMap, BTreeSet, HashMap};
// VM memory backend handles host memfds, sockets, and diff files outside the simulation.
use std::fs::File;
use std::net::Shutdown;
use std::ops::Range;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd};
use std::os::fd::{AsRawFd, RawFd};
use std::os::fd::{FromRawFd, OwnedFd};
// VM memory backend handles host memfds, sockets, and diff files outside the simulation.
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Condvar;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
#[cfg(target_os = "linux")]
use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc as async_mpsc;

mod cold;
mod commit_memory;
mod commit_queue;
#[cfg(target_os = "linux")]
mod commit_worker;
mod diff;
mod disk;
mod faults;
mod flush;
mod live;
mod lookahead;
mod persist;
#[cfg(target_os = "linux")]
mod post_copy;
mod ranges;
mod reclaim;
mod verify;
mod vq_decode;
#[cfg(target_os = "linux")]
mod vq_worker;

pub(crate) use commit_memory::DiskCommitMemory;

#[cfg(target_os = "linux")]
use cold::*;
use commit_memory::*;
use commit_queue::*;
#[cfg(target_os = "linux")]
use commit_worker::*;
use diff::*;
use disk::*;
#[cfg(target_os = "linux")]
use faults::{InstallOptions, RefetchPolicy, WakePolicy};
use flush::*;
use live::*;
use lookahead::*;
use persist::*;
use ranges::*;
use reclaim::*;
// Only the tests name verify's checks (detach no longer runs one: board 17613), and only the
// Linux commit path names what vq_decode doesn't re-export below.
#[cfg(test)]
use verify::*;
#[cfg(target_os = "linux")]
use vq_decode::*;
#[cfg(target_os = "linux")]
use vq_worker::*;

// What `memory_backend` names through `handler`.
pub use diff::{DiffOverlay, open_diff_files};
pub(crate) use live::{LiveBackendHandle, LiveBackends};
pub(super) use vq_decode::{
    RamSpan, normalize_guest_dirty_runs, parse_vq_commit_chain, parse_vq_commit_req,
    translate_ram_gpa,
};

/// How long a map waits for Firecracker's answer before the VM is taken for gone.
const ANSWER: Duration = Duration::from_secs(30);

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
}

impl Default for Limits {
    fn default() -> Self {
        #[cfg(feature = "failpoints")]
        let env_override =
            // Only a valid environment override changes the default.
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
) -> std::thread::JoinHandle<Result<(), Error>> {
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
) -> std::thread::JoinHandle<Result<(), Error>> {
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
) -> std::thread::JoinHandle<Result<(), Error>> {
    serve_from(listening, tenant, cell, limits, diffs, cancel, None)
}

pub(crate) fn serve_from(
    listening: Listening,
    tenant: Arc<Tenant>,
    cell: Arc<EmbeddedCell>,
    limits: Limits,
    diffs: Option<DiffOverlay>,
    cancel: Option<Arc<AtomicBool>>,
    source: Option<(String, Vec<u8>)>,
) -> std::thread::JoinHandle<Result<(), Error>> {
    // cladefs: outside the simulation: a VM's memory, served on threads of its own (doc-24).
    std::thread::Builder::new()
        .name("cladefsd memory".into())
        .spawn(move || {
            let id = cell.id();
            let connected =
                Vm::connect(listening, tenant, cell, limits, diffs, cancel.as_deref(), source);
            let served = connected.and_then(|vm| vm.run());
            if let Err(err) = &served {
                log::error!("cladefsd: serving the memory of cell {id}: {err}");
            }
            served
        })
        .expect("a thread for a VM's memory")
}

/// Parameters for listing one extent slice into a [`Listing`].
struct ExtentSlice<'a> {
    cell: &'a ImageSource,
    extent: ExtentId,
    at: u64,
    len: u64,
    offset: u64,
    placed: Option<&'a Arc<Placed>>,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
pub(super) struct AsyncCell {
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

/// Each immutable attachment has its own arena descriptor and identity. Even two
/// connections sharing a reader cannot detach one another's disk.
#[derive(Clone)]
pub(super) enum ImageSource {
    Live(AsyncCell),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Version {
        owner: Arc<Tenant>,
        reader: Arc<cladefs_core::read_only::VersionReader>,
    },
}

impl ImageSource {
    pub(super) fn live(cell: Arc<OpenCell>, runtime: tokio::runtime::Handle) -> Self {
        Self::Live(AsyncCell::new(cell, runtime))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn version(owner: Arc<Tenant>) -> Result<Self, Errno> {
        let reader = owner.pinned_version().ok_or(Errno::EINVAL)?.clone();
        Ok(Self::Version { owner, reader })
    }

    pub(super) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Live(a), Self::Live(b)) => Arc::ptr_eq(a.as_arc(), b.as_arc()),
            (Self::Version { owner: a, .. }, Self::Version { owner: b, .. }) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    fn live_cell(&self) -> Option<&Arc<OpenCell>> {
        match self {
            Self::Live(cell) => Some(cell.as_arc()),
            Self::Version { .. } => None,
        }
    }

    fn tenant<'a>(&'a self, live: &'a Tenant) -> &'a Tenant {
        match self {
            Self::Live(_) => live,
            Self::Version { owner, .. } => owner,
        }
    }

    fn cell(&self) -> cladefs_core::CellId {
        match self {
            Self::Live(c) => c.cell(),
            Self::Version { reader, .. } => reader.cell(),
        }
    }

    fn halted(&self) -> Option<Errno> {
        match self {
            Self::Live(c) => c.halted(),
            Self::Version { reader, .. } => reader.halted(),
        }
    }

    #[cfg(target_os = "linux")]
    fn waits_for_wal(&self) -> bool {
        self.live_cell().is_some_and(|c| c.waits_for_wal())
    }

    /// The live cell's handle, which releases it on its runtime; a version has none.
    #[cfg(target_os = "linux")]
    fn live_handle(&self) -> Option<&AsyncCell> {
        match self {
            Self::Live(c) => Some(c),
            Self::Version { .. } => None,
        }
    }

    /// Whether this image's commits are within its upload lag (board 17452). A version takes no
    /// commits, so it has no uploads to fall behind.
    #[cfg(target_os = "linux")]
    fn is_within_lag(&self) -> Result<bool, Errno> {
        self.live_cell().map_or(Ok(true), |c| c.is_within_lag())
    }

    /// Whether the host disk's headroom is tight for a commit of `incoming_bytes` plus `margin`
    /// (board 17452). A version writes nothing to the host disk.
    #[cfg(target_os = "linux")]
    fn disk_headroom_tight(&self, incoming_bytes: u64, margin: u64) -> bool {
        self.live_cell().is_some_and(|c| c.disk_headroom_tight(incoming_bytes, margin))
    }

    fn records_reads(&self) -> bool {
        self.live_cell().is_some_and(|c| c.records_reads())
    }

    fn guest_read(&self, extent: ExtentId, at: u64, len: u64, began: std::time::Instant) {
        if let Self::Live(c) = self {
            c.guest_read(extent, at, len, began);
        }
    }

    #[cfg(target_os = "linux")]
    fn try_extent_for_list_hot(
        &self,
        extent: ExtentId,
        at: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>, Errno> {
        match self {
            Self::Live(c) => c.try_extent_for_list_hot(extent, at, len),
            Self::Version { reader, .. } => reader.try_extent_for_list_hot(extent, at, len),
        }
    }

    async fn extent_for_list(
        &self,
        extent: ExtentId,
        at: u64,
        len: u64,
    ) -> Result<(Arc<CachedExtent>, u64), Errno> {
        match self {
            Self::Live(c) => c.extent_for_list(extent, at, len).await,
            Self::Version { reader, .. } => reader.extent_for_list(extent, at, len).await,
        }
    }

    #[cfg(target_os = "linux")]
    async fn read(
        &self,
        extent: ExtentId,
        at: u64,
        buffers: &mut [cladefs_core::VolatileSliceMut<'_>],
    ) -> Result<(), Errno> {
        match self {
            Self::Live(c) => c.read(extent, at, buffers).await,
            Self::Version { reader, .. } => reader.read(extent, at, buffers).await,
        }
    }
}

/// Pairs an `Arc<BlockDevice>` with its source, keeping the cell or version alive until after
/// `blocks` drops (board 15747).
///
/// Field declaration order is load-bearing: `blocks` (`OpenCellDevice` -> `Arc<OpenCell>`) drops
/// first while `cell` still holds a strong reference, then `cell` drops and closes the cell
/// asynchronously on `runtime` if it was the final strong reference.
#[derive(Clone)]
struct CellBlocks {
    blocks: Arc<BlockDevice>,
    cell: ImageSource,
}

impl CellBlocks {
    fn new(blocks: Arc<BlockDevice>, cell: ImageSource) -> Self {
        Self { blocks, cell }
    }

    fn blocks(&self) -> &Arc<BlockDevice> {
        &self.blocks
    }

    fn cell(&self) -> &ImageSource {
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
/// [`ImageSource`] so `_lease` always drops before `_cell`, preventing a lease dropped after `Disk`
/// (e.g. in an aborted cold-fault task, `deferred_cold_faults`, or `cold_done_rx`) from dropping
/// the final `Arc<OpenCell>` synchronously (board 15747).
#[cfg(target_os = "linux")]
struct PinnedLease {
    _lease: block_device::PinnedRuns,
    _cell: ImageSource,
}

#[cfg(target_os = "linux")]
impl PinnedLease {
    fn new(lease: block_device::PinnedRuns, cell: ImageSource) -> Self {
        Self { _lease: lease, _cell: cell }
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
struct Deadline {
    /// Dropping this sender disarms the watch, including before its first poll.
    _armed: tokio::sync::oneshot::Sender<()>,
}

impl Deadline {
    fn arm(
        runtime: &tokio::runtime::Handle,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] peer: &Peer,
        writer: &Arc<Mutex<UnixStream>>,
        deadline: Duration,
    ) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        let peer = peer.clone();
        let socket = writer.lock().unwrap().try_clone()?;
        Self::watch(runtime, deadline, move || {
            log::error!("cladefsd: a VM's persist passed its deadline, {deadline:?}: ended");
            #[cfg(target_os = "linux")]
            if let Err(err) = peer.kill() {
                log::error!("cladefsd: killing a VM process past its persist: {err}");
            }
            // The peer may already have disconnected during teardown.
            let _ = socket.shutdown(Shutdown::Both);
        })
    }

    fn watch(
        runtime: &tokio::runtime::Handle,
        deadline: Duration,
        expire: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<Self> {
        // Measure from the persist request, even if the runtime first polls
        // the watch after the deadline. Cancellation wins if both are ready.
        let at = tokio::time::Instant::now().checked_add(deadline).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "persist deadline out of range")
        })?;
        let (armed, mut disarmed) = tokio::sync::oneshot::channel();
        runtime.spawn(async move {
            // Persist runs on another thread. It can drop the guard between
            // timeout_at polling the receiver and polling its elapsed timer.
            if tokio::time::timeout_at(at, &mut disarmed).await.is_err()
                && matches!(
                    disarmed.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                )
            {
                expire();
            }
        });
        Ok(Self { _armed: armed })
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
    Faults(Box<dyn Userfaultfd>),
    /// A `Faults` VM whose userfaultfd was closed early after `self.gone` was observed so any
    /// worker thread blocked in `process_vm_readv` -> `handle_userfault` unblocks immediately
    /// instead of deadlocking (review 1511 #6407, review 1513 #6419). Kept distinct from
    /// [`Filling::Eager`] so subsequent `uffd()` calls fail cleanly with `EPIPE` rather than
    /// panicking in `unreachable!`, and eager-only paths never misclassify a dead lazy VM.
    #[cfg(target_os = "linux")]
    Closed,
    /// A VM process with no userfaultfd (libmachine-firecracker's, on macOS): every region listed
    /// resolved before it may start, so that nothing faults; its private pages read by it, and
    /// sent with its persist.
    Eager,
}

/// What the reader passes on of the VM process's frames.
enum Event {
    /// Firecracker's answer to a map, by its ID.
    Answer(u64, Result<(), Error>),
    /// Persist guest memory: device state is saved, the vCPUs paused.
    Persist(PersistAsked),
    /// Direct `F_DISK` commit virtqueue control request (`F_COMMIT_VQ`).
    CommitQueue(CommitQueueControl),
}

/// Independent limits on what a connecting VM process may declare in its handshake (review 242
/// finding 1260): bounds layout size and region count regardless of what the peer sends.
const MAX_HANDSHAKE_REGIONS: usize = 64;
const MAX_HANDSHAKE_RAM_BYTES: u64 = 1 << 40;

use memory_handle::MemoryHandle;

mod memory_handle {
    use super::{Arc, BlockDevice, EmbeddedCell, OpenCell, Peer};

    /// The live memory cell handles owned by [`super::Vm`]. Field declaration order is
    /// load-bearing: `blocks` (which holds `OpenCellDevice` -> `Arc<OpenCell>` +
    /// `Arc<EmbeddedCell>`) drops first, then `cell`, then `embedded` (which triggers
    /// `EmbeddedCell::drop` and releases `daemon.table`).
    ///
    /// Made only by [`MemoryHandle::served`] (its private field), so that no memory cell the
    /// backend holds is left unbound from its VM process (board 17483).
    pub(super) struct MemoryHandle {
        pub(super) blocks: Arc<BlockDevice>,
        pub(super) cell: Arc<OpenCell>,
        pub(super) embedded: Arc<EmbeddedCell>,
        _served: (),
    }

    impl MemoryHandle {
        /// The handles of `embedded`, the memory cell its VM process `peer` is served from: which
        /// is going once `peer` is gone ([`EmbeddedCell::serve_to`], board 17483), so that a
        /// control call made as the VM process is killed waits for this backend to let the cell
        /// go rather than being refused `EBUSY` before it has seen so.
        pub(super) fn served(
            blocks: Arc<BlockDevice>,
            cell: Arc<OpenCell>,
            embedded: Arc<EmbeddedCell>,
            peer: &Peer,
        ) -> Self {
            embedded.serve_to(Arc::new(peer.clone()));
            Self { blocks, cell, embedded, _served: () }
        }
    }
}

impl crate::embedded::ServedTo for Peer {
    fn gone(&self) -> bool {
        Peer::gone(self)
    }
}

/// Direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`) state owned by [`Vm`].
///
/// Field declaration order is load-bearing (reviews 857, 858): `slow_tx` and `slow_rx` drop
/// before `queues` so any waiting `CommitVqWorker` unblocks immediately on teardown, and the
/// whole struct sits after `Vm::filling` (closing `uffd`) and before `Vm::committer`.
struct CommitVqState {
    /// Slow-path commits forwarded from `CommitVqWorker` threads to `Vm`. Unbounded because each
    /// worker has at most one in-flight `pending_slow` request at a time, so `send` can never
    /// block a worker from answering `VqWorkerCtrl::Barrier` (review 858 #5012). Dropped before
    /// `queues` so any waiting worker unblocks immediately on teardown.
    #[cfg(target_os = "linux")]
    slow_tx: mpsc::Sender<VqSlowCommit>,
    #[cfg(target_os = "linux")]
    slow_rx: Receiver<VqSlowCommit>,
    /// Attached direct `F_DISK` commit virtqueues (`F_COMMIT_VQ`). Dropped after `Vm::drop`
    /// signals stop and after `filling` closes `uffd` (unblocking any worker fault on a hostile
    /// peer), and before `committer` drains `FlushWorker`.
    #[cfg(target_os = "linux")]
    queues: Vec<CommitQueueHandle>,
    /// Devices whose direct commit virtqueue failed a prior detach/sync; subsequent sync/detach
    /// calls refuse until a fresh attach clears the entry.
    #[cfg(target_os = "linux")]
    failed: std::collections::HashSet<String>,
    /// Final `(next_avail, next_used, dirty_pages, dirty_all)` preserved when a backend-initiated
    /// `DetachDisk` revokes an attached commit queue before the VMM syncs/detaches it.
    #[cfg(target_os = "linux")]
    revoked: HashMap<String, (u16, u16, BTreeSet<u64>, bool)>,
    /// Set by any `CommitVqWorker` on a fatal ring/notification error so `Vm::run` terminates the
    /// backend cleanly rather than stranding a waiting guest.
    #[cfg(target_os = "linux")]
    broken: Arc<AtomicBool>,
    /// At most one direct commit virtqueue control event that arrived while waiting for a map
    /// answer (bounded to one outstanding RPC so a hostile peer cannot accumulate FDs).
    due: Option<CommitQueueControl>,
}

/// Background `F_DISK` private-page reclaim state owned by [`Vm`].
///
/// Sits after `Vm::filling` (closing `uffd`) and before `Vm::regions` so `worker` drains any
/// in-flight verification before `regions` drops `Disk`s (board 16619, reviews 842, 849, 857).
/// `Vm::drop` drains `deferred_ops` before any field drops so parked `CommitVqWorker` slow
/// requests unblock before `commit_vq.queues` drops (review 858 #5012, #5015).
struct ReclaimController {
    /// Conflicting slow-path VQ and window requests parked while an [`ActiveReclaimVerify`] job
    /// runs on that same disk (drained in `Vm::drop` before `commit_vq.queues` drops; review 857
    /// #5008).
    #[cfg(target_os = "linux")]
    deferred_ops: std::collections::VecDeque<DeferredReclaimOp>,
    /// Per-VM handle for background `F_DISK` private-page reclaim verification on
    /// [`DiskReclaimPool`], dropped after `filling` closes `uffd` so any in-flight verification
    /// finishes before `regions` drops `Disk`s (board 16619).
    #[cfg(target_os = "linux")]
    worker: ReclaimWorker,
    /// In-flight asynchronous `F_DISK` reclaim verification job polled by `Vm::run` so unrelated
    /// commits (both VQ and stream) and disjoint same-disk commits proceed without waiting for
    /// verification I/O (board 16661, board 16673).
    #[cfg(target_os = "linux")]
    active: Option<ActiveReclaimVerify>,
    /// Active UFFD-WP write-freeze ranges while reclaim verification runs, consulted automatically
    /// by [`Vm::fault`] and [`Vm::fault_sync`] (review 842 #4936, board 16661).
    #[cfg(target_os = "linux")]
    wp: Option<ReclaimWpState>,
    /// Consecutive busy `Vm::run` turns since checking background disk reclaim eligibility
    /// (board 16619).
    #[cfg(target_os = "linux")]
    turns_since_check: u32,
    /// Round-robin starting region index for [`Vm::next_reclaim_disk`] so a continuously-due first
    /// disk cannot starve later disks on the same VM (review 849 #4974).
    #[cfg(target_os = "linux")]
    next_region: usize,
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
}

/// Asynchronous cold UFFD fault tracking owned by [`Vm`] (board 15558, reviews 380, 387).
///
/// Sits before `Vm::regions` and `Vm::memory`; `Vm::drop` marks `cancelled` and aborts/drains all
/// tasks before field drops run.
#[cfg(target_os = "linux")]
struct ColdFaultPool {
    /// In-flight asynchronous cold UFFD faults running on `self.runtime` (board 15558).
    inflight: HashMap<u64, PendingColdFault>,
    /// Cold faults deferred when `inflight` is at [`MAX_INFLIGHT_COLD_FAULTS`] so `Vm::run`
    /// keeps serving hot faults without blocking (review 380 finding 2296). Stores the effective
    /// wake range alongside each fault so deduplication never swallows sibling pages (review 387
    /// finding 2324).
    deferred: std::collections::VecDeque<DeferredColdFault>,
    done_tx: mpsc::Sender<ColdFaultDone>,
    done_rx: Receiver<ColdFaultDone>,
    /// Set to `true` in `Vm::drop` before aborting cold tasks so aborted guards do not ring `bell`
    /// during teardown, while real task panics still deliver an error completion (findings 2295 &
    /// 2310).
    cancelled: Arc<AtomicBool>,
    next_id: u64,
}

/// VMM event, window request, and UFFD fault dispatch state owned by [`Vm`].
struct WindowDispatch {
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
    /// Faults read from `uffd` while waiting for a live `Map` answer (`UFFD_FEATURE_EVENT_REMAP`):
    /// served as soon as the map completes.
    #[cfg(target_os = "linux")]
    pending_faults: std::collections::VecDeque<Fault>,
    next_id: u64,
}

/// One VM's memory, served.
///
/// Field declaration order is load-bearing across teardown (reviews 281, 380, 387, 842, 849, 857,
/// 858): `_live_guard` -> `incoming`/`swaps`/`writer`/`filling` (closes `uffd`) -> `commit_vq`
/// (`slow_*` before `queues`) -> `committer` -> `reclaim` -> `cold` -> `regions`/`memory` ->
/// `window_dispatch` -> scalars -> `runtime` -> `tenant` (last).
struct Vm {
    /// Unregisters this handler from `daemon.memory_backends` before `swaps` and `memory` drop.
    /// Registered only after handshake completes (`ToVmm::Ready` sent) right before `Vm::run()`
    /// starts polling `swaps`, so a concurrent `PromoteEphemeralCell` during handshake fails fast
    /// with `EBUSY` instead of stalling behind an unstarted event loop (board 15775).
    _live_guard: Option<LiveGuard>,
    #[cfg(target_os = "linux")]
    incoming: Option<post_copy::Incoming>,
    /// Incoming live promotion swap requests from `PromoteEphemeralCell`.
    swaps: Receiver<SwapRequest>,
    /// Frames to the VM process, from this thread and the reader.
    writer: Arc<Mutex<UnixStream>>,
    filling: Filling,
    /// Direct `F_DISK` commit virtqueue state (`F_COMMIT_VQ`).
    commit_vq: CommitVqState,
    /// Persistent worker threads for disk commits (board 14870, board 15487), spawned lazily on
    /// first disk attach. Dropped after `Vm::drop` shuts down the socket, after `filling` closes
    /// the userfaultfd, and after `commit_vq.queues` stop, so joining the copy worker cannot block
    /// on a stuck guest memory read, while the flush worker still drains every already-snapshotted
    /// async `Ordered` commit before `regions` drops `Disk`s.
    #[cfg(target_os = "linux")]
    committer: Option<CommitWorker>,
    /// Background `F_DISK` private-page reclaim controller.
    reclaim: ReclaimController,
    /// Asynchronous cold UFFD fault pool.
    #[cfg(target_os = "linux")]
    cold: ColdFaultPool,
    regions: Vec<Region>,
    /// Open memory cell handles; `None` only while parked inside [`Vm::handle_swap`].
    memory: Option<MemoryHandle>,
    /// VMM event, window request, and pending fault dispatch queues.
    window_dispatch: WindowDispatch,
    /// Whether the VM process went, which the reader says.
    gone: Arc<AtomicBool>,
    /// The VM process.
    peer: Peer,
    /// Its guest memory, which a persist and a disk's commits read.
    #[cfg(target_os = "linux")]
    guest: Arc<dyn GuestMemory>,
    /// How long a persist may take.
    persist_deadline: Duration,
    /// Active handshake deadline while `Vm::connect` runs (`list_resolved`, `restore_windows`,
    /// `ToVmm::Ready`), cleared once `Ready` is sent (review 281 finding 1610).
    handshake_deadline: Option<(Instant, Duration)>,
    /// The mappings it lists at most.
    budget: Budget,
    /// Whether it said its guest memory passed its budget: said once.
    over_budget: bool,
    /// Reusable dirty-run scratch buffer for `commit_disk` (kept on `Vm` rather than inside
    /// `CommitWorker` so `self.committer` stays borrowed across fault loops).
    #[cfg(target_os = "linux")]
    commit_runs_buf: Vec<Range<u64>>,
    /// Next per-VM monotonic `Disk::id`.
    #[cfg(target_os = "linux")]
    next_disk_id: u64,
    /// Pinned `Placed` guards for arena mappings sent to a `Filling::Eager` VM, recorded before
    /// `send_map` and fenced in `Vm::drop` until the peer process exits so a disconnected eager VM
    /// retaining `MAP_PRIVATE` arena VMAs can never observe reused slab offsets (board 15421).
    eager_pinned: Vec<Placed>,
    /// Kept near the end so `regions`, `commit_vq`, `committer`, and `memory` can spawn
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
        source: Option<(String, Vec<u8>)>,
    ) -> Result<Self, Error> {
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
        let peer = Peer::of(&stream).map_err(|err| Error::io("the VM process connected", err))?;
        #[cfg(target_os = "linux")]
        let guest: Arc<dyn GuestMemory> = Arc::new(
            ProcessMemory::of(&peer).map_err(|err| Error::io("the VM process connected", err))?,
        );
        let (handshake, fds) =
            recv_within::<FromVmm>(&stream, connect_deadline, limits.connect, tenant.daemon())?;
        let FromVmm::Handshake { regions } = handshake else {
            return Err(Error::protocol(format!("{handshake:?} in place of a handshake")));
        };
        let filling = match fds.len() {
            0 => Filling::Eager,
            #[cfg(target_os = "linux")]
            1 => Filling::Faults(Box::new(
                uffd::Kernel::new(fds.into_iter().next().expect("one descriptor"))
                    .map_err(|err| Error::io("its userfaultfd", err))?,
            )),
            n => return Err(Error::protocol(format!("{n} descriptors with the handshake"))),
        };
        if matches!(filling, Filling::Eager) && regions.iter().any(|r| r.pmem_id.is_some()) {
            // Its windows' extents come and go as the guest maps them, its faults served here.
            return Err(Error::protocol(
                "windows for a VM process with no userfaultfd (board 15017)",
            ));
        }
        if regions.len() > MAX_HANDSHAKE_REGIONS {
            return Err(Error::protocol(format!(
                "{} regions in the handshake, past the limit of {MAX_HANDSHAKE_REGIONS}",
                regions.len()
            )));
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
                return Err(Error::protocol(format!("{region:?} is not of whole host pages")));
            }
            if let Some(gpa) = region.guest_phys_addr
                && (!aligned(gpa) || gpa.checked_add(size).is_none())
            {
                return Err(Error::protocol(format!(
                    "{region:?} has invalid guest_phys_addr {gpa:#x}"
                )));
            }
        }
        // Reject overlapping guest physical address ranges when declared.
        let mut gpa_ranges: Vec<(u64, u64)> = regions
            .iter()
            .filter_map(|r| r.guest_phys_addr.map(|gpa| (gpa, gpa + r.size as u64)))
            .collect();
        gpa_ranges.sort_unstable();
        if gpa_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Error::protocol("overlapping guest physical address ranges in handshake"));
        }
        // Reject overlapping host virtual address ranges or guest RAM image offsets (board 15066).
        let mut virt_ranges: Vec<(u64, u64)> = regions
            .iter()
            .map(|r| (r.base_host_virt_addr, r.base_host_virt_addr + r.size as u64))
            .collect();
        virt_ranges.sort_unstable();
        if virt_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Error::protocol("overlapping host virtual address ranges in handshake"));
        }
        let mut ram_ranges: Vec<(u64, u64)> = regions
            .iter()
            .filter(|r| r.pmem_id.is_none())
            .map(|r| (r.offset, r.offset + r.size as u64))
            .collect();
        ram_ranges.sort_unstable();
        if ram_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Error::protocol("overlapping guest RAM offsets in handshake"));
        }
        let mut ram_end = 0u64;
        for r in regions.iter().filter(|r| r.pmem_id.is_none()) {
            let end = r
                .offset
                .checked_add(r.size as u64)
                .ok_or_else(|| Error::protocol(format!("{r:?} overflows guest RAM end")))?;
            ram_end = ram_end.max(end);
        }
        let mut seen_pmem = std::collections::HashSet::new();
        let mut total_at = ram_end;
        for r in &regions {
            if let Some(id) = r.pmem_id.as_deref() {
                if id.is_empty() || id.len() > 255 {
                    return Err(Error::protocol(format!(
                        "handshake window ID {id:?} has invalid length {}",
                        id.len()
                    )));
                }
                if !seen_pmem.insert(id) {
                    return Err(Error::protocol(format!("duplicate pmem_id {id:?} in handshake")));
                }
                total_at = total_at.checked_add(r.size as u64).ok_or_else(|| {
                    Error::protocol(format!("handshake window {id:?} overflows image layout"))
                })?;
            }
        }
        let end = regions
            .iter()
            .filter(|r| r.pmem_id.is_none())
            .map(|r| r.offset + r.size as u64)
            .max()
            .unwrap_or(0);
        if end > MAX_HANDSHAKE_RAM_BYTES {
            return Err(Error::protocol(format!(
                "handshake guest RAM ends at {end:#x}, past the limit of {MAX_HANDSHAKE_RAM_BYTES:#x}"
            )));
        }
        if let Some(overlay) = &diffs
            && end != overlay.len
        {
            return Err(Error::protocol(format!(
                "handshake guest RAM ends at {end:#x}, expected {:#x} from diff_files",
                overlay.len
            )));
        }
        let runtime = tenant.daemon().runtime().handle().clone();
        let cell = embedded.open_cell().clone();
        let blocks = open_blocks(&embedded, Arc::clone(&tenant.daemon().memory.block_buffers))?;
        let image = blocks.size().map_err(|err| Error::Storage(err.context("its image's size")))?;
        if source.is_some()
            && (image != 0 || end == 0 || diffs.is_some() || matches!(filling, Filling::Eager))
        {
            return Err(Error::protocol("post-copy requires a fresh image and userfaultfd"));
        }
        let ram = || regions.iter().filter(|r| r.pmem_id.is_none());
        if image == 0 && end > 0 {
            // A new memory cell, a booting VM's: made its memory, of zeros.
            blocks.resize(end).map_err(|err| {
                Error::Storage(err.context(format!("its image made {end} bytes")))
            })?;
            blocks.flush().map_err(|err| {
                Error::Storage(err.context(format!("its image made {end} bytes")))
            })?;
        } else if let Some(past) = ram().find(|r| r.offset + r.size as u64 > image) {
            return Err(Error::protocol(format!("{past:?} is past its image, of {image} bytes")));
        }
        if let Some(overlay) = diffs {
            apply_diff_overlay(&blocks, &overlay)
                .map_err(|errno| Error::cell("applying diff_files", errno))?;
        }
        let writer = Arc::new(Mutex::new(
            stream.try_clone().map_err(|err| Error::io("cloning VM socket", err))?,
        ));
        let (requests, windows) = mpsc::channel();
        let (swaps_tx, swaps) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let (cold_done_tx, cold_done_rx) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let (vq_slow_tx, vq_slow_rx) = mpsc::channel();
        let bell = Arc::new(Bell::new().map_err(|err| Error::io("a pipe", err))?);
        let cell_key = crate::cells::cell_dir_key(cell.path());
        let mut vm = Self {
            _live_guard: None,
            #[cfg(target_os = "linux")]
            incoming: None,
            swaps,
            writer: writer.clone(),
            filling,
            commit_vq: CommitVqState {
                #[cfg(target_os = "linux")]
                slow_tx: vq_slow_tx,
                #[cfg(target_os = "linux")]
                slow_rx: vq_slow_rx,
                #[cfg(target_os = "linux")]
                queues: Vec::new(),
                #[cfg(target_os = "linux")]
                failed: std::collections::HashSet::new(),
                #[cfg(target_os = "linux")]
                revoked: HashMap::new(),
                #[cfg(target_os = "linux")]
                broken: Arc::new(AtomicBool::new(false)),
                due: None,
            },
            #[cfg(target_os = "linux")]
            committer: None,
            reclaim: ReclaimController {
                #[cfg(target_os = "linux")]
                deferred_ops: std::collections::VecDeque::new(),
                #[cfg(target_os = "linux")]
                worker: ReclaimWorker::new(),
                #[cfg(target_os = "linux")]
                active: None,
                #[cfg(target_os = "linux")]
                wp: None,
                #[cfg(target_os = "linux")]
                turns_since_check: 0,
                #[cfg(target_os = "linux")]
                next_region: 0,
                disk_private_bytes: limits.disk_private_bytes,
                disk_private_reclaim_on_pressure: limits.disk_private_reclaim_on_pressure,
                #[cfg(target_os = "linux")]
                cgroup_pressure_cache: None,
            },
            #[cfg(target_os = "linux")]
            cold: ColdFaultPool {
                inflight: HashMap::new(),
                deferred: std::collections::VecDeque::new(),
                done_tx: cold_done_tx,
                done_rx: cold_done_rx,
                cancelled: Arc::new(AtomicBool::new(false)),
                next_id: 1,
            },
            regions: regions.into_iter().map(Region::new).collect(),
            memory: Some(MemoryHandle::served(blocks, cell, embedded, &peer)),
            window_dispatch: WindowDispatch {
                events: async_mpsc::channel(1).1,
                windows: Some(windows),
                pending_windows: std::collections::VecDeque::new(),
                prefaults: Arc::default(),
                registered: None,
                bell,
                persist_due: None,
                #[cfg(target_os = "linux")]
                pending_faults: std::collections::VecDeque::new(),
                next_id: 0,
            },
            gone: Arc::default(),
            peer,
            #[cfg(target_os = "linux")]
            guest,
            persist_deadline: limits.persist,
            handshake_deadline: Some((connect_deadline, limits.connect)),
            budget: limits.mappings,
            over_budget: false,
            #[cfg(target_os = "linux")]
            commit_runs_buf: Vec::new(),
            #[cfg(target_os = "linux")]
            next_disk_id: 1,
            eager_pinned: Vec::new(),
            runtime,
            tenant,
        };
        let post_copy = source.is_some();
        #[cfg(target_os = "linux")]
        if let Some(source) = source {
            vm.incoming = Some(post_copy::Incoming::connect(&vm, source)?);
        }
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
                    if post_copy {
                        vec![Entry::Lazy {
                            offset: 0,
                            len: vm.regions[index].described.size as u64,
                        }]
                    } else {
                        vm.initial_ram_entries(index, available)?
                    }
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
                answer => {
                    return Err(Error::protocol(format!(
                        "{answer:?} in answer to listing region {index}"
                    )));
                }
            }
        }
        // Its windows found by its streams before any vCPU runs, so before any guest asks.
        let lens: HashMap<String, u64> = (vm.regions.iter())
            .filter_map(|r| Some((r.described.pmem_id.clone()?, r.described.size as u64)))
            .collect();
        if !lens.is_empty() {
            let identity = (vm.peer.identity())
                .map_err(|err| Error::io("the VM process of its windows", err))?;
            let window = window::Window::new(
                lens,
                vm.runtime.clone(),
                requests,
                vm.window_dispatch.prefaults.clone(),
                vm.window_dispatch.bell.clone(),
            );
            let registered =
                vm.tenant.memory_windows().register(identity, window).map_err(|err| {
                    Error::internal(format!("registering the VM process's windows: {err}"))
                })?;
            vm.window_dispatch.registered = Some(
                registered
                    .ok_or_else(|| Error::protocol("its VM process has another memory backend"))?,
            );
        }
        vm.window_dispatch.events =
            read_on(&vm.runtime, stream, vm.gone.clone(), vm.window_dispatch.bell.clone())?;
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
            vm.window_dispatch.bell.clone(),
            vm.tenant.memory_arena().clone(),
            #[cfg(target_os = "linux")]
            post_copy::Endpoint::for_vm(&vm),
        )?);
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
    ) -> Result<(T, Vec<File>), Error> {
        #[cfg(target_os = "linux")]
        const MAX_PENDING_FAULTS: usize = 4096;

        let daemon = self.tenant.daemon();
        #[cfg(target_os = "linux")]
        let filling = &self.filling;
        #[cfg(target_os = "linux")]
        let pending_faults = &mut self.window_dispatch.pending_faults;

        protocol::recv_nonblocking::<T, Error>(stream, |need_poll| {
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
                        .map_err(|e| Error::io("its faults during handshake", e))?
                    {
                        Next::Fault(fault) => {
                            if pending_faults.len() >= MAX_PENDING_FAULTS {
                                return Err(Error::protocol(format!(
                                    "too many pending faults ({MAX_PENDING_FAULTS}) during handshake"
                                )));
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
    fn initial_ram_entries(&self, index: usize, max_entries: usize) -> Result<Vec<Entry>, Error> {
        let region = &self.regions[index];
        initial_entries_for(
            self.blocks(),
            region.image_at,
            region.described.size as u64,
            max_entries,
        )
        .map_err(|err| Error::Storage(err.context("its image's populated ranges")))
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

    /// Lists region `index`'s `from..to` as the image holds it (a window's part of it, there): each
    /// run of data its extent's part, placed, held by `placed` if given (a window's), else by the
    /// listing; a hole, zeros.
    fn list_image(
        &self,
        listing: &mut Listing,
        index: usize,
        range: Range<u64>,
        placed: Option<&Arc<Placed>>,
    ) -> Result<(u64, block_device::PinnedRuns), Error> {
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
        let (runs, epoch, lease) =
            image.blocks().runs_pinned(start, range.end - range.start).map_err(Error::Storage)?;
        for (raw_run, raw_contents) in runs {
            for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                let offset = run.start - from;
                let len = run.end - run.start;
                if !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
                    return Err(Error::internal(format!(
                        "image run {offset:#x}..{:#x} is not whole {ps}-byte host pages (board 14855)",
                        offset + len
                    )));
                }
                let (extent, at) = match contents {
                    None | Some(Contents::Zeros) => {
                        listing.entries.push(Entry::Zeros { offset, len });
                        continue;
                    }
                    Some(Contents::Extent { extent, offset: at }) => {
                        if !at.is_multiple_of(ps) {
                            return Err(Error::internal(format!(
                                "extent {extent:?} offset {at:#x} is not a multiple of {ps}-byte host pages (board 14855)"
                            )));
                        }
                        (ExtentId { cell: extent.cell, sequence: extent.sequence }, at)
                    }
                };
                if let Some(began) = began {
                    cell.guest_read(extent, at, len, began);
                }
                (self.list_extent(listing, ExtentSlice { cell, extent, at, len, offset, placed }))
                    .map_err(|errno| Error::cell(format!("{extent:?} at {at:#x}"), errno))?;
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
                    ImageSource::live(self.cell().clone(), self.runtime.clone()),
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

    /// The region of extent device `device`'s window, if the VM has one.
    fn window_of(&self, device: &str) -> Option<usize> {
        self.regions.iter().position(|r| r.described.pmem_id.as_deref() == Some(device))
    }

    fn next_id(&mut self) -> u64 {
        self.window_dispatch.next_id += 1;
        self.window_dispatch.next_id
    }

    /// Maximum host pages installed by one low-priority prefault turn so a large prefault hint
    /// yields promptly to `Persist`, swaps, vCPU faults, and synchronous window requests
    /// (review 318 #1843).
    const PREFAULT_CHUNK_PAGES: u64 = 16;

    /// Serves its faults, and its persists, until the VM process goes, or the daemon drains, which
    /// lets its memory cell go: its socket shut as it goes, the VM process goes too.
    fn run(mut self) -> Result<(), Error> {
        while !self.gone.load(Ordering::Acquire) {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err(Error::cancelled("the daemon drains"));
            }
            #[cfg(target_os = "linux")]
            if self.commit_vq.broken.load(Ordering::Acquire) {
                return Err(Error::internal("direct commit virtqueue failed"));
            }
            // Drain every region, including pages the guest never reads.
            // Do this before the early continues below: a busy disk can
            // otherwise starve the transfer for the entire drain window.
            #[cfg(target_os = "linux")]
            let copied = self.advance_copy()?;
            #[cfg(not(target_os = "linux"))]
            let copied = false;
            #[cfg(target_os = "linux")]
            if self.drain_ready_cold_faults()? {
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.poll_active_reclaim()? {
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.reclaim.active.is_none()
                && let Some(op) = self.reclaim.deferred_ops.pop_front()
            {
                match op {
                    DeferredReclaimOp::VqSlow(slow) => self.serve_vq_slow_commit(slow)?,
                    DeferredReclaimOp::Window(req) => self.serve_window(req)?,
                }
                self.refresh_vq_parked_barriers();
                continue;
            }
            #[cfg(target_os = "linux")]
            if self.cold.inflight.len() < MAX_INFLIGHT_COLD_FAULTS
                && let Some(deferred) = self.cold.deferred.pop_front()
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
                                    .map_err(|err| Error::io("waking deferred faults", err));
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
            let mut did_work = copied;
            let mut persisted = false;
            if let Some(ctrl) = self.commit_vq.due.take() {
                self.handle_commit_queue_control(ctrl)?;
                did_work = true;
            }
            // Handle at most one queued `Persist`, then still give pending faults and one
            // synchronous window request a turn before taking the next `Persist` so a steady
            // stream of `Persist` frames cannot starve F_DISK commits (review 349 #2067,
            // board 15538).
            if let Some(asked) = self.window_dispatch.persist_due.take() {
                self.persist(asked)?;
                did_work = true;
                persisted = true;
            } else {
                match self.window_dispatch.events.try_recv() {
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
                        return Err(Error::protocol(format!(
                            "an answer to map {id}, which none waited for"
                        )));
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
            let did_fault = if let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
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
                    if let Some(asked) = self.window_dispatch.persist_due.take() {
                        self.persist(asked)?;
                        persisted = true;
                    } else {
                        match self.window_dispatch.events.try_recv() {
                            Ok(Event::Persist(asked)) => {
                                self.persist(asked)?;
                                persisted = true;
                            }
                            Ok(Event::CommitQueue(ctrl)) => {
                                self.handle_commit_queue_control(ctrl)?;
                            }
                            Ok(Event::Answer(id, _)) => {
                                return Err(Error::protocol(format!(
                                    "an answer to map {id}, which none waited for"
                                )));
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
            if let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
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
            if let Some(request) = self.window_dispatch.pending_windows.pop_front().or_else(|| {
                // Empty or disconnected channel means no pending window request.
                self.window_dispatch.windows.as_ref().and_then(|w| w.try_recv().ok())
            }) {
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
            let has_cold_faults = !self.cold.inflight.is_empty() || !self.cold.deferred.is_empty();
            #[cfg(not(target_os = "linux"))]
            let has_cold_faults = false;
            #[cfg(target_os = "linux")]
            let has_active_verify =
                self.reclaim.active.is_some() || !self.reclaim.deferred_ops.is_empty();
            #[cfg(not(target_os = "linux"))]
            let has_active_verify = false;
            let hint = if has_cold_faults || has_active_verify {
                None
            } else {
                self.window_dispatch.prefaults.lock().unwrap().pop_front()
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
                    let mut queue = self.window_dispatch.prefaults.lock().unwrap();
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
                self.reclaim.turns_since_check = 0;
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
            self.wait_timeout(wait_ms)?;
        }
        #[cfg(target_os = "linux")]
        {
            // Release memory-cell handles and stop speculative/VQ work immediately once the VM is
            // gone so neither the memory cell nor cold faults stay open while already-acknowledged
            // async disk commits finish draining (board 18707).
            for queue in &mut self.commit_vq.queues {
                queue.signal_stop();
            }
            self.abort_remaining_cold_faults();
            for region in &mut self.regions {
                if let Some(disk) = region.disk_mut() {
                    disk.cancel_and_reset_lookahead();
                }
            }
            drop(self.memory.take());
            self.finish_disk_commits()?;
        }
        Ok(())
    }

    /// Maximum queued window requests inspected (or buffered in `pending_windows`) while
    /// coalescing consecutive `Commit`s in one turn so a large backlog of window requests cannot
    /// delay vCPU fault polling or `Persist` (review 319 #1852).
    const MAX_COMMIT_COALESCE_SCAN: usize = 32;

    /// Serves one synchronous window request, coalescing consecutive `Commit` requests for the
    /// same `(device, cell)` into one `commit_disk` barrier while preserving per-device ordering.
    fn serve_window(&mut self, mut request: window::Request) -> Result<(), Error> {
        // Never coalesce from the live channel past any older parked same-device operation in
        // `deferred_reclaim_ops` (such as a parked `DetachDisk`, `Discard`, or `VqSlow`; review
        // 858 #5013).
        #[cfg(target_os = "linux")]
        let has_deferred_for_device = {
            let req_region = self.window_of(&request.device);
            self.reclaim.deferred_ops.iter().any(|op| match op {
                DeferredReclaimOp::Window(r) => r.device == request.device,
                DeferredReclaimOp::VqSlow(s) => req_region == Some(s.region_index),
            })
        };
        #[cfg(not(target_os = "linux"))]
        let has_deferred_for_device = false;
        if matches!(request.change, window::Change::Commit { .. })
            && !has_deferred_for_device
            && self.window_dispatch.pending_windows.len() < Self::MAX_COMMIT_COALESCE_SCAN
            && self.window_dispatch.pending_windows.iter().all(|r| r.device != request.device)
        {
            let mut extra_answers = Vec::new();
            let mut scanned = 0usize;
            while scanned < Self::MAX_COMMIT_COALESCE_SCAN
                && self.window_dispatch.pending_windows.len() < Self::MAX_COMMIT_COALESCE_SCAN
                && let Some(Ok(next)) =
                    self.window_dispatch.windows.as_ref().map(Receiver::try_recv)
            {
                scanned += 1;
                #[cfg(target_os = "linux")]
                let conflicts_reclaim = self.window_conflicts_with_active_reclaim(&next);
                #[cfg(not(target_os = "linux"))]
                let conflicts_reclaim = false;
                if !conflicts_reclaim
                    && matches!(next.change, window::Change::Commit { .. })
                    && next.device == request.device
                    && next.cell.same(&request.cell)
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
                    drop(next.cell);
                    extra_answers.push(next.answer);
                } else {
                    let same_device = next.device == request.device;
                    self.window_dispatch.pending_windows.push_back(next);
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
    fn handle_swap(&mut self, req: SwapRequest) -> Result<(), Error> {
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
        let MemoryHandle { blocks, cell, embedded, .. } =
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
            let blocks =
                open_blocks(&embedded, Arc::clone(&self.tenant.daemon().memory.block_buffers))?;
            self.memory = Some(MemoryHandle::served(blocks, cell, embedded, &self.peer));
            drop(swap_hold);
            return Ok(());
        }
        let ReopenCell { embedded, ack } = req
            .reopen
            .blocking_recv()
            .map_err(|_| Error::internal("memory cell promotion ended before reopening cell"))?;
        let embedded = match embedded {
            Ok(embedded) => embedded,
            Err(err) => {
                // A closed channel means the receiver has gone.
                let _ = ack.send(Err(err.clone_diagnostic()));
                return Err(err);
            }
        };
        let cell = embedded.open_cell().clone();
        let blocks =
            match open_blocks(&embedded, Arc::clone(&self.tenant.daemon().memory.block_buffers)) {
                Ok(blocks) => blocks,
                Err(err) => {
                    // A closed channel means the receiver has gone.
                    let _ = ack.send(Err(err.clone_diagnostic()));
                    return Err(err);
                }
            };
        self.memory = Some(MemoryHandle::served(blocks, cell, embedded, &self.peer));
        let rebound = self.rebind_memory_extents(&placed);
        drop(swap_hold);
        // A closed channel means the receiver has gone.
        let _ = ack.send(rebound.as_ref().map(|()| ()).map_err(Error::clone_diagnostic));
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
    fn rebind_memory_extents(&mut self, placed: &[Arc<CachedExtent>]) -> Result<(), Error> {
        let cell = self.cell().clone();
        let mut promoted_rebinds: HashMap<usize, Arc<CachedExtent>> = HashMap::new();
        for cached in placed {
            let extent = cached.extent();
            // cladefs: outside the simulation: a VM memory thread blocks on the runtime.
            let current = self.runtime.block_on(cell.rebind_cached(extent)).map_err(|errno| {
                Error::cell(format!("rebinding cached memory extent {extent:?}"), errno)
            })?;
            let live = if Arc::ptr_eq(&current, cached) {
                // `rebind_cached` matched `cached` directly; follow `current()` once in case a
                // public promotion occurred after `rebind_cached` released the cache lock (hotbed
                // review 410 #2516). Promotion already adopted `cell` from `cached`'s holders.
                current.current()
            } else {
                // Otherwise `current` must be the default-arena entry `cached` was promoted into.
                let expected = cached.current();
                if !Arc::ptr_eq(&current, &expected) {
                    return Err(Error::internal(format!(
                        "cached memory extent {extent:?} was revoked or replaced during live promotion"
                    )));
                }
                current
            };
            if cached.is_revoked() || live.is_revoked() {
                return Err(Error::internal(format!(
                    "cached memory extent {extent:?} was revoked or replaced during live promotion"
                )));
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
    fn map_node(&mut self, index: usize, node: u64) -> Result<Range<u64>, Error> {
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
            return Err(Error::protocol(format!(
                "node {node} range {start:#x}..{end:#x} lies outside region {index} ({image_start:#x}..{region_end:#x})"
            )));
        }
        let (from, to) = (start - image_start, end - image_start);
        let is_disk = self.regions[index].disk().is_some();
        // Refuse an invalid replacement before listing or changing the layout.
        #[cfg(target_os = "linux")]
        if let Some(disk) = self.regions[index].disk() {
            disk.check_listing(from..to)?;
        }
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
                self.refresh_vq_fast_path(index)?;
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
    ) -> Result<(), Error> {
        self.check_image_healthy(index, &format!("materializing node {node}"))?;
        let (blocks, _) = self.image_of(index);
        // Snapshot effective discards BEFORE reading `blocks` so a concurrent async discard flush
        // retiring its overlay mid-read cannot expose pre-discard bytes (review 857 #5006).
        let pending_discards = self.effective_pending_discards(index);
        let len = (range.end - range.start) as usize;
        let mut bytes = vec![0u8; len];
        let read = blocks.read(range.start, &mut bytes).map_err(|err| {
            Error::Storage(err.context(format!("reading disk node at {:#x}", range.start)))
        })?;
        if read != len {
            return Err(Error::internal(format!(
                "{read} bytes of disk node at {:#x}, of {len}",
                range.start
            )));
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
    ) -> Result<(), Error> {
        let ps = page_size();
        let len = bytes.len();
        let base = self.regions[index].described.base_host_virt_addr;
        if let Some(disk) = self.regions[index].disk() {
            disk.check_listing(from..from + len as u64)?;
        }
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
                            return Err(Error::io(
                                format!("installing disk page {address:#x}"),
                                err,
                            ));
                        }
                    }
                }
            }
            Err(err) => {
                return Err(Error::io(format!("installing disk node {:#x}", base + from), err));
            }
        }
        let region = &mut self.regions[index];
        cut(&mut region.pieces, from, from + len as u64);
        if let Some(disk) = region.disk_mut() {
            drop(disk.nodes.insert(node, Placed::default()));
            disk.remove_lazy(from..from + len as u64);
        }
        self.refresh_vq_fast_path(index)?;
        self.check_image_healthy(index, &format!("materializing node {node}"))
    }

    /// Lists `slice.len` bytes of extent `slice.extent` of `slice.cell`, from byte `slice.at`,
    /// mapped at `slice.offset` in a region: its parts placed, each a file entry of its arena, the
    /// pieces they map held by `slice.placed` if a window's; what of `slice.len` is past the
    /// extent, zeros.
    fn list_extent(&self, listing: &mut Listing, slice: ExtentSlice<'_>) -> Result<(), Errno> {
        let ExtentSlice { cell, extent, at, len, offset, placed } = slice;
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
                        let Some(memory) =
                            cell.tenant(&self.tenant).arena_memory(placement.at.arena)
                        else {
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
    ) -> Result<(), Error> {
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
    fn send_map(&mut self, index: usize, entries: Vec<Entry>, fds: &[RawFd]) -> Result<(), Error> {
        // Check once before splitting frames: a late conflict must not publish a prefix.
        #[cfg(target_os = "linux")]
        if let (Some(disk), Some(worker)) = (self.regions[index].disk(), &self.committer) {
            worker.flush.check_map(&disk.monitor, disk.id, &entries)?;
        }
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
    fn window(&mut self, request: window::Request) -> Result<(), Error> {
        self.window_with_extra(request, Vec::new())
    }

    fn window_with_extra(
        &mut self,
        request: window::Request,
        extra_answers: Vec<tokio::sync::oneshot::Sender<Result<u64, Errno>>>,
    ) -> Result<(), Error> {
        let window::Request { device, cell, change, answer } = request;

        let unit = |res: Result<Result<(), Errno>, Error>| res.map(|inner| inner.map(|()| 0));
        let changed = match (change, cell.live_cell()) {
            (window::Change::Disk { read_only }, _) => self.attach_disk(&device, &cell, read_only),
            (window::Change::DetachDisk, _) => unit(self.detach_disk(&device, &cell)),
            (_, None) => Ok(Err(Errno::EROFS)),
            (window::Change::ResizeDisk { new_size, set_cell_capacity }, Some(live)) => {
                unit(self.resize_disk(&device, live, new_size, set_cell_capacity))
            }
            (window::Change::Commit { runs, sync }, Some(live)) => {
                unit(self.commit_disk(&device, live, runs, sync))
            }
            (window::Change::Discard { at, len }, Some(live)) => {
                unit(self.discard_disk(&device, live, at, len))
            }

            (window::Change::VerifyDiskDax { allow_mismatch, report }, Some(live)) => {
                match self.verify_disk_dax(&device, live, allow_mismatch) {
                    Ok(Ok(verified)) => {
                        // A closed channel means the caller stopped waiting for the report.
                        let _ = report.send(Ok(verified));
                        Ok(Ok(0))
                    }
                    Ok(Err(errno)) => {
                        // A closed channel means the caller stopped waiting for the report.
                        let _ = report.send(Err(errno));
                        Ok(Err(errno))
                    }
                    Err(err) => {
                        // A closed channel means the caller stopped waiting for the report.
                        let _ = report.send(Err(Errno::EIO));
                        Err(err)
                    }
                }
            }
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
            // A closed channel means the receiver has gone.
            let _ = extra.send(answered);
        }
        ended
    }

    /// Waits for Firecracker's answer to map `id` until `deadline`. On Linux, drains the
    /// userfaultfd while waiting: an atomic `mremap` with `UFFD_FEATURE_EVENT_REMAP` blocks in
    /// Firecracker until its `UFFD_EVENT_REMAP` is read, and any concurrent page faults are queued
    /// in `pending_faults` up to `MAX_PENDING_FAULTS`.
    fn answered(&mut self, id: u64, deadline: Instant) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        const MAX_PENDING_FAULTS: usize = 4096;

        loop {
            if crate::drain::draining(self.tenant.daemon()) {
                return Err(Error::cancelled("the daemon drains"));
            }
            let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(Error::timeout(format!("no answer to map {id}")));
            };
            match self.window_dispatch.events.try_recv() {
                Ok(Event::Answer(answered, result)) if answered == id => return result,
                Ok(Event::Answer(answered, _)) => {
                    return Err(Error::protocol(format!(
                        "an answer to map {answered}, waiting for {id}'s"
                    )));
                }
                // Served once this map is done; a second concurrent persist is a protocol violation.
                Ok(Event::Persist(asked)) => {
                    if self.window_dispatch.persist_due.is_some() {
                        return Err(Error::protocol(
                            "a second persist while one is already pending",
                        ));
                    }
                    self.window_dispatch.persist_due = Some(asked);
                    continue;
                }
                Ok(Event::CommitQueue(ctrl)) => {
                    if self.commit_vq.due.is_some() {
                        return Err(Error::protocol(
                            "a second commit queue control request while one is already pending",
                        ));
                    }
                    self.commit_vq.due = Some(ctrl);
                    continue;
                }
                Err(async_mpsc::error::TryRecvError::Disconnected) => {
                    return Err(Error::peer_gone("the VM process went"));
                }
                Err(async_mpsc::error::TryRecvError::Empty) => {}
            }
            match &self.filling {
                #[cfg(target_os = "linux")]
                Filling::Faults(uffd) => {
                    let wait_ms = (left.as_millis().min(50) as i32).max(1);
                    match uffd.next(wait_ms, Some(self.window_dispatch.bell.fd())).map_err(|e| {
                        Error::io(format!("its faults while waiting for map {id}"), e)
                    })? {
                        Next::Fault(fault) => {
                            if self.window_dispatch.pending_faults.len() >= MAX_PENDING_FAULTS {
                                return Err(Error::protocol(format!(
                                    "too many pending faults ({MAX_PENDING_FAULTS}) while waiting for map {id}"
                                )));
                            }
                            self.window_dispatch.pending_faults.push_back(fault);
                        }
                        Next::Also => self.window_dispatch.bell.answer(),
                        Next::Nothing => {}
                    }
                }
                #[cfg(target_os = "linux")]
                Filling::Closed => {
                    let wait_ms = (left.as_millis().min(50) as i32).max(1);
                    self.window_dispatch
                        .bell
                        .wait(wait_ms)
                        .map_err(|err| Error::io("its bell", err))?;
                }
                Filling::Eager => {
                    let wait_ms = (left.as_millis().min(50) as i32).max(1);
                    self.window_dispatch
                        .bell
                        .wait(wait_ms)
                        .map_err(|err| Error::io("its bell", err))?;
                }
            }
        }
    }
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
            for queue in &mut self.commit_vq.queues {
                queue.signal_stop();
            }
            // Drain parked reclaim ops and unread slow VQ requests before dropping `commit_queues`,
            // releasing any parked window's `Arc<OpenCell>` asynchronously on `self.runtime` and
            // waking waiting `CommitVqWorker` threads via `reply_bell` (review 858 #5012, #5015).
            while let Some(op) = self.reclaim.deferred_ops.pop_front() {
                match op {
                    DeferredReclaimOp::VqSlow(slow) => slow.reply(Err(Errno::EIO)),
                    DeferredReclaimOp::Window(req) => {
                        drop(req.cell);
                        // A closed channel means the receiver has gone.
                        let _ = req.answer.send(Err(Errno::EIO));
                    }
                }
            }
            while let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
                slow.reply(Err(Errno::EIO));
            }
            self.abort_remaining_cold_faults();
            while self.cold.done_rx.try_recv().is_ok() {}
        }
        // Unregister windows and drain any queued window requests early, releasing every borrowed
        // `Arc<OpenCell>` asynchronously on `self.runtime` if its `GUEST_STREAM` caller already
        // closed concurrently (board 15747).
        drop(self.window_dispatch.registered.take());
        while let Some(req) = self.window_dispatch.pending_windows.pop_front() {
            drop(req.cell);
            // A closed channel means the receiver has gone.
            let _ = req.answer.send(Err(Errno::EIO));
        }
        if let Some(windows) = self.window_dispatch.windows.take() {
            while let Ok(req) = windows.try_recv() {
                drop(req.cell);
                // A closed channel means the receiver has gone.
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
                        // Retry until the kill deadline checked by the loop.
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
) -> Result<async_mpsc::Receiver<Event>, Error> {
    stream
        .set_nonblocking(true)
        .map_err(|err| Error::io("setting VM memory backend socket non-blocking", err))?;
    let _enter = runtime.enter();
    // SAFETY: `AsyncFd` owns `stream`, so the descriptor stays open until `AsyncFd` drops
    // and deregisters it from the reactor.
    let afd =
        unsafe { AsyncFd::register_with_interest(stream, Interest::READABLE) }.map_err(|err| {
            Error::io("registering VM memory backend socket with reactor", err.into())
        })?;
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
                FromVmm::MapRefused { id, error } => Event::Answer(id, Err(Error::protocol(error))),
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
) -> anyhow::Result<Vec<Entry>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let region_end = image_at + len;
    let nb = node_bytes(blocks);
    let ranges = blocks.populated_ranges(image_at, len)?;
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
pub(super) fn open_blocks(
    embedded: &Arc<EmbeddedCell>,
    memory: Arc<block_device::MemoryTracker>,
) -> Result<Arc<BlockDevice>, Error> {
    let device = embedded
        .device()
        .map_err(|err| Error::Storage(err.context("its memory cell as a device")))?;
    let blocks = BlockDevice::open(
        extent_device::DeviceHolder::new(device),
        block_device::Options::default(),
    )
    .map_err(|err| Error::Storage(err.context("its memory cell's image")))?;
    blocks.set_max_cached_nodes(MEMORY_CELL_MAX_CACHED_NODES);
    blocks.attach_memory_tracker(memory);
    Ok(blocks)
}

/// Opens a read-only [`BlockDevice`] view of `embedded`'s last committed root without running
/// orphan recovery or flushing the cell, safe alongside active `BlockDevice::stage()` batches
/// (review 300 finding 1752, board 15626 #15627).
fn open_blocks_read_only(embedded: &Arc<EmbeddedCell>) -> Result<Arc<BlockDevice>, Error> {
    let device = embedded
        .device()
        .map_err(|err| Error::Storage(err.context("its memory cell as a device")))?;
    let blocks = BlockDevice::open_read_only(
        extent_device::DeviceHolder::new(device),
        block_device::Options::default(),
    )
    .map_err(|err| Error::Storage(err.context("its memory cell's committed image")))?;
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
) -> Result<Kept, Error> {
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
    .map_err(|err| Error::io("its private pages", err))?;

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
    .map_err(|err| Error::io("its private pages", err))?;
    Ok(kept)
}

/// The bytes of guest memory listed as one node: a block device tree node, rounded up to whole
/// host pages (as on 16 KiB hosts, where `BlockDevice::node_bytes` is 170 4 KiB blocks, not a
/// multiple of the host page size; board 15017).
fn node_bytes(blocks: &BlockDevice) -> u64 {
    blocks.node_bytes().next_multiple_of(page_size())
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
) -> Result<UnixStream, Error> {
    let mut poll = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::cancelled("memory listener cancelled before VM connected"));
        }
        if crate::drain::draining(daemon) {
            return Err(Error::cancelled("the daemon drains"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::timeout(format!("no VM process connected within {within:?}")));
        }
        let wait = left.min(Duration::from_millis(50)).as_millis() as i32;
        // SAFETY: Polls the listener's descriptor, which it holds.
        if unsafe { libc::poll(&mut poll, 1, wait) } > 0 {
            let (stream, _) = listener.accept().map_err(|err| Error::io("accepting", err))?;
            return Ok(stream);
        }
    }
}

/// Checks that the daemon is not draining and `deadline` has not elapsed yet.
fn check_within(deadline: Instant, within: Duration, daemon: &crate::Daemon) -> Result<(), Error> {
    if crate::drain::draining(daemon) {
        return Err(Error::cancelled("the daemon drains"));
    }
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(Error::timeout(format!("VM handshake timed out after {within:?}")));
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
) -> Result<(), Error> {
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
                return Err(Error::io("polling VM socket", err));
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
) -> Result<(T, Vec<File>), Error> {
    protocol::recv_nonblocking::<T, Error>(stream, |need_poll| {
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
) -> Result<(), Error> {
    protocol::send_nonblocking::<T, Error>(stream, msg, fds, |need_poll| {
        if need_poll {
            poll_stream_within(stream, libc::POLLOUT, deadline, within, daemon)
        } else {
            check_within(deadline, within, daemon)
        }
    })
}

/// Removes `socket`, a VM's memory socket, connected to, or given up on.
fn remove_socket(socket: &std::path::Path) {
    // VM Unix domain sockets live on the host outside the simulation.
    if let Err(err) = std::fs::remove_file(socket) {
        log::warn!("cladefsd: removing {}, a VM's memory socket: {err}", socket.display());
    }
}

/// Writes the bytes `range` of image `blocks` again, as they are, and commits them: one run of new
/// extents' blocks, its holes' zeros too, where the runs were many (board 14703).
fn rewrite(blocks: &BlockDevice, range: Range<u64>) -> Result<(), Error> {
    let mut bytes = vec![0; (range.end - range.start) as usize];
    let read = (blocks.read(range.start, &mut bytes)).map_err(|err| {
        Error::Storage(err.context(format!("reading its image at {:#x}", range.start)))
    })?;
    if read != bytes.len() {
        return Err(Error::internal(format!(
            "{read} bytes of its image at {:#x}, of {}",
            range.start,
            bytes.len()
        )));
    }
    (blocks.write(range.start, &bytes)).and_then(|()| blocks.flush()).map_err(|err| {
        Error::Storage(err.context(format!("writing its image at {:#x} again", range.start)))
    })
}

#[cfg(test)]
#[path = "handler_tests.rs"]
mod tests;

/// `VqDiskFastPath`'s races with the VM's pause, reclaim and revoke: Linux's alone, as the fast path
/// is (`RevocationFence` itself is `cladefs_core::dax::tracker`'s, its Shuttle tests there).
#[cfg(all(test, feature = "shuttle", target_os = "linux"))]
#[path = "shuttle_tests.rs"]
mod shuttle_tests;
