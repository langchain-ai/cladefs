// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A block device's contents: its bytes, in chunks of a block each, kept in write-once extents.
//!
//! **The tree.** Chunk `k` is a block of some extent, or a hole, which reads as zeros. The device
//! keeps where each chunk is in a radix tree of nodes (`format`): node `j` of level 1 names chunks
//! `j * fanout..`, node `j` of level `l` names nodes `j * fanout..` of level `l - 1`, and the top
//! node, the one node of the highest level, is what the root names. A node whose children are all
//! holes is a hole too.
//!
//! **Reading it lazily** (TASK-440). Opening the device reads nothing: it knows its root alone. A
//! node is read as a lookup first passes through it, from the top down, and kept: so what the
//! device holds in memory grows with what was read and written of it, not with its size. A commit
//! writes the nodes it changes from what it read of them.
//!
//! **Changes.** Writes go to chunks in memory, read in first unless written whole, until a commit
//! ([`Pages::plan`], [`Plan::write`], [`Pages::apply`]) writes them to new extents, with the nodes
//! above them, which name them, and the nodes above those, to the top: copy on write. A resize to
//! fewer bytes cuts the chunks past it, which read as holes from then on. A discard makes whole
//! chunks holes, which a commit stores as nothing: a VM's memory keeps its zero pages so
//! (TASK-456.2).
//!
//! **Space.** Each extent ends with its blocks' owners (`format`): which chunk or node each holds.
//! A block a commit replaces is dead. The commit reads the owners of the extents it leaves blocks
//! of, and looks each up in the tree: an extent none of whose blocks the tree names any more is
//! freed; one less than half live is named in the root, and the next commit writes its live blocks
//! again, with its own changes, so that it dies.

use crate::format::{
    self, JournalEntry, JournalRun, MAX_JOURNAL_BLOCKS_PER_ENTRY, MAX_JOURNAL_BYTES,
    MAX_JOURNAL_ENTRIES, MAX_JOURNAL_RUNS_PER_ENTRY, MAX_JOURNAL_TOTAL_BLOCKS, Owner, Ref,
    SPARSE_KEPT, TreeRoot,
};
use crate::memory::{DEFAULT_RETAIN_CAP, MemoryTracker, TrackedBuf};
use crate::window::{Contents, Extents};
use anyhow::{Context as _, Error, ensure};
use extent_device::{Device, ExtentId, WriteFlags, WriteOptions};
use futures::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

mod journal;
mod owners;
mod plan;
mod tree;

use journal::*;
use owners::*;
use plan::*;
use tree::*;

pub(crate) use journal::JournalPlan;
pub(crate) use plan::{Failure, Plan};
pub(crate) use tree::{
    ExtentPiece, LoadedNodes, MAX_CACHED_NODES, TreeSnapshot, UnlockedReadPlan, UnresolvedChunk,
    build_extent_pieces_from_runs, read_extent_pieces,
};

/// Checks a cooperative cancellation flag before expensive cold storage work (board 18707).
fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), Error> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(crate::Cancelled.into());
    }
    Ok(())
}

/// The reads a lookup of many nodes keeps in flight.
const READS_IN_FLIGHT: usize = 32;

/// The most bytes one data transfer to the device carries.
const TRANSFER_PIECE: usize = 1 << 20;

/// How many chunks commits change before the window maps them again, one request for them all
/// rather than one a commit, each chunk once however often changed; and the most of what they
/// wrote the device keeps meanwhile, to read from memory: 4 MiB at most (TASK-552).
pub(crate) const REMAP_BATCH: u64 = 1024;

/// Reads `len` bytes of `extent` at `offset`.
async fn read_bytes(
    device: &dyn Device,
    extent: ExtentId,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, Error> {
    let mut buffer = device.allocate_buffer(len).await;
    device
        .read(extent, offset, buffer.as_mut())
        .await
        .with_context(|| format!("reading {len} bytes of {extent:?} at {offset}"))?;
    Ok(buffer.as_ref().to_vec())
}

/// Reads block `block` of `extent` into `out`, a block long.
async fn read_block(
    device: &dyn Device,
    extent: ExtentId,
    block: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    let read = read_bytes(device, extent, block as u64 * out.len() as u64, out.len()).await?;
    out.copy_from_slice(&read);
    Ok(())
}

/// Like [`read_block`], calling [`Device::read_no_fill`] so verification reads do not populate
/// the extent cache on a miss (board 15816).
async fn read_block_no_fill(
    device: &dyn Device,
    extent: ExtentId,
    block: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    let len = out.len();
    let offset = block as u64 * len as u64;
    let mut buffer = device.allocate_buffer(len).await;
    device
        .read_no_fill(extent, offset, buffer.as_mut())
        .await
        .with_context(|| format!("reading {len} bytes of {extent:?} at {offset}"))?;
    out.copy_from_slice(buffer.as_slice());
    Ok(())
}

/// A block device's contents. See the module docs.
pub(crate) struct Pages {
    /// The contents as of the last commit, but the tree.
    committed: TreeRoot,
    tree: Tree,
    /// The size as written since.
    size: u64,
    /// The chunks from which those of the last commit read as holes: cut since.
    cut: u64,
    /// The chunks written since, whole: each maps a chunk index to its byte offset inside
    /// `dirty_buf` (avoiding per-page heap allocations across commits).
    dirty: BTreeMap<u64, usize>,
    /// Contiguous backing storage for `dirty` chunks, reused across commits and tracked by
    /// `memory` when attached.
    dirty_buf: TrackedBuf<u8>,
    /// Recycled `block_size`-byte offsets inside `dirty_buf` freed by `discard`/`resize`.
    dirty_free: Vec<usize>,
    /// The chunks discarded since that the last commit holds data in, none of them in `dirty`:
    /// ranges, sorted, apart, as a VM's memory discards its zero pages by the million
    /// (TASK-584). What the last commit holds as holes already is left out: discarded, it changes
    /// nothing.
    holes: Vec<Range<u64>>,
    /// The window's region, if the device has one (`window`): its first byte's address, its length,
    /// and which of its chunks it maps, as the last commit has them or as before commits since
    /// ([`Pages::mark_stale`]).
    region: Option<Region>,
    /// The ranges of chunks commits changed since the region mapped them, which it maps as
    /// before them, and how many chunks they hold.
    stale: Vec<Range<u64>>,
    stale_chunks: u64,
    /// What those commits wrote of the chunks the region maps as before them, read from here
    /// until it maps them again: as a transaction reads again what the one before wrote, the
    /// header of the database's first page among them. [`REMAP_BATCH`] of them at most: past
    /// that, reads of the rest go to the device (TASK-552).
    recent: BTreeMap<u64, Box<[u8]>>,
    /// Immutable owner trailers of live committed extents, bounded by [`MAX_CACHED_OWNERS`] via
    /// LRU tick, so commits touching recent extents avoid reading their owners back from `device`.
    owners: OwnerCache,
    /// Exact count of live blocks currently referenced by `self.tree` for committed extents seen
    /// in this session. Avoids scanning all owners of a large extent on every single-block update.
    live_counts: HashMap<ExtentId, u32>,
    /// An extent with `live * sparse_denom < blocks` is scheduled for compaction on the next
    /// commit (default 2 = < 50% live; F_DISK raises this to 8 = < 12.5% live to cut write amp,
    /// board 15418).
    sparse_denom: u64,
    /// Sparse extents that exceeded the persisted root's `SPARSE_KEPT` (16) cap on the last
    /// commit: kept in memory so the next commit compacts every sparse extent instead of dropping
    /// overflow candidates permanently (board 15833, review 477 #3013).
    pending_sparse: Vec<(ExtentId, u32)>,
    /// Reusable backing storage for `Plan::data`, recycled in `Pages::apply` (capped by
    /// `memory.retain_cap()`, default 16 MiB).
    plan_data: TrackedBuf<u8>,
    /// Reusable backing storage for `Plan::owners`, recycled in `Pages::apply` (capped by
    /// `memory.retain_cap()`, default 16 MiB).
    plan_owners: TrackedBuf<Owner>,
    /// Optional daemon-scoped memory tracker governing `dirty_buf`, `plan_data`, and
    /// `plan_owners`.
    memory: Option<Arc<MemoryTracker>>,
    /// Reusable planning scratch containers (board 15419).
    scratch: PlanScratch,
    journal: JournalIndex,
    /// Cached raw chunk bytes for live journaled chunks (bounded by `MAX_JOURNAL_TOTAL_BLOCKS`)
    /// so partially shadowed journal extents fold into the radix tree with zero device reads.
    journal_cache: HashMap<u64, Box<[u8]>>,
    /// Delta-journal extents minted by this writer with a trailing `format::encode_owners`
    /// owners block appended after their data blocks, eligible for zero-copy promotion directly
    /// into the radix tree at checkpoint without rewriting their data blocks.
    journal_owned: std::collections::HashSet<ExtentId>,
    /// Extents decoded from an untrusted on-disk `Root::journal` when `tree.top.is_some()`, not
    /// minted by this writer: never cancelled-and-freed blindly without disjointness verification
    /// against the radix tree and trailing EOF probe in [`Pages::plan`] (review 453 #2897).
    unverified_journal: BTreeSet<ExtentId>,
}

/// The region of the window the contents are mapped into.
struct Region {
    base: usize,
    len: u64,
    /// One bit for each of its chunks: whether it maps it.
    mapped: Vec<u64>,
}

impl Region {
    fn chunks(&self, block_size: usize) -> u64 {
        self.len / block_size as u64
    }

    fn is_mapped(&self, index: u64) -> bool {
        (self.mapped.get((index / 64) as usize)).is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    fn set_mapped(&mut self, index: u64, mapped: bool) {
        let (word, bit) = ((index / 64) as usize, 1 << (index % 64));
        match mapped {
            true => self.mapped[word] |= bit,
            false => self.mapped[word] &= !bit,
        }
    }
}

/// Whether `index` lies inside a sorted, disjoint list of chunk ranges.
fn holes_contain(holes: &[Range<u64>], index: u64) -> bool {
    let at = holes.partition_point(|range| range.end <= index);
    holes.get(at).is_some_and(|range| range.start <= index)
}

/// `ranges`, sorted and merged where they meet.
fn merged(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.retain(|range| !range.is_empty());
    ranges.sort_by_key(|range| range.start);
    let mut out: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match out.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => out.push(range),
        }
    }
    out
}

impl Pages {
    /// Contents of no bytes, never committed.
    pub fn new(block_size: usize) -> Self {
        Self::open(block_size, &TreeRoot::default(), &[]).expect("an empty tree's root")
    }

    /// The contents `root` and `journal` name, on a device of blocks of `block_size`: nothing read
    /// yet.
    pub fn open(
        block_size: usize,
        root: &TreeRoot,
        journal: &[JournalEntry],
    ) -> Result<Self, Error> {
        for &(extent, blocks) in &root.sparse {
            ensure!(
                format::owner_bytes(blocks, block_size).is_some(),
                "sparse {extent:?} claims invalid {blocks} blocks for block size {block_size}"
            );
        }
        if let Some(top) = root.top {
            ensure!(
                format::owner_bytes(top.blocks, block_size).is_some(),
                "top {:?} claims invalid {} blocks for block size {block_size}",
                top.extent,
                top.blocks
            );
        }
        let fanout = format::fanout(block_size) as u64;
        let counts = level_counts(chunks(root.size, block_size), fanout);
        let height = counts.len() as u32 - 1;
        ensure!(
            root.height == height,
            "contents of {} bytes, of height {}",
            root.size,
            root.height
        );
        ensure!(root.top.is_none() || height > 0, "contents of no chunks with a top node");
        let committed_chunks = counts[0];
        for entry in journal {
            for run in &entry.runs {
                let end = run
                    .chunk_start
                    .checked_add(u64::from(run.blocks))
                    .context("journal run end overflow")?;
                ensure!(
                    end <= committed_chunks,
                    "journal entry {:?} run {}..{} past committed {} chunks",
                    entry.extent,
                    run.chunk_start,
                    end,
                    committed_chunks
                );
            }
        }
        let journal_index = JournalIndex::new(journal);
        let cut = counts[0];
        let tree = Tree {
            block_size,
            fanout,
            top: root.top,
            counts,
            nodes: HashMap::new(),
            node_pool: Vec::new(),
            tick: 0,
            max_nodes: MAX_CACHED_NODES,
        };
        Ok(Self {
            committed: root.clone(),
            tree,
            size: root.size,
            cut,
            dirty: BTreeMap::new(),
            dirty_buf: TrackedBuf::new(None),
            dirty_free: Vec::new(),
            holes: Vec::new(),
            region: None,
            stale: Vec::new(),
            stale_chunks: 0,
            recent: BTreeMap::new(),
            owners: OwnerCache::default(),
            live_counts: HashMap::new(),
            sparse_denom: 2,
            pending_sparse: Vec::new(),
            plan_data: TrackedBuf::new(None),
            plan_owners: TrackedBuf::new(None),
            memory: None,
            scratch: PlanScratch::default(),
            journal: journal_index,
            journal_cache: HashMap::new(),
            journal_owned: std::collections::HashSet::new(),
            unverified_journal: if root.top.is_some() {
                journal.iter().map(|entry| entry.extent).collect()
            } else {
                BTreeSet::new()
            },
        })
    }

    pub fn set_sparse_denom(&mut self, denom: u64) {
        self.sparse_denom = denom.max(2);
    }

    /// Attaches a daemon-scoped [`MemoryTracker`] to `dirty_buf`, `plan_data`, and `plan_owners`.
    pub(crate) fn set_memory_tracker(&mut self, tracker: Option<Arc<MemoryTracker>>) {
        self.dirty_buf.attach(tracker.clone());
        self.plan_data.attach(tracker.clone());
        self.plan_owners.attach(tracker.clone());
        self.memory = tracker;
    }

    pub(super) fn retain_cap(&self) -> usize {
        self.memory.as_ref().map_or(DEFAULT_RETAIN_CAP, |m| m.retain_cap())
    }

    /// Releases idle reusable heap buffers (`plan_data`, `plan_owners`, and when clean `dirty_buf`
    /// and `dirty_free`) back to the allocator.
    pub(crate) fn shrink_idle_buffers(&mut self) {
        self.plan_data.clear_and_trim_bytes(0);
        self.plan_owners.clear_and_trim_bytes(0);
        if self.dirty.is_empty() {
            self.dirty_buf.clear_and_trim_bytes(0);
            self.dirty_free.clear();
            self.dirty_free.shrink_to_fit();
        }
    }

    fn block_size(&self) -> usize {
        self.tree.block_size
    }

    /// The size, as written.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Whether `self`'s committed image is a pure size growth of `source`'s committed image:
    /// `self.size > source.size > 0`, every byte in `0..source.size` matches `source`, and every
    /// byte in `source.size..self.size` is zero (board 14805, review 421 #2619).
    ///
    /// When `prune_equal_refs` is true (caller already verified `dst` still holds every extent in
    /// `source` at the same length, review 423 #2629), identical `Ref` subtrees wholly inside
    /// `0..source.size` match in O(1) without reading data blocks. When false, every referenced
    /// node and leaf block in `dst` is read and verified, mapping a missing/freed `dst` extent
    /// (`NoExtent`) to `Ok(false)`.
    pub async fn is_grown_from(
        &self,
        dst_device: &dyn Device,
        source: &Pages,
        src_device: &dyn Device,
        prune_equal_refs: bool,
    ) -> Result<bool, Error> {
        let bs = self.block_size();
        if bs != source.block_size() || source.size == 0 || self.size <= source.size {
            return Ok(false);
        }
        let fanout = self.tree.fanout;
        let full_src_chunks = source.size / bs as u64;
        let src_tail = (source.size % bs as u64) as usize;
        let src_height = source.tree.height();
        let dst_height = self.tree.height();
        if dst_height < src_height {
            return Ok(false);
        }

        let is_no_extent = |err: &Error| {
            err.chain().any(|cause| cause.downcast_ref::<extent_device::NoExtent>().is_some())
        };

        async fn read_children(
            device: &dyn Device,
            at: Ref,
            level: u32,
            index: u64,
            count: usize,
            bs: usize,
        ) -> Result<Vec<Option<Ref>>, Error> {
            let mut block = vec![0u8; bs];
            read_block(device, at.extent, at.block, &mut block).await?;
            let node = Tree::decode(block.into_boxed_slice(), (level, index), count)?;
            Ok((0..count).map(|slot| node.get(slot)).collect())
        }

        let child_count = |counts: &[u64], level: u32, index: u64| -> usize {
            let below = counts[level as usize - 1];
            let start = index.saturating_mul(fanout);
            below.saturating_sub(start).min(fanout) as usize
        };

        let has_journal = |overlay: &BTreeMap<u64, Ref>, start: u64, end: u64| -> bool {
            !overlay.is_empty() && overlay.range(start..end).next().is_some()
        };
        let subtree_has_journal = |level: u32, index: u64| -> bool {
            if source.journal.overlay.is_empty() && self.journal.overlay.is_empty() {
                return false;
            }
            let Some(span) = fanout.checked_pow(level) else {
                return true;
            };
            let Some(start) = index.checked_mul(span) else {
                return true;
            };
            let end = start.saturating_add(span);
            has_journal(&source.journal.overlay, start, end)
                || has_journal(&self.journal.overlay, start, end)
        };

        let mut stack: Vec<(u32, u64, Option<Ref>, Option<Ref>)> = Vec::new();
        let mut cur_dst = self.tree.top;
        for level in (src_height + 1..=dst_height).rev() {
            let Some(r) = cur_dst else {
                break;
            };
            let count = child_count(&self.tree.counts, level, 0);
            let children = match read_children(dst_device, r, level, 0, count, bs).await {
                Ok(children) => children,
                Err(err) if is_no_extent(&err) => return Ok(false),
                Err(err) => return Err(err),
            };
            cur_dst = children.first().copied().flatten();
            for (slot, &child) in children.iter().enumerate().skip(1) {
                if child.is_some() {
                    stack.push((level - 1, slot as u64, None, child));
                }
            }
        }
        // Any delta-journal entry in `self` past `source`'s tree span must also be verified all-zero
        // (an untouched pure grow clears the journal; a subsequent guest write may populate it).
        if !self.journal.overlay.is_empty() {
            let src_span = fanout.checked_pow(src_height).unwrap_or(u64::MAX);
            for (&chunk, &r) in self.journal.overlay.range(src_span..) {
                stack.push((0, chunk, None, Some(r)));
            }
        }
        stack.push((src_height, 0, source.tree.top, cur_dst));

        let mut src_buf = vec![0u8; bs];
        let mut dst_buf = vec![0u8; bs];
        while let Some((level, index, mut src_ref, mut dst_ref)) = stack.pop() {
            if level == 0 {
                if let Some(&j) = source.journal.overlay.get(&index) {
                    src_ref = Some(j);
                }
                if let Some(&j) = self.journal.overlay.get(&index) {
                    dst_ref = Some(j);
                }
                if src_ref.is_none() && dst_ref.is_none() {
                    continue;
                }
                if prune_equal_refs && src_ref == dst_ref && index < full_src_chunks {
                    continue;
                }
                if let Some(r) = src_ref {
                    read_block(src_device, r.extent, r.block, &mut src_buf).await?;
                } else {
                    src_buf.fill(0);
                }
                if let Some(r) = dst_ref {
                    match read_block(dst_device, r.extent, r.block, &mut dst_buf).await {
                        Ok(()) => {}
                        Err(err) if is_no_extent(&err) => return Ok(false),
                        Err(err) => return Err(err),
                    }
                } else {
                    dst_buf.fill(0);
                }
                if index < full_src_chunks {
                    if src_buf != dst_buf {
                        return Ok(false);
                    }
                } else if index == full_src_chunks && src_tail > 0 {
                    if src_buf[..src_tail] != dst_buf[..src_tail]
                        || dst_buf[src_tail..].iter().any(|&b| b != 0)
                    {
                        return Ok(false);
                    }
                } else if dst_buf.iter().any(|&b| b != 0) {
                    return Ok(false);
                }
                continue;
            }
            if src_ref.is_none() && dst_ref.is_none() && !subtree_has_journal(level, index) {
                continue;
            }
            if prune_equal_refs
                && src_ref == dst_ref
                && !subtree_has_journal(level, index)
                && let Some(span) = fanout.checked_pow(level)
                && let Some(start_chunk) = index.checked_mul(span)
                && let Some(end_chunk) = start_chunk.checked_add(span)
                && end_chunk <= full_src_chunks
            {
                continue;
            }

            let src_count = if src_ref.is_some() && source.tree.has((level, index)) {
                child_count(&source.tree.counts, level, index)
            } else {
                0
            };
            let dst_count = if dst_ref.is_some() && self.tree.has((level, index)) {
                child_count(&self.tree.counts, level, index)
            } else {
                0
            };
            let src_children = match src_ref {
                Some(r) if src_count > 0 => {
                    read_children(src_device, r, level, index, src_count, bs).await?
                }
                _ => Vec::new(),
            };
            let dst_children = match dst_ref {
                Some(r) if dst_count > 0 => {
                    match read_children(dst_device, r, level, index, dst_count, bs).await {
                        Ok(children) => children,
                        Err(err) if is_no_extent(&err) => return Ok(false),
                        Err(err) => return Err(err),
                    }
                }
                _ => Vec::new(),
            };
            let max_slots = if subtree_has_journal(level, index) {
                fanout as usize
            } else {
                src_children.len().max(dst_children.len())
            };
            let base = index.saturating_mul(fanout);
            for slot in 0..max_slots {
                let s = src_children.get(slot).copied().flatten();
                let d = dst_children.get(slot).copied().flatten();
                let child_idx = base + slot as u64;
                if s.is_some() || d.is_some() || subtree_has_journal(level - 1, child_idx) {
                    stack.push((level - 1, child_idx, s, d));
                }
            }
        }
        Ok(true)
    }

    /// Whether anything changed since the last commit.
    pub fn changed(&self) -> bool {
        !self.dirty.is_empty()
            || !self.holes.is_empty()
            || self.size != self.committed.size
            || self.cut < self.tree.counts[0]
    }

    /// Whether chunk `index` was discarded since the last commit, which held data there.
    fn discarded(&self, index: u64) -> bool {
        holes_contain(&self.holes, index)
    }

    /// Takes chunk `index` out of what was discarded since, to be written.
    fn undiscard(&mut self, index: u64) {
        let at = self.holes.partition_point(|range| range.end <= index);
        let Some(range) = self.holes.get(at).cloned() else { return };
        if range.start > index {
            return;
        }
        let parts = [range.start..index, index + 1..range.end];
        self.holes.splice(at..at + 1, parts.into_iter().filter(|part| !part.is_empty()));
    }

    /// Whether the region maps chunk `index` as before commits that changed it.
    fn is_stale(&self, index: u64) -> bool {
        let at = self.stale.partition_point(|range| range.end <= index);
        self.stale.get(at).is_some_and(|range| range.start <= index)
    }

    /// The contents as the last commit left them.
    pub fn root(&self) -> TreeRoot {
        self.committed.clone()
    }

    /// The committed delta-journal entries as the last commit left them.
    pub fn journal(&self) -> Vec<JournalEntry> {
        self.journal.entries.clone()
    }

    pub(crate) fn journal_entries(&self) -> &[JournalEntry] {
        &self.journal.entries
    }

    pub(crate) fn committed_root(&self) -> &TreeRoot {
        &self.committed
    }

    pub(crate) fn dirty_buf(&self) -> &[u8] {
        &self.dirty_buf
    }

    /// Sets the cached radix-tree node cap and immediately evicts excess nodes and pooled buffers
    /// (board 11677).
    pub fn set_max_nodes(&mut self, max_nodes: usize) {
        self.tree.max_nodes = max_nodes;
        let pool_cap = max_nodes.min(MAX_NODE_POOL);
        self.tree.node_pool.truncate(pool_cap);
        self.tree.node_pool.shrink_to(pool_cap);
        self.tree.trim();
        self.tree.nodes.shrink_to(max_nodes);
    }

    /// Where chunk `index` is as of the last commit, as the contents read now, its node read: a
    /// hole once cut. Checks the delta-journal overlay before the committed radix tree.
    fn committed_chunk(&self, index: u64) -> Option<Ref> {
        if index >= self.cut {
            return None;
        }
        if let Some(&at) = self.journal.overlay.get(&index) {
            return Some(at);
        }
        self.tree.at((0, index))
    }

    /// Reads the nodes naming `chunks`, those of the last commit's the contents still have.
    async fn load_chunks(&mut self, device: &dyn Device, chunks: Range<u64>) -> Result<(), Error> {
        self.load_chunks_with(device, chunks, false, None).await
    }

    async fn load_chunks_cancellable(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        self.load_chunks_with(device, chunks, false, cancel).await
    }

    async fn load_chunks_with(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        no_fill: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        let chunks = chunks.start..chunks.end.min(self.cut);
        if chunks.is_empty() || journal_covers(&self.journal.overlay, &chunks) {
            return Ok(());
        }
        let nodes = self.tree.leaves(&chunks);
        if no_fill {
            self.tree.load_no_fill(device, nodes.map(|index| (1, index))).await
        } else {
            self.tree.load_cancellable(device, nodes.map(|index| (1, index)), cancel).await
        }
    }

    /// Reads chunk `index` as of the last commit, as the contents read now, its node read, into
    /// `out`: from the window's memory if it maps it.
    async fn read_committed(
        &self,
        device: &dyn Device,
        index: u64,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.read_committed_with(device, index, out, false).await
    }

    async fn read_committed_with(
        &self,
        device: &dyn Device,
        index: u64,
        out: &mut [u8],
        no_fill: bool,
    ) -> Result<(), Error> {
        if let (Some(chunk), true) = (self.recent.get(&index), index < self.cut) {
            out.copy_from_slice(chunk);
            return Ok(());
        }
        if let (Some(chunk), true) = (self.journal_cache.get(&index), index < self.cut) {
            out.copy_from_slice(chunk);
            return Ok(());
        }
        match self.committed_chunk(index) {
            None => out.fill(0),
            Some(at) => match self.mapped(index * self.block_size() as u64, out.len() as u64) {
                Some(at) => {
                    // SAFETY: the window maps the chunk, read-only, until the next commit
                    // marks it stale, which takes `&mut self` (mark_stale), not while this read
                    // borrows it.
                    out.copy_from_slice(unsafe { std::slice::from_raw_parts(at, out.len()) })
                }
                None if no_fill => read_block_no_fill(device, at.extent, at.block, out).await?,
                None => read_block(device, at.extent, at.block, out).await?,
            },
        }
        Ok(())
    }

    /// Gives the contents the window's region `region`, its memory's first byte and length, mapping
    /// nothing yet; or none, its region taken away.
    pub fn set_region(&mut self, region: Option<(std::ptr::NonNull<u8>, u64)>) {
        let block_size = self.block_size() as u64;
        self.region = region.map(|(base, len)| Region {
            base: base.as_ptr() as usize,
            len,
            mapped: vec![0; (len / block_size).div_ceil(64) as usize],
        });
        self.stale.clear();
        self.stale_chunks = 0;
        self.recent.clear();
    }

    /// Notes what the region maps of `chunks` now, as the last commit has them: the runs of it
    /// mapped, `true`, or unmapped, past the end.
    pub fn mark_mapped(&mut self, runs: impl IntoIterator<Item = (Range<u64>, bool)>) {
        let Some(region) = &mut self.region else { return };
        for (chunks, mapped) in runs {
            for index in chunks {
                region.set_mapped(index, mapped);
            }
        }
    }

    /// The ranges of `chunks` within the region that it doesn't map: to map before a read, unless
    /// past the end as of its last commit.
    pub fn unmapped(&self, chunks: Range<u64>) -> Vec<Range<u64>> {
        let Some(region) = &self.region else { return Vec::new() };
        let end = chunks.end.min(region.chunks(self.block_size())).min(self.tree.counts[0]);
        let mut out: Vec<Range<u64>> = Vec::new();
        for index in chunks.start..end.max(chunks.start) {
            if region.is_mapped(index) {
                continue;
            }
            match out.last_mut() {
                Some(range) if range.end == index => range.end += 1,
                _ => out.push(index..index + 1),
            }
        }
        out
    }

    /// Where the `len` bytes at `offset` are in the window's memory, if it maps them as the last
    /// commit has them.
    fn mapped(&self, offset: u64, len: u64) -> Option<*const u8> {
        let region = self.region.as_ref()?;
        let block_size = self.block_size() as u64;
        let chunks = offset / block_size..(offset + len).div_ceil(block_size);
        let stale =
            self.stale.iter().any(|range| range.start < chunks.end && chunks.start < range.end);
        let whole =
            offset + len <= region.len && chunks.clone().all(|index| region.is_mapped(index));
        (whole && !stale).then(|| (region.base + offset as usize) as *const u8)
    }

    /// The region maps those of `ranges` of chunks it mapped as before the last commit, which
    /// changed them, until mapped again ([`Pages::take_stale`]): reads of them read what the
    /// commits wrote, or go to the device, meanwhile. Each chunk is counted once, however many
    /// commits changed it, as a database's first pages are changed by each.
    fn mark_stale(&mut self, ranges: impl IntoIterator<Item = Range<u64>>) {
        let Some(region) = &self.region else { return };
        let mut stale = std::mem::take(&mut self.stale);
        for range in ranges {
            let end = range.end.min(region.chunks(self.tree.block_size));
            for index in range.start..end.max(range.start) {
                if !region.is_mapped(index) {
                    continue;
                }
                match stale.last_mut() {
                    Some(last) if last.end == index => last.end += 1,
                    _ => stale.push(index..index + 1),
                }
            }
        }
        self.stale = merged(stale);
        self.stale_chunks = self.stale.iter().map(|range| range.end - range.start).sum();
    }

    /// How many chunks the window's region maps as before commits that changed them.
    pub fn stale_chunks(&self) -> u64 {
        self.stale_chunks
    }

    /// The ranges of chunks to map again, which the caller maps as the last commit has them.
    pub fn take_stale(&mut self) -> Vec<Range<u64>> {
        self.stale_chunks = 0;
        self.recent.clear();
        std::mem::take(&mut self.stale)
    }

    /// Where the `len` bytes at `offset` are in the window's memory, if it maps them and they
    /// read as the last commit left them: unchanged since, and no hole.
    pub async fn fetch(
        &mut self,
        device: &dyn Device,
        offset: u64,
        len: u64,
    ) -> Result<Option<*const u8>, Error> {
        let block_size = self.block_size() as u64;
        if len == 0 || offset + len > self.committed.size.min(self.size) {
            return Ok(None);
        }
        let chunks = offset / block_size..(offset + len).div_ceil(block_size);
        self.load_chunks(device, chunks.clone()).await?;
        let clean = |index: u64| {
            !self.dirty.contains_key(&index)
                && !self.discarded(index)
                && self.committed_chunk(index).is_some()
        };
        let all_clean = chunks.into_iter().all(clean);
        self.tree.trim();
        if !all_clean {
            return Ok(None);
        }
        Ok(self.mapped(offset, len))
    }

    /// What the window is to map of `chunks` as of the last commit, in runs of chunks alike: a run
    /// of blocks of one extent, holes (zeros), or nothing, past the end.
    pub async fn runs(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
    ) -> Result<Extents, Error> {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        if !known.is_empty() && !journal_covers(&self.journal.overlay, &known) {
            let nodes = self.tree.leaves(&known);
            self.tree.load(device, nodes.map(|index| (1, index))).await?;
        }
        let runs = runs_from_tree(&self.tree, &self.journal.overlay, chunks);
        self.tree.trim();
        Ok(runs)
    }

    /// Fast non-blocking variant of [`Pages::runs`]: returns `Some(runs)` if every radix-tree node
    /// needed to resolve `chunks` is already cached in memory (updating LRU recency), or `None` if
    /// any node would require device I/O (board 15558, review 380).
    pub(crate) fn try_runs_cached(&mut self, chunks: Range<u64>) -> Option<Extents> {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        if !known.is_empty() && !journal_covers(&self.journal.overlay, &known) {
            let nodes = self.tree.leaves(&known);
            let now = self.tree.next_tick();
            for index in nodes {
                let mut place = (1, index);
                while place.0 >= 1 && self.tree.has(place) {
                    let (used, _) = self.tree.nodes.get_mut(&place)?;
                    if *used == now {
                        break;
                    }
                    *used = now;
                    place = self.tree.parent(place);
                }
            }
        }
        Some(runs_from_tree(&self.tree, &self.journal.overlay, chunks))
    }

    /// Snapshots the committed tree root plus any already-cached nodes along the paths to `chunks`
    /// so [`TreeSnapshot::runs_checked`] can load missing tree nodes without holding
    /// `BlockDevice`'s mutex across device I/O (board 15559, review 380 finding 2300).
    pub(crate) fn snapshot_tree_for(&self, chunks: Range<u64>, epoch: u64) -> TreeSnapshot {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        let mut nodes = HashMap::new();
        let mut preloaded = BTreeSet::new();
        let mut pool = Vec::new();
        if !known.is_empty() {
            let leaves = self.tree.leaves(&known);
            for index in leaves {
                let mut place = (1, index);
                while place.0 >= 1 && self.tree.has(place) {
                    if !preloaded.contains(&place)
                        && let Some((_, node)) = self.tree.nodes.get(&place)
                    {
                        nodes.insert(place, (0, node.clone_pooled(&mut pool)));
                        preloaded.insert(place);
                    }
                    place = self.tree.parent(place);
                }
            }
        }
        TreeSnapshot {
            tree: self.tree.detached(nodes, usize::MAX),
            journal: Arc::clone(&self.journal.overlay),
            preloaded,
            epoch,
        }
    }

    /// Snapshots the committed tree root plus any already-cached upper/small-tree nodes for
    /// non-blocking metadata pre-warming ([`TreeSnapshot::warm_with`], board 15654).
    pub(crate) fn snapshot_tree_root(&self, epoch: u64) -> TreeSnapshot {
        let mut nodes = HashMap::new();
        let mut preloaded = BTreeSet::new();
        let mut pool = Vec::new();
        let copy_all = self.tree.nodes.len() <= 64;
        for (&place, (_, node)) in &self.tree.nodes {
            if copy_all || place.0 >= 2 {
                nodes.insert(place, (0, node.clone_pooled(&mut pool)));
                preloaded.insert(place);
            }
        }
        TreeSnapshot {
            tree: self.tree.detached(nodes, usize::MAX),
            journal: Arc::clone(&self.journal.overlay),
            preloaded,
            epoch,
        }
    }

    /// Merges tree nodes loaded by an unlocked [`TreeSnapshot`] back into `self.tree` (caller
    /// must verify `Inner::tree_epoch == loaded.epoch` under `BlockDevice::inner`; review 387
    /// finding 2327).
    pub(crate) fn merge_loaded_nodes(&mut self, loaded: LoadedNodes) {
        if loaded.nodes.is_empty() {
            return;
        }
        let now = self.tree.next_tick();
        for (place, node) in loaded.nodes {
            if self.tree.has(place) {
                self.tree.nodes.entry(place).or_insert((now, node));
            }
        }
        self.tree.trim();
    }

    /// Coarse populated/hole summary of `chunks`, inspecting at most the tree's single top node
    /// (zero reads for an empty tree; at most one node read for a non-empty tree).
    ///
    /// Every `(range, false)` entry is guaranteed to contain only holes in committed state (and
    /// nothing uncommitted). Adjacent entries with the same flag are coalesced. When uncommitted
    /// mutations are staged (`self.changed()`), conservatively reports the whole range as
    /// populated so callers never treat staged writes as holes (board 15224).
    pub async fn populated_ranges(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
    ) -> Result<Vec<(Range<u64>, bool)>, Error> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        if self.changed() {
            return Ok(vec![(chunks, true)]);
        }
        let committed = self.tree.counts[0];
        let journal_ranges: Vec<Range<u64>> = if self.journal.overlay.is_empty() {
            Vec::new()
        } else {
            let mut jr: Vec<Range<u64>> = Vec::new();
            let bound = chunks.start.min(committed)..chunks.end.min(committed);
            for (&idx, _) in self.journal.overlay.range(bound) {
                match jr.last_mut() {
                    Some(last) if last.end == idx => last.end += 1,
                    _ => jr.push(idx..idx + 1),
                }
            }
            jr
        };
        if self.tree.top.is_none() || committed == 0 {
            return Ok(overlay_populated(vec![(chunks, false)], &journal_ranges));
        }
        let height = self.tree.height();
        let child_level = height - 1;
        let Some(stride) = self.tree.fanout.checked_pow(child_level) else {
            return Ok(vec![(chunks, true)]);
        };
        self.tree.load(device, [(height, 0)]).await?;
        let mut ranges: Vec<(Range<u64>, bool)> = Vec::new();
        let mut push = |range: Range<u64>, has_data: bool| {
            if range.is_empty() {
                return;
            }
            if let Some((last, last_has)) = ranges.last_mut()
                && *last_has == has_data
                && last.end == range.start
            {
                last.end = range.end;
                return;
            }
            ranges.push((range, has_data));
        };
        let known_end = chunks.end.min(committed);
        if chunks.start < known_end {
            let first_slot = chunks.start / stride;
            let last_slot = (known_end - 1) / stride;
            let child_count = self.tree.counts[child_level as usize];
            for slot in first_slot..=last_slot {
                let start = slot.saturating_mul(stride).max(chunks.start);
                let end = slot.saturating_add(1).saturating_mul(stride).min(known_end);
                let has_data = slot < child_count && self.tree.at((child_level, slot)).is_some();
                push(start..end, has_data);
            }
        }
        if known_end < chunks.end {
            push(known_end.max(chunks.start)..chunks.end, false);
        }
        self.tree.trim();
        Ok(overlay_populated(ranges, &journal_ranges))
    }

    /// Reads into `buf` from `offset`, as far as the contents go: how many bytes it read.
    pub async fn read(
        &mut self,
        device: &dyn Device,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        self.read_with(device, offset, buf, false).await
    }

    /// Like [`Pages::read`], reading leaf data extents via [`Device::read_no_fill`] so cold
    /// verification reads do not allocate `ExtentCache` slabs on a miss (board 15816).
    pub async fn read_no_fill(
        &mut self,
        device: &dyn Device,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        self.read_with(device, offset, buf, true).await
    }

    /// Copies any already-resident (dirty, discarded, cut, recent, journal-cached, or
    /// beyond-committed-tree hole) chunks into `buf` and returns either cached committed runs or a
    /// [`TreeSnapshot`] for the remaining committed chunks so [`BlockDevice`] can perform radix
    /// loading and extent reads without holding `BlockDevice`'s mutex (board 16872).
    pub(crate) fn plan_unlocked_read(
        &mut self,
        offset: u64,
        buf: &mut [u8],
        epoch: u64,
    ) -> UnlockedReadPlan {
        let end = offset.saturating_add(buf.len() as u64).min(self.size).max(offset);
        let total_len = (end - offset) as usize;
        if total_len == 0 {
            return UnlockedReadPlan { total_len: 0, unresolved: Vec::new(), runs: None };
        }
        let block_size = self.block_size() as u64;
        let first_chunk = offset / block_size;
        let last_chunk = end.div_ceil(block_size);
        let committed = self.tree.counts[0];
        let mut unresolved = Vec::new();
        for index in first_chunk..last_chunk {
            let chunk_start = (index * block_size).max(offset);
            let chunk_end = ((index + 1) * block_size).min(end);
            let dst_start = (chunk_start - offset) as usize;
            let dst_len = (chunk_end - chunk_start) as usize;
            let within = (chunk_start - index * block_size) as usize;
            let out = &mut buf[dst_start..dst_start + dst_len];
            if let Some(&off) = self.dirty.get(&index) {
                out.copy_from_slice(&self.dirty_buf[off + within..off + within + dst_len]);
            } else if self.discarded(index) || index >= self.cut {
                out.fill(0);
            } else if let Some(chunk) = self.recent.get(&index) {
                out.copy_from_slice(&chunk[within..within + dst_len]);
            } else if let Some(chunk) = self.journal_cache.get(&index) {
                out.copy_from_slice(&chunk[within..within + dst_len]);
            } else if index >= committed && !self.journal.overlay.contains_key(&index) {
                out.fill(0);
            } else {
                unresolved.push(UnresolvedChunk {
                    index,
                    buf_offset: dst_start,
                    within,
                    len: dst_len,
                });
            }
        }
        if unresolved.is_empty() {
            return UnlockedReadPlan { total_len, unresolved, runs: None };
        }
        let span = unresolved[0].index..unresolved[unresolved.len() - 1].index + 1;
        let runs = match self.try_runs_cached(span.clone()) {
            Some(runs) => Ok(runs),
            None => Err(self.snapshot_tree_for(span, epoch)),
        };
        UnlockedReadPlan { total_len, unresolved, runs: Some(runs) }
    }

    async fn read_with(
        &mut self,
        device: &dyn Device,
        offset: u64,
        buf: &mut [u8],
        no_fill: bool,
    ) -> Result<usize, Error> {
        let end = offset.saturating_add(buf.len() as u64).min(self.size).max(offset);
        let block_size = self.block_size() as u64;
        self.load_chunks_with(device, offset / block_size..end.div_ceil(block_size), no_fill, None)
            .await?;
        let mut pieces: Vec<ExtentPiece> = Vec::new();
        let mut at = offset;
        while at < end {
            let (index, within) = (at / block_size, (at % block_size) as usize);
            let len = ((block_size - within as u64).min(end - at)) as usize;
            let buf_offset = (at - offset) as usize;
            let out = &mut buf[buf_offset..buf_offset + len];
            if let Some(&off) = self.dirty.get(&index) {
                out.copy_from_slice(&self.dirty_buf[off + within..off + within + len]);
            } else if self.discarded(index) || index >= self.cut {
                out.fill(0);
            } else if let Some(chunk) = self.recent.get(&index) {
                out.copy_from_slice(&chunk[within..within + len]);
            } else if let Some(chunk) = self.journal_cache.get(&index) {
                out.copy_from_slice(&chunk[within..within + len]);
            } else {
                match self.committed_chunk(index) {
                    None => out.fill(0),
                    Some(first) => {
                        if let Some(mapped) = self.mapped(index * block_size, block_size) {
                            // SAFETY: the window maps the chunk, read-only, until the next commit
                            // marks it stale, which takes `&mut self` (mark_stale), not while this
                            // read borrows it.
                            let slice =
                                unsafe { std::slice::from_raw_parts(mapped, block_size as usize) };
                            out.copy_from_slice(&slice[within..within + len]);
                        } else {
                            push_extent_piece(
                                &mut pieces,
                                block_size as usize,
                                buf_offset,
                                within,
                                len,
                                first.extent,
                                u64::from(first.block) * block_size,
                            );
                        }
                    }
                }
            }
            at += len as u64;
        }
        read_extent_pieces(device, no_fill, buf, pieces).await?;
        self.tree.trim();
        Ok((end - offset) as usize)
    }

    /// Allocates a `block_size`-byte slot in [`Self::dirty_buf`], reusing recycled slots first.
    fn alloc_dirty_slot(&mut self, bs: usize, zero: bool) -> usize {
        if let Some(off) = self.dirty_free.pop() {
            if zero {
                self.dirty_buf[off..off + bs].fill(0);
            }
            off
        } else {
            let off = self.dirty_buf.len();
            self.dirty_buf.resize(off + bs, 0);
            off
        }
    }

    /// Returns recycled slots to [`Self::dirty_free`] and resets [`Self::dirty_buf`] when empty.
    fn free_dirty_slots(&mut self, removed: BTreeMap<u64, usize>) {
        if self.dirty.is_empty() {
            let retain = self.retain_cap();
            self.dirty_buf.clear_and_trim_bytes(retain);
            self.dirty_free.clear();
            if retain == 0 {
                self.dirty_free.shrink_to_fit();
            }
        } else {
            self.dirty_free.extend(removed.into_values());
        }
    }

    /// Chunk `index`, to be written: read in first, unless it is to be written whole.
    async fn dirty_chunk(
        &mut self,
        device: &dyn Device,
        index: u64,
        whole: bool,
    ) -> Result<&mut [u8], Error> {
        let bs = self.block_size();
        let off = if let Some(&off) = self.dirty.get(&index) {
            off
        } else if self.discarded(index) {
            self.undiscard(index);
            let off = self.alloc_dirty_slot(bs, true);
            self.dirty.insert(index, off);
            off
        } else if whole {
            let off = self.alloc_dirty_slot(bs, true);
            self.dirty.insert(index, off);
            off
        } else {
            // Perform all fallible loads/reads BEFORE allocating a slot in `dirty_buf`.
            self.load_chunks(device, index..index + 1).await?;
            let mut tmp = vec![0u8; bs];
            let res = self.read_committed(device, index, &mut tmp).await;
            self.tree.trim();
            res?;
            let off = self.alloc_dirty_slot(bs, false);
            self.dirty_buf[off..off + bs].copy_from_slice(&tmp);
            self.dirty.insert(index, off);
            off
        };
        Ok(&mut self.dirty_buf[off..off + bs])
    }

    /// Makes `chunks` holes, which read as zeros, those within the contents: a commit stores them
    /// as nothing, leaving what they held. What it notes is what the last commit holds data in, as
    /// ranges: chunks holes already cost nothing (TASK-584). It reads the nodes naming data
    /// among them.
    pub async fn discard(&mut self, device: &dyn Device, chunks: Range<u64>) -> Result<(), Error> {
        self.discard_cancellable(device, chunks, None).await
    }

    /// Cancellable variant of [`Pages::discard`] that aborts before mutating in-memory state if
    /// `cancel` is set while walking cold radix-tree nodes (board 18707).
    pub async fn discard_cancellable(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        check_cancel(cancel)?;
        let end = chunks.end.min(self::chunks(self.size, self.block_size()));
        let chunks = chunks.start..end.max(chunks.start);
        let mut discarded: Vec<Range<u64>> = Vec::new();
        let held = chunks.start..chunks.end.min(self.cut);
        // Complete fallible tree lookups BEFORE mutating `self.dirty` and `self.holes` so a
        // transient read failure never drops uncommitted writes and resurrects old committed data
        // (board 15128).
        if held.end.saturating_sub(held.start) <= 64 {
            // Fast path for small discards (e.g. zero pages during flush): look up just the leaf
            // nodes for `held` instead of walking every slot of every level in `tree.visit`.
            self.load_chunks_cancellable(device, held.clone(), cancel).await?;
            for index in held {
                if self.committed_chunk(index).is_some() {
                    match discarded.last_mut() {
                        Some(range) if range.end == index => range.end += 1,
                        _ => discarded.push(index..index + 1),
                    }
                }
            }
            self.tree.trim();
        } else {
            self.tree
                .visit_cancellable(device, held.clone(), cancel, |(level, index), _| {
                    if level > 0 {
                        return;
                    }
                    match discarded.last_mut() {
                        Some(range) if range.end == index => range.end += 1,
                        _ => discarded.push(index..index + 1),
                    }
                })
                .await?;
            // Also include any chunks held only in the delta journal (which may be holes in the
            // underlying radix tree) so discarding them clears them on read and triggers a
            // checkpoint on flush.
            for (&index, _) in self.journal.overlay.range(held) {
                discarded.push(index..index + 1);
            }
        }
        check_cancel(cancel)?;
        let mut after = self.dirty.split_off(&chunks.start);
        let tail = after.split_off(&chunks.end);
        self.dirty.extend(tail);
        self.free_dirty_slots(after);
        discarded.append(&mut self.holes);
        self.holes = merged(discarded);
        Ok(())
    }

    /// Zeroes whole aligned `chunks` without allocating space for blocks that are already sparse
    /// holes (either past `self.cut`, unmapped in the committed tree/journal, or already marked
    /// discarded), while writing zero pages into `self.dirty` for blocks that currently hold
    /// committed data so small zero overwrites stay on the v3 delta journal instead of forcing a
    /// radix-tree checkpoint (review 1031 #5658).
    pub async fn write_zeros_preserving_holes(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
    ) -> Result<(), Error> {
        let block_size = self.block_size();
        let end = chunks.end.min(self::chunks(self.size, block_size));
        let chunks = chunks.start..end.max(chunks.start);
        if chunks.is_empty() {
            return Ok(());
        }
        let held = chunks.start..chunks.end.min(self.cut);
        // Complete fallible tree lookups BEFORE mutating `self.dirty`.
        self.load_chunks(device, held).await?;
        let mut to_clear: Vec<u64> = Vec::new();
        let mut to_zero: Vec<u64> = Vec::new();
        for index in chunks {
            if index < self.cut && self.committed_chunk(index).is_some() && !self.discarded(index) {
                to_zero.push(index);
            } else {
                to_clear.push(index);
            }
        }
        self.tree.trim();
        if !to_clear.is_empty() {
            let mut removed = BTreeMap::new();
            for index in to_clear {
                if let Some(off) = self.dirty.remove(&index) {
                    removed.insert(index, off);
                }
            }
            if !removed.is_empty() {
                self.free_dirty_slots(removed);
            }
        }
        let bs = block_size as usize;
        for index in to_zero {
            if let Some(&off) = self.dirty.get(&index) {
                self.dirty_buf[off..off + bs].fill(0);
            } else {
                let off = self.alloc_dirty_slot(bs, false);
                self.dirty_buf[off..off + bs].fill(0);
                self.dirty.insert(index, off);
            }
        }
        Ok(())
    }

    /// Writes `data` at `offset`.
    pub async fn write(
        &mut self,
        device: &dyn Device,
        offset: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let block_size = self.block_size() as u64;
        let end = offset + data.len() as u64;
        let mut at = offset;
        while at < end {
            let (index, within) = (at / block_size, (at % block_size) as usize);
            let len = ((block_size - within as u64).min(end - at)) as usize;
            let src = &data[(at - offset) as usize..][..len];
            if len == block_size as usize {
                if let Some(&off) = self.dirty.get(&index) {
                    self.dirty_buf[off..off + len].copy_from_slice(src);
                } else {
                    if self.discarded(index) {
                        self.undiscard(index);
                    }
                    let off = self.alloc_dirty_slot(len, false);
                    self.dirty_buf[off..off + len].copy_from_slice(src);
                    self.dirty.insert(index, off);
                }
            } else {
                let chunk = self.dirty_chunk(device, index, false).await?;
                chunk[within..within + len].copy_from_slice(src);
            }
            at += len as u64;
        }
        self.size = self.size.max(end);
        Ok(())
    }

    /// Makes the contents `size` bytes: what was past it, if they were longer, is gone, and reads
    /// as zeros if they grow again.
    pub async fn resize(&mut self, device: &dyn Device, size: u64) -> Result<(), Error> {
        if size < self.size {
            let kept = chunks(size, self.block_size());
            let within = (size % self.block_size() as u64) as usize;
            if within > 0 {
                self.dirty_chunk(device, kept - 1, false).await?[within..].fill(0);
            }
            let removed = self.dirty.split_off(&kept);
            self.free_dirty_slots(removed);
            self.holes.retain_mut(|range| {
                range.end = range.end.min(kept);
                !range.is_empty()
            });
            self.cut = self.cut.min(kept);
        }
        self.size = size;
        Ok(())
    }
}
