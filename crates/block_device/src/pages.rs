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
use crate::window::{Contents, Extents};
use anyhow::{Context as _, Error, ensure};
use extent_device::{Device, ExtentId, WriteFlags, WriteOptions};
use futures::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

/// The reads a lookup of many nodes keeps in flight.
const READS_IN_FLIGHT: usize = 32;

/// The most bytes one data transfer to the device carries.
const TRANSFER_PIECE: usize = 1 << 20;

/// How many chunks commits change before the window maps them again, one request for them all
/// rather than one a commit, each chunk once however often changed; and the most of what they
/// wrote the device keeps meanwhile, to read from memory: 4 MiB at most (TASK-552).
pub(crate) const REMAP_BATCH: u64 = 1024;

/// Maximum number of committed radix-tree nodes cached in [`Tree::nodes`] (board 11677).
/// At `block_size = 4096` (`fanout = 170`, ~5.4 KiB/node), 4096 nodes cap memory at ~22 MiB
/// (~2.7 GiB of contiguous hot working set) instead of growing unboundedly to ~540 MiB on a
/// 64 GiB memory cell.
pub(crate) const MAX_CACHED_NODES: usize = 4096;

/// Maximum number of committed extents whose owner trailers stay cached in [`Pages::owners`]:
/// populated on commit (`Pages::apply`) and on demand (`Pages::load_owners`), pruned as extents
/// die. Avoids re-reading recently written extents' owner blocks from the cell on every commit.
const MAX_CACHED_OWNERS: usize = 131_072;

/// Maximum pooled recycled node blocks kept on [`Tree`] to avoid per-flush heap alloc/free.
const MAX_NODE_POOL: usize = 128;

/// A cached radix-tree node stored directly in its on-disk encoded block form alongside its live
/// child count (board 15419): uses 25% less memory than `Box<[Option<Ref>]>` at 4 KiB blocks,
/// patches changed slots in place, and copies straight into `Plan::data` with no re-encoding.
struct Node {
    block: Box<[u8]>,
    live: u32,
}

impl Node {
    fn empty(
        block_size: usize,
        level: u32,
        index: u64,
        version: u32,
        pool: &mut Vec<Box<[u8]>>,
    ) -> Self {
        let mut block = pool.pop().unwrap_or_else(|| vec![0; block_size].into_boxed_slice());
        format::init_node_block_as(&mut block, level, index, version);
        Self { block, live: 0 }
    }

    fn clone_pooled(&self, pool: &mut Vec<Box<[u8]>>) -> Self {
        let mut block = pool.pop().unwrap_or_else(|| vec![0; self.block.len()].into_boxed_slice());
        block.copy_from_slice(&self.block);
        Self { block, live: self.live }
    }

    #[inline]
    fn get(&self, slot: usize) -> Option<Ref> {
        format::read_ref_slot(&self.block, slot)
    }

    #[inline]
    fn set(&mut self, slot: usize, val: Option<Ref>) {
        let prev = format::slot_is_some(&self.block, slot);
        let next = val.is_some();
        if prev != next {
            if next {
                self.live += 1;
            } else {
                self.live -= 1;
            }
        }
        format::encode_ref_slot(&mut self.block, slot, val);
    }

    fn clear_range(&mut self, range: Range<usize>) {
        for slot in range {
            if format::slot_is_some(&self.block, slot) {
                self.live -= 1;
                format::encode_ref_slot(&mut self.block, slot, None);
            }
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.live == 0
    }
}

/// Source of a chunk being written during [`Pages::plan`], avoiding per-flush `BTreeMap` allocation.
#[derive(Clone, Copy)]
enum ChunkSource {
    Dirty(usize),
    JournalCache,
    Recent,
    Rewritten(usize),
}

/// Maximum per-vector capacity retained in [`PlanScratch`] across flushes so a large discard or
/// bulk write never pins planning memory for the lifetime of the disk (review 299).
const MAX_SCRATCH_CAP: usize = 4096;

/// Reusable scratch containers for [`Pages::plan`] (board 15419).
#[derive(Default)]
struct PlanScratch {
    written: Vec<(u64, ChunkSource)>,
    rebuilt: Vec<Place>,
    level_cur: Vec<u64>,
    level_next: Vec<u64>,
    left: Vec<Place>,
    parents: Vec<Place>,
    touched_map: HashMap<ExtentId, (u32, u32)>,
    touched: Vec<(ExtentId, u32, u32)>,
    live_rem: Vec<u32>,
    uncached: Vec<(ExtentId, u32)>,
    chunk_refs: Vec<(u64, Ref)>,
    rebuilt_nodes: Vec<(Place, Option<usize>)>,
    patches: Vec<(usize, usize)>,
}

impl PlanScratch {
    fn clear_and_trim(&mut self) {
        fn reset<T>(v: &mut Vec<T>) {
            v.clear();
            if v.capacity() > MAX_SCRATCH_CAP {
                v.shrink_to(MAX_SCRATCH_CAP);
            }
        }
        reset(&mut self.written);
        reset(&mut self.rebuilt);
        reset(&mut self.level_cur);
        reset(&mut self.level_next);
        reset(&mut self.left);
        reset(&mut self.parents);
        self.touched_map.clear();
        if self.touched_map.capacity() > MAX_SCRATCH_CAP {
            self.touched_map.shrink_to(MAX_SCRATCH_CAP);
        }
        reset(&mut self.touched);
        reset(&mut self.live_rem);
        reset(&mut self.uncached);
        reset(&mut self.chunk_refs);
        reset(&mut self.rebuilt_nodes);
        reset(&mut self.patches);
    }
}

/// A tree node's place: its level, and its index at that level.
type Place = (u32, u64);

/// The chunks of contents of `size` bytes, in blocks of `block_size`.
fn chunks(size: u64, block_size: usize) -> u64 {
    size.div_ceil(block_size as u64)
}

/// How many of each level a tree of `chunks` holds: chunks first, the top's one last. A tree of
/// no chunks has no nodes; one of any has one level of nodes at least.
fn level_counts(chunks: u64, fanout: u64) -> Vec<u64> {
    let mut counts = vec![chunks];
    while chunks > 0 && (counts.len() == 1 || *counts.last().unwrap() > 1) {
        counts.push(counts.last().unwrap().div_ceil(fanout));
    }
    counts
}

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

/// The owners of `blocks` blocks of `extent`, which follow them (`format`).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn read_owners(
    device: &dyn Device,
    extent: ExtentId,
    blocks: u32,
    block_size: usize,
) -> Result<Vec<Owner>, Error> {
    let len = format::owner_bytes(blocks, block_size).with_context(|| {
        format!("unbounded owners list for {extent:?}: {blocks} blocks of {block_size} bytes")
    })?;
    let offset = u64::from(blocks)
        .checked_mul(block_size as u64)
        .with_context(|| format!("owners offset overflow for {extent:?}"))?;
    let bytes = read_bytes(device, extent, offset, len).await?;
    format::decode_owners(&bytes, blocks).with_context(|| format!("the owners of {extent:?}"))
}

/// The owners of each of `extents`, which hold the blocks given, read at once.
async fn read_all_owners(
    device: &dyn Device,
    extents: impl IntoIterator<Item = (ExtentId, u32)>,
    block_size: usize,
) -> Result<HashMap<ExtentId, Vec<Owner>>, Error> {
    let mut reads = futures::stream::iter(extents)
        .map(|(extent, blocks)| async move {
            Ok::<_, Error>((extent, read_owners(device, extent, blocks, block_size).await?))
        })
        .buffered(READS_IN_FLIGHT);
    let mut owners = HashMap::new();
    while let Some(read) = reads.next().await {
        let (extent, read) = read?;
        owners.insert(extent, read);
    }
    Ok(owners)
}

/// A committed tree's shape and the nodes of it read: what lookups in it need. See the module
/// docs.
struct Tree {
    block_size: usize,
    fanout: u64,
    /// The root's top node, if any.
    top: Option<Ref>,
    /// The counts of its levels ([`level_counts`]).
    counts: Vec<u64>,
    /// The nodes read, or written by a commit: their last-used tick and children, bounded by
    /// `max_nodes` via [`Self::trim_keeping`] (board 11677).
    nodes: HashMap<Place, (u64, Node)>,
    /// Recycled `block_size`-byte buffers from replaced or evicted nodes (board 15419).
    node_pool: Vec<Box<[u8]>>,
    /// Monotonic recency counter for LRU eviction of clean cached nodes.
    tick: u64,
    /// Maximum cached nodes retained after a lookup/visit/apply completes.
    max_nodes: usize,
}

impl Tree {
    fn recycle(&mut self, node: Node) {
        if self.node_pool.len() < self.max_nodes.min(MAX_NODE_POOL) {
            self.node_pool.push(node.block);
        }
    }
    fn height(&self) -> u32 {
        self.counts.len() as u32 - 1
    }

    /// Whether the tree has `place`, of any level, chunks being level 0.
    fn has(&self, (level, index): Place) -> bool {
        level <= self.height() && index < self.counts[level as usize]
    }

    /// The node above `place`.
    fn parent(&self, (level, index): Place) -> Place {
        (level + 1, index / self.fanout)
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Evicts least-recently-used cached nodes past `self.max_nodes` (evicting lower levels before
    /// upper internal levels so upper radix-tree paths stay hot), keeping the top node (when
    /// `max_nodes > 0`) and any node in `keep` (board 11677).
    fn trim_keeping(&mut self, keep: &BTreeSet<Place>) {
        if self.nodes.len() <= self.max_nodes {
            return;
        }
        let top = (self.max_nodes > 0 && self.height() > 0).then_some((self.height(), 0));
        // Evict with 25% hysteresis for large caches so hitting `max_nodes` does not trigger an
        // O(max_nodes) scan and `select_nth_unstable` on every subsequent commit/lookup.
        let target =
            if self.max_nodes >= 16 { self.max_nodes - self.max_nodes / 4 } else { self.max_nodes };
        let excess = self.nodes.len() - target;
        let mut evictable: Vec<(u32, u64, Place)> = self
            .nodes
            .iter()
            .filter_map(|(&place, &(used, _))| {
                if Some(place) == top || keep.contains(&place) {
                    None
                } else {
                    Some((place.0, used, place))
                }
            })
            .collect();
        if evictable.len() > excess {
            evictable.select_nth_unstable(excess);
            evictable.truncate(excess);
        }
        for (_, _, place) in evictable {
            if let Some((_, old)) = self.nodes.remove(&place) {
                self.recycle(old);
            }
        }
    }

    fn trim(&mut self) {
        if self.nodes.len() > self.max_nodes {
            self.trim_keeping(&BTreeSet::new());
        }
    }

    /// The ref at `place`, a chunk or a node, its node above it read: none for a hole, or outside
    /// the tree.
    fn at(&self, place: Place) -> Option<Ref> {
        if !self.has(place) {
            return None;
        }
        if place.0 == self.height() {
            return self.top;
        }
        let (_, node) = self.nodes.get(&self.parent(place)).expect("the node above a lookup read");
        node.get((place.1 % self.fanout) as usize)
    }

    /// Reads the nodes of `places`, and those above them, that it hasn't read: a level at a time,
    /// top down, reads in flight at once. Places outside the tree are left out.
    async fn load(
        &mut self,
        device: &dyn Device,
        places: impl IntoIterator<Item = Place>,
    ) -> Result<(), Error> {
        self.load_checked_with(device, places, false, || true).await?;
        Ok(())
    }

    /// Variant of [`Tree::load`] that reads missing radix blocks via [`Device::read_no_fill`] so
    /// cold metadata traversal during reclaim verification does not allocate `ExtentCache` slabs
    /// (board 15816, review 461 #2936).
    async fn load_no_fill(
        &mut self,
        device: &dyn Device,
        places: impl IntoIterator<Item = Place>,
    ) -> Result<(), Error> {
        self.load_checked_with(device, places, true, || true).await?;
        Ok(())
    }

    async fn load_checked_with(
        &mut self,
        device: &dyn Device,
        places: impl IntoIterator<Item = Place>,
        no_fill: bool,
        mut should_continue: impl FnMut() -> bool,
    ) -> Result<Option<usize>, Error> {
        let now = self.next_tick();
        let mut wanted: Option<BTreeSet<Place>> = None;
        for place in places {
            let mut place = place;
            while place.0 >= 1 && self.has(place) {
                if let Some((used, _)) = self.nodes.get_mut(&place) {
                    if *used == now {
                        break;
                    }
                    *used = now;
                    place = self.parent(place);
                    continue;
                }
                if !wanted.get_or_insert_with(BTreeSet::new).insert(place) {
                    break;
                }
                place = self.parent(place);
            }
        }
        let Some(wanted) = wanted else {
            return Ok(Some(0));
        };
        let mut blocks_read = 0usize;
        for level in (1..=self.height()).rev() {
            let reads: Vec<(u64, Option<Ref>)> = (wanted.range((level, 0)..=(level, u64::MAX)))
                .map(|&(_, index)| (index, self.at((level, index))))
                .collect();
            if reads.is_empty() {
                continue;
            }
            if !should_continue() {
                return Ok(None);
            }
            let level_reads = reads.iter().filter(|(_, at)| at.is_some()).count();
            blocks_read = blocks_read.saturating_add(level_reads);
            let (block_size, fanout) = (self.block_size, self.fanout);
            let children = self.counts[level as usize - 1];
            let mut read = futures::stream::iter(reads)
                .map(|(index, at)| async move {
                    let mut block = vec![0; block_size].into_boxed_slice();
                    let live = if let Some(at) = at {
                        if no_fill {
                            read_block_no_fill(device, at.extent, at.block, &mut block).await?;
                        } else {
                            read_block(device, at.extent, at.block, &mut block).await?;
                        }
                        let count = (children - index * fanout).min(fanout) as usize;
                        format::validate_node_block(&mut block, level, index, count)?
                    } else {
                        format::init_node_block_as(&mut block, level, index, format::FORMAT.oldest);
                        0
                    };
                    Ok::<_, Error>((index, Node { block, live }))
                })
                .buffered(READS_IN_FLIGHT);
            while let Some(read) = read.next().await {
                let (index, node) = read?;
                if let Some((_, old)) = self.nodes.insert((level, index), (now, node)) {
                    self.recycle(old);
                }
            }
        }
        Ok(Some(blocks_read))
    }

    /// Variant of [`Tree::load`] that delegates each cold node-block read to `read_node(extent,
    /// offset, block_size)`, returning `Ok(false)` if `read_node` aborts early (e.g. speculative
    /// lookahead budget exhaustion, pressure, or cancellation; review 389 finding 2357).
    async fn load_with<F, Fut>(
        &mut self,
        places: impl IntoIterator<Item = Place>,
        mut read_node: F,
    ) -> Result<bool, Error>
    where
        F: FnMut(ExtentId, u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Box<[u8]>>, Error>>,
    {
        let now = self.next_tick();
        let mut wanted: Option<BTreeSet<Place>> = None;
        for place in places {
            let mut place = place;
            while place.0 >= 1 && self.has(place) {
                if let Some((used, _)) = self.nodes.get_mut(&place) {
                    if *used == now {
                        break;
                    }
                    *used = now;
                    place = self.parent(place);
                    continue;
                }
                if !wanted.get_or_insert_with(BTreeSet::new).insert(place) {
                    break;
                }
                place = self.parent(place);
            }
        }
        let Some(wanted) = wanted else {
            return Ok(true);
        };
        let (block_size, fanout) = (self.block_size, self.fanout);
        for level in (1..=self.height()).rev() {
            let reads: Vec<(u64, Option<Ref>)> = (wanted.range((level, 0)..=(level, u64::MAX)))
                .map(|&(_, index)| (index, self.at((level, index))))
                .collect();
            if reads.is_empty() {
                continue;
            }
            let children = self.counts[level as usize - 1];
            for (index, at) in reads {
                let (block, live) = if let Some(at) = at {
                    let offset = (at.block as u64) * (block_size as u64);
                    let Some(mut block) = read_node(at.extent, offset, block_size).await? else {
                        return Ok(false);
                    };
                    if block.len() != block_size {
                        anyhow::bail!(
                            "tree node reader returned {} bytes, expected {block_size}",
                            block.len()
                        );
                    }
                    let count = (children - index * fanout).min(fanout) as usize;
                    let live = format::validate_node_block(&mut block, level, index, count)?;
                    (block, live)
                } else {
                    let mut block = vec![0; block_size].into_boxed_slice();
                    format::init_node_block_as(&mut block, level, index, format::FORMAT.oldest);
                    (block, 0)
                };
                if let Some((_, old)) =
                    self.nodes.insert((level, index), (now, Node { block, live }))
                {
                    self.recycle(old);
                }
            }
        }
        Ok(true)
    }

    /// Visits allocated places on paths to `chunks`, top down, each level in order: reading the
    /// nodes holding any, and no node of holes. Processes each level in bounded chunks and trims
    /// cached nodes so full-tree walks stay within `max_nodes` (board 11677).
    async fn visit(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        mut visit: impl FnMut(Place, Ref),
    ) -> Result<(), Error> {
        let Some(top) = self.top else { return Ok(()) };
        let chunks = chunks.start..chunks.end.min(self.counts[0]);
        if chunks.is_empty() {
            return Ok(());
        }
        // The first and last places of each level on paths to them.
        let mut boundary = vec![(chunks.start, chunks.end - 1)];
        for level in 1..=self.height() {
            let (first, last) = boundary[level as usize - 1];
            boundary.push((first / self.fanout, last / self.fanout));
        }
        visit((self.height(), 0), top);
        let chunk_len = self.max_nodes.clamp(1, 256);
        let mut nodes = vec![0];
        for level in (1..=self.height()).rev() {
            let mut below = Vec::new();
            for batch in nodes.chunks(chunk_len) {
                self.load(device, batch.iter().map(|&index| (level, index))).await?;
                for &index in batch {
                    let node = &self.nodes[&(level, index)].1;
                    let (first, last) = boundary[level as usize - 1];
                    let base = index * self.fanout;
                    let slot_start = first.saturating_sub(base) as usize;
                    let slot_end = ((last + 1).saturating_sub(base)).min(self.fanout) as usize;
                    for slot in slot_start..slot_end {
                        if let Some(child) = node.get(slot) {
                            let child_index = base + slot as u64;
                            visit((level - 1, child_index), child);
                            if level > 1 {
                                below.push(child_index);
                            }
                        }
                    }
                }
                self.trim();
            }
            nodes = below;
        }
        Ok(())
    }

    /// The refs at `places`, read as needed, keeping `keep` pinned during eviction.
    async fn lookup_keeping(
        &mut self,
        device: &dyn Device,
        places: &[Place],
        keep: &BTreeSet<Place>,
    ) -> Result<Vec<Option<Ref>>, Error> {
        let parents: Vec<Place> = places.iter().map(|place| self.parent(*place)).collect();
        self.load(device, parents).await?;
        let found = places.iter().map(|place| self.at(*place)).collect();
        self.trim_keeping(keep);
        Ok(found)
    }

    /// The refs at `places`, read as needed.
    async fn lookup(
        &mut self,
        device: &dyn Device,
        places: &[Place],
    ) -> Result<Vec<Option<Ref>>, Error> {
        self.lookup_keeping(device, places, &BTreeSet::new()).await
    }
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
    /// Contiguous backing storage for `dirty` chunks, reused across commits.
    dirty_buf: Vec<u8>,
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
    /// Reusable backing storage for `Plan::data`, recycled in `Pages::apply` (capped at 16 MiB).
    plan_data: Vec<u8>,
    /// Reusable backing storage for `Plan::owners`, recycled in `Pages::apply` (capped at 16 MiB).
    plan_owners: Vec<Owner>,
    /// Reusable planning scratch containers (board 15419).
    scratch: PlanScratch,
    /// Committed delta-journal entries (oldest to newest), mirroring `Root::journal` (v3+).
    journal: Vec<JournalEntry>,
    /// Per-entry count of blocks still live (not shadowed by a newer journal entry).
    journal_live: Vec<u32>,
    /// Total blocks across all entries in `journal`.
    journal_blocks: u32,
    /// Serialized byte length of the `journal` section (`format::journal_section_bytes(&journal)`).
    journal_bytes: usize,
    /// Immutable overlay mapping `chunk_idx -> Ref` (newest journal entry wins), `Arc`-shared with
    /// unlocked [`TreeSnapshot`]s.
    journal_overlay: Arc<BTreeMap<u64, Ref>>,
    /// Index in `journal` that currently owns each chunk in `journal_overlay`.
    journal_owner: HashMap<u64, usize>,
    /// Cached raw chunk bytes for live journaled chunks (bounded by `MAX_JOURNAL_TOTAL_BLOCKS`)
    /// so partially shadowed journal extents fold into the radix tree with zero device reads.
    journal_cache: HashMap<u64, Box<[u8]>>,
    /// Delta-journal extents minted by this writer with a trailing `format::encode_owners_as`
    /// owners block appended after their data blocks, eligible for zero-copy promotion directly
    /// into the radix tree at checkpoint without rewriting their data blocks.
    journal_owned: std::collections::HashSet<ExtentId>,
    /// Extents decoded from an untrusted on-disk `Root::journal` when `tree.top.is_some()`, not
    /// minted by this writer: never cancelled-and-freed blindly without disjointness verification
    /// against the radix tree and trailing EOF probe in [`Pages::plan`] (review 453 #2897).
    unverified_journal: BTreeSet<ExtentId>,
}

/// Builds the in-memory delta-journal overlay, owner map, per-entry live counts, and total block
/// count from an ordered list of committed [`JournalEntry`]s (oldest to newest).
fn build_journal_index(
    journal: &[JournalEntry],
) -> (BTreeMap<u64, Ref>, HashMap<u64, usize>, Vec<u32>, u32) {
    let mut overlay = BTreeMap::new();
    let mut owner = HashMap::new();
    let mut live = vec![0u32; journal.len()];
    let mut total_blocks = 0u32;
    for (idx, entry) in journal.iter().enumerate() {
        let blocks = entry.total_blocks();
        total_blocks += blocks;
        let mut block_off = 0u32;
        for run in &entry.runs {
            for i in 0..u32::from(run.blocks) {
                let chunk = run.chunk_start + u64::from(i);
                if let Some(prev_idx) = owner.insert(chunk, idx) {
                    live[prev_idx] -= 1;
                }
                live[idx] += 1;
                overlay.insert(chunk, Ref { extent: entry.extent, block: block_off, blocks });
                block_off += 1;
            }
        }
    }
    (overlay, owner, live, total_blocks)
}

/// Overlays sorted, coalesced `populated` ranges as `true` onto `base` coarse ranges and coalesces
/// adjacent entries with the same flag.
fn overlay_populated(
    base: Vec<(Range<u64>, bool)>,
    populated: &[Range<u64>],
) -> Vec<(Range<u64>, bool)> {
    if populated.is_empty() {
        return base;
    }
    let mut out: Vec<(Range<u64>, bool)> = Vec::with_capacity(base.len() + populated.len() * 2);
    let mut push = |range: Range<u64>, has_data: bool| {
        if range.is_empty() {
            return;
        }
        if let Some((last, last_has)) = out.last_mut()
            && *last_has == has_data
            && last.end == range.start
        {
            last.end = range.end;
            return;
        }
        out.push((range, has_data));
    };
    let mut j = 0usize;
    for (range, has_data) in base {
        if has_data {
            push(range, true);
            continue;
        }
        let mut cursor = range.start;
        while j < populated.len() && populated[j].end <= cursor {
            j += 1;
        }
        let mut k = j;
        while k < populated.len() && populated[k].start < range.end {
            let p = &populated[k];
            if p.start > cursor {
                push(cursor..p.start, false);
            }
            let hit_start = p.start.max(cursor);
            let hit_end = p.end.min(range.end);
            push(hit_start..hit_end, true);
            cursor = hit_end;
            if p.end <= range.end {
                k += 1;
            } else {
                break;
            }
        }
        if cursor < range.end {
            push(cursor..range.end, false);
        }
        j = k;
    }
    out
}

#[derive(Default)]
struct OwnerCache {
    entries: HashMap<ExtentId, (u64, Box<[Owner]>)>,
    tick: u64,
}

impl OwnerCache {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn contains(&self, extent: &ExtentId) -> bool {
        self.entries.contains_key(extent)
    }

    fn get(&self, extent: &ExtentId) -> &[Owner] {
        &self.entries[extent].1
    }

    fn insert_untrimmed(&mut self, extent: ExtentId, owners: Box<[Owner]>) {
        let now = self.next_tick();
        self.entries.insert(extent, (now, owners));
    }

    fn remove(&mut self, extent: &ExtentId) {
        self.entries.remove(extent);
    }

    fn insert_many(&mut self, extents: &[(ExtentId, u32)], owners: &[Owner]) {
        let now = self.next_tick();
        let mut first = 0;
        for &(extent, blocks) in extents {
            let blocks = blocks as usize;
            let slice = owners[first..first + blocks].to_vec().into_boxed_slice();
            self.entries.insert(extent, (now, slice));
            first += blocks;
        }
        self.trim(&BTreeSet::new());
    }

    fn trim(&mut self, keep: &BTreeSet<ExtentId>) {
        if self.entries.len() <= MAX_CACHED_OWNERS {
            return;
        }
        // Evict with 25% hysteresis so steady-state commits past `MAX_CACHED_OWNERS` do not run
        // an O(MAX_CACHED_OWNERS) scan + `select_nth_unstable` on every single flush.
        let target = MAX_CACHED_OWNERS - MAX_CACHED_OWNERS / 4;
        let excess = self.entries.len() - target;
        let mut evictable: Vec<(u64, ExtentId)> = self
            .entries
            .iter()
            .filter_map(|(&extent, &(used, _))| (!keep.contains(&extent)).then_some((used, extent)))
            .collect();
        if evictable.len() > excess {
            evictable.select_nth_unstable(excess);
            evictable.truncate(excess);
        }
        for (_, extent) in evictable {
            self.entries.remove(&extent);
        }
    }

    async fn load(
        &mut self,
        device: &dyn Device,
        block_size: usize,
        extents: impl IntoIterator<Item = (ExtentId, u32)>,
    ) -> Result<(), Error> {
        let now = self.next_tick();
        let mut missing = Vec::new();
        let mut keep = BTreeSet::new();
        for (extent, blocks) in extents {
            if !keep.insert(extent) {
                continue;
            }
            if let Some((used, _)) = self.entries.get_mut(&extent) {
                *used = now;
            } else {
                missing.push((extent, blocks));
            }
        }
        if !missing.is_empty() {
            let read = read_all_owners(device, missing, block_size).await?;
            for (extent, owners) in read {
                self.entries.insert(extent, (now, owners.into_boxed_slice()));
            }
            self.trim(&keep);
        }
        Ok(())
    }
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
        let (overlay, journal_owner, journal_live, journal_blocks) = build_journal_index(journal);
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
            dirty_buf: Vec::new(),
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
            plan_data: Vec::new(),
            plan_owners: Vec::new(),
            scratch: PlanScratch::default(),
            journal: journal.to_vec(),
            journal_live,
            journal_blocks,
            journal_bytes: format::journal_section_bytes(journal),
            journal_overlay: Arc::new(overlay),
            journal_owner,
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
            format::validate_node_block(&mut block, level, index, count)?;
            Ok((0..count).map(|slot| format::read_ref_slot(&block, slot)).collect())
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
            if source.journal_overlay.is_empty() && self.journal_overlay.is_empty() {
                return false;
            }
            let Some(span) = fanout.checked_pow(level) else {
                return true;
            };
            let Some(start) = index.checked_mul(span) else {
                return true;
            };
            let end = start.saturating_add(span);
            has_journal(&source.journal_overlay, start, end)
                || has_journal(&self.journal_overlay, start, end)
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
        if !self.journal_overlay.is_empty() {
            let src_span = fanout.checked_pow(src_height).unwrap_or(u64::MAX);
            for (&chunk, &r) in self.journal_overlay.range(src_span..) {
                stack.push((0, chunk, None, Some(r)));
            }
        }
        stack.push((src_height, 0, source.tree.top, cur_dst));

        let mut src_buf = vec![0u8; bs];
        let mut dst_buf = vec![0u8; bs];
        while let Some((level, index, mut src_ref, mut dst_ref)) = stack.pop() {
            if level == 0 {
                if let Some(&j) = source.journal_overlay.get(&index) {
                    src_ref = Some(j);
                }
                if let Some(&j) = self.journal_overlay.get(&index) {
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
        self.journal.clone()
    }

    pub(crate) fn journal_entries(&self) -> &[JournalEntry] {
        &self.journal
    }

    pub(crate) fn committed_root(&self) -> &TreeRoot {
        &self.committed
    }

    pub(crate) fn dirty_buf(&self) -> &[u8] {
        &self.dirty_buf
    }

    /// A plan writing no new extents that commits the current tree root as-is: used by
    /// `BlockDevice::flush` when all changes were already written via `BlockDevice::stage`.
    pub fn empty_plan(&self, format_version: u32) -> Plan {
        Plan {
            data: Vec::new(),
            owners: Vec::new(),
            extents: Vec::new(),
            changed: Vec::new(),
            nodes: Vec::new(),
            counts: self.tree.counts.clone(),
            root: self.committed.clone(),
            overflow_sparse: self.pending_sparse.clone(),
            dead: Vec::new(),
            live_updates: Vec::new(),
            promoted_owners: Vec::new(),
            plan_sparse_ns: 0,
            sparse_chunks: 0,
            format_version,
        }
    }

    /// How many of its tree's nodes it holds in memory: those read or written.
    #[cfg(test)]
    pub fn nodes_held(&self) -> usize {
        self.tree.nodes.len()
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

    /// Verifies that no extent in `self.unverified_journal` is referenced anywhere in the
    /// committed radix tree (`self.tree`), using bounded batched reads on a temporary `Tree` so
    /// `self.tree.nodes` is neither evicted nor polluted (review 458 #2918).
    async fn verify_unverified_journal_disjoint(&self, device: &dyn Device) -> Result<(), Error> {
        if self.unverified_journal.is_empty() || self.tree.top.is_none() {
            return Ok(());
        }
        let mut tree = Tree {
            block_size: self.tree.block_size,
            fanout: self.tree.fanout,
            top: self.tree.top,
            counts: self.tree.counts.clone(),
            nodes: HashMap::new(),
            node_pool: Vec::new(),
            tick: 0,
            max_nodes: self.tree.max_nodes,
        };
        let mut aliased = None;
        tree.visit(device, 0..u64::MAX, |_, at| {
            if aliased.is_none() && self.unverified_journal.contains(&at.extent) {
                aliased = Some(at.extent);
            }
        })
        .await?;
        if let Some(extent) = aliased {
            anyhow::bail!(
                "corrupt root: delta-journal extent {extent:?} aliases a live radix-tree extent"
            );
        }
        Ok(())
    }

    /// The extents the contents hold as of the last commit: every one its tree names, read whole,
    /// none of it kept.
    pub async fn extents(&self, device: &dyn Device) -> Result<BTreeSet<ExtentId>, Error> {
        let mut tree = Tree {
            block_size: self.tree.block_size,
            fanout: self.tree.fanout,
            top: self.tree.top,
            counts: self.tree.counts.clone(),
            nodes: HashMap::new(),
            node_pool: Vec::new(),
            tick: 0,
            max_nodes: self.tree.max_nodes,
        };
        let mut extents = BTreeSet::new();
        for entry in &self.journal {
            extents.insert(entry.extent);
        }
        tree.visit(device, 0..u64::MAX, |_, at| {
            extents.insert(at.extent);
        })
        .await?;
        Ok(extents)
    }

    /// Where chunk `index` is as of the last commit, as the contents read now, its node read: a
    /// hole once cut. Checks the delta-journal overlay before the committed radix tree.
    fn committed_chunk(&self, index: u64) -> Option<Ref> {
        if index >= self.cut {
            return None;
        }
        if let Some(&at) = self.journal_overlay.get(&index) {
            return Some(at);
        }
        self.tree.at((0, index))
    }

    /// Whether every chunk in `chunks` is covered by the delta-journal overlay (requiring no
    /// radix-tree lookup).
    fn journal_covers(&self, chunks: &Range<u64>) -> bool {
        !self.journal_overlay.is_empty()
            && chunks.end.saturating_sub(chunks.start) <= self.journal_overlay.len() as u64
            && (chunks.start..chunks.end).all(|c| self.journal_overlay.contains_key(&c))
    }

    /// Reads the nodes naming `chunks`, those of the last commit's the contents still have.
    async fn load_chunks(&mut self, device: &dyn Device, chunks: Range<u64>) -> Result<(), Error> {
        self.load_chunks_with(device, chunks, false).await
    }

    async fn load_chunks_with(
        &mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        no_fill: bool,
    ) -> Result<(), Error> {
        let chunks = chunks.start..chunks.end.min(self.cut);
        if chunks.is_empty() || self.journal_covers(&chunks) {
            return Ok(());
        }
        let fanout = self.tree.fanout;
        let nodes = chunks.start / fanout..(chunks.end - 1) / fanout + 1;
        if no_fill {
            self.tree.load_no_fill(device, nodes.map(|index| (1, index))).await
        } else {
            self.tree.load(device, nodes.map(|index| (1, index))).await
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
        let fanout = self.tree.fanout;
        if !known.is_empty() && !self.journal_covers(&known) {
            let nodes = known.start / fanout..(known.end - 1) / fanout + 1;
            self.tree.load(device, nodes.map(|index| (1, index))).await?;
        }
        let runs = runs_from_tree(&self.tree, &self.journal_overlay, chunks);
        self.tree.trim();
        Ok(runs)
    }

    /// Fast non-blocking variant of [`Pages::runs`]: returns `Some(runs)` if every radix-tree node
    /// needed to resolve `chunks` is already cached in memory (updating LRU recency), or `None` if
    /// any node would require device I/O (board 15558, review 380).
    pub(crate) fn try_runs_cached(&mut self, chunks: Range<u64>) -> Option<Extents> {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        let fanout = self.tree.fanout;
        if !known.is_empty() && !self.journal_covers(&known) {
            let nodes = known.start / fanout..(known.end - 1) / fanout + 1;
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
        Some(runs_from_tree(&self.tree, &self.journal_overlay, chunks))
    }

    /// Snapshots the committed tree root plus any already-cached nodes along the paths to `chunks`
    /// so [`TreeSnapshot::runs_checked`] can load missing tree nodes without holding
    /// `BlockDevice`'s mutex across device I/O (board 15559, review 380 finding 2300).
    pub(crate) fn snapshot_tree_for(&self, chunks: Range<u64>, epoch: u64) -> TreeSnapshot {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        let fanout = self.tree.fanout;
        let mut nodes = HashMap::new();
        let mut preloaded = BTreeSet::new();
        let mut pool = Vec::new();
        if !known.is_empty() {
            let leaves = known.start / fanout..(known.end - 1) / fanout + 1;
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
            tree: Tree {
                block_size: self.tree.block_size,
                fanout: self.tree.fanout,
                top: self.tree.top,
                counts: self.tree.counts.clone(),
                nodes,
                node_pool: Vec::new(),
                tick: 0,
                max_nodes: usize::MAX,
            },
            journal: Arc::clone(&self.journal_overlay),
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
            tree: Tree {
                block_size: self.tree.block_size,
                fanout: self.tree.fanout,
                top: self.tree.top,
                counts: self.tree.counts.clone(),
                nodes,
                node_pool: Vec::new(),
                tick: 0,
                max_nodes: usize::MAX,
            },
            journal: Arc::clone(&self.journal_overlay),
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
        let journal_ranges: Vec<Range<u64>> = if self.journal_overlay.is_empty() {
            Vec::new()
        } else {
            let mut jr: Vec<Range<u64>> = Vec::new();
            let bound = chunks.start.min(committed)..chunks.end.min(committed);
            for (&idx, _) in self.journal_overlay.range(bound) {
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
            } else if index >= committed && !self.journal_overlay.contains_key(&index) {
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
        self.load_chunks_with(device, offset / block_size..end.div_ceil(block_size), no_fill)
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
            self.dirty_buf.clear();
            self.dirty_free.clear();
            if self.dirty_buf.capacity() > 16 << 20 {
                self.dirty_buf.shrink_to(16 << 20);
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
            self.load_chunks(device, held.clone()).await?;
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
                .visit(device, held.clone(), |(level, index), _| {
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
            for (&index, _) in self.journal_overlay.range(held) {
                discarded.push(index..index + 1);
            }
        }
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

    /// Attempts to plan a small, in-place commit as a single delta-journal extent without touching
    /// the radix tree (block device format v3, storage ratchet >= 4).
    ///
    /// Returns `Ok(None)` without minting any extent if the commit is ineligible (format < 3,
    /// resize/cut, discards, too many dirty blocks or disjoint runs, or exceeding the v3 Root
    /// journal budget), in which case the caller falls back to [`Pages::plan`] to checkpoint.
    pub fn plan_journal(
        &mut self,
        mut mint: impl FnMut() -> Result<ExtentId, Error>,
        max_blocks: u32,
        format_version: u32,
    ) -> Result<Option<JournalPlan>, Error> {
        if format_version < 3
            || self.size != self.committed.size
            || self.cut < self.tree.counts[0]
            || !self.holes.is_empty()
            || self.dirty.is_empty()
        {
            return Ok(None);
        }
        let n = self.dirty.len();
        if n > MAX_JOURNAL_BLOCKS_PER_ENTRY as usize || n > max_blocks as usize {
            return Ok(None);
        }
        // Single pass over `self.dirty`: coalesce ascending disjoint runs, count overwritten
        // blocks per existing journal entry on the stack (`MAX_JOURNAL_ENTRIES = 64`), and detect
        // whether `self.dirty_buf[..n * bs]` already holds the blocks in exact ascending chunk
        // order so we can send `&self.dirty_buf[..n * bs]` zero-copy without copying into
        // `plan_data`.
        let bs = self.block_size();
        let mut runs: Vec<JournalRun> = Vec::with_capacity(4);
        let mut decrements = [0u32; MAX_JOURNAL_ENTRIES];
        let mut any_cancelled = false;
        let mut contiguous_dirty_buf = true;
        let mut expected_off = 0usize;
        for (&chunk, &off) in &self.dirty {
            debug_assert!(chunk < self.tree.counts[0]);
            if off != expected_off {
                contiguous_dirty_buf = false;
            }
            expected_off += bs;
            match runs.last_mut() {
                Some(last)
                    if last.chunk_start + u64::from(last.blocks) == chunk
                        && last.blocks < u16::MAX =>
                {
                    last.blocks += 1;
                }
                _ => runs.push(JournalRun { chunk_start: chunk, blocks: 1 }),
            }
            if let Some(&old_idx) = self.journal_owner.get(&chunk) {
                decrements[old_idx] += 1;
                if decrements[old_idx] == self.journal_live[old_idx] {
                    any_cancelled = true;
                }
            }
        }
        if runs.len() > MAX_JOURNAL_RUNS_PER_ENTRY {
            return Ok(None);
        }
        let candidate_entry_bytes =
            JournalEntry::HEADER_BYTES + runs.len() * JournalEntry::RUN_BYTES;
        let (cancelled_mask, dead) = if !any_cancelled {
            let next_blocks = self.journal_blocks + n as u32;
            let next_bytes = self.journal_bytes + candidate_entry_bytes;
            if self.journal.len() + 1 > MAX_JOURNAL_ENTRIES
                || next_blocks > MAX_JOURNAL_TOTAL_BLOCKS
                || next_bytes > MAX_JOURNAL_BYTES
            {
                return Ok(None);
            }
            (0u64, Vec::new())
        } else {
            let mut cancelled_mask = 0u64;
            let mut kept_entries = 0usize;
            let mut dead = Vec::new();
            let mut next_blocks: u32 = n as u32;
            let mut next_bytes: usize = 4 + candidate_entry_bytes;
            for (idx, entry) in self.journal.iter().enumerate() {
                let dec = decrements[idx];
                if self.journal_live[idx] == dec {
                    // Never retire an unverified decoded journal extent without checking
                    // disjointness in `Pages::plan` (review 453 #2897).
                    if self.unverified_journal.contains(&entry.extent) {
                        return Ok(None);
                    }
                    cancelled_mask |= 1u64 << idx;
                    dead.push(entry.extent);
                } else {
                    kept_entries += 1;
                    next_blocks += entry.total_blocks();
                    next_bytes += entry.encoded_bytes();
                }
            }
            if kept_entries + 1 > MAX_JOURNAL_ENTRIES
                || next_blocks > MAX_JOURNAL_TOTAL_BLOCKS
                || next_bytes > MAX_JOURNAL_BYTES
            {
                return Ok(None);
            }
            (cancelled_mask, dead)
        };
        /// Minimum data blocks in a delta-journal extent before attaching a trailing 1-block
        /// owners table for zero-copy radix-tree promotion: smaller 1-3 block commits (such as
        /// single-page SQLite updates) would otherwise suffer 33-100% trailer space overhead and
        /// fragment into tiny permanent extents instead of coalescing tightly at checkpoint.
        const MIN_PROMOTE_JOURNAL_BLOCKS: usize = 4;

        let extent = mint()?;
        let entry = JournalEntry { extent, runs };
        let owner_len = (n >= MIN_PROMOTE_JOURNAL_BLOCKS)
            .then(|| format::owner_bytes(n as u32, bs))
            .flatten()
            .filter(|&ob| n + ob / bs <= max_blocks as usize);
        let has_owners = owner_len.is_some();
        let data_bytes = n * bs;
        let total_bytes = data_bytes + owner_len.unwrap_or(0);
        let data_in_dirty_buf = contiguous_dirty_buf
            && total_bytes <= TRANSFER_PIECE
            && self.dirty_buf.len() >= data_bytes;
        let mut data = std::mem::take(&mut self.plan_data);
        data.clear();
        let mut changed = if self.region.is_some() { Vec::with_capacity(n) } else { Vec::new() };
        if data_in_dirty_buf {
            if self.region.is_some() {
                changed.extend(self.dirty.keys().copied());
            }
            if let Some(ob) = owner_len {
                data.reserve(ob);
                format::encode_chunk_owners_into(
                    self.dirty.keys().copied(),
                    bs,
                    format_version,
                    &mut data,
                );
            }
        } else {
            data.reserve(total_bytes);
            for (&chunk, &off) in &self.dirty {
                if self.region.is_some() {
                    changed.push(chunk);
                }
                data.extend_from_slice(&self.dirty_buf[off..off + bs]);
            }
            if has_owners {
                format::encode_chunk_owners_into(
                    self.dirty.keys().copied(),
                    bs,
                    format_version,
                    &mut data,
                );
            }
        }
        Ok(Some(JournalPlan {
            data,
            dirty_buf_len: if data_in_dirty_buf { data_bytes } else { 0 },
            extent,
            entry,
            cancelled_mask,
            changed,
            dead,
            has_owners,
        }))
    }

    /// Commits a written [`JournalPlan`] into in-memory state, refreshing the delta-journal
    /// overlay, hot chunk cache, and mapped window staleness.
    pub fn apply_journal(&mut self, plan: JournalPlan) {
        let JournalPlan {
            mut data,
            extent,
            entry,
            cancelled_mask,
            changed: placed_chunks,
            dead,
            has_owners,
            ..
        } = plan;
        data.clear();
        if data.capacity() > 16 << 20 {
            data.shrink_to(16 << 20);
        }
        self.plan_data = data;
        for dead_ext in &dead {
            self.journal_owned.remove(dead_ext);
            self.owners.remove(dead_ext);
        }
        if has_owners {
            self.journal_owned.insert(extent);
        }
        let blocks = entry.total_blocks();
        let entry_bytes = entry.encoded_bytes();
        if cancelled_mask != 0 {
            // Incrementally compact `self.journal` and `self.journal_live` in place and remap
            // `self.journal_owner` without cloning remaining `JournalEntry`s or rebuilding
            // `self.journal_overlay`.
            let mut remap = [usize::MAX; MAX_JOURNAL_ENTRIES];
            let mut new_blocks = 0u32;
            let mut new_bytes = 4usize;
            let mut write_i = 0usize;
            let old_len = self.journal.len();
            for old_i in 0..old_len {
                if (cancelled_mask & (1u64 << old_i)) == 0 {
                    remap[old_i] = write_i;
                    if write_i != old_i {
                        self.journal.swap(write_i, old_i);
                        self.journal_live[write_i] = self.journal_live[old_i];
                    }
                    new_blocks += self.journal[write_i].total_blocks();
                    new_bytes += self.journal[write_i].encoded_bytes();
                    write_i += 1;
                }
            }
            self.journal.truncate(write_i);
            self.journal_live.truncate(write_i);
            for owner_idx in self.journal_owner.values_mut() {
                *owner_idx = remap[*owner_idx];
            }
            let idx = self.journal.len();
            self.journal_live.push(0);
            new_blocks += blocks;
            new_bytes += entry_bytes;
            let overlay = Arc::make_mut(&mut self.journal_overlay);
            let mut block_off = 0u32;
            for run in &entry.runs {
                for i in 0..u32::from(run.blocks) {
                    let chunk = run.chunk_start + u64::from(i);
                    if let Some(prev_idx) = self.journal_owner.insert(chunk, idx)
                        && prev_idx != usize::MAX
                    {
                        self.journal_live[prev_idx] -= 1;
                    }
                    self.journal_live[idx] += 1;
                    overlay.insert(chunk, Ref { extent: entry.extent, block: block_off, blocks });
                    block_off += 1;
                }
            }
            self.journal.push(entry);
            self.journal_blocks = new_blocks;
            self.journal_bytes = new_bytes;
            debug_assert!(self.journal_owner.values().all(|&i| i < self.journal.len()));
        } else {
            let idx = self.journal.len();
            self.journal_blocks += blocks;
            self.journal_bytes += entry_bytes;
            self.journal_live.push(0);
            let overlay = Arc::make_mut(&mut self.journal_overlay);
            let mut block_off = 0u32;
            for run in &entry.runs {
                for i in 0..u32::from(run.blocks) {
                    let chunk = run.chunk_start + u64::from(i);
                    if let Some(prev_idx) = self.journal_owner.insert(chunk, idx) {
                        self.journal_live[prev_idx] -= 1;
                    }
                    self.journal_live[idx] += 1;
                    overlay.insert(chunk, Ref { extent: entry.extent, block: block_off, blocks });
                    block_off += 1;
                }
            }
            self.journal.push(entry);
        }

        let bs = self.tree.block_size;
        let dirty = std::mem::take(&mut self.dirty);
        if !self.journal_cache.is_empty() && !dead.is_empty() {
            self.journal_cache.retain(|k, _| self.journal_overlay.contains_key(k));
        }
        if has_owners {
            // Self-owned delta-journal extents are promoted zero-copy into the radix tree at
            // checkpoint without reading `journal_cache`; skip per-flush 4 KiB heap copies, while
            // invalidating any stale cached entry from an earlier unowned journal extent.
            if !self.journal_cache.is_empty() {
                for &index in dirty.keys() {
                    self.journal_cache.remove(&index);
                }
            }
        } else {
            for (&index, &off) in &dirty {
                let src = &self.dirty_buf[off..off + bs];
                if let Some(existing) = self.journal_cache.get_mut(&index) {
                    existing.copy_from_slice(src);
                } else {
                    self.journal_cache.insert(index, src.to_vec().into_boxed_slice());
                }
            }
        }

        if self.region.is_some() {
            let mut changed: Vec<Range<u64>> = Vec::new();
            for index in placed_chunks {
                match changed.last_mut() {
                    Some(range) if range.end == index => range.end += 1,
                    _ => changed.push(index..index + 1),
                }
            }
            self.mark_stale(merged(changed));
            let n = self.tree.counts[0];
            for (index, off) in dirty {
                let kept =
                    self.recent.len() < REMAP_BATCH as usize || self.recent.contains_key(&index);
                if index < n && self.is_stale(index) && kept {
                    let src = &self.dirty_buf[off..off + bs];
                    if let Some(existing) = self.recent.get_mut(&index) {
                        existing.copy_from_slice(src);
                    } else {
                        self.recent.insert(index, src.to_vec().into_boxed_slice());
                    }
                }
            }
        }
        self.dirty_buf.clear();
        self.dirty_free.clear();
        if self.dirty_buf.capacity() > 16 << 20 {
            self.dirty_buf.shrink_to(16 << 20);
        }
    }

    /// Plans the commit of what changed since the last: the extents to write, whose IDs `mint`
    /// gives, at most `max_blocks` each, and what it makes of the tree. It reads the nodes it
    /// rewrites and those of what it leaves, the owners of the extents it leaves blocks of, and
    /// the live blocks of the extents the last commit left sparse, which it writes again. Any
    /// pending delta-journal entries are folded into the radix tree and retired.
    pub async fn plan(
        &mut self,
        device: &dyn Device,
        mut mint: impl FnMut() -> Result<ExtentId, Error>,
        max_blocks: u32,
        format_version: u32,
    ) -> Result<Plan, Error> {
        let (block_size, fanout) = (self.block_size(), self.tree.fanout);
        let n = chunks(self.size, block_size);
        let counts = level_counts(n, fanout);
        let height = counts.len() as u32 - 1;
        let old_counts = self.tree.counts.clone();
        let (old_n, old_height) = (old_counts[0], self.tree.height());
        assert!(self.cut <= old_n.min(n), "cut at {} of {old_n} and {n}", self.cut);
        let in_new = |(level, index): Place| {
            level <= height && index < counts.get(level as usize).copied().unwrap_or(0)
        };

        // Promote self-owned delta-journal extents (`journal_owned`, carrying valid owners
        // trailers and still >= 1/sparse_denom live) directly into the radix tree without
        // rewriting their data blocks; fold any remaining (older unowned or sparse) journal chunks
        // into `rewritten` before sparse compaction so newer journal bytes take precedence over
        // stale blocks in sparse radix-tree extents.
        enum RewrittenEntry {
            JournalCache,
            Recent,
            Owned(Box<[u8]>),
        }
        let mut promoted_extents: HashMap<ExtentId, u32> = HashMap::new();
        let mut promoted_owners: Vec<(ExtentId, Box<[Owner]>)> = Vec::new();
        let mut promoted_chunks: Vec<(u64, Ref)> = Vec::new();
        let mut rewritten: BTreeMap<u64, RewrittenEntry> = BTreeMap::new();
        if !self.journal.is_empty() {
            if !self.journal_owned.is_empty() {
                if self.cut == self.tree.counts[0] && self.holes.is_empty() {
                    // Common case: start from exact `self.journal_live` and subtract chunks
                    // overwritten by `self.dirty` without scanning `journal_overlay` or
                    // allocating a `HashMap`.
                    let mut live_by_idx = [0u32; MAX_JOURNAL_ENTRIES];
                    for (i, &l) in self.journal_live.iter().enumerate() {
                        live_by_idx[i] = l;
                    }
                    for &chunk in self.dirty.keys() {
                        if let Some(&idx) = self.journal_owner.get(&chunk) {
                            live_by_idx[idx] -= 1;
                        }
                    }
                    for (idx, entry) in self.journal.iter().enumerate() {
                        if self.journal_owned.contains(&entry.extent)
                            && !self.unverified_journal.contains(&entry.extent)
                        {
                            let live = live_by_idx[idx];
                            if live > 0
                                && (live as u64) * self.sparse_denom
                                    >= u64::from(entry.total_blocks()) + 1
                            {
                                promoted_extents.insert(entry.extent, live);
                                let mut ext_owners =
                                    Vec::with_capacity(entry.total_blocks() as usize);
                                for run in &entry.runs {
                                    for i in 0..u64::from(run.blocks) {
                                        ext_owners.push(Owner::new(0, run.chunk_start + i));
                                    }
                                }
                                promoted_owners.push((entry.extent, ext_owners.into_boxed_slice()));
                            }
                        }
                    }
                } else {
                    let mut live_per_ext: HashMap<ExtentId, u32> =
                        HashMap::with_capacity(self.journal.len());
                    for (&index, &at) in self.journal_overlay.iter() {
                        if index >= self.cut
                            || self.dirty.contains_key(&index)
                            || self.discarded(index)
                        {
                            continue;
                        }
                        if self.journal_owned.contains(&at.extent) {
                            *live_per_ext.entry(at.extent).or_insert(0) += 1;
                        }
                    }
                    for entry in &self.journal {
                        if self.journal_owned.contains(&entry.extent)
                            && !self.unverified_journal.contains(&entry.extent)
                        {
                            let live = live_per_ext.get(&entry.extent).copied().unwrap_or(0);
                            if live > 0
                                && (live as u64) * self.sparse_denom
                                    >= u64::from(entry.total_blocks()) + 1
                            {
                                promoted_extents.insert(entry.extent, live);
                                let mut ext_owners =
                                    Vec::with_capacity(entry.total_blocks() as usize);
                                for run in &entry.runs {
                                    for i in 0..u64::from(run.blocks) {
                                        ext_owners.push(Owner::new(0, run.chunk_start + i));
                                    }
                                }
                                promoted_owners.push((entry.extent, ext_owners.into_boxed_slice()));
                            }
                        }
                    }
                }
            }
            let mut journal_reads: Vec<(ExtentId, u32, u64)> = Vec::new();
            for (&index, &at) in self.journal_overlay.iter() {
                if index >= self.cut || self.dirty.contains_key(&index) || self.discarded(index) {
                    continue;
                }
                if promoted_extents.contains_key(&at.extent) {
                    promoted_chunks.push((index, at));
                    continue;
                }
                if self.journal_cache.contains_key(&index) {
                    rewritten.insert(index, RewrittenEntry::JournalCache);
                } else if self.recent.contains_key(&index) {
                    rewritten.insert(index, RewrittenEntry::Recent);
                } else if let Some(mapped) =
                    self.mapped(index * block_size as u64, block_size as u64)
                {
                    let mut chunk = vec![0; block_size].into_boxed_slice();
                    // SAFETY: `self.mapped` checked the window maps the chunk read-only, valid
                    // until `mark_stale` (which requires `&mut self`).
                    chunk
                        .copy_from_slice(unsafe { std::slice::from_raw_parts(mapped, block_size) });
                    rewritten.insert(index, RewrittenEntry::Owned(chunk));
                } else {
                    journal_reads.push((at.extent, at.block, index));
                }
            }
            if !journal_reads.is_empty() {
                journal_reads.sort_unstable_by_key(|&(extent, block, _)| (extent, block));
                let max_run = (TRANSFER_PIECE / block_size).max(1);
                let mut runs: Vec<(ExtentId, u32, Vec<u64>)> = Vec::new();
                for (extent, block, index) in journal_reads {
                    match runs.last_mut() {
                        Some((e, start, indices))
                            if *e == extent
                                && *start + indices.len() as u32 == block
                                && indices.len() < max_run =>
                        {
                            indices.push(index);
                        }
                        _ => runs.push((extent, block, vec![index])),
                    }
                }
                let mut fetches = futures::stream::iter(runs)
                    .map(|(extent, start, indices)| async move {
                        let bytes = read_bytes(
                            device,
                            extent,
                            u64::from(start) * block_size as u64,
                            indices.len() * block_size,
                        )
                        .await?;
                        Ok::<_, Error>((indices, bytes))
                    })
                    .buffered(READS_IN_FLIGHT);
                while let Some(fetched) = fetches.next().await {
                    let (indices, bytes) = fetched?;
                    for (i, index) in indices.into_iter().enumerate() {
                        let chunk =
                            bytes[i * block_size..(i + 1) * block_size].to_vec().into_boxed_slice();
                        rewritten.insert(index, RewrittenEntry::Owned(chunk));
                    }
                }
            }
        }
        let journal_rewritten_chunks = rewritten.len() as u64;

        // The chunks to write: those written, those folded from the delta journal, and the live
        // ones of the extents left sparse, whose live nodes are written again too; and those
        // discarded, holes. The written ones borrowed, not copied: a commit's data is copied once,
        // into the plan (TASK-583).
        let sparse_t0 = crate::Timer::start();
        let mut forced = BTreeSet::new();
        if !self.committed.sparse.is_empty() || !self.pending_sparse.is_empty() {
            let mut sparse_extents: Vec<(ExtentId, u32)> =
                Vec::with_capacity(self.committed.sparse.len() + self.pending_sparse.len());
            sparse_extents.extend_from_slice(&self.committed.sparse);
            for &entry in &self.pending_sparse {
                if !sparse_extents.iter().any(|&(e, _)| e == entry.0) {
                    sparse_extents.push(entry);
                }
            }
            self.owners.load(device, block_size, sparse_extents.iter().copied()).await?;
            let sparse_owned: Vec<(ExtentId, u32, Place)> = sparse_extents
                .iter()
                .flat_map(|(extent, _)| {
                    let owners = self.owners.get(extent);
                    (0..)
                        .zip(owners.iter())
                        .map(|(block, owner)| (*extent, block, (owner.level(), owner.index())))
                })
                .collect();
            let places: Vec<Place> = sparse_owned.iter().map(|(_, _, place)| *place).collect();
            let found = self.tree.lookup(device, &places).await?;
            let mut sparse_reads: Vec<(ExtentId, u32, u64)> = Vec::new();
            for ((extent, block, (level, index)), at) in sparse_owned.into_iter().zip(found) {
                let live = at.is_some_and(|at| at.extent == extent && at.block == block);
                if !live {
                    continue;
                }
                if level == 0 {
                    if index < self.cut
                        && !self.dirty.contains_key(&index)
                        && !self.discarded(index)
                        && promoted_chunks.binary_search_by_key(&index, |&(c, _)| c).is_err()
                        && !rewritten.contains_key(&index)
                    {
                        if self.recent.contains_key(&index) {
                            rewritten.insert(index, RewrittenEntry::Recent);
                        } else if let Some(mapped) =
                            self.mapped(index * block_size as u64, block_size as u64)
                        {
                            let mut chunk = vec![0; block_size].into_boxed_slice();
                            // SAFETY: `self.mapped` checked the window maps the chunk read-only,
                            // valid until `mark_stale` (which requires `&mut self`).
                            chunk.copy_from_slice(unsafe {
                                std::slice::from_raw_parts(mapped, block_size)
                            });
                            rewritten.insert(index, RewrittenEntry::Owned(chunk));
                        } else {
                            sparse_reads.push((extent, block, index));
                        }
                    }
                } else if in_new((level, index)) {
                    forced.insert((level, index));
                }
            }
            if !sparse_reads.is_empty() {
                // Coalesce contiguous live blocks within each sparse extent and read concurrently.
                let max_run = (TRANSFER_PIECE / block_size).max(1);
                let mut runs: Vec<(ExtentId, u32, Vec<u64>)> = Vec::new();
                for (extent, block, index) in sparse_reads {
                    match runs.last_mut() {
                        Some((e, start, indices))
                            if *e == extent
                                && *start + indices.len() as u32 == block
                                && indices.len() < max_run =>
                        {
                            indices.push(index);
                        }
                        _ => runs.push((extent, block, vec![index])),
                    }
                }
                let mut fetches = futures::stream::iter(runs)
                    .map(|(extent, start, indices)| async move {
                        let bytes = read_bytes(
                            device,
                            extent,
                            u64::from(start) * block_size as u64,
                            indices.len() * block_size,
                        )
                        .await?;
                        Ok::<_, Error>((indices, bytes))
                    })
                    .buffered(READS_IN_FLIGHT);
                while let Some(fetched) = fetches.next().await {
                    let (indices, bytes) = fetched?;
                    for (i, index) in indices.into_iter().enumerate() {
                        let chunk =
                            bytes[i * block_size..(i + 1) * block_size].to_vec().into_boxed_slice();
                        rewritten.insert(index, RewrittenEntry::Owned(chunk));
                    }
                }
            }
        }
        let sparse_chunks = (rewritten.len() as u64).saturating_sub(journal_rewritten_chunks);
        let plan_sparse_ns = sparse_t0.elapsed_ns();
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.written.clear();
        scratch.written.reserve(self.dirty.len() + rewritten.len());
        for (&index, &off) in &self.dirty {
            scratch.written.push((index, ChunkSource::Dirty(off)));
        }
        let mut rewritten_chunks: Vec<Box<[u8]>> = Vec::new();
        let mut needs_sort = false;
        if !rewritten.is_empty() {
            needs_sort = true;
            for (index, entry) in rewritten {
                let src = match entry {
                    RewrittenEntry::JournalCache => ChunkSource::JournalCache,
                    RewrittenEntry::Recent => ChunkSource::Recent,
                    RewrittenEntry::Owned(chunk) => {
                        let idx = rewritten_chunks.len();
                        rewritten_chunks.push(chunk);
                        ChunkSource::Rewritten(idx)
                    }
                };
                scratch.written.push((index, src));
            }
        }
        if needs_sort {
            scratch.written.sort_unstable_by_key(|&(index, _)| index);
        }

        // The nodes to write: above each chunk written, above each punched hole range in O(tree
        // nodes) without expanding holes per page (board 2564 / TASK-584 AC2), along the end's
        // path if the tree's shape changed, above chunks the last commit had that are cut, and the
        // live nodes of sparse extents, with what is above them. Built level by level from unique
        // indices so large discards never materialize duplicate ancestor paths (review 299).
        scratch.rebuilt.clear();
        scratch.level_cur.clear();
        for &(index, _) in &scratch.written {
            let parent = index / fanout;
            if scratch.level_cur.last().copied() != Some(parent) {
                scratch.level_cur.push(parent);
            }
        }
        for &(index, _) in &promoted_chunks {
            let parent = index / fanout;
            if scratch.level_cur.last().copied() != Some(parent) {
                scratch.level_cur.push(parent);
            }
        }
        for range in &self.holes {
            debug_assert!(!range.is_empty() && range.end <= self.cut);
            let first_leaf = range.start / fanout;
            let last_leaf = (range.end - 1) / fanout;
            scratch.level_cur.extend(first_leaf..=last_leaf);
        }
        if n > 0 && (n != old_n || height != old_height || self.cut < old_n) {
            scratch.level_cur.push((n - 1) / fanout);
        }
        scratch.left.clear();
        if self.cut < old_n {
            self.tree
                .visit(device, self.cut..u64::MAX, |place @ (level, index), _| {
                    if !in_new(place) || level == 0 {
                        scratch.left.push(place);
                    }
                    if level == 0 && index < n {
                        scratch.level_cur.push(index / fanout);
                    }
                })
                .await?;
        }
        let mut forced_iter = forced.into_iter().peekable();
        for level in 1..=height {
            while let Some((_, idx)) = forced_iter.next_if(|&(l, _)| l == level) {
                scratch.level_cur.push(idx);
            }
            // A tree grown taller keeps its old top as the first node of its level: the nodes above
            // it, new, name it. Grown by a level, the end's path holds them; by more, it need not.
            if level == old_height + 1 && old_height > 0 {
                scratch.level_cur.push(0);
            }
            scratch.level_cur.sort_unstable();
            scratch.level_cur.dedup();
            scratch.level_next.clear();
            for &idx in &scratch.level_cur {
                scratch.rebuilt.push((level, idx));
                let parent = idx / fanout;
                if scratch.level_next.last().copied() != Some(parent) {
                    scratch.level_next.push(parent);
                }
            }
            std::mem::swap(&mut scratch.level_cur, &mut scratch.level_next);
        }

        // What the commit replaces or leaves: everything it writes, the chunks cut, and the nodes
        // rewritten (punched hole ranges are accounted directly from their level-1 nodes below so
        // `left`, `parents`, and `touched` stay O(tree nodes + extents), board 2564 / TASK-584).
        scratch.left.extend(scratch.written.iter().map(|&(index, _)| (0, index)));
        scratch.left.extend(promoted_chunks.iter().map(|&(index, _)| (0, index)));
        scratch.left.extend(scratch.rebuilt.iter().copied());
        scratch.left.sort_unstable();
        scratch.left.dedup();
        scratch.parents.clear();
        scratch.parents.reserve(scratch.left.len() + scratch.rebuilt.len());
        for &place in &scratch.left {
            scratch.parents.push(self.tree.parent(place));
        }
        scratch.parents.extend(scratch.rebuilt.iter().copied());
        self.tree.load(device, scratch.parents.iter().copied()).await?;

        // The extents it leaves blocks of, and how many of their blocks live on after it: when an
        // extent's exact live count is tracked in `self.live_counts`, subtract the blocks released
        // in O(1); otherwise fall back to scanning its owners in the tree once and cache the result
        // on `apply`. Coalesce per-extent directly in `touched_map` so large hole punches stay
        // O(distinct extents) rather than O(punched chunks).
        let old_has =
            |(level, index): Place| level <= old_height && index < old_counts[level as usize];
        scratch.touched_map.clear();
        for &place in &scratch.left {
            if let Some(at) = self.tree.at(place) {
                scratch
                    .touched_map
                    .entry(at.extent)
                    .and_modify(|(_, count)| *count += 1)
                    .or_insert((at.blocks, 1));
            }
        }
        for range in &self.holes {
            let first_leaf = range.start / fanout;
            let last_leaf = (range.end - 1) / fanout;
            for leaf in first_leaf..=last_leaf {
                if !old_has((1, leaf)) {
                    continue;
                }
                let Some((_, node)) = self.tree.nodes.get(&(1, leaf)) else {
                    continue;
                };
                if node.is_empty() {
                    continue;
                }
                let leaf_start = leaf * fanout;
                let slot_start = range.start.saturating_sub(leaf_start) as usize;
                let slot_end =
                    range.end.min(leaf_start + fanout).saturating_sub(leaf_start) as usize;
                for slot in slot_start..slot_end {
                    if let Some(at) = node.get(slot) {
                        scratch
                            .touched_map
                            .entry(at.extent)
                            .and_modify(|(_, count)| *count += 1)
                            .or_insert((at.blocks, 1));
                    }
                }
            }
        }
        scratch.touched.clear();
        scratch.touched.reserve(scratch.touched_map.len());
        for (extent, (blocks, count)) in scratch.touched_map.drain() {
            scratch.touched.push((extent, blocks, count));
        }
        scratch.touched.sort_unstable_by_key(|&(extent, _, _)| extent);

        scratch.live_rem.clear();
        scratch.live_rem.reserve(scratch.touched.len());
        scratch.uncached.clear();
        for &(extent, blocks, released_n) in &scratch.touched {
            if let Some(&prev_live) = self.live_counts.get(&extent) {
                let remaining = prev_live.checked_sub(released_n).with_context(|| {
                    format!(
                        "corrupt tree metadata for {extent:?}: released {released_n} blocks \
                         exceeds {prev_live} live blocks"
                    )
                })?;
                scratch.live_rem.push(remaining);
            } else {
                scratch.live_rem.push(0);
                scratch.uncached.push((extent, blocks));
            }
        }
        if !scratch.uncached.is_empty() {
            // Bound in-flight decoded owner trailers and survivor lookups so cold discards over
            // large committed ranges stay O(tree nodes) in heap memory instead of holding every
            // extent's owners simultaneously (board 2564, review 498 #3124, review 499 #3128).
            const OWNER_READ_BLOCKS: u64 = 4096;
            const OWNER_STREAM_BLOCKS: usize = 2048;
            const SURVIVOR_LOOKUP_BATCH: usize = 512;
            let rebuilt_set: BTreeSet<Place> = scratch.rebuilt.iter().copied().collect();
            let mut cursor = 0usize;
            let mut survivors: Vec<(ExtentId, u32, Place)> =
                Vec::with_capacity(SURVIVOR_LOOKUP_BATCH);
            let mut places: Vec<Place> = Vec::with_capacity(SURVIVOR_LOOKUP_BATCH);
            let flush_survivors = async |tree: &mut Tree,
                                         survivors: &mut Vec<(ExtentId, u32, Place)>,
                                         places: &mut Vec<Place>,
                                         touched: &[(ExtentId, u32, u32)],
                                         live_rem: &mut [u32]|
                   -> Result<(), Error> {
                if places.is_empty() {
                    return Ok(());
                }
                let found = tree.lookup_keeping(device, places, &rebuilt_set).await?;
                for ((extent, block, _), at) in survivors.iter().zip(found) {
                    if at.is_some_and(|at| at.extent == *extent && at.block == *block)
                        && let Ok(idx) = touched.binary_search_by_key(extent, |&(e, _, _)| e)
                    {
                        live_rem[idx] += 1;
                    }
                }
                survivors.clear();
                places.clear();
                Ok(())
            };
            while cursor < scratch.uncached.len() {
                let (first_extent, first_blocks) = scratch.uncached[cursor];
                if u64::from(first_blocks) > OWNER_READ_BLOCKS {
                    // Oversized extent (e.g. `max_extent_blocks = 32768`): stream its owner
                    // trailer in block-aligned chunks without ever holding the whole trailer or
                    // more than `SURVIVOR_LOOKUP_BATCH` survivors at once (review 499 #3128).
                    cursor += 1;
                    if self.owners.contains(&first_extent) {
                        let cached_len = self.owners.get(&first_extent).len();
                        let mut offset = 0usize;
                        while offset < cached_len {
                            let end = (offset + SURVIVOR_LOOKUP_BATCH).min(cached_len);
                            let owners = &self.owners.get(&first_extent)[offset..end];
                            for (i, owner) in owners.iter().enumerate() {
                                let block = (offset + i) as u32;
                                let place = (owner.level(), owner.index());
                                if scratch.left.binary_search(&place).is_err()
                                    && !(place.0 == 0 && self.discarded(place.1))
                                {
                                    survivors.push((first_extent, block, place));
                                    places.push(place);
                                }
                            }
                            flush_survivors(
                                &mut self.tree,
                                &mut survivors,
                                &mut places,
                                &scratch.touched,
                                &mut scratch.live_rem,
                            )
                            .await?;
                            offset = end;
                        }
                    } else {
                        let total_bytes = format::owner_bytes(first_blocks, block_size)
                            .with_context(|| {
                                format!(
                                    "unbounded owners list for {first_extent:?}: \
                                     {first_blocks} blocks of {block_size} bytes"
                                )
                            })?;
                        let base_offset =
                            u64::from(first_blocks).checked_mul(block_size as u64).with_context(
                                || format!("owners offset overflow for {first_extent:?}"),
                            )?;
                        let chunk_bytes = OWNER_STREAM_BLOCKS
                            .saturating_mul(format::OWNER_BYTES)
                            .div_ceil(block_size)
                            .max(1)
                            .saturating_mul(block_size);
                        let mut byte_off = 0usize;
                        let mut block_idx = 0u32;
                        let mut carry = [0u8; format::OWNER_BYTES];
                        let mut carry_len = 0usize;
                        while byte_off < total_bytes {
                            let read_len = (total_bytes - byte_off).min(chunk_bytes);
                            let read_off =
                                base_offset.checked_add(byte_off as u64).with_context(|| {
                                    format!("owners chunk offset overflow for {first_extent:?}")
                                })?;
                            let bytes =
                                read_bytes(device, first_extent, read_off, read_len).await?;
                            let mut slice: &[u8] = &bytes;
                            if byte_off == 0 {
                                format::check_owners_header(slice, first_blocks)
                                    .with_context(|| format!("the owners of {first_extent:?}"))?;
                                slice = slice.get(format::OWNERS_HEADER..).with_context(|| {
                                    format!("the owners of {first_extent:?}: list ends early")
                                })?;
                            }
                            if carry_len > 0 && block_idx < first_blocks {
                                let take = (format::OWNER_BYTES - carry_len).min(slice.len());
                                carry[carry_len..carry_len + take].copy_from_slice(&slice[..take]);
                                carry_len += take;
                                slice = &slice[take..];
                                if carry_len == format::OWNER_BYTES {
                                    let owner = Owner::from_le_bytes(carry);
                                    let place = (owner.level(), owner.index());
                                    if scratch.left.binary_search(&place).is_err()
                                        && !(place.0 == 0 && self.discarded(place.1))
                                    {
                                        survivors.push((first_extent, block_idx, place));
                                        places.push(place);
                                    }
                                    block_idx += 1;
                                    carry_len = 0;
                                    if places.len() >= SURVIVOR_LOOKUP_BATCH {
                                        flush_survivors(
                                            &mut self.tree,
                                            &mut survivors,
                                            &mut places,
                                            &scratch.touched,
                                            &mut scratch.live_rem,
                                        )
                                        .await?;
                                    }
                                }
                            }
                            while block_idx < first_blocks && slice.len() >= format::OWNER_BYTES {
                                let (head, rest) = slice.split_at(format::OWNER_BYTES);
                                let raw: [u8; format::OWNER_BYTES] = head.try_into().unwrap();
                                let owner = Owner::from_le_bytes(raw);
                                let place = (owner.level(), owner.index());
                                if scratch.left.binary_search(&place).is_err()
                                    && !(place.0 == 0 && self.discarded(place.1))
                                {
                                    survivors.push((first_extent, block_idx, place));
                                    places.push(place);
                                }
                                block_idx += 1;
                                slice = rest;
                                if places.len() >= SURVIVOR_LOOKUP_BATCH {
                                    flush_survivors(
                                        &mut self.tree,
                                        &mut survivors,
                                        &mut places,
                                        &scratch.touched,
                                        &mut scratch.live_rem,
                                    )
                                    .await?;
                                }
                            }
                            if block_idx < first_blocks && !slice.is_empty() {
                                carry[..slice.len()].copy_from_slice(slice);
                                carry_len = slice.len();
                            }
                            flush_survivors(
                                &mut self.tree,
                                &mut survivors,
                                &mut places,
                                &scratch.touched,
                                &mut scratch.live_rem,
                            )
                            .await?;
                            byte_off += read_len;
                        }
                        ensure!(
                            block_idx == first_blocks,
                            "the owners of {first_extent:?}: list ends early"
                        );
                    }
                    continue;
                }
                let start = cursor;
                let mut batch_blocks = 0u64;
                while cursor < scratch.uncached.len() {
                    let blocks = u64::from(scratch.uncached[cursor].1);
                    if blocks > OWNER_READ_BLOCKS || batch_blocks + blocks > OWNER_READ_BLOCKS {
                        break;
                    }
                    batch_blocks += blocks;
                    cursor += 1;
                }
                let batch = &scratch.uncached[start..cursor];
                let missing: Vec<(ExtentId, u32)> = batch
                    .iter()
                    .copied()
                    .filter(|(extent, _)| !self.owners.contains(extent))
                    .collect();
                let fetched = if missing.is_empty() {
                    HashMap::new()
                } else {
                    read_all_owners(device, missing, block_size).await?
                };
                survivors.clear();
                places.clear();
                for &(extent, _) in batch {
                    let owners_len = fetched
                        .get(&extent)
                        .map_or_else(|| self.owners.get(&extent).len(), Vec::len);
                    let mut offset = 0usize;
                    while offset < owners_len {
                        let end = (offset + SURVIVOR_LOOKUP_BATCH).min(owners_len);
                        let owners: &[Owner] = fetched
                            .get(&extent)
                            .map(Vec::as_slice)
                            .unwrap_or_else(|| self.owners.get(&extent));
                        for (i, owner) in owners[offset..end].iter().enumerate() {
                            let block = (offset + i) as u32;
                            let place = (owner.level(), owner.index());
                            if scratch.left.binary_search(&place).is_err()
                                && !(place.0 == 0 && self.discarded(place.1))
                            {
                                survivors.push((extent, block, place));
                                places.push(place);
                            }
                        }
                        if places.len() >= SURVIVOR_LOOKUP_BATCH {
                            flush_survivors(
                                &mut self.tree,
                                &mut survivors,
                                &mut places,
                                &scratch.touched,
                                &mut scratch.live_rem,
                            )
                            .await?;
                        }
                        offset = end;
                    }
                }
                flush_survivors(
                    &mut self.tree,
                    &mut survivors,
                    &mut places,
                    &scratch.touched,
                    &mut scratch.live_rem,
                )
                .await?;
                // Cache owners only for extents that still have live blocks so dead extents'
                // trailers drop at the end of each batch instead of accumulating in `self.owners`.
                let mut inserted = false;
                for (extent, owners) in fetched {
                    let still_live = scratch
                        .touched
                        .binary_search_by_key(&extent, |&(e, _, _)| e)
                        .is_ok_and(|idx| scratch.live_rem[idx] > 0);
                    if still_live {
                        self.owners.insert_untrimmed(extent, owners.into_boxed_slice());
                        inserted = true;
                    }
                }
                if inserted {
                    self.owners.trim(&BTreeSet::new());
                }
            }
        }
        let mut dead = Vec::new();
        let mut sparse = Vec::new();
        let mut live_updates = Vec::with_capacity(scratch.touched.len());
        for (&(extent, blocks, _), &remaining) in
            scratch.touched.iter().zip(scratch.live_rem.iter())
        {
            live_updates.push((extent, remaining));
            match remaining {
                0 => dead.push(extent),
                live if (live as u64) * self.sparse_denom < blocks as u64 => {
                    sparse.push((extent, blocks));
                }
                _ => {}
            }
        }
        let overflow_sparse =
            if sparse.len() > SPARSE_KEPT { sparse.split_off(SPARSE_KEPT) } else { Vec::new() };
        // Every retired delta-journal extent is unreferenced once this checkpoint root commits —
        // verify decoded journal extents are strictly disjoint from the entire committed radix
        // tree before marking them dead (review 453 #2897, review 458 #2918).
        if !self.journal.is_empty() {
            self.verify_unverified_journal_disjoint(device).await?;
            for entry in &self.journal {
                if let Some(&live) = promoted_extents.get(&entry.extent) {
                    live_updates.push((entry.extent, live));
                    continue;
                }
                if let Ok(idx) = scratch.touched.binary_search_by_key(&entry.extent, |&(e, _, _)| e)
                {
                    let rem = scratch.live_rem[idx];
                    ensure!(
                        rem == 0,
                        "corrupt root: delta-journal extent {:?} still has {rem} live block(s) in \
                         radix tree",
                        entry.extent
                    );
                    // Already pushed to `dead` from `scratch.touched`; avoid duplicate free.
                    continue;
                }
                ensure!(
                    self.tree.top.is_none_or(|top| top.extent != entry.extent),
                    "corrupt root: delta-journal extent {:?} aliases tree.top",
                    entry.extent
                );
                ensure!(
                    !self.committed.sparse.iter().any(|&(e, _)| e == entry.extent)
                        && !self.pending_sparse.iter().any(|&(e, _)| e == entry.extent),
                    "corrupt root: delta-journal extent {:?} aliases tree.sparse",
                    entry.extent
                );
                dead.push(entry.extent);
            }
        }

        // Where each block goes: level-0 data chunks in their own extents, and level>=1 radix-tree
        // nodes in separate extents, each of at most `max_blocks` followed by its owners. Tree
        // nodes die on the very next commit; separating them keeps small data-chunk extents from
        // dropping below 50% live and triggering sparse read-back/rewrite ping-pong.
        let max_blocks = max_blocks as usize;
        let chunks_written = scratch.written.len();
        let chunk_extents = chunks_written.div_ceil(max_blocks);
        let mut extents: Vec<(ExtentId, u32)> =
            Vec::with_capacity(chunk_extents + scratch.rebuilt.len().div_ceil(max_blocks));
        for extent in 0..chunk_extents {
            extents.push((mint()?, (chunks_written - extent * max_blocks).min(max_blocks) as u32));
        }
        let est_nodes = if chunks_written == 0 {
            0
        } else {
            (chunks_written.div_ceil(fanout as usize) + height as usize).min(scratch.rebuilt.len())
        };
        let mut data = std::mem::take(&mut self.plan_data);
        data.clear();
        data.reserve((chunks_written + est_nodes) * block_size);
        let mut owners = std::mem::take(&mut self.plan_owners);
        owners.clear();
        owners.reserve(chunks_written + est_nodes);
        scratch.chunk_refs.clear();
        scratch.chunk_refs.reserve(chunks_written + promoted_chunks.len());
        let mut changed_ranges: Vec<Range<u64>> = Vec::with_capacity(self.holes.len());
        for (next, &(index, src)) in scratch.written.iter().enumerate() {
            match changed_ranges.last_mut() {
                Some(range) if range.end == index => range.end += 1,
                _ => changed_ranges.push(index..index + 1),
            }
            let slice: &[u8] = match src {
                ChunkSource::Dirty(off) => &self.dirty_buf[off..off + block_size],
                ChunkSource::JournalCache => &self.journal_cache[&index],
                ChunkSource::Recent => &self.recent[&index],
                ChunkSource::Rewritten(idx) => &rewritten_chunks[idx],
            };
            data.extend_from_slice(slice);
            let (extent, blocks) = extents[next / max_blocks];
            scratch
                .chunk_refs
                .push((index, Ref { extent, block: (next % max_blocks) as u32, blocks }));
            owners.push(Owner::new(0, index));
        }
        if !promoted_chunks.is_empty() {
            let had_written = !scratch.chunk_refs.is_empty();
            scratch.chunk_refs.extend(promoted_chunks);
            if had_written {
                scratch.chunk_refs.sort_unstable_by_key(|&(index, _)| index);
            }
        }
        if !self.holes.is_empty() {
            changed_ranges.extend(self.holes.iter().cloned());
            changed_ranges = merged(changed_ranges);
        }

        // Rebuild affected tree nodes bottom-up in a single pass: copy each cached encoded 4 KiB
        // node into a pooled buffer and patch only changed slots in place via monotonic cursors,
        // avoiding BTreeMap/HashMap allocations and full 170-slot re-encoding (board 15419).
        const PLACEHOLDER_REF: Ref = Ref { extent: ExtentId::new(0, 0), block: 0, blocks: 1 };
        let cut = self.cut;
        let old_top = self.tree.top;
        let tree_nodes = &self.tree.nodes;
        let pool_cap = self.tree.max_nodes.min(MAX_NODE_POOL);
        let node_pool = &mut self.tree.node_pool;
        scratch.rebuilt_nodes.clear();
        scratch.rebuilt_nodes.reserve(scratch.rebuilt.len());
        scratch.patches.clear();
        let mut held_nodes: Vec<(Place, Node, Range<usize>)> = Vec::new();
        let mut empty_nodes: Vec<Place> = Vec::new();
        let mut chunk_cursor = 0usize;
        let mut hole_cursor = 0usize;
        let mut child_cursor = 0usize;
        for &(level, index) in &scratch.rebuilt {
            let start = index * fanout;
            let end = ((index + 1) * fanout).min(counts[level as usize - 1]);
            let child_count = (end - start) as usize;
            if level == 1 {
                while hole_cursor < self.holes.len() && self.holes[hole_cursor].end <= start {
                    hole_cursor += 1;
                }
                while chunk_cursor < scratch.chunk_refs.len()
                    && scratch.chunk_refs[chunk_cursor].0 < start
                {
                    chunk_cursor += 1;
                }
                let no_writes_here = chunk_cursor >= scratch.chunk_refs.len()
                    || scratch.chunk_refs[chunk_cursor].0 >= end;
                let wholly_cleared = cut <= start
                    || self
                        .holes
                        .get(hole_cursor)
                        .is_some_and(|h| h.start <= start && h.end >= end);
                if no_writes_here && wholly_cleared {
                    scratch.rebuilt_nodes.push(((level, index), None));
                    empty_nodes.push((level, index));
                    continue;
                }
            }
            let mut node = match tree_nodes.get(&(level, index)) {
                Some((_, existing)) if old_has((level, index)) => existing.clone_pooled(node_pool),
                _ => Node::empty(block_size, level, index, format_version, node_pool),
            };
            if child_count < fanout as usize {
                node.clear_range(child_count..fanout as usize);
            }
            if level == 1 && cut < end {
                let cut_slot = cut.saturating_sub(start) as usize;
                if cut_slot < child_count {
                    node.clear_range(cut_slot..child_count);
                }
            }
            let patch_start = scratch.patches.len();
            if level == 1 {
                let mut h_idx = hole_cursor;
                while h_idx < self.holes.len() && self.holes[h_idx].start < end {
                    let h = &self.holes[h_idx];
                    let lo = h.start.saturating_sub(start) as usize;
                    let hi = (h.end.min(end) - start) as usize;
                    node.clear_range(lo..hi);
                    if h.end <= end {
                        hole_cursor = h_idx + 1;
                    }
                    h_idx += 1;
                }
                while chunk_cursor < scratch.chunk_refs.len()
                    && scratch.chunk_refs[chunk_cursor].0 < end
                {
                    let (child, new_ref) = scratch.chunk_refs[chunk_cursor];
                    node.set((child - start) as usize, Some(new_ref));
                    chunk_cursor += 1;
                }
            } else {
                // If the tree grew taller and the old top node wasn't rebuilt, preserve it at
                // slot 0 of the new level directly above `old_height`.
                if level == old_height + 1
                    && index == 0
                    && old_height > 0
                    && scratch
                        .rebuilt_nodes
                        .binary_search_by_key(&(old_height, 0), |&(p, _)| p)
                        .is_err()
                {
                    node.set(0, old_top);
                }
                while child_cursor < scratch.rebuilt_nodes.len()
                    && scratch.rebuilt_nodes[child_cursor].0 < (level - 1, start)
                {
                    child_cursor += 1;
                }
                while child_cursor < scratch.rebuilt_nodes.len() {
                    let ((child_level, child), child_pos) = scratch.rebuilt_nodes[child_cursor];
                    if child_level != level - 1 || child >= end {
                        break;
                    }
                    let slot = (child - start) as usize;
                    match child_pos {
                        Some(pos) => {
                            node.set(slot, Some(PLACEHOLDER_REF));
                            scratch.patches.push((slot, pos));
                        }
                        None => node.set(slot, None),
                    }
                    child_cursor += 1;
                }
            }
            let patch_end = scratch.patches.len();
            if !node.is_empty() {
                let pos = held_nodes.len();
                scratch.rebuilt_nodes.push(((level, index), Some(pos)));
                held_nodes.push(((level, index), node, patch_start..patch_end));
            } else {
                if node_pool.len() < pool_cap {
                    node_pool.push(node.block);
                }
                scratch.rebuilt_nodes.push(((level, index), None));
                empty_nodes.push((level, index));
            }
        }

        let nodes_written = held_nodes.len();
        if nodes_written > 0 {
            data.reserve(nodes_written * block_size);
            owners.reserve(nodes_written);
        }
        let node_extents = nodes_written.div_ceil(max_blocks);
        for extent in 0..node_extents {
            extents.push((mint()?, (nodes_written - extent * max_blocks).min(max_blocks) as u32));
        }
        let node_ref = |pos: usize| {
            let (extent, blocks) = extents[chunk_extents + pos / max_blocks];
            Ref { extent, block: (pos % max_blocks) as u32, blocks }
        };
        let mut nodes: Vec<(Place, Option<Node>)> =
            Vec::with_capacity(nodes_written + empty_nodes.len());
        for ((level, index), mut node, patch_range) in held_nodes {
            for &(slot, child_pos) in &scratch.patches[patch_range] {
                node.set(slot, Some(node_ref(child_pos)));
            }
            format::set_node_version(&mut node.block, format_version);
            data.extend_from_slice(&node.block);
            owners.push(Owner::new(level, index));
            nodes.push(((level, index), Some(node)));
        }
        for place in empty_nodes {
            nodes.push((place, None));
        }
        let top = match height {
            0 => None,
            height => match scratch.rebuilt_nodes.binary_search_by_key(&(height, 0), |&(p, _)| p) {
                Ok(i) => scratch.rebuilt_nodes[i].1.map(node_ref),
                Err(_) => self.tree.at((height, 0)), // Not rebuilt: the tree's own top.
            },
        };
        scratch.clear_and_trim();
        self.scratch = scratch;

        Ok(Plan {
            data,
            owners,
            extents,
            changed: changed_ranges,
            nodes,
            counts,
            root: TreeRoot { size: self.size, height, top, sparse },
            overflow_sparse,
            dead,
            live_updates,
            promoted_owners,
            plan_sparse_ns,
            sparse_chunks,
            format_version,
        })
    }

    /// Makes `plan`, written and committed, the last commit: what it changed of what the
    /// window's region maps is stale ([`Pages::mark_stale`]), to be mapped again.
    pub fn apply(&mut self, plan: Plan) {
        let Plan {
            mut data,
            mut owners,
            extents,
            mut changed,
            nodes,
            counts,
            root,
            overflow_sparse,
            dead,
            live_updates,
            promoted_owners,
            ..
        } = plan;
        for extent in &dead {
            self.owners.remove(extent);
        }
        for (extent, remaining) in live_updates {
            if remaining == 0 {
                self.live_counts.remove(&extent);
            } else {
                self.live_counts.insert(extent, remaining);
            }
        }
        for &(extent, blocks) in &extents {
            self.live_counts.insert(extent, blocks);
        }
        for (extent, ext_owners) in promoted_owners {
            self.owners.insert_untrimmed(extent, ext_owners);
        }
        self.owners.insert_many(&extents, &owners);
        data.clear();
        if data.capacity() > 16 << 20 {
            data.shrink_to(16 << 20);
        }
        self.plan_data = data;
        owners.clear();
        let max_owners = (16 << 20) / std::mem::size_of::<Owner>();
        if owners.capacity() > max_owners {
            owners.shrink_to(max_owners);
        }
        self.plan_owners = owners;
        let cut = self.cut;
        let old_n = self.tree.counts[0];
        // Cut, or past the end.
        if cut < old_n {
            changed.push(cut..old_n);
        }
        let n = counts[0];
        let height = counts.len() as u32 - 1;
        let tree = &mut self.tree;
        let now = tree.next_tick();
        if height < tree.height() || n < old_n {
            tree.nodes.retain(|(level, index), _| {
                *level <= height && *index < counts.get(*level as usize).copied().unwrap_or(0)
            });
        }
        for (place, node) in nodes {
            let old = match node {
                Some(node) => tree.nodes.insert(place, (now, node)),
                None => tree.nodes.remove(&place),
            };
            if let Some((_, old)) = old {
                tree.recycle(old);
            }
        }
        (tree.top, tree.counts) = (root.top, counts);
        tree.trim();
        self.committed = root;
        self.pending_sparse = overflow_sparse;
        self.cut = n;
        if !self.journal.is_empty() {
            self.journal.clear();
            self.journal_live.clear();
            self.journal_blocks = 0;
            self.journal_bytes = 4;
            self.journal_owner.clear();
            self.journal_cache.clear();
            self.journal_owned.clear();
            self.journal_overlay = Arc::new(BTreeMap::new());
            self.unverified_journal.clear();
        }
        let dirty = std::mem::take(&mut self.dirty);
        let holes = std::mem::take(&mut self.holes);
        if self.region.is_none() {
            self.dirty_buf.clear();
            self.dirty_free.clear();
            if self.dirty_buf.capacity() > 16 << 20 {
                self.dirty_buf.shrink_to(16 << 20);
            }
            return;
        }
        self.mark_stale(merged(changed));
        // What it wrote of what the region maps as before it, to read until mapped again: of the
        // chunks it holds a copy of already, and others while it holds fewer than REMAP_BATCH.
        self.recent.retain(|index, _| *index < cut.min(n));
        let bs = self.tree.block_size;
        for (index, off) in dirty {
            let kept = self.recent.len() < REMAP_BATCH as usize || self.recent.contains_key(&index);
            if index < n && self.is_stale(index) && kept {
                let chunk = self.dirty_buf[off..off + bs].to_vec().into_boxed_slice();
                self.recent.insert(index, chunk);
            }
        }
        // Update already-cached `recent` entries covered by `holes` in O(REMAP_BATCH), then fill
        // remaining budget up to `REMAP_BATCH` without ever allocating a Vec over all punched
        // chunks (board 2564 / TASK-584 AC2).
        if !holes.is_empty() {
            for (&index, chunk) in &mut self.recent {
                if index < n && holes_contain(&holes, index) {
                    chunk.fill(0);
                }
            }
            if self.recent.len() < REMAP_BATCH as usize && !self.stale.is_empty() {
                // Intersect sorted `holes` with sorted `self.stale` so punched ranges outside the
                // mapped window are skipped in O(1) per range (review 498 #3127).
                let (mut hi, mut si) = (0usize, 0usize);
                'fill: while hi < holes.len() && si < self.stale.len() {
                    let h = &holes[hi];
                    let s = &self.stale[si];
                    let start = h.start.max(s.start);
                    if start >= n {
                        break;
                    }
                    let end = h.end.min(s.end).min(n);
                    for index in start..end {
                        if self.recent.len() >= REMAP_BATCH as usize {
                            break 'fill;
                        }
                        if !self.recent.contains_key(&index) {
                            self.recent.insert(index, vec![0; bs].into_boxed_slice());
                        }
                    }
                    if h.end <= s.end {
                        hi += 1;
                    } else {
                        si += 1;
                    }
                }
            }
        }
        self.dirty_buf.clear();
        self.dirty_free.clear();
        if self.dirty_buf.capacity() > 16 << 20 {
            self.dirty_buf.shrink_to(16 << 20);
        }
    }
}

/// Computes contiguous committed runs for `chunks` from a tree whose needed nodes are already
/// loaded, overlaid by any committed delta-journal entries.
fn runs_from_tree(tree: &Tree, journal: &BTreeMap<u64, Ref>, chunks: Range<u64>) -> Extents {
    let committed = tree.counts[0];
    let block_size = tree.block_size as u64;
    let contents = |index: u64| {
        if index >= committed {
            return None;
        }
        let at = journal.get(&index).copied().or_else(|| tree.at((0, index)));
        match at {
            None => Some(Contents::Zeros),
            Some(at) => {
                Some(Contents::Extent { extent: at.extent, offset: at.block as u64 * block_size })
            }
        }
    };
    let mut runs: Extents = Vec::new();
    for index in chunks {
        let next = contents(index);
        if let Some((run, last)) = runs.last_mut() {
            let follows = match (last, next) {
                (None, None) | (Some(Contents::Zeros), Some(Contents::Zeros)) => true,
                (
                    Some(Contents::Extent { extent, offset }),
                    Some(Contents::Extent { extent: next_extent, offset: next_offset }),
                ) => {
                    *extent == next_extent
                        && *offset + (run.end - run.start) * block_size == next_offset
                }
                _ => false,
            };
            if follows {
                run.end = index + 1;
                continue;
            }
        }
        runs.push((index..index + 1, next));
    }
    runs
}

/// Point-in-time snapshot of a committed tree's root, delta-journal overlay, and cached ancestor
/// nodes so missing nodes can be loaded from `device` without holding `BlockDevice`'s mutex
/// (review 380 finding 2300).
pub(crate) struct TreeSnapshot {
    tree: Tree,
    journal: Arc<BTreeMap<u64, Ref>>,
    preloaded: BTreeSet<Place>,
    epoch: u64,
}

/// A single contiguous extent read piece coalesced up to [`TRANSFER_PIECE`] (board 16872).
pub(crate) struct ExtentPiece {
    buf_offset: usize,
    copy_len: usize,
    extent: ExtentId,
    extent_offset: u64,
    within: usize,
    transfer_len: usize,
}

/// One uncommitted-miss chunk scheduled for unlocked committed reading (board 16872).
pub(crate) struct UnresolvedChunk {
    pub(crate) index: u64,
    pub(crate) buf_offset: usize,
    pub(crate) within: usize,
    pub(crate) len: usize,
}

/// Plan returned by [`Pages::plan_unlocked_read`] under a brief `BlockDevice` lock so radix node
/// loading and extent reads can execute without holding the mutex (board 16872).
pub(crate) struct UnlockedReadPlan {
    pub(crate) total_len: usize,
    pub(crate) unresolved: Vec<UnresolvedChunk>,
    pub(crate) runs: Option<Result<Extents, TreeSnapshot>>,
}

/// Appends one committed chunk to `pieces`, coalescing contiguous blocks of the same extent up to
/// [`TRANSFER_PIECE`] when both destination and extent offsets are adjacent.
fn push_extent_piece(
    pieces: &mut Vec<ExtentPiece>,
    block_size: usize,
    buf_offset: usize,
    within: usize,
    len: usize,
    extent: ExtentId,
    extent_offset: u64,
) {
    let max_transfer = TRANSFER_PIECE.max(block_size);
    if let Some(prev) = pieces.last_mut()
        && prev.buf_offset + prev.copy_len == buf_offset
        && within == 0
        && prev.within + prev.copy_len == prev.transfer_len
        && prev.extent == extent
        && prev.extent_offset + prev.transfer_len as u64 == extent_offset
        && prev.transfer_len + block_size <= max_transfer
    {
        prev.copy_len += len;
        prev.transfer_len += block_size;
        return;
    }
    pieces.push(ExtentPiece {
        buf_offset,
        copy_len: len,
        extent,
        extent_offset,
        within,
        transfer_len: block_size,
    });
}

/// Resolves `unresolved` chunks against committed `runs`: fills holes with zeros in `buf` and
/// returns coalesced [`ExtentPiece`] reads for extent-backed chunks (board 16872).
pub(crate) fn build_extent_pieces_from_runs(
    block_size: u64,
    buf: &mut [u8],
    unresolved: &[UnresolvedChunk],
    runs: &Extents,
) -> Vec<ExtentPiece> {
    let mut pieces = Vec::new();
    let mut run_idx = 0usize;
    for chunk in unresolved {
        while run_idx < runs.len() && runs[run_idx].0.end <= chunk.index {
            run_idx += 1;
        }
        let contents = runs.get(run_idx).filter(|(r, _)| r.contains(&chunk.index));
        match contents {
            Some((range, Some(Contents::Extent { extent, offset }))) => {
                let extent_offset = offset + (chunk.index - range.start) * block_size;
                push_extent_piece(
                    &mut pieces,
                    block_size as usize,
                    chunk.buf_offset,
                    chunk.within,
                    chunk.len,
                    *extent,
                    extent_offset,
                );
            }
            _ => {
                buf[chunk.buf_offset..chunk.buf_offset + chunk.len].fill(0);
            }
        }
    }
    pieces
}

/// Executes coalesced [`ExtentPiece`] reads into disjoint slices of `buf`, issuing multi-extent
/// reads concurrently up to [`READS_IN_FLIGHT`] while allocating each transfer buffer inside its
/// bounded task to avoid `TransferBudget` deadlocks (board 16872).
pub(crate) async fn read_extent_pieces(
    device: &dyn Device,
    no_fill: bool,
    buf: &mut [u8],
    pieces: Vec<ExtentPiece>,
) -> Result<(), Error> {
    if pieces.is_empty() {
        return Ok(());
    }
    if pieces.len() == 1 {
        let p = pieces.into_iter().next().unwrap();
        let mut transfer = device.allocate_buffer(p.transfer_len).await;
        if no_fill {
            device.read_no_fill(p.extent, p.extent_offset, transfer.as_mut()).await?;
        } else {
            device.read(p.extent, p.extent_offset, transfer.as_mut()).await?;
        }
        transfer
            .subslice(p.within..p.within + p.copy_len)
            .copy_to_slice(&mut buf[p.buf_offset..p.buf_offset + p.copy_len]);
        return Ok(());
    }
    let mut cursor = 0usize;
    let mut rest = buf;
    let mut tasks = Vec::with_capacity(pieces.len());
    for p in pieces {
        debug_assert!(p.buf_offset >= cursor);
        let skip = p.buf_offset - cursor;
        let (_, after_skip) = rest.split_at_mut(skip);
        let (dst, tail) = after_skip.split_at_mut(p.copy_len);
        cursor = p.buf_offset + p.copy_len;
        rest = tail;
        tasks.push((p, dst));
    }
    let mut stream = futures::stream::iter(tasks)
        .map(|(p, dst)| async move {
            let mut transfer = device.allocate_buffer(p.transfer_len).await;
            if no_fill {
                device.read_no_fill(p.extent, p.extent_offset, transfer.as_mut()).await?;
            } else {
                device.read(p.extent, p.extent_offset, transfer.as_mut()).await?;
            }
            transfer.subslice(p.within..p.within + p.copy_len).copy_to_slice(dst);
            Ok::<(), Error>(())
        })
        .buffer_unordered(READS_IN_FLIGHT);
    while let Some(res) = stream.next().await {
        res?;
    }
    Ok(())
}

/// Tree nodes loaded during an unlocked [`TreeSnapshot::runs_checked`] call, tagged with
/// `Inner::tree_epoch` so they are merged back only if no commit, stage, or rollback replaced the
/// tree meanwhile (review 387 finding 2327).
pub(crate) struct LoadedNodes {
    pub(crate) epoch: u64,
    nodes: HashMap<Place, Node>,
}

impl LoadedNodes {
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl TreeSnapshot {
    fn journal_covers(&self, chunks: &Range<u64>) -> bool {
        !self.journal.is_empty()
            && chunks.end.saturating_sub(chunks.start) <= self.journal.len() as u64
            && (chunks.start..chunks.end).all(|c| self.journal.contains_key(&c))
    }

    pub(crate) async fn runs_checked(
        self,
        device: &dyn Device,
        chunks: Range<u64>,
        should_continue: impl FnMut() -> bool,
    ) -> Result<Option<(Extents, LoadedNodes, usize)>, Error> {
        self.runs_checked_with(device, chunks, false, should_continue).await
    }

    pub(crate) async fn runs_checked_with(
        mut self,
        device: &dyn Device,
        chunks: Range<u64>,
        no_fill: bool,
        should_continue: impl FnMut() -> bool,
    ) -> Result<Option<(Extents, LoadedNodes, usize)>, Error> {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        let fanout = self.tree.fanout;
        let blocks_read = if !known.is_empty() && !self.journal_covers(&known) {
            let nodes = known.start / fanout..(known.end - 1) / fanout + 1;
            let Some(read) = self
                .tree
                .load_checked_with(device, nodes.map(|index| (1, index)), no_fill, should_continue)
                .await?
            else {
                return Ok(None);
            };
            read
        } else {
            0
        };
        let runs = runs_from_tree(&self.tree, &self.journal, chunks);
        let preloaded = self.preloaded;
        let nodes = self
            .tree
            .nodes
            .into_iter()
            .filter(|(place, _)| !preloaded.contains(place))
            .map(|(place, (_, node))| (place, node))
            .collect();
        Ok(Some((runs, LoadedNodes { epoch: self.epoch, nodes }, blocks_read)))
    }

    pub(crate) async fn runs_with<F, Fut>(
        mut self,
        chunks: Range<u64>,
        read_node: F,
    ) -> Result<Option<(Extents, LoadedNodes)>, Error>
    where
        F: FnMut(ExtentId, u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Box<[u8]>>, Error>>,
    {
        let committed = self.tree.counts[0];
        let known = chunks.start.min(committed)..chunks.end.min(committed);
        let fanout = self.tree.fanout;
        if !known.is_empty() && !self.journal_covers(&known) {
            let nodes = known.start / fanout..(known.end - 1) / fanout + 1;
            if !self.tree.load_with(nodes.map(|index| (1, index)), read_node).await? {
                return Ok(None);
            }
        }
        let runs = runs_from_tree(&self.tree, &self.journal, chunks);
        let preloaded = self.preloaded;
        let nodes = self
            .tree
            .nodes
            .into_iter()
            .filter(|(place, _)| !preloaded.contains(place))
            .map(|(place, (_, node))| (place, node))
            .collect();
        Ok(Some((runs, LoadedNodes { epoch: self.epoch, nodes })))
    }

    /// Walks non-hole committed radix-tree nodes top-down, delegating each missing node block to
    /// `read_node(extent, offset, block_size)` (which returns `Ok(None)` for non-resident blocks so
    /// warming triggers zero I/O) and stopping early if `should_continue()` returns `false` or
    /// `max_leaves` leaf nodes have been visited (board 15654).
    pub(crate) async fn warm_with<F, Fut>(
        mut self,
        max_leaves: usize,
        mut should_continue: impl FnMut() -> bool,
        mut read_node: F,
    ) -> Result<(LoadedNodes, usize), Error>
    where
        F: FnMut(ExtentId, u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Box<[u8]>>, Error>>,
    {
        let h = self.tree.height();
        let Some(top_ref) = self.tree.top else {
            return Ok((LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }, 0));
        };
        if max_leaves == 0 || h == 0 || !should_continue() {
            return Ok((LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }, 0));
        }
        let block_size = self.tree.block_size;
        let fanout = self.tree.fanout;
        let mut loaded_count = 0usize;

        let top_place = (h, 0);
        if !self.tree.nodes.contains_key(&top_place) {
            let offset = u64::from(top_ref.block) * block_size as u64;
            let Some(mut block) = read_node(top_ref.extent, offset, block_size).await? else {
                return Ok((LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }, 0));
            };
            let count = self.tree.counts[h as usize - 1].min(fanout) as usize;
            let live = format::validate_node_block(&mut block, h, 0, count)?;
            self.tree.nodes.insert(top_place, (0, Node { block, live }));
            loaded_count += 1;
        }

        let mut parent_indices: Vec<u64> = vec![0];
        let mut stopped = false;
        for level in (1..h).rev() {
            if stopped || parent_indices.is_empty() {
                break;
            }
            let level_count = self.tree.counts[level as usize];
            let child_count = self.tree.counts[level as usize - 1];
            let mut next_refs: Vec<(u64, Ref)> = Vec::new();
            'parents: for &p_idx in &parent_indices {
                let Some((_, parent_node)) = self.tree.nodes.get(&(level + 1, p_idx)) else {
                    continue;
                };
                let slots = (level_count - p_idx * fanout).min(fanout) as usize;
                for slot in 0..slots {
                    if let Some(child_ref) = parent_node.get(slot) {
                        let c_idx = p_idx * fanout + slot as u64;
                        next_refs.push((c_idx, child_ref));
                        if level == 1 && next_refs.len() >= max_leaves {
                            break 'parents;
                        }
                    }
                }
            }
            parent_indices.clear();
            for (c_idx, child_ref) in next_refs {
                if !should_continue() {
                    stopped = true;
                    break;
                }
                let place = (level, c_idx);
                if self.tree.nodes.contains_key(&place) {
                    parent_indices.push(c_idx);
                    continue;
                }
                let offset = u64::from(child_ref.block) * block_size as u64;
                let Some(mut block) = read_node(child_ref.extent, offset, block_size).await? else {
                    continue;
                };
                let count = (child_count - c_idx * fanout).min(fanout) as usize;
                let live = format::validate_node_block(&mut block, level, c_idx, count)?;
                self.tree.nodes.insert(place, (0, Node { block, live }));
                loaded_count += 1;
                parent_indices.push(c_idx);
            }
        }

        let preloaded = self.preloaded;
        let nodes = self
            .tree
            .nodes
            .into_iter()
            .filter(|(place, _)| !preloaded.contains(place))
            .map(|(place, (_, node))| (place, node))
            .collect();
        Ok((LoadedNodes { epoch: self.epoch, nodes }, loaded_count))
    }

    /// Walks non-hole committed radix-tree nodes top-down from `device`, fetching each BFS level's
    /// missing nodes concurrently up to [`READS_IN_FLIGHT`], stopping early if `should_continue()`
    /// returns `false` or `max_leaves` leaf nodes have been visited (board 16874).
    pub(crate) async fn warm_device(
        mut self,
        device: &dyn Device,
        max_leaves: usize,
        should_continue: impl Fn() -> bool,
    ) -> Result<(LoadedNodes, usize), Error> {
        let h = self.tree.height();
        let Some(top_ref) = self.tree.top else {
            return Ok((LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }, 0));
        };
        if max_leaves == 0 || h == 0 || !should_continue() {
            return Ok((LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }, 0));
        }
        let block_size = self.tree.block_size;
        let fanout = self.tree.fanout;
        let mut loaded_count = 0usize;

        let top_place = (h, 0);
        if !self.tree.nodes.contains_key(&top_place) {
            let mut block = vec![0u8; block_size].into_boxed_slice();
            read_block(device, top_ref.extent, top_ref.block, &mut block).await?;
            let count = self.tree.counts[h as usize - 1].min(fanout) as usize;
            let live = format::validate_node_block(&mut block, h, 0, count)?;
            self.tree.nodes.insert(top_place, (0, Node { block, live }));
            loaded_count += 1;
        }

        let mut parent_indices: Vec<u64> = vec![0];
        for level in (1..h).rev() {
            if !should_continue() || parent_indices.is_empty() {
                break;
            }
            let level_count = self.tree.counts[level as usize];
            let child_count = self.tree.counts[level as usize - 1];
            let mut missing: Vec<(u64, Ref)> = Vec::new();
            let mut next_parents: Vec<u64> = Vec::new();
            'parents: for &p_idx in &parent_indices {
                let Some((_, parent_node)) = self.tree.nodes.get(&(level + 1, p_idx)) else {
                    continue;
                };
                let slots = (level_count - p_idx * fanout).min(fanout) as usize;
                for slot in 0..slots {
                    if let Some(child_ref) = parent_node.get(slot) {
                        let c_idx = p_idx * fanout + slot as u64;
                        let place = (level, c_idx);
                        if self.tree.nodes.contains_key(&place) {
                            next_parents.push(c_idx);
                        } else {
                            missing.push((c_idx, child_ref));
                        }
                        if level == 1 && next_parents.len() + missing.len() >= max_leaves {
                            break 'parents;
                        }
                    }
                }
            }
            if !missing.is_empty() {
                let mut stream = futures::stream::iter(missing)
                    .map(|(c_idx, child_ref)| async move {
                        let mut block = vec![0u8; block_size].into_boxed_slice();
                        read_block(device, child_ref.extent, child_ref.block, &mut block).await?;
                        let count = (child_count - c_idx * fanout).min(fanout) as usize;
                        let live = format::validate_node_block(&mut block, level, c_idx, count)?;
                        Ok::<_, Error>((c_idx, Node { block, live }))
                    })
                    .buffered(READS_IN_FLIGHT);
                while let Some(res) = stream.next().await {
                    if !should_continue() {
                        break;
                    }
                    let (c_idx, node) = res?;
                    self.tree.nodes.insert((level, c_idx), (0, node));
                    loaded_count += 1;
                    next_parents.push(c_idx);
                }
            }
            parent_indices = next_parents;
        }

        let preloaded = self.preloaded;
        let nodes = self
            .tree
            .nodes
            .into_iter()
            .filter(|(place, _)| !preloaded.contains(place))
            .map(|(place, (_, node))| (place, node))
            .collect();
        Ok((LoadedNodes { epoch: self.epoch, nodes }, loaded_count))
    }

    /// Resolves logical block ranges (`chunk_ranges`, in boot order) to their current backing
    /// `(ExtentId, byte_offset, byte_len)` runs without holding `BlockDevice::inner`, loading any
    /// missing radix-tree nodes along those paths in parallel per level up to `READS_IN_FLIGHT`.
    pub(crate) async fn resolve_ranges(
        mut self,
        device: &dyn Device,
        chunk_ranges: &[Range<u64>],
        max_leaves: usize,
        should_continue: impl Fn() -> bool,
    ) -> Result<(Vec<(ExtentId, u64, u64)>, LoadedNodes), Error> {
        let committed = self.tree.counts[0];
        let block_size = self.tree.block_size as u64;
        let h = self.tree.height();
        let fanout = self.tree.fanout;

        if committed == 0 || chunk_ranges.is_empty() || !should_continue() {
            return Ok((Vec::new(), LoadedNodes { epoch: self.epoch, nodes: HashMap::new() }));
        }

        // Collect the distinct leaf nodes needed for the requested ranges (bounded by `max_leaves`).
        let mut needed_leaves = BTreeSet::new();
        for range in chunk_ranges {
            let known = range.start.min(committed)..range.end.min(committed);
            if known.is_empty() || self.journal_covers(&known) {
                continue;
            }
            let first_leaf = known.start / fanout;
            let last_leaf = (known.end - 1) / fanout;
            for leaf in first_leaf..=last_leaf {
                if needed_leaves.len() >= max_leaves {
                    break;
                }
                needed_leaves.insert(leaf);
            }
            if needed_leaves.len() >= max_leaves {
                break;
            }
        }

        if let Some(top_ref) = self.tree.top
            && !needed_leaves.is_empty()
            && h > 0
            && should_continue()
        {
            let top_place = (h, 0);
            if !self.tree.nodes.contains_key(&top_place) {
                let mut block = vec![0u8; self.tree.block_size].into_boxed_slice();
                read_block(device, top_ref.extent, top_ref.block, &mut block).await?;
                let count = self.tree.counts[h as usize - 1].min(fanout) as usize;
                let live = format::validate_node_block(&mut block, h, 0, count)?;
                self.tree.nodes.insert(top_place, (0, Node { block, live }));
            }

            // Build per-level target node sets from leaves up to level `h - 1`.
            let mut per_level: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); h as usize];
            if h >= 2 {
                per_level[1] = needed_leaves;
                for level in 2..h as usize {
                    let prev = &per_level[level - 1];
                    per_level[level] = prev.iter().map(|&idx| idx / fanout).collect();
                }
            }

            // Load missing nodes top-down, concurrently within each level.
            for level in (1..h).rev() {
                if !should_continue() {
                    break;
                }
                let child_count = self.tree.counts[level as usize - 1];
                let mut missing: Vec<(u64, Ref)> = Vec::new();
                for &c_idx in &per_level[level as usize] {
                    let place = (level, c_idx);
                    if self.tree.nodes.contains_key(&place) {
                        continue;
                    }
                    let p_idx = c_idx / fanout;
                    let slot = (c_idx % fanout) as usize;
                    if let Some((_, parent_node)) = self.tree.nodes.get(&(level + 1, p_idx))
                        && let Some(child_ref) = parent_node.get(slot)
                    {
                        missing.push((c_idx, child_ref));
                    }
                }
                if !missing.is_empty() {
                    let bs = self.tree.block_size;
                    let mut stream = futures::stream::iter(missing)
                        .map(|(c_idx, child_ref)| async move {
                            let mut block = vec![0u8; bs].into_boxed_slice();
                            read_block(device, child_ref.extent, child_ref.block, &mut block)
                                .await?;
                            let count = (child_count - c_idx * fanout).min(fanout) as usize;
                            let live =
                                format::validate_node_block(&mut block, level, c_idx, count)?;
                            Ok::<_, Error>((c_idx, Node { block, live }))
                        })
                        .buffered(READS_IN_FLIGHT);
                    while let Some(res) = stream.next().await {
                        if !should_continue() {
                            break;
                        }
                        let (c_idx, node) = res?;
                        self.tree.nodes.insert((level, c_idx), (0, node));
                    }
                }
            }
        }

        let mut resolved: Vec<(ExtentId, u64, u64)> = Vec::new();
        for range in chunk_ranges {
            if !should_continue() {
                break;
            }
            let known = range.start.min(committed)..range.end.min(committed);
            if known.is_empty() {
                continue;
            }
            for index in known {
                let at = self.journal.get(&index).copied().or_else(|| {
                    if h == 0 {
                        self.tree.top
                    } else {
                        self.tree
                            .nodes
                            .get(&(1, index / fanout))
                            .and_then(|(_, leaf)| leaf.get((index % fanout) as usize))
                    }
                });
                let Some(at) = at else { continue };
                let offset = u64::from(at.block) * block_size;
                if let Some((last_ext, last_off, last_len)) = resolved.last_mut()
                    && *last_ext == at.extent
                    && last_off.saturating_add(*last_len) == offset
                {
                    *last_len = last_len.saturating_add(block_size);
                } else {
                    resolved.push((at.extent, offset, block_size));
                }
            }
        }

        let preloaded = self.preloaded;
        let nodes = self
            .tree
            .nodes
            .into_iter()
            .filter(|(place, _)| !preloaded.contains(place))
            .map(|(place, (_, node))| (place, node))
            .collect();
        Ok((resolved, LoadedNodes { epoch: self.epoch, nodes }))
    }
}

/// A small in-place commit planned as a single delta-journal extent ([`Pages::plan_journal`]),
/// carrying an optional owners trailer so checkpoints can promote it directly into the radix tree.
pub(crate) struct JournalPlan {
    /// When `dirty_buf_len > 0`, holds only the optional owners trailer (block data is read
    /// zero-copy from `Pages::dirty_buf[..dirty_buf_len]`); otherwise holds blocks + owners.
    data: Vec<u8>,
    dirty_buf_len: usize,
    pub extent: ExtentId,
    pub entry: JournalEntry,
    /// Bitmask of cancelled entries in `Pages::journal` (`MAX_JOURNAL_ENTRIES = 64`), avoiding
    /// cloning remaining `JournalEntry`s on every overwrite cancellation.
    pub cancelled_mask: u64,
    changed: Vec<u64>,
    pub dead: Vec<ExtentId>,
    has_owners: bool,
}

impl JournalPlan {
    /// Writes the single delta-journal extent (carrying its optional owners trailer) and commits
    /// `root` with `POST_BARRIER` on the final piece, invoking `on_durable` as soon as the barrier
    /// is durable on disk.
    pub async fn write(
        &self,
        device: &dyn Device,
        dirty_buf: &[u8],
        root: &[u8],
        mut on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Failure> {
        if self.dirty_buf_len > 0 {
            let options = WriteOptions {
                flags: WriteFlags::POST_BARRIER,
                root: Some(root),
                ..Default::default()
            };
            let blocks = &dirty_buf[..self.dirty_buf_len];
            let written = if self.data.is_empty() {
                device
                    .write_slices_with_post_durable(
                        self.extent,
                        0,
                        &[blocks],
                        options,
                        on_durable.take(),
                    )
                    .await
            } else {
                device
                    .write_slices_with_post_durable(
                        self.extent,
                        0,
                        &[blocks, &self.data],
                        options,
                        on_durable.take(),
                    )
                    .await
            };
            return written
                .with_context(|| format!("writing delta-journal extent {:?}", self.extent))
                .map_err(Failure::Committing);
        }
        let len = self.data.len();
        if len <= TRANSFER_PIECE {
            let options = WriteOptions {
                flags: WriteFlags::POST_BARRIER,
                root: Some(root),
                ..Default::default()
            };
            let written = device
                .write_slices_with_post_durable(
                    self.extent,
                    0,
                    &[&self.data],
                    options,
                    on_durable.take(),
                )
                .await;
            return written
                .with_context(|| format!("writing delta-journal extent {:?}", self.extent))
                .map_err(Failure::Committing);
        }
        let pieces: Vec<Range<usize>> = (0..len)
            .step_by(TRANSFER_PIECE)
            .map(|from| from..len.min(from + TRANSFER_PIECE))
            .collect();
        let last = pieces.len().checked_sub(1);
        for (at, piece) in pieces.into_iter().enumerate() {
            let commits = (Some(at) == last).then_some(root);
            let options = WriteOptions {
                flags: commits.map_or(WriteFlags::empty(), |_| WriteFlags::POST_BARRIER),
                root: commits,
                ..Default::default()
            };
            let written = device
                .write_slices_with_opts(
                    self.extent,
                    piece.start as u64,
                    &[&self.data[piece.clone()]],
                    options,
                )
                .await;
            written.map_err(|error| match commits {
                Some(_) => Failure::Committing(error),
                None => Failure::Writing(
                    error.context(format!("writing {:?} at {}", self.extent, piece.start)),
                ),
            })?;
        }
        if last.is_none() {
            device.commit_root(root).await.map_err(Failure::Committing)?;
        }
        if let Some(cb) = on_durable {
            cb();
        }
        Ok(())
    }
}

/// A commit of the contents, planned ([`Pages::plan`]).
pub(crate) struct Plan {
    /// The blocks to write, in order, the extents' one after another.
    data: Vec<u8>,
    /// What each of them holds.
    owners: Vec<Owner>,
    /// The extents to write, and the blocks each holds.
    extents: Vec<(ExtentId, u32)>,
    /// The chunk ranges it writes or discards.
    changed: Vec<Range<u64>>,
    /// The nodes it writes, their children; or none, a node of holes.
    nodes: Vec<(Place, Option<Node>)>,
    /// The counts of the tree's levels.
    counts: Vec<u64>,
    /// The contents, as the commit leaves them.
    pub root: TreeRoot,
    /// Sparse extents beyond `SPARSE_KEPT` retained in memory for the next commit (review 477
    /// #3013).
    overflow_sparse: Vec<(ExtentId, u32)>,
    /// The extents the commit leaves unreferenced.
    pub dead: Vec<ExtentId>,
    /// Updated post-commit live block counts for every extent touched by this commit.
    live_updates: Vec<(ExtentId, u32)>,
    /// Owner trailers for zero-copy promoted delta-journal extents, cached on `apply`.
    promoted_owners: Vec<(ExtentId, Box<[Owner]>)>,
    /// Nanoseconds spent reading sparse live chunks during planning.
    pub plan_sparse_ns: u64,
    /// Number of live chunks rewritten from sparse extents during planning.
    pub sparse_chunks: u64,
    /// Block device format version to stamp on written owner trailers.
    format_version: u32,
}

impl Plan {
    /// The extents it writes.
    pub fn extents(&self) -> impl Iterator<Item = ExtentId> + '_ {
        self.extents.iter().map(|(extent, _)| *extent)
    }

    /// Writes its extents to `device`, each its blocks then their owners, the last write
    /// committing `root`, if given, as the device's root, its barrier sealing them: one request,
    /// not two. With no extents to write, the root is committed alone.
    pub async fn write(&self, device: &dyn Device, root: Option<&[u8]>) -> Result<(), Failure> {
        self.write_with_capacity(device, root, None).await
    }

    /// Like [`Plan::write`], also atomically committing `capacity` (when `Some`) alongside `root`
    /// in the same extent-store commit (board 15661, hotbed review 429 #2689).
    pub async fn write_with_capacity(
        &self,
        device: &dyn Device,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), Failure> {
        self.write_with_capacity_and_cb(device, root, capacity, None).await
    }

    /// Like [`Plan::write_with_capacity`], forwarding `on_durable` to the final `POST_BARRIER`
    /// write so single-extent checkpoints can reply as soon as the POSIX WAL syncs.
    pub async fn write_with_capacity_and_cb(
        &self,
        device: &dyn Device,
        root: Option<&[u8]>,
        capacity: Option<u64>,
        mut on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Failure> {
        let block_size = device.block_size() as usize;
        // Each extent's blocks, from the plan's data, and then their owners, in pieces: gathered
        // directly by `write_slices_with_opts` without an extra transfer-buffer copy (board 15417).
        let mut first = 0;
        let extents: Vec<(ExtentId, &[u8], Vec<u8>)> = self
            .extents
            .iter()
            .map(|&(extent, blocks)| {
                let blocks = blocks as usize;
                let data = &self.data[first * block_size..][..blocks * block_size];
                let owners = &self.owners[first..first + blocks];
                first += blocks;
                (extent, data, format::encode_owners_as(owners, block_size, self.format_version))
            })
            .collect();
        let writes: Vec<(usize, Range<usize>)> = (extents.iter().enumerate())
            .flat_map(|(at, (_, data, owners))| {
                let len = data.len() + owners.len();
                (0..len)
                    .step_by(TRANSFER_PIECE)
                    .map(move |from| (at, from..len.min(from + TRANSFER_PIECE)))
            })
            .collect();
        let last = writes.len().checked_sub(1);
        for (at, (index, piece)) in writes.into_iter().enumerate() {
            let (extent, data, owners) = &extents[index];
            let (extent, offset) = (*extent, piece.start as u64);
            let mut slices: [&[u8]; 2] = [&[], &[]];
            let mut n = 0usize;
            for (source, starts) in [(*data, 0usize), (&owners[..], data.len())] {
                let part = piece.start.max(starts)..piece.end.min(starts + source.len());
                if !part.is_empty() {
                    slices[n] = &source[part.start - starts..part.end - starts];
                    n += 1;
                }
            }
            let commits = root.filter(|_| Some(at) == last);
            let options = WriteOptions {
                flags: commits.map_or(WriteFlags::empty(), |_| WriteFlags::POST_BARRIER),
                root: commits,
                capacity: commits.and(capacity),
            };
            let written = if commits.is_some() {
                device
                    .write_slices_with_post_durable(
                        extent,
                        offset,
                        &slices[..n],
                        options,
                        on_durable.take(),
                    )
                    .await
            } else {
                device.write_slices_with_opts(extent, offset, &slices[..n], options).await
            };
            written.map_err(|error| match commits {
                Some(_) => Failure::Committing(error),
                None => Failure::Writing(error.context(format!("writing {extent:?} at {offset}"))),
            })?;
        }
        match (root, last) {
            (Some(root), None) => {
                match capacity {
                    Some(cap) => device
                        .commit_root_with_capacity(root, cap)
                        .await
                        .map_err(Failure::Committing)?,
                    None => device.commit_root(root).await.map_err(Failure::Committing)?,
                }
                if let Some(cb) = on_durable.take() {
                    cb();
                }
                Ok(())
            }
            _ => {
                if let Some(cb) = on_durable.take() {
                    cb();
                }
                Ok(())
            }
        }
    }
}

/// How a plan's writing failed ([`Plan::write`]).
#[derive(Debug)]
pub(crate) enum Failure {
    /// Writing its extents, before any barrier: the device holds what it held, and what it wrote,
    /// which no root names.
    Writing(Error),
    /// Committing the root: whether the device holds it, its next opening finds.
    Committing(Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use extent_device::fake_device::{FakeDevice, Op};
    use futures::executor::block_on;
    use rand::{Rng as _, RngExt as _, SeedableRng as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    const BLOCK: usize = 512;

    /// Pages on a device, committed as a block device commits them, and a model of its bytes.
    struct Model {
        device: FakeDevice,
        pages: Pages,
        model: Vec<u8>,
        next: u64,
        max_blocks: u32,
        /// The device's reads so far.
        reads: Arc<AtomicU64>,
    }

    impl Model {
        fn new(max_blocks: u32) -> Self {
            let mut device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
            let reads = Arc::new(AtomicU64::new(0));
            let counted = reads.clone();
            device.set_op_callback(move |op| {
                if matches!(op, Op::Read) {
                    counted.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            });
            let pages = Pages::new(BLOCK);
            Self { device, pages, model: Vec::new(), next: 0, max_blocks, reads }
        }

        fn write(&mut self, offset: u64, data: &[u8]) {
            block_on(self.pages.write(&self.device, offset, data)).unwrap();
            let end = offset as usize + data.len();
            if self.model.len() < end {
                self.model.resize(end, 0);
            }
            self.model[offset as usize..end].copy_from_slice(data);
        }

        fn resize(&mut self, size: u64) {
            block_on(self.pages.resize(&self.device, size)).unwrap();
            self.model.resize(size as usize, 0);
        }

        fn discard(&mut self, chunks: Range<u64>) {
            block_on(self.pages.discard(&self.device, chunks.clone())).unwrap();
            let end = (chunks.end * BLOCK as u64).min(self.model.len() as u64) as usize;
            let start = ((chunks.start * BLOCK as u64) as usize).min(end);
            self.model[start..end].fill(0);
        }

        fn commit(&mut self) {
            let next = &mut self.next;
            let mint = || {
                *next += 1;
                Ok(ExtentId::new(extent_device::fake_device::DEFAULT_CELL, *next))
            };
            let plan = block_on(self.pages.plan(
                &self.device,
                mint,
                self.max_blocks,
                format::FORMAT.current,
            ))
            .unwrap();
            block_on(plan.write(&self.device, None)).unwrap();
            for extent in &plan.dead {
                block_on(self.device.free(*extent)).unwrap();
            }
            block_on(self.device.flush()).unwrap();
            self.pages.apply(plan);
            assert!(!self.pages.changed());
        }

        /// The pages opened again from the last commit's root, as a block device's next opening
        /// opens them: what it wrote since is lost.
        fn reopen(&mut self) {
            self.pages = Pages::open(BLOCK, &self.pages.root(), &self.pages.journal()).unwrap();
            let size = self.pages.size() as usize;
            self.model.resize(size, 0);
        }

        /// Checks what the pages read, and, committed, what they read once opened again from
        /// their root, and that the extents the device holds are those the tree names.
        fn check(&mut self) {
            assert_eq!(read(&self.device, &mut self.pages), self.model);
            let mut opened = Pages::open(BLOCK, &self.pages.root(), &self.pages.journal()).unwrap();
            assert_eq!(opened.size(), self.pages.root().size);
            if !self.pages.changed() {
                assert_eq!(read(&self.device, &mut opened), self.model);
                let held: Vec<_> =
                    block_on(opened.extents(&self.device)).unwrap().into_iter().collect();
                assert_eq!(held, self.device.extents(), "the extents the device holds");
            }
        }

        fn reads(&self) -> u64 {
            self.reads.load(Ordering::Relaxed)
        }
    }

    fn read(device: &FakeDevice, pages: &mut Pages) -> Vec<u8> {
        let mut out = vec![0xee; pages.size() as usize + 100];
        let read = block_on(pages.read(device, 0, &mut out)).unwrap();
        out.truncate(read);
        out
    }

    #[test]
    fn levels_grow_by_the_fanout() {
        assert_eq!(level_counts(0, 20), vec![0]);
        assert_eq!(level_counts(1, 20), vec![1, 1]);
        assert_eq!(level_counts(20, 20), vec![20, 1]);
        assert_eq!(level_counts(21, 20), vec![21, 2, 1]);
        assert_eq!(level_counts(401, 20), vec![401, 21, 2, 1]);
    }

    #[test]
    fn pages_read_back_through_commits_and_openings() {
        let mut model = Model::new(8);
        model.write(0, &[1; 100]);
        model.check();
        model.commit();
        model.check();
        // Past several levels of the tree (the fanout is 20), and partly over what was there.
        model.write(50, &vec![2; BLOCK * 450]);
        model.commit();
        model.check();
        model.reopen();
        model.write(BLOCK as u64 * 3 + 7, &[3; 9]);
        model.check();
        model.commit();
        model.check();
    }

    /// A tree grown two levels taller in one commit keeps what it held: the node between its old
    /// top and its new one is written, not left a hole, which lost the first chunks on its
    /// next opening. The eager tree wrote every node from the cut to the end, this one among them
    /// (TASK-440).
    #[test]
    fn a_tree_grown_two_levels_keeps_its_old_top() {
        let mut model = Model::new(64);
        model.write(0, &vec![1; BLOCK * 424]);
        model.commit();
        model.resize(BLOCK as u64 * 20);
        model.commit();
        assert_eq!(model.pages.root().height, 1);
        model.write(BLOCK as u64 * 494, &[2; BLOCK]);
        model.commit();
        assert_eq!(model.pages.root().height, 3);
        model.check();
    }

    /// Discarded chunks read as zeros, before their commit and after an opening, and the commit
    /// stores nothing for them: contents of nothing but holes hold no extent (TASK-456.2).
    #[test]
    fn discarded_chunks_are_holes_stored_as_nothing() {
        let mut model = Model::new(64);
        model.write(0, &vec![5; BLOCK * 40]);
        model.commit();
        model.discard(2..30);
        model.check();
        model.commit();
        model.check();
        model.reopen();
        model.check();
        model.discard(0..40);
        model.commit();
        model.check();
        assert_eq!((model.pages.size(), model.device.extents()), (BLOCK as u64 * 40, Vec::new()));
    }

    #[test]
    fn shrinking_cuts_what_follows() {
        let mut model = Model::new(64);
        model.write(0, &vec![4; BLOCK * 30]);
        model.commit();
        model.resize(BLOCK as u64 * 2 + 10);
        model.check();
        model.resize(BLOCK as u64 * 25);
        model.check();
        model.write(BLOCK as u64 * 24, &[5; 3]);
        model.commit();
        model.check();
        model.reopen();
        model.resize(0);
        model.commit();
        model.check();
        assert_eq!(model.device.extents(), Vec::new());
    }

    /// Opening the pages reads nothing; a read of one chunk reads the nodes on its path and the
    /// chunk, and holds those nodes alone (TASK-440).
    #[test]
    fn an_opening_reads_nothing_and_a_read_reads_one_path() {
        let mut model = Model::new(1024);
        model.write(0, &vec![6; BLOCK * 401]);
        model.commit();
        assert_eq!(model.pages.root().height, 3);
        let before = model.reads();
        let mut opened = Pages::open(BLOCK, &model.pages.root(), &model.pages.journal()).unwrap();
        assert_eq!((model.reads() - before, opened.nodes_held()), (0, 0));
        let mut chunk = vec![0; BLOCK];
        let read = block_on(opened.read(&model.device, BLOCK as u64 * 300, &mut chunk)).unwrap();
        assert_eq!((read, chunk), (BLOCK, vec![6; BLOCK]));
        assert_eq!((model.reads() - before, opened.nodes_held()), (4, 3));
    }

    /// Contents of 64 GiB written in three places holds the nodes of their paths alone, written
    /// and read back across an opening (TASK-440).
    #[test]
    fn a_sparse_64_gib_device_holds_what_it_touched() {
        let mut model = Model::new(64);
        let size = 64u64 << 30;
        let places = [0, size / 2 + 12345, size - 3];
        let mut pages = Pages::new(BLOCK);
        for (at, place) in places.iter().enumerate() {
            block_on(pages.write(&model.device, *place, &[at as u8 + 1; 3])).unwrap();
        }
        model.pages = pages;
        model.commit();
        let height = model.pages.root().height as usize;
        assert_eq!(height, 7);
        assert!(model.pages.nodes_held() <= 3 * height, "{} nodes", model.pages.nodes_held());
        let mut opened = Pages::open(BLOCK, &model.pages.root(), &model.pages.journal()).unwrap();
        for (at, place) in places.iter().enumerate() {
            let mut out = [0; 3];
            block_on(opened.read(&model.device, *place, &mut out)).unwrap();
            assert_eq!(out, [at as u8 + 1; 3]);
        }
        assert!(opened.nodes_held() <= 3 * height, "{} nodes", opened.nodes_held());
        let mut hole = [0xee; 8];
        block_on(opened.read(&model.device, size / 4, &mut hole)).unwrap();
        assert_eq!(hole, [0; 8]);
        // The three chunks, and the nodes of their paths: no more.
        let stored: u64 = (model.device.extents().iter())
            .map(|extent| model.device.extent_len(*extent).unwrap())
            .sum();
        assert!(stored <= (3 + 3 * height as u64 + 2) * BLOCK as u64, "{stored} bytes stored");
    }

    /// An extent a commit leaves less than half live is named in the root, and the next commit,
    /// after an opening, writes its live blocks again and frees it (TASK-440).
    #[test]
    fn a_sparse_extent_is_compacted_after_an_opening() {
        let mut model = Model::new(8);
        model.write(0, &vec![7; BLOCK * 8]);
        model.commit();
        let first = model.device.extents()[0];
        model.write(0, &vec![8; BLOCK * 5]);
        model.commit();
        assert_eq!(model.pages.root().sparse, vec![(first, 8)]);
        model.check();
        model.reopen();
        model.write(BLOCK as u64 * 20, &[9; 1]);
        model.commit();
        assert!(!model.device.extents().contains(&first), "{first:?} still held");
        assert_eq!(model.pages.root().sparse, Vec::new());
        model.check();
    }

    /// Random writes and resizes, committed and opened again at random, read back as a model
    /// of the bytes does, and the device holds the extents the tree names, once committed.
    #[test]
    fn random_changes_read_as_the_model() {
        for seed in 0..100 {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let mut model = Model::new(rng.random_range(1..16));
            for _ in 0..200 {
                match rng.random_range(0..13) {
                    0 => model.resize(rng.random_range(0..BLOCK as u64 * 500)),
                    11 => {
                        let start = rng.random_range(0..500);
                        model.discard(start..start + rng.random_range(1..40));
                    }
                    1..4 => model.commit(),
                    4 => {
                        model.commit();
                        model.reopen();
                    }
                    _ => {
                        let offset = rng.random_range(0..BLOCK as u64 * 500);
                        let mut data = vec![0; rng.random_range(1..BLOCK * 3)];
                        rng.fill_bytes(&mut data);
                        model.write(offset, &data);
                    }
                }
                if rng.random_range(0..20) == 0 {
                    model.check();
                }
            }
            model.commit();
            model.check();
        }
    }

    /// TASK-552: a device whose window maps a chunk that each commit rewrites, as a database's
    /// first page, and that grows a chunk a commit, never read back, keeps no more of what its
    /// commits wrote than a remap batch, however many commits pass with nothing mapped again: it
    /// kept a copy of every chunk written, past the region's end too.
    #[test]
    fn what_a_mapped_device_keeps_of_its_commits_stays_within_a_remap_batch() {
        let mut model = Model::new(4);
        let chunks = 64;
        let mut memory = vec![0u8; chunks * BLOCK];
        let base = std::ptr::NonNull::new(memory.as_mut_ptr()).unwrap();
        model.pages.set_region(Some((base, memory.len() as u64)));
        model.write(0, &[1; BLOCK]);
        model.commit();
        // The region maps chunk 0, as a read of the database's header maps it.
        memory[..BLOCK].fill(1);
        model.pages.mark_mapped([(0..1, true)]);
        for n in 1..4000u64 {
            model.write(0, &[n as u8; BLOCK]);
            model.write(n * BLOCK as u64, &[n as u8; BLOCK]);
            model.commit();
            let kept = model.pages.recent.len();
            assert!(kept <= REMAP_BATCH as usize, "{kept} chunks kept after commit {n}");
        }
        assert_eq!(model.pages.recent.keys().collect::<Vec<_>>(), [&0]);
        model.check();
    }

    /// TASK-584: discarding what the last commit holds as holes already changes nothing, and a
    /// discard of what it holds data in, or of what was written since, reads as zeros, written
    /// again in part after.
    #[test]
    fn discarding_holes_already_holes_changes_nothing() {
        let mut model = Model::new(4);
        model.resize(4096 * BLOCK as u64);
        model.commit();
        model.discard(0..4096);
        assert!(!model.pages.changed(), "a discard of holes changed the contents");
        assert!(model.pages.holes.is_empty());
        model.write(10 * BLOCK as u64, &vec![7; 20 * BLOCK]);
        model.commit();
        model.write(25 * BLOCK as u64, &vec![8; 10 * BLOCK]);
        model.discard(0..4096);
        assert_eq!(model.pages.holes, std::slice::from_ref(&(10..30)));
        assert!(model.pages.dirty.is_empty());
        model.write(12 * BLOCK as u64 + 3, &[9; 5]);
        assert_eq!(model.pages.holes, [10..12, 13..30]);
        model.check();
        model.commit();
        model.check();
    }

    /// board 11677: reading and committing across a large sparse/dense tree keeps `Tree.nodes`
    /// bounded by `max_nodes` while every read, commit, and sparse-extent compaction remains exact.
    #[test]
    fn cached_tree_nodes_stay_bounded_across_large_reads_and_commits() {
        let mut model = Model::new(16);
        let fanout = format::fanout(BLOCK) as u64;
        // Write chunks across 64 distinct level-1 leaf nodes (sparse + dense regions) and commit.
        let leaf_count = 64u64;
        for leaf in 0..leaf_count {
            let chunk = leaf * fanout + (leaf % 3);
            let pattern = vec![(leaf as u8).wrapping_mul(7).wrapping_add(1); BLOCK];
            model.write(chunk * BLOCK as u64, &pattern);
        }
        model.commit();

        let cap = 8usize;
        let mut opened = Pages::open(BLOCK, &model.pages.root(), &model.pages.journal()).unwrap();
        opened.set_max_nodes(cap);
        // Read across all 64 leaves: cached nodes must stay within `cap` and data must match.
        for leaf in 0..leaf_count {
            let chunk = leaf * fanout + (leaf % 3);
            let mut got = vec![0u8; BLOCK];
            block_on(opened.read(&model.device, chunk * BLOCK as u64, &mut got)).unwrap();
            let expected = vec![(leaf as u8).wrapping_mul(7).wrapping_add(1); BLOCK];
            assert_eq!(got, expected, "mismatch at leaf {leaf}");
            assert!(
                opened.nodes_held() <= cap,
                "cached nodes {} exceeded cap {cap} after reading leaf {leaf}",
                opened.nodes_held()
            );
        }

        // Also exercise commits + sparse compaction + discards under the tight cap.
        model.pages.set_max_nodes(cap);
        for leaf in 0..leaf_count {
            let chunk = leaf * fanout + (leaf % 3);
            let pattern = vec![(leaf as u8).wrapping_mul(13).wrapping_add(3); BLOCK];
            model.write(chunk * BLOCK as u64, &pattern);
            if leaf % 8 == 7 {
                model.commit();
                assert!(
                    model.pages.nodes_held() <= cap,
                    "cached nodes {} exceeded cap {cap} after commit at leaf {leaf}",
                    model.pages.nodes_held()
                );
            }
        }
        model.discard(0..fanout * 16);
        assert!(model.pages.nodes_held() <= cap);
        model.commit();
        assert!(model.pages.nodes_held() <= cap);
        model.check();
    }

    #[test]
    fn discard_failure_must_not_resurrect_overwritten_committed_data() {
        use std::sync::atomic::AtomicBool;

        let mut model = Model::new(4);
        let old = vec![0xAAu8; BLOCK];
        let new = vec![0xBBu8; BLOCK];
        model.write(0, &old);
        model.commit();

        // Reopen with an empty tree-node cache so `tree.visit` must read from `device`.
        let mut pages = Pages::open(BLOCK, &model.pages.root(), &model.pages.journal()).unwrap();
        // Full-chunk overwrite sets `self.dirty[0] = new` without loading any tree node.
        block_on(pages.write(&model.device, 0, &new)).unwrap();

        let fail_reads = Arc::new(AtomicBool::new(true));
        let failing = fail_reads.clone();
        model.device.set_op_callback(move |op| {
            if matches!(op, Op::Read) && failing.load(Ordering::Relaxed) {
                return Err(anyhow::anyhow!("injected transient read failure"));
            }
            Ok(())
        });

        let err = block_on(pages.discard(&model.device, 0..1));
        assert!(err.is_err(), "expected discard to fail on injected read error");
        fail_reads.store(false, Ordering::Relaxed);

        let mut got = vec![0u8; BLOCK];
        block_on(pages.read(&model.device, 0, &mut got)).unwrap();
        assert_ne!(
            got, old,
            "failed Pages::discard silently resurrected overwritten committed data (0xAA) \
             because self.dirty was cleared before fallible tree.visit"
        );
        assert_eq!(got, new, "failed Pages::discard must leave uncommitted write (0xBB) intact");
    }

    #[test]
    fn corrupt_leaf_with_duplicate_block_refs_must_not_panic_in_plan() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let data_ext = ExtentId::new(extent_device::fake_device::DEFAULT_CELL, 1);
        let node_ext = ExtentId::new(extent_device::fake_device::DEFAULT_CELL, 2);

        // Extent 1: 2 data blocks + owners claiming (0, 0) and (0, 1).
        let owners1 = format::encode_owners(&[Owner::new(0, 0), Owner::new(0, 1)], BLOCK);
        let mut buf1 = block_on(device.allocate_buffer(2 * BLOCK + owners1.len()));
        buf1.as_mut_slice()[..2 * BLOCK].fill(0x11);
        buf1.as_mut_slice()[2 * BLOCK..].copy_from_slice(&owners1);
        block_on(device.write(data_ext, 0, buf1.as_ref())).unwrap();

        // Extent 2: level-1 leaf node mapping slot 0 -> data_ext[0], slot 1 -> data_ext[1],
        // and slot 2 -> data_ext[0] (duplicate reference to the same extent block).
        let r0 = Ref { extent: data_ext, block: 0, blocks: 2 };
        let r1 = Ref { extent: data_ext, block: 1, blocks: 2 };
        let mut node_block = vec![0u8; BLOCK];
        format::encode_node(&mut node_block, 1, 0, &[Some(r0), Some(r1), Some(r0)]);
        let owners2 = format::encode_owners(&[Owner::new(1, 0)], BLOCK);
        let mut buf2 = block_on(device.allocate_buffer(BLOCK + owners2.len()));
        buf2.as_mut_slice()[..BLOCK].copy_from_slice(&node_block);
        buf2.as_mut_slice()[BLOCK..].copy_from_slice(&owners2);
        block_on(device.write(node_ext, 0, buf2.as_ref())).unwrap();

        let root = TreeRoot {
            size: 3 * BLOCK as u64,
            height: 1,
            top: Some(Ref { extent: node_ext, block: 0, blocks: 1 }),
            sparse: Vec::new(),
        };
        let mut pages = Pages::open(BLOCK, &root, &[]).unwrap();
        let mut next = 10u64;
        let mut mint = || {
            next += 1;
            Ok(ExtentId::new(extent_device::fake_device::DEFAULT_CELL, next))
        };

        // Commit 1 overwrites chunk 0: owner scan counts only (0, 1) live and caches live_counts[data_ext] = 1.
        block_on(pages.write(&device, 0, &vec![0xAA; BLOCK])).unwrap();
        let plan1 = block_on(pages.plan(&device, &mut mint, 16, format::FORMAT.current)).unwrap();
        block_on(plan1.write(&device, None)).unwrap();
        pages.apply(plan1);

        // Commit 2 overwrites chunks 1 and 2: releases 2 refs to data_ext while live_counts[data_ext] == 1.
        // Must return Err cleanly instead of panicking inside shared cladefsd.
        block_on(pages.write(&device, BLOCK as u64, &vec![0xBB; 2 * BLOCK])).unwrap();
        let res = block_on(pages.plan(&device, &mut mint, 16, format::FORMAT.current));
        assert!(
            res.is_err(),
            "Pages::plan must return an error on corrupt duplicate block refs instead of panicking"
        );
    }

    /// board 15418: raising `sparse_denom` to 8 defers compaction until an extent drops strictly
    /// below 1/8 live, allowing hot extents overwritten in multiple commits to die naturally while
    /// persisting sparse extents in the committed root once they cross the threshold.
    #[test]
    fn sparse_denom_8_defers_until_below_one_eighth_live() {
        let mut model = Model::new(64);
        model.pages.set_sparse_denom(8);

        // Extent A (16 blocks): overwrite 14 blocks -> 2 live (= 1/8, NOT < 1/8) -> not sparse yet.
        model.write(0, &vec![1; BLOCK * 16]);
        model.commit();
        let ext_a = model.device.extents()[0];
        model.write(0, &vec![2; BLOCK * 14]);
        model.commit();
        assert_eq!(model.pages.root().sparse, Vec::new(), "2/16 live must not trigger denom=8");
        assert!(model.device.extents().contains(&ext_a));

        // Overwrite 1 more block -> 1 live (< 1/8) -> durably scheduled in root.sparse.
        model.write(BLOCK as u64 * 14, &vec![3; BLOCK]);
        model.commit();
        assert_eq!(model.pages.root().sparse, vec![(ext_a, 16)]);

        // Next commit compacts A and frees it.
        model.write(BLOCK as u64 * 100, &[4; BLOCK]);
        model.commit();
        assert!(!model.device.extents().contains(&ext_a), "sparse extent A must be compacted");
        model.check();
    }

    /// Review 477 #3013: when a single commit turns more than `SPARSE_KEPT` (16) extents sparse,
    /// the overflow past 16 must be retained in memory and compacted on the next commit rather
    /// than dropped permanently.
    #[test]
    fn sparse_overflow_past_sparse_kept_is_compacted_on_next_commit() {
        let mut model = Model::new(16);
        model.pages.set_sparse_denom(8);

        let count = SPARSE_KEPT + 8; // 24 > 16
        let mut orig_extents = Vec::with_capacity(count);
        for i in 0..count {
            let before: BTreeSet<ExtentId> = model.device.extents().into_iter().collect();
            model.write((i * 16 * BLOCK) as u64, &vec![(i as u8).wrapping_add(1); 16 * BLOCK]);
            model.commit();
            let added: Vec<ExtentId> =
                model.device.extents().into_iter().filter(|e| !before.contains(e)).collect();
            // First added extent is the 16-block data extent (nodes are packed separately).
            orig_extents.push(added[0]);
        }

        // Single commit overwrites 15/16 blocks of every one of the 24 extents, leaving 1/16 live
        // (< 1/8) in all 24 extents simultaneously.
        for i in 0..count {
            model.write((i * 16 * BLOCK) as u64, &vec![0xE0u8.wrapping_add(i as u8); 15 * BLOCK]);
        }
        model.commit();
        assert_eq!(
            model.pages.root().sparse.len(),
            SPARSE_KEPT,
            "persisted root.sparse stays capped at SPARSE_KEPT"
        );

        // Next commit must compact ALL 24 sparse extents (not only the 16 in root.sparse).
        model.write(((count + 1) * 16 * BLOCK) as u64, &[0x99; BLOCK]);
        model.commit();
        let remaining: BTreeSet<ExtentId> = model.device.extents().into_iter().collect();
        for (i, ext) in orig_extents.iter().enumerate() {
            assert!(
                !remaining.contains(ext),
                "sparse extent #{i} ({ext:?}) beyond SPARSE_KEPT must be compacted on next commit"
            );
        }
        model.check();
    }

    /// Board 2564 (TASK-584 AC2): discarding across reopened committed data (empty `live_counts`,
    /// exercising `survivors` filtering without per-chunk `left` entries), mixed with a partial
    /// overwrite and a mapped region larger than `REMAP_BATCH`, frees dead extents, zeroes
    /// previously cached `recent` chunks inside the hole, and keeps `recent.len() <= REMAP_BATCH`.
    #[test]
    fn discard_reopened_and_mapped_region_keeps_recent_bounded_and_frees_extents() {
        let mut model = Model::new(16);
        let total_chunks = REMAP_BATCH as usize + 512; // 1536 chunks across ~10 leaves
        let payload = vec![0x5Au8; total_chunks * BLOCK];
        model.write(0, &payload);
        model.commit();
        let old_extents: BTreeSet<ExtentId> = model.device.extents().into_iter().collect();
        assert!(!old_extents.is_empty());

        // Reopen with empty `live_counts` and empty `Tree.nodes` cache so `plan` takes the
        // uncached `survivors` path and reloads leaf nodes from `device`.
        model.reopen();
        let mut memory = vec![0u8; total_chunks * BLOCK];
        let base = std::ptr::NonNull::new(memory.as_mut_ptr()).unwrap();
        model.pages.set_region(Some((base, memory.len() as u64)));
        model.pages.mark_mapped([(0..total_chunks as u64, true)]);
        // Seed chunk 0 into `recent` by rewriting + committing it first.
        model.write(0, &vec![0x77u8; BLOCK]);
        model.commit();
        assert!(model.pages.recent.contains_key(&0));

        // Discard almost the entire image (spanning > REMAP_BATCH chunks) while overwriting one
        // middle chunk so a partial leaf and full-hole leaves are both exercised in one commit.
        model.discard(0..total_chunks as u64);
        model.write(200 * BLOCK as u64, &vec![0xCCu8; BLOCK]);
        model.commit();

        assert!(
            model.pages.recent.len() <= REMAP_BATCH as usize,
            "recent len {} exceeded REMAP_BATCH ({REMAP_BATCH})",
            model.pages.recent.len()
        );
        assert_eq!(
            model.pages.recent.get(&0).map(|b| &b[..]),
            Some(&vec![0u8; BLOCK][..]),
            "discarded chunk already in recent must be zeroed"
        );
        let remaining: BTreeSet<ExtentId> = model.device.extents().into_iter().collect();
        for ext in &old_extents {
            assert!(
                !remaining.contains(ext),
                "discarded extent {ext:?} was not freed after reopen"
            );
        }
        // Review 498 #3127: discarding a range entirely past the mapped window must not insert
        // unmapped chunks into `recent` even when earlier mapped chunks are stale.
        model.pages.take_stale();
        memory[200 * BLOCK..201 * BLOCK].fill(0xCC);
        let unmapped_start = total_chunks as u64;
        model.write(unmapped_start * BLOCK as u64, &vec![0x33u8; 64 * BLOCK]);
        model.commit();
        model.write(0, &vec![0x44u8; BLOCK]);
        model.commit();
        let recent_before = model.pages.recent.len();
        model.discard(unmapped_start..unmapped_start + 64);
        model.commit();
        assert_eq!(
            model.pages.recent.len(),
            recent_before,
            "unmapped discard beyond mapped window must not add entries to recent"
        );
        model.check();
    }
}
