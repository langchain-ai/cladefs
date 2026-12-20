// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Commit planning, layout, radix-tree rebuild, application, and range resolution.

use super::*;

/// Source of a chunk being written during [`Pages::plan`], avoiding per-flush `BTreeMap` allocation.
#[derive(Clone, Copy)]
pub(super) enum ChunkSource {
    Dirty(usize),
    JournalCache,
    Recent,
    Rewritten(usize),
}

/// Maximum per-vector capacity retained in [`PlanScratch`] across flushes so a large discard or
/// bulk write never pins planning memory for the lifetime of the disk (review 299).
pub(super) const MAX_SCRATCH_CAP: usize = 4096;

/// Reusable scratch containers for [`Pages::plan`] (board 15419).
#[derive(Default)]
pub(super) struct PlanScratch {
    pub(super) written: Vec<(u64, ChunkSource)>,
    pub(super) rebuilt: Vec<Place>,
    pub(super) level_cur: Vec<u64>,
    pub(super) level_next: Vec<u64>,
    pub(super) left: Vec<Place>,
    pub(super) parents: Vec<Place>,
    pub(super) touched_map: HashMap<ExtentId, (u32, u32)>,
    pub(super) touched: Vec<(ExtentId, u32, u32)>,
    pub(super) live_rem: Vec<u32>,
    pub(super) uncached: Vec<(ExtentId, u32)>,
    pub(super) chunk_refs: Vec<(u64, Ref)>,
    pub(super) rebuilt_nodes: Vec<(Place, Option<usize>)>,
    pub(super) patches: Vec<(usize, usize)>,
}

impl PlanScratch {
    pub(super) fn clear_and_trim(&mut self) {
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

pub(super) enum RewrittenEntry {
    JournalCache,
    Recent,
    Owned(Box<[u8]>),
}

pub(super) struct JournalFold {
    pub(super) promoted_extents: HashMap<ExtentId, u32>,
    pub(super) promoted_owners: Vec<(ExtentId, Box<[Owner]>)>,
    pub(super) promoted_chunks: Vec<(u64, Ref)>,
    pub(super) rewritten: BTreeMap<u64, RewrittenEntry>,
}

pub(super) struct PlanShape {
    pub(super) counts: Vec<u64>,
    pub(super) old_counts: Vec<u64>,
    pub(super) height: u32,
    pub(super) old_height: u32,
}

impl PlanShape {
    pub(super) fn contains(&self, (level, index): Place) -> bool {
        level <= self.height && index < self.counts.get(level as usize).copied().unwrap_or(0)
    }

    pub(super) fn contained(&self, (level, index): Place) -> bool {
        level <= self.old_height && index < self.old_counts[level as usize]
    }
}

pub(super) struct Classified {
    pub(super) dead: Vec<ExtentId>,
    pub(super) sparse: Vec<(ExtentId, u32)>,
    pub(super) overflow_sparse: Vec<(ExtentId, u32)>,
    pub(super) live_updates: Vec<(ExtentId, u32)>,
}

pub(super) struct Layout {
    pub(super) extents: Vec<(ExtentId, u32)>,
    pub(super) data: Vec<u8>,
    pub(super) owners: Vec<Owner>,
    pub(super) changed_ranges: Vec<Range<u64>>,
    pub(super) max_blocks: usize,
}

pub(super) struct Rebuilt {
    pub(super) nodes: Vec<(Place, Option<Node>)>,
    pub(super) top: Option<Ref>,
}

impl Pages {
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

    /// Plans the commit of what changed since the last: the extents to write, whose IDs `mint`
    /// gives, at most `max_blocks` each, and what it makes of the tree. It reads the nodes it
    /// rewrites and those of what it leaves, the owners of the extents it leaves blocks of, and
    /// the live blocks of the extents the last commit left sparse, which it writes again. Any
    /// pending delta-journal entries are folded into the radix tree and retired.
    pub async fn plan(
        &mut self,
        device: &dyn Device,
        mint: impl FnMut() -> Result<ExtentId, Error>,
        max_blocks: u32,
        format_version: u32,
    ) -> Result<Plan, Error> {
        self.plan_cancellable(device, mint, max_blocks, format_version, None).await
    }

    /// Cancellable variant of [`Pages::plan`] that stops before committing if `cancel` is set
    /// during cold metadata/owner reads (board 18707).
    pub async fn plan_cancellable(
        &mut self,
        device: &dyn Device,
        mut mint: impl FnMut() -> Result<ExtentId, Error>,
        max_blocks: u32,
        format_version: u32,
        cancel: Option<&AtomicBool>,
    ) -> Result<Plan, Error> {
        check_cancel(cancel)?;
        let (block_size, fanout) = (self.block_size(), self.tree.fanout);
        let n = chunks(self.size, block_size);
        let counts = level_counts(n, fanout);
        let height = counts.len() as u32 - 1;
        let old_counts = self.tree.counts.clone();
        let (old_n, old_height) = (old_counts[0], self.tree.height());
        assert!(self.cut <= old_n.min(n), "cut at {} of {old_n} and {n}", self.cut);
        let shape = PlanShape { counts, old_counts, height, old_height };
        let JournalFold { promoted_extents, promoted_owners, promoted_chunks, mut rewritten } =
            self.fold_journal(device, cancel).await?;
        check_cancel(cancel)?;
        let journal_rewritten_chunks = rewritten.len() as u64;
        let sparse_t0 = crate::Timer::start();
        let forced =
            self.compact_sparse(device, &shape, &promoted_chunks, &mut rewritten, cancel).await?;
        check_cancel(cancel)?;
        let sparse_chunks = (rewritten.len() as u64).saturating_sub(journal_rewritten_chunks);
        let plan_sparse_ns = sparse_t0.elapsed_ns();
        let mut scratch = std::mem::take(&mut self.scratch);

        let rewritten_chunks = self.written_chunks(&mut scratch, rewritten);
        let res = async {
            self.collect_changes(device, &shape, &mut scratch, &promoted_chunks, forced, cancel)
                .await?;
            self.scan_liveness(device, &shape, &mut scratch, cancel).await?;
            let Classified { dead, sparse, overflow_sparse, live_updates } =
                self.classify(device, &scratch, &promoted_extents, cancel).await?;
            let mut layout = self.layout(
                &mut scratch,
                &mut mint,
                max_blocks,
                height,
                promoted_chunks,
                &rewritten_chunks,
            )?;
            let Rebuilt { nodes, top } =
                self.rebuild(&shape, &mut scratch, &mut mint, &mut layout, format_version)?;
            let Layout { data, owners, extents, changed_ranges, .. } = layout;
            let counts = shape.counts;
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
        .await;
        scratch.clear_and_trim();
        self.scratch = scratch;
        res
    }

    pub(super) fn written_chunks(
        &self,
        scratch: &mut PlanScratch,
        rewritten: BTreeMap<u64, RewrittenEntry>,
    ) -> Vec<Box<[u8]>> {
        scratch.written.clear();
        scratch.written.reserve(self.dirty.len() + rewritten.len());
        for (&index, &off) in &self.dirty {
            scratch.written.push((index, ChunkSource::Dirty(off)));
        }
        let mut rewritten_chunks: Vec<Box<[u8]>> = Vec::new();
        if !rewritten.is_empty() {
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
            scratch.written.sort_unstable_by_key(|&(index, _)| index);
        }
        rewritten_chunks
    }

    pub(super) async fn collect_changes(
        &mut self,
        device: &dyn Device,
        shape: &PlanShape,
        scratch: &mut PlanScratch,
        promoted_chunks: &[(u64, Ref)],
        forced: BTreeSet<Place>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        let fanout = self.tree.fanout;
        let (n, old_n) = (shape.counts[0], shape.old_counts[0]);
        let (height, old_height) = (shape.height, shape.old_height);

        // The nodes to write: above each chunk written, above each punched hole range in O(tree
        // nodes) without expanding holes per page (board 2564 / TASK-584 AC2), along the end's
        // path if the tree's shape changed, above chunks the last commit had that are cut, and the
        // live nodes of sparse extents, with what is above them. Built level by level from unique
        // indices so large discards never materialize duplicate ancestor paths (review 299).
        scratch.rebuilt.clear();
        scratch.level_cur.clear();
        for index in scratch
            .written
            .iter()
            .map(|&(index, _)| index)
            .chain(promoted_chunks.iter().map(|&(index, _)| index))
        {
            let parent = index / fanout;
            if scratch.level_cur.last().copied() != Some(parent) {
                scratch.level_cur.push(parent);
            }
        }
        for range in &self.holes {
            debug_assert!(!range.is_empty() && range.end <= self.cut);
            scratch.level_cur.extend(self.tree.leaves(range));
        }
        if n > 0 && (n != old_n || height != old_height || self.cut < old_n) {
            scratch.level_cur.push((n - 1) / fanout);
        }
        scratch.left.clear();
        if self.cut < old_n {
            self.tree
                .visit_cancellable(
                    device,
                    self.cut..u64::MAX,
                    cancel,
                    |place @ (level, index), _| {
                        if !shape.contains(place) || level == 0 {
                            scratch.left.push(place);
                        }
                        if level == 0 && index < n {
                            scratch.level_cur.push(index / fanout);
                        }
                    },
                )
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
        self.tree.load_cancellable(device, scratch.parents.iter().copied(), cancel).await?;
        Ok(())
    }

    pub(super) async fn classify(
        &self,
        device: &dyn Device,
        scratch: &PlanScratch,
        promoted_extents: &HashMap<ExtentId, u32>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Classified, Error> {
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
        if !self.journal.entries.is_empty() {
            self.verify_unverified_journal_disjoint(device, cancel).await?;
            for entry in &self.journal.entries {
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
        Ok(Classified { dead, sparse, overflow_sparse, live_updates })
    }

    pub(super) fn layout(
        &mut self,
        scratch: &mut PlanScratch,
        mint: &mut impl FnMut() -> Result<ExtentId, Error>,
        max_blocks: u32,
        height: u32,
        promoted_chunks: Vec<(u64, Ref)>,
        rewritten_chunks: &[Box<[u8]>],
    ) -> Result<Layout, Error> {
        let (block_size, fanout) = (self.block_size(), self.tree.fanout);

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
        Ok(Layout { extents, data, owners, changed_ranges, max_blocks })
    }

    pub(super) fn rebuild(
        &mut self,
        shape: &PlanShape,
        scratch: &mut PlanScratch,
        mint: &mut impl FnMut() -> Result<ExtentId, Error>,
        layout: &mut Layout,
        format_version: u32,
    ) -> Result<Rebuilt, Error> {
        let (block_size, fanout) = (self.block_size(), self.tree.fanout);
        let (height, old_height) = (shape.height, shape.old_height);
        let counts = &shape.counts;
        let max_blocks = layout.max_blocks;
        let Layout { data, owners, extents, .. } = layout;
        let chunk_extents = extents.len();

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
                Some((_, existing)) if shape.contained((level, index)) => {
                    existing.clone_pooled(node_pool)
                }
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
        Ok(Rebuilt { nodes, top })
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
        if !self.journal.entries.is_empty() {
            self.journal.clear();
            self.journal_cache.clear();
            self.journal_owned.clear();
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

impl TreeSnapshot {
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
            return Ok((Vec::new(), self.empty_loaded()));
        }

        // Collect the distinct leaf nodes needed for the requested ranges (bounded by `max_leaves`).
        let mut needed_leaves = BTreeSet::new();
        for range in chunk_ranges {
            let known = range.start.min(committed)..range.end.min(committed);
            if known.is_empty() || journal_covers(&self.journal, &known) {
                continue;
            }
            for leaf in self.tree.leaves(&known) {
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
                let node = self.tree.level(h).read(device, 0, top_ref, false).await?;
                self.tree.nodes.insert(top_place, (0, node));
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
                let geometry = self.tree.level(level);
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
                    let mut stream = futures::stream::iter(missing)
                        .map(|(c_idx, child_ref)| async move {
                            Ok::<_, Error>((
                                c_idx,
                                geometry.read(device, c_idx, child_ref, false).await?,
                            ))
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

        Ok((resolved, self.into_loaded()))
    }
}

/// A commit of the contents, planned ([`Pages::plan`]).
pub(crate) struct Plan {
    /// The blocks to write, in order, the extents' one after another.
    pub(super) data: Vec<u8>,
    /// What each of them holds.
    pub(super) owners: Vec<Owner>,
    /// The extents to write, and the blocks each holds.
    pub(super) extents: Vec<(ExtentId, u32)>,
    /// The chunk ranges it writes or discards.
    pub(super) changed: Vec<Range<u64>>,
    /// The nodes it writes, their children; or none, a node of holes.
    pub(super) nodes: Vec<(Place, Option<Node>)>,
    /// The counts of the tree's levels.
    pub(super) counts: Vec<u64>,
    /// The contents, as the commit leaves them.
    pub root: TreeRoot,
    /// Sparse extents beyond `SPARSE_KEPT` retained in memory for the next commit (review 477
    /// #3013).
    pub(super) overflow_sparse: Vec<(ExtentId, u32)>,
    /// The extents the commit leaves unreferenced.
    pub dead: Vec<ExtentId>,
    /// Updated post-commit live block counts for every extent touched by this commit.
    pub(super) live_updates: Vec<(ExtentId, u32)>,
    /// Owner trailers for zero-copy promoted delta-journal extents, cached on `apply`.
    pub(super) promoted_owners: Vec<(ExtentId, Box<[Owner]>)>,
    /// Nanoseconds spent reading sparse live chunks during planning.
    pub plan_sparse_ns: u64,
    /// Number of live chunks rewritten from sparse extents during planning.
    pub sparse_chunks: u64,
    /// Block device format version to stamp on written owner trailers.
    pub(super) format_version: u32,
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
                Some(_) => Failure::from_fused_commit(error),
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

impl Failure {
    pub(super) fn from_fused_commit(error: Error) -> Self {
        if error.is::<extent_device::BeforeCommit>() {
            Self::Writing(error)
        } else {
            Self::Committing(error)
        }
    }
}
