// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Delta-journal index, overlay, planning, application, and checkpoint folding.

use super::*;

/// Whether every chunk in `chunks` is covered by the delta-journal overlay (requiring no
/// radix-tree lookup).
pub(super) fn journal_covers(overlay: &BTreeMap<u64, Ref>, chunks: &Range<u64>) -> bool {
    !overlay.is_empty()
        && chunks.end.saturating_sub(chunks.start) <= overlay.len() as u64
        && (chunks.start..chunks.end).all(|c| overlay.contains_key(&c))
}

pub(super) struct JournalIndex {
    /// Committed delta-journal entries (oldest to newest), mirroring `Root::journal` (v3+).
    pub(super) entries: Vec<JournalEntry>,
    /// Per-entry count of blocks still live (not shadowed by a newer journal entry).
    pub(super) live: Vec<u32>,
    /// Total blocks across all entries in `journal`.
    pub(super) blocks: u32,
    /// Serialized byte length of the `journal` section (`format::journal_section_bytes(&journal)`).
    pub(super) bytes: usize,
    /// Immutable overlay mapping `chunk_idx -> Ref` (newest journal entry wins), `Arc`-shared with
    /// unlocked [`TreeSnapshot`]s.
    pub(super) overlay: Arc<BTreeMap<u64, Ref>>,
    /// Index in `entries` that currently owns each chunk in `overlay`.
    pub(super) owner: HashMap<u64, usize>,
}

impl JournalIndex {
    pub(super) fn new(journal: &[JournalEntry]) -> Self {
        let mut index = Self {
            entries: journal.to_vec(),
            live: vec![0; journal.len()],
            blocks: 0,
            bytes: format::journal_section_bytes(journal),
            overlay: Arc::new(BTreeMap::new()),
            owner: HashMap::new(),
        };
        for (idx, entry) in journal.iter().enumerate() {
            let blocks = entry.total_blocks();
            index.blocks += blocks;
            index.record(idx, entry, blocks);
        }
        index
    }

    pub(super) fn record(&mut self, idx: usize, entry: &JournalEntry, blocks: u32) {
        let overlay = Arc::make_mut(&mut self.overlay);
        let mut block_off = 0u32;
        for run in &entry.runs {
            for i in 0..u32::from(run.blocks) {
                let chunk = run.chunk_start + u64::from(i);
                if let Some(prev_idx) = self.owner.insert(chunk, idx)
                    && prev_idx != usize::MAX
                {
                    self.live[prev_idx] -= 1;
                }
                self.live[idx] += 1;
                overlay.insert(chunk, Ref { extent: entry.extent, block: block_off, blocks });
                block_off += 1;
            }
        }
    }

    pub(super) fn append(&mut self, entry: JournalEntry, cancelled_mask: u64) {
        let blocks = entry.total_blocks();
        let entry_bytes = entry.encoded_bytes();
        if cancelled_mask != 0 {
            // Compact in place. Cancelled owners are overwritten by this entry.
            let mut remap = [usize::MAX; MAX_JOURNAL_ENTRIES];
            let mut new_blocks = 0u32;
            let mut new_bytes = 4usize;
            let mut write_i = 0usize;
            let old_len = self.entries.len();
            for old_i in 0..old_len {
                if (cancelled_mask & (1u64 << old_i)) == 0 {
                    remap[old_i] = write_i;
                    if write_i != old_i {
                        self.entries.swap(write_i, old_i);
                        self.live[write_i] = self.live[old_i];
                    }
                    new_blocks += self.entries[write_i].total_blocks();
                    new_bytes += self.entries[write_i].encoded_bytes();
                    write_i += 1;
                }
            }
            self.entries.truncate(write_i);
            self.live.truncate(write_i);
            for owner_idx in self.owner.values_mut() {
                *owner_idx = remap[*owner_idx];
            }

            self.blocks = new_blocks;
            self.bytes = new_bytes;
        }
        let idx = self.entries.len();
        self.blocks += blocks;
        self.bytes += entry_bytes;
        self.live.push(0);
        self.record(idx, &entry, blocks);
        self.entries.push(entry);
        if cancelled_mask != 0 {
            debug_assert!(self.owner.values().all(|&i| i < self.entries.len()));
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.live.clear();
        self.blocks = 0;
        self.bytes = 4;
        self.owner.clear();
        self.overlay = Arc::new(BTreeMap::new());
    }
}

/// Overlays sorted, coalesced `populated` ranges as `true` onto `base` coarse ranges and coalesces
/// adjacent entries with the same flag.
pub(super) fn overlay_populated(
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

impl Pages {
    /// Verifies that no extent in `self.unverified_journal` is referenced anywhere in the
    /// committed radix tree (`self.tree`), using bounded batched reads on a temporary `Tree` so
    /// `self.tree.nodes` is neither evicted nor polluted (review 458 #2918).
    pub(super) async fn verify_unverified_journal_disjoint(
        &self,
        device: &dyn Device,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        if self.unverified_journal.is_empty() || self.tree.top.is_none() {
            return Ok(());
        }
        let mut tree = self.tree.detached(HashMap::new(), self.tree.max_nodes);
        let mut aliased = None;
        tree.visit_cancellable(device, 0..u64::MAX, cancel, |_, at| {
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
            if let Some(&old_idx) = self.journal.owner.get(&chunk) {
                decrements[old_idx] += 1;
                if decrements[old_idx] == self.journal.live[old_idx] {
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
            let next_blocks = self.journal.blocks + n as u32;
            let next_bytes = self.journal.bytes + candidate_entry_bytes;
            if self.journal.entries.len() + 1 > MAX_JOURNAL_ENTRIES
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
            for (idx, entry) in self.journal.entries.iter().enumerate() {
                let dec = decrements[idx];
                if self.journal.live[idx] == dec {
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
        self.journal.append(entry, cancelled_mask);

        let bs = self.tree.block_size;
        let dirty = std::mem::take(&mut self.dirty);
        if !self.journal_cache.is_empty() && !dead.is_empty() {
            self.journal_cache.retain(|k, _| self.journal.overlay.contains_key(k));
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

    pub(super) async fn fold_journal(
        &self,
        device: &dyn Device,
        cancel: Option<&AtomicBool>,
    ) -> Result<JournalFold, Error> {
        let block_size = self.block_size();
        // Promote self-owned delta-journal extents (`journal_owned`, carrying valid owners
        // trailers and still >= 1/sparse_denom live) directly into the radix tree without
        // rewriting their data blocks; fold any remaining (older unowned or sparse) journal chunks
        // into `rewritten` before sparse compaction so newer journal bytes take precedence over
        // stale blocks in sparse radix-tree extents.
        let mut promoted_extents: HashMap<ExtentId, u32> = HashMap::new();
        let mut promoted_owners: Vec<(ExtentId, Box<[Owner]>)> = Vec::new();
        let mut promoted_chunks: Vec<(u64, Ref)> = Vec::new();
        let mut rewritten: BTreeMap<u64, RewrittenEntry> = BTreeMap::new();
        if !self.journal.entries.is_empty() {
            if !self.journal_owned.is_empty() {
                let mut promote = |entry: &JournalEntry, live: u32| {
                    if self.journal_owned.contains(&entry.extent)
                        && !self.unverified_journal.contains(&entry.extent)
                    {
                        if live > 0
                            && (live as u64) * self.sparse_denom
                                >= u64::from(entry.total_blocks()) + 1
                        {
                            promoted_extents.insert(entry.extent, live);
                            let mut ext_owners = Vec::with_capacity(entry.total_blocks() as usize);
                            for run in &entry.runs {
                                for i in 0..u64::from(run.blocks) {
                                    ext_owners.push(Owner::new(0, run.chunk_start + i));
                                }
                            }
                            promoted_owners.push((entry.extent, ext_owners.into_boxed_slice()));
                        }
                    }
                };
                if self.cut == self.tree.counts[0] && self.holes.is_empty() {
                    // Common case: start from exact `self.journal.live` and subtract chunks
                    // overwritten by `self.dirty` without scanning `self.journal.overlay` or
                    // allocating a `HashMap`.
                    let mut live_by_idx = [0u32; MAX_JOURNAL_ENTRIES];
                    for (i, &l) in self.journal.live.iter().enumerate() {
                        live_by_idx[i] = l;
                    }
                    for &chunk in self.dirty.keys() {
                        if let Some(&idx) = self.journal.owner.get(&chunk) {
                            live_by_idx[idx] -= 1;
                        }
                    }
                    for (idx, entry) in self.journal.entries.iter().enumerate() {
                        promote(entry, live_by_idx[idx]);
                    }
                } else {
                    let mut live_per_ext: HashMap<ExtentId, u32> =
                        HashMap::with_capacity(self.journal.entries.len());
                    for (&index, &at) in self.journal.overlay.iter() {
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
                    for entry in &self.journal.entries {
                        promote(entry, live_per_ext.get(&entry.extent).copied().unwrap_or(0));
                    }
                }
            }
            let mut journal_reads: Vec<(ExtentId, u32, u64)> = Vec::new();
            for (&index, &at) in self.journal.overlay.iter() {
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
                read_rewrites(device, block_size, journal_reads, &mut rewritten, cancel).await?;
            }
        }
        Ok(JournalFold { promoted_extents, promoted_owners, promoted_chunks, rewritten })
    }
}

/// A small in-place commit planned as a single delta-journal extent ([`Pages::plan_journal`]),
/// carrying an optional owners trailer so checkpoints can promote it directly into the radix tree.
pub(crate) struct JournalPlan {
    /// When `dirty_buf_len > 0`, holds only the optional owners trailer (block data is read
    /// zero-copy from `Pages::dirty_buf[..dirty_buf_len]`); otherwise holds blocks + owners.
    pub(super) data: Vec<u8>,
    pub(super) dirty_buf_len: usize,
    pub extent: ExtentId,
    pub entry: JournalEntry,
    /// Bitmask of cancelled entries in `Pages::journal` (`MAX_JOURNAL_ENTRIES = 64`), avoiding
    /// cloning remaining `JournalEntry`s on every overwrite cancellation.
    pub cancelled_mask: u64,
    pub(super) changed: Vec<u64>,
    pub dead: Vec<ExtentId>,
    pub(super) has_owners: bool,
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
                .map_err(Failure::from_fused_commit);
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
                .map_err(Failure::from_fused_commit);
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
                Some(_) => Failure::from_fused_commit(error),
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
