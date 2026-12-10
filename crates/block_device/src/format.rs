// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a block device keeps on its extent device: the root, and the nodes of its tree.
//!
//! **Refs.** A block of an extent is named by a ref of 24 bytes: the extent's cell and sequence
//! number, the block's index in it, and how many blocks the extent holds, which no ref to an
//! extent says otherwise; none, a ref of zeros, is a hole.
//!
//! **Versions.** The family is frozen (doc-28): every later build reads every version of
//! [`FORMAT`]'s range. Each object an extent holds says its version, as it outlives the root
//! that wrote it: a commit leaves the blocks it doesn't rewrite where they are, under a root of
//! a newer version, and a fork reads its parent's. The root, a node's trailer and an owners'
//! list each say theirs; a list of dying extents is read by its root's, which alone names it.
//!
//! **Nodes.** A node is a block of refs, `fanout` of them, then a trailer: [`NODE_MAGIC`], its
//! version, and its place, its level and its index at that level, packed as an [`Owner`], which
//! its reader checks against where it looked for it.
//!
//! **Owners.** An extent a commit writes holds its blocks, then their owners: a version and how
//! many owners follow, then what each block holds, a chunk (level 0) or a node, as its level and
//! index packed in 8 bytes ([`Owner`]), padded to whole blocks ([`owner_blocks`]). A ref's
//! `blocks` counts the blocks alone. A block is live while the tree names it where its owner
//! says; a commit reads the owners of the extents it leaves blocks of, to know which live on
//! (TASK-440).
//!
//! **The root.** [`ROOT_MAGIC`], its version, the sequence number minting goes on from, the extents
//! to free once the root is durable, and the extent listing more of them, if any, and the tree
//! ([`TreeRoot`]): the contents' size, the tree's height, the ref to its top node, and the extents
//! the last commit left less than half live, to be compacted by the next, at most
//! [`SPARSE_KEPT`]. An extent device's root is small ([`extent_device::MAX_ROOT`], the extent
//! daemon's 4 KiB), and the root at its largest fits it ([`MAX_ROOT_BYTES`]).

use anyhow::{Context as _, Error, ensure};
use extent_device::ExtentId;

/// The bytes of a ref.
const REF_BYTES: usize = 24;

/// The bytes of a node's trailer.
const TRAILER_BYTES: usize = 16;

/// What a node's trailer starts with.
const NODE_MAGIC: u32 = u32::from_le_bytes(*b"FXSN");

/// What a block device's root starts with.
const ROOT_MAGIC: &[u8; 8] = b"CLADEBLK";

/// The family, frozen at 2 (doc-28, board 10052): 1, one tree (board 5790); 2, nodes and owners'
/// lists saying their version; 3 (storage ratchet >= 4), root-indexed delta journal (`Root::journal`).
pub(crate) const FORMAT: formats::Format = formats::Format::new("block device", 2, 3);

/// Storage ratchet version that enables block device format v3 (root-indexed delta journal).
pub(crate) const JOURNAL_STORAGE_VERSION: u32 = 4;

/// Block device format version to write for a given bucket `storage` ratchet version.
pub(crate) const fn format_for_storage(storage: u32) -> u32 {
    if storage >= JOURNAL_STORAGE_VERSION { 3 } else { 2 }
}

/// The most delta-journal entries a v3 root holds before checkpointing into the radix tree.
pub(crate) const MAX_JOURNAL_ENTRIES: usize = 64;

/// The most contiguous chunk runs a single delta-journal entry may hold.
pub(crate) const MAX_JOURNAL_RUNS_PER_ENTRY: usize = 16;

/// The most blocks a single small delta-journal flush writes without checkpointing (64 KiB at
/// 4 KiB blocks). Keeping this at 16 ensures small WAL flushes stay on the delta journal while
/// larger coalesced batches go straight to the radix tree without 2x journal-then-checkpoint
/// write amplification.
pub(crate) const MAX_JOURNAL_BLOCKS_PER_ENTRY: u32 = 16;

/// The most total blocks retained across all entries in the delta journal before checkpointing
/// (2 MiB at 4 KiB blocks, keeping device space within `3x` of small databases while delta-journal
/// extents are still promoted zero-copy into the radix tree at checkpoint).
pub(crate) const MAX_JOURNAL_TOTAL_BLOCKS: u32 = 512;

/// Hard decode cap on total blocks across all journal entries in an untrusted v3 root, bounding
/// recovery memory while permitting future writer-side tuning of `MAX_JOURNAL_TOTAL_BLOCKS`.
pub(crate) const MAX_JOURNAL_DECODE_BLOCKS: u32 = 4096;

/// Maximum serialized byte size of the v3 delta-journal section in `Root` (including its 4-byte
/// entry count). Chosen so `MAX_ROOT_BYTES_V2 + MAX_JOURNAL_BYTES <= extent_device::MAX_ROOT`.
pub(crate) const MAX_JOURNAL_BYTES: usize = 2048;

/// The bytes before an extent's owners: their version, and how many follow.
pub(crate) const OWNERS_HEADER: usize = 8;

/// The most extents the tree names to compact at the next commit: more are left as they are until
/// a later commit leaves blocks of them again.
pub(crate) const SPARSE_KEPT: usize = 16;

/// The most dying extents a root names itself: more are listed in an extent of their own.
pub(crate) const DYING_KEPT: usize = 64;

/// The most dying extents a list names: 16 MiB of them, which a flush leaving more dying fails
/// before it writes anything, and a root read back naming more is refused (board 8549). Within
/// the extent daemon's largest extent (doc-4's `max_extent`, 64 MiB), and within a daemon
/// device's transfer buffers (`cladefs::DaemonDevice`'s 32 MiB), whose allocation of more panics
/// (hotbed review 57). A flush of 4 KiB blocks in extents of 1024 leaves that many dying having
/// discarded 4 TiB.
pub(crate) const MAX_LISTED: u64 = (16 << 20) / 16;

/// The most blocks a single extent may hold in decoded refs and sparse lists: 1 Mi blocks (64 MiB
/// even at minimum 64-byte blocks; owners list at most 8 MiB, well within transfer limits),
/// stopping untrusted roots/nodes from requesting multi-GiB owner allocations (board 15079).
pub(crate) const MAX_EXTENT_BLOCKS: u32 = 1 << 20;

/// Maximum byte length of an extent's owners list accepted when reading untrusted metadata
/// (16 MiB, matching [`MAX_LISTED`]; board 15079).
pub(crate) const MAX_OWNERS_BYTES: usize = 16 << 20;

/// The bytes of the largest v2 root: [`DYING_KEPT`] dying extents and [`SPARSE_KEPT`] to compact.
pub(crate) const MAX_ROOT_BYTES_V2: usize = ROOT_MAGIC.len()
    + 4
    + 8
    + 8
    + DYING_KEPT * 16
    + 24
    + (8 + 4 + REF_BYTES + 8 + SPARSE_KEPT * 20);

/// The bytes of the largest v3 root, including the bounded delta-journal section.
pub(crate) const MAX_ROOT_BYTES: usize = MAX_ROOT_BYTES_V2 + MAX_JOURNAL_BYTES;

/// The bytes of a block's owner in an extent's list of them.
pub(crate) const OWNER_BYTES: usize = 8;

/// What a block of an extent holds: chunk `index` at level 0, or node `index` of `level`, packed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Owner(u64);

/// By its level and index, as the corpus's cases say it (doc-28): never otherwise.
impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Owner").field("level", &self.level()).field("index", &self.index()).finish()
    }
}

impl Owner {
    const LEVEL_SHIFT: u32 = 58;

    pub fn new(level: u32, index: u64) -> Self {
        assert!(index >> Self::LEVEL_SHIFT == 0 && level < 63, "node {index} of level {level}");
        Self((level as u64) << Self::LEVEL_SHIFT | index)
    }

    pub fn from_le_bytes(bytes: [u8; OWNER_BYTES]) -> Self {
        Self(u64::from_le_bytes(bytes))
    }

    pub fn level(self) -> u32 {
        (self.0 >> Self::LEVEL_SHIFT) as u32
    }

    pub fn index(self) -> u64 {
        self.0 & ((1 << Self::LEVEL_SHIFT) - 1)
    }
}

/// The blocks after an extent's `blocks` that list their owners, in blocks of `block_size`.
pub(crate) fn owner_blocks(blocks: u32, block_size: usize) -> u32 {
    (OWNERS_HEADER + blocks as usize * OWNER_BYTES).div_ceil(block_size) as u32
}

/// Checked byte length of the owners list for `blocks` blocks, bounded by [`MAX_EXTENT_BLOCKS`]
/// and [`MAX_OWNERS_BYTES`] (board 15079).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn owner_bytes(blocks: u32, block_size: usize) -> Option<usize> {
    if blocks == 0 || blocks > MAX_EXTENT_BLOCKS || block_size == 0 {
        return None;
    }
    // A u32 fits a usize on every target cladefs builds for; none, as for the overflows after
    // it, is a length out of bounds, which the caller refuses.
    let payload =
        usize::try_from(blocks).ok()?.checked_mul(OWNER_BYTES)?.checked_add(OWNERS_HEADER)?;
    let bytes = payload.div_ceil(block_size).checked_mul(block_size)?;
    (bytes <= MAX_OWNERS_BYTES).then_some(bytes)
}

/// `owners`' list, padded to whole blocks of `block_size`, stamped with `version`.
pub(crate) fn encode_owners_as(owners: &[Owner], block_size: usize, version: u32) -> Vec<u8> {
    assert!(FORMAT.check(version).is_ok(), "unsupported block device owners version {version}");
    let count = u32::try_from(owners.len()).expect("an extent's blocks number a u32");
    let mut out = Vec::with_capacity(owner_blocks(count, block_size) as usize * block_size);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend(owners.iter().flat_map(|owner| owner.0.to_le_bytes()));
    out.resize(owner_blocks(count, block_size) as usize * block_size, 0);
    out
}

/// Appends level-0 chunk owners for `chunks`, padded to whole blocks of `block_size` and stamped
/// with `version`, directly into `out` without an intermediate allocation.
pub(crate) fn encode_chunk_owners_into(
    chunks: impl ExactSizeIterator<Item = u64>,
    block_size: usize,
    version: u32,
    out: &mut Vec<u8>,
) {
    assert!(FORMAT.check(version).is_ok(), "unsupported block device owners version {version}");
    let count = u32::try_from(chunks.len()).expect("an extent's blocks number a u32");
    let trailer_bytes = owner_blocks(count, block_size) as usize * block_size;
    let start = out.len();
    out.reserve(trailer_bytes);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for chunk in chunks {
        out.extend_from_slice(&Owner::new(0, chunk).0.to_le_bytes());
    }
    out.resize(start + trailer_bytes, 0);
}

#[cfg(test)]
pub(crate) fn encode_owners(owners: &[Owner], block_size: usize) -> Vec<u8> {
    encode_owners_as(owners, block_size, FORMAT.current)
}

/// Validates an extent's 8-byte owners trailer header (`version`, `count`). Untrusted.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn check_owners_header(bytes: &[u8], count: u32) -> Result<(), Error> {
    let mut reader = Reader(bytes);
    FORMAT.check(reader.u32().context("the owners' list ends early")?)?;
    let listed = reader.u32().context("the owners' list ends early")?;
    ensure!(listed == count, "a list of {listed} owners where {count} were looked for");
    Ok(())
}

/// The `count` owners `bytes`, an extent's list of them, lists. Untrusted, as the root is.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_owners(bytes: &[u8], count: u32) -> Result<Vec<Owner>, Error> {
    check_owners_header(bytes, count)?;
    let mut reader = Reader(bytes.get(OWNERS_HEADER..).unwrap_or(&[]));
    let owners = (0..count).map(|_| Ok(Owner(reader.u64()?)));
    owners.collect::<Result<_, Error>>().context("the owners' list ends early")
}

/// A block of an extent: what a tree's refs name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ref {
    pub extent: ExtentId,
    /// The block's index in the extent.
    pub block: u32,
    /// The blocks the extent holds.
    pub blocks: u32,
}

/// The refs a node of `block_size` bytes holds.
pub(crate) fn fanout(block_size: usize) -> usize {
    block_size.saturating_sub(TRAILER_BYTES) / REF_BYTES
}

/// Fails unless blocks of `block_size` bytes hold nodes of two refs at least.
pub(crate) fn check_block_size(block_size: usize) -> Result<(), Error> {
    ensure!(
        block_size >= TRAILER_BYTES + 2 * REF_BYTES,
        "blocks of {block_size} bytes hold no node"
    );
    Ok(())
}

/// Writes node `index` of `level`, whose refs are `refs`, at most a fanout of them, into `block`.
#[cfg(test)]
pub(crate) fn encode_node(block: &mut [u8], level: u32, index: u64, refs: &[Option<Ref>]) {
    assert!(refs.len() <= fanout(block.len()), "{} refs in a node", refs.len());
    init_node_block_as(block, level, index, FORMAT.current);
    for (slot, at) in refs.iter().enumerate() {
        if at.is_some() {
            encode_ref_slot(block, slot, *at);
        }
    }
}

/// Zeroes `block` and writes the node trailer for `(level, index)` stamped with `version`.
pub(crate) fn init_node_block_as(block: &mut [u8], level: u32, index: u64, version: u32) {
    assert!(FORMAT.check(version).is_ok(), "unsupported block device node version {version}");
    block.fill(0);
    let len = block.len();
    let trailer = &mut block[len - TRAILER_BYTES..];
    trailer[0..4].copy_from_slice(&NODE_MAGIC.to_le_bytes());
    trailer[4..8].copy_from_slice(&version.to_le_bytes());
    trailer[8..16].copy_from_slice(&Owner::new(level, index).0.to_le_bytes());
}

/// Stamps `version` into an already-initialized node `block`'s trailer before persisting it.
#[inline]
pub(crate) fn set_node_version(block: &mut [u8], version: u32) {
    assert!(FORMAT.check(version).is_ok(), "unsupported block device node version {version}");
    let trailer_at = block.len() - TRAILER_BYTES;
    block[trailer_at + 4..trailer_at + 8].copy_from_slice(&version.to_le_bytes());
}

/// Writes `at` into `slot` of an already-initialized node `block` (board 15419).
#[inline]
pub(crate) fn encode_ref_slot(block: &mut [u8], slot: usize, at: Option<Ref>) {
    let start = slot * REF_BYTES;
    let bytes: &mut [u8; REF_BYTES] =
        (&mut block[start..start + REF_BYTES]).try_into().expect("ref slot slice");
    encode_ref(bytes, at);
}

/// Returns whether `slot` of an already-validated node `block` holds a `Ref` (non-hole).
#[inline]
pub(crate) fn slot_is_some(block: &[u8], slot: usize) -> bool {
    let at = slot * REF_BYTES + 20;
    u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]) != 0
}

/// Reads `slot` of an already-validated node `block` (board 15419).
#[inline]
pub(crate) fn read_ref_slot(block: &[u8], slot: usize) -> Option<Ref> {
    let start = slot * REF_BYTES;
    let s = &block[start..start + REF_BYTES];
    let blocks = u32::from_le_bytes([s[20], s[21], s[22], s[23]]);
    if blocks == 0 {
        return None;
    }
    let cell = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    let sequence = u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]);
    let block_idx = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
    Some(Ref { extent: ExtentId::new(cell, sequence), block: block_idx, blocks })
}

/// Validates untrusted `block` as node `(level, index)` holding `count` children, normalizes
/// unused padding and trailer version to `FORMAT.current`, and returns the count of non-hole refs.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn validate_node_block(
    block: &mut [u8],
    level: u32,
    index: u64,
    count: usize,
) -> Result<u32, Error> {
    ensure!(block.len() >= TRAILER_BYTES, "node block of {} bytes too short", block.len());
    ensure!(count <= fanout(block.len()), "{count} refs in a node");
    let trailer_at = block.len().checked_sub(TRAILER_BYTES).context("node trailer underflow")?;
    let trailer = block.get(trailer_at..).context("node trailer missing")?;
    let magic = u32::from_le_bytes(trailer.get(0..4).context("node magic")?.try_into()?);
    let version = u32::from_le_bytes(trailer.get(4..8).context("node version")?.try_into()?);
    let found = Owner(u64::from_le_bytes(trailer.get(8..16).context("node owner")?.try_into()?));
    ensure!(
        magic == NODE_MAGIC,
        "node {index} of level {level} reads as no node (magic {magic:#x})"
    );
    FORMAT.check(version).with_context(|| format!("node {index} of level {level}"))?;
    ensure!(
        found == Owner::new(level, index),
        "node {index} of level {level} reads as node {} of level {}",
        found.index(),
        found.level()
    );
    let mut live: u32 = 0;
    for slot in block.as_chunks::<REF_BYTES>().0.iter().take(count) {
        if decode_ref(slot)?.is_some() {
            live = live.checked_add(1).context("node live ref count overflow")?;
        }
    }
    // Zero any slots past `count` (and inter-slot padding before the trailer) so in-place patching
    // never leaks old bytes. Trailer version is stamped explicitly by `set_node_version` at commit
    // time according to the bucket's storage ratchet.
    let used_end = count.checked_mul(REF_BYTES).context("node used_end overflow")?;
    if let Some(pad) = block.get_mut(used_end..trailer_at) {
        pad.fill(0);
    }
    Ok(live)
}

/// The first `count` refs of node `index` of `level`, read as `block` via the production
/// [`validate_node_block`] + [`read_ref_slot`] path so corpus and malformed-node tests exercise
/// production decoding directly (review 299).
#[cfg(test)]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_node(
    block: &[u8],
    level: u32,
    index: u64,
    count: usize,
) -> Result<Vec<Option<Ref>>, Error> {
    let mut owned = block.to_vec();
    let live = validate_node_block(&mut owned, level, index, count)?;
    let refs: Vec<Option<Ref>> = (0..count).map(|slot| read_ref_slot(&owned, slot)).collect();
    let counted = u32::try_from(refs.iter().filter(|r| r.is_some()).count())
        .context("counted live refs overflow")?;
    ensure!(counted == live, "validate_node_block reported {live} live refs, read {counted}");
    Ok(refs)
}

/// Writes `at` into `slot`, a ref's bytes: zeros if none.
fn encode_ref(slot: &mut [u8; REF_BYTES], at: Option<Ref>) {
    let at = at.unwrap_or(Ref { extent: ExtentId::new(0, 0), block: 0, blocks: 0 });
    slot[0..8].copy_from_slice(&at.extent.cell.to_le_bytes());
    slot[8..16].copy_from_slice(&at.extent.sequence.to_le_bytes());
    slot[16..20].copy_from_slice(&at.block.to_le_bytes());
    slot[20..24].copy_from_slice(&at.blocks.to_le_bytes());
}

/// The ref `slot`, a ref's bytes, holds: none if its extent holds no blocks.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode_ref(slot: &[u8; REF_BYTES]) -> Result<Option<Ref>, Error> {
    let u64_at = |at: usize| -> Result<u64, Error> {
        let end = at.checked_add(8).context("ref u64 offset")?;
        Ok(u64::from_le_bytes(slot.get(at..end).context("ref u64")?.try_into()?))
    };
    let u32_at = |at: usize| -> Result<u32, Error> {
        let end = at.checked_add(4).context("ref u32 offset")?;
        Ok(u32::from_le_bytes(slot.get(at..end).context("ref u32")?.try_into()?))
    };
    let (block, blocks) = (u32_at(16)?, u32_at(20)?);
    if blocks == 0 {
        return Ok(None);
    }
    let extent = ExtentId::new(u64_at(0)?, u64_at(8)?);
    ensure!(
        blocks <= MAX_EXTENT_BLOCKS,
        "{extent:?} claims {blocks} blocks, past {MAX_EXTENT_BLOCKS}"
    );
    ensure!(block < blocks, "{extent:?} names block {block} of {blocks}");
    Ok(Some(Ref { extent, block, blocks }))
}

/// The tree as the root keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TreeRoot {
    /// The contents' bytes.
    pub size: u64,
    pub height: u32,
    pub top: Option<Ref>,
    /// The extents the last commit left less than half live, and the blocks each holds: the next
    /// commit writes their live blocks again, so that they die. At most [`SPARSE_KEPT`].
    pub sparse: Vec<(ExtentId, u32)>,
}

/// A contiguous run of logical chunks stored sequentially inside a delta-journal extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JournalRun {
    pub chunk_start: u64,
    pub blocks: u16,
}

/// One committed delta-journal extent carrying raw data blocks without radix-tree updates
/// (block device format v3, storage ratchet >= 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JournalEntry {
    pub extent: ExtentId,
    pub runs: Vec<JournalRun>,
}

impl JournalEntry {
    /// Serialized header bytes per entry: `extent` (16 B) + `run_count` (`u16`, 2 B).
    pub(crate) const HEADER_BYTES: usize = 16 + 2;
    /// Serialized bytes per run: `chunk_start` (`u64`, 8 B) + `blocks` (`u16`, 2 B).
    pub(crate) const RUN_BYTES: usize = 8 + 2;

    pub(crate) fn encoded_bytes(&self) -> usize {
        Self::HEADER_BYTES + self.runs.len() * Self::RUN_BYTES
    }

    pub(crate) fn total_blocks(&self) -> u32 {
        self.runs.iter().map(|r| u32::from(r.blocks)).sum()
    }
}

/// Serialized byte length of a v3 delta-journal section (`4` bytes count + all entries).
pub(crate) fn journal_section_bytes(journal: &[JournalEntry]) -> usize {
    4 + journal.iter().map(JournalEntry::encoded_bytes).sum::<usize>()
}

/// A block device's root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Root {
    /// Where minting goes on from: every extent the block device wrote is below it.
    pub minted: u64,
    /// The extents to free once the root is durable: what its commit left unreferenced, and what
    /// earlier frees didn't free. At most [`DYING_KEPT`].
    pub dying: Vec<ExtentId>,
    /// An extent listing more of them, and how many ([`encode_list`]).
    pub dying_list: Option<(ExtentId, u64)>,
    pub tree: TreeRoot,
    /// Ordered (oldest to newest) delta-journal extents layered over `tree` (v3+; empty in v2).
    pub journal: Vec<JournalEntry>,
}

/// The bytes of an extent listing `count` extents, in blocks of `block_size`: none if past a
/// `usize`, as a count a root read back names may be.
pub(crate) fn list_len(count: u64, block_size: usize) -> Option<usize> {
    // Past a `usize`: none, which the caller refuses.
    let bytes = usize::try_from(count).ok()?.checked_mul(16)?;
    bytes.div_ceil(block_size).max(1).checked_mul(block_size)
}

/// The bytes of an extent listing `extents`, in blocks of `block_size`.
pub(crate) fn encode_list(extents: &[ExtentId], block_size: usize) -> Vec<u8> {
    let mut out: Vec<u8> = (extents.iter())
        .flat_map(|extent| [extent.cell.to_le_bytes(), extent.sequence.to_le_bytes()])
        .flatten()
        .collect();
    out.resize(list_len(extents.len() as u64, block_size).expect("a list in memory"), 0);
    out
}

/// The `count` extents `bytes`, an extent listing them, lists.
pub(crate) fn decode_list(bytes: &[u8], count: u64) -> Result<Vec<ExtentId>, Error> {
    let mut reader = Reader(bytes);
    (0..count).map(|_| reader.extent()).collect()
}

impl Root {
    /// Encodes the root at an explicit block-device format `version` (`2` or `3`).
    ///
    /// Fails hard if `version < 3` and `self.journal` is non-empty, or if `self.journal` violates
    /// the v3 size/entry/run bounds.
    pub fn encode_as(&self, version: u32) -> Result<Vec<u8>, Error> {
        Self::encode_parts_as(
            self.minted,
            &self.dying,
            self.dying_list,
            &self.tree,
            &self.journal,
            0,
            None,
            version,
        )
    }

    /// Encodes a root directly from borrowed parts (plus an optional newly appended delta-journal
    /// entry and `journal_skip_mask` bitmask of cancelled entries in `journal`) without cloning
    /// `TreeRoot`, `dying`, or `journal` on every flush.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encode_parts_as(
        minted: u64,
        dying: &[ExtentId],
        dying_list: Option<(ExtentId, u64)>,
        tree: &TreeRoot,
        journal: &[JournalEntry],
        journal_skip_mask: u64,
        extra_journal: Option<&JournalEntry>,
        version: u32,
    ) -> Result<Vec<u8>, Error> {
        FORMAT.check(version)?;
        ensure!(minted < u64::MAX, "a root with exhausted minted sequence {minted}");
        ensure!(dying.len() <= DYING_KEPT, "{} dying extents in a root", dying.len());
        ensure!(tree.sparse.len() <= SPARSE_KEPT, "{} extents to compact", tree.sparse.len());
        let kept_journal_len = if journal_skip_mask == 0 {
            journal.len()
        } else {
            journal
                .iter()
                .enumerate()
                .filter(|&(idx, _)| idx >= 64 || (journal_skip_mask & (1u64 << idx)) == 0)
                .count()
        };
        let journal_len = kept_journal_len + usize::from(extra_journal.is_some());
        let jbytes = if version < 3 {
            ensure!(
                journal_len == 0,
                "block device v{version} root cannot encode a non-empty delta journal"
            );
            0
        } else {
            ensure!(
                journal_len <= MAX_JOURNAL_ENTRIES,
                "{journal_len} delta-journal entries in a root, past {MAX_JOURNAL_ENTRIES}"
            );
            let extra_bytes = extra_journal
                .map_or(0, |e| JournalEntry::HEADER_BYTES + e.runs.len() * JournalEntry::RUN_BYTES);
            let kept_bytes = if journal_skip_mask == 0 {
                journal_section_bytes(journal)
            } else {
                4 + journal
                    .iter()
                    .enumerate()
                    .filter(|&(idx, _)| idx >= 64 || (journal_skip_mask & (1u64 << idx)) == 0)
                    .map(|(_, e)| e.encoded_bytes())
                    .sum::<usize>()
            };
            let jbytes = kept_bytes + extra_bytes;
            ensure!(
                jbytes <= MAX_JOURNAL_BYTES,
                "delta-journal section of {jbytes} bytes exceeds {MAX_JOURNAL_BYTES}"
            );
            jbytes
        };
        let cap = ROOT_MAGIC.len()
            + 4
            + 8
            + 8
            + dying.len() * 16
            + 24
            + 8
            + 4
            + REF_BYTES
            + 8
            + tree.sparse.len() * 20
            + jbytes;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(ROOT_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&minted.to_le_bytes());
        out.extend_from_slice(&(dying.len() as u64).to_le_bytes());
        for extent in dying {
            out.extend_from_slice(&extent.cell.to_le_bytes());
            out.extend_from_slice(&extent.sequence.to_le_bytes());
        }
        let (list, count) = dying_list.unwrap_or((ExtentId::new(0, 0), 0));
        for word in [list.cell, list.sequence, count] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&tree.size.to_le_bytes());
        out.extend_from_slice(&tree.height.to_le_bytes());
        let mut top = [0; REF_BYTES];
        encode_ref(&mut top, tree.top);
        out.extend_from_slice(&top);
        out.extend_from_slice(&(tree.sparse.len() as u64).to_le_bytes());
        for (extent, blocks) in &tree.sparse {
            out.extend_from_slice(&extent.cell.to_le_bytes());
            out.extend_from_slice(&extent.sequence.to_le_bytes());
            out.extend_from_slice(&blocks.to_le_bytes());
        }
        if version >= 3 {
            let entry_count = u32::try_from(journal_len).context("journal entry count")?;
            out.extend_from_slice(&entry_count.to_le_bytes());
            let kept_iter = journal
                .iter()
                .enumerate()
                .filter(|&(idx, _)| {
                    journal_skip_mask == 0 || idx >= 64 || (journal_skip_mask & (1u64 << idx)) == 0
                })
                .map(|(_, e)| e);
            for entry in kept_iter.chain(extra_journal) {
                ensure!(
                    !entry.runs.is_empty() && entry.runs.len() <= MAX_JOURNAL_RUNS_PER_ENTRY,
                    "journal entry with {} runs",
                    entry.runs.len()
                );
                out.extend_from_slice(&entry.extent.cell.to_le_bytes());
                out.extend_from_slice(&entry.extent.sequence.to_le_bytes());
                let run_count = u16::try_from(entry.runs.len()).context("journal run count")?;
                out.extend_from_slice(&run_count.to_le_bytes());
                for run in &entry.runs {
                    ensure!(run.blocks >= 1, "journal run of 0 blocks");
                    out.extend_from_slice(&run.chunk_start.to_le_bytes());
                    out.extend_from_slice(&run.blocks.to_le_bytes());
                }
            }
        }
        ensure!(
            out.len() <= extent_device::MAX_ROOT,
            "encoded root of {} bytes exceeds {}",
            out.len(),
            extent_device::MAX_ROOT
        );
        Ok(out)
    }

    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_as(FORMAT.current).expect("valid test root")
    }

    /// The root `bytes` hold: none if empty, as an extent device's root is until set. Untrusted
    /// (AGENTS.md, trust boundaries): the host's disk holds it, or another tenant's version a fork
    /// came from.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, Error> {
        Ok(Self::decode_with_version(bytes)?.map(|(_, root)| root))
    }

    /// Decodes only the persisted logical size (in bytes) from a committed `BlockDevice` root
    /// buffer, returning `Ok(None)` when `bytes` is empty (uninitialized image) or does not hold a
    /// `CLADEBLK` root (board 15947).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn image_size(bytes: &[u8]) -> Result<Option<u64>, Error> {
        if !bytes.starts_with(ROOT_MAGIC) {
            return Ok(None);
        }
        Ok(Self::decode(bytes)?.map(|root| root.tree.size))
    }

    /// Like [`Root::decode`], also returning the persisted root format version (`2` or `3`) so
    /// writable opens never downgrade a v3 image back to a v2 root header (review 453 #2894).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_with_version(bytes: &[u8]) -> Result<Option<(u32, Self)>, Error> {
        if bytes.is_empty() {
            return Ok(None);
        }
        ensure!(
            bytes.len() <= extent_device::MAX_ROOT,
            "root of {} bytes exceeds {}",
            bytes.len(),
            extent_device::MAX_ROOT
        );
        let mut reader = Reader(bytes);
        ensure!(
            reader.take(ROOT_MAGIC.len()).is_ok_and(|magic| magic == ROOT_MAGIC),
            "the device holds no block device"
        );
        let version = FORMAT.check(reader.u32()?)?;
        let minted = reader.u64()?;
        // Refuse an exhausted sequence counter at decode so flush/stage cannot panic or wrap to
        // extent sequence 0 (board 15311).
        ensure!(minted < u64::MAX, "a root with exhausted minted sequence {minted}");
        let count = reader.u64()?;
        ensure!(count <= DYING_KEPT as u64, "a root naming {count} dying extents");
        let dying: Vec<ExtentId> =
            (0..count).map(|_| reader.extent()).collect::<Result<_, Error>>()?;
        let (list, count) = (reader.extent()?, reader.u64()?);
        // More than a list holds is none, whose reading would ask for memory without bound
        // (board 8549).
        ensure!(count <= MAX_LISTED, "a root listing {count} dying extents, past {MAX_LISTED}");
        let dying_list = (count > 0).then_some((list, count));
        let size = reader.u64()?;
        let height = reader.u32()?;
        let top = decode_ref(reader.take(REF_BYTES)?.try_into()?)?;
        let count = reader.u64()?;
        ensure!(count <= SPARSE_KEPT as u64, "a root naming {count} extents to compact");
        let sparse: Vec<(ExtentId, u32)> = (0..count)
            .map(|_| {
                let extent = reader.extent()?;
                let blocks = reader.u32()?;
                ensure!(
                    blocks > 0 && blocks <= MAX_EXTENT_BLOCKS,
                    "a root naming sparse {extent:?} with invalid {blocks} blocks"
                );
                Ok((extent, blocks))
            })
            .collect::<Result<_, Error>>()?;
        let journal = if version >= 3 {
            ensure!(
                reader.0.len() <= MAX_JOURNAL_BYTES,
                "delta-journal section of {} bytes exceeds {MAX_JOURNAL_BYTES}",
                reader.0.len()
            );
            let entry_count = reader.u32()?;
            let entry_count_usize = usize::try_from(entry_count).context("journal entry count")?;
            ensure!(
                entry_count_usize <= MAX_JOURNAL_ENTRIES,
                "a root naming {entry_count} delta-journal entries, past {MAX_JOURNAL_ENTRIES}"
            );
            let mut journal = Vec::with_capacity(entry_count_usize);
            let mut seen_extents: Vec<ExtentId> = Vec::with_capacity(entry_count_usize);
            let mut total_blocks: u32 = 0;
            for _ in 0..entry_count_usize {
                let extent = reader.extent()?;
                ensure!(
                    extent.sequence < u64::MAX,
                    "journal entry {extent:?} with exhausted extent sequence"
                );
                ensure!(
                    !seen_extents.contains(&extent),
                    "duplicate delta-journal extent {extent:?}"
                );
                ensure!(
                    !dying.contains(&extent),
                    "delta-journal extent {extent:?} also named in dying"
                );
                ensure!(
                    dying_list.is_none_or(|(list_ext, _)| list_ext != extent),
                    "delta-journal extent {extent:?} aliases dying_list"
                );
                ensure!(
                    top.is_none_or(|top_ref| top_ref.extent != extent),
                    "delta-journal extent {extent:?} aliases tree.top"
                );
                ensure!(
                    !sparse.iter().any(|&(sparse_ext, _)| sparse_ext == extent),
                    "delta-journal extent {extent:?} aliases tree.sparse"
                );
                seen_extents.push(extent);
                let run_count = reader.u16()?;
                let run_count_usize = usize::from(run_count);
                ensure!(
                    run_count >= 1 && run_count_usize <= MAX_JOURNAL_RUNS_PER_ENTRY,
                    "journal entry {extent:?} with invalid {run_count} runs"
                );
                let mut runs = Vec::with_capacity(run_count_usize);
                let mut prev_end: Option<u64> = None;
                for _ in 0..run_count_usize {
                    let chunk_start = reader.u64()?;
                    let blocks = reader.u16()?;
                    ensure!(blocks >= 1, "journal run of 0 blocks in {extent:?}");
                    let run_end = chunk_start
                        .checked_add(u64::from(blocks))
                        .context("journal run end overflow")?;
                    if let Some(prev) = prev_end {
                        ensure!(
                            chunk_start > prev,
                            "journal runs in {extent:?} not strictly ascending and disjoint"
                        );
                    }
                    prev_end = Some(run_end);
                    total_blocks = total_blocks
                        .checked_add(u32::from(blocks))
                        .context("journal total blocks overflow")?;
                    ensure!(
                        total_blocks <= MAX_JOURNAL_DECODE_BLOCKS,
                        "delta journal names {total_blocks} blocks, past {MAX_JOURNAL_DECODE_BLOCKS}"
                    );
                    runs.push(JournalRun { chunk_start, blocks });
                }
                journal.push(JournalEntry { extent, runs });
            }
            journal
        } else {
            Vec::new()
        };
        ensure!(reader.0.is_empty(), "{} bytes past the root", reader.0.len());
        let tree = TreeRoot { size, height, top, sparse };
        Ok(Some((version, Self { minted, dying, dying_list, tree, journal })))
    }
}

/// A cursor over a root's bytes, or a list's, read back from a device: untrusted.
struct Reader<'a>(&'a [u8]);

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
impl<'a> Reader<'a> {
    fn extent(&mut self) -> Result<ExtentId, Error> {
        Ok(ExtentId::new(self.u64()?, self.u64()?))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(len).context("the root ends early")?;
        self.0 = rest;
        Ok(taken)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(sequence: u64, block: u32) -> Ref {
        Ref { extent: ExtentId::new(3, sequence), block, blocks: 9 }
    }

    #[test]
    fn nodes_read_back_as_written() {
        let mut block = vec![0xaa; 4096];
        assert_eq!(fanout(4096), 170);
        let refs = [Some(at(1, 0)), None, Some(at(1 << 40, 8))];
        encode_node(&mut block, 2, 77, &refs);
        assert_eq!(decode_node(&block, 2, 77, 3).unwrap(), refs.to_vec());
        assert_eq!(decode_node(&block, 2, 77, 5).unwrap()[3..], [None, None]);
    }

    #[test]
    fn a_node_read_from_the_wrong_place_fails() {
        let mut block = vec![0; 512];
        encode_node(&mut block, 1, 4, &[Some(at(1, 0))]);
        let error = decode_node(&block, 1, 5, 1).unwrap_err();
        assert_eq!(error.to_string(), "node 5 of level 1 reads as node 4 of level 1");
        let error = decode_node(&block, 2, 4, 1).unwrap_err();
        assert_eq!(error.to_string(), "node 4 of level 2 reads as node 4 of level 1");
        let error = decode_node(&[0; 512], 1, 4, 1).unwrap_err();
        assert_eq!(error.to_string(), "node 4 of level 1 reads as no node (magic 0x0)");
    }

    /// Each object saying a version: the root, a node, an owners' list, each refused at a
    /// version outside the family's range, by name, as a build rolled back past a change is
    /// (doc-28). The version is the four bytes after a root's magic, after a node's, and an
    /// owners' list's first four.
    #[test]
    fn objects_of_a_version_not_read_are_refused() {
        let say = |bytes: &mut [u8], at: usize, version: u32| {
            bytes[at..at + 4].copy_from_slice(&version.to_le_bytes());
        };
        let refusal = |version: u32| {
            format!("block device version {version}: this build reads versions 2 to 3")
        };
        for version in [0, 1, 4, u32::MAX] {
            let mut root = Root::default().encode();
            say(&mut root, ROOT_MAGIC.len(), version);
            assert_eq!(format!("{:#}", Root::decode(&root).unwrap_err()), refusal(version));

            let mut node = vec![0; 512];
            encode_node(&mut node, 1, 4, &[Some(at(1, 0))]);
            say(&mut node, 512 - TRAILER_BYTES + 4, version);
            let error = decode_node(&node, 1, 4, 1).unwrap_err();
            assert_eq!(format!("{error:#}"), format!("node 4 of level 1: {}", refusal(version)));

            let mut owners = encode_owners(&[Owner::new(0, 7)], 512);
            say(&mut owners, 0, version);
            assert_eq!(format!("{:#}", decode_owners(&owners, 1).unwrap_err()), refusal(version));
        }
        // Both v2 and v3 roots, nodes, and owners decode cleanly.
        for version in [2u32, 3u32] {
            let encoded = Root::default().encode_as(version).unwrap();
            assert_eq!(Root::decode(&encoded).unwrap(), Some(Root::default()));
            let mut node = vec![0; 512];
            init_node_block_as(&mut node, 1, 4, version);
            assert_eq!(decode_node(&node, 1, 4, 1).unwrap(), vec![None]);
            let owners = encode_owners_as(&[Owner::new(0, 7)], 512, version);
            assert_eq!(decode_owners(&owners, 1).unwrap(), vec![Owner::new(0, 7)]);
        }
        let error = decode_owners(&encode_owners(&[Owner::new(0, 7)], 512), 2).unwrap_err();
        assert_eq!(error.to_string(), "a list of 1 owners where 2 were looked for");
        let error = decode_owners(&[2, 0, 0, 0, 1, 0], 1).unwrap_err();
        assert_eq!(error.to_string(), "the owners' list ends early");
    }

    #[test]
    fn owners_read_back_as_written() {
        let owners = [Owner::new(0, 7), Owner::new(3, 1 << 40), Owner::new(1, 0)];
        assert_eq!((owners[1].level(), owners[1].index()), (3, 1 << 40));
        let list = encode_owners(&owners, 512);
        assert_eq!(list.len(), 512);
        assert_eq!(decode_owners(&list, 3).unwrap(), owners);
        assert_eq!(owner_blocks(0, 512), 1);
        assert_eq!(owner_blocks(63, 512), 1);
        assert_eq!(owner_blocks(64, 512), 2);
        assert_eq!(owner_blocks(1024, 4096), 3);
    }

    #[test]
    fn roots_read_back_as_written() {
        let root = Root {
            minted: 1 << 33,
            dying: vec![ExtentId::new(1, 2), ExtentId::new(4, 5)],
            dying_list: Some((ExtentId::new(1, 9), 300)),
            tree: TreeRoot {
                size: 8192,
                height: 1,
                top: Some(at(7, 2)),
                sparse: vec![(ExtentId::new(3, 4), 12), (ExtentId::new(5, 6), 1)],
            },
            journal: vec![
                JournalEntry {
                    extent: ExtentId::new(1, 10),
                    runs: vec![JournalRun { chunk_start: 0, blocks: 2 }],
                },
                JournalEntry {
                    extent: ExtentId::new(1, 11),
                    runs: vec![
                        JournalRun { chunk_start: 1, blocks: 1 },
                        JournalRun { chunk_start: 4, blocks: 3 },
                    ],
                },
            ],
        };
        assert_eq!(Root::decode(&root.encode()).unwrap(), Some(root.clone()));
        assert!(root.encode_as(2).is_err(), "v2 root must refuse non-empty journal");
        let v2_root = Root { journal: Vec::new(), ..root };
        assert_eq!(Root::decode(&v2_root.encode_as(2).unwrap()).unwrap(), Some(v2_root));
        assert_eq!(Root::decode(&Root::default().encode()).unwrap(), Some(Root::default()));
        assert_eq!(Root::decode(&[]).unwrap(), None);
        let listed: Vec<_> = (0..300).map(|n| ExtentId::new(1, n)).collect();
        let list = encode_list(&listed, 4096);
        assert_eq!(list.len(), 8192);
        assert_eq!(list_len(300, 4096), Some(8192));
        assert_eq!(list_len(u64::MAX, 4096), None);
        assert_eq!(decode_list(&list, 300).unwrap(), listed);
        let error = Root::decode(b"something else").unwrap_err();
        assert_eq!(error.to_string(), "the device holds no block device");
        let error = Root::decode(b"FXSQLVOL\x04\0\0\0").unwrap_err();
        assert_eq!(error.to_string(), "the device holds no block device");
    }

    /// A root read back listing dying extents in an extent of their own is refused if it lists
    /// more than a list holds, before anything is read or allocated for them: a count of
    /// `u64::MAX` asked `list_len` for more than a `usize`, which wrapped, or panicked, and an
    /// allocation of gigabytes otherwise (board 8549). The edges: none, one, the most, one more,
    /// and the most a root's count holds.
    #[test]
    fn a_root_listing_more_than_a_list_holds_is_refused() {
        let root = |count: u64| {
            let dying_list = (count > 0).then_some((ExtentId::new(1, 9), count));
            Root { minted: 10, dying_list, ..Root::default() }.encode()
        };
        for count in [0, 1, MAX_LISTED - 1, MAX_LISTED] {
            let decoded = Root::decode(&root(count)).unwrap().unwrap();
            let listed = decoded.dying_list.map(|(_, count)| count).unwrap_or(0);
            assert_eq!(listed, count);
        }
        for count in [MAX_LISTED + 1, 1 << 40, u64::MAX - 1, u64::MAX] {
            let error = Root::decode(&root(count)).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("a root listing {count} dying extents, past {MAX_LISTED}")
            );
        }
        // And a root cut short anywhere past its magic is refused, never read past its end.
        let whole = root(3);
        for len in ROOT_MAGIC.len()..whole.len() {
            let error = Root::decode(&whole[..len]).unwrap_err();
            assert_eq!(error.to_string(), "the root ends early", "cut at {len}");
        }
    }

    /// The root at its largest, as many dying extents and extents to compact as it names, fits
    /// an extent device's root, the extent daemon's 4 KiB: TASK-551's root, which named every
    /// file, did not.
    #[test]
    fn the_largest_root_fits_a_devices_root() {
        let extents = |count: u64| (0..count).map(|n| ExtentId::new(u64::MAX, u64::MAX - n));
        let root = Root {
            minted: u64::MAX - 1,
            dying: extents(DYING_KEPT as u64).collect(),
            dying_list: Some((ExtentId::new(u64::MAX, 1), u64::MAX)),
            tree: TreeRoot {
                size: u64::MAX,
                height: u32::MAX,
                top: Some(Ref { extent: ExtentId::new(u64::MAX, 1), block: 1, blocks: u32::MAX }),
                sparse: extents(SPARSE_KEPT as u64).map(|extent| (extent, u32::MAX)).collect(),
            },
            journal: Vec::new(),
        };
        assert_eq!(root.encode_as(2).unwrap().len(), MAX_ROOT_BYTES_V2);
        // Fill the v3 journal up to MAX_JOURNAL_ENTRIES (64 entries * 28 B + 4 B = 1796 <= 2048 B)
        // and verify it fits well within MAX_ROOT_BYTES <= extent_device::MAX_ROOT.
        let mut root_v3 = root;
        root_v3.journal = (0..MAX_JOURNAL_ENTRIES as u64)
            .map(|i| JournalEntry {
                extent: ExtentId::new(u64::MAX, i),
                runs: vec![JournalRun { chunk_start: i, blocks: 1 }],
            })
            .collect();
        let encoded_v3 = root_v3.encode_as(3).unwrap();
        assert!(encoded_v3.len() <= MAX_ROOT_BYTES);
        assert!(encoded_v3.len() <= extent_device::MAX_ROOT);
    }

    /// Frozen v2 `Root` shape used solely to verify the frozen v2 golden corpus `.txt` snapshots
    /// without altering any v2 corpus file (doc-28).
    mod v2 {
        use super::{ExtentId, TreeRoot};

        #[allow(dead_code)]
        #[derive(Debug)]
        pub(super) struct Root {
            pub minted: u64,
            pub dying: Vec<ExtentId>,
            pub dying_list: Option<(ExtentId, u64)>,
            pub tree: TreeRoot,
        }
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<Objects>(env!("CARGO_MANIFEST_DIR"));
    }

    /// The family's objects, in blocks of [`CORPUS_BLOCK`].
    struct Objects;

    const CORPUS_BLOCK: usize = 512;

    /// The node of the corpus's: node 4 of level 1.
    const CORPUS_NODE: (u32, u64) = (1, 4);

    /// The extents the corpus's list of dying extents and its owners' list name.
    const CORPUS_LISTED: u32 = 3;

    impl formats::golden::Family for Objects {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let root = Root {
                minted: 1 << 33,
                dying: vec![ExtentId::new(0x2f, 2), ExtentId::new(0x2f, 5)],
                dying_list: Some((ExtentId::new(0x2f, 9), 300)),
                tree: TreeRoot {
                    size: 1 << 30,
                    height: 5,
                    top: Some(Ref { extent: ExtentId::new(0x2f, 7), block: 2, blocks: 9 }),
                    sparse: vec![(ExtentId::new(0x1e, 4), 12), (ExtentId::new(0x2f, 6), 1)],
                },
                journal: vec![
                    JournalEntry {
                        extent: ExtentId::new(0x2f, 10),
                        runs: vec![JournalRun { chunk_start: 0, blocks: 2 }],
                    },
                    JournalEntry {
                        extent: ExtentId::new(0x2f, 11),
                        runs: vec![
                            JournalRun { chunk_start: 1, blocks: 1 },
                            JournalRun { chunk_start: 8, blocks: 4 },
                        ],
                    },
                ],
            };
            let made = Root { minted: 1, ..Root::default() };
            let mut node = vec![0xaa; CORPUS_BLOCK];
            let refs = [Some(at(1, 0)), None, Some(at(1 << 40, 8))];
            encode_node(&mut node, CORPUS_NODE.0, CORPUS_NODE.1, &refs);
            let owners = [Owner::new(0, 7), Owner::new(1, 4), Owner::new(3, 1 << 40)];
            assert_eq!(owners.len(), CORPUS_LISTED as usize);
            let listed: Vec<_> =
                (0..CORPUS_LISTED as u64).map(|n| ExtentId::new(0x2f, n)).collect();
            vec![
                ("root", root.encode()),
                ("root-made", made.encode()),
                ("node", node),
                ("owners", encode_owners(&owners, CORPUS_BLOCK)),
                ("dying-list", encode_list(&listed, CORPUS_BLOCK)),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            match version {
                2 => match case {
                    "root" | "root-made" => Root::decode(bytes)
                        .map(|opt| {
                            opt.map(|r| {
                                assert!(r.journal.is_empty(), "v2 root decoded non-empty journal");
                                v2::Root {
                                    minted: r.minted,
                                    dying: r.dying,
                                    dying_list: r.dying_list,
                                    tree: r.tree,
                                }
                            })
                        })
                        .map(|v| format!("{v:#?}"))
                        .map_err(|e| format!("{e:#}")),
                    _ => Self::read_as(case, bytes),
                },
                3 => Self::read_as(case, bytes),
                _ => Err(format!("no decoder of version {version}")),
            }
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_as(case, bytes).map(drop)
        }
    }

    impl Objects {
        /// `bytes` decoded as the object `case` names, by this build's decoders.
        fn read_as(case: &str, bytes: &[u8]) -> Result<String, String> {
            fn said<T: std::fmt::Debug>(decoded: Result<T, Error>) -> Result<String, String> {
                decoded.map(|value| format!("{value:#?}")).map_err(|err| format!("{err:#}"))
            }
            let (level, index) = CORPUS_NODE;
            match case {
                "root" | "root-made" => said(Root::decode(bytes)),
                "node" => said(decode_node(bytes, level, index, fanout(bytes.len()))),
                "owners" => said(decode_owners(bytes, CORPUS_LISTED)),
                "dying-list" => said(decode_list(bytes, CORPUS_LISTED as u64)),
                _ => Err(format!("no object {case}")),
            }
        }
    }

    #[test]
    fn adversarial_root_minted_and_blocks_boundaries() {
        let base = Root {
            minted: 1,
            dying: Vec::new(),
            dying_list: None,
            tree: TreeRoot { size: 4096, height: 0, top: None, sparse: Vec::new() },
            journal: Vec::new(),
        };
        for minted in formats::adversarial::boundary_u64s(u64::MAX) {
            if minted == u64::MAX {
                let root = Root { minted, ..base.clone() };
                assert!(root.encode_as(FORMAT.current).is_err(), "encode_as must refuse u64::MAX");
                let mut raw = base.encode();
                let minted_off = ROOT_MAGIC.len() + 4;
                raw[minted_off..minted_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
                assert!(Root::decode(&raw).is_err(), "minted=u64::MAX must be refused");
            } else {
                let root = Root { minted, ..base.clone() };
                let res = Root::decode(&root.encode());
                assert_eq!(res.unwrap().unwrap().minted, minted);
            }
        }
        for blocks in formats::adversarial::boundary_u32s(MAX_EXTENT_BLOCKS) {
            let mut root = base.clone();
            root.tree.sparse = vec![(ExtentId::new(1, 1), blocks)];
            let res = Root::decode(&root.encode());
            if blocks == 0 || blocks > MAX_EXTENT_BLOCKS {
                assert!(res.is_err(), "sparse blocks={blocks} must be refused");
            } else {
                assert!(res.is_ok(), "sparse blocks={blocks} should decode: {res:?}");
            }
            let ob = owner_bytes(blocks, 4096);
            if blocks == 0 || blocks > MAX_EXTENT_BLOCKS {
                assert!(ob.is_none(), "owner_bytes(blocks={blocks}) must return None");
            } else {
                assert!(ob.is_some());
            }
        }
    }

    #[test]
    fn v3_journal_decode_refuses_illegal_combinations() {
        let base_v2 = Root {
            minted: 100,
            tree: TreeRoot { size: 4096 * 100, height: 1, top: None, sparse: Vec::new() },
            ..Root::default()
        };
        let mut v2_prefix = base_v2.encode_as(2).unwrap();
        // v2 root with trailing journal bytes must be rejected.
        let mut v2_trailing = v2_prefix.clone();
        v2_trailing.extend_from_slice(&0u32.to_le_bytes());
        assert!(Root::decode(&v2_trailing).is_err(), "v2 root must reject trailing journal bytes");

        // Switch header version to 3 so we can craft raw journal payloads directly.
        v2_prefix[ROOT_MAGIC.len()..ROOT_MAGIC.len() + 4].copy_from_slice(&3u32.to_le_bytes());
        let with_journal = |raw: &[u8]| {
            let mut out = v2_prefix.clone();
            out.extend_from_slice(raw);
            out
        };

        // 1. Entry count > MAX_JOURNAL_ENTRIES.
        let mut raw = ((MAX_JOURNAL_ENTRIES as u32) + 1).to_le_bytes().to_vec();
        assert!(Root::decode(&with_journal(&raw)).is_err());

        // 2. Entry with 0 runs.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&10u64.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err(), "0 runs must be refused");

        // 3. Entry with run_count > MAX_JOURNAL_RUNS_PER_ENTRY.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&10u64.to_le_bytes());
        raw.extend_from_slice(&((MAX_JOURNAL_RUNS_PER_ENTRY as u16) + 1).to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err());

        // 4. Run with 0 blocks.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&10u64.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err(), "0-block run must be refused");

        // 5. Run end u64 overflow.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&10u64.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err(), "run end overflow must be refused");

        // 6. Unsorted / overlapping / uncoalesced adjacent runs.
        for (a, b) in [((5u64, 2u16), (4u64, 1u16)), ((5, 2), (6, 1)), ((5, 2), (7, 1))] {
            raw.clear();
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.extend_from_slice(&1u64.to_le_bytes());
            raw.extend_from_slice(&10u64.to_le_bytes());
            raw.extend_from_slice(&2u16.to_le_bytes());
            raw.extend_from_slice(&a.0.to_le_bytes());
            raw.extend_from_slice(&a.1.to_le_bytes());
            raw.extend_from_slice(&b.0.to_le_bytes());
            raw.extend_from_slice(&b.1.to_le_bytes());
            assert!(
                Root::decode(&with_journal(&raw)).is_err(),
                "non-strictly-ascending runs {a:?},{b:?} must be refused"
            );
        }

        // 7. Duplicate ExtentId across entries.
        raw.clear();
        raw.extend_from_slice(&2u32.to_le_bytes());
        for chunk in [1u64, 2u64] {
            raw.extend_from_slice(&1u64.to_le_bytes());
            raw.extend_from_slice(&10u64.to_le_bytes());
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.extend_from_slice(&chunk.to_le_bytes());
            raw.extend_from_slice(&1u16.to_le_bytes());
        }
        assert!(Root::decode(&with_journal(&raw)).is_err(), "duplicate extent must be refused");

        // 8. Exhausted sequence u64::MAX in journal entry.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err(), "u64::MAX sequence must be refused");

        // 9. Total blocks exceeding MAX_JOURNAL_DECODE_BLOCKS.
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&10u64.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&((MAX_JOURNAL_DECODE_BLOCKS as u16) + 1).to_le_bytes());
        assert!(Root::decode(&with_journal(&raw)).is_err(), "excess total blocks must be refused");

        // 10. Oversized journal section (> MAX_JOURNAL_BYTES).
        raw = vec![0u8; MAX_JOURNAL_BYTES + 1];
        assert!(Root::decode(&with_journal(&raw)).is_err(), "oversized journal must be refused");

        // 11. Journal extent aliasing dying, dying_list, tree.top, or tree.sparse must be refused.
        let alias = ExtentId::new(1, 10);
        let jentry = vec![JournalEntry {
            extent: alias,
            runs: vec![JournalRun { chunk_start: 0, blocks: 1 }],
        }];
        let mut with_dying = base_v2.clone();
        with_dying.dying = vec![alias];
        with_dying.journal = jentry.clone();
        assert!(
            Root::decode(&with_dying.encode_as(3).unwrap()).is_err(),
            "journal aliasing dying must be refused"
        );
        let mut with_dying_list = base_v2.clone();
        with_dying_list.dying_list = Some((alias, 1));
        with_dying_list.journal = jentry.clone();
        assert!(
            Root::decode(&with_dying_list.encode_as(3).unwrap()).is_err(),
            "journal aliasing dying_list must be refused"
        );
        let mut with_top = base_v2.clone();
        with_top.tree.top = Some(Ref { extent: alias, block: 0, blocks: 1 });
        with_top.journal = jentry.clone();
        assert!(
            Root::decode(&with_top.encode_as(3).unwrap()).is_err(),
            "journal aliasing tree.top must be refused"
        );
        let mut with_sparse = base_v2.clone();
        with_sparse.tree.sparse = vec![(alias, 4)];
        with_sparse.journal = jentry;
        assert!(
            Root::decode(&with_sparse.encode_as(3).unwrap()).is_err(),
            "journal aliasing tree.sparse must be refused"
        );

        // 12. v3 corpus root must open cleanly in `Pages::open(CORPUS_BLOCK, ...)`.
        let corpus_v3_root = <Objects as formats::golden::Family>::write()
            .into_iter()
            .find(|(k, _)| *k == "root")
            .expect("corpus root")
            .1;
        let decoded_corpus = Root::decode(&corpus_v3_root).unwrap().unwrap();
        crate::pages::Pages::open(CORPUS_BLOCK, &decoded_corpus.tree, &decoded_corpus.journal)
            .expect("v3 corpus root must pass Pages::open");

        // 13. Adversarial byte mutation survival on a valid v3 root with journal entries.
        let valid_v3 = Root {
            journal: vec![JournalEntry {
                extent: ExtentId::new(1, 10),
                runs: vec![
                    JournalRun { chunk_start: 0, blocks: 2 },
                    JournalRun { chunk_start: 10, blocks: 3 },
                ],
            }],
            ..base_v2
        }
        .encode_as(3)
        .unwrap();
        formats::adversarial::assert_decoder_survives(
            "block-device-v3-root",
            &valid_v3,
            Root::decode,
        );
    }
}
