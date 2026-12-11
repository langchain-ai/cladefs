// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A segment builder ([`SegmentBuilder`]): commits a writer makes into one segment of its own
//! (doc-7, Layout), rather than take a segment a cell closed. Closed on the writer's chain, it is
//! the writer's next segment, framed as the cell frames its own ([`Unframed::frame`]), which the
//! writer takes as it takes a cell's ([`Writer::add_segment`](crate::Writer::add_segment)).

use crate::layout::{self, CellId, Chain, Contents, Continued, Footer, NewVersion, Segment};
use crate::writer::Objects;
use extent_device::ExtentId;
use std::collections::{BTreeMap, HashMap, HashSet};

/// A commit: the extents it seals, which it minted, stored in its segment or, `own`, by their
/// sequence numbers, on their own; the extents it frees; and the root and the cell's capacity,
/// if it sets them. `tag` names it in footers.
#[derive(Clone, Debug, Default)]
pub struct Commit {
    pub tag: u64,
    pub extents: Vec<(ExtentId, Vec<u8>)>,
    pub own: Vec<(u64, Vec<u8>)>,
    /// Pre-framed own extents `(sequence, logical_len, framed_bytes)` copied directly without
    /// recompression/re-encryption (used by fast WAL takeover recovery, doc-29).
    pub own_preframed: Vec<(u64, u64, Vec<u8>)>,
    pub frees: Vec<ExtentId>,
    pub root: Option<Vec<u8>>,
    pub capacity: Option<u64>,
    /// Minimum next sequence number recorded by this commit (preserves allocation floor across
    /// commits that freed or skipped sequence numbers, e.g. fast WAL takeover replay, doc-29).
    pub next_sequence: u64,
}

impl Commit {
    /// Whether it changes nothing: it seals and frees no extent, and sets no root nor capacity.
    pub fn is_empty(&self) -> bool {
        self.extents.is_empty()
            && self.own.is_empty()
            && self.own_preframed.is_empty()
            && self.frees.is_empty()
            && self.root.is_none()
            && self.capacity.is_none()
    }
}

/// What one segment's commits make, by the lengths of the extents they seal: the contents of its
/// footer, once closed on its writer's chain; the extents in its data one after another, from where
/// its data begins. cladefs: as a cell's segment does, its footer seals what its commits sealed
/// that the cell holds as of its last, and frees what they freed that a commit held: one sealed by
/// a commit and freed by a later is a free alone, which spends it; one a commit seals and frees
/// itself no commit held, and is neither (TASK-160.15, TASK-165.3).
#[derive(Default)]
pub struct Plan {
    /// Its commits' tags, root, capacity, and the next sequence number as of them: its footer's
    /// contents but what [`Plan::contents`] makes of the rest.
    contents: Contents,
    /// The extents its commits seal, in its data, at an offset, of a length, and on their own, by
    /// their sequence numbers, of a length; and those they free: each with the commit, by its
    /// index, that sealed or freed it.
    extents: Vec<((ExtentId, u64, u64), usize)>,
    own: Vec<((u64, u64), usize)>,
    frees: Vec<(ExtentId, usize)>,
    /// How long its data is: where the next extent sealed in it goes.
    data: u64,
}

impl Plan {
    /// Seals `extent`, of `len` bytes, in its data, after those before it. The cell's next
    /// sequence number is past it.
    pub fn seal(&mut self, extent: ExtentId, len: u64) {
        self.extents.push(((extent, self.data, len), self.committing()));
        self.data += len;
        self.sealed(extent.sequence);
    }

    /// Seals the extent of the cell whose sequence number is `sequence`, of `len` bytes, on its
    /// own. The cell's next sequence number is past it.
    pub fn seal_own(&mut self, sequence: u64, len: u64) {
        self.own.push(((sequence, len), self.committing()));
        self.sealed(sequence);
    }

    /// The index of the commit being made.
    fn committing(&self) -> usize {
        self.contents.commits.len()
    }

    /// An extent of `sequence` is sealed.
    fn sealed(&mut self, sequence: u64) {
        self.contents.next_sequence = self.contents.next_sequence.max(sequence + 1);
    }

    /// Commits what it seals, as commit `tag`, which frees `frees`, and sets `root` and the
    /// cell's `capacity`, if given: after the commits before it.
    pub fn commit(
        &mut self,
        tag: u64,
        frees: Vec<ExtentId>,
        root: Option<Vec<u8>>,
        capacity: Option<u64>,
    ) {
        let commit = self.committing();
        self.frees.extend(frees.into_iter().map(|extent| (extent, commit)));
        if root.is_some() {
            self.contents.root = root;
        }
        if capacity.is_some() {
            self.contents.capacity = capacity;
        }
        self.contents.commits.push(tag);
    }

    /// Whether it holds no commit.
    fn is_empty(&self) -> bool {
        self.contents.commits.is_empty()
    }

    /// Its footer's contents, as `cell`'s: what its commits sealed that none of them freed, and
    /// what they freed that a commit before held.
    fn contents(self, cell: CellId) -> Contents {
        let Self { mut contents, extents, own, frees, .. } = self;
        let in_data = extents.iter().map(|&((extent, ..), by)| (extent, by));
        let on_own = own.iter().map(|&((sequence, _), by)| (ExtentId::new(cell.id, sequence), by));
        let sealed: HashMap<ExtentId, usize> = in_data.chain(on_own).collect();
        let mut freed = HashSet::new();
        for (extent, by) in frees {
            match sealed.get(&extent) {
                Some(&at) => {
                    freed.insert(extent);
                    if at < by {
                        contents.frees.push(extent);
                    }
                }
                None => contents.frees.push(extent),
            }
        }
        let held = |extent: &ExtentId| !freed.contains(extent);
        contents.extents = extents
            .into_iter()
            .map(|(sealed, _)| sealed)
            .filter(|(extent, ..)| held(extent))
            .collect();
        contents.own = (own.into_iter())
            .map(|(sealed, _)| sealed)
            .filter(|&(sequence, _)| held(&ExtentId::new(cell.id, sequence)))
            .collect();
        contents
    }

    /// Closes it on `chain`, with the versions `versions` cut at its end (TASK-476).
    fn close_ending(self, chain: &mut Chain, versions: Vec<NewVersion>) -> Footer {
        chain.close(Contents { versions, ..self.contents(chain.cell()) })
    }
}

/// Commits for one segment, in order: what they make ([`Plan`]), its data, and that of the
/// extents they seal on their own.
#[derive(Default)]
pub struct SegmentBuilder {
    plan: Plan,
    data: Vec<u8>,
    /// Those sealed on their own, by their sequence numbers.
    own: BTreeMap<u64, Vec<u8>>,
    /// Pre-framed own extents, keyed by sequence number, uploaded as-is (doc-29).
    own_preframed: BTreeMap<u64, Vec<u8>>,
}

impl From<Commit> for SegmentBuilder {
    /// A segment of `commit` alone.
    fn from(commit: Commit) -> Self {
        let mut batch = Self::default();
        batch.commit(commit);
        batch
    }
}

impl SegmentBuilder {
    /// Adds `commit`, after those before it.
    pub fn commit(&mut self, commit: Commit) {
        for (extent, bytes) in commit.extents {
            self.plan.seal(extent, bytes.len() as u64);
            self.data.extend_from_slice(&bytes);
        }
        for (sequence, bytes) in commit.own {
            self.plan.seal_own(sequence, bytes.len() as u64);
            self.own.insert(sequence, bytes);
        }
        for (sequence, logical_len, framed) in commit.own_preframed {
            self.plan.seal_own(sequence, logical_len);
            self.own_preframed.insert(sequence, framed);
        }
        self.plan.contents.next_sequence =
            self.plan.contents.next_sequence.max(commit.next_sequence);
        self.plan.commit(commit.tag, commit.frees, commit.root, commit.capacity);
    }

    /// Whether it holds no commit.
    pub fn is_empty(&self) -> bool {
        self.plan.is_empty()
    }

    /// Closes it on `chain`, its writer's, as the writer's next segment, which the chain goes on
    /// after: its footer, stamped, its data yet to be framed.
    pub fn close(self, chain: &mut Chain) -> Unframed {
        self.close_with_versions(chain, Vec::new())
    }

    /// cladefs: closes it on `chain`, as [`SegmentBuilder::close`] does, with the version `cut`
    /// cut at its end: a name for the cell's state there, which the acknowledgement naming the
    /// segment names in the cell's head (doc-18, TASK-476).
    pub fn cut(self, cut: NewVersion, chain: &mut Chain) -> Unframed {
        self.close_with_versions(chain, vec![cut])
    }

    /// Closes it on `chain` with `versions` cut at its end.
    pub fn close_with_versions(self, chain: &mut Chain, versions: Vec<NewVersion>) -> Unframed {
        let footer = self.plan.close_ending(chain, versions);
        Unframed {
            footer,
            data: Data { segment: self.data, own: self.own, own_preframed: self.own_preframed },
        }
    }

    /// cladefs: builds an intermediate segment of a multi-segment commit `commit` (`Continued`,
    /// board 14975), packing `extents` into its data without ending the commit: acknowledged only
    /// once a later segment ends `commit`.
    pub fn continued(
        commit: u64,
        extents: Vec<(ExtentId, Vec<u8>)>,
        chain: &mut Chain,
    ) -> Unframed {
        let mut data = Vec::new();
        let mut runs = Vec::with_capacity(extents.len());
        let mut next_sequence = 0u64;
        for (extent, bytes) in extents {
            let offset = data.len() as u64;
            let len = bytes.len() as u64;
            data.extend_from_slice(&bytes);
            runs.push((extent, offset, len));
            next_sequence = next_sequence.max(extent.sequence.saturating_add(1));
        }
        let contents = Contents {
            next_sequence,
            continued: Some(Continued { commit, extents: runs }),
            ..Contents::default()
        };
        let footer = chain.close(contents);
        Unframed {
            footer,
            data: Data { segment: data, own: BTreeMap::new(), own_preframed: BTreeMap::new() },
        }
    }
}

/// A segment builder closed, its segment's footer stamped, its data yet to be framed.
pub struct Unframed {
    pub footer: Footer,
    pub data: Data,
}

impl Unframed {
    /// Its objects, framed (tests only: production callers must use [`Unframed::frame_as`] with
    /// the bucket's storage-gated format, board 15048).
    #[cfg(any(test, feature = "testing"))]
    pub fn frame(self, encrypting: impl layout::KeyArg) -> Objects {
        self.frame_as(encrypting, layout::Framing::current())
    }

    /// Like [`Unframed::frame`], tagging segment and own-extent footers with the bucket layout
    /// version `framing` says (doc-28, board 15048), its extents stored on their own at its paths'
    /// keys (doc-33), and moving the unframed buffer without cloning it.
    pub fn frame_as(self, encrypting: impl layout::KeyArg, framing: layout::Framing) -> Objects {
        self.data.into_frame_as(self.footer, encrypting.as_key(), framing)
    }
}

/// A closed segment's data, and that of its extents stored on their own, by their sequence
/// numbers, unframed: framed with the footer that stamps it ([`Data::frame`]), the one its writer's
/// chain stamped, or, a takeover putting it after the cell's end, the next writer's
/// ([`Wal::rebase`](crate::wal::Wal::rebase)), which keeps its extents of their own at that
/// writer's keys.
#[derive(Clone, Debug, Default)]
pub struct Data {
    segment: Vec<u8>,
    own: BTreeMap<u64, Vec<u8>>,
    own_preframed: BTreeMap<u64, Vec<u8>>,
}

impl Data {
    /// A segment payload of `segment` bytes with no own-extent payloads (tests only).
    #[cfg(test)]
    pub(crate) fn with_segment(segment: Vec<u8>) -> Self {
        Self { segment, ..Self::default() }
    }

    /// The objects of the segment `footer` stamps (tests only: production callers must use
    /// [`Data::frame_as`] with the bucket's storage-gated format, board 15048).
    #[cfg(any(test, feature = "testing"))]
    pub fn frame(&self, footer: &Footer, encrypting: impl layout::KeyArg) -> Objects {
        self.frame_as(footer, encrypting, layout::Framing::current())
    }

    /// Like [`Data::frame`], tagging segment and own-extent footers with the bucket layout version
    /// `framing` says (doc-28, board 15048), its extents stored on their own at its paths' keys.
    pub fn frame_as(
        &self,
        footer: &Footer,
        encrypting: impl layout::KeyArg,
        framing: layout::Framing,
    ) -> Objects {
        let (encrypting, format) = (encrypting.as_key(), framing.format);
        let own = (footer.own(framing.paths))
            .map(|(extent, location)| {
                let framed = match self.own_preframed.get(&extent.sequence) {
                    Some(framed) => framed.clone(),
                    None => {
                        let data = self.own.get(&extent.sequence).expect("sealed on its own");
                        layout::own_extent_as(extent, data, encrypting, format)
                    }
                };
                (location.key.to_string(), framed.into())
            })
            .collect();
        let data_len = self.segment.len() as u64;
        let segment = Segment { data: self.segment.clone(), footer: footer.clone() };
        Objects {
            footer: footer.clone(),
            segment: segment.encode_as(encrypting, format).into(),
            own,
            data_len,
        }
    }

    /// Consuming variant of [`Data::frame_as`] that moves `self.segment` without cloning it
    /// (board 15048, review 241 finding 1252).
    fn into_frame_as(
        mut self,
        footer: Footer,
        encrypting: impl layout::KeyArg,
        framing: layout::Framing,
    ) -> Objects {
        let (encrypting, format) = (encrypting.as_key(), framing.format);
        let own = (footer.own(framing.paths))
            .map(|(extent, location)| {
                let framed = match self.own_preframed.remove(&extent.sequence) {
                    Some(framed) => framed,
                    None => {
                        let data = self.own.get(&extent.sequence).expect("sealed on its own");
                        layout::own_extent_as(extent, data, encrypting, format)
                    }
                };
                (location.key.to_string(), framed.into())
            })
            .collect();
        let data_len = self.segment.len() as u64;
        let segment = Segment { data: self.segment, footer };
        let encoded = segment.encode_as(encrypting, format);
        Objects { footer: segment.footer, segment: encoded.into(), own, data_len }
    }
}
