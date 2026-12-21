// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checkpoints: a cell's state as of a segment (doc-7, Checkpoints): a table of where its extents
//! are (`extent_frame::table`), as local cells' checkpoints are, whose footer holds the rest of
//! the state. A writer recovering the cell reads it whole; a host after one extent looks it up by
//! its table ([`Table`]), through its fetcher, which reads the checkpoint's tail, with the footer,
//! and the part holding one block ([`Fetcher::lookup`](crate::fetch::Fetcher::lookup)).

use crate::Error;
use crate::layout::{self, Keys as _, Location};
#[cfg(feature = "full")]
use crate::recovery::Lengths;
use crate::recovery::State;
use bincode::Options as _;
use extent_device::ExtentId;
#[cfg(feature = "full")]
use extent_frame::table::Block;
use extent_frame::table::{self, Entry, TableFooter};

pub use extent_frame::table::TABLE_BLOCK;

/// The checkpoint of `state` (tests only: production callers must use [`encode_kept_as`] with the
/// bucket's storage-gated format, board 15048).
#[cfg(all(feature = "full", any(test, feature = "testing")))]
pub fn encode(state: &State, encrypting: impl layout::KeyArg) -> Vec<u8> {
    encode_kept(state, encrypting.as_key()).0
}

/// The checkpoint of `state`, as [`encode`] makes it, and the lengths it keeps (tests only:
/// production callers must use [`encode_kept_as`] with the bucket's storage-gated format, board
/// 15048).
#[cfg(all(feature = "full", any(test, feature = "testing")))]
pub fn encode_kept(state: &State, encrypting: impl layout::KeyArg) -> (Vec<u8>, Lengths) {
    encode_kept_as(state, encrypting, layout::FORMAT.current)
}

/// Encodes a checkpoint tagged with bucket layout version `format` (doc-28).
#[cfg(feature = "full")]
pub fn encode_kept_as(
    state: &State,
    encrypting: impl layout::KeyArg,
    format: u32,
) -> (Vec<u8>, Lengths) {
    let encrypting = encrypting.as_key();
    let lengths = state.named_lengths();
    let numbered: Vec<(u64, u64, u64)> = (lengths.iter())
        .filter_map(|(key, len)| match layout::kind(key) {
            layout::Kind::Segment { cell, segment, epoch } if cell == state.cell => {
                Some((segment, epoch, *len))
            }
            _ => {
                debug_assert!(false, "{key}'s length kept, no segment of {}", state.cell);
                None
            }
        })
        .collect();
    let appendix = encode_appendix_as(&numbered, format);
    let rest = State { extents: Default::default(), ..state.clone() };
    let entries = (state.extents.iter())
        .map(|(extent, location)| (*extent, &*location.key, location.offset, location.len));
    (
        table::encode(
            entries,
            layout::encode_versioned_as(&rest, format),
            &appendix,
            encrypting,
            format,
        ),
        lengths,
    )
}

/// Encodes a checkpoint's appendix of segment lengths prefixed with the current bucket layout
/// version (doc-28, board 10038).
#[cfg(all(test, feature = "full"))]
pub(crate) fn encode_appendix(numbered: &[(u64, u64, u64)]) -> Vec<u8> {
    encode_appendix_as(numbered, layout::FORMAT.current)
}

#[cfg(feature = "full")]
pub(crate) fn encode_appendix_as(numbered: &[(u64, u64, u64)], format: u32) -> Vec<u8> {
    let mut bytes = format.to_le_bytes().to_vec();
    varint().serialize_into(&mut bytes, numbered).expect("objects serialize");
    bytes
}

/// Decodes a checkpoint's versioned appendix, checking its version against
/// [`layout::DATA_FOOTER_FORMAT`] and refusing trailing bytes (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_appendix(bytes: &[u8]) -> Result<Vec<(u64, u64, u64)>, Error> {
    let (version, rest) = layout::check_version(bytes)?;
    match version {
        31.. => varint()
            .with_limit(rest.len() as u64)
            .deserialize(rest)
            .map_err(|err| Error::Corrupt(err.to_string())),
        _ => unreachable!("DATA_FOOTER_FORMAT.check enforces oldest..=current"),
    }
}

/// Decodes a checkpoint footer's versioned [`State`] through `BTreeMap` rather than
/// `imbl::OrdMap`: `imbl`'s `MapVisitor::visit_map` passes bincode's untrusted `size_hint()`
/// straight into `Vec::with_capacity`, allowing a crafted checkpoint footer to trigger an
/// immediate `capacity overflow` panic or OOM before MAC verification.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode_state(bytes: &[u8]) -> Result<State, Error> {
    let decoded: State<std::collections::BTreeMap<ExtentId, Location>> =
        layout::decode_versioned(bytes)?;
    Ok(decoded.placed(|extents| extents.into_iter().collect()))
}

/// How a checkpoint's lengths are encoded in its table's appendix: their numbers as varints,
/// refusing trailing bytes on decode (`DefaultOptions::new` rejects trailing bytes by default).
fn varint() -> impl bincode::Options {
    bincode::DefaultOptions::new().reject_trailing_bytes()
}

fn located(entry: Entry) -> (ExtentId, Location) {
    let Entry { id, key, offset, len } = entry;
    (id, Location { key, offset, len })
}

/// The state a checkpoint holds: read by a reader holding no key, which reads an authenticated
/// one's, checking its CRCs alone, as the collector does (TASK-411.3). cladefs: its segments at the
/// keys `paths`, its cell's, give their epochs (doc-33, Keys).
pub fn decode(bytes: &[u8], paths: layout::Paths) -> Result<State, Error> {
    decode_under(bytes, &extent_frame::NoKeys, paths)
}

/// cladefs: the state a checkpoint holds, read by a reader holding `keys`: checked against its tags
/// and MACs if they hold its key, and refused if they hold its cell encrypted and not its key
/// (TASK-411.3). Rejects exhausted `through == Some(u64::MAX)` at decode (board 15303).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_under(
    bytes: &[u8],
    keys: &dyn extent_frame::Keys,
    paths: layout::Paths,
) -> Result<State, Error> {
    decode_under_with_key(bytes, keys, paths).map(|(state, _)| state)
}

/// Like [`decode_under`], also returning the signing [`extent_frame::KeyId`] recorded in the
/// checkpoint frame header (review 272 #1520).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_under_with_key(
    bytes: &[u8],
    keys: &dyn extent_frame::Keys,
    paths: layout::Paths,
) -> Result<(State, extent_frame::KeyId), Error> {
    decode_under_full(bytes, keys, paths).map(|(state, auth_key, _)| (state, auth_key))
}

/// Like [`decode_under`], also returning the bucket layout format version stored in the checkpoint
/// table footer.
#[cfg(feature = "full")]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_under_with_format(
    bytes: &[u8],
    keys: &dyn extent_frame::Keys,
    paths: layout::Paths,
) -> Result<(State, u32), Error> {
    decode_under_full(bytes, keys, paths).map(|(state, _, format)| (state, format))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode_under_full(
    bytes: &[u8],
    keys: &dyn extent_frame::Keys,
    paths: layout::Paths,
) -> Result<(State, extent_frame::KeyId, u32), Error> {
    let raw_footer = extent_frame::footer(bytes, keys)?;
    let format = u32::from_le_bytes(
        raw_footer
            .get(..4)
            .ok_or_else(|| Error::Corrupt("checkpoint footer missing format".to_owned()))?
            .try_into()
            .expect("4-byte prefix"),
    );
    let (table::Decoded { footer, entries, appendix }, auth_key) =
        table::decode_with_key(bytes, keys, layout::DATA_FOOTER_FORMAT)?;
    let mut state: State = decode_state(&footer.rest)?;
    if state.through == Some(u64::MAX) {
        return Err(Error::Corrupt(format!(
            "{}: checkpoint through segment exhausted",
            state.cell
        )));
    }
    state.extents.extend(entries.into_iter().map(located));
    let numbered = decode_appendix(&appendix)?;
    // Reuse the footer's already-interned `Arc<str>` keys for `state.lengths` so one-extent
    // segments do not allocate a second copy of every segment key (review 494 #3107). cladefs: by
    // their places, as their keys name them, of whichever layout (doc-33, Keys): a segment's key
    // stored is where it is, whatever `paths` say; one built only for a segment the checkpoint
    // names no extent in (review 721).
    let cell = state.cell;
    let by_place: std::collections::HashMap<(u64, u64), &std::sync::Arc<str>> =
        (footer.keys.iter())
            .filter_map(|key| match layout::kind(key) {
                layout::Kind::Segment { cell: of, segment, epoch } if of == cell => {
                    Some(((segment, epoch), key))
                }
                _ => None,
            })
            .collect();
    state.lengths = (numbered.into_iter())
        .map(|(segment, epoch, len)| {
            let key = match by_place.get(&(segment, epoch)) {
                Some(&key) => std::sync::Arc::clone(key),
                None => std::sync::Arc::from(paths.segment(cell, segment, epoch)),
            };
            (key, len)
        })
        .collect();
    Ok((state, auth_key, format))
}

/// A checkpoint's table, as its footer says: where in its data each block of its entries is, and
/// the rest of its state. A host's fetcher keeps it with the checkpoint's tail, and looks an extent
/// up by the block that would hold its entry
/// ([`Fetcher::lookup`](crate::fetch::Fetcher::lookup)).
#[derive(Debug)]
pub struct Table {
    footer: TableFooter,
    state: State,
}

impl Table {
    /// The table a checkpoint's footer, `footer`, says. Rejects exhausted `through == Some(u64::MAX)`
    /// at decode (board 15303).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(crate) fn decode(footer: &[u8]) -> Result<Self, Error> {
        let footer = TableFooter::decode(footer, layout::DATA_FOOTER_FORMAT)?;
        let state: State = decode_state(&footer.rest)?;
        if state.through == Some(u64::MAX) {
            return Err(Error::Corrupt(format!(
                "{}: checkpoint through segment exhausted",
                state.cell
            )));
        }
        Ok(Self { footer, state })
    }

    /// The state, without its extents, nor its lengths, which its appendix holds
    /// ([`encode_kept`]).
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Consumes the table into its footer and extent-less state.
    pub(crate) fn into_parts(self) -> (TableFooter, State) {
        (self.footer, self.state)
    }

    /// The block that would hold `extent`'s entry, if the checkpoint has one: where in its data.
    #[cfg(feature = "full")]
    pub(crate) fn block(&self, extent: ExtentId) -> Option<&Block> {
        self.footer.block(extent)
    }

    /// Where `extent` is, if `bytes`, those of `block`, hold its entry.
    #[cfg(feature = "full")]
    pub(crate) fn find(
        &self,
        bytes: &[u8],
        block: &Block,
        extent: ExtentId,
    ) -> Result<Option<Location>, Error> {
        let found = self.footer.entries(bytes, block)?.into_iter().map(located);
        Ok(found.into_iter().find(|(found, _)| *found == extent).map(|(_, location)| location))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::bucket::{Bucket, ByteRange, Meta, Object, PutMode, Version};
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::testing::{Direct, SimBucket};
    use std::future::Future;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// How the tests' checkpoints are authenticated: under the tests' DEK (`testing::encrypting`).
    fn encrypting() -> layout::EncryptionKey<'static> {
        crate::testing::encrypting(test_cell(1))
    }

    fn state(extents: u64) -> State {
        state_in(extents, 1000)
    }

    /// A state of `extents` extents, `per_object` in each object.
    fn state_in(extents: u64, per_object: u64) -> State {
        let mut state = State::new(test_cell(3));
        for sequence in 0..extents {
            let key: std::sync::Arc<str> = std::sync::Arc::from(crate::testing::paths().segment(
                test_cell(3),
                sequence / per_object,
                1,
            ));
            let location = Location { key, offset: sequence * 4096, len: 4096 };
            state.extents.insert(ExtentId::new(3, sequence), location);
        }
        for object in 0..extents.div_ceil(per_object) {
            state.lengths.insert(
                std::sync::Arc::from(crate::testing::paths().segment(test_cell(3), object, 1)),
                per_object * 4096,
            );
        }
        state.root = Some(b"root".to_vec());
        state.through = Some(7);
        state.capacity = Some(1 << 30);
        state
    }

    #[test]
    fn checkpoints_hold_states() {
        for extents in [0, 1, 1819, 1820, 1821, 10_000] {
            let state = state(extents);
            let decoded = decode(&encode(&state, encrypting()), crate::testing::paths()).unwrap();
            assert_eq!(decoded, state);
            // Board 2272 (TASK-472, review 494 #3107): extents in the same segment share one
            // interned `Arc<str>`, and `state.lengths` reuses that same allocation.
            if extents >= 2 {
                let first = &decoded.extents[&ExtentId::new(3, 0)].key;
                let second = &decoded.extents[&ExtentId::new(3, 1)].key;
                assert!(std::sync::Arc::ptr_eq(first, second));
                let (len_key, _) = decoded.lengths.get_key_value(first).unwrap();
                assert!(std::sync::Arc::ptr_eq(first, len_key));
            }
            // cladefs: and the length of a segment it holds nothing in, freed, goes (doc-27).
            let mut freed = state.clone();
            freed.lengths.insert(
                std::sync::Arc::from(crate::testing::paths().segment(test_cell(3), 99, 1)),
                4096,
            );
            assert_eq!(
                decode(&encode(&freed, encrypting()), crate::testing::paths()).unwrap(),
                state
            );
        }
        let mut bytes = encode(&state(3000), encrypting());
        bytes[100] ^= 1;
        assert!(decode(&bytes, crate::testing::paths()).is_err());

        // Review 494 #3107: worst-case 1 live extent per segment (distinct segment keys plus
        // `state.lengths` entries) must still fit within `ENTRY_BYTES` per extent.
        let one_per_seg = state_in(2048, 1);
        let encoded = encode(&one_per_seg, encrypting());
        let before = crate::heap::held();
        let decoded = decode(&encoded, crate::testing::paths()).unwrap();
        let held = (crate::heap::held() - before) as u64;
        let bound = decoded.extents.len() as u64 * crate::recovery::ENTRY_BYTES;
        assert!(
            held <= bound,
            "1-extent-per-segment decode held {held} bytes ({} B/extent), past {bound} ({} B/extent)",
            held / decoded.extents.len() as u64,
            crate::recovery::ENTRY_BYTES,
        );
        drop(decoded);
    }

    /// A bucket that counts the requests made of it, and the bytes read from it.
    struct Counting {
        bucket: Direct,
        requests: AtomicU64,
        read: AtomicU64,
    }

    impl Counting {
        /// The requests made of it, and the bytes read from it, so far.
        fn counted(&self) -> (u64, u64) {
            (self.requests.load(Ordering::Relaxed), self.read.load(Ordering::Relaxed))
        }
    }

    impl Bucket for Counting {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<Object, crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            let read = &self.read;
            let get = self.bucket.get(key);
            async move {
                let object = get.await?;
                read.fetch_add(object.bytes.len() as u64, Ordering::Relaxed);
                Ok(object)
            }
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            let read = &self.read;
            let get = self.bucket.get_range(key, range);
            async move {
                let bytes = get.await?;
                read.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                Ok(bytes)
            }
        }

        fn head(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<Meta, crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bucket.head(key)
        }

        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<Meta>, crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bucket.list(prefix)
        }

        fn list_delimited(
            &self,
            prefix: &str,
            page: crate::bucket::Page<'_>,
        ) -> impl Future<Output = Result<crate::bucket::Listing, crate::bucket::Error>> + Send
        {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bucket.list_delimited(prefix, page)
        }

        fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bucket.put(key, bytes, mode)
        }

        fn delete(
            &self,
            key: &str,
        ) -> impl Future<Output = Result<(), crate::bucket::Error>> + Send {
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bucket.delete(key)
        }

        fn now(&self) -> u64 {
            self.bucket.now()
        }

        fn stopping(&self) -> impl Future<Output = ()> + Send {
            self.bucket.stopping()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.bucket.ratchet()
        }

        fn ratchet_shared(&self) -> std::sync::Arc<formats::Ratchet> {
            self.bucket.ratchet_shared()
        }
    }

    const EXTENTS: u64 = 2_000_000;
    const PER_OBJECT: u64 = 250;

    // Board 17620: stream the sorted entries into the table encoder. Constructing a recovery
    // map and formatting a key per extent can exhaust the timeout before the first lookup.
    fn lookup_checkpoint() -> Vec<u8> {
        let segments = 0..EXTENTS / PER_OBJECT;
        let keys: Vec<_> = segments
            .clone()
            .map(|segment| crate::testing::paths().segment(test_cell(3), segment, 1))
            .collect();
        let entries = (0..EXTENTS).map(|sequence| {
            let key = &keys[(sequence / PER_OBJECT) as usize];
            (ExtentId::new(3, sequence), key.as_str(), sequence * 4096, 4096)
        });
        let lengths: Vec<_> = segments.map(|segment| (segment, 1, PER_OBJECT * 4096)).collect();
        let format = layout::FORMAT.current;
        table::encode(
            entries,
            layout::encode_versioned_as(&state(0), format),
            &encode_appendix(&lengths),
            encrypting(),
            format,
        )
    }

    /// TASK-90: a host looking extents up in a checkpoint, through its fetcher, reads the
    /// checkpoint's tail, which holds its table, once, with one ranged read, and a second, of the
    /// tail whole, if it is longer than the first read, as that of 2,000,000 extents is; then, for
    /// each lookup, the parts of its data the one block that would hold the extent's entry is in:
    /// not the checkpoint whole. Its keys front-coded (TASK-364), a tail that long names more
    /// objects than a thousand extents' each.
    #[test]
    fn lookups_read_one_block() {
        use crate::fetch::{Budget, Fetcher, Limits, Memory};
        use crate::object::TAIL;
        let bytes = lookup_checkpoint();
        let expected = |sequence| Location {
            key: crate::testing::paths().segment(test_cell(3), sequence / PER_OBJECT, 1).into(),
            offset: sequence * 4096,
            len: 4096,
        };
        let key = crate::testing::paths().checkpoint(test_cell(3), 7, 1);
        let bucket = Counting {
            bucket: Direct(SimBucket::new()),
            requests: AtomicU64::new(0),
            read: AtomicU64::new(0),
        };
        let bucket = std::sync::Arc::new(bucket);
        let budget = Budget::new(Limits::UNBOUNDED);
        let fetcher = Fetcher::new(bucket.clone(), budget, Memory::new(), None);
        let frame = extent_frame::Frame::of(&bytes).unwrap();
        let (tail, stored) =
            (frame.tail(), extent_frame::Parts::of(&bytes, &extent_frame::NoKeys).unwrap().stored);
        let table =
            Table::decode(extent_frame::footer(&bytes, &extent_frame::NoKeys).unwrap()).unwrap();
        futures::executor::block_on(async {
            bucket.put(&key, bytes.clone().into(), PutMode::Create).await.unwrap();
            let mut counted = bucket.counted();
            let mut lookup = async |extent: ExtentId| {
                let found = fetcher.lookup(&key, extent).await;
                let before = std::mem::replace(&mut counted, bucket.counted());
                (found, (counted.0 - before.0, counted.1 - before.1))
            };
            // The parts the block that would hold `extent`'s entry is in: how many, of how many
            // bytes stored.
            let block = |extent: ExtentId| {
                let block = table.block(extent).unwrap();
                let parts = frame.parts_of(block.offset..block.offset + u64::from(block.len));
                let len: u64 = parts.clone().map(|part| stored[part as usize].len).sum();
                (parts.end - parts.start, len)
            };
            // The tail, longer than a first read of it, read with a second.
            assert!(tail.end - tail.start > TAIL);
            let opened = (2, TAIL + tail.end - tail.start);
            let first = ExtentId::new(3, 0);
            let (found, read) = lookup(first).await;
            assert_eq!(found, Ok(Some(expected(first.sequence))));
            assert_eq!(read, (opened.0 + block(first).0, opened.1 + block(first).1));
            assert!(opened.1 < bytes.len() as u64 / 20, "opening read {opened:?}");
            // A block spanning two parts must fetch both, and no neighbouring part.
            let split = table.footer.blocks.iter().find(|b| block(b.first).0 == 2).unwrap();
            for sequence in [1, split.first.sequence, EXTENTS / 2, EXTENTS - 1] {
                let extent = ExtentId::new(3, sequence);
                let (found, read) = lookup(extent).await;
                assert_eq!(found, Ok(Some(expected(sequence))));
                assert_eq!(read, block(extent));
                assert!(read.1 < extent_frame::PART / 2, "{read:?} read");
            }
            // Past the last extent, its block is read; before the first, none: IDs sort by
            // sequence number, then cell, as the table's entries do.
            let past = ExtentId::new(3, EXTENTS);
            assert_eq!(lookup(past).await, (Ok(None), block(past)));
            assert_eq!(lookup(ExtentId::new(2, 0)).await, (Ok(None), (0, 0)));
        });
    }
}
