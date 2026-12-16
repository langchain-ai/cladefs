// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Objects framed as `extent_frame` frames them, read from a bucket by ranged reads (doc-7,
//! Segments): their tails, which say where their parts are stored and hold their footers. Their
//! data is read by fetchers, by the parts that hold it ([`crate::fetch`]), which keep their tails
//! as read ([`Tail`]).

use crate::Error;
use crate::bucket::{self, Bucket, ByteRange};
use extent_frame::{Frame, Keys, NoKeys, Parts};

/// How many bytes of an object's end a read of its tail reads at first: its trailer, its table and
/// its footer, if they fit, as they do for a segment naming up to about 2,000 extents, one of
/// 32 MiB of extents of 16 KiB or more, in one ranged read, rather than a second after it for any
/// naming more than a hundred (TASK-79.18). It takes a millisecond or less more to come than 4 KiB
/// would, at the 80-100 MB/s a connection gives.
pub const TAIL: u64 = 64 << 10;

/// An object's tail: its footer, the table of where its parts are stored, and its trailer, the
/// object's bytes from where its footer begins to its end; and where its parts are stored, as a
/// reader holding no key reads them: what the cache keeps, and peers serve, of an encrypted object.
/// Its readers open it under their keys ([`Tail::open`], TASK-411.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    pub bytes: Vec<u8>,
    pub parts: Parts,
}

impl Tail {
    /// The tail of the object at `key` that `bytes` are, its bytes from where its footer begins
    /// to its end: its footer and table checked against their CRCs.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn of(key: &str, bytes: Vec<u8>) -> Result<Self, Error> {
        let frame = Frame::of_trailer(&bytes)?;
        let tail = frame.tail();
        let expected_len = tail
            .end
            .checked_sub(tail.start)
            .ok_or_else(|| Error::Corrupt(format!("{key}, by its trailer")))?;
        if expected_len != bytes.len() as u64 {
            return Err(Error::Corrupt(format!("{key}, by its trailer")));
        }
        let parts = Parts::of_suffix(&bytes, &NoKeys)?;
        let footer_len = usize::try_from(frame.footer_len)
            .map_err(|_| Error::Corrupt(format!("{key}, by its trailer")))?;
        let footer = bytes
            .get(..footer_len)
            .ok_or_else(|| Error::Corrupt(format!("{key}, by its trailer")))?;
        parts.check_footer(footer)?;
        Ok(Self { bytes, parts })
    }

    /// cladefs: its parts, as a reader holding `keys` reads them: its table and footer checked
    /// against their MACs too, if the object is encrypted under a key `keys` holds, and its parts
    /// opened under it (TASK-411.2).
    pub fn open(&self, keys: &dyn Keys) -> Result<Parts, Error> {
        let parts = Parts::of_suffix(&self.bytes, keys)?;
        parts.check_footer(self.footer())?;
        Ok(parts)
    }

    /// Its footer.
    pub fn footer(&self) -> &[u8] {
        &self.bytes[..self.parts.frame.footer_len as usize]
    }
}

/// The tail of the object at `key`, if there is one: a ranged read of its last [`TAIL`] bytes,
/// and a second, of its footer and table, if they are longer. Bounded by [`Frame::of_trailer`]
/// before issuing any second ranged read (board 15312).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub async fn tail(bucket: &impl Bucket, key: &str) -> Result<Option<Tail>, Error> {
    Ok(tail_counted(bucket, key).await?.map(|(tail, _, _)| tail))
}

/// Result of reading an object's tail via [`tail_with_parts`]: the parsed [`Tail`], any complete
/// stored parts already downloaded in the initial [`TAIL`]-byte suffix GET (each verified against
/// its CRC32C in `tail.parts.stored`), and `(gets, wire_bytes)` measured at the bucket boundary
/// (board 16871).
pub struct TailRead {
    pub tail: Tail,
    pub parts: Vec<(u64, extent_frame::Checked<Vec<u8>>)>,
    pub gets: u64,
    pub wire_bytes: u64,
}

/// Like [`tail`], also returning `(transport_gets, received_wire_bytes)` measured directly at the
/// bucket range-GET boundary so metrics reflect real suffix/second-GET traffic (review 372 #2228).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub async fn tail_counted(
    bucket: &impl Bucket,
    key: &str,
) -> Result<Option<(Tail, u64, u64)>, Error> {
    Ok(tail_with_parts(bucket, key).await?.map(|r| (r.tail, r.gets, r.wire_bytes)))
}

/// Like [`tail_counted`], also retaining any complete stored parts that already arrived inside the
/// initial [`TAIL`]-byte suffix GET so callers (e.g. [`crate::fetch`]) avoid a redundant second
/// serial GET for small segments or trailing parts (board 16871). Only parts whose bytes pass
/// `stored.check(slice)` (CRC32C) are returned; any corrupt suffix part is omitted so demand reads
/// still report `Error::Corrupt` on the part fetch path.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub async fn tail_with_parts(bucket: &impl Bucket, key: &str) -> Result<Option<TailRead>, Error> {
    let Some(mut suffix) = bucket::get_range(bucket, key, ByteRange::Suffix(TAIL)).await? else {
        return Ok(None);
    };
    let mut gets = 1u64;
    let mut wire_bytes = suffix.len() as u64;
    let frame = Frame::of_trailer(&suffix)?;
    // An object shorter than the read is in it whole.
    if (suffix.len() as u64) < TAIL && frame.size() != suffix.len() as u64 {
        return Err(Error::Corrupt(format!("{key}, by its trailer")));
    }
    let tail = frame.tail();
    let tail_start = tail.start;
    let len = tail
        .end
        .checked_sub(tail.start)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| Error::Corrupt(format!("{key}, by its trailer")))?;
    let captured_prefix = if len > suffix.len() {
        let Some(longer) = bucket::get_range(bucket, key, ByteRange::Bounded(tail)).await? else {
            return Ok(None);
        };
        gets = gets.saturating_add(1);
        wire_bytes = wire_bytes.saturating_add(longer.len() as u64);
        suffix = longer;
        None
    } else {
        let suffix_start = frame
            .size()
            .checked_sub(suffix.len() as u64)
            .ok_or_else(|| Error::Corrupt(format!("{key}, by its trailer")))?;
        Some(suffix_start)
    };
    let split_at = suffix.len().saturating_sub(len);
    let tail_bytes = suffix.split_off(split_at);
    let parsed = Tail::of(key, tail_bytes)?;
    let mut parts = Vec::new();
    if let Some(suffix_start) = captured_prefix
        && !suffix.is_empty()
    {
        for (idx, stored) in parsed.parts.stored.iter().enumerate() {
            let range = stored.range();
            if range.start < suffix_start || range.end > tail_start {
                continue;
            }
            // Offsets past `usize` cannot sit inside `suffix`; skip them so demand reads fetch
            // those parts normally.
            let Some(local_start) =
                range.start.checked_sub(suffix_start).and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            // Offsets past `usize` cannot sit inside `suffix`; skip them so demand reads fetch
            // those parts normally.
            let Some(local_end) =
                range.end.checked_sub(suffix_start).and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            let Some(slice) = suffix.get(local_start..local_end) else {
                continue;
            };
            if let Ok(checked) = stored.check(slice) {
                parts.push((idx as u64, checked.copied()));
            }
        }
    }
    Ok(Some(TailRead { tail: parsed, parts, gets, wire_bytes }))
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::bucket::PutMode;
    use crate::layout;
    use crate::testing::{Direct, SimBucket};
    use futures::executor::block_on;
    use std::sync::Arc;

    const KEY: &str = "checkpoints/0000000000001/0000000000002";

    /// A bucket holding `bytes` at [`KEY`].
    fn holding(bytes: Vec<u8>) -> Arc<SimBucket> {
        let bucket = SimBucket::new();
        block_on(Direct(bucket.clone()).put(KEY, bytes.into(), PutMode::Create)).unwrap();
        bucket
    }

    /// An object's tail is read with one ranged read of its last [`TAIL`] bytes, or all of it if
    /// it is shorter, when its footer and table fit in them; and with a second, of them, when not.
    /// It is the object's bytes from where its footer begins.
    #[test]
    fn tails_are_read_once_when_they_fit() {
        let read = |bytes: &[u8]| {
            let bucket = holding(bytes.to_vec());
            bucket.served(tail(&*bucket, KEY))
        };
        let read_tail = |bytes: &[u8]| {
            let start = Frame::of(bytes).unwrap().tail().start as usize;
            Tail { bytes: bytes[start..].to_vec(), parts: Parts::of(bytes, &NoKeys).unwrap() }
        };
        let first = format!("get {KEY} last {TAIL}");

        let short = layout::with_footer(
            &[1; 5000],
            &"footer",
            crate::testing::encrypting(layout::test_cell(1)),
        );
        assert!((short.len() as u64) < TAIL);
        let (read_back, asked) = read(&short);
        let read_back = read_back.unwrap().unwrap();
        assert_eq!(read_back, read_tail(&short));
        assert_eq!(read_back.footer(), layout::encode(&"footer"));
        assert_eq!(asked, std::slice::from_ref(&first));

        // The footer whose tail is TAIL bytes: a few bytes longer than those of a tail with an
        // empty footer would leave.
        let empty = read_tail(&layout::with_footer(
            &[1; 5000],
            &Vec::<u8>::new(),
            crate::testing::encrypting(layout::test_cell(1)),
        ))
        .bytes
        .len();
        let fitting = (TAIL as usize - empty - 16..TAIL as usize)
            .map(|len| {
                layout::with_footer(
                    &[1; 5000],
                    &vec![2u8; len],
                    crate::testing::encrypting(layout::test_cell(1)),
                )
            })
            .find(|bytes| read_tail(bytes).bytes.len() as u64 == TAIL)
            .unwrap();
        assert!(fitting.len() as u64 > TAIL);
        let (read_back, asked) = read(&fitting);
        assert_eq!(read_back, Ok(Some(read_tail(&fitting))));
        assert_eq!(asked, std::slice::from_ref(&first));

        let footer = vec![2u8; TAIL as usize + 5000];
        let long = layout::with_footer(
            &[1; 5000],
            &footer,
            crate::testing::encrypting(layout::test_cell(1)),
        );
        let range = Frame::of(&long).unwrap().tail();
        let (read_back, asked) = read(&long);
        let read_back = read_back.unwrap().unwrap();
        assert_eq!(read_back.footer(), layout::encode(&footer));
        assert_eq!(read_back, read_tail(&long));
        assert_eq!(asked, [first, format!("get {KEY} {range:?}")]);
    }

    /// cladefs: an encrypted object's tail is read and checked by a reader holding no key, as the cache
    /// keeps it; opened under its key, its parts open, and its footer and table are checked
    /// against their MACs; under another key of its name, refused (TASK-411.2). One encrypted under a
    /// key of another cell, which the keys hold not, stays unopened.
    #[test]
    fn encrypted_tails_are_read_keyless_and_opened_under_their_key() {
        let id = extent_frame::KeyId { cell: 1, generation: 0 };
        let dek = extent_frame::Secret::from_bytes(&[7; 32]);
        let footer = layout::encode(&"footer");
        let keys = std::collections::HashMap::from([(id, dek)]);
        let encrypted = extent_frame::framed(&[1; 5000], &footer, (&keys[&id], id));
        let bucket = holding(encrypted.clone());
        let read = bucket.served(tail(&*bucket, KEY)).0.unwrap().unwrap();
        assert_eq!(read.footer(), footer);
        assert!(!read.parts.opens());
        let opened = read.open(&keys).unwrap();
        assert!(opened.opens());
        assert_eq!(opened, Parts::of(&encrypted, &keys).unwrap());
        let wrong =
            std::collections::HashMap::from([(id, extent_frame::Secret::from_bytes(&[8; 32]))]);
        let by_mac = Error::Corrupt("an object's table, by its MAC".into());
        assert_eq!(read.open(&wrong), Err(by_mac));
        let others = layout::with_footer(
            &[1; 5000],
            &"footer",
            crate::testing::encrypting(layout::test_cell(1)),
        );
        let bucket = holding(others.clone());
        let read = bucket.served(tail(&*bucket, KEY)).0.unwrap().unwrap();
        assert_eq!(read.open(&keys), Ok(read.parts.clone()));
    }

    /// An object shorter than a tail's read whose trailer says another length is corrupt; so are
    /// bytes taken for a tail that are not the tail their trailer says.
    #[test]
    fn short_objects_whose_trailers_lie_are_corrupt() {
        let mut bytes = vec![0; 10];
        bytes.extend_from_slice(&layout::with_footer(
            &[1; 100],
            &"footer",
            crate::testing::encrypting(layout::test_cell(1)),
        ));
        let bucket = holding(bytes.clone());
        let corrupt = Error::Corrupt(format!("{KEY}, by its trailer"));
        assert_eq!(bucket.served(tail(&*bucket, KEY)).0, Err(corrupt.clone()));
        assert_eq!(Tail::of(KEY, bytes), Err(corrupt));
    }

    /// `Frame::of_trailer` only checks u64 overflow on `footer_len` / `parts() * ENTRY` with no
    /// upper bound, so `object::tail` trusts an unauthenticated trailer claiming `footer_len = 2 GiB`
    /// and issues a second unbounded `get_range(0..(2 GiB + TRAILER))` before any CRC or MAC check,
    /// allowing a tampered bucket object to OOM `cladefsd`.
    #[test]
    fn tail_rejects_unbounded_footer_len_before_second_get_range() {
        let mut bytes = vec![0u8; TAIL as usize];
        bytes.extend_from_slice(&layout::with_footer(
            &[1u8; 64],
            &"footer",
            crate::testing::encrypting(layout::test_cell(1)),
        ));
        assert!(bytes.len() as u64 > TAIL);
        let trailer = bytes.len() - extent_frame::TRAILER as usize;
        // Patch unauthenticated trailer lengths: data_len=0, stored_len=0, footer_len=2 GiB.
        bytes[trailer..trailer + 8].copy_from_slice(&0u64.to_le_bytes());
        bytes[trailer + 8..trailer + 16].copy_from_slice(&0u64.to_le_bytes());
        bytes[trailer + 16..trailer + 24].copy_from_slice(&(2u64 << 30).to_le_bytes());

        let bucket = holding(bytes);
        let (res, asked) = bucket.served(tail(&*bucket, KEY));
        assert!(
            matches!(res, Err(Error::Corrupt(_))),
            "expected Corrupt for unbounded trailer footer_len, got {res:?}"
        );
        assert_eq!(
            asked.len(),
            1,
            "object::tail must reject an unbounded trailer before issuing a second get_range; issued: {asked:?}"
        );
    }
}
