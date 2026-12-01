// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a VM's DAX windows map, as a persist keeps it in its memory cell (board 14696): the record
//! a restore lists its windows from. Its own frozen family, `memory windows` (doc-28, approved
//! 2026-11-28), pinned by its corpus under `formats/memory-windows/`.
//!
//! **Where.** In the memory cell's image, past the backend's layout (guest memory's regions, then
//! the pmem devices'), at the first host page past its last region ([`at`]): a header page, then
//! the payload, in whole pages. A window's private pages are in the image too, at the window's own
//! part, after guest memory's, the windows' parts in order of their IDs (`handler::image_layout`),
//! where an `Image` entry says to map them from.
//!
//! **Bytes.** The header: [`MAGIC`], the version (`u32`), and how many bytes of payload follow
//! (`u32`), little-endian. The payload: how many windows (`u16`), then each window's extent
//! device's ID (a `u8` length and that many bytes of UTF-8, at most [`MAX_ID`]), how many entries
//! (`u32`), and each entry: its kind (`u8`: [`ZEROS`], [`IMAGE`], [`EXTENT`]), where in the window
//! it is and how long (`u64`, `u64`), and of an extent's, the extent's cell and sequence and the
//! byte of it the entry starts at (`u64` each). A window's entries are sorted and apart.
//!
//! What a record says is untrusted (the host's disk, read back): decoded once, here, bounded, and
//! refused whole if it means nothing. Whether its windows are the VM's, of whole pages and within
//! them, its restore checks against the VM's regions.

use cladefs_core::ExtentId;
use std::collections::BTreeMap;

/// The family, at version 1 (board 14696).
pub(super) const FORMAT: formats::Format = formats::Format::new("memory windows", 1, 1);

/// What a record's header starts with.
const MAGIC: &[u8; 8] = b"CLADEWIN";

/// The bytes of a record's header.
pub(super) const HEADER: usize = 16;

/// The most bytes of payload a record has: a window's entries are a few dozen bytes each, and
/// a VM's mappings are bounded by its share of `vm.max_map_count` (board 14703).
pub(super) const MAX_PAYLOAD: u32 = 64 << 20;

/// The most bytes of an extent device's ID: the wire's (`GUEST_STREAM_WINDOW_MAX`).
pub(super) const MAX_ID: usize = 64;

/// An entry's kind: anonymous memory, zeros.
const ZEROS: u8 = 1;
/// An entry's kind: the memory cell's image, at the window's part of the layout.
const IMAGE: u8 = 2;
/// An entry's kind: an extent of the cell the window's extent device serves.
const EXTENT: u8 = 3;

/// What a range of a window maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mapped {
    /// Anonymous memory, zeros.
    Zeros,
    /// The memory cell's image, at the window's part of the layout: private pages a persist kept.
    Image,
    /// Extent `extent` of the cell its extent device serves, from its byte `offset`.
    Extent { extent: ExtentId, offset: u64 },
}

impl Mapped {
    /// What of it maps from `by` bytes on: an extent's from its byte `by` further on.
    pub(super) fn advanced(self, by: u64) -> Self {
        match self {
            Self::Extent { extent, offset } => Self::Extent { extent, offset: offset + by },
            other => other,
        }
    }
}

/// What a window's ranges map, by where each starts: its length, and what it maps.
pub(super) type Ranges = BTreeMap<u64, (u64, Mapped)>;

/// What a VM's windows map, by their extent devices' IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Record {
    pub windows: BTreeMap<String, Ranges>,
}

/// Where a record is in the image of a VM whose layout ends at `end`: the first page past it.
pub(super) fn at(end: u64, page_size: u64) -> u64 {
    end.next_multiple_of(page_size)
}

/// Checked variant of [`at`] for validating untrusted handshake layouts (board 15066).
pub(super) fn checked_at(end: u64, page_size: u64) -> Option<u64> {
    end.checked_next_multiple_of(page_size)
}

impl Record {
    /// Its bytes: the header, then the payload, zeros to a whole page of `page_size` bytes.
    /// Refused if it is past what the format holds: more than `u16` windows, an ID past
    /// [`MAX_ID`], or a payload past [`MAX_PAYLOAD`].
    pub(super) fn encode(&self, page_size: usize) -> Result<Vec<u8>, String> {
        let windows = u16::try_from(self.windows.len())
            .map_err(|_| format!("{} windows, past a record's", self.windows.len()))?;
        let mut bytes = vec![0; HEADER];
        bytes.extend(windows.to_le_bytes());
        for (id, ranges) in &self.windows {
            if id.is_empty() || id.len() > MAX_ID {
                return Err(format!("a window's ID of {} bytes", id.len()));
            }
            bytes.push(id.len() as u8);
            bytes.extend(id.as_bytes());
            let entries = u32::try_from(ranges.len())
                .map_err(|_| format!("{} entries, past a record's", ranges.len()))?;
            bytes.extend(entries.to_le_bytes());
            for (&at, &(len, mapped)) in ranges {
                let kind = match mapped {
                    Mapped::Zeros => ZEROS,
                    Mapped::Image => IMAGE,
                    Mapped::Extent { .. } => EXTENT,
                };
                bytes.push(kind);
                bytes.extend(at.to_le_bytes());
                bytes.extend(len.to_le_bytes());
                if let Mapped::Extent { extent, offset } = mapped {
                    bytes.extend(extent.cell.to_le_bytes());
                    bytes.extend(extent.sequence.to_le_bytes());
                    bytes.extend(offset.to_le_bytes());
                }
            }
        }
        let payload = bytes.len() - HEADER;
        let payload = u32::try_from(payload)
            .ok()
            .filter(|payload| *payload <= MAX_PAYLOAD)
            .ok_or_else(|| format!("a record's payload of {payload} bytes, past its most"))?;
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..12].copy_from_slice(&FORMAT.current.to_le_bytes());
        bytes[12..16].copy_from_slice(&payload.to_le_bytes());
        bytes.resize(bytes.len().next_multiple_of(page_size), 0);
        Ok(bytes)
    }

    /// The payload's length a record's header says, of a version this build reads: none if
    /// `header` is no record's (no magic), as where a persist kept none.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(super) fn payload_len(header: &[u8; HEADER]) -> Result<Option<u32>, String> {
        let (magic, rest) = header.split_first_chunk::<8>().ok_or("no magic")?;
        if magic != MAGIC {
            return Ok(None);
        }
        let (version, rest) = rest.split_first_chunk::<4>().ok_or("no version")?;
        FORMAT.check(u32::from_le_bytes(*version)).map_err(|refused| refused.to_string())?;
        let (len, _) = rest.split_first_chunk::<4>().ok_or("no length")?;
        let len = u32::from_le_bytes(*len);
        if len > MAX_PAYLOAD {
            return Err(format!("a record's payload of {len} bytes, past its most"));
        }
        Ok(Some(len))
    }

    /// The record whose payload is `payload`: refused if it means nothing (a kind it doesn't
    /// know, an ID not UTF-8 or empty or past [`MAX_ID`], two windows of one ID, an empty range,
    /// one past a `u64`, ranges out of order or overlapping) or has bytes left over.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(super) fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut rest = payload;
        let windows = u16::from_le_bytes(take(&mut rest)?);
        let mut record = Record::default();
        for _ in 0..windows {
            let [len] = take::<1>(&mut rest)?;
            let len = usize::from(len);
            if len == 0 || len > MAX_ID {
                return Err(format!("a window's ID of {len} bytes"));
            }
            let (id, after) = rest.split_at_checked(len).ok_or("a window's ID cut short")?;
            rest = after;
            let id = std::str::from_utf8(id).map_err(|_| "a window's ID not UTF-8")?.to_owned();
            let entries = u32::from_le_bytes(take(&mut rest)?);
            let mut ranges = Ranges::new();
            let mut end = 0u64;
            for _ in 0..entries {
                let [kind] = take::<1>(&mut rest)?;
                let at = u64::from_le_bytes(take(&mut rest)?);
                let len = u64::from_le_bytes(take(&mut rest)?);
                let mapped = match kind {
                    ZEROS => Mapped::Zeros,
                    IMAGE => Mapped::Image,
                    EXTENT => {
                        let cell = u64::from_le_bytes(take(&mut rest)?);
                        let sequence = u64::from_le_bytes(take(&mut rest)?);
                        let offset = u64::from_le_bytes(take(&mut rest)?);
                        offset.checked_add(len).ok_or("an extent's range past a u64")?;
                        // The last sequence is none an extent has (cladefs hotbed review 225).
                        if sequence == u64::MAX {
                            return Err(format!(
                                "{id}'s entry at {at:#x}: an extent of the last sequence"
                            ));
                        }
                        Mapped::Extent { extent: ExtentId { cell, sequence }, offset }
                    }
                    kind => return Err(format!("an entry of kind {kind}")),
                };
                if len == 0 || at < end {
                    return Err(format!("{id}'s entry at {at:#x}, empty or before {end:#x}"));
                }
                end = at.checked_add(len).ok_or("an entry's range past a u64")?;
                ranges.insert(at, (len, mapped));
            }
            if record.windows.insert(id.clone(), ranges).is_some() {
                return Err(format!("window {id} twice"));
            }
        }
        if !rest.is_empty() {
            return Err(format!("{} bytes past a record's windows", rest.len()));
        }
        Ok(record)
    }
}

/// The next `N` bytes of `rest`, taken off it.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], String> {
    let (taken, after) = rest.split_first_chunk::<N>().ok_or("a record cut short")?;
    *rest = after;
    Ok(*taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record of the corpus's: two windows, one of each kind of entry.
    fn sample() -> Record {
        let extent = ExtentId { cell: 0x2f, sequence: 7 };
        let windows = BTreeMap::from([
            (
                "extents".to_owned(),
                Ranges::from([
                    (0, (8 << 12, Mapped::Extent { extent, offset: 3 << 12 })),
                    (8 << 12, (1 << 12, Mapped::Image)),
                    (1 << 20, (4 << 12, Mapped::Zeros)),
                ]),
            ),
            ("scratch".to_owned(), Ranges::new()),
        ]);
        Record { windows }
    }

    /// Splits `bytes`, a record as written, into its header and payload.
    fn parts(bytes: &[u8]) -> ([u8; HEADER], &[u8]) {
        let header: [u8; HEADER] = bytes[..HEADER].try_into().unwrap();
        let len = Record::payload_len(&header).unwrap().unwrap() as usize;
        (header, &bytes[HEADER..HEADER + len])
    }

    #[test]
    fn records_are_read_as_written() {
        let bytes = sample().encode(4096).unwrap();
        assert_eq!(bytes.len(), 4096);
        let (_, payload) = parts(&bytes);
        assert_eq!(Record::decode(payload).unwrap(), sample());
        let empty = Record::default().encode(4096).unwrap();
        assert_eq!(Record::decode(parts(&empty).1).unwrap(), Record::default());
        // No magic: no record, as past an image no persist wrote one into.
        assert_eq!(Record::payload_len(&[0; HEADER]).unwrap(), None);
    }

    #[test]
    fn records_meaning_nothing_are_refused() {
        let bytes = sample().encode(4096).unwrap();
        let (mut header, payload) = parts(&bytes);
        // Every prefix of the payload is cut short, and a byte more is left over.
        for len in 0..payload.len() {
            assert!(Record::decode(&payload[..len]).is_err(), "{len} bytes");
        }
        let mut longer = payload.to_vec();
        longer.push(0);
        assert!(Record::decode(&longer).unwrap_err().contains("past a record's windows"));
        // A kind it doesn't know: the first entry's, after the window count, ID and entry count.
        let first = 2 + 1 + "extents".len() + 4;
        for kind in [0, 4, u8::MAX] {
            let mut bad = payload.to_vec();
            bad[first] = kind;
            assert_eq!(Record::decode(&bad).unwrap_err(), format!("an entry of kind {kind}"));
        }
        // An extent of the last sequence: the first entry's, after its kind, start and length,
        // and its extent's cell.
        let mut bad = payload.to_vec();
        bad[first + 1 + 8 + 8 + 8..first + 1 + 8 + 8 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(Record::decode(&bad).unwrap_err().contains("an extent of the last sequence"));
        // An entry out of order: the second's start moved before the first's end.
        let second = first + 1 + 8 + 8 + 24;
        let mut bad = payload.to_vec();
        bad[second + 1..second + 9].copy_from_slice(&(1u64 << 12).to_le_bytes());
        assert!(Record::decode(&bad).unwrap_err().contains("empty or before"));
        // An empty one.
        let mut bad = payload.to_vec();
        bad[second + 9..second + 17].copy_from_slice(&0u64.to_le_bytes());
        assert!(Record::decode(&bad).unwrap_err().contains("empty or before"));
        // One past a u64.
        let mut bad = payload.to_vec();
        bad[second + 9..second + 17].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Record::decode(&bad).unwrap_err(), "an entry's range past a u64");
        // An ID of no bytes, past the most, or not UTF-8.
        for len in [0, MAX_ID as u8 + 1, u8::MAX] {
            let mut bad = payload.to_vec();
            bad[2] = len;
            assert!(Record::decode(&bad).is_err(), "an ID of {len} bytes");
        }
        let mut bad = payload.to_vec();
        bad[3] = 0xff;
        assert_eq!(Record::decode(&bad).unwrap_err(), "a window's ID not UTF-8");
        // A version it doesn't read, and a payload past the most.
        header[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(Record::payload_len(&header).is_err());
        header[8..12].copy_from_slice(&1u32.to_le_bytes());
        header[12..16].copy_from_slice(&(MAX_PAYLOAD + 1).to_le_bytes());
        assert!(Record::payload_len(&header).unwrap_err().contains("past its most"));
    }

    #[test]
    fn records_past_the_format_are_not_written() {
        let long = "x".repeat(MAX_ID + 1);
        let record = Record { windows: BTreeMap::from([(long, Ranges::new())]) };
        assert_eq!(record.encode(4096).unwrap_err(), "a window's ID of 65 bytes");
        let record = Record { windows: BTreeMap::from([(String::new(), Ranges::new())]) };
        assert_eq!(record.encode(4096).unwrap_err(), "a window's ID of 0 bytes");
    }

    #[test]
    fn corpus() {
        formats::golden::check::<Objects>(env!("CARGO_MANIFEST_DIR"));
    }

    /// The family's objects.
    struct Objects;

    impl formats::golden::Family for Objects {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![
                ("record", sample().encode(4096).unwrap()),
                ("record-empty", Record::default().encode(4096).unwrap()),
            ]
        }

        fn written(version: u32, _: &str, bytes: &[u8]) -> Result<String, String> {
            match version {
                1 => read(bytes).map(|record| format!("{record:#?}")),
                version => Err(format!("no version {version}")),
            }
        }

        fn read(_: &str, bytes: &[u8]) -> Result<(), String> {
            read(bytes).map(drop)
        }
    }

    /// The record `bytes` hold, its header first.
    fn read(bytes: &[u8]) -> Result<Record, String> {
        let header: [u8; HEADER] =
            bytes.get(..HEADER).and_then(|h| h.try_into().ok()).ok_or("no header")?;
        let len = Record::payload_len(&header)?.ok_or("no record")? as usize;
        let payload = bytes.get(HEADER..HEADER + len).ok_or("a payload cut short")?;
        Record::decode(payload)
    }
}
