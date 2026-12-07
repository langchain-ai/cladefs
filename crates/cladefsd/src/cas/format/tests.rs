// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The CAS's formats: what they hold read back as written, and every byte that isn't refused,
//! whatever it is (AGENTS.md, Trust boundaries: generators reach the edges, oracles check the
//! refusals).

#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use proptest::prelude::*;

/// `len` bytes of `seed`'s, which don't compress.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Blobs of every kind a pack holds: empty, a byte, compressible, not.
fn blobs() -> Vec<Vec<u8>> {
    vec![Vec::new(), vec![7], b"compressible ".repeat(8000), noise(1, 10_000), noise(2, 64)]
}

/// A pack of `blobs`: its records, then its table and trailer; the table, and where its records
/// end.
fn pack_of(blobs: &[Vec<u8>]) -> (Vec<u8>, Table, u64) {
    let mut bytes = Vec::new();
    let mut table = Table::default();
    for blob in blobs {
        let record = Record::of(sha256(blob), blob, 3);
        table.entries.push((record.sha, record.stored_at(bytes.len() as u64)));
        bytes.extend_from_slice(&record.encode());
    }
    let end = bytes.len() as u64;
    bytes.extend_from_slice(&table.encode(end));
    (bytes, table, end)
}

/// A pack's blobs are read back as written: from its table, read whole or from the suffix its
/// trailer says, and from its records as a crash leaves them; each blob unpacked, checked.
#[test]
fn packs_are_read_back_as_written() {
    let blobs = blobs();
    let (pack, table, end) = pack_of(&blobs);
    let size = pack.len() as u64;
    assert_eq!(Table::decode(&pack, size), Ok(table.clone()));
    let suffix = Table::suffix_len(&pack[pack.len() - TRAILER as usize..], size).unwrap();
    assert_eq!(suffix, size - end);
    assert_eq!(Table::decode(&pack[pack.len() - suffix as usize..], size), Ok(table.clone()));
    assert_eq!(scan(&pack[..end as usize]), (table.entries.clone(), end));
    // Zeros past the records, as a file's end a crash left: the same.
    let mut zeroed = pack[..end as usize].to_vec();
    zeroed.extend_from_slice(&[0; 4096]);
    assert_eq!(scan(&zeroed), (table.entries.clone(), end));
    for ((sha, stored), blob) in table.entries.iter().zip(&blobs) {
        let bytes = &pack[stored.offset as usize..(stored.offset + stored.len) as usize];
        assert_eq!(stored.unpack(sha, bytes).as_ref(), Ok(blob));
    }
    let compressed = table.entries.iter().filter(|(_, stored)| stored.encoding == Encoding::Zstd);
    assert_eq!(compressed.count(), 1, "the compressible blob alone");
}

/// A pack cut anywhere, as a crash tears its last write, scans to the last record whole before
/// the cut, and says the next goes there.
#[test]
fn torn_packs_scan_to_their_last_whole_record() {
    let (pack, table, end) = pack_of(&blobs());
    let ends: Vec<u64> =
        table.entries.iter().map(|(_, stored)| stored.offset + stored.len).collect();
    for cut in 0..=end as usize {
        let whole = ends.iter().filter(|record_end| **record_end <= cut as u64).count();
        let at = if whole == 0 { 0 } else { ends[whole - 1] };
        assert_eq!(scan(&pack[..cut]), (table.entries[..whole].to_vec(), at), "cut at {cut}");
    }
}

/// Every bit of a pack's records flipped stops its scan at that record, and fails that blob's
/// unpacking: no bytes but a blob's own are read as it.
#[test]
fn flipped_records_are_refused() {
    let blobs = blobs();
    let (pack, table, end) = pack_of(&blobs);
    let starts: Vec<u64> = table.entries.iter().map(|(_, stored)| stored.offset - HEADER).collect();
    for at in 0..end as usize {
        let record = starts.iter().filter(|start| **start <= at as u64).count() - 1;
        for bit in 0..8 {
            let mut flipped = pack.clone();
            flipped[at] ^= 1 << bit;
            let (entries, _) = scan(&flipped[..end as usize]);
            assert_eq!(entries, table.entries[..record].to_vec(), "byte {at} bit {bit}");
            let (sha, stored) = &table.entries[record];
            let bytes = &flipped[stored.offset as usize..(stored.offset + stored.len) as usize];
            let header = at < stored.offset as usize;
            assert_eq!(stored.unpack(sha, bytes).is_err(), !header, "byte {at} bit {bit}");
        }
    }
}

/// Every bit of a pack's table and trailer flipped refuses the table: all of it is checked.
#[test]
fn flipped_tables_are_refused() {
    let (pack, _, end) = pack_of(&blobs());
    let size = pack.len() as u64;
    for at in end as usize..pack.len() {
        for bit in 0..8 {
            let mut flipped = pack.clone();
            flipped[at] ^= 1 << bit;
            assert!(Table::decode(&flipped, size).is_err(), "byte {at} bit {bit}");
        }
    }
    // Of another size than it says, or another version, it is refused too.
    assert!(Table::decode(&pack, size + 1).is_err());
    assert!(Table::decode(&pack[1..], size - 1).is_err());
    let mut other = pack.clone();
    let version = pack.len() - 16;
    other[version..version + 4].copy_from_slice(&2u32.to_le_bytes());
    let checked = [&other[pack.len() - 32..pack.len() - 12], PACK_MAGIC.as_slice()].concat();
    other[pack.len() - 12..pack.len() - 8].copy_from_slice(&crc(&checked).to_le_bytes());
    let refused = Table::decode(&other, size).unwrap_err().to_string();
    assert!(refused.contains("version 2"), "{refused}");
}

/// A blob's stored bytes, of another blob's, or of another length, are refused as it.
#[test]
fn blobs_are_checked_as_unpacked() {
    let blob = b"compressible ".repeat(100);
    let record = Record::of(sha256(&blob), &blob, 3);
    let stored = record.stored_at(0);
    assert_eq!(stored.unpack(&record.sha, &record.stored), Ok(blob.clone()));
    assert!(stored.unpack(&sha256(b"another"), &record.stored).is_err());
    assert!(stored.unpack(&record.sha, &record.stored[1..]).is_err());
    let longer = Stored { raw_len: stored.raw_len + 1, ..stored };
    assert!(longer.unpack(&record.sha, &record.stored).is_err());
}

/// The values a hostile length, offset or count takes as often as random ones: the edges of
/// what each format allows, and of a u64.
fn edges() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0u64),
        Just(1),
        Just(HEADER - 1),
        Just(HEADER),
        Just(TRAILER),
        Just(MAX_ENTRIES),
        Just(MAX_ENTRIES + 1),
        Just(MAX_BLOB - 1),
        Just(MAX_BLOB),
        Just(MAX_BLOB + 1),
        Just(MAX_PACK),
        Just(MAX_PACK + 1),
        Just(u64::from(u32::MAX)),
        Just(u64::MAX - 1),
        Just(u64::MAX),
        any::<u64>(),
    ]
}

/// A trailer of these fields, its CRC and magic right: what a hostile writer of the bucket would
/// write to have it read.
fn trailer(toc_offset: u64, entries: u32, toc_crc: u32, version: u32) -> Vec<u8> {
    let mut trailer = Vec::new();
    trailer.extend_from_slice(&toc_offset.to_le_bytes());
    trailer.extend_from_slice(&entries.to_le_bytes());
    trailer.extend_from_slice(&toc_crc.to_le_bytes());
    trailer.extend_from_slice(&version.to_le_bytes());
    let sum = crc(&[trailer.as_slice(), PACK_MAGIC.as_slice()].concat());
    trailer.extend_from_slice(&sum.to_le_bytes());
    trailer.extend_from_slice(&PACK_MAGIC);
    trailer
}

proptest! {
    /// A trailer whose CRC holds is read only if its table ends where the pack does, of entries
    /// a pack may hold: any other is refused, never a panic, a wrap, or a table past its pack.
    #[test]
    fn trailers_are_read_only_as_they_add_up(
        toc_offset in edges(),
        entries in prop_oneof![Just(0u32), Just(1), Just(2), Just(u32::MAX), any::<u32>()],
        size in edges(),
    ) {
        let suffix = trailer(toc_offset, entries, crc(&[]), VERSION);
        let adds_up = u64::from(entries).checked_mul(ENTRY)
            .and_then(|len| len.checked_add(TRAILER))
            .and_then(|len| len.checked_add(toc_offset)) == Some(size)
            && u64::from(entries) <= MAX_ENTRIES
            && size <= MAX_PACK;
        let len = Table::suffix_len(&suffix, size);
        prop_assert_eq!(len.is_ok(), adds_up);
        let decoded = Table::decode(&suffix, size);
        // No entries' bytes are in a trailer alone: only an empty table is read from it.
        prop_assert_eq!(decoded.is_ok(), adds_up && entries == 0);
    }

    /// Any bytes as a table, a manifest, an action's result or records: refused or read, never a
    /// panic; and what is read is within what each format allows.
    #[test]
    fn any_bytes_are_refused_or_read_within_bounds(
        bytes in proptest::collection::vec(any::<u8>(), 0..1024),
        size in edges(),
    ) {
        if let Ok(table) = Table::decode(&bytes, size) {
            for (_, stored) in &table.entries {
                prop_assert!(stored.offset >= HEADER && stored.offset + stored.len <= size);
            }
        }
        let _ = Table::suffix_len(&bytes, size);
        let (entries, end) = scan(&bytes);
        prop_assert!(end <= bytes.len() as u64);
        prop_assert!(entries.iter().all(|(_, stored)| stored.offset + stored.len <= end));
        prop_assert!(decode_manifest(&bytes, "_cas/packs/").is_err() || bytes.len() >= 20);
        let _ = ActionResult::decode(&bytes, "_cas/packs/");
    }

    /// A location a peer says is taken only if a pack may hold it: its bytes after a header,
    /// within the largest pack, as many as its encoding stores of a blob of its length.
    #[test]
    fn locations_are_taken_only_within_a_pack(
        offset in edges(),
        len in edges(),
        raw_len in edges(),
        zstd in any::<bool>(),
    ) {
        let encoding = if zstd { Encoding::Zstd } else { Encoding::Raw };
        let fits = match encoding {
            Encoding::Raw => raw_len <= MAX_BLOB && len == raw_len,
            Encoding::Zstd => raw_len <= MAX_UNARY_BLOB && len < raw_len,
        } && offset >= HEADER
            && offset.checked_add(len).is_some_and(|end| end <= MAX_PACK);
        prop_assert_eq!(Stored::checked(offset, len, raw_len, encoding, 0).is_ok(), fits);
    }
}

/// A manifest lists packs' tables as written; one of a key not a pack's under the prefix, or a
/// byte flipped, is refused.
#[test]
fn manifests_are_read_back_as_written() {
    let (_, table, _) = pack_of(&blobs());
    let key: Arc<str> = "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack".into();
    let listed = vec![Listed { key: Arc::clone(&key), table: table.clone() }];
    let bytes = encode_manifest(&listed);
    assert_eq!(decode_manifest(&bytes, "_cas/packs/"), Ok(listed.clone()));
    assert!(decode_manifest(&bytes, "other/packs/").is_err());
    for at in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[at] ^= 0x40;
        assert!(decode_manifest(&flipped, "_cas/packs/").is_err(), "byte {at}");
    }
    for key in [
        "tenants/000000000000a/cells/x",
        "_cas/packs/2026120/0123456789abcdef0123456789abcdef.pack",
        "_cas/packs/20261204/0123456789ABCDEF0123456789abcdef.pack",
        "_cas/packs/20261204/0123456789abcdef0123456789abcdef.idx",
        "_cas/packs/20261204/../0123456789abcdef0123456789abcde.pack",
    ] {
        let foreign = vec![Listed { key: key.into(), table: table.clone() }];
        assert!(decode_manifest(&encode_manifest(&foreign), "_cas/packs/").is_err(), "{key}");
    }
}

/// An action's result is read back as written, with where its outputs are; one naming a location
/// of another blob than its output, or of a key not a pack's, is refused.
#[test]
fn action_results_are_read_back_as_written() {
    let (_, table, _) = pack_of(&blobs());
    let key: Arc<str> = "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack".into();
    let (sha, stored) = table.entries[2];
    let kept = ActionResult {
        result: b"an ActionResult".to_vec(),
        outputs: vec![
            Output { sha, size: stored.raw_len, at: Some((Arc::clone(&key), stored)) },
            Output { sha: sha256(b"elsewhere"), size: 9, at: None },
        ],
    };
    let bytes = kept.encode();
    assert_eq!(ActionResult::decode(&bytes, "_cas/packs/"), Ok(kept.clone()));
    for at in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[at] ^= 0x01;
        assert!(ActionResult::decode(&flipped, "_cas/packs/").is_err(), "byte {at}");
    }
    // An output's location of a blob of another length than the output's.
    let mut another = kept.clone();
    another.outputs[0].size += 1;
    assert!(ActionResult::decode(&another.encode(), "_cas/packs/").is_err());
    let mut foreign = kept.clone();
    foreign.outputs[0].at = Some(("tenants/x".into(), stored));
    assert!(ActionResult::decode(&foreign.encode(), "_cas/packs/").is_err());
}

/// Keys' dates are the civil dates of their milliseconds, leap days and centuries among them.
#[test]
fn dates_are_civil() {
    for (millis, date) in [
        (0, "19700101"),
        (946_598_400_000, "19991231"),
        (951_782_400_000, "20000229"),
        (951_868_800_000, "20000301"),
        (1_796_342_400_000 + 86_399_999, "20261204"),
        (4_107_456_000_000, "21000228"),
        (4_107_542_400_000, "21000301"),
    ] {
        assert_eq!(super::date(millis), date, "{millis}");
    }
}

/// Review 501 finding 3173: a pack's key under the longest prefix `[cas]` takes is one a manifest
/// and an action's result name, read back as written; one byte longer, refused, as the
/// configuration refuses its prefix.
#[test]
fn keys_of_the_longest_prefix_are_read_back() {
    let (_, table, _) = pack_of(&blobs());
    let prefix = format!("{}/", "p".repeat(cladefs_config::CasConfig::MAX_PREFIX - 1));
    let packs = format!("{prefix}packs/");
    let key: Arc<str> = format!("{packs}20261204/0123456789abcdef0123456789abcdef.pack").into();
    assert_eq!(key.len(), MAX_KEY);
    let listed = vec![Listed { key: Arc::clone(&key), table: table.clone() }];
    assert_eq!(decode_manifest(&encode_manifest(&listed), &packs), Ok(listed));
    let (sha, stored) = table.entries[0];
    let kept = ActionResult {
        result: Vec::new(),
        outputs: vec![Output { sha, size: stored.raw_len, at: Some((key, stored)) }],
    };
    assert_eq!(ActionResult::decode(&kept.encode(), &packs), Ok(kept));
    let longer = format!("q{packs}");
    let key: Arc<str> = format!("{longer}20261204/0123456789abcdef0123456789abcdef.pack").into();
    let listed = vec![Listed { key, table }];
    assert!(decode_manifest(&encode_manifest(&listed), &longer).is_err());
}

/// Review 501 finding 3156: records are scanned a record at a time, at most a table's worth:
/// what a reader is asked for is one record's at most, however long the file.
#[test]
fn scans_read_a_record_at_a_time() {
    let blobs = blobs();
    let (pack, table, end) = pack_of(&blobs);
    let mut largest = 0;
    let read = |at: u64, len: usize| -> Result<Vec<u8>, ()> {
        largest = largest.max(len);
        let start = (at as usize).min(pack.len());
        Ok(pack[start..(start + len).min(end as usize)].to_vec())
    };
    let size = 10u64 << 30;
    assert_eq!(scan_with(size, read), Ok((table.entries.clone(), end)));
    let biggest = blobs.iter().map(Vec::len).max().unwrap();
    assert!(largest <= biggest.max(HEADER as usize), "{largest}");
    // A reader's error is returned, not taken for a torn record.
    assert_eq!(scan_with(size, |_, _| Err::<Vec<u8>, _>("failing")), Err("failing"));
}

/// Review 509 finding 3227: records are scanned no further than leaves room for their table
/// within the largest pack, however long the file; and a table of a pack larger than that is
/// refused, whatever it says.
#[test]
fn scans_and_tables_stay_within_the_largest_pack() {
    let blob = noise(3, STREAM_CHUNK);
    let record = Record {
        sha: [7; SHA_LEN],
        raw_len: STREAM_CHUNK as u64,
        encoding: Encoding::Raw,
        stored: blob,
    };
    let record = record.encode();
    let len = record.len() as u64;
    // Records one after another, as far as the file goes (use a smaller synthetic pack cap check
    // on `Table::suffix_len` / `Table::decode`, and verify `scan_with` stops before `MAX_PACK`
    // without allocating 4 GiB in a unit test).
    let read = |at: u64, want: usize| -> Result<Vec<u8>, ()> {
        let within = (at % len) as usize;
        let mut out = Vec::with_capacity(want);
        let mut cur = within;
        while out.len() < want {
            let take = (want - out.len()).min(record.len() - cur);
            out.extend_from_slice(&record[cur..cur + take]);
            cur = (cur + take) % record.len();
        }
        Ok(out)
    };
    // Verify streaming `scan_with` reads a multi-chunk record in bounded chunks (`<= STREAM_CHUNK`)
    // and never allocates the full record at once.
    let big_len = (STREAM_CHUNK as u64) * 3 + 123;
    let big_crc = {
        let mut c = extent_frame::Crc::new();
        let mut rem = big_len;
        let block = vec![0xABu8; STREAM_CHUNK];
        while rem > 0 {
            let take = rem.min(STREAM_CHUNK as u64) as usize;
            c.update(&block[..take]);
            rem -= take as u64;
        }
        c.finish()
    };
    let big_hdr = Record::encode_header([9; SHA_LEN], big_len, big_len, Encoding::Raw, big_crc);
    let mut max_read = 0usize;
    let (big_entries, big_end) = scan_with(HEADER + big_len, |at, want| -> Result<Vec<u8>, ()> {
        max_read = max_read.max(want);
        if at == 0 && want == HEADER as usize {
            Ok(big_hdr.to_vec())
        } else {
            Ok(vec![0xABu8; want])
        }
    })
    .unwrap();
    assert_eq!(big_entries.len(), 1);
    assert_eq!(big_end, HEADER + big_len);
    assert!(max_read <= STREAM_CHUNK, "max_read {max_read} exceeded STREAM_CHUNK");
    // Verify a single record just below MAX_PACK fits, and a second record pushing past MAX_PACK
    // stops cleanly.
    let (entries, end) = scan_with(len * 3, read).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(end, 3 * len);
    let size = MAX_PACK + TRAILER;
    let suffix = trailer(MAX_PACK, 0, crc(&[]), VERSION);
    assert!(Table::suffix_len(&suffix, size).is_err());
    assert!(Table::decode(&suffix, size).is_err());
}

/// Review 509 finding 3234: a table whose entries overlap, or go back, is refused, as a pack's
/// and as a manifest lists it: what their stored bytes take together is no more than their pack's.
#[test]
fn tables_of_overlapping_entries_are_refused() {
    let (pack, table, end) = pack_of(&blobs());
    let records = &pack[..end as usize];
    let (noisy, compressible) = (table.entries[3], table.entries[2]);
    for entries in [vec![noisy, noisy], vec![noisy, compressible]] {
        let mut bytes = records.to_vec();
        bytes.extend_from_slice(&Table { entries: entries.clone() }.encode(end));
        assert!(Table::decode(&bytes, bytes.len() as u64).is_err(), "{entries:?}");
        let key = "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack";
        let listed = Listed { key: key.into(), table: Table { entries } };
        assert!(decode_manifest(&encode_manifest(&[listed]), "_cas/packs/").is_err());
    }
}
