// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;

#[test]
fn cancelling_the_last_reader_releases_a_cold_tail_slot() {
    let data = noise(PART);
    let bucket = bucket(&data);
    let fetcher = Fetcher::new(bucket.clone(), limits(1), memory(), None);
    let abandoned =
        "tenants/0000000000001/cells/0000000000001/segments/0000000000002.0000000000000";
    // Poll through admission, then drop the only caller during its GET.
    assert!(fetcher.stored_part(abandoned, 0).now_or_never().is_none());
    assert_eq!(bucket.waiting(), 1);
    bucket.complete(0, Fault::None);

    let mut reads = Reads::new();
    let read = reads.read(&Rc::new(fetcher), location(PART), 0, 1, Priority::Demand);
    complete_all(&bucket, &mut reads);
    assert_eq!(reads.result(read), Some(Ok(data[..1].to_vec())));
}

#[test]
fn cancelling_one_cold_tail_reader_keeps_the_other() {
    let data = noise(PART);
    let bucket = bucket(&data);
    let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(1), memory(), None));
    let mut reads = Reads::new();
    let first = reads.read(&fetcher, location(PART), 0, 1, Priority::Demand);
    let second = reads.read(&fetcher, location(PART), 1, 1, Priority::Demand);
    reads.abandon(first);
    let gets = complete_all(&bucket, &mut reads);
    assert_eq!(reads.result(second), Some(Ok(data[1..2].to_vec())));
    assert_eq!(gets.len(), 2, "one tail and one part");
}

#[test]
fn unexpected_cache_read_errors_do_not_issue_gets() {
    let data = noise(PART);
    let mut results = Vec::new();
    for warm_tail in [false, true] {
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(block_on(Cache::open(dir.path(), 8 * PART)).unwrap());
        let fresh =
            || Rc::new(Fetcher::new(bucket.clone(), limits(1), memory(), Some(cache.clone())));
        let mut reads = Reads::new();
        let read = reads.read(&fresh(), location(PART), 0, 1, Priority::Demand);
        complete_all(&bucket, &mut reads);
        assert_eq!(reads.result(read), Some(Ok(data[..1].to_vec())));

        let fetcher = fresh();
        if warm_tail {
            assert!(block_on(land(fetcher.shared.tail(KEY))).unwrap().is_some());
        }
        // A directory in place of the object produces EISDIR for a local read.
        let path = cache.path(KEY);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let read = reads.read(&fetcher, location(PART), 0, 1, Priority::Demand);
        // Finish any unexpected GETs before checking the outcome, so both local
        // error paths run and no in-flight operation outlives its cache directory.
        let gets = complete_all(&bucket, &mut reads);
        results.push((gets.len(), matches!(reads.result(read), Some(Err(_)))));
    }
    assert_eq!(results, [(0, true), (0, true)], "(GET count, read failed) for cold and warm tails");
}

/// Reproducer: `extent_frame::segment::Footer::decode` does not validate that `(offset, len)`
/// pairs do not overflow `u64`, and `Fetcher::located` computes
/// `at + range.start.min(held)..at + range.end.min(held)` BEFORE calling `Fetcher::data` /
/// `tail.opened()` (MAC verification). A crafted/tampered bucket segment (valid CRC32C, wrong key
/// / invalid MAC) with `(EXTENT, u64::MAX - 4095, 8192)` panics the host daemon on arithmetic
/// overflow in debug builds (and wraps around to read `0..4096` of another extent in release
/// builds) before MAC verification ever runs.
#[test]
fn crafted_segment_footer_extent_offset_overflow_must_not_panic_before_mac() {
    let data = noise(8192);
    let contents = layout::Contents {
        extents: vec![(EXTENT, u64::MAX - 4095, 8192)],
        ..layout::Contents::default()
    };
    let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
    // Encrypt with an attacker-chosen key (no valid MAC under the host's ring) to prove the
    // overflow happens strictly before MAC verification.
    let attacker_key = extent_frame::Secret::from_bytes(&[0xaa; 32]);
    let attacker_key_id =
        extent_frame::KeyId { cell: test_cell(1).id, generation: crate::keys::FIRST };
    let crafted = layout::Segment { data, footer }.encode((&attacker_key, attacker_key_id));

    let bucket = holding(crafted.clone());
    let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(4), memory(), None));
    let mut reads = Reads::new();
    let read = reads.read(&fetcher, location(8192), 4096, 4096, Priority::Demand);
    complete_all(&bucket, &mut reads);
    // Assert structural corruption error specifically (NOT a MAC authentication error, which
    // could still fire with a wrong key even if offset arithmetic wrapped in release builds;
    // review 288 finding 1659).
    match reads.result(read) {
        Some(Err(err)) => {
            let msg = format!("{err:#}");
            assert!(
                matches!(err, crate::Error::Corrupt(_)) && msg.contains("overflow"),
                "expected structural Corrupt overflow error before MAC verification, got {err:?} \
                 ({msg})"
            );
        }
        other => panic!("expected Corrupt overflow error, got {other:?}"),
    }

    // Also verify a non-overflowing sum that still exceeds `data_len` is rejected structurally
    // before MAC verification (review 288 finding 1659).
    let oob_contents =
        layout::Contents { extents: vec![(EXTENT, 4096, 8192)], ..layout::Contents::default() };
    let oob_footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(oob_contents);
    let oob_crafted = layout::Segment { data: noise(8192), footer: oob_footer }
        .encode((&attacker_key, attacker_key_id));
    let oob_bucket = holding(oob_crafted);
    let oob_fetcher = Rc::new(Fetcher::new(oob_bucket.clone(), limits(4), memory(), None));
    let mut oob_reads = Reads::new();
    let oob_read = oob_reads.read(&oob_fetcher, location(8192), 4096, 4096, Priority::Demand);
    complete_all(&oob_bucket, &mut oob_reads);
    match oob_reads.result(oob_read) {
        Some(Err(err)) => {
            let msg = format!("{err:#}");
            assert!(
                matches!(err, crate::Error::Corrupt(_)) && msg.contains("past data_len"),
                "expected structural Corrupt out-of-bounds error before MAC verification, got \
                 {err:?} ({msg})"
            );
        }
        other => panic!("expected Corrupt out-of-bounds error, got {other:?}"),
    }
}
