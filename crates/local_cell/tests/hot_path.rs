// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: how long a cell's hot paths take a call, each looking up an extent's life: a page-in's
//! `locate`, a write's opening and finish, and a free; the cell holding
//! tens of thousands of extents, keeping as many freed, and having spent their numbers
//! (TASK-160.18). A measurement, not a check: ignored, run in release,
//! `cargo nextest run --release -p local_cell --test hot_path --run-ignored only --no-capture`.

use local_cell::{Description, HostDir, LocalCell, Options};
use std::time::Instant;
use storage_device::ExtentId;

const BLOCK: usize = 4096;
const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);
/// The extents the cell holds, and as many it keeps, freed.
const EXTENTS: u64 = 20_000;
/// The rounds of each call timed, over every extent.
const ROUNDS: u32 = 5;

fn extent(sequence: u64) -> ExtentId {
    ExtentId::new(CELL.id, sequence)
}

/// The nanoseconds a call of `call` took, on average, over `calls` calls.
async fn timed(calls: u64, call: impl AsyncFnOnce()) -> f64 {
    let started = Instant::now();
    call().await;
    started.elapsed().as_nanos() as f64 / calls as f64
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a benchmark: --run-ignored only, in release"]
async fn hot_paths() {
    let temp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let description = Description { block_size: BLOCK as u32, capacity: 4 << 30, cell: CELL };
    let dir = HostDir::new(temp.path()).unwrap();
    let cell = LocalCell::create(dir, description, Options::default()).unwrap();
    let data = vec![7u8; BLOCK];
    // Held: 1..=EXTENTS; kept, freed: EXTENTS+1..=2*EXTENTS, their numbers spent.
    for sequence in 1..=2 * EXTENTS {
        cell.write(extent(sequence), 0, &data).await.unwrap();
        if sequence % 1000 == 0 {
            cell.commit(None).await.unwrap();
        }
    }
    for sequence in EXTENTS + 1..=2 * EXTENTS {
        cell.free(extent(sequence)).unwrap();
    }
    cell.commit(None).await.unwrap();
    let held = || (1..=EXTENTS).map(extent);
    let mut results = Vec::new();
    for _ in 0..ROUNDS {
        let locate = timed(EXTENTS, async || {
            for extent in held() {
                cell.locate(extent, 0, BLOCK as u64).unwrap();
            }
        })
        .await;
        // Refused: sealed, or spent, as a write to a sealed extent is.
        let refused = timed(2 * EXTENTS, async || {
            for sequence in 1..=2 * EXTENTS {
                assert!(cell.begin_write(extent(sequence), 0, BLOCK as u64).await.is_err());
            }
        })
        .await;
        results.push((locate, refused));
    }
    // Writes of new extents, opened and finished, and frees of them, open: once each.
    let first = 2 * EXTENTS + 1;
    let written = timed(EXTENTS, async || {
        for sequence in first..first + EXTENTS {
            cell.write(extent(sequence), 0, &data).await.unwrap();
        }
    })
    .await;
    let freed = timed(EXTENTS, async || {
        for sequence in first..first + EXTENTS {
            cell.free(extent(sequence)).unwrap();
        }
    })
    .await;
    let best =
        |pick: fn(&(f64, f64)) -> f64| results.iter().map(pick).fold(f64::INFINITY, f64::min);
    eprintln!(
        "ns a call, best of {ROUNDS}: locate {:.0}, begin_write refused {:.0}; \
         once: write (open, write, finish) {written:.0}, free (open) {freed:.0}",
        best(|r| r.0),
        best(|r| r.1),
    );
}

/// Board 2654 (TASK-628) & review 491 #3094: `LocalCell::wal_bytes()` stays O(1) across 20,000
/// one-block ordered commits in one open segment, and its running total matches exact sealed bytes
/// across seals and frees.
#[tokio::test]
async fn wal_bytes_stays_o1_across_twenty_thousand_ordered_commits() {
    use local_cell::MemDir;
    use std::time::Duration;

    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 4 << 30, cell: CELL };
    let options = Options {
        segment_size: 256 << 20,
        segment_age: Duration::from_secs(3600),
        ..Options::default()
    };
    let cell = LocalCell::create(dir, description, options).unwrap();
    let data = vec![0x42u8; BLOCK];

    // Seed past `AUDITED_EXTENTS` (4,096) in one batch commit and rotate to a fresh open segment
    // (0 sealed extents) so both Cargo (which enables `audit`) and Bazel compare the first and
    // last 1,000 `wal_bytes()` samples under identical unaudited conditions (review 491 #3094).
    const SEED: u64 = 4_100;
    for seq in 1..=SEED {
        cell.write(extent(seq), 0, &data).await.unwrap();
    }
    cell.commit_ordered(None).await.unwrap();
    cell.close_segment().unwrap();
    let seed_end = SEED + 1;
    cell.write(extent(seed_end), 0, &data).await.unwrap();
    cell.commit_ordered(None).await.unwrap();
    let mut expected_bytes = cell.wal_bytes().unwrap();
    assert_eq!(expected_bytes, seed_end * BLOCK as u64);

    const COMMITS: u64 = 20_000;
    const SAMPLE: usize = 1_000;
    let mut first_sample_ns = 0u128;
    let mut last_sample_ns = 0u128;

    for i in 1..=COMMITS {
        let seq = seed_end + i;
        cell.write(extent(seq), 0, &data).await.unwrap();
        expected_bytes += BLOCK as u64;
        // Periodically free an earlier sealed extent in the same open segment to exercise
        // `Window::sealed_bytes` subtraction as well as addition.
        if i > 10 && i % 5 == 0 {
            cell.free(extent(seq - 10)).unwrap();
            expected_bytes -= BLOCK as u64;
        }
        cell.commit_ordered(None).await.unwrap();
        if i <= SAMPLE as u64 {
            let t0 = Instant::now();
            let got = cell.wal_bytes().unwrap();
            first_sample_ns += t0.elapsed().as_nanos();
            assert_eq!(got, expected_bytes);
        } else if i > COMMITS - SAMPLE as u64 {
            let t0 = Instant::now();
            let got = cell.wal_bytes().unwrap();
            last_sample_ns += t0.elapsed().as_nanos();
            assert_eq!(got, expected_bytes);
        }
    }
    let first_avg_ns = (first_sample_ns as f64 / SAMPLE as f64).max(1.0);
    let last_avg_ns = last_sample_ns as f64 / SAMPLE as f64;
    // An O(k) scan of 16,000 BTreeMap entries vs 500 entries is >16x slower; O(1) stays flat.
    assert!(
        last_avg_ns < first_avg_ns * 4.0 + 5_000.0,
        "wal_bytes grew linearly with open segment extents: first avg {first_avg_ns:.0} ns, \
         last avg {last_avg_ns:.0} ns"
    );
}
