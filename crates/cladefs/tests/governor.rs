// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Memory governor policy tests: shared DAX cache floor sizing, Linux PSI parsing, sliding refault
//! window, soft-dip idle-only protection, rate-limited cold mapped shrink, refault thrash backoff,
//! and own-cgroup OOM guard.

use cladefs::cladefsd::governor::{MemoryPressure, floor_of, psi_of};
use cladefs::slabs::SLAB;

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

#[test]
fn default_floor_scales_as_one_eighth_of_limit_and_honors_override() {
    // 27.7 GiB host (ubu1): ~3.46 GiB shared DAX working-set floor, not 443 MiB.
    let ubu1 = 29_742_647_296u64;
    let ubu1_floor = floor_of(ubu1, None).unwrap();
    assert_eq!(ubu1_floor % SLAB, 0);
    assert_eq!(ubu1_floor, (ubu1 / 8) / SLAB * SLAB);
    assert!(ubu1_floor > 3 * GIB, "expected >3 GiB floor on 27.7 GiB host, got {ubu1_floor}");

    assert_eq!(floor_of(64 * GIB, None), Ok(8 * GIB));
    assert_eq!(floor_of(17 * GIB, None), Ok(2 * GIB + 128 * MIB));
    assert_eq!(floor_of(8 * GIB, None), Ok(GIB));
    assert_eq!(floor_of(2 * GIB, None), Ok(256 * MIB));
    assert_eq!(floor_of(GIB, None), Ok(128 * MIB));
    assert_eq!(floor_of(512 * MIB, None), Ok(64 * MIB));
    // Tiny limit clamps up to one slab.
    assert_eq!(floor_of(SLAB, None), Ok(SLAB));
    assert_eq!(floor_of(0, None), Ok(SLAB));

    // Explicit override rounds down to whole slabs (min 1 slab) and rejects malformed text.
    assert_eq!(floor_of(ubu1, Some(&(512 * MIB).to_string())), Ok(512 * MIB));
    assert_eq!(floor_of(ubu1, Some("1")), Ok(SLAB));
    assert!(floor_of(ubu1, Some("4G")).is_err());
}

#[test]
fn psi_parser_handles_valid_and_malformed_inputs() {
    let sample = "some avg10=12.34 avg60=5.67 avg300=0.50 total=987654\n\
                  full avg10=1.05 avg60=0.00 avg300=0.00 total=12345\n";
    assert_eq!(
        psi_of(sample),
        Some(MemoryPressure {
            some_avg10_bps: 1234,
            full_avg10_bps: 105,
            some_total_us: 987_654,
            full_total_us: 12_345,
        })
    );
    // Edge percentages: 0, 100.00, single fractional digit, integer without dot, missing full.
    let edge = "some avg10=100.00 avg60=0.00 avg300=0.00 total=0\n";
    assert_eq!(
        psi_of(edge),
        Some(MemoryPressure {
            some_avg10_bps: 10_000,
            full_avg10_bps: 0,
            some_total_us: 0,
            full_total_us: 0,
        })
    );
    let one_digit = "some avg10=0.5 avg60=0 total=42\nfull avg10=2 avg60=0 total=7\n";
    assert_eq!(
        psi_of(one_digit),
        Some(MemoryPressure {
            some_avg10_bps: 50,
            full_avg10_bps: 200,
            some_total_us: 42,
            full_total_us: 7,
        })
    );
    // Reject out-of-range, negative, non-numeric, or missing required fields.
    for bad in [
        "",
        "full avg10=1.00 total=10\n",
        "some avg10=100.01 total=10\n",
        "some avg10=-1.00 total=10\n",
        "some avg10=NaN total=10\n",
        "some avg10=1.00\n",
        "some avg10=999999999999999999999 total=10\n",
    ] {
        assert_eq!(psi_of(bad), None, "expected None for {bad:?}");
    }
}
