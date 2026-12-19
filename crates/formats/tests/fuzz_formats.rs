// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bazel-native coverage-guided fuzz tests for `formats` (`Gates::decode`, round-trip stability,
//! validation, and monotonic `Ratchet` invariants).

use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, Gates, MAX_BYTES, Ratchet};
use fuzz_engine::{FuzzConfig, run};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

#[test]
fn fuzz_format_gates() {
    let seeds = vec![
        Gates::current().encode(),
        Gates::oldest().encode(),
        format!("cladefs format 1\nstorage {CURRENT_STORAGE}\nfxfs {CURRENT_REMOVED_FXFS}\n")
            .into_bytes(),
        b"cladefs format 1\nfxfs 66\nstorage 1\n".to_vec(),
        b"cladefs format 2\nstorage 1\nfxfs 66\n".to_vec(),
        b"cladefs format 1\nstorage 0\nfxfs 66\n".to_vec(),
        Vec::new(),
    ];

    let cfg = FuzzConfig::new("formats_gates")
        .max_len(MAX_BYTES + 256)
        .seeds(seeds)
        .seed_dir("formats/format-gates")
        .dictionary([
            b"cladefs format ".to_vec(),
            b"storage ".to_vec(),
            b"fxfs ".to_vec(),
            b"\n".to_vec(),
            b"1".to_vec(),
            b"8".to_vec(),
            b"66".to_vec(),
            b"4294967295".to_vec(),
        ]);

    let stats = run(cfg, |input| {
        if let Ok(gates) = Gates::decode(input) {
            assert!(input.len() <= MAX_BYTES);
            let encoded = gates.encode();
            assert_eq!(Gates::decode(&encoded), Ok(gates));

            let merged = gates.merge_monotonic(Gates::oldest());
            assert!(merged.storage >= gates.storage);
            assert!(merged.removed_fxfs >= gates.removed_fxfs);

            if gates.validate().is_ok() {
                let ratchet = Ratchet::from_gates(gates).expect("validated gates build ratchet");
                assert_eq!(ratchet.snapshot(), gates);
                assert_eq!(
                    gates.ratchet(Some(gates.storage), Some(gates.removed_fxfs)),
                    Ok((gates, false))
                );
                let (advanced, _) =
                    gates.ratchet_all().expect("validated gates ratchet to current");
                assert_eq!(advanced, Gates::current());
                // Advancing to current must succeed and reach Gates::current().
                let _ = ratchet.advance(Gates::current()).expect("advance to current");
                assert_eq!(ratchet.snapshot(), Gates::current());
            } else {
                assert!(Ratchet::from_gates(gates).is_err());
            }
        }
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}
