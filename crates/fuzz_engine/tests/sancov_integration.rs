// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Proves that `--config=fuzz` wires LLVM SanCov 8-bit edge counters and CmpLog solving end-to-end.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

#[test]
fn sancov_and_cmplog_solve_nested_magic_puzzle() {
    let best_stage = AtomicU8::new(0);
    let mut cfg = fuzz_engine::FuzzConfig::new("sancov_puzzle")
        .max_len(64)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(vec![0u8; 16]);
    // From nothing, whatever corpus Hunt keeps (CLADEFS_FUZZ_CORPUS_DIR): a corpus holding the
    // puzzle's answer would pass this with SanCov's or CmpLog's wiring broken (review 1167).
    cfg.corpus_dir = None;

    let stats = fuzz_engine::run(cfg, |input| {
        let stage = sancov_probe_target::evaluate_puzzle(input);
        best_stage.fetch_max(stage, Ordering::Relaxed);
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov to register edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov to record edge coverage");
        assert_eq!(
            best_stage.load(Ordering::Relaxed),
            5,
            "expected SanCov + CmpLog to solve all 4 multi-byte magic comparisons (reached stage {})",
            best_stage.load(Ordering::Relaxed)
        );
    } else {
        assert!(stats.executions > 0);
    }
}
