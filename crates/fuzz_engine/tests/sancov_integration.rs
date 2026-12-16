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

/// Set in the child that [`heap_limit_abort_names_its_input_through_capture`] runs, to the case
/// it runs.
const ABORT_CHILD: &str = "FUZZ_ENGINE_HEAP_ABORT_CHILD";

/// An input past its heap budget aborts the process, and the abort says so, with the way to replay
/// the input, even under libtest's capture of the test's output, which dies with the process (board
/// 17731: a Gofer target's abort in CI said nothing at all). The test runs itself as a child,
/// captured as CI runs it, once per case: a seed that allocates past the budget; an empty one,
/// which `CLADEFS_FUZZ_REPLAY_HEX` can't name (an empty value reads as unset); and an abort under
/// an outer guard after an inner one came and went, which names the outer guard's input.
#[test]
fn heap_limit_abort_names_its_input_through_capture() {
    match std::env::var(ABORT_CHILD).as_deref() {
        Ok("seed") => abort_on_seed(b"boom"),
        Ok("empty") => abort_on_seed(b""),
        Ok("nested") => {
            let _outer = fuzz_engine::HeapGuard::enter(1 << 20, b"outer");
            drop(fuzz_engine::HeapGuard::enter(0, b"inner"));
            std::hint::black_box(vec![0u8; 64 << 20]);
            unreachable!("past the outer guard's budget, which aborts");
        }
        _ => {}
    }
    for (case, replay) in [
        ("seed", "CLADEFS_FUZZ_REPLAY_HEX=626f6f6d\n"), // b"boom"
        ("empty", "CLADEFS_FUZZ_REPLAY_FILE=/dev/null\n"),
        ("nested", "CLADEFS_FUZZ_REPLAY_HEX=6f75746572\n"), // b"outer"
    ] {
        let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "heap_limit_abort_names_its_input_through_capture"])
            .arg("--test-threads=1")
            .env(ABORT_CHILD, case)
            .env_remove("CLADEFS_FUZZ_REPLAY_HEX")
            .env_remove("CLADEFS_FUZZ_REPLAY_FILE")
            .output()
            .expect("run the child");
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(!child.status.success(), "{case}: the child must abort; stderr:\n{stderr}");
        assert!(stderr.contains("heap limit exceeded"), "{case}: stderr:\n{stderr}");
        assert!(stderr.contains(replay), "{case}: the abort must name {replay}; stderr:\n{stderr}");
    }
}

/// Fuzzes from `seed` alone, whose run allocates past its budget.
fn abort_on_seed(seed: &[u8]) -> ! {
    let mut cfg = fuzz_engine::FuzzConfig::new("heap_abort")
        .max_len(16)
        .heap_limit_bytes(1 << 20)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(seed.to_vec());
    cfg.corpus_dir = None;
    let seed = seed.to_vec();
    fuzz_engine::run(cfg, |input| {
        if input == seed.as_slice() {
            std::hint::black_box(vec![0u8; 64 << 20]);
        }
    });
    unreachable!("the seed allocates past its budget, which aborts");
}
