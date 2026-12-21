// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified coverage-guided MadSim distributed-systems fuzzer.
//!
//! Powered by the single shared simulation engine in `tests/sim/` (`sim::run_tape`) with always-on
//! LLVM SanitizerCoverage (8-bit edge counters + CmpLog) and protocol `StateTrace` feedback under
//! `--config=madsim` (and `--config=madsim-fuzz` alias).
//!
//! 4 focused harnesses (within `scripts/hunt-scale.py`'s `MOST_HARNESSES = 4` budget):
//! 1. `fuzz_distributed_swarm`: full cross-subsystem corpus covering every mode, config, and fault.
//! 2. `fuzz_peer_wal`: distributed Peer WAL (`Fsync::Wal`, drains, handoffs, crashes, double loss,
//!    cross-AZ, storage v11->v12 ratchet, 96 KiB multi-part under bucket BlackHole).
//! 3. `fuzz_ephemeral_and_handover`: ephemeral cells, live migration, promotion, host decommission,
//!    and persistent cell handover (pre-copy / cancel / quiesce / receive / abort).
//! 4. `fuzz_gc_forks_and_cleanup`: versions, cross-host/cross-tenant forks, pinned `VersionReader`s,
//!    writer inline cleanup, `cladefs-gc` collector passes (including dying collector), and shred.

#[path = "sim/mod.rs"]
mod sim;

use fuzz_engine::{BoundedAlloc, StateTrace};

#[global_allocator]
static ALLOC: BoundedAlloc = BoundedAlloc;

fn run_harness(name: &str, seeds: Vec<Vec<u8>>, default_runs: usize) -> fuzz_engine::FuzzStats {
    let quiet_logs =
        matches!(std::env::var("RUST_LOG").as_deref(), Ok("off" | "OFF" | "") | Err(_));
    let config = sim::fuzz_config(name, seeds, default_runs);
    let mut agg = sim::observer::CoverageReport::default();
    let stats = fuzz_engine::run_stateful(config, |input, trace: &mut StateTrace| {
        if quiet_logs {
            // Re-assert after the first MadSim Runtime::new initializes tracing/log at INFO.
            log::set_max_level(log::LevelFilter::Off);
        }
        let report = sim::run_tape(input, trace);
        agg.merge(&report);
    });
    if std::env::var_os("CLADEFS_FUZZ_SECS").is_some()
        || std::env::var_os("CLADEFS_SIM_DIAG").is_some()
    {
        eprint!("{}", agg.format_diagnostics(name));
    }
    stats
}

fn assert_sancov_progress(name: &str, stats: &fuzz_engine::FuzzStats) {
    // Replay mode (`CLADEFS_FUZZ_REPLAY_*`) runs a single input without initializing CoverageMap
    // (`total_edges == 0`).
    assert!(
        !fuzz_engine::sancov_active() || stats.total_edges == 0 || stats.covered_edges > 0,
        "expected live SanCov edge coverage in {name}: {stats:?}"
    );
}

#[test]
fn fuzz_distributed_swarm() {
    let stats = run_harness("madsim_distributed_swarm", sim::corpus::all_seeds(), 4);
    assert_sancov_progress("madsim_distributed_swarm", &stats);
    assert!(
        stats.state_features > 0,
        "expected StateTrace protocol novelty in madsim_distributed_swarm: {stats:?}"
    );
}

#[test]
fn fuzz_peer_wal() {
    let stats = run_harness("madsim_peer_wal", sim::corpus::peer_wal_seeds(), 4);
    assert_sancov_progress("madsim_peer_wal", &stats);
}

#[test]
fn fuzz_ephemeral_and_handover() {
    let stats = run_harness(
        "madsim_ephemeral_and_handover",
        sim::corpus::ephemeral_and_handover_seeds(),
        4,
    );
    assert_sancov_progress("madsim_ephemeral_and_handover", &stats);
}

#[test]
fn fuzz_gc_forks_and_cleanup() {
    let stats = run_harness(
        "madsim_gc_forks_and_cleanup",
        sim::corpus::gc_forks_and_cleanup_seeds(),
        4,
    );
    assert_sancov_progress("madsim_gc_forks_and_cleanup", &stats);
}

/// Regression guard: repeated MadSim schedule runs must release all runtime/daemon/cache heap
/// cleanly so long coverage-guided runs never OOM (board 14732).
#[test]
#[ignore = "measures steady-state heap retention across repeated MadSim iterations"]
fn madsim_schedules_release_heap_across_iterations() {
    let seed = sim::corpus::peer_wal_seeds().into_iter().next().unwrap();
    // Warm up one-time lazy statics (TLS certs, regexes, etc.).
    for _ in 0..2 {
        let mut trace = StateTrace::default();
        let _ = sim::run_tape(&seed, &mut trace);
    }
    let baseline = BoundedAlloc::live();
    for _ in 0..4 {
        let mut trace = StateTrace::default();
        let _ = sim::run_tape(&seed, &mut trace);
    }
    let after = BoundedAlloc::live();
    let growth = after.saturating_sub(baseline);
    assert!(
        growth < 2 * 1024 * 1024,
        "MadSim leaked {growth} bytes across 4 iterations (baseline={baseline}, after={after})"
    );
}
