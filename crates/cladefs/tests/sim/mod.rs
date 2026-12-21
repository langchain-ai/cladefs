// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified coverage-guided MadSim simulation engine, model, corpus, and exhaustiveness guards.
//!
//! Shared by both `crates/cladefs/tests/madsim_fuzz.rs` (coverage-guided LLVM SanCov + CmpLog +
//! `StateTrace` fuzzer) and `crates/cladefs/tests/madsim.rs` (deterministic seed sweeps, negative
//! rule searches, corpus reachability self-check, and specialized scenario suites).

#![allow(dead_code, unused_imports)]

pub mod cluster;
pub mod config;
pub mod corpus;
pub mod coverage_guards;
pub mod executor;
pub mod model;
pub mod observer;
pub mod ops;
pub mod rpc;
pub mod rpc_inventory;
pub mod rules;
pub mod seed_gen;
pub mod tape;

pub use cluster::{
    CONTROL, Cluster, Cut, Cuts, DISK_FAULTS, GCS_ADDRESS, HARNESS_IP, Home, Kept, ODDS, PEERS,
    ROOTS, SCHEDULED_EVERY, STARTED_WITHIN, Seat, boot, boot_at, connect, connect_with, control,
    current_daemon, daemon_on, fence_host, forget_daemon, format_at_storage, formats_v1, host_ip,
    hosts_keeping, kill_down, master_key, peer, ratchet_live, restart_host, world,
};
pub use config::{BucketFaultLevel, ClusterConfig};
pub use coverage_guards::{BucketBackend, SimCellKind, SimCommit, SimFsync};
pub use executor::{run_schedule, run_schedule_with_rules, run_tape};
pub use observer::{CoverageReport, WalPhase};
pub use ops::{Op, Schedule};
pub use seed_gen::SeedProfile;

use fuzz_engine::{FuzzConfig, StateTrace};
use std::time::Duration;

/// Builds the canonical [`FuzzConfig`] for unified MadSim coverage-guided harnesses, pre-configured
/// with record-aligned mutation (`HEADER_LEN = 16`, `RECORD_LEN = 6`) so mutations insert, delete,
/// swap, duplicate, and splice whole operations without corrupting framing.
pub fn fuzz_config(name: &str, seeds: Vec<Vec<u8>>, default_smoke_iters: usize) -> FuzzConfig {
    let mut cfg = FuzzConfig::new(name)
        .max_len(tape::HEADER_LEN + tape::MAX_TAPE_OPS * tape::RECORD_LEN)
        .heap_limit_bytes(512 * 1024 * 1024)
        .input_timeout(Duration::from_secs(60))
        .record_layout(tape::HEADER_LEN, tape::RECORD_LEN)
        .dictionary(corpus::op_dictionary())
        .seeds(seeds);
    if std::env::var_os("CLADEFS_FUZZ_SECS").is_none()
        && std::env::var_os("CLADEFS_FUZZ_ITERS").is_none()
    {
        cfg = cfg.max_iters(Some(default_smoke_iters as u64));
    }
    cfg
}

/// Replays the entire programmatic seed corpus through the unified simulator, measuring live LLVM
/// SanCov edge coverage and returning the merged [`CoverageReport`].
pub fn replay_corpus_and_report() -> (CoverageReport, usize) {
    let mut cov = fuzz_engine::CoverageMap::new();
    let mut merged = CoverageReport::default();
    for seed in corpus::all_seeds() {
        let mut trace = StateTrace::default();
        let report = run_tape(&seed, &mut trace);
        let _ = cov.harvest();
        merged.merge(&report);
    }
    (merged, cov.covered_edges())
}
