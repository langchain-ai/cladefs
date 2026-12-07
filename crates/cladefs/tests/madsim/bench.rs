// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! MadSim full-stack simulator performance, heap allocation, and `host_fs` op-count baseline.
//!
//! Runs fixed deterministic seeds of representative multi-daemon profiles (`plain`, `peers_cache`,
//! `bases`, `ephemeral`) and reports wall time, CPU time, simulated `host_fs` operation counts,
//! total heap allocations, bytes allocated, and peak live heap per seed.
//!
//! Run with:
//! ```sh
//! bazel test --config=sim-madsim //crates/cladefs:madsim_test \
//!   --test_output=streamed --test_arg=--ignored --test_arg=madsim_perf_baseline --test_arg=--nocapture
//! ```

use crate::{Kept, Profile, attrition, ephemeral_attrition};
use cladefs_core::heap;
use std::time::{Duration, Instant};

fn cpu_micros() -> f64 {
    // SAFETY: `getrusage` populates the provided `libc::rusage` struct.
    let usage = unsafe {
        let mut usage = std::mem::zeroed::<libc::rusage>();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let micros = |time: libc::timeval| time.tv_sec as f64 * 1e6 + time.tv_usec as f64;
    micros(usage.ru_utime) + micros(usage.ru_stime)
}

#[derive(Default)]
struct Totals {
    wall: Duration,
    cpu_us: f64,
    allocs: u64,
    bytes: u64,
    peak_max: u64,
    fs_reads: u64,
    fs_writes: u64,
    fs_syncs: u64,
    fs_meta: u64,
}

struct ThreadStateCleanup;

impl Drop for ThreadStateCleanup {
    fn drop(&mut self) {
        host_fs::clear_thread_state();
    }
}

fn measure_seeds(name: &str, seed_count: u64, run: fn(u64) -> Result<(), String>) -> String {
    let mut totals = Totals::default();
    for seed in 1..=seed_count {
        // Each seed runs on its own OS thread and releases its `host_fs::sim` tables on exit so
        // earlier seeds' in-memory disks neither grow memory nor slow down later disk lookups.
        let fs_before = host_fs::op_counts();
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        let res = std::thread::spawn(move || {
            let _cleanup = ThreadStateCleanup;
            run(seed)
        })
        .join()
        .unwrap_or_else(|_| panic!("madsim bench {name} seed {seed} panicked"));
        res.unwrap_or_else(|err| panic!("madsim bench {name} seed {seed} failed: {err}"));
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        let fs = host_fs::op_counts().since(fs_before);

        totals.wall += wall;
        totals.cpu_us += cpu;
        totals.allocs += alloc.allocations;
        totals.bytes += alloc.bytes;
        totals.peak_max = totals.peak_max.max(alloc.peak_delta);
        totals.fs_reads += fs.reads;
        totals.fs_writes += fs.writes;
        totals.fs_syncs += fs.syncs;
        totals.fs_meta += fs.meta;
    }

    let n = seed_count as f64;
    let fs_total = (totals.fs_reads + totals.fs_writes + totals.fs_syncs + totals.fs_meta) as f64;
    let wall_ms = totals.wall.as_secs_f64() * 1e3 / n;
    let cpu_ms = totals.cpu_us / 1e3 / n;
    let allocs_per_seed = totals.allocs as f64 / n;
    let mib_per_seed = totals.bytes as f64 / (1024.0 * 1024.0) / n;
    let peak_mib = totals.peak_max as f64 / (1024.0 * 1024.0);
    let fs_per_seed = fs_total / n;
    let allocs_per_fs = if fs_total > 0.0 { totals.allocs as f64 / fs_total } else { 0.0 };
    format!(
        "| {name:<14} | {:>5} | {wall_ms:>8.1} | {cpu_ms:>8.1} | {fs_per_seed:>9.0} | {:>7.0}/{:>6.0}/{:>5.0}/{:>7.0} | {allocs_per_seed:>11.0} | {mib_per_seed:>9.2} | {peak_mib:>8.2} | {allocs_per_fs:>9.1} |",
        seed_count,
        totals.fs_reads as f64 / n,
        totals.fs_writes as f64 / n,
        totals.fs_syncs as f64 / n,
        totals.fs_meta as f64 / n,
    )
}

fn run_plain(seed: u64) -> Result<(), String> {
    let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
    runtime.block_on(attrition(Profile::PLAIN))
}

fn run_plain_nvme(seed: u64) -> Result<(), String> {
    let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
    runtime.block_on(attrition(Profile {
        disk_latency: host_fs::faults::Latency::NVME,
        ..Profile::PLAIN
    }))
}

fn run_peers_cache(seed: u64) -> Result<(), String> {
    let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
    runtime.block_on(attrition(Profile {
        kept: Kept::peers(3),
        peers: true,
        drains: true,
        ..Profile::PLAIN
    }))
}

fn run_bases(seed: u64) -> Result<(), String> {
    let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
    runtime.block_on(attrition(Profile { bases: true, collector: true, ..Profile::PLAIN }))
}

fn run_ephemeral(seed: u64) -> Result<(), String> {
    let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
    runtime.block_on(ephemeral_attrition(false, false))
}

#[test]
#[ignore = "madsim simulator perf & allocation baseline: run with --ignored --nocapture"]
fn madsim_perf_baseline() {
    let count: u64 = match std::env::var("CLADEFS_MADSIM_BENCH_SEEDS") {
        Ok(raw) => {
            let parsed: u64 = raw
                .parse()
                .unwrap_or_else(|err| panic!("invalid CLADEFS_MADSIM_BENCH_SEEDS={raw:?}: {err}"));
            assert!(parsed > 0, "CLADEFS_MADSIM_BENCH_SEEDS must be > 0, got 0");
            parsed
        }
        Err(std::env::VarError::NotPresent) => 5,
        Err(err) => panic!("CLADEFS_MADSIM_BENCH_SEEDS is not valid UTF-8: {err}"),
    };

    let rows = [
        measure_seeds("plain", count, run_plain),
        measure_seeds("plain_nvme", count, run_plain_nvme),
        measure_seeds("peers_cache", count, run_peers_cache),
        measure_seeds("bases", count, run_bases),
        measure_seeds("ephemeral", count, run_ephemeral),
    ];

    println!();
    println!(
        "| {:<14} | {:>5} | {:>8} | {:>8} | {:>9} | {:>28} | {:>11} | {:>9} | {:>8} | {:>9} |",
        "profile",
        "seeds",
        "wall ms",
        "cpu ms",
        "fs ops",
        "r/w/sync/meta",
        "allocs/seed",
        "MiB/seed",
        "peak MiB",
        "alloc/fs",
    );
    println!(
        "|{:-<16}|{:-<7}|{:-<10}|{:-<10}|{:-<11}|{:-<30}|{:-<13}|{:-<11}|{:-<10}|{:-<11}|",
        "", "", "", "", "", "", "", "", "", ""
    );
    for row in rows {
        println!("{row}");
    }
}
