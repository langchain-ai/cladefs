// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shared measurements and output for the filesystem and WAL benchmarks.

#![deny(clippy::undocumented_unsafe_blocks)]

use cladefs::testing::heap;
use std::time::Duration;

pub fn bench_dir() -> tempfile::TempDir {
    match std::env::var_os("CLADEFS_BENCH_DIR") {
        Some(dir) => tempfile::tempdir_in(dir).unwrap(),
        None => tempfile::tempdir().unwrap(),
    }
}

pub fn cpu_micros() -> f64 {
    // SAFETY: `getrusage` populates the provided `libc::rusage` struct.
    let usage = unsafe {
        let mut usage = std::mem::zeroed::<libc::rusage>();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let micros = |time: libc::timeval| time.tv_sec as f64 * 1e6 + time.tv_usec as f64;
    micros(usage.ru_utime) + micros(usage.ru_stime)
}

pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

/// The two published tables differ in column widths, precision and maximum latency.
pub enum Table {
    Fs,
    Wal,
}

impl Table {
    pub fn print_header(self) {
        match self {
            Self::Fs => {
                println!(
                    "| {:<32} | {:>6} | {:>10} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>10} | {:>9} |",
                    "case",
                    "ops",
                    "ops/s",
                    "mean µs",
                    "p50 µs",
                    "p99 µs",
                    "cpu µs",
                    "allocs/op",
                    "bytes/op",
                    "peak KiB",
                );
                println!(
                    "|{:-<34}|{:-<8}|{:-<12}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<12}|{:-<11}|",
                    "", "", "", "", "", "", "", "", "", ""
                );
            }
            Self::Wal => {
                println!(
                    "| {:<28} | {:>5} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>8} | {:>8} | {:>10} | {:>8} |",
                    "case",
                    "ops",
                    "ops/s",
                    "mean µs",
                    "p50 µs",
                    "p99 µs",
                    "max µs",
                    "cpu µs",
                    "alloc/op",
                    "bytes/op",
                    "peak KiB",
                );
                println!(
                    "|{:-<30}|{:-<7}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<10}|{:-<10}|{:-<12}|{:-<10}|",
                    "", "", "", "", "", "", "", "", "", "", ""
                );
            }
        }
    }

    pub fn report(
        self,
        name: &str,
        ops: usize,
        total_wall: Duration,
        latencies: &mut [Duration],
        cpu_us: f64,
        alloc: heap::Stats,
    ) {
        let count = ops.max(1) as f64;
        let ops_per_sec = if total_wall.is_zero() { 0.0 } else { count / total_wall.as_secs_f64() };
        let (mean_us, p50_us, p99_us, max_us) = if latencies.is_empty() {
            let w = total_wall.as_secs_f64() * 1e6 / count;
            (w, w, w, w)
        } else {
            let sum_us: f64 = latencies.iter().map(|d| d.as_secs_f64() * 1e6).sum();
            let mean = sum_us / latencies.len() as f64;
            latencies.sort_unstable();
            let at = |q: f64| {
                let idx = ((latencies.len() - 1) as f64 * q) as usize;
                latencies[idx].as_secs_f64() * 1e6
            };
            (mean, at(0.50), at(0.99), latencies.last().unwrap().as_secs_f64() * 1e6)
        };
        match self {
            Self::Fs => {
                println!(
                    "| {name:<32} | {ops:>6} | {ops_per_sec:>10.0} | {mean_us:>9.1} | {p50_us:>9.1} | {p99_us:>9.1} | {:>9.1} | {:>9.2} | {:>10.1} | {:>9.1} |",
                    cpu_us / count,
                    alloc.allocations as f64 / count,
                    alloc.bytes as f64 / count,
                    alloc.peak_delta as f64 / 1024.0,
                );
            }
            Self::Wal => {
                println!(
                    "| {name:<28} | {ops:>5} | {ops_per_sec:>9.0} | {mean_us:>9.1} | {p50_us:>9.1} | {p99_us:>9.1} | {max_us:>9.1} | {:>8.1} | {:>8.1} | {:>10.1} | {:>8.1} |",
                    cpu_us / count,
                    alloc.allocations as f64 / count,
                    alloc.bytes as f64 / count,
                    alloc.peak_delta as f64 / 1024.0,
                );
            }
        }
    }
}
