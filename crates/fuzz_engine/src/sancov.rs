// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! LLVM SanitizerCoverage (`sancov-module`) runtime callbacks and edge/CmpLog tracking.
//!
//! When built with `--config=madsim` or `--config=fuzz`, workspace crates are compiled with:
//! - `-Cpasses=sancov-module`
//! - `-Cllvm-args=-sanitizer-coverage-level=3`
//! - `-Cllvm-args=-sanitizer-coverage-inline-8bit-counters`
//! - `-Cllvm-args=-sanitizer-coverage-pc-table`
//! - `-Cllvm-args=-sanitizer-coverage-trace-compares`
//!
//! The C ABI hooks (`__sanitizer_cov_8bit_counters_init`, `__sanitizer_cov_trace_cmp*`, etc.)
//! live in `sancov_rt.c` (`//crates/fuzz_engine:sancov_rt`, `alwayslink = True`) so every test
//! and binary linking an instrumented library links cleanly even when it does not import
//! `fuzz_engine`, while [`CoverageMap`] and [`CmpLogGuard`] read the exact same live tables.

/// A single comparison operand pair captured by SanCov `trace-compares`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmpEntry {
    pub lhs: u64,
    pub rhs: u64,
    pub size: u8,
}

#[cfg(fuzz)]
mod rt {
    unsafe extern "C" {
        fn cladefs_sancov_region_count() -> usize;
        fn cladefs_sancov_region_get(
            idx: usize,
            out_start: *mut *mut u8,
            out_len: *mut usize,
        ) -> bool;
        fn cladefs_cmplog_start();
        fn cladefs_cmplog_stop();
        fn cladefs_cmplog_len() -> usize;
        fn cladefs_cmplog_get(
            idx: usize,
            out_lhs: *mut u64,
            out_rhs: *mut u64,
            out_size: *mut u8,
        ) -> bool;
    }

    pub fn region_count() -> usize {
        // SAFETY: atomic load in `sancov_rt.c`.
        unsafe { cladefs_sancov_region_count() }
    }

    pub fn region_get(idx: usize) -> Option<(*mut u8, usize)> {
        let mut start = std::ptr::null_mut();
        let mut len = 0usize;
        // SAFETY: valid out pointers; atomic loads in `sancov_rt.c`.
        if unsafe { cladefs_sancov_region_get(idx, &mut start, &mut len) }
            && !start.is_null()
            && len > 0
        {
            Some((start, len))
        } else {
            None
        }
    }

    pub fn cmplog_start() {
        // SAFETY: atomic stores in `sancov_rt.c`.
        unsafe { cladefs_cmplog_start() }
    }

    pub fn cmplog_stop() {
        // SAFETY: atomic store in `sancov_rt.c`.
        unsafe { cladefs_cmplog_stop() }
    }

    pub fn cmplog_len() -> usize {
        // SAFETY: atomic load in `sancov_rt.c`.
        unsafe { cladefs_cmplog_len() }
    }

    pub fn cmplog_get(idx: usize) -> Option<super::CmpEntry> {
        let mut lhs = 0u64;
        let mut rhs = 0u64;
        let mut size = 0u8;
        // SAFETY: valid out pointers; atomic loads in `sancov_rt.c`.
        if unsafe { cladefs_cmplog_get(idx, &mut lhs, &mut rhs, &mut size) } {
            Some(super::CmpEntry { lhs, rhs, size })
        } else {
            None
        }
    }
}

#[cfg(not(fuzz))]
mod rt {
    pub fn region_count() -> usize {
        0
    }

    pub fn region_get(_idx: usize) -> Option<(*mut u8, usize)> {
        None
    }

    pub fn cmplog_start() {}

    pub fn cmplog_stop() {}

    pub fn cmplog_len() -> usize {
        0
    }

    pub fn cmplog_get(_idx: usize) -> Option<super::CmpEntry> {
        None
    }
}

/// Collects all unique, non-overlapping registered SanCov 8-bit counter regions.
///
/// On ELF/Linux, every CGU linked into one binary passes the same merged
/// `[__start___sancov_cntrs, __stop___sancov_cntrs)` range to `__sanitizer_cov_8bit_counters_init`.
/// Deduplicating and merging intervals avoids scanning the same counter section hundreds of times
/// per fuzz iteration.
fn unique_regions() -> Vec<(*mut u8, usize)> {
    let count = rt::region_count();
    let mut intervals: Vec<(usize, usize)> = Vec::with_capacity(count);
    for i in 0..count {
        if let Some((start, len)) = rt::region_get(i) {
            let s = start as usize;
            intervals.push((s, s.saturating_add(len)));
        }
    }
    intervals.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged.into_iter().map(|(s, e)| (s as *mut u8, e - s)).collect()
}

/// Returns `true` when LLVM SanCov instrumentation registered at least one edge-counter region.
pub fn sancov_active() -> bool {
    registered_edge_count() > 0
}

/// Returns the total number of registered 8-bit edge counters across all instrumented crates.
pub fn registered_edge_count() -> usize {
    unique_regions().into_iter().map(|(_, len)| len).sum()
}

/// AFL-style power-of-two hit-count bucketing (maps 1..=255 into 8 distinct bit positions).
#[inline]
const fn bucket_bit(hits: u8) -> u8 {
    match hits {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4..=7 => 1 << 3,
        8..=15 => 1 << 4,
        16..=31 => 1 << 5,
        32..=127 => 1 << 6,
        128..=255 => 1 << 7,
    }
}

/// How SanCov 8-bit edge counters are bucketed into coverage features (from Falsum).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdgeBuckets {
    /// Full 8-bit AFL hit-count buckets (`1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+`): ideal for
    /// stateless parsers and decoders.
    #[default]
    Afl,
    /// Presence-only 1-bit edge discovery (`0` vs `>= 1`), preventing background polling and
    /// retry-loop hit-count jitter in distributed simulators from bloating the corpus while
    /// explicit `StateTrace::observe_probe` calls keep full 8-bit AFL hit-count buckets.
    Presence,
}

/// Coverage feedback tracker over all registered LLVM SanCov 8-bit counter regions.
pub struct CoverageMap {
    regions: Vec<(*mut u8, usize)>,
    /// Cumulative bitmask of hit-count buckets observed at each edge.
    seen: Vec<u8>,
    edge_buckets: EdgeBuckets,
    /// Number of unique edges executed at least once (`seen[i] != 0`).
    covered_edges: usize,
    /// Number of unique `(edge, hit_bucket)` features observed.
    covered_features: usize,
}

impl Default for CoverageMap {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageMap {
    /// Snapshots all currently registered SanCov regions and zeroes their live counters.
    pub fn new() -> Self {
        Self::with_edge_buckets(EdgeBuckets::Afl)
    }

    /// Snapshots all currently registered SanCov regions with the chosen [`EdgeBuckets`] mode.
    pub fn with_edge_buckets(edge_buckets: EdgeBuckets) -> Self {
        let regions = unique_regions();
        let total: usize = regions.iter().map(|&(_, len)| len).sum();
        let mut map = Self {
            regions,
            seen: vec![0u8; total],
            edge_buckets,
            covered_edges: 0,
            covered_features: 0,
        };
        map.clear_live_counters();
        map
    }

    /// Total number of instrumented edges across all linked crates.
    #[inline]
    pub fn total_edges(&self) -> usize {
        self.seen.len()
    }

    /// Number of unique edges reached so far.
    #[inline]
    pub fn covered_edges(&self) -> usize {
        self.covered_edges
    }

    /// Number of unique `(edge, bucket)` coverage features reached so far.
    #[inline]
    pub fn covered_features(&self) -> usize {
        self.covered_features
    }

    /// Zeroes all live SanCov 8-bit counters (used once at startup and after caught panics).
    pub fn clear_live_counters(&mut self) {
        for &(start, len) in &self.regions {
            // SAFETY: `[start, start + len)` is the registered `__sancov_cntrs` slice.
            unsafe {
                std::ptr::write_bytes(start, 0, len);
            }
        }
    }

    /// Scans all registered SanCov 8-bit counters, resets every touched counter to `0` in place,
    /// and returns `(new_edges, new_features)` discovered by the just-finished execution.
    pub fn harvest(&mut self) -> (usize, usize) {
        let mut new_edges = 0usize;
        let mut new_features = 0usize;
        let mut offset = 0usize;

        for &(start, len) in &self.regions {
            // SAFETY: `[start, start + len)` is valid mutable static counter memory.
            let slice = unsafe { std::slice::from_raw_parts_mut(start, len) };
            let seen_slice = &mut self.seen[offset..offset + len];

            let presence = self.edge_buckets == EdgeBuckets::Presence;
            // Fast path: scan 32 counters (4 x u64) per iteration so LLVM emits NEON/AVX wide
            // zero-skipping loads without dirtying untouched counter pages.
            let mut i = 0usize;
            while i + 32 <= len {
                let w0 = u64::from_ne_bytes(slice[i..i + 8].try_into().unwrap());
                let w1 = u64::from_ne_bytes(slice[i + 8..i + 16].try_into().unwrap());
                let w2 = u64::from_ne_bytes(slice[i + 16..i + 24].try_into().unwrap());
                let w3 = u64::from_ne_bytes(slice[i + 24..i + 32].try_into().unwrap());
                if (w0 | w1 | w2 | w3) != 0 {
                    for (sub, w) in [(0, w0), (8, w1), (16, w2), (24, w3)] {
                        if w == 0 {
                            continue;
                        }
                        let base = i + sub;
                        for j in 0..8 {
                            let hits = slice[base + j];
                            if hits != 0 {
                                slice[base + j] = 0;
                                let bit = if presence { 1 } else { bucket_bit(hits) };
                                let prev = seen_slice[base + j];
                                if prev & bit == 0 {
                                    if prev == 0 {
                                        new_edges += 1;
                                    }
                                    new_features += 1;
                                    seen_slice[base + j] = prev | bit;
                                }
                            }
                        }
                    }
                }
                i += 32;
            }
            while i < len {
                let hits = slice[i];
                if hits != 0 {
                    slice[i] = 0;
                    let bit = if presence { 1 } else { bucket_bit(hits) };
                    let prev = seen_slice[i];
                    if prev & bit == 0 {
                        if prev == 0 {
                            new_edges += 1;
                        }
                        new_features += 1;
                        seen_slice[i] = prev | bit;
                    }
                }
                i += 1;
            }
            offset += len;
        }

        self.covered_edges += new_edges;
        self.covered_features += new_features;
        (new_edges, new_features)
    }
}

/// RAII guard enabling CmpLog capture for a single target execution.
pub struct CmpLogGuard;

impl CmpLogGuard {
    /// Resets the CmpLog ring buffer and activates comparison recording.
    pub fn start() -> Self {
        rt::cmplog_start();
        Self
    }

    /// Stops comparison recording and drains all captured comparison pairs.
    pub fn finish(self) -> Vec<CmpEntry> {
        rt::cmplog_stop();
        let n = rt::cmplog_len();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            if let Some(entry) = rt::cmplog_get(i) {
                out.push(entry);
            }
        }
        std::mem::forget(self);
        out
    }
}

impl Drop for CmpLogGuard {
    fn drop(&mut self) {
        rt::cmplog_stop();
    }
}
