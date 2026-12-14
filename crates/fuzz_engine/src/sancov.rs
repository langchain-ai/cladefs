// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! LLVM SanitizerCoverage (`sancov-module`) runtime callbacks and edge/CmpLog tracking.
//!
//! When built with `--config=fuzz`, workspace crates are compiled with:
//! - `-Cpasses=sancov-module`
//! - `-Cllvm-args=-sanitizer-coverage-level=3`
//! - `-Cllvm-args=-sanitizer-coverage-inline-8bit-counters`
//! - `-Cllvm-args=-sanitizer-coverage-pc-table`
//! - `-Cllvm-args=-sanitizer-coverage-trace-compares`
//!
//! Each instrumented crate invokes [`__sanitizer_cov_8bit_counters_init`] during binary startup,
//! registering its contiguous 8-bit edge-counter slice. During fuzzing, [`CoverageMap`] scans
//! registered slices word-by-word (`u64`), clearing non-zero words in place so untouched cache
//! lines are never dirtied, and buckets hit counts into AFL-style power-of-two classes.
//!
//! Comparison operands observed while [`CmpLogGuard`] is active are recorded into a fixed-size
//! lock-free table so the mutator can perform input-to-state (I2S) solving and extract magic
//! constants automatically.

use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Maximum number of SanCov 8-bit counter regions (crates / CGUs) registered in one binary.
const MAX_REGIONS: usize = 4096;
/// Maximum number of comparison entries captured in one CmpLog trace pass.
const CMPLOG_CAP: usize = 512;

/// Number of registered SanCov 8-bit counter regions (published with Release after slot init).
static REGION_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Base pointers for each registered 8-bit counter region.
static REGION_STARTS: [AtomicPtr<u8>; MAX_REGIONS] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; MAX_REGIONS];
/// Lengths (number of 8-bit edge counters) for each registered region.
static REGION_LENS: [AtomicUsize; MAX_REGIONS] = [const { AtomicUsize::new(0) }; MAX_REGIONS];

/// Gate controlling whether `trace_cmp*` hooks record into the CmpLog buffer.
static RECORDING_CMP: AtomicBool = AtomicBool::new(false);
/// Number of CmpLog entries claimed during the current trace pass.
static CMPLOG_LEN: AtomicUsize = AtomicUsize::new(0);
/// Left-hand operands captured by CmpLog.
static CMPLOG_LHS: [AtomicU64; CMPLOG_CAP] = [const { AtomicU64::new(0) }; CMPLOG_CAP];
/// Right-hand operands captured by CmpLog.
static CMPLOG_RHS: [AtomicU64; CMPLOG_CAP] = [const { AtomicU64::new(0) }; CMPLOG_CAP];
/// Operand byte widths (`1`, `2`, `4`, or `8`) captured by CmpLog.
static CMPLOG_SIZE: [AtomicU8; CMPLOG_CAP] = [const { AtomicU8::new(0) }; CMPLOG_CAP];

/// A single comparison operand pair captured by SanCov `trace-compares`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmpEntry {
    pub lhs: u64,
    pub rhs: u64,
    pub size: u8,
}

#[cfg(fuzz)]
mod abi {
    use super::*;

    #[inline]
    fn record_cmp(lhs: u64, rhs: u64, size: u8) {
        if !RECORDING_CMP.load(Ordering::Relaxed) || lhs == rhs {
            return;
        }
        let idx = CMPLOG_LEN.fetch_add(1, Ordering::Relaxed);
        if idx < CMPLOG_CAP {
            CMPLOG_LHS[idx].store(lhs, Ordering::Relaxed);
            CMPLOG_RHS[idx].store(rhs, Ordering::Relaxed);
            CMPLOG_SIZE[idx].store(size, Ordering::Relaxed);
        }
    }

    /// LLVM SanCov callback registering a crate's 8-bit edge-counter slice at startup.
    ///
    /// # Safety
    /// Called by compiler-generated startup constructors with valid `[start, stop)` counter slice.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
        if start.is_null() || stop.is_null() || stop <= start {
            return;
        }
        // SAFETY: `start` and `stop` bound one static `__sancov_cntrs` section.
        let len = unsafe { stop.offset_from(start) } as usize;
        if len == 0 {
            return;
        }
        let slot = REGION_COUNT.fetch_add(1, Ordering::AcqRel);
        if slot < MAX_REGIONS {
            REGION_STARTS[slot].store(start, Ordering::Release);
            REGION_LENS[slot].store(len, Ordering::Release);
        }
    }

    /// LLVM SanCov callback registering PC table entries (retained for ABI compatibility).
    ///
    /// # Safety
    /// Called by compiler-generated startup constructors.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __sanitizer_cov_pcs_init(
        _pcs_beg: *const usize,
        _pcs_end: *const usize,
    ) {
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_cmp1(arg1: u8, arg2: u8) {
        record_cmp(u64::from(arg1), u64::from(arg2), 1);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_cmp2(arg1: u16, arg2: u16) {
        record_cmp(u64::from(arg1), u64::from(arg2), 2);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_cmp4(arg1: u32, arg2: u32) {
        record_cmp(u64::from(arg1), u64::from(arg2), 4);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_cmp8(arg1: u64, arg2: u64) {
        record_cmp(arg1, arg2, 8);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_const_cmp1(arg1: u8, arg2: u8) {
        record_cmp(u64::from(arg1), u64::from(arg2), 1);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_const_cmp2(arg1: u16, arg2: u16) {
        record_cmp(u64::from(arg1), u64::from(arg2), 2);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_const_cmp4(arg1: u32, arg2: u32) {
        record_cmp(u64::from(arg1), u64::from(arg2), 4);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_trace_const_cmp8(arg1: u64, arg2: u64) {
        record_cmp(arg1, arg2, 8);
    }

    /// LLVM SanCov switch-table comparison callback.
    ///
    /// # Safety
    /// `cases` points to compiler-emitted static table `[count, bit_width, case_0, ..., case_n]`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __sanitizer_cov_trace_switch(val: u64, cases: *const u64) {
        if !RECORDING_CMP.load(Ordering::Relaxed) || cases.is_null() {
            return;
        }
        // SAFETY: LLVM emits `cases` as `[num_cases, bit_width, case_vals...]`.
        let count = unsafe { *cases } as usize;
        // SAFETY: `cases` has at least two header words.
        let bits = unsafe { *cases.add(1) };
        let size = match bits {
            8 => 1,
            16 => 2,
            32 => 4,
            _ => 8,
        };
        let limit = count.min(16);
        for i in 0..limit {
            // SAFETY: `i < count` stays within the compiler-emitted switch table.
            let case_val = unsafe { *cases.add(2 + i) };
            record_cmp(val, case_val, size);
        }
    }
}

/// Collects all unique, non-overlapping registered SanCov 8-bit counter regions.
///
/// On ELF/Linux, every CGU linked into one binary passes the same merged
/// `[__start___sancov_cntrs, __stop___sancov_cntrs)` range to `__sanitizer_cov_8bit_counters_init`.
/// Deduplicating and merging intervals avoids scanning the same counter section hundreds of times
/// per fuzz iteration.
fn unique_regions() -> Vec<(*mut u8, usize)> {
    let count = REGION_COUNT.load(Ordering::Acquire).min(MAX_REGIONS);
    let mut intervals: Vec<(usize, usize)> = Vec::with_capacity(count);
    for i in 0..count {
        let start = REGION_STARTS[i].load(Ordering::Acquire);
        let len = REGION_LENS[i].load(Ordering::Acquire);
        if !start.is_null() && len > 0 {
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

/// Coverage feedback tracker over all registered LLVM SanCov 8-bit counter regions.
pub struct CoverageMap {
    regions: Vec<(*mut u8, usize)>,
    /// Cumulative bitmask of hit-count buckets observed at each edge.
    seen: Vec<u8>,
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
        let regions = unique_regions();
        let total: usize = regions.iter().map(|&(_, len)| len).sum();
        let mut map =
            Self { regions, seen: vec![0u8; total], covered_edges: 0, covered_features: 0 };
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

            // Fast path: scan 8 counters per iteration; skip untouched zero words without dirtying.
            let mut i = 0usize;
            while i + 8 <= len {
                let word = u64::from_ne_bytes([
                    slice[i],
                    slice[i + 1],
                    slice[i + 2],
                    slice[i + 3],
                    slice[i + 4],
                    slice[i + 5],
                    slice[i + 6],
                    slice[i + 7],
                ]);
                if word != 0 {
                    for j in 0..8 {
                        let hits = slice[i + j];
                        if hits != 0 {
                            slice[i + j] = 0;
                            let bit = bucket_bit(hits);
                            let prev = seen_slice[i + j];
                            if prev & bit == 0 {
                                if prev == 0 {
                                    new_edges += 1;
                                }
                                new_features += 1;
                                seen_slice[i + j] = prev | bit;
                            }
                        }
                    }
                }
                i += 8;
            }
            while i < len {
                let hits = slice[i];
                if hits != 0 {
                    slice[i] = 0;
                    let bit = bucket_bit(hits);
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
        CMPLOG_LEN.store(0, Ordering::Relaxed);
        RECORDING_CMP.store(true, Ordering::Relaxed);
        Self
    }

    /// Stops comparison recording and drains all captured comparison pairs.
    pub fn finish(self) -> Vec<CmpEntry> {
        RECORDING_CMP.store(false, Ordering::Relaxed);
        let n = CMPLOG_LEN.load(Ordering::Relaxed).min(CMPLOG_CAP);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let size = CMPLOG_SIZE[i].load(Ordering::Relaxed);
            if matches!(size, 1 | 2 | 4 | 8) {
                out.push(CmpEntry {
                    lhs: CMPLOG_LHS[i].load(Ordering::Relaxed),
                    rhs: CMPLOG_RHS[i].load(Ordering::Relaxed),
                    size,
                });
            }
        }
        std::mem::forget(self);
        out
    }
}

impl Drop for CmpLogGuard {
    fn drop(&mut self) {
        RECORDING_CMP.store(false, Ordering::Relaxed);
    }
}
