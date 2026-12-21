// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Minimal LLVM SanitizerCoverage (8-bit inline counters + trace-compares) runtime
// linked unconditionally into every binary/test that links a SanCov-instrumented
// workspace crate (`--config=madsim` or `--config=fuzz`). Kept in C with zero
// libc dependencies and `alwayslink = True` so tests that do not import `fuzz_engine`
// still link cleanly while `fuzz_engine::sancov` reads the exact same tables.

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    CLADEFS_SANCOV_MAX_REGIONS = 4096,
    CLADEFS_CMPLOG_CAP = 512,
};

static _Atomic size_t g_region_count = 0;
static _Atomic uintptr_t g_region_starts[CLADEFS_SANCOV_MAX_REGIONS];
static _Atomic size_t g_region_lens[CLADEFS_SANCOV_MAX_REGIONS];

static _Atomic bool g_recording_cmp = false;
static _Atomic size_t g_cmplog_len = 0;
static _Atomic uint64_t g_cmplog_lhs[CLADEFS_CMPLOG_CAP];
static _Atomic uint64_t g_cmplog_rhs[CLADEFS_CMPLOG_CAP];
static _Atomic uint8_t g_cmplog_size[CLADEFS_CMPLOG_CAP];

static inline void record_cmp(uint64_t lhs, uint64_t rhs, uint8_t size) {
    if (!atomic_load_explicit(&g_recording_cmp, memory_order_relaxed) || lhs == rhs) {
        return;
    }
    size_t idx = atomic_fetch_add_explicit(&g_cmplog_len, 1, memory_order_relaxed);
    if (idx < CLADEFS_CMPLOG_CAP) {
        atomic_store_explicit(&g_cmplog_lhs[idx], lhs, memory_order_relaxed);
        atomic_store_explicit(&g_cmplog_rhs[idx], rhs, memory_order_relaxed);
        atomic_store_explicit(&g_cmplog_size[idx], size, memory_order_relaxed);
    }
}

void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) {
    if (start == NULL || stop == NULL || stop <= start) {
        return;
    }
    size_t len = (size_t)(stop - start);
    if (len == 0) {
        return;
    }
    size_t slot = atomic_fetch_add_explicit(&g_region_count, 1, memory_order_acq_rel);
    if (slot < CLADEFS_SANCOV_MAX_REGIONS) {
        atomic_store_explicit(&g_region_starts[slot], (uintptr_t)start, memory_order_release);
        atomic_store_explicit(&g_region_lens[slot], len, memory_order_release);
    }
}

void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end) {
    (void)pcs_beg;
    (void)pcs_end;
}

void __sanitizer_cov_trace_cmp1(uint8_t arg1, uint8_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 1);
}

void __sanitizer_cov_trace_cmp2(uint16_t arg1, uint16_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 2);
}

void __sanitizer_cov_trace_cmp4(uint32_t arg1, uint32_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 4);
}

void __sanitizer_cov_trace_cmp8(uint64_t arg1, uint64_t arg2) {
    record_cmp(arg1, arg2, 8);
}

void __sanitizer_cov_trace_const_cmp1(uint8_t arg1, uint8_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 1);
}

void __sanitizer_cov_trace_const_cmp2(uint16_t arg1, uint16_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 2);
}

void __sanitizer_cov_trace_const_cmp4(uint32_t arg1, uint32_t arg2) {
    record_cmp((uint64_t)arg1, (uint64_t)arg2, 4);
}

void __sanitizer_cov_trace_const_cmp8(uint64_t arg1, uint64_t arg2) {
    record_cmp(arg1, arg2, 8);
}

void __sanitizer_cov_trace_switch(uint64_t val, const uint64_t *cases) {
    if (!atomic_load_explicit(&g_recording_cmp, memory_order_relaxed) || cases == NULL) {
        return;
    }
    size_t count = (size_t)cases[0];
    uint64_t bits = cases[1];
    uint8_t size = 8;
    if (bits == 8) {
        size = 1;
    } else if (bits == 16) {
        size = 2;
    } else if (bits == 32) {
        size = 4;
    }
    size_t limit = count < 16 ? count : 16;
    for (size_t i = 0; i < limit; i++) {
        record_cmp(val, cases[2 + i], size);
    }
}

size_t cladefs_sancov_region_count(void) {
    size_t count = atomic_load_explicit(&g_region_count, memory_order_acquire);
    return count < CLADEFS_SANCOV_MAX_REGIONS ? count : CLADEFS_SANCOV_MAX_REGIONS;
}

bool cladefs_sancov_region_get(size_t idx, uint8_t **out_start, size_t *out_len) {
    if (idx >= CLADEFS_SANCOV_MAX_REGIONS) {
        return false;
    }
    uintptr_t start = atomic_load_explicit(&g_region_starts[idx], memory_order_acquire);
    size_t len = atomic_load_explicit(&g_region_lens[idx], memory_order_acquire);
    if (start == 0 || len == 0) {
        return false;
    }
    *out_start = (uint8_t *)start;
    *out_len = len;
    return true;
}

void cladefs_cmplog_start(void) {
    atomic_store_explicit(&g_cmplog_len, 0, memory_order_relaxed);
    atomic_store_explicit(&g_recording_cmp, true, memory_order_relaxed);
}

void cladefs_cmplog_stop(void) {
    atomic_store_explicit(&g_recording_cmp, false, memory_order_relaxed);
}

size_t cladefs_cmplog_len(void) {
    size_t len = atomic_load_explicit(&g_cmplog_len, memory_order_relaxed);
    return len < CLADEFS_CMPLOG_CAP ? len : CLADEFS_CMPLOG_CAP;
}

bool cladefs_cmplog_get(size_t idx, uint64_t *out_lhs, uint64_t *out_rhs, uint8_t *out_size) {
    if (idx >= CLADEFS_CMPLOG_CAP) {
        return false;
    }
    uint8_t size = atomic_load_explicit(&g_cmplog_size[idx], memory_order_relaxed);
    if (size != 1 && size != 2 && size != 4 && size != 8) {
        return false;
    }
    *out_lhs = atomic_load_explicit(&g_cmplog_lhs[idx], memory_order_relaxed);
    *out_rhs = atomic_load_explicit(&g_cmplog_rhs[idx], memory_order_relaxed);
    *out_size = size;
    return true;
}
