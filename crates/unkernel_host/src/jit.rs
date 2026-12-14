// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host side of `kwemu`'s JIT tier (`kw_host_jit_*`) backed by `v8_wasm::WasmJitPool`.

use crate::wasi::RamSlice;
use v8_wasm::{Isolate, JitCompileResult, WasmInstance, WasmJitPool, WasmMemory};

const CAP_AVAILABLE: i32 = 1;
const CAP_MEM32: i32 = 2;
const CAP_SHARED: i32 = 8;
const CAP_TABLE: i32 = 16;
const CAP_SIMD: i32 = 32;
const CAP_TAIL: i32 = 128;
const CAP_CHAIN: i32 = 512;

const MAX_MODULE: usize = 1 << 20;
const DEFAULT_MAX_SLOTS: u32 = 2048;
const DEFAULT_CACHE_SLOTS: u32 = 512;

const SIMD_PROBE: &[u8] = &[
    0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253,
    15, 253, 98, 11,
];

const TAIL_PROBE: &[u8] =
    &[0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 10, 6, 1, 4, 0, 18, 0, 11];

pub struct JitHost {
    enabled: bool,
    memory64: bool,
    shared: bool,
    simd: bool,
    tail: bool,
    pool: Option<WasmJitPool>,
    logged_errors: u32,
}

impl JitHost {
    pub fn new(iso: &Isolate, enabled: bool, memory64: bool, shared: bool) -> Self {
        let simd = enabled && iso.validate_module(SIMD_PROBE);
        let tail = enabled && iso.validate_module(TAIL_PROBE);
        Self { enabled, memory64, shared, simd, tail, pool: None, logged_errors: 0 }
    }

    pub fn attach(&mut self, inst: &WasmInstance, mem: &WasmMemory) {
        if !self.enabled {
            return;
        }
        match inst.new_jit_pool(
            mem,
            "__indirect_function_table",
            DEFAULT_MAX_SLOTS,
            DEFAULT_CACHE_SLOTS,
        ) {
            Ok(pool) => {
                self.pool = Some(pool);
            }
            Err(err) => {
                log::warn!(
                    "unkernel_host: JIT pool unavailable (falling back to interpreter): {err}"
                );
                self.enabled = false;
            }
        }
    }

    pub fn caps(&self) -> i32 {
        if !self.enabled || self.pool.is_none() {
            return 0;
        }
        let mut caps = CAP_AVAILABLE | CAP_TABLE;
        if !self.memory64 {
            caps |= CAP_MEM32;
        }
        if self.shared {
            caps |= CAP_SHARED;
        }
        if self.simd {
            caps |= CAP_SIMD;
        }
        if self.tail {
            caps |= CAP_TAIL | CAP_CHAIN;
        }
        caps
    }

    pub fn compile(&mut self, ram: &RamSlice, ptr: u64, len: u64, slot: u32) -> i32 {
        let Some(pool) = self.pool.as_mut() else {
            return -1;
        };
        if slot == 0 || len == 0 || len as usize > MAX_MODULE {
            return -1;
        }
        let Some(bytes) = ram.get(ptr as usize, len as usize) else {
            return -1;
        };
        match pool.compile_into_slot(slot, bytes) {
            Ok(JitCompileResult::Installed) => 0,
            Ok(JitCompileResult::Unsupported) => match pool.compile_fallback(slot, bytes) {
                Ok(()) => 0,
                Err(err) => {
                    self.log_err(slot, &err);
                    -1
                }
            },
            Err(err) => {
                self.log_err(slot, &err);
                -1
            }
        }
    }

    pub fn free(&mut self, slot: u32) {
        if let Some(pool) = self.pool.as_mut() {
            // Release the slot on teardown. Nothing can reuse this handle.
            let _ = pool.free_slot(slot);
        }
    }

    fn log_err(&mut self, slot: u32, err: &v8_wasm::Error) {
        if self.logged_errors < 5 {
            self.logged_errors += 1;
            log::warn!("unkernel_host: jit compile slot {slot} failed: {err}");
        }
    }
}
