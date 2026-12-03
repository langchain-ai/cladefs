// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Exact `#[repr(C)]` FFI declarations matching Node's `node_wasm_dax.h` from the Node/V8 DAX patch.

use std::ffi::c_void;

/// Opaque N-API environment pointer (`napi_env`).
#[repr(C)]
pub struct NapiEnvOpaque {
    _private: [u8; 0],
}
pub type NapiEnv = *mut NapiEnvOpaque;

/// Opaque N-API JS value handle (`napi_value`).
#[repr(C)]
pub struct NapiValueOpaque {
    _private: [u8; 0],
}
pub type NapiValue = *mut NapiValueOpaque;

/// Pure-native fault callback invoked by V8 on missing (or non-fast WP) DAX accesses.
pub type NodeWasmDaxFaultCb = Option<
    unsafe extern "C" fn(ctx: *mut c_void, dax_offset: u64, access_size: u32, is_write: bool),
>;

/// Deleter invoked by V8 when an external `memory64` `WebAssembly.Memory` backing store is GC'd.
pub type NodeWasmDaxDeleterCb =
    Option<unsafe extern "C" fn(data: *mut c_void, length: usize, deleter_data: *mut c_void)>;

/// Mirrors `struct node_wasm_dax_options` in `node_wasm_dax.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NodeWasmDaxOptions {
    pub ram_limit: u64,
    pub dax_total_size: u64,
    pub state_table: *mut u8,
    pub state_table_len: usize,
    pub dirty_list: *mut u32,
    /// Must be 4-byte aligned; accessed atomically by V8 and our fault callback.
    pub dirty_count: *mut u32,
    pub dirty_cap: u32,
    pub fault_cb: NodeWasmDaxFaultCb,
    pub fault_ctx: *mut c_void,
    pub fast_wp_dirty_list: bool,
    pub read_only: bool,
}

/// Mirrors `struct node_wasm_memory_span` in `node_wasm_dax.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NodeWasmMemorySpan {
    pub data: *mut c_void,
    pub byte_length: usize,
    pub byte_capacity: usize,
    pub is_memory64: bool,
    pub is_shared: bool,
}

impl Default for NodeWasmMemorySpan {
    fn default() -> Self {
        Self {
            data: std::ptr::null_mut(),
            byte_length: 0,
            byte_capacity: 0,
            is_memory64: false,
            is_shared: false,
        }
    }
}

#[cfg(not(test))]
unsafe extern "C" {
    /// Inspect the raw backing store pointer and byte lengths of a `WebAssembly.Memory`.
    pub fn node_wasm_dax_get_span(
        env: NapiEnv,
        memory: NapiValue,
        out_span: *mut NodeWasmMemorySpan,
    ) -> bool;

    /// Create a `memory64` `WebAssembly.Memory` wrapping externally mapped memory.
    /// V8 will never `mprotect`/`madvise`/`munmap` this range and invokes `deleter` on GC.
    pub fn node_wasm_dax_create_external_memory64(
        env: NapiEnv,
        data: *mut c_void,
        byte_length: usize,
        max_byte_length: usize,
        shared: bool,
        deleter: NodeWasmDaxDeleterCb,
        deleter_data: *mut c_void,
        out_memory: *mut NapiValue,
    ) -> bool;

    /// Attach a native DAX configuration to a `memory64` `WebAssembly.Memory`.
    pub fn node_wasm_dax_attach(
        env: NapiEnv,
        memory: NapiValue,
        options: *const NodeWasmDaxOptions,
    ) -> bool;

    /// Detach DAX configuration and restore full bounds check limit.
    pub fn node_wasm_dax_detach(env: NapiEnv, memory: NapiValue);

    /// Reset dirty pages (`state 2 -> 1`), reset `dirty_count = 0`, and copy up to `out_cap`
    /// dirty PFNs into `out_pfns`. Returns total dirty count observed.
    pub fn node_wasm_dax_rearm_dirty(
        env: NapiEnv,
        memory: NapiValue,
        out_pfns: *mut u32,
        out_cap: usize,
    ) -> usize;

    /// Like `node_wasm_dax_rearm_dirty`, and on shared memories pauses clean->dirty (`1 -> 2`)
    /// write promotions until `node_wasm_dax_end_commit` is called so the caller can snapshot
    /// dirty pages without concurrent writers tearing them.
    pub fn node_wasm_dax_begin_commit(
        env: NapiEnv,
        memory: NapiValue,
        out_pfns: *mut u32,
        out_cap: usize,
    ) -> usize;

    /// Resumes clean->dirty promotions paused by `node_wasm_dax_begin_commit`.
    pub fn node_wasm_dax_end_commit(env: NapiEnv, memory: NapiValue);

    /// Waits until every isolate sharing `memory` has completed any in-flight Wasm memory access
    /// that checked `state_table` before this call.
    pub fn node_wasm_dax_quiesce(env: NapiEnv, memory: NapiValue);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn abi_struct_layout_matches_c_header() {
        // 64-bit LP64 layout checks against `node_wasm_dax.h`.
        assert_eq!(align_of::<NodeWasmDaxOptions>(), 8);
        assert_eq!(offset_of!(NodeWasmDaxOptions, ram_limit), 0);
        assert_eq!(offset_of!(NodeWasmDaxOptions, dax_total_size), 8);
        assert_eq!(offset_of!(NodeWasmDaxOptions, state_table), 16);
        assert_eq!(offset_of!(NodeWasmDaxOptions, state_table_len), 24);
        assert_eq!(offset_of!(NodeWasmDaxOptions, dirty_list), 32);
        assert_eq!(offset_of!(NodeWasmDaxOptions, dirty_count), 40);
        assert_eq!(offset_of!(NodeWasmDaxOptions, dirty_cap), 48);
        assert_eq!(offset_of!(NodeWasmDaxOptions, fault_cb), 56);
        assert_eq!(offset_of!(NodeWasmDaxOptions, fault_ctx), 64);
        assert_eq!(offset_of!(NodeWasmDaxOptions, fast_wp_dirty_list), 72);
        assert_eq!(offset_of!(NodeWasmDaxOptions, read_only), 73);
        assert_eq!(size_of::<NodeWasmDaxOptions>(), 80);

        assert_eq!(align_of::<NodeWasmMemorySpan>(), 8);
        assert_eq!(offset_of!(NodeWasmMemorySpan, data), 0);
        assert_eq!(offset_of!(NodeWasmMemorySpan, byte_length), 8);
        assert_eq!(offset_of!(NodeWasmMemorySpan, byte_capacity), 16);
        assert_eq!(offset_of!(NodeWasmMemorySpan, is_memory64), 24);
        assert_eq!(offset_of!(NodeWasmMemorySpan, is_shared), 25);
        assert_eq!(size_of::<NodeWasmMemorySpan>(), 32);
    }
}
