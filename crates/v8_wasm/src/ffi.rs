// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Raw `extern "C"` FFI declarations matching `cpp/v8_wasm.h`.

#![cfg_attr(
    not(feature = "v8"),
    allow(dead_code, reason = "FFI declarations used only when linked against V8")
)]

#[cfg_attr(
    not(feature = "v8"),
    allow(unused_imports, reason = "c_char used in FFI signatures")
)]
use std::ffi::{c_char, c_void};

#[repr(C)]
pub struct V8wIsolate {
    _private: [u8; 0],
}

#[repr(C)]
pub struct V8wMemory {
    _private: [u8; 0],
}

#[repr(C)]
pub struct V8wModule {
    _private: [u8; 0],
}

#[repr(C)]
pub struct V8wImports {
    _private: [u8; 0],
}

#[repr(C)]
pub struct V8wInstance {
    _private: [u8; 0],
}

#[repr(C)]
pub struct V8wJitPool {
    _private: [u8; 0],
}

pub const V8W_VOID: u8 = 0;
pub const V8W_I32: u8 = 1;
pub const V8W_I64: u8 = 2;
pub const V8W_F32: u8 = 3;
pub const V8W_F64: u8 = 4;

pub const V8W_IMPORT_FUNCTION: u8 = 0;
pub const V8W_IMPORT_TABLE: u8 = 1;
pub const V8W_IMPORT_MEMORY: u8 = 2;
pub const V8W_IMPORT_GLOBAL: u8 = 3;
pub const V8W_IMPORT_TAG: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct V8wVal {
    pub tag: u8,
    pub _pad: [u8; 3],
    pub i32_val: i32,
    pub i64_val: i64,
    pub f32_val: f32,
    pub f64_val: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct V8wMemorySpan {
    pub data: *mut c_void,
    pub byte_length: usize,
    pub byte_capacity: usize,
    pub is_memory64: bool,
    pub is_shared: bool,
}

pub type V8wDaxFaultCb = Option<
    unsafe extern "C" fn(ctx: *mut c_void, dax_offset: u64, access_size: u32, is_write: bool),
>;

pub type V8wMemoryDeleterCb =
    Option<unsafe extern "C" fn(data: *mut c_void, length: usize, deleter_data: *mut c_void)>;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct V8wDaxOptions {
    pub ram_limit: u64,
    pub dax_total_size: u64,
    pub state_table: *mut u8,
    pub state_table_len: usize,
    pub dirty_list: *mut u32,
    pub dirty_count: *mut u32,
    pub dirty_cap: u32,
    pub fault_cb: V8wDaxFaultCb,
    pub fault_ctx: *mut c_void,
    pub fast_wp_dirty_list: bool,
    pub read_only: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V8wJitPoolStats {
    pub compiled: u64,
    pub live: u64,
    pub freed: u64,
    pub tier_ups: u64,
    pub cache_hits: u64,
    pub cached: u64,
    pub max_slots: u32,
    pub cache_slots: u32,
    pub code_bytes: u64,
}

pub type V8wSyncHostFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    args: *const V8wVal,
    argc: usize,
    out_ret: *mut V8wVal,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32;

pub type V8wSuspendingHostFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    promise_id: u64,
    args: *const V8wVal,
    argc: usize,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32;

pub type V8wDropCtxFn = Option<unsafe extern "C" fn(ctx: *mut c_void)>;

pub type V8wPromiseDoneCb = Option<
    unsafe extern "C" fn(
        ctx: *mut c_void,
        status: i32,
        val: V8wVal,
        err_msg: *const c_char,
        err_len: usize,
    ),
>;

pub type V8wImportVisitorCb = unsafe extern "C" fn(
    ctx: *mut c_void,
    module: *const c_char,
    module_len: usize,
    name: *const c_char,
    name_len: usize,
    kind: u8,
);

pub type V8wSectionVisitorCb = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

#[cfg(feature = "v8")]
unsafe extern "C" {
    pub fn v8w_init(flags: *const c_char);
    pub fn v8w_version() -> *const c_char;

    pub fn v8w_isolate_new() -> *mut V8wIsolate;
    pub fn v8w_isolate_drop(iso: *mut V8wIsolate);
    pub fn v8w_isolate_terminate(iso: *mut V8wIsolate);
    pub fn v8w_isolate_cancel_terminate(iso: *mut V8wIsolate);
    pub fn v8w_isolate_pump(iso: *mut V8wIsolate);
    pub fn v8w_isolate_perform_microtask_checkpoint(iso: *mut V8wIsolate);
    pub fn v8w_isolate_gc(iso: *mut V8wIsolate);
    pub fn v8w_capture_stacktrace(
        iso: *mut V8wIsolate,
        out_buf: *mut c_char,
        out_cap: usize,
    ) -> usize;

    pub fn v8w_memory_new_external_memory64(
        iso: *mut V8wIsolate,
        data: *mut c_void,
        byte_length: usize,
        max_byte_length: usize,
        shared: bool,
        deleter: V8wMemoryDeleterCb,
        deleter_data: *mut c_void,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wMemory;

    pub fn v8w_memory_new(
        iso: *mut V8wIsolate,
        initial_pages: u64,
        max_pages: u64,
        is_memory64: bool,
        shared: bool,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wMemory;

    pub fn v8w_memory_drop(mem: *mut V8wMemory);
    pub fn v8w_memory_span(iso: *mut V8wIsolate, mem: *const V8wMemory) -> V8wMemorySpan;

    pub fn v8w_memory_attach_dax(
        iso: *mut V8wIsolate,
        mem: *mut V8wMemory,
        opts: *const V8wDaxOptions,
    ) -> bool;
    pub fn v8w_memory_detach_dax(iso: *mut V8wIsolate, mem: *mut V8wMemory);
    pub fn v8w_memory_begin_dax_commit(
        iso: *mut V8wIsolate,
        mem: *mut V8wMemory,
        out_pfns: *mut u32,
        out_cap: usize,
    ) -> usize;
    pub fn v8w_memory_end_dax_commit(iso: *mut V8wIsolate, mem: *mut V8wMemory);
    pub fn v8w_memory_quiesce_dax(iso: *mut V8wIsolate, mem: *mut V8wMemory);
    pub fn v8w_memory_rearm_dax_dirty(
        iso: *mut V8wIsolate,
        mem: *mut V8wMemory,
        out_pfns: *mut u32,
        out_cap: usize,
    ) -> usize;
    pub fn v8w_memory_dax_dirty_count(iso: *mut V8wIsolate, mem: *const V8wMemory) -> u32;

    pub fn v8w_module_compile(
        iso: *mut V8wIsolate,
        bytes: *const u8,
        len: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wModule;
    pub fn v8w_module_deserialize_or_compile(
        iso: *mut V8wIsolate,
        wire_bytes: *const u8,
        wire_len: usize,
        cached_bytes: *const u8,
        cached_len: usize,
        out_used_cache: *mut bool,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wModule;
    pub fn v8w_module_serialize(
        iso: *mut V8wIsolate,
        mod_: *const V8wModule,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
    ) -> bool;
    pub fn v8w_free_buffer(buf: *mut u8);
    pub fn v8w_module_drop(mod_: *mut V8wModule);
    pub fn v8w_module_validate(iso: *mut V8wIsolate, bytes: *const u8, len: usize) -> bool;
    pub fn v8w_module_imports(
        iso: *mut V8wIsolate,
        mod_: *const V8wModule,
        visitor: V8wImportVisitorCb,
        ctx: *mut c_void,
    ) -> bool;
    pub fn v8w_module_custom_sections(
        iso: *mut V8wIsolate,
        mod_: *const V8wModule,
        name: *const c_char,
        name_len: usize,
        visitor: V8wSectionVisitorCb,
        ctx: *mut c_void,
    ) -> bool;

    pub fn v8w_imports_new(iso: *mut V8wIsolate) -> *mut V8wImports;
    pub fn v8w_imports_drop(imports: *mut V8wImports);
    pub fn v8w_imports_add_memory(
        iso: *mut V8wIsolate,
        imports: *mut V8wImports,
        mod_name: *const c_char,
        mod_name_len: usize,
        field_name: *const c_char,
        field_name_len: usize,
        mem: *const V8wMemory,
    ) -> bool;
    pub fn v8w_imports_add_sync_fn(
        iso: *mut V8wIsolate,
        imports: *mut V8wImports,
        mod_name: *const c_char,
        mod_name_len: usize,
        field_name: *const c_char,
        field_name_len: usize,
        cb: V8wSyncHostFn,
        ctx: *mut c_void,
        drop_ctx: V8wDropCtxFn,
    ) -> bool;
    pub fn v8w_imports_add_suspending_fn(
        iso: *mut V8wIsolate,
        imports: *mut V8wImports,
        mod_name: *const c_char,
        mod_name_len: usize,
        field_name: *const c_char,
        field_name_len: usize,
        cb: V8wSuspendingHostFn,
        ctx: *mut c_void,
        drop_ctx: V8wDropCtxFn,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> bool;

    pub fn v8w_promise_resolve(iso: *mut V8wIsolate, promise_id: u64, val: V8wVal) -> bool;
    pub fn v8w_promise_reject_stack_dropped(iso: *mut V8wIsolate, promise_id: u64) -> bool;
    pub fn v8w_promise_reject_error(
        iso: *mut V8wIsolate,
        promise_id: u64,
        msg: *const c_char,
        msg_len: usize,
    ) -> bool;

    pub fn v8w_instance_instantiate(
        iso: *mut V8wIsolate,
        mod_: *const V8wModule,
        imports: *const V8wImports,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wInstance;
    pub fn v8w_instance_drop(inst: *mut V8wInstance);
    pub fn v8w_instance_has_export(
        iso: *mut V8wIsolate,
        inst: *const V8wInstance,
        name: *const c_char,
        name_len: usize,
    ) -> bool;
    pub fn v8w_instance_global_u64(
        iso: *mut V8wIsolate,
        inst: *const V8wInstance,
        name: *const c_char,
        name_len: usize,
        out_val: *mut u64,
    ) -> bool;
    pub fn v8w_instance_call_sync(
        iso: *mut V8wIsolate,
        inst: *const V8wInstance,
        name: *const c_char,
        name_len: usize,
        args: *const V8wVal,
        argc: usize,
        out_ret: *mut V8wVal,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> bool;
    pub fn v8w_instance_call_promising(
        iso: *mut V8wIsolate,
        inst: *const V8wInstance,
        name: *const c_char,
        name_len: usize,
        args: *const V8wVal,
        argc: usize,
        done_cb: V8wPromiseDoneCb,
        done_ctx: *mut c_void,
        drop_ctx: V8wDropCtxFn,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> bool;

    pub fn v8w_jit_pool_new(
        iso: *mut V8wIsolate,
        inst: *const V8wInstance,
        mem: *const V8wMemory,
        table_name: *const c_char,
        table_name_len: usize,
        max_slots: u32,
        cache_slots: u32,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut V8wJitPool;
    pub fn v8w_jit_pool_compile_into_slot(
        iso: *mut V8wIsolate,
        pool: *mut V8wJitPool,
        slot: u32,
        bytes: *const u8,
        len: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;
    pub fn v8w_jit_pool_compile_fallback(
        iso: *mut V8wIsolate,
        pool: *const V8wJitPool,
        slot: u32,
        bytes: *const u8,
        len: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> bool;
    pub fn v8w_jit_pool_free_slot(iso: *mut V8wIsolate, pool: *mut V8wJitPool, slot: u32) -> bool;
    pub fn v8w_jit_pool_stats(pool: *const V8wJitPool, out_stats: *mut V8wJitPoolStats);
    pub fn v8w_jit_pool_drop(iso: *mut V8wIsolate, pool: *mut V8wJitPool);
}
