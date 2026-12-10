// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CLADEFS_V8_WASM_H_
#define CLADEFS_V8_WASM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct V8wIsolate V8wIsolate;
typedef struct V8wMemory V8wMemory;
typedef struct V8wModule V8wModule;
typedef struct V8wImports V8wImports;
typedef struct V8wInstance V8wInstance;
typedef struct V8wJitPool V8wJitPool;

typedef enum V8wValTag {
  V8W_VOID = 0,
  V8W_I32 = 1,
  V8W_I64 = 2,
  V8W_F32 = 3,
  V8W_F64 = 4,
} V8wValTag;

typedef struct V8wVal {
  uint8_t tag;
  uint8_t _pad[3];
  int32_t i32_val;
  int64_t i64_val;
  float f32_val;
  double f64_val;
} V8wVal;

typedef enum V8wImportKind {
  V8W_IMPORT_FUNCTION = 0,
  V8W_IMPORT_TABLE = 1,
  V8W_IMPORT_MEMORY = 2,
  V8W_IMPORT_GLOBAL = 3,
  V8W_IMPORT_TAG = 4,
  V8W_IMPORT_UNKNOWN = 5,
} V8wImportKind;

typedef struct V8wMemorySpan {
  void* data;
  size_t byte_length;
  size_t byte_capacity;
  bool is_memory64;
  bool is_shared;
} V8wMemorySpan;

typedef void (*V8wDaxFaultCb)(void* ctx,
                              uint64_t dax_offset,
                              uint32_t access_size,
                              bool is_write);

typedef void (*V8wMemoryDeleterCb)(void* data, size_t length, void* deleter_data);

typedef struct V8wDaxOptions {
  uint64_t ram_limit;
  uint64_t dax_total_size;
  uint8_t* state_table;
  size_t state_table_len;
  uint32_t* dirty_list;
  uint32_t* dirty_count;  // 4-byte aligned, accessed atomically by V8
  uint32_t dirty_cap;
  V8wDaxFaultCb fault_cb;
  void* fault_ctx;
  bool fast_wp_dirty_list;
  bool read_only;
} V8wDaxOptions;

typedef struct V8wJitPoolStats {
  uint64_t compiled;
  uint64_t live;
  uint64_t freed;
  uint64_t tier_ups;
  uint64_t cache_hits;
  uint64_t cached;
  uint32_t max_slots;
  uint32_t cache_slots;
  uint64_t code_bytes;
} V8wJitPoolStats;

// Host synchronous callback:
// - Returns 0 on success (`*out_ret` holds the return value).
// - Returns non-zero to throw a JS Error with message written to `err_buf`.
typedef int32_t (*V8wSyncHostFn)(void* ctx,
                                 const V8wVal* args,
                                 size_t argc,
                                 V8wVal* out_ret,
                                 char* err_buf,
                                 size_t err_cap);

// Host suspending callback (wrapped in WebAssembly.Suspending):
// Receives a freshly allocated `promise_id` that V8 will await.
// - Return 0: caller either already resolved/rejected `promise_id` inside the
//   callback, or will resolve/reject it later via `v8w_promise_resolve` /
//   `v8w_promise_reject_*`.
// - Return non-zero: reject the promise immediately with `err_buf`.
typedef int32_t (*V8wSuspendingHostFn)(void* ctx,
                                       uint64_t promise_id,
                                       const V8wVal* args,
                                       size_t argc,
                                       char* err_buf,
                                       size_t err_cap);

// Drop callback invoked when an isolate frees its registered host closures.
typedef void (*V8wDropCtxFn)(void* ctx);

// Completion callback for `v8w_instance_call_promising`.
// - status == 0: fulfilled (`val` holds the return value).
// - status == 1: rejected with the isolate's STACK_DROPPED sentinel (clean unwind).
// - status == 2: rejected with an error/trap (`err_msg` has UTF-8 description).
typedef void (*V8wPromiseDoneCb)(void* ctx,
                                 int32_t status,
                                 V8wVal val,
                                 const char* err_msg,
                                 size_t err_len);

// Visitor callback for `v8w_module_imports`.
typedef void (*V8wImportVisitorCb)(void* ctx,
                                   const char* module,
                                   size_t module_len,
                                   const char* name,
                                   size_t name_len,
                                   uint8_t kind);

// Visitor callback for `v8w_module_custom_sections`.
typedef void (*V8wSectionVisitorCb)(void* ctx, const uint8_t* data, size_t len);

// Initialize process-wide V8 platform & runtime once. Safe to call multiple times;
// flags are applied only on the first call.
void v8w_init(const char* flags);

// Returns V8's static version string (`v8::V8::GetVersion()`).
const char* v8w_version(void);

// Create and destroy an isolated V8 execution environment (no JS parser used).
V8wIsolate* v8w_isolate_new(void);
void v8w_isolate_drop(V8wIsolate* iso);

// Thread-safe execution termination for an isolate (callable while another thread
// executes Wasm inside `iso`). Caller must guarantee `iso` is not concurrently dropped.
void v8w_isolate_terminate(V8wIsolate* iso);
void v8w_isolate_cancel_terminate(V8wIsolate* iso);

// Pump V8 platform foreground tasks and run microtask checkpoint (resumes JSPI stacks).
void v8w_isolate_pump(V8wIsolate* iso);
void v8w_isolate_perform_microtask_checkpoint(V8wIsolate* iso);

// Request a full GC (primarily for tests verifying GC/DAX safety).
void v8w_isolate_gc(V8wIsolate* iso);

// Capture current V8/Wasm stack trace into `out_buf` (NUL-terminated). Returns bytes written.
size_t v8w_capture_stacktrace(V8wIsolate* iso, char* out_buf, size_t out_cap);

// Wasm Memory creation, span inspection, and DAX control.
V8wMemory* v8w_memory_new_external_memory64(V8wIsolate* iso,
                                            void* data,
                                            size_t byte_length,
                                            size_t max_byte_length,
                                            bool shared,
                                            V8wMemoryDeleterCb deleter,
                                            void* deleter_data,
                                            char* err_buf,
                                            size_t err_cap);

V8wMemory* v8w_memory_new(V8wIsolate* iso,
                          uint64_t initial_pages,
                          uint64_t max_pages,
                          bool is_memory64,
                          bool shared,
                          char* err_buf,
                          size_t err_cap);

void v8w_memory_drop(V8wMemory* mem);
V8wMemorySpan v8w_memory_span(V8wIsolate* iso, const V8wMemory* mem);

bool v8w_memory_attach_dax(V8wIsolate* iso, V8wMemory* mem, const V8wDaxOptions* opts);
void v8w_memory_detach_dax(V8wIsolate* iso, V8wMemory* mem);
size_t v8w_memory_begin_dax_commit(V8wIsolate* iso,
                                   V8wMemory* mem,
                                   uint32_t* out_pfns,
                                   size_t out_cap);
void v8w_memory_end_dax_commit(V8wIsolate* iso, V8wMemory* mem);
void v8w_memory_quiesce_dax(V8wIsolate* iso, V8wMemory* mem);
size_t v8w_memory_rearm_dax_dirty(V8wIsolate* iso,
                                  V8wMemory* mem,
                                  uint32_t* out_pfns,
                                  size_t out_cap);
uint32_t v8w_memory_dax_dirty_count(V8wIsolate* iso, const V8wMemory* mem);

// Wasm Module compilation, serialization, and introspection.
V8wModule* v8w_module_compile(V8wIsolate* iso,
                              const uint8_t* bytes,
                              size_t len,
                              char* err_buf,
                              size_t err_cap);
V8wModule* v8w_module_deserialize_or_compile(V8wIsolate* iso,
                                             const uint8_t* wire_bytes,
                                             size_t wire_len,
                                             const uint8_t* cached_bytes,
                                             size_t cached_len,
                                             bool* out_used_cache,
                                             char* err_buf,
                                             size_t err_cap);
bool v8w_module_serialize(V8wIsolate* iso,
                          const V8wModule* mod,
                          uint8_t** out_buf,
                          size_t* out_len);
void v8w_free_buffer(uint8_t* buf);
void v8w_module_drop(V8wModule* mod);
bool v8w_module_validate(V8wIsolate* iso, const uint8_t* bytes, size_t len);
bool v8w_module_imports(V8wIsolate* iso,
                        const V8wModule* mod,
                        V8wImportVisitorCb visitor,
                        void* ctx);
bool v8w_module_custom_sections(V8wIsolate* iso,
                                const V8wModule* mod,
                                const char* name,
                                size_t name_len,
                                V8wSectionVisitorCb visitor,
                                void* ctx);

// Imports object builder.
V8wImports* v8w_imports_new(V8wIsolate* iso);
void v8w_imports_drop(V8wImports* imports);

bool v8w_imports_add_memory(V8wIsolate* iso,
                            V8wImports* imports,
                            const char* mod_name,
                            size_t mod_name_len,
                            const char* field_name,
                            size_t field_name_len,
                            const V8wMemory* mem);

bool v8w_imports_add_sync_fn(V8wIsolate* iso,
                             V8wImports* imports,
                             const char* mod_name,
                             size_t mod_name_len,
                             const char* field_name,
                             size_t field_name_len,
                             V8wSyncHostFn cb,
                             void* ctx,
                             V8wDropCtxFn drop_ctx);

bool v8w_imports_add_suspending_fn(V8wIsolate* iso,
                                   V8wImports* imports,
                                   const char* mod_name,
                                   size_t mod_name_len,
                                   const char* field_name,
                                   size_t field_name_len,
                                   V8wSuspendingHostFn cb,
                                   void* ctx,
                                   V8wDropCtxFn drop_ctx,
                                   char* err_buf,
                                   size_t err_cap);

// JSPI Promise resolution / rejection.
bool v8w_promise_resolve(V8wIsolate* iso, uint64_t promise_id, V8wVal val);
bool v8w_promise_reject_stack_dropped(V8wIsolate* iso, uint64_t promise_id);
bool v8w_promise_reject_error(V8wIsolate* iso,
                              uint64_t promise_id,
                              const char* msg,
                              size_t msg_len);

// Wasm Instance instantiation & export invocation.
V8wInstance* v8w_instance_instantiate(V8wIsolate* iso,
                                      const V8wModule* mod,
                                      const V8wImports* imports,
                                      char* err_buf,
                                      size_t err_cap);
void v8w_instance_drop(V8wInstance* inst);

bool v8w_instance_has_export(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const char* name,
                             size_t name_len);

bool v8w_instance_global_u64(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const char* name,
                             size_t name_len,
                             uint64_t* out_val);

bool v8w_instance_call_sync(V8wIsolate* iso,
                            const V8wInstance* inst,
                            const char* name,
                            size_t name_len,
                            const V8wVal* args,
                            size_t argc,
                            V8wVal* out_ret,
                            char* err_buf,
                            size_t err_cap);

bool v8w_instance_call_promising(V8wIsolate* iso,
                                 const V8wInstance* inst,
                                 const char* name,
                                 size_t name_len,
                                 const V8wVal* args,
                                 size_t argc,
                                 V8wPromiseDoneCb done_cb,
                                 void* done_ctx,
                                 V8wDropCtxFn drop_ctx,
                                 char* err_buf,
                                 size_t err_cap);

// In-instance WasmJitPool over an exported WebAssembly.Table + memory.
V8wJitPool* v8w_jit_pool_new(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const V8wMemory* mem,
                             const char* table_name,
                             size_t table_name_len,
                             uint32_t max_slots,
                             uint32_t cache_slots,
                             char* err_buf,
                             size_t err_cap);

// Returns: 1 = installed, 0 = unsupported (caller may use fallback), -1 = error.
int32_t v8w_jit_pool_compile_into_slot(V8wIsolate* iso,
                                       V8wJitPool* pool,
                                       uint32_t slot,
                                       const uint8_t* bytes,
                                       size_t len,
                                       char* err_buf,
                                       size_t err_cap);

// Fallback single-function compilation into `table[slot]` when WasmJitPool returns kUnsupported.
bool v8w_jit_pool_compile_fallback(V8wIsolate* iso,
                                   const V8wJitPool* pool,
                                   uint32_t slot,
                                   const uint8_t* bytes,
                                   size_t len,
                                   char* err_buf,
                                   size_t err_cap);

bool v8w_jit_pool_free_slot(V8wIsolate* iso, V8wJitPool* pool, uint32_t slot);
void v8w_jit_pool_stats(const V8wJitPool* pool, V8wJitPoolStats* out_stats);
void v8w_jit_pool_drop(V8wIsolate* iso, V8wJitPool* pool);

#ifdef __cplusplus
}
#endif

#endif  // CLADEFS_V8_WASM_H_
