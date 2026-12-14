// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-process V8 WebAssembly runtime with `memory64` DAX bounds-check
//! instrumentation, JSPI (`WebAssembly.Suspending` / `WebAssembly.promising`),
//! and in-instance `WasmJitPool` (board 16258).
//!
//! No JavaScript source is ever parsed or evaluated (`v8::Script::Compile` is
//! never called): Wasm modules, host functions, JSPI promises, and `WasmJitPool`
//! are driven directly through V8's C++ API.

mod ffi;

use std::ffi::c_void;
#[cfg(feature = "v8")]
use std::ffi::{CStr, CString, c_char};
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub use ffi::{V8wDaxFaultCb, V8wMemoryDeleterCb};

/// Errors returned by `v8_wasm`.
#[derive(Debug, Error)]
pub enum Error {
    #[error("v8_wasm was built without the `v8` feature (build via Bazel)")]
    V8NotLinked,
    #[error("V8 error: {0}")]
    V8(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Scalar WebAssembly value passed across the host/guest boundary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WasmVal {
    Void,
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl WasmVal {
    pub fn as_i32(self) -> i32 {
        match self {
            Self::I32(v) => v,
            Self::I64(v) => v as i32,
            Self::F32(v) => v as i32,
            Self::F64(v) => v as i32,
            Self::Void => 0,
        }
    }

    pub fn as_u32(self) -> u32 {
        self.as_i32() as u32
    }

    pub fn as_i64(self) -> i64 {
        match self {
            Self::I64(v) => v,
            Self::I32(v) => i64::from(v),
            Self::F32(v) => v as i64,
            Self::F64(v) => v as i64,
            Self::Void => 0,
        }
    }

    pub fn as_u64(self) -> u64 {
        match self {
            Self::I64(v) => v as u64,
            Self::I32(v) => u64::from(v as u32),
            Self::F32(v) => v as u64,
            Self::F64(v) => v as u64,
            Self::Void => 0,
        }
    }

    pub fn as_f64(self) -> f64 {
        match self {
            Self::F64(v) => v,
            Self::F32(v) => f64::from(v),
            Self::I32(v) => f64::from(v),
            Self::I64(v) => v as f64,
            Self::Void => 0.0,
        }
    }

    #[cfg(feature = "v8")]
    fn to_ffi(self) -> ffi::V8wVal {
        let mut out = ffi::V8wVal::default();
        match self {
            Self::Void => out.tag = ffi::V8W_VOID,
            Self::I32(v) => {
                out.tag = ffi::V8W_I32;
                out.i32_val = v;
            }
            Self::I64(v) => {
                out.tag = ffi::V8W_I64;
                out.i64_val = v;
            }
            Self::F32(v) => {
                out.tag = ffi::V8W_F32;
                out.f32_val = v;
            }
            Self::F64(v) => {
                out.tag = ffi::V8W_F64;
                out.f64_val = v;
            }
        }
        out
    }

    #[cfg(feature = "v8")]
    fn from_ffi(v: ffi::V8wVal) -> Self {
        match v.tag {
            ffi::V8W_I32 => Self::I32(v.i32_val),
            ffi::V8W_I64 => Self::I64(v.i64_val),
            ffi::V8W_F32 => Self::F32(v.f32_val),
            ffi::V8W_F64 => Self::F64(v.f64_val),
            _ => Self::Void,
        }
    }
}

/// Kind of a WebAssembly module import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    Function,
    Table,
    Memory,
    Global,
    Tag,
    Unknown,
}

/// One entry from `WebAssembly.Module.imports(module)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

/// Backing store metadata returned by [`WasmMemory::span`].
#[derive(Clone, Copy, Debug)]
pub struct MemorySpan {
    pub data: *mut u8,
    pub byte_length: usize,
    pub byte_capacity: usize,
    pub is_memory64: bool,
    pub is_shared: bool,
}

/// Parameters for attaching a `memory64` DAX window to a [`WasmMemory`].
#[derive(Clone, Copy, Debug)]
pub struct DaxOptions {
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

/// Outcome of [`WasmJitPool::compile_into_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitCompileResult {
    Installed,
    Unsupported,
}

/// Statistics from [`WasmJitPool::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JitPoolStats {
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

/// Opaque handle to a pending JSPI promise created for a suspending host call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PromiseId(pub u64);

/// Final outcome of an asynchronous `WebAssembly.promising` export call.
#[derive(Clone, Debug, PartialEq)]
pub enum PromiseOutcome {
    Fulfilled(WasmVal),
    /// Rejected with the isolate's internal `STACK_DROPPED` sentinel (clean coroutine unwind).
    StackDropped,
    /// Rejected with a trap or error message.
    Error(String),
}

/// Thread-safe handle to request execution termination on an [`Isolate`].
#[derive(Clone)]
pub struct TerminateHandle {
    raw: Arc<Mutex<Option<usize>>>,
}

impl TerminateHandle {
    /// Interrupts Wasm execution inside the isolate from any thread.
    /// No-op if the isolate has already been dropped.
    pub fn terminate(&self) {
        let guard = self.raw.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "v8")]
        if let Some(addr) = *guard {
            // SAFETY: `IsolateInner::drop` clears `raw` under this mutex before calling
            // `v8w_isolate_drop`, so the pointer is valid while the lock is held.
            unsafe {
                ffi::v8w_isolate_terminate(addr as *mut ffi::V8wIsolate);
            }
        }
        #[cfg(not(feature = "v8"))]
        drop(guard);
    }

    /// Clears a pending termination request on the isolate.
    pub fn cancel_terminate(&self) {
        let guard = self.raw.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "v8")]
        if let Some(addr) = *guard {
            // SAFETY: Same lifetime invariant as `terminate()`.
            unsafe {
                ffi::v8w_isolate_cancel_terminate(addr as *mut ffi::V8wIsolate);
            }
        }
        #[cfg(not(feature = "v8"))]
        drop(guard);
    }
}

/// Initialize the process-wide V8 platform once.
///
/// Safe to call multiple times; `flags` are applied only on the first call.
pub fn init(flags: Option<&str>) -> Result<()> {
    #[cfg(feature = "v8")]
    {
        let c_flags = match flags {
            Some(s) => {
                Some(CString::new(s).map_err(|_| Error::InvalidArgument("NUL in V8 flags"))?)
            }
            None => None,
        };
        let ptr = c_flags.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        // SAFETY: `v8w_init` is synchronized via `std::call_once` and handles null/NUL-terminated strings.
        unsafe {
            ffi::v8w_init(ptr);
        }
        Ok(())
    }
    #[cfg(not(feature = "v8"))]
    {
        let _ = flags;
        Err(Error::V8NotLinked)
    }
}

/// Returns `true` if this binary links real V8 (`feature = "v8"`).
pub const fn is_available() -> bool {
    cfg!(feature = "v8")
}

/// Returns the linked V8 version string (or `"stub"` when built without `feature = "v8"`).
pub fn v8_version() -> &'static str {
    #[cfg(feature = "v8")]
    {
        // SAFETY: `v8::V8::GetVersion()` returns a static NUL-terminated ASCII version string.
        let ptr = unsafe { ffi::v8w_version() };
        if ptr.is_null() {
            "unknown"
        } else {
            // SAFETY: Static NUL-terminated C string from V8.
            unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("unknown")
        }
    }
    #[cfg(not(feature = "v8"))]
    {
        "stub"
    }
}

struct IsolateInner {
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wIsolate,
    terminate_slot: Arc<Mutex<Option<usize>>>,
}

impl Drop for IsolateInner {
    fn drop(&mut self) {
        {
            let mut guard = self.terminate_slot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        #[cfg(feature = "v8")]
        {
            // SAFETY: Every handle (`WasmMemory`, `WasmModule`, `Imports`, `WasmInstance`,
            // `WasmJitPool`) holds an `Rc<IsolateInner>`, so by the time `IsolateInner::drop`
            // runs every `v8::Global` handle owned by those wrappers has already been reset.
            unsafe {
                ffi::v8w_isolate_drop(self.raw);
            }
        }
    }
}

/// A single-threaded V8 isolate hosting Wasm modules, DAX memories, JSPI stacks,
/// and `WasmJitPool`s.
///
/// `Isolate` is `!Send` and `!Sync` — create and use it on the dedicated thread
/// driving the VM. Use [`Isolate::terminate_handle`] to interrupt execution from
/// another thread.
#[derive(Clone)]
pub struct Isolate {
    inner: Rc<IsolateInner>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl Isolate {
    /// Creates a new V8 isolate with an empty context (zero JS parsed).
    pub fn new() -> Result<Self> {
        #[cfg(feature = "v8")]
        {
            // SAFETY: `v8w_isolate_new` initializes V8 once if needed and returns an owned isolate.
            let raw = unsafe { ffi::v8w_isolate_new() };
            if raw.is_null() {
                return Err(Error::V8("v8w_isolate_new returned null".into()));
            }
            let terminate_slot = Arc::new(Mutex::new(Some(raw as usize)));
            Ok(Self {
                inner: Rc::new(IsolateInner { raw, terminate_slot }),
                _not_send_sync: PhantomData,
            })
        }
        #[cfg(not(feature = "v8"))]
        {
            Err(Error::V8NotLinked)
        }
    }

    /// Returns a thread-safe handle to interrupt Wasm execution in this isolate.
    pub fn terminate_handle(&self) -> TerminateHandle {
        TerminateHandle { raw: Arc::clone(&self.inner.terminate_slot) }
    }

    /// Pumps V8 platform foreground tasks and runs a microtask checkpoint.
    pub fn pump(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` is valid for the lifetime of `self`.
        unsafe {
            ffi::v8w_isolate_pump(self.inner.raw);
        }
    }

    /// Runs a V8 microtask checkpoint (resumes resolved/rejected JSPI stacks).
    pub fn perform_microtask_checkpoint(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` is valid for the lifetime of `self`.
        unsafe {
            ffi::v8w_isolate_perform_microtask_checkpoint(self.inner.raw);
        }
    }

    /// Requests a full garbage collection (primarily for tests).
    pub fn gc(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` is valid for the lifetime of `self`.
        unsafe {
            ffi::v8w_isolate_gc(self.inner.raw);
        }
    }

    /// Captures the current Wasm/V8 stack trace (for `wasm_dump_stacktrace`).
    pub fn capture_stacktrace(&self) -> String {
        #[cfg(feature = "v8")]
        {
            let mut buf = vec![0u8; 4096];
            // SAFETY: `buf` is valid writable memory of length `buf.len()`.
            let n = unsafe {
                ffi::v8w_capture_stacktrace(
                    self.inner.raw,
                    buf.as_mut_ptr().cast::<c_char>(),
                    buf.len(),
                )
            };
            buf.truncate(n);
            String::from_utf8_lossy(&buf).into_owned()
        }
        #[cfg(not(feature = "v8"))]
        {
            String::new()
        }
    }

    /// Resolves a pending JSPI promise created by a suspending host callback.
    pub fn resolve_promise(&self, id: PromiseId, val: WasmVal) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` is valid on this isolate thread.
        unsafe {
            ffi::v8w_promise_resolve(self.inner.raw, id.0, val.to_ffi())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (id, val);
            false
        }
    }

    /// Rejects a pending JSPI promise with the isolate's internal `STACK_DROPPED`
    /// sentinel so the parked Wasm stack unwinds cleanly without reporting a trap.
    pub fn reject_promise_stack_dropped(&self, id: PromiseId) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` is valid on this isolate thread.
        unsafe {
            ffi::v8w_promise_reject_stack_dropped(self.inner.raw, id.0)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = id;
            false
        }
    }

    /// Rejects a pending JSPI promise with an error message.
    pub fn reject_promise_error(&self, id: PromiseId, msg: &str) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `msg` bytes are valid for the duration of the FFI call.
        unsafe {
            ffi::v8w_promise_reject_error(
                self.inner.raw,
                id.0,
                msg.as_ptr().cast::<c_char>(),
                msg.len(),
            )
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (id, msg);
            false
        }
    }

    /// Creates a `memory64` `WebAssembly.Memory` backed by externally `mmap`'d memory.
    ///
    /// # Safety
    /// `data` must point to a valid virtual address reservation of at least
    /// `max_byte_length` bytes whose first `byte_length` bytes are accessible,
    /// and must remain mapped until V8 invokes `deleter` (or after the isolate drops).
    pub unsafe fn new_external_memory64(
        &self,
        data: *mut c_void,
        byte_length: usize,
        max_byte_length: usize,
        shared: bool,
        deleter: V8wMemoryDeleterCb,
        deleter_data: *mut c_void,
    ) -> Result<WasmMemory> {
        #[cfg(feature = "v8")]
        {
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: Caller upholds the `data`/`deleter` contract; `err_buf` is valid.
            let raw = unsafe {
                ffi::v8w_memory_new_external_memory64(
                    self.inner.raw,
                    data,
                    byte_length,
                    max_byte_length,
                    shared,
                    deleter,
                    deleter_data,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmMemory { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (data, byte_length, max_byte_length, shared, deleter, deleter_data);
            Err(Error::V8NotLinked)
        }
    }

    /// Allocates a V8-managed `WebAssembly.Memory`.
    pub fn new_memory(
        &self,
        initial_pages: u64,
        max_pages: u64,
        is_memory64: bool,
        shared: bool,
    ) -> Result<WasmMemory> {
        #[cfg(feature = "v8")]
        {
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: `self.inner.raw` and `err_buf` are valid.
            let raw = unsafe {
                ffi::v8w_memory_new(
                    self.inner.raw,
                    initial_pages,
                    max_pages,
                    is_memory64,
                    shared,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmMemory { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (initial_pages, max_pages, is_memory64, shared);
            Err(Error::V8NotLinked)
        }
    }

    /// Compiles a WebAssembly module directly via `v8::WasmModuleObject::Compile`.
    pub fn compile_module(&self, bytes: &[u8]) -> Result<WasmModule> {
        #[cfg(feature = "v8")]
        {
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: `bytes` and `err_buf` are valid for the duration of the call.
            let raw = unsafe {
                ffi::v8w_module_compile(
                    self.inner.raw,
                    bytes.as_ptr(),
                    bytes.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmModule { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = bytes;
            Err(Error::V8NotLinked)
        }
    }

    /// Deserializes a previously serialized V8 [`WasmModule`] against `wire_bytes`, transparently
    /// falling back to compiling `wire_bytes` if V8 rejects `cached_bytes` (e.g. version or CPU
    /// feature mismatch). Returns `(module, used_cache)`.
    pub fn deserialize_or_compile_module(
        &self,
        wire_bytes: &[u8],
        cached_bytes: &[u8],
    ) -> Result<(WasmModule, bool)> {
        #[cfg(feature = "v8")]
        {
            let mut used_cache = false;
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: `wire_bytes`, `cached_bytes`, `used_cache`, and `err_buf` are valid for the call.
            let raw = unsafe {
                ffi::v8w_module_deserialize_or_compile(
                    self.inner.raw,
                    wire_bytes.as_ptr(),
                    wire_bytes.len(),
                    cached_bytes.as_ptr(),
                    cached_bytes.len(),
                    &raw mut used_cache,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok((WasmModule { inner: Rc::clone(&self.inner), raw }, used_cache))
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (wire_bytes, cached_bytes);
            Err(Error::V8NotLinked)
        }
    }

    /// Validates WebAssembly bytes via `WebAssembly.validate`.
    pub fn validate_module(&self, bytes: &[u8]) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `bytes` is valid for the duration of the call.
        unsafe {
            ffi::v8w_module_validate(self.inner.raw, bytes.as_ptr(), bytes.len())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = bytes;
            false
        }
    }

    /// Creates a new empty imports builder for [`Isolate::instantiate`].
    pub fn new_imports(&self) -> Result<Imports> {
        #[cfg(feature = "v8")]
        {
            // SAFETY: `self.inner.raw` is valid.
            let raw = unsafe { ffi::v8w_imports_new(self.inner.raw) };
            if raw.is_null() {
                return Err(Error::V8("v8w_imports_new returned null".into()));
            }
            Ok(Imports { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            Err(Error::V8NotLinked)
        }
    }

    /// Instantiates `module` with `imports` via `WebAssembly.instantiate` (works
    /// for modules larger than V8's 8 MiB synchronous instantiation limit).
    pub fn instantiate(&self, module: &WasmModule, imports: &Imports) -> Result<WasmInstance> {
        #[cfg(feature = "v8")]
        {
            if !Rc::ptr_eq(&self.inner, &module.inner) || !Rc::ptr_eq(&self.inner, &imports.inner) {
                return Err(Error::InvalidArgument(
                    "module and imports must belong to this isolate",
                ));
            }
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: All pointers belong to `self.inner` and are valid.
            let raw = unsafe {
                ffi::v8w_instance_instantiate(
                    self.inner.raw,
                    module.raw,
                    imports.raw,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmInstance { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (module, imports);
            Err(Error::V8NotLinked)
        }
    }
}

/// Handle to a `WebAssembly.Memory` owned within an [`Isolate`].
pub struct WasmMemory {
    inner: Rc<IsolateInner>,
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wMemory,
}

impl WasmMemory {
    /// Returns the raw backing store pointer and byte lengths.
    pub fn span(&self) -> MemorySpan {
        #[cfg(feature = "v8")]
        {
            // SAFETY: Both `self.inner.raw` and `self.raw` are valid.
            let s = unsafe { ffi::v8w_memory_span(self.inner.raw, self.raw) };
            MemorySpan {
                data: s.data.cast::<u8>(),
                byte_length: s.byte_length,
                byte_capacity: s.byte_capacity,
                is_memory64: s.is_memory64,
                is_shared: s.is_shared,
            }
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = &self.inner;
            MemorySpan {
                data: std::ptr::null_mut(),
                byte_length: 0,
                byte_capacity: 0,
                is_memory64: false,
                is_shared: false,
            }
        }
    }

    /// Attaches a `memory64` DAX window to this memory.
    ///
    /// # Safety
    /// All pointers inside `opts` (`state_table`, `dirty_list`, `dirty_count`, `fault_ctx`)
    /// must remain valid until [`WasmMemory::detach_dax`] completes.
    pub unsafe fn attach_dax(&self, opts: &DaxOptions) -> Result<()> {
        #[cfg(feature = "v8")]
        {
            let ffi_opts = ffi::V8wDaxOptions {
                ram_limit: opts.ram_limit,
                dax_total_size: opts.dax_total_size,
                state_table: opts.state_table,
                state_table_len: opts.state_table_len,
                dirty_list: opts.dirty_list,
                dirty_count: opts.dirty_count,
                dirty_cap: opts.dirty_cap,
                fault_cb: opts.fault_cb,
                fault_ctx: opts.fault_ctx,
                fast_wp_dirty_list: opts.fast_wp_dirty_list,
                read_only: opts.read_only,
            };
            // SAFETY: Caller guarantees `opts` pointers remain live until `detach_dax`.
            let ok = unsafe { ffi::v8w_memory_attach_dax(self.inner.raw, self.raw, &ffi_opts) };
            if !ok {
                return Err(Error::V8("WasmMemoryObject::AttachDax returned false".into()));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = opts;
            Err(Error::V8NotLinked)
        }
    }

    /// Detaches any attached DAX window and quiesces in-flight accesses.
    pub fn detach_dax(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` and `self.raw` are valid.
        unsafe {
            ffi::v8w_memory_detach_dax(self.inner.raw, self.raw);
        }
    }

    /// Rearms dirty pages (`2 -> 1`), pauses concurrent `1 -> 2` promotions on
    /// shared memories until [`Self::end_dax_commit`], and fills `out_pfns`.
    /// Returns the total number of dirty pages rearmed (which may exceed `out_pfns.len()`).
    pub fn begin_dax_commit(&self, out_pfns: &mut [u32]) -> usize {
        #[cfg(feature = "v8")]
        // SAFETY: `out_pfns` is valid writable memory.
        unsafe {
            ffi::v8w_memory_begin_dax_commit(
                self.inner.raw,
                self.raw,
                out_pfns.as_mut_ptr(),
                out_pfns.len(),
            )
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = out_pfns;
            0
        }
    }

    /// Resumes `1 -> 2` clean-to-dirty promotions paused by [`Self::begin_dax_commit`].
    pub fn end_dax_commit(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` and `self.raw` are valid.
        unsafe {
            ffi::v8w_memory_end_dax_commit(self.inner.raw, self.raw);
        }
    }

    /// Waits for all isolates sharing this memory to finish in-flight DAX accesses.
    pub fn quiesce_dax(&self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` and `self.raw` are valid.
        unsafe {
            ffi::v8w_memory_quiesce_dax(self.inner.raw, self.raw);
        }
    }

    /// Rearms dirty pages (`2 -> 1`) without pausing concurrent writers.
    pub fn rearm_dax_dirty(&self, out_pfns: &mut [u32]) -> usize {
        #[cfg(feature = "v8")]
        // SAFETY: `out_pfns` is valid writable memory.
        unsafe {
            ffi::v8w_memory_rearm_dax_dirty(
                self.inner.raw,
                self.raw,
                out_pfns.as_mut_ptr(),
                out_pfns.len(),
            )
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = out_pfns;
            0
        }
    }

    /// Returns the current dirty page count.
    pub fn dax_dirty_count(&self) -> u32 {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` and `self.raw` are valid.
        unsafe {
            ffi::v8w_memory_dax_dirty_count(self.inner.raw, self.raw)
        }
        #[cfg(not(feature = "v8"))]
        {
            0
        }
    }
}

impl Drop for WasmMemory {
    fn drop(&mut self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner` keeps the isolate alive until after `v8w_memory_drop`.
        unsafe {
            ffi::v8w_memory_drop(self.raw);
        }
    }
}

/// Compiled `WebAssembly.Module` owned within an [`Isolate`].
pub struct WasmModule {
    inner: Rc<IsolateInner>,
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wModule,
}

impl WasmModule {
    /// Serializes compiled native code for this Wasm module (`CompiledWasmModule::Serialize`).
    ///
    /// Returns an empty `Vec` if V8 has not yet tiered up any serializable functions for this module.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        #[cfg(feature = "v8")]
        {
            let mut buf: *mut u8 = std::ptr::null_mut();
            let mut len: usize = 0;
            // SAFETY: `self.inner.raw`, `self.raw`, `&mut buf`, and `&mut len` are valid.
            let ok = unsafe {
                ffi::v8w_module_serialize(self.inner.raw, self.raw, &raw mut buf, &raw mut len)
            };
            if !ok {
                return Err(Error::V8("CompiledWasmModule::Serialize failed".into()));
            }
            if buf.is_null() || len == 0 {
                if !buf.is_null() {
                    // SAFETY: `buf` was allocated by `v8w_module_serialize`.
                    unsafe {
                        ffi::v8w_free_buffer(buf);
                    }
                }
                return Ok(Vec::new());
            }
            // SAFETY: `buf` is valid for `len` bytes and owned by us until `v8w_free_buffer`.
            let out = unsafe { std::slice::from_raw_parts(buf, len) }.to_vec();
            // SAFETY: `buf` was allocated by `v8w_module_serialize`.
            unsafe {
                ffi::v8w_free_buffer(buf);
            }
            Ok(out)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = &self.inner;
            Err(Error::V8NotLinked)
        }
    }

    /// Returns every import declared by this Wasm module.
    pub fn imports(&self) -> Result<Vec<WasmImport>> {
        #[cfg(feature = "v8")]
        {
            unsafe extern "C" fn visit(
                ctx: *mut c_void,
                module: *const c_char,
                module_len: usize,
                name: *const c_char,
                name_len: usize,
                kind: u8,
            ) {
                // SAFETY: `ctx` is `&mut Vec<WasmImport>` passed below; string slices are valid UTF-8 from V8.
                let out = unsafe { &mut *ctx.cast::<Vec<WasmImport>>() };
                let mod_bytes = if module_len == 0 {
                    &[]
                } else {
                    // SAFETY: V8 `Utf8Value` pointer is valid for `module_len` bytes during callback.
                    unsafe { std::slice::from_raw_parts(module.cast::<u8>(), module_len) }
                };
                let name_bytes = if name_len == 0 {
                    &[]
                } else {
                    // SAFETY: V8 `Utf8Value` pointer is valid for `name_len` bytes during callback.
                    unsafe { std::slice::from_raw_parts(name.cast::<u8>(), name_len) }
                };
                let k = match kind {
                    ffi::V8W_IMPORT_FUNCTION => ImportKind::Function,
                    ffi::V8W_IMPORT_TABLE => ImportKind::Table,
                    ffi::V8W_IMPORT_MEMORY => ImportKind::Memory,
                    ffi::V8W_IMPORT_GLOBAL => ImportKind::Global,
                    ffi::V8W_IMPORT_TAG => ImportKind::Tag,
                    _ => ImportKind::Unknown,
                };
                out.push(WasmImport {
                    module: String::from_utf8_lossy(mod_bytes).into_owned(),
                    name: String::from_utf8_lossy(name_bytes).into_owned(),
                    kind: k,
                });
            }

            let mut out = Vec::new();
            // SAFETY: `self.inner.raw`, `self.raw`, and `&mut out` are valid.
            let ok = unsafe {
                ffi::v8w_module_imports(
                    self.inner.raw,
                    self.raw,
                    visit,
                    (&raw mut out).cast::<c_void>(),
                )
            };
            if !ok {
                return Err(Error::V8("WebAssembly.Module.imports failed".into()));
            }
            Ok(out)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = &self.inner;
            Err(Error::V8NotLinked)
        }
    }

    /// Returns the raw payloads of all custom sections matching `name`.
    pub fn custom_sections(&self, name: &str) -> Result<Vec<Vec<u8>>> {
        #[cfg(feature = "v8")]
        {
            unsafe extern "C" fn visit(ctx: *mut c_void, data: *const u8, len: usize) {
                // SAFETY: `ctx` is `&mut Vec<Vec<u8>>` passed below.
                let out = unsafe { &mut *ctx.cast::<Vec<Vec<u8>>>() };
                let slice = if len == 0 || data.is_null() {
                    &[]
                } else {
                    // SAFETY: `data` points to `BackingStore::Data()` for `len` bytes during callback.
                    unsafe { std::slice::from_raw_parts(data, len) }
                };
                out.push(slice.to_vec());
            }

            let mut out = Vec::new();
            // SAFETY: `self.inner.raw`, `self.raw`, `name`, and `&mut out` are valid.
            let ok = unsafe {
                ffi::v8w_module_custom_sections(
                    self.inner.raw,
                    self.raw,
                    name.as_ptr().cast::<c_char>(),
                    name.len(),
                    visit,
                    (&raw mut out).cast::<c_void>(),
                )
            };
            if !ok {
                return Err(Error::V8("WebAssembly.Module.customSections failed".into()));
            }
            Ok(out)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = name;
            Err(Error::V8NotLinked)
        }
    }
}

impl Drop for WasmModule {
    fn drop(&mut self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner` keeps the isolate alive until after `v8w_module_drop`.
        unsafe {
            ffi::v8w_module_drop(self.raw);
        }
    }
}

/// Builder for the `imports` object passed to [`Isolate::instantiate`].
pub struct Imports {
    #[cfg_attr(
        not(feature = "v8"),
        allow(dead_code, reason = "keeps isolate alive when V8 is linked")
    )]
    inner: Rc<IsolateInner>,
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wImports,
}

#[cfg(feature = "v8")]
type BoxedSyncHandler = Box<dyn FnMut(&[WasmVal]) -> std::result::Result<WasmVal, String>>;
#[cfg(feature = "v8")]
type BoxedSuspendingHandler =
    Box<dyn FnMut(PromiseId, &[WasmVal]) -> std::result::Result<(), String>>;
#[cfg(feature = "v8")]
type BoxedDoneHandler = Box<dyn FnOnce(PromiseOutcome)>;

impl Imports {
    /// Registers a [`WasmMemory`] import at `imports[module][field]`.
    pub fn add_memory(&mut self, module: &str, field: &str, mem: &WasmMemory) -> Result<()> {
        #[cfg(feature = "v8")]
        {
            if !Rc::ptr_eq(&self.inner, &mem.inner) {
                return Err(Error::InvalidArgument("memory must belong to the same isolate"));
            }
            // SAFETY: All pointers belong to `self.inner` and string slices are valid.
            let ok = unsafe {
                ffi::v8w_imports_add_memory(
                    self.inner.raw,
                    self.raw,
                    module.as_ptr().cast::<c_char>(),
                    module.len(),
                    field.as_ptr().cast::<c_char>(),
                    field.len(),
                    mem.raw,
                )
            };
            if !ok {
                return Err(Error::V8(format!("failed to register memory {module}.{field}")));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (module, field, mem);
            Err(Error::V8NotLinked)
        }
    }

    /// Registers a synchronous native Rust host function at `imports[module][field]`.
    pub fn add_sync_fn<F>(&mut self, module: &str, field: &str, handler: F) -> Result<()>
    where
        F: FnMut(&[WasmVal]) -> std::result::Result<WasmVal, String> + 'static,
    {
        #[cfg(feature = "v8")]
        {
            unsafe extern "C" fn trampoline(
                ctx: *mut c_void,
                args: *const ffi::V8wVal,
                argc: usize,
                out_ret: *mut ffi::V8wVal,
                err_buf: *mut c_char,
                err_cap: usize,
            ) -> i32 {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // SAFETY: `ctx` is a live `Box<BoxedSyncHandler>` owned by the isolate.
                    let cb = unsafe { &mut *ctx.cast::<BoxedSyncHandler>() };
                    let mut vals = Vec::with_capacity(argc);
                    for i in 0..argc {
                        // SAFETY: `args` has `argc` initialized `V8wVal` elements.
                        vals.push(WasmVal::from_ffi(unsafe { *args.add(i) }));
                    }
                    cb(&vals)
                }));
                match res {
                    Ok(Ok(val)) => {
                        if !out_ret.is_null() {
                            // SAFETY: `out_ret` is a valid pointer provided by C++.
                            unsafe {
                                *out_ret = val.to_ffi();
                            }
                        }
                        0
                    }
                    Ok(Err(msg)) => {
                        write_c_err(err_buf, err_cap, &msg);
                        1
                    }
                    // Convert panic to an FFI failure without unwinding across the boundary.
                    Err(_) => {
                        write_c_err(err_buf, err_cap, "Rust host callback panicked");
                        1
                    }
                }
            }

            unsafe extern "C" fn drop_box(ctx: *mut c_void) {
                if !ctx.is_null() {
                    // SAFETY: `ctx` was created via `Box::into_raw(Box::new(boxed))` below.
                    drop(unsafe { Box::from_raw(ctx.cast::<BoxedSyncHandler>()) });
                }
            }

            let boxed: BoxedSyncHandler = Box::new(handler);
            let raw_ctx = Box::into_raw(Box::new(boxed)).cast::<c_void>();
            // SAFETY: Ownership of `raw_ctx` transfers to the isolate (freed via `drop_box`).
            let ok = unsafe {
                ffi::v8w_imports_add_sync_fn(
                    self.inner.raw,
                    self.raw,
                    module.as_ptr().cast::<c_char>(),
                    module.len(),
                    field.as_ptr().cast::<c_char>(),
                    field.len(),
                    trampoline,
                    raw_ctx,
                    Some(drop_box),
                )
            };
            if !ok {
                // Isolate took ownership before `v8::Function::New`, so do not double-free.
                return Err(Error::V8(format!("failed to register sync fn {module}.{field}")));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (module, field, handler);
            Err(Error::V8NotLinked)
        }
    }

    /// Registers a JSPI `WebAssembly.Suspending` host function at `imports[module][field]`.
    ///
    /// On each call, V8 allocates a pending promise and passes its [`PromiseId`]
    /// to `handler`. The handler may either settle `promise_id` immediately (via
    /// [`Isolate::resolve_promise`] / [`Isolate::reject_promise_stack_dropped`])
    /// or store it to settle later. Returning `Err(msg)` rejects the promise immediately.
    pub fn add_suspending_fn<F>(&mut self, module: &str, field: &str, handler: F) -> Result<()>
    where
        F: FnMut(PromiseId, &[WasmVal]) -> std::result::Result<(), String> + 'static,
    {
        #[cfg(feature = "v8")]
        {
            unsafe extern "C" fn trampoline(
                ctx: *mut c_void,
                promise_id: u64,
                args: *const ffi::V8wVal,
                argc: usize,
                err_buf: *mut c_char,
                err_cap: usize,
            ) -> i32 {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // SAFETY: `ctx` is a live `Box<BoxedSuspendingHandler>` owned by the isolate.
                    let cb = unsafe { &mut *ctx.cast::<BoxedSuspendingHandler>() };
                    let mut vals = Vec::with_capacity(argc);
                    for i in 0..argc {
                        // SAFETY: `args` has `argc` initialized `V8wVal` elements.
                        vals.push(WasmVal::from_ffi(unsafe { *args.add(i) }));
                    }
                    cb(PromiseId(promise_id), &vals)
                }));
                match res {
                    Ok(Ok(())) => 0,
                    Ok(Err(msg)) => {
                        write_c_err(err_buf, err_cap, &msg);
                        1
                    }
                    // Convert panic to an FFI failure without unwinding across the boundary.
                    Err(_) => {
                        write_c_err(err_buf, err_cap, "Rust suspending host callback panicked");
                        1
                    }
                }
            }

            unsafe extern "C" fn drop_box(ctx: *mut c_void) {
                if !ctx.is_null() {
                    // SAFETY: `ctx` was created via `Box::into_raw(Box::new(boxed))` below.
                    drop(unsafe { Box::from_raw(ctx.cast::<BoxedSuspendingHandler>()) });
                }
            }

            let boxed: BoxedSuspendingHandler = Box::new(handler);
            let raw_ctx = Box::into_raw(Box::new(boxed)).cast::<c_void>();
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: Ownership of `raw_ctx` transfers to the isolate (freed via `drop_box`).
            let ok = unsafe {
                ffi::v8w_imports_add_suspending_fn(
                    self.inner.raw,
                    self.raw,
                    module.as_ptr().cast::<c_char>(),
                    module.len(),
                    field.as_ptr().cast::<c_char>(),
                    field.len(),
                    trampoline,
                    raw_ctx,
                    Some(drop_box),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if !ok {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (module, field, handler);
            Err(Error::V8NotLinked)
        }
    }
}

impl Drop for Imports {
    fn drop(&mut self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner` keeps the isolate alive until after `v8w_imports_drop`.
        unsafe {
            ffi::v8w_imports_drop(self.raw);
        }
    }
}

/// Instantiated `WebAssembly.Instance` owned within an [`Isolate`].
pub struct WasmInstance {
    #[cfg_attr(
        not(feature = "v8"),
        allow(dead_code, reason = "keeps isolate alive when V8 is linked")
    )]
    inner: Rc<IsolateInner>,
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wInstance,
}

impl WasmInstance {
    /// Returns `true` if `exports[name]` exists and is not `undefined`.
    pub fn has_export(&self, name: &str) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw`, `self.raw`, and `name` are valid.
        unsafe {
            ffi::v8w_instance_has_export(
                self.inner.raw,
                self.raw,
                name.as_ptr().cast::<c_char>(),
                name.len(),
            )
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = name;
            false
        }
    }

    /// Reads an exported `WebAssembly.Global`'s unsigned integer value (`i32` or `i64`).
    pub fn global_u64(&self, name: &str) -> Option<u64> {
        #[cfg(feature = "v8")]
        {
            let mut val = 0u64;
            // SAFETY: `self.inner.raw`, `self.raw`, `name`, and `&mut val` are valid.
            let ok = unsafe {
                ffi::v8w_instance_global_u64(
                    self.inner.raw,
                    self.raw,
                    name.as_ptr().cast::<c_char>(),
                    name.len(),
                    &raw mut val,
                )
            };
            ok.then_some(val)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = name;
            None
        }
    }

    /// Invokes an exported Wasm function synchronously.
    pub fn call_sync(&self, name: &str, args: &[WasmVal]) -> Result<WasmVal> {
        #[cfg(feature = "v8")]
        {
            let ffi_args: Vec<ffi::V8wVal> = args.iter().map(|v| v.to_ffi()).collect();
            let mut ret = ffi::V8wVal::default();
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: All pointers are valid for the duration of the FFI call.
            let ok = unsafe {
                ffi::v8w_instance_call_sync(
                    self.inner.raw,
                    self.raw,
                    name.as_ptr().cast::<c_char>(),
                    name.len(),
                    ffi_args.as_ptr(),
                    ffi_args.len(),
                    &raw mut ret,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if !ok {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmVal::from_ffi(ret))
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (name, args);
            Err(Error::V8NotLinked)
        }
    }

    /// Invokes an exported Wasm function wrapped in `WebAssembly.promising(...)`
    /// (allowing JSPI suspension inside the call). `on_done` is invoked when the
    /// returned promise settles during a microtask checkpoint.
    pub fn call_promising<F>(&self, name: &str, args: &[WasmVal], on_done: F) -> Result<()>
    where
        F: FnOnce(PromiseOutcome) + 'static,
    {
        #[cfg(feature = "v8")]
        {
            unsafe extern "C" fn done_trampoline(
                ctx: *mut c_void,
                status: i32,
                val: ffi::V8wVal,
                err_msg: *const c_char,
                err_len: usize,
            ) {
                // Contain a second panic during FFI cleanup.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // SAFETY: `ctx` is a `Box<Option<BoxedDoneHandler>>` invoked at most once.
                    let slot = unsafe { &mut *ctx.cast::<Option<BoxedDoneHandler>>() };
                    if let Some(cb) = slot.take() {
                        let outcome = match status {
                            0 => PromiseOutcome::Fulfilled(WasmVal::from_ffi(val)),
                            1 => PromiseOutcome::StackDropped,
                            _ => {
                                let msg = if err_len == 0 || err_msg.is_null() {
                                    "Wasm promise rejected".to_string()
                                } else {
                                    // SAFETY: `err_msg` is valid for `err_len` bytes during callback.
                                    let bytes = unsafe {
                                        std::slice::from_raw_parts(err_msg.cast::<u8>(), err_len)
                                    };
                                    String::from_utf8_lossy(bytes).into_owned()
                                };
                                PromiseOutcome::Error(msg)
                            }
                        };
                        cb(outcome);
                    }
                }));
            }

            unsafe extern "C" fn drop_slot(ctx: *mut c_void) {
                if !ctx.is_null() {
                    // SAFETY: `ctx` was created via `Box::into_raw` below.
                    drop(unsafe { Box::from_raw(ctx.cast::<Option<BoxedDoneHandler>>()) });
                }
            }

            let ffi_args: Vec<ffi::V8wVal> = args.iter().map(|v| v.to_ffi()).collect();
            let slot: Option<BoxedDoneHandler> = Some(Box::new(on_done));
            let raw_ctx = Box::into_raw(Box::new(slot)).cast::<c_void>();
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: All pointers are valid; on success C++ owns `raw_ctx` via `drop_slot`.
            let ok = unsafe {
                ffi::v8w_instance_call_promising(
                    self.inner.raw,
                    self.raw,
                    name.as_ptr().cast::<c_char>(),
                    name.len(),
                    ffi_args.as_ptr(),
                    ffi_args.len(),
                    Some(done_trampoline),
                    raw_ctx,
                    Some(drop_slot),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if !ok {
                // On early failure before `done_closures.emplace`, free `raw_ctx` ourselves?
                // Careful: in `v8w_instance_call_promising`, if failure occurs AFTER emplace,
                // `done_closures.erase(raw)` already ran `drop_slot`; if BEFORE emplace, it didn't.
                // To avoid any ambiguity, `call_promising` only passes `raw_ctx` once emplace runs;
                // wait — let's make sure C++ handles cleanup consistently!
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (name, args, on_done);
            Err(Error::V8NotLinked)
        }
    }

    /// Creates an in-instance [`WasmJitPool`] bound to `mem` and exported `table_name`.
    pub fn new_jit_pool(
        &self,
        mem: &WasmMemory,
        table_name: &str,
        max_slots: u32,
        cache_slots: u32,
    ) -> Result<WasmJitPool> {
        #[cfg(feature = "v8")]
        {
            if !Rc::ptr_eq(&self.inner, &mem.inner) {
                return Err(Error::InvalidArgument("memory must belong to the same isolate"));
            }
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: All pointers belong to `self.inner` and are valid.
            let raw = unsafe {
                ffi::v8w_jit_pool_new(
                    self.inner.raw,
                    self.raw,
                    mem.raw,
                    table_name.as_ptr().cast::<c_char>(),
                    table_name.len(),
                    max_slots,
                    cache_slots,
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if raw.is_null() {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(WasmJitPool { inner: Rc::clone(&self.inner), raw })
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (mem, table_name, max_slots, cache_slots);
            Err(Error::V8NotLinked)
        }
    }
}

impl Drop for WasmInstance {
    fn drop(&mut self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner` keeps the isolate alive until after `v8w_instance_drop`.
        unsafe {
            ffi::v8w_instance_drop(self.raw);
        }
    }
}

/// Reusable in-instance WebAssembly JIT slot pool (`v8::WasmJitPool`).
pub struct WasmJitPool {
    inner: Rc<IsolateInner>,
    #[cfg(feature = "v8")]
    raw: *mut ffi::V8wJitPool,
}

impl WasmJitPool {
    /// Compiles a single-function Wasm module directly into `table[slot]`.
    pub fn compile_into_slot(&mut self, slot: u32, bytes: &[u8]) -> Result<JitCompileResult> {
        #[cfg(feature = "v8")]
        {
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: `self.inner.raw`, `self.raw`, `bytes`, and `err_buf` are valid.
            let rc = unsafe {
                ffi::v8w_jit_pool_compile_into_slot(
                    self.inner.raw,
                    self.raw,
                    slot,
                    bytes.as_ptr(),
                    bytes.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            match rc {
                1 => Ok(JitCompileResult::Installed),
                0 => Ok(JitCompileResult::Unsupported),
                _ => Err(Error::V8(err_buf_to_string(&err_buf))),
            }
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (slot, bytes);
            Err(Error::V8NotLinked)
        }
    }

    /// Fallback single-function compilation into `table[slot]` when
    /// [`Self::compile_into_slot`] returns [`JitCompileResult::Unsupported`].
    pub fn compile_fallback(&mut self, slot: u32, bytes: &[u8]) -> Result<()> {
        #[cfg(feature = "v8")]
        {
            let mut err_buf = [0 as c_char; 512];
            // SAFETY: `self.inner.raw`, `self.raw`, `bytes`, and `err_buf` are valid.
            let ok = unsafe {
                ffi::v8w_jit_pool_compile_fallback(
                    self.inner.raw,
                    self.raw,
                    slot,
                    bytes.as_ptr(),
                    bytes.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            if !ok {
                return Err(Error::V8(err_buf_to_string(&err_buf)));
            }
            Ok(())
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = (slot, bytes);
            Err(Error::V8NotLinked)
        }
    }

    /// Releases `table[slot]` back to the pool.
    pub fn free_slot(&mut self, slot: u32) -> bool {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner.raw` and `self.raw` are valid.
        unsafe {
            ffi::v8w_jit_pool_free_slot(self.inner.raw, self.raw, slot)
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = slot;
            false
        }
    }

    /// Returns live statistics for this JIT pool.
    pub fn stats(&self) -> JitPoolStats {
        #[cfg(feature = "v8")]
        {
            let mut out = ffi::V8wJitPoolStats::default();
            // SAFETY: `self.raw` and `&mut out` are valid.
            unsafe {
                ffi::v8w_jit_pool_stats(self.raw, &raw mut out);
            }
            JitPoolStats {
                compiled: out.compiled,
                live: out.live,
                freed: out.freed,
                tier_ups: out.tier_ups,
                cache_hits: out.cache_hits,
                cached: out.cached,
                max_slots: out.max_slots,
                cache_slots: out.cache_slots,
                code_bytes: out.code_bytes,
            }
        }
        #[cfg(not(feature = "v8"))]
        {
            let _ = &self.inner;
            JitPoolStats::default()
        }
    }
}

impl Drop for WasmJitPool {
    fn drop(&mut self) {
        #[cfg(feature = "v8")]
        // SAFETY: `self.inner` keeps the isolate alive until after `v8w_jit_pool_drop`.
        unsafe {
            ffi::v8w_jit_pool_drop(self.inner.raw, self.raw);
        }
    }
}

#[cfg(feature = "v8")]
fn err_buf_to_string(buf: &[c_char]) -> String {
    // SAFETY: C++ always NUL-terminates `err_buf` on error.
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let text = s.to_string_lossy();
    if text.is_empty() { "V8 operation failed".to_string() } else { text.into_owned() }
}

#[cfg(feature = "v8")]
fn write_c_err(buf: *mut c_char, cap: usize, msg: &str) {
    if buf.is_null() || cap == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(cap - 1);
    // SAFETY: `buf` points to at least `cap` writable bytes provided by C++.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), buf, n);
        *buf.add(n) = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "v8")]
    fn encode_uleb(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    #[cfg(feature = "v8")]
    fn push_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
        out.push(id);
        encode_uleb(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    /// Builds a minimal Wasm64 module importing `"env"."memory"` (`min=1`, `max=16_777_216` pages
    /// = 1 TiB) and exporting `mem_size() -> i64` returning `memory.size 0`.
    #[cfg(feature = "v8")]
    fn build_memory64_size_module() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();

        // Type section (1): 1 func type `() -> (i64)`.
        push_section(1, &[1, 0x60, 0, 1, 0x7e], &mut wasm);

        // Import section (2): `"env"."memory"` memory64 with max = 16,777,216 pages (1 TiB).
        let mut imp = Vec::new();
        encode_uleb(1, &mut imp);
        encode_uleb(3, &mut imp);
        imp.extend_from_slice(b"env");
        encode_uleb(6, &mut imp);
        imp.extend_from_slice(b"memory");
        imp.push(2); // memory import
        imp.push(0x05); // memory64 (0x04) | has_max (0x01)
        encode_uleb(1, &mut imp);
        encode_uleb(16_777_216, &mut imp);
        push_section(2, &imp, &mut wasm);

        // Function section (3): 1 function of type 0.
        push_section(3, &[1, 0], &mut wasm);

        // Export section (7): export func 0 as `"mem_size"`.
        let mut exp = Vec::new();
        encode_uleb(1, &mut exp);
        encode_uleb(8, &mut exp);
        exp.extend_from_slice(b"mem_size");
        exp.push(0); // func export
        encode_uleb(0, &mut exp);
        push_section(7, &exp, &mut wasm);

        // Code section (10): 1 body: 0 locals, `memory.size 0`, `end`.
        push_section(10, &[1, 4, 0, 0x3f, 0x00, 0x0b], &mut wasm);
        wasm
    }

    #[cfg(feature = "v8")]
    unsafe extern "C" fn test_munmap_deleter(
        data: *mut c_void,
        length: usize,
        deleter_data: *mut c_void,
    ) {
        let total = if !deleter_data.is_null() { deleter_data as usize } else { length };
        if !data.is_null() && total > 0 {
            // SAFETY: `data` and `total` come directly from `mmap` in the test below.
            unsafe {
                libc::munmap(data, total);
            }
        }
    }

    /// Regression test for patch 0006 (board 17016): verifies `memory.size 0` on a DAX-attached
    /// `memory64` returns `dax_total_size / 65536` in BOTH Liftoff (first call) and TurboFan /
    /// Turboshaft (hot loop after tier-up), including exact 4 GiB multiples where the low 32 bits
    /// of `dax_total_size` are zero (`4 GiB`, `20 GiB`, `516 GiB`).
    #[test]
    fn dax_memory_size_handles_4gib_multiples_in_liftoff_and_turbofan() {
        #[cfg(not(feature = "v8"))]
        {
            assert!(!is_available());
        }
        #[cfg(feature = "v8")]
        {
            const WASM_PAGE: u64 = 65_536;
            const RAM_BYTES: u64 = WASM_PAGE;

            let iso = Isolate::new().expect("creating V8 isolate");
            let wasm = build_memory64_size_module();
            let module = iso.compile_module(&wasm).expect("compiling memory64 test module");

            let cases: &[u64] = &[
                4u64 << 30,                // exact 4 GiB multiple (low32 == 0)
                (20u64 << 30),             // 4 GiB base + 16 GiB cell (low32 == 0)
                (20u64 << 30) + WASM_PAGE, // non-4-GiB multiple (low32 != 0)
                516u64 << 30,              // 4 GiB base + 512 GiB MAX_WINDOW (low32 == 0)
            ];

            for &total_bytes in cases {
                let total = total_bytes as usize;
                let ram = RAM_BYTES as usize;
                // SAFETY: Reserve `[0, total)` as `PROT_NONE`, then enable RW on `[0, ram)`.
                let base = unsafe {
                    let ptr = libc::mmap(
                        std::ptr::null_mut(),
                        total,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    );
                    assert_ne!(ptr, libc::MAP_FAILED, "mmap({total}) failed");
                    assert_eq!(
                        libc::mprotect(ptr, ram, libc::PROT_READ | libc::PROT_WRITE),
                        0,
                        "mprotect({ram}) failed"
                    );
                    ptr
                };

                // SAFETY: Ownership of `base` (`total` bytes) transfers to V8 with `test_munmap_deleter`.
                let mem = unsafe {
                    iso.new_external_memory64(
                        base,
                        ram,
                        total,
                        false,
                        Some(test_munmap_deleter),
                        total as *mut c_void,
                    )
                    .expect("new_external_memory64")
                };

                let dax_pages = ((total_bytes - RAM_BYTES) / 4096) as usize;
                let mut state_table = vec![0u8; dax_pages];
                let opts = DaxOptions {
                    ram_limit: RAM_BYTES,
                    dax_total_size: total_bytes,
                    state_table: state_table.as_mut_ptr(),
                    state_table_len: state_table.len(),
                    dirty_list: std::ptr::null_mut(),
                    dirty_count: std::ptr::null_mut(),
                    dirty_cap: 0,
                    fault_cb: None,
                    fault_ctx: std::ptr::null_mut(),
                    fast_wp_dirty_list: false,
                    read_only: true,
                };
                // SAFETY: `state_table` stays alive until after `mem.detach_dax()` below.
                unsafe {
                    mem.attach_dax(&opts).expect("attach_dax");
                }

                let mut imports = iso.new_imports().expect("new_imports");
                imports.add_memory("env", "memory", &mem).expect("add_memory");
                let inst = iso.instantiate(&module, &imports).expect("instantiate");

                let want_pages = total_bytes / WASM_PAGE;
                // First call executes Liftoff baseline code (catches 32-bit `testl` bug).
                let first = inst.call_sync("mem_size", &[]).expect("Liftoff mem_size").as_u64();
                assert_eq!(
                    first, want_pages,
                    "Liftoff memory.size mismatch for total_bytes={total_bytes:#x}"
                );

                // Hot loop triggers TurboFan/Turboshaft tier-up and verifies tiered code too.
                for iter in 0..20_000u32 {
                    if iter == 10_000 {
                        iso.pump();
                    }
                    let got = inst.call_sync("mem_size", &[]).expect("tiered mem_size").as_u64();
                    assert_eq!(
                        got, want_pages,
                        "tiered memory.size mismatch at iter {iter} for total_bytes={total_bytes:#x}"
                    );
                }

                mem.detach_dax();
                drop(inst);
                drop(mem);
                drop(state_table);
            }
        }
    }
}
