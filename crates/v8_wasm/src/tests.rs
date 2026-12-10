// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#[cfg(feature = "v8")]
use super::*;

#[cfg(not(feature = "v8"))]
#[test]
fn stub_returns_not_linked_without_v8_feature() {
    assert!(!super::is_available());
    assert!(matches!(super::Isolate::new(), Err(super::Error::V8NotLinked)));
}

#[cfg(feature = "v8")]
mod v8_tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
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

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn wasm_header() -> Vec<u8> {
        vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
    }

    /// Module:
    /// - import env.bias: (i32) -> i32
    /// - export global MAGIC: i64 = 0x11223344
    /// - export fn compute(x: i32) -> i32 { bias(x) + 7 }
    /// - custom section "cladefs_test" = b"hello-v8"
    fn build_sync_test_module() -> Vec<u8> {
        let mut m = wasm_header();

        // Type section (id=1): type 0 = (i32) -> i32
        let mut ty = Vec::new();
        push_uleb(&mut ty, 1);
        ty.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]);
        push_section(&mut m, 1, &ty);

        // Import section (id=2): env.bias func type 0
        let mut imp = Vec::new();
        push_uleb(&mut imp, 1);
        push_str(&mut imp, "env");
        push_str(&mut imp, "bias");
        imp.push(0x00); // func
        push_uleb(&mut imp, 0);
        push_section(&mut m, 2, &imp);

        // Function section (id=3): func 1 has type 0
        push_section(&mut m, 3, &[0x01, 0x00]);

        // Global section (id=6): global 0 = i64 const 0x11223344
        let mut glob = Vec::new();
        push_uleb(&mut glob, 1);
        glob.push(0x7e); // i64
        glob.push(0x00); // const
        glob.push(0x42); // i64.const
        // SLEB128(0x11223344) = [0xc4, 0xe6, 0x88, 0x89, 0x01]
        glob.extend_from_slice(&[0xc4, 0xe6, 0x88, 0x89, 0x01]);
        glob.push(0x0b); // end
        push_section(&mut m, 6, &glob);

        // Export section (id=7): "compute" -> func 1, "MAGIC" -> global 0
        let mut exp = Vec::new();
        push_uleb(&mut exp, 2);
        push_str(&mut exp, "compute");
        exp.push(0x00);
        push_uleb(&mut exp, 1);
        push_str(&mut exp, "MAGIC");
        exp.push(0x03);
        push_uleb(&mut exp, 0);
        push_section(&mut m, 7, &exp);

        // Code section (id=10): local.get 0; call 0; i32.const 7; i32.add; end
        let body = [0x00, 0x20, 0x00, 0x10, 0x00, 0x41, 0x07, 0x6a, 0x0b];
        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, body.len() as u64);
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);

        // Custom section (id=0): "cladefs_test" -> b"hello-v8"
        let mut cs = Vec::new();
        push_str(&mut cs, "cladefs_test");
        cs.extend_from_slice(b"hello-v8");
        push_section(&mut m, 0, &cs);

        m
    }

    /// Memory64 module importing `env.memory` (min 64 pages = 4 MiB, i64) and exporting:
    /// - `load32(addr: i64) -> i32`
    /// - `store32(addr: i64, val: i32)`
    fn build_mem64_dax_module(min_pages: u64) -> Vec<u8> {
        let mut m = wasm_header();

        // Type section:
        // type 0: (i64) -> i32
        // type 1: (i64, i32) -> ()
        let mut ty = Vec::new();
        push_uleb(&mut ty, 2);
        ty.extend_from_slice(&[0x60, 0x01, 0x7e, 0x01, 0x7f]);
        ty.extend_from_slice(&[0x60, 0x02, 0x7e, 0x7f, 0x00]);
        push_section(&mut m, 1, &ty);

        // Import section: env.memory (memory64, flags=0x04 = i64 no max)
        let mut imp = Vec::new();
        push_uleb(&mut imp, 1);
        push_str(&mut imp, "env");
        push_str(&mut imp, "memory");
        imp.push(0x02); // memory
        imp.push(0x04); // memory64, min only
        push_uleb(&mut imp, min_pages);
        push_section(&mut m, 2, &imp);

        // Function section: func 0 = type 0, func 1 = type 1
        push_section(&mut m, 3, &[0x02, 0x00, 0x01]);

        // Export section: "load32" -> 0, "store32" -> 1
        let mut exp = Vec::new();
        push_uleb(&mut exp, 2);
        push_str(&mut exp, "load32");
        exp.push(0x00);
        push_uleb(&mut exp, 0);
        push_str(&mut exp, "store32");
        exp.push(0x00);
        push_uleb(&mut exp, 1);
        push_section(&mut m, 7, &exp);

        // Code section:
        // load32: local.get 0; i32.load align=2 offset=0; end
        let b0 = [0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0b];
        // store32: local.get 0; local.get 1; i32.store align=2 offset=0; end
        let b1 = [0x00, 0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, 0x0b];
        let mut code = Vec::new();
        push_uleb(&mut code, 2);
        push_uleb(&mut code, b0.len() as u64);
        code.extend_from_slice(&b0);
        push_uleb(&mut code, b1.len() as u64);
        code.extend_from_slice(&b1);
        push_section(&mut m, 10, &code);

        m
    }

    /// JSPI test module:
    /// - import host.yield_val: (i64) -> i64
    /// - export fn run(x: i64) -> i64 { yield_val(x) + yield_val(x + 1) }
    fn build_jspi_test_module() -> Vec<u8> {
        let mut m = wasm_header();

        // Type 0: (i64) -> i64
        push_section(&mut m, 1, &[0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e]);

        // Import: host.yield_val func 0
        let mut imp = Vec::new();
        push_uleb(&mut imp, 1);
        push_str(&mut imp, "host");
        push_str(&mut imp, "yield_val");
        imp.push(0x00);
        push_uleb(&mut imp, 0);
        push_section(&mut m, 2, &imp);

        // Func 1: type 0
        push_section(&mut m, 3, &[0x01, 0x00]);

        // Export: "run" -> func 1
        let mut exp = Vec::new();
        push_uleb(&mut exp, 1);
        push_str(&mut exp, "run");
        exp.push(0x00);
        push_uleb(&mut exp, 1);
        push_section(&mut m, 7, &exp);

        // Code: local.get 0; call 0; local.get 0; i64.const 1; i64.add; call 0; i64.add; end
        let body = [
            0x00, // 0 locals
            0x20, 0x00, // local.get 0
            0x10, 0x00, // call 0
            0x20, 0x00, // local.get 0
            0x42, 0x01, // i64.const 1
            0x7c, // i64.add
            0x10, 0x00, // call 0
            0x7c, // i64.add
            0x0b, // end
        ];
        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, body.len() as u64);
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);

        m
    }

    /// Host module for WasmJitPool test:
    /// - import env.memory (memory64, min 1 page)
    /// - table 0: funcref, min 16, max 16, exported as "table"
    /// - export fn call_slot(slot: i32, arg: i32) -> i32 { call_indirect type 0 (arg, slot) }
    fn build_jit_host_module() -> Vec<u8> {
        let mut m = wasm_header();

        // Types:
        // type 0: (i32) -> i32 (callee signature in table)
        // type 1: (i32, i32) -> i32 (call_slot(slot, arg))
        let mut ty = Vec::new();
        push_uleb(&mut ty, 2);
        ty.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]);
        ty.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
        push_section(&mut m, 1, &ty);

        // Import env.memory (memory64, min 1)
        let mut imp = Vec::new();
        push_uleb(&mut imp, 1);
        push_str(&mut imp, "env");
        push_str(&mut imp, "memory");
        imp.push(0x02);
        imp.push(0x04);
        push_uleb(&mut imp, 1);
        push_section(&mut m, 2, &imp);

        // Func 0: type 1
        push_section(&mut m, 3, &[0x01, 0x01]);

        // Table section (id=4): 1 funcref table, flags=0x01 (min+max), min=16, max=16
        push_section(&mut m, 4, &[0x01, 0x70, 0x01, 16, 16]);

        // Export section: "table" -> table 0, "call_slot" -> func 0
        let mut exp = Vec::new();
        push_uleb(&mut exp, 2);
        push_str(&mut exp, "table");
        exp.push(0x01);
        push_uleb(&mut exp, 0);
        push_str(&mut exp, "call_slot");
        exp.push(0x00);
        push_uleb(&mut exp, 0);
        push_section(&mut m, 7, &exp);

        // Code: local.get 1 (arg); local.get 0 (slot); call_indirect type=0 table=0; end
        let body = [0x00, 0x20, 0x01, 0x20, 0x00, 0x11, 0x00, 0x00, 0x0b];
        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, body.len() as u64);
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);

        m
    }

    /// Single-function JIT block module compatible with `WasmJitPool`:
    /// - import env.memory (memory64, min 1)
    /// - import env.table (funcref, min 1)
    /// - export fn f(arg: i32) -> i32 { arg + 41 }
    fn build_jit_block_module() -> Vec<u8> {
        let mut m = wasm_header();

        // Type 0: (i32) -> i32
        push_section(&mut m, 1, &[0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]);

        // Imports: env.memory (memory64, min 1), env.table (funcref, min 1)
        let mut imp = Vec::new();
        push_uleb(&mut imp, 2);
        push_str(&mut imp, "env");
        push_str(&mut imp, "memory");
        imp.push(0x02);
        imp.push(0x04);
        push_uleb(&mut imp, 1);
        push_str(&mut imp, "env");
        push_str(&mut imp, "table");
        imp.push(0x01); // table
        imp.push(0x70); // funcref
        imp.push(0x00); // min only
        push_uleb(&mut imp, 1);
        push_section(&mut m, 2, &imp);

        // Func 0: type 0
        push_section(&mut m, 3, &[0x01, 0x00]);

        // Export "f" -> func 0
        let mut exp = Vec::new();
        push_uleb(&mut exp, 1);
        push_str(&mut exp, "f");
        exp.push(0x00);
        push_uleb(&mut exp, 0);
        push_section(&mut m, 7, &exp);

        // Code: local.get 0; i32.const 41; i32.add; end
        let body = [0x00, 0x20, 0x00, 0x41, 41, 0x6a, 0x0b];
        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, body.len() as u64);
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);

        m
    }

    #[test]
    fn compile_introspect_and_call_sync() {
        assert!(is_available());
        let iso = Isolate::new().expect("Isolate::new");
        let bytes = build_sync_test_module();
        assert!(iso.validate_module(&bytes));
        assert!(!iso.validate_module(&[0x00, 0x01, 0x02]));

        let module = iso.compile_module(&bytes).expect("compile");
        let imports_list = module.imports().expect("imports");
        assert_eq!(
            imports_list,
            vec![WasmImport {
                module: "env".into(),
                name: "bias".into(),
                kind: ImportKind::Function,
            }]
        );
        let sections = module.custom_sections("cladefs_test").expect("customSections");
        assert_eq!(sections, vec![b"hello-v8".to_vec()]);

        let mut imports = iso.new_imports().expect("new_imports");
        imports
            .add_sync_fn("env", "bias", |args| {
                let x = args.first().copied().unwrap_or(WasmVal::Void).as_i32();
                Ok(WasmVal::I32(x * 10))
            })
            .expect("add_sync_fn");

        let inst = iso.instantiate(&module, &imports).expect("instantiate");
        assert!(inst.has_export("compute"));
        assert!(!inst.has_export("nonexistent"));
        assert_eq!(inst.global_u64("MAGIC"), Some(0x1122_3344));

        let ret = inst.call_sync("compute", &[WasmVal::I32(5)]).expect("call_sync");
        assert_eq!(ret.as_i32(), 57);
    }

    #[test]
    fn external_memory64_dax_fault_fast_wp_commit_and_ro() {
        const PAGE: usize = 4096;
        const RAM_LIMIT: usize = 2 * 1024 * 1024;
        const DAX_LEN: usize = 2 * 1024 * 1024;
        const TOTAL: usize = RAM_LIMIT + DAX_LEN;
        const DAX_PAGES: usize = DAX_LEN / PAGE;

        let iso = Isolate::new().expect("Isolate::new");

        // SAFETY: Anonymous private reservation of 4 MiB with PROT_NONE, then RW for RAM prefix.
        let base = unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                TOTAL,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(ptr, libc::MAP_FAILED, "mmap failed");
            assert_eq!(
                libc::mprotect(ptr, RAM_LIMIT, libc::PROT_READ | libc::PROT_WRITE),
                0,
                "mprotect RAM prefix failed"
            );
            ptr
        };

        unsafe extern "C" fn munmap_deleter(
            data: *mut c_void,
            length: usize,
            _deleter_data: *mut c_void,
        ) {
            if !data.is_null() && length > 0 {
                // SAFETY: `data`/`length` came from our `mmap` reservation above.
                unsafe {
                    libc::munmap(data, length);
                }
            }
        }

        // SAFETY: `base` is a valid `TOTAL`-byte reservation owned by V8 via `munmap_deleter`.
        let mem = unsafe {
            iso.new_external_memory64(
                base,
                TOTAL,
                TOTAL,
                false,
                Some(munmap_deleter),
                std::ptr::null_mut(),
            )
            .expect("new_external_memory64")
        };

        let span = mem.span();
        assert_eq!(span.data, base.cast::<u8>());
        assert_eq!(span.byte_length, TOTAL);
        assert!(span.is_memory64);

        struct FaultState {
            base: *mut u8,
            state_table: Vec<u8>,
            faults: AtomicU32,
        }

        let mut fault_state = Box::new(FaultState {
            base: base.cast::<u8>(),
            state_table: vec![0u8; DAX_PAGES],
            faults: AtomicU32::new(0),
        });
        let mut dirty_list = vec![0u32; DAX_PAGES];
        let dirty_count = AtomicU32::new(0);

        unsafe extern "C" fn on_fault(
            ctx: *mut c_void,
            dax_offset: u64,
            _access_size: u32,
            _is_write: bool,
        ) {
            // SAFETY: `ctx` is `&mut FaultState` live for the duration of DAX attachment.
            let st = unsafe { &mut *ctx.cast::<FaultState>() };
            let pfn = (dax_offset as usize) / PAGE;
            assert!(pfn < DAX_PAGES);
            st.faults.fetch_add(1, Ordering::Relaxed);
            // SAFETY: Map the faulted DAX page RW and populate initial sentinel data.
            unsafe {
                let page_ptr = st.base.add(RAM_LIMIT + pfn * PAGE);
                assert_eq!(
                    libc::mprotect(
                        page_ptr.cast::<c_void>(),
                        PAGE,
                        libc::PROT_READ | libc::PROT_WRITE,
                    ),
                    0
                );
                let magic: u32 = 0x1234_5678;
                std::ptr::copy_nonoverlapping(magic.to_le_bytes().as_ptr(), page_ptr, 4);
            }
            st.state_table[pfn] = 1; // clean
        }

        let opts = DaxOptions {
            ram_limit: RAM_LIMIT as u64,
            dax_total_size: TOTAL as u64,
            state_table: fault_state.state_table.as_mut_ptr(),
            state_table_len: fault_state.state_table.len(),
            dirty_list: dirty_list.as_mut_ptr(),
            dirty_count: dirty_count.as_ptr(),
            dirty_cap: dirty_list.len() as u32,
            fault_cb: Some(on_fault),
            fault_ctx: (&raw mut *fault_state).cast::<c_void>(),
            fast_wp_dirty_list: true,
            read_only: false,
        };
        // SAFETY: `fault_state`, `dirty_list`, and `dirty_count` outlive `detach_dax`.
        unsafe {
            mem.attach_dax(&opts).expect("attach_dax");
        }

        let module = iso
            .compile_module(&build_mem64_dax_module((TOTAL / 65536) as u64))
            .expect("compile mem64");
        let mut imports = iso.new_imports().expect("new_imports");
        imports.add_memory("env", "memory", &mem).expect("add_memory");
        let inst = iso.instantiate(&module, &imports).expect("instantiate");

        // 1. Read from unmapped DAX page 0 -> missing fault populates 0x1234_5678, state -> 1.
        let v = inst.call_sync("load32", &[WasmVal::I64(RAM_LIMIT as i64)]).expect("load32");
        assert_eq!(v.as_u32(), 0x1234_5678);
        assert_eq!(fault_state.faults.load(Ordering::Relaxed), 1);
        assert_eq!(fault_state.state_table[0], 1);
        assert_eq!(mem.dax_dirty_count(), 0);

        // 2. Write to clean DAX page 0 -> inline fast WP (1 -> 2), no extra fault_cb call!
        inst.call_sync(
            "store32",
            &[WasmVal::I64(RAM_LIMIT as i64), WasmVal::I32(0xCAFE_BABEu32 as i32)],
        )
        .expect("store32");
        assert_eq!(fault_state.faults.load(Ordering::Relaxed), 1);
        assert_eq!(fault_state.state_table[0], 2);
        assert_eq!(mem.dax_dirty_count(), 1);
        assert_eq!(dirty_list[0], 0);

        // Read back written value.
        let v2 = inst
            .call_sync("load32", &[WasmVal::I64(RAM_LIMIT as i64)])
            .expect("load32 after write");
        assert_eq!(v2.as_u32(), 0xCAFE_BABE);

        // 3. BeginDaxCommit rearms state 2 -> 1 and returns PFN 0.
        let mut rearmed = [u32::MAX; 16];
        let count = mem.begin_dax_commit(&mut rearmed);
        assert_eq!(count, 1);
        assert_eq!(rearmed[0], 0);
        assert_eq!(fault_state.state_table[0], 1);
        assert_eq!(mem.dax_dirty_count(), 0);
        mem.end_dax_commit();

        // 4. Re-attach read_only = true: reads succeed, writes trap!
        let mut ro_opts = opts;
        ro_opts.read_only = true;
        // SAFETY: Backing tables are still live until `detach_dax` below.
        unsafe {
            mem.attach_dax(&ro_opts).expect("re-attach read_only");
        }
        let v3 = inst.call_sync("load32", &[WasmVal::I64(RAM_LIMIT as i64)]).expect("ro load32");
        assert_eq!(v3.as_u32(), 0xCAFE_BABE);
        let write_err =
            inst.call_sync("store32", &[WasmVal::I64(RAM_LIMIT as i64), WasmVal::I32(0x1111_2222)]);
        assert!(write_err.is_err(), "read_only DAX write must trap");

        mem.detach_dax();
        drop(inst);
        drop(imports);
        drop(module);
        drop(mem);
        iso.gc();
    }

    #[test]
    fn jspi_suspend_resume_and_stack_drop() {
        let iso = Isolate::new().expect("Isolate::new");
        let module = iso.compile_module(&build_jspi_test_module()).expect("compile jspi");

        let pending: Rc<RefCell<VecDeque<(PromiseId, i64)>>> =
            Rc::new(RefCell::new(VecDeque::new()));
        let pending_cb = Rc::clone(&pending);

        let mut imports = iso.new_imports().expect("new_imports");
        imports
            .add_suspending_fn("host", "yield_val", move |pid, args| {
                let x = args.first().copied().unwrap_or(WasmVal::Void).as_i64();
                pending_cb.borrow_mut().push_back((pid, x));
                Ok(())
            })
            .expect("add_suspending_fn");

        let inst = iso.instantiate(&module, &imports).expect("instantiate");

        // 1. Suspend twice, resume both, verify final fulfilled sum.
        let outcome: Rc<RefCell<Option<PromiseOutcome>>> = Rc::new(RefCell::new(None));
        let outcome_cb = Rc::clone(&outcome);
        inst.call_promising("run", &[WasmVal::I64(10)], move |res| {
            *outcome_cb.borrow_mut() = Some(res);
        })
        .expect("call_promising");
        iso.perform_microtask_checkpoint();

        let (p1, a1) = pending.borrow_mut().pop_front().expect("first suspend");
        assert_eq!(a1, 10);
        assert!(outcome.borrow().is_none());

        assert!(iso.resolve_promise(p1, WasmVal::I64(100)));
        iso.perform_microtask_checkpoint();

        let (p2, a2) = pending.borrow_mut().pop_front().expect("second suspend");
        assert_eq!(a2, 11);
        assert!(outcome.borrow().is_none());

        assert!(iso.resolve_promise(p2, WasmVal::I64(200)));
        iso.perform_microtask_checkpoint();

        assert_eq!(outcome.borrow().as_ref(), Some(&PromiseOutcome::Fulfilled(WasmVal::I64(300))));

        // 2. Reject with STACK_DROPPED sentinel -> clean StackDropped outcome.
        let drop_outcome: Rc<RefCell<Option<PromiseOutcome>>> = Rc::new(RefCell::new(None));
        let drop_outcome_cb = Rc::clone(&drop_outcome);
        inst.call_promising("run", &[WasmVal::I64(7)], move |res| {
            *drop_outcome_cb.borrow_mut() = Some(res);
        })
        .expect("call_promising 2");
        iso.perform_microtask_checkpoint();

        let (p3, a3) = pending.borrow_mut().pop_front().expect("third suspend");
        assert_eq!(a3, 7);
        assert!(iso.reject_promise_stack_dropped(p3));
        iso.perform_microtask_checkpoint();

        assert_eq!(drop_outcome.borrow().as_ref(), Some(&PromiseOutcome::StackDropped));
    }

    #[test]
    fn wasm_jit_pool_compile_call_and_free() {
        let iso = Isolate::new().expect("Isolate::new");
        let mem = iso.new_memory(1, 16, true, false).expect("new_memory");
        let host_mod = iso.compile_module(&build_jit_host_module()).expect("compile host");
        let mut imports = iso.new_imports().expect("new_imports");
        imports.add_memory("env", "memory", &mem).expect("add_memory");
        let inst = iso.instantiate(&host_mod, &imports).expect("instantiate");

        let mut pool = inst.new_jit_pool(&mem, "table", 16, 4).expect("new_jit_pool");
        let block = build_jit_block_module();
        match pool.compile_into_slot(3, &block).expect("compile_into_slot") {
            JitCompileResult::Installed => {
                assert!(pool.stats().compiled >= 1);
            }
            JitCompileResult::Unsupported => {
                pool.compile_fallback(3, &block).expect("compile_fallback");
            }
        }

        let res =
            inst.call_sync("call_slot", &[WasmVal::I32(3), WasmVal::I32(1)]).expect("call_slot");
        assert_eq!(res.as_i32(), 42);

        let _ = pool.free_slot(3);
    }

    #[test]
    fn dax_prot_none_hole_traps_cleanly_without_segfault() {
        const PAGE: usize = 4096;
        const RAM_LIMIT: usize = 64 * 1024;
        const HOLE_LEN: usize = 64 * 1024;
        const PHYS_BASE: usize = RAM_LIMIT + HOLE_LEN;
        const DAX_LEN: usize = 64 * 1024;
        const TOTAL: usize = PHYS_BASE + DAX_LEN;
        const STATE_PAGES: usize = (TOTAL - RAM_LIMIT) / PAGE;

        let iso = Isolate::new().expect("Isolate::new");

        // SAFETY: Reserve `TOTAL` bytes `PROT_NONE`, then make ONLY `[0, RAM_LIMIT)` RW.
        // `[RAM_LIMIT, PHYS_BASE)` remains `PROT_NONE` (the hole).
        let base = unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                TOTAL,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(ptr, libc::MAP_FAILED, "mmap failed");
            assert_eq!(
                libc::mprotect(ptr, RAM_LIMIT, libc::PROT_READ | libc::PROT_WRITE),
                0,
                "mprotect RAM prefix failed"
            );
            ptr
        };

        unsafe extern "C" fn munmap_deleter(
            data: *mut c_void,
            length: usize,
            deleter_data: *mut c_void,
        ) {
            let total = if !deleter_data.is_null() { deleter_data as usize } else { length };
            if !data.is_null() && total > 0 {
                // SAFETY: `data`/`total` came from our `mmap` reservation above.
                unsafe {
                    libc::munmap(data, total);
                }
            }
        }

        // SAFETY: Expose only `RAM_LIMIT` as `byte_length`, with `TOTAL` as `max_byte_length`.
        let mem = unsafe {
            iso.new_external_memory64(
                base,
                RAM_LIMIT,
                TOTAL,
                false,
                Some(munmap_deleter),
                TOTAL as *mut c_void,
            )
            .expect("new_external_memory64")
        };

        let span = mem.span();
        assert_eq!(span.byte_length, RAM_LIMIT);
        assert_eq!(span.byte_capacity, TOTAL);

        let mut state_table = vec![0u8; STATE_PAGES];
        let mut dirty_list = vec![0u32; 64];
        let mut dirty_count = 0u32;

        struct HoleCtx {
            base: *mut u8,
            state_table: *mut u8,
            hole_faults: AtomicU32,
            dax_faults: AtomicU32,
        }
        let ctx = Box::new(HoleCtx {
            base: base.cast::<u8>(),
            state_table: state_table.as_mut_ptr(),
            hole_faults: AtomicU32::new(0),
            dax_faults: AtomicU32::new(0),
        });

        unsafe extern "C" fn hole_fault_cb(
            raw: *mut c_void,
            dax_offset: u64,
            _access_size: u32,
            _is_write: bool,
        ) {
            // SAFETY: `raw` is `&HoleCtx`, valid until `mem.detach_dax()`.
            let c = unsafe { &*raw.cast::<HoleCtx>() };
            let lin = RAM_LIMIT as u64 + dax_offset;
            if lin < PHYS_BASE as u64 {
                // Leave state_table[pfn] == 0 so V8 traps cleanly with OOB instead of touching PROT_NONE.
                c.hole_faults.fetch_add(1, Ordering::Relaxed);
                return;
            }
            c.dax_faults.fetch_add(1, Ordering::Relaxed);
            let pfn = (dax_offset as usize) / PAGE;
            let page_off = lin as usize & !(PAGE - 1);
            // SAFETY: Map the real DAX page RW and mark state_table clean (1).
            unsafe {
                let rc = libc::mprotect(
                    c.base.add(page_off).cast::<c_void>(),
                    PAGE,
                    libc::PROT_READ | libc::PROT_WRITE,
                );
                assert_eq!(rc, 0, "mprotect DAX page failed");
                std::ptr::write_bytes(c.base.add(page_off), 0xAB, PAGE);
                std::ptr::write_volatile(c.state_table.add(pfn), 1);
            }
        }

        let opts = DaxOptions {
            ram_limit: RAM_LIMIT as u64,
            dax_total_size: TOTAL as u64,
            state_table: state_table.as_mut_ptr(),
            state_table_len: state_table.len(),
            dirty_list: dirty_list.as_mut_ptr(),
            dirty_count: &raw mut dirty_count,
            dirty_cap: dirty_list.len() as u32,
            fault_cb: Some(hole_fault_cb),
            fault_ctx: (&raw const *ctx).cast_mut().cast::<c_void>(),
            fast_wp_dirty_list: true,
            read_only: false,
        };

        let module = iso
            .compile_module(&build_mem64_dax_module((RAM_LIMIT / 65536) as u64))
            .expect("compile dax module");
        let mut imports = iso.new_imports().expect("new_imports");
        imports.add_memory("env", "memory", &mem).expect("add_memory");
        let inst = iso.instantiate(&module, &imports).expect("instantiate");

        // SAFETY: Backing tables and `ctx` stay alive until `mem.detach_dax()`.
        unsafe {
            mem.attach_dax(&opts).expect("attach_dax");
        }

        // 1. RAM fast path works.
        inst.call_sync("store32", &[WasmVal::I64(0), WasmVal::I32(0x1234)]).expect("RAM store32");
        assert_eq!(
            inst.call_sync("load32", &[WasmVal::I64(0)]).expect("RAM load32").as_i32(),
            0x1234
        );

        // 2. Accessing the PROT_NONE hole `[RAM_LIMIT, PHYS_BASE)` MUST trap cleanly (no SIGSEGV).
        assert!(
            inst.call_sync("load32", &[WasmVal::I64(RAM_LIMIT as i64)]).is_err(),
            "read into PROT_NONE hole must trap cleanly"
        );
        assert!(
            inst.call_sync("store32", &[WasmVal::I64(RAM_LIMIT as i64), WasmVal::I32(1)]).is_err(),
            "write into PROT_NONE hole must trap cleanly"
        );
        assert!(ctx.hole_faults.load(Ordering::Relaxed) >= 2);

        // 3. Real DAX window `[PHYS_BASE, TOTAL)` faults in cleanly.
        let v = inst.call_sync("load32", &[WasmVal::I64(PHYS_BASE as i64)]).expect("DAX load32");
        assert_eq!(v.as_u32(), 0xABAB_ABAB);
        assert_eq!(ctx.dax_faults.load(Ordering::Relaxed), 1);

        mem.detach_dax();
    }

    #[test]
    fn module_serialize_and_deserialize_with_corrupt_fallback() {
        assert!(!v8_version().is_empty());
        assert_ne!(v8_version(), "stub");

        let wire = build_sync_test_module();
        let iso1 = Isolate::new().expect("isolate 1");
        let mod1 = iso1.compile_module(&wire).expect("compile");
        let mut imp1 = iso1.new_imports().expect("imports");
        imp1.add_sync_fn("env", "bias", |args| Ok(WasmVal::I32(args[0].as_i32() + 1)))
            .expect("add_sync_fn");
        let inst1 = iso1.instantiate(&mod1, &imp1).expect("instantiate 1");
        // Exercise `compute` so V8 compiles the function before serializing.
        for i in 0..256 {
            let r = inst1.call_sync("compute", &[WasmVal::I32(i)]).expect("call 1");
            assert_eq!(r.as_i32(), i + 8);
        }
        let serialized = mod1.serialize().expect("serialize");

        // Fresh isolate: deserialize_or_compile must succeed whether V8 serialized TurboFan code
        // or returned an empty buffer for a tiny Liftoff-only module.
        let iso2 = Isolate::new().expect("isolate 2");
        let (mod2, _used_cache) =
            iso2.deserialize_or_compile_module(&wire, &serialized).expect("deserialize_or_compile");
        let mut imp2 = iso2.new_imports().expect("imports 2");
        imp2.add_sync_fn("env", "bias", |args| Ok(WasmVal::I32(args[0].as_i32() + 2)))
            .expect("add_sync_fn 2");
        let inst2 = iso2.instantiate(&mod2, &imp2).expect("instantiate 2");
        assert_eq!(inst2.call_sync("compute", &[WasmVal::I32(10)]).expect("call 2").as_i32(), 19);

        // Corrupt cached bytes must fall back cleanly to compiling `wire` (`used_cache == false`).
        let (mod3, used_corrupt) = iso2
            .deserialize_or_compile_module(&wire, b"corrupt-v8-wasm-cache-bytes")
            .expect("corrupt fallback");
        assert!(!used_corrupt);
        let inst3 = iso2.instantiate(&mod3, &imp2).expect("instantiate 3");
        assert_eq!(inst3.call_sync("compute", &[WasmVal::I32(5)]).expect("call 3").as_i32(), 14);
    }
}
