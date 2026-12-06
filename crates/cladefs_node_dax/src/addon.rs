// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! N-API v8 module registration and exported bindings for `cladefs_node_dax`.

use crate::daemon::{
    self, DiskBackend, LocalDaemonOptions, create_disk_cell_with_socket,
    fork_disk_cell_with_socket, import_disk_cell, open_disk_cell_with_socket,
};
use crate::dax::{
    AttachConfig, DaxAttachment, external_memory_deleter, registered_external_memory_ram_limit,
    reserve_external_memory64,
};
use crate::dax_ffi::{
    NapiEnv, NapiValue, NodeWasmMemorySpan, node_wasm_dax_attach, node_wasm_dax_begin_commit,
    node_wasm_dax_create_external_memory64, node_wasm_dax_detach, node_wasm_dax_end_commit,
    node_wasm_dax_get_span, node_wasm_dax_quiesce,
};
use crate::napi::{
    Env, NAPI_VERSION, NapiCallbackInfo, NapiRef, NapiStatus, NapiTypeTag, napi_create_reference,
    napi_delete_reference, napi_get_reference_value, wrap_callback,
};
use anyhow::{Context, Result, bail, ensure};
use cladefs_core::host_cell::DEFAULT_TENANT;
use cladefs_core::{CellId, CellVersion};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

/// Unique 128-bit N-API type tag identifying `DiskHandle` externals created by this addon.
const DISK_HANDLE_TYPE_TAG: NapiTypeTag =
    NapiTypeTag { lower: 0x636c_6164_6566_7364, upper: 0x4441_5868_616e_646c };

/// Native disk object wrapped inside a JS N-API external.
struct DiskHandle {
    backend: Option<Arc<DiskBackend>>,
    attachment: Option<AttachedMemory>,
    read_only: bool,
    closed: bool,
}

struct AttachedMemory {
    memory_ref: NapiRef,
    dax: Arc<DaxAttachment>,
    is_shared: bool,
}

impl AttachedMemory {
    fn get_memory_value(&self, env: Env) -> Result<NapiValue> {
        let mut mem = ptr::null_mut();
        // SAFETY: `memory_ref` is a valid strong reference while attached.
        let status = unsafe { napi_get_reference_value(env.0, self.memory_ref, &mut mem) };
        Env::check(status, "napi_get_reference_value(memory)")?;
        ensure!(!mem.is_null(), "attached WebAssembly.Memory reference is empty");
        Ok(mem)
    }
}

impl DiskHandle {
    fn detach_in_env(&mut self, env: Env) {
        if let Some(attached) = self.attachment.take() {
            let mut mem = ptr::null_mut();
            // SAFETY: `memory_ref` is a valid N-API reference created during `attachMemory`.
            let status = unsafe { napi_get_reference_value(env.0, attached.memory_ref, &mut mem) };
            if status == NapiStatus::Ok && !mem.is_null() {
                // SAFETY: Detaches V8 DAX hooks BEFORE revoking mappings and dropping
                // `attached.dax` (state_table, dirty_list, dirty_count, fault_ctx).
                unsafe {
                    node_wasm_dax_detach(env.0, mem);
                }
            }
            // Revoke all shared arena mappings (`PROT_NONE`), synchronously drain external
            // `cladefsd` receiver callbacks, and drop pins BEFORE releasing our strong reference
            // to `memory`.
            attached.dax.revoke_window();
            // SAFETY: Releases our strong N-API reference to the `WebAssembly.Memory`.
            unsafe {
                let _ = napi_delete_reference(env.0, attached.memory_ref);
            }
            drop(attached.dax);
        }
    }

    fn commit_in_env(&mut self, env: Env) -> Result<u64> {
        ensure!(!self.closed, "disk handle is closed");
        if let Some(attached) = self.attachment.as_ref() {
            let mem = attached.get_memory_value(env)?;
            // SAFETY: `commit_in_env` runs synchronously on the owning V8 isolate's JS thread, so
            // no Wasm stores execute on an unshared `WebAssembly.Memory` during the snapshot copy
            // (and shared memories use relaxed byte-wide atomic loads + `begin_commit`/`end_commit`).
            unsafe {
                attached.dax.commit_with_snapshot_and_quiesce(
                    |out_pfns| {
                        // SAFETY: `env.0` and `mem` are valid; `out_pfns` has capacity `out_pfns.len()`.
                        node_wasm_dax_begin_commit(
                            env.0,
                            mem,
                            if out_pfns.is_empty() {
                                ptr::null_mut()
                            } else {
                                out_pfns.as_mut_ptr()
                            },
                            out_pfns.len(),
                        )
                    },
                    || {
                        // SAFETY: Resumes clean->dirty promotions paused by `node_wasm_dax_begin_commit`.
                        node_wasm_dax_end_commit(env.0, mem);
                    },
                    || {
                        if attached.is_shared {
                            // SAFETY: Drains in-flight shared-memory Wasm readers before installing
                            // `PROT_NONE` during budget-driven reclaim.
                            node_wasm_dax_quiesce(env.0, mem);
                        }
                    },
                )
            }
        } else {
            let backend = self.backend.as_ref().context("disk handle is closed")?;
            backend.blocks().flush().context("flushing unattached BlockDevice")?;
            Ok(0)
        }
    }

    fn close_in_env(&mut self, env: Env, commit_dirty: bool) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        // Flush/commit BOTH attached AND unattached writable handles when requested, and leave
        // the handle open/retryable if commit fails (never detaching or dropping the writeback
        // batch on error).
        if commit_dirty && !self.read_only {
            self.commit_in_env(env)?;
        }
        self.detach_in_env(env);
        let close_res =
            if let Some(backend) = self.backend.take() { backend.close() } else { Ok(()) };
        self.closed = true;
        close_res
    }
}

unsafe extern "C" fn finalize_disk_handle(
    env: NapiEnv,
    finalize_data: *mut c_void,
    _finalize_hint: *mut c_void,
) {
    if finalize_data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `finalize_data` was created via `Box::into_raw(Box::new(DiskHandle { .. }))`.
        let mut handle = unsafe { Box::from_raw(finalize_data.cast::<DiskHandle>()) };
        handle.detach_in_env(Env(env));
        if !handle.closed {
            if let Some(backend) = handle.backend.take() {
                let _ = backend.close();
            }
            handle.closed = true;
        }
    }));
}

fn cell_id_to_js(env: Env, id: CellId) -> Result<NapiValue> {
    let obj = env.object()?;
    env.set_prop(obj, "tenant", env.bigint_u64(id.tenant)?)?;
    env.set_prop(obj, "cell", env.bigint_u64(id.id)?)?;
    Ok(obj)
}

fn version_to_js(env: Env, ver: CellVersion) -> Result<NapiValue> {
    let obj = env.object()?;
    env.set_prop(obj, "tenant", env.bigint_u64(ver.tenant)?)?;
    env.set_prop(obj, "cell", env.bigint_u64(ver.cell)?)?;
    env.set_prop(obj, "version", env.bigint_u64(ver.version)?)?;
    Ok(obj)
}

fn make_disk_external(env: Env, backend: DiskBackend, read_only: bool) -> Result<NapiValue> {
    let handle = Box::new(DiskHandle {
        backend: Some(Arc::new(backend)),
        attachment: None,
        read_only,
        closed: false,
    });
    env.create_tagged_external(handle, Some(finalize_disk_handle), &DISK_HANDLE_TYPE_TAG)
}

fn get_disk_handle_ptr(env: Env, val: NapiValue) -> Result<*mut DiskHandle> {
    env.get_tagged_external_ptr::<DiskHandle>(val, &DISK_HANDLE_TYPE_TAG)
}

/// `startDaemon(options)`
/// Options: `{ dir?, configFile?, memoryBytes?, masterKeyFile?, kmsUrl?, diskHeadroomBytes?, cacheCapBytes? }`
unsafe extern "C" fn js_start_daemon(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(
            argc >= 1 && !env.is_nullish(argv[0])?,
            "startDaemon(options) requires an options object"
        );
        let opts = argv[0];

        if let Some(cfg_val) = env.get_opt_prop(opts, "configFile")? {
            let path = PathBuf::from(env.get_string(cfg_val)?);
            daemon::start_from_file(&path)?;
        } else if let Some(dir_val) = env.get_opt_prop(opts, "dir")? {
            let dir = PathBuf::from(env.get_string(dir_val)?);
            let memory_bytes = match env.get_opt_prop(opts, "memoryBytes")? {
                Some(v) => Some(env.get_u64(v, "memoryBytes")?),
                None => None,
            };
            let master_key_file = match env.get_opt_prop(opts, "masterKeyFile")? {
                Some(v) => Some(PathBuf::from(env.get_string(v)?)),
                None => None,
            };
            let kms_url = match env.get_opt_prop(opts, "kmsUrl")? {
                Some(v) => Some(env.get_string(v)?),
                None => None,
            };
            let disk_headroom_bytes = match env.get_opt_prop(opts, "diskHeadroomBytes")? {
                Some(v) => Some(env.get_u64(v, "diskHeadroomBytes")?),
                None => None,
            };
            let cache_cap_bytes = match env.get_opt_prop(opts, "cacheCapBytes")? {
                Some(v) => Some(env.get_u64(v, "cacheCapBytes")?),
                None => None,
            };
            daemon::start_local(LocalDaemonOptions {
                dir,
                memory_bytes,
                master_key_file,
                kms_url,
                disk_headroom_bytes,
                cache_cap_bytes,
            })?;
        } else {
            bail!("startDaemon(options) requires either options.dir or options.configFile");
        }

        env.boolean(true)
    })
}

/// `stopDaemon(timeoutMs?)`
unsafe extern "C" fn js_stop_daemon(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        let timeout_ms = if argc >= 1 && !env.is_nullish(argv[0])? {
            env.get_u64(argv[0], "timeoutMs")?
        } else {
            30_000
        };
        daemon::stop(Duration::from_millis(timeout_ms))?;
        env.undefined()
    })
}

/// `isDaemonRunning()`
unsafe extern "C" fn js_is_daemon_running(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| env.boolean(daemon::is_running()))
}

/// `serveVmSocket(socketPath)` — exposes the embedded daemon on a VM-process Unix socket.
unsafe extern "C" fn js_serve_vm_socket(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1 && !env.is_nullish(argv[0])?, "serveVmSocket(socketPath) requires 1 arg");
        let path = PathBuf::from(env.get_string(argv[0])?);
        daemon::serve_vm_socket(&path)?;
        env.undefined()
    })
}

/// `connectDaemon(socketPath | { socket })` — connects subsequent disk cell operations to a shared
/// external `cladefsd` Unix socket.
unsafe extern "C" fn js_connect_daemon(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(
            argc >= 1 && !env.is_nullish(argv[0])?,
            "connectDaemon(socket | {{ socket }}) requires a socket path or options object"
        );
        let socket_path = match env.typeof_val(argv[0])? {
            crate::napi::NapiValueType::String => PathBuf::from(env.get_string(argv[0])?),
            crate::napi::NapiValueType::Object => {
                let s = env
                    .get_opt_prop(argv[0], "socket")?
                    .context("connectDaemon({ socket }): options.socket is required")?;
                PathBuf::from(env.get_string(s)?)
            }
            other => bail!("connectDaemon: expected string or {{ socket }}, got {other:?}"),
        };
        daemon::connect_socket(socket_path)?;
        env.boolean(true)
    })
}

/// `disconnectDaemon()` — clears the default external `cladefsd` Unix socket.
unsafe extern "C" fn js_disconnect_daemon(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        daemon::disconnect_socket();
        env.undefined()
    })
}

/// `connectedDaemonSocket() -> string | null`
unsafe extern "C" fn js_connected_daemon_socket(
    env: NapiEnv,
    _info: NapiCallbackInfo,
) -> NapiValue {
    wrap_callback(env, |env| match daemon::connected_socket() {
        Some(path) => env.string(&path.to_string_lossy()),
        None => env.null(),
    })
}

/// `hostPageSize()`
unsafe extern "C" fn js_host_page_size(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| env.u32(cladefs_core::slabs::page_size() as u32))
}

/// `createExternalMemory64(ramBytes, totalBytes, shared?) -> WebAssembly.Memory`
unsafe extern "C" fn js_create_external_memory64(
    env: NapiEnv,
    info: NapiCallbackInfo,
) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<3>(info)?;
        ensure!(
            argc >= 2,
            "createExternalMemory64(ramBytes, totalBytes, shared?) requires 2-3 args"
        );
        let ram_bytes = usize::try_from(env.get_u64(argv[0], "ramBytes")?)
            .context("ramBytes overflows usize")?;
        let total_bytes = usize::try_from(env.get_u64(argv[1], "totalBytes")?)
            .context("totalBytes overflows usize")?;
        let shared =
            if argc >= 3 && !env.is_nullish(argv[2])? { env.get_bool(argv[2])? } else { false };

        let base = reserve_external_memory64(ram_bytes, total_bytes)?;
        let mut out_mem = ptr::null_mut();
        // SAFETY: `base` was reserved with `mmap(total_bytes)` with `[0, ram_bytes)` RW and
        // `[ram_bytes, total_bytes)` `PROT_NONE`. Expose only `ram_bytes` as the ArrayBuffer's
        // ordinary `byte_length` (while `max_byte_length = total_bytes` reserves capacity for the
        // DAX window) so JS TypedArray/DataView views cannot fault on `PROT_NONE` or mutate DAX
        // pages without dirty tracking. `external_memory_deleter` `munmap`s `total_bytes` on GC.
        let ok = unsafe {
            node_wasm_dax_create_external_memory64(
                env.0,
                base.cast::<c_void>(),
                ram_bytes,
                total_bytes,
                shared,
                Some(external_memory_deleter),
                total_bytes as *mut c_void,
                &mut out_mem,
            )
        };
        if !ok || out_mem.is_null() {
            // SAFETY: V8 did not take ownership of `base`, so release it now.
            unsafe {
                external_memory_deleter(
                    base.cast::<c_void>(),
                    total_bytes,
                    total_bytes as *mut c_void,
                );
            }
            bail!(
                "node_wasm_dax_create_external_memory64 failed (ramBytes={ram_bytes}, totalBytes={total_bytes}, shared={shared})"
            );
        }
        Ok(out_mem)
    })
}

/// `createDiskCell({ tenant?, capacity, diskSize, readOnly? }) -> { handle, cellId, diskSize }`
unsafe extern "C" fn js_create_disk_cell(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(
            argc >= 1 && !env.is_nullish(argv[0])?,
            "createDiskCell(options) requires an object"
        );
        let opts = argv[0];
        let tenant = match env.get_opt_prop(opts, "tenant")? {
            Some(v) => env.get_u64(v, "tenant")?,
            None => DEFAULT_TENANT,
        };
        let disk_size = match env.get_opt_prop(opts, "diskSize")? {
            Some(v) => env.get_u64(v, "diskSize")?,
            None => bail!("createDiskCell: options.diskSize is required"),
        };
        let capacity = match env.get_opt_prop(opts, "capacity")? {
            Some(v) => env.get_u64(v, "capacity")?,
            None => disk_size.max(16 << 20),
        };
        let read_only = match env.get_opt_prop(opts, "readOnly")? {
            Some(v) => env.get_bool(v)?,
            None => false,
        };
        let socket = match env.get_opt_prop(opts, "socket")? {
            Some(v) => Some(PathBuf::from(env.get_string(v)?)),
            None => None,
        };

        let backend = create_disk_cell_with_socket(socket.as_deref(), tenant, capacity, disk_size)?;
        let cell_id = backend.cell_id();
        let actual_size = backend.blocks().size()?;
        let handle = make_disk_external(env, backend, read_only)?;

        let out = env.object()?;
        env.set_prop(out, "handle", handle)?;
        env.set_prop(out, "cellId", cell_id_to_js(env, cell_id)?)?;
        env.set_prop(out, "diskSize", env.f64(actual_size as f64)?)?;
        Ok(out)
    })
}

/// `openDiskCell({ tenant?, cell, readOnly? }) -> { handle, cellId, diskSize }`
unsafe extern "C" fn js_open_disk_cell(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1 && !env.is_nullish(argv[0])?, "openDiskCell(options) requires an object");
        let opts = argv[0];
        let tenant = match env.get_opt_prop(opts, "tenant")? {
            Some(v) => env.get_u64(v, "tenant")?,
            None => DEFAULT_TENANT,
        };
        let cell = match env.get_opt_prop(opts, "cell")? {
            Some(v) => env.get_u64(v, "cell")?,
            None => bail!("openDiskCell: options.cell is required"),
        };
        let read_only = match env.get_opt_prop(opts, "readOnly")? {
            Some(v) => env.get_bool(v)?,
            None => false,
        };
        let socket = match env.get_opt_prop(opts, "socket")? {
            Some(v) => Some(PathBuf::from(env.get_string(v)?)),
            None => None,
        };

        let backend =
            open_disk_cell_with_socket(socket.as_deref(), CellId { tenant, id: cell }, read_only)?;
        let cell_id = backend.cell_id();
        let actual_size = backend.blocks().size()?;
        let handle = make_disk_external(env, backend, read_only)?;

        let out = env.object()?;
        env.set_prop(out, "handle", handle)?;
        env.set_prop(out, "cellId", cell_id_to_js(env, cell_id)?)?;
        env.set_prop(out, "diskSize", env.f64(actual_size as f64)?)?;
        Ok(out)
    })
}

/// `forkDiskCell({ tenant?, from: { tenant, cell, version }, capacity?, readOnly? }) -> { handle, cellId, diskSize }`
unsafe extern "C" fn js_fork_disk_cell(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1 && !env.is_nullish(argv[0])?, "forkDiskCell(options) requires an object");
        let opts = argv[0];
        let from_val = env
            .get_opt_prop(opts, "from")?
            .context("forkDiskCell: options.from ({ tenant, cell, version }) is required")?;
        let from_tenant = match env.get_opt_prop(from_val, "tenant")? {
            Some(v) => env.get_u64(v, "from.tenant")?,
            None => DEFAULT_TENANT,
        };
        let from_cell = env.get_u64(
            env.get_opt_prop(from_val, "cell")?.context("from.cell is required")?,
            "from.cell",
        )?;
        let from_version = env.get_u64(
            env.get_opt_prop(from_val, "version")?.context("from.version is required")?,
            "from.version",
        )?;
        let tenant = match env.get_opt_prop(opts, "tenant")? {
            Some(v) => env.get_u64(v, "tenant")?,
            None => from_tenant,
        };
        let capacity = match env.get_opt_prop(opts, "capacity")? {
            Some(v) => env.get_u64(v, "capacity")?,
            None => 16 << 20,
        };
        let read_only = match env.get_opt_prop(opts, "readOnly")? {
            Some(v) => env.get_bool(v)?,
            None => false,
        };
        let socket = match env.get_opt_prop(opts, "socket")? {
            Some(v) => Some(PathBuf::from(env.get_string(v)?)),
            None => None,
        };

        let backend = fork_disk_cell_with_socket(
            socket.as_deref(),
            tenant,
            CellVersion { tenant: from_tenant, cell: from_cell, version: from_version },
            capacity,
            read_only,
        )?;
        let cell_id = backend.cell_id();
        let actual_size = backend.blocks().size()?;
        let handle = make_disk_external(env, backend, read_only)?;

        let out = env.object()?;
        env.set_prop(out, "handle", handle)?;
        env.set_prop(out, "cellId", cell_id_to_js(env, cell_id)?)?;
        env.set_prop(out, "diskSize", env.f64(actual_size as f64)?)?;
        Ok(out)
    })
}

/// `importDiskCell({ tenant?, capacity, imagePath, reference?, fs?, makeVersion?, ephemeral? })`
unsafe extern "C" fn js_import_disk_cell(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(
            argc >= 1 && !env.is_nullish(argv[0])?,
            "importDiskCell(options) requires an object"
        );
        let opts = argv[0];
        let tenant = match env.get_opt_prop(opts, "tenant")? {
            Some(v) => env.get_u64(v, "tenant")?,
            None => DEFAULT_TENANT,
        };
        let capacity = env.get_u64(
            env.get_opt_prop(opts, "capacity")?.context("importDiskCell: capacity is required")?,
            "capacity",
        )?;
        let image_path = PathBuf::from(
            env.get_string(
                env.get_opt_prop(opts, "imagePath")?
                    .context("importDiskCell: imagePath is required")?,
            )?,
        );
        let reference = match env.get_opt_prop(opts, "reference")? {
            Some(v) => Some(env.get_string(v)?),
            None => None,
        };
        let fs = match env.get_opt_prop(opts, "fs")? {
            Some(v) => env.get_string(v)?,
            None => "raw".to_owned(),
        };
        let make_version = match env.get_opt_prop(opts, "makeVersion")? {
            Some(v) => env.get_bool(v)?,
            None => false,
        };
        let ephemeral = match env.get_opt_prop(opts, "ephemeral")? {
            Some(v) => env.get_bool(v)?,
            None => false,
        };

        let (cell_id, version) = import_disk_cell(
            tenant,
            capacity,
            &image_path,
            reference.as_deref(),
            &fs,
            make_version,
            ephemeral,
        )?;
        let out = env.object()?;
        env.set_prop(out, "cellId", cell_id_to_js(env, cell_id)?)?;
        if let Some(ver) = version {
            env.set_prop(
                out,
                "version",
                version_to_js(
                    env,
                    CellVersion { tenant: cell_id.tenant, cell: cell_id.id, version: ver },
                )?,
            )?;
        }
        Ok(out)
    })
}

/// `diskAttachMemory(handle, memory, { ramLimit?, physBase, windowLen, totalBytes?, privateBudgetBytes?, dirtyCap? })`
unsafe extern "C" fn js_disk_attach_memory(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<3>(info)?;
        ensure!(argc >= 3, "diskAttachMemory(handle, memory, opts) requires 3 args");
        let memory = argv[1];
        let opts = argv[2];

        // Decode ALL JS option properties FIRST (before borrowing `DiskHandle` or querying V8's
        // backing span) so JS property getters cannot reenter the addon or mutate state while a
        // mutable borrow or cached span is live.
        let phys_base = env.get_u64(
            env.get_opt_prop(opts, "physBase")?.context("attachMemory: physBase is required")?,
            "physBase",
        )?;
        let window_len = env.get_u64(
            env.get_opt_prop(opts, "windowLen")?.context("attachMemory: windowLen is required")?,
            "windowLen",
        )?;
        let requested_ram_limit = match env.get_opt_prop(opts, "ramLimit")? {
            Some(v) => Some(env.get_u64(v, "ramLimit")?),
            None => None,
        };
        let requested_total_bytes = match env.get_opt_prop(opts, "totalBytes")? {
            Some(v) => Some(env.get_u64(v, "totalBytes")?),
            None => None,
        };
        let private_budget_bytes = match env.get_opt_prop(opts, "privateBudgetBytes")? {
            Some(v) => env.get_u64(v, "privateBudgetBytes")?,
            None => 0,
        };
        let dirty_cap = match env.get_opt_prop(opts, "dirtyCap")? {
            Some(v) => {
                Some(u32::try_from(env.get_u64(v, "dirtyCap")?).context("dirtyCap overflows u32")?)
            }
            None => None,
        };

        // No JS callbacks execute past this point. Validate `DiskHandle` and fetch fresh span.
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid type-tagged `DiskHandle` accessed synchronously on JS thread, with no JS
        // reentrancy below.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        ensure!(handle.attachment.is_none(), "disk is already attached to a WebAssembly.Memory");

        let mut span = NodeWasmMemorySpan::default();
        // SAFETY: Queries fresh raw span from V8 for `memory`.
        let got_span = unsafe { node_wasm_dax_get_span(env.0, memory, &mut span) };
        ensure!(got_span, "memory must be a WebAssembly.Memory");
        ensure!(span.is_memory64, "memory must be a memory64 WebAssembly.Memory");
        ensure!(!span.data.is_null(), "WebAssembly.Memory has null backing pointer");

        // Require an exclusive non-growable external backing store created by
        // `createExternalMemory64` and ensure the DAX window `[physBase, physBase + windowLen)`
        // lies strictly beyond the JS-visible `memory.buffer.byteLength` so JavaScript ArrayBuffer
        // views can never alias or bypass DAX dirty tracking or cover revoked pages.
        let base_ptr = span.data.cast::<u8>();
        let actual_ram = registered_external_memory_ram_limit(base_ptr).ok_or_else(|| {
            anyhow::anyhow!(
                "memory must be created via createExternalMemory64 (exclusive non-growable backing store)"
            )
        })?;
        let js_visible_len = span.byte_length as u64;
        ensure!(
            phys_base >= js_visible_len && phys_base >= actual_ram,
            "physBase ({phys_base:#x}) must be >= WebAssembly.Memory JS-visible byteLength ({js_visible_len:#x}) and RW prefix ({actual_ram:#x})"
        );
        let max_ram = actual_ram.min(js_visible_len);
        let ram_limit = match requested_ram_limit {
            Some(req) => {
                ensure!(
                    req <= max_ram,
                    "ramLimit ({req:#x}) exceeds WebAssembly.Memory RW prefix ({max_ram:#x})"
                );
                req
            }
            None => max_ram,
        };
        let total_bytes = requested_total_bytes.unwrap_or(span.byte_capacity as u64);
        ensure!(
            total_bytes <= span.byte_capacity as u64,
            "totalBytes ({total_bytes}) exceeds WebAssembly.Memory capacity ({})",
            span.byte_capacity
        );

        let backend = Arc::clone(handle.backend.as_ref().context("disk handle is closed")?);
        // Flush any buffered direct `diskWrite()` updates so `BlockDevice::runs()` and shared-arena
        // demand faults immediately observe them on attach (#2806).
        if !handle.read_only {
            backend
                .blocks()
                .flush()
                .context("flushing buffered direct writes before DAX attachment")?;
        }
        let disk_size = backend.blocks().size()?;
        // SAFETY: `base_ptr` belongs to `memory` (`byte_capacity >= total_bytes`), and we hold a
        // strong `napi_ref` to `memory` until `node_wasm_dax_detach` + `dax.revoke_window()` run.
        let dax = unsafe {
            DaxAttachment::new(
                backend,
                base_ptr,
                AttachConfig {
                    ram_limit,
                    phys_base,
                    window_len,
                    total_bytes,
                    disk_size,
                    read_only: handle.read_only,
                    is_shared: span.is_shared,
                    private_budget_bytes,
                    dirty_cap,
                },
            )
        }?;

        let ffi_opts = dax.ffi_options();
        // SAFETY: `dax` is heap-allocated (`Arc`) with stable addresses and stays alive until
        // `node_wasm_dax_detach` completes in `detach_in_env`.
        let attached = unsafe { node_wasm_dax_attach(env.0, memory, &ffi_opts) };
        if !attached {
            dax.revoke_window();
            bail!(
                "node_wasm_dax_attach failed (ramLimit={ram_limit:#x}, physBase={phys_base:#x}, windowLen={window_len:#x}, totalBytes={total_bytes:#x})"
            );
        }

        let mut memory_ref: NapiRef = ptr::null_mut();
        // SAFETY: Creates a strong reference (refcount=1) to keep `memory` alive while attached.
        let ref_status = unsafe { napi_create_reference(env.0, memory, 1, &mut memory_ref) };
        if ref_status != NapiStatus::Ok {
            // SAFETY: Clean up V8 attachment and revoke window if creating the N-API ref failed.
            unsafe {
                node_wasm_dax_detach(env.0, memory);
            }
            dax.revoke_window();
            Env::check(ref_status, "napi_create_reference")?;
        }

        handle.attachment = Some(AttachedMemory { memory_ref, dax, is_shared: span.is_shared });
        env.undefined()
    })
}

/// `diskCommit(handle) -> dirtyPagesCommitted`
unsafe extern "C" fn js_disk_commit(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1, "diskCommit(handle) requires 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        let pages = handle.commit_in_env(env)?;
        env.f64(pages as f64)
    })
}

/// `diskUnmap(handle, off, len)`
unsafe extern "C" fn js_disk_unmap(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<3>(info)?;
        ensure!(argc >= 3, "diskUnmap(handle, off, len) requires 3 args");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        let off = env.get_u64(argv[1], "off")?;
        let len = env.get_u64(argv[2], "len")?;
        if let Some(attached) = handle.attachment.as_ref() {
            let mem = attached.get_memory_value(env)?;
            // SAFETY: Runs synchronously on the owning V8 isolate's JS thread; for shared
            // memories, `node_wasm_dax_quiesce` drains all in-flight peer Wasm readers/writers
            // before Phase 3 zeroes partial host pages or installs `PROT_NONE`.
            unsafe {
                attached.dax.unmap_with_quiesce(off, len, || {
                    if attached.is_shared {
                        // SAFETY: Drains in-flight shared-memory Wasm readers/writers before
                        // zeroing partial host pages or installing `PROT_NONE` on full pages.
                        node_wasm_dax_quiesce(env.0, mem);
                    }
                })?;
            }
        } else {
            ensure!(!handle.read_only, "cannot unmap on a read-only DAX disk");
            let backend = handle.backend.as_ref().context("disk handle is closed")?;
            backend.blocks().discard(off, len)?;
        }
        env.undefined()
    })
}

/// `diskResize(handle, newSize)`
unsafe extern "C" fn js_disk_resize(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<2>(info)?;
        ensure!(argc >= 2, "diskResize(handle, newSize) requires 2 args");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        let new_size = env.get_u64(argv[1], "newSize")?;
        if let Some(attached) = handle.attachment.as_ref() {
            attached.dax.resize(new_size)?;
        } else {
            ensure!(!handle.read_only, "cannot resize a read-only DAX disk");
            ensure!(
                new_size > 0 && new_size.is_multiple_of(crate::dax::DAX_PAGE_SIZE),
                "newSize ({new_size}) must be a positive multiple of 4 KiB"
            );
            let backend = handle.backend.as_ref().context("disk handle is closed")?;
            let current = backend.blocks().size()?;
            ensure!(
                new_size >= current,
                "online shrink not supported ({new_size} < current diskSize {current})"
            );
            backend.ensure_capacity_for(new_size)?;
            if new_size > current {
                backend.blocks().resize(new_size)?;
            }
            // Always flush even when `new_size == current` because `BlockDevice::size()` reports
            // the working size updated before `flush()`: a retry after a transient flush failure
            // must still make the resize durable (review 620 #3913).
            backend.blocks().flush()?;
        }
        env.undefined()
    })
}

/// `diskReclaim(handle, maxPages?) -> reclaimedPages`
unsafe extern "C" fn js_disk_reclaim(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<2>(info)?;
        ensure!(argc >= 1, "diskReclaim(handle, maxPages?) requires at least 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        let max_pages = if argc >= 2 && !env.is_nullish(argv[1])? {
            Some(env.get_u64(argv[1], "maxPages")?)
        } else {
            None
        };
        let reclaimed = match handle.attachment.as_ref() {
            Some(attached) => {
                let mem = attached.get_memory_value(env)?;
                // SAFETY: Runs synchronously on the owning V8 isolate's JS thread; for shared
                // memories, `node_wasm_dax_quiesce` drains all in-flight peer Wasm readers before
                // Phase 3 installs `PROT_NONE` on reclaimed host pages.
                unsafe {
                    attached.dax.reclaim_with_quiesce(max_pages, || {
                        if attached.is_shared {
                            // SAFETY: Drains in-flight shared-memory Wasm readers before installing
                            // `PROT_NONE` on reclaimed host pages.
                            node_wasm_dax_quiesce(env.0, mem);
                        }
                    })?
                }
            }
            None => 0,
        };
        env.f64(reclaimed as f64)
    })
}

/// `diskMakeVersion(handle, keepLast?) -> { tenant, cell, version }`
unsafe extern "C" fn js_disk_make_version(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<2>(info)?;
        ensure!(argc >= 1, "diskMakeVersion(handle, keepLast?) requires at least 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        if !handle.read_only {
            handle.commit_in_env(env)?;
        }
        let keep_last = if argc >= 2 && !env.is_nullish(argv[1])? {
            Some(
                u32::try_from(env.get_u64(argv[1], "keepLast")?)
                    .context("keepLast overflows u32")?,
            )
        } else {
            None
        };
        let backend = handle.backend.as_ref().context("disk handle is closed")?;
        let ver = backend.make_version(keep_last)?;
        version_to_js(env, ver)
    })
}

/// `diskWrite(handle, offset, bytes)` — direct write into `BlockDevice` (only permitted while
/// detached from `WebAssembly.Memory`).
unsafe extern "C" fn js_disk_write(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<3>(info)?;
        ensure!(argc >= 3, "diskWrite(handle, offset, bytes) requires 3 args");
        let offset = env.get_u64(argv[1], "offset")?;
        let bytes = env.get_bytes_slice(argv[2])?;
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid type-tagged `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        ensure!(!handle.read_only, "cannot write to a read-only DAX disk");
        ensure!(
            handle.attachment.is_none(),
            "cannot call direct diskWrite while attached to WebAssembly.Memory; detach first"
        );
        let backend = handle.backend.as_ref().context("disk handle is closed")?;
        backend.blocks().write(offset, bytes)?;
        env.undefined()
    })
}

/// `diskRead(handle, offset, outBytes) -> bytesRead` — direct read from `BlockDevice` (only
/// permitted while detached from `WebAssembly.Memory`).
unsafe extern "C" fn js_disk_read(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<3>(info)?;
        ensure!(argc >= 3, "diskRead(handle, offset, outBytes) requires 3 args");
        let offset = env.get_u64(argv[1], "offset")?;
        let buf = env.get_bytes_slice_mut(argv[2])?;
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid type-tagged `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        ensure!(!handle.closed, "disk handle is closed");
        ensure!(
            handle.attachment.is_none(),
            "cannot call direct diskRead while attached to WebAssembly.Memory; detach first"
        );
        let backend = handle.backend.as_ref().context("disk handle is closed")?;
        let read = backend.blocks().read(offset, buf)?;
        env.f64(read as f64)
    })
}

/// `diskStats(handle) -> { arenaMmapPages, readCopyPages, zeroPages, missingFaults, ... }`
unsafe extern "C" fn js_disk_stats(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1, "diskStats(handle) requires 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &*handle_ptr };
        let stats = match handle.attachment.as_ref() {
            Some(attached) => attached.dax.stats(),
            None => crate::dax::DaxStatsSnapshot {
                host_page_size: cladefs_core::slabs::page_size(),
                external_daemon: handle.backend.as_ref().is_some_and(|b| b.is_external()),
                arena_inos: handle.backend.as_ref().map_or_else(Vec::new, |b| b.arena_inos()),
                ..Default::default()
            },
        };
        let obj = env.object()?;
        env.set_prop(obj, "arenaMmapPages", env.f64(stats.arena_mmap_pages as f64)?)?;
        env.set_prop(obj, "readCopyPages", env.f64(stats.read_copy_pages as f64)?)?;
        env.set_prop(obj, "zeroPages", env.f64(stats.zero_pages as f64)?)?;
        env.set_prop(obj, "missingFaults", env.f64(stats.missing_faults as f64)?)?;
        env.set_prop(obj, "dirtyPagesCommitted", env.f64(stats.dirty_pages_committed as f64)?)?;
        env.set_prop(obj, "commits", env.f64(stats.commits as f64)?)?;
        env.set_prop(obj, "reclaimedPages", env.f64(stats.reclaimed_pages as f64)?)?;
        env.set_prop(obj, "evictedPages", env.f64(stats.evicted_pages as f64)?)?;
        env.set_prop(obj, "pinnedHostPages", env.f64(stats.pinned_host_pages as f64)?)?;
        env.set_prop(obj, "hostPageSize", env.u32(stats.host_page_size as u32)?)?;
        env.set_prop(obj, "externalDaemon", env.boolean(stats.external_daemon)?)?;
        env.set_prop(obj, "arenaInos", env.array_of_bigints(&stats.arena_inos)?)?;
        Ok(obj)
    })
}

/// `diskDetach(handle)`
unsafe extern "C" fn js_disk_detach(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<1>(info)?;
        ensure!(argc >= 1, "diskDetach(handle) requires 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        handle.detach_in_env(env);
        env.undefined()
    })
}

/// `diskClose(handle, commitDirty?)`
unsafe extern "C" fn js_disk_close(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    wrap_callback(env, |env| {
        let (argv, argc) = env.get_args::<2>(info)?;
        ensure!(argc >= 1, "diskClose(handle, commitDirty?) requires at least 1 arg");
        let handle_ptr = get_disk_handle_ptr(env, argv[0])?;
        // SAFETY: Valid `DiskHandle` accessed synchronously on JS thread.
        let handle = unsafe { &mut *handle_ptr };
        let commit_dirty =
            if argc >= 2 && !env.is_nullish(argv[1])? { env.get_bool(argv[1])? } else { true };
        handle.close_in_env(env, commit_dirty)?;
        env.undefined()
    })
}

/// Reports the Node-API version supported by this addon.
#[unsafe(no_mangle)]
pub extern "C" fn node_api_module_get_api_version_v1() -> i32 {
    NAPI_VERSION
}

/// Node-API v1+ module initializer exporting all native DAX & embedded daemon primitives.
///
/// # Safety
/// Must be invoked by the Node.js N-API loader with a valid `env` and `exports` object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn napi_register_module_v1(env: NapiEnv, exports: NapiValue) -> NapiValue {
    wrap_callback(env, |env| {
        env.export_fn(exports, "startDaemon", Some(js_start_daemon))?;
        env.export_fn(exports, "stopDaemon", Some(js_stop_daemon))?;
        env.export_fn(exports, "isDaemonRunning", Some(js_is_daemon_running))?;
        env.export_fn(exports, "serveVmSocket", Some(js_serve_vm_socket))?;
        env.export_fn(exports, "connectDaemon", Some(js_connect_daemon))?;
        env.export_fn(exports, "disconnectDaemon", Some(js_disconnect_daemon))?;
        env.export_fn(exports, "connectedDaemonSocket", Some(js_connected_daemon_socket))?;
        env.export_fn(exports, "hostPageSize", Some(js_host_page_size))?;
        env.export_fn(exports, "createExternalMemory64", Some(js_create_external_memory64))?;
        env.export_fn(exports, "createDiskCell", Some(js_create_disk_cell))?;
        env.export_fn(exports, "openDiskCell", Some(js_open_disk_cell))?;
        env.export_fn(exports, "forkDiskCell", Some(js_fork_disk_cell))?;
        env.export_fn(exports, "importDiskCell", Some(js_import_disk_cell))?;
        env.export_fn(exports, "diskAttachMemory", Some(js_disk_attach_memory))?;
        env.export_fn(exports, "diskCommit", Some(js_disk_commit))?;
        env.export_fn(exports, "diskUnmap", Some(js_disk_unmap))?;
        env.export_fn(exports, "diskResize", Some(js_disk_resize))?;
        env.export_fn(exports, "diskReclaim", Some(js_disk_reclaim))?;
        env.export_fn(exports, "diskMakeVersion", Some(js_disk_make_version))?;
        env.export_fn(exports, "diskWrite", Some(js_disk_write))?;
        env.export_fn(exports, "diskRead", Some(js_disk_read))?;
        env.export_fn(exports, "diskStats", Some(js_disk_stats))?;
        env.export_fn(exports, "diskDetach", Some(js_disk_detach))?;
        env.export_fn(exports, "diskClose", Some(js_disk_close))?;
        Ok(exports)
    })
}
