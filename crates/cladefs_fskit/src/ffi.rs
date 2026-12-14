// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! C ABI bridge exported to the macOS Swift FSKit extension (`include/cladefs_fskit.h`).
//!
//! Every `extern "C"` entrypoint wraps its body in [`std::panic::catch_unwind`] so a Rust panic
//! can never unwind across the C/Swift FFI boundary.

use crate::backing::{CallbackBacking, ResourceTarget, open_target};
use crate::daemon::{EmbeddedDaemon, SaveConfigParams, import_config_dir, save_config};
use crate::volume::{MountConfig, MountedVolume, mode_to_fskit_type};
use cladefs_lisafs_guest::wire::{SetStatReq, StatFs, Statx};
use std::ffi::{CStr, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::Arc;

/// Opaque C handle owning a [`MountedVolume`].
pub struct CladefsVolume {
    inner: MountedVolume,
}

#[repr(C)]
pub struct CladefsMountConfig {
    pub kernel_path: *const c_char,
    pub lisafsd_path: *const c_char,
    pub wasm_cache_path: *const c_char,
    pub memory_mib: u64,
    pub read_only: bool,
}

#[repr(C)]
pub struct CladefsBlockCallbacks {
    pub ctx: *mut c_void,
    pub disk_size: u64,
    pub read_only: bool,
    pub read_fn: Option<
        unsafe extern "C" fn(ctx: *mut c_void, offset: u64, buf: *mut u8, len: usize) -> i32,
    >,
    pub write_fn: Option<
        unsafe extern "C" fn(ctx: *mut c_void, offset: u64, buf: *const u8, len: usize) -> i32,
    >,
    pub flush_fn: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    pub drop_fn: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

#[repr(C)]
#[derive(Default)]
pub struct CladefsStat {
    pub item_id: u64,
    pub item_type: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub alloc_size: u64,
    pub atime_sec: i64,
    pub atime_nsec: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub btime_sec: i64,
    pub btime_nsec: u32,
}

#[repr(C)]
pub struct CladefsSetAttr {
    pub mask: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

#[repr(C)]
#[derive(Default)]
pub struct CladefsStatFs {
    pub block_size: u64,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub avail_blocks: u64,
    pub total_files: u64,
    pub free_files: u64,
    pub name_max: u64,
}

#[repr(C)]
pub struct CladefsDirent {
    pub item_id: u64,
    pub cookie: u64,
    pub item_type: u32,
    pub name_ptr: *const u8,
    pub name_len: usize,
}

#[repr(C)]
pub struct CladefsDirentList {
    pub entries: *mut CladefsDirent,
    pub count: usize,
    pub opaque: *mut c_void,
}

#[repr(C)]
pub struct CladefsByteBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

struct DirentBox {
    _names: Vec<Vec<u8>>,
    entries: Vec<CladefsDirent>,
}

fn write_err(err_buf: *mut c_char, err_cap: usize, msg: &str) {
    if err_buf.is_null() || err_cap == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(err_cap - 1);
    // SAFETY: `err_buf` has capacity `err_cap > n`.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), n);
        *err_buf.add(n) = 0;
    }
}

unsafe fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: Caller passes a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

unsafe fn parse_mount_config(cfg: *const CladefsMountConfig) -> anyhow::Result<MountConfig> {
    if cfg.is_null() {
        anyhow::bail!("null CladefsMountConfig");
    }
    // SAFETY: Checked non-null; caller guarantees valid struct pointer.
    let c = unsafe { &*cfg };
    let kernel = unsafe { cstr_to_str(c.kernel_path) }.unwrap_or("");
    if kernel.is_empty() && !unkernel_host::w2c_lib::is_available() {
        anyhow::bail!("missing kernel_path");
    }
    let lisafsd = unsafe { cstr_to_str(c.lisafsd_path) }
        .ok_or_else(|| anyhow::anyhow!("missing lisafsd_path"))?;
    let mut out = MountConfig::new(PathBuf::from(kernel), PathBuf::from(lisafsd));
    if let Some(cache) = unsafe { cstr_to_str(c.wasm_cache_path) }
        && !cache.is_empty()
    {
        out.wasm_cache_path = Some(PathBuf::from(cache));
    }
    if c.memory_mib > 0 {
        out.memory_mib = c.memory_mib;
    }
    out.read_only = c.read_only;
    Ok(out)
}

fn fill_stat(item_id: u64, st: &Statx) -> CladefsStat {
    CladefsStat {
        item_id,
        item_type: mode_to_fskit_type(st.mode),
        mode: u32::from(st.mode),
        nlink: st.nlink,
        uid: st.uid,
        gid: st.gid,
        size: st.size,
        alloc_size: st.blocks.saturating_mul(512),
        atime_sec: st.atime.sec,
        atime_nsec: st.atime.nsec,
        mtime_sec: st.mtime.sec,
        mtime_nsec: st.mtime.nsec,
        ctime_sec: st.ctime.sec,
        ctime_nsec: st.ctime.nsec,
        btime_sec: st.btime.sec,
        btime_nsec: st.btime.nsec,
    }
}

fn fill_statfs(st: &StatFs) -> CladefsStatFs {
    CladefsStatFs {
        block_size: st.block_size.max(512) as u64,
        total_blocks: st.blocks,
        free_blocks: st.blocks_free,
        avail_blocks: st.blocks_available,
        total_files: st.files,
        free_files: st.files_free,
        name_max: st.name_length.max(255),
    }
}

fn vec_into_bytebuf(mut v: Vec<u8>) -> CladefsByteBuf {
    let buf = CladefsByteBuf { ptr: v.as_mut_ptr(), len: v.len(), cap: v.capacity() };
    std::mem::forget(v);
    buf
}

fn dtype_to_fskit_type(d_type: u8) -> u32 {
    match d_type {
        8 => 1,  // DT_REG
        4 => 2,  // DT_DIR
        10 => 3, // DT_LNK
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_mount_target(
    target: *const c_char,
    config: *const CladefsMountConfig,
    err_buf: *mut c_char,
    err_cap: usize,
) -> *mut CladefsVolume {
    let res = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<MountedVolume> {
        let target_str =
            unsafe { cstr_to_str(target) }.ok_or_else(|| anyhow::anyhow!("null target string"))?;
        let cfg = unsafe { parse_mount_config(config) }?;
        let parsed = ResourceTarget::parse(target_str)?;
        let backing = open_target(&parsed, cfg.read_only)?;
        MountedVolume::mount_in_process(backing, &cfg)
    }));
    match res {
        Ok(Ok(vol)) => Box::into_raw(Box::new(CladefsVolume { inner: vol })),
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            ptr::null_mut()
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic inside cladefs_fskit_mount_target");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_mount_block(
    callbacks: *const CladefsBlockCallbacks,
    config: *const CladefsMountConfig,
    err_buf: *mut c_char,
    err_cap: usize,
) -> *mut CladefsVolume {
    let res = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<MountedVolume> {
        if callbacks.is_null() {
            anyhow::bail!("null CladefsBlockCallbacks");
        }
        let cb = unsafe { &*callbacks };
        let read_fn = cb.read_fn.ok_or_else(|| anyhow::anyhow!("missing read_fn callback"))?;
        let ro_cb = cb.read_only || cb.write_fn.is_none();
        // Construct `CallbackBacking` before parsing `config` so `drop_fn` always runs on error.
        // SAFETY: Caller guarantees callbacks and `ctx` remain valid until `drop_fn`.
        let backing = Arc::new(unsafe {
            CallbackBacking::new(
                cb.ctx,
                cb.disk_size,
                ro_cb,
                read_fn,
                cb.write_fn,
                cb.flush_fn,
                cb.drop_fn,
            )
        });
        let cfg = unsafe { parse_mount_config(config) }?;
        let mut cfg = cfg;
        cfg.read_only = cfg.read_only || ro_cb;
        MountedVolume::mount_in_process(backing, &cfg)
    }));
    match res {
        Ok(Ok(vol)) => Box::into_raw(Box::new(CladefsVolume { inner: vol })),
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            ptr::null_mut()
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic inside cladefs_fskit_mount_block");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_mount_unix_proxy(
    socket_path: *const c_char,
    read_only: bool,
    err_buf: *mut c_char,
    err_cap: usize,
) -> *mut CladefsVolume {
    let res = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<MountedVolume> {
        let path_str = unsafe { cstr_to_str(socket_path) }
            .ok_or_else(|| anyhow::anyhow!("null socket_path"))?;
        MountedVolume::mount_unix_proxy(&PathBuf::from(path_str), read_only)
    }));
    match res {
        Ok(Ok(vol)) => Box::into_raw(Box::new(CladefsVolume { inner: vol })),
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            ptr::null_mut()
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic inside cladefs_fskit_mount_unix_proxy");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_unmount(vol: *mut CladefsVolume) -> i32 {
    if vol.is_null() {
        return 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers ownership of `vol` returned by a mount function.
        let boxed = unsafe { Box::from_raw(vol) };
        boxed.inner.unmount()
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_is_read_only(vol: *const CladefsVolume) -> bool {
    if vol.is_null() {
        return true;
    }
    // SAFETY: Caller passes a live `CladefsVolume` handle.
    unsafe { &*vol }.inner.read_only()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_statfs(
    vol: *const CladefsVolume,
    out: *mut CladefsStatFs,
) -> i32 {
    if vol.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.statfs())) {
        Ok(Ok(st)) => {
            unsafe { *out = fill_statfs(&st) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_getattr(
    vol: *const CladefsVolume,
    item_id: u64,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.getattr(item_id))) {
        Ok(Ok(st)) => {
            unsafe { *out = fill_stat(item_id, &st) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_cached_stat(
    vol: *const CladefsVolume,
    item_id: u64,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.cached_stat(item_id))) {
        Ok(Ok(st)) => {
            unsafe { *out = fill_stat(item_id, &st) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_setattr(
    vol: *const CladefsVolume,
    item_id: u64,
    req: *const CladefsSetAttr,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || req.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let r = unsafe { &*req };
        let wire_req = SetStatReq {
            fd: 0,
            mask: r.mask,
            mode: r.mode,
            uid: r.uid,
            gid: r.gid,
            size: r.size,
            atime_sec: r.atime_sec,
            atime_nsec: r.atime_nsec,
            mtime_sec: r.mtime_sec,
            mtime_nsec: r.mtime_nsec,
        };
        unsafe { &*vol }.inner.setattr(item_id, wire_req)
    })) {
        Ok(Ok(st)) => {
            unsafe { *out = fill_stat(item_id, &st) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_lookup(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.lookup(dir_id, name_slice)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_stat_child(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.stat_child(dir_id, name_slice)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_create(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.create_file(dir_id, name_slice, (mode & 0o7777) as u16, uid, gid)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_mkdir(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.mkdir(dir_id, name_slice, (mode & 0o7777) as u16, uid, gid)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_symlink(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    target: *const u8,
    target_len: usize,
    uid: u32,
    gid: u32,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || target.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        let target_slice = unsafe { slice::from_raw_parts(target, target_len) };
        unsafe { &*vol }.inner.symlink(dir_id, name_slice, target_slice, uid, gid)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_readlink(
    vol: *const CladefsVolume,
    item_id: u64,
    out: *mut CladefsByteBuf,
) -> i32 {
    if vol.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.readlink(item_id))) {
        Ok(Ok(target)) => {
            unsafe { *out = vec_into_bytebuf(target) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_link(
    vol: *const CladefsVolume,
    dir_id: u64,
    target_id: u64,
    name: *const u8,
    name_len: usize,
    out: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.link(dir_id, target_id, name_slice)
    })) {
        Ok(Ok(attr)) => {
            unsafe { *out = fill_stat(attr.item_id, &attr.stat) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_unlink(
    vol: *const CladefsVolume,
    dir_id: u64,
    name: *const u8,
    name_len: usize,
    is_dir: bool,
    target_id: u64,
) -> i32 {
    if vol.is_null() || name.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        let target = (target_id != 0).then_some(target_id);
        unsafe { &*vol }.inner.unlink_item(dir_id, name_slice, is_dir, target)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_rename(
    vol: *const CladefsVolume,
    old_dir_id: u64,
    old_name: *const u8,
    old_name_len: usize,
    new_dir_id: u64,
    new_name: *const u8,
    new_name_len: usize,
    moved_id: u64,
    over_id: u64,
) -> i32 {
    if vol.is_null() || old_name.is_null() || new_name.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let old_slice = unsafe { slice::from_raw_parts(old_name, old_name_len) };
        let new_slice = unsafe { slice::from_raw_parts(new_name, new_name_len) };
        let moved = (moved_id != 0).then_some(moved_id);
        let over = (over_id != 0).then_some(over_id);
        unsafe { &*vol }
            .inner
            .rename_item(old_dir_id, old_slice, new_dir_id, new_slice, moved, over)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_read(
    vol: *const CladefsVolume,
    item_id: u64,
    offset: u64,
    dst: *mut u8,
    len: usize,
    out_read: *mut usize,
) -> i32 {
    if vol.is_null() || out_read.is_null() || (len > 0 && dst.is_null()) {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let buf = if len == 0 { &mut [] } else { unsafe { slice::from_raw_parts_mut(dst, len) } };
        unsafe { &*vol }.inner.read(item_id, offset, buf)
    })) {
        Ok(Ok(n)) => {
            unsafe { *out_read = n };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_write(
    vol: *const CladefsVolume,
    item_id: u64,
    offset: u64,
    src: *const u8,
    len: usize,
    out_written: *mut usize,
) -> i32 {
    if vol.is_null() || out_written.is_null() || (len > 0 && src.is_null()) {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let buf = if len == 0 { &[] } else { unsafe { slice::from_raw_parts(src, len) } };
        unsafe { &*vol }.inner.write(item_id, offset, buf)
    })) {
        Ok(Ok(n)) => {
            unsafe { *out_written = n };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_read_stat(
    vol: *const CladefsVolume,
    item_id: u64,
    offset: u64,
    dst: *mut u8,
    len: usize,
    out_read: *mut usize,
    out_stat: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || out_read.is_null() || out_stat.is_null() || (len > 0 && dst.is_null()) {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let buf = if len == 0 { &mut [] } else { unsafe { slice::from_raw_parts_mut(dst, len) } };
        unsafe { &*vol }.inner.read_with_stat(item_id, offset, buf)
    })) {
        Ok(Ok((n, st))) => {
            unsafe {
                *out_read = n;
                *out_stat = fill_stat(item_id, &st);
            }
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_write_stat(
    vol: *const CladefsVolume,
    item_id: u64,
    offset: u64,
    src: *const u8,
    len: usize,
    out_written: *mut usize,
    out_stat: *mut CladefsStat,
) -> i32 {
    if vol.is_null() || out_written.is_null() || out_stat.is_null() || (len > 0 && src.is_null()) {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let buf = if len == 0 { &[] } else { unsafe { slice::from_raw_parts(src, len) } };
        unsafe { &*vol }.inner.write_with_stat(item_id, offset, buf)
    })) {
        Ok(Ok((n, st))) => {
            unsafe {
                *out_written = n;
                *out_stat = fill_stat(item_id, &st);
            }
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_readdir(
    vol: *const CladefsVolume,
    dir_id: u64,
    out: *mut CladefsDirentList,
) -> i32 {
    if vol.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.readdir(dir_id))) {
        Ok(Ok(dirents)) => {
            let mut names: Vec<Vec<u8>> = Vec::with_capacity(dirents.len());
            let mut entries: Vec<CladefsDirent> = Vec::with_capacity(dirents.len());
            for d in dirents {
                let ptr = d.name.as_ptr();
                let len = d.name.len();
                names.push(d.name);
                entries.push(CladefsDirent {
                    item_id: d.item_id,
                    cookie: d.cookie,
                    item_type: dtype_to_fskit_type(d.d_type),
                    name_ptr: ptr,
                    name_len: len,
                });
            }
            let count = entries.len();
            let mut boxed = Box::new(DirentBox { _names: names, entries });
            let entries_ptr = boxed.entries.as_mut_ptr();
            let opaque = Box::into_raw(boxed).cast::<c_void>();
            unsafe {
                *out = CladefsDirentList { entries: entries_ptr, count, opaque };
            }
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_free_dirents(list: *mut CladefsDirentList) {
    if list.is_null() {
        return;
    }
    let l = unsafe { &mut *list };
    if !l.opaque.is_null() {
        // SAFETY: `opaque` was created by `Box::into_raw(Box<DirentBox>)` in `readdir`.
        unsafe {
            drop(Box::from_raw(l.opaque.cast::<DirentBox>()));
        }
        l.opaque = ptr::null_mut();
        l.entries = ptr::null_mut();
        l.count = 0;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_reclaim(vol: *const CladefsVolume, item_id: u64) {
    if vol.is_null() {
        return;
    }
    // Contain a second panic during FFI cleanup.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        unsafe { &*vol }.inner.reclaim(item_id);
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_sync(vol: *const CladefsVolume) -> i32 {
    if vol.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.sync())) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_getxattr(
    vol: *const CladefsVolume,
    item_id: u64,
    name: *const u8,
    name_len: usize,
    out: *mut CladefsByteBuf,
) -> i32 {
    if vol.is_null() || name.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.getxattr(item_id, name_slice)
    })) {
        Ok(Ok(val)) => {
            unsafe { *out = vec_into_bytebuf(val) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_setxattr(
    vol: *const CladefsVolume,
    item_id: u64,
    name: *const u8,
    name_len: usize,
    value: *const u8,
    value_len: usize,
    policy_flags: u32,
) -> i32 {
    if vol.is_null() || name.is_null() || (value_len > 0 && value.is_null()) {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        let val_slice =
            if value_len == 0 { &[] } else { unsafe { slice::from_raw_parts(value, value_len) } };
        unsafe { &*vol }.inner.setxattr(item_id, name_slice, val_slice, policy_flags)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_removexattr(
    vol: *const CladefsVolume,
    item_id: u64,
    name: *const u8,
    name_len: usize,
) -> i32 {
    if vol.is_null() || name.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let name_slice = unsafe { slice::from_raw_parts(name, name_len) };
        unsafe { &*vol }.inner.removexattr(item_id, name_slice)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_listxattr(
    vol: *const CladefsVolume,
    item_id: u64,
    out_nul_separated: *mut CladefsByteBuf,
) -> i32 {
    if vol.is_null() || out_nul_separated.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe { &*vol }.inner.listxattr(item_id))) {
        Ok(Ok(names)) => {
            let mut joined = Vec::new();
            for n in names {
                joined.extend_from_slice(&n);
                joined.push(0);
            }
            unsafe { *out_nul_separated = vec_into_bytebuf(joined) };
            0
        }
        Ok(Err(e)) => e,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fskit_free_buf(buf: *mut CladefsByteBuf) {
    if buf.is_null() {
        return;
    }
    let b = unsafe { &mut *buf };
    if !b.ptr.is_null() {
        // SAFETY: `ptr`/`len`/`cap` were produced by `vec_into_bytebuf`.
        unsafe {
            drop(Vec::from_raw_parts(b.ptr, b.len, b.cap));
        }
        b.ptr = ptr::null_mut();
        b.len = 0;
        b.cap = 0;
    }
}

// --- In-process CladeFS service FFI (hosted by CladeFS.app) ---

/// Opaque C handle owning an in-process [`EmbeddedDaemon`].
pub struct CladefsDaemon {
    inner: EmbeddedDaemon,
}

#[repr(C)]
pub struct CladefsDaemonSaveConfig {
    pub bucket_url: *const c_char,
    pub endpoint_url: *const c_char,
    pub region: *const c_char,
    pub access_key_id: *const c_char,
    pub secret_access_key: *const c_char,
    pub kms_url: *const c_char,
    pub master_key_file: *const c_char,
}

#[repr(C)]
#[derive(Default)]
pub struct CladefsDaemonStatus {
    pub serving: bool,
    pub part_cache_bytes: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_save_config(
    config_dir: *const c_char,
    socket_dir: *const c_char,
    params: *const CladefsDaemonSaveConfig,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
        let cfg_dir = unsafe { cstr_to_str(config_dir) }
            .ok_or_else(|| anyhow::anyhow!("missing config_dir"))?;
        let sock_dir = unsafe { cstr_to_str(socket_dir) }
            .ok_or_else(|| anyhow::anyhow!("missing socket_dir"))?;
        if params.is_null() {
            anyhow::bail!("null CladefsDaemonSaveConfig");
        }
        // SAFETY: Checked non-null; caller passes a valid struct pointer.
        let p = unsafe { &*params };
        let bucket_url = unsafe { cstr_to_str(p.bucket_url) }
            .ok_or_else(|| anyhow::anyhow!("missing bucket_url"))?
            .to_owned();
        let opt_str = |ptr: *const c_char| -> Option<String> {
            unsafe { cstr_to_str(ptr) }.filter(|s| !s.is_empty()).map(str::to_owned)
        };
        let save_params = SaveConfigParams {
            bucket_url,
            endpoint_url: opt_str(p.endpoint_url),
            region: opt_str(p.region),
            access_key_id: opt_str(p.access_key_id),
            secret_access_key: opt_str(p.secret_access_key),
            kms_url: opt_str(p.kms_url),
            master_key_file: opt_str(p.master_key_file).map(PathBuf::from),
        };
        save_config(std::path::Path::new(cfg_dir), std::path::Path::new(sock_dir), &save_params)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            libc::EINVAL
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic in cladefs_daemon_save_config");
            libc::EIO
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_import_config(
    src_dir: *const c_char,
    dst_dir: *const c_char,
    socket_dir: *const c_char,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
        let src =
            unsafe { cstr_to_str(src_dir) }.ok_or_else(|| anyhow::anyhow!("missing src_dir"))?;
        let dst =
            unsafe { cstr_to_str(dst_dir) }.ok_or_else(|| anyhow::anyhow!("missing dst_dir"))?;
        let sock = unsafe { cstr_to_str(socket_dir) }
            .ok_or_else(|| anyhow::anyhow!("missing socket_dir"))?;
        import_config_dir(
            std::path::Path::new(src),
            std::path::Path::new(dst),
            std::path::Path::new(sock),
        )
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            libc::EINVAL
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic in cladefs_daemon_import_config");
            libc::EIO
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_start(
    config_dir: *const c_char,
    socket_dir: *const c_char,
    log_path: *const c_char,
    err_buf: *mut c_char,
    err_cap: usize,
) -> *mut CladefsDaemon {
    match catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<EmbeddedDaemon> {
        let cfg_dir = unsafe { cstr_to_str(config_dir) }
            .ok_or_else(|| anyhow::anyhow!("missing config_dir"))?;
        let sock_dir = unsafe { cstr_to_str(socket_dir) }
            .ok_or_else(|| anyhow::anyhow!("missing socket_dir"))?;
        let log =
            unsafe { cstr_to_str(log_path) }.filter(|s| !s.is_empty()).map(std::path::Path::new);
        EmbeddedDaemon::start(std::path::Path::new(cfg_dir), std::path::Path::new(sock_dir), log)
    })) {
        Ok(Ok(inner)) => Box::into_raw(Box::new(CladefsDaemon { inner })),
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            ptr::null_mut()
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic in cladefs_daemon_start");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_status(
    daemon: *const CladefsDaemon,
    out: *mut CladefsDaemonStatus,
    bucket_buf: *mut c_char,
    bucket_cap: usize,
) -> i32 {
    if daemon.is_null() || out.is_null() {
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Checked non-null; caller guarantees valid daemon handle until `cladefs_daemon_stop`.
        let st = unsafe { &*daemon }.inner.status();
        // SAFETY: Checked non-null; caller owns `out`.
        unsafe {
            *out =
                CladefsDaemonStatus { serving: st.serving, part_cache_bytes: st.part_cache_bytes };
        }
        write_err(bucket_buf, bucket_cap, &st.bucket_url);
    })) {
        Ok(()) => 0,
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => libc::EIO,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn daemon_create_formatted_cell(
    fs: crate::daemon::CellFilesystem,
    fn_name: &str,
    daemon: *const CladefsDaemon,
    tenant: u64,
    capacity_bytes: u64,
    kernel_path: *const c_char,
    lisafsd_path: *const c_char,
    wasm_cache_path: *const c_char,
    cell_id_buf: *mut c_char,
    cell_id_cap: usize,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    if daemon.is_null() {
        write_err(err_buf, err_cap, "CladeFS service is not running");
        return libc::EINVAL;
    }
    match catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<cladefs_core::CellId> {
        let kernel = unsafe { cstr_to_str(kernel_path) }
            .ok_or_else(|| anyhow::anyhow!("missing kernel_path"))?;
        let lisafsd = unsafe { cstr_to_str(lisafsd_path) }
            .ok_or_else(|| anyhow::anyhow!("missing lisafsd_path"))?;
        let cache = unsafe { cstr_to_str(wasm_cache_path) }
            .filter(|s| !s.is_empty())
            .map(std::path::Path::new);
        // SAFETY: Checked non-null; caller guarantees valid daemon handle for the call duration.
        unsafe { &*daemon }.inner.create_formatted_cell(
            fs,
            tenant,
            capacity_bytes,
            std::path::Path::new(kernel),
            std::path::Path::new(lisafsd),
            cache,
        )
    })) {
        Ok(Ok(cell_id)) => {
            write_err(cell_id_buf, cell_id_cap, &cell_id.to_string());
            0
        }
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            libc::EIO
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, &format!("panic in {fn_name}"));
            libc::EIO
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_create_xfs_cell(
    daemon: *const CladefsDaemon,
    tenant: u64,
    capacity_bytes: u64,
    kernel_path: *const c_char,
    lisafsd_path: *const c_char,
    wasm_cache_path: *const c_char,
    cell_id_buf: *mut c_char,
    cell_id_cap: usize,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    unsafe {
        daemon_create_formatted_cell(
            crate::daemon::CellFilesystem::Xfs,
            "cladefs_daemon_create_xfs_cell",
            daemon,
            tenant,
            capacity_bytes,
            kernel_path,
            lisafsd_path,
            wasm_cache_path,
            cell_id_buf,
            cell_id_cap,
            err_buf,
            err_cap,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_create_ext4_cell(
    daemon: *const CladefsDaemon,
    tenant: u64,
    capacity_bytes: u64,
    kernel_path: *const c_char,
    lisafsd_path: *const c_char,
    wasm_cache_path: *const c_char,
    cell_id_buf: *mut c_char,
    cell_id_cap: usize,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    unsafe {
        daemon_create_formatted_cell(
            crate::daemon::CellFilesystem::Ext4,
            "cladefs_daemon_create_ext4_cell",
            daemon,
            tenant,
            capacity_bytes,
            kernel_path,
            lisafsd_path,
            wasm_cache_path,
            cell_id_buf,
            cell_id_cap,
            err_buf,
            err_cap,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_daemon_stop(
    daemon: *mut CladefsDaemon,
    timeout_secs: u64,
    err_buf: *mut c_char,
    err_cap: usize,
) -> i32 {
    if daemon.is_null() {
        return 0;
    }
    match catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
        // SAFETY: Caller transfers ownership of the handle returned by `cladefs_daemon_start`.
        let boxed = unsafe { Box::from_raw(daemon) };
        boxed.inner.stop(timeout_secs)
    })) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            write_err(err_buf, err_cap, &format!("{err:#}"));
            libc::ETIMEDOUT
        }
        // Convert panic to an FFI failure without unwinding across the boundary.
        Err(_) => {
            write_err(err_buf, err_cap, "panic in cladefs_daemon_stop");
            libc::EIO
        }
    }
}
