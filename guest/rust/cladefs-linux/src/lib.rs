// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The filesystem the guest kernel's fs/cladefs calls (guest/linux/fs/cladefs/cladefs.h): Fxfs, on
//! the extent-store device a mount names (`device`), serving the volumes mounted (`fs`).
//!
//! Each call blocks the calling thread until Fxfs is done with it, while Fxfs's own tasks run on
//! the kernel's workers.

mod device;
mod fs;

use anyhow::Error;
use core::ffi::{c_char, c_int, c_void};
use device::ExtentDevice;
use fs::{Attr, DaxExtent, Filesystem, Fxfs, GuestFxfs, ReaddirStart, SetAttr, StatFs};
use fxfs::errors::FxfsError;
use fxfs::object_store::SetExtendedAttributeMode;
use fxfs_posix::Errno;
use linux_rt::block_on;
use log::LevelFilter;
use std::mem::ManuallyDrop;
use std::sync::Arc;

// The kernel's errnos this file gives itself.
const E2BIG: c_int = Errno::E2BIG.raw();
const ERANGE: c_int = Errno::ERANGE.raw();

/// The errno of `error`, as Fxfs's table has it (`fxfs_posix::errno`), which logs what callers
/// don't expect.
fn errno(error: &Error) -> c_int {
    stale(error).unwrap_or_else(|| fxfs_posix::errno(error)).raw()
}

/// The errno of `error`, an extended attribute call's (`fxfs_posix::xattr_errno`): ENODATA for
/// one that doesn't exist, as getxattr(2) has it, and E2BIG for one too large.
fn xattr_errno(error: &Error) -> c_int {
    stale(error).unwrap_or_else(|| fxfs_posix::xattr_errno(error)).raw()
}

/// cladefs: ESTALE for a device whose cell a later placement holds (doc-4, TASK-39.7).
fn stale(error: &Error) -> Option<Errno> {
    error.chain().any(device::is_stale).then_some(Errno::ESTALE)
}

/// Copies `data` to `buf`, which has room for `size` bytes, and returns its length: or only its
/// length if `size` is 0, or -ERANGE if it doesn't fit.
///
/// # Safety
///
/// `buf` has room for `size` bytes.
unsafe fn copy_out(data: &[u8], buf: *mut u8, size: usize) -> isize {
    if size == 0 {
        return data.len() as isize;
    }
    if data.len() > size {
        return -(ERANGE as isize);
    }
    // SAFETY: As the caller promises; `data` fits.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
    data.len() as isize
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, and `buf` has room for `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_getxattr(
    fs: *const Fxfs,
    ino: u64,
    name: *const c_char,
    len: usize,
    buf: *mut u8,
    size: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let (fs, name) = unsafe { (&*fs, bytes(name, len)) };
    match block_on(fs.get_xattr(ino, name)) {
        // SAFETY: As the caller promises.
        Ok(value) => unsafe { copy_out(&value, buf, size) },
        Err(error) => -(xattr_errno(&error) as isize),
    }
}

/// `setxattr(2)`'s flags.
const XATTR_CREATE: c_int = 1;
const XATTR_REPLACE: c_int = 2;

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, and `value` `value_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_setxattr(
    fs: *const Fxfs,
    ino: u64,
    name: *const c_char,
    len: usize,
    value: *const u8,
    value_len: usize,
    flags: c_int,
) -> c_int {
    let mode = match flags {
        XATTR_CREATE => SetExtendedAttributeMode::Create,
        XATTR_REPLACE => SetExtendedAttributeMode::Replace,
        _ => SetExtendedAttributeMode::Set,
    };
    // SAFETY: As the caller promises.
    let set = unsafe {
        let value = core::slice::from_raw_parts(value, value_len);
        block_on((*fs).set_xattr(ino, bytes(name, len), value, mode))
    };
    match set {
        Ok(()) => 0,
        Err(error) => -xattr_errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, and `buf` has room for `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_listxattr(
    fs: *const Fxfs,
    ino: u64,
    buf: *mut u8,
    size: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    match block_on(fs.list_xattrs(ino)) {
        Ok(names) => {
            // Each name, and a NUL after it, as listxattr(2) has them.
            let mut list = Vec::new();
            for name in names {
                list.extend_from_slice(&name);
                list.push(0);
            }
            // SAFETY: As the caller promises.
            unsafe { copy_out(&list, buf, size) }
        }
        Err(error) => -(errno(&error) as isize),
    }
}

/// # Safety
///
/// `fs` is mounted, and `name` holds `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_removexattr(
    fs: *const Fxfs,
    ino: u64,
    name: *const c_char,
    len: usize,
) -> c_int {
    // SAFETY: As the caller promises.
    match unsafe { block_on((*fs).remove_xattr(ino, bytes(name, len))) } {
        Ok(()) => 0,
        Err(error) => -xattr_errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, `new_name` `new_len`, and `attr`, `new_attr`,
/// `dir_attr` and `new_dir_attr` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_exchange(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    new_dir: u64,
    new_name: *const c_char,
    new_len: usize,
    attr: *mut Attr,
    new_attr: *mut Attr,
    dir_attr: *mut Attr,
    new_dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let exchanged =
            block_on((*fs).exchange(dir, bytes(name, len), new_dir, bytes(new_name, new_len)));
        write_attrs(exchanged.map(|attrs| (0, attrs)), [attr, new_attr, dir_attr, new_dir_attr])
    }
}

/// getrandom's backend, which the sysroot's flags select (scripts/build-guest-sysroot.sh): the
/// kernel's generator. getrandom 0.3 calls it too, with an error of the same layout.
///
/// # Safety
///
/// `dest` is writable for `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    // SAFETY: As the caller promises.
    linux_rt::fill_random(unsafe { core::slice::from_raw_parts_mut(dest, len) });
    Ok(())
}

/// Readies the runtime.
#[unsafe(no_mangle)]
pub extern "C" fn cladefs_init() {
    linux_rt::init_logger(LevelFilter::Info);
    log::info!("Rust runtime ready");
}

/// The filesystem `filesystem`, as `cladefs_open` returned it, while it stays open.
///
/// # Safety
///
/// `filesystem` is open.
unsafe fn filesystem(filesystem: *const Filesystem) -> ManuallyDrop<Arc<Filesystem>> {
    // SAFETY: As the caller promises: `cladefs_open` made it, and `cladefs_close` drops it.
    ManuallyDrop::new(unsafe { Arc::from_raw(filesystem) })
}

/// # Safety
///
/// `source` holds `len` bytes, and `filesystem` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_open(
    source: *const c_char,
    len: usize,
    memory: u64,
    read_only: bool,
    filesystem: *mut *const Filesystem,
) -> c_int {
    // SAFETY: As the caller promises.
    let tag = unsafe { core::slice::from_raw_parts(source.cast::<u8>(), len) };
    let opened = block_on(async {
        Filesystem::open(ExtentDevice::find(tag).await?, memory, read_only).await
    });
    match opened {
        Ok(opened) => {
            // SAFETY: As the caller promises.
            unsafe { filesystem.write(Arc::into_raw(Arc::new(opened))) };
            0
        }
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `filesystem` is open, with no volume mounted, and nothing uses it after.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_close(filesystem: *const Filesystem) {
    // SAFETY: As the caller promises: `cladefs_open` made it, and no volume holds it.
    let filesystem = unsafe { Arc::from_raw(filesystem) };
    let filesystem = Arc::into_inner(filesystem).expect("a volume of the filesystem is mounted");
    if let Err(error) = block_on(filesystem.close()) {
        log::error!("failed to close the filesystem: {error:#}");
    }
}

/// # Safety
///
/// `filesystem` is open, `volume` holds `len` bytes, and `fs` and `root` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_mount(
    filesystem: *const Filesystem,
    volume: *const c_char,
    len: usize,
    read_only: bool,
    fs: *mut *mut Fxfs,
    root: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    let (filesystem, volume) = unsafe { (self::filesystem(filesystem), bytes(volume, len)) };
    let mounted = block_on(async {
        let volume = str::from_utf8(volume).map_err(|_| FxfsError::InvalidArgs)?;
        let mounted = filesystem.mount(volume, read_only).await?;
        match mounted.root().await {
            Ok(attr) => Ok((mounted, attr)),
            Err(error) => {
                mounted.unmount().await;
                Err(error)
            }
        }
    });
    match mounted {
        Ok((mounted, attr)) => {
            // SAFETY: As the caller promises.
            unsafe {
                fs.write(Box::into_raw(Box::new(mounted)));
                root.write(attr);
            }
            0
        }
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` came from `cladefs_mount`, and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_unmount(fs: *mut Fxfs) {
    // SAFETY: As the caller promises.
    let fs = unsafe { Box::from_raw(fs) };
    // Its background worker refers to it where it is, boxed: stopped before it moves.
    if let Err(error) = block_on(fs.stop_delayed()) {
        log::error!("queued unlinks failed as the volume was unmounted: {error:#}");
    }
    block_on(fs.unmount());
}

/// cladefs: fault injection (TASK-164.2): the next `count` of `cladefs_write_many`'s transactions
/// fail once their blocks are written, before they commit
/// (`fxfs::object_store::data_object_handle::FAIL_COMMITS`).
#[unsafe(no_mangle)]
pub extern "C" fn cladefs_set_fail_commits(count: u64) {
    fxfs::object_store::data_object_handle::FAIL_COMMITS
        .store(count, std::sync::atomic::Ordering::Relaxed);
}

/// cladefs: whether `fs` is mounted read-only.
///
/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_read_only(fs: *const Fxfs) -> bool {
    // SAFETY: As the caller promises.
    unsafe { (*fs).read_only() }
}

/// The device `filesystem` is on, as device.h has it.
///
/// # Safety
///
/// `filesystem` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_dax_device(filesystem: *const Filesystem) -> *mut c_void {
    // SAFETY: As the caller promises.
    unsafe { (*filesystem).device() }
}

/// Copies `extents` to `out`, which has room for `max`, and returns how many: or -E2BIG if they
/// don't fit, or `result`'s error's -errno.
///
/// # Safety
///
/// `out` has room for `max` extents.
unsafe fn copy_extents(
    result: Result<Vec<DaxExtent>, Error>,
    out: *mut DaxExtent,
    max: usize,
) -> isize {
    match result {
        Ok(extents) if extents.len() > max => -(E2BIG as isize),
        // SAFETY: As the caller promises; they fit.
        Ok(extents) => unsafe {
            core::ptr::copy_nonoverlapping(extents.as_ptr(), out, extents.len());
            extents.len() as isize
        },
        Err(error) => -(errno(&error) as isize),
    }
}

/// # Safety
///
/// `fs` is mounted, and `out` has room for `max` extents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_dax_extents(
    fs: *const Fxfs,
    ino: u64,
    offset: u64,
    len: u64,
    out: *mut DaxExtent,
    max: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    let range = offset..offset.saturating_add(len);
    let result = block_on(fs.dax_extents(ino, range));
    // SAFETY: As the caller promises.
    unsafe { copy_extents(result, out, max) }
}

/// # Safety
///
/// `fs` is mounted, and `out` has room for `max` extents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_extent_batch(
    fs: *const Fxfs,
    ino: u64,
    offset: u64,
    len: u64,
    out: *mut DaxExtent,
    max: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    let range = offset..offset.saturating_add(len);
    let result = block_on(fs.dax_extent_batch(ino, range, max));
    // SAFETY: As the caller promises.
    unsafe { copy_extents(result, out, max) }
}

/// Writes `result`'s attributes to `attr`: 0, or its error's -errno.
///
/// # Safety
///
/// `attr` is writable.
unsafe fn write_attr(result: Result<Attr, Error>, attr: *mut Attr) -> c_int {
    // SAFETY: As the caller promises.
    unsafe { write_attrs(result.map(|found| (0, [found])), [attr]) }
}

/// Writes `result`'s attributes to `out`, in order: its value, or its error's -errno.
///
/// # Safety
///
/// `out`'s pointers are writable.
unsafe fn write_attrs<const N: usize>(
    result: Result<(c_int, [Attr; N]), Error>,
    out: [*mut Attr; N],
) -> c_int {
    match result {
        Ok((value, attrs)) => {
            for (attr, out) in attrs.into_iter().zip(out) {
                // SAFETY: As the caller promises.
                unsafe { out.write(attr) };
            }
            value
        }
        Err(error) => -errno(&error),
    }
}

/// The `len` bytes at `ptr`.
///
/// # Safety
///
/// `ptr` holds `len` bytes, which live for `'a`.
unsafe fn bytes<'a>(ptr: *const c_char, len: usize) -> &'a [u8] {
    // SAFETY: As the caller promises.
    unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) }
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_sync(fs: *const Fxfs) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    match block_on(fs.sync()) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// cladefs: freezes the filesystem (`Filesystem::freeze`).
///
/// # Safety
///
/// `filesystem` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_freeze(filesystem: *const Filesystem) -> c_int {
    // SAFETY: As the caller promises.
    let filesystem = unsafe { &*filesystem };
    match block_on(filesystem.freeze()) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// cladefs: thaws the filesystem (`Filesystem::thaw`): failing, it stays frozen, and the next thaw
/// goes on from where this stopped.
///
/// # Safety
///
/// `filesystem` is open, and frozen.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_thaw(filesystem: *const Filesystem) -> c_int {
    // SAFETY: As the caller promises.
    let filesystem = unsafe { &*filesystem };
    match block_on(filesystem.thaw()) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// cladefs: whether `filesystem` is frozen (`Filesystem::is_frozen`), the single authoritative
/// freeze state across VFS, DAX, Fxfs, and the extent device.
///
/// # Safety
///
/// `filesystem` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_is_frozen(filesystem: *const Filesystem) -> bool {
    // SAFETY: As the caller promises.
    unsafe { (*filesystem).is_frozen() }
}

/// cladefs: fault injection (TASK-200): the next thaw fails before its step `step`, 1 telling the
/// device, 2 renewing the journal's tail, 3 recording it; 0, none (`fs::FAIL_THAW_AT`).
#[unsafe(no_mangle)]
pub extern "C" fn cladefs_set_fail_thaw_at(step: u32) {
    fs::FAIL_THAW_AT.store(step, std::sync::atomic::Ordering::Relaxed);
}

/// cladefs: the step the next thaw fails before (`cladefs_set_fail_thaw_at`): 0 once one has.
#[unsafe(no_mangle)]
pub extern "C" fn cladefs_fail_thaw_at() -> u32 {
    fs::FAIL_THAW_AT.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: takes the size the host resized the cell to (`Filesystem::resize`).
///
/// # Safety
///
/// `filesystem` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_resize(filesystem: *const Filesystem) -> c_int {
    // SAFETY: As the caller promises.
    let filesystem = unsafe { &*filesystem };
    match block_on(filesystem.resize()) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_fsync(fs: *const Fxfs) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    match block_on(fs.fsync()) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_punch(fs: *const Fxfs, ino: u64, offset: u64, len: u64) -> c_int {
    // SAFETY: As the caller promises.
    match block_on(unsafe { &*fs }.punch(ino, offset..offset.saturating_add(len))) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, and `attr` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_getattr(fs: *const Fxfs, ino: u64, attr: *mut Attr) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    // SAFETY: As the caller promises.
    unsafe { write_attr(block_on(fs.attr_by_handle(ino)), attr) }
}

/// cladefs: the attributes of the object `ino`, as `cladefs_getattr`'s, but of one no name links
/// too.
///
/// # Safety
///
/// `fs` is mounted, and `attr` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_attr_of_open(fs: *const Fxfs, ino: u64, attr: *mut Attr) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    // SAFETY: As the caller promises.
    unsafe { write_attr(block_on(fs.attr(ino)), attr) }
}

/// cladefs: how far the journal is written (`Journal::file_offset`).
///
/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_journal_offset(fs: *const Fxfs) -> u64 {
    // SAFETY: As the caller promises.
    unsafe { &*fs }.filesystem().journal().file_offset()
}

/// # Safety
///
/// `fs` is mounted, and `statfs` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_statfs(fs: *const Fxfs, statfs: *mut StatFs) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    match block_on(fs.statfs()) {
        // SAFETY: As the caller promises.
        Ok(found) => unsafe { statfs.write(found) },
        Err(error) => return -errno(&error),
    }
    0
}

/// # Safety
///
/// `fs` is mounted, and `set` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_write_inode(
    fs: *const Fxfs,
    ino: u64,
    set: *const SetAttr,
) -> c_int {
    // SAFETY: As the caller promises.
    match unsafe { block_on((*fs).setattr(ino, &*set)) } {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, `xattrs` `nr_xattrs` extended attributes, each
/// holding the bytes it says, and `attr` and `dir_attr` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_create(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    mode: u32,
    rdev: u64,
    uid: u32,
    gid: u32,
    xattrs: *const Xattr,
    nr_xattrs: usize,
    attr: *mut Attr,
    dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let xattrs: Vec<(&[u8], &[u8])> = (0..nr_xattrs)
            .map(|i| {
                let xattr = &*xattrs.add(i);
                (bytes(xattr.name, xattr.name_len), bytes(xattr.value.cast(), xattr.value_len))
            })
            .collect();
        let created = block_on((*fs).create(dir, bytes(name, len), mode, rdev, uid, gid, &xattrs));
        write_attrs(created.map(|attrs| (0, attrs)), [attr, dir_attr])
    }
}

/// cladefs: an extended attribute a new object is made with (`cladefs_create`), as C has it
/// (`struct cladefs_xattr`).
#[repr(C)]
pub struct Xattr {
    name: *const c_char,
    name_len: usize,
    value: *const core::ffi::c_void,
    value_len: usize,
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, `target` `target_len`, and `attr` and `dir_attr`
/// are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_symlink(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    target: *const c_char,
    target_len: usize,
    uid: u32,
    gid: u32,
    attr: *mut Attr,
    dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let (name, target) = (bytes(name, len), bytes(target, target_len));
        let created = block_on((*fs).symlink(dir, name, target, uid, gid));
        write_attrs(created.map(|attrs| (0, attrs)), [attr, dir_attr])
    }
}

/// # Safety
///
/// `fs` is mounted, and `buf` has room for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_readlink(
    fs: *const Fxfs,
    ino: u64,
    buf: *mut c_char,
    len: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let (fs, buf) = unsafe { (&*fs, core::slice::from_raw_parts_mut(buf.cast::<u8>(), len)) };
    match block_on(fs.readlink(ino)) {
        Ok(target) => {
            let copied = target.len().min(len);
            buf[..copied].copy_from_slice(&target[..copied]);
            target.len() as isize
        }
        Err(error) => -(errno(&error) as isize),
    }
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, and `attr` and `dir_attr` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_link(
    fs: *const Fxfs,
    ino: u64,
    dir: u64,
    name: *const c_char,
    len: usize,
    unnamed: bool,
    attr: *mut Attr,
    dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let linked = block_on((*fs).link(ino, dir, bytes(name, len), unnamed));
        write_attrs(linked.map(|attrs| (0, attrs)), [attr, dir_attr])
    }
}

/// # Safety
///
/// `fs` is mounted, and `attr` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_clone_range(
    fs: *const Fxfs,
    src: u64,
    offset: u64,
    len: u64,
    dst: u64,
    dst_offset: u64,
    size: u64,
    attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let range = offset..offset.saturating_add(len);
        write_attr(block_on((*fs).clone_range(src, range, dst, dst_offset, size)), attr)
    }
}

/// # Safety
///
/// `fs` is mounted, and `attr` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_tmpfile(
    fs: *const Fxfs,
    dir: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe { write_attr(block_on((*fs).tmpfile(dir, mode, uid, gid)), attr) }
}

/// # Safety
///
/// `fs` is mounted, and `name` holds `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_unlink_later(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    ino: u64,
) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    match block_on(fs.unlink_later(dir, unsafe { bytes(name, len) }, ino)) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, and `dir_attr` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_unlink(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    ino: u64,
    dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let unlinked = block_on((*fs).unlink(dir, bytes(name, len), ino));
        write_attrs(unlinked.map(|(replaced, attr)| (replaced as c_int, [attr])), [dir_attr])
    }
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, `new_name` `new_len`, and `attr`, `dir_attr` and
/// `new_dir_attr` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_rename(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    ino: u64,
    new_dir: u64,
    new_name: *const c_char,
    new_len: usize,
    new_ino: u64,
    attr: *mut Attr,
    dir_attr: *mut Attr,
    new_dir_attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    unsafe {
        let (name, new_name) = (bytes(name, len), bytes(new_name, new_len));
        // No inode is 0, Fxfs's INVALID_OBJECT_ID.
        let new_ino = (new_ino != 0).then_some(new_ino);
        let renamed = block_on((*fs).rename(dir, name, ino, new_dir, new_name, new_ino));
        write_attrs(
            renamed.map(|(replaced, attrs)| (replaced as c_int, attrs)),
            [attr, dir_attr, new_dir_attr],
        )
    }
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_cached_objects(fs: *const Fxfs) -> u64 {
    // SAFETY: As the caller promises.
    unsafe { (*fs).cached() }
}

/// cladefs: writes what the filesystem waited on, and its device's requests took
/// (`Filesystem::stats`), as text, into the `len` bytes at `buf`, as much of it as fits; returns
/// how long it is.
///
/// # Safety
///
/// `filesystem` is open, and `buf` holds `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_stats(
    filesystem: *const Filesystem,
    buf: *mut u8,
    len: usize,
) -> usize {
    // SAFETY: As the caller promises.
    let stats = unsafe { (*filesystem).stats() };
    let copied = stats.len().min(len);
    // SAFETY: As the caller promises, `buf` holds `len` bytes, at least `copied`.
    unsafe { std::ptr::copy_nonoverlapping(stats.as_ptr(), buf, copied) };
    stats.len()
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_free_cached_objects(fs: *const Fxfs, count: u64) -> u64 {
    // SAFETY: As the caller promises.
    unsafe { (*fs).free_cached(count) }
}

/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_evict(fs: *const Fxfs, ino: u64, unlinked: bool) {
    // SAFETY: As the caller promises.
    unsafe { (*fs).evict(ino, unlinked) }
}

/// # Safety
///
/// `fs` is mounted, and `buf` holds `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_write(
    fs: *const Fxfs,
    ino: u64,
    offset: u64,
    buf: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: As the caller promises.
    let (fs, data) = unsafe { (&*fs, core::slice::from_raw_parts(buf, len)) };
    match block_on(fs.write(ino, offset, data)) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// One of `cladefs_read_into`'s buffers: `struct cladefs_read_part`.
#[repr(C)]
pub struct ReadPart {
    buf: *mut u8,
    len: usize,
}

/// # Safety
///
/// `fs` is mounted, `parts` holds `count` parts, and each part's `buf` has room for its `len`
/// bytes, none of them another's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_read_into(
    fs: *const Fxfs,
    ino: u64,
    offset: u64,
    parts: *const ReadPart,
    count: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let (fs, parts) = unsafe { (&*fs, core::slice::from_raw_parts(parts, count)) };
    let mut bufs: Vec<&mut [u8]> = parts
        .iter()
        // SAFETY: As the caller promises.
        .map(|part| unsafe { core::slice::from_raw_parts_mut(part.buf, part.len) })
        .collect();
    match block_on(fs.read_into(ino, offset, &mut bufs)) {
        Ok(read) => read as isize,
        Err(error) => -(errno(&error) as isize),
    }
}

/// One of `cladefs_write_many`'s writes: `struct cladefs_write_part`.
#[repr(C)]
pub struct WritePart {
    offset: u64,
    data: *const u8,
    len: usize,
}

/// # Safety
///
/// `fs` is mounted, `parts` holds `count` parts, and each part's `data` its `len` bytes; `dirty`
/// bytes of the file's dirty data, which they write, have room reserved (`cladefs_reserve_dirty`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_write_many(
    fs: *const Fxfs,
    ino: u64,
    parts: *const WritePart,
    count: usize,
    dirty: u64,
) -> c_int {
    // SAFETY: As the caller promises.
    let (fs, parts) = unsafe { (&*fs, core::slice::from_raw_parts(parts, count)) };
    let mut writes: Vec<(u64, &[u8])> = parts
        .iter()
        // SAFETY: As the caller promises.
        .map(|part| (part.offset, unsafe { core::slice::from_raw_parts(part.data, part.len) }))
        .collect();
    match block_on(fs.write_dirty(ino, &mut writes, dirty)) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// cladefs: reserves room for `bytes` more of the file `ino`'s data, which the page cache dirties:
/// 0, or -ENOSPC if the filesystem hasn't it (TASK-80).
///
/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_reserve_dirty(fs: *const Fxfs, ino: u64, bytes: u64) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    // cladefs: reserve atomically against the host's grant (board 14982, hotbed review 253).
    match block_on(fs.reserve_dirty_with_grant(ino, bytes)) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// cladefs: reserves what room the filesystem has for `bytes` more of the file `ino`'s data, which
/// the page cache dirtied whether it has or not.
///
/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_reserve_dirty_what_fits(fs: *const Fxfs, ino: u64, bytes: u64) {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    // cladefs: try reserving atomically against the host grant first; if the host is full, record
    // whatever fits and owe the rest (board 14982, hotbed review 253).
    match block_on(fs.reserve_dirty_with_grant(ino, bytes)) {
        Ok(()) => {}
        Err(error) => {
            if !fxfs::errors::FxfsError::NoSpace.matches(&error) {
                log::warn!("cladefs: asking the host for room for dirty data: {error:#}");
            }
            fs.reserve_dirty_what_fits(ino, bytes);
        }
    }
}

/// cladefs: releases the room of `bytes` of the file `ino`'s dirty data, which the page cache
/// dropped unwritten.
///
/// # Safety
///
/// `fs` is mounted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_release_dirty(fs: *const Fxfs, ino: u64, bytes: u64) {
    // SAFETY: As the caller promises.
    unsafe { &*fs }.release_dirty(ino, bytes)
}

/// # Safety
///
/// `fs` is mounted, `name` holds `len` bytes, and `attr` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_lookup(
    fs: *const Fxfs,
    dir: u64,
    name: *const c_char,
    len: usize,
    attr: *mut Attr,
) -> c_int {
    // SAFETY: As the caller promises.
    let (fs, name) = unsafe { (&*fs, bytes(name, len)) };
    // SAFETY: As the caller promises.
    unsafe { write_attr(block_on(fs.lookup(dir, name)), attr) }
}

/// What `cladefs_readdir` calls for each entry, until it returns false.
type Emit =
    extern "C" fn(ctx: *mut c_void, name: *const c_char, len: usize, ino: u64, mode: u32) -> bool;

/// # Safety
///
/// `fs` is mounted, `emit` may be called with `ctx`, and `after`, unless null, holds `after_len`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_readdir(
    fs: *const Fxfs,
    dir: u64,
    index: u64,
    after: *const c_char,
    after_len: usize,
    emit: Emit,
    ctx: *mut c_void,
) -> c_int {
    // SAFETY: As the caller promises.
    let fs = unsafe { &*fs };
    let start = if after.is_null() {
        ReaddirStart::Index(index)
    } else {
        // SAFETY: As the caller promises.
        ReaddirStart::After(unsafe { bytes(after, after_len) })
    };
    let emit = |name: &str, ino, mode| emit(ctx, name.as_ptr().cast(), name.len(), ino, mode);
    match block_on(fs.readdir(dir, start, emit)) {
        Ok(()) => 0,
        Err(error) => -errno(&error),
    }
}

/// # Safety
///
/// `fs` is mounted, and `buf` has room for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cladefs_read(
    fs: *const Fxfs,
    ino: u64,
    offset: u64,
    buf: *mut u8,
    len: usize,
) -> isize {
    // SAFETY: As the caller promises.
    let (fs, buf) = unsafe { (&*fs, core::slice::from_raw_parts_mut(buf, len)) };
    match block_on(fs.read(ino, offset, buf)) {
        Ok(read) => read as isize,
        Err(error) => -(errno(&error) as isize),
    }
}
