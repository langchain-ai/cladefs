// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux POSIX gVisor LISAFS server confined to a root directory (board 16864).
//!
//! Uses `O_PATH | O_NOFOLLOW | O_CLOEXEC` file descriptors for every control FD so path
//! resolution is strictly confined under `root` and cannot be escaped via symlinks or `..`.
//!
//! Supports both per-connection sessions (default, for standalone tests) and a shared
//! session (`--shared-session`, used inside `unkernel` so concurrent `flipcall` channels from
//! `cladefs-gofer` share one `FDID` table over parallel `AF_VSOCK` streams).

use crate::wire::{
    self, CreateCommon, Cursor, DEFAULT_MAX_MESSAGE_SIZE, Dirent64, ErrorResp, FIEMAP_EXTENT_LAST,
    Fdid, FiemapExtentWire, FiemapReq, FiemapResp, INVALID_FDID, Inode, MAX_ALLOWED_MESSAGE_SIZE,
    MAX_BATCH_FDS, MAX_FIEMAP_EXTENTS, MAX_WALK_COMPONENTS, MID_CLOSE, MID_ERROR, MID_FALLOCATE,
    MID_FGET_XATTR, MID_FLIST_XATTR, MID_FLUSH, MID_FREMOVE_XATTR, MID_FSET_XATTR, MID_FSTAT,
    MID_FSTAT_FS, MID_FSYNC, MID_GETDENTS64, MID_INTERNAL_FIEMAP, MID_INTERNAL_SHUTDOWN,
    MID_LINK_AT, MID_MKDIR_AT, MID_MKNOD_AT, MID_MOUNT, MID_OPEN_AT, MID_OPEN_CREATE_AT, MID_PREAD,
    MID_PWRITE, MID_READ_LINK_AT, MID_RENAME_AT, MID_RENAME_AT2, MID_SET_STAT, MID_SYMLINK_AT,
    MID_UNLINK_AT, MID_WALK, MID_WALK_STAT, Mid, MountResp, NO_GID, NO_UID,
    SET_STAT_SUPPORTED_MASK, SOCK_HEADER_LEN, STATX_ATIME, STATX_BASIC_STATS, STATX_GID,
    STATX_MODE, STATX_MTIME, STATX_SIZE, STATX_UID, SetStatReq, SetStatResp, SockHeader, StatFs,
    Statx, StatxTimestamp, UTIME_OMIT, WALK_COMPONENT_DOES_NOT_EXIST, WALK_COMPONENT_SYMLINK,
    WALK_SUCCESS, Writer, is_safe_name,
};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// Maximum number of live LISAFS FDs (control + open) per session.
const MAX_FDS: usize = 65_536;

/// Target `RLIMIT_NOFILE` soft limit for LISAFS server processes (`cladefs-lisafsd`,
/// `cladefs-gofer`).
///
/// gVisor's Sentry dentry cache holds one `O_PATH` `ControlFD` per cached file (up to `MAX_FDS`),
/// so Linux's default soft limit of 1,024 causes `EMFILE` as soon as a container touches more than
/// ~1,000 files.
pub const RECOMMENDED_NOFILE_LIMIT: libc::rlim_t = 131_072;

/// Raises the current process's `RLIMIT_NOFILE` soft limit toward `target` and returns the
/// resulting soft limit.
///
/// First attempts to raise both `rlim_cur` and `rlim_max` (succeeds when privileged, e.g. as root
/// inside `unkernel`); if unprivileged (`EPERM`), falls back to raising `rlim_cur` up to the
/// existing `rlim_max`.
pub fn raise_nofile_limit(target: libc::rlim_t) -> libc::rlim_t {
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `lim` is a valid mutable `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return 0;
    }
    if lim.rlim_cur >= target {
        return lim.rlim_cur;
    }
    let elevated = libc::rlimit { rlim_cur: target, rlim_max: lim.rlim_max.max(target) };
    // SAFETY: `elevated` is a valid `libc::rlimit`.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &elevated) } == 0 {
        return elevated.rlim_cur;
    }
    let capped = libc::rlimit { rlim_cur: lim.rlim_max.min(target), rlim_max: lim.rlim_max };
    // SAFETY: `capped` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &capped) } == 0 {
        return capped.rlim_cur;
    }
    lim.rlim_cur
}

/// Maximum single extended attribute value size (`XATTR_SIZE_MAX`).
const MAX_XATTR_VALUE_BYTES: usize = 65_536;

/// Maximum extended attribute list size (`XATTR_LIST_MAX`).
const MAX_XATTR_LIST_BYTES: usize = 65_536;

/// Maximum symlink target length returned by `ReadLinkAt`.
const MAX_SYMLINK_BYTES: usize = 4096;

/// Minimum `getdents64` scratch buffer size (matching gVisor's `unixDirentMaxSize`).
const UNIX_DIRENT_MAX_SIZE: usize = 280;

/// Messages supported by the in-guest LISAFS server (host `cladefs-gofer` adds `MID_CHANNEL`).
pub const SUPPORTED_GUEST_MIDS: &[Mid] = &[
    MID_MOUNT,
    MID_FSTAT,
    MID_SET_STAT,
    MID_WALK,
    MID_WALK_STAT,
    MID_OPEN_AT,
    MID_OPEN_CREATE_AT,
    MID_CLOSE,
    MID_FSYNC,
    MID_PWRITE,
    MID_PREAD,
    MID_MKDIR_AT,
    MID_MKNOD_AT,
    MID_SYMLINK_AT,
    MID_LINK_AT,
    MID_FSTAT_FS,
    MID_FALLOCATE,
    MID_READ_LINK_AT,
    MID_FLUSH,
    MID_UNLINK_AT,
    MID_RENAME_AT,
    MID_RENAME_AT2,
    MID_GETDENTS64,
    MID_FGET_XATTR,
    MID_FSET_XATTR,
    MID_FLIST_XATTR,
    MID_FREMOVE_XATTR,
];

/// Server configuration for an exported directory tree.
#[derive(Clone, Debug)]
pub struct Config {
    pub read_only: bool,
    pub max_message_size: u32,
    /// When `true`, all accepted connections share one `Session` (`FDID` table) so multiple
    /// concurrent `AF_VSOCK` streams from `cladefs-gofer`'s `flipcall` channels operate on the
    /// same mounted LISAFS connection.
    pub shared_session: bool,
    /// When `true`, accepts the private internal `MID_INTERNAL_SHUTDOWN` (`0xFF02`) RPC to cleanly
    /// drain active sessions and exit [`serve_listener_with_shutdown`] so the caller can unmount
    /// the exported filesystem before replying to the host.
    pub allow_internal_shutdown: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            read_only: false,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            shared_session: false,
            allow_internal_shutdown: false,
        }
    }
}

/// An exported root directory handle shared across sessions.
pub struct ExportRoot {
    root_fd: OwnedFd,
    config: Config,
    namespace_lock: Mutex<()>,
}

impl ExportRoot {
    /// Opens `root` as a directory fd (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
    pub fn open(root: &Path, mut config: Config) -> std::io::Result<Self> {
        if config.max_message_size == 0 || config.max_message_size > MAX_ALLOWED_MESSAGE_SIZE {
            config.max_message_size = DEFAULT_MAX_MESSAGE_SIZE;
        }
        let cpath = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `cpath` is a valid NUL-terminated path.
        let fd = unsafe {
            libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened valid file descriptor.
        let root_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { root_fd, config, namespace_lock: Mutex::new(()) })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
}

struct ControlFd {
    fd: OwnedFd,
    file_type: u16,
}

impl ControlFd {
    fn is_dir(&self) -> bool {
        u32::from(self.file_type) == libc::S_IFDIR
    }

    fn is_symlink(&self) -> bool {
        u32::from(self.file_type) == libc::S_IFLNK
    }

    fn is_reg(&self) -> bool {
        u32::from(self.file_type) == libc::S_IFREG
    }
}

struct OpenFd {
    fd: OwnedFd,
    file_type: u16,
    readable: bool,
    writable: bool,
    dir_lock: Mutex<()>,
}

impl OpenFd {
    fn is_dir(&self) -> bool {
        u32::from(self.file_type) == libc::S_IFDIR
    }
}

enum FdEntry {
    Control(ControlFd),
    Open(OpenFd),
}

struct FdTable {
    next_id: Fdid,
    entries: HashMap<Fdid, Arc<FdEntry>>,
    reserved: usize,
}

impl FdTable {
    fn new() -> Self {
        Self { next_id: 1, entries: HashMap::new(), reserved: 0 }
    }

    fn alloc_id_reserved(&mut self) -> Result<Fdid, i32> {
        for _ in 0..MAX_FDS.saturating_add(1) {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id == INVALID_FDID {
                self.next_id = 1;
            }
            if id != INVALID_FDID && !self.entries.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(libc::EMFILE)
    }

    fn insert(&mut self, entry: FdEntry) -> Result<Fdid, i32> {
        if self.entries.len().saturating_add(self.reserved) >= MAX_FDS {
            return Err(libc::EMFILE);
        }
        let id = self.alloc_id_reserved()?;
        self.entries.insert(id, Arc::new(entry));
        Ok(id)
    }

    fn reserve_batch(&self, count: usize) -> Result<(), i32> {
        if self.entries.len().saturating_add(self.reserved).saturating_add(count) > MAX_FDS {
            return Err(libc::EMFILE);
        }
        Ok(())
    }
}

/// RAII capacity reservation in [`FdTable`] acquired BEFORE creating a filesystem entry so a full
/// FD table never leaves behind an orphaned directory entry on `EMFILE`.
struct FdReservation<'a> {
    fds: &'a RwLock<FdTable>,
    remaining: usize,
}

impl<'a> FdReservation<'a> {
    fn new(fds: &'a RwLock<FdTable>, count: usize) -> Result<Self, i32> {
        let mut table = fds.write().unwrap_or_else(PoisonError::into_inner);
        table.reserve_batch(count)?;
        table.reserved = table.reserved.saturating_add(count);
        Ok(Self { fds, remaining: count })
    }

    fn commit_one(mut self, entry: FdEntry) -> Result<Fdid, i32> {
        debug_assert_eq!(self.remaining, 1);
        let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
        table.reserved = table.reserved.saturating_sub(1);
        self.remaining = 0;
        let id = table.alloc_id_reserved()?;
        table.entries.insert(id, Arc::new(entry));
        Ok(id)
    }

    fn commit_two(mut self, first: FdEntry, second: FdEntry) -> Result<(Fdid, Fdid), i32> {
        debug_assert_eq!(self.remaining, 2);
        let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
        table.reserved = table.reserved.saturating_sub(2);
        self.remaining = 0;
        let id1 = table.alloc_id_reserved()?;
        table.entries.insert(id1, Arc::new(first));
        let id2 = match table.alloc_id_reserved() {
            Ok(id) => id,
            Err(e) => {
                table.entries.remove(&id1);
                return Err(e);
            }
        };
        table.entries.insert(id2, Arc::new(second));
        Ok((id1, id2))
    }
}

impl Drop for FdReservation<'_> {
    fn drop(&mut self) {
        if self.remaining > 0 {
            let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
            table.reserved = table.reserved.saturating_sub(self.remaining);
            self.remaining = 0;
        }
    }
}

/// RAII guard removing a just-created directory entry if any post-create step fails (e.g.
/// ownership update, `O_PATH` open, or `fstat`), preventing orphaned entries that would cause
/// client retries to fail with `EEXIST`.
struct CreateRollback<'a> {
    dir_fd: RawFd,
    cname: &'a std::ffi::CStr,
    flags: i32,
    armed: bool,
}

impl<'a> CreateRollback<'a> {
    fn new(dir_fd: RawFd, cname: &'a std::ffi::CStr, flags: i32) -> Self {
        Self { dir_fd, cname, flags, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CreateRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `dir_fd` is a valid directory fd and `cname` is a NUL-terminated safe
            // single-component entry name created under `namespace_lock`.
            unsafe {
                libc::unlinkat(self.dir_fd, self.cname.as_ptr(), self.flags);
            }
        }
    }
}

/// Thread-safe LISAFS mount session holding one `FDID` table.
pub struct Session {
    export: Arc<ExportRoot>,
    mounted: AtomicBool,
    fds: RwLock<FdTable>,
}

impl Session {
    pub fn new(export: Arc<ExportRoot>) -> Self {
        Self { export, mounted: AtomicBool::new(false), fds: RwLock::new(FdTable::new()) }
    }

    fn lookup(&self, id: Fdid) -> Result<Arc<FdEntry>, i32> {
        if id == INVALID_FDID {
            return Err(libc::EBADF);
        }
        let table = self.fds.read().unwrap_or_else(PoisonError::into_inner);
        table.entries.get(&id).cloned().ok_or(libc::EBADF)
    }

    fn lookup_control(&self, id: Fdid) -> Result<Arc<FdEntry>, i32> {
        let entry = self.lookup(id)?;
        match &*entry {
            FdEntry::Control(_) => Ok(entry),
            FdEntry::Open(_) => Err(libc::EBADF),
        }
    }

    fn lookup_open(&self, id: Fdid) -> Result<Arc<FdEntry>, i32> {
        let entry = self.lookup(id)?;
        match &*entry {
            FdEntry::Open(_) => Ok(entry),
            FdEntry::Control(_) => Err(libc::EBADF),
        }
    }

    /// Dispatches a single LISAFS RPC `(mid, payload)` and returns `(resp_mid, resp_payload)`.
    pub fn dispatch(&self, mid: Mid, payload: &[u8]) -> (Mid, Vec<u8>) {
        let result = match mid {
            MID_MOUNT => self.handle_mount(payload),
            MID_FSTAT => self.handle_fstat(payload),
            MID_SET_STAT => self.handle_set_stat(payload),
            MID_WALK => self.handle_walk(payload),
            MID_WALK_STAT => self.handle_walk_stat(payload),
            MID_OPEN_AT => self.handle_open_at(payload),
            MID_OPEN_CREATE_AT => self.handle_open_create_at(payload),
            MID_CLOSE => self.handle_close(payload),
            MID_FSYNC => self.handle_fsync(payload),
            MID_PWRITE => self.handle_pwrite(payload),
            MID_PREAD => self.handle_pread(payload),
            MID_MKDIR_AT => self.handle_mkdir_at(payload),
            MID_MKNOD_AT => self.handle_mknod_at(payload),
            MID_SYMLINK_AT => self.handle_symlink_at(payload),
            MID_LINK_AT => self.handle_link_at(payload),
            MID_FSTAT_FS => self.handle_fstat_fs(payload),
            MID_FALLOCATE => self.handle_fallocate(payload),
            MID_READ_LINK_AT => self.handle_read_link_at(payload),
            MID_FLUSH => self.handle_flush(payload),
            MID_UNLINK_AT => self.handle_unlink_at(payload),
            MID_RENAME_AT => self.handle_rename_at(payload, false),
            MID_RENAME_AT2 => self.handle_rename_at(payload, true),
            MID_GETDENTS64 => self.handle_getdents64(payload),
            MID_FGET_XATTR => self.handle_fget_xattr(payload),
            MID_FSET_XATTR => self.handle_fset_xattr(payload),
            MID_FLIST_XATTR => self.handle_flist_xattr(payload),
            MID_FREMOVE_XATTR => self.handle_fremove_xattr(payload),
            MID_INTERNAL_FIEMAP => self.handle_internal_fiemap(payload),
            MID_ERROR => Err(libc::EINVAL),
            _ => Err(libc::EOPNOTSUPP),
        };
        match result {
            Ok(resp) => {
                if resp.len() > self.export.config.max_message_size as usize {
                    encode_error(libc::EIO)
                } else {
                    (mid, resp)
                }
            }
            Err(errno) => encode_error(errno),
        }
    }

    fn handle_mount(&self, _payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.mounted.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err()
        {
            return Err(libc::EBUSY);
        }
        let open_res = (|| -> Result<(ControlFd, Statx), i32> {
            let root_fd = open_opath_dot(self.export.root_fd.as_raw_fd())?;
            let stat = fstat_to_statx(root_fd.as_raw_fd())?;
            let file_type = stat.mode & (libc::S_IFMT as u16);
            Ok((ControlFd { fd: root_fd, file_type }, stat))
        })();
        let (control, stat) = match open_res {
            Ok(pair) => pair,
            Err(e) => {
                self.mounted.store(false, Ordering::Release);
                return Err(e);
            }
        };
        let root_fdid = {
            let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
            match table.insert(FdEntry::Control(control)) {
                Ok(id) => id,
                Err(e) => {
                    self.mounted.store(false, Ordering::Release);
                    return Err(e);
                }
            }
        };
        let resp = MountResp {
            root: Inode { control_fd: root_fdid, stat },
            max_message_size: self.export.config.max_message_size,
            supported_ms: SUPPORTED_GUEST_MIDS.to_vec(),
        };
        let mut w = Writer::with_capacity(256);
        resp.encode(&mut w).map_err(|_| libc::EIO)?;
        Ok(w.into_vec())
    }

    fn handle_fstat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let entry = self.lookup(fd_id)?;
        let raw = match &*entry {
            FdEntry::Control(cfd) => cfd.fd.as_raw_fd(),
            FdEntry::Open(ofd) => ofd.fd.as_raw_fd(),
        };
        let stat = fstat_to_statx(raw)?;
        let mut w = Writer::with_capacity(wire::STATX_WIRE_SIZE);
        stat.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_set_stat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let req = SetStatReq::decode(&mut c).map_err(|_| libc::EIO)?;
        if req.mask & !SET_STAT_SUPPORTED_MASK != 0 {
            return Err(libc::EPERM);
        }
        let entry = self.lookup_control(req.fd)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        let raw = cfd.fd.as_raw_fd();
        let mut resp = SetStatResp::default();

        if req.mask & STATX_MODE != 0 {
            if cfd.is_symlink() {
                resp.failure_mask |= STATX_MODE;
                resp.failure_errno = libc::EOPNOTSUPP as u32;
            } else {
                let mode = (req.mode & 0o7777) as libc::mode_t;
                if let Err(e) = fchmod_proc_fd(raw, mode) {
                    resp.failure_mask |= STATX_MODE;
                    resp.failure_errno = e as u32;
                }
            }
        }

        if req.mask & STATX_SIZE != 0 {
            if !cfd.is_reg() {
                resp.failure_mask |= STATX_SIZE;
                resp.failure_errno = libc::EINVAL as u32;
            } else if req.size > i64::MAX as u64 {
                resp.failure_mask |= STATX_SIZE;
                resp.failure_errno = libc::EFBIG as u32;
            } else {
                match reopen_proc_fd(raw, libc::O_WRONLY | libc::O_CLOEXEC) {
                    Ok(wfd) => {
                        // SAFETY: `wfd` is a valid writable file descriptor.
                        if unsafe { libc::ftruncate(wfd.as_raw_fd(), req.size as libc::off_t) } != 0
                        {
                            resp.failure_mask |= STATX_SIZE;
                            resp.failure_errno = last_errno() as u32;
                        }
                    }
                    Err(e) => {
                        resp.failure_mask |= STATX_SIZE;
                        resp.failure_errno = e as u32;
                    }
                }
            }
        }

        if req.mask & (STATX_ATIME | STATX_MTIME) != 0 {
            let atime = if req.mask & STATX_ATIME != 0 {
                libc::timespec { tv_sec: req.atime_sec, tv_nsec: req.atime_nsec }
            } else {
                libc::timespec { tv_sec: 0, tv_nsec: UTIME_OMIT }
            };
            let mtime = if req.mask & STATX_MTIME != 0 {
                libc::timespec { tv_sec: req.mtime_sec, tv_nsec: req.mtime_nsec }
            } else {
                libc::timespec { tv_sec: 0, tv_nsec: UTIME_OMIT }
            };
            let times = [atime, mtime];
            if let Err(e) = utimens_proc_fd(raw, cfd.is_symlink(), &times) {
                resp.failure_mask |= req.mask & (STATX_ATIME | STATX_MTIME);
                resp.failure_errno = e as u32;
            }
        }

        if req.mask & (STATX_UID | STATX_GID) != 0 {
            let uid = if req.mask & STATX_UID != 0 && req.uid != NO_UID {
                req.uid as libc::uid_t
            } else {
                u32::MAX as libc::uid_t
            };
            let gid = if req.mask & STATX_GID != 0 && req.gid != NO_GID {
                req.gid as libc::gid_t
            } else {
                u32::MAX as libc::gid_t
            };
            if let Err(e) = fchown_empty_path(raw, uid, gid) {
                resp.failure_mask |= req.mask & (STATX_UID | STATX_GID);
                resp.failure_errno = e as u32;
            }
        }

        let mut w = Writer::with_capacity(8);
        resp.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_walk(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let components = c.string_array(MAX_WALK_COMPONENTS).map_err(|_| libc::EIO)?;

        let start = self.lookup_control(dir_fd)?;
        let FdEntry::Control(start_cfd) = &*start else {
            return Err(libc::EBADF);
        };
        if !start_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        // Validate payload size up front to match gVisor's `WalkHandler`.
        let max_resp = 3usize
            .checked_add(components.len().checked_mul(wire::INODE_WIRE_SIZE).ok_or(libc::EIO)?)
            .ok_or(libc::EIO)?;
        if max_resp > self.export.config.max_message_size as usize {
            return Err(libc::EIO);
        }

        let mut walked: Vec<(ControlFd, Statx)> = Vec::with_capacity(components.len());
        let mut status = WALK_SUCCESS;

        {
            let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
            for comp in components {
                if !is_safe_name(comp) {
                    return Err(libc::EINVAL);
                }
                let (cur_raw, cur_is_symlink) = match walked.last() {
                    Some((cfd, _)) => (cfd.fd.as_raw_fd(), cfd.is_symlink()),
                    None => (start_cfd.fd.as_raw_fd(), start_cfd.is_symlink()),
                };
                if cur_is_symlink {
                    status = WALK_COMPONENT_SYMLINK;
                    break;
                }
                match open_opath_child(cur_raw, comp) {
                    Ok(child_fd) => {
                        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
                        let file_type = stat.mode & (libc::S_IFMT as u16);
                        walked.push((ControlFd { fd: child_fd, file_type }, stat));
                    }
                    Err(libc::ENOENT) => {
                        status = WALK_COMPONENT_DOES_NOT_EXIST;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        let mut inodes = Vec::with_capacity(walked.len());
        {
            let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
            table.reserve_batch(walked.len())?;
            for (cfd, stat) in walked {
                let id = table.insert(FdEntry::Control(cfd))?;
                inodes.push(Inode { control_fd: id, stat });
            }
        }

        let mut w = Writer::with_capacity(3 + inodes.len() * wire::INODE_WIRE_SIZE);
        w.u8(status);
        let n = u16::try_from(inodes.len()).map_err(|_| libc::EIO)?;
        w.u16(n);
        for inode in inodes {
            inode.encode(&mut w);
        }
        Ok(w.into_vec())
    }

    fn handle_walk_stat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let components = c.string_array(MAX_WALK_COMPONENTS).map_err(|_| libc::EIO)?;

        let start = self.lookup_control(dir_fd)?;
        let FdEntry::Control(start_cfd) = &*start else {
            return Err(libc::EBADF);
        };
        if !start_cfd.is_dir() {
            let self_only = components.is_empty()
                || (components.len() == 1 && components.first().is_some_and(|s| s.is_empty()));
            if !self_only {
                return Err(libc::ENOTDIR);
            }
        }
        for (i, comp) in components.iter().enumerate() {
            if i == 0 && comp.is_empty() {
                continue;
            }
            if !is_safe_name(comp) {
                return Err(libc::EINVAL);
            }
        }

        let max_resp = 2usize
            .checked_add(components.len().checked_mul(wire::STATX_WIRE_SIZE).ok_or(libc::EIO)?)
            .ok_or(libc::EIO)?;
        if max_resp > self.export.config.max_message_size as usize {
            return Err(libc::EIO);
        }

        let mut stats = Vec::with_capacity(components.len());
        {
            let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let mut slice = components.as_slice();
            if let Some(first) = slice.first()
                && first.is_empty()
            {
                stats.push(fstat_to_statx(start_cfd.fd.as_raw_fd())?);
                slice = &slice[1..];
            }
            let mut held: Option<OwnedFd> = None;
            for comp in slice {
                let parent_raw =
                    held.as_ref().map_or(start_cfd.fd.as_raw_fd(), |fd| fd.as_raw_fd());
                match open_opath_child(parent_raw, comp) {
                    Ok(child_fd) => {
                        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
                        let is_symlink = u32::from(stat.mode) & libc::S_IFMT == libc::S_IFLNK;
                        stats.push(stat);
                        held = Some(child_fd);
                        if is_symlink {
                            break;
                        }
                    }
                    Err(libc::ENOENT) => break,
                    Err(e) => return Err(e),
                }
            }
        }

        let mut w = Writer::with_capacity(2 + stats.len() * wire::STATX_WIRE_SIZE);
        let n = u16::try_from(stats.len()).map_err(|_| libc::EIO)?;
        w.u16(n);
        for stat in stats {
            stat.encode(&mut w);
        }
        Ok(w.into_vec())
    }

    fn handle_open_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let raw_flags = c.u32().map_err(|_| libc::EIO)?;
        let _pad = c.u32().map_err(|_| libc::EIO)?;

        let allowed = (libc::O_ACCMODE | libc::O_TRUNC) as u32;
        let flags = (raw_flags & allowed) as i32;
        let acc = flags & libc::O_ACCMODE;
        let trunc = (flags & libc::O_TRUNC) != 0;

        if self.export.config.read_only && (acc != libc::O_RDONLY || trunc) {
            return Err(libc::EROFS);
        }

        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if cfd.is_dir() {
            if acc != libc::O_RDONLY || trunc {
                return Err(libc::EISDIR);
            }
        } else if cfd.is_symlink() {
            return Err(libc::EINVAL);
        } else if !cfd.is_reg() {
            return Err(libc::EOPNOTSUPP);
        }

        let open_flags = flags | libc::O_CLOEXEC | if cfd.is_dir() { libc::O_DIRECTORY } else { 0 };
        let opened = reopen_proc_fd(cfd.fd.as_raw_fd(), open_flags)?;
        let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
        let writable = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        let open_id = {
            let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
            table.insert(FdEntry::Open(OpenFd {
                fd: opened,
                file_type: cfd.file_type,
                readable,
                writable,
                dir_lock: Mutex::new(()),
            }))?
        };
        let mut w = Writer::with_capacity(8);
        w.u64(open_id);
        Ok(w.into_vec())
    }

    fn handle_open_create_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let common = CreateCommon::decode(&mut c).map_err(|_| libc::EIO)?;
        let raw_flags = c.u32().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(common.dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let allowed = (libc::O_ACCMODE | libc::O_TRUNC) as u32;
        let base_flags = (raw_flags & allowed) as i32;
        let acc = base_flags & libc::O_ACCMODE;
        let open_flags =
            base_flags | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mode = libc::mode_t::from(common.mode & 0o7777);

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let fd_res = FdReservation::new(&self.fds, 2)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `dir_cfd.fd` is a valid directory fd and `cname` is NUL-terminated.
        let raw_new = unsafe {
            libc::openat(dir_cfd.fd.as_raw_fd(), cname.as_ptr(), open_flags, mode as libc::c_uint)
        };
        if raw_new < 0 {
            return Err(last_errno());
        }
        let mut rollback = CreateRollback::new(dir_cfd.fd.as_raw_fd(), &cname, 0);
        // SAFETY: `raw_new` is a newly created valid fd.
        let open_fd = unsafe { OwnedFd::from_raw_fd(raw_new) };

        apply_create_owner(open_fd.as_raw_fd(), common.uid, common.gid)?;
        let control_fd = reopen_proc_fd(open_fd.as_raw_fd(), libc::O_PATH | libc::O_CLOEXEC)?;
        let stat = fstat_to_statx(open_fd.as_raw_fd())?;
        let file_type = stat.mode & (libc::S_IFMT as u16);

        let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
        let writable = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        let (child_fdid, new_fdid) = fd_res.commit_two(
            FdEntry::Control(ControlFd { fd: control_fd, file_type }),
            FdEntry::Open(OpenFd {
                fd: open_fd,
                file_type,
                readable,
                writable,
                dir_lock: Mutex::new(()),
            }),
        )?;
        rollback.disarm();

        let mut w = Writer::with_capacity(wire::INODE_WIRE_SIZE + 8);
        Inode { control_fd: child_fdid, stat }.encode(&mut w);
        w.u64(new_fdid);
        Ok(w.into_vec())
    }

    fn handle_close(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fds = c.fd_array(MAX_BATCH_FDS).map_err(|_| libc::EIO)?;
        let mut dropped = Vec::with_capacity(fds.len());
        {
            let mut table = self.fds.write().unwrap_or_else(PoisonError::into_inner);
            for id in fds {
                if let Some(entry) = table.entries.remove(&id) {
                    dropped.push(entry);
                }
            }
        }
        // Drop FDs outside the table write lock.
        drop(dropped);
        Ok(Vec::new())
    }

    fn handle_fsync(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fds = c.fd_array(MAX_BATCH_FDS).map_err(|_| libc::EIO)?;
        let mut first_err: Option<i32> = None;
        for id in fds {
            match self.lookup_open(id) {
                Ok(entry) => {
                    if let FdEntry::Open(ofd) = &*entry {
                        // SAFETY: `ofd.fd` is a valid open file descriptor.
                        if unsafe { libc::fsync(ofd.fd.as_raw_fd()) } != 0 && first_err.is_none() {
                            first_err = Some(last_errno());
                        }
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(Vec::new()),
        }
    }

    fn handle_pwrite(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let offset = c.u64().map_err(|_| libc::EIO)?;
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let num_bytes = c.u32().map_err(|_| libc::EIO)? as usize;
        let data = c.take(num_bytes).map_err(|_| libc::EIO)?;
        if offset > i64::MAX as u64 {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_open(fd_id)?;
        let FdEntry::Open(ofd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !ofd.writable {
            return Err(libc::EBADF);
        }

        let mut written: usize = 0;
        while written < data.len() {
            let chunk = &data[written..];
            let off = (offset as usize)
                .checked_add(written)
                .and_then(|v| i64::try_from(v).ok())
                .ok_or(libc::EFBIG)?;
            // SAFETY: `ofd.fd` is valid and `chunk` is a readable slice of `chunk.len()` bytes.
            let n = unsafe {
                libc::pwrite(ofd.fd.as_raw_fd(), chunk.as_ptr().cast(), chunk.len(), off)
            };
            if n < 0 {
                let e = last_errno();
                if e == libc::EINTR {
                    continue;
                }
                if written > 0 {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            written += n as usize;
        }

        let mut w = Writer::with_capacity(8);
        w.u64(written as u64);
        Ok(w.into_vec())
    }

    fn handle_pread(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let offset = c.u64().map_err(|_| libc::EIO)?;
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let count = c.u32().map_err(|_| libc::EIO)?;
        let _pad = c.u32().map_err(|_| libc::EIO)?;

        if offset > i64::MAX as u64 {
            return Err(libc::EINVAL);
        }
        let max_len = u64::from(self.export.config.max_message_size);
        if 8u64.saturating_add(u64::from(count)) > max_len {
            return Err(libc::ENOBUFS);
        }

        let entry = self.lookup_open(fd_id)?;
        let FdEntry::Open(ofd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !ofd.readable {
            return Err(libc::EBADF);
        }

        let total = count as usize;
        let mut out = vec![0u8; 8 + total];
        let mut read_total: usize = 0;
        while read_total < total {
            let off = offset
                .checked_add(read_total as u64)
                .and_then(|v| i64::try_from(v).ok())
                .ok_or(libc::EINVAL)?;
            let dst = &mut out[8 + read_total..];
            // SAFETY: `ofd.fd` is valid and `dst` is a writable buffer of `dst.len()` bytes.
            let n =
                unsafe { libc::pread(ofd.fd.as_raw_fd(), dst.as_mut_ptr().cast(), dst.len(), off) };
            if n < 0 {
                let e = last_errno();
                if e == libc::EINTR {
                    continue;
                }
                if read_total > 0 {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            read_total += n as usize;
        }
        out.truncate(8 + read_total);
        out[..8].copy_from_slice(&(read_total as u64).to_le_bytes());
        Ok(out)
    }

    fn handle_internal_fiemap(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        const FS_IOC_FIEMAP: u64 = 0xC020_660B;
        const STATX_ATTR_DAX: u64 = 0x0020_0000;
        const STATX_BASIC_STATS: u32 = 0x0000_07ff;

        /// Linux UAPI `struct statx` (256 bytes, identical across x86_64 and aarch64).
        #[repr(C)]
        struct LinuxStatx {
            stx_mask: u32,
            stx_blksize: u32,
            stx_attributes: u64,
            stx_nlink: u32,
            stx_uid: u32,
            stx_gid: u32,
            stx_mode: u16,
            _spare0: u16,
            stx_ino: u64,
            stx_size: u64,
            stx_blocks: u64,
            stx_attributes_mask: u64,
            _rest: [u8; 192],
        }
        const _: () = {
            assert!(std::mem::size_of::<LinuxStatx>() == 256);
            assert!(std::mem::offset_of!(LinuxStatx, stx_attributes) == 0x08);
            assert!(std::mem::offset_of!(LinuxStatx, stx_attributes_mask) == 0x38);
        };

        #[repr(C)]
        struct LinuxFiemap {
            fm_start: u64,
            fm_length: u64,
            fm_flags: u32,
            fm_mapped_extents: u32,
            fm_extent_count: u32,
            fm_reserved: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct LinuxFiemapExtent {
            fe_logical: u64,
            fe_physical: u64,
            fe_length: u64,
            fe_reserved64: [u64; 2],
            fe_flags: u32,
            fe_reserved: [u32; 3],
        }

        let mut c = Cursor::new(payload);
        let req = FiemapReq::decode(&mut c).map_err(|_| libc::EIO)?;
        let max_extents = req.max_extents.clamp(1, MAX_FIEMAP_EXTENTS);

        let entry = self.lookup_open(req.fd)?;
        let FdEntry::Open(ofd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !ofd.readable {
            return Err(libc::EBADF);
        }

        let raw_fd = ofd.fd.as_raw_fd();
        let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `raw_fd` is a valid open file descriptor.
        if unsafe { libc::fstat(raw_fd, st.as_mut_ptr()) } != 0 {
            return Err(last_errno());
        }
        // SAFETY: `fstat` succeeded.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(libc::EINVAL);
        }

        // Fail closed unless the kernel explicitly reports `STATX_ATTR_DAX` on this inode:
        // XFS with `dax=always` can silently disable DAX and fall back to the guest page cache
        // on non-DAX devices, in which case host-side DAX bypass reads would observe stale bytes.
        let mut stx = std::mem::MaybeUninit::<LinuxStatx>::zeroed();
        // SAFETY: `raw_fd` is valid, `""` is NUL-terminated, and `stx` is a 256-byte `struct statx`.
        let stx_rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                raw_fd as libc::c_int,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH as libc::c_int,
                STATX_BASIC_STATS as libc::c_uint,
                stx.as_mut_ptr(),
            )
        };
        if stx_rc != 0 {
            return Err(libc::EOPNOTSUPP);
        }
        // SAFETY: `statx` succeeded and initialized `stx`.
        let stx = unsafe { stx.assume_init() };
        let dax_active = (stx.stx_attributes_mask & STATX_ATTR_DAX) != 0
            && (stx.stx_attributes & STATX_ATTR_DAX) != 0;
        if !dax_active {
            return Err(libc::EOPNOTSUPP);
        }

        let hdr_size = std::mem::size_of::<LinuxFiemap>();
        let ext_size = std::mem::size_of::<LinuxFiemapExtent>();
        let total_bytes = hdr_size
            .checked_add((max_extents as usize).checked_mul(ext_size).ok_or(libc::ENOMEM)?)
            .ok_or(libc::ENOMEM)?;
        // Align to `u64` (8 bytes) matching both `LinuxFiemap` and `LinuxFiemapExtent`.
        let mut buf = vec![0u64; total_bytes.div_ceil(8)];
        let hdr_ptr = buf.as_mut_ptr().cast::<LinuxFiemap>();
        // SAFETY: `buf` is 8-byte aligned and sized for `LinuxFiemap` + `max_extents` entries.
        unsafe {
            hdr_ptr.write(LinuxFiemap {
                fm_start: req.start,
                fm_length: u64::MAX.saturating_sub(req.start),
                fm_flags: 0,
                fm_mapped_extents: 0,
                fm_extent_count: max_extents,
                fm_reserved: 0,
            });
            if libc::ioctl(raw_fd, FS_IOC_FIEMAP as _, hdr_ptr) != 0 {
                return Err(last_errno());
            }
        }
        // SAFETY: `ioctl(FS_IOC_FIEMAP)` succeeded and populated `hdr_ptr` and `fm_mapped_extents`.
        let mapped = unsafe { (*hdr_ptr).fm_mapped_extents }.min(max_extents) as usize;
        let ext_base =
            // SAFETY: `hdr_size` bytes past `hdr_ptr` is the start of `fm_extents[0]`, within `buf`.
            unsafe { buf.as_ptr().cast::<u8>().add(hdr_size).cast::<LinuxFiemapExtent>() };
        let mut extents = Vec::with_capacity(mapped);
        for i in 0..mapped {
            // SAFETY: `i < mapped <= max_extents`, within `buf`.
            let ext = unsafe { *ext_base.add(i) };
            extents.push(FiemapExtentWire {
                logical: ext.fe_logical,
                physical: ext.fe_physical,
                length: ext.fe_length,
                flags: ext.fe_flags,
            });
        }
        let complete = extents.last().is_none_or(|e| (e.flags & FIEMAP_EXTENT_LAST) != 0);
        let resp = FiemapResp {
            dev_major: libc::major(st.st_dev),
            dev_minor: libc::minor(st.st_dev),
            ino: st.st_ino,
            file_size: st.st_size.max(0) as u64,
            complete,
            extents,
        };
        let mut w = Writer::with_capacity(32 + mapped * FiemapExtentWire::WIRE_SIZE);
        resp.encode(&mut w).map_err(|_| libc::EIO)?;
        Ok(w.into_vec())
    }

    fn handle_mkdir_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let common = CreateCommon::decode(&mut c).map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(common.dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let mode = libc::mode_t::from(common.mode & 0o7777);
        let fd_res = FdReservation::new(&self.fds, 1)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `dir_cfd.fd` is valid and `cname` is NUL-terminated.
        if unsafe { libc::mkdirat(dir_cfd.fd.as_raw_fd(), cname.as_ptr(), mode) } != 0 {
            return Err(last_errno());
        }
        let mut rollback = CreateRollback::new(dir_cfd.fd.as_raw_fd(), &cname, libc::AT_REMOVEDIR);
        let child_fd = open_opath_child(dir_cfd.fd.as_raw_fd(), name)?;
        apply_create_owner(child_fd.as_raw_fd(), common.uid, common.gid)?;
        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
        let file_type = stat.mode & (libc::S_IFMT as u16);

        let id = fd_res.commit_one(FdEntry::Control(ControlFd { fd: child_fd, file_type }))?;
        rollback.disarm();
        let mut w = Writer::with_capacity(wire::INODE_WIRE_SIZE);
        Inode { control_fd: id, stat }.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_mknod_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let common = CreateCommon::decode(&mut c).map_err(|_| libc::EIO)?;
        let _minor = c.u32().map_err(|_| libc::EIO)?;
        let _major = c.u32().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) {
            return Err(libc::EINVAL);
        }

        let ftype = u32::from(common.mode) & libc::S_IFMT;
        if ftype != libc::S_IFREG && ftype != libc::S_IFIFO && ftype != libc::S_IFSOCK && ftype != 0
        {
            return Err(libc::EPERM);
        }

        let entry = self.lookup_control(common.dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let mode = libc::mode_t::from(common.mode);
        let fd_res = FdReservation::new(&self.fds, 1)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `dir_cfd.fd` is valid and `cname` is NUL-terminated.
        if unsafe { libc::mknodat(dir_cfd.fd.as_raw_fd(), cname.as_ptr(), mode, 0) } != 0 {
            return Err(last_errno());
        }
        let mut rollback = CreateRollback::new(dir_cfd.fd.as_raw_fd(), &cname, 0);
        let child_fd = open_opath_child(dir_cfd.fd.as_raw_fd(), name)?;
        apply_create_owner(child_fd.as_raw_fd(), common.uid, common.gid)?;
        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
        let file_type = stat.mode & (libc::S_IFMT as u16);

        let id = fd_res.commit_one(FdEntry::Control(ControlFd { fd: child_fd, file_type }))?;
        rollback.disarm();
        let mut w = Writer::with_capacity(wire::INODE_WIRE_SIZE);
        Inode { control_fd: id, stat }.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_symlink_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let uid = c.u32().map_err(|_| libc::EIO)?;
        let gid = c.u32().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        let target = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) || target.is_empty() || target.contains(&0) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let ctarget = CString::new(target).map_err(|_| libc::EINVAL)?;
        let fd_res = FdReservation::new(&self.fds, 1)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `dir_cfd.fd` is valid and `ctarget`/`cname` are NUL-terminated.
        if unsafe { libc::symlinkat(ctarget.as_ptr(), dir_cfd.fd.as_raw_fd(), cname.as_ptr()) } != 0
        {
            return Err(last_errno());
        }
        let mut rollback = CreateRollback::new(dir_cfd.fd.as_raw_fd(), &cname, 0);
        let child_fd = open_opath_child(dir_cfd.fd.as_raw_fd(), name)?;
        apply_create_owner(child_fd.as_raw_fd(), uid, gid)?;
        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
        let file_type = stat.mode & (libc::S_IFMT as u16);

        let id = fd_res.commit_one(FdEntry::Control(ControlFd { fd: child_fd, file_type }))?;
        rollback.disarm();
        let mut w = Writer::with_capacity(wire::INODE_WIRE_SIZE);
        Inode { control_fd: id, stat }.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_link_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let target_id = c.u64().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) {
            return Err(libc::EINVAL);
        }

        let dir_entry = self.lookup_control(dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*dir_entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }
        let target_entry = self.lookup_control(target_id)?;
        let FdEntry::Control(target_cfd) = &*target_entry else {
            return Err(libc::EBADF);
        };
        if target_cfd.is_dir() {
            return Err(libc::EPERM);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let fd_res = FdReservation::new(&self.fds, 1)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // Prefer `linkat(AT_EMPTY_PATH)`, falling back to `/proc/self/fd/<fd>` with
        // `AT_SYMLINK_FOLLOW` when running without `CAP_DAC_READ_SEARCH` (e.g. unprivileged tests).
        // SAFETY: `target_cfd.fd` and `dir_cfd.fd` are valid fds; empty string and `cname` are NUL-terminated.
        let rc = unsafe {
            libc::linkat(
                target_cfd.fd.as_raw_fd(),
                c"".as_ptr(),
                dir_cfd.fd.as_raw_fd(),
                cname.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        if rc != 0 {
            let e = last_errno();
            if e == libc::ENOENT || e == libc::EPERM || e == libc::EACCES {
                let proc_path = proc_fd_cpath(target_cfd.fd.as_raw_fd());
                // SAFETY: `proc_path` and `cname` are NUL-terminated.
                if unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        proc_path.as_ptr(),
                        dir_cfd.fd.as_raw_fd(),
                        cname.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                } != 0
                {
                    return Err(last_errno());
                }
            } else {
                return Err(e);
            }
        }
        let mut rollback = CreateRollback::new(dir_cfd.fd.as_raw_fd(), &cname, 0);
        let child_fd = open_opath_child(dir_cfd.fd.as_raw_fd(), name)?;
        let stat = fstat_to_statx(child_fd.as_raw_fd())?;
        let file_type = stat.mode & (libc::S_IFMT as u16);

        let id = fd_res.commit_one(FdEntry::Control(ControlFd { fd: child_fd, file_type }))?;
        rollback.disarm();
        let mut w = Writer::with_capacity(wire::INODE_WIRE_SIZE);
        Inode { control_fd: id, stat }.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_fstat_fs(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `fstatfs` writes into `st` for valid fd `cfd.fd`.
        if unsafe { libc::fstatfs(cfd.fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(last_errno());
        }
        // SAFETY: `fstatfs` succeeded.
        let st = unsafe { st.assume_init() };
        let resp = StatFs {
            fs_type: st.f_type as u64,
            block_size: st.f_bsize as i64,
            blocks: st.f_blocks as u64,
            blocks_free: st.f_bfree as u64,
            blocks_available: st.f_bavail as u64,
            files: st.f_files as u64,
            files_free: st.f_ffree as u64,
            name_length: st.f_namelen as u64,
        };
        let mut w = Writer::with_capacity(64);
        resp.encode(&mut w);
        Ok(w.into_vec())
    }

    fn handle_fallocate(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let mode = c.u64().map_err(|_| libc::EIO)?;
        let offset = c.u64().map_err(|_| libc::EIO)?;
        let length = c.u64().map_err(|_| libc::EIO)?;

        let entry = self.lookup_open(fd_id)?;
        let FdEntry::Open(ofd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !ofd.writable {
            return Err(libc::EBADF);
        }
        let mode_i32 = i32::try_from(mode).map_err(|_| libc::EINVAL)?;
        let off_i64 = i64::try_from(offset).map_err(|_| libc::EINVAL)?;
        let len_i64 = i64::try_from(length).map_err(|_| libc::EINVAL)?;
        // SAFETY: `ofd.fd` is a valid writable file descriptor.
        if unsafe { libc::fallocate(ofd.fd.as_raw_fd(), mode_i32, off_i64, len_i64) } != 0 {
            return Err(last_errno());
        }
        Ok(Vec::new())
    }

    fn handle_read_link_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !cfd.is_symlink() {
            return Err(libc::EINVAL);
        }
        let mut buf = vec![0u8; MAX_SYMLINK_BYTES];
        // SAFETY: `cfd.fd` is an `O_PATH` symlink fd; Linux `readlinkat(fd, "", ...)` reads it directly.
        let n = unsafe {
            libc::readlinkat(cfd.fd.as_raw_fd(), c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n < 0 {
            return Err(last_errno());
        }
        let target = &buf[..n as usize];
        let mut w = Writer::with_capacity(2 + target.len());
        w.sized_bytes(target).map_err(|_| libc::ENAMETOOLONG)?;
        Ok(w.into_vec())
    }

    fn handle_flush(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let _entry = self.lookup_open(fd_id)?;
        Ok(Vec::new())
    }

    fn handle_unlink_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let flags = c.u32().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if !is_safe_name(name) {
            return Err(libc::EINVAL);
        }
        if flags & !(libc::AT_REMOVEDIR as u32) != 0 {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(dir_fd)?;
        let FdEntry::Control(dir_cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !dir_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `dir_cfd.fd` is valid and `cname` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_cfd.fd.as_raw_fd(), cname.as_ptr(), flags as i32) } != 0 {
            return Err(last_errno());
        }
        Ok(Vec::new())
    }

    fn handle_rename_at(&self, payload: &[u8], with_flags: bool) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let old_dir = c.u64().map_err(|_| libc::EIO)?;
        let new_dir = c.u64().map_err(|_| libc::EIO)?;
        let old_name = c.sized_bytes().map_err(|_| libc::EIO)?;
        let new_name = c.sized_bytes().map_err(|_| libc::EIO)?;
        let flags = if with_flags { c.u32().map_err(|_| libc::EIO)? } else { 0 };
        if !is_safe_name(old_name) || !is_safe_name(new_name) {
            return Err(libc::EINVAL);
        }

        let old_entry = self.lookup_control(old_dir)?;
        let FdEntry::Control(old_cfd) = &*old_entry else {
            return Err(libc::EBADF);
        };
        let new_entry = self.lookup_control(new_dir)?;
        let FdEntry::Control(new_cfd) = &*new_entry else {
            return Err(libc::EBADF);
        };
        if !old_cfd.is_dir() || !new_cfd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let c_old = CString::new(old_name).map_err(|_| libc::EINVAL)?;
        let c_new = CString::new(new_name).map_err(|_| libc::EINVAL)?;
        let _ns = self.export.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let rc = if flags == 0 {
            // SAFETY: both directory fds and C strings are valid.
            unsafe {
                libc::renameat(
                    old_cfd.fd.as_raw_fd(),
                    c_old.as_ptr(),
                    new_cfd.fd.as_raw_fd(),
                    c_new.as_ptr(),
                )
            }
        } else {
            // SAFETY: `SYS_renameat2` takes valid directory fds, NUL-terminated names, and flags.
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    old_cfd.fd.as_raw_fd(),
                    c_old.as_ptr(),
                    new_cfd.fd.as_raw_fd(),
                    c_new.as_ptr(),
                    flags as libc::c_uint,
                ) as i32
            }
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok(Vec::new())
    }

    fn handle_getdents64(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let dir_fd = c.u64().map_err(|_| libc::EIO)?;
        let raw_count = c.i32().map_err(|_| libc::EIO)?;
        let _pad = c.u32().map_err(|_| libc::EIO)?;

        let entry = self.lookup_open(dir_fd)?;
        let FdEntry::Open(ofd) = &*entry else {
            return Err(libc::EBADF);
        };
        if !ofd.is_dir() {
            return Err(libc::ENOTDIR);
        }

        let seek0 = raw_count < 0;
        let max_msg = self.export.config.max_message_size as usize;
        // Cap kernel read budget to fit well inside one LISAFS response message.
        let count = (raw_count.unsigned_abs() as usize).min(max_msg / 2);

        let _dir_guard = ofd.dir_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if seek0 {
            // SAFETY: `ofd.fd` is a valid open directory fd.
            if unsafe { libc::lseek(ofd.fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
                return Err(last_errno());
            }
        }

        let mut raw_buf = [0u8; 8192];
        let mut dirents: Vec<Dirent64> = Vec::new();
        let mut encoded_bytes: usize = 2; // leading u16 count
        let mut bytes_read: usize = 0;

        while bytes_read < count {
            let chunk_len = raw_buf.len().min(count - bytes_read);
            // SAFETY: `SYS_getdents64` writes at most `chunk_len` bytes into `raw_buf`.
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    ofd.fd.as_raw_fd(),
                    raw_buf.as_mut_ptr(),
                    chunk_len,
                )
            };
            if n < 0 {
                let e = last_errno();
                if e == libc::EINVAL && chunk_len < UNIX_DIRENT_MAX_SIZE && !dirents.is_empty() {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            let filled = n as usize;
            bytes_read = bytes_read.saturating_add(filled);
            parse_linux_dirents64(&raw_buf[..filled], max_msg, &mut encoded_bytes, &mut dirents)?;
            if dirents.len() >= usize::from(u16::MAX) {
                break;
            }
        }

        let mut w = Writer::with_capacity(encoded_bytes);
        let num = u16::try_from(dirents.len()).map_err(|_| libc::EIO)?;
        w.u16(num);
        for d in dirents {
            d.encode(&mut w).map_err(|_| libc::EIO)?;
        }
        Ok(w.into_vec())
    }

    fn handle_fget_xattr(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let buf_size = c.u32().map_err(|_| libc::EIO)? as usize;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if name.is_empty() || name.contains(&0) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if cfd.is_symlink() {
            return Err(libc::ENODATA);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let proc_path = proc_fd_cpath(cfd.fd.as_raw_fd());
        let max_cap = MAX_XATTR_VALUE_BYTES
            .min((self.export.config.max_message_size as usize).saturating_sub(2));
        if buf_size == 0 {
            // Upstream gVisor sends `buf_size == 0` when probing an xattr's size and derives the
            // size from the returned value bytes (`pkg/lisafs/client_file.go:GetXattr`). Retrieve
            // the full bounded value so size probes succeed instead of returning ERANGE.
            for _ in 0..2 {
                // SAFETY: `proc_path` and `cname` are NUL-terminated.
                let probed = unsafe {
                    libc::getxattr(proc_path.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0)
                };
                if probed < 0 {
                    return Err(last_errno());
                }
                let probe_len = probed as usize;
                if probe_len == 0 {
                    let mut w = Writer::with_capacity(2);
                    w.u16(0);
                    return Ok(w.into_vec());
                }
                if probe_len > max_cap {
                    return Err(libc::ERANGE);
                }
                let mut val = vec![0u8; probe_len];
                // SAFETY: `proc_path` and `cname` are NUL-terminated; `val` has length `probe_len`.
                let n = unsafe {
                    libc::getxattr(
                        proc_path.as_ptr(),
                        cname.as_ptr(),
                        val.as_mut_ptr().cast(),
                        val.len(),
                    )
                };
                if n < 0 {
                    let e = last_errno();
                    if e == libc::ERANGE {
                        continue;
                    }
                    return Err(e);
                }
                let slice = &val[..n as usize];
                let mut w = Writer::with_capacity(2 + slice.len());
                w.sized_bytes(slice).map_err(|_| libc::E2BIG)?;
                return Ok(w.into_vec());
            }
            return Err(libc::ERANGE);
        }
        let cap = buf_size.min(max_cap);
        let mut val = vec![0u8; cap];
        // SAFETY: `proc_path` and `cname` are NUL-terminated; `val` has length `cap`.
        let n = unsafe {
            libc::getxattr(proc_path.as_ptr(), cname.as_ptr(), val.as_mut_ptr().cast(), val.len())
        };
        if n < 0 {
            return Err(last_errno());
        }
        let slice = &val[..n as usize];
        let mut w = Writer::with_capacity(2 + slice.len());
        w.sized_bytes(slice).map_err(|_| libc::E2BIG)?;
        Ok(w.into_vec())
    }

    fn handle_fset_xattr(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let flags = c.u32().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        let value = c.sized_bytes().map_err(|_| libc::EIO)?;
        if name.is_empty() || name.contains(&0) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if cfd.is_symlink() {
            return Err(libc::EPERM);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let proc_path = proc_fd_cpath(cfd.fd.as_raw_fd());
        // SAFETY: `proc_path` and `cname` are NUL-terminated; `value` is a valid slice.
        if unsafe {
            libc::setxattr(
                proc_path.as_ptr(),
                cname.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                flags as i32,
            )
        } != 0
        {
            return Err(last_errno());
        }
        Ok(Vec::new())
    }

    fn handle_flist_xattr(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let req_size = c.u64().map_err(|_| libc::EIO)?;

        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if cfd.is_symlink() {
            let mut w = Writer::with_capacity(2);
            w.u16(0);
            return Ok(w.into_vec());
        }

        let proc_path = proc_fd_cpath(cfd.fd.as_raw_fd());
        let max_cap = MAX_XATTR_LIST_BYTES
            .min((self.export.config.max_message_size as usize).saturating_sub(2));
        let buf = if req_size == 0 {
            // Upstream gVisor sends `size == 0` when probing `listxattr` buffer length and derives
            // the size from the returned xattr names. Retrieve the full bounded list.
            let mut out = None;
            for _ in 0..2 {
                // SAFETY: `proc_path` is NUL-terminated.
                let probed =
                    unsafe { libc::listxattr(proc_path.as_ptr(), std::ptr::null_mut(), 0) };
                if probed < 0 {
                    return Err(last_errno());
                }
                let probe_len = probed as usize;
                if probe_len == 0 {
                    let mut w = Writer::with_capacity(2);
                    w.u16(0);
                    return Ok(w.into_vec());
                }
                if probe_len > max_cap {
                    return Err(libc::ERANGE);
                }
                let mut tmp = vec![0u8; probe_len];
                // SAFETY: `proc_path` is NUL-terminated and `tmp` has `probe_len` writable bytes.
                let n = unsafe {
                    libc::listxattr(proc_path.as_ptr(), tmp.as_mut_ptr().cast(), tmp.len())
                };
                if n < 0 {
                    let e = last_errno();
                    if e == libc::ERANGE {
                        continue;
                    }
                    return Err(e);
                }
                tmp.truncate(n as usize);
                out = Some(tmp);
                break;
            }
            out.ok_or(libc::ERANGE)?
        } else {
            let cap = (req_size as usize).min(max_cap);
            let mut tmp = vec![0u8; cap];
            // SAFETY: `proc_path` is NUL-terminated and `tmp` has `cap` writable bytes.
            let n =
                unsafe { libc::listxattr(proc_path.as_ptr(), tmp.as_mut_ptr().cast(), tmp.len()) };
            if n < 0 {
                return Err(last_errno());
            }
            tmp.truncate(n as usize);
            tmp
        };
        let items: Vec<&[u8]> = buf.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
        let mut w = Writer::with_capacity(2 + buf.len());
        w.string_array(&items).map_err(|_| libc::EIO)?;
        Ok(w.into_vec())
    }

    fn handle_fremove_xattr(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        if self.export.config.read_only {
            return Err(libc::EROFS);
        }
        let mut c = Cursor::new(payload);
        let fd_id = c.u64().map_err(|_| libc::EIO)?;
        let name = c.sized_bytes().map_err(|_| libc::EIO)?;
        if name.is_empty() || name.contains(&0) {
            return Err(libc::EINVAL);
        }

        let entry = self.lookup_control(fd_id)?;
        let FdEntry::Control(cfd) = &*entry else {
            return Err(libc::EBADF);
        };
        if cfd.is_symlink() {
            return Err(libc::EPERM);
        }

        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let proc_path = proc_fd_cpath(cfd.fd.as_raw_fd());
        // SAFETY: `proc_path` and `cname` are NUL-terminated.
        if unsafe { libc::removexattr(proc_path.as_ptr(), cname.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        Ok(Vec::new())
    }
}

fn encode_error(errno: i32) -> (Mid, Vec<u8>) {
    let mut w = Writer::with_capacity(4);
    ErrorResp { errno: errno.max(1) as u32 }.encode(&mut w);
    (MID_ERROR, w.into_vec())
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn proc_fd_cpath(fd: RawFd) -> CString {
    // Format is strictly ASCII digits with no NUL bytes.
    CString::new(format!("/proc/self/fd/{fd}")).expect("numeric fd path has no NUL")
}

fn open_opath_dot(dir_fd: RawFd) -> Result<OwnedFd, i32> {
    // SAFETY: `dir_fd` is a valid directory fd and `"."` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c".".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is a newly opened valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_opath_child(dir_fd: RawFd, name: &[u8]) -> Result<OwnedFd, i32> {
    let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
    // SAFETY: `dir_fd` is valid and `cname` is NUL-terminated.
    let fd = unsafe {
        libc::openat(dir_fd, cname.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is a newly opened valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn reopen_proc_fd(fd: RawFd, flags: i32) -> Result<OwnedFd, i32> {
    let proc_path = proc_fd_cpath(fd);
    // Do NOT pass `O_NOFOLLOW`: `/proc/self/fd/<N>` is a magic symlink.
    // SAFETY: `proc_path` is NUL-terminated.
    let new_fd = unsafe { libc::openat(libc::AT_FDCWD, proc_path.as_ptr(), flags) };
    if new_fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `new_fd` is a newly opened valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

fn fchmod_proc_fd(fd: RawFd, mode: libc::mode_t) -> Result<(), i32> {
    let proc_path = proc_fd_cpath(fd);
    // SAFETY: `proc_path` is NUL-terminated.
    if unsafe { libc::chmod(proc_path.as_ptr(), mode) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn utimens_proc_fd(fd: RawFd, is_symlink: bool, times: &[libc::timespec; 2]) -> Result<(), i32> {
    if is_symlink {
        // Linux `utimensat` with `AT_EMPTY_PATH` is not supported on all kernels for symlinks;
        // try `/proc/self/fd/<fd>` with `AT_SYMLINK_NOFOLLOW` or return EOPNOTSUPP.
        let proc_path = proc_fd_cpath(fd);
        // SAFETY: `proc_path` is NUL-terminated and `times` has 2 valid entries.
        if unsafe { libc::utimensat(libc::AT_FDCWD, proc_path.as_ptr(), times.as_ptr(), 0) } != 0 {
            return Err(last_errno());
        }
        return Ok(());
    }
    let proc_path = proc_fd_cpath(fd);
    // SAFETY: `proc_path` is NUL-terminated and `times` has 2 valid entries.
    if unsafe { libc::utimensat(libc::AT_FDCWD, proc_path.as_ptr(), times.as_ptr(), 0) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn fchown_empty_path(fd: RawFd, uid: libc::uid_t, gid: libc::gid_t) -> Result<(), i32> {
    // SAFETY: `fd` is valid and `""` is NUL-terminated.
    if unsafe { libc::fchownat(fd, c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn apply_create_owner(fd: RawFd, uid: u32, gid: u32) -> Result<(), i32> {
    if uid == NO_UID && gid == NO_GID {
        return Ok(());
    }
    let target_uid = if uid == NO_UID { u32::MAX as libc::uid_t } else { uid as libc::uid_t };
    let target_gid = if gid == NO_GID { u32::MAX as libc::gid_t } else { gid as libc::gid_t };
    // Avoid `EPERM` on unprivileged hosts when requested owner already matches the effective IDs.
    // SAFETY: `geteuid` and `getegid` are always safe to call.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if (uid == NO_UID || target_uid == euid) && (gid == NO_GID || target_gid == egid) {
        return Ok(());
    }
    fchown_empty_path(fd, target_uid, target_gid)
}

fn fstat_to_statx(fd: RawFd) -> Result<Statx, i32> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fstatat` with `AT_EMPTY_PATH` works on both `O_PATH` and regular fds.
    if unsafe { libc::fstatat(fd, c"".as_ptr(), st.as_mut_ptr(), libc::AT_EMPTY_PATH) } != 0 {
        return Err(last_errno());
    }
    // SAFETY: `fstatat` succeeded.
    let st = unsafe { st.assume_init() };
    Ok(Statx {
        mask: STATX_BASIC_STATS,
        blksize: st.st_blksize as u32,
        attributes: 0,
        nlink: st.st_nlink as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        mode: st.st_mode as u16,
        ino: st.st_ino,
        size: st.st_size as u64,
        blocks: st.st_blocks as u64,
        attributes_mask: 0,
        atime: StatxTimestamp { sec: st.st_atime, nsec: st.st_atime_nsec as u32 },
        btime: StatxTimestamp::default(),
        ctime: StatxTimestamp { sec: st.st_ctime, nsec: st.st_ctime_nsec as u32 },
        mtime: StatxTimestamp { sec: st.st_mtime, nsec: st.st_mtime_nsec as u32 },
        rdev_major: libc::major(st.st_rdev),
        rdev_minor: libc::minor(st.st_rdev),
        dev_major: libc::major(st.st_dev),
        dev_minor: libc::minor(st.st_dev),
    })
}

fn parse_linux_dirents64(
    buf: &[u8],
    max_msg: usize,
    encoded_bytes: &mut usize,
    out: &mut Vec<Dirent64>,
) -> Result<(), i32> {
    let mut pos: usize = 0;
    while pos < buf.len() {
        // `struct linux_dirent64`: d_ino (u64), d_off (i64), d_reclen (u16), d_type (u8), d_name[]
        if buf.len().saturating_sub(pos) < 19 {
            return Err(libc::EIO);
        }
        let ino = u64::from_le_bytes(buf[pos..pos + 8].try_into().map_err(|_| libc::EIO)?);
        let off = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().map_err(|_| libc::EIO)?);
        let reclen =
            u16::from_le_bytes(buf[pos + 16..pos + 18].try_into().map_err(|_| libc::EIO)?) as usize;
        let d_type = buf[pos + 18];
        if reclen < 19 || pos.saturating_add(reclen) > buf.len() {
            return Err(libc::EIO);
        }
        let name_field = &buf[pos + 19..pos + reclen];
        let nul = name_field.iter().position(|&b| b == 0).unwrap_or(name_field.len());
        let name = name_field[..nul].to_vec();
        let entry = Dirent64 { ino, dev_minor: 0, dev_major: 0, off, d_type, name };
        let need = entry.encoded_len().map_err(|_| libc::EIO)?;
        if encoded_bytes.saturating_add(need) > max_msg {
            break;
        }
        *encoded_bytes += need;
        out.push(entry);
        pos += reclen;
    }
    Ok(())
}

/// Binds an `AF_VSOCK` `SOCK_STREAM` listener on `VMADDR_CID_ANY:port`.
pub fn bind_vsock(port: u32) -> std::io::Result<OwnedFd> {
    // SAFETY: standard Linux AF_VSOCK socket creation.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created valid socket descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;

    // SAFETY: `addr` is a properly initialized `sockaddr_vm`.
    if unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `owned` is a bound `AF_VSOCK` listening socket.
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

/// Handle to send the final reply to a `MID_INTERNAL_SHUTDOWN` request after the caller has
/// dropped [`ExportRoot`] and unmounted the exported filesystem.
pub struct ShutdownResponder {
    sock: Arc<OwnedFd>,
}

impl ShutdownResponder {
    /// Sends `MID_INTERNAL_SHUTDOWN` (empty OK payload) if `res` is `Ok(())`, or
    /// `MID_ERROR(errno)` if `res` is `Err(errno)`, then closes the stream.
    pub fn finish(self, res: Result<(), i32>) {
        let never_stop = AtomicBool::new(false);
        let mut frame = Vec::with_capacity(16);
        let (mid, body) = match res {
            Ok(()) => (MID_INTERNAL_SHUTDOWN, Vec::new()),
            Err(errno) => encode_error(errno),
        };
        // Best-effort final shutdown reply; peer may have closed on timeout.
        let _ = write_sock_frame_fd(self.sock.as_raw_fd(), mid, &body, &mut frame, &never_stop);
    }
}

struct ShutdownHook {
    slot: Mutex<Option<Arc<OwnedFd>>>,
    wake_efd: OwnedFd,
}

impl ShutdownHook {
    fn new() -> std::io::Result<Self> {
        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates a fresh eventfd.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created valid file descriptor.
        let wake_efd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { slot: Mutex::new(None), wake_efd })
    }

    fn claim(&self, sock: Arc<OwnedFd>) -> bool {
        let mut guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_some() {
            return false;
        }
        *guard = Some(sock);
        drop(guard);
        let one: u64 = 1;
        // SAFETY: `self.wake_efd` is a valid non-blocking eventfd; `one` is an 8-byte counter.
        let _ = unsafe { libc::write(self.wake_efd.as_raw_fd(), (&raw const one).cast(), 8) };
        true
    }

    fn take(&self) -> Option<Arc<OwnedFd>> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// Serves a single sock-framed LISAFS stream (`[payload_len: u32][mid: u16][pad: u16][payload]`)
/// until EOF or `stop` is signaled.
pub fn serve_stream(
    stream: std::fs::File,
    session: Arc<Session>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    serve_stream_fd(Arc::new(OwnedFd::from(stream)), session, stop, None)
}

fn serve_stream_fd(
    stream: Arc<OwnedFd>,
    session: Arc<Session>,
    stop: Arc<AtomicBool>,
    shutdown_hook: Option<&Arc<ShutdownHook>>,
) -> std::io::Result<()> {
    let raw_fd = stream.as_raw_fd();
    let max_msg = session.export.config.max_message_size as usize;
    let mut reader = StreamReader::new(raw_fd);
    let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
    let mut payload_buf = Vec::new();
    let mut tx_frame = Vec::with_capacity(4096);

    while !stop.load(Ordering::Acquire) {
        if !reader.read_exact_or_eof(&mut hdr_buf, &stop)? {
            return Ok(());
        }
        let hdr = SockHeader::decode(&hdr_buf);
        let payload_len = hdr.payload_len as usize;
        if payload_len > max_msg {
            let (err_mid, err_body) = encode_error(libc::EIO);
            // Best-effort error reply before closing oversized framing connection.
            let _ = write_sock_frame_fd(raw_fd, err_mid, &err_body, &mut tx_frame, &stop);
            return Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        payload_buf.resize(payload_len, 0);
        if payload_len > 0 && !reader.read_exact_or_eof(&mut payload_buf, &stop)? {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated LISAFS payload",
            ));
        }
        if hdr.mid == MID_INTERNAL_SHUTDOWN {
            if !session.export.config.allow_internal_shutdown {
                let (err_mid, err_body) = encode_error(libc::EOPNOTSUPP);
                write_sock_frame_fd(raw_fd, err_mid, &err_body, &mut tx_frame, &stop)?;
                continue;
            }
            if let Some(hook) = shutdown_hook {
                if hook.claim(Arc::clone(&stream)) {
                    stop.store(true, Ordering::Release);
                    return Ok(());
                }
                let (err_mid, err_body) = encode_error(libc::EBUSY);
                write_sock_frame_fd(raw_fd, err_mid, &err_body, &mut tx_frame, &stop)?;
                return Ok(());
            }
            stop.store(true, Ordering::Release);
            let never_stop = AtomicBool::new(false);
            write_sock_frame_fd(raw_fd, MID_INTERNAL_SHUTDOWN, &[], &mut tx_frame, &never_stop)?;
            return Ok(());
        }
        let (resp_mid, resp_body) = session.dispatch(hdr.mid, &payload_buf);
        write_sock_frame_fd(raw_fd, resp_mid, &resp_body, &mut tx_frame, &stop)?;
    }
    Ok(())
}

/// Buffered non-blocking reader for sock-framed LISAFS streams.
///
/// Reads up to 64 KiB per `recv(MSG_DONTWAIT)` so a coalesced header+payload frame is consumed in
/// a single syscall, falling back to `poll(POLLIN)` only on `EAGAIN`.
struct StreamReader {
    fd: RawFd,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
}

impl StreamReader {
    fn new(fd: RawFd) -> Self {
        Self { fd, buf: vec![0u8; 64 * 1024], pos: 0, len: 0 }
    }

    fn read_exact_or_eof(&mut self, out: &mut [u8], stop: &AtomicBool) -> std::io::Result<bool> {
        let mut got = 0usize;
        while got < out.len() {
            if self.pos < self.len {
                let avail = self.len - self.pos;
                let take = avail.min(out.len() - got);
                out[got..got + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                got += take;
                continue;
            }
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let remaining = out.len() - got;
            // For large payloads, receive directly into `out` to avoid an extra copy.
            let n = if remaining >= self.buf.len() {
                // SAFETY: `self.fd` is a valid stream socket and `out[got..]` is writable.
                unsafe {
                    libc::recv(
                        self.fd,
                        out[got..].as_mut_ptr().cast(),
                        remaining,
                        libc::MSG_DONTWAIT,
                    )
                }
            } else {
                self.pos = 0;
                self.len = 0;
                // SAFETY: `self.fd` is a valid stream socket and `self.buf` is writable.
                let r = unsafe {
                    libc::recv(
                        self.fd,
                        self.buf.as_mut_ptr().cast(),
                        self.buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if r > 0 {
                    self.len = r as usize;
                    continue;
                }
                r
            };
            if n > 0 {
                got += n as usize;
                continue;
            }
            if n == 0 {
                if stop.load(Ordering::Acquire) {
                    return Ok(false);
                }
                return if got == 0 {
                    Ok(false)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated LISAFS stream",
                    ))
                };
            }
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                let _ = poll_events(self.fd, libc::POLLIN, 200)?;
                continue;
            }
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            return Err(e);
        }
        Ok(true)
    }
}

fn write_sock_frame_fd(
    fd: RawFd,
    mid: Mid,
    payload: &[u8],
    frame: &mut Vec<u8>,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EMSGSIZE))?;
    let hdr = SockHeader { payload_len: len, mid }.encode();
    frame.clear();
    frame.reserve(SOCK_HEADER_LEN + payload.len());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(payload);

    let mut sent = 0usize;
    while sent < frame.len() {
        if stop.load(Ordering::Acquire) {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "server stopping"));
        }
        let chunk = &frame[sent..];
        // SAFETY: `fd` is a valid stream socket and `chunk` is readable for `chunk.len()` bytes.
        let n = unsafe {
            libc::send(
                fd,
                chunk.as_ptr().cast(),
                chunk.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                let _ = poll_events(fd, libc::POLLOUT, 200)?;
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "zero-byte send on LISAFS stream",
            ));
        }
        sent += n as usize;
    }
    Ok(())
}

fn read_exact_fd_or_eof(fd: RawFd, buf: &mut [u8], stop: &AtomicBool) -> std::io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        // SAFETY: `fd` is a valid stream socket and `buf[got..]` is writable.
        let n = unsafe {
            libc::recv(fd, buf[got..].as_mut_ptr().cast(), buf.len() - got, libc::MSG_DONTWAIT)
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                let _ = poll_events(fd, libc::POLLIN, 200)?;
                continue;
            }
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            return Err(e);
        }
        if n == 0 {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            return if got == 0 {
                Ok(false)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated LISAFS header",
                ))
            };
        }
        got += n as usize;
    }
    Ok(true)
}

fn poll_events(fd: RawFd, events: libc::c_short, timeout_ms: i32) -> std::io::Result<bool> {
    let mut pfd = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: `pfd` points to a single valid `pollfd`.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    Ok(rc > 0)
}

/// Length in bytes of the little-endian `u64` connection generation prefix sent at the start of
/// each stream when [`Config::shared_session`] is enabled.
///
/// Each logical client connection chooses a strictly increasing non-zero generation so parallel
/// channels for the same client join one [`Session`] while a reconnecting client immediately starts
/// a fresh [`Session`] (and shuts down any lingering streams from the prior generation) without
/// racing asynchronous EOF delivery on old streams.
pub const SHARED_SESSION_GEN_LEN: usize = 8;

struct SharedSessionState {
    current_gen: u64,
    active_streams: usize,
    session: Option<Arc<Session>>,
    active_sockets: Vec<Arc<OwnedFd>>,
}

struct SharedSessionPool {
    export: Arc<ExportRoot>,
    state: Mutex<SharedSessionState>,
}

struct SharedSessionLease {
    pool: Arc<SharedSessionPool>,
    generation: u64,
    session: Arc<Session>,
    sock: Arc<OwnedFd>,
}

impl SharedSessionPool {
    fn new(export: Arc<ExportRoot>) -> Self {
        Self {
            export,
            state: Mutex::new(SharedSessionState {
                current_gen: 0,
                active_streams: 0,
                session: None,
                active_sockets: Vec::new(),
            }),
        }
    }

    fn acquire(
        self: &Arc<Self>,
        generation: u64,
        sock: Arc<OwnedFd>,
    ) -> Result<SharedSessionLease, i32> {
        if generation == 0 {
            return Err(libc::EINVAL);
        }
        let (session, stale_sockets) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if generation < st.current_gen {
                return Err(libc::ECONNRESET);
            }
            if generation > st.current_gen {
                let old_socks = std::mem::take(&mut st.active_sockets);
                let fresh = Arc::new(Session::new(Arc::clone(&self.export)));
                st.current_gen = generation;
                st.active_streams = 1;
                st.session = Some(Arc::clone(&fresh));
                st.active_sockets.push(Arc::clone(&sock));
                (fresh, old_socks)
            } else {
                st.active_streams = st.active_streams.saturating_add(1);
                let existing = st
                    .session
                    .get_or_insert_with(|| Arc::new(Session::new(Arc::clone(&self.export))))
                    .clone();
                st.active_sockets.push(Arc::clone(&sock));
                (existing, Vec::new())
            }
        };
        // Shut down lingering sockets from the superseded generation outside the pool lock so
        // their worker threads exit immediately and release old OS FDs.
        for old in stale_sockets {
            // SAFETY: `old` is kept open by `Arc<OwnedFd>` for the duration of `shutdown`.
            unsafe {
                libc::shutdown(old.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        Ok(SharedSessionLease { pool: Arc::clone(self), generation, session, sock })
    }
}

impl Drop for SharedSessionLease {
    fn drop(&mut self) {
        let mut st = self.pool.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.active_sockets.retain(|s| !Arc::ptr_eq(s, &self.sock));
        if st.current_gen == self.generation {
            st.active_streams = st.active_streams.saturating_sub(1);
            if st.active_streams == 0 {
                // Drop the mounted session and all its FDIDs once the last stream of the current
                // generation disconnects so OS FDs are released promptly even before a reconnect.
                st.session = None;
            }
        }
    }
}

fn poll_listener_or_wake(
    listener_fd: RawFd,
    wake_fd: RawFd,
    timeout_ms: i32,
) -> std::io::Result<bool> {
    let mut pfds = [
        libc::pollfd { fd: listener_fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
    ];
    // SAFETY: `pfds` points to 2 valid `pollfd` structs.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    Ok(rc > 0 && (pfds[0].revents & libc::POLLIN) != 0)
}

/// Accepts connections on `listener_fd` (any `AF_VSOCK`, `AF_UNIX`, or `AF_INET` stream socket)
/// and serves LISAFS until `stop` becomes `true`.
pub fn serve_listener(
    listener_fd: OwnedFd,
    export: Arc<ExportRoot>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    if let Some(responder) = serve_listener_with_shutdown(listener_fd, export, stop)? {
        responder.finish(Ok(()));
    }
    Ok(())
}

/// Accepts connections on `listener_fd` until `stop` becomes `true` or an internal
/// `MID_INTERNAL_SHUTDOWN` RPC arrives (when [`Config::allow_internal_shutdown`] is enabled).
///
/// Joins every worker thread and drops all sessions (and its own `Arc<ExportRoot>`) before
/// returning, so a caller that moves its sole `Arc<ExportRoot>` into this function can safely
/// `sync()` + `umount2()` the exported filesystem and then call [`ShutdownResponder::finish`].
pub fn serve_listener_with_shutdown(
    listener_fd: OwnedFd,
    export: Arc<ExportRoot>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<Option<ShutdownResponder>> {
    let shutdown_hook = Arc::new(ShutdownHook::new()?);
    let shared_pool =
        export.config.shared_session.then(|| Arc::new(SharedSessionPool::new(Arc::clone(&export))));
    let mut workers: Vec<(Arc<AtomicBool>, Arc<OwnedFd>, std::thread::JoinHandle<()>)> = Vec::new();

    while !stop.load(Ordering::Acquire) {
        // Reap finished worker threads so long-lived exports stay bounded.
        let mut i = 0;
        while i < workers.len() {
            if workers[i].0.load(Ordering::Acquire) {
                let (_, _, handle) = workers.swap_remove(i);
                // Ignore worker panic during reap; connection errors are handled per stream.
                let _ = handle.join();
            } else {
                i += 1;
            }
        }

        if !poll_listener_or_wake(listener_fd.as_raw_fd(), shutdown_hook.wake_efd.as_raw_fd(), 200)?
        {
            continue;
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: `listener_fd` is a valid listening stream socket.
        let client_fd = unsafe {
            libc::accept4(
                listener_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                continue;
            }
            return Err(e);
        }
        // SAFETY: `client_fd` is a newly accepted valid file descriptor.
        let stream = Arc::new(unsafe { OwnedFd::from_raw_fd(client_fd) });
        let stream_w = Arc::clone(&stream);
        let pool_w = shared_pool.clone();
        let export_w = Arc::clone(&export);
        let stop_clone = Arc::clone(&stop);
        let hook_w = Arc::clone(&shutdown_hook);
        let done = Arc::new(AtomicBool::new(false));
        let done_worker = Arc::clone(&done);
        let handle = std::thread::spawn(move || {
            if let Some(pool) = pool_w {
                let mut gen_buf = [0u8; SHARED_SESSION_GEN_LEN];
                if let Ok(true) =
                    read_exact_fd_or_eof(stream_w.as_raw_fd(), &mut gen_buf, &stop_clone)
                {
                    let generation = u64::from_le_bytes(gen_buf);
                    if let Ok(lease) = pool.acquire(generation, Arc::clone(&stream_w)) {
                        // Stream-level peer disconnect errors are expected; keep lease alive for
                        // the stream's lifetime.
                        let _ = serve_stream_fd(
                            stream_w,
                            Arc::clone(&lease.session),
                            stop_clone,
                            Some(&hook_w),
                        );
                        drop(lease);
                    }
                }
            } else {
                let session = Arc::new(Session::new(export_w));
                // Stream-level peer disconnect errors are expected on standalone connections.
                let _ = serve_stream_fd(stream_w, session, stop_clone, Some(&hook_w));
            }
            done_worker.store(true, Ordering::Release);
        });
        workers.push((done, stream, handle));
    }

    let shutdown_sock = shutdown_hook.take();
    // Wake any worker blocked in stream I/O immediately on shutdown before joining, while keeping
    // the socket that requested `MID_INTERNAL_SHUTDOWN` open for its post-unmount reply.
    for (_, stream, _) in &workers {
        if shutdown_sock.as_ref().is_some_and(|s| Arc::ptr_eq(s, stream)) {
            continue;
        }
        // SAFETY: `stream` is kept open by `Arc<OwnedFd>` until after join.
        unsafe {
            libc::shutdown(stream.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
    for (_, _, handle) in workers {
        // Ignore worker panic during shutdown drain.
        let _ = handle.join();
    }
    drop(shared_pool);
    drop(export);
    Ok(shutdown_sock.map(|sock| ShutdownResponder { sock }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        MID_FALLOCATE, MID_FGET_XATTR, MID_FLIST_XATTR, MID_FREMOVE_XATTR, MID_FSET_XATTR,
        MID_FSTAT, MID_FSTAT_FS, MID_FSYNC, MID_GETDENTS64, MID_LINK_AT, MID_MKDIR_AT, MID_OPEN_AT,
        MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_READ_LINK_AT, MID_RENAME_AT2, MID_SET_STAT,
        MID_SYMLINK_AT, MID_UNLINK_AT, MID_WALK, MID_WALK_STAT,
    };

    fn decode_errno(resp: (Mid, Vec<u8>)) -> i32 {
        assert_eq!(resp.0, MID_ERROR);
        ErrorResp::decode(&mut Cursor::new(&resp.1)).unwrap().errno as i32
    }

    #[test]
    fn rw_posix_lifecycle_and_confinement() {
        let dir = tempfile::tempdir().unwrap();
        let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
        let session = Session::new(export);

        // Mount once succeeds; second Mount fails with EBUSY.
        let (mid, body) = session.dispatch(MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let mount = MountResp::decode(&mut Cursor::new(&body)).unwrap();
        assert_ne!(mount.root.control_fd, INVALID_FDID);
        assert_eq!(decode_errno(session.dispatch(MID_MOUNT, &[])), libc::EBUSY);
        let root_fd = mount.root.control_fd;

        // MkdirAt "sub"
        let mut w = Writer::new();
        CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o755 }.encode(&mut w);
        w.sized_bytes(b"sub").unwrap();
        let (mid, body) = session.dispatch(MID_MKDIR_AT, w.as_slice());
        assert_eq!(mid, MID_MKDIR_AT);
        let sub_inode = Inode::decode(&mut Cursor::new(&body)).unwrap();

        // OpenCreateAt "sub/hello.txt"
        let mut w = Writer::new();
        CreateCommon { dir_fd: sub_inode.control_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }
            .encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"hello.txt").unwrap();
        let (mid, body) = session.dispatch(MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
        let mut c = Cursor::new(&body);
        let file_inode = Inode::decode(&mut c).unwrap();
        let open_fd = c.u64().unwrap();

        // PWrite + FSync + PRead
        let mut w = Writer::new();
        w.u64(0);
        w.u64(open_fd);
        w.u32(11);
        w.bytes(b"hello XFS!!");
        let (mid, body) = session.dispatch(MID_PWRITE, w.as_slice());
        assert_eq!(mid, MID_PWRITE);
        assert_eq!(Cursor::new(&body).u64().unwrap(), 11);

        let mut w = Writer::new();
        w.fd_array(&[open_fd]).unwrap();
        assert_eq!(session.dispatch(MID_FSYNC, w.as_slice()).0, MID_FSYNC);

        let mut w = Writer::new();
        w.u64(0);
        w.u64(open_fd);
        w.u32(64);
        w.u32(0);
        let (mid, body) = session.dispatch(MID_PREAD, w.as_slice());
        assert_eq!(mid, MID_PREAD);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u64().unwrap(), 11);
        assert_eq!(c.take(11).unwrap(), b"hello XFS!!");

        // FAllocate + SetStat truncate + mode
        let mut w = Writer::new();
        w.u64(open_fd);
        w.u64(0);
        w.u64(0);
        w.u64(4096);
        assert_eq!(session.dispatch(MID_FALLOCATE, w.as_slice()).0, MID_FALLOCATE);

        let mut w = Writer::new();
        SetStatReq {
            fd: file_inode.control_fd,
            mask: STATX_SIZE | STATX_MODE,
            mode: 0o600,
            uid: NO_UID,
            gid: NO_GID,
            size: 5,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
        }
        .encode(&mut w);
        let (mid, body) = session.dispatch(MID_SET_STAT, w.as_slice());
        assert_eq!(mid, MID_SET_STAT);
        assert_eq!(SetStatResp::decode(&mut Cursor::new(&body)).unwrap().failure_mask, 0);

        let mut w = Writer::new();
        w.u64(file_inode.control_fd);
        let (mid, body) = session.dispatch(MID_FSTAT, w.as_slice());
        assert_eq!(mid, MID_FSTAT);
        let st = Statx::decode(&mut Cursor::new(&body)).unwrap();
        assert_eq!(st.size, 5);
        assert_eq!(st.mode & 0o777, 0o600);

        // SymlinkAt + ReadLinkAt + Walk stops on symlink
        let mut w = Writer::new();
        w.u64(root_fd);
        w.u32(NO_UID);
        w.u32(NO_GID);
        w.sized_bytes(b"esc").unwrap();
        w.sized_bytes(b"/etc/passwd").unwrap();
        let (mid, body) = session.dispatch(MID_SYMLINK_AT, w.as_slice());
        assert_eq!(mid, MID_SYMLINK_AT);
        let sym_inode = Inode::decode(&mut Cursor::new(&body)).unwrap();

        let mut w = Writer::new();
        w.u64(sym_inode.control_fd);
        let (mid, body) = session.dispatch(MID_READ_LINK_AT, w.as_slice());
        assert_eq!(mid, MID_READ_LINK_AT);
        assert_eq!(Cursor::new(&body).sized_bytes().unwrap(), b"/etc/passwd");

        // Walk ["esc", "child"] must stop at symlink with WALK_COMPONENT_SYMLINK.
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&[b"esc", b"child"]).unwrap();
        let (mid, body) = session.dispatch(MID_WALK, w.as_slice());
        assert_eq!(mid, MID_WALK);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u8().unwrap(), WALK_COMPONENT_SYMLINK);
        assert_eq!(c.u16().unwrap(), 1);

        // Path escape with ".." must be rejected with EINVAL.
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&[b".."]).unwrap();
        assert_eq!(decode_errno(session.dispatch(MID_WALK, w.as_slice())), libc::EINVAL);

        // WalkStat ["", "sub", "hello.txt"] returns 3 Statx entries without allocating FDs.
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&[b"", b"sub", b"hello.txt"]).unwrap();
        let (mid, body) = session.dispatch(MID_WALK_STAT, w.as_slice());
        assert_eq!(mid, MID_WALK_STAT);
        assert_eq!(Cursor::new(&body).u16().unwrap(), 3);

        // LinkAt + RenameAt2 + Getdents64 + FStatFS + UnlinkAt
        let mut w = Writer::new();
        w.u64(sub_inode.control_fd);
        w.u64(file_inode.control_fd);
        w.sized_bytes(b"hardlink.txt").unwrap();
        assert_eq!(session.dispatch(MID_LINK_AT, w.as_slice()).0, MID_LINK_AT);

        let mut w = Writer::new();
        w.u64(sub_inode.control_fd);
        w.u64(sub_inode.control_fd);
        w.sized_bytes(b"hardlink.txt").unwrap();
        w.sized_bytes(b"renamed.txt").unwrap();
        w.u32(libc::RENAME_NOREPLACE);
        assert_eq!(session.dispatch(MID_RENAME_AT2, w.as_slice()).0, MID_RENAME_AT2);

        // Open sub dir and Getdents64
        let mut w = Writer::new();
        w.u64(sub_inode.control_fd);
        w.u32(libc::O_RDONLY as u32);
        w.u32(0);
        let (mid, body) = session.dispatch(MID_OPEN_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_AT);
        let sub_open = Cursor::new(&body).u64().unwrap();

        let mut w = Writer::new();
        w.u64(sub_open);
        w.i32(-4096);
        w.u32(0);
        let (mid, body) = session.dispatch(MID_GETDENTS64, w.as_slice());
        assert_eq!(mid, MID_GETDENTS64);
        let mut c = Cursor::new(&body);
        let n = c.u16().unwrap();
        let mut names = Vec::new();
        for _ in 0..n {
            names.push(Dirent64::decode(&mut c).unwrap().name);
        }
        assert!(names.contains(&b"hello.txt".to_vec()));
        assert!(names.contains(&b"renamed.txt".to_vec()));

        let mut w = Writer::new();
        w.u64(root_fd);
        let (mid, body) = session.dispatch(MID_FSTAT_FS, w.as_slice());
        assert_eq!(mid, MID_FSTAT_FS);
        let sfs = StatFs::decode(&mut Cursor::new(&body)).unwrap();
        assert!(sfs.block_size > 0);

        // Xattr roundtrip (skip assertion if tempdir filesystem lacks user xattr support).
        let mut w = Writer::new();
        w.u64(file_inode.control_fd);
        w.u32(0);
        w.sized_bytes(b"user.cladefs").unwrap();
        w.sized_bytes(b"v1").unwrap();
        let xres = session.dispatch(MID_FSET_XATTR, w.as_slice());
        if xres.0 == MID_FSET_XATTR {
            let mut w = Writer::new();
            w.u64(file_inode.control_fd);
            w.u32(64);
            w.sized_bytes(b"user.cladefs").unwrap();
            let (mid, body) = session.dispatch(MID_FGET_XATTR, w.as_slice());
            assert_eq!(mid, MID_FGET_XATTR);
            assert_eq!(Cursor::new(&body).sized_bytes().unwrap(), b"v1");

            let mut w = Writer::new();
            w.u64(file_inode.control_fd);
            w.u64(4096);
            let (mid, body) = session.dispatch(MID_FLIST_XATTR, w.as_slice());
            assert_eq!(mid, MID_FLIST_XATTR);
            let list = Cursor::new(&body).string_array(64).unwrap();
            assert!(list.contains(&b"user.cladefs".as_slice()));

            let mut w = Writer::new();
            w.u64(file_inode.control_fd);
            w.sized_bytes(b"user.cladefs").unwrap();
            assert_eq!(session.dispatch(MID_FREMOVE_XATTR, w.as_slice()).0, MID_FREMOVE_XATTR);
        }

        // UnlinkAt
        let mut w = Writer::new();
        w.u64(sub_inode.control_fd);
        w.u32(0);
        w.sized_bytes(b"renamed.txt").unwrap();
        assert_eq!(session.dispatch(MID_UNLINK_AT, w.as_slice()).0, MID_UNLINK_AT);
    }

    #[test]
    fn read_only_refuses_mutations_with_erofs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"readonly").unwrap();
        let export = Arc::new(
            ExportRoot::open(dir.path(), Config { read_only: true, ..Default::default() }).unwrap(),
        );
        let session = Session::new(export);

        let (_, body) = session.dispatch(MID_MOUNT, &[]);
        let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        // Walk + read succeeds
        let mut w = Writer::new();
        w.u64(root_fd);
        w.string_array(&[b"f.txt"]).unwrap();
        let (mid, body) = session.dispatch(MID_WALK, w.as_slice());
        assert_eq!(mid, MID_WALK);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u8().unwrap(), WALK_SUCCESS);
        assert_eq!(c.u16().unwrap(), 1);
        let f_inode = Inode::decode(&mut c).unwrap();

        // OpenAt O_RDWR fails with EROFS
        let mut w = Writer::new();
        w.u64(f_inode.control_fd);
        w.u32(libc::O_RDWR as u32);
        w.u32(0);
        assert_eq!(decode_errno(session.dispatch(MID_OPEN_AT, w.as_slice())), libc::EROFS);

        // OpenAt O_RDONLY succeeds and reads bytes
        let mut w = Writer::new();
        w.u64(f_inode.control_fd);
        w.u32(libc::O_RDONLY as u32);
        w.u32(0);
        let (mid, body) = session.dispatch(MID_OPEN_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_AT);
        let open_fd = Cursor::new(&body).u64().unwrap();

        let mut w = Writer::new();
        w.u64(0);
        w.u64(open_fd);
        w.u32(64);
        w.u32(0);
        let (mid, body) = session.dispatch(MID_PREAD, w.as_slice());
        assert_eq!(mid, MID_PREAD);
        let mut c = Cursor::new(&body);
        assert_eq!(c.u64().unwrap(), 8);
        assert_eq!(c.take(8).unwrap(), b"readonly");

        // MkdirAt fails with EROFS
        let mut w = Writer::new();
        CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o755 }.encode(&mut w);
        w.sized_bytes(b"nope").unwrap();
        assert_eq!(decode_errno(session.dispatch(MID_MKDIR_AT, w.as_slice())), libc::EROFS);
    }

    #[test]
    fn zero_size_xattr_probes_return_full_value_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
        let session = Session::new(export);
        let (_, body) = session.dispatch(MID_MOUNT, &[]);
        let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        let mut w = Writer::new();
        CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"xattr.txt").unwrap();
        let (mid, body) = session.dispatch(MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
        let inode = Inode::decode(&mut Cursor::new(&body)).unwrap();

        let mut w = Writer::new();
        w.u64(inode.control_fd);
        w.u32(0);
        w.sized_bytes(b"user.probe").unwrap();
        w.sized_bytes(b"probe-value").unwrap();
        let (set_mid, _) = session.dispatch(MID_FSET_XATTR, w.as_slice());
        if set_mid != MID_FSET_XATTR {
            // Host filesystem (e.g. tmpfs without user_xattr) does not support user xattrs.
            return;
        }

        // FGetXattr with buf_size == 0 must return the complete value (not ERANGE).
        let mut w = Writer::new();
        w.u64(inode.control_fd);
        w.u32(0);
        w.sized_bytes(b"user.probe").unwrap();
        let (mid, body) = session.dispatch(MID_FGET_XATTR, w.as_slice());
        assert_eq!(mid, MID_FGET_XATTR);
        assert_eq!(Cursor::new(&body).sized_bytes().unwrap(), b"probe-value");

        // FListXattr with req_size == 0 must return the full xattr name list (not empty).
        let mut w = Writer::new();
        w.u64(inode.control_fd);
        w.u64(0);
        let (mid, body) = session.dispatch(MID_FLIST_XATTR, w.as_slice());
        assert_eq!(mid, MID_FLIST_XATTR);
        let names = Cursor::new(&body).string_array(64).unwrap();
        assert!(names.iter().any(|n| *n == b"user.probe"));
    }

    #[test]
    fn failed_create_leaves_no_orphaned_entry() {
        let dir = tempfile::tempdir().unwrap();
        let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
        let session = Session::new(export);
        let (_, body) = session.dispatch(MID_MOUNT, &[]);
        let root_fd = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        // Saturate the FD table reservation counter so only 1 slot remains free (OpenCreateAt
        // requires 2 slots -> EMFILE before openat; MkdirAt with 0 free slots -> EMFILE).
        {
            let mut table = session.fds.write().unwrap();
            table.reserved = MAX_FDS - table.entries.len() - 1;
        }
        let mut w = Writer::new();
        CreateCommon { dir_fd: root_fd, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"no_orphan.txt").unwrap();
        assert_eq!(decode_errno(session.dispatch(MID_OPEN_CREATE_AT, w.as_slice())), libc::EMFILE);
        assert!(
            !dir.path().join("no_orphan.txt").exists(),
            "failed OpenCreateAt must not leave an orphaned directory entry"
        );

        // Release reserved slots: retrying the exact same create must succeed (not EEXIST).
        {
            let mut table = session.fds.write().unwrap();
            table.reserved = 0;
        }
        let (mid, _) = session.dispatch(MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
    }

    #[test]
    fn shared_session_resets_on_new_generation_without_waiting_for_old_eof() {
        use std::io::Write as _;
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("lisafsd.sock");
        let export = Arc::new(
            ExportRoot::open(dir.path(), Config { shared_session: true, ..Default::default() })
                .unwrap(),
        );
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            serve_listener(OwnedFd::from(listener), export, stop_s).unwrap();
        });

        let never_stop = AtomicBool::new(false);

        let send_recv = |sock: &UnixStream, mid: Mid, payload: &[u8]| -> (Mid, Vec<u8>) {
            let mut frame = Vec::new();
            write_sock_frame_fd(sock.as_raw_fd(), mid, payload, &mut frame, &never_stop).unwrap();
            let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
            assert!(read_exact_fd_or_eof(sock.as_raw_fd(), &mut hdr_buf, &never_stop).unwrap());
            let hdr = SockHeader::decode(&hdr_buf);
            let mut body = vec![0u8; hdr.payload_len as usize];
            if !body.is_empty() {
                assert!(read_exact_fd_or_eof(sock.as_raw_fd(), &mut body, &never_stop).unwrap());
            }
            (hdr.mid, body)
        };

        // 1. Client 1 (gen=1) mounts and opens a file, and intentionally KEEPS its socket open
        //    (simulating delayed EOF on virtio-vsock) when Client 2 connects immediately.
        let mut c1 = UnixStream::connect(&sock_path).unwrap();
        c1.write_all(&1u64.to_le_bytes()).unwrap();
        let (mid, body) = send_recv(&c1, MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let c1_root = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        let mut w = Writer::new();
        CreateCommon { dir_fd: c1_root, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"gen1.txt").unwrap();
        let (mid, body) = send_recv(&c1, MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
        let mut c = Cursor::new(&body);
        let _inode = Inode::decode(&mut c).unwrap();
        let c1_open_fd = c.u64().unwrap();

        // 2. Client 2 (gen=2) connects IMMEDIATELY (zero sleep, while c1 is still open):
        //    must get a fresh Session (Mount succeeds, no EBUSY) and NOT see c1's FDIDs.
        let mut c2_main = UnixStream::connect(&sock_path).unwrap();
        c2_main.write_all(&2u64.to_le_bytes()).unwrap();
        let (mid, body) = send_recv(&c2_main, MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let c2_root = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

        let mut w = Writer::new();
        w.u64(0);
        w.u64(c1_open_fd);
        w.u32(16);
        w.u32(0);
        assert_eq!(decode_errno(send_recv(&c2_main, MID_PREAD, w.as_slice())), libc::EBADF);

        // 3. A second stream for Client 2 (gen=2) joins Client 2's mounted Session: it can stat
        //    `c2_root`, and a duplicate Mount on it returns EBUSY.
        let mut c2_aux = UnixStream::connect(&sock_path).unwrap();
        c2_aux.write_all(&2u64.to_le_bytes()).unwrap();
        let mut w = Writer::new();
        w.u64(c2_root);
        let (mid, _) = send_recv(&c2_aux, MID_FSTAT, w.as_slice());
        assert_eq!(mid, MID_FSTAT);
        assert_eq!(decode_errno(send_recv(&c2_aux, MID_MOUNT, &[])), libc::EBUSY);

        // 4. A late stream from stale generation 1 is rejected immediately (EOF on read).
        let mut stale = UnixStream::connect(&sock_path).unwrap();
        stale.write_all(&1u64.to_le_bytes()).unwrap();
        let mut probe_hdr = [0u8; SOCK_HEADER_LEN];
        assert!(!read_exact_fd_or_eof(stale.as_raw_fd(), &mut probe_hdr, &never_stop).unwrap());

        // 5. Client 1's superseded stream was shut down by gen=2 takeover (reads EOF).
        assert!(!read_exact_fd_or_eof(c1.as_raw_fd(), &mut probe_hdr, &never_stop).unwrap());

        // 6. Send a 3-byte partial header on c2_main and stop: listener must drain promptly.
        let partial = [0x20u8, 0x00, 0x00];
        // SAFETY: Writing 3 bytes to valid connected Unix socket `c2_main`.
        assert_eq!(
            unsafe { libc::send(c2_main.as_raw_fd(), partial.as_ptr().cast(), partial.len(), 0) },
            3
        );

        let start = std::time::Instant::now();
        stop.store(true, Ordering::Release);
        server.join().unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        drop((c1, c2_main, c2_aux, stale));
    }

    #[test]
    fn raise_nofile_limit_allows_holding_over_1024_control_fds() {
        use std::os::unix::process::CommandExt as _;

        const CHILD_ENV: &str = "CLADEFS_LISAFS_NOFILE_CHILD";
        const LIVE_FILES: usize = 1_200;

        if std::env::var_os(CHILD_ENV).is_some() {
            let mut before = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: `before` is a valid mutable `libc::rlimit`.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) }, 0);
            assert!(
                before.rlim_cur <= 1024,
                "expected child to start with soft RLIMIT_NOFILE <= 1024, got {}",
                before.rlim_cur
            );

            let raised = raise_nofile_limit(RECOMMENDED_NOFILE_LIMIT);
            assert!(
                raised >= 2048,
                "expected raise_nofile_limit to raise soft limit >= 2048 (hard={}), got {raised}",
                before.rlim_max
            );

            let dir = tempfile::tempdir().unwrap();
            let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
            let session = Session::new(export);
            let (mid, body) = session.dispatch(MID_MOUNT, &[]);
            assert_eq!(mid, MID_MOUNT);
            let root = MountResp::decode(&mut Cursor::new(&body)).unwrap().root.control_fd;

            let mut control_fds = Vec::with_capacity(LIVE_FILES);
            for i in 0..LIVE_FILES {
                let name = format!("f_{i:05}");
                let mut w = Writer::new();
                CreateCommon { dir_fd: root, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
                w.u32(libc::O_RDWR as u32);
                w.sized_bytes(name.as_bytes()).unwrap();
                let (mid, body) = session.dispatch(MID_OPEN_CREATE_AT, w.as_slice());
                assert_eq!(
                    mid, MID_OPEN_CREATE_AT,
                    "OpenCreateAt #{i} failed (likely EMFILE): {body:?}"
                );
                let mut c = Cursor::new(&body);
                let inode = Inode::decode(&mut c).unwrap();
                let open_fd = c.u64().unwrap();
                control_fds.push(inode.control_fd);

                // Close only the OpenFD while keeping the ControlFD live, matching gVisor's
                // Sentry dentry cache.
                let mut cw = Writer::new();
                cw.fd_array(&[open_fd]).unwrap();
                let (cmid, _) = session.dispatch(MID_CLOSE, cw.as_slice());
                assert_eq!(cmid, MID_CLOSE);
            }
            assert_eq!(control_fds.len(), LIVE_FILES);
            return;
        }

        let mut parent_lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `parent_lim` is a valid mutable `libc::rlimit`.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut parent_lim) }, 0);
        if parent_lim.rlim_max < 2048 {
            return;
        }
        let hard = parent_lim.rlim_max;

        let exe = std::env::current_exe().unwrap();
        let mut cmd = std::process::Command::new(exe);
        cmd.env(CHILD_ENV, "1").args([
            "--exact",
            "server::tests::raise_nofile_limit_allows_holding_over_1024_control_fds",
            "--nocapture",
        ]);
        // SAFETY: `setrlimit` is async-signal-safe and called in `pre_exec` right before `exec`.
        unsafe {
            cmd.pre_exec(move || {
                let low = libc::rlimit { rlim_cur: 1024, rlim_max: hard };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &low) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "child test failed (status={}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn internal_fiemap_maps_regular_file_and_rejects_invalid_fds() {
        let dir = tempfile::tempdir().unwrap();
        let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
        let session = Session::new(export);

        let (mid, body) = session.dispatch(MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let mount = MountResp::decode(&mut Cursor::new(&body)).unwrap();
        assert!(!mount.supported_ms.contains(&MID_INTERNAL_FIEMAP));
        let root = mount.root.control_fd;

        // Create and write a regular file.
        let mut w = Writer::new();
        CreateCommon { dir_fd: root, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(libc::O_RDWR as u32);
        w.sized_bytes(b"mapped.bin").unwrap();
        let (mid, body) = session.dispatch(MID_OPEN_CREATE_AT, w.as_slice());
        assert_eq!(mid, MID_OPEN_CREATE_AT);
        let mut c = Cursor::new(&body);
        let file_inode = Inode::decode(&mut c).unwrap();
        let rw_fd = c.u64().unwrap();

        let data = vec![0x5Au8; 8192];
        let mut pw = Writer::new();
        pw.u64(0);
        pw.u64(rw_fd);
        pw.u32(data.len() as u32);
        pw.bytes(&data);
        let (mid, _) = session.dispatch(MID_PWRITE, pw.as_slice());
        assert_eq!(mid, MID_PWRITE);

        // Flush so ext4/xfs materialize extents if not tmpfs.
        let mut fw = Writer::new();
        fw.fd_array(&[rw_fd]).unwrap();
        let (mid, _) = session.dispatch(MID_FSYNC, fw.as_slice());
        assert_eq!(mid, MID_FSYNC);

        // ControlFD must be rejected with EBADF.
        let mut req = Writer::new();
        FiemapReq { fd: file_inode.control_fd, start: 0, max_extents: 16 }.encode(&mut req);
        assert_eq!(
            decode_errno(session.dispatch(MID_INTERNAL_FIEMAP, req.as_slice())),
            libc::EBADF
        );

        // O_WRONLY OpenFD must be rejected with EBADF.
        let mut ow = Writer::new();
        ow.u64(file_inode.control_fd);
        ow.u32(libc::O_WRONLY as u32);
        ow.u32(0);
        let (mid, body) = session.dispatch(MID_OPEN_AT, ow.as_slice());
        assert_eq!(mid, MID_OPEN_AT);
        let wo_fd = Cursor::new(&body).u64().unwrap();
        let mut req = Writer::new();
        FiemapReq { fd: wo_fd, start: 0, max_extents: 16 }.encode(&mut req);
        assert_eq!(
            decode_errno(session.dispatch(MID_INTERNAL_FIEMAP, req.as_slice())),
            libc::EBADF
        );

        // Directory OpenFD must be rejected with EINVAL.
        let mut dow = Writer::new();
        dow.u64(root);
        dow.u32(libc::O_RDONLY as u32);
        dow.u32(0);
        let (mid, body) = session.dispatch(MID_OPEN_AT, dow.as_slice());
        assert_eq!(mid, MID_OPEN_AT);
        let dir_open = Cursor::new(&body).u64().unwrap();
        let mut req = Writer::new();
        FiemapReq { fd: dir_open, start: 0, max_extents: 16 }.encode(&mut req);
        assert_eq!(
            decode_errno(session.dispatch(MID_INTERNAL_FIEMAP, req.as_slice())),
            libc::EINVAL
        );

        // Readable regular file must fail closed with EOPNOTSUPP on non-DAX filesystems
        // (STATX_ATTR_DAX absent) or return valid FIEMAP extents if running on a DAX filesystem.
        let mut req = Writer::new();
        FiemapReq { fd: rw_fd, start: 0, max_extents: 16 }.encode(&mut req);
        let (mid, body) = session.dispatch(MID_INTERNAL_FIEMAP, req.as_slice());
        if mid == MID_INTERNAL_FIEMAP {
            let resp = FiemapResp::decode(&mut Cursor::new(&body)).unwrap();
            assert_eq!(resp.ino, file_inode.stat.ino);
            assert_eq!(resp.file_size, 8192);
            assert!(resp.complete);
            assert!(!resp.extents.is_empty());
            assert!(resp.extents.iter().map(|e| e.length).sum::<u64>() >= 8192);
        } else {
            let err = decode_errno((mid, body));
            assert_eq!(err, libc::EOPNOTSUPP, "expected fail-closed EOPNOTSUPP on non-DAX file");
        }
    }

    #[test]
    fn internal_shutdown_drains_and_replies_after_export_drop() {
        use std::io::Write as _;
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("shutdown.sock");
        let export = Arc::new(
            ExportRoot::open(
                dir.path(),
                Config {
                    shared_session: true,
                    allow_internal_shutdown: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let export_weak = Arc::downgrade(&export);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let responder = serve_listener_with_shutdown(OwnedFd::from(listener), export, stop_s)
                .unwrap()
                .expect("expected ShutdownResponder");
            // Every session and ExportRoot must already be dropped so umount2 sees zero open FDs.
            assert!(export_weak.upgrade().is_none(), "ExportRoot still held on shutdown");
            responder.finish(Ok(()));
        });

        let never_stop = AtomicBool::new(false);
        let send_recv = |sock: &UnixStream, mid: Mid, payload: &[u8]| -> (Mid, Vec<u8>) {
            let mut frame = Vec::new();
            write_sock_frame_fd(sock.as_raw_fd(), mid, payload, &mut frame, &never_stop).unwrap();
            let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
            assert!(read_exact_fd_or_eof(sock.as_raw_fd(), &mut hdr_buf, &never_stop).unwrap());
            let hdr = SockHeader::decode(&hdr_buf);
            let mut body = vec![0u8; hdr.payload_len as usize];
            if !body.is_empty() {
                assert!(read_exact_fd_or_eof(sock.as_raw_fd(), &mut body, &never_stop).unwrap());
            }
            (hdr.mid, body)
        };

        // Open a client (gen=1) and keep it connected while gen=2 requests internal shutdown.
        let mut c1 = UnixStream::connect(&sock_path).unwrap();
        c1.write_all(&1u64.to_le_bytes()).unwrap();
        let (mid, body) = send_recv(&c1, MID_MOUNT, &[]);
        assert_eq!(mid, MID_MOUNT);
        let mount = MountResp::decode(&mut Cursor::new(&body)).unwrap();
        assert!(!mount.supported_ms.contains(&MID_INTERNAL_SHUTDOWN));

        let mut shut = UnixStream::connect(&sock_path).unwrap();
        shut.write_all(&2u64.to_le_bytes()).unwrap();
        let start = std::time::Instant::now();
        let (mid, body) = send_recv(&shut, MID_INTERNAL_SHUTDOWN, &[]);
        assert_eq!(mid, MID_INTERNAL_SHUTDOWN);
        assert!(body.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        server.join().unwrap();
        drop((c1, shut));
    }

    #[test]
    fn internal_shutdown_rejected_when_disabled() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("no_shutdown.sock");
        let export = Arc::new(ExportRoot::open(dir.path(), Config::default()).unwrap());
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            assert!(
                serve_listener_with_shutdown(OwnedFd::from(listener), export, stop_s)
                    .unwrap()
                    .is_none()
            );
        });

        let client = UnixStream::connect(&sock_path).unwrap();
        let never_stop = AtomicBool::new(false);
        let mut frame = Vec::new();
        write_sock_frame_fd(
            client.as_raw_fd(),
            MID_INTERNAL_SHUTDOWN,
            &[],
            &mut frame,
            &never_stop,
        )
        .unwrap();
        let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
        assert!(read_exact_fd_or_eof(client.as_raw_fd(), &mut hdr_buf, &never_stop).unwrap());
        let hdr = SockHeader::decode(&hdr_buf);
        let mut body = vec![0u8; hdr.payload_len as usize];
        assert!(read_exact_fd_or_eof(client.as_raw_fd(), &mut body, &never_stop).unwrap());
        assert_eq!(decode_errno((hdr.mid, body)), libc::EOPNOTSUPP);

        stop.store(true, Ordering::Release);
        drop(client);
        server.join().unwrap();
    }
}
