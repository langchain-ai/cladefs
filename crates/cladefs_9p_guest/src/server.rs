// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux POSIX 9P2000.L server confined to a root directory (board 16073).
//!
//! Uses `O_PATH | O_NOFOLLOW` file descriptors for every walked fid so path resolution is
//! strictly confined under `root` and cannot be escaped via symlinks or `..`.
//!
//! Security & resource invariants (review 575):
//! - Data I/O is restricted strictly to regular files (`S_IFREG`) and directory ops to
//!   directories (`S_IFDIR`); special inodes (devices, FIFOs, sockets) cannot be opened or
//!   created (`#3686`).
//! - `Trename` / `Tremove` verify `(st_dev, st_ino)` against the pinned `O_PATH` fd and mark
//!   overlapping fids stale across mutations (`#3695`).
//! - `Txattrcreate` tracks exact written byte coverage before applying `setxattr`/`removexattr`
//!   on clunk (`#3696`), and aggregate retained xattr bytes are bounded per session and across
//!   all sessions sharing an `ExportRoot` (`#3699`).
//! - `Treaddir` streams directly from `readdir`/`seekdir` with O(1) memory (`#3699`).
//! - Duplicate fid allocation is rejected except for permitted in-place `Twalk` (`#3697`).
//! - `Tlock` / `Tgetlock` explicitly return `EOPNOTSUPP` (`#3698`).
//! - Negotiated `msize` is strictly enforced on every incoming frame and outgoing reply (`#3700`).
//! - Linux 9P open flags are validated against the pinned inode without passing `O_NOFOLLOW` to
//!   `/proc/self/fd` (`#3701`).
//! - Idle client streams poll with a short timeout so `SIGTERM` stops cleanly and finished worker
//!   threads are reaped promptly (`#3702`).
//! - Explicit credential policy (`#3706`): attached `n_uname` (`uid`) is retained per fid;
//!   `uid == 0` has root privileges (applying `(uid, gid)` on creates), while `uid != 0` is
//!   enforced server-side against POSIX inode ownership and mode bits and cannot set setuid/setgid
//!   or change ownership.

use crate::wire::{
    self, Cursor, HEADER_SIZE, MAX_MSIZE, MAX_WELEM, MIN_MSIZE, P9_DOTL_ACCMODE, P9_DOTL_APPEND,
    P9_DOTL_AT_REMOVEDIR, P9_DOTL_CREAT, P9_DOTL_DIRECTORY, P9_DOTL_EXCL, P9_DOTL_KNOWN_OPEN_FLAGS,
    P9_DOTL_RDONLY, P9_DOTL_RDWR, P9_DOTL_TRUNC, P9_DOTL_WRONLY, P9_SETATTR_ATIME,
    P9_SETATTR_ATIME_SET, P9_SETATTR_GID, P9_SETATTR_MODE, P9_SETATTR_MTIME, P9_SETATTR_MTIME_SET,
    P9_SETATTR_SIZE, P9_SETATTR_UID, P9_STATS_BASIC, QTDIR, QTFILE, QTSYMLINK, Qid, RATTACH,
    RCLUNK, RFLUSH, RFSYNC, RGETATTR, RLCREATE, RLINK, RLOPEN, RMKDIR, RREAD, RREADDIR, RREADLINK,
    RREMOVE, RRENAME, RRENAMEAT, RSETATTR, RSTATFS, RSYMLINK, RUNLINKAT, RVERSION, RWALK, RWRITE,
    RXATTRCREATE, RXATTRWALK, TATTACH, TAUTH, TCLUNK, TFLUSH, TFSYNC, TGETATTR, TGETLOCK, TLCREATE,
    TLINK, TLOCK, TLOPEN, TMKDIR, TMKNOD, TREAD, TREADDIR, TREADLINK, TREMOVE, TRENAME, TRENAMEAT,
    TSETATTR, TSTATFS, TSYMLINK, TUNLINKAT, TVERSION, TWALK, TWRITE, TXATTRCREATE, TXATTRWALK,
    V9FS_MAGIC, VERSION_9P2000_L, WireError, Writer,
};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Maximum number of live fids per 9P connection.
const MAX_FIDS: usize = 65_536;

/// Maximum extended attribute name length (Linux `XATTR_NAME_MAX`; review 587 #3745).
const MAX_XATTR_NAME_BYTES: usize = 255;

/// Maximum single extended attribute value/list size buffered in memory.
const MAX_XATTR_BYTES: usize = 65_536;

/// Maximum aggregate xattr bytes retained across all open xattr fids in one session (`#3699`).
const MAX_SESSION_XATTR_BYTES: usize = 256 * 1024;

/// Maximum aggregate xattr bytes retained across all concurrent sessions on an export (`#3699`).
const MAX_SERVER_XATTR_BYTES: usize = 1024 * 1024;

/// Maximum symlink target length returned by `Treadlink`.
const MAX_SYMLINK_BYTES: usize = 4096;

/// Server configuration for a single exported directory tree.
#[derive(Clone, Debug)]
pub struct Config {
    pub read_only: bool,
    pub max_msize: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self { read_only: false, max_msize: MAX_MSIZE }
    }
}

/// An exported root directory handle shared across connections.
pub struct ExportRoot {
    root_fd: OwnedFd,
    config: Config,
    /// Aggregate xattr bytes currently retained across all sessions on this export (`#3699`).
    retained_xattr_bytes: AtomicUsize,
    /// Serializes namespace mutations across concurrent connections so stale-fid inode
    /// verification + rename/unlink cannot race a concurrent replacement (review 587 #3741).
    namespace_lock: Mutex<()>,
}

impl ExportRoot {
    /// Opens `root` as a directory fd (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
    pub fn open(root: &Path, config: Config) -> std::io::Result<Self> {
        let cpath = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `cpath` is NUL-terminated.
        let fd = unsafe {
            libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened valid file descriptor.
        let root_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            root_fd,
            config,
            retained_xattr_bytes: AtomicUsize::new(0),
            namespace_lock: Mutex::new(()),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn raw_fd(&self) -> RawFd {
        self.root_fd.as_raw_fd()
    }
}

enum XattrFid {
    Read {
        data: Vec<u8>,
        charged: usize,
    },
    Create {
        path_fd: OwnedFd,
        name: CString,
        expected_size: usize,
        flags: i32,
        buf: Vec<u8>,
        /// Compact per-byte written bitset so short or sparse partial writes are rejected on clunk
        /// instead of committing zero-filled holes or deleting the attribute (`#3696`).
        written_bits: Vec<u8>,
        written_count: usize,
        /// Exact retained bytes charged against per-session and export budgets (`#3745`).
        charged: usize,
    },
}

impl XattrFid {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Read { charged, .. } | Self::Create { charged, .. } => *charged,
        }
    }
}

fn xattr_create_charge(name_len: usize, expected_size: usize) -> usize {
    name_len
        .saturating_add(1)
        .saturating_add(expected_size)
        .saturating_add(expected_size.div_ceil(8))
}

fn xattr_read_charge(data_len: usize) -> usize {
    data_len.max(1)
}

enum FidKind {
    Path {
        /// `O_PATH | O_NOFOLLOW` descriptor pointing directly to the walked inode.
        path_fd: OwnedFd,
        /// Components relative to `root_fd` so `..` walks never escape root.
        components: Vec<Vec<u8>>,
        /// Set when an ancestor or entry along `components` was renamed or unlinked (`#3695`).
        path_stale: bool,
        /// Opened file descriptor when `Tlopen` / `Tlcreate` opened a regular file or directory.
        open_fd: Option<OwnedFd>,
        /// True when `open_fd` is a regular file (data I/O allowed).
        open_is_reg: bool,
        /// Attached client numeric UID (`n_uname` from `Tattach`, `#3706`).
        uid: u32,
    },
    Xattr(XattrFid),
}

/// Stateful 9P2000.L session for one client connection.
pub struct Session<'a> {
    root: &'a ExportRoot,
    msize: u32,
    fids: HashMap<u32, FidKind>,
    retained_xattr_bytes: usize,
}

impl<'a> Session<'a> {
    pub fn new(root: &'a ExportRoot) -> Self {
        let max_msize = root.config.max_msize.clamp(MIN_MSIZE, MAX_MSIZE);
        Self { root, msize: max_msize, fids: HashMap::new(), retained_xattr_bytes: 0 }
    }

    pub fn msize(&self) -> u32 {
        self.msize
    }

    /// Processes a single complete 9P2000.L request frame and returns the encoded reply frame.
    pub fn handle_frame(&mut self, frame: &[u8]) -> Vec<u8> {
        let (msg_type, tag, mut cur) = match Cursor::from_frame(frame) {
            Ok(parsed) => parsed,
            Err(WireError(errno)) => return wire::error_reply(u16::MAX, errno),
        };
        if frame.len() > self.msize as usize && msg_type != TVERSION {
            return wire::error_reply(tag, libc::EMSGSIZE as u32);
        }
        match self.dispatch(msg_type, tag, &mut cur) {
            Ok(reply) if reply.len() <= self.msize as usize => reply,
            Ok(_) => wire::error_reply(tag, libc::EMSGSIZE as u32),
            Err(errno) => wire::error_reply(tag, errno),
        }
    }

    fn dispatch(&mut self, msg_type: u8, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        if self.root.config.read_only && is_mutating_op(msg_type) {
            if msg_type == TREMOVE
                && let Ok(fid) = cur.read_u32()
            {
                // 9P spec: `Tremove` clunks the fid even when it fails.
                self.remove_fid(fid);
            }
            return Err(libc::EROFS as u32);
        }

        match msg_type {
            TVERSION => self.handle_version(tag, cur),
            TAUTH => Err(libc::EOPNOTSUPP as u32),
            TATTACH => self.handle_attach(tag, cur),
            TFLUSH => {
                let _oldtag = cur.read_u16().map_err(|e| e.0)?;
                Writer::with_capacity(0).finish(RFLUSH, tag).map_err(|e| e.0)
            }
            TWALK => self.handle_walk(tag, cur),
            TLOPEN => self.handle_lopen(tag, cur),
            TLCREATE => self.handle_lcreate(tag, cur),
            TSYMLINK => self.handle_symlink(tag, cur),
            // Device/FIFO/socket node creation is disabled for confinement (`#3686`).
            TMKNOD => Err(libc::EOPNOTSUPP as u32),
            TMKDIR => self.handle_mkdir(tag, cur),
            TLINK => self.handle_link(tag, cur),
            TREADLINK => self.handle_readlink(tag, cur),
            TGETATTR => self.handle_getattr(tag, cur),
            TSETATTR => self.handle_setattr(tag, cur),
            TSTATFS => self.handle_statfs(tag, cur),
            TREADDIR => self.handle_readdir(tag, cur),
            TREAD => self.handle_read(tag, cur),
            TWRITE => self.handle_write(tag, cur),
            TFSYNC => self.handle_fsync(tag, cur),
            TRENAME => self.handle_rename(tag, cur),
            TRENAMEAT => self.handle_renameat(tag, cur),
            TUNLINKAT => self.handle_unlinkat(tag, cur),
            TREMOVE => self.handle_remove(tag, cur),
            TCLUNK => self.handle_clunk(tag, cur),
            TXATTRWALK => self.handle_xattrwalk(tag, cur),
            TXATTRCREATE => self.handle_xattrcreate(tag, cur),
            // Locking is not shared across connections; report unsupported explicitly (`#3698`).
            TLOCK | TGETLOCK => Err(libc::EOPNOTSUPP as u32),
            _ => Err(libc::EOPNOTSUPP as u32),
        }
    }

    fn handle_version(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let client_msize = cur.read_u32().map_err(|e| e.0)?;
        let version = cur.read_str().map_err(|e| e.0)?;
        // Never negotiate upward above the client's declared maximum (`#3700`).
        if client_msize < MIN_MSIZE {
            return Err(libc::EINVAL as u32);
        }
        let max_allowed = self.root.config.max_msize.clamp(MIN_MSIZE, MAX_MSIZE);
        self.msize = client_msize.min(max_allowed);
        // `Tversion` resets the session and clunks all existing fids.
        self.clear_all_fids();
        let chosen =
            if version.starts_with(VERSION_9P2000_L) { VERSION_9P2000_L } else { "unknown" };
        let mut w = Writer::with_capacity(4 + 2 + chosen.len());
        w.write_u32(self.msize);
        w.write_str(chosen).map_err(|e| e.0)?;
        w.finish(RVERSION, tag).map_err(|e| e.0)
    }

    fn handle_attach(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let _afid = cur.read_u32().map_err(|e| e.0)?;
        let _uname = cur.read_str().map_err(|e| e.0)?;
        let _aname = cur.read_str().map_err(|e| e.0)?;
        let n_uname = if cur.remaining() >= 4 {
            let raw = cur.read_u32().map_err(|e| e.0)?;
            if raw == u32::MAX { 0 } else { raw }
        } else {
            0
        };
        // Reject attaching onto an already-allocated fid (`#3697`).
        self.ensure_fresh_fid(fid)?;
        let path_fd = open_opath_dup(self.root.raw_fd())?;
        let st = fstat_fd(path_fd.as_raw_fd())?;
        let qid = qid_from_stat(&st);
        self.fids.insert(
            fid,
            FidKind::Path {
                path_fd,
                components: Vec::new(),
                path_stale: false,
                open_fd: None,
                open_is_reg: false,
                uid: n_uname,
            },
        );
        let mut w = Writer::with_capacity(13);
        w.write_qid(qid);
        w.finish(RATTACH, tag).map_err(|e| e.0)
    }

    fn handle_walk(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let newfid = cur.read_u32().map_err(|e| e.0)?;
        let nwname = cur.read_u16().map_err(|e| e.0)?;
        if nwname > MAX_WELEM {
            return Err(libc::EINVAL as u32);
        }
        let mut names = Vec::with_capacity(usize::from(nwname));
        for _ in 0..nwname {
            let name = cur.read_cstr_bytes().map_err(|e| e.0)?;
            wire::validate_walk_name(name).map_err(|e| e.0)?;
            names.push(name.to_vec());
        }
        // In-place walk (`newfid == fid`) is allowed by 9P; allocating onto a different live fid
        // must fail with EINVAL rather than silently dropping the old fid (`#3697`).
        if newfid != fid {
            self.ensure_fresh_fid(newfid)?;
        }

        let (start_fd, mut components, mut path_stale, uid) = match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, components, path_stale, uid, .. }) => {
                (open_opath_dup(path_fd.as_raw_fd())?, components.clone(), *path_stale, *uid)
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };

        let mut cur_fd = start_fd;
        let mut qids = Vec::with_capacity(names.len());
        for (idx, name) in names.iter().enumerate() {
            let cur_st = fstat_fd(cur_fd.as_raw_fd())?;
            if !is_dir(&cur_st) {
                if idx == 0 {
                    return Err(libc::ENOTDIR as u32);
                }
                break;
            }
            if let Err(errno) = check_access(uid, &cur_st, false, false, true) {
                if idx == 0 {
                    return Err(errno);
                }
                break;
            }
            let step = if name.as_slice() == b".." {
                if path_stale {
                    Err(libc::ESTALE as u32)
                } else {
                    if !components.is_empty() {
                        components.pop();
                    }
                    walk_from_root(self.root.raw_fd(), &components)
                }
            } else {
                let res = open_child_opath(cur_fd.as_raw_fd(), name);
                if res.is_ok() {
                    components.push(name.clone());
                }
                res
            };
            match step {
                Ok(next_fd) => {
                    let st = fstat_fd(next_fd.as_raw_fd())?;
                    qids.push(qid_from_stat(&st));
                    cur_fd = next_fd;
                }
                Err(errno) => {
                    if idx == 0 {
                        return Err(errno);
                    }
                    break;
                }
            }
        }

        if qids.len() == names.len() {
            if newfid == fid {
                self.remove_fid(fid);
            }
            if components.is_empty() {
                path_stale = false;
            }
            self.fids.insert(
                newfid,
                FidKind::Path {
                    path_fd: cur_fd,
                    components,
                    path_stale,
                    open_fd: None,
                    open_is_reg: false,
                    uid,
                },
            );
        }

        let mut w = Writer::with_capacity(2 + qids.len() * 13);
        w.write_u16(qids.len() as u16);
        for qid in qids {
            w.write_qid(qid);
        }
        w.finish(RWALK, tag).map_err(|e| e.0)
    }

    fn handle_lopen(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let flags = cur.read_u32().map_err(|e| e.0)?;
        if (flags & !P9_DOTL_KNOWN_OPEN_FLAGS) != 0 {
            return Err(libc::EINVAL as u32);
        }
        if self.root.config.read_only
            && ((flags & P9_DOTL_ACCMODE) != P9_DOTL_RDONLY
                || (flags & (P9_DOTL_TRUNC | P9_DOTL_CREAT | P9_DOTL_APPEND)) != 0)
        {
            return Err(libc::EROFS as u32);
        }
        let (path_fd_raw, uid) = self.path_fd_and_uid(fid)?;
        let st = fstat_fd(path_fd_raw)?;

        // Validate pinned inode type before reopening `/proc/self/fd/<fd>` (`#3686`, `#3701`).
        if is_symlink(&st) {
            return Err(libc::ELOOP as u32);
        }
        if (flags & P9_DOTL_DIRECTORY) != 0 && !is_dir(&st) {
            return Err(libc::ENOTDIR as u32);
        }
        let acc = flags & P9_DOTL_ACCMODE;
        // Reject reserved access mode `3` instead of letting it bypass permission checks and
        // default to `O_RDONLY` (review 587 #3740).
        if !matches!(acc, P9_DOTL_RDONLY | P9_DOTL_WRONLY | P9_DOTL_RDWR) {
            return Err(libc::EINVAL as u32);
        }
        let need_r = acc == P9_DOTL_RDONLY || acc == P9_DOTL_RDWR;
        let need_w = acc == P9_DOTL_WRONLY
            || acc == P9_DOTL_RDWR
            || (flags & (P9_DOTL_TRUNC | P9_DOTL_APPEND)) != 0;
        if is_dir(&st) {
            if (flags & P9_DOTL_ACCMODE) != P9_DOTL_RDONLY
                || (flags & (P9_DOTL_TRUNC | P9_DOTL_APPEND)) != 0
            {
                return Err(libc::EISDIR as u32);
            }
        } else if !is_regular(&st) {
            // Refuse opening device nodes, FIFOs, or sockets (`#3686`).
            return Err(libc::ENXIO as u32);
        }
        check_access(uid, &st, need_r, need_w, false)?;

        let linux_flags = p9_flags_to_linux(flags, is_dir(&st));
        let opened = reopen_opath(path_fd_raw, linux_flags)?;
        let st = fstat_fd(opened.as_raw_fd())?;
        let open_is_reg = is_regular(&st);
        let qid = qid_from_stat(&st);
        if let Some(FidKind::Path { open_fd, open_is_reg: reg_slot, .. }) = self.fids.get_mut(&fid)
        {
            *open_fd = Some(opened);
            *reg_slot = open_is_reg;
        }
        let mut w = Writer::with_capacity(17);
        w.write_qid(qid);
        w.write_u32(self.iounit());
        w.finish(RLOPEN, tag).map_err(|e| e.0)
    }

    fn handle_lcreate(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let flags = cur.read_u32().map_err(|e| e.0)?;
        let mode = cur.read_u32().map_err(|e| e.0)?;
        let gid = cur.read_u32().map_err(|e| e.0)?;
        let acc = flags & P9_DOTL_ACCMODE;
        if (flags & !P9_DOTL_KNOWN_OPEN_FLAGS) != 0
            || !matches!(acc, P9_DOTL_RDONLY | P9_DOTL_WRONLY | P9_DOTL_RDWR)
        {
            return Err(libc::EINVAL as u32);
        }
        let need_r = acc == P9_DOTL_RDONLY || acc == P9_DOTL_RDWR;
        let need_w = acc == P9_DOTL_WRONLY
            || acc == P9_DOTL_RDWR
            || (flags & (P9_DOTL_TRUNC | P9_DOTL_APPEND)) != 0;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (dir_fd, mut components, path_stale, uid) = self.dir_info(fid)?;
        let dir_st = fstat_fd(dir_fd)?;
        check_access(uid, &dir_st, false, true, true)?;
        let cname = cstring_from_bytes(&name)?;
        let linux_flags = p9_flags_to_linux(flags, false);
        let create_mode = sanitize_mode_for_uid(uid, mode);
        // Always attempt exclusive creation first so an existing file/FIFO/device is never opened,
        // truncated, or chowned with server privileges (review 587 #3739).
        // SAFETY: `cname` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                linux_flags | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                create_mode as libc::c_uint,
            )
        };
        let (opened, new_path_fd) = if fd >= 0 {
            // SAFETY: `fd` is a newly created descriptor.
            let opened = unsafe { OwnedFd::from_raw_fd(fd) };
            apply_created_owner_fd(opened.as_raw_fd(), uid, gid);
            let new_path_fd = open_opath_dup(opened.as_raw_fd())?;
            (opened, new_path_fd)
        } else {
            let err = last_errno();
            if err != libc::EEXIST as u32 || (flags & P9_DOTL_EXCL) != 0 {
                return Err(err);
            }
            // Existing entry without `O_EXCL`: pin via `O_PATH | O_NOFOLLOW` first, enforce
            // regular-file type (avoiding blocking FIFO opens) and POSIX access checks for `uid`,
            // and never alter existing ownership (`#3739`).
            let existing_path_fd = open_child_opath(dir_fd, &name)?;
            let existing_st = fstat_fd(existing_path_fd.as_raw_fd())?;
            if is_symlink(&existing_st) {
                return Err(libc::ELOOP as u32);
            }
            if is_dir(&existing_st) {
                return Err(libc::EISDIR as u32);
            }
            if !is_regular(&existing_st) {
                return Err(libc::ENXIO as u32);
            }
            check_access(uid, &existing_st, need_r, need_w, false)?;
            let opened = reopen_opath(existing_path_fd.as_raw_fd(), linux_flags & !libc::O_CREAT)?;
            (opened, existing_path_fd)
        };
        let st = fstat_fd(opened.as_raw_fd())?;
        let qid = qid_from_stat(&st);
        components.push(name);
        self.fids.insert(
            fid,
            FidKind::Path {
                path_fd: new_path_fd,
                components,
                path_stale,
                open_fd: Some(opened),
                open_is_reg: true,
                uid,
            },
        );
        let mut w = Writer::with_capacity(17);
        w.write_qid(qid);
        w.write_u32(self.iounit());
        w.finish(RLCREATE, tag).map_err(|e| e.0)
    }

    fn handle_mkdir(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let mode = cur.read_u32().map_err(|e| e.0)?;
        let gid = cur.read_u32().map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (dir_fd, _, _, uid) = self.dir_info(dfid)?;
        let dir_st = fstat_fd(dir_fd)?;
        check_access(uid, &dir_st, false, true, true)?;
        let cname = cstring_from_bytes(&name)?;
        let create_mode = sanitize_mode_for_uid(uid, mode);
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::mkdirat(dir_fd, cname.as_ptr(), create_mode as libc::mode_t) } != 0 {
            return Err(last_errno());
        }
        let child_fd = open_child_opath(dir_fd, &name)?;
        apply_created_owner_opath(child_fd.as_raw_fd(), uid, gid);
        let st = fstat_fd(child_fd.as_raw_fd())?;
        let mut w = Writer::with_capacity(13);
        w.write_qid(qid_from_stat(&st));
        w.finish(RMKDIR, tag).map_err(|e| e.0)
    }

    fn handle_symlink(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let target = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        if target.is_empty() {
            return Err(libc::EINVAL as u32);
        }
        let gid = cur.read_u32().map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (dir_fd, _, _, uid) = self.dir_info(dfid)?;
        let dir_st = fstat_fd(dir_fd)?;
        check_access(uid, &dir_st, false, true, true)?;
        let cname = cstring_from_bytes(&name)?;
        let ctarget = cstring_from_bytes(&target)?;
        // SAFETY: both strings are NUL-terminated.
        if unsafe { libc::symlinkat(ctarget.as_ptr(), dir_fd, cname.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        let child_fd = open_child_opath(dir_fd, &name)?;
        apply_created_owner_opath(child_fd.as_raw_fd(), uid, gid);
        let st = fstat_fd(child_fd.as_raw_fd())?;
        let mut w = Writer::with_capacity(13);
        w.write_qid(qid_from_stat(&st));
        w.finish(RSYMLINK, tag).map_err(|e| e.0)
    }

    fn handle_link(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (dir_fd, _, _, uid) = self.dir_info(dfid)?;
        let dir_st = fstat_fd(dir_fd)?;
        check_access(uid, &dir_st, false, true, true)?;
        let target_fd = self.path_fd_of(fid)?;
        let st = fstat_fd(target_fd)?;
        if !is_regular(&st) {
            return Err(libc::EPERM as u32);
        }
        if uid != 0 && st.st_uid != uid {
            check_access(uid, &st, true, true, false)?;
        }
        let cname = cstring_from_bytes(&name)?;
        let proc_path = proc_fd_cstr(target_fd);
        // SAFETY: `proc_path` and `cname` are NUL-terminated. `AT_SYMLINK_FOLLOW` resolves the
        // `/proc/self/fd/<fd>` magic link to the underlying regular-file inode.
        if unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                proc_path.as_ptr(),
                dir_fd,
                cname.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        } != 0
        {
            return Err(last_errno());
        }
        Writer::with_capacity(0).finish(RLINK, tag).map_err(|e| e.0)
    }

    fn handle_readlink(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let path_fd = self.path_fd_of(fid)?;
        let max_target =
            (self.msize as usize).saturating_sub(HEADER_SIZE + 2).min(MAX_SYMLINK_BYTES);
        let mut buf = vec![0u8; max_target.saturating_add(1)];
        // SAFETY: Linux `readlinkat(fd, "", buf, len)` reads the symlink target of an `O_PATH` fd.
        let n =
            unsafe { libc::readlinkat(path_fd, c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(last_errno());
        }
        let n = n as usize;
        if n > max_target {
            return Err(libc::ENAMETOOLONG as u32);
        }
        buf.truncate(n);
        let mut w = Writer::with_capacity(2 + buf.len());
        w.write_bytes_str(&buf).map_err(|e| e.0)?;
        w.finish(RREADLINK, tag).map_err(|e| e.0)
    }

    fn handle_getattr(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let _req_mask = cur.read_u64().map_err(|e| e.0)?;
        let fd = match self.fids.get(&fid) {
            Some(FidKind::Path { open_fd: Some(open), .. }) => open.as_raw_fd(),
            Some(FidKind::Path { path_fd, .. }) => path_fd.as_raw_fd(),
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        let st = fstat_fd(fd)?;
        let mut w = Writer::with_capacity(153);
        w.write_u64(P9_STATS_BASIC);
        w.write_qid(qid_from_stat(&st));
        w.write_u32(st.st_mode);
        w.write_u32(st.st_uid);
        w.write_u32(st.st_gid);
        w.write_u64(st.st_nlink as u64);
        w.write_u64(st.st_rdev as u64);
        w.write_u64(st.st_size as u64);
        w.write_u64(st.st_blksize as u64);
        w.write_u64(st.st_blocks as u64);
        w.write_u64(st.st_atime as u64);
        w.write_u64(st.st_atime_nsec as u64);
        w.write_u64(st.st_mtime as u64);
        w.write_u64(st.st_mtime_nsec as u64);
        w.write_u64(st.st_ctime as u64);
        w.write_u64(st.st_ctime_nsec as u64);
        w.write_u64(0);
        w.write_u64(0);
        w.write_u64(0);
        w.write_u64(0);
        w.finish(RGETATTR, tag).map_err(|e| e.0)
    }

    fn handle_setattr(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let valid = cur.read_u32().map_err(|e| e.0)?;
        let mode = cur.read_u32().map_err(|e| e.0)?;
        let uid = cur.read_u32().map_err(|e| e.0)?;
        let gid = cur.read_u32().map_err(|e| e.0)?;
        let size = cur.read_u64().map_err(|e| e.0)?;
        let atime_sec = cur.read_u64().map_err(|e| e.0)?;
        let atime_nsec = cur.read_u64().map_err(|e| e.0)?;
        let mtime_sec = cur.read_u64().map_err(|e| e.0)?;
        let mtime_nsec = cur.read_u64().map_err(|e| e.0)?;

        let (path_fd, open_fd, caller_uid) = match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, open_fd, uid, .. }) => {
                (path_fd.as_raw_fd(), open_fd.as_ref().map(|f| f.as_raw_fd()), *uid)
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        let st = fstat_fd(open_fd.unwrap_or(path_fd))?;
        let symlink = is_symlink(&st);
        let proc_path = proc_fd_cstr(path_fd);

        // Enforce POSIX credential policy for non-root attached fids (`#3706`).
        if caller_uid != 0 {
            if (valid & P9_SETATTR_UID) != 0 && uid != st.st_uid {
                return Err(libc::EPERM as u32);
            }
            if (valid & P9_SETATTR_GID) != 0 && caller_uid != st.st_uid {
                return Err(libc::EPERM as u32);
            }
            if (valid & P9_SETATTR_MODE) != 0 && caller_uid != st.st_uid {
                return Err(libc::EPERM as u32);
            }
            if (valid & P9_SETATTR_SIZE) != 0 {
                check_access(caller_uid, &st, false, true, false)?;
            }
            if (valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME)) != 0 && caller_uid != st.st_uid {
                let explicit = (valid & (P9_SETATTR_ATIME_SET | P9_SETATTR_MTIME_SET)) != 0;
                if explicit {
                    return Err(libc::EPERM as u32);
                }
                check_access(caller_uid, &st, false, true, false)?;
            }
        }

        if (valid & (P9_SETATTR_UID | P9_SETATTR_GID)) != 0 {
            let new_uid = if (valid & P9_SETATTR_UID) != 0 { uid } else { u32::MAX };
            let new_gid = if (valid & P9_SETATTR_GID) != 0 { gid } else { u32::MAX };
            // SAFETY: empty path + `AT_EMPTY_PATH` operates directly on `path_fd`.
            let rc = unsafe {
                libc::fchownat(
                    path_fd,
                    c"".as_ptr(),
                    new_uid,
                    new_gid,
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }
        if (valid & P9_SETATTR_MODE) != 0 {
            if symlink {
                return Err(libc::EOPNOTSUPP as u32);
            }
            let target_mode = sanitize_mode_for_uid(caller_uid, mode) as libc::mode_t;
            // SAFETY: `open_fd` is valid or `proc_path` is NUL-terminated.
            let rc = match open_fd {
                Some(fd) => unsafe { libc::fchmod(fd, target_mode) },
                None => unsafe { libc::chmod(proc_path.as_ptr(), target_mode) },
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }
        if (valid & P9_SETATTR_SIZE) != 0 {
            if !is_regular(&st) {
                return Err(libc::EINVAL as u32);
            }
            let new_size = libc::off_t::try_from(size).map_err(|_| libc::EINVAL as u32)?;
            // SAFETY: `open_fd` is valid or `proc_path` is NUL-terminated.
            let rc = match open_fd {
                Some(fd) => unsafe { libc::ftruncate(fd, new_size) },
                None => unsafe { libc::truncate(proc_path.as_ptr(), new_size) },
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }
        if (valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME)) != 0 {
            let atime = if (valid & P9_SETATTR_ATIME) == 0 {
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }
            } else if (valid & P9_SETATTR_ATIME_SET) != 0 {
                libc::timespec { tv_sec: atime_sec as _, tv_nsec: atime_nsec as _ }
            } else {
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW }
            };
            let mtime = if (valid & P9_SETATTR_MTIME) == 0 {
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }
            } else if (valid & P9_SETATTR_MTIME_SET) != 0 {
                libc::timespec { tv_sec: mtime_sec as _, tv_nsec: mtime_nsec as _ }
            } else {
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW }
            };
            let times = [atime, mtime];
            let rc = if let Some(fd) = open_fd {
                // SAFETY: `times` has 2 elements.
                unsafe { libc::futimens(fd, times.as_ptr()) }
            } else if !symlink {
                // SAFETY: `proc_path` is NUL-terminated and `times` has 2 elements.
                unsafe { libc::utimensat(libc::AT_FDCWD, proc_path.as_ptr(), times.as_ptr(), 0) }
            } else {
                0
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }

        Writer::with_capacity(0).finish(RSETATTR, tag).map_err(|e| e.0)
    }

    fn handle_statfs(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let _ = self.path_fd_of(fid)?;
        // SAFETY: zero-initialized `statvfs` filled by `fstatvfs` on `root_fd`.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(self.root.raw_fd(), &mut st) } != 0 {
            return Err(last_errno());
        }
        let mut w = Writer::with_capacity(60);
        w.write_u32(V9FS_MAGIC);
        w.write_u32(st.f_bsize as u32);
        w.write_u64(st.f_blocks as u64);
        w.write_u64(st.f_bfree as u64);
        w.write_u64(st.f_bavail as u64);
        w.write_u64(st.f_files as u64);
        w.write_u64(st.f_ffree as u64);
        w.write_u64(st.f_fsid as u64);
        w.write_u32(st.f_namemax as u32);
        w.finish(RSTATFS, tag).map_err(|e| e.0)
    }

    /// Streams directory entries directly from `readdir`/`seekdir` with O(1) memory (`#3699`).
    fn handle_readdir(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let offset = cur.read_u64().map_err(|e| e.0)?;
        let req_count = cur.read_u32().map_err(|e| e.0)?;
        let max_count = self.msize.saturating_sub((HEADER_SIZE + 4) as u32);
        let limit = req_count.min(max_count) as usize;

        let (dir_path_fd, _, _, uid) = self.dir_info(fid)?;
        let dir_st = fstat_fd(dir_path_fd)?;
        check_access(uid, &dir_st, true, false, true)?;
        let real_dir = reopen_opath(dir_path_fd, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let raw = std::os::fd::IntoRawFd::into_raw_fd(real_dir);
        // SAFETY: `fdopendir` takes ownership of `raw`.
        let dirp = unsafe { libc::fdopendir(raw) };
        if dirp.is_null() {
            // SAFETY: `fdopendir` failed so we still own `raw`.
            unsafe { libc::close(raw) };
            return Err(last_errno());
        }
        if offset != 0 {
            // SAFETY: `dirp` is a valid `DIR*`; `offset` is a `d_off` cookie returned earlier.
            unsafe { libc::seekdir(dirp, offset as libc::c_long) };
        }

        let mut payload = Vec::with_capacity(limit.min(64 * 1024));
        loop {
            // SAFETY: clear errno before `readdir` to distinguish EOF from error.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `dirp` is valid.
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                let err = unsafe { *libc::__errno_location() };
                unsafe { libc::closedir(dirp) };
                if err != 0 {
                    return Err(err as u32);
                }
                break;
            }
            // SAFETY: `d_name` is NUL-terminated.
            let name_bytes = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes() };
            let entry_len = 13 + 8 + 1 + 2 + name_bytes.len();
            if payload.len().saturating_add(entry_len) > limit {
                unsafe { libc::closedir(dirp) };
                break;
            }
            let dtype = unsafe { (*ent).d_type };
            let qtype = match dtype {
                libc::DT_DIR => QTDIR,
                libc::DT_LNK => QTSYMLINK,
                libc::DT_UNKNOWN => {
                    if let Ok(child) = open_child_opath(dir_path_fd, name_bytes)
                        && let Ok(st) = fstat_fd(child.as_raw_fd())
                    {
                        qid_from_stat(&st).qtype
                    } else {
                        QTFILE
                    }
                }
                _ => QTFILE,
            };
            let ino = unsafe { (*ent).d_ino };
            let next_off = unsafe { (*ent).d_off as u64 };
            payload.push(qtype);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&ino.to_le_bytes());
            payload.extend_from_slice(&next_off.to_le_bytes());
            payload.push(dtype);
            payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            payload.extend_from_slice(OsStr::from_bytes(name_bytes).as_bytes());
        }

        let mut w = Writer::with_capacity(4 + payload.len());
        w.write_u32(payload.len() as u32);
        w.write_raw(&payload);
        w.finish(RREADDIR, tag).map_err(|e| e.0)
    }

    fn handle_read(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let offset = cur.read_u64().map_err(|e| e.0)?;
        let req_count = cur.read_u32().map_err(|e| e.0)?;
        let max_count = self.msize.saturating_sub((HEADER_SIZE + 4) as u32);
        let count = req_count.min(max_count) as usize;

        match self.fids.get(&fid) {
            Some(FidKind::Xattr(XattrFid::Read { data, .. })) => {
                let start = usize::try_from(offset).unwrap_or(data.len()).min(data.len());
                let end = start.saturating_add(count).min(data.len());
                let slice = &data[start..end];
                let mut w = Writer::with_capacity(4 + slice.len());
                w.write_u32(slice.len() as u32);
                w.write_raw(slice);
                w.finish(RREAD, tag).map_err(|e| e.0)
            }
            Some(FidKind::Xattr(XattrFid::Create { .. })) => Err(libc::EINVAL as u32),
            Some(FidKind::Path { open_fd: Some(open), open_is_reg: true, .. }) => {
                let off = libc::off_t::try_from(offset).map_err(|_| libc::EINVAL as u32)?;
                let mut buf = vec![0u8; count];
                // SAFETY: `buf` is valid for `count` bytes.
                let n =
                    unsafe { libc::pread(open.as_raw_fd(), buf.as_mut_ptr().cast(), count, off) };
                if n < 0 {
                    return Err(last_errno());
                }
                buf.truncate(n as usize);
                let mut w = Writer::with_capacity(4 + buf.len());
                w.write_u32(buf.len() as u32);
                w.write_raw(&buf);
                w.finish(RREAD, tag).map_err(|e| e.0)
            }
            Some(FidKind::Path { open_fd: Some(_), open_is_reg: false, .. }) => {
                Err(libc::EISDIR as u32)
            }
            Some(FidKind::Path { open_fd: None, .. }) => Err(libc::EBADF as u32),
            None => Err(libc::EBADF as u32),
        }
    }

    fn handle_write(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let offset = cur.read_u64().map_err(|e| e.0)?;
        let count = cur.read_u32().map_err(|e| e.0)? as usize;
        let data = cur.read_bytes(count).map_err(|e| e.0)?;

        match self.fids.get_mut(&fid) {
            Some(FidKind::Xattr(XattrFid::Create {
                expected_size,
                buf,
                written_bits,
                written_count,
                ..
            })) => {
                let start = usize::try_from(offset).map_err(|_| libc::EINVAL as u32)?;
                let end = start.checked_add(data.len()).ok_or(libc::EINVAL as u32)?;
                if end > *expected_size || end > MAX_XATTR_BYTES {
                    return Err(libc::E2BIG as u32);
                }
                buf[start..end].copy_from_slice(data);
                for idx in start..end {
                    let byte = &mut written_bits[idx / 8];
                    let mask = 1u8 << (idx % 8);
                    if (*byte & mask) == 0 {
                        *byte |= mask;
                        *written_count = written_count.saturating_add(1);
                    }
                }
                let mut w = Writer::with_capacity(4);
                w.write_u32(data.len() as u32);
                w.finish(RWRITE, tag).map_err(|e| e.0)
            }
            Some(FidKind::Xattr(XattrFid::Read { .. })) => Err(libc::EINVAL as u32),
            Some(FidKind::Path { open_fd: Some(open), open_is_reg: true, .. }) => {
                let off = libc::off_t::try_from(offset).map_err(|_| libc::EINVAL as u32)?;
                // SAFETY: `data` is valid for `data.len()` bytes.
                let n = unsafe {
                    libc::pwrite(open.as_raw_fd(), data.as_ptr().cast(), data.len(), off)
                };
                if n < 0 {
                    return Err(last_errno());
                }
                let mut w = Writer::with_capacity(4);
                w.write_u32(n as u32);
                w.finish(RWRITE, tag).map_err(|e| e.0)
            }
            Some(FidKind::Path { open_fd: Some(_), open_is_reg: false, .. }) => {
                Err(libc::EISDIR as u32)
            }
            Some(FidKind::Path { open_fd: None, .. }) => Err(libc::EBADF as u32),
            None => Err(libc::EBADF as u32),
        }
    }

    fn handle_fsync(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let datasync = cur.read_u32().map_err(|e| e.0)?;
        let (open_fd, path_fd) = match self.fids.get(&fid) {
            Some(FidKind::Path { open_fd, path_fd, .. }) => {
                (open_fd.as_ref().map(|f| f.as_raw_fd()), path_fd.as_raw_fd())
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        let temp_fd;
        let fd = match open_fd {
            Some(fd) => fd,
            None => {
                let st = fstat_fd(path_fd)?;
                if !is_regular(&st) && !is_dir(&st) {
                    return Err(libc::EINVAL as u32);
                }
                let flags = if is_dir(&st) {
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC
                } else {
                    libc::O_RDONLY | libc::O_CLOEXEC
                };
                temp_fd = reopen_opath(path_fd, flags)?;
                temp_fd.as_raw_fd()
            }
        };
        let rc = if datasync != 0 {
            // SAFETY: `fd` is a valid open regular-file or directory descriptor.
            unsafe { libc::fdatasync(fd) }
        } else {
            // SAFETY: `fd` is a valid open regular-file or directory descriptor.
            unsafe { libc::fsync(fd) }
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Writer::with_capacity(0).finish(RFSYNC, tag).map_err(|e| e.0)
    }

    fn handle_rename(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let new_name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&new_name).map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (pinned_st, old_components, stale, uid) = match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, components, path_stale, uid, .. }) => {
                (fstat_fd(path_fd.as_raw_fd())?, components.clone(), *path_stale, *uid)
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        if stale {
            return Err(libc::ESTALE as u32);
        }
        let Some((old_name, old_parent_parts)) = old_components.split_last() else {
            return Err(libc::EBUSY as u32);
        };
        let old_parent_fd = walk_from_root(self.root.raw_fd(), old_parent_parts)?;
        // Verify the entry at `(old_parent_fd, old_name)` still points to the pinned inode while
        // holding `namespace_lock` (`#3695`, `#3741`).
        verify_same_inode(old_parent_fd.as_raw_fd(), old_name, &pinned_st)?;
        let old_parent_st = fstat_fd(old_parent_fd.as_raw_fd())?;
        check_sticky_unlink(uid, &old_parent_st, &pinned_st)?;

        let (new_dir_fd, mut new_components, new_stale, new_uid) = self.dir_info(dfid)?;
        let new_dir_st = fstat_fd(new_dir_fd)?;
        check_access(new_uid, &new_dir_st, false, true, true)?;
        // Fail closed on non-ENOENT lookup errors using FD-free `fstatat` (`#3742`).
        if let Some(existing_st) = stat_child_if_exists(new_dir_fd, &new_name)? {
            check_sticky_unlink(new_uid, &new_dir_st, &existing_st)?;
        }
        let c_old = cstring_from_bytes(old_name)?;
        let c_new = cstring_from_bytes(&new_name)?;
        // SAFETY: both names are NUL-terminated.
        if unsafe {
            libc::renameat(old_parent_fd.as_raw_fd(), c_old.as_ptr(), new_dir_fd, c_new.as_ptr())
        } != 0
        {
            return Err(last_errno());
        }
        new_components.push(new_name);
        self.mark_prefix_stale(&old_components, Some(fid));
        self.mark_prefix_stale(&new_components, Some(fid));
        if let Some(FidKind::Path { components, path_stale, .. }) = self.fids.get_mut(&fid) {
            *components = new_components;
            *path_stale = new_stale;
        }
        Writer::with_capacity(0).finish(RRENAME, tag).map_err(|e| e.0)
    }

    fn handle_renameat(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let olddirfid = cur.read_u32().map_err(|e| e.0)?;
        let oldname = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&oldname).map_err(|e| e.0)?;
        let newdirfid = cur.read_u32().map_err(|e| e.0)?;
        let newname = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&newname).map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (old_dir_fd, mut old_path, _, old_uid) = self.dir_info(olddirfid)?;
        let (new_dir_fd, mut new_path, _, new_uid) = self.dir_info(newdirfid)?;
        let old_dir_st = fstat_fd(old_dir_fd)?;
        let new_dir_st = fstat_fd(new_dir_fd)?;
        check_access(old_uid, &old_dir_st, false, true, true)?;
        check_access(new_uid, &new_dir_st, false, true, true)?;
        // Fail closed on non-ENOENT lookup errors using FD-free `fstatat` (`#3742`).
        let src_st = stat_child_if_exists(old_dir_fd, &oldname)?.ok_or(libc::ENOENT as u32)?;
        check_sticky_unlink(old_uid, &old_dir_st, &src_st)?;
        if let Some(dst_st) = stat_child_if_exists(new_dir_fd, &newname)? {
            check_sticky_unlink(new_uid, &new_dir_st, &dst_st)?;
        }
        let c_old = cstring_from_bytes(&oldname)?;
        let c_new = cstring_from_bytes(&newname)?;
        // SAFETY: both names are NUL-terminated.
        if unsafe { libc::renameat(old_dir_fd, c_old.as_ptr(), new_dir_fd, c_new.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        old_path.push(oldname);
        new_path.push(newname);
        self.mark_prefix_stale(&old_path, None);
        self.mark_prefix_stale(&new_path, None);
        Writer::with_capacity(0).finish(RRENAMEAT, tag).map_err(|e| e.0)
    }

    fn handle_unlinkat(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let flags = cur.read_u32().map_err(|e| e.0)?;

        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (dir_fd, mut target_path, _, uid) = self.dir_info(dfid)?;
        let dir_st = fstat_fd(dir_fd)?;
        check_access(uid, &dir_st, false, true, true)?;
        let child_st = stat_child_if_exists(dir_fd, &name)?.ok_or(libc::ENOENT as u32)?;
        check_sticky_unlink(uid, &dir_st, &child_st)?;
        let cname = cstring_from_bytes(&name)?;
        let linux_flags = if (flags & P9_DOTL_AT_REMOVEDIR) != 0 { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), linux_flags) } != 0 {
            return Err(last_errno());
        }
        target_path.push(name);
        self.mark_prefix_stale(&target_path, None);
        Writer::with_capacity(0).finish(RUNLINKAT, tag).map_err(|e| e.0)
    }

    fn handle_remove(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let Some(entry) = self.remove_fid(fid) else {
            return Err(libc::EBADF as u32);
        };
        let FidKind::Path { path_fd, components, path_stale, uid, .. } = entry else {
            return Err(libc::EINVAL as u32);
        };
        if path_stale {
            return Err(libc::ESTALE as u32);
        }
        let Some((name, parent_parts)) = components.split_last() else {
            return Err(libc::EBUSY as u32);
        };
        let _ns = self.root.namespace_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let pinned_st = fstat_fd(path_fd.as_raw_fd())?;
        let parent_fd = walk_from_root(self.root.raw_fd(), parent_parts)?;
        // Verify the entry still matches the pinned inode while holding `namespace_lock`
        // (`#3695`, `#3741`).
        verify_same_inode(parent_fd.as_raw_fd(), name, &pinned_st)?;
        let parent_st = fstat_fd(parent_fd.as_raw_fd())?;
        check_sticky_unlink(uid, &parent_st, &pinned_st)?;
        let cname = cstring_from_bytes(name)?;
        let flags = if is_dir(&pinned_st) { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), flags) } != 0 {
            return Err(last_errno());
        }
        self.mark_prefix_stale(&components, None);
        Writer::with_capacity(0).finish(RREMOVE, tag).map_err(|e| e.0)
    }

    fn handle_clunk(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let Some(removed) = self.remove_fid(fid) else {
            return Err(libc::EBADF as u32);
        };
        if let FidKind::Xattr(XattrFid::Create {
            path_fd,
            name,
            expected_size,
            buf,
            flags,
            written_count,
            ..
        }) = removed
        {
            let proc_path = proc_fd_cstr(path_fd.as_raw_fd());
            if expected_size == 0 {
                // Explicit Linux 9P xattr removal (`attr_size == 0`, `#3696`).
                // SAFETY: both paths are NUL-terminated.
                if unsafe { libc::removexattr(proc_path.as_ptr(), name.as_ptr()) } != 0 {
                    return Err(last_errno());
                }
            } else {
                // Reject incomplete/short xattr writes instead of corrupting or deleting (`#3696`).
                if written_count != expected_size {
                    return Err(libc::EINVAL as u32);
                }
                // SAFETY: both paths are NUL-terminated and `buf` holds `expected_size` bytes.
                if unsafe {
                    libc::setxattr(
                        proc_path.as_ptr(),
                        name.as_ptr(),
                        buf.as_ptr().cast(),
                        buf.len(),
                        flags,
                    )
                } != 0
                {
                    return Err(last_errno());
                }
            }
        }
        Writer::with_capacity(0).finish(RCLUNK, tag).map_err(|e| e.0)
    }

    fn handle_xattrwalk(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let newfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        if name.len() > MAX_XATTR_NAME_BYTES {
            return Err(libc::ERANGE as u32);
        }
        self.ensure_fresh_fid(newfid)?;

        let (path_fd, uid) = self.path_fd_and_uid(fid)?;
        let st = fstat_fd(path_fd)?;
        if is_symlink(&st) {
            return Err(libc::ENODATA as u32);
        }
        check_access(uid, &st, true, false, false)?;
        let proc_path = proc_fd_cstr(path_fd);
        let mut data = if name.is_empty() {
            // SAFETY: `proc_path` is NUL-terminated.
            let len = unsafe { libc::listxattr(proc_path.as_ptr(), std::ptr::null_mut(), 0) };
            if len < 0 {
                return Err(last_errno());
            }
            let len = len as usize;
            if len > MAX_XATTR_BYTES {
                return Err(libc::E2BIG as u32);
            }
            self.check_xattr_budget(xattr_read_charge(len))?;
            let mut buf = vec![0u8; len];
            if len > 0 {
                let got = unsafe {
                    libc::listxattr(proc_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
                };
                if got < 0 {
                    return Err(last_errno());
                }
                buf.truncate(got as usize);
            }
            buf
        } else {
            let cname = cstring_from_bytes(&name)?;
            // SAFETY: both paths are NUL-terminated.
            let len = unsafe {
                libc::getxattr(proc_path.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0)
            };
            if len < 0 {
                return Err(last_errno());
            }
            let len = len as usize;
            if len > MAX_XATTR_BYTES {
                return Err(libc::E2BIG as u32);
            }
            self.check_xattr_budget(xattr_read_charge(len))?;
            let mut buf = vec![0u8; len];
            if len > 0 {
                let got = unsafe {
                    libc::getxattr(
                        proc_path.as_ptr(),
                        cname.as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if got < 0 {
                    return Err(last_errno());
                }
                buf.truncate(got as usize);
            }
            buf
        };
        // Release excess capacity if the xattr shrank between probe and read, and charge the
        // retained allocation capacity against budgets (review 591 #3760).
        data.shrink_to_fit();
        let size = data.len() as u64;
        let charged = xattr_read_charge(data.capacity());
        self.reserve_xattr_budget(charged)?;
        self.fids.insert(newfid, FidKind::Xattr(XattrFid::Read { data, charged }));
        let mut w = Writer::with_capacity(8);
        w.write_u64(size);
        w.finish(RXATTRWALK, tag).map_err(|e| e.0)
    }

    fn handle_xattrcreate(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        let attr_size = cur.read_u64().map_err(|e| e.0)?;
        let flags = cur.read_u32().map_err(|e| e.0)?;
        if name.is_empty() {
            return Err(libc::EINVAL as u32);
        }
        if name.len() > MAX_XATTR_NAME_BYTES {
            return Err(libc::ERANGE as u32);
        }
        let expected_size = usize::try_from(attr_size).map_err(|_| libc::E2BIG as u32)?;
        if expected_size > MAX_XATTR_BYTES {
            return Err(libc::E2BIG as u32);
        }
        let (path_fd_raw, uid) = self.path_fd_and_uid(fid)?;
        let path_fd = open_opath_dup(path_fd_raw)?;
        let st = fstat_fd(path_fd.as_raw_fd())?;
        if is_symlink(&st) {
            return Err(libc::EOPNOTSUPP as u32);
        }
        if uid != 0 {
            if !name.starts_with(b"user.") {
                return Err(libc::EPERM as u32);
            }
            check_access(uid, &st, false, true, false)?;
        }
        let cname = cstring_from_bytes(&name)?;
        // Charge retained name, value buffer, and written coverage bitset against budgets (`#3745`).
        let charged = xattr_create_charge(name.len(), expected_size);
        self.reserve_xattr_budget(charged)?;
        self.remove_fid(fid);
        self.fids.insert(
            fid,
            FidKind::Xattr(XattrFid::Create {
                path_fd,
                name: cname,
                expected_size,
                flags: flags as i32,
                buf: vec![0u8; expected_size],
                written_bits: vec![0u8; expected_size.div_ceil(8)],
                written_count: 0,
                charged,
            }),
        );
        Writer::with_capacity(0).finish(RXATTRCREATE, tag).map_err(|e| e.0)
    }

    fn iounit(&self) -> u32 {
        // Never exceed `msize - 24` (`Twrite` header is 23 bytes, `Rread` header is 11 bytes; `#3700`).
        self.msize.saturating_sub(24).max(1)
    }

    fn ensure_fresh_fid(&self, fid: u32) -> Result<(), u32> {
        if self.fids.contains_key(&fid) {
            return Err(libc::EINVAL as u32);
        }
        if self.fids.len() >= MAX_FIDS {
            return Err(libc::EMFILE as u32);
        }
        Ok(())
    }

    fn check_xattr_budget(&self, additional: usize) -> Result<(), u32> {
        let session_total = self.retained_xattr_bytes.saturating_add(additional);
        if session_total > MAX_SESSION_XATTR_BYTES {
            return Err(libc::ENOSPC as u32);
        }
        let server_total =
            self.root.retained_xattr_bytes.load(Ordering::Acquire).saturating_add(additional);
        if server_total > MAX_SERVER_XATTR_BYTES {
            return Err(libc::ENOSPC as u32);
        }
        Ok(())
    }

    fn reserve_xattr_budget(&mut self, additional: usize) -> Result<(), u32> {
        let session_total = self.retained_xattr_bytes.saturating_add(additional);
        if session_total > MAX_SESSION_XATTR_BYTES {
            return Err(libc::ENOSPC as u32);
        }
        let mut cur = self.root.retained_xattr_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(additional);
            if next > MAX_SERVER_XATTR_BYTES {
                return Err(libc::ENOSPC as u32);
            }
            match self.root.retained_xattr_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.retained_xattr_bytes = session_total;
        Ok(())
    }

    fn release_xattr_budget(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let dec = bytes.min(self.retained_xattr_bytes);
        self.retained_xattr_bytes -= dec;
        self.root.retained_xattr_bytes.fetch_sub(dec, Ordering::AcqRel);
    }

    fn clear_all_fids(&mut self) {
        self.fids.clear();
        self.release_xattr_budget(self.retained_xattr_bytes);
    }

    fn remove_fid(&mut self, fid: u32) -> Option<FidKind> {
        let removed = self.fids.remove(&fid)?;
        if let FidKind::Xattr(ref x) = removed {
            self.release_xattr_budget(x.retained_bytes());
        }
        Some(removed)
    }

    fn mark_prefix_stale(&mut self, prefix: &[Vec<u8>], skip_fid: Option<u32>) {
        if prefix.is_empty() {
            return;
        }
        for (&fid, kind) in &mut self.fids {
            if Some(fid) == skip_fid {
                continue;
            }
            if let FidKind::Path { components, path_stale, .. } = kind
                && components.len() >= prefix.len()
                && components[..prefix.len()] == *prefix
            {
                *path_stale = true;
            }
        }
    }

    fn path_fd_of(&self, fid: u32) -> Result<RawFd, u32> {
        self.path_fd_and_uid(fid).map(|(fd, _)| fd)
    }

    fn path_fd_and_uid(&self, fid: u32) -> Result<(RawFd, u32), u32> {
        match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, uid, .. }) => Ok((path_fd.as_raw_fd(), *uid)),
            Some(FidKind::Xattr(_)) => Err(libc::EINVAL as u32),
            None => Err(libc::EBADF as u32),
        }
    }

    fn dir_info(&self, fid: u32) -> Result<(RawFd, Vec<Vec<u8>>, bool, u32), u32> {
        match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, components, path_stale, uid, .. }) => {
                let st = fstat_fd(path_fd.as_raw_fd())?;
                if !is_dir(&st) {
                    return Err(libc::ENOTDIR as u32);
                }
                Ok((path_fd.as_raw_fd(), components.clone(), *path_stale, *uid))
            }
            Some(FidKind::Xattr(_)) => Err(libc::EINVAL as u32),
            None => Err(libc::EBADF as u32),
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.release_xattr_budget(self.retained_xattr_bytes);
    }
}

/// Serves 9P2000.L frames on a generic stream until EOF, error, or `stop` is set.
pub fn serve_stream<S: Read + Write>(
    root: &ExportRoot,
    mut stream: S,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let mut session = Session::new(root);
    while !stop.load(Ordering::Acquire) {
        // Enforce negotiated `session.msize()` directly (`#3700`).
        let Some(frame) = wire::read_frame(&mut stream, session.msize())? else {
            break;
        };
        let reply = session.handle_frame(&frame);
        stream.write_all(&reply)?;
    }
    Ok(())
}

/// Serves 9P2000.L frames on an open socket file descriptor, polling with a 100ms timeout on both
/// reads and writes so `stop` interrupts idle or stalled peers promptly during shutdown
/// (`#3702`, `#3743`).
pub fn serve_stream_file(
    root: &ExportRoot,
    file: std::fs::File,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let mut session = Session::new(root);
    let fd = file.as_raw_fd();
    while !stop.load(Ordering::Acquire) {
        let Some(frame) = wire::read_frame_interruptible(fd, session.msize(), stop)? else {
            break;
        };
        let reply = session.handle_frame(&frame);
        if !wire::write_all_interruptible(fd, &reply, stop)? {
            break;
        }
    }
    Ok(())
}

/// Runs an accept loop over a raw listening file descriptor (`AF_VSOCK`, `AF_UNIX`, or `AF_INET`),
/// spawning one thread per connection, reaping finished threads continuously, and shutting down
/// cleanly when `stop` becomes true (`#3702`).
pub fn serve_listener(
    root: Arc<ExportRoot>,
    listener_fd: OwnedFd,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Acquire) {
        reap_finished(&mut workers);
        let mut pfd =
            libc::pollfd { fd: listener_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `pfd` is a valid single-element array.
        let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            continue;
        }
        // SAFETY: accepting a client stream socket with `SOCK_CLOEXEC`.
        let client_fd = unsafe {
            libc::accept4(
                listener_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.kind(),
                std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            continue;
        }
        // SAFETY: `client_fd` is a newly accepted socket descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(client_fd) };
        let root = Arc::clone(&root);
        let stop_conn = Arc::clone(&stop);
        if let Ok(handle) =
            std::thread::Builder::new().name("cladefs-9p-conn".into()).spawn(move || {
                let _ = serve_stream_file(&root, file, &stop_conn);
            })
        {
            workers.push(handle);
        }
    }
    for handle in workers {
        let _ = handle.join();
    }
    Ok(())
}

fn reap_finished(workers: &mut Vec<std::thread::JoinHandle<()>>) {
    let mut i = 0;
    while i < workers.len() {
        if workers[i].is_finished() {
            let h = workers.swap_remove(i);
            let _ = h.join();
        } else {
            i += 1;
        }
    }
}

/// Binds an `AF_VSOCK` stream listener on `VMADDR_CID_ANY:port`.
pub fn bind_vsock(port: u32) -> std::io::Result<OwnedFd> {
    // SAFETY: standard Linux AF_VSOCK socket creation.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is newly created.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;
    // SAFETY: `addr` is properly initialized for `AF_VSOCK`.
    if unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `owned` is a valid bound vsock descriptor.
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

fn is_mutating_op(msg_type: u8) -> bool {
    matches!(
        msg_type,
        TLCREATE
            | TMKDIR
            | TSYMLINK
            | TMKNOD
            | TLINK
            | TRENAME
            | TRENAMEAT
            | TUNLINKAT
            | TREMOVE
            | TSETATTR
            | TXATTRCREATE
            | TWRITE
    )
}

fn last_errno() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO).max(1) as u32
}

fn cstring_from_bytes(bytes: &[u8]) -> Result<CString, u32> {
    CString::new(bytes).map_err(|_| libc::EINVAL as u32)
}

fn proc_fd_cstr(fd: RawFd) -> CString {
    CString::new(format!("/proc/self/fd/{fd}")).expect("no NUL in /proc/self/fd path")
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, u32> {
    // SAFETY: `fstat` writes all fields of `st`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(last_errno());
    }
    Ok(st)
}

fn is_dir(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

fn is_regular(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn is_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

fn verify_same_inode(parent_fd: RawFd, name: &[u8], expected: &libc::stat) -> Result<(), u32> {
    let child = open_child_opath(parent_fd, name)
        .map_err(|e| if e == libc::ENOENT as u32 { libc::ESTALE as u32 } else { e })?;
    let actual = fstat_fd(child.as_raw_fd())?;
    if actual.st_dev != expected.st_dev || actual.st_ino != expected.st_ino {
        return Err(libc::ESTALE as u32);
    }
    Ok(())
}

fn apply_created_owner_fd(fd: RawFd, uid: u32, gid: u32) {
    // When running as root (inside unkernel guest), apply the attached client's uid and requested
    // gid so newly created files carry proper ownership (`#3706`).
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let target_gid = if gid == u32::MAX { u32::MAX } else { gid };
        // SAFETY: `fd` is a valid open descriptor.
        let _ = unsafe { libc::fchown(fd, uid, target_gid) };
    }
}

fn apply_created_owner_opath(fd: RawFd, uid: u32, gid: u32) {
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let target_gid = if gid == u32::MAX { u32::MAX } else { gid };
        // SAFETY: empty path with `AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW` acts directly on `fd`.
        let _ = unsafe {
            libc::fchownat(
                fd,
                c"".as_ptr(),
                uid,
                target_gid,
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
    }
}

fn qid_from_stat(st: &libc::stat) -> Qid {
    let qtype = match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => QTDIR,
        libc::S_IFLNK => QTSYMLINK,
        _ => QTFILE,
    };
    let version = (st.st_mtime as u32) ^ ((st.st_size as u32).rotate_left(13));
    Qid { qtype, version, path: st.st_ino }
}

fn open_opath_dup(fd: RawFd) -> Result<OwnedFd, u32> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` duplicates a valid descriptor.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(last_errno());
    }
    // SAFETY: `dup` is a valid new file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn open_child_opath(dir_fd: RawFd, name: &[u8]) -> Result<OwnedFd, u32> {
    let cname = cstring_from_bytes(name)?;
    // SAFETY: `cname` is NUL-terminated. `O_NOFOLLOW` never follows symlinks.
    let fd = unsafe {
        libc::openat(dir_fd, cname.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Stats `(dir_fd, name)` without consuming a file descriptor, returning `Ok(None)` only on
/// `ENOENT` and failing closed on any other error (review 587 #3742).
fn stat_child_if_exists(dir_fd: RawFd, name: &[u8]) -> Result<Option<libc::stat>, u32> {
    let cname = cstring_from_bytes(name)?;
    // SAFETY: zeroed `stat` populated by `fstatat` with `AT_SYMLINK_NOFOLLOW`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        return Ok(Some(st));
    }
    let err = last_errno();
    if err == libc::ENOENT as u32 { Ok(None) } else { Err(err) }
}

fn walk_from_root(root_fd: RawFd, components: &[Vec<u8>]) -> Result<OwnedFd, u32> {
    let mut cur = open_opath_dup(root_fd)?;
    for comp in components {
        cur = open_child_opath(cur.as_raw_fd(), comp)?;
    }
    Ok(cur)
}

fn reopen_opath(path_fd: RawFd, flags: libc::c_int) -> Result<OwnedFd, u32> {
    let proc_path = proc_fd_cstr(path_fd);
    // Note: never pass `O_NOFOLLOW` here because `/proc/self/fd/<fd>` is a magic symlink; symlink
    // and type checks are enforced against `fstat(path_fd)` before calling `reopen_opath` (`#3701`).
    // SAFETY: `proc_path` is NUL-terminated.
    let fd =
        unsafe { libc::open(proc_path.as_ptr(), (flags & !libc::O_NOFOLLOW) | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is newly opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn p9_flags_to_linux(flags: u32, dir: bool) -> libc::c_int {
    if dir {
        return libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    }
    let mut out = match flags & P9_DOTL_ACCMODE {
        P9_DOTL_WRONLY => libc::O_WRONLY,
        P9_DOTL_RDWR => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if (flags & P9_DOTL_TRUNC) != 0 {
        out |= libc::O_TRUNC;
    }
    if (flags & P9_DOTL_APPEND) != 0 {
        out |= libc::O_APPEND;
    }
    if (flags & P9_DOTL_EXCL) != 0 {
        out |= libc::O_EXCL;
    }
    // `P9_DOTL_NOFOLLOW` and `P9_DOTL_DIRECTORY` are validated against the pinned inode (`#3701`).
    out | libc::O_CLOEXEC
}

/// Checks POSIX access permissions for attached client `uid` against `st` (`#3706`).
/// `uid == 0` has root access; non-root callers are checked against owner bits if `st.st_uid == uid`
/// or other bits otherwise.
fn check_access(
    uid: u32,
    st: &libc::stat,
    need_r: bool,
    need_w: bool,
    need_x: bool,
) -> Result<(), u32> {
    if uid == 0 {
        return Ok(());
    }
    let bits = if st.st_uid == uid { (st.st_mode >> 6) & 0o7 } else { st.st_mode & 0o7 };
    if (need_r && (bits & 0o4) == 0)
        || (need_w && (bits & 0o2) == 0)
        || (need_x && (bits & 0o1) == 0)
    {
        return Err(libc::EACCES as u32);
    }
    Ok(())
}

/// Enforces parent directory write+exec and sticky-bit unlink/rename restrictions (`#3706`).
fn check_sticky_unlink(uid: u32, dir_st: &libc::stat, target_st: &libc::stat) -> Result<(), u32> {
    if uid == 0 {
        return Ok(());
    }
    check_access(uid, dir_st, false, true, true)?;
    if (dir_st.st_mode & libc::S_ISVTX) != 0 && dir_st.st_uid != uid && target_st.st_uid != uid {
        return Err(libc::EPERM as u32);
    }
    Ok(())
}

/// Strips `S_ISUID | S_ISGID` for non-root attached fids (`#3706`).
fn sanitize_mode_for_uid(uid: u32, mode: u32) -> u32 {
    if uid == 0 { mode & 0o7777 } else { mode & 0o1777 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::*;

    fn req(ty: u8, tag: u16, build: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut w = Writer::with_capacity(64);
        build(&mut w);
        w.finish(ty, tag).unwrap()
    }

    #[test]
    fn rw_lifecycle_walk_create_write_read_fsync_readdir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = ExportRoot::open(tmp.path(), Config::default()).unwrap();
        let mut s = Session::new(&root);

        // Tversion with too-small msize is refused (`#3700`).
        let bad_ver = s.handle_frame(&req(TVERSION, 1, |w| {
            w.write_u32(1024);
            w.write_str(VERSION_9P2000_L).unwrap();
        }));
        assert_eq!(Cursor::from_frame(&bad_ver).unwrap().0, RLERROR);

        // Valid Tversion
        let rep = s.handle_frame(&req(TVERSION, 1, |w| {
            w.write_u32(1 << 20);
            w.write_str(VERSION_9P2000_L).unwrap();
        }));
        let (ty, tag, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!((ty, tag), (RVERSION, 1));
        assert_eq!(c.read_u32().unwrap(), 1 << 20);
        assert_eq!(c.read_str().unwrap(), VERSION_9P2000_L);

        // Tattach fid=1
        let rep = s.handle_frame(&req(TATTACH, 2, |w| {
            w.write_u32(1);
            w.write_u32(u32::MAX);
            w.write_str("root").unwrap();
            w.write_str("").unwrap();
            w.write_u32(0);
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RATTACH);

        // Duplicate attach onto fid=1 must fail with EINVAL (`#3697`).
        let dup = s.handle_frame(&req(TATTACH, 20, |w| {
            w.write_u32(1);
            w.write_u32(u32::MAX);
            w.write_str("root").unwrap();
            w.write_str("").unwrap();
            w.write_u32(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&dup).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EINVAL as u32);

        // Tmkdir "sub"
        let rep = s.handle_frame(&req(TMKDIR, 3, |w| {
            w.write_u32(1);
            w.write_str("sub").unwrap();
            w.write_u32(0o755);
            w.write_u32(0);
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RMKDIR);

        // Twalk 1 -> 2 ["sub"]
        let rep = s.handle_frame(&req(TWALK, 4, |w| {
            w.write_u32(1);
            w.write_u32(2);
            w.write_u16(1);
            w.write_str("sub").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RWALK);

        // Tlcreate on fid 2 -> "hello.txt"
        let rep = s.handle_frame(&req(TLCREATE, 5, |w| {
            w.write_u32(2);
            w.write_str("hello.txt").unwrap();
            w.write_u32(P9_DOTL_RDWR | P9_DOTL_NOFOLLOW);
            w.write_u32(0o644);
            w.write_u32(0);
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RLCREATE);

        // Twrite "hello 9p!"
        let payload = b"hello 9p!";
        let rep = s.handle_frame(&req(TWRITE, 6, |w| {
            w.write_u32(2);
            w.write_u64(0);
            w.write_u32(payload.len() as u32);
            w.write_raw(payload);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RWRITE);
        assert_eq!(c.read_u32().unwrap(), payload.len() as u32);

        // Tfsync
        let rep = s.handle_frame(&req(TFSYNC, 7, |w| {
            w.write_u32(2);
            w.write_u32(0);
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RFSYNC);

        // Tread back
        let rep = s.handle_frame(&req(TREAD, 8, |w| {
            w.write_u32(2);
            w.write_u64(0);
            w.write_u32(64);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RREAD);
        let n = c.read_u32().unwrap() as usize;
        assert_eq!(c.read_bytes(n).unwrap(), payload);

        // Streaming Treaddir on root fid=1 works without snapshot state (`#3699`).
        let rep = s.handle_frame(&req(TREADDIR, 10, |w| {
            w.write_u32(1);
            w.write_u64(0);
            w.write_u32(4096);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RREADDIR);
        assert!(c.read_u32().unwrap() > 0);

        // Clunk fid 2
        let rep = s.handle_frame(&req(TCLUNK, 9, |w| w.write_u32(2)));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RCLUNK);

        assert_eq!(std::fs::read(tmp.path().join("sub/hello.txt")).unwrap(), payload);
    }

    #[test]
    fn rejects_special_inodes_stale_remove_short_xattr_and_locks() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"original").unwrap();
        // Create a FIFO inside backing dir to verify `#3686` blocks opening special files.
        let fifo = CString::new(tmp.path().join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);

        let root = ExportRoot::open(tmp.path(), Config::default()).unwrap();
        let mut s = Session::new(&root);

        // Attach root as fid 1.
        let rep = s.handle_frame(&req(TATTACH, 1, |w| {
            w.write_u32(1);
            w.write_u32(u32::MAX);
            w.write_str("root").unwrap();
            w.write_str("").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RATTACH);

        // Walk to FIFO and attempt Tlopen -> ENXIO (`#3686`).
        let rep = s.handle_frame(&req(TWALK, 2, |w| {
            w.write_u32(1);
            w.write_u32(10);
            w.write_u16(1);
            w.write_str("pipe").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RWALK);
        let rep = s.handle_frame(&req(TLOPEN, 3, |w| {
            w.write_u32(10);
            w.write_u32(P9_DOTL_RDONLY);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::ENXIO as u32);

        // Tmknod -> EOPNOTSUPP (`#3686`).
        let rep = s.handle_frame(&req(TMKNOD, 4, |w| {
            w.write_u32(1);
            w.write_str("devnull").unwrap();
            w.write_u32(0o020666);
            w.write_u32(1);
            w.write_u32(3);
            w.write_u32(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EOPNOTSUPP as u32);

        // Tlock -> EOPNOTSUPP (`#3698`).
        let rep = s.handle_frame(&req(TLOCK, 5, |w| {
            w.write_u32(1);
            w.write_u8(1);
            w.write_u32(0);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u32(1);
            w.write_str("c").unwrap();
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EOPNOTSUPP as u32);

        // Walk to a.txt as fid 20, then replace a.txt via unlinkat + create; Tremove on stale
        // fid 20 must return ESTALE and preserve the replacement file (`#3695`).
        assert_eq!(
            Cursor::from_frame(&s.handle_frame(&req(TWALK, 6, |w| {
                w.write_u32(1);
                w.write_u32(20);
                w.write_u16(1);
                w.write_str("a.txt").unwrap();
            })))
            .unwrap()
            .0,
            RWALK
        );
        std::fs::remove_file(tmp.path().join("a.txt")).unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"replacement").unwrap();
        let rep = s.handle_frame(&req(TREMOVE, 7, |w| w.write_u32(20)));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::ESTALE as u32);
        assert_eq!(std::fs::read(tmp.path().join("a.txt")).unwrap(), b"replacement");

        // Short xattr write followed by clunk must fail with EINVAL (`#3696`).
        assert_eq!(
            Cursor::from_frame(&s.handle_frame(&req(TWALK, 8, |w| {
                w.write_u32(1);
                w.write_u32(21);
                w.write_u16(1);
                w.write_str("a.txt").unwrap();
            })))
            .unwrap()
            .0,
            RWALK
        );
        assert_eq!(
            Cursor::from_frame(&s.handle_frame(&req(TXATTRCREATE, 9, |w| {
                w.write_u32(21);
                w.write_str("user.test").unwrap();
                w.write_u64(8);
                w.write_u32(0);
            })))
            .unwrap()
            .0,
            RXATTRCREATE
        );
        let rep = s.handle_frame(&req(TCLUNK, 10, |w| w.write_u32(21)));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EINVAL as u32);
    }

    #[test]
    fn read_only_refuses_mutations_and_confinement_blocks_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"nope").unwrap();
        std::fs::write(tmp.path().join("ok.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("esc")).unwrap();

        let root =
            ExportRoot::open(tmp.path(), Config { read_only: true, ..Default::default() }).unwrap();
        let mut s = Session::new(&root);

        let rep = s.handle_frame(&req(TATTACH, 1, |w| {
            w.write_u32(1);
            w.write_u32(u32::MAX);
            w.write_str("root").unwrap();
            w.write_str("").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RATTACH);

        // Walk `..` from root stays at root.
        let rep = s.handle_frame(&req(TWALK, 2, |w| {
            w.write_u32(1);
            w.write_u32(2);
            w.write_u16(2);
            w.write_str("..").unwrap();
            w.write_str("ok.txt").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RWALK);

        // Walk through symlink to outside directory does not traverse out of root.
        let rep = s.handle_frame(&req(TWALK, 3, |w| {
            w.write_u32(1);
            w.write_u32(3);
            w.write_u16(2);
            w.write_str("esc").unwrap();
            w.write_str("secret").unwrap();
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RWALK);
        assert_eq!(c.read_u16().unwrap(), 1);

        // Read-only refuses Tmkdir and writable Tlopen with EROFS.
        let rep = s.handle_frame(&req(TMKDIR, 4, |w| {
            w.write_u32(1);
            w.write_str("nope").unwrap();
            w.write_u32(0o755);
            w.write_u32(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EROFS as u32);

        let rep = s.handle_frame(&req(TLOPEN, 5, |w| {
            w.write_u32(2);
            w.write_u32(P9_DOTL_RDWR);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EROFS as u32);

        // Read-only allows RDONLY + NOFOLLOW on regular file (verifying `#3701` doesn't ELOOP).
        let rep = s.handle_frame(&req(TLOPEN, 6, |w| {
            w.write_u32(2);
            w.write_u32(P9_DOTL_RDONLY | P9_DOTL_NOFOLLOW);
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RLOPEN);

        let rep = s.handle_frame(&req(TREAD, 7, |w| {
            w.write_u32(2);
            w.write_u64(0);
            w.write_u32(32);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RREAD);
        let n = c.read_u32().unwrap() as usize;
        assert_eq!(c.read_bytes(n).unwrap(), b"hello");
    }

    #[test]
    fn non_root_uid_enforces_mode_bits_and_server_xattr_budget_is_shared() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&secret, b"topsecret").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

        let root = ExportRoot::open(tmp.path(), Config::default()).unwrap();
        let mut non_root = Session::new(&root);

        // Attach as non-root uid 12345 (assuming test isn't running as 12345).
        // SAFETY: `geteuid` has no preconditions.
        let unpriv_uid: u32 = if unsafe { libc::geteuid() } == 12345 { 12346 } else { 12345 };
        assert_eq!(
            Cursor::from_frame(&non_root.handle_frame(&req(TATTACH, 1, |w| {
                w.write_u32(1);
                w.write_u32(u32::MAX);
                w.write_str("nobody").unwrap();
                w.write_str("").unwrap();
                w.write_u32(unpriv_uid);
            })))
            .unwrap()
            .0,
            RATTACH
        );

        // Walking into 0755 root to secret.txt succeeds, but opening 0600 file fails EACCES (`#3706`).
        assert_eq!(
            Cursor::from_frame(&non_root.handle_frame(&req(TWALK, 2, |w| {
                w.write_u32(1);
                w.write_u32(2);
                w.write_u16(1);
                w.write_str("secret.txt").unwrap();
            })))
            .unwrap()
            .0,
            RWALK
        );
        let rep = non_root.handle_frame(&req(TLOPEN, 3, |w| {
            w.write_u32(2);
            w.write_u32(P9_DOTL_RDONLY);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EACCES as u32);

        // Non-root chmod on another owner's file fails EPERM (`#3706`).
        let rep = non_root.handle_frame(&req(TSETATTR, 4, |w| {
            w.write_u32(2);
            w.write_u32(P9_SETATTR_MODE);
            w.write_u32(0o666);
            w.write_u32(0);
            w.write_u32(0);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u64(0);
            w.write_u64(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EPERM as u32);

        // Non-root Tlopen with reserved access mode `3` must fail EINVAL (`#3740`).
        let rep = non_root.handle_frame(&req(TLOPEN, 41, |w| {
            w.write_u32(2);
            w.write_u32(3);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EINVAL as u32);

        // Non-root Tlcreate on an existing 0600 file inside a world-writable dir must fail
        // EACCES and leave contents intact (review 587 #3739).
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let rep = non_root.handle_frame(&req(TLCREATE, 42, |w| {
            w.write_u32(1);
            w.write_str("secret.txt").unwrap();
            w.write_u32(P9_DOTL_WRONLY | P9_DOTL_TRUNC);
            w.write_u32(0o666);
            w.write_u32(unpriv_uid);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::EACCES as u32);
        assert_eq!(std::fs::read(&secret).unwrap(), b"topsecret");

        // Zero-length staged xattr still charges name bytes, and >MAX_XATTR_NAME_BYTES is rejected
        // (`#3745`).
        let too_long_name = format!("user.{}", "x".repeat(MAX_XATTR_NAME_BYTES));
        let rep = non_root.handle_frame(&req(TXATTRCREATE, 43, |w| {
            w.write_u32(2);
            w.write_str(&too_long_name).unwrap();
            w.write_u64(0);
            w.write_u32(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::ERANGE as u32);

        // Shared xattr budget across sessions (`#3699`, `#3745`): account for name + value + bitset.
        let chunk = 54 * 1024;
        let per_entry = xattr_create_charge("user.big".len(), chunk);
        let mut sessions = Vec::new();
        let mut total_charged = 0usize;
        for _ in 0..5 {
            let mut s = Session::new(&root);
            assert_eq!(
                Cursor::from_frame(&s.handle_frame(&req(TATTACH, 1, |w| {
                    w.write_u32(1);
                    w.write_u32(u32::MAX);
                    w.write_str("root").unwrap();
                    w.write_str("").unwrap();
                    w.write_u32(0);
                })))
                .unwrap()
                .0,
                RATTACH
            );
            for i in 0..4u32 {
                if total_charged + per_entry > MAX_SERVER_XATTR_BYTES {
                    break;
                }
                let fid = 10 + i;
                assert_eq!(
                    Cursor::from_frame(&s.handle_frame(&req(TWALK, 2, |w| {
                        w.write_u32(1);
                        w.write_u32(fid);
                        w.write_u16(1);
                        w.write_str("secret.txt").unwrap();
                    })))
                    .unwrap()
                    .0,
                    RWALK
                );
                assert_eq!(
                    Cursor::from_frame(&s.handle_frame(&req(TXATTRCREATE, 3, |w| {
                        w.write_u32(fid);
                        w.write_str("user.big").unwrap();
                        w.write_u64(chunk as u64);
                        w.write_u32(0);
                    })))
                    .unwrap()
                    .0,
                    RXATTRCREATE
                );
                total_charged += per_entry;
            }
            sessions.push(s);
        }
        assert_eq!(root.retained_xattr_bytes.load(Ordering::Acquire), total_charged);

        let mut extra = Session::new(&root);
        assert_eq!(
            Cursor::from_frame(&extra.handle_frame(&req(TATTACH, 1, |w| {
                w.write_u32(1);
                w.write_u32(u32::MAX);
                w.write_str("root").unwrap();
                w.write_str("").unwrap();
                w.write_u32(0);
            })))
            .unwrap()
            .0,
            RATTACH
        );
        assert_eq!(
            Cursor::from_frame(&extra.handle_frame(&req(TWALK, 2, |w| {
                w.write_u32(1);
                w.write_u32(10);
                w.write_u16(1);
                w.write_str("secret.txt").unwrap();
            })))
            .unwrap()
            .0,
            RWALK
        );
        let rep = extra.handle_frame(&req(TXATTRCREATE, 3, |w| {
            w.write_u32(10);
            w.write_str("user.overflow").unwrap();
            w.write_u64(chunk as u64);
            w.write_u32(0);
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RLERROR);
        assert_eq!(c.read_u32().unwrap(), libc::ENOSPC as u32);

        drop(sessions);
        assert_eq!(root.retained_xattr_bytes.load(Ordering::Acquire), 0);
        assert_eq!(
            Cursor::from_frame(&extra.handle_frame(&req(TXATTRCREATE, 4, |w| {
                w.write_u32(10);
                w.write_str("user.zero").unwrap();
                w.write_u64(0);
                w.write_u32(0);
            })))
            .unwrap()
            .0,
            RXATTRCREATE
        );
        assert_eq!(
            root.retained_xattr_bytes.load(Ordering::Acquire),
            xattr_create_charge("user.zero".len(), 0)
        );
    }
}
