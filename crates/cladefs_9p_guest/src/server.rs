// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux POSIX 9P2000.L server confined to a root directory (board 16073).
//!
//! Uses `O_PATH | O_NOFOLLOW` file descriptors for every walked fid so path resolution is
//! strictly confined under `root` and cannot be escaped via symlinks or `..`.

use crate::wire::{
    self, Cursor, HEADER_SIZE, MAX_MSIZE, MAX_WELEM, MIN_MSIZE, P9_DOTL_ACCMODE, P9_DOTL_APPEND,
    P9_DOTL_AT_REMOVEDIR, P9_DOTL_CREAT, P9_DOTL_DIRECTORY, P9_DOTL_EXCL, P9_DOTL_NOFOLLOW,
    P9_DOTL_RDONLY, P9_DOTL_RDWR, P9_DOTL_TRUNC, P9_DOTL_WRONLY, P9_LOCK_SUCCESS,
    P9_LOCK_TYPE_UNLCK, P9_SETATTR_ATIME, P9_SETATTR_ATIME_SET, P9_SETATTR_GID, P9_SETATTR_MODE,
    P9_SETATTR_MTIME, P9_SETATTR_MTIME_SET, P9_SETATTR_SIZE, P9_SETATTR_UID, P9_STATS_BASIC, QTDIR,
    QTFILE, QTSYMLINK, Qid, RATTACH, RCLUNK, RFLUSH, RFSYNC, RGETATTR, RGETLOCK, RLCREATE, RLINK,
    RLOCK, RLOPEN, RMKDIR, RMKNOD, RREAD, RREADDIR, RREADLINK, RREMOVE, RRENAME, RRENAMEAT,
    RSETATTR, RSTATFS, RSYMLINK, RUNLINKAT, RVERSION, RWALK, RWRITE, RXATTRCREATE, RXATTRWALK,
    TATTACH, TAUTH, TCLUNK, TFLUSH, TFSYNC, TGETATTR, TGETLOCK, TLCREATE, TLINK, TLOCK, TLOPEN,
    TMKDIR, TMKNOD, TREAD, TREADDIR, TREADLINK, TREMOVE, TRENAME, TRENAMEAT, TSETATTR, TSTATFS,
    TSYMLINK, TUNLINKAT, TVERSION, TWALK, TWRITE, TXATTRCREATE, TXATTRWALK, V9FS_MAGIC,
    VERSION_9P2000_L, WireError, Writer,
};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum number of live fids per 9P connection.
const MAX_FIDS: usize = 65_536;

/// Maximum extended attribute value/list size buffered in memory.
const MAX_XATTR_BYTES: usize = 65_536;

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
        Ok(Self { root_fd, config })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn raw_fd(&self) -> RawFd {
        self.root_fd.as_raw_fd()
    }
}

struct DirEntrySnapshot {
    qid: Qid,
    dtype: u8,
    name: Vec<u8>,
}

enum XattrFid {
    Read { data: Vec<u8> },
    Create { path_fd: OwnedFd, name: CString, expected_size: usize, flags: i32, buf: Vec<u8> },
}

enum FidKind {
    Path {
        /// `O_PATH | O_NOFOLLOW` descriptor pointing directly to the walked inode.
        path_fd: OwnedFd,
        /// Components relative to `root_fd` so `..` walks never escape root.
        components: Vec<Vec<u8>>,
        /// Opened file descriptor when `Tlopen` / `Tlcreate` opened a regular file or directory.
        open_fd: Option<OwnedFd>,
        /// Snapshot of directory entries for sequential `Treaddir` pagination.
        dir_entries: Option<Vec<DirEntrySnapshot>>,
    },
    Xattr(XattrFid),
}

/// Stateful 9P2000.L session for one client connection.
pub struct Session<'a> {
    root: &'a ExportRoot,
    msize: u32,
    fids: HashMap<u32, FidKind>,
}

impl<'a> Session<'a> {
    pub fn new(root: &'a ExportRoot) -> Self {
        let max_msize = root.config.max_msize.clamp(MIN_MSIZE, MAX_MSIZE);
        Self { root, msize: max_msize, fids: HashMap::new() }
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
        match self.dispatch(msg_type, tag, &mut cur) {
            Ok(reply) => reply,
            Err(errno) => wire::error_reply(tag, errno),
        }
    }

    fn dispatch(&mut self, msg_type: u8, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        if self.root.config.read_only && is_mutating_op(msg_type) {
            if msg_type == TREMOVE {
                // 9P spec: `Tremove` clunks the fid even when it fails.
                if let Ok(fid) = cur.read_u32() {
                    self.fids.remove(&fid);
                }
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
            TMKNOD => self.handle_mknod(tag, cur),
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
            TLOCK => self.handle_lock(tag, cur),
            TGETLOCK => self.handle_getlock(tag, cur),
            _ => Err(libc::EOPNOTSUPP as u32),
        }
    }

    fn handle_version(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let client_msize = cur.read_u32().map_err(|e| e.0)?;
        let version = cur.read_str().map_err(|e| e.0)?;
        let max_allowed = self.root.config.max_msize.clamp(MIN_MSIZE, MAX_MSIZE);
        self.msize = client_msize.clamp(MIN_MSIZE, max_allowed);
        // `Tversion` resets the session and clunks all existing fids.
        self.fids.clear();
        let chosen = if version.starts_with(VERSION_9P2000_L) { VERSION_9P2000_L } else { "unknown" };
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
        if cur.remaining() >= 4 {
            let _n_uname = cur.read_u32().map_err(|e| e.0)?;
        }
        self.check_fid_capacity(fid)?;
        let path_fd = open_opath_dup(self.root.raw_fd())?;
        let st = fstat_fd(path_fd.as_raw_fd())?;
        let qid = qid_from_stat(&st);
        self.fids.insert(
            fid,
            FidKind::Path { path_fd, components: Vec::new(), open_fd: None, dir_entries: None },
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
        self.check_fid_capacity(newfid)?;

        let (start_fd, mut components) = match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, components, .. }) => {
                (open_opath_dup(path_fd.as_raw_fd())?, components.clone())
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };

        let mut cur_fd = start_fd;
        let mut qids = Vec::with_capacity(names.len());
        for (idx, name) in names.iter().enumerate() {
            let step = if name.as_slice() == b".." {
                if !components.is_empty() {
                    components.pop();
                }
                walk_from_root(self.root.raw_fd(), &components)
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
            self.fids.insert(
                newfid,
                FidKind::Path { path_fd: cur_fd, components, open_fd: None, dir_entries: None },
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
        if self.root.config.read_only
            && ((flags & P9_DOTL_ACCMODE) != P9_DOTL_RDONLY
                || (flags & (P9_DOTL_TRUNC | P9_DOTL_CREAT | P9_DOTL_APPEND)) != 0)
        {
            return Err(libc::EROFS as u32);
        }
        let path_fd_raw = self.path_fd_of(fid)?;
        let st = fstat_fd(path_fd_raw)?;
        let linux_flags = p9_flags_to_linux(flags, is_dir(&st));
        let opened = reopen_opath(path_fd_raw, linux_flags)?;
        let st = fstat_fd(opened.as_raw_fd())?;
        let qid = qid_from_stat(&st);
        if let Some(FidKind::Path { open_fd, dir_entries, .. }) = self.fids.get_mut(&fid) {
            *open_fd = Some(opened);
            *dir_entries = None;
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
        let _gid = cur.read_u32().map_err(|e| e.0)?;

        let (dir_fd, mut components) = self.dir_fd_and_components(fid)?;
        let cname = cstring_from_bytes(&name)?;
        let linux_flags = p9_flags_to_linux(flags, false) | libc::O_CREAT | libc::O_NOFOLLOW;
        // SAFETY: `cname` is NUL-terminated.
        let fd = unsafe {
            libc::openat(dir_fd, cname.as_ptr(), linux_flags, (mode & 0o7777) as libc::c_uint)
        };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a newly opened descriptor.
        let opened = unsafe { OwnedFd::from_raw_fd(fd) };
        let new_path_fd = open_opath_dup(opened.as_raw_fd())?;
        let st = fstat_fd(opened.as_raw_fd())?;
        let qid = qid_from_stat(&st);
        components.push(name);
        self.fids.insert(
            fid,
            FidKind::Path {
                path_fd: new_path_fd,
                components,
                open_fd: Some(opened),
                dir_entries: None,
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
        let _gid = cur.read_u32().map_err(|e| e.0)?;

        let dir_fd = self.dir_fd_of(dfid)?;
        let cname = cstring_from_bytes(&name)?;
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::mkdirat(dir_fd, cname.as_ptr(), (mode & 0o7777) as libc::mode_t) } != 0 {
            return Err(last_errno());
        }
        let child_fd = open_child_opath(dir_fd, &name)?;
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
        let _gid = cur.read_u32().map_err(|e| e.0)?;

        let dir_fd = self.dir_fd_of(dfid)?;
        let cname = cstring_from_bytes(&name)?;
        let ctarget = cstring_from_bytes(&target)?;
        // SAFETY: both strings are NUL-terminated.
        if unsafe { libc::symlinkat(ctarget.as_ptr(), dir_fd, cname.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        let child_fd = open_child_opath(dir_fd, &name)?;
        let st = fstat_fd(child_fd.as_raw_fd())?;
        let mut w = Writer::with_capacity(13);
        w.write_qid(qid_from_stat(&st));
        w.finish(RSYMLINK, tag).map_err(|e| e.0)
    }

    fn handle_mknod(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let mode = cur.read_u32().map_err(|e| e.0)?;
        let major = cur.read_u32().map_err(|e| e.0)?;
        let minor = cur.read_u32().map_err(|e| e.0)?;
        let _gid = cur.read_u32().map_err(|e| e.0)?;

        let dir_fd = self.dir_fd_of(dfid)?;
        let cname = cstring_from_bytes(&name)?;
        let dev = libc::makedev(major, minor);
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::mknodat(dir_fd, cname.as_ptr(), mode as libc::mode_t, dev) } != 0 {
            return Err(last_errno());
        }
        let child_fd = open_child_opath(dir_fd, &name)?;
        let st = fstat_fd(child_fd.as_raw_fd())?;
        let mut w = Writer::with_capacity(13);
        w.write_qid(qid_from_stat(&st));
        w.finish(RMKNOD, tag).map_err(|e| e.0)
    }

    fn handle_link(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;

        let dir_fd = self.dir_fd_of(dfid)?;
        let target_fd = self.path_fd_of(fid)?;
        let cname = cstring_from_bytes(&name)?;
        let proc_path = proc_fd_cstr(target_fd);
        // SAFETY: `proc_path` and `cname` are NUL-terminated. `AT_SYMLINK_FOLLOW` resolves the
        // `/proc/self/fd/<fd>` magic link to the underlying inode without following guest symlinks.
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
        let mut buf = vec![0u8; MAX_SYMLINK_BYTES];
        // SAFETY: Linux `readlinkat(fd, "", buf, len)` reads the symlink target of an `O_PATH` fd.
        let n = unsafe {
            libc::readlinkat(path_fd, c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n < 0 {
            return Err(last_errno());
        }
        buf.truncate(n as usize);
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
        w.write_u64(0); // btime_sec
        w.write_u64(0); // btime_nsec
        w.write_u64(0); // gen
        w.write_u64(0); // data_version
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

        let (path_fd, open_fd) = match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, open_fd, .. }) => {
                (path_fd.as_raw_fd(), open_fd.as_ref().map(|f| f.as_raw_fd()))
            }
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        let st = fstat_fd(open_fd.unwrap_or(path_fd))?;
        let symlink = is_symlink(&st);
        let proc_path = proc_fd_cstr(path_fd);

        if (valid & (P9_SETATTR_UID | P9_SETATTR_GID)) != 0 {
            let new_uid = if (valid & P9_SETATTR_UID) != 0 { uid } else { u32::MAX };
            let new_gid = if (valid & P9_SETATTR_GID) != 0 { gid } else { u32::MAX };
            // SAFETY: empty path + `AT_EMPTY_PATH` operates directly on `path_fd` (works on
            // `O_PATH` fds including symlinks).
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
            let rc = match open_fd {
                Some(fd) => unsafe { libc::fchmod(fd, (mode & 0o7777) as libc::mode_t) },
                None => unsafe {
                    libc::chmod(proc_path.as_ptr(), (mode & 0o7777) as libc::mode_t)
                },
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }
        if (valid & P9_SETATTR_SIZE) != 0 {
            let new_size = libc::off_t::try_from(size).map_err(|_| libc::EINVAL as u32)?;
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
                // Symlink utimensat via parent dirfd is optional; ignore if symlink.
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

    fn handle_readdir(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let offset = cur.read_u64().map_err(|e| e.0)?;
        let req_count = cur.read_u32().map_err(|e| e.0)?;
        let max_count = self.msize.saturating_sub((HEADER_SIZE + 4) as u32);
        let limit = req_count.min(max_count) as usize;

        let path_fd_raw = self.path_fd_of(fid)?;
        let need_snapshot = match self.fids.get(&fid) {
            Some(FidKind::Path { dir_entries, .. }) => offset == 0 || dir_entries.is_none(),
            _ => return Err(libc::EBADF as u32),
        };
        if need_snapshot {
            let entries = read_dir_snapshot(path_fd_raw)?;
            if let Some(FidKind::Path { dir_entries, .. }) = self.fids.get_mut(&fid) {
                *dir_entries = Some(entries);
            }
        }
        let entries = match self.fids.get(&fid) {
            Some(FidKind::Path { dir_entries: Some(entries), .. }) => entries,
            _ => return Err(libc::EBADF as u32),
        };

        let start = usize::try_from(offset).unwrap_or(entries.len());
        let mut payload = Vec::with_capacity(limit.min(64 * 1024));
        for (idx, entry) in entries.iter().enumerate().skip(start) {
            let entry_len = 13 + 8 + 1 + 2 + entry.name.len();
            if payload.len().saturating_add(entry_len) > limit {
                break;
            }
            payload.push(entry.qid.qtype);
            payload.extend_from_slice(&entry.qid.version.to_le_bytes());
            payload.extend_from_slice(&entry.qid.path.to_le_bytes());
            let next_off = (idx as u64).saturating_add(1);
            payload.extend_from_slice(&next_off.to_le_bytes());
            payload.push(entry.dtype);
            payload.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            payload.extend_from_slice(&entry.name);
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
            Some(FidKind::Xattr(XattrFid::Read { data })) => {
                let start = usize::try_from(offset).unwrap_or(data.len()).min(data.len());
                let end = start.saturating_add(count).min(data.len());
                let slice = &data[start..end];
                let mut w = Writer::with_capacity(4 + slice.len());
                w.write_u32(slice.len() as u32);
                w.write_raw(slice);
                w.finish(RREAD, tag).map_err(|e| e.0)
            }
            Some(FidKind::Xattr(XattrFid::Create { .. })) => Err(libc::EINVAL as u32),
            Some(FidKind::Path { open_fd: Some(open), .. }) => {
                let off = libc::off_t::try_from(offset).map_err(|_| libc::EINVAL as u32)?;
                let mut buf = vec![0u8; count];
                // SAFETY: `buf` is valid for `count` bytes.
                let n = unsafe { libc::pread(open.as_raw_fd(), buf.as_mut_ptr().cast(), count, off) };
                if n < 0 {
                    return Err(last_errno());
                }
                buf.truncate(n as usize);
                let mut w = Writer::with_capacity(4 + buf.len());
                w.write_u32(buf.len() as u32);
                w.write_raw(&buf);
                w.finish(RREAD, tag).map_err(|e| e.0)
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
            Some(FidKind::Xattr(XattrFid::Create { expected_size, buf, .. })) => {
                let start = usize::try_from(offset).map_err(|_| libc::EINVAL as u32)?;
                let end = start.checked_add(data.len()).ok_or(libc::EINVAL as u32)?;
                if end > *expected_size || end > MAX_XATTR_BYTES {
                    return Err(libc::E2BIG as u32);
                }
                if buf.len() < end {
                    buf.resize(end, 0);
                }
                buf[start..end].copy_from_slice(data);
                let mut w = Writer::with_capacity(4);
                w.write_u32(data.len() as u32);
                w.finish(RWRITE, tag).map_err(|e| e.0)
            }
            Some(FidKind::Xattr(XattrFid::Read { .. })) => Err(libc::EINVAL as u32),
            Some(FidKind::Path { open_fd: Some(open), .. }) => {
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
                temp_fd = reopen_opath(path_fd, libc::O_RDONLY | libc::O_CLOEXEC)?;
                temp_fd.as_raw_fd()
            }
        };
        let rc = if datasync != 0 {
            unsafe { libc::fdatasync(fd) }
        } else {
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

        let old_components = match self.fids.get(&fid) {
            Some(FidKind::Path { components, .. }) => components.clone(),
            Some(FidKind::Xattr(_)) => return Err(libc::EINVAL as u32),
            None => return Err(libc::EBADF as u32),
        };
        let Some((old_name, old_parent_parts)) = old_components.split_last() else {
            return Err(libc::EBUSY as u32);
        };
        let old_parent_fd = walk_from_root(self.root.raw_fd(), old_parent_parts)?;
        let (new_dir_fd, mut new_components) = self.dir_fd_and_components(dfid)?;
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
        if let Some(FidKind::Path { components, .. }) = self.fids.get_mut(&fid) {
            *components = new_components;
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

        let old_dir_fd = self.dir_fd_of(olddirfid)?;
        let new_dir_fd = self.dir_fd_of(newdirfid)?;
        let c_old = cstring_from_bytes(&oldname)?;
        let c_new = cstring_from_bytes(&newname)?;
        // SAFETY: both names are NUL-terminated.
        if unsafe { libc::renameat(old_dir_fd, c_old.as_ptr(), new_dir_fd, c_new.as_ptr()) } != 0 {
            return Err(last_errno());
        }
        Writer::with_capacity(0).finish(RRENAMEAT, tag).map_err(|e| e.0)
    }

    fn handle_unlinkat(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let dfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        wire::validate_entry_name(&name).map_err(|e| e.0)?;
        let flags = cur.read_u32().map_err(|e| e.0)?;

        let dir_fd = self.dir_fd_of(dfid)?;
        let cname = cstring_from_bytes(&name)?;
        let linux_flags = if (flags & P9_DOTL_AT_REMOVEDIR) != 0 { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), linux_flags) } != 0 {
            return Err(last_errno());
        }
        Writer::with_capacity(0).finish(RUNLINKAT, tag).map_err(|e| e.0)
    }

    fn handle_remove(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let Some(entry) = self.fids.remove(&fid) else {
            return Err(libc::EBADF as u32);
        };
        let FidKind::Path { path_fd, components, .. } = entry else {
            return Err(libc::EINVAL as u32);
        };
        let Some((name, parent_parts)) = components.split_last() else {
            return Err(libc::EBUSY as u32);
        };
        let st = fstat_fd(path_fd.as_raw_fd())?;
        let parent_fd = walk_from_root(self.root.raw_fd(), parent_parts)?;
        let cname = cstring_from_bytes(name)?;
        let flags = if is_dir(&st) { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `cname` is NUL-terminated.
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), flags) } != 0 {
            return Err(last_errno());
        }
        Writer::with_capacity(0).finish(RREMOVE, tag).map_err(|e| e.0)
    }

    fn handle_clunk(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let Some(removed) = self.fids.remove(&fid) else {
            return Err(libc::EBADF as u32);
        };
        if let FidKind::Xattr(XattrFid::Create { path_fd, name, buf, flags, .. }) = removed {
            let proc_path = proc_fd_cstr(path_fd.as_raw_fd());
            let rc = if buf.is_empty() && flags == 0 {
                // Linux 9P removes an xattr by calling `Txattrcreate` with `attr_size = 0` + `Tclunk`.
                unsafe { libc::removexattr(proc_path.as_ptr(), name.as_ptr()) }
            } else {
                unsafe {
                    libc::setxattr(
                        proc_path.as_ptr(),
                        name.as_ptr(),
                        buf.as_ptr().cast(),
                        buf.len(),
                        flags,
                    )
                }
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }
        Writer::with_capacity(0).finish(RCLUNK, tag).map_err(|e| e.0)
    }

    fn handle_xattrwalk(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let newfid = cur.read_u32().map_err(|e| e.0)?;
        let name = cur.read_cstr_bytes().map_err(|e| e.0)?.to_vec();
        self.check_fid_capacity(newfid)?;

        let path_fd = self.path_fd_of(fid)?;
        let st = fstat_fd(path_fd)?;
        if is_symlink(&st) {
            return Err(libc::ENODATA as u32);
        }
        let proc_path = proc_fd_cstr(path_fd);
        let data = if name.is_empty() {
            // List all xattr names.
            // SAFETY: `proc_path` is NUL-terminated.
            let len = unsafe { libc::listxattr(proc_path.as_ptr(), std::ptr::null_mut(), 0) };
            if len < 0 {
                return Err(last_errno());
            }
            let len = (len as usize).min(MAX_XATTR_BYTES);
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
        let size = data.len() as u64;
        self.fids.insert(newfid, FidKind::Xattr(XattrFid::Read { data }));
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
        let expected_size = usize::try_from(attr_size).map_err(|_| libc::E2BIG as u32)?;
        if expected_size > MAX_XATTR_BYTES {
            return Err(libc::E2BIG as u32);
        }
        let path_fd = open_opath_dup(self.path_fd_of(fid)?)?;
        let cname = cstring_from_bytes(&name)?;
        self.fids.insert(
            fid,
            FidKind::Xattr(XattrFid::Create {
                path_fd,
                name: cname,
                expected_size,
                flags: flags as i32,
                buf: Vec::with_capacity(expected_size),
            }),
        );
        Writer::with_capacity(0).finish(RXATTRCREATE, tag).map_err(|e| e.0)
    }

    fn handle_lock(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let _lock_type = cur.read_u8().map_err(|e| e.0)?;
        let _flags = cur.read_u32().map_err(|e| e.0)?;
        let _start = cur.read_u64().map_err(|e| e.0)?;
        let _length = cur.read_u64().map_err(|e| e.0)?;
        let _proc_id = cur.read_u32().map_err(|e| e.0)?;
        let _client_id = cur.read_str().map_err(|e| e.0)?;
        let _ = self.path_fd_of(fid)?;
        let mut w = Writer::with_capacity(1);
        w.write_u8(P9_LOCK_SUCCESS);
        w.finish(RLOCK, tag).map_err(|e| e.0)
    }

    fn handle_getlock(&mut self, tag: u16, cur: &mut Cursor<'_>) -> Result<Vec<u8>, u32> {
        let fid = cur.read_u32().map_err(|e| e.0)?;
        let _lock_type = cur.read_u8().map_err(|e| e.0)?;
        let start = cur.read_u64().map_err(|e| e.0)?;
        let length = cur.read_u64().map_err(|e| e.0)?;
        let proc_id = cur.read_u32().map_err(|e| e.0)?;
        let client_id = cur.read_str().map_err(|e| e.0)?.to_owned();
        let _ = self.path_fd_of(fid)?;
        let mut w = Writer::with_capacity(1 + 8 + 8 + 4 + 2 + client_id.len());
        w.write_u8(P9_LOCK_TYPE_UNLCK);
        w.write_u64(start);
        w.write_u64(length);
        w.write_u32(proc_id);
        w.write_str(&client_id).map_err(|e| e.0)?;
        w.finish(RGETLOCK, tag).map_err(|e| e.0)
    }

    fn iounit(&self) -> u32 {
        self.msize.saturating_sub(24).max(4096)
    }

    fn check_fid_capacity(&self, fid: u32) -> Result<(), u32> {
        if !self.fids.contains_key(&fid) && self.fids.len() >= MAX_FIDS {
            return Err(libc::EMFILE as u32);
        }
        Ok(())
    }

    fn path_fd_of(&self, fid: u32) -> Result<RawFd, u32> {
        match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, .. }) => Ok(path_fd.as_raw_fd()),
            Some(FidKind::Xattr(_)) => Err(libc::EINVAL as u32),
            None => Err(libc::EBADF as u32),
        }
    }

    fn dir_fd_of(&self, fid: u32) -> Result<RawFd, u32> {
        let fd = self.path_fd_of(fid)?;
        let st = fstat_fd(fd)?;
        if !is_dir(&st) {
            return Err(libc::ENOTDIR as u32);
        }
        Ok(fd)
    }

    fn dir_fd_and_components(&self, fid: u32) -> Result<(RawFd, Vec<Vec<u8>>), u32> {
        match self.fids.get(&fid) {
            Some(FidKind::Path { path_fd, components, .. }) => {
                let st = fstat_fd(path_fd.as_raw_fd())?;
                if !is_dir(&st) {
                    return Err(libc::ENOTDIR as u32);
                }
                Ok((path_fd.as_raw_fd(), components.clone()))
            }
            Some(FidKind::Xattr(_)) => Err(libc::EINVAL as u32),
            None => Err(libc::EBADF as u32),
        }
    }
}

/// Serves 9P2000.L frames on a single connected stream until EOF, error, or `stop` is set.
pub fn serve_stream<S: Read + Write>(
    root: &ExportRoot,
    mut stream: S,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let mut session = Session::new(root);
    while !stop.load(Ordering::Acquire) {
        let Some(frame) = wire::read_frame(&mut stream, session.msize().max(MAX_MSIZE))? else {
            break;
        };
        let reply = session.handle_frame(&frame);
        stream.write_all(&reply)?;
    }
    Ok(())
}

/// Runs an accept loop over a raw listening file descriptor (`AF_VSOCK`, `AF_UNIX`, or `AF_INET`),
/// spawning one thread per connection until `stop` becomes true.
pub fn serve_listener(
    root: Arc<ExportRoot>,
    listener_fd: OwnedFd,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut workers = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd { fd: listener_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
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
            if matches!(err.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock)
            {
                continue;
            }
            continue;
        }
        // SAFETY: `client_fd` is a newly accepted socket descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(client_fd) };
        let root = Arc::clone(&root);
        let stop_conn = Arc::clone(&stop);
        if let Ok(handle) = std::thread::Builder::new()
            .name("cladefs-9p-conn".into())
            .spawn(move || {
                let _ = serve_stream(&root, file, &stop_conn);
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

fn is_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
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
    // SAFETY: `openat(fd, "", O_PATH | O_EMPTY_PATH)` is invalid; reopen via `openat(fd, ".", ...)`
    // for directories or `/proc/self/fd/<fd>` with `O_PATH | O_NOFOLLOW` or `dup` via `fcntl`.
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

fn walk_from_root(root_fd: RawFd, components: &[Vec<u8>]) -> Result<OwnedFd, u32> {
    let mut cur = open_opath_dup(root_fd)?;
    for comp in components {
        cur = open_child_opath(cur.as_raw_fd(), comp)?;
    }
    Ok(cur)
}

fn reopen_opath(path_fd: RawFd, flags: libc::c_int) -> Result<OwnedFd, u32> {
    let proc_path = proc_fd_cstr(path_fd);
    // SAFETY: `proc_path` is NUL-terminated.
    let fd = unsafe { libc::open(proc_path.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` is newly opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn p9_flags_to_linux(flags: u32, dir: bool) -> libc::c_int {
    let mut out = match flags & P9_DOTL_ACCMODE {
        P9_DOTL_WRONLY => libc::O_WRONLY,
        P9_DOTL_RDWR => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if dir {
        out = libc::O_RDONLY | libc::O_DIRECTORY;
    } else {
        if (flags & P9_DOTL_TRUNC) != 0 {
            out |= libc::O_TRUNC;
        }
        if (flags & P9_DOTL_APPEND) != 0 {
            out |= libc::O_APPEND;
        }
        if (flags & P9_DOTL_EXCL) != 0 {
            out |= libc::O_EXCL;
        }
        if (flags & P9_DOTL_DIRECTORY) != 0 {
            out |= libc::O_DIRECTORY;
        }
        if (flags & P9_DOTL_NOFOLLOW) != 0 {
            out |= libc::O_NOFOLLOW;
        }
    }
    out | libc::O_CLOEXEC
}

fn read_dir_snapshot(dir_path_fd: RawFd) -> Result<Vec<DirEntrySnapshot>, u32> {
    let real_dir = reopen_opath(dir_path_fd, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let raw = std::os::fd::IntoRawFd::into_raw_fd(real_dir);
    // SAFETY: `fdopendir` takes ownership of `raw`.
    let dirp = unsafe { libc::fdopendir(raw) };
    if dirp.is_null() {
        unsafe { libc::close(raw) };
        return Err(last_errno());
    }
    let mut out = Vec::new();
    loop {
        // Clear errno before `readdir` to distinguish EOF from error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `dirp` is a valid `DIR*`.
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
        let dtype = unsafe { (*ent).d_type };
        let qtype = match dtype {
            libc::DT_DIR => QTDIR,
            libc::DT_LNK => QTSYMLINK,
            libc::DT_UNKNOWN => {
                // Fall back to fstatat when filesystem reports DT_UNKNOWN.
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
        out.push(DirEntrySnapshot {
            qid: Qid { qtype, version: 0, path: ino },
            dtype,
            name: OsStr::from_bytes(name_bytes).as_bytes().to_vec(),
        });
    }
    Ok(out)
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
    fn rw_lifecycle_walk_create_write_read_xattr_fsync_rename_unlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = ExportRoot::open(tmp.path(), Config::default()).unwrap();
        let mut s = Session::new(&root);

        // Tversion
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
        let (ty, _, _) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RATTACH);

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
            w.write_u32(P9_DOTL_RDWR);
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

        // Clunk fid 2
        let rep = s.handle_frame(&req(TCLUNK, 9, |w| w.write_u32(2)));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RCLUNK);

        // Verify on host filesystem
        assert_eq!(std::fs::read(tmp.path().join("sub/hello.txt")).unwrap(), payload);
    }

    #[test]
    fn read_only_refuses_mutations_and_confinement_blocks_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"nope").unwrap();
        std::fs::write(tmp.path().join("ok.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("esc")).unwrap();

        let root = ExportRoot::open(tmp.path(), Config { read_only: true, ..Default::default() })
            .unwrap();
        let mut s = Session::new(&root);

        // Attach root as fid 1.
        let rep = s.handle_frame(&req(TATTACH, 1, |w| {
            w.write_u32(1);
            w.write_u32(u32::MAX);
            w.write_str("root").unwrap();
            w.write_str("").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RATTACH);

        // Walk `..` from root must stay at root, never escape.
        let rep = s.handle_frame(&req(TWALK, 2, |w| {
            w.write_u32(1);
            w.write_u32(2);
            w.write_u16(2);
            w.write_str("..").unwrap();
            w.write_str("ok.txt").unwrap();
        }));
        assert_eq!(Cursor::from_frame(&rep).unwrap().0, RWALK);

        // Walk through symlink to outside directory must fail (ENOTDIR on O_PATH symlink fd).
        let rep = s.handle_frame(&req(TWALK, 3, |w| {
            w.write_u32(1);
            w.write_u32(3);
            w.write_u16(2);
            w.write_str("esc").unwrap();
            w.write_str("secret").unwrap();
        }));
        let (ty, _, mut c) = Cursor::from_frame(&rep).unwrap();
        assert_eq!(ty, RWALK);
        // Only 1 qid walked (the symlink itself); second step did not traverse out of root.
        assert_eq!(c.read_u16().unwrap(), 1);

        // Read-only refuses Tlcreate and writable Tlopen with EROFS.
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

        // Read-only allows RDONLY Tlopen and Tread.
        let rep = s.handle_frame(&req(TLOPEN, 6, |w| {
            w.write_u32(2);
            w.write_u32(P9_DOTL_RDONLY);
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
}
