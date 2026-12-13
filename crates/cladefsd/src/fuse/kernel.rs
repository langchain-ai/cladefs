// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the kernel's side of the FUSE disk files (`crate::fuse`): Linux's `/dev/fuse`, through
//! `fuser` (MIT), mounted by `mount(2)` as root, or `fusermount3` otherwise: the mounting user's
//! alone, as a FUSE mount is by default, or every user's with `[fuse].allow_other`
//! (`allow_other`, `default_permissions`; `fusermount3` then needs `user_allow_other` in
//! `/etc/fuse.conf`). Each request is a call of `crate::fuse`'s on one of the
//! mount's threads, its answer what it returns.

use super::{Access, Attr};
use crate::Daemon;
use cladefs_core::Errno;
use fuser::{
    FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, KernelConfig,
    LockOwner, MountOption, OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SessionACL, WriteFlags,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// How long the kernel keeps what a lookup or `stat(2)` said: a cell's size changes only as the
/// control API resizes it, refused while its image is open here.
const TTL: Duration = Duration::from_secs(1);

/// The mount's threads: requests served at once, each blocking on its cell's I/O.
const THREADS: usize = 8;

/// The kernel's mount, until [`Session::unmount`].
pub(crate) struct Session {
    background: fuser::BackgroundSession,
    mountpoint: PathBuf,
}

/// Mounts `daemon`'s disk files on `mountpoint`.
pub(crate) fn mount(daemon: &Arc<Daemon>, mountpoint: &Path) -> Result<Session, Errno> {
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        MountOption::FSName("cladefs".to_owned()),
        MountOption::Subtype("cladefs".to_owned()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoExec,
        MountOption::NoAtime,
    ];
    // Every user reaches it, the kernel holding each to its nodes' owner and mode, or the
    // mounting user alone, FUSE's default.
    if daemon.fuse.allow_other() {
        config.mount_options.push(MountOption::DefaultPermissions);
        config.acl = SessionACL::All;
    }
    config.n_threads = Some(THREADS);
    config.clone_fd = true;
    let files = Files { daemon: Arc::downgrade(daemon) };
    let background = fuser::spawn_mount(files, mountpoint, &config).map_err(|err| {
        log::error!("cladefsd: mounting disk cells' files on {}: {err}", mountpoint.display());
        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
    })?;
    Ok(Session { background, mountpoint: mountpoint.to_owned() })
}

impl Session {
    /// Unmounts it, detached (`MNT_DETACH`, as `fuser` unmounts on Linux), and waits a moment for
    /// its connection to end: one something has open still (a loop device) is left detached, its
    /// requests failing until what has it lets go of it, its mountpoint free (`EBUSY`, said).
    /// Never a second unmount of the mountpoint, which by then may be another filesystem's.
    /// Blocks.
    pub(crate) fn unmount(self) {
        let Self { background, mountpoint } = self;
        if let Err(err) = background.umount_and_join() {
            log::warn!("cladefsd: unmounting disk cells' files on {}: {err}", mountpoint.display());
        }
    }
}

/// The daemon's disk files, as the kernel asks for them: the daemon's while it lives.
struct Files {
    daemon: Weak<Daemon>,
}

fn errno(errno: Errno) -> fuser::Errno {
    fuser::Errno::from_i32(errno.raw())
}

fn file_attr(daemon: &Daemon, attr: Attr) -> FileAttr {
    let time = daemon.fuse.time();
    FileAttr {
        ino: INodeNo(attr.ino),
        size: attr.size,
        blocks: attr.size.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind: if attr.dir { FileType::Directory } else { FileType::RegularFile },
        perm: attr.perm,
        nlink: if attr.dir { 2 } else { 1 },
        uid: attr.uid,
        gid: attr.gid,
        rdev: 0,
        blksize: super::BLOCK,
        flags: 0,
    }
}

impl Files {
    /// Runs `serve` with the daemon, or fails `EIO` if it is gone.
    fn with<T>(&self, serve: impl FnOnce(&Arc<Daemon>) -> Result<T, Errno>) -> Result<T, Errno> {
        serve(&self.daemon.upgrade().ok_or(Errno::EIO)?)
    }
}

impl Filesystem for Files {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
        // Up to 1 MiB a request, a loop device's largest, where the kernel allows it.
        if let Err(nearest) = config.set_max_write(1 << 20)
            && let Err(refused) = config.set_max_write(nearest)
        {
            log::warn!("cladefsd: FUSE disk files: the kernel refused writes of {refused} bytes");
        }
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let looked = self.with(|daemon| {
            let attr = super::lookup(daemon, parent.0, name)?;
            Ok(file_attr(daemon, attr))
        });
        match looked {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.with(|daemon| Ok(file_attr(daemon, super::getattr(daemon, ino.0)?))) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(err)),
        }
    }

    /// Only what changes nothing: a size its own, times, which no node keeps. Its owner and mode
    /// are its tenant's grant's, its size its cell's (`ResizeCell`): `EPERM`.
    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let set = self.with(|daemon| {
            let attr = super::getattr(daemon, ino.0)?;
            if mode.is_some() || uid.is_some() || gid.is_some() {
                return Err(Errno::EPERM);
            }
            if size.is_some_and(|size| size != attr.size || attr.dir) {
                return Err(Errno::EPERM);
            }
            Ok(file_attr(daemon, attr))
        });
        match set {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, _kill: bool, reply: ReplyOpen) {
        let access = match flags.acc_mode() {
            OpenAccMode::O_RDONLY => Access::Read,
            OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR => Access::Write,
        };
        match self.with(|daemon| super::open(daemon, ino.0, access)) {
            // Its bytes never in the host's page cache, which would hold a cell's data outside
            // the daemon's budget; requests on it served at once.
            Ok(fh) => reply.opened(
                FileHandle(fh),
                FopenFlags::FOPEN_DIRECT_IO | FopenFlags::FOPEN_PARALLEL_DIRECT_WRITES,
            ),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.with(|daemon| super::read(daemon, fh.0, offset, size)) {
            Ok(data) => reply.data(&data),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        // A direct write's own `O_SYNC` or `O_DSYNC` (its file's, or `pwritev2`'s `RWF_DSYNC`)
        // comes in its flags: the file system's to honour before it answers.
        let synced = flags.0 & (libc::O_SYNC | libc::O_DSYNC) != 0;
        match self.with(|daemon| super::write(daemon, fh.0, offset, data, synced)) {
            Ok(written) => reply.written(written),
            Err(err) => reply.error(errno(err)),
        }
    }

    /// A `close(2)`: what its file wrote committed, so that `close(2)` says if that failed.
    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _: LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.with(|daemon| super::flush(daemon, fh.0)) {
            // FUSE reply.ok sends success and returns no Result.
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if let Some(daemon) = self.daemon.upgrade() {
            super::release(&daemon, fh.0);
        }
        // FUSE reply.ok sends success and returns no Result.
        reply.ok();
    }

    fn fsync(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _data: bool, reply: ReplyEmpty) {
        match self.with(|daemon| super::fsync(daemon, fh.0)) {
            // FUSE reply.ok sends success and returns no Result.
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.with(|daemon| super::opendir(daemon, ino.0)) {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(err) => reply.error(errno(err)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let entries = match self.with(|daemon| super::readdir(daemon, fh.0, offset)) {
            Ok(entries) => entries,
            Err(err) => return reply.error(errno(err)),
        };
        for (at, entry) in (offset + 1..).zip(entries) {
            let kind = if entry.dir { FileType::Directory } else { FileType::RegularFile };
            if reply.add(INodeNo(entry.ino), at, kind, &entry.name) {
                break;
            }
        }
        // FUSE reply.ok sends success and returns no Result.
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        if let Some(daemon) = self.daemon.upgrade() {
            super::release(&daemon, fh.0);
        }
        // FUSE reply.ok sends success and returns no Result.
        reply.ok();
    }

    /// Nothing of the host's disks: its files' bytes are their cells', each its own capacity.
    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply.statfs(0, 0, 0, 0, 0, super::BLOCK, 255, super::BLOCK);
    }

    fn fallocate(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        match self.with(|daemon| super::fallocate(daemon, fh.0, offset, length, mode)) {
            // FUSE reply.ok sends success and returns no Result.
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(err)),
        }
    }
}
