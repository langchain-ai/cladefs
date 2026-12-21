// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: FUSE disk files (board 16153): every `Kind::Disk` cell kept on the daemon's disks as
//! one regular file of a FUSE mount, the cell's disk image, read and written as its head, beside a
//! small read-only file saying what the cell is:
//!
//! ```text
//! MOUNTPOINT/TENANT/CELL/volume.img   the disk image: its bytes the cell's capacity
//! MOUNTPOINT/TENANT/CELL/cell.json    what the cell is (`Meta`)
//! ```
//!
//! `TENANT` and `CELL` are IDs in base 32 (`base32_id::Short`), as the VM socket's `"TENANT/CELL"`
//! names them. It is for a host with FUSE and no kernel block devices (such as a container): its
//! consumer loop-mounts `volume.img` and mounts the filesystem on it, as a VM's
//! guest mounts the same cell's `/dev/vext0`. `[fuse].mountpoint` mounts it (`Daemon::mount_fuse`);
//! Linux alone serves it (`kernel`, `fuser`), and a daemon asked to mount it elsewhere refuses to
//! start. It replaces the retired Fxfs mount (`CLADEFSD_MOUNT`, its Mount service): one mount, no
//! RPC of its own.
//!
//! - **What it lists.** The root lists the tenants with a directory on the daemon's disks; a
//!   tenant's directory, its disk cells there, by their descriptions' kind (`local_cell::host_kind`):
//!   neither its cells of other kinds, nor versions, which no one writes. A cell kept on another
//!   host's disks isn't here: a host shows what it holds.
//! - **Opening loads the cell.** `open(2)` of a cell's `volume.img` opens the cell in the daemon's
//!   process as its writer (an embedded cell, `crate::embedded`), as a VM process's connection
//!   opens it, and its image with it ([`crate::disk_image`]): `EBUSY` while a VM process, another
//!   embedded cell or the daemon's own work has it, the cell table refusing, so that nothing writing
//!   it is ever fenced by a file's opening; and nothing takes a cell from another host, whose
//!   placement only its control plane moves (`PlaceCell`). One open file writes it at a time
//!   (`EBUSY` for a second, so that two writers never interleave a filesystem's blocks); files open
//!   to read alone share it with that one. Listing, `stat(2)` and `cell.json` open nothing they
//!   needn't: what they say of a cell no one has open, they read as `StatCell` does.
//! - **Closing.** Each `close(2)` of a file that wrote commits what it wrote, saying if that failed
//!   (`flush`). The cell closes with the last of its files (`release`, no RPC): what was written
//!   committed, at the level `[fuse].fsync` names, then let go of, the cell closing on the daemon's
//!   runtime and uploading what it holds, as any cell a writer lets go of does; a commit that fails
//!   keeps the image open, nothing of it dropped, for the next file's opening or the drain to
//!   commit. The daemon's drain closes every one, once the requests under way are done, its files
//!   failing (`EIO`) from then on, then detaches the mount ([`stop`]), within the drain's bound.
//!   An image's requests are admitted only while its cell isn't halted (a panic, or its keys
//!   forgotten: `EACCES`), so that what it holds in memory is never read past its cell's refusal.
//! - **Durability.** A write is the image's at once, as a block device's (`direct_io`: no page of
//!   it in the host's page cache, which would hold a cell's data outside the daemon's budget);
//!   `fsync(2)`, `fdatasync(2)` and a write `O_SYNC` or `O_DSYNC` (a file's, or `RWF_DSYNC`)
//!   commit what was written, then wait for the commit's level:
//!   **local**, on the host's disk (`[fuse].fsync = "local"`, the default, what a VM's flush waits
//!   for), or **uploaded**, in the bucket (`"uploaded"`, for a host whose disk doesn't outlive it).
//!   Between, every [`FLUSH_EVERY`] bytes of blocks written or discarded in part commit ordered,
//!   bounding what an image holds in memory unwritten, and the daemon makes ordered commits local behind them, within the crash
//!   bound (`server::flush_behind`).
//! - **Holes.** What the image never had written, or had discarded, reads as zeros, fetching
//!   nothing. `fallocate(2)`'s `FALLOC_FL_PUNCH_HOLE` and `FALLOC_FL_ZERO_RANGE` discard (a loop
//!   device's discard is a punched hole): whole blocks become holes, which commits store as
//!   nothing; a block in part, zeros written. Allocation (mode 0) asks for nothing, as the cell's
//!   quota reserves its space already. Its size is the cell's: a write past it is refused
//!   (`ENOSPC`), as a block device's is; `ResizeCell` of a cell whose image is open here is refused
//!   (`EBUSY`) rather than leaving the image's size behind its cell's.
//! - **One owner.** Tenants are logical, not users: every node has one owner, `[fuse].uid` and
//!   `gid` (the daemon's user's by default), and one mode, `[fuse].mode` (`volume.img`'s, `0644`
//!   by default; directories with execute where read is, `cell.json` its read bits), as FUSE
//!   filesystems with no owners of their own say (s3fs's, rclone's `uid=`, `gid=`, `umask=`). The
//!   mount is the mounting user's alone, as any FUSE mount is, unless `[fuse].allow_other`, which
//!   lets every user reach it, the kernel holding each to that owner and mode
//!   (`default_permissions`).
//!
//! Every request runs on one of the mount's threads, which block on the cell's I/O, as a block
//! device's callers do (`BlockDevice`'s rule): none on the daemon's runtime.

// Outside Linux, no kernel serves it: what only the kernel's side calls is the tests' alone.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(all(target_os = "linux", not(madsim)))]
mod kernel;

use crate::embedded::EmbeddedCell;
use crate::{Daemon, cells};
use block_device::BlockDevice;
use cladefs_config::{FuseConfig, FuseSync};
use cladefs_core::{CellId, Errno, OpenCell};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard};

/// The name of a cell's disk image in its directory.
pub(crate) const VOLUME: &str = "volume.img";
/// The name of the file saying what a cell is in its directory.
pub(crate) const META: &str = "cell.json";

/// How many bytes written to an image, at most, commit ordered (see the module docs): what it holds
/// in memory unwritten between, at most, of each cell open.
pub(crate) const FLUSH_EVERY: u64 = 32 << 20;

/// How many bytes all of the mount's images hold in memory unwritten, together, before a change
/// commits the images holding most first ([`Disk::room`], review 634 #4000): the daemon's memory
/// is every tenant's, and each image's own bound alone grows with the images open.
pub(crate) const DIRTY_MOST: u64 = 8 * FLUSH_EVERY;

/// The inode of the root.
pub(crate) const ROOT: u64 = 1;

/// The block size its files say, and its `statfs(2)`: a cell's.
pub(crate) const BLOCK: u32 = 4096;

/// What an inode of the mount is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Node {
    Root,
    Tenant(u64),
    Cell(CellId),
    Volume(CellId),
    Meta(CellId),
}

/// What a node is, as `stat(2)` says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Attr {
    pub ino: u64,
    pub dir: bool,
    pub size: u64,
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
}

/// A directory's entry, as `readdir` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirEntry {
    pub ino: u64,
    pub dir: bool,
    pub name: String,
}

/// What an `open(2)` asks to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Read,
    Write,
}

/// The mount's inodes: given as nodes are first looked up or listed, kept while the mount is, one
/// for each tenant and cell the daemon's disks held, and each cell's two files.
#[derive(Default)]
struct Inodes {
    nodes: HashMap<u64, Node>,
    inos: HashMap<Node, u64>,
    last: u64,
}

impl Inodes {
    fn ino(&mut self, node: Node) -> u64 {
        if node == Node::Root {
            return ROOT;
        }
        if let Some(&ino) = self.inos.get(&node) {
            return ino;
        }
        self.last = self.last.max(ROOT) + 1;
        self.nodes.insert(self.last, node);
        self.inos.insert(node, self.last);
        self.last
    }

    fn node(&self, ino: u64) -> Option<Node> {
        match ino {
            ROOT => Some(Node::Root),
            ino => self.nodes.get(&ino).copied(),
        }
    }
}

/// An open file or directory of the mount.
enum Handle {
    /// A directory's entries, as they were as it was opened.
    Dir(Arc<[DirEntry]>),
    /// `cell.json`'s bytes, as they were as it was opened.
    Meta(Arc<[u8]>),
    /// A cell's image, to read, or to write too.
    Volume { cell: CellId, access: Access },
}

/// The open files and directories, by their handles.
#[derive(Default)]
struct Handles {
    open: HashMap<u64, Handle>,
    last: u64,
}

/// A cell's image open ([`open_disk`]): its cell, open in the daemon's process, the image's block
/// device, and its bytes.
pub(crate) struct Disk {
    /// Its image: its device holds the embedded cell, which is let go of after it.
    blocks: Arc<BlockDevice>,
    embedded: Arc<EmbeddedCell>,
    size: u64,
    /// What changed of its image since it opened, and what of that its commits took.
    changes: Changes,
    /// Whether it is closed: each request holds it to read as it runs ([`Disk::admit`]), its
    /// closing to write, so that a closing waits for the requests under way and commits what they
    /// wrote, and every request after finds it closed (`EIO`).
    closed: RwLock<bool>,
    /// Optional background radix-tree warming + boot-evidence prefetch task aborted on close/drop
    /// (board 16874).
    warm_task: Mutex<Option<tokio::task::AbortHandle>>,
    /// Persistent boot read-evidence recorder and prediction handle for cold mount + startup
    /// prefetching across container wakes: none of an ephemeral cell. A fork of a version, ephemeral
    /// or not, also records and predicts its version's evidence through its image's device reads
    /// (`cladefs_core::evidence::Evidence`, its open cell's, board 16943).
    evidence: Option<Arc<cladefs_core::evidence::DiskEvidence>>,
}

impl Drop for Disk {
    fn drop(&mut self) {
        if let Some(handle) = self.warm_task.lock().unwrap_or_else(PoisonError::into_inner).take() {
            handle.abort();
        }
        if let Some(ev) = &self.evidence {
            ev.finish();
        }
    }
}

/// What changed of an image since it opened, counted only up: its changes (writes, discards), and
/// the bytes of the blocks they changed in part or whole, which the image may hold in memory
/// until a commit takes them ([`FLUSH_EVERY`]); and, of each, what had been counted when the
/// latest commit to succeed began, all of which it took. A commit retires only what it saw
/// counted, at most once whatever the commits at once, and a change counted after it began is
/// left to the next (review 628 #3978).
struct Changes {
    made: AtomicU64,
    bytes: AtomicU64,
    committed_made: AtomicU64,
    committed_bytes: AtomicU64,
    /// What all of the mount's images hold unwritten ([`State::dirty`]), which this one's count
    /// is part of.
    mount: Arc<AtomicU64>,
}

impl Changes {
    fn new(mount: Arc<AtomicU64>) -> Self {
        let zero = || AtomicU64::new(0);
        Self { made: zero(), bytes: zero(), committed_made: zero(), committed_bytes: zero(), mount }
    }

    /// Counts a change of `bytes` of blocks, before it is made, so that one failing partway, its
    /// first blocks changed, is counted all the same (review 634 #4001).
    fn add(&self, bytes: u64) {
        self.mount.fetch_add(bytes, Ordering::AcqRel);
        self.bytes.fetch_add(bytes, Ordering::AcqRel);
        self.made.fetch_add(1, Ordering::AcqRel);
    }

    /// What is counted, as a commit begins.
    fn taken(&self) -> (u64, u64) {
        (self.made.load(Ordering::Acquire), self.bytes.load(Ordering::Acquire))
    }

    /// Retires what a commit that succeeded took.
    fn committed(&self, (made, bytes): (u64, u64)) {
        self.committed_made.fetch_max(made, Ordering::AcqRel);
        let before = self.committed_bytes.fetch_max(bytes, Ordering::AcqRel);
        self.mount.fetch_sub(bytes.saturating_sub(before), Ordering::AcqRel);
    }

    /// Whether a change no commit took was made, a discard of whole blocks among them.
    fn dirty(&self) -> bool {
        self.made.load(Ordering::Acquire) > self.committed_made.load(Ordering::Acquire)
    }

    /// The bytes of blocks changed that no commit took.
    fn unflushed(&self) -> u64 {
        let committed = self.committed_bytes.load(Ordering::Acquire);
        self.bytes.load(Ordering::Acquire).saturating_sub(committed)
    }
}

impl Drop for Changes {
    /// What its image held unwritten goes with it, uncounted of the mount's.
    fn drop(&mut self) {
        self.mount.fetch_sub(self.unflushed(), Ordering::AcqRel);
    }
}

impl Disk {
    /// Admits a request to it, until what it returns is dropped: `EIO` once it is closed, and its
    /// cell's errno once halted (shredded, its keys forgotten: `EACCES`), so that nothing it holds
    /// in memory is read after its cell refuses reads.
    fn admit(&self) -> Result<RwLockReadGuard<'_, bool>, Errno> {
        let closed = self.closed.read().unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Err(Errno::EIO);
        }
        match self.embedded.open_cell().halted() {
            Some(errno) => Err(errno),
            None => Ok(closed),
        }
    }

    /// Closes it: once the requests under way are done, commits what was written; closed if that
    /// succeeded, or, if not, if `anyway` says so then. Blocks.
    fn shut(&self, anyway: impl FnOnce(&Self) -> bool) -> Result<(), Errno> {
        let mut closed = self.closed.write().unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Ok(());
        }
        let committed = commit(self);
        *closed = committed.is_ok() || anyway(self);
        if *closed {
            if let Some(handle) =
                self.warm_task.lock().unwrap_or_else(PoisonError::into_inner).take()
            {
                handle.abort();
            }
            if let Some(ev) = &self.evidence {
                ev.finish();
            }
        }
        committed
    }

    /// Whether nothing of it can be committed any more, whatever is tried: its cell halted, or its
    /// block device failed committing a root, which only its next opening resolves (review 628
    /// #3976).
    fn lost(&self) -> bool {
        self.embedded.open_cell().halted().is_some() || self.blocks.is_failed()
    }

    /// Makes room for a change, before it is made: commits first once what no commit took has
    /// reached [`FLUSH_EVERY`], failing the change if that fails, so that a commit failing again
    /// and again (a disk full) never lets the image hold more (review 628 #3981); and, once all of
    /// the mount's images hold [`DIRTY_MOST`], commits those holding most first, until they hold
    /// less (review 634 #4000). Another image's commit failing fails no change of this one's: that
    /// image holds no more than its own bound.
    fn room(&self, state: &State, dirty_limit: u64) -> Result<(), Errno> {
        let flush_every = FLUSH_EVERY.min(dirty_limit.max(self.blocks.block_size()));
        let dirty_most = DIRTY_MOST.min(dirty_limit.max(self.blocks.block_size()));
        if self.changes.unflushed() >= flush_every {
            commit(self)?;
        }
        let mut images = state.images();
        images.sort_by_key(|image| std::cmp::Reverse(image.changes.unflushed()));
        for image in images {
            if state.dirty.load(Ordering::Acquire) < dirty_most || image.changes.unflushed() == 0 {
                break;
            }
            let committed = commit(&image);
            if std::ptr::eq(Arc::as_ptr(&image), self) {
                committed?;
            } else if let Err(errno) = committed {
                log::warn!(
                    "cladefsd: committing {}'s disk file for room: {errno}",
                    image.embedded.id()
                );
            }
        }
        Ok(())
    }

    /// The bytes of the blocks `len` bytes at `offset` touch.
    fn blocks_of(&self, offset: u64, len: u64) -> u64 {
        let block = self.blocks.block_size();
        match len {
            0 => 0,
            len => {
                offset.saturating_add(len).div_ceil(block).saturating_mul(block)
                    - offset / block * block
            }
        }
    }
}

/// A cell's slot: its image, while files have it open, and how many do, and write.
#[derive(Default)]
struct Slot {
    disk: Option<Arc<Disk>>,
    files: u32,
    writers: u32,
}

/// A daemon's FUSE mount: see the module docs.
#[derive(Default)]
pub(crate) struct State {
    inodes: Mutex<Inodes>,
    handles: Mutex<Handles>,
    /// Each cell's slot, held as its image opens and closes: one for each cell a file opened since
    /// the mount, of the cells the daemon's disks hold.
    slots: Mutex<HashMap<CellId, Arc<Mutex<Slot>>>>,
    /// How it was mounted ([`State::configure`]).
    mounted: OnceLock<Mounted>,
    /// Whether the daemon's drain stopped it: every request but a release fails from then on.
    stopped: AtomicBool,
    /// What all of its images hold in memory unwritten ([`DIRTY_MOST`]).
    dirty: Arc<AtomicU64>,
    /// Its images open, to commit those holding most: a lock of its own, held for nothing else,
    /// so that a change committing another image takes no lock a closing holds.
    open: Mutex<Vec<std::sync::Weak<Disk>>>,
    /// The kernel's mount, while there is one.
    #[cfg(all(target_os = "linux", not(madsim)))]
    session: Mutex<Option<kernel::Session>>,
}

impl State {
    fn ino(&self, node: Node) -> u64 {
        self.inodes.lock().unwrap_or_else(PoisonError::into_inner).ino(node)
    }

    fn node(&self, ino: u64) -> Result<Node, Errno> {
        let inodes = self.inodes.lock().unwrap_or_else(PoisonError::into_inner);
        inodes.node(ino).ok_or(Errno::ENOENT)
    }

    fn slot(&self, cell: CellId) -> Arc<Mutex<Slot>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(slots.entry(cell).or_default())
    }

    fn give(&self, handle: Handle) -> u64 {
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        handles.last += 1;
        let fh = handles.last;
        handles.open.insert(fh, handle);
        fh
    }

    fn with_handle<T>(&self, fh: u64, f: impl FnOnce(&Handle) -> T) -> Result<T, Errno> {
        let handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        handles.open.get(&fh).map(f).ok_or(Errno::EBADF)
    }

    fn take_handle(&self, fh: u64) -> Option<Handle> {
        self.handles.lock().unwrap_or_else(PoisonError::into_inner).open.remove(&fh)
    }

    /// Its images open.
    fn images(&self) -> Vec<Arc<Disk>> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|image| image.strong_count() > 0);
        open.iter().filter_map(std::sync::Weak::upgrade).collect()
    }

    fn live(&self) -> Result<(), Errno> {
        match self.stopped.load(Ordering::Acquire) {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }

    /// Takes `config`'s settings, once: `EEXIST` after that, `EINVAL` if they are not valid.
    fn configure(&self, config: &FuseConfig) -> Result<(), Errno> {
        let mode = config.mode().map_err(|err| {
            log::error!("cladefsd: {err}");
            Errno::EINVAL
        })?;
        let (uid, gid) = daemon_owner();
        let mounted = Mounted {
            fsync: config.fsync,
            // FUSE is mounted by real hosts outside the simulation.
            at: std::time::SystemTime::now(),
            owner: (config.uid.unwrap_or(uid), config.gid.unwrap_or(gid)),
            mode,
            allow_other: config.allow_other,
        };
        self.mounted.set(mounted).map_err(|_| Errno::EEXIST)
    }

    /// How it was mounted: as `FuseConfig`'s defaults say if it wasn't (tests', which mount
    /// nothing).
    fn mounted(&self) -> Mounted {
        self.mounted.get().copied().unwrap_or_else(|| Mounted {
            fsync: FuseSync::Local,
            at: std::time::UNIX_EPOCH,
            owner: daemon_owner(),
            mode: FuseConfig::DEFAULT_MODE,
            allow_other: false,
        })
    }

    fn fsync(&self) -> FuseSync {
        self.mounted().fsync
    }

    /// When it was mounted: every node's times.
    pub(crate) fn time(&self) -> std::time::SystemTime {
        self.mounted().at
    }

    /// Whether every user reaches it (`[fuse].allow_other`).
    #[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
    pub(crate) fn allow_other(&self) -> bool {
        self.mounted().allow_other
    }
}

/// How a mount was made, from its `[fuse]` section.
#[derive(Clone, Copy, Debug)]
struct Mounted {
    /// What `fsync(2)` waits for.
    fsync: FuseSync,
    /// When it was mounted: every node's times.
    at: std::time::SystemTime,
    /// Every node's uid and gid.
    owner: (u32, u32),
    /// `volume.img`'s permission bits ([`Mounted::perm`]).
    mode: u32,
    /// Whether every user reaches it.
    allow_other: bool,
}

impl Mounted {
    /// The permission bits of a node: `volume.img`'s, a directory's (execute where read is), or
    /// `cell.json`'s (its read bits).
    fn perm(&self, node: Node) -> u16 {
        let mode = match node {
            Node::Volume(_) => self.mode,
            Node::Meta(_) => self.mode & 0o444,
            Node::Root | Node::Tenant(_) | Node::Cell(_) => self.mode | (self.mode & 0o444) >> 2,
        };
        // Permission bits alone (`FuseConfig::mode`): within 0o777.
        (mode & 0o777) as u16
    }
}

impl Daemon {
    /// cladefs: mounts the daemon's FUSE disk files on `config`'s mountpoint, if it names one
    /// (`crate::fuse`, board 16153): `ENOTSUP` outside Linux, `EEXIST` if mounted already,
    /// `EINVAL` if `config` is not valid, and what the mount fails with else.
    pub fn mount_fuse(self: &Arc<Self>, config: &FuseConfig) -> Result<(), Errno> {
        let Some(mountpoint) = &config.mountpoint else { return Ok(()) };
        self.fuse.configure(config)?;
        mount(self, mountpoint)
    }

    /// cladefs: whether its FUSE mount is mounted.
    pub fn fuse_mounted(&self) -> bool {
        #[cfg(all(target_os = "linux", not(madsim)))]
        return self.fuse.session.lock().unwrap_or_else(PoisonError::into_inner).is_some();
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        false
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn mount(daemon: &Arc<Daemon>, mountpoint: &Path) -> Result<(), Errno> {
    let session = kernel::mount(daemon, mountpoint)?;
    *daemon.fuse.session.lock().unwrap_or_else(PoisonError::into_inner) = Some(session);
    log::info!("cladefsd: disk cells' files mounted on {}", mountpoint.display());
    Ok(())
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn mount(_: &Arc<Daemon>, mountpoint: &Path) -> Result<(), Errno> {
    log::error!(
        "cladefsd: [fuse].mountpoint names {}, but only Linux serves FUSE disk files",
        mountpoint.display()
    );
    Err(Errno::ENOTSUP)
}

/// Stops `daemon`'s FUSE mount, as its drain does (see the module docs): every request but a
/// release fails from now on; each image open, once its requests under way are done, is committed,
/// made local, and let go of, its cell closing; and the mount is detached, lazily if something has
/// it open still. How many images failed to commit.
pub(crate) async fn stop(daemon: &Arc<Daemon>) -> usize {
    daemon.fuse.stopped.store(true, Ordering::Release);
    // Detached first, in a task of its own, which the drain's bound cutting this short doesn't
    // stop, so that no mount is left over its path past the daemon (review 628 #3980); its files
    // open still serve their requests, failing, until their images are closed below.
    let unmounting = unmount(daemon);
    let taking = Arc::clone(daemon);
    // Each slot waits for an opening or closing of its image under way, each image for its
    // requests.
    let shut = cells::blocking(move || {
        let slots: Vec<_> = {
            let slots = taking.fuse.slots.lock().unwrap_or_else(PoisonError::into_inner);
            slots.values().map(Arc::clone).collect()
        };
        let disks = slots
            .into_iter()
            .filter_map(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).disk.take());
        Ok(disks.map(|disk| (disk.shut(|_| true), disk)).collect::<Vec<_>>())
    })
    .await;
    let shut = match shut {
        Ok(shut) => shut,
        // Its runtime gone, so are the cells: nothing left to commit here.
        Err(errno) => {
            log::error!("cladefsd: draining: closing its disk files' images: {errno}");
            return 1;
        }
    };
    let mut failed = 0;
    for (committed, disk) in shut {
        let cell = disk.embedded.id();
        let local = match committed {
            Ok(()) => disk.embedded.open_cell().flush().await,
            Err(errno) => Err(errno),
        };
        if let Err(errno) = local {
            log::error!("cladefsd: draining: committing {cell}'s disk file: {errno}");
            failed += 1;
        }
    }
    if let Err(err) = unmounting.await {
        log::error!("cladefsd: draining: unmounting its disk files: {err}");
    }
    failed
}

/// Unmounts `daemon`'s FUSE mount, if it has one, in a task of its own on the daemon's runtime.
#[cfg(all(target_os = "linux", not(madsim)))]
fn unmount(daemon: &Arc<Daemon>) -> tokio::task::JoinHandle<()> {
    let session = daemon.fuse.session.lock().unwrap_or_else(PoisonError::into_inner).take();
    daemon.spawn(async move {
        if let Some(session) = session
            && let Err(errno) = cells::blocking(move || Ok(session.unmount())).await
        {
            log::error!("cladefsd: draining: unmounting its disk files: {errno}");
        }
    })
}

/// No mount to unmount outside Linux.
#[cfg(not(all(target_os = "linux", not(madsim))))]
fn unmount(daemon: &Arc<Daemon>) -> tokio::task::JoinHandle<()> {
    daemon.spawn(async {})
}

/// How many images files of `daemon`'s mount have open: what a drain past its bound left.
pub(crate) fn open_count(daemon: &Daemon) -> usize {
    let slots = daemon.fuse.slots.lock().unwrap_or_else(PoisonError::into_inner);
    slots.values().filter(|slot| slot.try_lock().map_or(true, |slot| slot.disk.is_some())).count()
}

/// The daemon's own uid and gid: every node's, unless `[fuse]` names others.
fn daemon_owner() -> (u32, u32) {
    // SAFETY: geteuid and getegid read the process's credentials, and cannot fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// What `node`, `ino`, is.
pub(crate) fn getattr(daemon: &Arc<Daemon>, ino: u64) -> Result<Attr, Errno> {
    let node = daemon.fuse.node(ino)?;
    attr(daemon, ino, node)
}

fn attr(daemon: &Arc<Daemon>, ino: u64, node: Node) -> Result<Attr, Errno> {
    daemon.fuse.live()?;
    let mounted = daemon.fuse.mounted();
    let (uid, gid) = mounted.owner;
    let (dir, size) = match node {
        Node::Root | Node::Tenant(_) | Node::Cell(_) => (true, 0),
        Node::Volume(cell) => (false, volume_size(daemon, cell)?),
        // Its bytes are said as it is read, as procfs's are: its size, nothing, so that what
        // reads it reads to its end.
        Node::Meta(_) => (false, 0),
    };
    Ok(Attr { ino, dir, size, perm: mounted.perm(node), uid, gid })
}

/// The bytes of `cell`'s image: its open image's, or as its cell says, opening it if none has it
/// (as `StatCell` does), its slot held meanwhile, so that no file of the mount opens it then.
fn volume_size(daemon: &Arc<Daemon>, cell: CellId) -> Result<u64, Errno> {
    let slot = daemon.fuse.slot(cell);
    let slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(disk) = &slot.disk {
        return Ok(disk.size);
    }
    let path = cell_dir(daemon, cell)?;
    let working = Arc::clone(daemon);
    // cladefs: outside the simulation: FUSE, never built under madsim.
    daemon.block_on(daemon.run(async move { cells::logical_capacity(&working, path).await }))
}

/// Looks `name` up in the directory `parent`: its inode and what it is.
pub(crate) fn lookup(daemon: &Arc<Daemon>, parent: u64, name: &OsStr) -> Result<Attr, Errno> {
    daemon.fuse.live()?;
    let parent = daemon.fuse.node(parent)?;
    let name = name.to_str().ok_or(Errno::ENOENT)?;
    let node = match parent {
        Node::Root => {
            let tenant = id(name)?;
            match tenants(daemon)?.contains(&tenant) {
                true => Node::Tenant(tenant),
                false => return Err(Errno::ENOENT),
            }
        }
        Node::Tenant(tenant) => {
            let cell = CellId { tenant, id: id(name)? };
            is_disk(daemon, cell)?;
            Node::Cell(cell)
        }
        Node::Cell(cell) => match name {
            VOLUME => Node::Volume(cell),
            META => Node::Meta(cell),
            _ => return Err(Errno::ENOENT),
        },
        Node::Volume(_) | Node::Meta(_) => return Err(Errno::ENOTDIR),
    };
    let ino = daemon.fuse.ino(node);
    attr(daemon, ino, node)
}

/// The ID `name` writes, written as IDs are ([`base32_id::Short`]): `ENOENT` for any other
/// spelling of it, so that each node has one name.
fn id(name: &str) -> Result<u64, Errno> {
    match base32_id::parse(name) {
        Some(id) if base32_id::Short(id).to_string() == name => Ok(id),
        _ => Err(Errno::ENOENT),
    }
}

/// The daemon's disks' cell roots: `ENOTSUP` if it manages none.
fn roots(daemon: &Daemon) -> Result<Vec<PathBuf>, Errno> {
    Ok(daemon.disk_pool().ok_or(Errno::ENOTSUP)?.cell_roots())
}

/// The names in `dir` that `parse` reads, with what it reads of each: none if `dir` isn't there.
fn listed(dir: &Path, parse: impl Fn(&str) -> Option<u64>) -> Result<Vec<u64>, Errno> {
    // cladefs: outside the simulation: FUSE, never built under madsim.
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            log::warn!("cladefsd: listing {} for its disk files: {err}", dir.display());
            return Err(Errno::EIO);
        }
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            log::warn!("cladefsd: listing {} for its disk files: {err}", dir.display());
            Errno::EIO
        })?;
        if let Some(id) = entry.file_name().to_str().and_then(&parse) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// The tenants with a directory on the daemon's disks.
fn tenants(daemon: &Daemon) -> Result<BTreeSet<u64>, Errno> {
    let mut tenants = BTreeSet::new();
    for root in roots(daemon)? {
        tenants.extend(listed(&root, base32_id::parse_padded)?);
    }
    Ok(tenants)
}

/// `tenant`'s disk cells on the daemon's disks.
fn disk_cells(daemon: &Daemon, tenant: u64) -> Result<BTreeSet<CellId>, Errno> {
    let mut cells = BTreeSet::new();
    for root in roots(daemon)? {
        let dir = root.join(base32_id::Padded(tenant).to_string());
        for id in listed(&dir, base32_id::parse_padded)? {
            let cell = CellId { tenant, id };
            if is_disk_at(&dir.join(base32_id::Padded(id).to_string()), cell)? {
                cells.insert(cell);
            }
        }
    }
    Ok(cells)
}

/// Whether the cell directory at `path` keeps the disk cell `cell`, not a version of one, nor
/// another cell, as one misplaced under another tenant's directory is (review 634 #3999): what
/// its description says (none if it has none, a cell not yet made or being removed).
fn is_disk_at(path: &Path, cell: CellId) -> Result<bool, Errno> {
    let described = local_cell::host_kind(path)
        .and_then(|kind| Ok((kind, local_cell::host_version(path)?, local_cell::host_cell(path)?)));
    match described {
        Ok((kind, version, described)) => {
            if described != cell {
                log::error!(
                    "cladefsd: {} names cell {described}, not {cell}: not shown",
                    path.display()
                );
            }
            Ok(kind == Some(local_cell::Kind::Disk) && version.is_none() && described == cell)
        }
        Err(err) if is_not_found(&err) => Ok(false),
        Err(err) => {
            log::warn!("cladefsd: reading {}'s description: {err:#}", path.display());
            Err(Errno::EIO)
        }
    }
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound)
    })
}

/// The directory of `cell` on the daemon's disks: `ENOENT` if none keeps it.
fn cell_dir(daemon: &Daemon, cell: CellId) -> Result<PathBuf, Errno> {
    daemon.disk_pool().ok_or(Errno::ENOTSUP)?.find_cell_sync(cell)?.ok_or(Errno::ENOENT)
}

/// `Ok` if `cell` is a disk cell on the daemon's disks, else `ENOENT`.
fn is_disk(daemon: &Daemon, cell: CellId) -> Result<(), Errno> {
    match is_disk_at(&cell_dir(daemon, cell)?, cell)? {
        true => Ok(()),
        false => Err(Errno::ENOENT),
    }
}

/// Opens the directory `ino`: a handle on its entries, as they are now.
pub(crate) fn opendir(daemon: &Arc<Daemon>, ino: u64) -> Result<u64, Errno> {
    daemon.fuse.live()?;
    let node = daemon.fuse.node(ino)?;
    let mut entries = vec![
        DirEntry { ino, dir: true, name: ".".to_owned() },
        DirEntry { ino: ROOT, dir: true, name: "..".to_owned() },
    ];
    match node {
        Node::Root => entries.extend(tenants(daemon)?.into_iter().map(|tenant| DirEntry {
            ino: daemon.fuse.ino(Node::Tenant(tenant)),
            dir: true,
            name: base32_id::Short(tenant).to_string(),
        })),
        Node::Tenant(tenant) => {
            entries.extend(disk_cells(daemon, tenant)?.into_iter().map(|cell| DirEntry {
                ino: daemon.fuse.ino(Node::Cell(cell)),
                dir: true,
                name: base32_id::Short(cell.id).to_string(),
            }))
        }
        Node::Cell(cell) => {
            entries[1].ino = daemon.fuse.ino(Node::Tenant(cell.tenant));
            entries.push(DirEntry {
                ino: daemon.fuse.ino(Node::Volume(cell)),
                dir: false,
                name: VOLUME.to_owned(),
            });
            entries.push(DirEntry {
                ino: daemon.fuse.ino(Node::Meta(cell)),
                dir: false,
                name: META.to_owned(),
            });
        }
        Node::Volume(_) | Node::Meta(_) => return Err(Errno::ENOTDIR),
    }
    Ok(daemon.fuse.give(Handle::Dir(entries.into())))
}

/// The entries of the directory open as `fh` from the `offset`th on.
pub(crate) fn readdir(daemon: &Daemon, fh: u64, offset: u64) -> Result<Vec<DirEntry>, Errno> {
    let entries = daemon.fuse.with_handle(fh, |handle| match handle {
        Handle::Dir(entries) => Ok(Arc::clone(entries)),
        _ => Err(Errno::ENOTDIR),
    })??;
    let skip = usize::try_from(offset).unwrap_or(usize::MAX);
    Ok(entries.iter().skip(skip).cloned().collect())
}

/// Lets go of the directory or file open as `fh`: a cell's image, closing the cell with its last
/// file, as the module says.
pub(crate) fn release(daemon: &Arc<Daemon>, fh: u64) {
    let Some(Handle::Volume { cell, access }) = daemon.fuse.take_handle(fh) else { return };
    let slot = daemon.fuse.slot(cell);
    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    slot.files = slot.files.saturating_sub(1);
    if access == Access::Write {
        slot.writers = slot.writers.saturating_sub(1);
    }
    if slot.files > 0 {
        return;
    }
    // Taken already by a drain, which committed it.
    let Some(disk) = slot.disk.clone() else { return };
    // A commit that fails keeps the image open, what it holds unwritten with it, for the next file
    // opening it or the drain to commit; `close(2)` said so already (`flush`). A halted cell's
    // commits all fail, for good: let go of, nothing of it could be kept.
    // A halted cell's commits, or a failed device's, all fail, for good: let go of, what its
    // next opening finds committed all there is (review 628 #3976).
    if let Err(errno) = disk.shut(Disk::lost) {
        log::error!("cladefsd: closing {cell}'s disk file: committing it: {errno}");
        if disk.lost() {
            slot.disk = None;
        }
        return;
    }
    slot.disk = None;
    if let Err(errno) = wait_for(daemon, &disk, daemon.fuse.fsync()) {
        log::error!("cladefsd: closing {cell}'s disk file: its commit's level: {errno}");
    }
}

/// `close(2)` of the file open as `fh`: what it wrote committed, ordered, so that `close(2)` says
/// if that failed, as a write-back cache's does.
pub(crate) fn flush(daemon: &Arc<Daemon>, fh: u64) -> Result<(), Errno> {
    let writing = daemon.fuse.with_handle(fh, |handle| match handle {
        Handle::Volume { access: Access::Write, .. } => true,
        _ => false,
    })?;
    if !writing {
        return Ok(());
    }
    let disk = disk(daemon, fh, Access::Write)?;
    let _admitted = disk.admit()?;
    match disk.changes.dirty() {
        false => Ok(()),
        true => commit(&disk),
    }
}

/// Opens the file `ino` to do `access`: its handle.
pub(crate) fn open(daemon: &Arc<Daemon>, ino: u64, access: Access) -> Result<u64, Errno> {
    daemon.fuse.live()?;
    let node = daemon.fuse.node(ino)?;
    match node {
        Node::Volume(cell) => open_volume(daemon, cell, access),
        Node::Meta(cell) => match access {
            Access::Read => Ok(daemon.fuse.give(Handle::Meta(meta(daemon, cell)?.into()))),
            Access::Write => Err(Errno::EACCES),
        },
        Node::Root | Node::Tenant(_) | Node::Cell(_) => Err(Errno::EISDIR),
    }
}

fn open_volume(daemon: &Arc<Daemon>, cell: CellId, access: Access) -> Result<u64, Errno> {
    let slot = daemon.fuse.slot(cell);
    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    // A drain begun as it waited for the slot took its image, or will find none.
    daemon.fuse.live()?;
    if access == Access::Write && slot.writers > 0 {
        return Err(Errno::EBUSY);
    }
    if slot.disk.is_none() {
        slot.disk = Some(open_disk(daemon, cell)?);
    }
    slot.files += 1;
    if access == Access::Write {
        slot.writers += 1;
    }
    Ok(daemon.fuse.give(Handle::Volume { cell, access }))
}

/// Opens `cell`'s image, its cell opened in the daemon's process as its writer, as the module
/// says.
fn open_disk(daemon: &Arc<Daemon>, cell: CellId) -> Result<Arc<Disk>, Errno> {
    // Its image's size its own while it is open here (see the module docs).
    // cladefs: outside the simulation: FUSE, never built under madsim.
    // Read by its device, around the extent cache: its prediction fetched into the part cache
    // alone (board 16958).
    let embedded = daemon.block_on(daemon.open_embedded_image(cell, true))?;
    // The cell its directory keeps, not another misplaced there, its writer now (review 634
    // #3999).
    if embedded.id() != cell {
        log::error!("cladefsd: {cell}'s directory keeps cell {}: refused", embedded.id());
        return Err(Errno::EACCES);
    }
    let device = embedded.device().map_err(|err| {
        log::error!("cladefsd: opening {cell} as a device: {err:#}");
        Errno::EIO
    })?;
    let how = crate::disk_image::Opening {
        read_only: false,
        window: u64::MAX,
        unit: cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE)),
        // Every read goes through its tree, no window mapping its leaves: `BlockDevice`'s default.
        max_cached_nodes: None,
    };
    let (blocks, size) = crate::disk_image::open(
        embedded.open_cell(),
        device,
        how,
        daemon.memory.block_buffers.clone(),
    )
    .map_err(|err| crate::disk_image::errno_of(&err, format_args!("{cell}")))?;
    if !how.fits(size) {
        log::warn!("cladefsd: {cell}'s image of {size} bytes is no whole number of {}", how.unit);
        return Err(Errno::EINVAL);
    }
    let evidence = embedded.open_cell().open_disk_evidence().map(Arc::new);
    let disk = Arc::new(Disk {
        blocks,
        embedded,
        size,
        changes: Changes::new(Arc::clone(&daemon.fuse.dirty)),
        closed: RwLock::new(false),
        warm_task: Mutex::new(None),
        evidence: evidence.clone(),
    });
    // Start bounded background small-segment + parallel radix-tree warming and persistent boot
    // read-evidence prefetching on cold open (board 16874). Coalesces with any warm/prediction
    // already started by `take_disk_cell_open` and aborts immediately if `disk` closes or drops.
    disk.embedded.open_cell().spawn_warm_small_segments();
    let warm_blocks = Arc::clone(&disk.blocks);
    let warm_cell = Arc::clone(disk.embedded.open_cell());
    let warm_disk = Arc::downgrade(&disk);
    let disk_size = size;
    let handle = daemon.spawn(async move {
        let keep_going = move || {
            warm_disk
                .upgrade()
                .is_some_and(|d| !*d.closed.read().unwrap_or_else(PoisonError::into_inner))
        };
        let prefetch_fut = async {
            let prediction = match evidence {
                Some(ev) => ev.predicted().await,
                None => None,
            };
            if let Some(prediction) = prediction
                && !prediction.units.is_empty()
                && keep_going()
            {
                let chunk = bucket_cell::evidence::DISK_CHUNK;
                let ranges: Vec<(u64, u64)> = prediction
                    .units
                    .iter()
                    .filter(|u| u.extent.cell == 0)
                    .filter_map(|u| {
                        let offset = u.extent.sequence.checked_mul(chunk)?;
                        let len = chunk.min(disk_size.saturating_sub(offset));
                        (len > 0).then_some((offset, len))
                    })
                    .collect();
                if !ranges.is_empty() {
                    // Speculative background warm: demand reads surface authoritative errors.
                    match warm_blocks.resolve_extents_async(&ranges, keep_going.clone()).await {
                        Ok(resolved) => {
                            log::debug!(
                                "cladefsd: disk boot evidence resolved {} units -> {} extents for {cell}",
                                prediction.units.len(),
                                resolved.len(),
                            );
                            if !resolved.is_empty() {
                                // Into the part cache alone: this disk's reads go around the
                                // extent cache (`read_uncached`), so what it held of the
                                // prediction none of them would read (board 16978).
                                let how = cladefs_core::evidence::Ahead::Fetched;
                                warm_cell
                                    .prefetch_disk_extents(resolved, how, keep_going.clone())
                                    .await;
                            }
                        }
                        Err(err) => {
                            log::debug!(
                                "cladefsd: disk boot evidence resolve failed for {cell}: {err:#}"
                            );
                        }
                    }
                }
            }
        };
        // Run general radix-tree BFS warming and targeted boot-evidence resolve+prefetch
        // concurrently so boot-evidence extents start fetching immediately instead of waiting for
        // all 256 radix-tree nodes.
        let _ = futures::future::join(
            warm_blocks.warm_tree_async(256, keep_going.clone()),
            prefetch_fut,
        )
        .await;
    });
    *disk.warm_task.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle.abort_handle());
    daemon.fuse.open.lock().unwrap_or_else(PoisonError::into_inner).push(Arc::downgrade(&disk));
    Ok(disk)
}

/// The image open as `fh`, if it may do `access`: `EBADF` if it may not.
fn disk(daemon: &Daemon, fh: u64, access: Access) -> Result<Arc<Disk>, Errno> {
    daemon.fuse.live()?;
    let (cell, opened) = daemon.fuse.with_handle(fh, |handle| match handle {
        Handle::Volume { cell, access } => Ok((*cell, *access)),
        _ => Err(Errno::EBADF),
    })??;
    if access == Access::Write && opened == Access::Read {
        return Err(Errno::EBADF);
    }
    let slot = daemon.fuse.slot(cell);
    let slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    // A drain took it.
    slot.disk.clone().ok_or(Errno::EIO)
}

/// The errno a failure of `disk`'s image, `what`, fails its file's request with, logged.
fn failed(disk: &Disk, what: std::fmt::Arguments<'_>, err: &anyhow::Error) -> Errno {
    if let Some(errno) = err.downcast_ref::<Errno>() {
        return *errno;
    }
    log::error!("cladefsd: {}'s disk file: {what}: {err:#}", disk.embedded.id());
    Errno::EIO
}

/// Reads at most `len` bytes at `offset` of the file open as `fh`: fewer past its end.
pub(crate) fn read(daemon: &Daemon, fh: u64, offset: u64, len: u32) -> Result<Vec<u8>, Errno> {
    let meta = daemon.fuse.with_handle(fh, |handle| match handle {
        Handle::Meta(bytes) => Some(Arc::clone(bytes)),
        _ => None,
    })?;
    if let Some(bytes) = meta {
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(bytes.len());
        let end = start.saturating_add(len as usize).min(bytes.len());
        return Ok(bytes[start..end].to_vec());
    }
    let disk = disk(daemon, fh, Access::Read)?;
    let _admitted = disk.admit()?;
    let len = u64::from(len).min(disk.size.saturating_sub(offset));
    let mut buf = vec![0u8; usize::try_from(len).map_err(|_| Errno::EINVAL)?];
    if !buf.is_empty() {
        if let Some(ev) = &disk.evidence {
            ev.record_read(offset, len);
        }
        let read = disk
            .blocks
            .read(offset, &mut buf)
            .map_err(|err| failed(&disk, format_args!("reading {len} bytes at {offset}"), &err))?;
        // Past what was ever written, within its size: zeros, as a hole reads.
        buf[read..].fill(0);
    }
    // Its cell halted as it read, as it waited for the image's lock: what it read, which may be
    // in memory alone, is not handed out (review 628 #3979).
    match disk.embedded.open_cell().halted() {
        Some(errno) => Err(errno),
        None => Ok(buf),
    }
}

/// The bytes past `offset` within `disk`'s image: `ENOSPC` if `len` of them aren't there.
fn within(disk: &Disk, offset: u64, len: u64) -> Result<(), Errno> {
    match offset.checked_add(len) {
        Some(end) if end <= disk.size => Ok(()),
        _ => Err(Errno::ENOSPC),
    }
}

/// Writes `data` at `offset` of the image open as `fh`: how many bytes, all of them; synced, at
/// the mount's level, before it returns if `synced` (`O_SYNC`, `O_DSYNC`).
pub(crate) fn write(
    daemon: &Arc<Daemon>,
    fh: u64,
    offset: u64,
    data: &[u8],
    synced: bool,
) -> Result<u32, Errno> {
    let disk = disk(daemon, fh, Access::Write)?;
    let _admitted = disk.admit()?;
    let len = u32::try_from(data.len()).map_err(|_| Errno::EINVAL)?;
    within(&disk, offset, u64::from(len))?;
    disk.room(&daemon.fuse, daemon.memory.block_buffers.dirty_limit())?;
    disk.changes.add(disk.blocks_of(offset, u64::from(len)));
    disk.blocks
        .write(offset, data)
        .map_err(|err| failed(&disk, format_args!("writing {len} bytes at {offset}"), &err))?;
    if synced {
        sync(daemon, &disk, daemon.fuse.fsync())?;
    }
    Ok(len)
}

/// `FALLOC_FL_KEEP_SIZE`, `FALLOC_FL_PUNCH_HOLE`, `FALLOC_FL_ZERO_RANGE`: Linux's.
const KEEP_SIZE: i32 = 0x01;
const PUNCH_HOLE: i32 = 0x02;
const ZERO_RANGE: i32 = 0x10;

/// `fallocate(2)` of `len` bytes at `offset` of the image open as `fh`, as `mode` asks (see the
/// module docs): `EOPNOTSUPP` for what else it asks.
pub(crate) fn fallocate(
    daemon: &Arc<Daemon>,
    fh: u64,
    offset: u64,
    len: u64,
    mode: i32,
) -> Result<(), Errno> {
    let disk = disk(daemon, fh, Access::Write)?;
    let _admitted = disk.admit()?;
    match mode {
        // Its space reserved already: allocation within it asks for nothing.
        0 => within(&disk, offset, len),
        KEEP_SIZE => Ok(()),
        // What is past its end, punched, is nothing to discard.
        _ if mode == PUNCH_HOLE | KEEP_SIZE || (mode & !KEEP_SIZE) == ZERO_RANGE => {
            if mode & KEEP_SIZE == 0 {
                within(&disk, offset, len)?;
            }
            let end = offset.saturating_add(len).min(disk.size);
            if offset >= end {
                return Ok(());
            }
            disk.room(&daemon.fuse, daemon.memory.block_buffers.dirty_limit())?;
            // Its whole blocks holes, which hold nothing; its blocks in part, written zeros.
            let block = disk.blocks.block_size();
            let parts = u64::from(offset % block != 0) + u64::from(end % block != 0);
            disk.changes.add(parts * block);
            let zeroing = disk.blocks.write_zeroes_async(offset, end - offset);
            // cladefs: outside the simulation: FUSE, never built under madsim.
            futures::executor::block_on(zeroing).map_err(|err| {
                failed(&disk, format_args!("discarding {len} bytes at {offset}"), &err)
            })
        }
        _ => Err(Errno::ENOTSUP),
    }
}

/// `fsync(2)` of the image open as `fh`: its writes committed, at the mount's level.
pub(crate) fn fsync(daemon: &Arc<Daemon>, fh: u64) -> Result<(), Errno> {
    let disk = disk(daemon, fh, Access::Read)?;
    let _admitted = disk.admit()?;
    sync(daemon, &disk, daemon.fuse.fsync())
}

/// Commits what was written to `disk`'s image, ordered: what was counted as it began retired once
/// that succeeded ([`Changes`]). Blocks.
fn commit(disk: &Disk) -> Result<(), Errno> {
    let taken = disk.changes.taken();
    fail::fail_point!("cladefsd::fuse_commit", |_| Err(Errno::EIO));
    disk.blocks.flush().map_err(|err| failed(disk, format_args!("committing"), &err))?;
    disk.changes.committed(taken);
    Ok(())
}

/// Commits what was written to `disk`'s image, then waits for the commit's `level`. Blocks: off
/// the daemon's runtime.
fn sync(daemon: &Arc<Daemon>, disk: &Disk, level: FuseSync) -> Result<(), Errno> {
    commit(disk)?;
    wait_for(daemon, disk, level)
}

/// Waits for `disk`'s cell's commits so far to reach `level`. Blocks: off the daemon's runtime.
fn wait_for(daemon: &Arc<Daemon>, disk: &Disk, level: FuseSync) -> Result<(), Errno> {
    let open_cell = Arc::clone(disk.embedded.open_cell());
    // cladefs: outside the simulation: FUSE, never built under madsim.
    daemon.block_on(daemon.run(async move {
        match level {
            FuseSync::Local => open_cell.flush().await,
            FuseSync::Uploaded => cells::uploaded(&open_cell).await,
        }
    }))
}

/// What `cell.json` says of a cell: see [`Meta`].
fn meta(daemon: &Arc<Daemon>, cell: CellId) -> Result<Vec<u8>, Errno> {
    let path = cell_dir(daemon, cell)?;
    let here = {
        let slot = daemon.fuse.slot(cell);
        let slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        slot.disk.as_ref().map(|disk| (disk.size, slot.writers > 0))
    };
    let (working, stated) = (Arc::clone(daemon), path.clone());
    // cladefs: outside the simulation: FUSE, never built under madsim.
    let state = daemon.block_on(daemon.run(async move { cells::stat(&working, stated).await }))?;
    let capacity = match here {
        Some((size, _)) => size,
        None => {
            let working = Arc::clone(daemon);
            // cladefs: outside the simulation: FUSE, never built under madsim.
            daemon.block_on(
                daemon.run(async move { cells::logical_capacity(&working, path).await }),
            )?
        }
    };
    let writer = match (here, state.open) {
        (Some(_), _) => Writer::ThisMount,
        (None, true) => Writer::Other,
        (None, false) => Writer::Nobody,
    };
    let meta = Meta {
        tenant: base32_id::Short(cell.tenant).to_string(),
        cell: base32_id::Short(cell.id).to_string(),
        kind: "disk",
        capacity,
        committed: state.committed,
        uploaded: state.upload.map(|upload| upload.uploaded),
        placement_token: state.placement,
        ephemeral: state.ephemeral,
        writer,
        writable: here.is_some_and(|(_, writing)| writing),
    };
    let mut bytes = serde_json::to_vec_pretty(&meta).map_err(|err| {
        log::error!("cladefsd: {cell}'s cell.json: {err}");
        Errno::EIO
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// What `cell.json` says of a cell, read as it is opened.
#[derive(serde::Serialize)]
struct Meta {
    /// Its tenant's ID and its own, in base 32, as its path names them.
    tenant: String,
    cell: String,
    /// What it holds: a disk, always.
    kind: &'static str,
    /// The bytes of its image: `volume.img`'s size.
    capacity: u64,
    /// Its head's commit number: its latest commit's.
    committed: u64,
    /// The commit number of its latest commit uploaded, if its commits upload now.
    uploaded: Option<u64>,
    /// The fencing token of this host's placement of it: none for an ephemeral cell.
    placement_token: Option<u64>,
    /// Whether it is kept on this host's disk alone, never uploaded.
    ephemeral: bool,
    /// Who writes it on this host, if anyone does.
    writer: Writer,
    /// Whether a file of this mount has its image open to write.
    writable: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Writer {
    /// A file of this mount.
    ThisMount,
    /// A VM process, or the daemon's own process.
    Other,
    /// No one: it is closed.
    Nobody,
}
