// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The file system a cell lives in: a directory of the host's ([`HostDir`]), or of memory
//! ([`MemDir`](crate::MemDir)), which can simulate crashes.

use host_fs::OpenOptions;
use host_fs::OpenOptionsExt as _;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// A file of a cell.
pub trait File: Send + Sync + 'static {
    /// Reads `buf.len()` bytes at `offset`. Bytes past the file's end read as zeros.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;

    /// Writes `buf` at `offset`.
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;

    /// cladefs: has the host write the `len` bytes at `offset` back to its disk, written through
    /// its page cache, and waits for them; durable only once synced. A writer of a large file
    /// writes it back so, a piece at a time, as it writes, that the sync after has little left: a
    /// sync of a whole framed segment's data at once filled the disk's queue, which the syncs a
    /// daemon's turn makes its guests' commits durable with waited behind, up to a second under
    /// pgbench (GCE r728, TASK-165.9). A host that writes back as it pleases does nothing.
    fn write_back(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Ok(())
    }

    /// cladefs: has the host begin writing the `len` bytes at `offset` back to its disk, written
    /// through its page cache, waiting for none of it; durable only once synced. A file written
    /// as a guest writes, as the open segment's raw file is, is written back so behind its writes,
    /// that the disk writes as they come rather than all at once at the sync after (TASK-221). A
    /// host that writes back as it pleases does nothing.
    fn write_behind(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Ok(())
    }

    /// The file's size.
    fn size(&self) -> io::Result<u64>;

    /// Makes what was written to the file durable.
    fn sync(&self) -> io::Result<()>;

    /// cladefs: gives the `len` bytes at `offset`, whole blocks, back to the host's disk, keeping
    /// the file's size: they read as zeros from now on (doc-25, TASK-698.2). An ephemeral cell's
    /// kept segments give back so the runs of the extents freed in them, which nothing reads again.
    /// A file that can't refuses (`Unsupported`), giving nothing back.
    fn punch(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// cladefs: truncates the file in place to `len` bytes, preserving bytes in `0..len`
    /// (board 16208). A file that can't refuses (`Unsupported`).
    fn truncate(&self, _len: u64) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// cladefs: the bytes of the host's disk the file takes: its size, but for what [`File::punch`]
    /// gave back (doc-25, TASK-698.2), as its footprint counts it.
    fn allocated(&self) -> io::Result<u64> {
        self.size()
    }
}

/// cladefs: a file or directory a directory holds, as [`Dir::entries`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFile {
    /// Its path in the directory.
    pub path: String,
    /// Its length, in bytes: nothing, for a directory.
    pub len: u64,
    /// cladefs: the bytes of the host's disk it takes, but for what was given back
    /// ([`File::punch`]): nothing, for a directory (doc-25, TASK-698.2).
    pub allocated: u64,
    /// Its inode, which its every name shares: nothing, for a directory.
    pub inode: u64,
    /// Whether it is a directory.
    pub dir: bool,
}

/// The directory a cell lives in, with what the cell needs of its file system. Paths are
/// relative to it: a file's name, or a subdirectory's and a file's, joined by `/`. `""` is the
/// directory itself.
pub trait Dir: Send + Sync + 'static {
    type File: File;

    /// Creates the file at `path`, which must not exist, for reading and writing. `data` says
    /// whether it holds extents, whose reads and writes are block-aligned, and which the host may
    /// keep out of its page cache.
    fn create(&self, path: &str, data: bool) -> io::Result<Self::File>;

    /// Opens the file at `path` for reading and writing; `data` as for `create`.
    fn open(&self, path: &str, data: bool) -> io::Result<Self::File>;

    /// Removes the file at `path`.
    fn remove(&self, path: &str) -> io::Result<()>;

    /// cladefs: renames the file at `from` to `to`, which is not there, at once: in one directory,
    /// a crash leaves it at one or the other, as `sync_dir` makes durable (TASK-301); from one
    /// directory to another, its entry in each is durable once that directory is synced, so that a
    /// crash may leave it at both, or at neither (TASK-310). By default, unsupported.
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let _ = (from, to);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// cladefs: makes `to`, which is not there, another name of the file at `from`, which keeps its
    /// own (a hard link): `to`'s entry durable once its directory is synced. What a segment framed
    /// in place is put among framed ones by, its raw file then its framed file, the raw name going
    /// once its commits are durable (TASK-310). By default, unsupported: segments are framed in
    /// copies then.
    fn link(&self, from: &str, to: &str) -> io::Result<()> {
        let _ = (from, to);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// cladefs: writes `bytes` as the file at `path`, whole or not at all: a file written and
    /// synced beside it, renamed over any there, at once, as [`Dir::rename`] renames, so that a
    /// crash leaves the one there before or this, never neither, and this once its directory is
    /// synced (TASK-539.3). Failing, it changed nothing at `path`. What the records beside a cell's
    /// files are written by: its description, and cladefs's own, each synced so.
    fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()>;

    /// cladefs: temporary sibling path that [`Dir::replace`] creates and renames over `path`, if
    /// this directory stages replacements through a temporary file (`Some("{path}.new")` for
    /// [`DiskDir`]; `None` for in-memory directories that replace `path` directly without touching
    /// `{path}.new`; board 5448, review 469 #2970).
    fn replace_temp(&self, _path: &str) -> Option<String> {
        None
    }

    /// Creates the directory at `path`.
    fn create_dir(&self, path: &str) -> io::Result<()>;

    /// The names of the files in the directory at `path`.
    fn list(&self, path: &str) -> io::Result<Vec<String>>;

    /// cladefs: every file and directory it holds, at any depth, but itself: what a cell's
    /// footprint counts as its first opening begins ([`crate::footprint`], TASK-539.4). By
    /// default, unsupported.
    fn entries(&self) -> io::Result<Vec<DirFile>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Makes the directory's entries durable: the files created and removed in it.
    fn sync_dir(&self, path: &str) -> io::Result<()>;

    /// Makes everything synced durable, past any cache the host's storage keeps.
    fn barrier(&self) -> io::Result<()>;

    /// cladefs: whether its syncs are skipped now, its durability deferred by its maker
    /// ([`crate::defer_durability`], board 7420).
    fn defers(&self) -> bool {
        false
    }

    /// cladefs: whether it is whole in this process, unmade on the disk as its durability is
    /// deferred ([`crate::defer_durability`]).
    fn made_deferred(&self) -> bool {
        false
    }

    /// cladefs: makes it durable, its durability deferred ([`crate::defer_durability`]): what
    /// a cell's first flush and its close do first.
    fn settle(&self) -> io::Result<()> {
        Ok(())
    }

    /// Takes the directory, held while its cell is open, or opened or deleted, counted in the
    /// process. cladefs: no other process takes a cell's directory: one extent daemon owns a
    /// host's disks, locking each disk's root as it boots (cladefsd's `disks`), and what else
    /// works on a cell does so through it (the user, 2026-11-26, board 14305); each cell's flock
    /// went, and the descriptor its lock held. A directory no other process sees takes nothing.
    fn take(&self) -> io::Result<()> {
        Ok(())
    }

    /// Lets the directory go, once taken ([`Dir::take`]).
    fn let_go(&self) {}

    /// cladefs: claims the directory's cell for one cell open in this process: what refuses a
    /// second opening of it, or its deletion while open, at once, rather than wait for itself
    /// (TASK-165.7). One claimed by a cell closing it waits for, a while: a cell let go of in
    /// this process closes on whatever thread drops it last, its last commits made durable, which
    /// takes seconds on a busy disk, and an opening of it then is no second opening (TASK-648). A
    /// directory no other opening sees claims nothing.
    fn claim(&self) -> io::Result<()> {
        Ok(())
    }

    /// cladefs: says the cell claimed is closing ([`Dir::claim`]): an opening of it waits for its
    /// claim to go, rather than fail.
    fn closing(&self) {}

    /// cladefs: lets the claim go, once claimed ([`Dir::claim`]).
    fn unclaim(&self) {}

    /// cladefs: gives the file at `path` to `to`, by its path on the host's filesystem, which `to`
    /// takes it from, by a rename, or not: as a cell's file leaving it goes into the host's cache
    /// of objects (TASK-165.8). Returns whether `to` took it, which goes from the directory then,
    /// as a removal would take it; a directory not on the host's filesystem gives nothing.
    fn give(&self, path: &str, to: &mut dyn FnMut(&Path) -> io::Result<bool>) -> io::Result<bool> {
        let _ = (path, to);
        Ok(false)
    }

    /// cladefs: whether the cell may do I/O in the directory on threads of its own, alongside its
    /// callers': framing a closed segment off the commit that closed it (TASK-41), and syncing a
    /// flush's files at once (TASK-92.42). Without, its callers' threads do all of it, one
    /// operation at a time, in an order their calls alone decide: as a directory needs that fails
    /// from a number of operations on, as a crash would, at the same version each time it is run
    /// ([`MemDir::serial`](crate::MemDir::serial), TASK-79.79).
    fn concurrent(&self) -> bool {
        true
    }

    /// cladefs: the disk the directory is on, whose counters its cell's files charge and whose
    /// governor admits its writes against (doc-22): none for a directory no disk counts.
    fn disk(&self) -> Option<&Arc<bucket_cell::host_disk::HostDisk>> {
        None
    }

    /// cladefs: the footprint its cell's files are counted in, if they are ([`crate::Metered`]).
    fn footprint(&self) -> Option<&Arc<crate::footprint::Footprint>> {
        None
    }

    /// cladefs: the host context owning this directory's locks, page cache, footprints, and
    /// uploaders, if it is a host directory ([`HostDir`]).
    fn host(&self) -> Option<&Arc<crate::Host>> {
        None
    }

    /// cladefs: per-directory ephemeral read pins shared across all openings of the same cell
    /// directory so reopen recovery never punches a segment still pinned by an outstanding reader
    /// (board 15828, review 477 #3012).
    fn punch_pins(&self) -> Arc<crate::cell::PunchPins> {
        Arc::new(crate::cell::PunchPins::default())
    }
}

/// Maximum size of a cell's description (`store`) or small metadata file (board 9316).
pub const MAX_DESCRIPTION_BYTES: u64 = 64 << 10;

/// Maximum size of a WAL `start` (metadata + optional root) or replica `incarnation` file
/// (board 9316).
pub const MAX_START_BYTES: u64 = 1 << 20;

/// Maximum size of an ephemeral cell's `local-checkpoint` file (board 9316).
pub const MAX_LOCAL_CHECKPOINT_BYTES: u64 = 64 << 20;

/// Maximum size of a WAL or replica log file (board 9316).
pub const MAX_LOG_BYTES: u64 = 128 << 20;

/// Maximum size of a raw open-segment file read whole during recovery (board 9316).
pub const MAX_RAW_SEGMENT_BYTES: u64 = 1 << 30;

/// The whole of `file`, read as it is, refusing any file longer than `max` before allocating
/// (board 9316): a cell's file that holds no extents' data, whose reads need not be aligned.
pub(crate) fn read_file<F: File>(file: &F, max: u64) -> io::Result<Vec<u8>> {
    let size = file.size()?;
    if size > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file length {size} exceeds limit {max}"),
        ));
    }
    let len = usize::try_from(size).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("file length {size} overflows usize"))
    })?;
    let mut bytes = vec![0; len];
    file.read_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// Whether `err` says a file is not there.
pub(crate) fn not_found(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
}

/// A directory of the host's.
///
/// cladefs: every file of it bypasses the host's page cache (`O_DIRECT` on Linux, `F_NOCACHE` on
/// macOS), or is not opened: a file system that can't fails its openings (TASK-433.6). Its reads
/// and writes go by the blocks around them, from memory aligned to them (`bucket_cell::direct`), so
/// that no byte of a cell's is held in the host's page cache, a memory no budget of the process's
/// counts (TASK-433). Extents' files go through the process's page cache instead
/// ([`crate::pages`]): a write lands there and returns, the disk taking it later, coalesced, as the
/// host's page cache had it, a `WRITE` waiting for no disk, and what was written lately read back
/// from memory, as framings and commits copying extents read it (TASK-91.17, TASK-221, TASK-401);
/// and every opening of a file, by whatever name, shares its pages. A file removed drops its pages,
/// its dirty ones unwritten. Until TASK-433, they were written through the host's page cache, read
/// around it, and synced keeping the open segment's pages there (TASK-92.23). Syncing a file is
/// `fdatasync` on Linux, and a directory's entries `fsync`, each of which flushes the drive's cache
/// too. cladefs: on macOS each is an `F_BARRIERFSYNC`, which leaves the drive's cache to `barrier`,
/// an `F_FULLFSYNC`, but orders what it synced before what is written after (TASK-92.48). They were
/// std's `sync_data` and `sync_all`, each an `F_FULLFSYNC` there, which flushed the drive's cache
/// at every sync. Run interleaved, twenty runs of each, by their medians and quartiles,
/// cell-bench's `burst`, whose commit seals 640 extents in files of their own, flushed in 620 ms
/// (572-664 ms), and 175 ms since (168-209 ms), the host's load average 4.7-6.4; `durable`'s
/// commits of one in 9.8 ms (7.7-14.9 ms), and 4.1 ms since (3.6-5.2 ms), the load 6.7-18: measured
/// with `AT_ONCE`'s at those loads. The trade-off: a sync on macOS is durable as it returns against
/// the cell's process or the host's kernel crashing, as on Linux, but against the drive losing
/// power only once a barrier follows; and each point at which the cell says that what it wrote is
/// durable ends in one: a flush, a closing between commits, a cell's record, an index's first
/// checkpoint. A plain `fsync` would leave the order to the drive as well, so that a power loss
/// could keep a commit's record, synced after its data, without the data. macOS is a development
/// host: extent stores run on Linux.
///
/// cladefs: its changes counted, as it makes them, in its cell's footprint ([`crate::Metered`],
/// TASK-539.4).
pub type HostDir = crate::Metered<crate::CachedDir<DiskDir>>;

/// cladefs: a file of a [`HostDir`]: one of its extents' files, through the process's page cache,
/// or any other, read and written as it is ([`DiskFile`]); its writes counted.
pub type HostFile = crate::MeteredFile<crate::CachedFile<DiskFile>>;

impl HostDir {
    /// The directory at `path` on `host`, which exists, its extents' files through `host`'s page
    /// cache ([`crate::Host::pages`]). Its files are opened bypassing the host's page cache, or
    /// not at all: a file system that refuses to fails their openings (`InvalidInput`), never
    /// falling back to the host's cache, a second memory (TASK-433, TASK-433.6).
    /// cladefs: its changes counted in its cell's footprint on `host`.
    pub fn new_on(host: &Arc<crate::Host>, path: &Path) -> io::Result<Self> {
        Self::on_host(host, DiskDir::new_on(host, path)?, host.pages().clone())
    }

    /// The directory at `path` on the process's default host outside `madsim` ([`HostDir::new_on`]).
    #[cfg(not(madsim))]
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::new_on(crate::Host::process(), path)
    }

    /// `dir` on `host`, its extents' files through `cache`, its changes counted in its cell's
    /// footprint.
    pub fn on_host(
        host: &Arc<crate::Host>,
        dir: DiskDir,
        cache: Arc<crate::pages::PageCache>,
    ) -> io::Result<Self> {
        let footprint = crate::footprint::of_host_on(host, &dir.path, dir.id, &dir.disk)?;
        Self::over(crate::CachedDir::over(dir, cache), footprint)
    }

    /// `dir`, its extents' files through `cache`, its changes counted in its cell's footprint on
    /// `dir`'s host.
    pub fn on(dir: DiskDir, cache: Arc<crate::pages::PageCache>) -> io::Result<Self> {
        let host = Arc::clone(&dir.host);
        Self::on_host(&host, dir, cache)
    }

    /// The directory's path.
    pub fn path(&self) -> &Path {
        &self.under().under().path
    }
}

/// cladefs: a directory of the host's, its files bypassing the host's page cache: what a
/// [`HostDir`] holds its extents' files in a page cache of the process's over.
pub struct DiskDir {
    host: Arc<crate::Host>,
    path: PathBuf,
    /// The directory, open, for `barrier`.
    handle: Arc<host_fs::File>,
    /// The directory's device and inode, fixed for the life of `handle`.
    id: DirId,
    /// cladefs: the disk of its filesystem (doc-22).
    disk: Arc<bucket_cell::host_disk::HostDisk>,
    /// cladefs: its durability's deferral, if its maker defers it ([`crate::defer_durability`]).
    deferral: Option<Arc<crate::deferral::Deferral>>,
    /// Per-directory mutex (shared across all openings of `id` on `host`) serializing
    /// [`DiskDir::replace`] so separate handles cannot collide on `{path}.new` (review 469 #2968,
    /// review 470 #2973). Wrapped in `Option` so [`DiskDir::drop`] can drop the handle's `Arc`
    /// while holding `host.dirs.replacing` (review 498 #3123).
    replacing: Option<Arc<Mutex<()>>>,
}

impl DiskDir {
    /// The directory at `path` on `host`, which exists.
    pub fn new_on(host: &Arc<crate::Host>, path: &Path) -> io::Result<Self> {
        use host_fs::MetadataExt as _;
        let handle = Arc::new(host_fs::File::open(path)?);
        let metadata = handle.metadata()?;
        let id = (metadata.dev(), metadata.ino());
        let disk = bucket_cell::host_disk::HostDisk::of_on(host.bucket(), path)?;
        let deferral = crate::deferral::of_on(host, path);
        let replacing = host.dirs.replace_lock(id);
        Ok(Self {
            host: Arc::clone(host),
            path: path.to_owned(),
            handle,
            id,
            disk,
            deferral,
            replacing: Some(replacing),
        })
    }

    /// The directory at `path` on the process's default host outside `madsim`
    /// ([`DiskDir::new_on`]).
    #[cfg(not(madsim))]
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::new_on(crate::Host::process(), path)
    }

    /// cladefs: a rename of a file in it, in flight until what is returned goes, if its
    /// durability is deferred: begun once no settling is, and waited for by the next
    /// ([`crate::defer_durability`]).
    fn renaming(&self) -> Option<crate::deferral::Renaming<'_>> {
        self.deferral.as_ref().map(|deferral| deferral.renaming())
    }

    /// cladefs: whether a sync of its, or of a file of its, is skipped now
    /// ([`crate::defer_durability`]).
    fn skips(deferral: &Option<Arc<crate::deferral::Deferral>>) -> bool {
        deferral.as_ref().is_some_and(|deferral| deferral.skips())
    }

    /// `file`, opened at `path`, bypassing the host's page cache, or refused, naming it, if its
    /// file system refuses that (`InvalidInput`, [`bucket_cell::direct::bypass`]).
    fn file(&self, path: &str, file: host_fs::File) -> io::Result<DiskFile> {
        use host_fs::MetadataExt as _;
        bucket_cell::direct::bypass(&file, &self.path.join(path))?;
        let meta = file.metadata()?;
        let inode = (meta.dev(), meta.ino());
        let tail = self.host.dirs.file_tail(inode);
        Ok(DiskFile {
            host: Arc::clone(&self.host),
            inode,
            file,
            tail: Some(tail),
            deferral: self.deferral.clone(),
        })
    }
}

impl Drop for DiskDir {
    fn drop(&mut self) {
        // Drop this handle's `Arc<Mutex<()>>` while holding `host.dirs.replacing` so concurrent
        // closes of the last two handles cannot both observe `strong_count == 2` and leave a dead
        // weak entry behind (board 7078, review 498 #3123).
        let mut replacing =
            self.host.dirs.replacing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lock) = self.replacing.take() {
            let ptr = Arc::as_ptr(&lock);
            drop(lock);
            if replacing
                .get(&self.id)
                .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), ptr) && weak.strong_count() == 0)
            {
                replacing.remove(&self.id);
            }
        }
    }
}

impl Dir for DiskDir {
    type File = DiskFile;

    fn create(&self, path: &str, _data: bool) -> io::Result<DiskFile> {
        let full = self.path.join(path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&full)?;
        match self.file(path, file) {
            Ok(file) => Ok(file),
            Err(err) => {
                // Remove the empty inode we exclusively created if direct-I/O setup fails so
                // `create` / `replace` never leaks an orphan file (review 470 #2975).
                let _ = host_fs::remove_file(&full);
                Err(err)
            }
        }
    }

    fn open(&self, path: &str, _data: bool) -> io::Result<DiskFile> {
        let full = self.path.join(path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&full)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", full.display()),
            ));
        }
        self.file(path, file)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        host_fs::remove_file(self.path.join(path))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let _renaming = self.renaming();
        fail::fail_point!("dir::renaming");
        host_fs::rename(self.path.join(from), self.path.join(to))
    }

    fn link(&self, from: &str, to: &str) -> io::Result<()> {
        let _renaming = self.renaming();
        host_fs::hard_link(self.path.join(from), self.path.join(to))
    }

    fn entries(&self) -> io::Result<Vec<DirFile>> {
        use host_fs::MetadataExt as _;
        let mut found = Vec::new();
        let mut dirs = vec![String::new()];
        while let Some(dir) = dirs.pop() {
            for entry in host_fs::read_dir(self.path.join(&dir))? {
                let entry = entry?;
                let name = entry.file_name().into_string().map_err(|name| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("{name:?} isn't UTF-8"))
                })?;
                let path = if dir.is_empty() { name } else { format!("{dir}/{name}") };
                let metadata = entry.metadata()?;
                if metadata.is_dir() {
                    dirs.push(path.clone());
                    found.push(DirFile { path, len: 0, allocated: 0, inode: 0, dir: true });
                } else {
                    let (len, inode) = (metadata.len(), metadata.ino());
                    let allocated = metadata.blocks() * 512;
                    found.push(DirFile { path, len, allocated, inode, dir: false });
                }
            }
        }
        Ok(found)
    }

    fn replace_temp(&self, path: &str) -> Option<String> {
        Some(format!("{path}.new"))
    }

    fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let _replacing = self.replacing.as_ref().expect("DiskDir alive").lock().unwrap();
        let new = format!("{path}.new");
        // One a write that stopped left.
        match host_fs::remove_file(self.path.join(&new)) {
            Err(err) if !not_found(&err) => return Err(err),
            _ => {}
        }
        // Only clean up `&new` after `create` succeeds so an `AlreadyExists` error from another
        // concurrent handle can never unlink that writer's temporary file (review 469 #2968).
        let file = self.create(&new, false)?;
        let replaced = (|| -> io::Result<()> {
            file.write_at(bytes, 0)?;
            file.sync()?;
            let _renaming = self.renaming();
            host_fs::rename(self.path.join(&new), self.path.join(path))
        })();
        if replaced.is_err() {
            // Remove the temporary `{path}.new` on write/sync/rename failure so it does not leak
            // uncounted disk space (board 5448).
            let _ = host_fs::remove_file(self.path.join(&new));
        }
        replaced
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        host_fs::create_dir(self.path.join(path))
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in host_fs::read_dir(self.path.join(path))? {
            let name = entry?.file_name();
            names.push(name.into_string().map_err(|name| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{name:?} isn't UTF-8"))
            })?);
        }
        Ok(names)
    }

    fn give(&self, path: &str, to: &mut dyn FnMut(&Path) -> io::Result<bool>) -> io::Result<bool> {
        to(&self.path.join(path))
    }

    fn sync_dir(&self, path: &str) -> io::Result<()> {
        if Self::skips(&self.deferral) {
            return Ok(());
        }
        let dir = host_fs::File::open(self.path.join(path))?;
        #[cfg(target_os = "macos")]
        {
            host_fs::sync_with(&dir, &[libc::F_BARRIERFSYNC, libc::F_FULLFSYNC])
        }
        #[cfg(not(target_os = "macos"))]
        {
            dir.sync_all()
        }
    }

    /// Takes the directory, counted, each `HostDir` of it taking it once: what is taken in this
    /// process another opening of it here shares, as a cell's uploader stopping, which holds it
    /// ([`LocalCell::hold_dir`](crate::LocalCell::hold_dir)), and its cell's next opening do;
    /// which cell is open here, its claim says ([`Dir::claim`], TASK-165.7). No other process's
    /// taking is waited for: none takes it (see [`Dir::take`]).
    fn take(&self) -> io::Result<()> {
        self.host.dirs.take_id(self.id);
        Ok(())
    }

    fn let_go(&self) {
        self.host.dirs.let_go_id(self.id);
    }

    fn claim(&self) -> io::Result<()> {
        self.host.dirs.claim_id(self.id)
    }

    fn closing(&self) {
        if let Some(closing) = self.host.dirs.claimed.lock().unwrap().get_mut(&self.id) {
            *closing = true;
        }
    }

    fn unclaim(&self) {
        self.host.dirs.unclaim_id(self.id);
    }

    fn barrier(&self) -> io::Result<()> {
        if Self::skips(&self.deferral) {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            host_fs::sync_with(&self.handle, &[libc::F_FULLFSYNC])
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = &self.handle;
            Ok(())
        }
    }

    fn defers(&self) -> bool {
        Self::skips(&self.deferral)
    }

    fn made_deferred(&self) -> bool {
        self.deferral.as_ref().is_some_and(|deferral| deferral.made())
    }

    fn settle(&self) -> io::Result<()> {
        self.deferral.as_ref().map_or(Ok(()), |deferral| deferral.settle())
    }

    fn disk(&self) -> Option<&Arc<bucket_cell::host_disk::HostDisk>> {
        Some(&self.disk)
    }

    fn host(&self) -> Option<&Arc<crate::Host>> {
        Some(&self.host)
    }

    fn punch_pins(&self) -> Arc<crate::cell::PunchPins> {
        self.host.dirs.punch_pins(self.id)
    }
}

/// cladefs: per-host table of taken directory locks and open/closing cell claims, owned by
/// [`crate::Host`].
pub(crate) struct Locks {
    /// The directories this host has taken ([`Dir::take`]), by their devices and inodes: how
    /// many takings of each.
    taken: Mutex<BTreeMap<DirId, usize>>,
    /// The directories whose cells this host has open ([`Dir::claim`]), and whether closing.
    claimed: Mutex<BTreeMap<DirId, bool>>,
    /// Woken as a claim goes ([`Dir::unclaim`]), for openings waiting for a cell closing.
    unclaimed: std::sync::Condvar,
    /// Said as a claim goes ([`Dir::unclaim`]), for async waits ([`closed_on`]).
    unclaimed_event: event_listener::Event,
    /// Per-directory mutexes serializing [`DiskDir::replace`] across all openings of a directory
    /// on this host (review 470 #2973).
    replacing: Mutex<BTreeMap<DirId, std::sync::Weak<Mutex<()>>>>,
    /// Per-directory ephemeral read pins shared across openings of a directory on this host so
    /// recovery after reopen never punches a segment still held by an active reader or
    /// [`crate::LocatedParts`] (board 15828, review 477 #3012).
    punch_pins: Mutex<BTreeMap<DirId, std::sync::Weak<crate::cell::PunchPins>>>,
    /// Per-inode direct-I/O tail cache and write/truncate serializer shared across all sibling
    /// [`DiskFile`] handles to the same `(dev, ino)` on this host (review 702 #4358, review 705
    /// #4378).
    file_tails: Mutex<BTreeMap<DirId, std::sync::Weak<Mutex<bucket_cell::direct::Tail>>>>,
}

impl Locks {
    pub(crate) fn new() -> Self {
        Self {
            taken: Mutex::new(BTreeMap::new()),
            claimed: Mutex::new(BTreeMap::new()),
            unclaimed: std::sync::Condvar::new(),
            unclaimed_event: event_listener::Event::new(),
            replacing: Mutex::new(BTreeMap::new()),
            punch_pins: Mutex::new(BTreeMap::new()),
            file_tails: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn file_tail(&self, id: DirId) -> Arc<Mutex<bucket_cell::direct::Tail>> {
        let mut tails = self.file_tails.lock().unwrap();
        if let Some(tail) = tails.get(&id).and_then(std::sync::Weak::upgrade) {
            return tail;
        }
        tails.retain(|_, weak| weak.strong_count() > 0);
        let tail = Arc::new(Mutex::new(bucket_cell::direct::Tail::default()));
        tails.insert(id, Arc::downgrade(&tail));
        tail
    }

    pub(crate) fn punch_pins(&self, id: DirId) -> Arc<crate::cell::PunchPins> {
        let mut pins = self.punch_pins.lock().unwrap();
        if let Some(existing) = pins.get(&id).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        pins.retain(|_, weak| weak.strong_count() > 0);
        let created = Arc::new(crate::cell::PunchPins::default());
        pins.insert(id, Arc::downgrade(&created));
        created
    }

    pub(crate) fn replace_lock(&self, id: DirId) -> Arc<Mutex<()>> {
        let mut replacing = self.replacing.lock().unwrap();
        if let Some(lock) = replacing.get(&id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        replacing.retain(|_, weak| weak.strong_count() > 0);
        let lock = Arc::new(Mutex::new(()));
        replacing.insert(id, Arc::downgrade(&lock));
        lock
    }

    pub(crate) fn take_id(&self, id: DirId) {
        *self.taken.lock().unwrap().entry(id).or_default() += 1;
    }

    pub(crate) fn let_go_id(&self, id: DirId) {
        let mut taken = self.taken.lock().unwrap();
        let Some(count) = taken.get_mut(&id) else { return };
        *count -= 1;
        if *count == 0 {
            taken.remove(&id);
        }
    }

    pub(crate) fn claim_id(&self, id: DirId) -> io::Result<()> {
        let mut claimed = closed_in(self, self.claimed.lock().unwrap(), id)?;
        if claimed.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "this process has the cell open",
            ));
        }
        claimed.insert(id, false);
        Ok(())
    }

    pub(crate) fn unclaim_id(&self, id: DirId) {
        self.claimed.lock().unwrap().remove(&id);
        self.unclaimed.notify_all();
        self.unclaimed_event.notify(usize::MAX);
    }
}

/// cladefs: `claimed`, `locks.claimed` locked, once no cell of the directory `id` is closing on
/// this host, which it waits for a while ([`CLOSING_WAIT`]): `WouldBlock` if one still is.
fn closed_in<'a>(
    locks: &'a Locks,
    mut claimed: std::sync::MutexGuard<'a, BTreeMap<DirId, bool>>,
    id: DirId,
) -> io::Result<std::sync::MutexGuard<'a, BTreeMap<DirId, bool>>> {
    let deadline = std::time::Instant::now() + CLOSING_WAIT;
    while claimed.get(&id) == Some(&true) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "this process is still closing the cell",
            ));
        }
        fail::fail_point!("dir::claim_waits");
        // cladefs: never under madsim, where an opening of a cell waits for its close first,
        // holding no thread ([`closed_on`]), then claims it, awaiting nothing between (doc-24,
        // TASK-685.3). The wait stays for what claims from a thread of its own, an outermost
        // entry's (board 2946): the sync openings, `LocalCell::recover` and what opens over it,
        // which tests and tools call as they are, have no `closed` to await first; and off madsim
        // a cell another thread begins closing between an opening's `closed` and its claim is
        // waited for here, rather than refused as one open.
        crate::blocks!("an opening, waiting for a cell of its directory closing in the process");
        claimed = locks.unclaimed.wait_timeout(claimed, left).unwrap().0;
    }
    Ok(claimed)
}

async fn wait_dir_claim_on(
    host: &crate::Host,
    path: &Path,
    still_claimed: impl Fn(Option<&bool>) -> bool,
    timeout_msg: &'static str,
) -> io::Result<()> {
    use host_fs::MetadataExt as _;
    let metadata = match crate::upload::blocking(|| host_fs::metadata(path)) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let id = (metadata.dev(), metadata.ino());
    let wait = async {
        loop {
            let notified = host.dirs.unclaimed_event.listen();
            if !still_claimed(host.dirs.claimed.lock().unwrap().get(&id)) {
                return;
            }
            fail::fail_point!("dir::claim_waits");
            notified.await;
        }
    };
    tokio::time::timeout(CLOSING_WAIT, wait)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, timeout_msg))
}

/// cladefs: returns once no cell of the directory at `path` is closing on `host`, waiting
/// for one that is a while, as an opening of it does ([`Dir::claim`]), holding no thread:
/// `WouldBlock` if it still is. What reads in the bucket what a cell's close uploads, a fork of a
/// version its closing cell made, say, waits for the close so (TASK-644); and an opening of the
/// cell, first, so that its claim finds none closing (doc-24). Nothing at `path`, nothing closes
/// there.
pub async fn closed_on(host: &crate::Host, path: &Path) -> io::Result<()> {
    wait_dir_claim_on(
        host,
        path,
        |entry| entry == Some(&true),
        "this process is still closing the cell",
    )
    .await
}

/// cladefs: returns once no cell of the directory at `path` is claimed on `host` (neither open nor
/// closing), waiting up to [`CLOSING_WAIT`] for any in-flight close to release its directory claim
/// (board 11530): closes the window between `Arc::into_inner` dropping the handle and
/// `LocalCell::close` calling `closing()`. Nothing at `path`, nothing claimed there.
pub async fn unclaimed_on(host: &crate::Host, path: &Path) -> io::Result<()> {
    wait_dir_claim_on(host, path, |entry| entry.is_some(), "this process still holds the cell")
        .await
}

/// cladefs: [`closed_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub async fn closed(path: &Path) -> io::Result<()> {
    closed_on(crate::Host::process(), path).await
}

/// Delegates pass-through [`Dir`] methods to `self.shared.dir` in directory wrappers (`CachedDir`,
/// `MeteredDir`).
macro_rules! delegate_dir_passthrough {
    () => {
        fn sync_dir(&self, path: &str) -> io::Result<()> {
            self.shared.dir.sync_dir(path)
        }

        fn barrier(&self) -> io::Result<()> {
            self.shared.dir.barrier()
        }

        fn defers(&self) -> bool {
            self.shared.dir.defers()
        }

        fn made_deferred(&self) -> bool {
            self.shared.dir.made_deferred()
        }

        fn settle(&self) -> io::Result<()> {
            self.shared.dir.settle()
        }

        fn claim(&self) -> io::Result<()> {
            self.shared.dir.claim()
        }

        fn closing(&self) {
            self.shared.dir.closing()
        }

        fn unclaim(&self) {
            self.shared.dir.unclaim()
        }

        fn replace_temp(&self, path: &str) -> Option<String> {
            self.shared.dir.replace_temp(path)
        }
    };
}

pub(crate) use delegate_dir_passthrough;

/// cladefs: how long an opening waits for a cell of its directory closing in this process
/// (TASK-648): a close makes its last commits durable, seconds on a busy disk.
const CLOSING_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// A directory's device and inode, which name it however a path names it.
type DirId = (u64, u64);

/// cladefs: a file of the host's disk, bypassing its page cache ([`DiskDir`]): read and written by
/// the blocks around what is asked, from memory aligned to them, the block ending the last write
/// held, so that an append, a log's, reads nothing back (`bucket_cell::direct`, TASK-433).
/// Sibling handles to the same inode share one per-inode `tail` mutex so overlapping writes and
/// truncates stay strictly serialized (review 705 #4378).
pub struct DiskFile {
    host: Arc<crate::Host>,
    inode: DirId,
    file: host_fs::File,
    tail: Option<Arc<Mutex<bucket_cell::direct::Tail>>>,
    /// cladefs: its directory's durability's deferral, if its maker defers it
    /// ([`crate::defer_durability`]).
    deferral: Option<Arc<crate::deferral::Deferral>>,
}

impl DiskFile {
    fn tail_lock(&self) -> std::sync::MutexGuard<'_, bucket_cell::direct::Tail> {
        self.tail.as_ref().expect("DiskFile alive").lock().unwrap()
    }
}

impl Drop for DiskFile {
    fn drop(&mut self) {
        let mut tails =
            self.host.dirs.file_tails.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tail) = self.tail.take() {
            let ptr = Arc::as_ptr(&tail);
            drop(tail);
            if tails
                .get(&self.inode)
                .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), ptr) && weak.strong_count() == 0)
            {
                tails.remove(&self.inode);
            }
        }
    }
}

impl HostFile {
    /// cladefs: the host's file under the page cache and the counting: for tests that refuse its
    /// descriptor's system calls.
    pub fn host_file(&self) -> &host_fs::File {
        &self.under().under().file
    }
}

impl File for DiskFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        bucket_cell::direct::read_at(&self.file, buf, offset)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        let mut tail = self.tail_lock();
        bucket_cell::direct::write_at(&self.file, &mut tail, buf, offset)
    }

    /// Taken as no write is in flight: a write of part of a block writes it whole, the file cut
    /// back after, which a size taken between would see past the file's end.
    fn size(&self) -> io::Result<u64> {
        let _writes = self.tail_lock();
        Ok(self.file.metadata()?.len())
    }

    fn sync(&self) -> io::Result<()> {
        if DiskDir::skips(&self.deferral) {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            host_fs::sync_with(&self.file, &[libc::F_BARRIERFSYNC, libc::F_FULLFSYNC])
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.file.sync_data()
        }
    }

    /// Held as no write is in flight, as [`DiskFile::size`] is: clears the shared per-inode
    /// direct-I/O tail cache atomically under `tail_lock` before punching so sibling handles
    /// cannot restore pre-punch bytes during a partial-block write (review 713).
    fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
        let mut tail = self.tail_lock();
        tail.clear();
        host_fs::punch_hole(&self.file, offset, len)
    }

    /// Serialized per-inode with all sibling [`DiskFile`] writes, clearing the shared direct-I/O
    /// tail cache atomically with `set_len` so neither concurrent nor subsequent sibling writes
    /// can resurrect truncated bytes (board 16208, review 702 #4358, review 705 #4378).
    fn truncate(&self, len: u64) -> io::Result<()> {
        let mut tail = self.tail_lock();
        tail.clear();
        self.file.set_len(len)
    }

    fn allocated(&self) -> io::Result<u64> {
        use host_fs::MetadataExt as _;
        let _writes = self.tail_lock();
        Ok(self.file.metadata()?.blocks() * 512)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Board 7078 & review 498 #3123: dropping the last `DiskDir` for a directory immediately
    /// removes its entry from `host.dirs.replacing` while keeping it alive as long as another
    /// handle remains open, including when the last two handles drop concurrently.
    #[test]
    fn disk_dir_drop_clears_replacing_entry() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(crate::Host::new());
        let first = DiskDir::new_on(&host, dir.path()).unwrap();
        let id = first.id;
        let second = DiskDir::new_on(&host, dir.path()).unwrap();
        assert!(Arc::ptr_eq(first.replacing.as_ref().unwrap(), second.replacing.as_ref().unwrap()));
        assert!(host.dirs.replacing.lock().unwrap().contains_key(&id));
        drop(first);
        assert!(
            host.dirs.replacing.lock().unwrap().contains_key(&id),
            "replacing entry must stay while second handle is open"
        );
        drop(second);
        assert!(
            !host.dirs.replacing.lock().unwrap().contains_key(&id),
            "replacing entry must be cleared when last handle drops"
        );

        // Concurrent drop of the last two handles must never leave a dead weak entry behind.
        for round in 0..200 {
            let a = DiskDir::new_on(&host, dir.path()).unwrap();
            let b = DiskDir::new_on(&host, dir.path()).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let b2 = Arc::clone(&barrier);
            let t = std::thread::spawn(move || {
                b2.wait();
                drop(b);
            });
            barrier.wait();
            drop(a);
            t.join().unwrap();
            assert!(
                !host.dirs.replacing.lock().unwrap().contains_key(&id),
                "concurrent last-two drops left dead replacing entry on round {round}"
            );
        }
    }

    /// Review 702 #4358: truncating via one raw `DiskFile` handle must invalidate cached tail
    /// blocks on sibling raw handles so a later write past the new EOF leaves the gap zeroed.
    #[test]
    fn sibling_raw_handle_does_not_resurrect_truncated_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(crate::Host::new());
        let disk = DiskDir::new_on(&host, dir.path()).unwrap();
        let f1 = disk.create("raw", false).unwrap();
        let f2 = disk.open("raw", false).unwrap();
        f1.write_at(&vec![0xAA; 1000], 0).unwrap();
        f2.truncate(100).unwrap();
        f1.write_at(&[0xBB; 16], 200).unwrap();
        let mut got = vec![0u8; 216];
        f1.read_at(&mut got, 0).unwrap();
        assert_eq!(&got[..100], &vec![0xAA; 100][..]);
        assert_eq!(
            &got[100..200],
            &vec![0u8; 100][..],
            "gap 100..200 must stay zero after truncate"
        );
        assert_eq!(&got[200..216], &[0xBB; 16][..]);

        // Review 705 #4378: overlapping write_at and truncate across sibling handles share the
        // same per-inode tail mutex, so neither concurrent nor later writes can resurrect bytes
        // from the truncated region, and dropping all handles cleans up `file_tails`.
        let inode = f1.inode;
        assert!(Arc::ptr_eq(f1.tail.as_ref().unwrap(), f2.tail.as_ref().unwrap()));
        let f1 = Arc::new(f1);
        let f2 = Arc::new(f2);
        for _ in 0..64 {
            f1.write_at(&vec![0xCC; 1000], 0).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let b = Arc::clone(&barrier);
            let h1 = Arc::clone(&f1);
            let h2 = Arc::clone(&f2);
            let t = std::thread::spawn(move || {
                b.wait();
                h2.truncate(100).unwrap();
            });
            barrier.wait();
            h1.write_at(&[0xDD; 16], 200).unwrap();
            t.join().unwrap();
            let sz = f1.size().unwrap();
            assert!(sz == 100 || sz == 216, "unexpected serialized size {sz}");
            if sz == 216 {
                let mut check = vec![0u8; 216];
                f1.read_at(&mut check, 0).unwrap();
                assert_eq!(&check[200..216], &[0xDD; 16][..]);
                // Either write ran before truncate (impossible if sz==216) or write ran strictly
                // after truncate, in which case 100..200 must be zeroed.
                assert_eq!(
                    &check[100..200],
                    &vec![0u8; 100][..],
                    "concurrent sibling write_at/truncate resurrected truncated bytes"
                );
            }
        }
        drop(f1);
        drop(f2);
        assert!(
            !host.dirs.file_tails.lock().unwrap().contains_key(&inode),
            "file_tails entry must be cleared when last DiskFile drops"
        );

        // Review 713: punching a hole via one handle must clear the shared cached tail block so a
        // subsequent partial-block write does not resurrect pre-punch bytes.
        let p1 = disk.create("punched", false).unwrap();
        let p2 = disk.open("punched", false).unwrap();
        p1.write_at(&vec![0xEE; 1000], 0).unwrap();
        // Best-effort punch (only assert when the backing FS supports hole punching on block 0).
        if p2.punch(0, 4096).is_ok() {
            p1.write_at(&[0x55; 16], 200).unwrap();
            let mut got = vec![0u8; 1000];
            p1.read_at(&mut got, 0).unwrap();
            assert_eq!(
                &got[..200],
                &vec![0u8; 200][..],
                "pre-punch bytes 0..200 must stay zero after sibling punch + write"
            );
            assert_eq!(&got[200..216], &[0x55; 16][..]);
        }
    }
}
