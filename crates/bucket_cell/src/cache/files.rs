// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Part cache directories, sparse files and superseding markers.

use super::*;

/// Where the cache keeps its files under the directory it is given.
pub(super) const FILES: &str = "cladefs-parts";

/// cladefs: where, under the directory it is given, the cells at versions its host opens of its
/// own are (legacy cleanup).
pub(super) const VERSIONS: &str = "cladefs-versions";

/// cladefs: where, under the directory it is given, a shard marks each key it adopted an object at
/// while other shards held earlier copies of it, an empty file named for the key in hex, until
/// every such copy's file is gone. Their removal is put off on an offline disk, or fails; the
/// marker, written before the adoption, makes the next opening drop them rather than find them
/// again beside the adopted object (board 14755). A marker found makes every other shard's copy of
/// its key go: one left stale costs a refetch, never a superseded object served.
pub(super) const SUPERSEDING: &str = "cladefs-superseding";

/// The name of the marker of `key` in [`SUPERSEDING`]: its bytes in hex, keys holding `/`.
pub(super) fn marker_name(key: &str) -> String {
    key.bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// The key a marker's name, [`marker_name`]'s, is of, if it is one: a name that isn't hex, nor a
/// key's UTF-8, is no marker's, which its caller removes.
pub(super) fn marker_key(name: &str) -> Option<String> {
    if name.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(name.len() / 2);
    for at in (0..name.len()).step_by(2) {
        let Ok(byte) = u8::from_str_radix(name.get(at..at + 2)?, 16) else { return None };
        bytes.push(byte);
    }
    let Ok(key) = String::from_utf8(bytes) else { return None };
    Some(key)
}

/// The blocks of the filesystems the cache's files are on, as the parts in them are aligned to:
/// what punching a hole frees whole, and all macOS punches ([`punch`]).
#[cfg(target_os = "macos")]
pub(super) const BLOCK: u64 = extent_frame::ALIGN;

/// Persistent disk-ID file stored at the root of each part-cache shard (beside `cladefs-parts/`
/// and `cladefs-versions/`), keeping rendezvous hashing stable across path reorderings.
pub(super) const DISK_ID: &str = ".disk-id";

/// Probe file written/read/removed when probing a `Suspect`/`Offline`/`Returning` shard.
pub(super) const PROBE_FILE: &str = ".health-probe";

/// Reads or creates a persistent non-zero random disk ID in `<root>/.disk-id`.
///
/// The part cache is rebuildable (`doc-28`), so a missing, torn/non-UTF-8, or invalid `.disk-id`
/// regenerates a fresh ID instead of failing daemon boot (board 12102), while real I/O errors
/// (such as `EIO` or `EACCES`) are still propagated.
pub(super) async fn load_or_create_disk_id(root: &Path) -> io::Result<u64> {
    let path = root.join(DISK_ID);
    match aio::read(&path).await {
        Ok(bytes) => {
            if let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(id) = text.trim().parse::<u64>()
                && id != 0
            {
                return Ok(id);
            }
            log::warn!(
                "cladefs: corrupt part-cache disk id at {} ({} bytes); regenerating",
                path.display(),
                bytes.len()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    #[cfg(madsim)]
    let id = {
        // Deterministic per shard path under madsim so determinism checks replay identical JBOD
        // placement across runs without drawing from process-local `rand::thread_rng()`.
        let digest = Sha256::digest(root.to_string_lossy().as_bytes());
        u64::from_le_bytes(digest[..8].try_into().expect("sha256 has 32 bytes")) | 1
    };
    #[cfg(not(madsim))]
    let id = rand::random::<u64>() | 1;
    let tmp = root.join(".disk-id.new");
    let content = format!("{id}\n");
    {
        let file =
            aio::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp).await?;
        file.write_all_at(content.as_bytes(), 0).await?;
        file.sync_all().await?;
    }
    aio::rename(&tmp, &path).await?;
    aio::sync_dir(root).await?;
    Ok(id)
}

/// Locks the directory `dir`, as a cache that has it does: fails if another has. cladefs: a
/// process's lock, which its death lets go, a simulated host's too (`host_fs::aio::Flock`).
pub(super) async fn lock(dir: &Path) -> io::Result<aio::Flock> {
    match aio::Flock::try_lock(File::open(dir).await?).await {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            let held = format!("{}: another cache has it", dir.display());
            Err(io::Error::new(io::ErrorKind::WouldBlock, held))
        }
        locked => locked,
    }
}

/// An object a file of the cache holds: where its parts are stored, as its tail, checked against
/// its CRCs, says; those the file holds data for, not holes, unread, their CRCs checked as each is
/// read ([`Cache::part`]); and when it was written last.
#[derive(Debug)]
pub(super) struct Found {
    pub(super) parts: Parts,
    pub(super) kept: Vec<u64>,
    pub(super) modified: SystemTime,
}

impl Found {
    /// The bytes of its tail and of the parts it holds.
    pub(super) fn bytes(&self) -> u64 {
        let tail = self.parts.frame.tail();
        let parts = self.kept.iter().map(|&part| self.parts.stored[part as usize].len);
        tail.end - tail.start + parts.sum::<u64>()
    }
}

/// cladefs: the file at `path`, opened to read, and to write if `write`, bypassing the host's page
/// cache ([`crate::direct::aio::bypass`], TASK-433.4), or failing if its file system can't
/// (TASK-433.6).
pub(super) async fn opened(path: &Path, write: bool) -> io::Result<File> {
    let file = aio::OpenOptions::new().read(true).write(write).open(path).await?;
    // A directory where an object's file was is none, as a read of it would say, rather than
    // what bypassing the cache on it says (EPERM on macOS).
    if file.metadata().await?.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    crate::direct::aio::bypass(&file, path).await?;
    Ok(file)
}

/// The ranges of `file`, of `size` bytes, that hold data, not holes, as `SEEK_DATA` and
/// `SEEK_HOLE` find them: all of it, on a filesystem that finds no holes.
pub(super) async fn data(file: &File, size: u64) -> io::Result<Vec<Range<u64>>> {
    file.data_ranges(size).await
}

/// cladefs: the filesystem `dir` is on, checked once, as the cache opens: that its files bypass
/// the host's page cache, or the cache fails to open, naming `dir` (TASK-433.6).
pub(super) async fn bypassed(dir: &Path) -> io::Result<()> {
    let path = dir.join(".bypass");
    let mut options = aio::OpenOptions::new();
    let file = options.create(true).truncate(true).read(true).write(true).open(&path).await?;
    let bypassed = crate::direct::aio::bypass(&file, dir).await;
    aio::remove_file(&path).await?;
    bypassed
}

/// Whether `range` is within one of `data`, ranges in order.
pub(super) fn holds(data: &[Range<u64>], range: Range<u64>) -> bool {
    let after = data.partition_point(|data| data.start <= range.start);
    after > 0 && data[after - 1].end >= range.end
}

/// What changes the cache makes to its files: each a step of [`Files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Change {
    /// An object's file made, as long as it ever is not yet.
    Create,
    /// Made as long as its object.
    Resize,
    /// Bytes written to it.
    Write,
    Punch,
    Remove,
    /// A file adopted.
    Rename,
}

/// Number of per-key lock stripes serializing `O_DIRECT` block-level read-modify-write / `set_len`
/// and hole-punching against concurrent fills and reads on the same cached object file (board
/// 16703).
pub(super) const FILE_IO_LOCK_STRIPES: usize = 64;

pub(super) fn new_file_io_locks() -> Box<[AsyncRwLock<()>; FILE_IO_LOCK_STRIPES]> {
    Box::new(std::array::from_fn(|_| AsyncRwLock::new(())))
}

/// The cache's files, under its directory, each its object's at its key: every change the cache
/// makes to them is one of these, which the crash tests cut, as a crash would, at each.
#[derive(Debug)]
pub(super) struct Files {
    pub(super) dir: PathBuf,
    /// cladefs: its filesystem's disk (doc-22), replaced when an offline-at-boot shard initializes
    /// (board 15027).
    pub(super) disk: Mutex<Arc<HostDisk>>,
    /// Serializes parent directory creation (`create_dir_all` + `open`/`rename`) against
    /// `prune_empty_parents` (`rmdir`) so concurrent fills and evictions under the same parent
    /// directory never race into `NotFound` (board 16449). Leaf lock: never acquire `Shard::kept`,
    /// `Files::disk`, or perform data/fsync I/O while held.
    pub(super) parent_dirs: AsyncMutex<()>,
    /// Per-key leaf locks serializing `direct::aio::write_at` / `punch` (exclusive) against other
    /// writers and `direct::aio::read_at` / `read_at_with` (shared) on the same cached object file
    /// (board 16703): compressed parts share 4 KiB `DIRECT_BLOCK`s and unaligned writes perform
    /// read-modify-write plus transient `i_size` extension before `set_len`. Leaf lock: never
    /// acquire `Shard::kept`, `Files::parent_dirs`, `Files::disk`, or `Cache::marker_locks` while
    /// held.
    pub(super) io_locks: Box<[AsyncRwLock<()>; FILE_IO_LOCK_STRIPES]>,
    /// cladefs: the bytes it wrote to its files, as the disk takes them ([`Cache::written`]).
    pub(super) written: AtomicU64,
}

impl Files {
    pub(super) async fn new_on(host: &crate::Host, dir: PathBuf) -> io::Result<Self> {
        bypassed(&dir).await?;
        let disk = host_fs::blocking_async(|| HostDisk::of_on(host, &dir)).await?;
        Ok(Self {
            disk: Mutex::new(disk),
            dir,
            parent_dirs: AsyncMutex::new(()),
            io_locks: new_file_io_locks(),
            written: AtomicU64::new(0),
        })
    }

    /// Placeholder `Files` for a JBOD shard whose disk is offline at boot (board 15027).
    pub(super) fn offline(dir: PathBuf) -> Self {
        Self {
            disk: Mutex::new(HostDisk::in_memory(crate::host_disk::Sample::default)),
            dir,
            parent_dirs: AsyncMutex::new(()),
            io_locks: new_file_io_locks(),
            written: AtomicU64::new(0),
        }
    }

    pub(super) fn io_lock(&self, key: &str) -> &AsyncRwLock<()> {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        &self.io_locks[(h as usize) % FILE_IO_LOCK_STRIPES]
    }

    pub(super) fn disk(&self) -> Arc<HostDisk> {
        self.disk.lock().unwrap().clone()
    }

    pub(super) fn set_disk(&self, disk: Arc<HostDisk>) {
        *self.disk.lock().unwrap() = disk;
    }

    pub(super) fn path(&self, key: &str) -> PathBuf {
        self.dir.join(key)
    }

    /// Removes empty parent directories of `path` up to (not including) `self.dir` so evicted or
    /// failed creates/renames do not leak empty directories until restart (board 15051). Continues
    /// climbing past `NotFound` (e.g. a partial `create_dir_all`), stops cleanly on non-empty
    /// directories, and returns `Err` only on a disk I/O error so callers can retry later.
    pub(super) async fn prune_empty_parents(&self, path: &Path) -> io::Result<()> {
        let _dirs = self.parent_dirs.lock().await;
        self.prune_empty_parents_locked(path).await
    }

    pub(super) async fn prune_empty_parents_locked(&self, path: &Path) -> io::Result<()> {
        let mut dir = path.parent();
        while let Some(parent) = dir {
            if parent == self.dir || !parent.starts_with(&self.dir) {
                break;
            }
            match aio::remove_dir(parent).await {
                Ok(()) => dir = parent.parent(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => dir = parent.parent(),
                Err(err) if is_disk_io_error(&err) => return Err(err),
                // Directory still holds another entry (ENOTEMPTY/EEXIST); stop climbing.
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// Finds the objects in the files under `rel`, removing files of none, and directories left
    /// empty, syncing every walked directory post-order so any unsynced unlink from before a
    /// daemon restart is durable before the shard omits that key from `may_hold` (review 394
    /// #2396). Returns whether there is any.
    pub(super) async fn walk(
        &self,
        rel: &Path,
        found: &mut Vec<(String, Found)>,
    ) -> io::Result<bool> {
        struct Frame {
            rel: PathBuf,
            dir: PathBuf,
            entries: aio::ReadDir,
            any: bool,
        }

        let root_dir = self.dir.join(rel);
        let mut stack = vec![Frame {
            rel: rel.to_owned(),
            entries: aio::read_dir(&root_dir).await?,
            dir: root_dir,
            any: false,
        }];
        while let Some(frame) = stack.last_mut() {
            if let Some(entry) = frame.entries.next_entry().await? {
                let child_rel = frame.rel.join(entry.file_name());
                let kind = entry.file_type().await?;
                let path = self.dir.join(&child_rel);
                if kind.is_dir() {
                    let entries = aio::read_dir(&path).await?;
                    stack.push(Frame { rel: child_rel, dir: path, entries, any: false });
                    continue;
                }
                let object = match child_rel.to_str() {
                    Some(key) if kind.is_file() => match self.found(&path, key).await {
                        Ok(object) => object.map(|object| (key.to_owned(), object)),
                        Err(err) => {
                            log::warn!("cladefs: reading {} in the cache: {err}", path.display());
                            None
                        }
                    },
                    _ => None,
                };
                match object {
                    Some(object) => {
                        found.push(object);
                        frame.any = true;
                    }
                    None => {
                        log::warn!(
                            "cladefs: removing {} from the cache: no object",
                            path.display()
                        );
                        aio::remove_file(&path).await?;
                    }
                }
            } else {
                let done = stack.pop().unwrap();
                aio::sync_dir(&done.dir).await?;
                if let Some(parent) = stack.last_mut() {
                    if done.any {
                        parent.any = true;
                    } else if let Err(err) = aio::remove_dir(&done.dir).await
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        return Err(err);
                    }
                } else {
                    return Ok(done.any);
                }
            }
        }
        Ok(false)
    }

    /// The object at `key` the file at `path` holds, if its tail, at its end, passes its checks:
    /// its tail read, and where the file holds data, none of its parts.
    pub(super) async fn found(&self, path: &Path, key: &str) -> io::Result<Option<Found>> {
        let file = opened(path, false).await?;
        let metadata = file.metadata().await?;
        let size = metadata.len();
        let Some(at) = size.checked_sub(TRAILER) else { return Ok(None) };
        let mut trailer = vec![0; TRAILER as usize];
        self.read_exact(&file, &mut trailer, at).await?;
        let Ok(frame) = Frame::of_trailer(&trailer) else { return Ok(None) };
        if frame.size() != size {
            return Ok(None);
        }
        let tail = frame.tail();
        let mut bytes = vec![0; (tail.end - tail.start) as usize];
        self.read_exact(&file, &mut bytes, tail.start).await?;
        let Ok(tail) = object::Tail::of(key, bytes) else { return Ok(None) };
        let data = data(&file, size).await?;
        let stored = (0..).zip(&tail.parts.stored);
        let kept = stored.filter(|(_, stored)| holds(&data, stored.range())).map(|(part, _)| part);
        let kept = kept.collect();
        Ok(Some(Found { parts: tail.parts, kept, modified: metadata.modified()? }))
    }

    /// Makes the file of the object at `key`, of `size` bytes, if there is none.
    pub(super) async fn create(&self, key: &str, size: u64) -> io::Result<()> {
        if !self.done(Change::Create) {
            return Ok(());
        }
        let path = self.path(key);
        let file = {
            let _dirs = self.parent_dirs.lock().await;
            if let Some(parent) = path.parent()
                && let Err(err) = aio::create_dir_all(parent).await
            {
                // Best-effort cleanup; `keep_tail`'s `settle` retries via `evict` if disk I/O fails.
                let _ = self.prune_empty_parents_locked(&path).await;
                return Err(err);
            }
            match aio::OpenOptions::new().create(true).write(true).truncate(false).open(&path).await
            {
                Ok(file) => file,
                Err(err) => {
                    // Best-effort cleanup; `keep_tail`'s `settle` retries via `evict` if disk I/O fails.
                    let _ = self.prune_empty_parents_locked(&path).await;
                    return Err(err);
                }
            }
        };
        // Its file is the object's size from the first, so that what is not written to it is a
        // hole: some filesystems (APFS) fill what a write past the end skips.
        if file.metadata().await?.len() < size && self.done(Change::Resize) {
            file.set_len(size).await?;
        }
        Ok(())
    }

    /// Writes `bytes` at `offset` in the file of the object at `key`, bypassing the host's page
    /// cache ([`crate::direct`], TASK-433.4): the cache's copies are on its disk alone, what is
    /// held in memory the fetchers' to hold, within their budget.
    pub(super) async fn write(&self, key: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let _io = self.io_lock(key).write().await;
        let file = opened(&self.path(key), true).await?;
        for piece in self.pieces(Change::Write, offset..offset + bytes.len() as u64) {
            let from = (piece.start - offset) as usize..(piece.end - offset) as usize;
            let mut tail = crate::direct::Tail::default();
            crate::direct::aio::write_at(&file, &mut tail, &bytes[from], piece.start).await?;
            self.written.fetch_add(crate::direct::written(&piece), Ordering::Relaxed);
        }
        Ok(())
    }

    /// Frees the blocks wholly within `place` in the file of the object at `key`, which reads
    /// zeros there after.
    pub(super) async fn punch(&self, key: &str, place: Range<u64>) -> io::Result<()> {
        let _io = self.io_lock(key).write().await;
        let file = aio::OpenOptions::new().write(true).open(self.path(key)).await?;
        for piece in self.pieces(Change::Punch, place) {
            punch(&file, piece.start, piece.end - piece.start).await?;
        }
        Ok(())
    }

    pub(super) async fn remove_file(&self, key: &str) -> io::Result<()> {
        match self.done(Change::Remove) {
            true => aio::remove_file(self.path(key)).await,
            false => Ok(()),
        }
    }

    /// Opens `key`'s parent directory before `unlink` so [`Files::sync_removed_parent`] fsyncs the
    /// exact directory inode that held `key` even if a concurrent prune + create replaces that
    /// path name (review 394 #2397). Returns `Ok(None)` if the parent directory is already absent.
    pub(super) async fn open_parent_for_remove(&self, key: &str) -> io::Result<Option<File>> {
        let path = self.path(key);
        let parent = path.parent().unwrap_or(&self.dir);
        match aio::File::open(parent).await {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Syncs the pinned parent directory inode (if opened before unlink) AND every surviving
    /// ancestor directory up to `self.dir` inclusive so neither an unlink in a concurrently
    /// pruned-and-recreated directory nor an ancestor `rmdir` can remain unsynced across power
    /// loss before peers treat the shard as no longer holding `key` (board 15553, review 394
    /// #2397).
    pub(super) async fn sync_removed_parent(
        &self,
        key: &str,
        pinned_parent: Option<File>,
    ) -> io::Result<()> {
        let path = self.path(key);
        let parent = path.parent().unwrap_or(&self.dir);
        let mut dir = match pinned_parent {
            Some(file) => {
                // On filesystems where `fsync` on a concurrently `rmdir`'d subdirectory fd returns
                // `ENOENT`, ignore `NotFound` for subdirectories below `self.dir` and continue
                // syncing every surviving ancestor up to `self.dir` inclusive (board 16449).
                match file.sync_all().await {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound && parent != self.dir => {}
                    Err(err) => return Err(err),
                }
                if parent == self.dir {
                    return Ok(());
                }
                match parent.parent() {
                    Some(ancestor) if ancestor.starts_with(&self.dir) => ancestor,
                    _ => &self.dir,
                }
            }
            None => parent,
        };
        loop {
            match aio::sync_dir(dir).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound && dir != self.dir => {}
                Err(err) => return Err(err),
            }
            if dir == self.dir {
                return Ok(());
            }
            dir = match dir.parent() {
                Some(ancestor) if ancestor.starts_with(&self.dir) => ancestor,
                _ => &self.dir,
            };
        }
    }

    /// cladefs: removes the file of the object at `key`, if there, durably: its directory synced,
    /// so that a marker settled after ([`SUPERSEDING`]) goes no sooner than it on another disk
    /// (Codex's review, hotbed review 212), then prunes any empty parent directories (board 15051).
    pub(super) async fn remove_durably(&self, key: &str) -> io::Result<()> {
        let pinned = self.open_parent_for_remove(key).await?;
        match self.remove_file(key).await {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            removed => removed?,
        }
        self.sync_removed_parent(key, pinned).await?;
        self.prune_empty_parents(&self.path(key)).await
    }

    /// Moves the file at `from` to be that of the object at `key`, replacing any there.
    pub(super) async fn rename(&self, from: &Path, key: &str) -> io::Result<()> {
        let path = self.path(key);
        let _dirs = self.parent_dirs.lock().await;
        if let Some(parent) = path.parent() {
            aio::create_dir_all(parent).await?;
        }
        if !self.done(Change::Rename) {
            return Ok(());
        }
        aio::rename(from, &path).await
    }

    /// The bytes at `place` in the file of the object at `key`, read bypassing the host's page
    /// cache ([`Files::write`]).
    pub(super) async fn read(&self, key: &str, place: Range<u64>) -> io::Result<Vec<u8>> {
        let _io = self.io_lock(key).read().await;
        let mut bytes = vec![0; (place.end - place.start) as usize];
        let file = opened(&self.path(key), false).await?;
        self.read_exact(&file, &mut bytes, place.start).await?;
        Ok(bytes)
    }

    pub(super) async fn read_with<R>(
        &self,
        key: &str,
        place: Range<u64>,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> io::Result<R> {
        let _io = self.io_lock(key).read().await;
        let file = opened(&self.path(key), false).await?;
        let len = (place.end - place.start) as usize;
        if place.start + len as u64 > file.metadata().await?.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        crate::direct::aio::read_at_with(&file, place.start, len, f).await
    }

    /// cladefs: reads all of `bytes` at `at` in `file`, as [`crate::direct::aio::read_at`] does,
    /// failing as `read_exact_at` does if the file ends before them (`UnexpectedEof`): one that
    /// shrank behind the cache's back.
    pub(super) async fn read_exact(
        &self,
        file: &File,
        bytes: &mut [u8],
        at: u64,
    ) -> io::Result<()> {
        if at + bytes.len() as u64 > file.metadata().await?.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        crate::direct::aio::read_at(file, bytes, at).await
    }

    /// Whether `change`, which isn't a write, is made.
    pub(super) fn done(&self, _: Change) -> bool {
        true
    }

    /// The pieces of `range` that `change`, a write or a punch, changes.
    pub(super) fn pieces(&self, _: Change, range: Range<u64>) -> Vec<Range<u64>> {
        vec![range]
    }
}

/// Frees the blocks wholly within `len` bytes at `offset` of `file`, which reads zeros there after.
/// macOS punches whole blocks only, so a part's last partial block stays.
pub(super) async fn punch(file: &File, offset: u64, len: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let len = len / BLOCK * BLOCK;
    file.punch_hole(offset, len).await
}
