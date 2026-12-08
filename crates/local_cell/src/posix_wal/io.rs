// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Async storage backends for the host-shared POSIX WAL: [`OsWalStore`] (direct-I/O POSIX
//! directory with `flock` exclusivity, `fallocate` pre-extension, and `fdatasync`/`F_FULLFSYNC`,
//! offloaded via `spawn_blocking` in production and cooperatively yielding with seeded I/O delays
//! under `madsim`) and [`MemWalStore`] (in-memory crash/torn-sector test backend).

use super::format::{
    FormatError, SECTOR_SIZE, SegmentHeader, Superblock, parse_segment_filename, segment_filename,
};
use bucket_cell::direct;
use futures::future::BoxFuture;
use host_fs::FileExt as _;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const LOCK_FILE: &str = "wal.lock";
const SUPERBLOCK_FILE: &str = "wal.sb";
const SUPERBLOCK_TMP_FILE: &str = "wal.sb.tmp";
const PREALLOC_PREFIX: &str = "prealloc-";
const SEG_TMP_SUFFIX: &str = ".tmp";

/// Runs a blocking `host_fs` closure on Tokio's blocking pool outside `madsim` (so async worker
/// threads never block on `fdatasync` / `pwrite`), or directly under `host_fs::may_block` inside
/// `madsim` (surrounded by seeded async yields so MadSim explores arbitrary I/O interleavings and
/// mid-write power-loss crashes; board 16717).
async fn run_disk_io<T, F>(op: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    #[cfg(madsim)]
    {
        sim_io_yield().await;
        let out = host_fs::may_block(op);
        sim_io_yield().await;
        out
    }
    #[cfg(not(madsim))]
    {
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => rt.spawn_blocking(move || host_fs::may_block(op)).await.map_err(|err| {
                io::Error::other(format!("POSIX WAL disk I/O task failed: {err}"))
            })?,
            // Outside a Tokio runtime (e.g. a synchronous helper), run the blocking disk call
            // directly on the calling thread under `host_fs::may_block`.
            Err(_) => host_fs::may_block(op),
        }
    }
}

#[cfg(madsim)]
async fn sim_io_yield() {
    let us = host_fs::sim_disk_delay_us();
    if us > 0 {
        tokio::time::sleep(std::time::Duration::from_micros(us)).await;
    } else {
        tokio::task::yield_now().await;
    }
}

/// Open handle to one fixed-size pre-extended WAL segment file.
pub trait WalSegmentFile: Send + Sync {
    /// Writes a 4 KiB-aligned buffer `data` at 4 KiB-aligned `offset` without modifying file size.
    fn write_aligned(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, io::Result<()>>;

    /// Persists all previously written sectors of this segment (`fdatasync` on Linux,
    /// `F_FULLFSYNC` on macOS).
    fn sync_data(&self) -> BoxFuture<'_, io::Result<()>>;

    /// Reads `len` bytes starting at `offset` within this segment file (bounded read for
    /// startup/reattach scanning and on-demand replay; review 899 #5294).
    fn read_range(&self, offset: u64, len: usize) -> BoxFuture<'_, io::Result<Vec<u8>>>;
}

/// Abstract async directory-level storage behind [`super::PosixWal`].
pub trait WalStore: Send + Sync {
    type Segment: WalSegmentFile + 'static;

    /// Loads `wal.sb`, or atomically initializes it with `init_superblock()` if absent.
    /// Returns `(superblock, created_fresh)`.
    fn load_or_create_superblock(
        &self,
        init_superblock: Box<dyn FnOnce() -> Result<Superblock, FormatError> + Send>,
    ) -> BoxFuture<'_, io::Result<(Superblock, bool)>>;

    /// Lists all existing segment sequence numbers (`seg-<20d>.wal`) in strictly ascending order.
    fn list_segments(&self) -> BoxFuture<'_, io::Result<Vec<u64>>>;

    /// Opens an existing segment file `seq` for reading.
    fn open_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>>;

    /// Atomically creates a new pre-extended segment file `seq` (writing and syncing `header` at
    /// sector 0 before renaming into place and syncing the directory, reusing a pre-allocated spare
    /// if present).
    fn create_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        header: SegmentHeader,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>>;

    /// Removes a fully released closed segment `seq` and syncs the directory.
    fn remove_segment(&self, seq: u64) -> BoxFuture<'_, io::Result<()>>;

    /// Reclaims a fully released closed segment `seq`: if fewer than `target_spares` pre-allocated
    /// spare files exist, recycles `seg-<seq>.wal` into the spare pool (RocksDB `recycle_log_files`
    /// pattern, avoiding `unlink` + `fallocate` metadata overhead while per-frame `(wal_id,
    /// segment_seq, batch_seq)` rejects stale tail sectors); otherwise removes it.
    fn recycle_or_remove_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>> {
        let _ = (segment_bytes, target_spares);
        self.remove_segment(seq)
    }

    /// Ensures up to `target_spares` pre-extended spare segment files exist so segment rolls do
    /// not pay `fallocate` latency on the critical fsync path.
    fn replenish_spares(
        &self,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>>;
}

/// Real POSIX directory WAL store backed by `host_fs` (`O_DIRECT` + `fdatasync` on Linux,
/// `F_NOCACHE` + `F_FULLFSYNC` on macOS, simulated crash-consistent disk under `madsim`).
pub struct OsWalStore {
    dir: PathBuf,
    /// Shared ownership of the exclusive `wal.lock` flock, cloned into every mutating blocking
    /// disk closure so even if the last `PosixWal` / `OsWalStore` handle is dropped while a
    /// cancelled `spawn_blocking` write is still in flight, no new owner can acquire `wal.lock`
    /// until the in-flight syscall returns (review 934 #5404).
    lock: Arc<host_fs::Flock>,
    /// Serializes spare-pool file accounting (`prealloc-*.wal`).
    spares: Arc<Mutex<Vec<PathBuf>>>,
    /// Counter for fresh spare filenames.
    next_spare_id: std::sync::atomic::AtomicU64,
    /// Serializes mutating blocking disk operations (`write_aligned`, `sync_data`, segment
    /// creation, and segment removal/recycling) through completion — even if a leader future is
    /// cancelled mid-`spawn_blocking` during runtime shutdown (review 932 #5397).
    io_fence: Arc<tokio::sync::Mutex<()>>,
}

impl OsWalStore {
    /// Opens or creates `dir`, acquires the non-blocking exclusive `wal.lock` `flock`, cleans up
    /// any interrupted `.tmp` files from prior crashes, and discovers pre-allocated spare files.
    pub async fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        run_disk_io(move || {
            host_fs::create_dir_all_durably(&dir)?;
            let lock_path = dir.join(LOCK_FILE);
            let lock_file = host_fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;
            let lock = host_fs::Flock::try_lock(lock_file).map_err(|err| {
                if err.kind() == io::ErrorKind::WouldBlock {
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!(
                            "POSIX WAL directory {} is already locked by another process",
                            dir.display()
                        ),
                    )
                } else {
                    err
                }
            })?;
            // Clean up any stale temporary superblock or interrupted segment-roll `.tmp` files.
            let mut removed_any_tmp = false;
            let tmp_sb = dir.join(SUPERBLOCK_TMP_FILE);
            if host_fs::exists(&tmp_sb)? {
                match host_fs::remove_file(&tmp_sb) {
                    Ok(()) => removed_any_tmp = true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            let mut spares = Vec::new();
            let mut max_spare: u64 = 0;
            let mut has_published_segments = false;
            for entry in host_fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some(s) = name.to_str() {
                    if parse_segment_filename(s).is_some() {
                        has_published_segments = true;
                    } else if s.starts_with("seg-") && s.ends_with(SEG_TMP_SUFFIX) {
                        match host_fs::remove_file(dir.join(s)) {
                            Ok(()) => removed_any_tmp = true,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                            Err(err) => return Err(err),
                        }
                    } else if let Some(rest) = s.strip_prefix(PREALLOC_PREFIX)
                        && let Some(digits) = rest.strip_suffix(".wal")
                        && let Ok(id) = digits.parse::<u64>()
                    {
                        max_spare = max_spare.max(id);
                        spares.push(dir.join(s));
                    }
                }
            }
            // If no published segments remain on disk (fresh WAL or manually emptied directory),
            // purge any recycled spare files so old segment frames with the same `(wal_id, seq)`
            // identity can never be resurrected under `seq = 1` (review 932 #5400).
            if !has_published_segments && !spares.is_empty() {
                for spare_path in spares.drain(..) {
                    match host_fs::remove_file(&spare_path) {
                        Ok(()) => removed_any_tmp = true,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            if removed_any_tmp {
                host_fs::sync_dir(&dir)?;
            }
            spares.sort();
            Ok(Self {
                dir,
                lock: Arc::new(lock),
                spares: Arc::new(Mutex::new(spares)),
                next_spare_id: std::sync::atomic::AtomicU64::new(max_spare.saturating_add(1)),
                io_fence: Arc::new(tokio::sync::Mutex::new(())),
            })
        })
        .await
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[cfg(test)]
    pub(crate) fn spare_count(&self) -> usize {
        self.spares.lock().unwrap().len()
    }

    fn preextend_file(file: &host_fs::File, segment_bytes: u64) -> io::Result<()> {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            use std::os::fd::AsRawFd as _;
            let len = libc::off_t::try_from(segment_bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "segment_bytes exceeds off_t")
            })?;
            // SAFETY: valid open file descriptor; mode 0 allocates extents and sets file length
            // without FALLOC_FL_KEEP_SIZE so subsequent fdatasync needs no inode size update.
            let rc = unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, len) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)) {
                return Err(err);
            }
        }
        file.set_len(segment_bytes)
    }

    fn sync_file_data(file: &host_fs::File) -> io::Result<()> {
        #[cfg(all(target_os = "macos", not(madsim)))]
        {
            use std::os::fd::AsRawFd as _;
            let fd = file.as_raw_fd();
            loop {
                // SAFETY: `fd` is a valid open file descriptor; require `F_FULLFSYNC` without
                // falling back to plain `fsync` so drive write caches are always flushed before
                // acknowledging WAL commits (review 899 #5297).
                if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } != -1 {
                    return Ok(());
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
        #[cfg(not(all(target_os = "macos", not(madsim))))]
        {
            file.sync_data()
        }
    }

    fn open_direct(path: &Path, create: bool) -> io::Result<host_fs::File> {
        let file = host_fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .open(path)?;
        // Bypass host page cache (`O_DIRECT` on Linux, `F_NOCACHE` on macOS) and propagate any
        // refusal so WAL I/O never escapes the daemon's single memory budget (review 899 #5296).
        direct::bypass(&file, path)?;
        Ok(file)
    }

    fn write_aligned_sync(
        file: &host_fs::File,
        segment_bytes: u64,
        offset: u64,
        data: &[u8],
    ) -> io::Result<()> {
        if !offset.is_multiple_of(SECTOR_SIZE as u64) || !data.len().is_multiple_of(SECTOR_SIZE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unaligned WAL write: offset={offset} len={} (sector={SECTOR_SIZE})",
                    data.len()
                ),
            ));
        }
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "WAL write offset overflow")
        })?;
        if end > segment_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("WAL write end {end} exceeds segment_bytes {segment_bytes}"),
            ));
        }
        // Copy into a 4 KiB-aligned bounce buffer so `O_DIRECT` alignment holds regardless of
        // caller Vec alignment.
        let mut aligned = direct::Buffer::new(data.len());
        aligned.bytes_mut().copy_from_slice(data);
        file.write_all_at(aligned.bytes(), offset)
    }
}

/// RAII guard for a popped spare segment path in [`OsWalStore::create_segment`]: returns the
/// `prealloc-*.wal` path back to the spare pool on any error or future cancellation before the
/// spare is renamed into its published `seg-<seq>.wal` destination (PR #12 review).
struct SpareReservation {
    spares: Arc<Mutex<Vec<PathBuf>>>,
    path: Option<PathBuf>,
}

impl SpareReservation {
    fn new(spares: Arc<Mutex<Vec<PathBuf>>>, path: Option<PathBuf>) -> Self {
        Self { spares, path }
    }

    fn path(&self) -> Option<&PathBuf> {
        self.path.as_ref()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for SpareReservation {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Ok(mut spares) = self.spares.lock()
        {
            spares.push(path);
        }
    }
}

/// Direct-I/O segment file handle on [`OsWalStore`].
pub struct OsWalSegmentFile {
    file: Arc<host_fs::File>,
    segment_bytes: u64,
    lock: Arc<host_fs::Flock>,
    io_fence: Arc<tokio::sync::Mutex<()>>,
}

impl WalSegmentFile for OsWalSegmentFile {
    fn write_aligned(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, io::Result<()>> {
        let file = Arc::clone(&self.file);
        let segment_bytes = self.segment_bytes;
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        Box::pin(async move {
            let guard = io_fence.lock_owned().await;
            run_disk_io(move || {
                let (_lock, _hold) = (lock, guard);
                OsWalStore::write_aligned_sync(&file, segment_bytes, offset, &data)
            })
            .await
        })
    }

    fn sync_data(&self) -> BoxFuture<'_, io::Result<()>> {
        let file = Arc::clone(&self.file);
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        Box::pin(async move {
            let guard = io_fence.lock_owned().await;
            run_disk_io(move || {
                let (_lock, _hold) = (lock, guard);
                OsWalStore::sync_file_data(&file)
            })
            .await
        })
    }

    fn read_range(&self, offset: u64, len: usize) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        let file = Arc::clone(&self.file);
        let segment_bytes = self.segment_bytes;
        let lock = Arc::clone(&self.lock);
        Box::pin(run_disk_io(move || {
            let _lock = lock;
            let end = offset.checked_add(len as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "WAL read offset overflow")
            })?;
            if end > segment_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("WAL read range {offset}..{end} exceeds segment_bytes {segment_bytes}"),
                ));
            }
            let mut out = vec![0u8; len];
            direct::read_at(&file, &mut out, offset)?;
            Ok(out)
        }))
    }
}

impl WalStore for OsWalStore {
    type Segment = OsWalSegmentFile;

    fn load_or_create_superblock(
        &self,
        init_superblock: Box<dyn FnOnce() -> Result<Superblock, FormatError> + Send>,
    ) -> BoxFuture<'_, io::Result<(Superblock, bool)>> {
        let dir = self.dir.clone();
        Box::pin(async move {
            let sb_path = dir.join(SUPERBLOCK_FILE);
            let existing = run_disk_io({
                let sb_path = sb_path.clone();
                move || {
                    let file = match host_fs::File::open(&sb_path) {
                        Ok(file) => file,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                        Err(err) => return Err(err),
                    };
                    // Bound the superblock read BEFORE allocating so an oversized or sparsely
                    // extended `wal.sb` fails closed with `InvalidData` (review 916 #5365).
                    let len = file.metadata()?.len();
                    if len != SECTOR_SIZE as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "superblock {} length {len} != expected {SECTOR_SIZE}",
                                sb_path.display()
                            ),
                        ));
                    }
                    let mut bytes = [0u8; SECTOR_SIZE];
                    file.read_exact_at(&mut bytes, 0)?;
                    let sb = Superblock::decode(&bytes).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, err.to_string())
                    })?;
                    Ok(Some(sb))
                }
            })
            .await?;
            if let Some(sb) = existing {
                return Ok((sb, false));
            }
            let sb = init_superblock()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            let encoded = sb.encode();
            let tmp_path = dir.join(SUPERBLOCK_TMP_FILE);
            let lock = Arc::clone(&self.lock);
            // Step 1: write temp superblock.
            let tmp_file = run_disk_io({
                let tmp_path = tmp_path.clone();
                let lock = Arc::clone(&lock);
                move || {
                    let _lock = lock;
                    let tmp = host_fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&tmp_path)?;
                    tmp.write_all_at(&encoded, 0)?;
                    Ok(Arc::new(tmp))
                }
            })
            .await?;
            // Step 2: sync temp superblock data before rename.
            run_disk_io({
                let lock = Arc::clone(&lock);
                move || {
                    let _lock = lock;
                    Self::sync_file_data(&tmp_file)
                }
            })
            .await?;
            // Step 3: atomically rename into place.
            run_disk_io({
                let lock = Arc::clone(&lock);
                move || {
                    let _lock = lock;
                    host_fs::rename(&tmp_path, &sb_path)
                }
            })
            .await?;
            // Step 4: sync directory.
            run_disk_io(move || {
                let _lock = lock;
                host_fs::sync_dir(&dir)
            })
            .await?;
            Ok((sb, true))
        })
    }

    fn list_segments(&self) -> BoxFuture<'_, io::Result<Vec<u64>>> {
        let dir = self.dir.clone();
        Box::pin(run_disk_io(move || {
            let mut seqs = Vec::new();
            for entry in host_fs::read_dir(&dir)? {
                let entry = entry?;
                if let Some(name) = entry.file_name().to_str()
                    && let Some(seq) = parse_segment_filename(name)
                {
                    seqs.push(seq);
                }
            }
            seqs.sort_unstable();
            Ok(seqs)
        }))
    }

    fn open_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>> {
        let path = self.dir.join(segment_filename(seq));
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        Box::pin(run_disk_io(move || {
            let file = Self::open_direct(&path, false)?;
            let actual = file.metadata()?.len();
            // Every published segment is pre-extended and synced before rename into place, so a
            // shortened or wrong-sized segment indicates lost bytes and must be rejected rather
            // than silently zero-extended (review 899 #5302).
            if actual != segment_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "segment {} length {actual} != expected {segment_bytes}",
                        path.display()
                    ),
                ));
            }
            Ok(Arc::new(OsWalSegmentFile { file: Arc::new(file), segment_bytes, lock, io_fence }))
        }))
    }

    fn create_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        header: SegmentHeader,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>> {
        let dir = self.dir.clone();
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        let spares = Arc::clone(&self.spares);
        Box::pin(async move {
            let seg_name = segment_filename(seq);
            let dest = dir.join(&seg_name);
            let hdr_bytes = header.encode();

            // Idempotent retry path: if an earlier roll renamed `stage_path` -> `dest` before
            // failing `sync_dir` (review 916 #5346), verify the already-published header matches
            // `header`, finish `sync_dir`, and return it without popping any spare or creating a
            // duplicate (PR #12 review).
            let guard = io_fence.clone().lock_owned().await;
            let already_published = run_disk_io({
                let dest = dest.clone();
                let dir = dir.clone();
                let seg_lock = Arc::clone(&lock);
                let seg_fence = Arc::clone(&io_fence);
                move || {
                    let _hold = guard;
                    if !host_fs::exists(&dest)? {
                        return Ok(None);
                    }
                    let file = Self::open_direct(&dest, false)?;
                    let actual = file.metadata()?.len();
                    if actual != segment_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "existing segment {} length {actual} != expected {segment_bytes}",
                                dest.display()
                            ),
                        ));
                    }
                    let mut existing_hdr = vec![0u8; SECTOR_SIZE];
                    direct::read_at(&file, &mut existing_hdr, 0)?;
                    let decoded = SegmentHeader::decode(&existing_hdr).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, err.to_string())
                    })?;
                    if decoded != header {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "existing segment {} header mismatch on roll retry",
                                dest.display()
                            ),
                        ));
                    }
                    host_fs::sync_dir(&dir)?;
                    Ok(Some(Arc::new(OsWalSegmentFile {
                        file: Arc::new(file),
                        segment_bytes,
                        lock: seg_lock,
                        io_fence: seg_fence,
                    })))
                }
            })
            .await?;
            if let Some(published) = already_published {
                return Ok(published);
            }

            // Never reuse a recycled spare for `seq == 1` (fresh/reinitialized sequence space) so
            // stale frames under the same `(wal_id, 1)` identity can never survive (review 932
            // #5400). Guard the popped spare with `SpareReservation` so any error or cancellation
            // before `rename` returns it to `self.spares` instead of stranding its disk space.
            let popped = if seq > 1 { spares.lock().unwrap().pop() } else { None };
            let mut reserved = SpareReservation::new(Arc::clone(&spares), popped);

            // Stage into a spare file or `seg-<seq>.wal.tmp`, write and sync sector 0 BEFORE
            // renaming to `seg-<seq>.wal` so a power-loss crash at any point never exposes a
            // segment file with an unwritten, torn, or stale recycled header.
            let stage_path = match reserved.path().cloned() {
                Some(spare_path) => {
                    let exists = run_disk_io({
                        let p = spare_path.clone();
                        let lock = Arc::clone(&lock);
                        move || {
                            let _lock = lock;
                            host_fs::exists(&p)
                        }
                    })
                    .await?;
                    if exists {
                        spare_path
                    } else {
                        // External removal: drop the missing path rather than re-queuing it.
                        reserved.disarm();
                        dir.join(format!("{seg_name}{SEG_TMP_SUFFIX}"))
                    }
                }
                None => dir.join(format!("{seg_name}{SEG_TMP_SUFFIX}")),
            };

            // Step 1: open/create stage file, ensure pre-extended size, write sector 0 header.
            let guard = io_fence.clone().lock_owned().await;
            let staged_file = run_disk_io({
                let stage_path = stage_path.clone();
                let lock = Arc::clone(&lock);
                move || {
                    let (_lock, _hold) = (lock, guard);
                    let file = Self::open_direct(&stage_path, true)?;
                    if file.metadata()?.len() != segment_bytes {
                        Self::preextend_file(&file, segment_bytes)?;
                    }
                    Self::write_aligned_sync(&file, segment_bytes, 0, &hdr_bytes)?;
                    Ok(Arc::new(file))
                }
            })
            .await?;

            // Step 2: sync sector 0 header + allocation before exposing the final filename.
            let guard = io_fence.clone().lock_owned().await;
            run_disk_io({
                let staged_file = Arc::clone(&staged_file);
                let lock = Arc::clone(&lock);
                move || {
                    let (_lock, _hold) = (lock, guard);
                    Self::sync_file_data(&staged_file)
                }
            })
            .await?;

            // Step 3: atomically rename into `seg-<seq>.wal`. Move `reserved` into the blocking
            // closure so cancellation before `rename` or a failed `rename` (with the spare still
            // on disk) returns the spare to `self.spares`, while a successful `rename` disarms it.
            let guard = io_fence.clone().lock_owned().await;
            run_disk_io({
                let dest = dest.clone();
                let lock = Arc::clone(&lock);
                move || {
                    let (_lock, _hold) = (lock, guard);
                    match host_fs::rename(&stage_path, &dest) {
                        Ok(()) => {
                            reserved.disarm();
                            Ok(())
                        }
                        Err(err) => {
                            if let Some(spare_path) = reserved.path()
                                && !host_fs::exists(spare_path).unwrap_or(false)
                            {
                                reserved.disarm();
                            }
                            Err(err)
                        }
                    }
                }
            })
            .await?;

            // Step 4: sync directory entry and reuse the already-open direct handle (eliminating
            // transient post-rename reopen failures, review 916 #5346).
            let guard = io_fence.clone().lock_owned().await;
            let seg_fence = Arc::clone(&io_fence);
            run_disk_io(move || {
                let _hold = guard;
                host_fs::sync_dir(&dir)?;
                Ok(Arc::new(OsWalSegmentFile {
                    file: staged_file,
                    segment_bytes,
                    lock,
                    io_fence: seg_fence,
                }))
            })
            .await
        })
    }

    fn remove_segment(&self, seq: u64) -> BoxFuture<'_, io::Result<()>> {
        let dir = self.dir.clone();
        let path = dir.join(segment_filename(seq));
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        Box::pin(async move {
            let guard = io_fence.lock_owned().await;
            run_disk_io(move || {
                let (_lock, _hold) = (lock, guard);
                match host_fs::remove_file(&path) {
                    Ok(()) => host_fs::sync_dir(&dir),
                    // Finish the directory sync barrier even when retrying after a previous unlink
                    // or rename succeeded and its `sync_dir` failed (review 916 #5361).
                    Err(err) if err.kind() == io::ErrorKind::NotFound => host_fs::sync_dir(&dir),
                    Err(err) => Err(err),
                }
            })
            .await
        })
    }

    fn recycle_or_remove_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>> {
        let dir = self.dir.clone();
        let want_recycle = target_spares > 0 && self.spares.lock().unwrap().len() < target_spares;
        if !want_recycle {
            return self.remove_segment(seq);
        }
        let id = self.next_spare_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let src = dir.join(segment_filename(seq));
        let dest = dir.join(format!("{PREALLOC_PREFIX}{id:020}.wal"));
        let lock = Arc::clone(&self.lock);
        let io_fence = Arc::clone(&self.io_fence);
        Box::pin(async move {
            let guard = io_fence.lock_owned().await;
            let recycled = run_disk_io({
                let dir = dir.clone();
                let src = src.clone();
                let dest = dest.clone();
                move || {
                    let (_lock, _hold) = (lock, guard);
                    if host_fs::exists(&src)? {
                        let len = host_fs::metadata(&src)?.len();
                        if len == segment_bytes {
                            host_fs::rename(&src, &dest)?;
                            host_fs::sync_dir(&dir)?;
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
            })
            .await?;
            if recycled {
                self.spares.lock().unwrap().push(dest);
                Ok(())
            } else {
                self.remove_segment(seq).await
            }
        })
    }

    fn replenish_spares(
        &self,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            loop {
                let current = self.spares.lock().unwrap().len();
                if current >= target_spares {
                    return Ok(());
                }
                let id = self.next_spare_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = self.dir.clone();
                let path = dir.join(format!("{PREALLOC_PREFIX}{id:020}.wal"));
                let lock = Arc::clone(&self.lock);
                let guard = self.io_fence.clone().lock_owned().await;
                run_disk_io({
                    let path = path.clone();
                    move || {
                        let (_lock, _hold) = (lock, guard);
                        let file = Self::open_direct(&path, true)?;
                        Self::preextend_file(&file, segment_bytes)?;
                        Self::sync_file_data(&file)?;
                        drop(file);
                        host_fs::sync_dir(&dir)
                    }
                })
                .await?;
                self.spares.lock().unwrap().push(path);
            }
        })
    }
}

/// In-memory crash-testable [`WalStore`] implementation supporting durable vs unsynced sector
/// separation, simulated power-loss crashes, torn tail writes, and cross-host volume reattachment.
#[derive(Clone, Default)]
pub struct MemWalStore {
    inner: Arc<Mutex<MemWalInner>>,
}

#[derive(Default)]
struct MemWalInner {
    superblock: Option<[u8; SECTOR_SIZE]>,
    segments: BTreeMap<u64, Arc<MemWalSegmentFile>>,
    recycled_buffers: Vec<Vec<u8>>,
    locked: bool,
    fail_next_sync: Option<MemSyncFault>,
    fail_remove_seq: Option<u64>,
    max_segments: Option<usize>,
}

struct MemSyncFault {
    err: io::Error,
    /// When true, persists `live` into `durable` BEFORE returning `err`, simulating a complete
    /// `pwrite` hitting media followed by `fdatasync` reporting an error (review 899 #5285).
    persist_before_error: bool,
}

/// One in-memory segment file tracking both live (written) and synced (durable) byte images.
/// Holds a `Weak` back-reference to [`MemWalInner`] to avoid an `Arc` cycle (review 916 #5360).
pub struct MemWalSegmentFile {
    state: Mutex<MemSegState>,
    store: std::sync::Weak<Mutex<MemWalInner>>,
}

struct MemSegState {
    live: Vec<u8>,
    durable: Vec<u8>,
}

impl MemWalStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates a sudden host power loss: drops all unsynced writes across all segments and
    /// returns a fresh [`MemWalStore`] handle sharing the durable disk image (as when reattaching
    /// an EBS/Hyperdisk PVC to a new pod).
    pub fn crash_and_reattach(&self) -> Self {
        let guard = self.inner.lock().unwrap();
        let next_inner = Arc::new(Mutex::new(MemWalInner {
            superblock: guard.superblock,
            segments: BTreeMap::new(),
            recycled_buffers: guard.recycled_buffers.clone(),
            locked: false,
            fail_next_sync: None,
            fail_remove_seq: None,
            max_segments: guard.max_segments,
        }));
        {
            let mut next = next_inner.lock().unwrap();
            for (&seq, seg) in &guard.segments {
                let durable = seg.state.lock().unwrap().durable.clone();
                next.segments.insert(
                    seq,
                    Arc::new(MemWalSegmentFile {
                        state: Mutex::new(MemSegState { live: durable.clone(), durable }),
                        store: Arc::downgrade(&next_inner),
                    }),
                );
            }
        }
        Self { inner: next_inner }
    }

    /// Injects arbitrary raw bytes directly into a durable segment at `offset` (for torn-sector,
    /// bit-flip, or recycled-segment stale-byte crash tests).
    pub fn corrupt_durable_segment(&self, seq: u64, offset: usize, bytes: &[u8]) {
        let guard = self.inner.lock().unwrap();
        let seg = guard.segments.get(&seq).expect("segment exists");
        let mut st = seg.state.lock().unwrap();
        st.durable[offset..offset + bytes.len()].copy_from_slice(bytes);
        st.live[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Truncates a durable segment to `new_len` bytes (for testing shortened-segment rejection,
    /// review 899 #5302).
    pub fn truncate_durable_segment(&self, seq: u64, new_len: usize) {
        let guard = self.inner.lock().unwrap();
        let seg = guard.segments.get(&seq).expect("segment exists");
        let mut st = seg.state.lock().unwrap();
        st.durable.truncate(new_len);
        st.live.truncate(new_len);
    }

    /// Returns the number of surviving segment files currently on disk.
    pub fn segment_count(&self) -> usize {
        self.inner.lock().unwrap().segments.len()
    }

    /// Returns surviving segment sequence numbers in ascending order.
    pub fn segment_seqs(&self) -> Vec<u64> {
        self.inner.lock().unwrap().segments.keys().copied().collect()
    }

    /// Makes the next segment sync or create fail with an I/O error (for testing error handling).
    pub fn fail_next_sync(&self, msg: impl Into<String>) {
        self.fail_next_sync_io(io::Error::other(msg.into()), false);
    }

    /// Makes the next segment sync fail with `err`; when `persist_before_error` is `true`, copies
    /// the written `live` bytes into `durable` first (simulating a `pwrite` that landed on disk
    /// before `fdatasync` reported an error; review 899 #5285).
    pub fn fail_next_sync_io(&self, err: io::Error, persist_before_error: bool) {
        self.inner.lock().unwrap().fail_next_sync =
            Some(MemSyncFault { err, persist_before_error });
    }

    /// Makes removal/recycling of segment `seq` fail with `EIO` (for testing prefix-ordered
    /// reclamation stop-on-error; review 899 #5286).
    pub fn fail_remove_segment(&self, seq: Option<u64>) {
        self.inner.lock().unwrap().fail_remove_seq = seq;
    }

    /// Limits the maximum number of live segments stored simultaneously, returning `ENOSPC` from
    /// `create_segment` when allocating a new segment would exceed `limit` (for testing full-volume
    /// roll and boot recovery).
    pub fn set_max_segments(&self, limit: Option<usize>) {
        self.inner.lock().unwrap().max_segments = limit;
    }
}

impl WalSegmentFile for MemWalSegmentFile {
    fn write_aligned(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            #[cfg(madsim)]
            sim_io_yield().await;
            if !offset.is_multiple_of(SECTOR_SIZE as u64) || !data.len().is_multiple_of(SECTOR_SIZE)
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unaligned write"));
            }
            let mut st = self.state.lock().unwrap();
            let start = offset as usize;
            let end = start + data.len();
            if end > st.live.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write past segment_bytes",
                ));
            }
            st.live[start..end].copy_from_slice(&data);
            Ok(())
        })
    }

    fn sync_data(&self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            #[cfg(madsim)]
            sim_io_yield().await;
            if let Some(store) = self.store.upgrade()
                && let Some(fault) = store.lock().unwrap().fail_next_sync.take()
            {
                if fault.persist_before_error {
                    let mut st = self.state.lock().unwrap();
                    let live = st.live.clone();
                    st.durable = live;
                }
                return Err(fault.err);
            }
            let mut st = self.state.lock().unwrap();
            let live = st.live.clone();
            st.durable = live;
            Ok(())
        })
    }

    fn read_range(&self, offset: u64, len: usize) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let start = usize::try_from(offset).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "WAL read offset overflow")
            })?;
            let end = start.checked_add(len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "WAL read range overflow")
            })?;
            let slice = st.durable.get(start..end).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("WAL read range {start}..{end} exceeds {}", st.durable.len()),
                )
            })?;
            Ok(slice.to_vec())
        })
    }
}

impl WalStore for MemWalStore {
    type Segment = MemWalSegmentFile;

    fn load_or_create_superblock(
        &self,
        init_superblock: Box<dyn FnOnce() -> Result<Superblock, FormatError> + Send>,
    ) -> BoxFuture<'_, io::Result<(Superblock, bool)>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().unwrap();
            if guard.locked {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "in-memory WAL already locked",
                ));
            }
            guard.locked = true;
            if let Some(raw) = guard.superblock {
                let sb = Superblock::decode(&raw)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
                return Ok((sb, false));
            }
            let sb = init_superblock()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            guard.superblock = Some(sb.encode());
            Ok((sb, true))
        })
    }

    fn list_segments(&self) -> BoxFuture<'_, io::Result<Vec<u64>>> {
        Box::pin(async move { Ok(self.inner.lock().unwrap().segments.keys().copied().collect()) })
    }

    fn open_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>> {
        Box::pin(async move {
            let seg = self.inner.lock().unwrap().segments.get(&seq).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("missing seg {seq}"))
            })?;
            let actual = seg.state.lock().unwrap().durable.len() as u64;
            if actual != segment_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("segment {seq} length {actual} != expected {segment_bytes}"),
                ));
            }
            Ok(seg)
        })
    }

    fn create_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        header: SegmentHeader,
    ) -> BoxFuture<'_, io::Result<Arc<Self::Segment>>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().unwrap();
            let fault = guard.fail_next_sync.take();
            if fault.as_ref().is_some_and(|f| !f.persist_before_error) {
                return Err(fault.unwrap().err);
            }
            // Idempotent retry if an earlier roll published `seq` before failing `sync_dir`
            // (review 916 #5346).
            if let Some(existing) = guard.segments.get(&seq).cloned() {
                let st = existing.state.lock().unwrap();
                if st.durable.len() as u64 != segment_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("existing seg {seq} length mismatch on roll retry"),
                    ));
                }
                let decoded = SegmentHeader::decode(&st.durable[..SECTOR_SIZE])
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
                if decoded != header {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("existing seg {seq} header mismatch on roll retry"),
                    ));
                }
                drop(st);
                if let Some(fault) = fault {
                    return Err(fault.err);
                }
                return Ok(existing);
            }
            // Enforce simulated volume capacity limit before allocating a brand-new segment.
            if let Some(limit) = guard.max_segments
                && guard.segments.len() >= limit
            {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            // Reuse a recycled buffer WITH its stale tail bytes intact (just like a real disk
            // block allocation when renaming an old segment) so tests verify stale-byte rejection.
            // Never reuse a recycled buffer for `seq == 1` (review 932 #5400).
            let mut buf = if seq > 1 {
                match guard.recycled_buffers.pop() {
                    Some(stale) if stale.len() == segment_bytes as usize => stale,
                    _ => vec![0u8; segment_bytes as usize],
                }
            } else {
                vec![0u8; segment_bytes as usize]
            };
            buf[..SECTOR_SIZE].copy_from_slice(&header.encode());
            let seg = Arc::new(MemWalSegmentFile {
                state: Mutex::new(MemSegState { live: buf.clone(), durable: buf }),
                store: Arc::downgrade(&self.inner),
            });
            guard.segments.insert(seq, seg.clone());
            if let Some(fault) = fault {
                // `persist_before_error`: segment is already published on disk, but sync_dir failed!
                return Err(fault.err);
            }
            Ok(seg)
        })
    }

    fn remove_segment(&self, seq: u64) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().unwrap();
            if guard.fail_remove_seq == Some(seq) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            guard.segments.remove(&seq);
            Ok(())
        })
    }

    fn recycle_or_remove_segment(
        &self,
        seq: u64,
        segment_bytes: u64,
        target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().unwrap();
            if guard.fail_remove_seq == Some(seq) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            if let Some(old) = guard.segments.remove(&seq)
                && target_spares > 0
                && guard.recycled_buffers.len() < target_spares
            {
                let stale = old.state.lock().unwrap().durable.clone();
                if stale.len() == segment_bytes as usize {
                    guard.recycled_buffers.push(stale);
                }
            }
            Ok(())
        })
    }

    fn replenish_spares(
        &self,
        _segment_bytes: u64,
        _target_spares: usize,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { Ok(()) })
    }
}
