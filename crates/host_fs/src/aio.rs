// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-syscall async filesystem surface over [`crate`].
//!
//! - **Production (`not(madsim)`):** every call executes zero-copy inline through
//!   [`crate::blocking_async`] (which uses `tokio::task::block_in_place` once at the outermost
//!   async-worker entry and direct inline execution when nested or already off-runtime), avoiding
//!   `spawn_blocking` wakeup and owned-buffer copy overhead while keeping `assert_may_block`
//!   enforcement active in debug/test builds.
//! - **Simulation (`cfg(madsim)`):** every individual syscall (`open`, `read_at`, `write_all`,
//!   `sync_all`, `rename`, `sync_dir`, `remove_file`, `metadata`, `read_dir`, ...) is an `.await`
//!   point running two-phase disk latency/stall simulation (`pre_us`/yield → simulated syscall →
//!   stall wait + per-op latency sleep). This allows MadSim to interleave concurrent tasks and
//!   inject node crashes *between* steps of durability protocols (e.g., between `write_all`,
//!   `sync_all`, `rename`, and `sync_dir`).

use crate::{FileExt as _, OpenOptionsExt as _};
use std::ffi::OsString;
use std::io::{self, Read as _, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};

/// Async handle to an open file or directory on the host's disk.
#[derive(Debug)]
pub struct File(crate::File);

impl File {
    /// Wraps an already-open [`crate::File`] for per-syscall async I/O.
    #[inline]
    pub fn from_inner(file: crate::File) -> Self {
        Self(file)
    }

    /// Borrows the underlying [`crate::File`] (e.g. for descriptor-level helpers or `Flock`).
    #[inline]
    pub fn as_inner(&self) -> &crate::File {
        &self.0
    }

    /// Consumes this handle and returns the underlying [`crate::File`].
    #[inline]
    pub fn into_inner(self) -> crate::File {
        self.0
    }

    /// Returns a new [`OpenOptions`] builder for opening a file asynchronously.
    #[inline]
    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    /// Opens an existing file in read-only mode.
    pub async fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        crate::blocking_async(|| crate::File::open(path)).await.map(Self)
    }

    /// Opens a file in write-only mode, creating it if missing and truncating if it exists.
    pub async fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        crate::blocking_async(|| crate::File::create(path)).await.map(Self)
    }

    /// Creates a new file in read-write mode, failing with `AlreadyExists` if it already exists.
    pub async fn create_new(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        crate::blocking_async(|| crate::File::create_new(path)).await.map(Self)
    }

    /// Reads bytes from the file starting at `offset`.
    pub async fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        crate::blocking_async(|| self.0.read_at(buf, offset)).await
    }

    /// Reads the exact number of bytes required to fill `buf` starting at `offset`.
    pub async fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        crate::blocking_async(|| self.0.read_exact_at(buf, offset)).await
    }

    /// Writes bytes to the file starting at `offset`.
    pub async fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        crate::blocking_async(|| self.0.write_at(buf, offset)).await
    }

    /// Writes all bytes in `buf` to the file starting at `offset`.
    pub async fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        crate::blocking_async(|| self.0.write_all_at(buf, offset)).await
    }

    /// Reads up to `limit` bytes from the current position into `buf` (stopping at EOF).
    /// Returns the number of bytes read.
    pub async fn read_to_end_bounded(
        &mut self,
        buf: &mut Vec<u8>,
        limit: u64,
    ) -> io::Result<usize> {
        crate::blocking_async(|| std::io::Read::by_ref(&mut self.0).take(limit).read_to_end(buf))
            .await
    }

    /// Reads all remaining bytes from the current position into `buf`.
    pub async fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        crate::blocking_async(|| self.0.read_to_end(buf)).await
    }

    /// Writes all bytes in `buf` at the current file position.
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        crate::blocking_async(|| self.0.write_all(buf)).await
    }

    /// Flushes all file data and metadata to disk (`fsync`).
    pub async fn sync_all(&self) -> io::Result<()> {
        crate::blocking_async(|| self.0.sync_all()).await
    }

    /// Flushes file data to disk (`fdatasync`).
    pub async fn sync_data(&self) -> io::Result<()> {
        crate::blocking_async(|| self.0.sync_data()).await
    }

    /// Truncates or extends the file to `size` bytes.
    pub async fn set_len(&self, size: u64) -> io::Result<()> {
        crate::blocking_async(|| self.0.set_len(size)).await
    }

    /// Queries metadata about the underlying file (`fstat`).
    pub async fn metadata(&self) -> io::Result<crate::Metadata> {
        crate::blocking_async(|| self.0.metadata()).await
    }

    /// Creates a new independently owned handle to the underlying file.
    pub async fn try_clone(&self) -> io::Result<Self> {
        crate::blocking_async(|| self.0.try_clone()).await.map(Self)
    }

    /// Punches a hole of `len` bytes at `offset` while keeping the file's logical size.
    pub async fn punch_hole(&self, offset: u64, len: u64) -> io::Result<()> {
        crate::blocking_async(|| crate::punch_hole(&self.0, offset, len)).await
    }

    /// Returns the non-hole data ranges below `size`.
    pub async fn data_ranges(&self, size: u64) -> io::Result<Vec<Range<u64>>> {
        crate::blocking_async(|| crate::data_ranges(&self.0, size)).await
    }

    /// Returns the disk bytes allocated to this file (excluding holes).
    pub async fn allocated(&self) -> io::Result<u64> {
        crate::blocking_async(|| crate::allocated(&self.0)).await
    }
}

/// Async builder mirroring [`crate::OpenOptions`].
#[derive(Clone, Debug, Default)]
pub struct OpenOptions(crate::OpenOptions);

impl OpenOptions {
    #[inline]
    pub fn new() -> Self {
        Self(crate::OpenOptions::new())
    }

    #[inline]
    pub fn read(&mut self, read: bool) -> &mut Self {
        self.0.read(read);
        self
    }

    #[inline]
    pub fn write(&mut self, write: bool) -> &mut Self {
        self.0.write(write);
        self
    }

    #[inline]
    pub fn append(&mut self, append: bool) -> &mut Self {
        self.0.append(append);
        self
    }

    #[inline]
    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.0.truncate(truncate);
        self
    }

    #[inline]
    pub fn create(&mut self, create: bool) -> &mut Self {
        self.0.create(create);
        self
    }

    #[inline]
    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.0.create_new(create_new);
        self
    }

    #[inline]
    pub fn custom_flags(&mut self, flags: i32) -> &mut Self {
        self.0.custom_flags(flags);
        self
    }

    #[inline]
    pub fn mode(&mut self, mode: u32) -> &mut Self {
        self.0.mode(mode);
        self
    }

    /// Opens the file at `path` with the configured options.
    pub async fn open(&self, path: impl AsRef<Path>) -> io::Result<File> {
        let path = path.as_ref();
        crate::blocking_async(|| self.0.open(path)).await.map(File)
    }
}

/// A directory entry returned by [`read_dir`].
#[derive(Debug)]
pub struct DirEntry(crate::DirEntry);

impl DirEntry {
    #[inline]
    pub fn path(&self) -> PathBuf {
        self.0.path()
    }

    #[inline]
    pub fn file_name(&self) -> OsString {
        self.0.file_name()
    }

    /// Returns the file type for this entry.
    pub async fn file_type(&self) -> io::Result<crate::FileType> {
        crate::blocking_async(|| self.0.file_type()).await
    }

    /// Returns the metadata for this entry.
    pub async fn metadata(&self) -> io::Result<crate::Metadata> {
        crate::blocking_async(|| self.0.metadata()).await
    }
}

/// Whether something exists at `path` (`false` only for `NotFound`; other errors propagate).
pub async fn exists(path: impl AsRef<Path>) -> io::Result<bool> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::exists(path)).await
}

/// Whether a directory exists at `path`.
pub async fn is_dir(path: impl AsRef<Path>) -> io::Result<bool> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::is_dir(path)).await
}

/// Whether a regular file exists at `path`.
pub async fn is_file(path: impl AsRef<Path>) -> io::Result<bool> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::is_file(path)).await
}

/// Queries metadata for `path`, following symlinks (`stat`).
pub async fn metadata(path: impl AsRef<Path>) -> io::Result<crate::Metadata> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::metadata(path)).await
}

/// Queries metadata for `path` without following symlinks (`lstat`).
pub async fn symlink_metadata(path: impl AsRef<Path>) -> io::Result<crate::Metadata> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::symlink_metadata(path)).await
}

/// Returns the canonical, absolute form of `path`.
pub async fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::canonicalize(path)).await
}

/// Reads the entire contents of a file into a byte vector.
pub async fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::read(path)).await
}

/// Reads the entire contents of a file into a UTF-8 string.
pub async fn read_to_string(path: impl AsRef<Path>) -> io::Result<String> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::read_to_string(path)).await
}

/// Writes `contents` to `path`, creating or truncating the file.
pub async fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let (path, contents) = (path.as_ref(), contents.as_ref());
    crate::blocking_async(|| crate::write(path, contents)).await
}

/// Creates a new empty directory at `path`.
pub async fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::create_dir(path)).await
}

/// Recursively creates a directory and all of its missing parent components.
pub async fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::create_dir_all(path)).await
}

/// Creates `path` and any missing parent directories, syncing each parent directory durably
/// after each `create_dir` step so MadSim can interleave or crash between directory creation
/// and parent sync. Also syncs the deepest already-existing directory's parent before creating
/// children (or returning when `path` already exists) so retries after a cancelled or failed
/// parent sync still make the directory durable.
pub async fn create_dir_all_durably(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    let mut missing = Vec::new();
    let mut cur = path;
    let mut existing = None;
    loop {
        if is_dir(cur).await? {
            existing = Some(cur);
            break;
        }
        missing.push(cur);
        let Some(parent) = cur.parent().filter(|parent| !parent.as_os_str().is_empty()) else {
            break;
        };
        cur = parent;
    }
    if let Some(anchor) = existing
        && let Some(parent) = anchor.parent()
    {
        let sync_parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
        sync_dir(sync_parent).await?;
    }
    for dir in missing.into_iter().rev() {
        match create_dir(dir).await {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && is_dir(dir).await? => {}
            made => made?,
        }
        let parent = dir.parent().filter(|parent| !parent.as_os_str().is_empty());
        sync_dir(parent.unwrap_or(Path::new("."))).await?;
    }
    Ok(())
}

/// Removes a file from the filesystem.
pub async fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::remove_file(path)).await
}

/// Removes an empty directory.
pub async fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::remove_dir(path)).await
}

/// Removes a directory and all of its contents.
pub async fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::remove_dir_all(path)).await
}

/// How the caller writes and syncs a staged metadata file.
#[derive(Clone, Copy)]
pub enum Staging {
    /// Sequential write, sync all metadata, close before rename.
    Sequential,
    /// Positional write, sync all metadata, keep the descriptor through rename.
    Positioned,
    /// Positional write, sync data, close before rename.
    DataOnly,
}

/// Identifies the failed operation so callers can retain their error context and cleanup rules.
#[derive(Clone, Copy)]
pub enum WriteStep<'a> {
    /// Opening the staging file.
    Create,
    /// Writing the staging file.
    Write,
    /// Syncing the staging file.
    SyncFile,
    /// Replacing the destination.
    Rename,
    /// Syncing the directory after the replacement is visible.
    SyncDir(&'a Path),
}

/// Replaces a metadata file with a synced sibling and makes the rename durable. The caller
/// owns the staging name and its cleanup, and supplies the directory after rename so it can
/// check for a fault at the boundary between visibility and durability.
pub async fn write_durably<'a, E>(
    staged: &Path,
    path: &Path,
    bytes: &[u8],
    staging: Staging,
    after_rename: impl FnOnce() -> Result<&'a Path, E>,
    error: impl Fn(WriteStep<'a>, io::Error) -> E,
) -> Result<(), E> {
    let mut file = match staging {
        Staging::DataOnly => {
            OpenOptions::new().write(true).create(true).truncate(true).open(staged).await
        }
        _ => File::create(staged).await,
    }
    .map_err(|err| error(WriteStep::Create, err))?;
    match staging {
        Staging::Sequential => file.write_all(bytes).await,
        _ => file.write_all_at(bytes, 0).await,
    }
    .map_err(|err| error(WriteStep::Write, err))?;
    match staging {
        Staging::DataOnly => file.sync_data().await,
        _ => file.sync_all().await,
    }
    .map_err(|err| error(WriteStep::SyncFile, err))?;
    {
        let _held = match staging {
            Staging::Positioned => Some(file),
            _ => {
                drop(file);
                None
            }
        };
        rename(staged, path).await.map_err(|err| error(WriteStep::Rename, err))?;
    }
    let dir = after_rename()?;
    sync_dir(dir).await.map_err(|err| error(WriteStep::SyncDir(dir), err))
}

/// Atomically renames `from` to `to`.
pub async fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    rename_with(from, to, || {}).await
}

/// Publishes a successful rename before a simulated post-syscall delay
/// can suspend the caller. The callback must only update in-memory state.
pub async fn rename_with(
    from: impl AsRef<Path>,
    to: impl AsRef<Path>,
    publish: impl FnOnce(),
) -> io::Result<()> {
    let (from, to) = (from.as_ref(), to.as_ref());
    crate::blocking_async(|| {
        crate::rename(from, to)?;
        publish();
        Ok(())
    })
    .await
}

/// Creates a hard link `dst` pointing to `src`.
pub async fn hard_link(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> io::Result<()> {
    let (src, dst) = (src.as_ref(), dst.as_ref());
    crate::blocking_async(|| crate::hard_link(src, dst)).await
}

/// Copies the contents of `from` to `to`.
pub async fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    let (from, to) = (from.as_ref(), to.as_ref());
    crate::blocking_async(|| crate::copy(from, to)).await
}

/// Streaming async iterator over directory entries returned by [`read_dir`].
#[derive(Debug)]
pub struct ReadDir(crate::ReadDir);

impl ReadDir {
    /// Returns the next entry in the directory, or `Ok(None)` at the end.
    pub async fn next_entry(&mut self) -> io::Result<Option<DirEntry>> {
        crate::blocking_async(|| self.0.next().transpose()).await.map(|entry| entry.map(DirEntry))
    }
}

/// Opens a streaming async reader over the entries of directory `path`.
///
/// Each entry is fetched inside `blocking_async` via [`ReadDir::next_entry`] so callers can
/// process or remove entries incrementally across `.await` points without buffering the whole
/// directory in memory or calling `ReadDir::next` outside `may_block`.
pub async fn read_dir(path: impl AsRef<Path>) -> io::Result<ReadDir> {
    let path = path.as_ref();
    crate::blocking_async(|| crate::read_dir(path)).await.map(ReadDir)
}

/// Syncs directory `path`'s entries durably (`open` followed by `sync_all`).
pub async fn sync_dir(path: impl AsRef<Path>) -> io::Result<()> {
    let dir = File::open(path).await?;
    dir.sync_all().await
}

/// Async exclusive advisory file lock mirroring [`crate::Flock`].
#[derive(Debug)]
pub struct Flock {
    _inner: crate::Flock,
}

impl Flock {
    /// Attempts to acquire an exclusive non-blocking lock on `file` (`flock(LOCK_EX | LOCK_NB)`).
    pub async fn try_lock(file: File) -> io::Result<Self> {
        crate::blocking_async(|| crate::Flock::try_lock(file.into_inner()))
            .await
            .map(|_inner| Self { _inner })
    }
}
