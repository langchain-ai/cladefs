// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell directory with its data files through a page cache of the process's
//! ([`crate::pages`], TASK-433): what every directory a cell opens is, the host's
//! ([`crate::HostDir`]) and one in memory ([`crate::MemDir`]) alike, so that no cell, a test's
//! no more than a host's, runs around it.
//!
//! Its extents' files (`data`) are held in the cache, one set of pages a file however many times
//! and by whatever names it is opened: any opening of a name whose file is cached shares its
//! pages, however it is opened, so that what of it is dirty is nowhere else. Its other files, logs
//! and descriptions, written a little at a time and read back seldom, go to the directory's own
//! as they are. A file removed, or replaced by a rename, is unlinked, unless it is at another name
//! still: its openings go on with its pages, and the last drops them, the dirty ones unwritten.

use crate::dir::{Dir, DirFile, File};
use crate::pages::{Cached, PageCache, WeakCached};
use crate::sync::Mutex;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// A directory, `D`, its extents' files through a page cache. See the module docs.
pub struct CachedDir<D: Dir> {
    shared: Arc<Shared<D>>,
}

struct Shared<D: Dir> {
    dir: D,
    cache: Arc<PageCache>,
    /// Its extents' files open, by name, each with its pages; a file's pages go with its last
    /// opening, its dirty ones written back.
    files: Mutex<HashMap<String, WeakCached<D::File>>>,
}

/// Its clones are the same directory: they share its files' pages.
impl<D: Dir> Clone for CachedDir<D> {
    fn clone(&self) -> Self {
        Self { shared: self.shared.clone() }
    }
}

impl<D: Dir> CachedDir<D> {
    /// `dir`, its extents' files through `cache`.
    pub fn over(dir: D, cache: Arc<PageCache>) -> Self {
        Self { shared: Arc::new(Shared { dir, cache, files: Mutex::default() }) }
    }

    /// The directory under the cache.
    pub fn under(&self) -> &D {
        &self.shared.dir
    }

    /// The cache its files' pages are in.
    pub fn cache(&self) -> &Arc<PageCache> {
        &self.shared.cache
    }

    /// The opening of the file at `path`, if it is cached and open.
    fn cached(&self, path: &str) -> Option<Cached<D::File>> {
        self.shared.files.lock().unwrap().get(path).and_then(WeakCached::upgrade)
    }

    /// `file`, opened at `path`, as the cell's: through the cache if it is an extents' file, or
    /// if an opening of it is.
    fn file(&self, path: &str, file: D::File, data: bool) -> io::Result<CachedFile<D::File>> {
        let mut files = self.shared.files.lock().unwrap();
        files.retain(|_, file| file.held());
        if let Some(open) = files.get(path).and_then(WeakCached::upgrade) {
            return Ok(CachedFile::Cached(open));
        }
        if !data {
            return Ok(CachedFile::Raw(file));
        }
        let opened = Cached::on_disk(file, &self.shared.cache, self.shared.dir.disk().cloned())?;
        files.insert(path.to_owned(), opened.downgrade());
        Ok(CachedFile::Cached(opened))
    }

    /// `gone`, a file no longer at a name of `files`, unlinked unless it is still at another: its
    /// last opening drops its pages unwritten. Opening none of them, under the directory's lock:
    /// an opening made here, gone as its file's last, would wait there for the file's write-back
    /// (board 14235).
    fn forget(files: &HashMap<String, WeakCached<D::File>>, gone: Option<WeakCached<D::File>>) {
        let Some(gone) = gone.filter(WeakCached::held) else { return };
        if !files.values().any(|other| other.same(&gone)) {
            gone.unlink();
        }
    }
}

impl<D: Dir> Dir for CachedDir<D> {
    type File = CachedFile<D::File>;

    /// A file made anew at a name holds nothing of one there before.
    fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
        let file = self.shared.dir.create(path, data)?;
        {
            let mut files = self.shared.files.lock().unwrap();
            let gone = files.remove(path);
            Self::forget(&files, gone);
        }
        match self.file(path, file, data) {
            Ok(cached) => Ok(cached),
            Err(err) => {
                // Remove the newly created inode if reading its initial size failed so a retry
                // does not hit EEXIST (board 15015, review 245).
                let _ = self.shared.dir.remove(path);
                Err(err)
            }
        }
    }

    fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
        let file = self.shared.dir.open(path, data)?;
        self.file(path, file, data)
    }

    /// And unlinks its pages, unless it is at another name still: its last opening drops them.
    fn remove(&self, path: &str) -> io::Result<()> {
        self.shared.dir.remove(path)?;
        let mut files = self.shared.files.lock().unwrap();
        let gone = files.remove(path);
        Self::forget(&files, gone);
        Ok(())
    }

    /// A file it replaces is unlinked, unless it is at another name still.
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared.dir.rename(from, to)?;
        let mut files = self.shared.files.lock().unwrap();
        let moved = files.remove(from);
        let replaced = files.remove(to);
        if let Some(moved) = moved {
            files.insert(to.to_owned(), moved);
        }
        Self::forget(&files, replaced);
        Ok(())
    }

    /// A file it replaces is unlinked, unless it is at another name still.
    fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.shared.dir.replace(path, bytes)?;
        let mut files = self.shared.files.lock().unwrap();
        let replaced = files.remove(path);
        Self::forget(&files, replaced);
        Ok(())
    }

    fn link(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared.dir.link(from, to)?;
        let mut files = self.shared.files.lock().unwrap();
        if let Some(linked) = files.get(from).cloned() {
            files.insert(to.to_owned(), linked);
        }
        Ok(())
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        self.shared.dir.create_dir(path)
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.shared.dir.list(path)
    }

    /// Each data file open as long as its pages go, written back or not.
    fn entries(&self) -> io::Result<Vec<DirFile>> {
        let mut found = self.shared.dir.entries()?;
        for file in found.iter_mut().filter(|file| !file.dir) {
            if let Some(cached) = self.cached(&file.path) {
                file.len = file.len.max(cached.size()?);
            }
        }
        Ok(found)
    }

    crate::dir::delegate_dir_passthrough!();

    fn take(&self) -> io::Result<()> {
        self.shared.dir.take()
    }

    fn let_go(&self) {
        self.shared.dir.let_go()
    }

    /// A file given to the host by its path, as the host's cache of objects takes one by renaming
    /// it (TASK-165.8), has its dirty pages written back first, and, taken, its pages dropped: the
    /// host reads and moves it around the cache.
    fn prepare_give(&self, path: &str) -> io::Result<Option<PathBuf>> {
        if let Some(cached) = self.cached(path) {
            cached.write_back_whole()?;
        }
        self.shared.dir.prepare_give(path)
    }

    fn finish_give(&self, path: &str) {
        if let Some(cached) =
            self.shared.files.lock().unwrap().remove(path).and_then(|weak| weak.upgrade())
        {
            cached.cancel();
        }
        self.shared.dir.finish_give(path);
    }

    fn concurrent(&self) -> bool {
        self.shared.dir.concurrent()
    }

    fn disk(&self) -> Option<&Arc<bucket_cell::host_disk::HostDisk>> {
        self.shared.dir.disk()
    }

    fn host(&self) -> Option<&Arc<crate::Host>> {
        self.shared.dir.host()
    }

    fn punch_pins(&self) -> Arc<crate::cell::PunchPins> {
        self.shared.dir.punch_pins()
    }
}

/// A file of a [`CachedDir`]: one of its extents' files, through the page cache, or any other, as
/// the directory under it has it.
pub enum CachedFile<F: File> {
    /// A file of no extents', as it is.
    Raw(F),
    /// An extents' file, through the page cache.
    Cached(Cached<F>),
}

impl<F: File> CachedFile<F> {
    /// The file under the cache.
    pub fn under(&self) -> &F {
        match self {
            Self::Raw(file) => file,
            Self::Cached(cached) => cached.file(),
        }
    }
}

impl<F: File> File for CachedFile<F> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.read_at(buf, offset),
            Self::Cached(cached) => cached.read_at(buf, offset),
        }
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.write_at(buf, offset),
            Self::Cached(cached) => cached.write_at(buf, offset),
        }
    }

    fn write_back(&self, offset: u64, len: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.write_back(offset, len),
            Self::Cached(cached) => cached.write_back(offset, len),
        }
    }

    fn write_behind(&self, offset: u64, len: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.write_behind(offset, len),
            Self::Cached(cached) => cached.write_behind(offset, len),
        }
    }

    fn size(&self) -> io::Result<u64> {
        match self {
            Self::Raw(file) => file.size(),
            Self::Cached(cached) => cached.size(),
        }
    }

    fn sync(&self) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.sync(),
            Self::Cached(cached) => cached.sync(),
        }
    }

    fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.punch(offset, len),
            Self::Cached(cached) => cached.punch(offset, len),
        }
    }

    fn truncate(&self, len: u64) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.truncate(len),
            Self::Cached(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    fn allocated(&self) -> io::Result<u64> {
        match self {
            Self::Raw(file) => file.allocated(),
            Self::Cached(cached) => cached.allocated(),
        }
    }
}
