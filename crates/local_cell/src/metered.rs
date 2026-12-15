// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell directory whose every change is counted in its footprint as it is made
//! ([`crate::footprint`], backlog doc-22, TASK-539.4): what every directory a cell opens is
//! outermost, over its page cache ([`crate::CachedDir`]), the host's ([`crate::HostDir`]) and one
//! in memory ([`crate::MemDir`]) alike, so that no cell, a test's no more than a host's, runs
//! around it. A write is counted as the page cache takes it; what changes a directory, as it is
//! changed, once the directory under it has changed it.

use crate::cached::CachedDir;
use crate::dir::{Dir, DirFile, File};
use crate::footprint::{FileLen, Footprint};
use crate::pages::PageCache;
use bucket_cell::host_disk::HostDisk;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// A directory, `D`, its changes counted. See the module docs.
pub struct Metered<D: Dir> {
    shared: Arc<Shared<D>>,
}

struct Shared<D: Dir> {
    dir: D,
    footprint: Arc<Footprint>,
}

/// Its clones are the same opening of its cell.
impl<D: Dir> Clone for Metered<D> {
    fn clone(&self) -> Self {
        Self { shared: self.shared.clone() }
    }
}

impl<D: Dir> Drop for Shared<D> {
    fn drop(&mut self) {
        self.footprint.detach();
    }
}

impl<D: Dir> Metered<D> {
    /// `dir`, its changes counted in `footprint`, its cell's: listed, if no other opening of it
    /// is alive, and counted as listed ([`Footprint::attach`]).
    pub fn over(dir: D, footprint: Arc<Footprint>) -> io::Result<Self> {
        footprint.attach(&dir)?;
        Ok(Self { shared: Arc::new(Shared { dir, footprint }) })
    }

    /// The directory under it.
    pub fn under(&self) -> &D {
        &self.shared.dir
    }

    /// Its cell's footprint.
    pub fn footprint(&self) -> &Arc<Footprint> {
        &self.shared.footprint
    }

    fn file(&self, file: D::File, len: Arc<FileLen>) -> MeteredFile<D::File> {
        MeteredFile { file, len, footprint: self.shared.footprint.clone() }
    }
}

impl<D: Dir> Metered<CachedDir<D>> {
    /// The page cache its files' pages are in.
    pub fn cache(&self) -> &Arc<PageCache> {
        self.under().cache()
    }
}

impl<D: Dir> Dir for Metered<D> {
    type File = MeteredFile<D::File>;

    fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
        let file = self.shared.dir.create(path, data)?;
        Ok(self.file(file, self.shared.footprint.made(path)))
    }

    fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
        let file = self.shared.dir.open(path, data)?;
        let len = self.shared.footprint.opened(path, || file.size())?;
        Ok(self.file(file, len))
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.shared.dir.remove(path)?;
        self.shared.footprint.removed(path);
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared.dir.rename(from, to)?;
        self.shared.footprint.renamed(from, to);
        Ok(())
    }

    fn link(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared.dir.link(from, to)?;
        self.shared.footprint.linked(from, to);
        Ok(())
    }

    fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        // Hold the footprint's replacement lock across BOTH the inner directory `replace` and the
        // footprint reconciliation so an earlier replacement cannot uncount a later replacement's
        // surviving temporary file (review 470 #2974).
        self.shared.footprint.with_replace(|| {
            let temp = self.shared.dir.replace_temp(path);
            // Count the replacement file alongside the existing file while `dir.replace` writes it
            // so `take_peak` and live admission observe both files on disk together (board 14993).
            let staged = self.shared.footprint.stage_replace(path, bytes.len() as u64);
            match self.shared.dir.replace(path, bytes) {
                Ok(()) => {
                    // Uncount any crash-leftover temporary file that an earlier relist counted
                    // before `replace` unlinked/renamed it, only for directories that actually
                    // stage through a temporary sibling (board 5448, review 469 #2970).
                    if let Some(new) = temp {
                        self.shared.footprint.removed(&new);
                    }
                    self.shared.footprint.commit_replace(path, staged);
                    Ok(())
                }
                Err(err) => {
                    drop(staged);
                    // Reconcile any temporary file with the footprint on failure: uncount if
                    // removed, count its actual size if cleanup left it on disk, or keep a
                    // conservative charge of at least `bytes.len()` if inspecting it also fails
                    // (board 5448, review 469 #2969).
                    if let Some(new) = temp {
                        match self.shared.dir.open(&new, false) {
                            Ok(file) => match file.size() {
                                Ok(len) => self.shared.footprint.replaced(&new, len),
                                // Unsized: the conservative charge; the replace's error returned.
                                Err(_) => self.shared.footprint.at_least(&new, bytes.len() as u64),
                            },
                            Err(open_err) if open_err.kind() == io::ErrorKind::NotFound => {
                                self.shared.footprint.removed(&new);
                            }
                            // Unopened: the conservative charge; the replace's error returned.
                            Err(_) => {
                                self.shared.footprint.at_least(&new, bytes.len() as u64);
                            }
                        }
                    }
                    Err(err)
                }
            }
        })
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        self.shared.dir.create_dir(path)?;
        self.shared.footprint.made_dir(path);
        Ok(())
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.shared.dir.list(path)
    }

    fn entries(&self) -> io::Result<Vec<DirFile>> {
        self.shared.dir.entries()
    }

    crate::dir::delegate_dir_passthrough!();

    /// The first taking in this process lists it anew ([`Footprint::taken`]): other processes may
    /// have changed it while they had it.
    fn take(&self) -> io::Result<()> {
        self.shared.dir.take()?;
        self.shared.footprint.taken(&self.shared.dir).inspect_err(|_| self.shared.dir.let_go())
    }

    fn let_go(&self) {
        self.shared.footprint.let_go();
        self.shared.dir.let_go()
    }

    /// Taken, it goes from the cell, as a removal takes it.
    fn prepare_give(&self, path: &str) -> io::Result<Option<PathBuf>> {
        self.shared.dir.prepare_give(path)
    }

    fn finish_give(&self, path: &str) {
        self.shared.dir.finish_give(path);
        self.shared.footprint.removed(path);
    }

    fn concurrent(&self) -> bool {
        self.shared.dir.concurrent()
    }

    fn disk(&self) -> Option<&Arc<HostDisk>> {
        self.shared.dir.disk()
    }

    fn footprint(&self) -> Option<&Arc<Footprint>> {
        Some(&self.shared.footprint)
    }

    fn host(&self) -> Option<&Arc<crate::Host>> {
        self.shared.dir.host()
    }

    fn punch_pins(&self) -> Arc<crate::cell::PunchPins> {
        self.shared.dir.punch_pins()
    }
}

/// A file of a [`Metered`] directory: its writes counted as far as they go.
pub struct MeteredFile<F: File> {
    file: F,
    len: Arc<FileLen>,
    footprint: Arc<Footprint>,
}

impl<F: File> MeteredFile<F> {
    /// The file under it.
    pub fn under(&self) -> &F {
        &self.file
    }

    /// Disk bytes that writing `[offset, offset + len)` and extending the file to at least
    /// `target_len` could newly charge (review 705 #4377).
    pub fn write_charge(&self, offset: u64, len: u64, target_len: u64) -> u64 {
        self.len.write_charge(offset, len, target_len)
    }
}

impl<F: File> File for MeteredFile<F> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_at(buf, offset)
    }

    /// Counted as far as it went: one failing may have grown the file part way, as a partial
    /// write does, which its size and allocated blocks say. For reopened or hole-punched sparse
    /// files (`state.len < state.size`), reconciles upward against `allocated()` so retries
    /// overwriting already-allocated blocks remain idempotent while newly filled holes are
    /// charged accurately (review 705 #4377, review 713).
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        let was_sparse = !buf.is_empty() && self.len.is_sparse();
        let written = self.file.write_at(buf, offset);
        if !buf.is_empty() {
            match &written {
                Ok(()) => {
                    self.len.grow(&self.footprint, offset + buf.len() as u64);
                    if was_sparse {
                        match self.file.allocated() {
                            Ok(allocated) => self.len.settle_up(&self.footprint, allocated),
                            // If `allocated()` fails on a sparse file, fall back conservatively to
                            // charging the written span so newly filled holes are not missed.
                            Err(_) => {
                                self.len.grow_range(&self.footprint, offset, buf.len() as u64);
                            }
                        }
                    }
                }
                // Failed: its length/blocks what the file holds now; the error is the caller's.
                Err(_) => {
                    if let Ok(size) = self.file.size() {
                        self.len.grow(&self.footprint, size);
                    }
                    if let Ok(allocated) = self.file.allocated() {
                        self.len.settle_up(&self.footprint, allocated);
                    }
                }
            }
        }
        written
    }

    fn write_back(&self, offset: u64, len: u64) -> io::Result<()> {
        self.file.write_back(offset, len)
    }

    fn write_behind(&self, offset: u64, len: u64) -> io::Result<()> {
        self.file.write_behind(offset, len)
    }

    fn size(&self) -> io::Result<u64> {
        self.file.size()
    }

    fn sync(&self) -> io::Result<()> {
        self.file.sync()
    }

    /// cladefs: counted as the blocks it takes after (TASK-698.2).
    fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
        self.file.punch(offset, len)?;
        self.len.settle(&self.footprint, self.file.allocated()?);
        Ok(())
    }

    /// cladefs: truncated in place, updating logical size and discharging only truncated tail
    /// blocks while preserving sparse interior reservation (board 16208, review 702 #4356/#4357).
    fn truncate(&self, len: u64) -> io::Result<()> {
        let truncated = self.file.truncate(len);
        match &truncated {
            Ok(()) => self.len.shrink(&self.footprint, len),
            // Failed: reconcile with whatever size the file holds now; the error is the caller's.
            Err(_) => {
                if let Ok(size) = self.file.size() {
                    self.len.shrink(&self.footprint, size);
                }
            }
        }
        truncated
    }

    fn allocated(&self) -> io::Result<u64> {
        self.file.allocated()
    }
}
