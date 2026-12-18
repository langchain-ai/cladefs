// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a file system in memory that a crash leaves as a power loss would: cladefs's one crash
//! model of a host's disk, which each simulated host's disk is (`sim`, under madsim), and the
//! directories of the cells' own crash tests (`local_cell::MemDisk`), so that the two crash alike
//! (board 8264).
//!
//! It is a tree of inodes from its root: files, holding bytes, and directories, holding entries,
//! each a name and an inode. What is durable is a file's bytes as of its last sync, a directory's
//! entries as of its last sync, and a directory once made and anything synced since, as a sync of
//! anything commits a journaling file system's journal, as ext4 and XFS have it (board 5748). What
//! changed since, files' writes and lengths set, and directories' entries made, removed or renamed,
//! each in order, is kept beside. A crash ([`Fs::crashed`]) keeps what was durable and any of what
//! changed since, as its seed says, each change kept or not in order, each sector of each write
//! whole, not at all, and, corrupting, garbage, or torn, its garbage in the bytes it changes alone
//! ([`crate::crash`]); what no entry reaches from the root after goes.
//!
//! It checks what a POSIX file system checks, failing as it does (`ENOENT`, `EEXIST`, `ENOTDIR`,
//! `EISDIR`, `ENOTEMPTY`, `EINVAL`), and no more: a rename goes over a file there, as `rename(2)`
//! does. What fails besides, a disk's faults, a crash interrupting a run of operations, a disk
//! full, its users add. No symbolic links; a path's names are taken from the root, `.` and `..`
//! resolved: `a/b` is `/a/b`, and the empty path the root.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// The blocks a file gives back ([`Fs::punch`]), and counts allocated.
const HOLE: u64 = 4096;

/// Upper bound on an in-memory file's logical length so sparse extensions cannot exhaust host RAM
/// while materializing zero-filled gaps in [`FileData::data`], while staying well above default
/// max extents (64 MiB + framing trailer) and default segment limits (96 MiB) (review 362 #2134,
/// review 363 #2140).
pub const MAX_FILE_LEN: u64 = 256 << 20;

/// The inode of the root.
const ROOT: u64 = 1;

pub(crate) fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

/// A file system in memory (see the module's docs).
#[derive(Clone)]
pub struct Fs {
    inodes: BTreeMap<u64, Inode>,
    next: u64,
    /// The directories made since the last sync of anything: their parents, names and inodes
    /// (board 5748).
    making: Vec<(u64, OsString, u64)>,
}

/// What `stat` says of a file or directory of an [`Fs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub inode: u64,
    pub dir: bool,
    /// A file's bytes; a directory's entries.
    pub len: u64,
    /// The bytes it takes of the disk: a file's, but for its holes ([`Fs::punch`]); a block, a
    /// directory's.
    pub allocated: u64,
    pub modified: SystemTime,
}

#[derive(Clone)]
enum Inode {
    File(FileData),
    Dir(DirData),
}

#[derive(Clone)]
struct FileData {
    data: Vec<u8>,
    durable: Vec<u8>,
    /// What changed since its last sync, in order.
    changes: Vec<FileChange>,
    /// Its blocks of [`HOLE`] bytes given back, or never written: past its end once it was
    /// extended, as a file system leaves a file's extension sparse (board 15001). Written since,
    /// none.
    holes: BTreeSet<u64>,
    /// Its holes as of its last sync, which a crash keeps where its bytes there are zeros still
    /// (board 5452).
    durable_holes: BTreeSet<u64>,
    modified: SystemTime,
}

#[derive(Clone)]
enum FileChange {
    Write(usize, Vec<u8>),
    SetLen(usize),
}

#[derive(Clone, Default)]
struct DirData {
    entries: BTreeMap<OsString, u64>,
    durable: BTreeMap<OsString, u64>,
    /// What changed since its last sync, in order.
    changes: Vec<DirChange>,
}

#[derive(Clone)]
enum DirChange {
    /// An entry made, or put over the one there.
    Set(OsString, u64),
    Remove(OsString),
    /// An entry renamed within the directory, at once.
    Rename(OsString, OsString, u64),
}

impl DirChange {
    fn apply(&self, entries: &mut BTreeMap<OsString, u64>) {
        match self {
            DirChange::Set(name, inode) => drop(entries.insert(name.clone(), *inode)),
            DirChange::Remove(name) => drop(entries.remove(name)),
            DirChange::Rename(from, to, inode) => {
                if entries.remove(from).is_some() {
                    entries.insert(to.clone(), *inode);
                }
            }
        }
    }
}

impl FileData {
    fn new(data: Vec<u8>) -> Self {
        Self {
            durable: data.clone(),
            data,
            changes: Vec::new(),
            holes: BTreeSet::new(),
            durable_holes: BTreeSet::new(),
            // madsim supplies the virtual clock through clock_gettime and gettimeofday.
            modified: SystemTime::now(),
        }
    }

    fn write(&mut self, at: usize, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.data.len() < at + bytes.len() {
            self.extend(at + bytes.len());
        }
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
        let blocks = at as u64 / HOLE..(at + bytes.len()).div_ceil(HOLE as usize) as u64;
        self.holes.retain(|block| !blocks.contains(block));
        self.changes.push(FileChange::Write(at, bytes.to_vec()));
        // madsim supplies the virtual clock through clock_gettime and gettimeofday.
        self.modified = SystemTime::now();
    }

    /// Extends it to `len` bytes, with zeros: its whole blocks past its end holes, as a file
    /// system leaves a file's extension, whose `SEEK_DATA` finds no data there (board 15001).
    fn extend(&mut self, len: usize) {
        let blocks = (self.data.len() as u64).div_ceil(HOLE)..(len as u64).div_ceil(HOLE);
        self.holes.extend(blocks);
        grow(&mut self.data, len);
    }

    fn allocated(&self) -> u64 {
        let blocks = (self.data.len() as u64).div_ceil(HOLE);
        let holes = self.holes.range(..blocks).count() as u64;
        (blocks - holes) * HOLE
    }

    /// As a crash leaves it, of `data`: its holes as of its last sync, those still within `data`
    /// and zeros through EOF there, what a write since the sync, kept, filled no more (board 5452);
    /// and the whole blocks past its end as of its last sync that hold zeros, as an extension since
    /// leaves them (board 15001).
    fn crashed(&self, data: Vec<u8>) -> Self {
        let zeros = |block: u64| {
            let start = (block * HOLE) as usize;
            let end = (start + HOLE as usize).min(data.len());
            start < end && data[start..end].iter().all(|&b| b == 0)
        };
        let extended = (self.durable.len() as u64).div_ceil(HOLE)..(data.len() as u64 / HOLE);
        let holes: BTreeSet<u64> =
            self.durable_holes.iter().copied().chain(extended).filter(|&b| zeros(b)).collect();
        let durable_holes = holes.clone();
        Self { holes, durable_holes, modified: self.modified, ..Self::new(data) }
    }
}

impl Inode {
    fn stat(&self, inode: u64) -> Stat {
        match self {
            Inode::File(file) => Stat {
                inode,
                dir: false,
                len: file.data.len() as u64,
                allocated: file.allocated(),
                modified: file.modified,
            },
            Inode::Dir(dir) => Stat {
                inode,
                dir: true,
                len: dir.entries.len() as u64,
                allocated: HOLE,
                modified: SystemTime::UNIX_EPOCH,
            },
        }
    }
}

impl Default for Fs {
    fn default() -> Self {
        Self::new()
    }
}

impl Fs {
    /// An empty file system: its root, durable.
    pub fn new() -> Self {
        let inodes = BTreeMap::from([(ROOT, Inode::Dir(DirData::default()))]);
        Self { inodes, next: ROOT + 1, making: Vec::new() }
    }

    fn file(&mut self, inode: u64) -> io::Result<&mut FileData> {
        match self.inodes.get_mut(&inode) {
            Some(Inode::File(file)) => Ok(file),
            Some(Inode::Dir(_)) => Err(errno(libc::EISDIR)),
            None => Err(errno(libc::EBADF)),
        }
    }

    fn dir(&mut self, inode: u64) -> io::Result<&mut DirData> {
        match self.inodes.get_mut(&inode) {
            Some(Inode::Dir(dir)) => Ok(dir),
            Some(Inode::File(_)) => Err(errno(libc::ENOTDIR)),
            None => Err(errno(libc::ENOENT)),
        }
    }

    /// The inode `names` lead to from the root.
    fn resolve(&self, names: &[OsString]) -> io::Result<u64> {
        let mut at = ROOT;
        for name in names {
            at = match self.inodes.get(&at) {
                Some(Inode::Dir(dir)) => {
                    *dir.entries.get(name).ok_or_else(|| errno(libc::ENOENT))?
                }
                _ => return Err(errno(libc::ENOTDIR)),
            };
        }
        Ok(at)
    }

    /// The inode at `path`.
    pub fn lookup(&self, path: &Path) -> io::Result<u64> {
        self.resolve(&components(path))
    }

    /// The directory holding `path`'s entry, and its name: the root has none.
    pub fn parent(&self, path: &Path) -> io::Result<(u64, OsString)> {
        let mut names = components(path);
        let name = names.pop().ok_or_else(|| errno(libc::EEXIST))?;
        let dir = self.resolve(&names)?;
        match self.inodes.get(&dir) {
            Some(Inode::Dir(_)) => Ok((dir, name)),
            _ => Err(errno(libc::ENOTDIR)),
        }
    }

    /// What `stat` says of `inode`.
    pub fn stat(&self, inode: u64) -> io::Result<Stat> {
        Ok(self.inodes.get(&inode).ok_or_else(|| errno(libc::EBADF))?.stat(inode))
    }

    /// The bytes the file `inode` holds now, durable or not.
    pub fn data(&self, inode: u64) -> io::Result<&[u8]> {
        match self.inodes.get(&inode) {
            Some(Inode::File(file)) => Ok(&file.data),
            Some(Inode::Dir(_)) => Err(errno(libc::EISDIR)),
            None => Err(errno(libc::EBADF)),
        }
    }

    /// The entries of the directory at `path`, in order of their names.
    pub fn list(&self, path: &Path) -> io::Result<Vec<(OsString, Stat)>> {
        match self.inodes.get(&self.lookup(path)?) {
            Some(Inode::Dir(dir)) => Ok((dir.entries.iter())
                .map(|(name, &inode)| (name.clone(), self.inodes[&inode].stat(inode)))
                .collect()),
            _ => Err(errno(libc::ENOTDIR)),
        }
    }

    /// Every file and directory reachable from the root, but the root, by its path from it: a file
    /// once by each of its names.
    pub fn walk(&self) -> Vec<(PathBuf, Stat)> {
        let mut found = Vec::new();
        let mut dirs = vec![(PathBuf::new(), ROOT)];
        while let Some((path, number)) = dirs.pop() {
            let Some(Inode::Dir(dir)) = self.inodes.get(&number) else { continue };
            for (name, &child) in &dir.entries {
                let (path, stat) = (path.join(name), self.inodes[&child].stat(child));
                if stat.dir {
                    dirs.push((path.clone(), child));
                }
                found.push((path, stat));
            }
        }
        found
    }

    /// What it holds, as a disk counts it: `file` of the bytes each file takes, but for its holes,
    /// each file once however many names it has, and `dir` for each directory but the root.
    pub fn used(&self, file: impl Fn(u64) -> u64, dir: u64) -> u64 {
        let (mut seen, mut reached, mut used) = (BTreeSet::new(), vec![ROOT], 0);
        while let Some(number) = reached.pop() {
            if !seen.insert(number) {
                continue;
            }
            match &self.inodes[&number] {
                Inode::File(of) => used += file(of.allocated()),
                Inode::Dir(of) => {
                    used += if number == ROOT { 0 } else { dir };
                    reached.extend(of.entries.values());
                }
            }
        }
        used
    }

    /// The allocated bytes `inode` would hold after writing `len` bytes at `offset` (accounting
    /// for both newly filled holes and sparse extension blocks that remain holes; board 15491).
    pub fn allocated_after_write(&self, inode: u64, offset: u64, len: u64) -> io::Result<u64> {
        let file = match self.inodes.get(&inode) {
            Some(Inode::File(file)) => file,
            Some(Inode::Dir(_)) => return Err(io::Error::from_raw_os_error(libc::EISDIR)),
            None => return Err(io::Error::from_raw_os_error(libc::ENOENT)),
        };
        if len == 0 {
            return Ok(file.allocated());
        }
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= MAX_FILE_LEN)
            .ok_or_else(|| errno(libc::EFBIG))?;
        let old_blocks = (file.data.len() as u64).div_ceil(HOLE);
        let new_blocks = old_blocks.max(end.div_ceil(HOLE));
        let w_start = offset / HOLE;
        let w_end = end.div_ceil(HOLE);
        let old_holes = file.holes.range(..old_blocks).count() as u64;
        let filled_old_holes = if w_start < old_blocks {
            file.holes.range(w_start..w_end.min(old_blocks)).count() as u64
        } else {
            0
        };
        let ext_overlap = new_blocks.min(w_end).saturating_sub(old_blocks.max(w_start));
        let new_ext_holes = (new_blocks - old_blocks).saturating_sub(ext_overlap);
        let total_holes = (old_holes - filled_old_holes) + new_ext_holes;
        Ok((new_blocks - total_holes) * HOLE)
    }

    fn change(&mut self, dir: u64, change: DirChange) -> io::Result<()> {
        let dir = self.dir(dir)?;
        change.apply(&mut dir.entries);
        dir.changes.push(change);
        Ok(())
    }

    fn make(&mut self, inode: Inode) -> u64 {
        let number = self.next;
        self.next += 1;
        self.inodes.insert(number, inode);
        number
    }

    /// Makes an empty file at `path`, where nothing is: its entry durable once its directory is
    /// synced.
    pub fn create(&mut self, path: &Path) -> io::Result<u64> {
        let (parent, name) = self.parent(path)?;
        if self.dir(parent)?.entries.contains_key(&name) {
            return Err(errno(libc::EEXIST));
        }
        let made = self.make(Inode::File(FileData::new(Vec::new())));
        self.change(parent, DirChange::Set(name, made))?;
        Ok(made)
    }

    /// Puts at `path`, over any file there, at once, a file of `bytes` made, written and synced
    /// beside it: a crash keeps the one there before or this, until its directory is synced.
    pub fn replace(&mut self, path: &Path, bytes: &[u8]) -> io::Result<u64> {
        let (parent, name) = self.parent(path)?;
        if let Some(&there) = self.dir(parent)?.entries.get(&name)
            && let Some(Inode::Dir(_)) = self.inodes.get(&there)
        {
            return Err(errno(libc::EISDIR));
        }
        let made = self.make(Inode::File(FileData::new(bytes.to_vec())));
        self.change(parent, DirChange::Set(name, made))?;
        Ok(made)
    }

    /// Makes a directory at `path`: an entry of its parent's like a file's, durable at the next
    /// sync of anything (board 5748): a crash before loses it, or keeps it, with all under it.
    pub fn create_dir(&mut self, path: &Path) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        if self.dir(parent)?.entries.contains_key(&name) {
            return Err(errno(libc::EEXIST));
        }
        let made = self.make(Inode::Dir(DirData::default()));
        self.making.push((parent, name.clone(), made));
        self.change(parent, DirChange::Set(name, made))
    }

    /// Removes the entry at `path`: of a file, or of an empty directory if `dir`.
    pub fn remove(&mut self, path: &Path, dir: bool) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        let inode = *self.dir(parent)?.entries.get(&name).ok_or_else(|| errno(libc::ENOENT))?;
        match (self.inodes.get(&inode), dir) {
            (Some(Inode::Dir(_)), false) => return Err(errno(libc::EISDIR)),
            (Some(Inode::File(_)), true) => return Err(errno(libc::ENOTDIR)),
            (Some(Inode::Dir(of)), true) if !of.entries.is_empty() => {
                return Err(errno(libc::ENOTEMPTY));
            }
            _ => {}
        }
        self.change(parent, DirChange::Remove(name))
    }

    /// Removes the entry at `path` and, a directory, all under it, each entry of each directory
    /// first.
    pub fn remove_all(&mut self, path: &Path) -> io::Result<()> {
        let inode = self.lookup(path)?;
        if let Some(Inode::Dir(dir)) = self.inodes.get(&inode) {
            let names: Vec<OsString> = dir.entries.keys().cloned().collect();
            for name in names {
                self.remove_all(&path.join(name))?;
            }
            return self.remove(path, true);
        }
        self.remove(path, false)
    }

    /// Renames the entry at `from` to `to`, over what is there, as `rename(2)` does: within a
    /// directory at once, a crash leaving it at one or the other; from one directory to another,
    /// its entry in each durable as that directory is synced, so that a crash may leave it at both,
    /// or at neither.
    pub fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        let (source, name) = self.parent(from)?;
        let inode = *self.dir(source)?.entries.get(&name).ok_or_else(|| errno(libc::ENOENT))?;
        let (target, to_name) = self.parent(to)?;
        let moving_dir = matches!(self.inodes.get(&inode), Some(Inode::Dir(_)));
        if let Some(&there) = self.dir(target)?.entries.get(&to_name) {
            if there == inode {
                return Ok(());
            }
            match (self.inodes.get(&there), moving_dir) {
                (Some(Inode::Dir(_)), false) => return Err(errno(libc::EISDIR)),
                (Some(Inode::File(_)), true) => return Err(errno(libc::ENOTDIR)),
                (Some(Inode::Dir(of)), true) if !of.entries.is_empty() => {
                    return Err(errno(libc::ENOTEMPTY));
                }
                _ => {}
            }
        }
        if moving_dir && self.within(to, inode) {
            return Err(errno(libc::EINVAL));
        }
        if source == target {
            return self.change(source, DirChange::Rename(name, to_name, inode));
        }
        self.change(target, DirChange::Set(to_name, inode))?;
        self.change(source, DirChange::Remove(name))
    }

    /// Whether `path`, or a directory above it, is the directory `inode`.
    fn within(&self, path: &Path, inode: u64) -> bool {
        let mut at = ROOT;
        for name in components(path) {
            if at == inode {
                return true;
            }
            match self.inodes.get(&at) {
                Some(Inode::Dir(dir)) => match dir.entries.get(&name) {
                    Some(next) => at = *next,
                    None => return false,
                },
                _ => return false,
            }
        }
        at == inode
    }

    /// Makes `to`, where nothing is, another name of the file at `from` (a hard link): durable once
    /// `to`'s directory is synced.
    pub fn link(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        let inode = self.lookup(from)?;
        self.file(inode)?;
        let (parent, name) = self.parent(to)?;
        if self.dir(parent)?.entries.contains_key(&name) {
            return Err(errno(libc::EEXIST));
        }
        self.change(parent, DirChange::Set(name, inode))
    }

    /// Writes `bytes` at `offset` of the file `inode`, past its end if they go there.
    pub fn write(&mut self, inode: u64, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let file = self.file(inode)?;
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= MAX_FILE_LEN)
            .ok_or_else(|| errno(libc::EFBIG))?;
        let _ = end;
        file.write(offset as usize, bytes);
        Ok(())
    }

    /// Cuts or extends the file `inode` to `len` bytes, extended with zeros.
    pub fn set_len(&mut self, inode: u64, len: u64) -> io::Result<()> {
        if len > MAX_FILE_LEN {
            return Err(errno(libc::EFBIG));
        }
        let file = self.file(inode)?;
        match file.data.len() < len as usize {
            true => file.extend(len as usize),
            false => {
                file.data.truncate(len as usize);
                file.holes.retain(|&block| block < len.div_ceil(HOLE));
            }
        }
        file.changes.push(FileChange::SetLen(len as usize));
        // madsim supplies the virtual clock through clock_gettime and gettimeofday.
        file.modified = SystemTime::now();
        Ok(())
    }

    /// Gives the `len` bytes at `offset` of the file `inode` back to the disk, keeping its size:
    /// written as zeros, as a crash keeps or loses a write, and its whole blocks given back.
    pub fn punch(&mut self, inode: u64, offset: u64, len: u64) -> io::Result<()> {
        let file = self.file(inode)?;
        let end = offset.saturating_add(len).min(file.data.len() as u64);
        if offset >= end {
            return Ok(());
        }
        let (from, to) = (offset as usize, end as usize);
        file.data[from..to].fill(0);
        file.changes.push(FileChange::Write(from, vec![0; to - from]));
        file.holes.extend(offset.div_ceil(HOLE)..end / HOLE);
        // madsim supplies the virtual clock through clock_gettime and gettimeofday.
        file.modified = SystemTime::now();
        Ok(())
    }

    /// The ranges of the file `inode` below `size` that hold data: but for its holes, all of it.
    pub fn data_ranges(&self, inode: u64, size: u64) -> io::Result<Vec<Range<u64>>> {
        let holes = match self.inodes.get(&inode) {
            Some(Inode::File(file)) => &file.holes,
            Some(Inode::Dir(_)) => return Err(errno(libc::EISDIR)),
            None => return Err(errno(libc::EBADF)),
        };
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for block in (0..size.div_ceil(HOLE)).filter(|block| !holes.contains(block)) {
            let (start, end) = (block * HOLE, ((block + 1) * HOLE).min(size));
            match ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => ranges.push(start..end),
            }
        }
        Ok(ranges)
    }

    /// Makes the file `inode`'s bytes durable, or, of a directory, its entries; and commits the
    /// journal, every directory made since durable (board 5748).
    pub fn sync(&mut self, inode: u64) -> io::Result<()> {
        match self.inodes.get_mut(&inode) {
            Some(Inode::File(file)) => {
                file.durable = file.data.clone();
                file.durable_holes = file.holes.clone();
                file.changes.clear();
            }
            Some(Inode::Dir(dir)) => {
                dir.durable = dir.entries.clone();
                dir.changes.clear();
            }
            None => return Err(errno(libc::EBADF)),
        }
        self.journaled();
        Ok(())
    }

    /// A sync's commit of the file system's journal: every directory made since durable in its
    /// parent, if its parent holds it still (board 5748).
    fn journaled(&mut self) {
        for (parent, name, made) in std::mem::take(&mut self.making) {
            if let Some(Inode::Dir(dir)) = self.inodes.get_mut(&parent)
                && dir.entries.get(&name) == Some(&made)
            {
                dir.durable.insert(name, made);
            }
        }
    }

    /// The file system as a crash leaves it, as `seed` draws it (the module's docs): what was
    /// written since its file's last sync also garbage, or torn, if `corrupting`.
    pub fn crashed(&self, seed: u64, corrupting: bool) -> Fs {
        let mut rng = Rng(seed);
        let mut inodes = BTreeMap::new();
        // Each directory's entries as a crash leaves them, then what they reach from the root.
        let mut entries: BTreeMap<u64, BTreeMap<OsString, u64>> = BTreeMap::new();
        for (&number, inode) in &self.inodes {
            if let Inode::Dir(dir) = inode {
                let mut kept = dir.durable.clone();
                for change in &dir.changes {
                    if rng.flip() {
                        change.apply(&mut kept);
                    }
                }
                entries.insert(number, kept);
            }
        }
        // The directories given a place in the tree. Each change kept apart from the others, a
        // directory moved between parents may be left under two, or under itself, which no
        // journaling file system leaves, as it commits a rename's entries together: it keeps its
        // place first reached from the root alone (hotbed review 25, board 8330).
        let (mut placed, mut reached) = (BTreeSet::from([ROOT]), vec![ROOT]);
        while let Some(number) = reached.pop() {
            if inodes.contains_key(&number) {
                continue;
            }
            match self.inodes.get(&number) {
                Some(Inode::Dir(_)) => {
                    let mut kept = entries.remove(&number).unwrap_or_default();
                    kept.retain(|_, child| match self.inodes.get(child) {
                        Some(Inode::Dir(_)) => placed.insert(*child),
                        _ => true,
                    });
                    reached.extend(kept.values());
                    let dir = DirData { durable: kept.clone(), entries: kept, changes: Vec::new() };
                    inodes.insert(number, Inode::Dir(dir));
                }
                Some(Inode::File(file)) => {
                    let mut data = file.durable.clone();
                    for change in &file.changes {
                        match change {
                            FileChange::SetLen(len) => {
                                if rng.flip() {
                                    grow(&mut data, *len);
                                }
                            }
                            FileChange::Write(at, bytes) => {
                                let draw = &mut |n| rng.below(n);
                                crate::crash::write(&mut data, *at, bytes, corrupting, draw);
                            }
                        }
                    }
                    inodes.insert(number, Inode::File(file.crashed(data)));
                }
                None => {}
            }
        }
        Fs { inodes, next: self.next, making: Vec::new() }
    }

    /// Snapshots all subdirectories and files under `dir` into a portable [`Volume`] and removes
    /// `dir` from this filesystem (used under madsim to detach a crashed CSI PVC / WAL volume from
    /// a killed node and reattach it onto another node, board 16717).
    pub fn extract_dir(&mut self, dir: &Path) -> Volume {
        let Ok(root_inode) = self.lookup(dir) else {
            return Volume::default();
        };
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let mut stack = vec![(PathBuf::new(), root_inode)];
        while let Some((rel, inode)) = stack.pop() {
            match self.inodes.get(&inode) {
                Some(Inode::Dir(d)) => {
                    if !rel.as_os_str().is_empty() {
                        dirs.push(rel.clone());
                    }
                    for (name, &child) in &d.entries {
                        stack.push((rel.join(name), child));
                    }
                }
                Some(Inode::File(f)) => {
                    if !rel.as_os_str().is_empty() {
                        files.push((rel, f.data.clone()));
                    }
                }
                None => {}
            }
        }
        dirs.sort();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        if let Ok((parent, name)) = self.parent(dir)
            && let Ok(p) = self.dir(parent)
        {
            p.entries.remove(&name);
            p.durable.remove(&name);
        }
        Volume { dirs, files }
    }

    /// Durably installs `volume` at `dir` (creating missing parent directories and replacing any
    /// previous entry at `dir` so all installed directories and files are already durable).
    pub fn install_dir(&mut self, dir: &Path, volume: &Volume) {
        let names = components(dir);
        let Some((leaf, parents)) = names.split_last() else {
            return;
        };
        let mut cur = ROOT;
        for comp in parents {
            let next = match self.inodes.get(&cur) {
                Some(Inode::Dir(d)) => d.entries.get(comp).copied(),
                _ => None,
            };
            cur = match next {
                Some(inode) => inode,
                None => {
                    let made = self.make(Inode::Dir(DirData::default()));
                    if let Some(Inode::Dir(d)) = self.inodes.get_mut(&cur) {
                        d.entries.insert(comp.clone(), made);
                        d.durable.insert(comp.clone(), made);
                    }
                    made
                }
            };
        }
        // Replace any existing directory/file at `dir` cleanly with a fresh durable root dir.
        let vol_root = self.make(Inode::Dir(DirData::default()));
        if let Some(Inode::Dir(d)) = self.inodes.get_mut(&cur) {
            d.entries.insert(leaf.clone(), vol_root);
            d.durable.insert(leaf.clone(), vol_root);
        }

        let ensure_subdir = |fs: &mut Fs, rel: &Path| -> u64 {
            let mut at = vol_root;
            for comp in components(rel) {
                let next = match fs.inodes.get(&at) {
                    Some(Inode::Dir(d)) => d.entries.get(&comp).copied(),
                    _ => None,
                };
                at = match next {
                    Some(inode) => inode,
                    None => {
                        let made = fs.make(Inode::Dir(DirData::default()));
                        if let Some(Inode::Dir(d)) = fs.inodes.get_mut(&at) {
                            d.entries.insert(comp.clone(), made);
                            d.durable.insert(comp.clone(), made);
                        }
                        made
                    }
                };
            }
            at
        };

        for rel_dir in &volume.dirs {
            // Only the side-effect of creating missing subdirectories matters here; the returned
            // inode is unused.
            let _ = ensure_subdir(self, rel_dir);
        }
        for (rel_file, bytes) in &volume.files {
            let rel_comps = components(rel_file);
            let Some((file_name, dir_comps)) = rel_comps.split_last() else {
                continue;
            };
            let mut parent_path = PathBuf::new();
            for c in dir_comps {
                parent_path.push(c);
            }
            let parent_inode = ensure_subdir(self, &parent_path);
            let file_inode = self.make(Inode::File(FileData::new(bytes.clone())));
            if let Some(Inode::Dir(d)) = self.inodes.get_mut(&parent_inode) {
                d.entries.insert(file_name.clone(), file_inode);
                d.durable.insert(file_name.clone(), file_inode);
            }
        }
    }
}

/// A detached, power-loss-crashed directory volume (e.g. a Kubernetes StatefulSet CSI PVC) that
/// can be reattached onto another simulated node via `host_fs::attach_volume` (board 16717).
#[derive(Clone, Debug, Default)]
pub struct Volume {
    dirs: Vec<PathBuf>,
    files: Vec<(PathBuf, Vec<u8>)>,
}

/// The names of `path`'s components, from the root, `.` and `..` resolved.
pub(crate) fn components(path: &Path) -> Vec<OsString> {
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => drop(names.pop()),
            Component::Normal(name) => names.push(name.to_owned()),
        }
    }
    names
}

/// The draws of a crash: SplitMix64, seeded.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn flip(&mut self) -> bool {
        self.next() & 1 == 1
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// cladefs: `data` grown or cut to `len` bytes, those grown zeros: allocated zeroed and copied in
/// whole, not written a byte at a time as `Vec::resize` does unoptimized, which a simulation's
/// files' growth spent a twentieth of its time in (board 16640).
pub(crate) fn grow(data: &mut Vec<u8>, len: usize) {
    match len.checked_sub(data.len()) {
        Some(more) => data.append(&mut vec![0; more]),
        None => data.truncate(len),
    }
}
