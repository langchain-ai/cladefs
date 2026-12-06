// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a cell's files take of the host's disk, counted where the cell writes them
//! (backlog doc-22, TASK-539.4): its **footprint**. Every change a cell makes to its directory
//! goes through one layer ([`crate::Metered`]), which counts it here as the cell makes it: a file
//! grown by a write, made, linked, renamed, given away or removed; a directory made. Nothing walks
//! a directory to count it, nor writes back the cell page cache to: a write is counted as the
//! cache takes it, and a file removed uncounted as it goes, whether or not its pages reached the
//! disk.
//!
//! **What is counted.** Each file's length, rounded up to a granule
//! ([`bucket_cell::host_disk::counted`]), once however many names it has, and each directory a
//! granule; cladefs: but for what an ephemeral cell's kept segments gave back of theirs
//! ([`crate::File::punch`], doc-25, TASK-698.2), which their blocks allocated say; and, of that,
//! its **unframed** bytes: files with a name under `open-segments/` or `open-extents/`, raw data
//! whose framing, or sealing in place, is still to come, which the cell's own work, never refused,
//! may add to. A footprint charges its disk's counters as its own ([`HostDisk::cells`]).
//!
//! **What is charged.** What a cell takes, its [`Reserve`], what its own work may still add for its
//! unframed bytes and its extents open, never refused, by how its cell frames and seals them, and
//! the writes admitted and not landed yet ([`Footprint::charged`]): what its disk's allowance, its
//! tenant's limit and share weigh. A cell kept in the bucket frames in copies; an ephemeral cell
//! frames in place, so its unframed bytes reserve next to nothing (doc-25, board 14868).
//!
//! **While a cell is open, and closed.** The first opening of a cell, while no other opening of
//! it is alive, lists its directory once and counts what it finds, against what was counted of
//! it before; the last lets its names go but keeps its totals, so that a cell closed stays
//! counted, and one changed while closed, by another process, is counted anew at its next
//! opening. A cell of the host's has one footprint however many times it is opened, by its
//! directory's device and inode ([`of_host`]); its removal ([`crate::remove_cell_dir`]) forgets
//! it. A directory in memory has one of its own.
//!
//! **Allotments.** A directory a tenant is granted is an [`Allotment`]: the footprints of the cells
//! in it summed, with the tenant's limit, and every allotment's together ([`total`]) with every
//! tenant's limit (TASK-539.5). A cell's footprint is its allotment's whose directory holds it,
//! the nearest; one in no allotment's is no tenant's, counted on its disk alone. An allotment made
//! counts the cells in its directory not counted yet, closed, by one listing of each.

use crate::dir::{Dir, DirFile};
use crate::layout::{OPEN_EXTENTS, OPEN_SEGMENTS, SEGMENTS};
use crate::sync::Mutex;
use bucket_cell::host_disk::{self, HostDisk, Tally};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};

/// What a cell's files take of its disk. See the module docs.
pub struct Footprint {
    /// Its directory's path, canonical, if it is the host's.
    path: Option<PathBuf>,
    /// The disk it charges as it is charged.
    disk: Option<Arc<HostDisk>>,
    /// Its files' lengths and its directories, counted.
    tally: Tally,
    /// The most `tally` counted since it was last asked ([`Footprint::take_peak`]).
    peak: AtomicU64,
    /// The allotment it charges as it is charged, and its reserve's rule.
    charging: Mutex<Charging>,
    /// Its files and directories by name, while its cell is open.
    opened: Mutex<Opened>,
    /// Serializes [`crate::Metered`]'s `replace` together with its footprint reconciliation across
    /// all openings sharing this footprint (review 470 #2974).
    replacing: Mutex<()>,
}

/// A footprint's names, while any opening of its cell is alive.
#[derive(Default)]
struct Opened {
    /// The openings alive.
    openings: usize,
    /// The takings of its cell directory alive in this process ([`Dir::take`]): the first, which
    /// takes it from other processes, which may have changed it since, lists it anew.
    takings: usize,
    /// Its files, by name: a file at two names is one.
    files: HashMap<String, Arc<FileLen>>,
    /// Its directories, by path.
    dirs: BTreeSet<String>,
    /// An in-flight `Dir::replace` temporary file counted alongside the old file until committed or
    /// dropped (board 14993).
    staged: Option<Arc<FileLen>>,
    /// Whether its cell directory went while it was open, which counted it closed.
    forgotten: bool,
}

impl Footprint {
    /// A footprint charging `disk`, of a cell whose directory is at `path`, if it is the host's:
    /// counting nothing until its cell's first opening lists it.
    pub(crate) fn new(path: Option<PathBuf>, disk: Option<Arc<HostDisk>>) -> Arc<Self> {
        Arc::new(Self {
            path,
            disk,
            tally: Tally::default(),
            peak: AtomicU64::new(0),
            charging: Mutex::new(Charging {
                allotment: None,
                reserve: Reserve::BUCKET,
                unflushed: 0,
                checkpoint: 0,
                forgotten: false,
            }),
            opened: Mutex::default(),
            replacing: Mutex::new(()),
        })
    }

    /// Runs `f` while holding this footprint's replacement lock so filesystem `replace` and
    /// temporary-file footprint reconciliation stay ordered across concurrent openings (review
    /// 470 #2974).
    pub(crate) fn with_replace<T>(&self, f: impl FnOnce() -> T) -> T {
        let _replacing = self.replacing.lock().unwrap();
        f()
    }

    /// The bytes its cell's files take, counted.
    pub fn bytes(&self) -> u64 {
        self.tally.bytes()
    }

    /// Of those, the bytes of its unframed files.
    pub fn unframed(&self) -> u64 {
        self.tally.unframed()
    }

    /// The bytes of its cell's extents open, each as far as it goes.
    pub fn open(&self) -> u64 {
        self.tally.open()
    }

    /// What its cell's own work may still add to it, never refused ([`Tally::reserved`]).
    pub fn reserved(&self) -> u64 {
        self.tally.reserved()
    }

    /// What writes admitted and not yet landed hold of it.
    pub fn pledged(&self) -> u64 {
        self.tally.pledged()
    }

    /// What its cell is charged: what it takes, reserves and holds admitted ([`Tally::charged`]).
    pub fn charged(&self) -> u64 {
        self.tally.charged()
    }

    /// Its reserve's rule.
    pub fn reserve(&self) -> Reserve {
        self.charging.lock().unwrap().reserve
    }

    /// Has its reserve follow `reserve`, its cell's rule, as its cell opens: [`Reserve::BUCKET`]
    /// until then, which reserves the most.
    pub fn set_reserve(&self, reserve: Reserve) {
        let mut charging = self.charging.lock().unwrap();
        charging.reserve = reserve;
        self.counted(&charging, |_| {});
    }

    /// Counts `bytes` more sealed by commits whose flush is still to come, or fewer, if not
    /// `more`, flushed: which their flush may hold in its log's records, its reserve's to cover
    /// until then.
    pub(crate) fn unflushed(&self, bytes: u64, more: bool) {
        let mut charging = self.charging.lock().unwrap();
        charging.unflushed = match more {
            true => charging.unflushed.saturating_add(bytes),
            false => charging.unflushed.saturating_sub(bytes),
        };
        self.counted(&charging, |_| {});
    }

    /// Sets the reserve held for an ephemeral cell's next local checkpoint rewrite (board 14993):
    /// the transient `.new` copy written alongside the existing `local-checkpoint` file plus
    /// entries and frees from uncovered segments.
    pub(crate) fn set_checkpoint(&self, bytes: u64) {
        let mut charging = self.charging.lock().unwrap();
        if charging.checkpoint == bytes {
            return;
        }
        charging.checkpoint = bytes;
        self.counted(&charging, |_| {});
    }

    /// The allotment it is in, if any is.
    pub fn allotment(&self) -> Option<Arc<Allotment>> {
        self.charging.lock().unwrap().allotment.clone()
    }

    /// Its directory's path, canonical, if it is the host's.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The disk its cell is on.
    pub fn disk(&self) -> Option<&Arc<HostDisk>> {
        self.disk.as_ref()
    }

    /// Has `change` count in its tally, its allotment's and every allotment's, if it is in one,
    /// and its disk's: under its allotment's lock, so that a cell moved to another allotment moves
    /// what it counted whole.
    fn counting(&self, change: impl Fn(&Tally)) {
        let charging = self.charging.lock().unwrap();
        self.counted(&charging, change);
    }

    /// Has `change` count in every tally it counts in, as [`Footprint::counting`] says, holding
    /// `charging`; then its reserve, as its rule says of what it counts now. Ignored once
    /// [`Footprint::forget`] has retired this footprint so an open [`crate::MeteredFile`] that
    /// outlived its directory cannot recharge disk tallies after removal (review 678 #4267).
    fn counted(&self, charging: &Charging, change: impl Fn(&Tally)) {
        if charging.forgotten {
            return;
        }
        let each = |change: &dyn Fn(&Tally)| {
            change(&self.tally);
            if let Some(allotment) = &charging.allotment {
                change(&allotment.tally);
                change(&allotment.total.tally);
            }
            if let Some(disk) = &self.disk {
                change(&disk.cells);
            }
        };
        each(&change);
        let was = self.tally.reserve();
        let counts = (self.tally.unframed(), self.tally.open(), charging.unflushed);
        let now = charging.reserve.of_counts(counts).saturating_add(charging.checkpoint);
        if now != was {
            each(&|tally| tally.reserving(was, now));
        }
    }

    /// Counts `bytes` more, `unframed` if so.
    fn charge(&self, bytes: u64, unframed: bool) {
        self.counting(|tally| tally.charge(bytes, unframed));
        self.peak.fetch_max(self.bytes(), Ordering::Relaxed);
    }

    /// The most its cell's files took since this was last asked, or it was made: what its
    /// cell's own work, between, took at its peak.
    pub fn take_peak(&self) -> u64 {
        self.peak.swap(self.bytes(), Ordering::Relaxed).max(self.bytes())
    }

    /// Counts `bytes` fewer, `unframed` if so.
    fn discharge(&self, bytes: u64, unframed: bool) {
        self.counting(|tally| tally.discharge(bytes, unframed));
    }

    /// Counts `bytes` of it unframed, if `unframed`, or framed: they are counted either way.
    fn reframe(&self, bytes: u64, unframed: bool) {
        self.counting(|tally| tally.reframe(bytes, unframed));
    }

    /// Whether any opening of this footprint's directory is currently alive.
    fn has_openings(&self) -> bool {
        self.opened.lock().unwrap().openings > 0
    }

    /// Counts it in `allotment`'s, in place of the one it was in.
    fn allot(&self, allotment: &Arc<Allotment>) {
        let mut charging = self.charging.lock().unwrap();
        if charging.forgotten {
            return;
        }
        if let Some(was) = charging.allotment.take() {
            moved(&self.tally, &was.tally, false);
            moved(&self.tally, &was.total.tally, false);
        }
        moved(&self.tally, &allotment.tally, true);
        moved(&self.tally, &allotment.total.tally, true);
        charging.allotment = Some(allotment.clone());
    }

    /// cladefs: its cell's extents open take `open` bytes, each as far as it goes: what the commit
    /// sealing them may copy, which its reserve covers ([`Reserve`]). Reads and updates the tally
    /// under the charging lock so concurrent updates never race and underflow (board 5442).
    pub(crate) fn set_open(&self, open: u64) {
        let charging = self.charging.lock().unwrap();
        let was = self.tally.open();
        if open == was {
            return;
        }
        let (delta, more) = (open.abs_diff(was), open > was);
        self.counted(&charging, |tally| tally.opened(delta, more));
    }

    /// Admits a write of `len` bytes, which grows its extent by `grows`, if the cell's disk, its
    /// allotment, if it is in one, and every allotment have room for them and what its cell's own
    /// work may add for them ([`Reserve::admitted`]): held until the returned pledge goes, the
    /// write landed, counted as it lands ([`DiskFull`] otherwise, logged as refusals begin). Every
    /// one admitted leaves room for every commit, flush and framing of every cell, which nothing
    /// refuses (doc-22).
    pub fn admit(self: &Arc<Self>, len: u64, grows: u64) -> Result<Pledge, DiskFull> {
        self.admit_bytes(self.admitted(len, grows))
    }

    /// What a write of `len` bytes growing its extent by `grows` is admitted as now: what its
    /// landing adds to it, on its counts as they are ([`Reserve::admitted_onto`]).
    pub fn admitted(&self, len: u64, grows: u64) -> u64 {
        let (reserve, unflushed) = {
            let charging = self.charging.lock().unwrap();
            (charging.reserve, charging.unflushed)
        };
        reserve.admitted_onto((self.unframed(), self.open(), unflushed), len, grows)
    }

    /// Admits `bytes` more held for a grant, as [`Footprint::admit`] does a write (board 14982).
    /// Zero adds nothing and is never refused, so lowering a grant while full still returns room.
    pub(crate) fn admit_held(self: &Arc<Self>, bytes: u64) -> Result<Pledge, DiskFull> {
        if bytes == 0 { Ok(Pledge::new(self.clone(), 0)) } else { self.admit_bytes(bytes) }
    }

    /// Admits the making of a cell, as [`Footprint::admit`] does a write: what its files take
    /// made, [`STORE_MADE`].
    pub fn admit_made(self: &Arc<Self>) -> Result<Pledge, DiskFull> {
        self.admit_bytes(STORE_MADE)
    }

    /// Admits `bytes` more, as [`Footprint::admit`] says.
    fn admit_bytes(self: &Arc<Self>, bytes: u64) -> Result<Pledge, DiskFull> {
        // Pledged first, so that two admitted at once each count the other.
        let pledge = Pledge::new(self.clone(), bytes);
        let allotment = self.allotment();
        let over =
            |tally: &Tally, limit: &AtomicU64| tally.charged() > limit.load(Ordering::Relaxed);
        let full = match &allotment {
            Some(allotment)
                if over(&allotment.tally, &allotment.limit)
                    || allotment.group().is_some_and(|group| {
                        group.charged() > group.limit.load(Ordering::Relaxed)
                    }) =>
            {
                Some(DiskFull::Allotment)
            }
            Some(allotment) if over(&allotment.total.tally, &allotment.total.limit) => {
                Some(DiskFull::Total)
            }
            Some(allotment) if over(&allotment.tally, &allotment.share) => Some(DiskFull::Share),
            _ => self.disk.as_ref().and_then(|disk| disk_full(disk)),
        };
        let Some(full) = full else {
            if let Some(allotment) = &allotment {
                allotment.full.store(false, Ordering::Relaxed);
            }
            self.disk.iter().for_each(|disk| disk.admitted());
            return Ok(pledge);
        };
        let begins = match (full, &allotment) {
            (DiskFull::Disk, _) => self.disk.as_ref().is_some_and(|disk| disk.refused()),
            (_, Some(allotment)) => !allotment.full.swap(true, Ordering::Relaxed),
            (_, None) => false,
        };
        drop(pledge);
        if begins {
            let total_bytes = allotment.as_ref().map_or(0, |a| a.total.tally.bytes());
            let total_lim = allotment
                .as_ref()
                .and_then(|a| Some(a.total.limit.load(Ordering::Relaxed)).filter(|l| *l != NONE));
            log::warn!(
                "extent store: {} refuses writes (ENOSPC): {full}; it takes {} bytes, its \
                 allotment {:?} of {:?}, every allotment {total_bytes} of {total_lim:?}, its disk {:?}",
                self.path.as_deref().map_or("a cell".into(), |path| path.display().to_string()),
                self.bytes(),
                allotment.as_ref().map(|allotment| allotment.bytes()),
                allotment.as_ref().and_then(|allotment| allotment.limit()),
                self.disk,
            );
        }
        if let Some(disk) = &self.disk {
            disk.wake_governor();
        }
        Err(full)
    }

    /// Counts its cell opened once more, in `dir`: the first opening while none other is alive
    /// lists the directory, and counts what it finds in place of what was counted before, and
    /// counts the cell open, reserving what each cell open may add
    /// ([`host_disk::RESERVE_PER_STORE`]).
    pub(crate) fn attach<D: Dir>(&self, dir: &D) -> io::Result<()> {
        let mut opened = self.opened.lock().unwrap();
        if opened.openings == 0 {
            let found = dir.entries()?;
            let (files, dirs) = self.found(found);
            opened.files = files;
            opened.dirs = dirs;
            opened.forgotten = false;
            self.counting(|tally| tally.cell(true));
        }
        opened.openings += 1;
        Ok(())
    }

    /// Counts its cell directory, `dir`, taken once more in this process: the first taking, from
    /// other processes, which may have changed it while they had it, lists it, and counts what it
    /// finds in place of what was counted before; the files counted before, at names it may have
    /// changed, counted no more.
    pub(crate) fn taken<D: Dir>(&self, dir: &D) -> io::Result<()> {
        // Serialize relisting with any in-flight `Metered::replace` so `taken()` never forgets
        // staged replacement bytes while the temporary file has not yet been created or grown on
        // disk (review 483 #3045). Lock order: `replacing` -> `opened` -> `charging`.
        let _replacing = self.replacing.lock().unwrap();
        let mut opened = self.opened.lock().unwrap();
        if opened.takings == 0 {
            let found = dir.entries()?;
            for file in opened.files.values() {
                file.forgotten();
            }
            if let Some(staged) = opened.staged.take() {
                staged.forgotten();
            }
            let (files, dirs) = self.found(found);
            opened.files = files;
            opened.dirs = dirs;
        }
        opened.takings += 1;
        Ok(())
    }

    /// Counts a taking of its cell directory in this process let go.
    pub(crate) fn let_go(&self) {
        self.opened.lock().unwrap().takings -= 1;
    }

    /// Its files and directories as `found` lists them, counted in place of what was.
    fn found(&self, found: Vec<DirFile>) -> (HashMap<String, Arc<FileLen>>, BTreeSet<String>) {
        let mut by_inode: HashMap<u64, Arc<FileLen>> = HashMap::new();
        let (mut files, mut dirs) = (HashMap::new(), BTreeSet::new());
        let (mut bytes, mut unframed) = (0, 0);
        for found in found {
            if found.dir {
                bytes += host_disk::GRANULE;
                dirs.insert(found.path);
                continue;
            }
            let file = by_inode
                .entry(found.inode)
                .or_insert_with(|| Arc::new(FileLen { state: Mutex::new(LenState::default()) }));
            {
                let mut state = file.state.lock().unwrap();
                // cladefs: an ephemeral segment's blocks allocated, its holes given back
                // (TASK-698.2, board 6905).
                let counted = match segment_dir_path(&found.path) {
                    true => found.allocated.min(found.len),
                    false => found.len,
                };
                state.size = state.size.max(host_disk::counted(found.len));
                state.len = state.len.max(host_disk::counted(counted));
                state.names += 1;
                state.open_names += usize::from(unframed_path(&found.path));
            }
            files.insert(found.path, file.clone());
        }
        for file in by_inode.values() {
            let state = file.state.lock().unwrap();
            bytes += state.len;
            unframed += if state.unframed() { state.len } else { 0 };
        }
        // What it finds in place of what was counted, each count moved by the difference in one
        // locked step under `self.charging` so a concurrent `allot()` calling `moved()` never
        // observes `bytes < unframed` (board 5444).
        {
            let charging = self.charging.lock().unwrap();
            let (was, was_unframed) = (self.tally.bytes(), self.tally.unframed());
            let more_bytes = bytes.saturating_sub(was);
            let less_bytes = was.saturating_sub(bytes);
            let more_unframed = unframed.saturating_sub(was_unframed);
            let less_unframed = was_unframed.saturating_sub(unframed);
            self.counted(&charging, |tally| {
                // Apply byte increases and unframed decreases first so `bytes >= unframed` holds
                // even for lock-free observers between atomic updates.
                if more_bytes > 0 {
                    tally.charge(more_bytes, false);
                }
                if less_unframed > 0 {
                    tally.reframe(less_unframed, false);
                }
                if less_bytes > 0 {
                    tally.discharge(less_bytes, false);
                }
                if more_unframed > 0 {
                    tally.reframe(more_unframed, true);
                }
            });
        }
        self.peak.fetch_max(bytes, Ordering::Relaxed);
        (files, dirs)
    }

    /// Counts an opening of its cell gone: the last lets its names go, its totals kept.
    pub(crate) fn detach(&self) {
        let mut opened = self.opened.lock().unwrap();
        opened.openings -= 1;
        if opened.openings == 0 {
            opened.files.clear();
            opened.dirs.clear();
            // Closed, no flush or checkpoint of its is to come.
            let mut charging = self.charging.lock().unwrap();
            charging.unflushed = 0;
            charging.checkpoint = 0;
            match opened.forgotten {
                true => self.counted(&charging, |_| {}),
                false => self.counted(&charging, |tally| tally.cell(false)),
            }
        }
    }

    /// Counts nothing more of it: its cell directory gone, as a deletion holding it removes it.
    fn forget(&self) {
        let mut opened = self.opened.lock().unwrap();
        for file in std::mem::take(&mut opened.files).into_values() {
            file.forgotten();
        }
        if let Some(staged) = opened.staged.take() {
            staged.forgotten();
        }
        opened.dirs.clear();
        let was_open = opened.openings > 0 && !opened.forgotten;
        opened.forgotten = true;
        // Discharge every remaining count (bytes, unframed, open, open-cell reserve, unflushed,
        // checkpoint, AND outstanding pledges across self, allotment, global total, and disk) in
        // ONE `charging` critical section before setting `charging.forgotten = true`. This prevents
        // both stranded disk pledges when `Pledge::drop` later sees `forgotten` (review 680 #4285,
        // board 15063) and concurrent `MeteredFile::grow` charges slipping in between discharge
        // and retirement (review 680 #4286).
        let mut charging = self.charging.lock().unwrap();
        if charging.forgotten {
            return;
        }
        let unframed = self.tally.unframed();
        let bytes = self.tally.bytes();
        let open = self.tally.open();
        let pledged = self.tally.pledged();
        charging.unflushed = 0;
        charging.checkpoint = 0;
        self.counted(&charging, |tally| {
            if unframed > 0 {
                tally.reframe(unframed, false);
            }
            if bytes > 0 {
                tally.discharge(bytes, false);
            }
            if open > 0 {
                tally.opened(open, false);
            }
            if was_open {
                tally.cell(false);
            }
            if pledged > 0 {
                tally.pledge(pledged, false);
            }
        });
        charging.forgotten = true;
        charging.allotment = None;
    }

    /// The file at `path`, made anew, its length nothing yet.
    pub(crate) fn made(&self, path: &str) -> Arc<FileLen> {
        let file = Arc::new(FileLen { state: Mutex::new(LenState::default()) });
        let mut opened = self.opened.lock().unwrap();
        self.name(&mut opened, path, &file);
        file
    }

    /// The file at `path`, opened: as counted, or, if no change through its cell made it,
    /// counted as `len` says, which only a change around its cell makes so.
    pub(crate) fn opened(
        &self,
        path: &str,
        len: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<Arc<FileLen>> {
        let mut opened = self.opened.lock().unwrap();
        if let Some(file) = opened.files.get(path) {
            return Ok(file.clone());
        }
        debug_assert!(false, "{path}: made around its cell directory");
        let file = Arc::new(FileLen { state: Mutex::new(LenState::default()) });
        self.name(&mut opened, path, &file);
        file.grow(self, len()?);
        Ok(file)
    }

    /// The file at `path` removed: uncounted once at no name.
    pub(crate) fn removed(&self, path: &str) {
        let mut opened = self.opened.lock().unwrap();
        self.unname(&mut opened, path);
    }

    /// The file at `from` renamed `to`, over any there: but for one there already, which a
    /// rename leaves as it is, at both names, as POSIX's does.
    pub(crate) fn renamed(&self, from: &str, to: &str) {
        let mut opened = self.opened.lock().unwrap();
        if let (Some(from), Some(to)) = (opened.files.get(from), opened.files.get(to))
            && Arc::ptr_eq(from, to)
        {
            return;
        }
        self.unname(&mut opened, to);
        if let Some(file) = opened.files.get(from).cloned() {
            self.unname(&mut opened, from);
            self.name(&mut opened, to, &file);
        }
    }

    /// The file at `from` given another name, `to`.
    pub(crate) fn linked(&self, from: &str, to: &str) {
        let mut opened = self.opened.lock().unwrap();
        if let Some(file) = opened.files.get(from).cloned() {
            self.name(&mut opened, to, &file);
        }
    }

    /// Counts a replacement file of `len` bytes alongside the existing file at `path` before
    /// `Dir::replace` runs, so both `take_peak` and live admission observe old + new on disk
    /// together (board 14993).
    pub(crate) fn stage_replace(self: &Arc<Self>, path: &str, len: u64) -> StagedReplace {
        let unframed = unframed_path(path);
        let file = Arc::new(FileLen { state: Mutex::new(LenState::default()) });
        let mut opened = self.opened.lock().unwrap();
        if !opened.forgotten {
            file.renamed(self, 1, unframed);
            file.grow(self, len);
            opened.staged = Some(file.clone());
        }
        StagedReplace { footprint: self.clone(), file: Some(file), len, unframed }
    }

    /// Commits a previously staged replacement at `path`, uncounting the old file and installing
    /// the already-counted replacement under `path` (board 14993).
    pub(crate) fn commit_replace(&self, path: &str, mut staged: StagedReplace) {
        if let Some(file) = staged.file.take() {
            let mut opened = self.opened.lock().unwrap();
            opened.staged = None;
            if !opened.forgotten {
                if file.is_counted() {
                    self.unname(&mut opened, path);
                    let prev = opened.files.insert(path.to_owned(), file);
                    debug_assert!(prev.is_none(), "{path} named twice");
                } else {
                    // `taken()` relisted while `dir.replace` ran and forgot `staged`; reconcile
                    // `path` cleanly to the committed replacement length.
                    drop(opened);
                    self.replaced(path, staged.len);
                }
            }
        }
    }

    /// The file at `path` replaced by one of `len` bytes.
    pub(crate) fn replaced(&self, path: &str, len: u64) {
        let file = Arc::new(FileLen { state: Mutex::new(LenState::default()) });
        let mut opened = self.opened.lock().unwrap();
        self.unname(&mut opened, path);
        self.name(&mut opened, path, &file);
        drop(opened);
        file.grow(self, len);
    }

    /// Ensures `path` is counted for at least `len` bytes without shrinking any larger charge
    /// already tracked for it (used when a failed `replace` cannot inspect its temporary file;
    /// board 5448, review 469 #2969).
    pub(crate) fn at_least(&self, path: &str, len: u64) {
        let mut opened = self.opened.lock().unwrap();
        let file = match opened.files.get(path) {
            Some(existing) => existing.clone(),
            None => {
                let file = Arc::new(FileLen { state: Mutex::new(LenState::default()) });
                self.name(&mut opened, path, &file);
                file
            }
        };
        drop(opened);
        file.grow(self, len);
    }

    /// The directory at `path` made.
    pub(crate) fn made_dir(&self, path: &str) {
        let mut opened = self.opened.lock().unwrap();
        if opened.dirs.insert(path.to_owned()) {
            self.charge(host_disk::GRANULE, false);
        }
    }

    /// Names `file` `path`, which names nothing: counted once at a name.
    fn name(&self, opened: &mut Opened, path: &str, file: &Arc<FileLen>) {
        let replaced = opened.files.insert(path.to_owned(), file.clone());
        debug_assert!(
            replaced.is_none(),
            "{path} named twice in {:?} ({} openings, {} takings, forgotten: {})",
            self.path,
            opened.openings,
            opened.takings,
            opened.forgotten,
        );
        file.renamed(self, 1, unframed_path(path));
    }

    /// The name `path` gone, if it names a file: uncounted at no name.
    fn unname(&self, opened: &mut Opened, path: &str) {
        if let Some(file) = opened.files.remove(path) {
            file.renamed(self, -1, unframed_path(path));
        }
    }
}

/// A replacement file staged for `Dir::replace` while both old and new files exist on disk
/// (board 14993). Dropping it without [`Footprint::commit_replace`] discharges its staged bytes.
pub(crate) struct StagedReplace {
    footprint: Arc<Footprint>,
    file: Option<Arc<FileLen>>,
    len: u64,
    unframed: bool,
}

impl Drop for StagedReplace {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let mut opened = self.footprint.opened.lock().unwrap();
            if opened.staged.as_ref().is_some_and(|staged| Arc::ptr_eq(staged, &file)) {
                opened.staged = None;
            }
            if file.is_counted() {
                file.renamed(&self.footprint, -1, self.unframed);
            }
        }
    }
}

/// A footprint's allotment, its reserve's rule, and what its reserve counts beside its tally:
/// which its counts change under.
struct Charging {
    allotment: Option<Arc<Allotment>>,
    reserve: Reserve,
    /// The bytes the commits whose flush is still to come sealed, which that flush may hold in its
    /// log's records ([`Footprint::unflushed`]).
    unflushed: u64,
    /// What an ephemeral cell's next local checkpoint rewrite may add transiently while both old
    /// and new `local-checkpoint` files exist on disk ([`Footprint::set_checkpoint`], board 14993).
    checkpoint: u64,
    /// Set by [`Footprint::forget`] under `charging` so concurrent [`Footprint::allot`] calls
    /// never attach a forgotten footprint back onto an allotment (board 16199).
    forgotten: bool,
}

/// What a cell's own work, never refused, may still add to its directory for what its guest wrote
/// (doc-22): its reserve, of its unframed bytes, its extents open, and what its commits sealed
/// whose flush is still to come, by how its cell frames and seals them. Before its raw file goes, a
/// byte written raw may be written once more by the commit sealing its extent
/// (`written::Kind::Copied`, a sparse extent whole, holes and all, so open extents count as far as
/// they go), once into a log's record by that commit's flush (`Runs::Held`, only when a flush seals
/// no more than [`crate::Options::held_most`], so never more than that of what is open or sealed
/// and not flushed), and once framed: in a copy, in a cell kept in the bucket, its commit's copy
/// framed so too, and the segment's raw bytes whole, dead or alive; in place, in an ephemeral cell
/// (`Encryption::Sectors`, doc-25), which adds its tags and footers alone. An ephemeral cell's
/// checkpoints, rewriting its local checkpoint whole, are no byte's: its headroom covers them.
/// `local_cell/tests/reserve.rs` holds both rules to what a cell's own work took at random points
/// of random lives (TASK-539.7, board 14868).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserve {
    /// Sixteenths of a byte for each unframed byte: its framing.
    framing: u64,
    /// Sixteenths of a byte for each byte of an extent open: the commit's copy, and its framing.
    sealing: u64,
    /// The most of what is open a flush holds in its log's records.
    held: u64,
}

impl Reserve {
    /// A cell kept in the bucket: framed in copies, its commits' copies too.
    pub const BUCKET: Self = Self::bucket(256 << 10);

    /// A cell kept in the bucket whose flushes hold `held_most` bytes in their records at most.
    pub const fn bucket(held_most: u64) -> Self {
        Self { framing: 16, sealing: 32, held: held_most }
    }

    /// An ephemeral cell whose flushes hold `held_most` bytes in their records at most: framed in
    /// place, which writes no byte twice; its commits' copies alone.
    pub const fn ephemeral(held_most: u64) -> Self {
        Self { framing: 1, sealing: 16, held: held_most }
    }

    /// What a cell's own work may still add for `unframed` bytes and extents open as far as
    /// `open`, no commit's flush to come.
    pub const fn of(&self, unframed: u64, open: u64) -> u64 {
        self.of_counts((unframed, open, 0))
    }

    /// What a cell's own work may still add for `unframed` bytes, extents open as far as `open`,
    /// and `unflushed` bytes its commits sealed whose flush is still to come.
    pub const fn of_counts(&self, (unframed, open, unflushed): (u64, u64, u64)) -> u64 {
        let sixteenths =
            self.framing.saturating_mul(unframed).saturating_add(self.sealing.saturating_mul(open));
        let logged = open.saturating_add(unflushed);
        let held = if logged < self.held { logged } else { self.held };
        sixteenths.div_ceil(16).saturating_add(held)
    }

    /// The most a write of `len` bytes growing its extent by `grows` is admitted as, onto any
    /// cell: as onto one holding nothing unframed, open or unflushed
    /// ([`Reserve::admitted_onto`]).
    pub const fn admitted(&self, len: u64, grows: u64) -> u64 {
        self.admitted_onto((0, 0, 0), len, grows)
    }

    /// What a write of `len` bytes growing its extent by `grows` is admitted as, onto a cell
    /// counting `(unframed, open, unflushed)` ([`Reserve::of_counts`]): what it takes, and what it
    /// adds to its cell's reserve as it lands. Its file grows by `len`, appended to a segment, or by
    /// as much as its extent does, holes and all, in a raw file of its own: by the larger at most.
    /// Counts read racing other writes' landings are older, smaller ones, which this is no less
    /// for.
    pub const fn admitted_onto(
        &self,
        (unframed, open, unflushed): (u64, u64, u64),
        len: u64,
        grows: u64,
    ) -> u64 {
        let landed = if len > grows { len } else { grows };
        let before = self.of_counts((unframed, open, unflushed));
        let after = (unframed.saturating_add(landed), open.saturating_add(grows), unflushed);
        landed.saturating_add(self.of_counts(after).saturating_sub(before))
    }
}

/// No limit.
const NONE: u64 = u64::MAX;

/// What a cell made is admitted as ([`Footprint::admit_made`]): a cell's files, a fork's made and
/// an uploaded base's, take 12 to 16 KiB of a filesystem's 4 KiB blocks (cladefs's
/// `tests/disk.rs`), four times which leaves room for larger blocks.
pub const STORE_MADE: u64 = 64 << 10;

/// Aggregate footprint and limit shared by a tenant granted multiple cell directories across JBOD
/// host disks: each directory keeps its own per-disk [`Allotment`] for per-disk weighted shares,
/// while the tenant's configured limit is enforced against the sum across all member allotments.
/// Because each member's `Tally` remains authoritative on the [`Allotment`] itself, re-granting a
/// tenant with an expanded or contracted directory set rebinds existing allotments to a fresh
/// [`Group`] with zero tally-migration drift.
pub struct Group {
    /// Weak member references break the `Group <-> Allotment` `Arc` cycle while each live
    /// `Disk` (or open cell `Footprint`) owns the strong `Arc<Allotment>` (board 15126).
    members: Mutex<Vec<Weak<Allotment>>>,
    limit: AtomicU64,
}

impl Group {
    /// A new tenant group binding `members` under one aggregate limit (clearing each member's
    /// individual allotment limit so the group limit is the single source of truth).
    pub fn for_allotments(members: Vec<Arc<Allotment>>) -> Arc<Self> {
        let weak_members: Vec<Weak<Allotment>> = members.iter().map(Arc::downgrade).collect();
        let group =
            Arc::new(Self { members: Mutex::new(weak_members), limit: AtomicU64::new(NONE) });
        for member in &members {
            member.set_limit(None);
            member.set_group(Some(group.clone()));
        }
        group
    }

    fn live_members(&self) -> Vec<Arc<Allotment>> {
        let mut members = self.members.lock().unwrap();
        let mut live = Vec::with_capacity(members.len());
        members.retain(|member| match member.upgrade() {
            Some(allotment) => {
                live.push(allotment);
                true
            }
            None => false,
        });
        live
    }

    /// What all allotments in this group take together, counted.
    pub fn bytes(&self) -> u64 {
        self.live_members().iter().map(|m| m.bytes()).sum()
    }

    /// Of those, unframed files'.
    pub fn unframed(&self) -> u64 {
        self.live_members().iter().map(|m| m.unframed()).sum()
    }

    /// What writes admitted and not yet landed hold across the group.
    pub fn pledged(&self) -> u64 {
        self.live_members().iter().map(|m| m.pledged()).sum()
    }

    /// What all cells in the group are charged: what they take, reserve and hold admitted.
    pub fn charged(&self) -> u64 {
        self.live_members().iter().map(|m| m.charged()).sum()
    }

    /// What all cells' own work may still add, and writes admitted hold.
    pub fn reserved(&self) -> u64 {
        self.live_members().iter().map(|m| m.reserved()).sum()
    }

    /// Its aggregate limit, if set.
    pub fn limit(&self) -> Option<u64> {
        Some(self.limit.load(Ordering::Relaxed)).filter(|limit| *limit != NONE)
    }

    /// Limits the group to `bytes`, or lifts its limit, without.
    pub fn set_limit(&self, bytes: Option<u64>) {
        self.limit.store(bytes.unwrap_or(NONE), Ordering::Relaxed);
    }
}

/// A directory a tenant is granted, as its cells' files take the host's disk: their footprints
/// summed, and its tenant's limit (TASK-539.5). See the module docs.
pub struct Allotment {
    /// Its directory, canonical.
    dir: PathBuf,
    /// Its cells' footprints, summed.
    tally: Tally,
    /// Its limit, or [`NONE`].
    limit: AtomicU64,
    /// Optional multi-disk tenant group sharing an aggregate limit across several directories.
    group: Mutex<Option<Arc<Group>>>,
    /// Whether the last write refused was refused by it: logged as it begins to be.
    full: AtomicBool,
    /// The disk of its directory's filesystem, whose governor shares what it leaves by weight.
    disk: Arc<HostDisk>,
    /// Its weight against the other allotments on its disk ([`DEFAULT_WEIGHT`] until set).
    weight: AtomicU64,
    /// What it keeps while its disk is under pressure, its share by weight, or [`NONE`]
    /// otherwise: past it, its writes are refused (doc-22, TASK-539.10).
    share: AtomicU64,
    /// Every allotment on its host together.
    total: Arc<Total>,
}

/// An allotment's weight unless it is set: each alike.
pub const DEFAULT_WEIGHT: u64 = 1;

/// Every allotment's together, and every tenant's limit.
struct Total {
    tally: Tally,
    limit: AtomicU64,
}

/// Per-host footprint state (total tally/limit, allotments, and cell directory ledger), owned by
/// [`crate::Host`].
pub(crate) struct State {
    total: Arc<Total>,
    /// Weak registry of allotments so revoked tenants' allotments are reclaimed once no tenant
    /// `Disk` or live `Footprint` references them (board 15125).
    allotments: std::sync::Mutex<Vec<Weak<Allotment>>>,
    ledger: std::sync::Mutex<Option<HashMap<DirId, Arc<Footprint>>>>,
}

impl State {
    pub(crate) fn new() -> Self {
        Self {
            total: Arc::new(Total { tally: Tally::new(), limit: AtomicU64::new(NONE) }),
            allotments: std::sync::Mutex::new(Vec::new()),
            ledger: std::sync::Mutex::new(None),
        }
    }
}

/// The allotment of the directory `dir` on `host`, a tenant's: the one made already, or one made
/// now, counting the cells in it as they were counted, and those not counted yet, closed, as one
/// listing of each finds them.
pub fn allotment_on(host: &Arc<crate::Host>, dir: &Path) -> io::Result<Arc<Allotment>> {
    let dir = host_fs::canonicalize(dir)?;
    let made = {
        let mut allotments = host.footprints.allotments.lock().unwrap();
        let mut existing = None;
        allotments.retain(|weak| match weak.upgrade() {
            Some(allotment) => {
                if existing.is_none() && allotment.dir == dir {
                    existing = Some(allotment);
                }
                true
            }
            None => false,
        });
        if let Some(made) = existing {
            return Ok(made);
        }
        let disk = HostDisk::of_on(host.bucket(), &dir)?;
        let made = Arc::new(Allotment {
            dir,
            tally: Tally::new(),
            limit: AtomicU64::new(NONE),
            group: Mutex::new(None),
            full: AtomicBool::new(false),
            disk,
            weight: AtomicU64::new(DEFAULT_WEIGHT),
            share: AtomicU64::new(NONE),
            total: Arc::clone(&host.footprints.total),
        });
        allotments.push(Arc::downgrade(&made));
        made
    };
    let counted: Vec<_> = {
        let ledger = host.footprints.ledger.lock().unwrap();
        ledger.iter().flat_map(|ledger| ledger.values()).cloned().collect()
    };
    for footprint in counted.iter().filter(|footprint| made.holds(footprint)) {
        allot_nearest_on(host, footprint);
    }
    count_cells_in_on(host, &made.dir)?;
    Ok(made)
}

/// [`allotment_on`] on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn allotment(dir: &Path) -> io::Result<Arc<Allotment>> {
    allotment_on(crate::Host::process(), dir)
}

/// Counts the footprint of each cell in `dir` on `host` not counted yet, at any depth: one listing
/// of each. A cell directory is one holding its description, or what its deletion or making leaves
/// of it.
fn count_cells_in_on(host: &Arc<crate::Host>, dir: &Path) -> io::Result<()> {
    for entry in host_fs::read_dir(dir)? {
        let path = entry?.path();
        if !host_fs::is_dir(&path)? {
            continue;
        }
        let mut cell = false;
        for name in [crate::layout::DESCRIPTION, crate::host::DELETED, crate::cell::UNMADE] {
            cell |= host_fs::exists(path.join(name))?;
        }
        if !cell {
            count_cells_in_on(host, &path)?;
            continue;
        }
        let id = dir_id(&path)?;
        let canonical = host_fs::canonicalize(&path)?;
        let counted = host
            .footprints
            .ledger
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|ledger| ledger.get(&id))
            .is_some_and(|fp| fp.path() == Some(canonical.as_path()) || fp.has_openings());
        if !counted {
            drop(crate::HostDir::new_on(host, &path)?);
        }
    }
    Ok(())
}

/// Counts `footprint` in the allotment on `host` whose directory holds it, the nearest, if any does.
fn allot_nearest_on(host: &crate::Host, footprint: &Footprint) {
    let nearest = {
        let mut allotments = host.footprints.allotments.lock().unwrap();
        let mut best: Option<Arc<Allotment>> = None;
        allotments.retain(|weak| match weak.upgrade() {
            Some(allotment) => {
                if allotment.holds(footprint)
                    && best.as_ref().is_none_or(|cur| {
                        allotment.dir.as_os_str().len() > cur.dir.as_os_str().len()
                    })
                {
                    best = Some(allotment);
                }
                true
            }
            None => false,
        });
        best
    };
    let Some(nearest) = nearest else { return };
    if footprint.allotment().is_none_or(|was| !Arc::ptr_eq(&was, &nearest)) {
        footprint.allot(&nearest);
    }
}

impl Allotment {
    /// Whether its directory holds `footprint`'s cell.
    fn holds(&self, footprint: &Footprint) -> bool {
        footprint.path().is_some_and(|path| path.starts_with(&self.dir) && path != self.dir)
    }

    /// Its directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What its cells' files take, counted.
    pub fn bytes(&self) -> u64 {
        self.tally.bytes()
    }

    /// Of those, unframed files'.
    pub fn unframed(&self) -> u64 {
        self.tally.unframed()
    }

    /// What writes admitted and not yet landed hold.
    pub fn pledged(&self) -> u64 {
        self.tally.pledged()
    }

    /// Its limit, if it has one.
    pub fn limit(&self) -> Option<u64> {
        Some(self.limit.load(Ordering::Relaxed)).filter(|limit| *limit != NONE)
    }

    /// Limits it to `bytes`, or lifts its limit, without.
    pub fn set_limit(&self, bytes: Option<u64>) {
        self.limit.store(bytes.unwrap_or(NONE), Ordering::Relaxed);
    }

    /// The disk of its directory's filesystem.
    pub fn disk(&self) -> &Arc<HostDisk> {
        &self.disk
    }

    /// Its weight against the other allotments on its disk.
    pub fn weight(&self) -> u64 {
        self.weight.load(Ordering::Relaxed)
    }

    /// Weighs it `weight` against the other allotments on its disk.
    pub fn set_weight(&self, weight: u64) {
        self.weight.store(weight, Ordering::Relaxed);
    }

    /// What it keeps while its disk is under pressure, if it is.
    pub fn share(&self) -> Option<u64> {
        Some(self.share.load(Ordering::Relaxed)).filter(|share| *share != NONE)
    }

    /// Has it keep `bytes` while its disk is under pressure, its share by weight; or, without, no
    /// share, its disk under pressure no more.
    pub fn set_share(&self, bytes: Option<u64>) {
        self.share.store(bytes.unwrap_or(NONE), Ordering::Relaxed);
    }

    /// What its cells are charged, what they take, reserve and hold admitted: what its limit and
    /// share weigh.
    pub fn charged(&self) -> u64 {
        self.tally.charged()
    }

    /// What its cells' own work may still add, and its writes admitted hold.
    pub fn reserved(&self) -> u64 {
        self.tally.reserved() + self.tally.pledged()
    }

    /// Whether the last write refused it was refused by its limit or every tenant's.
    pub fn is_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// Its multi-disk tenant group, if it belongs to one.
    pub fn group(&self) -> Option<Arc<Group>> {
        self.group.lock().unwrap().clone()
    }

    /// Rebinds this allotment to `group` (or detaches it from any group when `None`).
    pub fn set_group(&self, group: Option<Arc<Group>>) {
        *self.group.lock().unwrap() = group;
    }
}

/// What refused a write ([`Footprint::admit`]): `ENOSPC` to its guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiskFull {
    /// Its cell's disk: what the disk governor allows its cells and the part cache.
    #[error("its disk's allowance")]
    Disk,
    /// Its tenant's limit.
    #[error("its tenant's limit")]
    Allotment,
    /// Every tenant's limit.
    #[error("every tenant's limit")]
    Total,
    /// Its tenant's share by weight of its disk, under pressure.
    #[error("its tenant's share of its disk under pressure")]
    Share,
}

/// Whether `disk` has no room for what is pledged on it: its cells' bytes, reserves and pledges,
/// non-evictable CAS bytes, and its part cache past a band of it, which the governor evicts at
/// once, past its allowance.
fn disk_full(disk: &HostDisk) -> Option<DiskFull> {
    if !disk.accepts_writes() {
        return Some(DiskFull::Disk);
    }
    // Order `Pledge::new`'s `cells.pledged` store before reading `cas_pinned` / `cache` so
    // concurrent cell and CAS admissions cannot both observe stale counters (review 571 #3673).
    std::sync::atomic::fence(Ordering::SeqCst);
    let (allowance, cache) = (disk.effective_allowance(), disk.cache.get());
    let committed = disk.cells.charged().saturating_add(disk.cas_pinned.get());
    if committed.saturating_add(cache) > allowance {
        disk.wake_governor();
    }
    let band = disk.headroom() / 4;
    (committed.saturating_add(cache.saturating_sub(band)) > allowance).then_some(DiskFull::Disk)
}

/// A write admitted ([`Footprint::admit`]): what it holds of its cell's disk, allotment and every
/// allotment until it goes.
pub struct Pledge {
    footprint: Arc<Footprint>,
    bytes: u64,
}

impl Pledge {
    fn new(footprint: Arc<Footprint>, bytes: u64) -> Self {
        footprint.counting(|tally| tally.pledge(bytes, true));
        Self { footprint, bytes }
    }

    /// What it holds.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The footprint it holds room of.
    pub(crate) fn footprint(&self) -> &Arc<Footprint> {
        &self.footprint
    }

    /// Lowers what it holds to `bytes` if fewer, releasing the difference (board 14982, hotbed
    /// review 253). Never grows: growing a grant's pledge must go through [`Footprint::admit_held`]
    /// so doc-22 disk/tenant admission is never bypassed.
    pub(crate) fn shrink(&mut self, bytes: u64) {
        if bytes < self.bytes {
            let delta = self.bytes - bytes;
            self.footprint.counting(|tally| tally.pledge(delta, false));
            self.bytes = bytes;
        }
    }

    /// Transfers `bytes` from this pledge into a new pledge without changing the tally's pledged
    /// total, returning `None` if fewer than `bytes` are held (board 14982, hotbed review 253).
    pub(crate) fn split(&mut self, bytes: u64) -> Option<Pledge> {
        if bytes > self.bytes {
            return None;
        }
        self.bytes -= bytes;
        Some(Pledge { footprint: self.footprint.clone(), bytes })
    }

    /// Holds what `more`, admitted, held besides.
    pub(crate) fn join(&mut self, mut more: Pledge) {
        debug_assert!(Arc::ptr_eq(&self.footprint, &more.footprint), "pledges of two footprints");
        self.bytes += std::mem::take(&mut more.bytes);
    }
}

impl Drop for Pledge {
    fn drop(&mut self) {
        self.footprint.counting(|tally| tally.pledge(self.bytes, false));
    }
}

/// Every live allotment on `host` (pruning revoked allotments with no remaining holders;
/// board 15125).
pub fn allotments_on(host: &crate::Host) -> Vec<Arc<Allotment>> {
    let mut allotments = host.footprints.allotments.lock().unwrap();
    let mut live = Vec::with_capacity(allotments.len());
    allotments.retain(|weak| match weak.upgrade() {
        Some(allotment) => {
            live.push(allotment);
            true
        }
        None => false,
    });
    live
}

/// Every allotment made on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn allotments() -> Vec<Arc<Allotment>> {
    allotments_on(crate::Host::process())
}

/// What every allotment's cells' files on `host` take together.
pub fn total_on(host: &crate::Host) -> &Tally {
    &host.footprints.total.tally
}

/// What every allotment's cells' files on the process's default host take together outside
/// `madsim`.
#[cfg(not(madsim))]
pub fn total() -> &'static Tally {
    total_on(crate::Host::process())
}

/// Every tenant's limit on `host`, if set.
pub fn total_limit_on(host: &crate::Host) -> Option<u64> {
    Some(host.footprints.total.limit.load(Ordering::Relaxed)).filter(|limit| *limit != NONE)
}

/// Every tenant's limit on the process's default host outside `madsim`.
#[cfg(not(madsim))]
pub fn total_limit() -> Option<u64> {
    total_limit_on(crate::Host::process())
}

/// Limits every allotment on `host` together to `bytes`, or lifts the limit, without.
pub fn set_total_limit_on(host: &crate::Host, bytes: Option<u64>) {
    host.footprints.total.limit.store(bytes.unwrap_or(NONE), Ordering::Relaxed);
}

/// `own`, a footprint's tally, counted in `tally`, or no longer, if not `more`.
fn moved(own: &Tally, tally: &Tally, more: bool) {
    let (bytes, unframed) = (own.bytes(), own.unframed());
    match more {
        true => {
            tally.charge(bytes - unframed, false);
            tally.charge(unframed, true);
        }
        false => {
            tally.discharge(bytes - unframed, false);
            tally.discharge(unframed, true);
        }
    }
    tally.opened(own.open(), more);
    match more {
        true => tally.reserving(0, own.reserve()),
        false => tally.reserving(own.reserve(), 0),
    }
    (0..own.cells()).for_each(|_| tally.cell(more));
    tally.pledge(own.pledged(), more);
}

/// Whether `path` is an unframed file's: one under `open-segments/` or `open-extents/`.
fn unframed_path(path: &str) -> bool {
    let kind = path.split('/').next().unwrap_or_default();
    kind == OPEN_SEGMENTS || kind == OPEN_EXTENTS
}

/// cladefs: whether `path` is a segment's: one under `segments/`, whose holes an ephemeral cell
/// may have given back (doc-25, TASK-698.2, board 6905).
fn segment_dir_path(path: &str) -> bool {
    path.split('/').next().unwrap_or_default() == SEGMENTS
}

/// A file of a cell, as its footprint counts it: shared by all its names and openings.
pub struct FileLen {
    state: Mutex<LenState>,
}

#[derive(Default)]
struct LenState {
    /// Its length, counted: cladefs: but for the holes it gave back (TASK-698.2).
    len: u64,
    /// cladefs: its length, holes and all, counted: what a write grows it from.
    size: u64,
    /// Its names: counted while it has one.
    names: usize,
    /// Of those, under `open-segments/` or `open-extents/`: unframed while it has one.
    open_names: usize,
}

impl LenState {
    fn counted(&self) -> bool {
        self.names > 0
    }

    fn unframed(&self) -> bool {
        self.names > 0 && self.open_names > 0
    }
}

impl FileLen {
    /// Computes `(new_size, delta_charge)` for a write over `[offset, offset + len)`, accounting
    /// for both extending past `state.size` and filling uncharged interior blocks when
    /// `state.len < state.size` (reopened or hole-punched sparse files, review 705 #4377). Dense
    /// files (`state.len == state.size`) have zero interior charge.
    fn delta_for_write(state: &LenState, offset: u64, len: u64) -> (u64, u64) {
        if len == 0 {
            return (state.size, 0);
        }
        let end = offset.saturating_add(len);
        let end_counted = host_disk::counted(end);
        let new_size = state.size.max(end_counted);
        let tail = new_size - state.size;
        let uncharged_interior = state.size.saturating_sub(state.len);
        let interior = if uncharged_interior == 0 {
            0
        } else {
            let block = host_disk::counted(1);
            let first = (offset / block) * block;
            let span = end_counted.saturating_sub(first);
            span.saturating_sub(tail).min(uncharged_interior)
        };
        (new_size, tail.saturating_add(interior))
    }

    /// Disk bytes that writing `[offset, offset + len)` and extending the file to at least
    /// `target_len` could newly charge (used for pre-write admission on sparse/reopened files,
    /// review 705 #4377).
    pub(crate) fn write_charge(&self, offset: u64, len: u64, target_len: u64) -> u64 {
        let state = self.state.lock().unwrap();
        let (write_size, write_delta) = Self::delta_for_write(&state, offset, len);
        let final_size = write_size.max(host_disk::counted(target_len));
        let extra_tail = final_size.saturating_sub(write_size);
        write_delta.saturating_add(extra_tail)
    }

    /// Whether `state.len < state.size` (e.g. a reopened or hole-punched sparse file where an
    /// interior write below EOF may allocate new blocks; review 713).
    pub(crate) fn is_sparse(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.len < state.size
    }

    /// It goes as far as `end` at least: counted, if it has a name, as far as that.
    pub(crate) fn grow(&self, footprint: &Footprint, end: u64) {
        let mut state = self.state.lock().unwrap();
        let size = host_disk::counted(end);
        if size <= state.size {
            return;
        }
        let more = size - std::mem::replace(&mut state.size, size);
        state.len += more;
        if state.counted() {
            footprint.charge(more, state.unframed());
        }
    }

    /// Charges a write over `[offset, offset + len)`, extending `state.size` and charging newly
    /// written interior blocks on reopened or hole-punched sparse files where
    /// `state.len < state.size` (review 705 #4377).
    pub(crate) fn grow_range(&self, footprint: &Footprint, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut state = self.state.lock().unwrap();
        let (new_size, more) = Self::delta_for_write(&state, offset, len);
        if new_size == state.size && more == 0 {
            return;
        }
        state.size = new_size;
        let next_len = state.len.saturating_add(more).min(new_size);
        let charged = next_len - std::mem::replace(&mut state.len, next_len);
        if charged > 0 && state.counted() {
            footprint.charge(charged, state.unframed());
        }
    }

    /// Raises `state.len` to at least `counted(allocated).min(state.size)` after a failed/partial
    /// interior write without ever lowering an existing reservation (review 705 #4377).
    pub(crate) fn settle_up(&self, footprint: &Footprint, allocated: u64) {
        let mut state = self.state.lock().unwrap();
        let target = host_disk::counted(allocated).min(state.size);
        if target <= state.len {
            return;
        }
        let more = target - std::mem::replace(&mut state.len, target);
        if state.counted() {
            footprint.charge(more, state.unframed());
        }
    }

    /// cladefs: it takes `allocated` bytes of its disk, holes given back ([`crate::File::punch`],
    /// TASK-698.2): counted so, if it has a name, never past its length.
    pub(crate) fn settle(&self, footprint: &Footprint, allocated: u64) {
        let mut state = self.state.lock().unwrap();
        let len = host_disk::counted(allocated).min(state.size);
        let was = std::mem::replace(&mut state.len, len);
        if !state.counted() {
            return;
        }
        match len.cmp(&was) {
            std::cmp::Ordering::Less => footprint.discharge(was - len, state.unframed()),
            std::cmp::Ordering::Greater => footprint.charge(len - was, state.unframed()),
            std::cmp::Ordering::Equal => {}
        }
    }

    /// cladefs: truncated to `size` bytes ([`crate::File::truncate`], board 16208, review 702
    /// #4356/#4357): lowers `size` and clamps `len` to the shortened logical length so sparse
    /// interiors below `size` retain their staging reservation and later writes below EOF remain
    /// accounted for without an extra `allocated()` stat that could fail post-truncate.
    pub(crate) fn shrink(&self, footprint: &Footprint, size: u64) {
        let mut state = self.state.lock().unwrap();
        let size = host_disk::counted(size);
        if size >= state.size {
            return;
        }
        state.size = size;
        if state.len > size {
            let less = std::mem::replace(&mut state.len, size) - size;
            if state.counted() {
                footprint.discharge(less, state.unframed());
            }
        }
    }

    /// It is counted no more, whatever writes it, its cell directory gone.
    fn forgotten(&self) {
        let mut state = self.state.lock().unwrap();
        (state.names, state.open_names) = (0, 0);
    }

    /// Whether this file is still actively counted under a name (not forgotten by `forget`/`taken`).
    fn is_counted(&self) -> bool {
        self.state.lock().unwrap().counted()
    }

    /// It has `names` names more (or fewer), `open` of them under `open-*` if so: counted or
    /// uncounted, framed or unframed, as that leaves it.
    fn renamed(&self, footprint: &Footprint, names: isize, open: bool) {
        let mut state = self.state.lock().unwrap();
        let (counted, unframed) = (state.counted(), state.unframed());
        state.names = state.names.checked_add_signed(names).expect("a file's names below none");
        if open {
            state.open_names =
                state.open_names.checked_add_signed(names).expect("a file's names below none");
        }
        match (counted, state.counted()) {
            (true, false) => footprint.discharge(state.len, unframed),
            (false, true) => footprint.charge(state.len, state.unframed()),
            (true, true) if unframed != state.unframed() => {
                footprint.reframe(state.len, state.unframed())
            }
            _ => {}
        }
    }
}

/// A cell directory of the host's, by its device and inode.
type DirId = (u64, u64);

/// The directory at `path`'s device and inode.
fn dir_id(path: &Path) -> io::Result<DirId> {
    use host_fs::MetadataExt as _;
    let metadata = host_fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The footprint of the cell whose directory is at `path` (opened at `id`) on `host`, on `disk`:
/// the one counted already, if it was opened on `host` before. Verifies under `ledger` that `path`
/// still identifies `id` so a delayed opening whose directory was unlinked and replaced while
/// `removing_on`/`removing_io_on` finished cleanup cannot register the dead `id` and double-charge
/// the replacement directory by pathname (review 683 #4301).
pub(crate) fn of_host_on(
    host: &crate::Host,
    path: &Path,
    id: DirId,
    disk: &Arc<HostDisk>,
) -> io::Result<Arc<Footprint>> {
    let mut ledger = host.footprints.ledger.lock().unwrap();
    let canonical = host_fs::canonicalize(path)?;
    if dir_id(&canonical)? != id {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("cell directory {} was replaced during open", path.display()),
        ));
    }
    let footprints = ledger.get_or_insert_with(HashMap::new);
    if let Some(existing) = footprints.get(&id) {
        // Reuse the ledger entry only if it matches this canonical path or still has live openings
        // (an open `DiskDir` holds a directory fd preventing POSIX inode reuse). If a closed
        // directory was removed around `removing_on` and its `(dev, ino)` was reused at another
        // path (or it was renamed while closed), forget the stale entry so the new directory
        // starts clean and is allotted under its own path (board 16199).
        if existing.path() == Some(canonical.as_path()) || existing.has_openings() {
            return Ok(existing.clone());
        }
        if let Some(stale) = footprints.remove(&id) {
            stale.forget();
        }
    }
    let footprint = Footprint::new(Some(canonical), Some(disk.clone()));
    // An ephemeral cell, closed, counted before any opening says its rule, as a daemon starting
    // counts the cells of a tenant's directory: as its description says it is, of the options'
    // default flushes (board 14868). One with no description yet, being made, or unreadable,
    // reserves as a bucket cell does, the most, until its opening says.
    if let Ok(described) = crate::host::cell_file(path)
        && described.ephemeral
    {
        footprint.set_reserve(Reserve::ephemeral(crate::Options::default().held_most));
    }
    footprints.insert(id, footprint.clone());
    drop(ledger);
    allot_nearest_on(host, &footprint);
    Ok(footprint)
}

/// Pins a real (non-symlink) directory across removal so its `(dev, ino)` cannot be recycled by
/// the OS kernel until after ledger cleanup completes (review 678 #4264/#4265, review 680
/// #4287/#4292).
struct PinnedDir {
    id: DirId,
    #[cfg(all(unix, not(madsim)))]
    _fd: std::os::fd::OwnedFd,
}

/// Opens `path` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and reads its
/// `(dev, ino)` via `fstat`. Returns `Ok(None)` if `path` does not exist or is not an actual
/// directory (e.g., a symlink pointing to another cell; review 678 #4265). Holding the open fd
/// across unlink and ledger removal guarantees the kernel cannot reuse `(dev, ino)` for a new
/// directory (at the same or another path) before `forget_pinned_on` finishes, while still
/// catching any first opening that raced during removal (review 680 #4287, #4292).
#[cfg(all(unix, not(madsim)))]
fn pin_dir_for_removal(path: &Path) -> io::Result<Option<PinnedDir>> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    // SAFETY: `c_path` is a valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW` ensures symlinks
    // and non-directories fail with `ELOOP`/`ENOTDIR` without following targets.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound
            || err.raw_os_error() == Some(libc::ELOOP)
            || err.raw_os_error() == Some(libc::ENOTDIR)
        {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open directory descriptor and `st` is a valid mutable `libc::stat`.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(PinnedDir { id: (st.st_dev as u64, st.st_ino as u64), _fd: fd }))
}

#[cfg(any(not(unix), madsim))]
fn pin_dir_for_removal(path: &Path) -> io::Result<Option<PinnedDir>> {
    use host_fs::MetadataExt as _;
    match host_fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            Ok(Some(PinnedDir { id: (meta.dev(), meta.ino()) }))
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Removes and forgets the footprint for `pinned` while `pinned` still holds the directory inode
/// alive so no replacement directory can share `pinned.id` (review 680 #4287, #4292).
fn forget_pinned_on(host: &crate::Host, pinned: Option<PinnedDir>) {
    let Some(pinned) = pinned else {
        return;
    };
    forget_pinned_id_on(host, pinned.id);
    // Keep `_fd` open across `forget_pinned_id_on` so the inode cannot be reused before the
    // ledger entry is removed; on `madsim` / non-Unix `PinnedDir` holds only `id` (board 16317).
    #[cfg(all(unix, not(madsim)))]
    drop(pinned._fd);
}

/// Removes and forgets the footprint for a directory whose `(dev, ino)` is pinned open by the
/// caller's directory descriptor (review 680 #4291, board 16304). The caller must keep that
/// descriptor open across this call so the kernel cannot reuse `id` before the ledger entry is
/// removed, and must only call this when the pinned directory itself was actually removed.
pub(crate) fn forget_pinned_id_on(host: &crate::Host, id: (u64, u64)) {
    let footprint = {
        let mut ledger = host.footprints.ledger.lock().unwrap();
        ledger.as_mut().and_then(|map| map.remove(&id))
    };
    if let Some(footprint) = footprint {
        footprint.forget();
    }
}

/// [`removing_on`] for `io::Result`-returning directory removals (such as
/// [`crate::remove_dir_all_on`], board 16199).
pub(crate) fn removing_io_on<T>(
    host: &crate::Host,
    path: &Path,
    forgotten: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let pinned = pin_dir_for_removal(path)?;
    let removed = forgotten();
    if removed.is_ok() {
        forget_pinned_on(host, pinned);
    }
    removed
}

/// Forgets the footprint of the cell whose directory is at `path` on `host`, if it was counted:
/// removed. `forgotten` runs between, the cell directory removed by it if it is `Ok`. A directory
/// that is not there (or is a symlink) was counted by none; one whose identity can't be read fails
/// it, never left counted for good.
pub(crate) fn removing_on<T>(
    host: &crate::Host,
    path: &Path,
    forgotten: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let pinned = pin_dir_for_removal(path)
        .map_err(|err| anyhow::Error::new(err).context(format!("{}", path.display())))?;
    let removed = forgotten();
    if removed.is_ok() || removed.as_ref().is_err_and(crate::host::local_removed_despite_error) {
        forget_pinned_on(host, pinned);
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::File as _;
    use crate::{HostDir, MemDir};
    use bucket_cell::host_disk::{GRANULE, counted};
    use rand::rngs::StdRng;
    use rand::{RngExt as _, SeedableRng as _};
    use std::collections::BTreeMap;

    /// The directories a cell keeps its files in, and names in them, some at the top.
    const DIRS: [&str; 5] = ["open-segments", "segments", "open-extents", "extents", "logs"];

    /// What `dir` holds, as its listing says, what its page cache holds dirty written back first:
    /// its files' and directories' bytes, counted, and of them its unframed files'. What a
    /// footprint must say of it after every change. Written back, as the page cache keeps a file's
    /// pages by the name it was opened at, and a file at two names opened at each would hold its
    /// pages in two places: no cell opens one so, but these tests do.
    fn listed<D: Dir>(dir: &crate::Metered<crate::CachedDir<D>>) -> (u64, u64) {
        dir.cache().write_back_all().unwrap();
        let mut inodes: BTreeMap<u64, (u64, bool)> = BTreeMap::new();
        let mut bytes = 0;
        for found in dir.entries().unwrap() {
            if found.dir {
                bytes += GRANULE;
                continue;
            }
            let inode = inodes.entry(found.inode).or_default();
            // Match `Footprint::found`: finalized segments under `segments/` count allocated
            // blocks (holes punched back are uncounted; board 6905, board 15484, board 15491).
            let file_bytes = match segment_dir_path(&found.path) {
                true => found.allocated.min(found.len),
                false => found.len,
            };
            inode.0 = inode.0.max(counted(file_bytes));
            inode.1 |= unframed_path(&found.path);
        }
        let unframed = inodes.values().filter(|(_, open)| *open).map(|(len, _)| len).sum();
        (bytes + inodes.values().map(|(len, _)| len).sum::<u64>(), unframed)
    }

    /// Whether the file at `path` holds extents' data, as a cell opens it, the same way every
    /// time: a log's, and one at the top, don't.
    fn data(path: &str) -> bool {
        path.contains('/') && !path.starts_with("logs/")
    }

    /// A name of a file, in one of [`DIRS`] or at the top.
    fn name(rng: &mut StdRng) -> String {
        let file = rng.random_range(0..4);
        match rng.random_range(0..=DIRS.len()) {
            0 => format!("f{file}"),
            dir => format!("{}/{file}", DIRS[dir - 1]),
        }
    }

    /// Whether `path` lives under `open-segments/`, whose files are written contiguously and may
    /// be hard-linked into `segments/` by in-place framing (`link_fresh_framing`; review 362 #2136).
    fn open_segment_path(path: &str) -> bool {
        path.split('/').next() == Some(OPEN_SEGMENTS)
    }

    /// Changes `dir` at random, a step of `seed`'s, as a cell would: files made, written past
    /// their ends and within them, linked, renamed over others and not, removed, replaced, given;
    /// written again after their last name went; its file system failing what it changes, some
    /// steps. Each step's own errors are a file system's, which the footprint counts after as
    /// before. Returns what it did, and keeps the files opened, which outlive their names.
    fn step<D: Dir>(dir: &D, rng: &mut StdRng, open: &mut Vec<(D::File, bool)>) -> String {
        let (from, to) = (name(rng), name(rng));
        let (what, done) = match rng.random_range(0..9) {
            0 => {
                // Finalized segments under `segments/` are created by contiguous synced `replace`
                // (never sparsely written in place; board 15484, board 15491).
                if segment_dir_path(&from) {
                    (
                        "replace segment",
                        dir.replace(&from, &vec![1; rng.random_range(0..2 * GRANULE as usize)]),
                    )
                } else {
                    let contiguous = open_segment_path(&from);
                    (
                        if contiguous { "create open-segment" } else { "create" },
                        dir.create(&from, data(&from)).map(|file| open.push((file, contiguous))),
                    )
                }
            }
            1 | 2 => {
                if segment_dir_path(&from) {
                    // Ephemeral segments under `segments/` are punched only after their raw
                    // `open-segments/` name is gone (board 15484, review 362 #2136).
                    let shared_with_open = dir.entries().is_ok_and(|entries| {
                        let target = entries.iter().find(|e| e.path == from).map(|e| e.inode);
                        target.is_some_and(|ino| {
                            entries.iter().any(|e| e.inode == ino && open_segment_path(&e.path))
                        })
                    });
                    if shared_with_open {
                        ("skip punch while open-segment linked", Ok(()))
                    } else {
                        let (len, at) =
                            (rng.random_range(1..=2) * GRANULE, rng.random_range(0..2) * GRANULE);
                        let punched =
                            dir.open(&from, data(&from)).and_then(|file| file.punch(at, len));
                        ("punch", punched)
                    }
                } else if open_segment_path(&from) {
                    // Open segments append contiguously so linking them into `segments/` mirrors
                    // production `frame_in_place` / `link_fresh_framing`; keep the handle open so
                    // dirty cached pages aren't dropped while `fail_after` is active.
                    let len = rng.random_range(1..3 * GRANULE as usize);
                    let written = dir.open(&from, data(&from)).and_then(|file| {
                        let at = file.size()?;
                        file.write_at(&vec![7; len], at)?;
                        open.push((file, true));
                        Ok(())
                    });
                    ("append open-segment", written)
                } else {
                    let (len, at) = (
                        rng.random_range(1..3 * GRANULE as usize),
                        rng.random_range(0..4 * GRANULE),
                    );
                    let written = dir.open(&from, data(&from)).and_then(|file| {
                        file.write_at(&vec![7; len], at)?;
                        open.push((file, false));
                        Ok(())
                    });
                    ("write", written)
                }
            }
            3 => {
                // Allow linking `open-segments/*` into `open-segments/*` or `segments/*` (in-place
                // framing's `link_fresh_framing`; review 362 #2136), `segments/*` within
                // `segments/*`, and non-segment paths among themselves so no raw segment can get a
                // sparse-writable alias outside `open-segments/` (review 363 #2143).
                let allowed = match (open_segment_path(&from), segment_dir_path(&from)) {
                    (true, _) => open_segment_path(&to) || segment_dir_path(&to),
                    (false, true) => segment_dir_path(&to),
                    (false, false) => !open_segment_path(&to) && !segment_dir_path(&to),
                };
                if !allowed {
                    ("skip cross-segment link", Ok(()))
                } else {
                    ("link", dir.link(&from, &to))
                }
            }
            4 => {
                let allowed = match (open_segment_path(&from), segment_dir_path(&from)) {
                    (true, _) => open_segment_path(&to) || segment_dir_path(&to),
                    (false, true) => segment_dir_path(&to),
                    (false, false) => !open_segment_path(&to) && !segment_dir_path(&to),
                };
                if !allowed {
                    ("skip cross-segment rename", Ok(()))
                } else {
                    ("rename", dir.rename(&from, &to))
                }
            }
            5 => ("remove", dir.remove(&from)),
            6 => {
                ("replace", dir.replace(&from, &vec![1; rng.random_range(0..2 * GRANULE as usize)]))
            }
            7 => {
                let taken = rng.random();
                let given = dir.give(&from, &mut |path| {
                    if taken {
                        host_fs::remove_file(path)?;
                    }
                    Ok(taken)
                });
                ("give", given.map(drop))
            }
            // A file whose last name went, written still: counted no more.
            _ => match open.get(rng.random_range(0..open.len().max(1))) {
                Some((file, true)) => {
                    let written = file.size().and_then(|at| file.write_at(&[9; 100], at));
                    ("append open", written)
                }
                Some((file, false)) => {
                    ("write open", file.write_at(&[9; 100], rng.random_range(0..8 * GRANULE)))
                }
                None => ("nothing", Ok(())),
            },
        };
        format!("{what} {from} {to}: {done:?}")
    }

    /// Its footprint says what its listing does, and its disk, past what it counted of others,
    /// `before`.
    fn agrees<D: Dir>(
        dir: &crate::Metered<crate::CachedDir<D>>,
        footprint: &Footprint,
        before: (u64, u64),
        at: &str,
    ) {
        let (bytes, unframed) = listed(dir);
        assert_eq!((footprint.bytes(), footprint.unframed()), (bytes, unframed), "{at}");
        let disk = footprint.disk().unwrap();
        let counted = (disk.cells.bytes() - before.0, disk.cells.unframed() - before.1);
        assert_eq!(counted, (bytes, unframed), "{at}: its disk");
    }

    /// TASK-539.4: a cell's footprint is what its directory's listing counts after every change,
    /// in memory, its file system failing some, crashes listed anew.
    #[test]
    fn footprints_count_what_directories_in_memory_hold() {
        for seed in 0..200 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut dir = MemDir::new();
            DIRS.iter().for_each(|path| dir.create_dir(path).unwrap());
            let mut open = Vec::new();
            for at in 0..100 {
                if rng.random_range(0..20) == 0 {
                    dir.fail_after(Some(rng.random_range(0..3)));
                }
                let did = step(&dir, &mut rng, &mut open);
                dir.fail_after(None);
                agrees(&dir, dir.footprint(), (0, 0), &format!("seed {seed}, step {at}, {did}"));
                if rng.random_range(0..30) == 0 {
                    open.clear();
                    dir = dir.crash(rng.random());
                    agrees(&dir, dir.footprint(), (0, 0), &format!("seed {seed}, crashed at {at}"));
                }
            }
        }
    }

    /// TASK-539.4: so on the host's filesystem, given files leaving, a write through a file's
    /// descriptor counted as far as it was settled for.
    #[test]
    fn footprints_count_what_directories_of_the_hosts_hold() {
        for seed in 0..40 {
            let temp = tempfile::tempdir().unwrap();
            let dir = HostDir::new(temp.path()).unwrap();
            let disk = dir.footprint().disk().unwrap();
            let before = (disk.cells.bytes(), disk.cells.unframed());
            DIRS.iter().for_each(|path| dir.create_dir(path).unwrap());
            let mut rng = StdRng::seed_from_u64(seed);
            let mut open = Vec::new();
            for at in 0..60 {
                let did = step(&dir, &mut rng, &mut open);
                agrees(&dir, dir.footprint(), before, &format!("seed {seed}, step {at}, {did}"));
            }
        }
    }

    /// A write that fails part way is counted as far as the file went; one past a file's last
    /// name, not at all; a file at two names, once.
    #[test]
    fn failed_writes_count_what_they_grew_and_names_count_once() {
        let dir = MemDir::with_capacity(4 * GRANULE);
        let footprint = dir.footprint().clone();
        let file = dir.create("f", true).unwrap();
        file.write_at(&[1; 100], 0).unwrap();
        dir.link("f", "g").unwrap();
        assert_eq!(footprint.bytes(), GRANULE);
        dir.remove("f").unwrap();
        dir.remove("g").unwrap();
        file.write_at(&[1; 100], GRANULE).unwrap();
        assert_eq!(footprint.bytes(), 0);
    }

    /// Review 362 #2136: production `frame_in_place` hard-links a contiguous `open-segments/`
    /// file into `segments/` via `link_fresh_framing`, leaving both names on the shared inode
    /// until a later flush removes the raw name. Verify total bytes and `unframed` before and
    /// after removing the raw name, and after punching the framed segment.
    #[test]
    fn in_place_framed_hard_link_charges_shared_inode_before_and_after_raw_name_removed() {
        let dir = MemDir::new();
        dir.create_dir(OPEN_SEGMENTS).unwrap();
        dir.create_dir(SEGMENTS).unwrap();
        let raw = format!("{OPEN_SEGMENTS}/seg0");
        let framed = format!("{SEGMENTS}/seg0");

        let file = dir.create(&raw, true).unwrap();
        file.write_at(&vec![0x5a; (2 * GRANULE) as usize], 0).unwrap();
        drop(file);
        agrees(&dir, dir.footprint(), (0, 0), "after writing contiguous open-segment");
        assert_eq!(dir.footprint().unframed(), 2 * GRANULE);

        dir.link(&raw, &framed).unwrap();
        agrees(&dir, dir.footprint(), (0, 0), "after linking open-segment into segments");
        assert_eq!(dir.footprint().bytes(), 4 * GRANULE, "2 dirs + 1 shared 2-granule inode");
        assert_eq!(dir.footprint().unframed(), 2 * GRANULE, "raw name still keeps inode unframed");

        dir.remove(&raw).unwrap();
        agrees(&dir, dir.footprint(), (0, 0), "after removing raw open-segment name");
        assert_eq!(dir.footprint().bytes(), 4 * GRANULE, "framed name still holds inode");
        assert_eq!(dir.footprint().unframed(), 0, "only framed name remains");

        dir.open(&framed, true).unwrap().punch(0, GRANULE).unwrap();
        agrees(&dir, dir.footprint(), (0, 0), "after punching framed segment");
        assert_eq!(dir.footprint().bytes(), 3 * GRANULE);
    }

    /// TASK-539.4: a cell of the host's has one footprint however many times it is opened at
    /// once, which it keeps while closed; a change made while closed, around it, is counted at its
    /// next opening; its removal forgets it, its disk counting nothing of it.
    #[test]
    fn host_cells_are_counted_once_while_open_and_closed() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        host_fs::create_dir(&path).unwrap();
        let dir = HostDir::new(&path).unwrap();
        let disk = dir.footprint().disk().unwrap().clone();
        let before = disk.cells.bytes();
        dir.create_dir("segments").unwrap();
        dir.create("segments/1", true).unwrap().write_at(&[1; 100], 0).unwrap();
        let other = HostDir::new(&path).unwrap();
        assert!(Arc::ptr_eq(dir.footprint(), other.footprint()));
        other.create("f", false).unwrap().write_at(&[2; 100], 0).unwrap();
        assert_eq!(dir.footprint().bytes(), 3 * GRANULE);
        let footprint = dir.footprint().clone();
        drop((dir, other));
        assert_eq!(footprint.bytes(), 3 * GRANULE, "closed, still counted");
        // Changed around it while closed.
        host_fs::write(path.join("f"), vec![3; 2 * GRANULE as usize]).unwrap();
        host_fs::remove_file(path.join("segments/1")).unwrap();
        let dir = HostDir::new(&path).unwrap();
        assert_eq!(dir.footprint().bytes(), 3 * GRANULE);
        assert_eq!(disk.cells.bytes() - before, 3 * GRANULE);
        drop(dir);
        crate::remove_cell_dir(&path).unwrap();
        assert_eq!((footprint.bytes(), disk.cells.bytes()), (0, before));
    }

    /// board 5442: a closed `LocalCell` kept alive by a reader must not clear a reopened store's
    /// open-extent reserve on drop, and concurrent `set_open` updates must not underflow the
    /// footprint, allotment, or disk tallies.
    #[test]
    fn closed_cell_drop_keeps_reopened_open_reserve_and_concurrent_set_open_matches() {
        use crate::{Description, LocalCell, Options};
        use bucket_cell::layout::test_cell;
        use storage_device::ExtentId;

        let temp = tempfile::tempdir().unwrap();
        let allotment = allotment(temp.path()).unwrap();
        let path = temp.path().join("store");
        host_fs::create_dir(&path).unwrap();
        let desc = Description { block_size: 4096, capacity: 16 << 20, cell: test_cell(42) };
        let dir1 = HostDir::new(&path).unwrap();
        let cell1 = Arc::new(LocalCell::create(dir1, desc, Options::default()).unwrap());
        let footprint = cell1.dir().footprint().clone();
        let disk = footprint.disk().unwrap().clone();

        let ext1 = ExtentId { cell: desc.cell.id, sequence: cell1.info().unwrap().next_sequence };
        futures::executor::block_on(cell1.write(ext1, 0, &vec![1u8; 8192])).unwrap();
        assert!(footprint.open() > 0, "uncommitted write must reserve open bytes");

        // Keep an extra Arc alive (like a reader holding the closed LocalCell) across close+reopen.
        let stale_reader = Arc::clone(&cell1);
        futures::executor::block_on(cell1.close()).unwrap();
        assert_eq!(footprint.open(), 0, "close must release open reserve before reopen");

        let dir2 = HostDir::new(&path).unwrap();
        let cell2 = LocalCell::open(dir2, Options::default()).unwrap();
        let ext2 = ExtentId { cell: desc.cell.id, sequence: cell2.info().unwrap().next_sequence };
        futures::executor::block_on(cell2.write(ext2, 0, &vec![2u8; 8192])).unwrap();
        let reopened_open = footprint.open();
        assert!(reopened_open > 0, "reopened cell must reserve open bytes");

        // Dropping the stale closed LocalCell must leave cell2's open reserve intact.
        drop(cell1);
        drop(stale_reader);
        assert_eq!(footprint.open(), reopened_open, "stale drop must not zero reopened reserve");
        assert!(allotment.tally.open() >= reopened_open);

        futures::executor::block_on(cell2.close()).unwrap();
        assert_eq!(footprint.open(), 0);
        drop(cell2);

        // Concurrent `set_open` on a shared footprint in an allotment must not underflow.
        let disk_open_before = disk.cells.open();
        let a = Arc::clone(&footprint);
        let b = Arc::clone(&footprint);
        let t1 = std::thread::spawn(move || {
            for i in 0..2_000u64 {
                a.set_open(if i % 2 == 0 { 64 << 10 } else { 0 });
            }
        });
        let t2 = std::thread::spawn(move || {
            for i in 0..2_000u64 {
                b.set_open(if i % 3 == 0 { 128 << 10 } else { 16 << 10 });
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();
        footprint.set_open(0);
        assert_eq!(footprint.open(), 0);
        assert_eq!(allotment.tally.open(), 0);
        assert_eq!(disk.cells.open(), disk_open_before);
        crate::remove_cell_dir(&path).unwrap();
    }

    #[test]
    fn group_enforces_aggregate_limit_across_multiple_allotments() {
        let host = crate::Host::new();
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let root_c = tempfile::tempdir().unwrap();
        let allot_a = allotment_on(&host, root_a.path()).unwrap();
        let allot_b = allotment_on(&host, root_b.path()).unwrap();
        let group = Group::for_allotments(vec![allot_a.clone(), allot_b.clone()]);

        let cell_a = root_a.path().join("cell-a");
        let cell_b = root_b.path().join("cell-b");
        let cell_c = root_c.path().join("cell-c");
        host_fs::create_dir(&cell_a).unwrap();
        host_fs::create_dir(&cell_b).unwrap();
        host_fs::create_dir(&cell_c).unwrap();
        let dir_a = HostDir::new_on(&host, &cell_a).unwrap();
        let dir_b = HostDir::new_on(&host, &cell_b).unwrap();
        let dir_c = HostDir::new_on(&host, &cell_c).unwrap();

        dir_a.create("a", false).unwrap().write_at(&vec![1; 4 * GRANULE as usize], 0).unwrap();
        dir_b.create("b", false).unwrap().write_at(&vec![2; 4 * GRANULE as usize], 0).unwrap();
        assert_eq!(allot_a.bytes(), 4 * GRANULE);
        assert_eq!(allot_b.bytes(), 4 * GRANULE);
        assert_eq!(group.bytes(), 8 * GRANULE);

        // Set aggregate limit just above what it is charged so an additional write on either
        // directory is refused by the shared group limit.
        let charged = group.charged();
        group.set_limit(Some(charged + GRANULE));
        assert_eq!(
            dir_a.footprint().admit(2 * GRANULE, 0).err(),
            Some(DiskFull::Allotment),
            "write pushing aggregate over group limit must be refused"
        );
        assert_eq!(
            dir_b.footprint().admit(2 * GRANULE, 0).err(),
            Some(DiskFull::Allotment),
            "write on second directory must also observe group limit"
        );

        // Rebind existing allotments plus a newly added third directory into a new group (simulating
        // revoke + re-grant with [A, B, C]): all three must enforce the new group's limit.
        let allot_c = allotment_on(&host, root_c.path()).unwrap();
        let group2 = Group::for_allotments(vec![allot_a.clone(), allot_b.clone(), allot_c.clone()]);
        let charged2 = group2.charged();
        group2.set_limit(Some(charged2 + GRANULE));
        assert_eq!(
            dir_c.footprint().admit(2 * GRANULE, 0).err(),
            Some(DiskFull::Allotment),
            "newly added third root must enforce the shared group limit"
        );
        assert_eq!(
            dir_a.footprint().admit(2 * GRANULE, 0).err(),
            Some(DiskFull::Allotment),
            "reused root A must enforce the rebound group limit"
        );

        group2.set_limit(None);
        assert!(dir_a.footprint().admit(2 * GRANULE, 0).is_ok());
        assert!(dir_c.footprint().admit(2 * GRANULE, 0).is_ok());
    }

    /// Board 5444: `Footprint::found` must update `bytes` and `unframed` in one locked step under
    /// `self.charging` so a concurrent `allot()` calling `moved()` never observes `bytes <
    /// unframed` and panics.
    #[test]
    fn found_updates_bytes_and_unframed_atomically_under_concurrent_allot() {
        let host = crate::Host::new();
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let allot_a = allotment_on(&host, root_a.path()).unwrap();
        let allot_b = allotment_on(&host, root_b.path()).unwrap();
        let footprint = Footprint::new(None, None);
        footprint.allot(&allot_a);

        let large_unframed = || {
            vec![DirFile {
                path: format!("{OPEN_SEGMENTS}/1/0"),
                len: 16 * GRANULE,
                allocated: 16 * GRANULE,
                inode: 1,
                dir: false,
            }]
        };
        let small_framed = || {
            vec![DirFile {
                path: "store".to_owned(),
                len: GRANULE,
                allocated: GRANULE,
                inode: 2,
                dir: false,
            }]
        };

        let f1 = Arc::clone(&footprint);
        let f2 = Arc::clone(&footprint);
        let a = Arc::clone(&allot_a);
        let b = Arc::clone(&allot_b);
        let t1 = std::thread::spawn(move || {
            for i in 0..4_000 {
                let _ = f1.found(if i % 2 == 0 { large_unframed() } else { small_framed() });
            }
        });
        let t2 = std::thread::spawn(move || {
            for i in 0..4_000 {
                f2.allot(if i % 2 == 0 { &b } else { &a });
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        footprint.allot(&allot_a);
        let _ = footprint.found(small_framed());
        assert_eq!(footprint.bytes(), GRANULE);
        assert_eq!(footprint.unframed(), 0);
        assert_eq!(allot_a.bytes(), GRANULE);
        assert_eq!(allot_b.bytes(), 0);
    }

    /// Board 5448: `DiskDir::replace` must remove `{path}.new` on failure, and `Metered::replace`
    /// must uncount any relisted leftover `{path}.new` once removed or replaced.
    #[test]
    fn replace_cleans_up_new_file_on_failure_and_uncounts_relisted_leftover() {
        let host = crate::Host::new();
        let root = tempfile::tempdir().unwrap();
        let cell = root.path().join("cell");
        host_fs::create_dir(&cell).unwrap();
        // Plant a crash-leftover `store.new` before opening so `attach` counts it.
        std::fs::write(cell.join("store.new"), vec![0xAA; 2 * GRANULE as usize]).unwrap();

        let dir = HostDir::new_on(&host, &cell).unwrap();
        assert_eq!(dir.footprint().bytes(), 2 * GRANULE);

        // Replacing `store` unlinks the leftover `store.new` and writes `store` (1 granule).
        dir.replace("store", b"fresh").unwrap();
        assert!(!cell.join("store.new").exists());
        assert_eq!(
            dir.footprint().bytes(),
            GRANULE,
            "successful replace must uncount a relisted leftover .new file"
        );

        // Replacing a directory path fails at `rename("sub.new", "sub")` with EISDIR; `sub.new`
        // must be removed from disk and leave the footprint unchanged.
        dir.create_dir("sub").unwrap();
        let before = dir.footprint().bytes();
        let err = dir.replace("sub", &vec![0xBB; 3 * GRANULE as usize]).unwrap_err();
        assert!(
            matches!(err.raw_os_error(), Some(libc::EISDIR | libc::ENOTEMPTY | libc::EEXIST)),
            "unexpected replace-over-dir error: {err}"
        );
        assert!(
            !cell.join("sub.new").exists(),
            "failed DiskDir::replace must remove leftover .new file"
        );
        assert_eq!(
            dir.footprint().bytes(),
            before,
            "failed replace must not drift footprint accounting"
        );

        // Review 469 #2968 & review 470 #2973/#2974: concurrent `replace` calls across SEPARATE
        // `DiskDir::new_on` and `HostDir::new_on` openings of the same directory serialize both
        // staging-file ownership and footprint accounting cleanly.
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let host = Arc::clone(&host);
                let cell_path = cell.clone();
                std::thread::spawn(move || {
                    let payload = vec![(i + 1) as u8; GRANULE as usize];
                    for round in 0..16 {
                        if round % 2 == 0 {
                            let h = HostDir::new_on(&host, &cell_path).unwrap();
                            h.replace("shared", &payload).unwrap();
                        } else {
                            let d = crate::dir::DiskDir::new_on(&host, &cell_path).unwrap();
                            d.replace("shared", &payload).unwrap();
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(!cell.join("shared.new").exists());
        let final_bytes = std::fs::read(cell.join("shared")).unwrap();
        assert_eq!(final_bytes.len(), GRANULE as usize);
        assert!(
            (1u8..=4).any(|b| final_bytes.iter().all(|&x| x == b)),
            "concurrent replace must publish one complete writer's payload"
        );
        assert_eq!(
            dir.footprint().bytes(),
            before + GRANULE,
            "concurrent HostDir/DiskDir replaces must leave footprint exact"
        );

        // Review 469 #2970: `MemDir` does not stage through `{path}.new`, so `Metered::replace`
        // on `MemDir` must keep counting a surviving `store.new` file.
        let mem = crate::MemDir::new();
        let mem_fp = Footprint::new(None, None);
        let metered_mem = crate::Metered::over(mem, mem_fp).unwrap();
        let kept_new = metered_mem.create("store.new", false).unwrap();
        kept_new.write_at(&vec![0xCC; 2 * GRANULE as usize], 0).unwrap();
        drop(kept_new);
        assert_eq!(metered_mem.footprint().bytes(), 2 * GRANULE);
        metered_mem.replace("store", b"fresh").unwrap();
        assert_eq!(
            metered_mem.footprint().bytes(),
            3 * GRANULE,
            "MemDir replace must preserve a surviving store.new charge"
        );
        // Opening `store.new` again must find it still tracked in the footprint (no debug_assert).
        let reopened = metered_mem.open("store.new", false).unwrap();
        assert_eq!(reopened.size().unwrap(), 2 * GRANULE);

        // Review 469 #2969: if `replace` fails AND inspecting `{path}.new` also returns an I/O
        // error, `Metered::replace` keeps a conservative charge of at least `bytes.len()` without
        // shrinking an already-larger charge.
        struct FailReplaceAndOpen(crate::MemDir);
        impl Dir for FailReplaceAndOpen {
            type File = <crate::MemDir as Dir>::File;
            fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
                self.0.create(path, data)
            }
            fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
                if path.ends_with(".new") {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                self.0.open(path, data)
            }
            fn remove(&self, path: &str) -> io::Result<()> {
                self.0.remove(path)
            }
            fn replace(&self, _path: &str, _bytes: &[u8]) -> io::Result<()> {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
            fn replace_temp(&self, path: &str) -> Option<String> {
                Some(format!("{path}.new"))
            }
            fn create_dir(&self, path: &str) -> io::Result<()> {
                self.0.create_dir(path)
            }
            fn list(&self, path: &str) -> io::Result<Vec<String>> {
                self.0.list(path)
            }
            fn entries(&self) -> io::Result<Vec<DirFile>> {
                self.0.entries()
            }
            fn sync_dir(&self, path: &str) -> io::Result<()> {
                self.0.sync_dir(path)
            }
            fn barrier(&self) -> io::Result<()> {
                self.0.barrier()
            }
        }
        let fail_fp = Footprint::new(None, None);
        let metered_fail =
            crate::Metered::over(FailReplaceAndOpen(crate::MemDir::new()), fail_fp).unwrap();
        assert!(metered_fail.replace("store", &vec![0xDD; 3 * GRANULE as usize]).is_err());
        assert_eq!(
            metered_fail.footprint().bytes(),
            3 * GRANULE,
            "failed replace with unreadable .new must conservatively charge bytes.len()"
        );
        // A subsequent smaller failed replace must not shrink the existing conservative charge.
        assert!(metered_fail.replace("store", &vec![0xEE; GRANULE as usize]).is_err());
        assert_eq!(
            metered_fail.footprint().bytes(),
            3 * GRANULE,
            "smaller failed replace must not shrink an existing conservative .new charge"
        );
    }

    /// Review 483 #3045: `Footprint::taken()` serializes with an in-flight `Metered::replace` so a
    /// concurrent first-time relist while the replacement is paused after `stage_replace` (before
    /// the temp file exists on disk) never forgets the staged replacement bytes.
    #[test]
    fn taken_serializes_with_in_flight_replace() {
        use std::sync::mpsc;

        struct PausingReplace {
            inner: crate::MemDir,
            entered: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl Dir for PausingReplace {
            type File = <crate::MemDir as Dir>::File;
            fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
                self.inner.create(path, data)
            }
            fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
                self.inner.open(path, data)
            }
            fn remove(&self, path: &str) -> io::Result<()> {
                self.inner.remove(path)
            }
            fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
                let _ = self.entered.send(());
                let _ = self.release.lock().unwrap().recv();
                self.inner.replace(path, bytes)
            }
            fn create_dir(&self, path: &str) -> io::Result<()> {
                self.inner.create_dir(path)
            }
            fn list(&self, path: &str) -> io::Result<Vec<String>> {
                self.inner.list(path)
            }
            fn entries(&self) -> io::Result<Vec<DirFile>> {
                self.inner.entries()
            }
            fn sync_dir(&self, path: &str) -> io::Result<()> {
                self.inner.sync_dir(path)
            }
            fn barrier(&self) -> io::Result<()> {
                self.inner.barrier()
            }
        }

        let inner = crate::MemDir::new();
        inner.replace("local-checkpoint", &vec![0xAA; 2 * GRANULE as usize]).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let fp = Footprint::new(None, None);
        let dir1 = crate::Metered::over(
            PausingReplace {
                inner: inner.clone(),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            },
            fp.clone(),
        )
        .unwrap();
        let dir2 = crate::Metered::over(inner, fp.clone()).unwrap();
        assert_eq!(fp.bytes(), 2 * GRANULE);

        let replacer = std::thread::spawn(move || {
            dir1.replace("local-checkpoint", &vec![0xBB; 3 * GRANULE as usize]).unwrap();
        });
        entered_rx.recv().unwrap();
        // While `dir1.replace` is paused after `stage_replace` (and before touching disk), both
        // old (2*GRANULE) and staged new (3*GRANULE) must be charged.
        assert_eq!(fp.bytes(), 5 * GRANULE);

        let (taken_tx, taken_rx) = mpsc::channel();
        let taker = std::thread::spawn(move || {
            dir2.take().unwrap();
            let _ = taken_tx.send(());
            dir2.let_go();
        });
        // `taken()` must block on `replacing` rather than relisting and forgetting the staged copy.
        assert!(
            taken_rx.recv_timeout(std::time::Duration::from_millis(50)).is_err(),
            "taken() must wait for an in-flight replace instead of dropping staged bytes"
        );
        assert_eq!(fp.bytes(), 5 * GRANULE);

        release_tx.send(()).unwrap();
        replacer.join().unwrap();
        taken_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        taker.join().unwrap();
        assert_eq!(fp.bytes(), 3 * GRANULE);
    }

    /// Board 16199: `remove_dir_all_on` forgets a removed directory's footprint from `Host`'s
    /// ledger, and `of_host_on` / `allotment_on` discard stale closed ledger entries when a
    /// removed directory's `(dev, ino)` is reused at a new path so the new directory starts empty.
    #[test]
    fn reused_directory_inode_starts_with_empty_footprint() {
        let temp = tempfile::tempdir().unwrap();
        let host = Arc::new(crate::Host::new());
        let tenant_a = temp.path().join("tenant-a");
        let tenant_b = temp.path().join("tenant-b");
        let staged = tenant_a.join(".staging-old");
        let cell_new = tenant_b.join("cell-new");
        host_fs::create_dir_all(&staged).unwrap();
        host_fs::create_dir_all(&tenant_b).unwrap();

        let allot_a = allotment_on(&host, &tenant_a).unwrap();
        let allot_b = allotment_on(&host, &tenant_b).unwrap();

        // 1. Removing a HostDir directory via `remove_dir_all_on` forgets its footprint and
        //    discharges both the allotment and disk totals.
        {
            let dir = HostDir::new_on(&host, &staged).unwrap();
            let f = dir.create("payload", false).unwrap();
            f.write_at(&vec![0xAB; 2 * GRANULE as usize], 0).unwrap();
            assert_eq!(dir.footprint().bytes(), 2 * GRANULE);
            assert_eq!(allot_a.bytes(), 2 * GRANULE);
        }
        crate::remove_dir_all_on(&host, &staged).unwrap();
        assert_eq!(allot_a.bytes(), 0, "remove_dir_all_on must discharge allotment bytes");

        // 2. Simulate an out-of-band removal (bypassing `removing_on`) followed by OS inode reuse
        //    at a brand-new cell directory path: seed `host.footprints.ledger` with a closed
        //    stale footprint under `cell_new`'s `(dev, ino)` pointing at the dead path.
        host_fs::create_dir_all(&cell_new).unwrap();
        let reused_id = dir_id(&cell_new).unwrap();
        let dead_path = tenant_a.join(".staging-dead");
        host_fs::create_dir_all(&dead_path).unwrap();
        let stale_fp = {
            let dir = HostDir::new_on(&host, &dead_path).unwrap();
            let f = dir.create("store", false).unwrap();
            f.write_at(&vec![0xCD; 3 * GRANULE as usize], 0).unwrap();
            assert_eq!(allot_a.bytes(), 3 * GRANULE);
            dir.footprint().clone()
        };
        // Remove `dead_path` bypassing `removing_on`, and re-key its stale ledger entry under
        // `reused_id` to simulate deterministic kernel inode reuse at `cell_new`.
        let dead_id = dir_id(&dead_path).unwrap();
        host_fs::remove_dir_all(&dead_path).unwrap();
        {
            let mut ledger = host.footprints.ledger.lock().unwrap();
            let map = ledger.as_mut().unwrap();
            let entry = map.remove(&dead_id).unwrap();
            assert!(Arc::ptr_eq(&entry, &stale_fp));
            map.insert(reused_id, entry);
        }

        // Opening `cell_new` must discard the stale footprint (discharging `allot_a`) and give
        // `cell_new` a fresh empty footprint allotted to `allot_b`.
        let new_dir = HostDir::new_on(&host, &cell_new).unwrap();
        assert_eq!(
            stale_fp.bytes(),
            0,
            "stale footprint must be forgotten when inode is reused at a new path"
        );
        assert_eq!(allot_a.bytes(), 0, "old allotment must be discharged on inode reuse");
        assert_eq!(new_dir.footprint().bytes(), 0, "new cell directory footprint must start empty");
        assert_eq!(
            new_dir.footprint().path(),
            Some(host_fs::canonicalize(&cell_new).unwrap().as_path())
        );
        // Naming the same file as the old directory must not trip `named twice`.
        let f = new_dir.create("store", false).unwrap();
        f.write_at(&vec![0xEF; GRANULE as usize], 0).unwrap();
        assert_eq!(new_dir.footprint().bytes(), GRANULE);
        assert_eq!(allot_b.bytes(), GRANULE);
        assert_eq!(allot_a.bytes(), 0);

        // 3. Review 680 #4287: pinning the directory fd across unlink prevents the OS from
        //    recycling `(dev, ino)` before ledger cleanup, so even recreating a cell at the EXACT
        //    SAME path during `removing_io_on` gets a fresh inode and keeps its live accounting.
        let race_old = tenant_a.join(".staging-race-same-path");
        host_fs::create_dir_all(&race_old).unwrap();
        {
            let d = HostDir::new_on(&host, &race_old).unwrap();
            let f = d.create("old", false).unwrap();
            f.write_at(&vec![0x11; GRANULE as usize], 0).unwrap();
            assert_eq!(allot_a.bytes(), GRANULE);
        }
        let recreated_holder = std::cell::RefCell::new(None);
        removing_io_on(&host, &race_old, || {
            host_fs::remove_dir_all(&race_old)?;
            host_fs::create_dir_all(&race_old)?;
            let d = HostDir::new_on(&host, &race_old)?;
            let f = d.create("live", false)?;
            f.write_at(&vec![0x22; 2 * GRANULE as usize], 0)?;
            let fp = d.footprint().clone();
            *recreated_holder.borrow_mut() = Some((d, fp));
            Ok(())
        })
        .unwrap();
        let (live_dir, live_fp) = recreated_holder.into_inner().unwrap();
        assert_eq!(
            live_fp.bytes(),
            2 * GRANULE,
            "same-path recreated cell must NOT be forgotten by delayed cleanup (#4287)"
        );
        assert_eq!(allot_a.bytes(), 2 * GRANULE);

        // 4. Review 678 #4265: removing a staging symlink pointing to a live cell must unlink the
        //    symlink without discharging the target cell's footprint.
        #[cfg(all(unix, not(madsim)))]
        {
            let link = tenant_a.join(".staging-link");
            std::os::unix::fs::symlink(&race_old, &link).unwrap();
            crate::remove_dir_all_on(&host, &link).unwrap();
            assert!(!link.exists() && link.symlink_metadata().is_err());
            assert_eq!(
                live_fp.bytes(),
                2 * GRANULE,
                "removing a symlink must not forget its target cell's footprint (#4265)"
            );
            assert_eq!(allot_a.bytes(), 2 * GRANULE);
        }
        drop(live_dir);
        crate::remove_dir_all_on(&host, &race_old).unwrap();
        assert_eq!(allot_a.bytes(), 0);

        // 5. Review 680 #4292: a directory NOT yet in `ledger` when removal starts, opened and
        //    charged mid-removal before unlink completes, must still be forgotten when removal
        //    succeeds.
        let late_open_dir = tenant_a.join(".staging-late-open");
        host_fs::create_dir_all(&late_open_dir).unwrap();
        removing_io_on(&host, &late_open_dir, || {
            {
                let d = HostDir::new_on(&host, &late_open_dir)?;
                let f = d.create("late", false)?;
                f.write_at(&vec![0x55; 2 * GRANULE as usize], 0)?;
                assert_eq!(allot_a.bytes(), 2 * GRANULE);
            }
            host_fs::remove_dir_all(&late_open_dir)
        })
        .unwrap();
        assert_eq!(
            allot_a.bytes(),
            0,
            "directory first opened during removal must still be forgotten (#4292)"
        );

        // 6. Review 678 #4267 & review 680 #4285: a `MeteredFile` AND a `Pledge` kept alive after
        //    directory removal must neither leave disk/allotment pledges stranded nor recharge
        //    tallies on subsequent file growth or pledge drop.
        let orphan_dir = tenant_a.join(".staging-orphan-file");
        host_fs::create_dir_all(&orphan_dir).unwrap();
        let (orphan_file, orphan_pledge, disk) = {
            let d = HostDir::new_on(&host, &orphan_dir).unwrap();
            let f = d.create("orphan", false).unwrap();
            f.write_at(&vec![0x33; GRANULE as usize], 0).unwrap();
            let pledge = d.footprint().admit(4 * GRANULE, 4 * GRANULE).unwrap();
            let disk = d.footprint().disk().unwrap().clone();
            assert_eq!(allot_a.bytes(), GRANULE);
            assert!(disk.cells.pledged() > 0);
            (f, pledge, disk)
        };
        let disk_before_remove = disk.cells.bytes();
        crate::remove_dir_all_on(&host, &orphan_dir).unwrap();
        assert_eq!(allot_a.bytes(), 0);
        assert_eq!(disk.cells.pledged(), 0, "forget() must discharge disk pledges (#4285)");
        let disk_after_forget = disk.cells.bytes();
        assert_eq!(disk_after_forget, disk_before_remove - GRANULE);
        orphan_file.write_at(&vec![0x44; 4 * GRANULE as usize], 0).unwrap();
        assert_eq!(allot_a.bytes(), 0, "forgotten footprint must not recharge allotment (#4267)");
        assert_eq!(
            disk.cells.bytes(),
            disk_after_forget,
            "open MeteredFile must not recharge disk tally after footprint is forgotten (#4267)"
        );
        drop(orphan_pledge);
        assert_eq!(disk.cells.pledged(), 0, "dropping stale Pledge must leave disk pledged at 0");

        // 7. Review 683 #4301: a late `of_host_on` holding a dead directory's `DirId` after the
        //    path was unlinked and replaced must fail with `NotFound` under `ledger` without
        //    registering the dead ID or double-charging the replacement directory.
        let repl_path = tenant_a.join(".staging-replaced-during-open");
        host_fs::create_dir_all(&repl_path).unwrap();
        let stale_open_id = dir_id(&repl_path).unwrap();
        let pin_old = pin_dir_for_removal(&repl_path).unwrap();
        host_fs::remove_dir_all(&repl_path).unwrap();
        host_fs::create_dir_all(&repl_path).unwrap();
        let live_repl_dir = HostDir::new_on(&host, &repl_path).unwrap();
        let live_f = live_repl_dir.create("data", false).unwrap();
        live_f.write_at(&vec![0x77; 2 * GRANULE as usize], 0).unwrap();
        assert_eq!(allot_a.bytes(), 2 * GRANULE);
        let stale_err = of_host_on(&host, &repl_path, stale_open_id, &disk)
            .err()
            .expect("of_host_on with stale DirId must refuse replaced path (#4301)");
        assert_eq!(stale_err.kind(), io::ErrorKind::NotFound);
        assert!(
            !host
                .footprints
                .ledger
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|m| m.contains_key(&stale_open_id)),
            "stale DirId must not be inserted into ledger (#4301)"
        );
        drop(pin_old);
        drop(live_repl_dir);
        crate::remove_dir_all_on(&host, &repl_path).unwrap();
        assert_eq!(allot_a.bytes(), 0);

        // 8. Review 680 #4291 (board 16304) & review 688 #4315: `remove_verified_unmade_dir_on`
        //    and `discard_created_unmade_dir_on` must use the pinned `expected_inode` and gate
        //    footprint discharge on actual unlink so replacing `cell_dir` AFTER the initial
        //    descriptor check and BEFORE unlink/ledger cleanup never discharges the live
        //    replacement directory, while an actual unlink does discharge the unmade directory.
        #[cfg(all(unix, not(madsim)))]
        {
            let unmade_path = tenant_a.join(".staging-verified-unmade");
            host_fs::create_dir_all(&unmade_path).unwrap();
            let unmade_inode = dir_id(&unmade_path).unwrap();
            {
                let d = HostDir::new_on(&host, &unmade_path).unwrap();
                let f = d.create("partial", false).unwrap();
                f.write_at(&vec![0x11; GRANULE as usize], 0).unwrap();
            }
            assert_eq!(allot_a.bytes(), GRANULE);
            crate::host::remove_verified_unmade_dir_on(
                &host,
                &unmade_path,
                Some(unmade_inode),
                None,
            )
            .unwrap();
            assert_eq!(
                allot_a.bytes(),
                0,
                "actual unlink in remove_verified_unmade_dir_on must discharge footprint (#16304)"
            );
            host_fs::create_dir_all(&unmade_path).unwrap();
            let discard_inode = dir_id(&unmade_path).unwrap();
            {
                let d = HostDir::new_on(&host, &unmade_path).unwrap();
                let f = d.create("partial-discard", false).unwrap();
                f.write_at(&vec![0x12; GRANULE as usize], 0).unwrap();
            }
            assert_eq!(allot_a.bytes(), GRANULE);
            crate::host::discard_created_unmade_dir_on(
                &host,
                &unmade_path,
                Some(discard_inode),
                None,
                None,
            );
            assert_eq!(
                allot_a.bytes(),
                0,
                "actual unlink in discard_created_unmade_dir_on must discharge footprint (#16304)"
            );

            // True post-pin replacement race (#4315): `remove_verified_unmade_dir_after_pin_on`
            // opens and validates `old_inode`, then `after_pin` renames `unmade_path` aside and
            // creates a live replacement directory at `unmade_path` with a live footprint BEFORE
            // unlink runs. The skipped unlink must preserve the replacement's files and footprint.
            for use_discard in [false, true] {
                let moved_aside = tenant_a.join(if use_discard {
                    ".staging-moved-discard"
                } else {
                    ".staging-moved-verified"
                });
                host_fs::create_dir_all(&unmade_path).unwrap();
                let old_inode = dir_id(&unmade_path).unwrap();
                let mut replacement_handle = None;
                let mut replacement_inode = (0u64, 0u64);
                let swap_after_pin = || {
                    host_fs::rename(&unmade_path, &moved_aside).unwrap();
                    host_fs::create_dir_all(&unmade_path).unwrap();
                    replacement_inode = dir_id(&unmade_path).unwrap();
                    assert_ne!(replacement_inode, old_inode);
                    let live = HostDir::new_on(&host, &unmade_path).unwrap();
                    let f = live.create("live", false).unwrap();
                    f.write_at(&vec![0x22; 2 * GRANULE as usize], 0).unwrap();
                    replacement_handle = Some((live, f));
                };
                if use_discard {
                    crate::host::discard_created_unmade_dir_after_pin_on(
                        &host,
                        &unmade_path,
                        Some(old_inode),
                        None,
                        None,
                        swap_after_pin,
                    );
                } else {
                    crate::host::remove_verified_unmade_dir_after_pin_on(
                        &host,
                        &unmade_path,
                        Some(old_inode),
                        None,
                        swap_after_pin,
                    )
                    .unwrap();
                }
                assert!(host_fs::exists(&unmade_path).unwrap());
                assert_eq!(
                    allot_a.bytes(),
                    2 * GRANULE,
                    "post-pin skipped unlink (discard={use_discard}) must never discharge live \
                     replacement directory's footprint (#16304, #4315)"
                );
                assert!(
                    host.footprints
                        .ledger
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|m| m.contains_key(&replacement_inode)),
                    "live replacement directory must remain in footprint ledger (#16304, #4315)"
                );
                drop(replacement_handle);
                crate::remove_dir_all_on(&host, &unmade_path).unwrap();
                crate::remove_dir_all_on(&host, &moved_aside).unwrap();
                assert_eq!(allot_a.bytes(), 0);
            }
        }
    }
}
