// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: when a cell's commits are durable (see the crate's docs). Commits are ordered as they
//! are made, and a flush makes those ordered so far durable, in order, together
//! ([`LocalCell::flush`](crate::LocalCell::flush)): it takes them first, and syncs what they wrote
//! then, the cell's state not locked meanwhile, so that commits go on behind it. The commits it
//! took are not durable until it has: the last durable is one value, which the uploader, which
//! takes only durable commits, reads.

use crate::dir::{Dir, File};
use crate::sync::Mutex;
use anyhow::{Context as _, Error};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A cell's commits, as they become durable: each `T`, what a flush needs of it, from the time
/// it is ordered until a flush takes it.
pub(crate) struct Durability<T> {
    /// The epochs of the last commit ordered, of the last locally flushed, and of the last
    /// host-shared POSIX WAL durable commit.
    ordered: u64,
    durable: u64,
    wal_durable: u64,
    /// The commits no flush has taken yet, oldest first: the last of those ordered. Those between
    /// them and the last durable, a flush has taken, and is making durable.
    queue: VecDeque<T>,
    /// cladefs: when each commit not yet durable (on local segment or POSIX WAL) was ordered,
    /// oldest first: how long each waits to be made durable, [`Lags`], is measured from then.
    ordered_at: VecDeque<std::time::Instant>,
    /// Whether commits were put back after a transient flush failure and still await a retry
    /// (board 15015, review 245): callers flush that backlog before admitting new epochs.
    requeued: bool,
}

/// cladefs: how long commits waited, from being ordered, which a daemon answers a guest's `COMMIT`
/// on, until a flush made them durable, in this process: so many, the longest, and so many within
/// each power of two of milliseconds, the first those within one (TASK-165.9: doc-2's requirement
/// 11 bounds it, at 50 ms of cladefsd's turns).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lags {
    pub count: u64,
    pub max_us: u64,
    /// cladefs: those within cladefsd's turn, 50 ms: doc-12's median holds while they are half of
    /// them at least (TASK-221).
    pub within_turn: u64,
    /// Bucket `i`: within 2^i ms (`i` 0: within 1 ms), the last all beyond.
    pub buckets: [u64; LAG_BUCKETS],
}

/// How many buckets [`Lags`] has: the last, beyond 2^14 ms, some 16 s.
pub const LAG_BUCKETS: usize = 16;

impl Lags {
    /// The lag `fraction` of the commits were made durable within, as the upper bound of its
    /// bucket, in milliseconds: none, if no commit was.
    pub fn quantile_ms(&self, fraction: f64) -> Option<u64> {
        let wanted = (self.count as f64 * fraction).ceil() as u64;
        let mut seen = 0;
        for (bucket, count) in self.buckets.iter().enumerate() {
            seen += count;
            if seen >= wanted.max(1) && self.count > 0 {
                return Some(1 << bucket);
            }
        }
        None
    }

    fn record(&mut self, lag: std::time::Duration) {
        let us = lag.as_micros() as u64;
        self.count += 1;
        let ms = us.div_ceil(1000).max(1);
        let bucket = (u64::BITS - (ms - 1).leading_zeros()) as usize;
        self.buckets[bucket.min(LAG_BUCKETS - 1)] += 1;
        self.within_turn += u64::from(us <= 50_000);
        if us > self.max_us {
            self.max_us = us;
            // The longest yet, past cladefsd's turn: said as it happens, which a daemon killed
            // leaves in its log.
            if us > 50_000 {
                log::warn!("extent store: a commit durable {lag:?} after it was ordered");
            }
        }
    }
}

impl Lags {
    pub(crate) const fn new() -> Self {
        Self { count: 0, max_us: 0, within_turn: 0, buckets: [0; LAG_BUCKETS] }
    }
}

/// cladefs: how long `host`'s cells' commits waited to be made durable ([`Lags`]).
pub fn durability_lags_on(host: &crate::Host) -> Lags {
    *host.durability_lags.lock().unwrap()
}

/// cladefs: how long the process's default host's cells' commits waited to be made durable outside
/// `madsim` ([`Lags`]).
#[cfg(not(madsim))]
pub fn durability_lags() -> Lags {
    durability_lags_on(crate::Host::process())
}

/// The commits due to be made durable, which a flush takes, oldest first, and the epoch of the
/// last.
pub(crate) struct Due<T> {
    pub last: u64,
    pub commits: Vec<T>,
}

impl<T> Durability<T> {
    /// A cell's, whose commits up to `epoch` are durable: as opened.
    pub fn new(epoch: u64) -> Self {
        Self {
            ordered: epoch,
            durable: epoch,
            wal_durable: epoch,
            queue: VecDeque::new(),
            ordered_at: VecDeque::new(),
            requeued: false,
        }
    }

    /// Orders `commit`, of `epoch`, the next.
    pub fn push(&mut self, epoch: u64, commit: T) {
        assert_eq!(epoch, self.ordered + 1, "commits are ordered in turn");
        self.ordered = epoch;
        self.queue.push_back(commit);
        self.ordered_at.push_back(std::time::Instant::now());
    }

    /// Takes the commits ordered that no flush has taken, if any, for a flush to make durable.
    pub fn take(&mut self) -> Option<Due<T>> {
        if self.queue.is_empty() {
            return None;
        }
        Some(Due { last: self.ordered, commits: self.queue.drain(..).collect() })
    }

    /// Takes only the prefix of queued commits whose epoch is `<= max_epoch`, leaving later
    /// open-segment commits queued until their segment closes and finishes framing.
    pub fn take_through(&mut self, max_epoch: u64) -> Option<Due<T>> {
        let len = self.queue.len() as u64;
        if len == 0 {
            return None;
        }
        let first = self.ordered - len + 1;
        if max_epoch < first {
            return None;
        }
        let last = max_epoch.min(self.ordered);
        let count = (last - first + 1) as usize;
        let commits = self.queue.drain(..count).collect();
        Some(Due { last, commits })
    }

    /// Puts `commits` back at the front of the queue without setting `requeued`, used when a
    /// speculative prefix drain falls back to a full flush.
    pub fn put_back_unrequeued(&mut self, commits: Vec<T>) {
        if commits.is_empty() {
            return;
        }
        if self.queue.is_empty() {
            self.queue = commits.into();
        } else {
            for commit in commits.into_iter().rev() {
                self.queue.push_front(commit);
            }
        }
    }

    /// Puts `commits`, taken by a flush that failed transiently, back at the front of the queue
    /// in their original order so the next flush retries them without losing commit order
    /// (board 15015).
    pub fn put_back(&mut self, commits: Vec<T>) {
        if commits.is_empty() {
            return;
        }
        self.requeued = true;
        if self.queue.is_empty() {
            self.queue = commits.into();
        } else {
            for commit in commits.into_iter().rev() {
                self.queue.push_front(commit);
            }
        }
    }

    /// Whether a previous flush failed transiently and put commits back for retry (board 15015,
    /// review 245).
    pub fn requeued(&self) -> bool {
        self.requeued
    }

    /// Marks that a flush failed transiently before taking from `queue` (for example settling a
    /// deferred directory), so subsequent commits retry flushing before ordering more epochs
    /// (board 15015, review 250).
    pub fn mark_requeued(&mut self) {
        self.requeued = true;
    }

    /// Clears `requeued` once a flush completes with no pending commits left (for example after a
    /// deferred directory settles with an empty queue).
    pub fn clear_requeued(&mut self) {
        self.requeued = false;
    }

    /// Notes that commits up through `last` are already durable on the host-shared POSIX WAL,
    /// recording their durability lag once so background local flushes do not double-count or
    /// re-sync commits already protected by the WAL.
    pub fn note_wal_durable(&mut self, last: u64, host: Option<&crate::Host>) {
        let target = last.min(self.ordered);
        let prev = self.durable.max(self.wal_durable);
        if target > prev {
            let now = std::time::Instant::now();
            let mut lags = host.map(|host| host.durability_lags.lock().unwrap());
            for _ in prev..target {
                let ordered = self.ordered_at.pop_front().expect("a commit ordered is timed");
                if let Some(lags) = lags.as_deref_mut() {
                    lags.record(now - ordered);
                }
            }
            self.wal_durable = self.wal_durable.max(target);
        }
    }

    /// The commits up to `last`, a flush's, are durable.
    pub fn finish(&mut self, last: u64, host: Option<&crate::Host>) {
        debug_assert!(last > self.durable && last <= self.ordered, "flushes finish in order");
        let prev = self.durable.max(self.wal_durable);
        if last > prev {
            let now = std::time::Instant::now();
            let mut lags = host.map(|host| host.durability_lags.lock().unwrap());
            for _ in prev..last {
                let ordered = self.ordered_at.pop_front().expect("a commit ordered is timed");
                if let Some(lags) = lags.as_deref_mut() {
                    lags.record(now - ordered);
                }
            }
        }
        self.durable = last;
        self.wal_durable = self.wal_durable.max(last);
        self.requeued = false;
    }

    /// Whether commits wait for a flush to take them.
    pub fn queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Whether commits ordered are not durable yet: waiting for a flush to take them, or taken by
    /// one in flight.
    pub fn pending(&self) -> bool {
        self.ordered > self.durable
    }

    /// Whether commits ordered are not yet durable on either local disk or the host-shared POSIX
    /// WAL.
    pub fn durable_pending(&self) -> bool {
        self.ordered > self.durable.max(self.wal_durable)
    }

    /// Whether background periodic flushing (`flush_behind`) still has work for a WAL-backed cell:
    /// either a prior flush failed transiently (`requeued`) or an un-WAL-synced ordered commit has
    /// waited at least `grace` (avoiding competing local `fdatasync`s while a foreground POSIX WAL
    /// append is briefly in flight).
    pub fn background_pending_wal(&self, grace: std::time::Duration) -> bool {
        if self.requeued {
            return true;
        }
        self.ordered_at.front().is_some_and(|at| at.elapsed() >= grace)
    }

    /// The number of the last commit local: synced to the host's disk.
    pub fn local(&self) -> u64 {
        self.durable
    }

    /// The number of the last commit durable on the host-shared POSIX WAL (or local disk).
    pub fn wal_durable(&self) -> u64 {
        self.wal_durable.max(self.durable)
    }
}

/// cladefs: how many of a flush's files it syncs at once, and of its directories (TASK-92.42). One
/// at a time, each sync waited for those before it, though none needs another. On macOS (APFS),
/// where each was an `F_FULLFSYNC`, which std's `sync_all` is there, flushing the drive's cache
/// too, cell-bench's `burst`, whose commit seals 640 extents in files of their own, spent 2.0 s
/// syncing them, nearly all of its flush, about 3 ms a file; 4 at once 1.2 s, 8 0.93 s, 16 0.89 s,
/// 32 0.87 s, 64 0.75 s. Its `durable` case's flushes of two such files took as long as before, of
/// fifteen half as long. Each an `F_BARRIERFSYNC` since, which leaves the drive's cache to the
/// flush's barrier (`HostDir`, TASK-92.48), sixteen at once still shorten a flush. Run interleaved
/// with one at a time, twenty runs of each, by their medians and quartiles, as each way has
/// outliers: `burst`'s flush took 133 ms one at a time (131-136 ms), and 70 ms sixteen at once
/// (64-110 ms), the host's load average 3.5-3.7; at 4.7-6.4, one at a time slowing the most, 472 ms
/// (345-1284 ms), and 175 ms (168-209 ms); `durable`'s flushes of fifteen files, each run's the
/// mean of a hundred, 35.6 ms (34.8-36.6 ms), and 24.1 ms (23.2-25.5 ms), the load 5.7-18. On
/// Linux, where each is an `fdatasync`, neither the gain nor the bound is measured yet. Each sync
/// but the flush's own is on a thread of the pool's (`crate::pool`), of [`HELPERS`], which every
/// flush shares.
pub(crate) const AT_ONCE: usize = 16;

/// cladefs: how many threads, beside the flushes' own, every flush of the process syncs on at once,
/// at most (TASK-92.49): as many as one flush syncs on beside its own ([`AT_ONCE`]), which a flush
/// alone gets, and flushes together share. Were they each flush's, the extent daemon's 32 threads
/// of flushes would sync on as many as 512 threads at once, and its cells' commits wait behind as
/// many syncs.
pub(crate) const HELPERS: usize = AT_ONCE - 1;

/// cladefs: how many of [`HELPERS`] sync now: the process's; with the `shuttle` feature, each
/// Shuttle execution's own, so that how many helpers an execution's flushes get is of its own
/// flushes alone, as the scheduler sees them, not another execution's run beside it in the process:
/// a test's two runs of a round at once got helpers by each other's flushes, outside the scheduler,
/// and diverged (crash::crashes_recover_prefixes_of_their_commits_concurrently, round 228, CI
/// 42463756531, TASK-221).
fn helping() -> &'static std::sync::atomic::AtomicUsize {
    #[cfg(not(feature = "shuttle"))]
    {
        // The process's helper threads, a count of them, whichever host's flushes they help.
        static HELPING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        &HELPING
    }
    #[cfg(feature = "shuttle")]
    {
        shuttle::lazy_static! {
            static ref HELPING: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(0);
        }
        &HELPING
    }
}

/// cladefs: some of [`HELPERS`], taken for a flush's syncs until dropped.
pub(crate) struct Helpers(usize);

impl Helpers {
    /// As many of them as are free, `wanted` at most.
    pub(crate) fn take(wanted: usize) -> Self {
        use std::sync::atomic::Ordering;
        let helping = helping().update(Ordering::AcqRel, Ordering::Acquire, |helping| {
            helping + wanted.min(HELPERS - helping)
        });
        Self(wanted.min(HELPERS - helping))
    }
}

impl Helpers {
    /// How many it took.
    pub(crate) fn count(&self) -> usize {
        self.0
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        helping().fetch_sub(self.0, std::sync::atomic::Ordering::AcqRel);
    }
}

/// cladefs: what [`Syncs::sync_files`] synced: so many files whose pages leave the host's page
/// cache, the extents stored on their own, and so many whose pages stay, segments' raw files; and
/// how long the longest of each took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileSyncs {
    pub files: usize,
    pub cached: usize,
    pub longest_file_us: u64,
    pub longest_cached_us: u64,
}

/// What a flush makes durable of the commits it takes: the files their data is in, and the
/// directories whose entries they changed.
pub(crate) struct Syncs<F> {
    files: Vec<Arc<F>>,
    /// cladefs: sealed own-extent files synced by path (reusing the open handle via `Weak` when
    /// still cached in `OwnFiles::open`, else opening, syncing, and closing on demand so a commit
    /// sealing many large extents never holds unbounded open FDs until its flush; board 12887).
    paths: Vec<(String, std::sync::Weak<F>)>,
    /// cladefs: those of them written and synced again and again, as the open segment's raw file
    /// is: synced as the others are, and counted apart ([`FileSyncs::cached`]).
    cached: Vec<Arc<F>>,
    /// cladefs: closed raw segment files synced by path (reusing `Weak` if still open, else
    /// opening on demand so committing many filled segments never holds unbounded raw FDs;
    /// board 12887).
    cached_paths: Vec<(String, std::sync::Weak<F>)>,
    /// cladefs: the cached files a flush holding its commits' runs left unsynced, carried to the
    /// next flush that syncs data ([`Syncs::carry`]): held weakly, so that a closed segment's raw
    /// file, which its segment lets go of once framed, its runs held in the records synced, closes
    /// as it is removed, rather than at that next flush, which an idle cell never makes: it held
    /// its last raw file open, removed, for good (board 14305).
    carried: Vec<std::sync::Weak<F>>,
    dirs: BTreeSet<String>,
}

impl<F> Default for Syncs<F> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            paths: Vec::new(),
            cached: Vec::new(),
            cached_paths: Vec::new(),
            carried: Vec::new(),
            dirs: BTreeSet::new(),
        }
    }
}

impl<F: File> Syncs<F> {
    /// Syncs `file`.
    pub fn file(&mut self, file: Arc<F>) {
        self.files.push(file);
    }

    /// cladefs: syncs the own-extent file at `path`, reusing `open` if still cached (board 12887).
    pub fn own_file(&mut self, path: String, open: std::sync::Weak<F>) {
        self.paths.push((path, open));
    }

    /// cladefs: syncs `file`, written and synced again and again, keeping its pages in the host's
    /// page cache.
    pub fn cached(&mut self, file: Arc<F>) {
        self.cached.push(file);
    }

    /// cladefs: syncs the closed raw segment file at `path`, reusing `open` if still open,
    /// counted as cached (board 12887).
    pub fn cached_path(&mut self, path: String, open: std::sync::Weak<F>) {
        self.cached_paths.push((path, open));
    }

    /// cladefs: whether it syncs extents stored on their own, whose data no commit's record checks.
    pub fn holds_own(&self) -> bool {
        !self.files.is_empty() || !self.paths.is_empty()
    }

    /// Extracts only standalone own-extent file/directory syncs, leaving raw-segment cached handles
    /// untouched so they can be dropped after the retired raw files are unlinked.
    pub fn take_own(&mut self) -> Self {
        if !self.holds_own() {
            return Self::default();
        }
        Self {
            files: std::mem::take(&mut self.files),
            paths: std::mem::take(&mut self.paths),
            cached: Vec::new(),
            cached_paths: Vec::new(),
            carried: Vec::new(),
            dirs: std::mem::take(&mut self.dirs),
        }
    }

    /// cladefs: whether it syncs any file, or any directory, beside a flush's records.
    pub fn holds_any(&self, files: bool) -> bool {
        (files
            && !(self.files.is_empty()
                && self.paths.is_empty()
                && self.cached.is_empty()
                && self.cached_paths.is_empty()
                && self.carried.iter().all(|carried| carried.strong_count() == 0)))
            || !self.dirs.is_empty()
    }

    /// Syncs the directory at `path`.
    pub fn dir(&mut self, path: String) {
        self.dirs.insert(path);
    }

    /// cladefs: syncs `files` and `paths`, as [`Syncs::cached`] and [`Syncs::cached_path`] do
    /// each, once each, those it syncs already left; and no more those nothing else holds: a
    /// segment's raw file, which its segment lets go of once framed, its framed file durable then,
    /// holding its data.
    pub fn carry(&mut self, (files, paths): (Vec<Arc<F>>, Vec<(String, std::sync::Weak<F>)>)) {
        self.carried.retain(|carried| carried.strong_count() > 0);
        for file in files {
            if !self
                .carried
                .iter()
                .any(|carried| std::ptr::eq(carried.as_ptr(), Arc::as_ptr(&file)))
            {
                self.carried.push(Arc::downgrade(&file));
            }
        }
        for (path, open) in paths {
            if !self.cached_paths.iter().any(|(carried, _)| carried == &path) {
                self.cached_paths.push((path, open));
            }
        }
    }

    /// cladefs: the files it syncs keeping their pages cached, which it syncs no more.
    pub fn take_cached(&mut self) -> (Vec<Arc<F>>, Vec<(String, std::sync::Weak<F>)>) {
        let mut cached = std::mem::take(&mut self.cached);
        cached
            .extend(std::mem::take(&mut self.carried).iter().filter_map(std::sync::Weak::upgrade));
        (cached, std::mem::take(&mut self.cached_paths))
    }

    /// Syncs what `other` does, too.
    pub fn extend(&mut self, other: Syncs<F>) {
        self.files.extend(other.files);
        self.paths.extend(other.paths);
        self.cached.extend(other.cached);
        self.cached_paths.extend(other.cached_paths);
        self.carried.extend(other.carried);
        self.dirs.extend(other.dirs);
    }

    /// Syncs them, in `dir`: each file once, however many commits wrote it, then the directories.
    /// cladefs: [`AT_ONCE`] of the files at a time, then of the directories (TASK-92.42); one at a
    /// time, if the directory's I/O is its callers' alone ([`Dir::concurrent`], TASK-79.79).
    pub fn sync<D: Dir<File = F>>(&self, dir: &D) -> Result<(), Error> {
        self.sync_files(dir)?;
        self.sync_dirs(dir)
    }

    /// cladefs: syncs the files, as [`Syncs::sync`] does first; returns how many of each kind, and
    /// how long the longest of each took (TASK-165.9).
    pub fn sync_files<D: Dir<File = F>>(&self, dir: &D) -> Result<FileSyncs, Error> {
        enum Target<'a, F> {
            Open(&'a Arc<F>, bool),
            Path(&'a str, &'a std::sync::Weak<F>, bool),
        }
        let mut seen_ptrs = HashSet::new();
        let mut seen_paths = HashSet::new();
        let mut targets: Vec<Target<'_, F>> = Vec::new();
        // cladefs: those carried that a segment holds still: one let go of, framed, its runs in the
        // records synced, needs no sync (as `carry` let it go before).
        let carried: Vec<Arc<F>> =
            self.carried.iter().filter_map(std::sync::Weak::upgrade).collect();
        for (file, cached) in (self.files.iter().map(|f| (f, false)))
            .chain(self.cached.iter().map(|f| (f, true)))
            .chain(carried.iter().map(|f| (f, true)))
        {
            if seen_ptrs.insert(Arc::as_ptr(file)) {
                targets.push(Target::Open(file, cached));
            }
        }
        for ((path, open), cached) in
            self.paths.iter().map(|p| (p, false)).chain(self.cached_paths.iter().map(|p| (p, true)))
        {
            if seen_paths.insert(path.as_str()) {
                targets.push(Target::Path(path.as_str(), open, cached));
            }
        }
        let longest = [AtomicU64::new(0), AtomicU64::new(0)];
        let most = if dir.concurrent() { AT_ONCE } else { 1 };
        at_once(&targets, most, |target| {
            let started = std::time::Instant::now();
            let cached = match target {
                Target::Open(file, cached) => {
                    file.sync().context("syncing extents' data")?;
                    *cached
                }
                Target::Path(path, open, cached) => {
                    match open.upgrade() {
                        Some(file) => file.sync().context("syncing extents' data")?,
                        None => match dir.open(path, false) {
                            Ok(file) => file.sync().context("syncing extents' data")?,
                            // A carried closed raw segment already framed and removed has its
                            // framed file durable on disk (matches `carry`'s `strong_count > 1`).
                            Err(err) if *cached && err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => {
                                return Err(
                                    Error::new(err).context(format!("opening {path} to sync"))
                                );
                            }
                        },
                    }
                    *cached
                }
            };
            let took = started.elapsed().as_micros() as u64;
            longest[usize::from(cached)].fetch_max(took, Ordering::Relaxed);
            Ok(())
        })?;
        let cached = targets
            .iter()
            .filter(|target| matches!(target, Target::Open(_, true) | Target::Path(_, _, true)))
            .count();
        Ok(FileSyncs {
            files: targets.len() - cached,
            cached,
            longest_file_us: longest[0].load(Ordering::Relaxed),
            longest_cached_us: longest[1].load(Ordering::Relaxed),
        })
    }

    /// cladefs: syncs the directories, as [`Syncs::sync`] does after the files.
    pub fn sync_dirs<D: Dir<File = F>>(&self, dir: &D) -> Result<(), Error> {
        let dirs: Vec<&String> = self.dirs.iter().collect();
        let most = if dir.concurrent() { AT_ONCE } else { 1 };
        at_once(&dirs, most, |path| dir.sync_dir(path).with_context(|| format!("syncing {path}")))
    }

    /// The files it syncs, in order: those whose pages leave the host's page cache, and those whose
    /// stay.
    #[cfg(test)]
    pub fn files(&self) -> (&[Arc<F>], &[Arc<F>]) {
        (&self.files, &self.cached)
    }

    /// Count of `(non_cached, cached)` file sync targets, including path-backed targets
    /// (board 12887).
    #[cfg(test)]
    pub fn counts(&self) -> (usize, usize) {
        (self.files.len() + self.paths.len(), self.cached.len() + self.cached_paths.len())
    }

    /// The directories it syncs.
    #[cfg(test)]
    pub fn dirs(&self) -> &BTreeSet<String> {
        &self.dirs
    }
}

/// cladefs: `sync`s each of `items`, `most` at a time, on as many threads, the caller's one of
/// them, each taking the next as it is done with one; and returns once each is synced, or once one
/// failed and those in flight returned, with that failure, logging any other. A failure empties the
/// queue, so that no sync begins once it has, though other threads may take one before: what they
/// sync then does no harm, as the flush fails. The others are of [`HELPERS`], those other flushes
/// have not (TASK-92.49), and of the pool's threads, those free (board 2944): the caller syncs
/// whatever they don't, so that a flush never fails, nor waits, for want of threads (TASK-92.42).
pub(crate) fn at_once<T: Sync>(
    items: &[T],
    most: usize,
    sync: impl Fn(&T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let queue = Mutex::new(items.iter());
    let syncing = || {
        loop {
            let Some(item) = queue.lock().unwrap().next() else { return Ok(()) };
            if let Err(error) = sync(item) {
                // The flush fails, making nothing more durable: the rest need no sync.
                *queue.lock().unwrap() = Default::default();
                return Err(error);
            }
        }
    };
    let helpers = Helpers::take(items.len().min(most).saturating_sub(1));
    let (mut synced, theirs) = crate::pool::help(helpers.count(), &syncing, &syncing);
    for joined in theirs {
        let Err(error) = joined else { continue };
        match synced {
            Ok(()) => synced = Err(error),
            // Failed already, with the first error: this one said.
            Err(_) => log::warn!("extent store: {error:#} too"),
        }
    }
    synced
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemDir;

    /// Lags count each commit within the least power of two of milliseconds holding it, the
    /// longest exactly; their quantiles are those buckets' bounds; and those within cladefsd's
    /// turn, 50 ms, exactly.
    #[test]
    fn lags_are_counted_in_powers_of_two_of_milliseconds() {
        let mut lags = Lags::default();
        for ms in [0, 1, 2, 3, 40, 50, 51, 70] {
            lags.record(std::time::Duration::from_millis(ms));
        }
        assert_eq!((lags.count, lags.max_us, lags.within_turn), (8, 70_000, 6));
        assert_eq!(lags.buckets[..8], [2, 1, 1, 0, 0, 0, 3, 1]);
        assert_eq!((lags.quantile_ms(0.5), lags.quantile_ms(0.99)), (Some(4), Some(128)));
        assert_eq!(Lags::default().quantile_ms(0.99), None);
    }

    /// A file several commits wrote is synced once, then the directories: two operations, all the
    /// file system has left.
    #[test]
    fn syncs_sync_each_file_once_then_the_directories() {
        let dir = MemDir::new();
        dir.create_dir("d").unwrap();
        let file = Arc::new(dir.create("d/f", true).unwrap());
        let (mut first, mut second) = (Syncs::default(), Syncs::default());
        first.file(file.clone());
        first.dir("d".to_owned());
        second.file(file);
        second.dir("d".to_owned());
        first.extend(second);
        assert_eq!((first.files().0.len(), first.dirs().len()), (2, 1));
        dir.fail_after(Some(2));
        first.sync(&dir).unwrap();
        assert!(dir.has_failed());
    }

    /// cladefs: a flush's syncs under Shuttle (the `shuttle` feature), whose waits that can't end
    /// are deadlocks it reports, which only it can run:
    /// `cargo nextest run -p local_cell --features shuttle --lib shuttle_tests::` (TASK-92.42).
    #[cfg(feature = "shuttle")]
    mod shuttle_tests {
        use super::*;
        use crate::sync::{Condvar, Mutex, refuse_threads, thread};
        use shuttle::scheduler::{PctScheduler, RandomScheduler};
        use shuttle::{Config, Runner};
        use std::collections::BTreeMap;
        use std::io;

        /// cladefs: each Shuttle execution has helpers of its own: one, holding every helper,
        /// leaves another, run beside it in the process, as many as it asks for. Shared, an
        /// execution's helpers depended on another's flushes, outside the scheduler, and a test's
        /// two runs of a round at once diverged
        /// (crash::crashes_recover_prefixes_of_their_commits_concurrently, round 228, CI
        /// 42463756531, TASK-221). Red with one count for the process.
        #[test]
        fn executions_have_helpers_of_their_own() {
            use std::sync::mpsc::channel;
            let (held, holding) = channel::<()>();
            let (done, finished) = channel::<()>();
            let (held, finished) = (std::sync::Mutex::new(held), std::sync::Mutex::new(finished));
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    Runner::new(RandomScheduler::new(1), Config::new()).run(move || {
                        let _all = Helpers::take(HELPERS);
                        held.lock().unwrap().send(()).unwrap();
                        finished.lock().unwrap().recv().unwrap();
                    })
                });
                holding.recv().unwrap();
                let taken = std::sync::Arc::new(std::sync::Mutex::new(None));
                let theirs = taken.clone();
                Runner::new(RandomScheduler::new(1), Config::new()).run(move || {
                    *theirs.lock().unwrap() = Some(Helpers::take(HELPERS).0);
                });
                done.send(()).unwrap();
                assert_eq!(*taken.lock().unwrap(), Some(HELPERS));
            });
        }

        /// The files a test's flush syncs, more than twice as many as it syncs at once, and the
        /// directories.
        const FILES: usize = 2 * AT_ONCE + 3;
        const DIRS: usize = 3;

        /// What the syncs of a [`Probe`]'s files, or of its directories, saw: how many began, how
        /// many are in flight, the most that were at once, and how many are done.
        #[derive(Default)]
        struct Syncing {
            begun: usize,
            in_flight: usize,
            most: usize,
            done: usize,
        }

        #[derive(Default)]
        struct Seen {
            files: Syncing,
            dirs: Syncing,
            /// How many times each file was synced.
            synced: BTreeMap<usize, usize>,
        }

        /// A cell directory whose files' and directories' syncs say what they saw, and fail if
        /// a directory's comes before the files are synced, or more than `at_once` are in flight,
        /// as each lets others begin before it ends; and, if `gathering`, go in groups of
        /// `at_once`, or all those left, in the order they begin: each waits until all of its
        /// group have begun. One at a time, or fewer at once, the first waits for ever; more at
        /// once, one may begin while all of a group are still in flight.
        #[derive(Clone)]
        struct Probe {
            /// How many syncs the flush is to have in flight at once.
            at_once: usize,
            gathering: bool,
            /// The file whose sync fails, if any.
            failing: Option<usize>,
            seen: Arc<(Mutex<Seen>, Condvar)>,
            /// The syncs of its files, and of other probes' that share it, which flush beside it.
            together: Arc<Mutex<Syncing>>,
        }

        struct ProbeFile {
            probe: Probe,
            number: usize,
        }

        impl Probe {
            fn new(at_once: usize, gathering: bool, failing: Option<usize>) -> Self {
                let (seen, together) = Default::default();
                Self { at_once, gathering, failing, seen, together }
            }

            /// A probe as [`Probe::new`] makes, whose files' syncs are counted with `other`'s.
            fn beside(other: &Probe) -> Self {
                Self { together: other.together.clone(), ..Self::new(other.at_once, false, None) }
            }

            /// A sync, of one of `total` files or directories, whose counts `of` picks.
            fn sync(&self, of: fn(&mut Seen) -> &mut Syncing, total: usize) {
                let (seen, changed) = &*self.seen;
                let mut seen = seen.lock().unwrap();
                let syncing = of(&mut seen);
                // Its group is whole once this many syncs have begun.
                let whole = (syncing.begun + 1).next_multiple_of(self.at_once).min(total);
                syncing.begun += 1;
                syncing.in_flight += 1;
                syncing.most = syncing.most.max(syncing.in_flight);
                assert!(syncing.in_flight <= self.at_once, "{} syncs at once", syncing.in_flight);
                changed.notify_all();
                while self.gathering && of(&mut seen).begun < whole {
                    seen = changed.wait(seen).unwrap();
                }
                // In flight still, while others may begin, as a sync of the host's takes a while.
                drop(seen);
                thread::yield_now();
                let mut seen = self.seen.0.lock().unwrap();
                let syncing = of(&mut seen);
                syncing.in_flight -= 1;
                syncing.done += 1;
            }

            /// File `number`'s sync.
            fn sync_file(&self, number: usize) -> io::Result<()> {
                *self.seen.0.lock().unwrap().synced.entry(number).or_default() += 1;
                if self.failing == Some(number) {
                    return Err(io::Error::other(format!("file {number} fails")));
                }
                {
                    let mut together = self.together.lock().unwrap();
                    together.in_flight += 1;
                    together.most = together.most.max(together.in_flight);
                }
                self.sync(|seen| &mut seen.files, FILES);
                self.together.lock().unwrap().in_flight -= 1;
                Ok(())
            }
        }

        impl Dir for Probe {
            type File = ProbeFile;

            fn create(&self, _: &str, _: bool) -> io::Result<ProbeFile> {
                unreachable!("a flush syncs")
            }

            fn open(&self, _: &str, _: bool) -> io::Result<ProbeFile> {
                unreachable!("a flush syncs")
            }

            fn remove(&self, _: &str) -> io::Result<()> {
                unreachable!("a flush syncs")
            }

            fn replace(&self, _: &str, _: &[u8]) -> io::Result<()> {
                unreachable!("a flush syncs")
            }

            fn create_dir(&self, _: &str) -> io::Result<()> {
                unreachable!("a flush syncs")
            }

            fn list(&self, _: &str) -> io::Result<Vec<String>> {
                unreachable!("a flush syncs")
            }

            fn sync_dir(&self, path: &str) -> io::Result<()> {
                let files = {
                    let seen = self.seen.0.lock().unwrap();
                    (seen.files.in_flight, seen.files.done)
                };
                assert_eq!(files, (0, FILES), "{path} synced before the files");
                self.sync(|seen| &mut seen.dirs, DIRS);
                Ok(())
            }

            fn barrier(&self) -> io::Result<()> {
                unreachable!("a flush syncs")
            }
        }

        impl File for ProbeFile {
            fn read_at(&self, _: &mut [u8], _: u64) -> io::Result<()> {
                unreachable!("a flush syncs")
            }

            fn write_at(&self, _: &[u8], _: u64) -> io::Result<()> {
                unreachable!("a flush syncs")
            }

            fn size(&self) -> io::Result<u64> {
                unreachable!("a flush syncs")
            }

            fn sync(&self) -> io::Result<()> {
                self.probe.sync_file(self.number)
            }
        }

        /// What a flush of `FILES` files of `probe`'s syncs: the last two kept in the page cache,
        /// as the open segment's raw file is; the first written by two commits, and the second
        /// kept in the page cache by one of them, which syncs it as the other does; and `DIRS`
        /// directories, two commits' changes in the first.
        fn syncs(probe: &Probe) -> Syncs<ProbeFile> {
            let files: Vec<_> = (0..FILES)
                .map(|number| Arc::new(ProbeFile { probe: probe.clone(), number }))
                .collect();
            let mut syncs = Syncs::default();
            for file in &files[..FILES - 2] {
                syncs.file(file.clone());
            }
            syncs.file(files[0].clone());
            syncs.cached(files[1].clone());
            for file in &files[FILES - 2..] {
                syncs.cached(file.clone());
            }
            for path in ["a", "b", "c", "a"] {
                syncs.dir(path.to_owned());
            }
            syncs
        }

        /// How each of [`syncs`]' files is to be synced: once.
        fn synced_once() -> BTreeMap<usize, usize> {
            (0..FILES).map(|number| (number, 1)).collect()
        }

        fn config() -> Config {
            let mut config = Config::new();
            config.stack_size = 4 << 20;
            config
        }

        /// Runs `test` on random schedules, and on PCT's.
        fn schedules(test: fn()) {
            Runner::new(RandomScheduler::new(300), config()).run(test);
            Runner::new(PctScheduler::new(3, 300), config()).run(test);
        }

        /// A flush syncs its files `AT_ONCE` at a time, no fewer and no more, each once, as it was
        /// asked to, then its directories at once, each once.
        #[test]
        fn syncs_sync_the_files_at_once_then_the_directories() {
            schedules(|| {
                let probe = Probe::new(AT_ONCE, true, None);
                syncs(&probe).sync(&probe).unwrap();
                let seen = probe.seen.0.lock().unwrap();
                assert_eq!((seen.files.most, seen.files.done), (AT_ONCE, FILES));
                assert_eq!((seen.dirs.most, seen.dirs.done), (DIRS, DIRS));
                assert_eq!(seen.synced, synced_once());
            });
        }

        /// TASK-92.49: flushes syncing at once sync on their own threads and [`HELPERS`] at most,
        /// which they share: not as many as [`AT_ONCE`] each, as every cell's flushes would, many
        /// at once. Each syncs each of its files once.
        #[test]
        fn flushes_together_share_their_helpers() {
            const FLUSHES: usize = 3;
            schedules(|| {
                let first = Probe::new(AT_ONCE, false, None);
                let probes: Vec<_> = std::iter::once(first.clone())
                    .chain((1..FLUSHES).map(|_| Probe::beside(&first)))
                    .collect();
                thread::scope(|scope| {
                    for probe in &probes {
                        scope.spawn(move || syncs(probe).sync(probe).unwrap());
                    }
                });
                let most = first.together.lock().unwrap().most;
                assert!(most <= FLUSHES + HELPERS, "{most} syncs at once");
                for probe in &probes {
                    assert_eq!(probe.seen.0.lock().unwrap().synced, synced_once());
                }
            });
        }

        /// A flush one of whose files fails to sync says so, and syncs no directory: the files
        /// not synced may be in their entries.
        #[test]
        fn a_failing_sync_syncs_no_directory() {
            schedules(|| {
                let probe = Probe::new(AT_ONCE, false, Some(AT_ONCE + 1));
                let error = syncs(&probe).sync(&probe).expect_err("a file failed to sync");
                assert_eq!(
                    format!("{error:#}"),
                    format!("syncing extents' data: file {} fails", AT_ONCE + 1)
                );
                let seen = probe.seen.0.lock().unwrap();
                assert_eq!((seen.files.in_flight, seen.dirs.most, seen.dirs.done), (0, 0, 0));
                assert_eq!(seen.synced[&(AT_ONCE + 1)], 1);
                assert!(seen.synced.values().all(|syncs| *syncs == 1), "a file synced twice");
            });
        }

        /// A flush the host refuses threads syncs its files on its own, one at a time, each once,
        /// then its directories, rather than panic as `Scope::spawn` does: on random schedules
        /// alone, as Shuttle's PCT scheduler fails a test that exercises no concurrency, as this
        /// one, its threads refused, does not.
        #[test]
        fn a_host_refusing_threads_syncs_on_the_flushs_own() {
            Runner::new(RandomScheduler::new(300), config()).run(|| {
                refuse_threads(true);
                let probe = Probe::new(1, false, None);
                let synced = syncs(&probe).sync(&probe);
                refuse_threads(false);
                synced.unwrap();
                let seen = probe.seen.0.lock().unwrap();
                assert_eq!((seen.files.most, seen.files.done), (1, FILES));
                assert_eq!((seen.dirs.most, seen.dirs.done), (1, DIRS));
                assert_eq!(seen.synced, synced_once());
            });
        }
    }
}
