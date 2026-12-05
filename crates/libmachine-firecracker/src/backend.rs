// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A microVM's memory from cladefsd's memory backend (board 15017), as cladefs's Firecracker has
//! it on Linux (Firecracker's `Mappings` backend, `backend_type: Mappings`), in the protocol both
//! speak (`cladefs::wire::memory_backend`).
//!
//! macOS has no userfaultfd, and the VMM's devices touch guest RAM at the addresses the guest's
//! RAM is mapped from, so nothing of it may be missing: the handshake carries no descriptor, and
//! the backend lists the whole RAM, resolved, before it says the VM may start, each run of its
//! memory cell's image an arena's pages, mapped private, so that every microVM mapping them shares
//! them until it writes one, which the kernel copies; each hole anonymous memory. A reader thread
//! keeps reading the backend's socket while the microVM runs so backend loss or a failed remap is
//! noticed at once and treated as fatal (review 242 finding 1259).
//!
//! A persist, the microVM paused, finds the RAM's private pages here (`mincore`), merges in any
//! previously file-backed ranges the balloon discarded since the last remap (review 242 finding
//! 1265), and sends them with it; the backend writes them into the cell (discarding all-zero
//! pages to holes), makes a version, and maps the RAM there anew from it, shared again, before it
//! answers.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::net::Shutdown;
use std::ops::Range;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use cladefs::memory_backend::{
    self as protocol, Entry, FromVmm, GuestRegion, ToVmm, write_private,
};
use libmachine::{Backing, GuestRam, LockedRam};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Disjoint, coalesced `[start, end)` interval set backed by a `BTreeMap` for O(log N) coverage
/// tracking across initial `ToVmm::Map` frames (review 283 finding 1642).
#[derive(Default)]
struct IntervalSet(BTreeMap<u64, u64>);

impl IntervalSet {
    fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if let Some((&prev_start, &prev_end)) = self.0.range(..=start).next_back()
            && prev_end >= start
        {
            self.0.remove(&prev_start);
            start = prev_start;
            end = end.max(prev_end);
        }
        let overlapping: Vec<u64> = self.0.range(start..=end).map(|(&k, _)| k).collect();
        for k in overlapping {
            let v = self.0.remove(&k).expect("key found in range");
            end = end.max(v);
        }
        self.0.insert(start, end);
    }

    fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        if let Some((&prev_start, &prev_end)) = self.0.range(..start).next_back()
            && prev_end > start
        {
            self.0.insert(prev_start, start);
            if prev_end > end {
                self.0.insert(end, prev_end);
                return;
            }
        }
        let overlapping: Vec<(u64, u64)> =
            self.0.range(start..end).map(|(&k, &v)| (k, v)).collect();
        for (k, v) in overlapping {
            self.0.remove(&k);
            if v > end {
                self.0.insert(end, v);
            }
        }
    }

    fn intersect(&self, start: u64, end: u64) -> Vec<Range<u64>> {
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some((&_prev_start, &prev_end)) = self.0.range(..start).next_back()
            && prev_end > start
        {
            out.push(start..prev_end.min(end));
        }
        for (&k, &v) in self.0.range(start..end) {
            out.push(k..v.min(end));
        }
        out
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn to_vec(&self) -> Vec<Range<u64>> {
        self.0.iter().map(|(&k, &v)| k..v).collect()
    }

    fn covers_all(&self, size: u64) -> bool {
        self.0.len() == 1 && self.0.first_key_value() == Some((&0, &size))
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn first_gap(&self, size: u64) -> u64 {
        match self.0.first_key_value() {
            Some((&0, &end)) => end.min(size),
            _ => 0,
        }
    }
}

/// Tracks which ranges of guest RAM are currently backed by arena files (`Entry::File`) and which
/// of those ranges the guest balloon has given back since the last remap (review 242 finding 1265,
/// review 286 finding 1646).
#[derive(Default)]
struct Tracked {
    file_backed: IntervalSet,
    given_back: IntervalSet,
}

impl Tracked {
    fn map_file(&mut self, range: Range<u64>) {
        self.file_backed.insert(range.start, range.end);
        self.given_back.remove(range.start, range.end);
    }

    fn map_non_file(&mut self, range: Range<u64>) {
        self.file_backed.remove(range.start, range.end);
        self.given_back.remove(range.start, range.end);
    }

    fn give_back(&mut self, range: Range<u64>) {
        for overlap in self.file_backed.intersect(range.start, range.end) {
            self.given_back.insert(overlap.start, overlap.end);
        }
        self.file_backed.remove(range.start, range.end);
    }
}

/// A microVM's memory, which cladefsd's memory backend serves: its RAM, its backend connection,
/// and a reader thread watching for remaps and backend loss.
pub(crate) struct BackendMemory {
    ram: Arc<GuestRam>,
    writer: Arc<Mutex<UnixStream>>,
    tracked: Arc<Mutex<Tracked>>,
    lost: Arc<AtomicBool>,
    persisted: mpsc::Receiver<Value>,
    /// Per-page digests of private/ballooned pages as of the last snapshot, for `Diff` snapshots
    /// on Hypervisor.framework (which has no dirty-page log).
    diffs: Diffs,
}

impl BackendMemory {
    /// The memory of `size` bytes the backend listening at `path` serves: its RAM reserved, the
    /// handshake made, and the RAM mapped as the backend lists it, until it says the microVM may
    /// start. `on_lost` is called if the backend later disconnects or a remap fails.
    pub(crate) fn connect(
        path: &Path,
        size: usize,
        on_lost: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let ram = GuestRam::reserve(size).map_err(|e| e.to_string())?;
        let stream = UnixStream::connect(path)
            .map_err(|e| format!("connecting to the memory backend at {}: {e}", path.display()))?;
        let tracked = Arc::new(Mutex::new(Tracked::default()));
        let region = GuestRegion {
            base_host_virt_addr: ram.host().as_ptr() as u64,
            size,
            offset: 0,
            page_size: cladefs::pages::page_size() as usize,
            pmem_id: None,
            guest_phys_addr: None,
        };
        let handshake = FromVmm::Handshake { regions: vec![region] };
        protocol::send(&stream, &handshake, &[]).map_err(|e| e.to_string())?;
        // Track usable mapped ranges (`Entry::File` and `Entry::Zeros`) across all initial
        // `ToVmm::Map` frames in O(log N) per entry so `Ready` is rejected unless region 0 is
        // completely covered (board 15106, review 282 #1622, review 283 #1642).
        let mut covered = IntervalSet::default();
        loop {
            let (message, fds) = protocol::recv::<ToVmm>(&stream).map_err(|e| e.to_string())?;
            match message {
                ToVmm::Map { id, region, entries } => {
                    let applied = apply(&ram, &tracked, region, &entries, &fds);
                    let answer = match &applied {
                        Ok(()) => FromVmm::Mapped { id },
                        Err(error) => FromVmm::MapRefused { id, error: error.clone() },
                    };
                    protocol::send(&stream, &answer, &[]).map_err(|e| e.to_string())?;
                    applied?;
                    for entry in &entries {
                        match *entry {
                            Entry::File { offset, len, .. } | Entry::Zeros { offset, len } => {
                                covered.insert(offset, offset + len);
                            }
                            Entry::None { offset, len } => {
                                covered.remove(offset, offset + len);
                            }
                            Entry::Lazy { .. } => {}
                        }
                    }
                }
                ToVmm::Ready => {
                    if size > 0 && !covered.covers_all(size as u64) {
                        let gap = covered.first_gap(size as u64);
                        return Err(format!(
                            "the memory backend sent Ready before covering all {size} bytes of \
                             guest RAM ({} mapped span(s), first gap at {gap:#x})",
                            covered.len()
                        ));
                    }
                    break;
                }
                other => {
                    return Err(format!("the memory backend sent {other:?} before it was ready"));
                }
            }
        }

        // Balloon give-back replaces only currently-accessible subranges with fresh anonymous
        // zeros (preserving `Entry::None` holes under the RAM lock) and records any previously
        // file-backed pages so persist zeroes them in the memory cell instead of letting old
        // snapshot bytes reappear (review 242 finding 1265, review 367 #2168).
        let given_ram = Arc::downgrade(&ram);
        let given_tracked = Arc::clone(&tracked);
        ram.on_given_back(move |offset, len| {
            let Some(ram) = given_ram.upgrade() else {
                return Ok(0);
            };
            let mut state = given_tracked.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: The guest gave these whole host pages back via the balloon; discard ONLY
            // currently-accessible subranges so `Entry::None` holes stay revoked (review 367 #2168).
            let discarded =
                unsafe { ram.discard_mapped(offset, len) }.map_err(|e| e.to_string())?;
            let mut bytes = 0u64;
            for r in discarded {
                bytes += r.end - r.start;
                state.give_back(r);
            }
            Ok(bytes)
        });

        let writer = Arc::new(Mutex::new(
            stream.try_clone().map_err(|e| format!("cloning memory backend socket: {e}"))?,
        ));
        let lost = Arc::new(AtomicBool::new(false));
        let (persisted_tx, persisted_rx) = mpsc::channel();
        let reader_ram = Arc::clone(&ram);
        let reader_tracked = Arc::clone(&tracked);
        let reader_writer = Arc::clone(&writer);
        let reader_lost = Arc::clone(&lost);
        std::thread::Builder::new()
            .name("memory-backend-reader".into())
            .spawn(move || {
                loop {
                    let Ok((message, fds)) = protocol::recv::<ToVmm>(&stream) else {
                        break;
                    };
                    match message {
                        ToVmm::Map { id, region, entries } => {
                            let applied =
                                apply(&reader_ram, &reader_tracked, region, &entries, &fds);
                            let failed = applied.is_err();
                            let answer = match applied {
                                Ok(()) => FromVmm::Mapped { id },
                                Err(error) => FromVmm::MapRefused { id, error },
                            };
                            let sent = protocol::send(
                                &reader_writer.lock().unwrap_or_else(|e| e.into_inner()),
                                &answer,
                                &[],
                            );
                            if failed || sent.is_err() {
                                break;
                            }
                        }
                        ToVmm::Persisted { result, .. } => {
                            if persisted_tx.send(result).is_err() {
                                break;
                            }
                        }
                        ToVmm::Ready
                        | ToVmm::CommitQueueAttached { .. }
                        | ToVmm::CommitQueueRefused { .. }
                        | ToVmm::CommitQueueState { .. } => break,
                    }
                }
                reader_lost.store(true, Ordering::Release);
                on_lost();
            })
            .map_err(|e| format!("spawning memory backend reader: {e}"))?;

        Ok(Self { ram, writer, tracked, lost, persisted: persisted_rx, diffs: Diffs::default() })
    }

    /// Its RAM.
    pub(crate) fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }

    /// Whether the memory backend connection has been lost or a remap failed.
    pub(crate) fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    /// Persists the memory, the microVM paused, its devices held: its private pages (and any
    /// previously file-backed pages discarded by the balloon) sent, and the RAM mapped anew as
    /// the backend lists it, until it answers what it made, as Firecracker answers
    /// `/snapshot/create` of a `Mappings` backend (quiescence verified via `quiesced`; review 550
    /// #3553).
    pub(crate) fn persist(
        &mut self,
        quiesced: &libmachine::QuiescedRam<'_>,
    ) -> Result<Value, String> {
        if !quiesced.matches(&self.ram) {
            return Err(
                "Backend::persist called with a QuiescedRam token for a different Machine".into()
            );
        }
        self.persist_inner()
    }

    fn persist_inner(&mut self) -> Result<Value, String> {
        if self.is_lost() {
            return Err("the memory backend went".into());
        }
        let given_back = self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.to_vec();
        let file = private_file()?;
        let host = self.ram.host().as_ptr();
        let page = cladefs::pages::page_size();
        // Hold `GuestRam`'s read lock across private-run discovery and `write_private` so no
        // concurrent `Entry::None` remap can introduce `PROT_NONE` under the read, then release
        // the lock before waiting for `ToVmm::Persisted` (review 367 #2165).
        let (pages, persisted_runs) = self
            .ram
            .with_private_runs(&given_back, |runs| {
                write_private(&file, runs, page, |run| {
                    // SAFETY: `run` is guaranteed non-`PROT_NONE` under `GuestRam`'s read lock,
                    // and the paused microVM doesn't change it.
                    unsafe {
                        std::slice::from_raw_parts(
                            host.add(run.start as usize),
                            (run.end - run.start) as usize,
                        )
                    }
                })
                .map(|pages| (pages, runs.to_vec()))
            })
            .map_err(|e| format!("writing the RAM's private pages: {e}"))?;
        // Record candidate runs BEFORE sending `FromVmm::Persist`: the daemon remaps committed
        // pages file-backed shared even when version creation subsequently fails and replies with
        // an error on a live connection (`handler.rs:3633-3646`; review 371 #2208, review 374
        // #2251). Preserving them in `extra_scan` ensures the next `Diff` still scans and emits
        // every page changed since the last file snapshot.
        self.diffs.record_persisted(persisted_runs);
        let persist = FromVmm::Persist { id: None, private: Some(pages) };
        let sent = protocol::send(
            &self.writer.lock().unwrap_or_else(|e| e.into_inner()),
            &persist,
            &[std::os::fd::AsRawFd::as_raw_fd(&file)],
        );
        drop(file);
        if let Err(e) = sent {
            self.lost.store(true, Ordering::Release);
            return Err(e.to_string());
        }
        let result = match self.persisted.recv() {
            Ok(result) => result,
            Err(_) => {
                self.lost.store(true, Ordering::Release);
                return Err("the memory backend went".into());
            }
        };
        if result.get("error").is_some() {
            return Err(format!("the memory backend's persist failed: {result}"));
        }
        self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.clear();
        Ok(result)
    }

    /// Returns the currently tracked balloon-given-back file ranges so callers can pass them into
    /// locked snapshot scans without taking `tracked` inside `GuestRam`'s read lock (review 370 #2192).
    pub(crate) fn given_back(&self) -> Vec<Range<u64>> {
        self.tracked.lock().unwrap_or_else(|e| e.into_inner()).given_back.to_vec()
    }

    /// Commits a newly computed diff baseline after the snapshot state file has been published.
    pub(crate) fn commit_digests(&mut self, digests: HashMap<u64, [u8; 16]>) {
        self.diffs.digests = digests;
        self.diffs.extra_scan.clear();
    }

    /// Computes private/ballooned page digests under an already-held [`LockedRam`] proof token
    /// (same lock that wrote a `Full` RAM file, preventing any intervening remap; review 370 #2192).
    pub(crate) fn snapshotted_locked(
        &self,
        locked: &LockedRam<'_>,
        given_back: &[Range<u64>],
    ) -> HashMap<u64, [u8; 16]> {
        let runs = locked.private_runs(given_back);
        // SAFETY: `locked` proves `GuestRam`'s read lock is held with no `Backing::None` holes.
        let (_, digests) = unsafe { self.diffs.dirty(&runs, locked.host()) };
        digests
    }

    /// Writes what the guest wrote since the last snapshot into a staged diff `file` under an
    /// already-held [`LockedRam`] proof token (`libmachine::Machine::snapshot_with_paired_ram`
    /// stages and exclusively links the diff/state pair together; review 370 #2191, review 374
    /// #2250). Returns the new digest table to commit once the pair is published.
    pub(crate) fn write_diff_into_file_locked(
        &self,
        locked: &LockedRam<'_>,
        given_back: &[Range<u64>],
        file: &File,
    ) -> Result<HashMap<u64, [u8; 16]>, String> {
        let runs = locked.private_runs(given_back);
        // SAFETY: `locked` proves `GuestRam`'s read lock is held with no `Backing::None` holes.
        unsafe { self.write_diff_into_file(locked.host(), &runs, file) }
            .map_err(|e| format!("writing the memory diff: {e}"))
    }

    /// Records the current private/ballooned page digests after a `Full` file snapshot so later
    /// `Diff` snapshots contain only pages modified afterwards. Holds `GuestRam`'s read lock
    /// across the scan and refuses if any `Entry::None` hole is mapped (review 367 #2165).
    #[cfg(test)]
    pub(crate) fn snapshotted(&mut self) -> Result<(), String> {
        let given_back = self.given_back();
        let (_, digests) = self
            .ram
            .with_private_runs_if_fully_mapped(&given_back, |base, runs| {
                // SAFETY: The microVM is paused, its devices held, and `GuestRam`'s read lock is
                // held with no `Backing::None` holes.
                unsafe { self.diffs.dirty(runs, base) }
            })
            .map_err(|e| e.to_string())?;
        self.commit_digests(digests);
        Ok(())
    }

    /// Writes what the guest wrote since the last snapshot to a sparse file at `path` of the
    /// memory's size, at its offsets, as Firecracker's `Diff` snapshot writes it. Holds
    /// `GuestRam`'s read lock across hashing and file writes so a concurrent `Entry::None` remap
    /// cannot invalidate memory mid-scan (review 367 #2165).
    #[cfg(test)]
    pub(crate) fn write_diff(&mut self, path: &Path) -> Result<(), String> {
        let given_back = self.given_back();
        let digests = self
            .ram
            .with_private_runs_if_fully_mapped(&given_back, |base, runs| {
                // SAFETY: The microVM is paused, its devices held, and `GuestRam`'s read lock is
                // held with no `Backing::None` holes.
                unsafe { self.write_diff_with_runs(base, runs, path) }
            })
            .map_err(|e| e.to_string())??;
        self.commit_digests(digests);
        Ok(())
    }

    unsafe fn write_diff_into_file(
        &self,
        base: NonNull<u8>,
        runs: &[Range<u64>],
        file: &File,
    ) -> std::io::Result<HashMap<u64, [u8; 16]>> {
        use std::os::unix::fs::FileExt as _;
        let size = self.ram.size() as u64;
        // SAFETY: Caller guarantees `GuestRam`'s read lock is held with no `Backing::None` holes.
        let (dirty, digests) = unsafe { self.diffs.dirty(runs, base) };
        file.set_len(size)?;
        let mut written = 0;
        for run in dirty {
            // SAFETY: Within the RAM, non-`PROT_NONE` under `GuestRam`'s read lock.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    base.as_ptr().add(run.start as usize),
                    (run.end - run.start) as usize,
                )
            };
            file.write_all_at(bytes, run.start)?;
            punch_hole(file, written, run.start - written)?;
            written = run.end;
        }
        punch_hole(file, written, size - written)?;
        Ok(digests)
    }

    #[cfg(test)]
    unsafe fn write_diff_with_runs(
        &self,
        base: NonNull<u8>,
        runs: &[Range<u64>],
        path: &Path,
    ) -> Result<HashMap<u64, [u8; 16]>, String> {
        let io = |e: std::io::Error| format!("writing the memory diff {}: {e}", path.display());
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let name = path
            .file_name()
            .ok_or_else(|| format!("writing the memory diff {}: no file name", path.display()))?;
        // Exclusively create an owner-only (0600) temporary file in `dir` with a random name so
        // staging cannot clobber unrelated files or broaden guest RAM permissions (review 371 #2209).
        let temp = tempfile::Builder::new()
            .prefix(&format!(".{}.", name.to_string_lossy()))
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(io)?;
        // SAFETY: Caller guarantees `GuestRam`'s read lock is held with no `Backing::None` holes.
        let digests =
            unsafe { self.write_diff_into_file(base, runs, temp.as_file()) }.map_err(io)?;
        temp.as_file().sync_all().map_err(io)?;
        temp.persist(path).map_err(|e| io(e.error))?;
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
        Ok(digests)
    }
}

/// Makes the `len` bytes at `offset` of `file` a hole (`F_PUNCHHOLE`) so APFS does not report
/// gaps between written diff runs as allocated zero pages via `SEEK_DATA`.
fn punch_hole(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    if len == 0 {
        return Ok(());
    }
    let hole = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: offset as libc::off_t,
        fp_length: len as libc::off_t,
    };
    // SAFETY: A plain system call on an open descriptor, with a struct of its own.
    match unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Per-host-page digests of modified RAM as of the last file snapshot, plus any ranges persisted
/// and remapped shared since that file snapshot so subsequent `Diff`s still hash them
/// (review 371 #2208).
#[derive(Default)]
struct Diffs {
    digests: HashMap<u64, [u8; 16]>,
    extra_scan: Vec<Range<u64>>,
}

impl Diffs {
    fn record_persisted(&mut self, runs: Vec<Range<u64>>) {
        self.extra_scan.extend(runs);
        coalesce(&mut self.extra_scan);
    }

    /// Returns the page runs whose contents changed since (or were not modified at) the last
    /// snapshot, together with the updated digest table to commit once the snapshot is durable.
    ///
    /// Also re-checks any page present in `self.digests` that disappeared from `runs` (for
    /// example an initially-zero anonymous page that was dirtied, snapshotted, then replaced with
    /// a fresh zero mapping by the balloon), and any ranges persisted & remapped shared by
    /// `BackendMemory::persist` since the last file snapshot (review 259 finding 1413, review 371
    /// #2208).
    ///
    /// # Safety
    ///
    /// `base` is the RAM's host mapping, which nothing mutates meanwhile.
    unsafe fn dirty(
        &self,
        runs: &[Range<u64>],
        base: NonNull<u8>,
    ) -> (Vec<Range<u64>>, HashMap<u64, [u8; 16]>) {
        let page = cladefs::pages::page_size();
        let prev_pages: Vec<Range<u64>> = self.digests.keys().map(|&at| at..at + page).collect();
        let mut scan = merge_ranges(runs.to_vec(), prev_pages);
        if !self.extra_scan.is_empty() {
            scan = merge_ranges(scan, self.extra_scan.clone());
        }
        let mut digests = HashMap::with_capacity(self.digests.len());
        let mut dirty: Vec<Range<u64>> = Vec::new();
        for run in scan {
            for at in (run.start..run.end).step_by(page as usize) {
                // SAFETY: A whole host page within the RAM, as the caller promises.
                let bytes = unsafe {
                    std::slice::from_raw_parts(base.as_ptr().add(at as usize), page as usize)
                };
                let digest: [u8; 16] = Sha256::digest(bytes)[..16].try_into().expect("16 bytes");
                if self.digests.get(&at) != Some(&digest) {
                    match dirty.last_mut() {
                        Some(last) if last.end == at => last.end += page,
                        _ => dirty.push(at..at + page),
                    }
                }
                digests.insert(at, digest);
            }
        }
        (dirty, digests)
    }
}

impl Drop for BackendMemory {
    fn drop(&mut self) {
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).shutdown(Shutdown::Both);
    }
}

/// Maps the RAM, region 0, as `entries` say, in order, `fds` the frame's files, and updates
/// `tracked` to reflect which ranges are now file-backed.
fn apply(
    ram: &GuestRam,
    tracked: &Mutex<Tracked>,
    region: usize,
    entries: &[Entry],
    fds: &[File],
) -> Result<(), String> {
    if region != 0 {
        return Err(format!("a map of region {region}: the RAM is region 0 alone"));
    }
    let mut state = tracked.lock().unwrap_or_else(|e| e.into_inner());
    for entry in entries {
        let (offset, len, backing, is_file) = match *entry {
            Entry::File { fd, file_offset, offset, len } => {
                let file = fds.get(fd).ok_or_else(|| format!("no descriptor {fd}"))?;
                let file_len =
                    file.metadata().map_err(|e| format!("stating descriptor {fd}: {e}"))?.len();
                let end = file_offset.checked_add(len).ok_or_else(|| {
                    format!("file mapping {file_offset:#x}+{len:#x} overflows u64")
                })?;
                if end > file_len {
                    return Err(format!(
                        "file mapping {file_offset:#x}..{end:#x} extends past EOF ({file_len:#x})"
                    ));
                }
                (offset, len, Backing::File { fd: file.as_fd(), offset: file_offset }, true)
            }
            Entry::Zeros { offset, len, .. } => (offset, len, Backing::Zeros, false),
            Entry::None { offset, len } => (offset, len, Backing::None, false),
            Entry::Lazy { .. } => {
                return Err("a lazy entry, of a VM process with no userfaultfd".into());
            }
        };
        // SAFETY: The backend maps the RAM before the microVM starts, and while it is paused
        // for a persist, anew as what the guest wrote, which it then holds.
        unsafe { ram.map(offset, len, backing) }.map_err(|e| e.to_string())?;
        if is_file {
            state.map_file(offset..offset + len);
        } else {
            state.map_non_file(offset..offset + len);
        }
    }
    Ok(())
}

/// Merges two lists of ranges into sorted, non-overlapping coalesced runs.
fn merge_ranges(mut a: Vec<Range<u64>>, b: Vec<Range<u64>>) -> Vec<Range<u64>> {
    a.extend(b);
    coalesce(&mut a);
    a
}

fn coalesce(list: &mut Vec<Range<u64>>) {
    list.retain(|r| r.start < r.end);
    list.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(list.len());
    for r in list.drain(..) {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *list = merged;
}

/// A file for a persist's private pages, of this process alone: unlinked as it is made.
fn private_file() -> Result<File, String> {
    tempfile::tempfile().map_err(|e| format!("a file for the RAM's private pages: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_records_only_file_backed_given_back_ranges() {
        let mut tracked = Tracked::default();
        tracked.map_file(0x4000..0xc000);
        // Ballooning across a hole + file range records only the file-backed overlap.
        tracked.give_back(0x0000..0x8000);
        assert_eq!(tracked.file_backed.to_vec(), vec![0x8000..0xc000]);
        assert_eq!(tracked.given_back.to_vec(), vec![0x4000..0x8000]);

        // Merging with private_runs coalesces adjacent/overlapping ranges cleanly.
        let merged =
            merge_ranges(vec![0x0000..0x4000, 0x6000..0xa000], tracked.given_back.to_vec());
        assert_eq!(merged, vec![0x0000..0xa000]);

        // Remapping zeros clears given_back over the remapped range.
        tracked.map_non_file(0x4000..0x8000);
        assert!(tracked.given_back.is_empty());
    }

    /// During `BackendMemory::connect`, if a `ToVmm::Map` is refused (`FromVmm::MapRefused`),
    /// `connect` must fail instead of looping and accepting a subsequent `ToVmm::Ready` with
    /// partially/unmapped guest RAM.
    #[test]
    fn connect_must_fail_after_map_refused_before_ready() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("backend.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let page = cladefs::pages::page_size();
        let size = (4 * page) as usize;

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (msg, _) = protocol::recv::<FromVmm>(&stream).unwrap();
            assert!(matches!(msg, FromVmm::Handshake { .. }));
            // Send an invalid map (Entry::Lazy is refused on macOS, or out-of-range fd).
            protocol::send(
                &stream,
                &ToVmm::Map {
                    id: 1,
                    region: 0,
                    entries: vec![Entry::Lazy { offset: 0, len: page }],
                },
                &[],
            )
            .unwrap();
            let (reply, _) = protocol::recv::<FromVmm>(&stream).unwrap();
            assert!(matches!(reply, FromVmm::MapRefused { id: 1, .. }), "got {reply:?}");
            // Backend attempts to send Ready anyway despite the refused Map; client may already
            // have closed the socket after returning the refusal error (review 282 finding 1629).
            let _ = protocol::send(&stream, &ToVmm::Ready, &[]);
            let _ = protocol::recv::<FromVmm>(&stream);
        });

        let connected = BackendMemory::connect(&sock, size, || {});
        let is_err = connected.is_err();
        drop(connected);
        server.join().unwrap();
        assert!(
            is_err,
            "BackendMemory::connect returned Ok after refusing a ToVmm::Map before Ready"
        );
    }

    /// Regression test (board 15106, review 282 finding 1622): `BackendMemory::connect` must
    /// refuse `ToVmm::Ready` if the backend omitted any range of guest RAM (or left a gap after an
    /// `Entry::None`).
    #[test]
    fn connect_must_reject_ready_with_incomplete_ram_coverage() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gap.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let page = cladefs::pages::page_size();
        let size = (4 * page) as usize;

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (msg, _) = protocol::recv::<FromVmm>(&stream).unwrap();
            assert!(matches!(msg, FromVmm::Handshake { .. }));
            // Map only pages 0..2 and 3..4, leaving page 2..3 uncovered.
            protocol::send(
                &stream,
                &ToVmm::Map {
                    id: 1,
                    region: 0,
                    entries: vec![
                        Entry::Zeros { offset: 0, len: 2 * page },
                        Entry::Zeros { offset: 3 * page, len: page },
                    ],
                },
                &[],
            )
            .unwrap();
            let (reply, _) = protocol::recv::<FromVmm>(&stream).unwrap();
            assert!(matches!(reply, FromVmm::Mapped { id: 1 }), "got {reply:?}");
            protocol::send(&stream, &ToVmm::Ready, &[]).unwrap();
            let _ = protocol::recv::<FromVmm>(&stream);
        });

        let err = BackendMemory::connect(&sock, size, || {})
            .err()
            .expect("Ready with uncovered RAM gap must be rejected");
        server.join().unwrap();
        assert!(err.contains("before covering all"), "unexpected error: {err}");
    }

    /// `apply` must reject `Entry::File` ranges extending past the backing file's length so
    /// guest or `persist` reads cannot crash the VM process with SIGBUS.
    #[test]
    fn apply_must_reject_entry_file_past_eof() {
        let page = cladefs::pages::page_size();
        let ram = GuestRam::reserve((4 * page) as usize).unwrap();
        let tracked = Mutex::new(Tracked::default());
        let empty = tempfile::tempfile().unwrap(); // 0 bytes long!
        let res = apply(
            &ram,
            &tracked,
            0,
            &[Entry::File { fd: 0, file_offset: 0, offset: 0, len: page }],
            &[empty],
        );
        assert!(
            res.is_err(),
            "apply mapped a {page}-byte Entry::File over a 0-byte file without error: {res:?}"
        );
    }

    /// If `BackendMemory::write_diff` fails after computing dirty digests (e.g. creating, writing,
    /// or syncing the diff file fails), `self.diffs.digests` must NOT be updated; otherwise
    /// retrying `write_diff` silently drops all dirty pages from the failed attempt (board 15105).
    #[test]
    fn write_diff_failure_must_not_lose_dirty_pages_on_retry() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let p = cladefs::pages::page_size() as usize;
        let size: usize = 1 << 20;
        let ram = GuestRam::reserve(size).unwrap();
        let base = ram.host();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram,
            writer: Arc::new(Mutex::new(stream)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: rx,
            diffs: Diffs::default(),
        };

        // Simulate guest writing a dirty page to guest RAM.
        // SAFETY: Within the reserved guest RAM window; no vCPU is running.
        unsafe { std::ptr::write_bytes(base.as_ptr(), 0x42, p) };

        // First diff attempt fails (non-existent parent directory).
        let bad_path = root.join("no-such-dir/diff1.mem");
        assert!(
            mem.write_diff(&bad_path).is_err(),
            "first write_diff to nonexistent dir must fail"
        );

        // Retry to a valid path: must still contain the dirty page written before the failure.
        let retry_path = root.join("diff2.mem");
        mem.write_diff(&retry_path).expect("retry write_diff succeeds");
        let bytes = std::fs::read(&retry_path).unwrap();
        assert_eq!(
            &bytes[..16],
            &[0x42u8; 16],
            "retry diff silently lost guest dirty page after failed write_diff"
        );
    }

    /// A page initially mapped as anonymous zeros that is dirtied, captured in Diff 1, and then
    /// replaced with fresh untouched zeros by the balloon must be emitted as an explicit zero page
    /// in Diff 2 so layering Diff 1 + Diff 2 does not inherit stale bytes (review 259 finding 1413).
    #[test]
    fn write_diff_records_zero_page_after_balloon_replaces_anon_page() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let p = cladefs::pages::page_size() as usize;
        let size: usize = 1 << 20;
        let ram = GuestRam::reserve(size).unwrap();
        let base = ram.host();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram: ram.clone(),
            writer: Arc::new(Mutex::new(stream)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: rx,
            diffs: Diffs::default(),
        };

        // Guest writes 0x42 to page 0, then takes Diff 1.
        // SAFETY: Within the reserved guest RAM window; no vCPU is running.
        unsafe { std::ptr::write_bytes(base.as_ptr(), 0x42, p) };
        let diff1 = root.join("diff1.mem");
        mem.write_diff(&diff1).unwrap();

        // Balloon replaces page 0 with a fresh untouched zero mapping.
        // SAFETY: No vCPU is running; `0..p` is within the reserved RAM.
        unsafe { ram.map(0, p as u64, Backing::Zeros) }.unwrap();
        mem.tracked.lock().unwrap().give_back(0..p as u64);

        // Diff 2 must explicitly include page 0 (allocated, all zeros) rather than leaving a hole.
        let diff2 = root.join("diff2.mem");
        mem.write_diff(&diff2).unwrap();
        let f2 = File::open(&diff2).unwrap();
        // SAFETY: Plain `lseek(SEEK_DATA)` on an open file descriptor owned by `f2`.
        let first_data =
            unsafe { libc::lseek(std::os::fd::AsRawFd::as_raw_fd(&f2), 0, libc::SEEK_DATA) };
        assert_eq!(first_data, 0, "diff2 left a hole at page 0 after balloon cleared anon page");
        let mut page0 = vec![0xffu8; p];
        std::os::unix::fs::FileExt::read_exact_at(&f2, &mut page0, 0).unwrap();
        assert!(page0.iter().all(|&b| b == 0), "diff2 page 0 must be explicit zeros");
    }

    /// `snapshotted` and `write_diff` refuse when `GuestRam` has `Backing::None` holes rather than
    /// dereferencing `PROT_NONE` memory (review 367 #2165).
    #[test]
    fn snapshotted_and_write_diff_refuse_backing_none_holes() {
        let dir = tempfile::tempdir().unwrap();
        let p = cladefs::pages::page_size();
        let ram = GuestRam::reserve((p * 4) as usize).unwrap();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram: ram.clone(),
            writer: Arc::new(Mutex::new(stream)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: rx,
            diffs: Diffs::default(),
        };
        // SAFETY: Test-owned pre-bind GuestRam.
        unsafe {
            ram.map(p, p, Backing::None).unwrap();
        }
        assert!(mem.snapshotted().is_err());
        assert!(mem.write_diff(&dir.path().join("diff.mem")).is_err());
    }

    /// `write_diff` stages into an exclusive owner-only (`0600`) temporary file so it never
    /// broadens guest RAM permissions or clobbers unrelated files (review 371 #2209).
    #[test]
    fn write_diff_publishes_owner_only_0600_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let p = cladefs::pages::page_size() as usize;
        let ram = GuestRam::reserve(p * 4).unwrap();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram: ram.clone(),
            writer: Arc::new(Mutex::new(stream)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: rx,
            diffs: Diffs::default(),
        };
        let diff_path = root.join("diff.mem");
        let stale = root.join(format!(".diff.mem.{}.tmp", std::process::id()));
        std::fs::write(&stale, b"unrelated").unwrap();
        mem.write_diff(&diff_path).unwrap();
        assert_eq!(std::fs::read(&stale).unwrap(), b"unrelated", "must not clobber pid tmp file");
        let mode = std::fs::metadata(&diff_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "diff file must remain owner-only 0600, got {mode:o}");
    }

    /// After a backend `persist` remaps modified pages shared, a subsequent `Diff` still scans and
    /// emits pages changed since the last file snapshot (review 371 #2208).
    #[test]
    fn diff_retains_pages_persisted_and_remapped_shared() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let p = cladefs::pages::page_size() as usize;
        let ram = GuestRam::reserve(p * 4).unwrap();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram: ram.clone(),
            writer: Arc::new(Mutex::new(stream)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: rx,
            diffs: Diffs::default(),
        };
        // Full snapshot baseline with page 0 all zeros.
        mem.snapshotted().unwrap();

        // Simulate persist writing page 0 (now 0x77) to a backing file and remapping it shared
        // (so `mincore` no longer reports page 0 as anonymous/private).
        let mut backing = tempfile::tempfile().unwrap();
        backing.write_all(&vec![0x77u8; p]).unwrap();
        // SAFETY: Test-owned pre-bind GuestRam; backing file has length `p`.
        unsafe {
            ram.map(0, p as u64, Backing::File { fd: backing.as_fd(), offset: 0 }).unwrap();
        }
        mem.diffs.record_persisted(std::iter::once(0..p as u64).collect());

        let diff_path = root.join("after-persist.diff");
        mem.write_diff(&diff_path).unwrap();
        let bytes = std::fs::read(&diff_path).unwrap();
        assert_eq!(
            &bytes[..16],
            &[0x77u8; 16],
            "diff must still emit page 0 even after persist remapped it shared"
        );
    }

    /// When `BackendMemory::persist` sends `FromVmm::Persist` and the daemon remaps committed
    /// pages file-backed shared before failing version creation and replying with an error on a
    /// live connection (`handler.rs:3633-3646`), `persist()` returns `Err` AND a subsequent `Diff`
    /// still emits those remapped dirty pages (review 374 #2251).
    #[test]
    fn failed_persist_after_daemon_remap_still_emits_dirty_pages_in_next_diff() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let p = cladefs::pages::page_size() as usize;
        let ram = GuestRam::reserve(p * 4).unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        let (persisted_tx, persisted_rx) = mpsc::channel();
        let mut mem = BackendMemory {
            ram: ram.clone(),
            writer: Arc::new(Mutex::new(client)),
            tracked: Arc::new(Mutex::new(Tracked::default())),
            lost: Arc::new(AtomicBool::new(false)),
            persisted: persisted_rx,
            diffs: Diffs::default(),
        };

        // Full snapshot baseline: page 0 is untouched zero (absent from `diffs.digests`).
        mem.snapshotted().unwrap();

        // Guest dirties page 0 privately after the Full baseline.
        // SAFETY: Test-owned pre-bind GuestRam; page 0 is within `p * 4`.
        unsafe {
            std::ptr::write_bytes(ram.host().as_ptr(), 0x5a, p);
        }

        // Mock daemon receives `FromVmm::Persist`, remaps page 0 file-backed shared (so `mincore`
        // no longer reports it private), then replies with an error while keeping the connection
        // alive (matching `cladefsd/src/memory_backend/handler.rs:3633-3646`).
        let peer_ram = ram.clone();
        let peer = std::thread::spawn(move || {
            let (msg, fds) = protocol::recv::<FromVmm>(&server).unwrap();
            assert!(matches!(msg, FromVmm::Persist { private: Some(_), .. }));
            assert_eq!(fds.len(), 1);
            let mut backing = tempfile::tempfile().unwrap();
            backing.write_all(&vec![0x5au8; p]).unwrap();
            // SAFETY: Test-owned pre-bind GuestRam; backing file has length `p`.
            unsafe {
                peer_ram
                    .map(0, p as u64, Backing::File { fd: backing.as_fd(), offset: 0 })
                    .unwrap();
            }
            persisted_tx.send(serde_json::json!({ "error": "simulated version failure" })).unwrap();
        });

        let err = mem.persist_inner().unwrap_err();
        assert!(err.contains("simulated version failure"), "unexpected error: {err}");
        peer.join().unwrap();
        assert!(!mem.is_lost(), "connection stayed alive after daemon error reply");

        // Next Diff must still emit page 0 even though `persist` returned `Err` after remapping it.
        let diff_path = root.join("after-failed-persist.diff");
        mem.write_diff(&diff_path).unwrap();
        let bytes = std::fs::read(&diff_path).unwrap();
        assert_eq!(
            &bytes[..16],
            &[0x5au8; 16],
            "diff must still emit page 0 remapped before persist returned an error"
        );
    }
}
