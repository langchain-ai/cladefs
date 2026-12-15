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
        // an error on a live connection (cladefsd's `Vm::persist_inner`; review 371 #2208,
        // review 374 #2251). Preserving them in `extra_scan` ensures the next `Diff` still scans and emits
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
            // Translate the failure to the caller's error type.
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
        // The peer may already have disconnected during teardown.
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
