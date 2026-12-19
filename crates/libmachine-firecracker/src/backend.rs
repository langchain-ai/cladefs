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

use std::collections::HashMap;
use std::fs::File;
use std::ops::Range;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Arc;

use libmachine::{FirecrackerMemory, GuestRam, LockedRam};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Firecracker's snapshot diff baseline belongs to the lifetime of the served RAM.
pub(crate) struct BackendMemory {
    client: FirecrackerMemory,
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
        Ok(Self {
            client: FirecrackerMemory::connect(path, size, on_lost)?,
            diffs: Diffs::default(),
        })
    }

    pub(crate) fn backend(&self) -> &libmachine::MemoryBackend {
        self.client.backend()
    }

    pub(crate) fn ram(&self) -> &Arc<GuestRam> {
        self.client.ram()
    }

    pub(crate) fn is_lost(&self) -> bool {
        self.client.is_lost()
    }

    pub(crate) fn persist(
        &mut self,
        quiesced: &libmachine::QuiescedRam<'_>,
    ) -> Result<Value, String> {
        self.client.persist(|runs| self.diffs.record_persisted(runs), quiesced)
    }

    pub(crate) fn given_back(&self) -> Vec<Range<u64>> {
        self.client.given_back()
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
        let size = self.ram().size() as u64;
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
