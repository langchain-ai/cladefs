// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Guest RAM whose host memory its caller fills (board 13994): a memory cell's window, cladefs's
//! `MemoryCell::window_in_ram`, maps its pages there before a machine is restored onto it
//! ([`Machine::restore_onto`](crate::Machine::restore_onto)), and maps them anew as the cell
//! changes while the machine runs, each change followed by a [`rebind`](GuestRam::rebind):
//! Hypervisor.framework binds a guest page to the host's page as it maps it, and follows no later
//! change of the host's mapping (`coherence_tests`). While a range is mapped anew, the guest's
//! accesses there exit, and wait for it before they are retried ([`GuestRam::wait`]).

use std::collections::BTreeMap;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::{OnceLock, RwLock};

use vm_memory::{GuestAddress, GuestMemoryMmap, GuestRegionMmap, MmapRegion};

use super::check;
use super::ffi::*;
use crate::arch::aarch64::layout;
use crate::error::{Error, Result};

/// What the RAM's owner does with pages the guest gives back (the balloon's): `len` bytes at
/// `offset` in the RAM, whole host pages. Returns the number of bytes actually discarded
/// (excluding any `Backing::None` holes skipped under the RAM lock; review 370 #2198).
type GivenBack = Box<dyn Fn(u64, u64) -> std::result::Result<u64, String> + Send + Sync>;

/// Proof that guest RAM is held under its read lock with no `Backing::None` (`PROT_NONE`) holes,
/// allowing callers to inspect raw host bytes and private page runs without racing remaps or
/// recursively re-acquiring the RAM lock (review 367 #2165, review 370 #2192).
pub struct LockedRam<'a> {
    host: NonNull<u8>,
    size: usize,
    _guard: std::marker::PhantomData<&'a ()>,
}

impl<'a> LockedRam<'a> {
    /// # Safety
    ///
    /// `host..host + size` is mapped RW with no `PROT_NONE` holes for the entire lifetime `'a`,
    /// and no concurrent remap can invalidate it during `'a`.
    pub(crate) unsafe fn new(host: NonNull<u8>, size: usize) -> Self {
        Self { host, size, _guard: std::marker::PhantomData }
    }

    /// The host pointer of the locked guest RAM.
    pub fn host(&self) -> NonNull<u8> {
        self.host
    }

    /// The size in bytes of the locked guest RAM.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Computes private page runs via `mincore` over the locked RAM merged with `extra`, without
    /// re-acquiring `GuestRam`'s lock (review 370 #2192).
    pub fn private_runs(&self, extra: &[Range<u64>]) -> Vec<Range<u64>> {
        let mut runs = mincore_runs(self.host, std::iter::once(0..self.size as u64));
        runs.extend(extra.iter().cloned());
        runs.sort_by_key(|r| (r.start, r.end));
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(runs.len());
        for r in runs {
            if r.start >= r.end {
                continue;
            }
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }
}

/// What a range of guest RAM is mapped from ([`GuestRam::map`]).
#[derive(Debug, Clone, Copy)]
pub enum Backing<'a> {
    /// A file's bytes from `offset`, mapped private: the guest's writes copied.
    File { fd: std::os::fd::BorrowedFd<'a>, offset: u64 },
    /// Anonymous memory.
    Zeros,
    /// Nothing: an access faults.
    None,
}

/// How a guest physical address relates to a [`GuestRam`] reservation (board 15102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RamAccess {
    /// Inside the RAM reservation and backed by accessible memory (a transient abort during
    /// remap/rebind may be retried).
    Mapped,
    /// Explicitly unmapped via [`Backing::None`] (`PROT_NONE` on the host, absent in HVF
    /// stage-2): a guest access must fault cleanly rather than spinning in retry.
    Unmapped,
    /// Outside this RAM reservation (or the RAM is not bound to a VM).
    Outside,
}

/// Disjoint, non-adjacent half-open byte-offset intervals `[start, end)` stored in a `BTreeMap`
/// (`start -> end`) for O(log N) lookup and range-local updates (review 366 #2159).
#[derive(Default)]
struct IntervalSet {
    ranges: BTreeMap<u64, u64>,
}

impl IntervalSet {
    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn contains(&self, offset: u64) -> bool {
        self.ranges.range(..=offset).next_back().is_some_and(|(&s, &e)| offset >= s && offset < e)
    }

    fn insert(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut start = range.start;
        let mut end = range.end;
        if let Some((&ps, &pe)) = self.ranges.range(..=start).next_back()
            && pe >= start
        {
            start = ps;
            end = end.max(pe);
        }
        let mut to_remove = Vec::new();
        for (&s, &e) in self.ranges.range(start..=end) {
            to_remove.push(s);
            end = end.max(e);
        }
        for s in to_remove {
            self.ranges.remove(&s);
        }
        self.ranges.insert(start, end);
    }

    fn remove(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut to_remove = Vec::new();
        let mut left: Option<(u64, u64)> = None;
        let mut right: Option<(u64, u64)> = None;
        if let Some((&ps, &pe)) = self.ranges.range(..range.start).next_back()
            && pe > range.start
        {
            to_remove.push(ps);
            left = Some((ps, range.start));
            if pe > range.end {
                right = Some((range.end, pe));
            }
        }
        for (&s, &e) in self.ranges.range(range.start..range.end) {
            to_remove.push(s);
            if e > range.end {
                right = Some((range.end, e));
            }
        }
        for s in to_remove {
            self.ranges.remove(&s);
        }
        if let Some((s, e)) = left {
            self.ranges.insert(s, e);
        }
        if let Some((s, e)) = right {
            self.ranges.insert(s, e);
        }
    }

    /// Returns the sorted, non-overlapping subranges of `range` NOT covered by this set.
    fn complement_in(&self, range: Range<u64>) -> Vec<Range<u64>> {
        self.complement_in_limited(range, usize::MAX).0
    }

    /// Returns up to `limit` sorted, non-overlapping subranges of `range` NOT covered by this set,
    /// together with the offset at which to resume scanning (equals `range.end` when complete).
    /// Runs in O(log N + min(k, limit)) time (review 367 #2170).
    fn complement_in_limited(&self, range: Range<u64>, limit: usize) -> (Vec<Range<u64>>, u64) {
        if range.start >= range.end || limit == 0 {
            return (Vec::new(), range.start.min(range.end));
        }
        let mut out = Vec::new();
        let mut cur = range.start;
        if let Some((_, &pe)) = self.ranges.range(..=cur).next_back()
            && pe > cur
        {
            cur = pe.min(range.end);
            if cur >= range.end {
                return (out, range.end);
            }
        }
        for (&s, &e) in self.ranges.range(cur..range.end) {
            if s > cur {
                if out.len() == limit {
                    return (out, cur);
                }
                out.push(cur..s);
            }
            cur = e.min(range.end);
            if cur >= range.end {
                return (out, range.end);
            }
        }
        if cur < range.end {
            if out.len() == limit {
                return (out, cur);
            }
            out.push(cur..range.end);
        }
        (out, range.end)
    }
}

/// Unmaps each currently-mapped subrange of `range` from HVF stage-2, updating `stage2_unmapped`
/// immediately after each successful unmap so a partial failure never leaves metadata stale
/// (review 366 #2155).
fn unmap_stage2_range(
    stage2_unmapped: &mut IntervalSet,
    start: u64,
    range: Range<u64>,
    mut unmap: impl FnMut(u64, usize) -> Result<()>,
) -> Result<()> {
    for r in stage2_unmapped.complement_in(range) {
        unmap(start + r.start, (r.end - r.start) as usize)?;
        stage2_unmapped.insert(r);
    }
    Ok(())
}

struct Bound {
    guest_addr: Option<u64>,
    /// Offsets currently absent from HVF stage-2 (either `Backing::None` or a failed remap).
    stage2_unmapped: IntervalSet,
    /// Offsets currently mapped `PROT_NONE` in host virtual memory (`Backing::None`).
    no_access: IntervalSet,
    /// Lazily-rebuilt `GuestMemoryMmap` exposing ONLY host-accessible (non-`no_access`) subranges,
    /// so host reads/writes and virtio DMA never dereference `PROT_NONE` (review 366 #2153).
    mapped_mem: Option<GuestMemoryMmap>,
    mapped_mem_dirty: bool,
}

impl Default for Bound {
    fn default() -> Self {
        Self {
            guest_addr: None,
            stage2_unmapped: IntervalSet::default(),
            no_access: IntervalSet::default(),
            mapped_mem: None,
            mapped_mem_dirty: true,
        }
    }
}

/// Guest RAM of host memory its caller fills (see the module docs): a reservation of the RAM's
/// size, anonymous zeros until something maps over it.
pub struct GuestRam {
    host: NonNull<u8>,
    size: usize,
    /// The guest address the VM maps the RAM at, and any `Backing::None` unmapped ranges: held
    /// for writing across `map`/`rebind`, which the guest's accesses wait for.
    bound: RwLock<Bound>,
    /// What takes pages the guest gives back, if anything does: the RAM's own memory is freed
    /// otherwise, its pages the anonymous zeros again.
    given_back: OnceLock<GivenBack>,
}

// SAFETY: A reservation of this process's memory, which the guest and its owner's window access
// as the machine does; its own state is behind locks.
unsafe impl Send for GuestRam {}
// SAFETY: As above.
unsafe impl Sync for GuestRam {}

impl std::fmt::Debug for GuestRam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestRam").field("host", &self.host).field("size", &self.size).finish()
    }
}

impl GuestRam {
    /// A reservation of `size` bytes, whole host pages, for a machine's RAM.
    pub fn reserve(size: usize) -> Result<std::sync::Arc<Self>> {
        let page = crate::sys::page_size();
        if size == 0 || !size.is_multiple_of(page) {
            return Err(Error::MemoryAllocation(format!(
                "RAM of {size} bytes, not whole {page}-byte host pages"
            )));
        }
        // SAFETY: New anonymous memory, reserving none, which the RAM owns; checked.
        let host = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if host == libc::MAP_FAILED {
            return Err(Error::MemoryAllocation(format!(
                "reserving {size} bytes of RAM: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(std::sync::Arc::new(Self {
            host: NonNull::new(host.cast()).expect("mmap's address"),
            size,
            bound: RwLock::new(Bound::default()),
            given_back: OnceLock::new(),
        }))
    }

    /// The RAM's host memory.
    pub fn host(&self) -> NonNull<u8> {
        self.host
    }

    /// The RAM's bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Has `taken` take the pages the guest gives back (its balloon's), rather than libmachine
    /// freeing their memory: a memory cell's window maps the cell's pages there again. Once; a
    /// later call is ignored. A failure is the guest's memory unlike what it gave: the machine
    /// stops.
    pub fn on_given_back(
        &self,
        taken: impl Fn(u64, u64) -> std::result::Result<u64, String> + Send + Sync + 'static,
    ) {
        let _ = self.given_back.set(Box::new(taken));
    }

    /// Maps `len` bytes at `offset` in the RAM, whole host pages, from `backing`, over whatever
    /// was there, its pages the guest's private copies too, then maps them into the VM anew
    /// ([`rebind`](cladefs::GuestRam::rebind)): what cladefsd's memory backend lists the RAM as
    /// (board 15017). `EINVAL` for a range not whole pages of the RAM.
    ///
    /// # Safety
    ///
    /// The machine is not running, or the range is one the guest may find changed under it.
    pub unsafe fn map(&self, offset: u64, len: u64, backing: Backing<'_>) -> Result<()> {
        let page = crate::sys::page_size() as u64;
        let whole = offset.is_multiple_of(page) && len.is_multiple_of(page);
        if !whole || offset.checked_add(len).is_none_or(|end| end > self.size as u64) {
            return Err(Error::MemoryAllocation(format!(
                "{len:#x} bytes at {offset:#x}, not whole pages of RAM of {:#x}",
                self.size
            )));
        }
        if len == 0 {
            return Ok(());
        }
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let is_none = matches!(backing, Backing::None);
        let (prot, flags, fd, file_offset) = match backing {
            Backing::File { fd, offset } => (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                offset,
            ),
            Backing::Zeros => (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            ),
            Backing::None => {
                (libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE, -1, 0)
            }
        };
        let file_offset = libc::off_t::try_from(file_offset)
            .map_err(|_| Error::MemoryAllocation(format!("a file offset of {file_offset:#x}")))?;
        let range = offset..offset + len;
        // Unmap currently-mapped HVF stage-2 subranges first, updating `stage2_unmapped` after
        // each successful unmap so a partial failure never leaves metadata stale (review 366 #2155).
        if let Some(start) = bound.guest_addr {
            unmap_stage2_range(&mut bound.stage2_unmapped, start, range.clone(), |addr, n| {
                // SAFETY: `addr..addr + n` is currently mapped in HVF stage-2.
                check("unmap guest RAM", unsafe { hv_vm_unmap(addr, n) })
            })?;
        }
        // SAFETY: Within the RAM's reservation, which it owns: replaced in place (`MAP_FIXED`),
        // as the caller promises the guest may see.
        let mapped = unsafe {
            libc::mmap(
                self.host.as_ptr().add(offset as usize).cast(),
                len as usize,
                prot,
                flags | libc::MAP_FIXED,
                fd,
                file_offset,
            )
        };
        if mapped == libc::MAP_FAILED {
            // Prior host backing is intact on failure; `stage2_unmapped` already records any
            // subranges unmapped from HVF above (and none pre-bind; review 366 #2156).
            return Err(Error::MemoryAllocation(format!(
                "mapping {len:#x} bytes of RAM at {offset:#x}: {}",
                std::io::Error::last_os_error()
            )));
        }
        if is_none {
            // Leave `Backing::None` unmapped in HVF stage-2 and excluded from host views.
            bound.no_access.insert(range.clone());
            bound.stage2_unmapped.insert(range);
            bound.mapped_mem_dirty = true;
        } else {
            let had_holes = !bound.no_access.is_empty();
            bound.no_access.remove(range.clone());
            if had_holes {
                bound.mapped_mem_dirty = true;
            }
            if let Some(start) = bound.guest_addr {
                // SAFETY: `range` is mapped RW in host memory and currently unmapped in HVF.
                check("map guest RAM anew", unsafe {
                    hv_vm_map(
                        self.host.as_ptr().add(offset as usize).cast(),
                        start + offset,
                        len as usize,
                        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                    )
                })?;
            }
            bound.stage2_unmapped.remove(range);
        }
        Ok(())
    }

    /// Replaces only currently-accessible (non-`Backing::None`) subranges of `offset..offset + len`
    /// with anonymous zeros and rebinds them in HVF, preserving any `Backing::None` holes under
    /// the same write lock as `map()` (review 366 #2154, review 367 #2168). Returns the subranges
    /// actually discarded.
    ///
    /// # Safety
    ///
    /// The guest gave back `offset..offset + len` via the balloon and will not rely on its prior
    /// contents.
    pub unsafe fn discard_mapped(&self, offset: u64, len: u64) -> Result<Vec<Range<u64>>> {
        let page = crate::sys::page_size() as u64;
        let whole = offset.is_multiple_of(page) && len.is_multiple_of(page);
        if !whole || offset.checked_add(len).is_none_or(|end| end > self.size as u64) {
            return Err(Error::MemoryAllocation(format!(
                "{len:#x} bytes at {offset:#x}, not whole pages of RAM of {:#x}",
                self.size
            )));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let to_discard = bound.no_access.complement_in(offset..offset + len);
        let mut discarded = Vec::with_capacity(to_discard.len());
        for r in to_discard {
            let r_len = (r.end - r.start) as usize;
            if let Some(start) = bound.guest_addr {
                unmap_stage2_range(&mut bound.stage2_unmapped, start, r.clone(), |addr, n| {
                    // SAFETY: `addr..addr + n` is currently mapped in HVF stage-2.
                    check("unmap guest RAM given back", unsafe { hv_vm_unmap(addr, n) })
                })?;
            }
            // SAFETY: `r` is a non-`PROT_NONE` subrange of this RAM reservation.
            let mapped = unsafe {
                libc::mmap(
                    self.host.as_ptr().add(r.start as usize).cast(),
                    r_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(Error::MemoryAllocation(format!(
                    "discarding {r_len:#x} bytes of RAM at {:#x}: {}",
                    r.start,
                    std::io::Error::last_os_error()
                )));
            }
            if let Some(start) = bound.guest_addr {
                // SAFETY: `r` is now anonymous RW zeros and unmapped in HVF stage-2.
                check("map guest RAM given back", unsafe {
                    hv_vm_map(
                        self.host.as_ptr().add(r.start as usize).cast(),
                        start + r.start,
                        r_len,
                        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                    )
                })?;
                bound.stage2_unmapped.remove(r.clone());
            }
            discarded.push(r);
        }
        Ok(discarded)
    }

    /// Whether any subrange is currently mapped `Backing::None` (`PROT_NONE`).
    pub(crate) fn has_no_access(&self) -> bool {
        !self.bound.read().unwrap_or_else(|e| e.into_inner()).no_access.is_empty()
    }

    /// Builds a `GuestMemoryMmap` exposing ONLY the host-accessible (non-`Backing::None`)
    /// subranges of this RAM at `guest_addr`.
    fn build_mapped_mem(&self, bound: &Bound) -> Result<GuestMemoryMmap> {
        let base = bound.guest_addr.unwrap_or(layout::RAM_ADDR);
        let subranges = bound.no_access.complement_in(0..self.size as u64);
        if subranges.is_empty() {
            // `GuestMemoryMmap::from_regions` rejects an empty vector; return an empty map
            // explicitly when the entire reservation is `Backing::None` (review 367 #2169).
            return Ok(GuestMemoryMmap::new());
        }
        let mut regions = Vec::with_capacity(subranges.len());
        for r in subranges {
            // SAFETY: `r` is excluded from `no_access` (mapped RW in host memory) and lives as
            // long as `self`; `MmapRegion::build_raw` does not unmap it on drop.
            let region = unsafe {
                MmapRegion::build_raw(
                    self.host.as_ptr().add(r.start as usize),
                    (r.end - r.start) as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                )
            }
            .map_err(|e| Error::MemoryAllocation(e.to_string()))?;
            let region = GuestRegionMmap::new(region, GuestAddress(base + r.start))
                .ok_or_else(|| Error::MemoryAllocation("RAM subrange past address space".into()))?;
            regions.push(region);
        }
        GuestMemoryMmap::from_regions(regions).map_err(|e| Error::MemoryAllocation(e.to_string()))
    }

    /// Runs `f` with a `GuestMemoryMmap` containing ONLY host-accessible subranges while holding
    /// the RAM's lock so no concurrent `Backing::None` remap can introduce `PROT_NONE` under `f`
    /// (review 366 #2153).
    pub(crate) fn with_mapped_mem<R>(&self, f: impl FnOnce(&GuestMemoryMmap) -> R) -> Result<R> {
        self.with_mapped_mem_and_holes(|mem, _| f(mem))
    }

    /// Like [`with_mapped_mem`](Self::with_mapped_mem), also reporting whether any
    /// `Backing::None` hole is currently mapped under the same lock (review 367 #2167).
    pub(crate) fn with_mapped_mem_and_holes<R>(
        &self,
        f: impl FnOnce(&GuestMemoryMmap, bool) -> R,
    ) -> Result<R> {
        {
            let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
            if !bound.mapped_mem_dirty
                && let Some(mem) = &bound.mapped_mem
            {
                return Ok(f(mem, !bound.no_access.is_empty()));
            }
        }
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        if bound.mapped_mem_dirty || bound.mapped_mem.is_none() {
            bound.mapped_mem = Some(self.build_mapped_mem(&bound)?);
            bound.mapped_mem_dirty = false;
        }
        let has_holes = !bound.no_access.is_empty();
        Ok(f(bound.mapped_mem.as_ref().expect("just built"), has_holes))
    }

    /// Runs `f` with the raw host base pointer and size while holding `bound.read()`, refusing if
    /// any `Backing::None` (`PROT_NONE`) hole is mapped so the check cannot race a concurrent
    /// remap (review 367 #2165).
    pub(crate) fn with_raw_host<R>(&self, f: impl FnOnce(NonNull<u8>, usize) -> R) -> Result<R> {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        if !bound.no_access.is_empty() {
            return Err(Error::AccessRefused(
                "cannot expose raw host RAM pointer while GuestRam has Backing::None holes".into(),
            ));
        }
        Ok(f(self.host, self.size))
    }

    /// Runs `f` with both the mapped `GuestMemoryMmap` view and a [`LockedRam`] proof token under
    /// a single lock, refusing if any `Backing::None` hole is mapped (review 367 #2165, review
    /// 370 #2192).
    pub(crate) fn with_mapped_and_locked_ram<R>(
        &self,
        f: impl FnOnce(&GuestMemoryMmap, &LockedRam<'_>) -> R,
    ) -> Result<R> {
        self.with_mapped_mem_and_holes(|mem, has_holes| {
            if has_holes {
                return Err(Error::AccessRefused(
                    "cannot expose raw host RAM pointer while GuestRam has Backing::None holes"
                        .into(),
                ));
            }
            // SAFETY: `with_mapped_mem_and_holes` holds `self.bound` and `has_holes == false`.
            let locked = unsafe { LockedRam::new(self.host, self.size) };
            Ok(f(mem, &locked))
        })?
    }

    /// Collects up to `limit` whole-host-page accessible subranges of `addr..end` using O(log H +
    /// k) range-local `BTreeMap` lookup and returns the guest address to resume from (`end` when
    /// done; review 367 #2170).
    pub(crate) fn collect_discards_batch(
        &self,
        addr: u64,
        end: u64,
        page: u64,
        limit: usize,
        out: &mut Vec<(u64, NonNull<u8>, u64)>,
    ) -> u64 {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        let base = bound.guest_addr.unwrap_or(layout::RAM_ADDR);
        let ram_end = base.saturating_add(self.size as u64);
        let from = addr.max(base);
        let to = end.min(ram_end);
        if from >= to {
            return end;
        }
        let (subranges, next_rel) =
            bound.no_access.complement_in_limited((from - base)..(to - base), limit);
        for r in subranges {
            let Some(g_from) = (base + r.start).checked_next_multiple_of(page) else {
                continue;
            };
            let g_to = (base + r.end) - (base + r.end) % page;
            if g_from >= g_to {
                continue;
            }
            let len = g_to - g_from;
            // SAFETY: `g_from - base` lies within `[0, self.size)`.
            let host =
                unsafe { NonNull::new_unchecked(self.host.as_ptr().add((g_from - base) as usize)) };
            if let Some(last) = out.last_mut()
                && last.0.checked_add(last.2) == Some(g_from)
                && (last.1.as_ptr() as usize).checked_add(last.2 as usize)
                    == Some(host.as_ptr() as usize)
            {
                last.2 += len;
            } else {
                out.push((g_from, host, len));
            }
        }
        if next_rel >= to - base { end } else { base + next_rel }
    }

    /// The runs of the RAM's private pages, by offset: those the machine wrote, its kernel's copies
    /// or anonymous pages, resident or compressed (`mincore`), whatever maps the RAM
    /// ([`map`](GuestRam::map)). A page never written, a file's or zeros, or unmapped
    /// ([`Backing::None`]), is none.
    pub fn private_runs(&self) -> Vec<Range<u64>> {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        self.private_runs_locked(&bound)
    }

    /// Computes private runs merged with accessible portions of `extra` and invokes `f` while
    /// holding `bound.read()`, ensuring `f` can read every returned run safely without racing a
    /// `Backing::None` remap (review 366 #2153, review 367 #2165/#2168).
    pub fn with_private_runs<T>(
        &self,
        extra: &[Range<u64>],
        f: impl FnOnce(&[Range<u64>]) -> T,
    ) -> T {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        let merged = self.merged_private_runs_locked(&bound, extra);
        f(&merged)
    }

    /// Like [`with_private_runs`](Self::with_private_runs), also requiring that no
    /// `Backing::None` hole is mapped so scanners reading additional pages (such as prior diff
    /// digests) cannot hit `PROT_NONE` (review 367 #2165).
    pub fn with_private_runs_if_fully_mapped<T>(
        &self,
        extra: &[Range<u64>],
        f: impl FnOnce(NonNull<u8>, &[Range<u64>]) -> T,
    ) -> Result<T> {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        if !bound.no_access.is_empty() {
            return Err(Error::AccessRefused(
                "cannot scan raw guest RAM while Backing::None holes are mapped".into(),
            ));
        }
        let merged = self.merged_private_runs_locked(&bound, extra);
        Ok(f(self.host, &merged))
    }

    fn merged_private_runs_locked(&self, bound: &Bound, extra: &[Range<u64>]) -> Vec<Range<u64>> {
        let mut runs = self.private_runs_locked(bound);
        for r in extra {
            runs.extend(bound.no_access.complement_in(r.clone()));
        }
        runs.sort_by_key(|r| (r.start, r.end));
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(runs.len());
        for r in runs {
            if r.start >= r.end {
                continue;
            }
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }

    fn private_runs_locked(&self, bound: &Bound) -> Vec<Range<u64>> {
        mincore_runs(self.host, bound.no_access.complement_in(0..self.size as u64).into_iter())
    }

    /// What takes the pages the guest gives back, if anything does.
    pub(crate) fn given_back(&self) -> Option<&GivenBack> {
        self.given_back.get()
    }

    /// Maps the RAM into the VM at `guest_addr`, which it follows from then on: rebinds map it
    /// anew there. Ranges already marked [`Backing::None`] stay unmapped in stage-2.
    pub(crate) fn bind(&self, guest_addr: u64) -> Result<()> {
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let mapped = bound.no_access.complement_in(0..self.size as u64);
        let mut done: Vec<Range<u64>> = Vec::with_capacity(mapped.len());
        for r in mapped {
            // SAFETY: The RAM's mapped subrange, mapped as long as the RAM, which the VM holds.
            if let Err(err) = check("map guest RAM", unsafe {
                hv_vm_map(
                    self.host.as_ptr().add(r.start as usize).cast(),
                    guest_addr + r.start,
                    (r.end - r.start) as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            }) {
                for prev in done {
                    // SAFETY: Roll back subranges mapped earlier in this call.
                    unsafe {
                        let _ =
                            hv_vm_unmap(guest_addr + prev.start, (prev.end - prev.start) as usize);
                    }
                }
                return Err(err);
            }
            done.push(r);
        }
        bound.guest_addr = Some(guest_addr);
        let no_access_copy = bound.no_access.ranges.clone();
        bound.stage2_unmapped.ranges = no_access_copy;
        bound.mapped_mem = None;
        bound.mapped_mem_dirty = true;
        Ok(())
    }

    /// Lets go of the VM, which goes, taking the RAM's mapping with it.
    pub(crate) fn unbind(&self) {
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        bound.guest_addr = None;
        let no_access = bound.no_access.ranges.clone();
        bound.stage2_unmapped.ranges = no_access;
        bound.mapped_mem = None;
        bound.mapped_mem_dirty = true;
    }

    /// How `guest_addr` relates to this RAM in the VM it is bound to (waiting for any in-flight
    /// remap/rebind to finish before answering; board 15102).
    pub(crate) fn state_at(&self, guest_addr: u64) -> RamAccess {
        let bound = self.bound.read().unwrap_or_else(|e| e.into_inner());
        let Some(start) = bound.guest_addr else {
            return RamAccess::Outside;
        };
        if !(start..start + self.size as u64).contains(&guest_addr) {
            return RamAccess::Outside;
        }
        let offset = guest_addr - start;
        if bound.stage2_unmapped.contains(offset) { RamAccess::Unmapped } else { RamAccess::Mapped }
    }
}

impl GuestRam {
    fn rebind_locked(&self, bound: &mut Bound, offset: u64, len: u64) {
        let range = offset..offset + len;
        assert!(offset + len <= self.size as u64, "{len:#x} bytes at {offset:#x} past the RAM");
        if let Some(start) = bound.guest_addr {
            if let Err(err) =
                unmap_stage2_range(&mut bound.stage2_unmapped, start, range.clone(), |addr, n| {
                    // SAFETY: `addr..addr + n` is currently mapped in HVF stage-2.
                    check("unmap guest RAM", unsafe { hv_vm_unmap(addr, n) })
                })
            {
                panic!("{len:#x} bytes of RAM at {offset:#x}: {err}");
            }
            // SAFETY: Within the RAM's reservation, which the VM maps at `start` while bound: its
            // pages mapped anew from what is there now, the guest's accesses waiting meanwhile.
            let ret = unsafe {
                hv_vm_map(
                    self.host.as_ptr().add(offset as usize).cast(),
                    start + offset,
                    len as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            };
            if let Err(err) = check("map guest RAM anew", ret) {
                panic!("{len:#x} bytes of RAM at {offset:#x}: {err}");
            }
        }
        let had_holes = !bound.no_access.is_empty();
        bound.no_access.remove(range.clone());
        if had_holes {
            bound.mapped_mem_dirty = true;
        }
        bound.stage2_unmapped.remove(range);
    }
}

fn mincore_runs(host: NonNull<u8>, mapped: impl Iterator<Item = Range<u64>>) -> Vec<Range<u64>> {
    const MINCORE_INCORE: u8 = 0x1;
    const MINCORE_PAGED_OUT: u8 = 0x20;
    const MINCORE_ANONYMOUS: u8 = 0x80;
    // A chunk's bits at a time: a byte a page.
    const CHUNK: u64 = 1 << 30;
    let page = crate::sys::page_size() as u64;
    let mut runs: Vec<Range<u64>> = Vec::new();
    for range in mapped {
        let mut start = range.start;
        while start < range.end {
            let end = (start + CHUNK).min(range.end);
            let chunk_len = end - start;
            // `mincore` writes one byte per touched host page, including any partial trailing
            // page when fixed RAM is sized in 4 KiB units (review 371 #2202).
            let pages = chunk_len.div_ceil(page) as usize;
            let mut bits = vec![0u8; pages];
            // SAFETY: `start..end` lies within `host`'s RW mapping and `bits` has `ceil(len/page)`
            // entries as `mincore` requires.
            let ret = unsafe {
                libc::mincore(
                    host.as_ptr().add(start as usize).cast(),
                    chunk_len as usize,
                    bits.as_mut_ptr().cast(),
                )
            };
            assert_eq!(ret, 0, "mincore of the RAM: {}", std::io::Error::last_os_error());
            for (i, bits) in bits.into_iter().enumerate() {
                let written = bits & MINCORE_ANONYMOUS != 0
                    && bits & (MINCORE_INCORE | MINCORE_PAGED_OUT) != 0;
                if !written {
                    continue;
                }
                let at = start + i as u64 * page;
                let run_end = (at + page).min(end);
                match runs.last_mut() {
                    Some(run) if run.end == at => run.end = run_end,
                    _ => runs.push(at..run_end),
                }
            }
            start = end;
        }
    }
    runs
}

impl cladefs::GuestRam for GuestRam {
    fn host(&self) -> NonNull<u8> {
        self.host
    }

    fn size(&self) -> u64 {
        self.size as u64
    }

    fn rebind(&self, offset: u64, len: u64) {
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        self.rebind_locked(&mut bound, offset, len);
    }

    fn remap_and_rebind(&self, apply: &mut dyn FnMut() -> Vec<Range<u64>>) {
        // Hold `bound.write()` across BOTH host mapping replacement (`apply`) and stage-2 rebind
        // so an in-process window remap cannot race snapshot scanners (review 370 #2195).
        let mut bound = self.bound.write().unwrap_or_else(|e| e.into_inner());
        let changed = apply();
        for range in changed {
            self.rebind_locked(&mut bound, range.start, range.end - range.start);
        }
    }
}

impl Drop for GuestRam {
    fn drop(&mut self) {
        // SAFETY: The reservation's own mapping, which no VM maps any more: a VM holds its RAM.
        unsafe { libc::munmap(self.host.as_ptr().cast(), self.size) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::Bytes as _;

    #[test]
    fn interval_set_handles_fragmented_mappings_in_log_time() {
        let mut set = IntervalSet::default();
        const N: u64 = 10_000;
        for i in 0..N {
            let start = i * 0x8000;
            set.insert(start..start + 0x4000);
        }
        assert_eq!(set.ranges.len(), N as usize);
        for i in 0..N {
            assert!(set.contains(i * 0x8000));
            assert!(set.contains(i * 0x8000 + 0x3fff));
            assert!(!set.contains(i * 0x8000 + 0x4000));
        }
        // Coalesce the middle range into one interval and split it back.
        set.insert(0x4000..0x8000 * 100);
        assert!(set.contains(0x4000));
        assert!(set.contains(0x8000 * 100 - 1));
        set.remove(0x8000..0x10000);
        assert!(!set.contains(0x8000));
        assert!(set.contains(0x7fff));
        assert!(set.contains(0x10000));
        let comp = set.complement_in(0x4000..0x14000);
        assert_eq!(comp, vec![0x8000..0x10000]);
    }

    #[test]
    fn failed_pre_bind_mmap_preserves_existing_backing() {
        let page = crate::sys::page_size() as u64;
        let ram = GuestRam::reserve((page * 4) as usize).unwrap();
        // SAFETY: Test-owned pre-bind GuestRam.
        unsafe {
            ram.host().as_ptr().write(0x5a);
            // Invalid negative/unaligned file offset triggers EINVAL from mmap(MAP_FIXED).
            let file = tempfile::tempfile().unwrap();
            let err = ram
                .map(0, page, Backing::File { fd: std::os::fd::AsFd::as_fd(&file), offset: 1 })
                .unwrap_err();
            assert!(matches!(err, Error::MemoryAllocation(_)));
        }
        assert!(!ram.has_no_access(), "failed pre-bind mmap must not mark existing RAM unmapped");
        let byte = ram
            .with_mapped_mem(|mem| {
                let mut b = [0u8; 1];
                mem.read_slice(&mut b, GuestAddress(layout::RAM_ADDR)).unwrap();
                b[0]
            })
            .unwrap();
        assert_eq!(byte, 0x5a);
    }

    #[test]
    fn discard_mapped_preserves_backing_none_holes() {
        let page = crate::sys::page_size() as u64;
        let ram = GuestRam::reserve((page * 4) as usize).unwrap();
        // SAFETY: Test-owned pre-bind GuestRam.
        unsafe {
            ram.host().as_ptr().write(0xaa);
            ram.host().as_ptr().add((page * 2) as usize).write(0xbb);
            ram.map(page, page, Backing::None).unwrap();
            let discarded = ram.discard_mapped(0, page * 3).unwrap();
            assert_eq!(discarded, vec![0..page, page * 2..page * 3]);
        }
        assert!(ram.has_no_access());
        ram.with_mapped_mem(|mem| {
            let mut b = [0u8; 1];
            // Discarded mapped pages are zeroed and readable.
            mem.read_slice(&mut b, GuestAddress(layout::RAM_ADDR)).unwrap();
            assert_eq!(b[0], 0);
            mem.read_slice(&mut b, GuestAddress(layout::RAM_ADDR + page * 2)).unwrap();
            assert_eq!(b[0], 0);
            // The Backing::None hole remains inaccessible (not mapped back as zeros).
            assert!(mem.read_slice(&mut b, GuestAddress(layout::RAM_ADDR + page)).is_err());
        })
        .unwrap();
    }

    /// Mapping the entire `GuestRam` as `Backing::None` must still build an empty `GuestMemoryMmap`
    /// view rather than failing `from_regions(vec![])` (review 367 #2169).
    #[test]
    fn fully_revoked_ram_produces_empty_mapped_view() {
        use vm_memory::GuestMemoryBackend as _;

        let page = crate::sys::page_size() as u64;
        let size = (page * 4) as usize;
        let ram = GuestRam::reserve(size).unwrap();
        // SAFETY: Test-owned pre-bind GuestRam.
        unsafe {
            ram.map(0, size as u64, Backing::None).unwrap();
        }
        assert!(ram.has_no_access());
        ram.with_mapped_mem_and_holes(|mem, has_holes| {
            assert!(has_holes);
            assert_eq!(mem.iter().count(), 0);
            let mut b = [0u8; 1];
            assert!(mem.read_slice(&mut b, GuestAddress(layout::RAM_ADDR)).is_err());
        })
        .unwrap();
        assert!(ram.private_runs().is_empty());
        // SAFETY: Test-owned pre-bind GuestRam.
        assert!(unsafe { ram.discard_mapped(0, size as u64) }.unwrap().is_empty());
        assert!(ram.has_no_access());
        assert!(matches!(ram.with_raw_host(|_, _| ()), Err(Error::AccessRefused(_))));
        assert!(matches!(
            ram.with_private_runs_if_fully_mapped(&[], |_, _| ()),
            Err(Error::AccessRefused(_))
        ));
    }

    /// When a multi-subrange stage-2 unmap fails partway through, previously unmapped subranges
    /// remain recorded in `stage2_unmapped` so a retry unmaps only the remainder (review 366 #2155).
    #[test]
    fn partial_stage2_unmap_records_completed_subranges_before_failure() {
        let mut unmapped = IntervalSet::default();
        // Pre-existing holes split 0..0x50000 into three mapped subranges:
        // [0..0x10000), [0x20000..0x30000), [0x40000..0x50000).
        unmapped.insert(0x10000..0x20000);
        unmapped.insert(0x30000..0x40000);

        let mut seen = Vec::new();
        let err = unmap_stage2_range(&mut unmapped, layout::RAM_ADDR, 0..0x50000, |addr, len| {
            seen.push((addr - layout::RAM_ADDR, len as u64));
            if seen.len() == 2 {
                return Err(Error::MemoryAllocation("injected second unmap failure".into()));
            }
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, Error::MemoryAllocation(_)));
        assert_eq!(seen, vec![(0, 0x10000), (0x20000, 0x10000)]);
        assert!(unmapped.contains(0), "first unmapped subrange must stay recorded");
        assert!(!unmapped.contains(0x20000), "failed second subrange must remain mapped");
        assert!(!unmapped.contains(0x40000), "unattempted third subrange must remain mapped");

        // Retry only unmaps the remaining two subranges, never double-unmapping the first.
        let mut retry_seen = Vec::new();
        unmap_stage2_range(&mut unmapped, layout::RAM_ADDR, 0..0x50000, |addr, len| {
            retry_seen.push((addr - layout::RAM_ADDR, len as u64));
            Ok(())
        })
        .unwrap();
        assert_eq!(retry_seen, vec![(0x20000, 0x10000), (0x40000, 0x10000)]);
        assert!(unmapped.complement_in(0..0x50000).is_empty());
    }

    /// `mincore_runs` sizes its result buffer for a partial trailing host page and clips returned
    /// runs to the logical RAM end (review 371 #2202).
    #[test]
    fn mincore_runs_handles_partial_final_host_page() {
        let page = crate::sys::page_size() as u64;
        let ram = GuestRam::reserve((page * 2) as usize).unwrap();
        let logical_len = page + 4096.min(page - 1);
        // Touch both the first full page and the partial trailing page.
        // SAFETY: Within the reserved 2-page allocation.
        unsafe {
            ram.host().as_ptr().write(0x11);
            ram.host().as_ptr().add(page as usize).write(0x22);
        }
        let runs = mincore_runs(ram.host(), std::iter::once(0..logical_len));
        assert_eq!(runs, vec![0..logical_len]);
    }
}
