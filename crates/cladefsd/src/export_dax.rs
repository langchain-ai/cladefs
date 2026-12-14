// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Zero-copy in-process `memory64` DAX backing device connecting `cladefsd`'s
//! `OpenCell` / `BlockDevice` / `ExtentCache` directly to `unkernel_host` (board 16258).
//!
//! No Unix socket, no `SCM_RIGHTS` FD passing, and no Node.js/N-API layer: sealed extents
//! are `mmap(MAP_FIXED | MAP_PRIVATE)`'d straight from `self.daemon.host.slabs().arena_fd(...)`
//! into V8's `memory64` DAX window while sharing the daemon's host page cache.

use crate::Daemon;
use crate::embedded::EmbeddedCell;
use crate::export::Protocol;
use anyhow::{Context, Result, bail, ensure};
use block_device::{BlockDevice, Contents};
use cladefs_core::cache::CachedExtent;
use cladefs_core::dax::Source as _;
use cladefs_core::{CellId, Errno, OpenCell, slabs};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::ops::Range;
use std::os::fd::AsRawFd as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use unkernel_host::dax::dirty::{DirtyCommit, DirtyPages, DirtyReport};
use unkernel_host::{
    DAX_DEFAULT_BASE, DAX_PAGE_SIZE, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE, DaxDevice,
    DaxMemoryLayout,
};
use v8_wasm::{Isolate, WasmMemory};

const FAULT_CHUNK_BYTES: u64 = 64 * 1024;
/// Maximum bytes of shared slab arena pages pinned concurrently by one in-process export VM
/// before older clean/dirty host pages are reclaimed or privatized (review 686 #4308).
const MAX_PINNED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Default)]
struct PinTable {
    map: HashMap<u64, (u64, Vec<Arc<PlacedGuard>>)>,
    order: VecDeque<(u64, u64)>,
    next_epoch: u64,
}

impl PinTable {
    fn insert(&mut self, hp: u64, guard: Arc<PlacedGuard>) {
        self.next_epoch = self.next_epoch.wrapping_add(1);
        let epoch = self.next_epoch;
        let entry = self.map.entry(hp).or_insert_with(|| (epoch, Vec::new()));
        entry.0 = epoch;
        entry.1.push(guard);
        self.order.push_back((hp, epoch));
        self.maybe_compact();
    }

    fn remove(&mut self, hp: u64) {
        if self.map.remove(&hp).is_some() {
            self.maybe_compact();
        }
    }

    fn pop_oldest(&mut self) -> Option<u64> {
        while let Some((hp, epoch)) = self.order.pop_front() {
            if self.map.get(&hp).is_some_and(|(cur, _)| *cur == epoch) {
                return Some(hp);
            }
        }
        None
    }

    fn requeue(&mut self, hp: u64) {
        if let Some((cur_epoch, _)) = self.map.get_mut(&hp) {
            self.next_epoch = self.next_epoch.wrapping_add(1);
            *cur_epoch = self.next_epoch;
            self.order.push_back((hp, *cur_epoch));
        }
    }

    fn maybe_compact(&mut self) {
        let cap = self.map.len().saturating_mul(2).saturating_add(64);
        if self.order.len() > cap {
            let map = &self.map;
            self.order.retain(|(hp, epoch)| map.get(hp).is_some_and(|(cur, _)| *cur == *epoch));
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

struct PlacedGuard {
    cached: Arc<CachedExtent>,
    pages: Range<u64>,
}

impl Drop for PlacedGuard {
    fn drop(&mut self) {
        self.cached.unplace_pinned(self.pages.clone());
    }
}

#[derive(Clone)]
enum Image {
    Live(Arc<EmbeddedCell>),
    Named(Arc<cladefs_core::read_only::VersionReader>),
}

struct InProcessDaxState {
    daemon: Arc<Daemon>,
    blocks: Arc<BlockDevice>,
    base_ptr: *mut u8,
    ram_limit: u64,
    phys_base: u64,
    disk_size: u64,
    host_ps: u64,
    is_shared: bool,
    max_pinned_host_pages: usize,
    dirty: DirtyPages,
    pins: Mutex<PinTable>,
    fault_lock: Mutex<DirtyCommit>,
    // Last field, released after every PlacedGuard in the pin table.
    image: Image,
}

// SAFETY: `InProcessDaxState` synchronizes mutations under `fault_lock`/`pins` and `DirtyPages`,
// uses atomics for `state_table`/`dirty_list`/`dirty_count`, and `base_ptr` remains valid
// until `detach_dax()` completes before this struct drops.
unsafe impl Send for InProcessDaxState {}
// SAFETY: Same as `Send`.
unsafe impl Sync for InProcessDaxState {}

enum Barrier {
    NfsWrite,
    Upload,
}

impl InProcessDaxState {
    fn commit(&self, report: &impl DirtyReport) -> Result<()> {
        self.commit_barrier(report, Barrier::Upload)
    }

    fn commit_barrier(&self, report: &impl DirtyReport, barrier: Barrier) -> Result<()> {
        let Image::Live(embedded) = &self.image else { bail!("commit on immutable version") };
        self.commit_with(
            report,
            |off, bytes| {
                self.blocks
                    .write(off, bytes)
                    .with_context(|| format!("blocks.write({off:#x}, {})", bytes.len()))
            },
            || {
                self.blocks.flush().context("flushing BlockDevice during DAX commit")?;
                // This is the VM thread, outside the simulation.
                let cell = embedded.open_cell();
                let result = match barrier {
                    Barrier::NfsWrite if cell.waits_for_wal() => {
                        self.daemon.block_on(cell.commit_ordered(None))
                    }
                    _ => self.daemon.block_on(cell.commit(None)),
                };
                result.map_err(|errno| {
                    anyhow::Error::new(errno).context("sealing OpenCell during DAX commit")
                })
            },
        )
    }

    fn commit_with(
        &self,
        report: &impl DirtyReport,
        mut write: impl FnMut(u64, &[u8]) -> Result<()>,
        finish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let Image::Live(_) = &self.image else { bail!("commit on immutable version") };
        let mut commit = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        commit.commit(
            &self.dirty,
            report,
            |off, buf| {
                // SAFETY: V8 has quiesced writers. The fault lock keeps slab pins
                // and private mappings in place until the copy completes. The VM
                // thread can only detach after this commit returns.
                unsafe {
                    ptr::copy_nonoverlapping(
                        self.base_ptr.add((self.phys_base + off) as usize),
                        buf.as_mut_ptr(),
                        buf.len(),
                    );
                }
                write(off, buf)
            },
            |_, paused| {
                // BlockDevice owns the captured bytes. Resume before the export's
                // flush and durability wait, including on an empty commit.
                drop(paused);
                finish()
            },
        )
    }

    fn unmap_range(&self, offset: u64, len: u64, quiesce: impl FnOnce()) -> Result<()> {
        let end = offset
            .checked_add(len)
            .filter(|&e| e <= self.disk_size)
            .ok_or_else(|| anyhow::Error::new(Errno::EINVAL))?;
        let mut pending = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.blocks
            .discard(offset, len)
            .with_context(|| format!("blocks.discard({offset:#x}, {len})"))?;

        // The discarded mapping may become inaccessible before the next retry.
        pending.discard(offset..end);
        let first_4k = offset;
        let last_4k = end;

        let host_ps = self.host_ps;
        let full_start = unkernel_host::dax::align_up(first_4k, host_ps);
        let full_end = (last_4k / host_ps) * host_ps;

        if full_start < full_end {
            for off in (full_start..full_end).step_by(DAX_PAGE_SIZE as usize) {
                if let Some(pfn) = self.dirty.pfn(off) {
                    self.dirty.state_table[pfn].store(0, Ordering::Release);
                }
            }
            quiesce();
            let dst = (self.phys_base + full_start) as usize;
            let map_len = (full_end - full_start) as usize;
            // SAFETY: Unmapping full host pages inside our exclusive DAX window back to PROT_NONE.
            let mapped = unsafe {
                libc::mmap(
                    self.base_ptr.add(dst).cast::<c_void>(),
                    map_len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error())
                    .context("remapping discarded DAX range to PROT_NONE");
            }
            let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
            for hp in (full_start..full_end).step_by(host_ps as usize) {
                pins.remove(hp);
            }
        }

        // Zero any sub-host-page edge bytes on already-mapped host pages.
        for edge in [first_4k..full_start.min(last_4k), full_end.max(first_4k)..last_4k] {
            if edge.start >= edge.end {
                continue;
            }
            let hp = (edge.start / host_ps) * host_ps;
            if self.is_host_page_mapped(hp) {
                let dst = (self.phys_base + edge.start) as usize;
                let zero_len = (edge.end - edge.start) as usize;
                // SAFETY: Host page `hp` is currently mapped RW.
                unsafe {
                    ptr::write_bytes(self.base_ptr.add(dst), 0, zero_len);
                }
            }
        }

        Ok(())
    }

    fn set_host_page_clean(&self, disk_hp: u64) {
        self.dirty.mark_clean(disk_hp, self.host_ps);
    }

    fn is_host_page_mapped(&self, disk_hp: u64) -> bool {
        self.dirty.is_mapped(disk_hp, self.host_ps)
    }

    fn handle_fault(&self, dax_offset: u64) -> Result<()> {
        let _guard = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let lin_off =
            self.ram_limit.checked_add(dax_offset).context("DAX fault linear offset overflow")?;
        if lin_off < self.phys_base {
            bail!("DAX fault in PROT_NONE hole at {lin_off:#x} < physBase {:#x}", self.phys_base);
        }
        let disk_off = lin_off - self.phys_base;
        if disk_off >= self.disk_size {
            bail!("DAX fault at disk offset {disk_off:#x} >= disk_size {:#x}", self.disk_size);
        }

        let host_ps = self.host_ps;
        let hp_start = (disk_off / host_ps) * host_ps;
        if self.is_host_page_mapped(hp_start) {
            return Ok(());
        }

        // Coalesce contiguous unmapped host pages up to `FAULT_CHUNK_BYTES`.
        let mut chunk_end = (hp_start + FAULT_CHUNK_BYTES).min(self.disk_size);
        chunk_end = (chunk_end / host_ps) * host_ps;
        if chunk_end <= hp_start {
            chunk_end = hp_start + host_ps;
        }
        let mut scan = hp_start + host_ps;
        while scan < chunk_end {
            if self.is_host_page_mapped(scan) {
                chunk_end = scan;
                break;
            }
            scan += host_ps;
        }

        let chunk_len = chunk_end - hp_start;
        let extents = self
            .blocks
            .runs(hp_start, chunk_len)
            .with_context(|| format!("blocks.runs({hp_start:#x}, {chunk_len})"))?;

        let mut handled = vec![false; (chunk_len / host_ps) as usize];
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());

        for (bytes, contents) in extents {
            let run_start = bytes.start;
            let run_end = bytes.end;
            if run_start < hp_start || run_end > chunk_end || run_start >= run_end {
                continue;
            }
            if !run_start.is_multiple_of(host_ps) || !run_end.is_multiple_of(host_ps) {
                continue;
            }
            let len = run_end - run_start;
            match contents {
                Some(Contents::Zeros) => {
                    self.map_anon_zero(run_start, len)?;
                    for hp in (run_start..run_end).step_by(host_ps as usize) {
                        pins.remove(hp);
                        self.set_host_page_clean(hp);
                        handled[((hp - hp_start) / host_ps) as usize] = true;
                    }
                }
                Some(Contents::Extent { extent, offset }) => {
                    if offset.is_multiple_of(host_ps)
                        && self.try_map_arena_extent(
                            &mut pins,
                            extent,
                            offset,
                            run_start,
                            len,
                            hp_start..chunk_end,
                        )?
                    {
                        for hp in (run_start..run_end).step_by(host_ps as usize) {
                            self.set_host_page_clean(hp);
                            handled[((hp - hp_start) / host_ps) as usize] = true;
                        }
                    }
                }
                None => {}
            }
        }

        drop(pins);

        for (idx, done) in handled.into_iter().enumerate() {
            if done {
                continue;
            }
            let hp = hp_start + (idx as u64) * host_ps;
            self.populate_read_copy_host_page(hp)?;
        }

        Ok(())
    }

    fn map_anon_zero(&self, disk_at: u64, len: u64) -> Result<()> {
        let dst = (self.phys_base + disk_at) as usize;
        // SAFETY: `[dst..dst+len]` is host-page aligned inside our exclusive DAX window.
        let rc = unsafe {
            libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if rc == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap(MAP_ANON, {len}) at disk {disk_at:#x}"));
        }
        Ok(())
    }

    /// Privatizes previously pinned arena host pages into anonymous RW mappings until
    /// `pins.len() <= target_len`, releasing their slab `PlacedGuard`s immediately without ever
    /// installing `PROT_NONE` or clearing `state_table` inside V8's fault callback (review 686
    /// #4308, review 689 #4317). Every page V8 may have already validated for a multi-page access
    /// (`memory.copy` / unaligned load) remains mapped RW with identical contents and state.
    fn evict_pinned_pages(&self, pins: &mut PinTable, target_len: usize, exclude: Range<u64>) {
        if self.is_shared || pins.len() <= target_len {
            return;
        }
        let host_ps = self.host_ps;
        let sub_pages = host_ps / DAX_PAGE_SIZE;
        let mut deferred = Vec::new();
        let mut scratch = vec![0u8; host_ps as usize];

        while pins.len() > target_len {
            let Some(victim_hp) = pins.pop_oldest() else {
                break;
            };
            if victim_hp >= exclude.start && victim_hp < exclude.end {
                deferred.push(victim_hp);
                continue;
            }

            let mut any_mapped = false;
            for i in 0..sub_pages {
                if let Some(pfn) = self.dirty.pfn(victim_hp + i * DAX_PAGE_SIZE)
                    && self.dirty.state_table[pfn].load(Ordering::Acquire) != 0
                {
                    any_mapped = true;
                    break;
                }
            }
            if !any_mapped {
                pins.remove(victim_hp);
                continue;
            }

            let dst = (self.phys_base + victim_hp) as usize;
            // SAFETY: `victim_hp` is currently mapped RW inside our exclusive DAX window.
            unsafe {
                ptr::copy_nonoverlapping(
                    self.base_ptr.add(dst),
                    scratch.as_mut_ptr(),
                    host_ps as usize,
                );
            }
            // SAFETY: Replacing file-backed MAP_PRIVATE mapping with an anonymous RW page at the
            // same fixed address on a single-threaded non-shared Wasm memory keeps all bytes and
            // `state_table` entries intact while releasing the slab arena pin.
            let mapped = unsafe {
                libc::mmap(
                    self.base_ptr.add(dst).cast::<c_void>(),
                    host_ps as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if mapped != libc::MAP_FAILED {
                // SAFETY: Newly mapped anonymous RW page of `host_ps` bytes.
                unsafe {
                    ptr::copy_nonoverlapping(
                        scratch.as_ptr(),
                        self.base_ptr.add(dst),
                        host_ps as usize,
                    );
                }
                pins.remove(victim_hp);
            } else {
                deferred.push(victim_hp);
            }
        }

        for hp in deferred {
            pins.requeue(hp);
        }
    }

    fn try_map_arena_extent(
        &self,
        pins: &mut PinTable,
        extent: extent_device::ExtentId,
        ext_off: u64,
        disk_at: u64,
        len: u64,
        fault_chunk: Range<u64>,
    ) -> Result<bool> {
        if pins.len() >= self.max_pinned_host_pages {
            if self.is_shared {
                return Ok(false);
            }
            let target = (self.max_pinned_host_pages * 3) / 4;
            self.evict_pinned_pages(pins, target, fault_chunk.clone());
        }

        let host_ps = self.host_ps;
        // Synchronous V8 fault on a VM thread outside the simulation.
        let (cached, within) = self
            .daemon
            .block_on(async {
                match &self.image {
                    Image::Live(embedded) => {
                        embedded.open_cell().extent_for_list(extent, ext_off, len).await
                    }
                    Image::Named(reader) => reader.extent_for_list(extent, ext_off, len).await,
                }
            })
            .map_err(|errno| anyhow::anyhow!("extent_for_list({extent:?}): {errno}"))?;
        if within != len {
            return Ok(false);
        }

        let pages = ext_off / host_ps..(ext_off + len) / host_ps;
        // Real host V8 DAX fault callback, outside the simulation.
        let placements = match self.daemon.block_on(cached.place_pinned(pages.clone())) {
            Ok(p) => p,
            Err(errno) => {
                // Release our own arena pins (privatizing in place) and retry once; if the shared
                // arena is still under pressure, fall back to anonymous `blocks.read` instead of
                // failing the guest (review 686 #4308, review 689 #4317). Real host V8 DAX fault
                // callback, outside the simulation.
                self.evict_pinned_pages(pins, 0, fault_chunk);
                match self.daemon.block_on(cached.place_pinned(pages.clone())) {
                    Ok(p) => p,
                    Err(retry_errno) => {
                        log::debug!(
                            "cladefsd: DAX place_pinned({extent:?}, {pages:?}) failed \
                             ({errno}, retry {retry_errno}); falling back to anonymous read copy"
                        );
                        return Ok(false);
                    }
                }
            }
        };
        let guard = Arc::new(PlacedGuard { cached: cached.clone(), pages: pages.clone() });

        let mut fetches = Vec::new();
        let mut page = pages.start;
        while page < pages.end {
            let step = cached.brought_in_with(page);
            fetches.push(cached.clone().bring_in(page));
            page = page.saturating_add(step);
        }
        if !fetches.is_empty() {
            // Real host V8 DAX fault callback, outside the simulation.
            self.daemon
                .block_on(futures::future::try_join_all(fetches))
                .map_err(|errno| anyhow::anyhow!("bring_in({extent:?}): {errno}"))?;
        }

        let mut pieces = Vec::with_capacity(placements.len());
        let mut covered = 0u64;
        for placement in placements {
            let part_start = placement.pages.start * host_ps;
            let part_end = placement.pages.end * host_ps;
            let from = part_start.max(ext_off);
            let to = part_end.min(ext_off + len);
            if from >= to {
                continue;
            }
            let file_off = placement.at.offset + (from - part_start);
            let piece_disk_at = disk_at + (from - ext_off);
            let piece_len = to - from;
            if !file_off.is_multiple_of(host_ps) || !piece_len.is_multiple_of(host_ps) {
                return Ok(false);
            }
            let Some(arena_fd) = self.daemon.host.slabs().arena_fd(placement.at.arena) else {
                return Ok(false);
            };
            pieces.push((arena_fd, file_off, piece_disk_at, piece_len));
            covered += piece_len;
        }
        if covered != len {
            return Ok(false);
        }

        for (arena_fd, file_off, piece_disk_at, piece_len) in pieces {
            let dst = (self.phys_base + piece_disk_at) as usize;
            // SAFETY: `arena_fd` holds the pinned slab pages and `[dst..dst+piece_len]` is inside
            // our exclusive DAX reservation. `MAP_PRIVATE` isolates guest writes via host CoW.
            let mapped = unsafe {
                libc::mmap(
                    self.base_ptr.add(dst).cast::<c_void>(),
                    piece_len as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    arena_fd.as_raw_fd(),
                    file_off as libc::off_t,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("mmap(arena, {piece_len}) at disk {piece_disk_at:#x}")
                });
            }
        }

        for hp in (disk_at..disk_at + len).step_by(host_ps as usize) {
            pins.insert(hp, Arc::clone(&guard));
        }
        Ok(true)
    }

    fn populate_read_copy_host_page(&self, disk_hp: u64) -> Result<()> {
        let host_ps = self.host_ps;
        self.map_anon_zero(disk_hp, host_ps)?;
        let read_len = host_ps.min(self.disk_size.saturating_sub(disk_hp)) as usize;
        if read_len > 0 {
            let mut tmp = vec![0u8; read_len];
            let got = self
                .blocks
                .read(disk_hp, &mut tmp)
                .with_context(|| format!("blocks.read({disk_hp:#x}, {read_len})"))?;
            let dst = (self.phys_base + disk_hp) as usize;
            // SAFETY: `map_anon_zero` just mapped `[dst..dst+host_ps]` RW.
            unsafe {
                ptr::copy_nonoverlapping(tmp.as_ptr(), self.base_ptr.add(dst), got);
            }
        }
        self.pins.lock().unwrap_or_else(|e| e.into_inner()).remove(disk_hp);
        self.set_host_page_clean(disk_hp);
        Ok(())
    }
}

fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

unsafe extern "C" fn on_dax_fault(
    ctx: *mut c_void,
    dax_offset: u64,
    _access_size: u32,
    _is_write: bool,
) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: `ctx` is a valid `&InProcessDaxState` live until `mem.detach_dax()` completes.
    let state = unsafe { &*ctx.cast::<InProcessDaxState>() };
    // Never unwind across `extern "C"` into V8 (review 686 #4310).
    match catch_unwind(AssertUnwindSafe(|| state.handle_fault(dax_offset))) {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let msg = format!("DAX demand fault failed at {dax_offset:#x}: {err:#}");
            log::error!("cladefsd: {msg}");
            state.dirty.fault_failed(msg);
        }
        Err(payload) => {
            let detail = format_panic_payload(payload.as_ref());
            let msg = format!("panic in DAX demand fault at {dax_offset:#x}: {detail}");
            log::error!("cladefsd: {msg}");
            // Contain a second panic during FFI cleanup.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                state.dirty.fault_failed(msg);
            }));
        }
    }
}

unsafe extern "C" fn munmap_deleter(data: *mut c_void, length: usize, deleter_data: *mut c_void) {
    let total = if !deleter_data.is_null() { deleter_data as usize } else { length };
    if !data.is_null() && total > 0 {
        // SAFETY: `data` and `total` were produced by `mmap` in `create_memory`.
        unsafe {
            libc::munmap(data, total);
        }
    }
}

/// In-process `cladefsd` DAX device for `unkernel_host` (no Unix socket, no Node/N-API).
pub(crate) struct InProcessDaxDisk {
    protocol: Protocol,
    daemon: Arc<Daemon>,
    image: Option<Image>,
    blocks: Option<Arc<BlockDevice>>,
    disk_size: u64,
    window_len: u64,
    phys_base: u64,
    read_only: bool,
    host_ps: u64,
    state: Option<Arc<InProcessDaxState>>,
}

impl InProcessDaxDisk {
    #[cfg(test)]
    pub(super) fn test_blocks(&self) -> &BlockDevice {
        self.blocks.as_deref().unwrap()
    }

    /// Opens `cell` directly inside `daemon` as a `Kind::Disk` `BlockDevice`
    /// ready to attach to an in-process `unkernel_host::UnkernelVm`.
    pub(crate) fn open(
        daemon: &Arc<Daemon>,
        cell: CellId,
        protocol: Protocol,
        read_only: bool,
        version: Option<Arc<cladefs_core::read_only::VersionReader>>,
    ) -> Result<Self, Errno> {
        let host_ps = slabs::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
        let how = crate::disk_image::Opening {
            read_only,
            window: u64::MAX,
            unit: host_ps,
            max_cached_nodes: None,
        };
        let (image, blocks, disk_size) = if let Some(reader) = version {
            if !read_only || reader.cell() != cell || reader.kind() != local_cell::Kind::Disk {
                return Err(Errno::EACCES);
            }
            let open = || -> anyhow::Result<_> {
                let device = cladefs_fs::VersionDevice::new(reader.clone(), true)?;
                let blocks = BlockDevice::open_read_only(
                    extent_device::DeviceHolder::new(device),
                    block_device::Options {
                        max_extent_blocks: crate::disk_image::MAX_EXTENT_BLOCKS,
                    },
                )?;
                let size = blocks.size()?;
                Ok((blocks, size))
            };
            let (blocks, size) =
                open().map_err(|err| crate::disk_image::errno_of(&err, format_args!("{cell}")))?;
            if size == 0 {
                return Err(Errno::EROFS);
            }
            (Image::Named(reader), blocks, size)
        } else {
            // Real host in-process unkernel export runs on a blocking worker, outside the simulation.
            // Its guest's DAX faults read through the extent cache: its prediction read into memory
            // ahead of them (board 16958, review 1007).
            let embedded = daemon.block_on(daemon.open_embedded_image(cell, false))?;
            if embedded.id() != cell {
                log::error!("cladefsd: {cell}'s directory keeps cell {}: refused", embedded.id());
                return Err(Errno::EACCES);
            }
            let device = embedded.device().map_err(|err| {
                log::error!("cladefsd: opening {cell} as a device: {err:#}");
                Errno::EIO
            })?;
            let (blocks, disk_size) = crate::disk_image::open(embedded.open_cell(), device, how)
                .map_err(|err| crate::disk_image::errno_of(&err, format_args!("{cell}")))?;
            (Image::Live(embedded), blocks, disk_size)
        };
        if !how.fits(disk_size) {
            log::warn!(
                "cladefsd: {cell}'s image of {disk_size} bytes is no whole number of {host_ps}"
            );
            return Err(Errno::EINVAL);
        }
        let window_len =
            unkernel_host::dax::align_up(disk_size, DAX_SUBSECTION_SIZE).max(DAX_SECTION_SIZE);
        Ok(Self {
            protocol,
            daemon: Arc::clone(daemon),
            image: Some(image),
            blocks: Some(blocks),
            disk_size,
            window_len,
            phys_base: DAX_DEFAULT_BASE,
            read_only,
            host_ps,
            state: None,
        })
    }

    fn prepare(
        &self,
        span: v8_wasm::MemorySpan,
        layout: DaxMemoryLayout,
    ) -> Result<Arc<InProcessDaxState>> {
        let image = self.image.as_ref().context("DAX disk already closed")?;
        let blocks = self.blocks.as_ref().context("DAX disk already closed")?;
        if !self.read_only {
            blocks.flush().context("flushing buffered BlockDevice writes before DAX attach")?;
        }

        ensure!(
            !span.data.is_null()
                && (span.byte_length as u64) >= layout.ram_bytes
                && (span.byte_capacity as u64) >= layout.total_bytes,
            "DAX backing span too small (byte_length={}, byte_capacity={}, ram_bytes={}, total_bytes={})",
            span.byte_length,
            span.byte_capacity,
            layout.ram_bytes,
            layout.total_bytes
        );
        let dirty = DirtyPages::new(layout, self.disk_size, 0, span.is_shared)?;
        let max_pinned_host_pages = (MAX_PINNED_BYTES / self.host_ps).max(16) as usize;
        let state = Arc::new(InProcessDaxState {
            daemon: Arc::clone(&self.daemon),
            blocks: Arc::clone(blocks),
            base_ptr: span.data,
            ram_limit: layout.ram_limit,
            phys_base: layout.phys_base,
            disk_size: self.disk_size,
            host_ps: self.host_ps,
            is_shared: span.is_shared,
            max_pinned_host_pages,
            dirty,
            pins: Mutex::new(PinTable::default()),
            fault_lock: Mutex::default(),
            image: image.clone(),
        });

        Ok(state)
    }

    fn close_with(
        &mut self,
        report: &impl DirtyReport,
        commit_dirty: bool,
        detach: impl FnOnce(),
    ) -> Result<()> {
        let commit_res = match &self.state {
            Some(state) if commit_dirty && !self.read_only => state.commit(report),
            _ => Ok(()),
        };
        detach();
        // Release the pins and BlockDevice before closing the live cell or
        // releasing the named version's reference.
        self.state = None;
        self.blocks = None;
        self.image = None;
        commit_res
    }
}

impl DaxDevice for InProcessDaxDisk {
    fn window_len(&self) -> u64 {
        self.window_len
    }

    fn disk_size(&self) -> u64 {
        self.disk_size
    }

    fn page_size(&self) -> u32 {
        self.host_ps as u32
    }

    fn phys_base(&self) -> Option<u64> {
        Some(self.phys_base)
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn create_memory(
        &mut self,
        iso: &Isolate,
        ram_bytes: u64,
        total_bytes: u64,
        shared: bool,
    ) -> Result<Option<WasmMemory>> {
        let total = total_bytes as usize;
        let ram = ram_bytes as usize;
        // SAFETY: Anonymous private PROT_NONE reservation, then RW for guest RAM prefix.
        let base = unsafe {
            let ptr = libc::mmap(
                ptr::null_mut(),
                total,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if ptr == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("mmap(PROT_NONE, {total}) failed"));
            }
            if ram > 0 && libc::mprotect(ptr, ram, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                let err = std::io::Error::last_os_error();
                libc::munmap(ptr, total);
                return Err(err).with_context(|| format!("mprotect(RW, {ram}) failed"));
            }
            ptr
        };

        // SAFETY: Ownership of `base` (`total` bytes) transfers to V8 with `munmap_deleter`.
        // Expose only the mapped RW RAM prefix (`ram`) as `byte_length` (while `max_byte_length =
        // total` reserves the full DAX address space) so both V8's RAM fast path and host
        // `RamSlice` views are strictly confined to `[0, ram)` and can never fault on the
        // `PROT_NONE` hole `[ram, phys_base)`.
        let mem = unsafe {
            iso.new_external_memory64(
                base,
                ram,
                total,
                shared,
                Some(munmap_deleter),
                total as *mut c_void,
            )
            .map_err(|err| {
                libc::munmap(base, total);
                anyhow::anyhow!("new_external_memory64: {err}")
            })?
        };
        Ok(Some(mem))
    }

    fn attach_memory(&mut self, mem: &WasmMemory, layout: DaxMemoryLayout) -> Result<()> {
        let state = self.prepare(mem.span(), layout)?;
        let opts = state.dirty.options(
            Some(on_dax_fault),
            Arc::as_ptr(&state).cast_mut().cast(),
            self.read_only,
        );
        // SAFETY: `state` is stored in `self.state` and kept alive until after `mem.detach_dax()`.
        unsafe {
            mem.attach_dax(&opts).context("WasmMemory::attach_dax")?;
        }
        self.state = Some(state);
        Ok(())
    }

    fn commit(&mut self, mem: &WasmMemory, disk_size: u64) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        ensure!(disk_size == state.disk_size, "DAX commit size changed");
        let barrier = match self.protocol {
            Protocol::Nfs4 => Barrier::NfsWrite,
            Protocol::NineP => Barrier::Upload,
        };
        state.commit_barrier(mem, barrier)
    }

    fn unmap(&mut self, mem: &WasmMemory, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(anyhow::Error::new(Errno::EROFS));
        }
        if len == 0 {
            return Ok(());
        }
        ensure!(
            offset.is_multiple_of(DAX_PAGE_SIZE) && len.is_multiple_of(DAX_PAGE_SIZE),
            "unmap range @{offset:#x}+{len:#x} must be {DAX_PAGE_SIZE}-byte aligned"
        );
        let Some(state) = &self.state else {
            return Ok(());
        };
        state.unmap_range(offset, len, || mem.quiesce_dax())
    }

    fn detach_and_close(&mut self, mem: &WasmMemory, commit_dirty: bool) -> Result<()> {
        self.close_with(mem, commit_dirty, || mem.detach_dax())
    }
}

#[cfg(test)]
mod scenarios {
    use super::{InProcessDaxDisk as Disk, InProcessDaxState as State};
    include!("../../unkernel_host/test_support/dirty.rs");
}

#[test]
fn dirty_commit_scenarios() {
    crate::tests::host();
    let daemon = Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    daemon.configure_disks(&[dir.path().join("disk")]).unwrap();
    let tenant = 7;
    let dirs = daemon.disk_pool().unwrap().ensure_tenant_dirs(tenant).unwrap();
    let _grant = crate::server::Tenant::new_many_on(daemon, tenant, &dirs).unwrap();
    let cell = daemon
        .block_on(daemon.create_embedded(tenant, scenarios::SIZE, crate::embedded::Kind::Disk))
        .unwrap();
    let id = cell.id();
    drop(cell);
    let disk = InProcessDaxDisk::open(daemon, id, Protocol::Nfs4, false, None).unwrap();
    scenarios::run(disk, |state| {
        assert!(!state.pins.lock().unwrap().map.is_empty());
        // A real storage refusal, with no test rollback between attempts.
        let offset = 4 << 20;
        scenarios::write(state, offset, 89);
        let dirty = scenarios::Report::new(&state.dirty, &[offset], false);
        crate::disk::set_limit(Some(tenant), Some(0)).unwrap();
        let error = state.commit_barrier(&dirty, Barrier::NfsWrite).unwrap_err();
        crate::disk::set_limit(Some(tenant), None).unwrap();
        dirty.resumed();
        assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::ENOSPC), "{error:#}");
        let empty = scenarios::Report::new(&state.dirty, &[], false);
        state.commit_barrier(&empty, Barrier::NfsWrite).unwrap();
        state.blocks.abort_staged().unwrap();
        scenarios::check(state, offset, 89);
    });
}
