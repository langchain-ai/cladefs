// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust zero-copy shared-arena DAX engine for patched Node/V8 `memory64`.

use crate::daemon::DiskBackend;
use crate::dax_ffi::NodeWasmDaxOptions;
use anyhow::{Context, Result, ensure};
use block_device::Contents;
use cladefs_core::cache::CachedExtent;
use cladefs_core::dax::{Anew, Private, Source as _};
use cladefs_core::pages::{ArenaId, PhysLocation};
use cladefs_core::{MappingContents, WindowMapping, slabs};
use cladefs_wire::CustomStage;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::ops::Range;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};

/// V8 DAX state-table granularity (4 KiB).
pub const DAX_PAGE_SIZE: u64 = 4096;

/// WebAssembly linear memory page size (64 KiB).
pub const WASM_PAGE_SIZE: u64 = 65536;

/// Initial demand-fault coalescing chunk size (64 KiB).
const FAULT_CHUNK_BYTES: u64 = 64 * 1024;

/// Maximum adaptive sequential demand-fault prefetch window (2 MiB).
const MAX_FAULT_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// Tracks the actual RW `ram_bytes` prefix bound to each external `memory64` backing store
/// created by [`reserve_external_memory64`], keyed by base address, until
/// [`external_memory_deleter`] unmaps it.
static EXTERNAL_MEMORY_RAM_LIMITS: LazyLock<Mutex<HashMap<usize, u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Tracks backing-store base pointers that currently have an active [`DaxAttachment`], preventing
/// two attachments from competing over the same `WebAssembly.Memory` backing store.
static ATTACHED_BACKING_PTRS: LazyLock<Mutex<HashSet<usize>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Returns the registered RW `ram_bytes` prefix for an external `memory64` backing pointer
/// allocated by [`reserve_external_memory64`], if tracked.
pub fn registered_external_memory_ram_limit(base_ptr: *const u8) -> Option<u64> {
    if base_ptr.is_null() {
        return None;
    }
    EXTERNAL_MEMORY_RAM_LIMITS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(base_ptr as usize))
        .copied()
}

/// Reserves `[0, total_bytes)` with `PROT_NONE`, then makes `[0, ram_bytes)` writable (`RW`).
///
/// The caller owns the returned mapping until it is transferred to V8 via
/// `node_wasm_dax_create_external_memory64(..., external_memory_deleter, total_bytes)`.
pub fn reserve_external_memory64(ram_bytes: usize, total_bytes: usize) -> Result<*mut u8> {
    ensure!(
        total_bytes > 0 && total_bytes.is_multiple_of(WASM_PAGE_SIZE as usize),
        "totalBytes ({total_bytes}) must be a positive multiple of {WASM_PAGE_SIZE}"
    );
    ensure!(
        ram_bytes <= total_bytes,
        "ramBytes ({ram_bytes}) must not exceed totalBytes ({total_bytes})"
    );
    let host_ps = slabs::page_size() as usize;
    ensure!(
        ram_bytes.is_multiple_of(host_ps),
        "ramBytes ({ram_bytes}) must be a multiple of host page size ({host_ps})"
    );

    // SAFETY: Anonymous private reservation of `total_bytes` with `PROT_NONE`.
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            total_bytes,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("mmap(PROT_NONE, {total_bytes}) failed"));
    }

    if ram_bytes > 0 {
        // SAFETY: `[base, base + ram_bytes)` is a page-aligned prefix of the reservation above.
        if unsafe { libc::mprotect(base, ram_bytes, libc::PROT_READ | libc::PROT_WRITE) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Releasing the reservation we just created after `mprotect` failed.
            unsafe {
                libc::munmap(base, total_bytes);
            }
            return Err(err)
                .with_context(|| format!("mprotect(RW, {ram_bytes}) failed on external memory64"));
        }
    }

    EXTERNAL_MEMORY_RAM_LIMITS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(base as usize, ram_bytes as u64);

    Ok(base.cast::<u8>())
}

/// Deleter callback passed to `node_wasm_dax_create_external_memory64`; `munmap`s the reserved
/// address range when V8 garbage-collects the `WebAssembly.Memory` backing store.
///
/// # Safety
/// `data` and `deleter_data` (or `length`) must describe a live `mmap` allocation created by
/// [`reserve_external_memory64`] that is no longer referenced by any caller or V8 instance.
pub unsafe extern "C" fn external_memory_deleter(
    data: *mut c_void,
    length: usize,
    deleter_data: *mut c_void,
) {
    let total = if !deleter_data.is_null() { deleter_data as usize } else { length };
    if !data.is_null() && total > 0 {
        EXTERNAL_MEMORY_RAM_LIMITS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(data as usize));
        // SAFETY: `data` and `total` were produced by `reserve_external_memory64` via `mmap`.
        unsafe {
            libc::munmap(data, total);
        }
    }
}

/// RAII pin holding a `CachedExtent`'s placed arena slabs while mapped into the DAX window.
struct PlacedGuard {
    cached: Arc<CachedExtent>,
    pages: Range<u64>,
}

impl Drop for PlacedGuard {
    fn drop(&mut self) {
        self.cached.unplace_pinned(self.pages.clone());
    }
}

/// Snapshot of DAX demand-paging, zero-copy arena mmap, commit, reclaim, and eviction counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DaxStatsSnapshot {
    pub arena_mmap_pages: u64,
    pub read_copy_pages: u64,
    pub zero_pages: u64,
    pub missing_faults: u64,
    pub dirty_pages_committed: u64,
    pub commits: u64,
    pub reclaimed_pages: u64,
    pub evicted_pages: u64,
    pub pinned_host_pages: u64,
    pub host_page_size: u64,
    pub external_daemon: bool,
    pub arena_inos: Vec<u64>,
}

#[derive(Default)]
struct V8StageState {
    /// Host pages currently backed by `cladefsd`'s shared arena FD, keyed by
    /// `hp_idx = window_offset / host_ps`.
    mapped_hps: HashMap<u64, PhysLocation>,
    /// Host pages holding private anonymous/COW bytes (or pending write COW), keyed by
    /// `hp_idx`. Never overwritten by `STAGE_MAP` / `STAGE_REMAP(Private::Keep)` until explicitly
    /// ended (`Private::End`, reclaim, or unmap).
    private_hps: HashSet<u64>,
    /// Host pages whose clean arena mappings were COW-broken onto private anonymous memory by
    /// `STAGE_UNMAP(Private::Keep)` with all sub-page states set to `0`, queued for `PROT_NONE`
    /// reclamation once readers have drained.
    evicted_private_hps: HashSet<u64>,
    /// Host pages currently in Phase 2 of `reclaim_with_quiesce` / `unmap_with_quiesce` (their
    /// `state_table` entries were set to `0` while peer V8 readers are draining), refcounted so
    /// overlapping quiesce calls do not prematurely clear each other's protection. `STAGE_UNMAP`
    /// MUST NOT install `PROT_NONE` on any page in this map until quiescence completes (#2803,
    /// board 16025).
    quiescing_hps: HashMap<u64, usize>,
    /// True while `commit_with_snapshot_and_quiesce` is running `begin_commit_fn` through marking
    /// rearmed dirty host pages private, preventing `STAGE_UNMAP(Private::Keep)` from flipping a
    /// newly rearmed clean page to `state == 0` before its bytes are snapshotted (#2802).
    committing: bool,
    released: bool,
}

/// Forces a physical OS copy-on-write break away from `arena_fd` on a host-page-aligned window
/// page without ever unmapping it underneath an in-flight Wasm load or clobbering concurrent
/// writes. Propagates any `mprotect` failure so `cladefsd` never receives `Made::Ack` for an
/// unrevoked arena mapping.
fn force_cow_break(dest: *mut u8, host_ps: u64, read_only: bool) -> std::io::Result<()> {
    if read_only {
        // SAFETY: Temporarily enable write to trigger OS COW break, then immediately restore
        // `PROT_READ` while keeping readability intact.
        unsafe {
            if libc::mprotect(
                dest.cast::<c_void>(),
                host_ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            (*dest.cast::<AtomicU64>()).fetch_or(0, Ordering::SeqCst);
            if libc::mprotect(dest.cast::<c_void>(), host_ps as usize, libc::PROT_READ) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    } else {
        // SAFETY: `dest` is host-page-aligned (8-byte aligned) and mapped
        // `PROT_READ | PROT_WRITE | MAP_PRIVATE` inside our window.
        unsafe {
            (*dest.cast::<AtomicU64>()).fetch_or(0, Ordering::SeqCst);
        }
    }
    Ok(())
}

/// Cross-platform [`CustomStage`] bridging `cladefsd`'s `STAGE_MAP` / `STAGE_REMAP` /
/// `STAGE_UNMAP` messages directly into a V8 `memory64` DAX window.
///
/// Lock ordering rule: `state` is a strictly leaf lock. It MUST NEVER lock `DaxAttachment::inner`
/// and MUST NEVER be held across blocking IPC (`client.*`), preventing any deadlock with
/// `CellClient`'s receiver thread.
pub(crate) struct V8CustomStage {
    att: Weak<DaxAttachment>,
    arenas: HashMap<ArenaId, OwnedFd>,
    window_len: u64,
    host_ps: u64,
    read_only: bool,
    state: Mutex<V8StageState>,
    evicted_pages: AtomicU64,
}

impl V8CustomStage {
    fn new(
        att: Weak<DaxAttachment>,
        arenas: HashMap<ArenaId, OwnedFd>,
        window_len: u64,
        host_ps: u64,
        read_only: bool,
    ) -> Self {
        Self {
            att,
            arenas,
            window_len,
            host_ps,
            read_only,
            state: Mutex::new(V8StageState::default()),
            evicted_pages: AtomicU64::new(0),
        }
    }

    fn mapped_mask(&self, disk_off: u64, count_hp: usize) -> Vec<bool> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.released {
            return vec![false; count_hp];
        }
        let first_hp = disk_off / self.host_ps;
        (0..count_hp).map(|i| state.mapped_hps.contains_key(&(first_hp + i as u64))).collect()
    }

    fn mapped_phys(&self, disk_off: u64) -> Option<PhysLocation> {
        let hp_idx = disk_off / self.host_ps;
        self.state.lock().unwrap_or_else(|e| e.into_inner()).mapped_hps.get(&hp_idx).copied()
    }

    fn mark_private_range(&self, disk_off: u64, len: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let first_hp = disk_off / self.host_ps;
        let hp_count = len.div_ceil(self.host_ps);
        for hp_idx in first_hp..first_hp + hp_count {
            state.mapped_hps.remove(&hp_idx);
            state.evicted_private_hps.remove(&hp_idx);
            state.private_hps.insert(hp_idx);
        }
    }

    fn clear_private_range(&self, disk_off: u64, len: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let first_hp = disk_off / self.host_ps;
        let hp_count = len / self.host_ps;
        for hp_idx in first_hp..first_hp + hp_count {
            state.mapped_hps.remove(&hp_idx);
            state.private_hps.remove(&hp_idx);
            state.evicted_private_hps.remove(&hp_idx);
        }
    }

    fn clear_private_ranges(&self, ranges: impl Iterator<Item = (u64, u64)>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (disk_off, len) in ranges {
            let first_hp = disk_off / self.host_ps;
            let hp_count = len / self.host_ps;
            for hp_idx in first_hp..first_hp + hp_count {
                state.mapped_hps.remove(&hp_idx);
                state.private_hps.remove(&hp_idx);
                state.evicted_private_hps.remove(&hp_idx);
            }
        }
    }

    fn mark_private_hp(&self, hp_idx: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.private_hps.insert(hp_idx);
    }

    fn set_committing(&self, active: bool) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).committing = active;
    }

    fn add_quiescing_hps_locked(state: &mut V8StageState, hps: impl IntoIterator<Item = u64>) {
        for hp_idx in hps {
            *state.quiescing_hps.entry(hp_idx).or_insert(0) += 1;
        }
    }

    fn remove_quiescing_hps(&self, hps: impl IntoIterator<Item = u64>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for hp_idx in hps {
            if let std::collections::hash_map::Entry::Occupied(mut entry) =
                state.quiescing_hps.entry(hp_idx)
            {
                if *entry.get() <= 1 {
                    entry.remove();
                } else {
                    *entry.get_mut() -= 1;
                }
            }
        }
    }

    fn evicted_private_hps_len(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).evicted_private_hps.len() as u64
    }

    fn host_page_has_dirty_subpage(&self, att: &DaxAttachment, hp: u64) -> bool {
        let sub_pages = self.host_ps / DAX_PAGE_SIZE;
        for sub in 0..sub_pages {
            let pfn = att.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
            if pfn < att.state_table.len() && att.state_table[pfn].load(Ordering::Acquire) == 2 {
                return true;
            }
        }
        false
    }

    fn map_locked(
        &self,
        att: &DaxAttachment,
        state: &mut V8StageState,
        offset: u64,
        phys: PhysLocation,
        len: u64,
    ) -> std::io::Result<()> {
        if state.released || len == 0 {
            return Ok(());
        }
        let host_ps = self.host_ps;
        if !att.window_aligned_to_host_page()
            || !offset.is_multiple_of(host_ps)
            || !phys.offset.is_multiple_of(host_ps)
            || !len.is_multiple_of(host_ps)
        {
            return Ok(());
        }
        let Some(end) = offset.checked_add(len) else {
            return Ok(());
        };
        if end > self.window_len {
            return Ok(());
        }
        let Some(arena_fd) = self.arenas.get(&phys.arena) else {
            log::warn!("cladefs_node_dax: STAGE_MAP for unknown arena {:?}", phys.arena);
            return Ok(());
        };
        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };

        // Map only host pages NOT owned by private COW/dirty state so `Private::Keep` remaps
        // never overwrite uncommitted guest writes with arena bytes.
        let hp_count = len / host_ps;
        let mut run_start_i: Option<u64> = None;
        for i in 0..=hp_count {
            let eligible = if i < hp_count {
                let hp = offset + i * host_ps;
                let hp_idx = hp / host_ps;
                !state.private_hps.contains(&hp_idx) && !self.host_page_has_dirty_subpage(att, hp)
            } else {
                false
            };
            match (run_start_i, eligible) {
                (None, true) => run_start_i = Some(i),
                (Some(start_i), false) => {
                    let run_off = offset + start_i * host_ps;
                    let run_phys = phys.offset + start_i * host_ps;
                    let run_len = (i - start_i) * host_ps;
                    let dest = att
                        .window_ptr(run_off)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    // SAFETY: `dest` is host-page-aligned inside our reserved external
                    // `memory64` window, `run_len` lies within `[phys_base, phys_base +
                    // window_len)`, `arena_fd` is open in `self.arenas`, and `run_phys` is
                    // host-page-aligned.
                    let mapped = unsafe {
                        libc::mmap(
                            dest.cast::<c_void>(),
                            run_len as usize,
                            prot,
                            libc::MAP_PRIVATE | libc::MAP_FIXED,
                            arena_fd.as_raw_fd(),
                            run_phys as libc::off_t,
                        )
                    };
                    if mapped == libc::MAP_FAILED {
                        let err = std::io::Error::last_os_error();
                        log::error!(
                            "cladefs_node_dax: STAGE_MAP mmap(off={run_off:#x}, phys={:?}, len={run_len:#x}) failed: {err}",
                            phys
                        );
                        return Err(err);
                    }
                    let first_hp = run_off / host_ps;
                    for j in 0..(i - start_i) {
                        let hp_idx = first_hp + j;
                        state.evicted_private_hps.remove(&hp_idx);
                        state.mapped_hps.insert(
                            hp_idx,
                            PhysLocation { arena: phys.arena, offset: run_phys + j * host_ps },
                        );
                    }
                    run_start_i = None;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn unmap_locked(
        &self,
        att: &DaxAttachment,
        state: &mut V8StageState,
        offset: u64,
        len: u64,
        private: Private,
    ) -> std::io::Result<()> {
        if state.released || len == 0 || !att.window_aligned_to_host_page() {
            return Ok(());
        }
        let host_ps = self.host_ps;
        let sub_pages = (host_ps / DAX_PAGE_SIZE) as usize;
        let start = (offset / host_ps) * host_ps;
        let end = offset.saturating_add(len).min(self.window_len);
        let aligned_end = (end / host_ps) * host_ps;

        let mut hp = start;
        let mut flipped = vec![false; sub_pages];
        while hp < aligned_end {
            let hp_idx = hp / host_ps;
            match private {
                Private::Keep => {
                    if state.private_hps.contains(&hp_idx) {
                        // A host page marked private on write-fault or pre-commit may still be
                        // physically backed by `arena_fd` until the first OS store breaks COW:
                        // always force physical COW detachment before clearing `mapped_hps` and
                        // sending `Made::Ack`.
                        if state.mapped_hps.contains_key(&hp_idx) {
                            let dest = att
                                .window_ptr(hp)
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            force_cow_break(dest, host_ps, self.read_only)?;
                            state.mapped_hps.remove(&hp_idx);
                        }
                        hp += host_ps;
                        continue;
                    }
                    if state.committing {
                        // Commit is between `begin_commit_fn` (2 -> 1) and marking rearmed dirty
                        // pages private (#2802). Preserve `state_table` for any live page (`>= 1`)
                        // while still forcing physical COW detachment away from `arena_fd` so
                        // `cladefsd` can reclaim its arena slot without causing commit to drop the
                        // rearmed page.
                        let any_live = (0..sub_pages).any(|sub| {
                            let pfn = att.disk_to_pfn(hp + (sub as u64) * DAX_PAGE_SIZE);
                            pfn < att.state_table.len()
                                && att.state_table[pfn].load(Ordering::Acquire) != 0
                        });
                        if any_live {
                            if state.mapped_hps.contains_key(&hp_idx) {
                                let dest = att
                                    .window_ptr(hp)
                                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                                force_cow_break(dest, host_ps, self.read_only)?;
                                state.mapped_hps.remove(&hp_idx);
                            }
                            state.private_hps.insert(hp_idx);
                            hp += host_ps;
                            continue;
                        }
                    }
                    flipped.fill(false);
                    let mut has_dirty = false;
                    let mut any_flipped = false;
                    for (sub, slot) in flipped.iter_mut().enumerate() {
                        let pfn = att.disk_to_pfn(hp + (sub as u64) * DAX_PAGE_SIZE);
                        if pfn >= att.state_table.len() {
                            continue;
                        }
                        let st = att.state_table[pfn].load(Ordering::Acquire);
                        if st == 2 {
                            has_dirty = true;
                            break;
                        }
                        if st == 1 {
                            if att.state_table[pfn]
                                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                            {
                                *slot = true;
                                any_flipped = true;
                            } else {
                                // Concurrent writer promoted 1 -> 2; keep this dirty COW host page.
                                has_dirty = true;
                                break;
                            }
                        }
                    }
                    if has_dirty {
                        for (sub, &was_flipped) in flipped.iter().enumerate() {
                            if was_flipped {
                                let pfn = att.disk_to_pfn(hp + (sub as u64) * DAX_PAGE_SIZE);
                                att.state_table[pfn].store(1, Ordering::Release);
                            }
                        }
                        // Dirty state may be published before the Wasm store executes; force
                        // physical COW detachment away from `arena_fd` before removing accounting.
                        if state.mapped_hps.contains_key(&hp_idx) {
                            let dest = att
                                .window_ptr(hp)
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            force_cow_break(dest, host_ps, self.read_only)?;
                            state.mapped_hps.remove(&hp_idx);
                        }
                        state.private_hps.insert(hp_idx);
                    } else if any_flipped {
                        // Clean page may still have an in-flight Wasm load that passed the
                        // `state_table == 1` check just before our `1 -> 0` CAS. Trigger a
                        // hardware COW break via atomic `fetch_or(0)` so the OS immediately
                        // detaches the PTE from `arena_fd` BEFORE `Made::Ack` without ever
                        // installing `PROT_NONE` underneath an in-flight load.
                        if state.mapped_hps.contains_key(&hp_idx) {
                            let dest = att
                                .window_ptr(hp)
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            force_cow_break(dest, host_ps, self.read_only)?;
                            state.mapped_hps.remove(&hp_idx);
                            state.evicted_private_hps.insert(hp_idx);
                        }
                        self.evicted_pages.fetch_add(sub_pages as u64, Ordering::Relaxed);
                    } else if state.mapped_hps.contains_key(&hp_idx) {
                        if state.quiescing_hps.contains_key(&hp_idx) {
                            // `reclaim_with_quiesce` / `unmap_with_quiesce` set `state == 0` and
                            // is currently draining in-flight readers (#2803). Detach from
                            // `arena_fd` via COW break rather than `PROT_NONE`; Phase 3 will
                            // install `PROT_NONE` once quiescence completes.
                            let dest = att
                                .window_ptr(hp)
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            force_cow_break(dest, host_ps, self.read_only)?;
                            state.mapped_hps.remove(&hp_idx);
                            state.evicted_private_hps.insert(hp_idx);
                        } else {
                            // All sub-pages were already `state == 0` and not quiescing: drop to
                            // `PROT_NONE`.
                            att.map_prot_none(hp, host_ps)
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            state.mapped_hps.remove(&hp_idx);
                        }
                    }
                }
                Private::End => {
                    for sub in 0..sub_pages {
                        let pfn = att.disk_to_pfn(hp + (sub as u64) * DAX_PAGE_SIZE);
                        if pfn < att.state_table.len() {
                            att.state_table[pfn].store(0, Ordering::Release);
                        }
                    }
                    // Detach from `arena_fd` onto an anonymous zero page rather than `PROT_NONE`
                    // while the window is live so a racing Wasm access that passed `state >= 1`
                    // before our store cannot SIGSEGV the host process. Only clear accounting once
                    // replacement succeeds so `cladefsd` never receives `Made::Ack` on failure.
                    att.map_anon_zero(hp, host_ps)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    state.mapped_hps.remove(&hp_idx);
                    state.private_hps.remove(&hp_idx);
                    state.evicted_private_hps.remove(&hp_idx);
                }
            }
            hp += host_ps;
        }
        Ok(())
    }
}

impl CustomStage for V8CustomStage {
    fn size(&self) -> u64 {
        self.window_len
    }

    fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        let Some(att) = self.att.upgrade() else {
            return Ok(());
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.map_locked(&att, &mut state, offset, phys, len)
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        let Some(att) = self.att.upgrade() else {
            return Ok(());
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.unmap_locked(&att, &mut state, offset, len, private)
    }

    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) -> std::io::Result<()> {
        let Some(att) = self.att.upgrade() else {
            return Ok(());
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.released {
            return Ok(());
        }
        self.unmap_locked(&att, &mut state, offset, len, private)?;
        for entry in anew {
            if let Anew::Map { offset, phys, len } = *entry {
                self.map_locked(&att, &mut state, offset, phys, len)?;
            }
        }
        Ok(())
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.released = true;
        state.mapped_hps.clear();
        state.evicted_private_hps.clear();
        state.quiescing_hps.clear();
    }

    fn on_daemon_lost(&self) {
        let Some(att) = self.att.upgrade() else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.released = true;
        // Stop all new fast-path accesses immediately.
        for slot in &att.state_table {
            slot.store(0, Ordering::Release);
        }
        // Detach every shared `arena_fd` PTE onto an anonymous zero mapping BEFORE the receiver
        // thread shuts down the socket and `cladefsd` recycles the connection's arena slots
        // (#2810). Uses anonymous readable pages rather than `PROT_NONE` so in-flight Wasm loads
        // cannot SIGSEGV.
        let host_ps = self.host_ps;
        if att.window_aligned_to_host_page() {
            let mut hps: Vec<u64> = state.mapped_hps.keys().copied().collect();
            hps.sort_unstable();
            for hp_idx in hps {
                let hp = hp_idx * host_ps;
                if hp + host_ps <= self.window_len
                    && let Err(err) = att.map_anon_zero(hp, host_ps)
                {
                    log::error!(
                        "cladefs_node_dax: on_daemon_lost map_anon_zero({hp:#x}) failed: {err:#}"
                    );
                }
            }
        }
        state.mapped_hps.clear();
        state.evicted_private_hps.clear();
        state.quiescing_hps.clear();
    }

    fn installed(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).mapped_hps.len() as u64
    }
}

#[derive(Default)]
struct DaxCounters {
    arena_mmap_pages: AtomicU64,
    read_copy_pages: AtomicU64,
    zero_pages: AtomicU64,
    missing_faults: AtomicU64,
    dirty_pages_committed: AtomicU64,
    commits: AtomicU64,
    reclaimed_pages: AtomicU64,
}

struct AttachmentInner {
    disk_size: u64,
    pending_discards: Vec<Range<u64>>,
    /// Owned writeback batch snapshotted during `commit_with_snapshot_and_quiesce` and retained
    /// across failed writes/flushes so a retry never loses already-rearmed dirty bytes.
    pending_commit_runs: Vec<(Range<u64>, Vec<u8>)>,
    /// Keyed by host-page index (`disk_off / host_ps`).
    pins: HashMap<u64, Vec<Arc<PlacedGuard>>>,
    /// Host pages made private via COW partial discard or in-place sub-page fault, tracked
    /// independently from `V8StageState::private_hps` and `private_pages_est` so full unmaps or
    /// limited reclaims of uncharged pages can never erase another page's budget charge
    /// (review 549 #3544).
    charged_private_hps: HashSet<u64>,
    /// Estimated clean private 4 KiB pages from committed dirty writes accumulated since last
    /// reclaim.
    private_pages_est: u64,
    /// End disk offset of the last demand-fault chunk populated (for sequential prefetch detection).
    last_fault_end: u64,
    /// Current adaptive sequential prefetch chunk size (`FAULT_CHUNK_BYTES..=MAX_FAULT_CHUNK_BYTES`).
    prefetch_bytes: u64,
    /// Monotonic global counter assigning a unique non-zero generation every time a host page is
    /// published (`0 -> 1`), preventing Phase 3 of `reclaim_with_quiesce` / `unmap_with_quiesce`
    /// from mistaking a post-barrier re-fault + second eviction for an unchanged all-zero page
    /// (board 16025, review 547 #3541).
    next_publish_gen: u64,
    /// Latest publication generation per host page (`hp_idx = disk_off / host_ps`).
    hp_publish_gen: HashMap<u64, u64>,
}

impl AttachmentInner {
    fn bump_hp_publish_gen(&mut self, hp_idx: u64) {
        self.next_publish_gen = self.next_publish_gen.wrapping_add(1).max(1);
        self.hp_publish_gen.insert(hp_idx, self.next_publish_gen);
    }
}

/// Configuration for attaching a `BlockDevice` disk to a `memory64` linear memory window.
#[derive(Debug, Clone, Copy)]
pub struct AttachConfig {
    pub ram_limit: u64,
    pub phys_base: u64,
    pub window_len: u64,
    pub total_bytes: u64,
    pub disk_size: u64,
    pub read_only: bool,
    pub is_shared: bool,
    pub private_budget_bytes: u64,
    /// Optional explicit dirty-list capacity override (defaults to `max(window_pages * 2, 1024)`).
    pub dirty_cap: Option<u32>,
}

/// Live native DAX attachment between a `cladefs` `BlockDevice` and a `memory64` backing store.
///
/// The `state_table`, `dirty_list`, and `dirty_count` heap allocations have stable addresses for
/// the entire lifetime of this struct (must outlive `node_wasm_dax_attach` until
/// `node_wasm_dax_detach` completes).
pub struct DaxAttachment {
    backend: Arc<DiskBackend>,
    base_ptr: *mut u8,
    total_bytes: u64,
    ram_limit: u64,
    phys_base: u64,
    window_len: u64,
    host_ps: u64,
    read_only: bool,
    is_shared: bool,
    private_budget_pages: u64,
    state_table: Box<[AtomicU8]>,
    dirty_list: Box<[AtomicU32]>,
    dirty_count: Box<AtomicU32>,
    dirty_cap: u32,
    /// Serializes `commit_with_rearm` without blocking `handle_fault`, preventing deadlock when
    /// V8's `RearmDaxDirty` quiesces a peer isolate that is currently inside `handle_fault`.
    commit_lock: Mutex<()>,
    inner: Mutex<AttachmentInner>,
    counters: DaxCounters,
    custom_stage: OnceLock<Arc<V8CustomStage>>,
    revoked: AtomicBool,
}

// SAFETY: `DaxAttachment` synchronizes all mutable window metadata under `inner: Mutex<_>`,
// uses atomics for `state_table`/`dirty_list`/`dirty_count`/`counters`, and `base_ptr` remains
// valid for the lifetime of the attachment because the caller holds a strong reference to the
// backing `WebAssembly.Memory` until `node_wasm_dax_detach` completes.
unsafe impl Send for DaxAttachment {}
// SAFETY: Same as `Send` above.
unsafe impl Sync for DaxAttachment {}

impl DaxAttachment {
    /// Creates a new `DaxAttachment` ready to be registered with `node_wasm_dax_attach`.
    ///
    /// When `backend` is [`DiskBackend::External`], this automatically registers a
    /// [`V8CustomStage`] with `cladefsd` via [`cladefs_wire::CellClient::attach_custom_window`]
    /// so shared arena `STAGE_MAP` / `STAGE_REMAP` / `STAGE_UNMAP` updates flow directly into
    /// this `memory64` window.
    ///
    /// # Safety
    /// - `base_ptr` must point to a live, exclusively DAX-managed virtual memory reservation of at
    ///   least `cfg.total_bytes` bytes (typically allocated by [`reserve_external_memory64`])
    ///   whose `[cfg.phys_base, cfg.phys_base + cfg.window_len)` range may be remapped with
    ///   `mmap(MAP_FIXED)` and dereferenced for the entire lifetime of the returned `DaxAttachment`.
    /// - The caller must keep the backing reservation alive until [`Self::revoke_window`] and
    ///   `Drop` of the returned `Arc<DaxAttachment>` have completed (and after
    ///   `node_wasm_dax_detach` has stopped all V8 accesses).
    pub unsafe fn new(
        backend: Arc<DiskBackend>,
        base_ptr: *mut u8,
        cfg: AttachConfig,
    ) -> Result<Arc<Self>> {
        // SAFETY: Caller upholds all `DaxAttachment::new` invariants; `slabs::page_size()` is
        // the real host OS page size.
        unsafe { Self::new_with_host_ps(backend, base_ptr, cfg, slabs::page_size()) }
    }

    /// Internal constructor parameterized by `host_ps` so unit tests on 4 KiB hosts can also
    /// exercise 16 KiB multi-subpage host pages (`sub_pages = 4`).
    ///
    /// # Safety
    /// Same as [`Self::new`]; `host_ps` must be a non-zero multiple of both `DAX_PAGE_SIZE` and
    /// `slabs::page_size()`.
    unsafe fn new_with_host_ps(
        backend: Arc<DiskBackend>,
        base_ptr: *mut u8,
        cfg: AttachConfig,
        host_ps: u64,
    ) -> Result<Arc<Self>> {
        ensure!(!base_ptr.is_null(), "WebAssembly.Memory backing pointer is null");
        ensure!(
            host_ps >= DAX_PAGE_SIZE
                && host_ps.is_multiple_of(DAX_PAGE_SIZE)
                && host_ps.is_multiple_of(slabs::page_size()),
            "host_ps ({host_ps}) must be a multiple of DAX_PAGE_SIZE and OS page size"
        );
        ensure!(cfg.ram_limit.is_multiple_of(DAX_PAGE_SIZE), "ramLimit must be 4 KiB aligned");
        ensure!(
            cfg.phys_base.is_multiple_of(host_ps),
            "physBase ({:#x}) must be aligned to host page size ({host_ps})",
            cfg.phys_base
        );
        ensure!(
            (base_ptr as usize as u64)
                .checked_add(cfg.phys_base)
                .is_some_and(|a| a.is_multiple_of(host_ps)),
            "window base address (base_ptr + physBase) must be aligned to host page size ({host_ps})"
        );
        ensure!(
            cfg.phys_base >= cfg.ram_limit,
            "physBase ({:#x}) must be >= ramLimit ({:#x})",
            cfg.phys_base,
            cfg.ram_limit
        );
        ensure!(
            cfg.window_len > 0 && cfg.window_len.is_multiple_of(host_ps),
            "windowLen ({}) must be a positive multiple of host page size ({host_ps})",
            cfg.window_len
        );
        let window_end =
            cfg.phys_base.checked_add(cfg.window_len).context("physBase + windowLen overflow")?;
        ensure!(
            cfg.total_bytes >= window_end,
            "totalBytes ({}) must be >= physBase + windowLen ({window_end})",
            cfg.total_bytes
        );
        ensure!(
            cfg.disk_size > 0
                && cfg.disk_size <= cfg.window_len
                && cfg.disk_size.is_multiple_of(DAX_PAGE_SIZE),
            "diskSize ({}) must be in (0, windowLen={}] and 4 KiB aligned",
            cfg.disk_size,
            cfg.window_len
        );

        // Flush any buffered direct `BlockDevice::write()` updates before exposing the window to
        // demand faults (`BlockDevice::runs()` reads committed extents) (#2806).
        if !cfg.read_only {
            backend
                .blocks()
                .flush()
                .context("flushing buffered direct writes before DAX attachment")?;
        }

        // Enforce exclusive DAX attachment per backing store pointer.
        {
            let mut attached = ATTACHED_BACKING_PTRS.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(
                attached.insert(base_ptr as usize),
                "WebAssembly.Memory backing store already has an active CladefsDaxDisk attachment"
            );
        }

        let dax_bytes = cfg.total_bytes - cfg.ram_limit;
        let state_pages = usize::try_from(dax_bytes.div_ceil(DAX_PAGE_SIZE))
            .context("DAX state_table size overflows usize");
        let window_pages = u32::try_from(cfg.window_len / DAX_PAGE_SIZE)
            .context("windowLen page count overflows u32");
        let (state_pages, window_pages) = match (state_pages, window_pages) {
            (Ok(s), Ok(w)) => (s, w),
            (Err(e), _) | (_, Err(e)) => {
                ATTACHED_BACKING_PTRS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(base_ptr as usize));
                return Err(e);
            }
        };
        // Size dirty_list to cover every 4 KiB page in the window (with small headroom for
        // repeated unmap+rewrite cycles before a commit), unless explicitly overridden.
        let dirty_cap = match cfg.dirty_cap {
            Some(cap) => {
                if cap == 0 {
                    ATTACHED_BACKING_PTRS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&(base_ptr as usize));
                    anyhow::bail!("dirtyCap must be > 0");
                }
                cap
            }
            None => window_pages.saturating_mul(2).max(1024),
        };

        let state_table: Box<[AtomicU8]> =
            (0..state_pages).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice();
        let dirty_list: Box<[AtomicU32]> = (0..dirty_cap as usize)
            .map(|_| AtomicU32::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dirty_count = Box::new(AtomicU32::new(0));

        let att = Arc::new(Self {
            backend,
            base_ptr,
            total_bytes: cfg.total_bytes,
            ram_limit: cfg.ram_limit,
            phys_base: cfg.phys_base,
            window_len: cfg.window_len,
            host_ps,
            read_only: cfg.read_only,
            is_shared: cfg.is_shared,
            private_budget_pages: cfg.private_budget_bytes / DAX_PAGE_SIZE,
            state_table,
            dirty_list,
            dirty_count,
            dirty_cap,
            commit_lock: Mutex::new(()),
            inner: Mutex::new(AttachmentInner {
                disk_size: cfg.disk_size,
                pending_discards: Vec::new(),
                pending_commit_runs: Vec::new(),
                pins: HashMap::new(),
                charged_private_hps: HashSet::new(),
                private_pages_est: 0,
                last_fault_end: 0,
                prefetch_bytes: FAULT_CHUNK_BYTES.max(host_ps),
                next_publish_gen: 0,
                hp_publish_gen: HashMap::new(),
            }),
            counters: DaxCounters::default(),
            custom_stage: OnceLock::new(),
            revoked: AtomicBool::new(false),
        });

        if let Some(client) = att.backend.client() {
            let arenas: HashMap<ArenaId, OwnedFd> = client
                .arena_memories()
                .map_err(|err| anyhow::anyhow!("cloning external arena FDs: {err:#}"))?
                .into_iter()
                .collect();
            let stage = Arc::new(V8CustomStage::new(
                Arc::downgrade(&att),
                arenas,
                cfg.window_len,
                host_ps,
                cfg.read_only,
            ));
            client.attach_custom_window(stage.clone()).map_err(|err| {
                anyhow::anyhow!("attaching custom DAX window to cladefsd: {err:#}")
            })?;
            let _ = att.custom_stage.set(stage);
        }

        Ok(att)
    }

    /// Builds the `NodeWasmDaxOptions` struct pointing to this pinned `DaxAttachment`.
    pub fn ffi_options(&self) -> NodeWasmDaxOptions {
        NodeWasmDaxOptions {
            ram_limit: self.ram_limit,
            dax_total_size: self.total_bytes,
            state_table: self.state_table.as_ptr().cast::<u8>().cast_mut(),
            state_table_len: self.state_table.len(),
            dirty_list: self.dirty_list.as_ptr().cast::<u32>().cast_mut(),
            dirty_count: (&*self.dirty_count as *const AtomicU32).cast::<u32>().cast_mut(),
            dirty_cap: self.dirty_cap,
            fault_cb: Some(dax_fault_trampoline),
            fault_ctx: (self as *const Self).cast::<c_void>().cast_mut(),
            fast_wp_dirty_list: true,
            read_only: self.read_only,
        }
    }

    #[inline]
    fn pfn_base(&self) -> u32 {
        ((self.phys_base - self.ram_limit) / DAX_PAGE_SIZE) as u32
    }

    #[inline]
    fn disk_to_pfn(&self, disk_off: u64) -> usize {
        ((self.phys_base + disk_off - self.ram_limit) / DAX_PAGE_SIZE) as usize
    }

    #[inline]
    fn window_aligned_to_host_page(&self) -> bool {
        let base_addr = self.base_ptr as usize as u64;
        base_addr.checked_add(self.phys_base).is_some_and(|a| a.is_multiple_of(self.host_ps))
    }

    pub fn disk_size(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).disk_size
    }

    pub fn stats(&self) -> DaxStatsSnapshot {
        let embedded_pins = self.inner.lock().unwrap_or_else(|e| e.into_inner()).pins.len() as u64;
        let (pinned_host_pages, evicted_pages) = match self.custom_stage.get() {
            Some(stage) => (stage.installed(), stage.evicted_pages.load(Ordering::Relaxed)),
            None => (embedded_pins, 0),
        };
        DaxStatsSnapshot {
            arena_mmap_pages: self.counters.arena_mmap_pages.load(Ordering::Relaxed),
            read_copy_pages: self.counters.read_copy_pages.load(Ordering::Relaxed),
            zero_pages: self.counters.zero_pages.load(Ordering::Relaxed),
            missing_faults: self.counters.missing_faults.load(Ordering::Relaxed),
            dirty_pages_committed: self.counters.dirty_pages_committed.load(Ordering::Relaxed),
            commits: self.counters.commits.load(Ordering::Relaxed),
            reclaimed_pages: self.counters.reclaimed_pages.load(Ordering::Relaxed),
            evicted_pages,
            pinned_host_pages,
            host_page_size: self.host_ps,
            external_daemon: self.backend.is_external(),
            arena_inos: self.backend.arena_inos(),
        }
    }

    /// Returns the shared arena [`PhysLocation`] currently mapped at `disk_off`, if backed by an
    /// external `cladefsd` [`V8CustomStage`].
    pub fn mapped_phys(&self, disk_off: u64) -> Option<PhysLocation> {
        self.custom_stage.get()?.mapped_phys(disk_off)
    }

    /// Pure-Rust missing-page fault handler invoked directly by V8 (zero JS round-trips).
    pub fn handle_fault(&self, dax_offset: u64, _access_size: u32, is_write: bool) {
        self.counters.missing_faults.fetch_add(1, Ordering::Relaxed);

        let Some(linear_addr) = self.ram_limit.checked_add(dax_offset) else {
            return;
        };
        if linear_addr < self.phys_base {
            return;
        }
        let disk_off = linear_addr - self.phys_base;
        let fault_pfn = (dax_offset / DAX_PAGE_SIZE) as usize;
        if fault_pfn >= self.state_table.len() {
            return;
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if disk_off >= inner.disk_size {
            return;
        }
        if is_write && self.read_only {
            return;
        }

        // Fast check if another thread or earlier sibling fault already populated this 4 KiB page.
        // V8 centralizes `1 -> 2` promotion and `dirty_list` recording under its `dirty_mutex`
        // right after `fault_cb` returns, so Rust never mutates `dirty_list`/`dirty_count` here.
        let cur = self.state_table[fault_pfn].load(Ordering::Acquire);
        if cur >= 1 {
            return;
        }

        let host_ps = self.host_ps;
        let hp_start = (disk_off / host_ps) * host_ps;
        let hp_end = hp_start + host_ps;

        // If a sibling 4 KiB sub-page in this host page is already resident (`state != 0`), the
        // host page is already mapped (e.g. after a sub-host-page grow or partial unmap): never
        // `MAP_FIXED` over live/dirty siblings — read/zero only the missing 4 KiB sub-page in place!
        let sub_pages = host_ps / DAX_PAGE_SIZE;
        let mut has_resident_sibling = false;
        for sub in 0..sub_pages {
            let sib_pfn = self.disk_to_pfn(hp_start + sub * DAX_PAGE_SIZE);
            if sib_pfn < self.state_table.len()
                && self.state_table[sib_pfn].load(Ordering::Acquire) != 0
            {
                has_resident_sibling = true;
                break;
            }
        }
        if has_resident_sibling {
            let sub_off = (disk_off / DAX_PAGE_SIZE) * DAX_PAGE_SIZE;
            // Read from `BlockDevice` (potential external IPC) BEFORE acquiring the leaf
            // `stage.state` lock so `stage.state` is never held across blocking IPC.
            let pending_discard =
                range_contained_in_any(&inner.pending_discards, sub_off..sub_off + DAX_PAGE_SIZE);
            let read_bytes = if pending_discard {
                None
            } else {
                let mut buf = vec![0u8; DAX_PAGE_SIZE as usize];
                let read = match self.backend.blocks().read(sub_off, &mut buf) {
                    Ok(read) => read,
                    Err(err) => {
                        log::error!(
                            "cladefs_node_dax: in-place subpage read at {sub_off:#x}: {err:#}"
                        );
                        return;
                    }
                };
                if read < buf.len() {
                    buf[read..].fill(0);
                }
                Some(buf)
            };

            if self.revoked.load(Ordering::Acquire) {
                return;
            }
            let mut stage_state =
                self.custom_stage.get().map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()));
            if stage_state.as_ref().is_some_and(|s| s.released) {
                return;
            }
            // Revalidate under `stage.state` that `fault_pfn` is STILL `0`: a concurrent
            // `STAGE_UNMAP(Keep)` may have transiently cleared this clean sub-page to `0` and
            // restored it to `1` upon finding a dirty sibling, after which a peer could promote
            // and write it before we took `stage.state` (review 551 #3551).
            if self.state_table[fault_pfn].load(Ordering::Acquire) != 0 {
                return;
            }
            // Revalidate under `stage.state` that a sibling sub-page is still resident
            // (`STAGE_UNMAP` may have evicted all siblings to `PROT_NONE` before we acquired
            // `stage.state`). If no sibling remains live, fall through to full-page populate.
            let still_has_sibling = (0..sub_pages).any(|sub| {
                let sib_pfn = self.disk_to_pfn(hp_start + sub * DAX_PAGE_SIZE);
                sib_pfn != fault_pfn
                    && sib_pfn < self.state_table.len()
                    && self.state_table[sib_pfn].load(Ordering::Acquire) != 0
            });
            if still_has_sibling {
                if let Err(err) = self.populate_subpage_in_place(sub_off, read_bytes.as_deref()) {
                    log::error!(
                        "cladefs_node_dax: in-place subpage fault at {sub_off:#x}: {err:#}"
                    );
                    return;
                }
                if pending_discard {
                    self.counters.zero_pages.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.counters.read_copy_pages.fetch_add(1, Ordering::Relaxed);
                }
                // Writing into the sub-page breaks OS COW even on a read fault: always mark this
                // host page private and record it in `charged_private_hps` so `STAGE_REMAP(Keep)`
                // cannot restore discarded arena bytes and post-commit reclaim budgets it once
                // (review 547 #3537/#3538, review 549 #3544).
                let hp_idx = hp_start / host_ps;
                self.mark_host_page_private_locked(&mut inner, stage_state.as_deref_mut(), hp_idx);
                if self.state_table[fault_pfn]
                    .compare_exchange(0, 1, Ordering::Release, Ordering::Relaxed)
                    .is_ok()
                {
                    inner.bump_hp_publish_gen(hp_idx);
                }
                return;
            }
            drop(stage_state);
        }

        // Retry once if an asynchronous external `STAGE_UNMAP` evicted the faulting host page
        // between `map_many_warm` and acquiring the leaf `V8CustomStage::state` lock to publish
        // `state_table`.
        for attempt in 0..2u8 {
            let (chunk_start, chunk_end) = if attempt == 0 {
                self.pick_fault_chunk(&mut inner, hp_start, hp_end)
            } else {
                (hp_start, hp_end)
            };

            let arena_hps = match self.populate_chunk(&mut inner, chunk_start, chunk_end) {
                Ok(hps) => hps,
                Err(err) => {
                    if attempt == 0 && (chunk_start < hp_start || chunk_end > hp_end) {
                        // A speculative prefetch range failed (e.g. warming a later extent):
                        // `populate_chunk` already rolled back any newly inserted embedded arena
                        // pins without installing `PROT_NONE` over pages that might still be
                        // protecting in-flight shared readers. Reset prefetch state and retry
                        // strictly the demanded host page before giving up.
                        log::warn!(
                            "cladefs_node_dax: speculative fault chunk {chunk_start:#x}..{chunk_end:#x} \
                             failed at disk_off={disk_off:#x}; retrying demanded page {hp_start:#x}..{hp_end:#x}: {err:#}"
                        );
                        inner.prefetch_bytes = FAULT_CHUNK_BYTES.max(host_ps);
                        inner.last_fault_end = 0;
                        continue;
                    }
                    log::error!(
                        "cladefs_node_dax: fault at disk_off={disk_off:#x} chunk={chunk_start:#x}..{chunk_end:#x}: {err:#}"
                    );
                    return;
                }
            };

            // Publish state_table entries as clean (`1`) AFTER the mappings are installed so other
            // threads never observe state >= 1 before the underlying pages are readable/writable,
            // and V8 performs `1 -> 2` write promotion + `dirty_list` recording under `dirty_mutex`.
            let valid_end = chunk_end.min(inner.disk_size);
            if let Some(stage) = self.custom_stage.get() {
                let mut state = stage.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut fault_published = false;
                let mut hp = chunk_start;
                while hp < valid_end {
                    let hp_idx = hp / host_ps;
                    let rel_hp = ((hp - chunk_start) / host_ps) as usize;
                    let is_arena = arena_hps.get(rel_hp).copied().unwrap_or(false);
                    if !is_arena || state.mapped_hps.contains_key(&hp_idx) {
                        state.evicted_private_hps.remove(&hp_idx);
                        let hp_valid_end = (hp + host_ps).min(valid_end);
                        let mut hp_published = false;
                        let mut off = hp;
                        while off < hp_valid_end {
                            let pfn = self.disk_to_pfn(off);
                            if is_write && pfn == fault_pfn {
                                state.private_hps.insert(hp_idx);
                            }
                            if self.state_table[pfn]
                                .compare_exchange(0, 1, Ordering::Release, Ordering::Relaxed)
                                .is_ok()
                            {
                                hp_published = true;
                            }
                            if pfn == fault_pfn {
                                fault_published = true;
                            }
                            off += DAX_PAGE_SIZE;
                        }
                        if hp_published {
                            inner.bump_hp_publish_gen(hp_idx);
                        }
                    }
                    hp += host_ps;
                }
                if fault_published {
                    inner.last_fault_end = chunk_end;
                    return;
                }
            } else {
                let mut hp = chunk_start;
                while hp < valid_end {
                    let hp_idx = hp / host_ps;
                    let hp_valid_end = (hp + host_ps).min(valid_end);
                    let mut hp_published = false;
                    let mut off = hp;
                    while off < hp_valid_end {
                        let pfn = self.disk_to_pfn(off);
                        if self.state_table[pfn]
                            .compare_exchange(0, 1, Ordering::Release, Ordering::Relaxed)
                            .is_ok()
                        {
                            hp_published = true;
                        }
                        off += DAX_PAGE_SIZE;
                    }
                    if hp_published {
                        inner.bump_hp_publish_gen(hp_idx);
                    }
                    hp += host_ps;
                }
                inner.last_fault_end = chunk_end;
                return;
            }
        }
    }

    /// Populates a single 4 KiB sub-page inside an already-mapped host page without disturbing
    /// resident sibling sub-pages. Caller must hold `self.inner` and (when attached) leaf
    /// `stage.state`, and must have verified a sibling sub-page is resident.
    fn populate_subpage_in_place(&self, sub_off: u64, data: Option<&[u8]>) -> Result<()> {
        let dest = self.window_ptr(sub_off)?;
        if self.read_only {
            let hp = (sub_off / self.host_ps) * self.host_ps;
            let hp_ptr = self.window_ptr(hp)?;
            // SAFETY: Temporarily allow writes to initialize this unmapped 4 KiB subpage in a
            // read-only host page, then restore `PROT_READ`.
            let mp = unsafe {
                libc::mprotect(
                    hp_ptr.cast::<c_void>(),
                    self.host_ps as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            ensure!(mp == 0, "mprotect(RW) failed for read-only subpage init");
            // SAFETY: `dest` is a mapped writable 4 KiB sub-page inside our window reservation.
            unsafe {
                self.write_subpage_bytes(dest, data);
            }
            // SAFETY: Restoring `PROT_READ` on the host page.
            unsafe {
                let _ =
                    libc::mprotect(hp_ptr.cast::<c_void>(), self.host_ps as usize, libc::PROT_READ);
            }
            Ok(())
        } else {
            // SAFETY: `dest` is a mapped writable 4 KiB sub-page inside our window reservation.
            unsafe {
                self.write_subpage_bytes(dest, data);
            }
            Ok(())
        }
    }

    /// Writes `data` (or zeros when `None`) into a mapped writable 4 KiB sub-page at `dest`.
    ///
    /// # Safety
    /// `[dest, dest + DAX_PAGE_SIZE)` must be mapped writable inside `self.base_ptr`'s window,
    /// caller must hold `self.inner` and leaf `stage.state` (if attached), and no concurrent Wasm
    /// access may be in flight on this sub-page (guaranteed because sub-host-page discards are
    /// rejected on shared attachments and `state_table[pfn]` is `0` with no prior live reader).
    unsafe fn write_subpage_bytes(&self, dest: *mut u8, data: Option<&[u8]>) {
        let len = DAX_PAGE_SIZE as usize;
        // SAFETY: Caller guarantees exclusive write access to `[dest, dest + len)`.
        unsafe {
            match data {
                Some(src) => ptr::copy_nonoverlapping(src.as_ptr(), dest, len),
                None => ptr::write_bytes(dest, 0, len),
            }
        }
    }

    /// Marks `hp_idx` private (removing it from `mapped_hps` / `evicted_private_hps` when a
    /// `V8CustomStage` is attached) and records `hp_idx` in `inner.charged_private_hps` so
    /// budget-driven post-commit reclaim accounts for COW-broken host pages created by partial
    /// discards or in-place sub-page faults without conflating them with uncharged stage-private
    /// pages (review 547 #3538, review 549 #3544).
    fn mark_host_page_private_locked(
        &self,
        inner: &mut AttachmentInner,
        stage_state: Option<&mut V8StageState>,
        hp_idx: u64,
    ) {
        if let Some(state) = stage_state {
            state.mapped_hps.remove(&hp_idx);
            state.evicted_private_hps.remove(&hp_idx);
            state.private_hps.insert(hp_idx);
        }
        inner.charged_private_hps.insert(hp_idx);
    }

    #[cfg(test)]
    fn mark_dirty_pfn_for_test(&self, pfn: usize) {
        if self.state_table[pfn].compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            let idx = self.dirty_count.fetch_add(1, Ordering::AcqRel);
            if idx < self.dirty_cap {
                self.dirty_list[idx as usize].store(pfn as u32, Ordering::Release);
            }
        }
    }

    #[cfg(test)]
    fn fault_write_for_test(&self, dax_offset: u64) {
        self.handle_fault(dax_offset, 8, true);
        let pfn = (dax_offset / DAX_PAGE_SIZE) as usize;
        self.mark_dirty_pfn_for_test(pfn);
    }

    /// Returns true if any 4 KiB page inside `[start, end)` is already resident (`state != 0`).
    fn range_has_resident_page(&self, start: u64, end: u64) -> bool {
        let mut off = start;
        while off < end {
            if self.state_table[self.disk_to_pfn(off)].load(Ordering::Acquire) != 0 {
                return true;
            }
            off += DAX_PAGE_SIZE;
        }
        false
    }

    /// Expands `[hp_start, hp_end)` using adaptive sequential prefetch (64 KiB up to 2 MiB on
    /// consecutive adjacent faults; reset to 64 KiB on random seeks), clamping at the first
    /// already-resident host page or pending discard instead of collapsing to a single host page.
    fn pick_fault_chunk(
        &self,
        inner: &mut AttachmentInner,
        hp_start: u64,
        hp_end: u64,
    ) -> (u64, u64) {
        let host_ps = self.host_ps;
        let base_chunk = FAULT_CHUNK_BYTES.max(host_ps);
        let max_chunk = MAX_FAULT_CHUNK_BYTES.max(base_chunk);
        let aligned_disk_end = (inner.disk_size / host_ps) * host_ps;
        if !self.window_aligned_to_host_page() || hp_end > aligned_disk_end {
            inner.prefetch_bytes = base_chunk;
            return (hp_start, hp_end);
        }
        if range_overlaps_any(&inner.pending_discards, hp_start..hp_end) {
            inner.prefetch_bytes = base_chunk;
            return (hp_start, hp_end);
        }

        let (c_start, raw_end) = if inner.last_fault_end > 0 && hp_start == inner.last_fault_end {
            inner.prefetch_bytes =
                inner.prefetch_bytes.saturating_mul(2).clamp(base_chunk, max_chunk);
            (hp_start, hp_start.saturating_add(inner.prefetch_bytes).min(aligned_disk_end))
        } else {
            inner.prefetch_bytes = base_chunk;
            let aligned_start = (hp_start / base_chunk) * base_chunk;
            let start = if aligned_start < hp_start
                && !range_overlaps_any(&inner.pending_discards, aligned_start..hp_start)
                && !self.range_has_resident_page(aligned_start, hp_start)
            {
                aligned_start
            } else {
                hp_start
            };
            (start, (aligned_start + base_chunk).min(aligned_disk_end))
        };

        let mut c_end = hp_end;
        while c_end < raw_end {
            let next_hp = c_end + host_ps;
            if range_overlaps_any(&inner.pending_discards, c_end..next_hp)
                || self.range_has_resident_page(c_end, next_hp)
            {
                break;
            }
            c_end = next_hp;
        }
        (c_start, c_end)
    }

    /// Populates `[chunk_start, chunk_end)` (host-page-aligned) using zero-copy shared-arena
    /// `mmap(MAP_PRIVATE | MAP_FIXED)` wherever sealed extents are host-page-aligned, falling
    /// back to anonymous `mmap` + `BlockDevice::read` for unaligned/mixed/discarded host pages.
    ///
    /// Returns a per-host-page mask (`arena_mapped[i] == true` iff host page `i` was mapped via
    /// zero-copy shared arena mmap).
    fn populate_chunk(
        &self,
        inner: &mut AttachmentInner,
        chunk_start: u64,
        chunk_end: u64,
    ) -> Result<Vec<bool>> {
        let host_ps = self.host_ps;
        debug_assert!(chunk_start.is_multiple_of(host_ps) && chunk_end.is_multiple_of(host_ps));
        let num_hps = ((chunk_end - chunk_start) / host_ps) as usize;
        let mut arena_mapped = vec![false; num_hps];
        if num_hps == 0 {
            return Ok(arena_mapped);
        }

        // If the window itself isn't aligned to host page size, or this chunk extends past
        // disk_size, or overlaps pending uncommitted discards, handle per host page cleanly.
        if !self.window_aligned_to_host_page()
            || chunk_end > inner.disk_size
            || range_overlaps_any(&inner.pending_discards, chunk_start..chunk_end)
        {
            for i in 0..num_hps {
                let hp = chunk_start + (i as u64) * host_ps;
                let hp_end = hp + host_ps;
                if range_contained_in_any(&inner.pending_discards, hp..hp_end) {
                    self.map_anon_zero(hp, host_ps)?;
                    inner.pins.remove(&(hp / host_ps));
                    if let Some(stage) = self.custom_stage.get() {
                        stage.mark_private_range(hp, host_ps);
                    }
                    let valid = hp_end.min(inner.disk_size).saturating_sub(hp);
                    self.counters.zero_pages.fetch_add(valid / DAX_PAGE_SIZE, Ordering::Relaxed);
                } else {
                    self.populate_read_copy_host_page(inner, hp)?;
                }
            }
            return Ok(arena_mapped);
        }

        let runs = self.backend.blocks().runs(chunk_start, chunk_end - chunk_start).with_context(
            || format!("querying BlockDevice runs for {chunk_start:#x}..{chunk_end:#x}"),
        )?;

        let mut handled = vec![false; num_hps];
        let external = self.backend.client().zip(self.custom_stage.get());
        let mut ext_batch: Vec<(WindowMapping, usize, usize)> = Vec::new();
        // Track host pages pinned in `inner.pins` by THIS call so any mid-chunk error can detach
        // them cleanly (via readable anonymous zero pages — never `PROT_NONE`, which could fault
        // an in-flight shared reader) before dropping their `PlacedGuard`s.
        let mut new_embedded_pins: Vec<u64> = Vec::new();
        let rollback_embedded_pins = |inner: &mut AttachmentInner, pins: &[u64]| {
            for &hp_idx in pins {
                // Replace the arena mapping with a readable anonymous zero page before releasing
                // `PlacedGuard` so the arena slab is never unpinned while mapped AND no `PROT_NONE`
                // hole is installed underneath an in-flight reader.
                let _ = self.map_anon_zero(hp_idx * host_ps, host_ps);
                inner.pins.remove(&hp_idx);
            }
        };

        for (range, contents) in runs {
            let aligned_start = range.start.next_multiple_of(host_ps);
            let aligned_end = (range.end / host_ps) * host_ps;
            if aligned_start >= aligned_end {
                continue;
            }
            let len = aligned_end - aligned_start;
            let first_hp = ((aligned_start - chunk_start) / host_ps) as usize;
            let count_hp = (len / host_ps) as usize;

            match contents {
                None | Some(Contents::Zeros) => {
                    if let Err(err) = self.map_anon_zero(aligned_start, len) {
                        rollback_embedded_pins(inner, &new_embedded_pins);
                        return Err(err);
                    }
                    for i in 0..count_hp {
                        inner.pins.remove(&((aligned_start / host_ps) + i as u64));
                        handled[first_hp + i] = true;
                    }
                    if let Some(stage) = self.custom_stage.get() {
                        stage.mark_private_range(aligned_start, len);
                    }
                    self.counters.zero_pages.fetch_add(len / DAX_PAGE_SIZE, Ordering::Relaxed);
                }
                Some(Contents::Extent { extent, offset }) => {
                    let ext_off = offset + (aligned_start - range.start);
                    if !ext_off.is_multiple_of(host_ps) {
                        continue;
                    }
                    if external.is_some() {
                        ext_batch.push((
                            WindowMapping {
                                window_offset: aligned_start,
                                len,
                                contents: MappingContents::Extent { extent, offset: ext_off },
                            },
                            first_hp,
                            count_hp,
                        ));
                    } else {
                        // Propagate operational errors (RPC/slab/mmap failures) instead of silently
                        // falling back to a slow read-copy; only `Ok(false)` (supported
                        // partial-tail layout) falls through to `populate_read_copy_host_page`.
                        match self.try_map_arena_extent(inner, extent, ext_off, aligned_start, len)
                        {
                            Ok(true) => {
                                let base_hp = aligned_start / host_ps;
                                for i in 0..count_hp {
                                    handled[first_hp + i] = true;
                                    arena_mapped[first_hp + i] = true;
                                    new_embedded_pins.push(base_hp + i as u64);
                                }
                                self.counters
                                    .arena_mmap_pages
                                    .fetch_add(len / DAX_PAGE_SIZE, Ordering::Relaxed);
                            }
                            Ok(false) => {}
                            Err(err) => {
                                rollback_embedded_pins(inner, &new_embedded_pins);
                                return Err(err);
                            }
                        }
                    }
                }
            }
        }

        // Batch all external `cladefsd` extent mappings in this chunk into a single
        // `map_many_warm` IPC round-trip.
        if let Some((client, stage)) = external
            && !ext_batch.is_empty()
        {
            stage.clear_private_ranges(ext_batch.iter().map(|(m, _, _)| (m.window_offset, m.len)));
            let mappings: Vec<WindowMapping> =
                ext_batch.iter().map(|(m, _, _)| m.clone()).collect();
            client.map_many_warm(&mappings).map_err(|errno| {
                anyhow::anyhow!(
                    "external map_many_warm({} extents, {chunk_start:#x}..{chunk_end:#x}): {errno}",
                    mappings.len()
                )
            })?;
            let mut total_arena_4k = 0u64;
            let sub_pages = host_ps / DAX_PAGE_SIZE;
            for (m, first_hp, count_hp) in &ext_batch {
                let mut mask = stage.mapped_mask(m.window_offset, *count_hp);
                if mask.iter().any(|&mapped| !mapped) {
                    for (i, &mapped) in mask.iter().enumerate() {
                        if !mapped {
                            let hp = m.window_offset + (i as u64) * host_ps;
                            client.fault_in(hp).map_err(|errno| {
                                anyhow::anyhow!("external fault_in({hp:#x}): {errno}")
                            })?;
                        }
                    }
                    mask = stage.mapped_mask(m.window_offset, *count_hp);
                }
                for (i, mapped) in mask.into_iter().enumerate() {
                    if mapped {
                        handled[*first_hp + i] = true;
                        arena_mapped[*first_hp + i] = true;
                        total_arena_4k += sub_pages;
                    }
                }
            }
            if total_arena_4k > 0 {
                self.counters.arena_mmap_pages.fetch_add(total_arena_4k, Ordering::Relaxed);
            }
        }

        for (i, done) in handled.into_iter().enumerate() {
            if !done {
                let hp = chunk_start + (i as u64) * host_ps;
                if let Err(err) = self.populate_read_copy_host_page(inner, hp) {
                    rollback_embedded_pins(inner, &new_embedded_pins);
                    return Err(err);
                }
            }
        }

        Ok(arena_mapped)
    }

    /// Attempts to zero-copy `mmap(MAP_PRIVATE | MAP_FIXED)` a host-page-aligned sealed extent
    /// slice directly from its shared arena fd in-process for [`DiskBackend::Embedded`].
    ///
    /// Returns `Ok(true)` if the entire `len` range was mapped from arena memory, or `Ok(false)`
    /// if the extent ended short of a full host page and requires a `read_copy` fallback.
    fn try_map_arena_extent(
        &self,
        inner: &mut AttachmentInner,
        extent: storage_device::ExtentId,
        ext_off: u64,
        disk_at: u64,
        len: u64,
    ) -> Result<bool> {
        let host_ps = self.host_ps;
        let Some(open_cell) = self.backend.open_cell() else {
            return Ok(false);
        };
        let Some(daemon) = self.backend.daemon() else {
            return Ok(false);
        };

        let (cached, within) = daemon
            .block_on(open_cell.extent_for_list(extent, ext_off, len))
            .map_err(|errno| anyhow::anyhow!("extent_for_list({extent:?}): {errno}"))?;

        if within != len {
            return Ok(false);
        }

        let pages = ext_off / host_ps..(ext_off + len) / host_ps;
        let placements = daemon
            .block_on(cached.place_pinned(pages.clone()))
            .map_err(|errno| anyhow::anyhow!("place_pinned({extent:?}, {pages:?}): {errno}"))?;
        let guard = Arc::new(PlacedGuard { cached: cached.clone(), pages: pages.clone() });

        // Bring in all distinct parts covered by `pages` concurrently before mmap so the arena
        // pages hold the extent's real bytes.
        let mut fetches = Vec::new();
        let mut page = pages.start;
        while page < pages.end {
            let step = cached.brought_in_with(page);
            fetches.push(cached.clone().bring_in(page));
            page = page.saturating_add(step);
        }
        if !fetches.is_empty() {
            daemon
                .block_on(futures::future::try_join_all(fetches))
                .map_err(|errno| anyhow::anyhow!("bring_in({extent:?}): {errno}"))?;
        }

        // Verify every piece has an arena fd and host-page-aligned offset before calling mmap.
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
            let Some(arena_fd) = open_cell.host.slabs().arena_fd(placement.at.arena) else {
                return Ok(false);
            };
            pieces.push((arena_fd, file_off, piece_disk_at, piece_len));
            covered += piece_len;
        }
        if covered != len {
            return Ok(false);
        }

        for (arena_fd, file_off, piece_disk_at, piece_len) in pieces {
            let dest = self.window_ptr(piece_disk_at)?;
            let prot =
                if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
            // SAFETY: `dest` is host-page-aligned inside our external `mmap` reservation,
            // `piece_len` is within `[phys_base, phys_base + window_len)`, `arena_fd` is open
            // and pinned via `guard`, and `file_off` is host-page-aligned.
            let mapped = unsafe {
                libc::mmap(
                    dest.cast::<c_void>(),
                    piece_len as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    arena_fd.as_raw_fd(),
                    file_off as libc::off_t,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "mmap(MAP_PRIVATE|MAP_FIXED, fd={}, off={file_off:#x}, len={piece_len:#x})",
                        arena_fd.as_raw_fd()
                    )
                });
            }
        }

        // Record the pin for every host page covered by this mapping.
        let first_hp = disk_at / host_ps;
        let hp_count = len / host_ps;
        for hp_idx in first_hp..first_hp + hp_count {
            inner.pins.insert(hp_idx, vec![Arc::clone(&guard)]);
        }

        Ok(true)
    }

    /// Fallback for unaligned extents, mixed host pages, partial tails, or pending discards:
    /// maps an anonymous host page, reads from `BlockDevice` into it, and applies `PROT_READ`
    /// when `self.read_only` is set.
    fn populate_read_copy_host_page(
        &self,
        inner: &mut AttachmentInner,
        hp_start: u64,
    ) -> Result<()> {
        let host_ps = self.host_ps;
        self.map_anon_rw(hp_start, host_ps)?;
        inner.pins.remove(&(hp_start / host_ps));
        if let Some(stage) = self.custom_stage.get() {
            stage.mark_private_range(hp_start, host_ps);
        }

        let valid_bytes = (hp_start + host_ps).min(inner.disk_size).saturating_sub(hp_start);
        if valid_bytes > 0 {
            let dest = self.window_ptr(hp_start)?;
            // SAFETY: `map_anon_rw` just mapped `[dest, dest + host_ps)` as writable anonymous
            // memory, and we hold `inner` lock while no V8 page in this host page is visible yet.
            let buf = unsafe { std::slice::from_raw_parts_mut(dest, valid_bytes as usize) };
            let read = self
                .backend
                .blocks()
                .read(hp_start, buf)
                .with_context(|| format!("BlockDevice::read({hp_start:#x}, {valid_bytes})"))?;
            if read < buf.len() {
                buf[read..].fill(0);
            }
            self.counters.read_copy_pages.fetch_add(valid_bytes / DAX_PAGE_SIZE, Ordering::Relaxed);
        }
        if self.read_only {
            let dest = self.window_ptr(hp_start)?;
            // SAFETY: Sealing the read-only anonymous page to `PROT_READ` before publishing.
            if unsafe { libc::mprotect(dest.cast::<c_void>(), host_ps as usize, libc::PROT_READ) }
                != 0
            {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("mprotect(PROT_READ, off={hp_start:#x}, len={host_ps:#x})")
                });
            }
        }
        Ok(())
    }

    fn map_anon_zero(&self, disk_off: u64, len: u64) -> Result<()> {
        let dest = self.window_ptr(disk_off)?;
        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        // SAFETY: `[dest, dest + len)` lies inside our reserved external `memory64` range.
        let mapped = unsafe {
            libc::mmap(
                dest.cast::<c_void>(),
                len as usize,
                prot,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap(ANON ZERO, off={disk_off:#x}, len={len:#x})"));
        }
        Ok(())
    }

    fn map_anon_rw(&self, disk_off: u64, len: u64) -> Result<()> {
        let dest = self.window_ptr(disk_off)?;
        // SAFETY: `[dest, dest + len)` lies inside our reserved external `memory64` range.
        let mapped = unsafe {
            libc::mmap(
                dest.cast::<c_void>(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap(ANON RW, off={disk_off:#x}, len={len:#x})"));
        }
        Ok(())
    }

    fn map_prot_none(&self, disk_off: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let dest = self.window_ptr(disk_off)?;
        // SAFETY: `[dest, dest + len)` lies inside our reserved external `memory64` range.
        // Replacing the mapping with `PROT_NONE | MAP_ANON | MAP_FIXED` releases private COW RSS.
        let mapped = unsafe {
            libc::mmap(
                dest.cast::<c_void>(),
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap(PROT_NONE, off={disk_off:#x}, len={len:#x})"));
        }
        Ok(())
    }

    fn window_ptr(&self, disk_off: u64) -> Result<*mut u8> {
        ensure!(disk_off <= self.window_len, "disk_off {disk_off:#x} exceeds windowLen");
        let linear = self.phys_base.checked_add(disk_off).context("linear addr overflow")?;
        ensure!(linear <= self.total_bytes, "linear addr {linear:#x} exceeds totalBytes");
        // SAFETY: `linear <= self.total_bytes`, which is the size of the `base_ptr` reservation.
        Ok(unsafe { self.base_ptr.add(linear as usize) })
    }

    /// Re-arms dirty pages via `rearm_fn`, snapshots them into owned buffers, writes them to
    /// `BlockDevice`, and flushes the cell. Restricted to single-threaded unshared unit tests
    /// (review 547 #3542).
    #[cfg(test)]
    pub fn commit_with_rearm<F>(&self, rearm_fn: F) -> Result<u64>
    where
        F: FnOnce(&mut [u32]) -> usize,
    {
        ensure!(
            !self.is_shared,
            "commit_with_rearm() without a quiesce barrier is forbidden on shared DAX attachments"
        );
        // SAFETY: Test-only unshared single-threaded caller; no Wasm thread runs concurrently.
        unsafe { self.commit_with_snapshot_and_quiesce(rearm_fn, || (), || ()) }
    }

    /// Re-arms dirty pages via `begin_commit_fn` (wrapping `node_wasm_dax_begin_commit`, which
    /// also pauses shared-memory clean->dirty promotions until `end_commit_fn` runs), coalesces
    /// contiguous dirty 4 KiB PFNs into runs, snapshots those dirty runs into owned buffers,
    /// invokes `end_commit_fn` via an RAII guard before any block IO, writes them to `BlockDevice`,
    /// flushes the cell, and optionally reclaims clean/evicted private pages if over budget (using
    /// `quiesce_fn` to drain shared-memory Wasm readers before installing `PROT_NONE`).
    ///
    /// Lock ordering: acquires `commit_lock` (never acquired by `handle_fault`) while running
    /// `begin_commit_fn` and `quiesce_fn` so V8's cross-isolate quiesce barrier cannot deadlock
    /// with a peer isolate currently blocked inside `handle_fault`. Failed writes/flushes retain
    /// the snapshotted batch in `pending_commit_runs` so retrying `commit` never loses
    /// already-rearmed dirty pages.
    ///
    /// # Safety
    /// - On unshared `memory64` attachments (`!self.is_shared`), the caller MUST execute this
    ///   method synchronously on the owning V8 isolate's thread (or otherwise guarantee that no
    ///   Wasm accesses run on the backing memory during the snapshot copy and any budget-driven
    ///   reclaim).
    /// - On shared attachments (`self.is_shared`), relaxed byte-wide atomic loads prevent Rust
    ///   data-race UB during the snapshot copy, AND `quiesce_fn` MUST drain all in-flight
    ///   shared-memory Wasm readers on peer isolates (e.g. via `node_wasm_dax_quiesce`) before
    ///   returning so any budget-driven [`Self::reclaim_with_quiesce`] does not install
    ///   `PROT_NONE` underneath an in-flight reader.
    ///
    /// Returns the number of 4 KiB dirty pages committed.
    pub unsafe fn commit_with_snapshot_and_quiesce<B, E, Q>(
        &self,
        begin_commit_fn: B,
        end_commit_fn: E,
        quiesce_fn: Q,
    ) -> Result<u64>
    where
        B: FnOnce(&mut [u32]) -> usize,
        E: FnOnce(),
        Q: FnOnce(),
    {
        struct EndCommitGuard<E: FnOnce()>(Option<E>);
        impl<E: FnOnce()> Drop for EndCommitGuard<E> {
            fn drop(&mut self) {
                if let Some(f) = self.0.take() {
                    f();
                }
            }
        }

        ensure!(!self.read_only, "cannot commit a read-only DAX disk");

        // Serialize concurrent commits/resizes/unmaps without holding `self.inner` across
        // `begin_commit_fn` or `quiesce_fn`.
        let _commit_guard = self.commit_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pfn_base = self.pfn_base();
        let host_ps = self.host_ps;

        // Snapshot current `disk_size` (fixed while `_commit_guard` is held) and mark
        // already-dirty host pages as private BEFORE rearming so an external
        // `STAGE_UNMAP(Private::Keep)` cannot evict a page between `begin_commit_fn` (2 -> 1) and
        // copying its bytes.
        let disk_pages = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let disk_pages = (inner.disk_size / DAX_PAGE_SIZE) as u32;
            let pfn_end = pfn_base + disk_pages;
            if let Some(stage) = self.custom_stage.get() {
                let approx = self.dirty_count.load(Ordering::Acquire);
                if approx >= self.dirty_cap {
                    for pfn in pfn_base..pfn_end {
                        if self.state_table[pfn as usize].load(Ordering::Acquire) == 2 {
                            let disk_off = u64::from(pfn - pfn_base) * DAX_PAGE_SIZE;
                            stage.mark_private_hp(disk_off / host_ps);
                        }
                    }
                } else {
                    for i in 0..approx as usize {
                        let pfn = self.dirty_list[i].load(Ordering::Acquire);
                        if pfn >= pfn_base && pfn < pfn_end {
                            let disk_off = u64::from(pfn - pfn_base) * DAX_PAGE_SIZE;
                            stage.mark_private_hp(disk_off / host_ps);
                        }
                    }
                }
            }
            disk_pages
        };

        struct CommitStageGuard<'a>(Option<&'a V8CustomStage>);
        impl Drop for CommitStageGuard<'_> {
            fn drop(&mut self) {
                if let Some(stage) = self.0.take() {
                    stage.set_committing(false);
                }
            }
        }

        // Hold `stage.committing = true` across `begin_commit_fn` through `mark_private_hp` so an
        // external `STAGE_UNMAP(Keep)` cannot flip a newly rearmed clean page to `state == 0`
        // before its bytes are snapshotted (#2802).
        let commit_stage_guard = if let Some(stage) = self.custom_stage.get() {
            stage.set_committing(true);
            CommitStageGuard(Some(stage))
        } else {
            CommitStageGuard(None)
        };

        // Size the output buffer to hold every possible distinct disk PFN (`disk_pages`) so
        // `begin_commit_fn` (which emits only distinct PFNs whose CAS `2 -> 1` succeeded) never
        // truncates even on dirty-list overflow or concurrent discard-and-rewrite churn.
        let mut buf = vec![0u32; (disk_pages as usize).max(1)];
        let observed = begin_commit_fn(&mut buf);
        let end_guard = EndCommitGuard(Some(end_commit_fn));
        let truncated = observed > buf.len();
        buf.truncate(observed.min(buf.len()));

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pfn_end = pfn_base + (inner.disk_size / DAX_PAGE_SIZE) as u32;

        // `begin_commit_fn` returns the authoritative batch of PFNs whose `state_table` actually
        // transitioned `2 -> 1` during this commit, so stale entries from earlier discards (already
        // at state 0 or 1) are excluded automatically while pages rewritten after discard (state 2)
        // are included faithfully.
        let mut dirty_pfns = buf;
        if truncated {
            // Defensive fallback if an external caller reported more PFNs than `disk_pages`:
            // conservatively union every resident page so no dirty page can be missed.
            for pfn in pfn_base..pfn_end {
                if self.state_table[pfn as usize].load(Ordering::Acquire) != 0 {
                    dirty_pfns.push(pfn);
                }
            }
        }

        // Mark all dirty host pages private (covering any late writes captured by
        // `begin_commit_fn`).
        if let Some(stage) = self.custom_stage.get() {
            for &pfn in &dirty_pfns {
                if pfn >= pfn_base && pfn < pfn_end {
                    let disk_off = u64::from(pfn - pfn_base) * DAX_PAGE_SIZE;
                    stage.mark_private_hp(disk_off / host_ps);
                }
            }
        }
        drop(commit_stage_guard);

        // Filter to live mapped pages within this disk window.
        dirty_pfns.retain(|&pfn| {
            pfn >= pfn_base
                && pfn < pfn_end
                && self.state_table[pfn as usize].load(Ordering::Acquire) != 0
        });

        let (runs, unique_pages) = coalesce_dirty_runs(&mut dirty_pfns, pfn_base, inner.disk_size);

        // Snapshot dirty runs into owned byte buffers while shared-memory writers are paused by
        // `begin_commit_fn` and while holding the leaf `stage.state` lock (no IPC) so an external
        // `STAGE_UNMAP(Keep)` receiver cannot execute `force_cow_break` (`AtomicU64::fetch_or(0)`)
        // concurrently with the snapshot copy. Retain buffers in `inner.pending_commit_runs` until
        // `BlockDevice::flush()` succeeds.
        {
            let _stage_guard =
                self.custom_stage.get().map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()));
            for run in runs {
                let ptr = self.window_ptr(run.start)?;
                let len = (run.end - run.start) as usize;
                let mut bytes = Vec::with_capacity(len);
                if !self.is_shared {
                    // SAFETY: Unshared `memory64` belongs strictly to one V8 isolate (no peer
                    // thread can write or call `SwapDaxState`), every page in `run` is mapped
                    // readable inside `base_ptr`'s reservation, and `_stage_guard` + `private_hps`
                    // prevent concurrent `STAGE_UNMAP(Keep)` / `force_cow_break`.
                    unsafe {
                        ptr::copy_nonoverlapping(ptr, bytes.as_mut_ptr(), len);
                        bytes.set_len(len);
                    }
                } else {
                    // SAFETY: On shared `memory64`, use relaxed byte-wide atomic loads so even if
                    // a peer isolate concurrently replaces DAX state and unfreezes writers, there
                    // is no non-atomic or mixed-width data-race UB in Rust.
                    unsafe {
                        let src = ptr.cast::<AtomicU8>();
                        let dst = bytes.as_mut_ptr();
                        for i in 0..len {
                            *dst.add(i) = (*src.add(i)).load(Ordering::Relaxed);
                        }
                        bytes.set_len(len);
                    }
                }
                inner.pending_commit_runs.push((run, bytes));
            }
        }

        // Snapshot copy is complete; immediately resume any paused shared-memory writers BEFORE
        // performing disk/RPC writeback and flush.
        drop(end_guard);

        for (run, bytes) in &inner.pending_commit_runs {
            self.backend.blocks().write(run.start, bytes).with_context(|| {
                format!("writing dirty run {:#x}..{:#x} to BlockDevice", run.start, run.end)
            })?;
        }

        self.backend.blocks().flush().context("flushing BlockDevice on DAX commit")?;
        inner.pending_commit_runs.clear();
        inner.pending_discards.clear();
        inner.private_pages_est = inner.private_pages_est.saturating_add(unique_pages);

        self.counters.dirty_pages_committed.fetch_add(unique_pages, Ordering::Relaxed);
        self.counters.commits.fetch_add(1, Ordering::Relaxed);

        let sub_pages = host_ps / DAX_PAGE_SIZE;
        let charged_private_4k = (inner.charged_private_hps.len() as u64).saturating_mul(sub_pages);
        let evicted_private_4k = self
            .custom_stage
            .get()
            .map_or(0, |s| s.evicted_private_hps_len().saturating_mul(sub_pages));
        let over_budget = self.private_budget_pages > 0
            && inner
                .private_pages_est
                .saturating_add(charged_private_4k)
                .saturating_add(evicted_private_4k)
                > self.private_budget_pages;
        // Release `self.inner` BEFORE calling `reclaim_with_quiesce` so `quiesce_fn` can never
        // deadlock with a peer isolate blocked inside `handle_fault`.
        drop(inner);

        if over_budget {
            // SAFETY: Caller's `commit_with_snapshot_and_quiesce` safety contract guarantees
            // `quiesce_fn` drains all peer shared-memory readers (or `!self.is_shared` runs
            // synchronously on the owning isolate with no concurrent accesses).
            let _ = unsafe { self.reclaim_with_quiesce(None, quiesce_fn) }?;
        }

        Ok(unique_pages)
    }

    /// Re-maps cold clean committed (and previously evicted clean private) host pages back to
    /// `PROT_NONE` + `state_table = 0` and drops their arena pins, delegating to
    /// [`Self::reclaim_with_quiesce`] with a no-op quiesce hook. Restricted to single-threaded
    /// unshared unit tests (board 15985).
    #[cfg(test)]
    pub fn reclaim(&self, max_pages: Option<u64>) -> Result<u64> {
        ensure!(
            !self.is_shared,
            "reclaim() without a quiesce barrier is forbidden on shared DAX attachments"
        );
        // SAFETY: Test-only unshared single-threaded caller; no Wasm thread runs concurrently.
        unsafe { self.reclaim_with_quiesce(max_pages, || ()) }
    }

    /// Two-phase reader-quiesced reclaim of cold clean committed host pages and clean private
    /// copies left behind by `STAGE_UNMAP(Private::Keep)`:
    ///
    /// 1. Under `inner`, atomically transitions all-clean host pages `state 1 -> 0` and collects
    ///    any `evicted_private_hps` whose PFNs are already `0`.
    /// 2. Drops `inner` and invokes `quiesce_fn()` so every peer V8 isolate drains any in-flight
    ///    Wasm load that passed `state >= 1` before step 1.
    /// 3. Re-acquires `inner`, verifies each candidate host page still has all PFNs `== 0` (not
    ///    concurrently re-faulted), and installs `PROT_NONE` + drops pins + notifies `cladefsd`.
    ///
    /// Dirty uncommitted pages (`state == 2`) are NEVER touched.
    ///
    /// # Safety
    /// - When `self.is_shared` is `true`, `quiesce_fn` MUST drain all in-flight shared-memory
    ///   Wasm readers on peer isolates (e.g. via `node_wasm_dax_quiesce`) before returning so
    ///   Phase 3 does not install `PROT_NONE` underneath a reader that already passed `state >= 1`.
    /// - When `self.is_shared` is `false`, the caller MUST execute this method synchronously on
    ///   the owning V8 isolate's thread with no concurrent Wasm memory accesses.
    ///
    /// Returns the number of 4 KiB pages reclaimed.
    pub unsafe fn reclaim_with_quiesce<Q>(
        &self,
        max_pages: Option<u64>,
        quiesce_fn: Q,
    ) -> Result<u64>
    where
        Q: FnOnce(),
    {
        if !self.window_aligned_to_host_page() {
            return Ok(0);
        }
        let host_ps = self.host_ps;
        let sub_pages = host_ps / DAX_PAGE_SIZE;
        let limit = max_pages.unwrap_or(u64::MAX);

        struct QuiescingHpsGuard<'a> {
            stage: Option<&'a V8CustomStage>,
            hps: &'a std::collections::BTreeMap<u64, Option<u64>>,
        }
        impl Drop for QuiescingHpsGuard<'_> {
            fn drop(&mut self) {
                if let Some(stage) = self.stage {
                    stage.remove_quiescing_hps(self.hps.keys().copied());
                }
            }
        }

        // Phase 1: flip clean host pages `1 -> 0` and collect evicted clean private copies,
        // skipping any host page overlapping queued failed-commit writeback snapshots (#2805),
        // snapshotting each candidate's publication generation (board 16025), and registering all
        // candidates in `stage.quiescing_hps` before releasing `inner` (#2803).
        let candidates: std::collections::BTreeMap<u64, Option<u64>> = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let aligned_end = (inner.disk_size / host_ps) * host_ps;
            let mut chosen = std::collections::BTreeMap::new();
            let mut planned_4k = 0u64;
            let overlaps_pending_commit = |hp: u64| {
                inner.pending_commit_runs.iter().any(|(r, _)| r.start < hp + host_ps && r.end > hp)
            };

            // Hold the leaf `stage.state` lock while clearing `state_table` `1 -> 0` and inserting
            // candidates into `state.quiescing_hps` so `STAGE_UNMAP(Keep)` can never observe
            // `state == 0` and install `PROT_NONE` before `quiesce_fn()` drains in-flight readers.
            let mut stage_state =
                self.custom_stage.get().map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()));
            if let Some(state) = stage_state.as_mut() {
                let mut evicted: Vec<u64> = state.evicted_private_hps.iter().copied().collect();
                evicted.sort_unstable();
                for hp_idx in evicted {
                    if planned_4k >= limit {
                        break;
                    }
                    let hp = hp_idx.saturating_mul(host_ps);
                    if hp.checked_add(host_ps).is_none_or(|e| e > self.window_len) {
                        continue;
                    }
                    if overlaps_pending_commit(hp) {
                        continue;
                    }
                    let all_zero = (0..sub_pages).all(|sub| {
                        let pfn = self.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
                        pfn < self.state_table.len()
                            && self.state_table[pfn].load(Ordering::Acquire) == 0
                    });
                    if all_zero
                        && chosen
                            .insert(hp_idx, inner.hp_publish_gen.get(&hp_idx).copied())
                            .is_none()
                    {
                        planned_4k += sub_pages;
                    }
                }
            }

            let mut hp = 0u64;
            while hp < aligned_end && planned_4k < limit {
                let hp_idx = hp / host_ps;
                if !chosen.contains_key(&hp_idx) && !overlaps_pending_commit(hp) {
                    let mut all_clean = true;
                    for sub in 0..sub_pages {
                        let pfn = self.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
                        if self.state_table[pfn].load(Ordering::Acquire) != 1 {
                            all_clean = false;
                            break;
                        }
                    }
                    if all_clean {
                        // Transition state_table 1 -> 0 BEFORE quiescing/unmapping so no new
                        // reader can enter while in-flight readers drain.
                        let mut reverted_all = true;
                        for sub in 0..sub_pages {
                            let pfn = self.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
                            if self.state_table[pfn]
                                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                                .is_err()
                            {
                                for undo in 0..sub {
                                    let undo_pfn = self.disk_to_pfn(hp + undo * DAX_PAGE_SIZE);
                                    self.state_table[undo_pfn].store(1, Ordering::Release);
                                }
                                reverted_all = false;
                                break;
                            }
                        }
                        if reverted_all
                            && chosen
                                .insert(hp_idx, inner.hp_publish_gen.get(&hp_idx).copied())
                                .is_none()
                        {
                            planned_4k += sub_pages;
                        }
                    }
                }
                hp += host_ps;
            }
            if !chosen.is_empty()
                && let Some(state) = stage_state.as_mut()
            {
                V8CustomStage::add_quiescing_hps_locked(state, chosen.keys().copied());
            }
            chosen
        };

        if candidates.is_empty() {
            return Ok(0);
        }
        let _quiesce_guard =
            QuiescingHpsGuard { stage: self.custom_stage.get().map(Arc::as_ref), hps: &candidates };

        // Phase 2: drain in-flight shared-memory Wasm readers WITHOUT holding `self.inner`.
        quiesce_fn();

        // Phase 3: re-acquire `self.inner` and install `PROT_NONE` only on host pages that are
        // still all-`0` AND were never republished after Phase 1 (preventing an obsolete barrier
        // from unmapping a page that was re-faulted and evicted a second time during `quiesce_fn`;
        // board 16025, review 547 #3541).
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut reclaimed_4k = 0u64;
        let mut reclaimed_uncharged_4k = 0u64;
        let mut reclaimed_runs: Vec<(u64, u64)> = Vec::new();
        let mut run_start: Option<u64> = None;
        let mut run_len = 0u64;

        for (&hp_idx, &snap_gen) in &candidates {
            let hp = hp_idx * host_ps;
            if hp + host_ps > self.window_len {
                continue;
            }
            if inner.hp_publish_gen.get(&hp_idx).copied() != snap_gen {
                continue;
            }
            let still_all_zero = (0..sub_pages).all(|sub| {
                let pfn = self.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
                pfn < self.state_table.len() && self.state_table[pfn].load(Ordering::Acquire) == 0
            });
            if !still_all_zero {
                continue;
            }
            inner.hp_publish_gen.remove(&hp_idx);
            inner.pins.remove(&hp_idx);
            if !inner.charged_private_hps.remove(&hp_idx) {
                reclaimed_uncharged_4k += sub_pages;
            }
            reclaimed_4k += sub_pages;
            match run_start {
                Some(start) if start + run_len == hp => run_len += host_ps,
                Some(start) => {
                    if let Some(stage) = self.custom_stage.get() {
                        stage.clear_private_range(start, run_len);
                    }
                    self.map_prot_none(start, run_len)?;
                    reclaimed_runs.push((start, run_len));
                    run_start = Some(hp);
                    run_len = host_ps;
                }
                None => {
                    run_start = Some(hp);
                    run_len = host_ps;
                }
            }
        }

        if let Some(start) = run_start {
            if let Some(stage) = self.custom_stage.get() {
                stage.clear_private_range(start, run_len);
            }
            self.map_prot_none(start, run_len)?;
            reclaimed_runs.push((start, run_len));
        }

        if let Some(client) = self.backend.client() {
            for (start, len) in reclaimed_runs {
                client.unmap(start, len).map_err(|errno| {
                    anyhow::anyhow!("external reclaim unmap({start:#x}, {len:#x}): {errno}")
                })?;
            }
        }

        if reclaimed_4k > 0 {
            inner.last_fault_end = 0;
            inner.private_pages_est =
                inner.private_pages_est.saturating_sub(reclaimed_uncharged_4k);
            self.counters.reclaimed_pages.fetch_add(reclaimed_4k, Ordering::Relaxed);
        }
        Ok(reclaimed_4k)
    }

    /// Discards `[off, off + len)` in `BlockDevice`, zeroes/unmaps the window range, and resets
    /// `state_table` cleanly, delegating to [`Self::unmap_with_quiesce`] with a no-op quiesce
    /// hook. Restricted to single-threaded unshared unit tests (board 15985).
    #[cfg(test)]
    pub fn unmap(&self, off: u64, len: u64) -> Result<()> {
        ensure!(
            !self.is_shared,
            "unmap() without a quiesce barrier is forbidden on shared DAX attachments"
        );
        // SAFETY: Test-only unshared single-threaded caller; no Wasm thread runs concurrently.
        unsafe { self.unmap_with_quiesce(off, len, || ()) }
    }

    /// Discards `[off, off + len)` in `BlockDevice`, trims overlapping queued retry snapshots,
    /// zeroes partially-unmapped host pages in place (preserving live sibling 4 KiB pages on
    /// 16 KiB arm64 hosts), and quiesces peer V8 isolates via `quiesce_fn` BEFORE replacing full
    /// discarded host pages with `PROT_NONE` and dropping arena pins.
    ///
    /// # Safety
    /// - When `self.is_shared` is `true`, `quiesce_fn` MUST drain all in-flight shared-memory
    ///   Wasm readers and writers on peer isolates (e.g. via `node_wasm_dax_quiesce`) before
    ///   returning so Phase 3 does not zero partial host pages or install `PROT_NONE` underneath
    ///   a peer access that already passed `state >= 1`.
    /// - When `self.is_shared` is `false`, the caller MUST execute this method synchronously on
    ///   the owning V8 isolate's thread with no concurrent Wasm memory accesses.
    pub unsafe fn unmap_with_quiesce<Q>(&self, off: u64, len: u64, quiesce_fn: Q) -> Result<()>
    where
        Q: FnOnce(),
    {
        ensure!(!self.read_only, "cannot unmap on a read-only DAX disk");
        if len == 0 {
            return Ok(());
        }
        ensure!(
            off.is_multiple_of(DAX_PAGE_SIZE) && len.is_multiple_of(DAX_PAGE_SIZE),
            "unmap range ({off:#x}, {len:#x}) must be 4 KiB aligned"
        );
        // On shared `memory64` attachments, peer isolates execute direct Wasm loads/stores on the
        // window and V8's `fault_cb` cannot acknowledge `node_wasm_dax_quiesce` without deadlocking
        // the quiesce barrier, so sub-host-page in-place zeroing cannot safely drain or exclude
        // peer accesses on 16 KiB hosts (review 549 #3543). Require host-page alignment on shared
        // attachments before discarding in `BlockDevice`.
        if self.is_shared {
            ensure!(
                self.window_aligned_to_host_page()
                    && off.is_multiple_of(self.host_ps)
                    && len.is_multiple_of(self.host_ps),
                "unmap range ({off:#x}, {len:#x}) on a shared DAX attachment must be aligned to \
                 host page size ({})",
                self.host_ps
            );
        }
        let end = off.checked_add(len).context("unmap off + len overflow")?;

        // Serialize against `commit_with_snapshot_and_quiesce` and `resize` without holding
        // `self.inner` across `quiesce_fn`.
        let _commit_guard = self.commit_lock.lock().unwrap_or_else(|e| e.into_inner());
        let host_ps = self.host_ps;
        let sub_pages = host_ps / DAX_PAGE_SIZE;

        struct QuiescingHpsGuard<'a> {
            stage: Option<&'a V8CustomStage>,
            hps: &'a std::collections::BTreeMap<u64, Option<u64>>,
        }
        impl Drop for QuiescingHpsGuard<'_> {
            fn drop(&mut self) {
                if let Some(stage) = self.stage {
                    stage.remove_quiescing_hps(self.hps.keys().copied());
                }
            }
        }

        let (full_hps, partial_zero_pages): (
            std::collections::BTreeMap<u64, Option<u64>>,
            Vec<(usize, u64)>,
        ) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(
                end <= inner.disk_size,
                "unmap range {off:#x}..{end:#x} exceeds diskSize ({:#x})",
                inner.disk_size
            );

            self.backend
                .blocks()
                .discard(off, len)
                .with_context(|| format!("BlockDevice::discard({off:#x}, {len:#x})"))?;
            insert_coalesced_range(&mut inner.pending_discards, off..end);
            // Apply discard ordering to any queued retry writeback batch so a subsequent commit
            // retry cannot restore bytes discarded after an earlier failed commit.
            trim_pending_runs(&mut inner.pending_commit_runs, off, end);

            let aligned_start = off.next_multiple_of(host_ps);
            let aligned_end = (end / host_ps) * host_ps;
            let mut full_hps = BTreeSet::new();
            let mut partial_zero_pages = Vec::new();

            // Hold the leaf `stage.state` lock (after `discard` IPC has completed) while clearing
            // `state_table` to 0 and inserting `full_hps` into `state.quiescing_hps` so
            // `STAGE_UNMAP(Keep)` cannot install `PROT_NONE` before `quiesce_fn()` finishes.
            let mut stage_state =
                self.custom_stage.get().map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()));

            // 1. Handle partial leading host page (if `off` is not host-page-aligned).
            let head_end = aligned_start.min(end);
            if off < head_end {
                self.prepare_partial_4k_range(
                    off,
                    head_end,
                    &mut full_hps,
                    &mut partial_zero_pages,
                );
            }

            // 2. Handle full host pages strictly inside `[aligned_start, aligned_end)`: clear
            //    `state_table` to 0 first and defer `PROT_NONE` + pin release until after
            //    `quiesce_fn()` drains in-flight readers.
            if aligned_start < aligned_end && self.window_aligned_to_host_page() {
                let mut cur = aligned_start;
                while cur < aligned_end {
                    let pfn = self.disk_to_pfn(cur);
                    self.state_table[pfn].store(0, Ordering::Release);
                    cur += DAX_PAGE_SIZE;
                }
                for hp_idx in aligned_start / host_ps..aligned_end / host_ps {
                    full_hps.insert(hp_idx);
                }
            } else if aligned_start < aligned_end {
                let mut cur = aligned_start;
                while cur < aligned_end {
                    let next = (cur + host_ps).min(aligned_end);
                    self.prepare_partial_4k_range(
                        cur,
                        next,
                        &mut full_hps,
                        &mut partial_zero_pages,
                    );
                    cur = next;
                }
            }

            // 3. Handle partial trailing host page (if `end` is not host-page-aligned).
            if aligned_end < end && aligned_end >= head_end {
                self.prepare_partial_4k_range(
                    aligned_end,
                    end,
                    &mut full_hps,
                    &mut partial_zero_pages,
                );
            }

            if !full_hps.is_empty()
                && let Some(state) = stage_state.as_mut()
            {
                V8CustomStage::add_quiescing_hps_locked(state, full_hps.iter().copied());
            }
            let full_hps: std::collections::BTreeMap<u64, Option<u64>> = full_hps
                .into_iter()
                .map(|hp_idx| (hp_idx, inner.hp_publish_gen.get(&hp_idx).copied()))
                .collect();
            (full_hps, partial_zero_pages)
        };

        if full_hps.is_empty() && partial_zero_pages.is_empty() {
            return Ok(());
        }
        let _quiesce_guard =
            QuiescingHpsGuard { stage: self.custom_stage.get().map(Arc::as_ref), hps: &full_hps };

        // Drain any in-flight shared-memory Wasm readers and writers WITHOUT holding `self.inner`
        // (#2709, #2804).
        quiesce_fn();

        // Re-acquire `self.inner` and complete both partial-page zeroing (under the leaf
        // `stage.state` lock so concurrent `STAGE_UNMAP(Keep)` / `force_cow_break` cannot race;
        // board 15984, review 547 #3537/#3538) and full-host-page `PROT_NONE` replacement.
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !partial_zero_pages.is_empty() && !self.revoked.load(Ordering::Acquire) {
            debug_assert!(
                !self.is_shared,
                "shared attachments enforce host-page-aligned unmap and never enter partial zeroing"
            );
            let mut stage_state =
                self.custom_stage.get().map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()));
            let stage_released = stage_state.as_ref().is_some_and(|s| s.released);
            if !stage_released {
                for (pfn, cur) in partial_zero_pages {
                    let st = self.state_table[pfn].load(Ordering::Acquire);
                    if st == 2 {
                        // A post-discard writer faulted and promoted 1 -> 2 during `quiesce_fn()`;
                        // preserve its dirty bytes (`handle_fault` already marked its host page
                        // private and recorded it in `charged_private_hps`).
                        continue;
                    }
                    let hp_start = (cur / host_ps) * host_ps;
                    let hp_idx = hp_start / host_ps;
                    if st == 0 {
                        // Revalidate that at least one sibling 4 KiB page inside this host page is
                        // still live (`state != 0`), proving the host page was NOT evicted or
                        // reclaimed to `PROT_NONE` during `quiesce_fn()`.
                        let sibling_live = (0..sub_pages).any(|sub| {
                            let sub_pfn = self.disk_to_pfn(hp_start + sub * DAX_PAGE_SIZE);
                            sub_pfn != pfn
                                && sub_pfn < self.state_table.len()
                                && self.state_table[sub_pfn].load(Ordering::Acquire) != 0
                        });
                        if !sibling_live {
                            continue;
                        }
                    } else if self.state_table[pfn]
                        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        // Concurrent post-discard writer promoted 1 -> 2; keep its dirty bytes.
                        continue;
                    }
                    let ptr = self.window_ptr(cur)?;
                    // SAFETY: `!self.is_shared` guarantees no concurrent peer Wasm thread; holding
                    // `commit_lock`, `inner`, and leaf `stage.state` serializes against concurrent
                    // `STAGE_UNMAP(Keep)` / `force_cow_break`, `STAGE_MAP`, `commit`, and
                    // `reclaim`; `st == 1` or `sibling_live` guarantees this host page is mapped RW.
                    unsafe {
                        self.write_subpage_bytes(ptr, None);
                    }
                    self.mark_host_page_private_locked(
                        &mut inner,
                        stage_state.as_deref_mut(),
                        hp_idx,
                    );
                    self.state_table[pfn].store(1, Ordering::Release);
                    inner.bump_hp_publish_gen(hp_idx);
                }
            }
        }

        let mut unmapped_runs: Vec<(u64, u64)> = Vec::new();
        let mut run_start: Option<u64> = None;
        let mut run_len = 0u64;

        for (&hp_idx, &snap_gen) in &full_hps {
            let hp = hp_idx * host_ps;
            if hp + host_ps > self.window_len {
                continue;
            }
            if inner.hp_publish_gen.get(&hp_idx).copied() != snap_gen {
                continue;
            }
            let still_all_zero = (0..sub_pages).all(|sub| {
                let pfn = self.disk_to_pfn(hp + sub * DAX_PAGE_SIZE);
                pfn < self.state_table.len() && self.state_table[pfn].load(Ordering::Acquire) == 0
            });
            if !still_all_zero {
                continue;
            }
            inner.hp_publish_gen.remove(&hp_idx);
            inner.pins.remove(&hp_idx);
            inner.charged_private_hps.remove(&hp_idx);
            if let Some(stage) = self.custom_stage.get() {
                stage.clear_private_range(hp, host_ps);
            }
            match run_start {
                Some(start) if start + run_len == hp => run_len += host_ps,
                Some(start) => {
                    self.map_prot_none(start, run_len)?;
                    unmapped_runs.push((start, run_len));
                    run_start = Some(hp);
                    run_len = host_ps;
                }
                None => {
                    run_start = Some(hp);
                    run_len = host_ps;
                }
            }
        }

        if let Some(start) = run_start {
            self.map_prot_none(start, run_len)?;
            unmapped_runs.push((start, run_len));
        }

        if let Some(client) = self.backend.client() {
            for (start, len) in unmapped_runs {
                client.unmap(start, len).map_err(|errno| {
                    anyhow::anyhow!("external discard unmap({start:#x}, {len:#x}): {errno}")
                })?;
            }
        }

        Ok(())
    }

    /// Prepares a sub-host-page 4 KiB discard range `[start, end)` before `quiesce_fn()`:
    /// clears discarded `state_table` entries to `0` and records either a full host page for
    /// `PROT_NONE` (when no sibling 4 KiB page is mapped) or individual `(pfn, disk_off)` slices
    /// to zero in-place after in-flight writers have drained (#2804).
    fn prepare_partial_4k_range(
        &self,
        start: u64,
        end: u64,
        full_hps: &mut BTreeSet<u64>,
        partial_zero_pages: &mut Vec<(usize, u64)>,
    ) {
        let host_ps = self.host_ps;
        let hp_start = (start / host_ps) * host_ps;
        let hp_end = hp_start + host_ps;
        let sub_pages = host_ps / DAX_PAGE_SIZE;

        // Check if any sibling 4 KiB page outside `[start, end)` inside this host page is mapped.
        let mut sibling_mapped = false;
        let mut any_mapped = false;
        for sub in 0..sub_pages {
            let sub_off = hp_start + sub * DAX_PAGE_SIZE;
            let pfn = self.disk_to_pfn(sub_off);
            let state = self.state_table[pfn].load(Ordering::Acquire);
            if state != 0 {
                any_mapped = true;
                if sub_off < start || sub_off >= end {
                    sibling_mapped = true;
                }
            }
        }

        if !any_mapped {
            // Host page is already PROT_NONE / state 0; nothing to unmap or zero.
            return;
        }

        if !sibling_mapped && self.window_aligned_to_host_page() && hp_end <= self.window_len {
            // Every mapped sub-page in this host page is inside the discarded range: clear
            // `state_table` to 0 now and let the caller quiesce before `PROT_NONE`.
            for sub in 0..sub_pages {
                let pfn = self.disk_to_pfn(hp_start + sub * DAX_PAGE_SIZE);
                self.state_table[pfn].store(0, Ordering::Release);
            }
            full_hps.insert(hp_start / host_ps);
            return;
        }

        // Live siblings exist in this host page: clear discarded sub-pages to `state == 0` now so
        // pre-discard writers drain during `quiesce_fn()` before Phase 3 zeroes them in-place.
        let mut cur = start;
        while cur < end {
            let pfn = self.disk_to_pfn(cur);
            if self.state_table[pfn].load(Ordering::Acquire) != 0 {
                self.state_table[pfn].store(0, Ordering::Release);
                partial_zero_pages.push((pfn, cur));
            }
            cur += DAX_PAGE_SIZE;
        }
    }

    /// Grows `BlockDevice` capacity online up to `window_len` and updates `disk_size`.
    pub fn resize(&self, new_size: u64) -> Result<()> {
        ensure!(!self.read_only, "cannot resize a read-only DAX disk");
        ensure!(
            new_size > 0 && new_size.is_multiple_of(DAX_PAGE_SIZE),
            "newSize ({new_size}) must be a positive multiple of 4 KiB"
        );
        ensure!(
            new_size <= self.window_len,
            "newSize ({new_size}) exceeds windowLen ({})",
            self.window_len
        );

        let _commit_guard = self.commit_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(
            new_size >= inner.disk_size,
            "online shrink not supported ({new_size} < current diskSize {})",
            inner.disk_size
        );
        if new_size == inner.disk_size {
            return Ok(());
        }

        // Grow or verify cell capacity (including CoW/B-tree headroom, boards 15833, 15854) before
        // resizing the BlockDevice.
        self.backend.ensure_capacity_for(new_size)?;

        // Never flush pending uncommitted discards prematurely during resize (mirrors cladefsd
        // `handler.rs::resize_disk`).
        let old_disk_size = inner.disk_size;
        self.backend
            .blocks()
            .resize(new_size)
            .with_context(|| format!("BlockDevice::resize({new_size})"))?;
        if inner.pending_discards.is_empty() {
            self.backend.blocks().flush().context("flushing BlockDevice after online resize")?;
        }
        inner.disk_size = new_size;

        // If `old_disk_size` fell strictly inside a host page (e.g. 4 KiB-aligned disk on a 16 KiB
        // Apple Silicon host) and that tail host page is already resident, zero the newly exposed
        // sub-pages in place and publish them as clean (`state == 1`) so subsequent faults never
        // overwrite dirty sibling sub-pages in that host page.
        let host_ps = self.host_ps;
        if !old_disk_size.is_multiple_of(host_ps) {
            let tail_hp = (old_disk_size / host_ps) * host_ps;
            let tail_hp_end = tail_hp + host_ps;
            let mut tail_resident = false;
            let mut cur = tail_hp;
            while cur < old_disk_size {
                if self.state_table[self.disk_to_pfn(cur)].load(Ordering::Acquire) != 0 {
                    tail_resident = true;
                    break;
                }
                cur += DAX_PAGE_SIZE;
            }
            if tail_resident {
                let exposed_end = tail_hp_end.min(new_size);
                let mut sub = old_disk_size;
                while sub < exposed_end {
                    let ptr = self.window_ptr(sub)?;
                    // SAFETY: The tail host page is already mapped RW (anon read-copy, since
                    // `old_disk_size < tail_hp_end`) and `sub` is newly exposed with `state == 0`.
                    unsafe {
                        ptr::write_bytes(ptr, 0, DAX_PAGE_SIZE as usize);
                    }
                    let pfn = self.disk_to_pfn(sub);
                    if self.state_table[pfn]
                        .compare_exchange(0, 1, Ordering::Release, Ordering::Relaxed)
                        .is_ok()
                    {
                        inner.bump_hp_publish_gen(tail_hp / host_ps);
                    }
                    sub += DAX_PAGE_SIZE;
                }
            }
        }
        Ok(())
    }

    /// Revokes every arena mapping in `[phys_base, phys_base + window_len)`, drains any external
    /// `cladefsd` receiver callbacks, and only then releases held arena slab pins and the
    /// backing-store attachment reservation.
    ///
    /// Idempotent; must be called after V8 has detached (`node_wasm_dax_detach`) and before the
    /// backing `WebAssembly.Memory` is unmapped.
    pub fn revoke_window(&self) {
        if self.revoked.swap(true, Ordering::AcqRel) {
            return;
        }
        // 1. Clear all state_table entries to 0 and mark custom stage released before revoking
        //    mappings so no new access can enter.
        for slot in &self.state_table {
            slot.store(0, Ordering::Release);
        }
        if let Some(stage) = self.custom_stage.get() {
            stage.release();
        }
        // 2. Replace the entire DAX window `[0, window_len)` with `PROT_NONE | MAP_ANON |
        //    MAP_FIXED` so NO shared `arena_fd` mapping can outlive its pins or expose recycled
        //    arena slots if JavaScript retains the `WebAssembly.Memory`.
        if let Err(err) = self.map_prot_none(0, self.window_len) {
            log::error!("cladefs_node_dax: revoke_window PROT_NONE failed: {err:#}");
        }
        // 3. Synchronously unmap on external `cladefsd` and drain receiver-thread callbacks ONLY
        //    if THIS attachment actually registered its `V8CustomStage` (identity-checked so a
        //    failed second attachment can never detach an already-active stage on the same client).
        if let Some(stage) = self.custom_stage.get()
            && let Some(client) = self.backend.client()
        {
            let expected: Arc<dyn CustomStage> = stage.clone();
            if let Err(err) = client.detach_custom_window_if(&expected) {
                log::warn!("cladefs_node_dax: detach_custom_window_if during revoke: {err:#}");
            }
        }
        // 4. Release all embedded arena slab pins and unregister exclusive backing ownership.
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.pins.clear();
            inner.charged_private_hps.clear();
        }
        ATTACHED_BACKING_PTRS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(self.base_ptr as usize));
    }

    /// Drops all held arena slab pins after revoking active window mappings.
    pub fn release_pins(&self) {
        self.revoke_window();
    }
}

impl Drop for DaxAttachment {
    fn drop(&mut self) {
        self.revoke_window();
    }
}

/// Pure-Rust C ABI fault callback passed to `node_wasm_dax_attach`.
///
/// # Safety
/// `ctx` must be null or point to a live pinned [`DaxAttachment`] whose lifetime spans until
/// `node_wasm_dax_detach` returns.
pub unsafe extern "C" fn dax_fault_trampoline(
    ctx: *mut c_void,
    dax_offset: u64,
    access_size: u32,
    is_write: bool,
) {
    if ctx.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `ctx` is a valid `&DaxAttachment` kept alive until `node_wasm_dax_detach`.
        let attachment = unsafe { &*ctx.cast::<DaxAttachment>() };
        attachment.handle_fault(dax_offset, access_size, is_write);
    }));
}

/// Sorts, deduplicates, and coalesces dirty 4 KiB PFNs into contiguous disk byte ranges.
/// Returns `(coalesced_runs, unique_page_count)`.
pub fn coalesce_dirty_runs(
    pfns: &mut Vec<u32>,
    pfn_base: u32,
    disk_size: u64,
) -> (Vec<Range<u64>>, u64) {
    if pfns.is_empty() {
        return (Vec::new(), 0);
    }
    pfns.sort_unstable();
    pfns.dedup();

    let mut runs: Vec<Range<u64>> = Vec::new();
    let mut unique = 0u64;
    for &pfn in pfns.iter() {
        if pfn < pfn_base {
            continue;
        }
        let start = u64::from(pfn - pfn_base) * DAX_PAGE_SIZE;
        if start >= disk_size {
            continue;
        }
        let end = (start + DAX_PAGE_SIZE).min(disk_size);
        unique += 1;
        match runs.last_mut() {
            Some(last) if last.end == start => last.end = end,
            _ => runs.push(start..end),
        }
    }
    (runs, unique)
}

fn insert_coalesced_range(ranges: &mut Vec<Range<u64>>, mut range: Range<u64>) {
    if range.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(ranges.len() + 1);
    let mut inserted = false;
    for existing in ranges.drain(..) {
        if existing.end < range.start {
            out.push(existing);
        } else if range.end < existing.start {
            if !inserted {
                out.push(range.clone());
                inserted = true;
            }
            out.push(existing);
        } else {
            range.start = range.start.min(existing.start);
            range.end = range.end.max(existing.end);
        }
    }
    if !inserted {
        out.push(range);
    }
    *ranges = out;
}

fn trim_pending_runs(pending: &mut Vec<(Range<u64>, Vec<u8>)>, disc_start: u64, disc_end: u64) {
    if disc_start >= disc_end || pending.is_empty() {
        return;
    }
    let mut kept = Vec::with_capacity(pending.len());
    for (run, bytes) in pending.drain(..) {
        if run.end <= disc_start || run.start >= disc_end {
            kept.push((run, bytes));
        } else if disc_start <= run.start && disc_end >= run.end {
            // Fully discarded: drop queued writeback bytes.
        } else {
            if run.start < disc_start {
                let prefix_len = (disc_start - run.start) as usize;
                kept.push((run.start..disc_start, bytes[..prefix_len].to_vec()));
            }
            if disc_end < run.end {
                let suffix_off = (disc_end - run.start) as usize;
                kept.push((disc_end..run.end, bytes[suffix_off..].to_vec()));
            }
        }
    }
    *pending = kept;
}

fn range_overlaps_any(ranges: &[Range<u64>], query: Range<u64>) -> bool {
    let idx = ranges.partition_point(|r| r.end <= query.start);
    ranges.get(idx).is_some_and(|r| r.start < query.end)
}

fn range_contained_in_any(ranges: &[Range<u64>], query: Range<u64>) -> bool {
    let idx = ranges.partition_point(|r| r.end <= query.start);
    ranges.get(idx).is_some_and(|r| r.start <= query.start && r.end >= query.end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{
        LocalDaemonOptions, create_disk_cell, fork_disk_cell, open_disk_cell, start_local,
    };
    use cladefs_core::host_cell::DEFAULT_TENANT;

    /// Emulates V8's `RearmDaxDirty` over a `DaxAttachment` for pure-Rust unit tests:
    /// emits ONLY distinct PFNs whose `state_table` CAS `2 -> 1` actually succeeded.
    fn emulate_rearm_dirty(att: &DaxAttachment, out: &mut [u32]) -> usize {
        let count = att.dirty_count.swap(0, Ordering::AcqRel);
        let mut rearmed = 0usize;
        if count > att.dirty_cap {
            for pfn in 0..att.state_table.len() {
                if att.state_table[pfn]
                    .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    if rearmed < out.len() {
                        out[rearmed] = pfn as u32;
                    }
                    rearmed += 1;
                }
            }
            return rearmed;
        }
        let recorded = count as usize;
        for i in 0..recorded {
            let pfn = att.dirty_list[i].load(Ordering::Acquire);
            if (pfn as usize) < att.state_table.len()
                && att.state_table[pfn as usize]
                    .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                if rearmed < out.len() {
                    out[rearmed] = pfn;
                }
                rearmed += 1;
            }
        }
        rearmed
    }

    #[test]
    fn coalesce_dirty_runs_dedups_sorts_and_merges() {
        let mut pfns = vec![12, 10, 11, 10, 20, 13, 21, 5];
        let (runs, unique) = coalesce_dirty_runs(&mut pfns, 10, 16 * DAX_PAGE_SIZE);
        assert_eq!(unique, 6);
        assert_eq!(runs, vec![0..4 * DAX_PAGE_SIZE, 10 * DAX_PAGE_SIZE..12 * DAX_PAGE_SIZE]);
    }

    #[test]
    fn trim_pending_runs_handles_full_partial_and_interior_discards() {
        let mut pending = vec![
            (0..4 * DAX_PAGE_SIZE, vec![0xAAu8; (4 * DAX_PAGE_SIZE) as usize]),
            (8 * DAX_PAGE_SIZE..10 * DAX_PAGE_SIZE, vec![0xBBu8; (2 * DAX_PAGE_SIZE) as usize]),
            (12 * DAX_PAGE_SIZE..14 * DAX_PAGE_SIZE, vec![0xCCu8; (2 * DAX_PAGE_SIZE) as usize]),
        ];
        // Interior split on run 0: discard [4 KiB, 12 KiB).
        trim_pending_runs(&mut pending, DAX_PAGE_SIZE, 3 * DAX_PAGE_SIZE);
        // Prefix trim on run 1 + full drop on run 2: discard [8 KiB*4=32 KiB, 14*4 KiB) wait:
        // Discard [8*4K, 9*4K) trims prefix of run 1.
        trim_pending_runs(&mut pending, 8 * DAX_PAGE_SIZE, 9 * DAX_PAGE_SIZE);
        // Full discard of run 2.
        trim_pending_runs(&mut pending, 12 * DAX_PAGE_SIZE, 14 * DAX_PAGE_SIZE);

        let ranges: Vec<Range<u64>> = pending.iter().map(|(r, _)| r.clone()).collect();
        assert_eq!(
            ranges,
            vec![
                0..DAX_PAGE_SIZE,
                3 * DAX_PAGE_SIZE..4 * DAX_PAGE_SIZE,
                9 * DAX_PAGE_SIZE..10 * DAX_PAGE_SIZE,
            ]
        );
        assert_eq!(pending[0].1.len(), DAX_PAGE_SIZE as usize);
        assert!(pending[0].1.iter().all(|&b| b == 0xAA));
        assert_eq!(pending[1].1.len(), DAX_PAGE_SIZE as usize);
        assert!(pending[1].1.iter().all(|&b| b == 0xAA));
        assert_eq!(pending[2].1.len(), DAX_PAGE_SIZE as usize);
        assert!(pending[2].1.iter().all(|&b| b == 0xBB));
    }

    /// Shared process-global test daemon whose backing `TempDir` stays alive for the entire test
    /// binary so sibling tests running in parallel never delete the daemon's data directory.
    fn test_daemon() -> &'static libcladefs::Daemon {
        static DAEMON: OnceLock<(tempfile::TempDir, libcladefs::Daemon)> = OnceLock::new();
        &DAEMON
            .get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let daemon = start_local(LocalDaemonOptions {
                    dir: dir.path().to_path_buf(),
                    memory_bytes: Some(256 << 20),
                    master_key_file: None,
                    kms_url: None,
                    disk_headroom_bytes: Some(1 << 20),
                    cache_cap_bytes: None,
                })
                .unwrap();
                (dir, daemon)
            })
            .1
    }

    #[test]
    fn embedded_dax_arena_mmap_cow_commit_unmap_resize_reclaim() {
        let _daemon = test_daemon();

        let disk_size = 512 * 1024; // 512 KiB
        let window_len = 2 * 1024 * 1024; // 2 MiB
        let capacity = 4 * 1024 * 1024;

        // 1. Create and seed base disk with aligned 64 KiB + unaligned 4 KiB data, make version.
        let base = create_disk_cell(DEFAULT_TENANT, capacity, disk_size).unwrap();
        let pattern_a = vec![0xA5u8; 64 * 1024];
        base.blocks().write(0, &pattern_a).unwrap();
        let pattern_b = vec![0x5Au8; 4096];
        // Write 4 KiB at 128 KiB + 4 KiB (unaligned on 16 KiB macOS arm64).
        base.blocks().write(128 * 1024 + 4096, &pattern_b).unwrap();
        base.blocks().flush().unwrap();
        let v1 = base.make_version(None).unwrap();
        base.close().unwrap();
        drop(base);

        // 2. Fork v1 into two concurrent DAX attachments (VM A & VM B).
        let fork_a = Arc::new(fork_disk_cell(DEFAULT_TENANT, v1, capacity).unwrap());
        let fork_b = Arc::new(fork_disk_cell(DEFAULT_TENANT, v1, capacity).unwrap());
        let cell_a = fork_a.cell_id();

        let ram_bytes = 64 * 1024usize;
        let phys_base = 128 * 1024u64; // Leaves [64 KiB, 128 KiB) as a PROT_NONE guard hole!
        let total_bytes = (phys_base + window_len) as usize;

        let mem_a = reserve_external_memory64(ram_bytes, total_bytes).unwrap();
        let mem_b = reserve_external_memory64(ram_bytes, total_bytes).unwrap();

        // SAFETY: `mem_a` and `mem_b` are freshly reserved exclusive `total_bytes` allocations
        // kept alive until after `att_a` and `att_b` drop.
        let att_a = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork_a),
                mem_a,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: Some(4),
                },
            )
        }
        .unwrap();
        // SAFETY: Same as `att_a` above.
        let att_b = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork_b),
                mem_b,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        // 2b. Verify [ramBytes, physBase) PROT_NONE guard hole stays state 0 on fault!
        att_a.handle_fault(0, 8, false);
        assert_eq!(att_a.state_table[0].load(Ordering::Acquire), 0);

        let dax_off_0 = phys_base - ram_bytes as u64;

        // 3. Demand-fault read at disk offset 0 on both VMs -> zero-copy shared arena mmap!
        att_a.handle_fault(dax_off_0, 8, false);
        att_b.handle_fault(dax_off_0, 8, false);
        assert!(att_a.stats().arena_mmap_pages > 0, "VM A should use zero-copy arena mmap");
        assert!(att_b.stats().arena_mmap_pages > 0, "VM B should use zero-copy arena mmap");

        // Verify base data matches on both VMs.
        // SAFETY: Faulted 64 KiB at phys_base + 0.
        let slice_a =
            unsafe { std::slice::from_raw_parts(mem_a.add(phys_base as usize), 64 * 1024) };
        // SAFETY: Faulted 64 KiB at phys_base + 0.
        let slice_b =
            unsafe { std::slice::from_raw_parts(mem_b.add(phys_base as usize), 64 * 1024) };
        assert_eq!(slice_a, pattern_a.as_slice());
        assert_eq!(slice_b, pattern_a.as_slice());

        // 4. Isolated COW writes: VM A writes 8 pages (overflowing dirty_cap=4!), VM B writes page 1.
        for p in 0u64..8 {
            att_a.fault_write_for_test(dax_off_0 + p * DAX_PAGE_SIZE);
            // SAFETY: Offset p*4096 is mapped RW and marked dirty.
            unsafe {
                *mem_a.add(phys_base as usize + (p * DAX_PAGE_SIZE) as usize) = 0x10 + p as u8;
            }
        }
        // SAFETY: Offset 0 + 1 is mapped RW and marked dirty.
        unsafe {
            *mem_a.add(phys_base as usize + 1) = 0x22;
        }
        // VM B must still see original 0xA5 at offset 0!
        // SAFETY: Offset 0 is mapped in VM B.
        assert_eq!(unsafe { *mem_b.add(phys_base as usize) }, 0xA5);

        att_b.fault_write_for_test(dax_off_0 + 4096);
        // SAFETY: Offset 4096 is mapped RW and marked dirty in VM B.
        unsafe {
            *mem_b.add(phys_base as usize + 4096) = 0x99;
        }
        // VM A must still see its own byte at offset 4096!
        // SAFETY: Offset 4096 is mapped in VM A.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize + 4096) }, 0x11);

        // 5. Commit VM A (dirty_list overflow fallback: 8 > dirty_cap=4!), reclaim clean pages,
        //    verify re-fault reads committed bytes.
        let committed = att_a.commit_with_rearm(|buf| emulate_rearm_dirty(&att_a, buf)).unwrap();
        assert_eq!(committed, 8);
        let reclaimed = att_a.reclaim(None).unwrap();
        assert!(reclaimed > 0, "reclaim should release clean mapped pages");
        att_a.handle_fault(dax_off_0, 8, false);
        // SAFETY: Re-faulted offset 0 after reclaim.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize) }, 0x10);
        // SAFETY: Re-faulted offset 1 after reclaim.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize + 1) }, 0x22);

        // 6. Unmap (discard) offset 0..4096, resize online to 1 MiB, write into grown tail,
        //    also verify discard -> rewrite -> commit persists rewritten bytes on page 1!
        att_a.unmap(0, 4096).unwrap();
        att_a.unmap(4096, 4096).unwrap();
        att_a.fault_write_for_test(dax_off_0 + 4096);
        // SAFETY: Rewritten page 1 after discard.
        unsafe {
            *mem_a.add(phys_base as usize + 4096) = 0x6B;
        }
        att_a.resize(1024 * 1024).unwrap();
        assert_eq!(att_a.disk_size(), 1024 * 1024);
        att_a.fault_write_for_test(dax_off_0 + 512 * 1024);
        // SAFETY: Grown tail page at 512 KiB is mapped RW.
        unsafe {
            *mem_a.add(phys_base as usize + 512 * 1024) = 0x77;
        }
        let committed2 = att_a.commit_with_rearm(|buf| emulate_rearm_dirty(&att_a, buf)).unwrap();
        assert_eq!(committed2, 2);

        // 7. Close VM A and VM B, unmap memory reservations, reopen VM A and verify persistence!
        drop(att_a);
        drop(att_b);
        fork_a.close().unwrap();
        fork_b.close().unwrap();
        drop(fork_a);
        drop(fork_b);
        // SAFETY: Releasing external mmap reservations after attachments dropped.
        unsafe {
            external_memory_deleter(mem_a.cast(), total_bytes, total_bytes as *mut c_void);
            external_memory_deleter(mem_b.cast(), total_bytes, total_bytes as *mut c_void);
        }

        let reopened = open_disk_cell(cell_a).unwrap();
        assert_eq!(reopened.blocks().size().unwrap(), 1024 * 1024);
        let mut check = vec![0u8; 4096];
        reopened.blocks().read(0, &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0), "discarded page 0 must read back zeros");
        let mut check_p1 = [0u8; 16];
        reopened.blocks().read(4096, &mut check_p1).unwrap();
        assert_eq!(check_p1[0], 0x6B, "page 1 rewritten after discard must persist");
        let mut check_tail = [0u8; 16];
        reopened.blocks().read(512 * 1024, &mut check_tail).unwrap();
        assert_eq!(check_tail[0], 0x77);
        reopened.close().unwrap();
    }

    /// Recording `CustomStage` representing a peer HVF/KVM VM connected to the same `cladefsd`
    /// Unix socket as a `cladefs_node_dax` `unkernel` sandbox.
    struct PeerRecordingStage {
        window_len: u64,
        host_ps: u64,
        mapped: Mutex<HashMap<u64, PhysLocation>>,
    }

    impl CustomStage for PeerRecordingStage {
        fn size(&self) -> u64 {
            self.window_len
        }

        fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
            let mut m = self.mapped.lock().unwrap();
            let first = offset / self.host_ps;
            let count = len / self.host_ps;
            for i in 0..count {
                m.insert(
                    first + i,
                    PhysLocation { arena: phys.arena, offset: phys.offset + i * self.host_ps },
                );
            }
            Ok(())
        }

        fn unmap(&self, offset: u64, len: u64, _private: Private) -> std::io::Result<()> {
            let mut m = self.mapped.lock().unwrap();
            let first = offset / self.host_ps;
            let count = len / self.host_ps;
            for i in 0..count {
                m.remove(&(first + i));
            }
            Ok(())
        }

        fn remap(
            &self,
            offset: u64,
            len: u64,
            private: Private,
            anew: &[Anew],
        ) -> std::io::Result<()> {
            self.unmap(offset, len, private)?;
            for entry in anew {
                if let Anew::Map { offset, phys, len } = *entry {
                    self.map(offset, phys, len)?;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn external_cladefsd_shared_page_cache_and_eviction() {
        use crate::daemon::{
            create_disk_cell_with_socket, fork_disk_cell_with_socket, open_disk_cell_with_socket,
        };
        use cladefs_wire::DaemonConnection;

        let daemon = test_daemon();
        let sock_dir = tempfile::tempdir().unwrap();
        let sock_path = sock_dir.path().join("cladefsd.sock");
        daemon.serve_vm_processes(&sock_path).unwrap();

        let disk_size = 512 * 1024;
        let window_len = 2 * 1024 * 1024;
        let capacity = 4 * 1024 * 1024;

        // 1. Seed a base disk cell over `cladefsd.sock` and mint immutable version `v1`.
        let base =
            create_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, capacity, disk_size)
                .unwrap();
        let pattern = vec![0xC3u8; 64 * 1024];
        base.blocks().write(0, &pattern).unwrap();
        base.blocks().flush().unwrap();
        let v1 = base.make_version(None).unwrap();
        base.close().unwrap();
        drop(base);

        // 2. Fork `v1` into TWO clients on the SAME `cladefsd.sock`:
        //    - VM A: `cladefs_node_dax` (`unkernel` memory64 DAX via `DiskBackend::External`)
        //    - VM B: peer `CellClient` (simulating an HVF or KVM VM sharing the same `cladefsd`)
        let fork_a = Arc::new(
            fork_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, v1, capacity, false)
                .unwrap(),
        );
        let cell_a = fork_a.cell_id();

        let peer_backend = Arc::new(
            fork_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, v1, capacity, false)
                .unwrap(),
        );
        let peer_client = peer_backend.client().unwrap().clone();
        let host_ps = slabs::page_size();
        let peer_stage = Arc::new(PeerRecordingStage {
            window_len,
            host_ps,
            mapped: Mutex::new(HashMap::new()),
        });
        peer_client.attach_custom_window(peer_stage.clone()).unwrap();

        // 3. Prove both VMs received the EXACT SAME kernel arena inode (`st_ino`)!
        assert!(!fork_a.arena_inos().is_empty());
        assert_eq!(
            fork_a.arena_inos(),
            peer_backend.arena_inos(),
            "unkernel VM and HVF/KVM peer must map the exact same cladefsd arena inode"
        );

        let ram_bytes = 64 * 1024usize;
        let phys_base = 128 * 1024u64;
        let total_bytes = (phys_base + window_len) as usize;
        let mem_a = reserve_external_memory64(ram_bytes, total_bytes).unwrap();
        // SAFETY: `mem_a` is a freshly reserved exclusive `total_bytes` allocation kept alive
        // until after `att_a` drops.
        let att_a = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork_a),
                mem_a,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        let dax_off_0 = phys_base - ram_bytes as u64;

        // 4. Demand-fault offset 0 in VM A and warm-map the same extent in peer VM B.
        att_a.handle_fault(dax_off_0, 8, false);
        let stats_a = att_a.stats();
        assert!(stats_a.external_daemon);
        assert!(stats_a.arena_mmap_pages > 0, "external unkernel DAX must map arena pages");

        // Map the exact same extent into peer VM B via `map_many_warm`.
        let runs_b = peer_backend.blocks().runs(0, 64 * 1024).unwrap();
        let (extent_b, ext_off_b) = match runs_b.first() {
            Some((_, Some(Contents::Extent { extent, offset }))) => (*extent, *offset),
            other => panic!("expected extent run at offset 0, got {other:?}"),
        };
        peer_client
            .map_many_warm(&[WindowMapping {
                window_offset: 0,
                len: 64 * 1024,
                contents: MappingContents::Extent { extent: extent_b, offset: ext_off_b },
            }])
            .unwrap();

        // 5. Prove BOTH VMs map the EXACT SAME `(arena_id, phys_offset)` physical host page!
        let phys_a = att_a.mapped_phys(0).expect("VM A must have a mapped PhysLocation at 0");
        let phys_b = peer_stage
            .mapped
            .lock()
            .unwrap()
            .get(&0)
            .copied()
            .expect("peer VM B must have a mapped PhysLocation at 0");
        assert_eq!(
            phys_a, phys_b,
            "unkernel VM A and peer VM B must share the exact same physical host page cache frame"
        );

        // Verify bytes read from VM A match the seeded pattern.
        // SAFETY: Faulted 64 KiB at phys_base + 0.
        let slice_a =
            unsafe { std::slice::from_raw_parts(mem_a.add(phys_base as usize), 64 * 1024) };
        assert_eq!(slice_a, pattern.as_slice());

        // 6. COW write in VM A at offset 0 -> verify arena bytes in peer VM B stay untouched!
        att_a.fault_write_for_test(dax_off_0);
        // SAFETY: Offset 0 is mapped RW and marked dirty.
        unsafe {
            *mem_a.add(phys_base as usize) = 0x7E;
        }
        let mut peer_arena_byte = [0u8; 1];
        // SAFETY: Reading 1 byte at `phys_b.offset` from peer's open arena fd.
        let pread_n = unsafe {
            libc::pread(
                peer_client.physical_memory().as_raw_fd(),
                peer_arena_byte.as_mut_ptr().cast(),
                1,
                phys_b.offset as libc::off_t,
            )
        };
        assert_eq!(pread_n, 1);
        assert_eq!(
            peer_arena_byte[0], 0xC3,
            "COW write in unkernel VM A must NOT mutate shared arena page seen by peer VM B"
        );

        // 6b. Attempting a second attachment on the SAME external CellClient (different backing
        //     pointer) must fail with EEXIST without detaching `att_a`'s active custom stage!
        let mem_dup = reserve_external_memory64(ram_bytes, total_bytes).unwrap();
        // SAFETY: `mem_dup` is a freshly reserved exclusive `total_bytes` allocation.
        let dup_res = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork_a),
                mem_dup,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        };
        assert!(dup_res.is_err(), "second attachment on same CellClient must fail");
        // SAFETY: Release unused `mem_dup` reservation.
        unsafe {
            external_memory_deleter(mem_dup.cast(), total_bytes, total_bytes as *mut c_void);
        }

        // 7. Simulate `cladefsd` memory-governor eviction (`STAGE_UNMAP` with `Private::Keep`):
        //    - Host page 0 has dirty 4 KiB page 0 -> MUST be preserved!
        //    - Host page 1 (at `host_ps`) is clean -> MUST be evicted (`state == 0`, `evicted_pages > 0`)!
        let stage_a = att_a.custom_stage.get().unwrap();
        stage_a.unmap(0, 64 * 1024, Private::Keep).unwrap();
        assert_eq!(
            att_a.state_table[att_a.disk_to_pfn(0)].load(Ordering::Acquire),
            2,
            "dirty COW page 0 must survive STAGE_UNMAP(Private::Keep)"
        );
        // SAFETY: Dirty COW page 0 is still mapped RW.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize) }, 0x7E);
        assert_eq!(
            att_a.state_table[att_a.disk_to_pfn(host_ps)].load(Ordering::Acquire),
            0,
            "clean host page 1 must be evicted to state 0 on STAGE_UNMAP(Private::Keep)"
        );
        assert!(att_a.stats().evicted_pages > 0, "evicted_pages counter must increment");
        assert!(
            stage_a.evicted_private_hps_len() > 0,
            "evicted clean pages must be tracked for quiesced reclaim"
        );
        // Reclaim must release evicted clean private copies even while their PFNs are 0!
        let reclaimed_evicted = att_a.reclaim(None).unwrap();
        assert!(reclaimed_evicted > 0, "reclaim must release evicted_private_hps");
        assert_eq!(stage_a.evicted_private_hps_len(), 0);

        // 7b. Verify `STAGE_REMAP(Private::Keep, Anew::Map)` does NOT overwrite dirty COW page 0!
        stage_a
            .remap(
                0,
                64 * 1024,
                Private::Keep,
                &[Anew::Map { offset: 0, phys: phys_a, len: host_ps }],
            )
            .unwrap();
        // SAFETY: Dirty COW page 0 must still hold `0x7E`, NOT reverted to `0xC3`!
        let byte0 = unsafe { *mem_a.add(phys_base as usize) };
        assert_eq!(
            byte0, 0x7E,
            "STAGE_REMAP(Private::Keep) must NOT overwrite private dirty COW bytes"
        );

        // Re-faulting evicted clean page 1 transparently reloads 0xC3 from `cladefsd`.
        att_a.handle_fault(dax_off_0 + host_ps, 8, false);
        // SAFETY: Re-faulted host page 1.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize + host_ps as usize) }, 0xC3);

        // 8. Commit VM A, reclaim clean pages, detach (revoke_window), reattach on SAME external
        //    CellClient, then close & reopen via `cladefsd.sock`, verifying `0x7E` persisted!
        let committed = att_a.commit_with_rearm(|buf| emulate_rearm_dirty(&att_a, buf)).unwrap();
        assert_eq!(committed, 1);
        let reclaimed = att_a.reclaim(None).unwrap();
        assert!(reclaimed > 0);

        att_a.revoke_window();
        drop(att_a);
        // Reattaching a fresh `DaxAttachment` on the same external `fork_a` must succeed cleanly!
        // SAFETY: `mem_a` is live and exclusive after `att_a.revoke_window()` + drop.
        let att_a2 = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork_a),
                mem_a,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();
        att_a2.handle_fault(dax_off_0, 8, false);
        // SAFETY: Re-faulted offset 0 after external detach+reattach.
        assert_eq!(unsafe { *mem_a.add(phys_base as usize) }, 0x7E);
        drop(att_a2);

        fork_a.close().unwrap();
        drop(fork_a);
        peer_backend.close().unwrap();
        drop(peer_client);
        drop(peer_backend);
        // Verify another raw DaemonConnection still reaches the daemon cleanly.
        let reopened = open_disk_cell_with_socket(Some(&sock_path), cell_a, true).unwrap();
        let mut verify_buf = [0u8; 16];
        reopened.blocks().read(0, &mut verify_buf).unwrap();
        assert_eq!(verify_buf[0], 0x7E);
        assert_eq!(verify_buf[1], 0xC3);
        reopened.close().unwrap();
        drop(reopened);

        // Also ensure a fresh DaemonConnection::connect works cleanly.
        let _conn = DaemonConnection::connect(&sock_path).unwrap();

        // SAFETY: Releasing external mmap reservation after `att_a` dropped.
        unsafe {
            external_memory_deleter(mem_a.cast(), total_bytes, total_bytes as *mut c_void);
        }
    }

    #[test]
    fn adaptive_prefetch_and_shared_snapshot_commit() {
        use crate::daemon::{create_disk_cell, open_disk_cell};

        let _daemon = test_daemon();
        let disk_size = 2 * 1024 * 1024u64;
        let window_len = 2 * 1024 * 1024u64;
        let capacity = 4 * 1024 * 1024u64;

        let backend = Arc::new(create_disk_cell(DEFAULT_TENANT, capacity, disk_size).unwrap());
        let cell_id = backend.cell_id();
        let seed = vec![0x5Au8; disk_size as usize];
        backend.blocks().write(0, &seed).unwrap();
        backend.blocks().flush().unwrap();

        let ram_bytes = 64 * 1024usize;
        let phys_base = 64 * 1024u64;
        let total_bytes = (phys_base + window_len) as usize;
        let mem = reserve_external_memory64(ram_bytes, total_bytes).unwrap();
        // SAFETY: `mem` is a freshly reserved exclusive `total_bytes` allocation kept alive until
        // after `att` drops.
        let att = unsafe {
            DaxAttachment::new(
                Arc::clone(&backend),
                mem,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: true,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        // Pre-populate a barrier page at 320 KiB so sequential ramp (64 -> 128 -> 256) clamps at
        // the resident page instead of collapsing to a single host page.
        att.handle_fault(320 * 1024, 8, false);
        assert_eq!(att.state_table[att.disk_to_pfn(320 * 1024)].load(Ordering::Acquire), 1);

        // Reset sequential tracking by faulting at 0: 64 KiB -> 128 KiB -> clamped [192K, 320K).
        att.handle_fault(0, 8, false);
        assert_eq!(att.state_table[att.disk_to_pfn(60 * 1024)].load(Ordering::Acquire), 1);
        assert_eq!(att.state_table[att.disk_to_pfn(64 * 1024)].load(Ordering::Acquire), 0);

        att.handle_fault(64 * 1024, 8, false);
        // Doubled to 128 KiB: covers [64 KiB, 192 KiB).
        assert_eq!(att.state_table[att.disk_to_pfn(188 * 1024)].load(Ordering::Acquire), 1);
        assert_eq!(att.state_table[att.disk_to_pfn(192 * 1024)].load(Ordering::Acquire), 0);

        att.handle_fault(192 * 1024, 8, false);
        // Would ramp to 256 KiB, but clamps cleanly at the resident barrier at 320 KiB.
        assert_eq!(att.state_table[att.disk_to_pfn(316 * 1024)].load(Ordering::Acquire), 1);

        // Sequential scan across the remaining [384 KiB, 2 MiB) ramps up cleanly with far fewer
        // faults than 64 KiB fixed chunking (26 chunks).
        let faults_before = att.stats().missing_faults;
        let mut off = 384 * 1024u64;
        while off < disk_size {
            if att.state_table[att.disk_to_pfn(off)].load(Ordering::Acquire) == 0 {
                att.handle_fault(off, 8, false);
            }
            off += DAX_PAGE_SIZE;
        }
        let faults_used = att.stats().missing_faults - faults_before;
        assert!(
            faults_used <= 6,
            "adaptive sequential prefetch over 1.6 MiB should take <= 6 faults, got {faults_used}"
        );

        // Write a non-trivial pattern and verify exact persistence after commit + reopen.
        att.fault_write_for_test(0);
        att.fault_write_for_test(DAX_PAGE_SIZE);
        // SAFETY: Pages 0 and 1 are mapped RW and marked dirty.
        unsafe {
            let dst = std::slice::from_raw_parts_mut(
                mem.add(phys_base as usize),
                (2 * DAX_PAGE_SIZE) as usize,
            );
            for (i, b) in dst.iter_mut().enumerate() {
                *b = ((i * 37) ^ 0xA5) as u8;
            }
        }
        // SAFETY: Single-threaded test with no peer Wasm isolate accessing `mem`.
        let committed = unsafe {
            att.commit_with_snapshot_and_quiesce(|buf| emulate_rearm_dirty(&att, buf), || (), || ())
        }
        .unwrap();
        assert_eq!(committed, 2);

        drop(att);
        backend.close().unwrap();
        drop(backend);
        // SAFETY: Releasing external mmap reservation after `att` dropped.
        unsafe {
            external_memory_deleter(mem.cast(), total_bytes, total_bytes as *mut c_void);
        }

        let reopened = open_disk_cell(cell_id).unwrap();
        let mut check = vec![0u8; (2 * DAX_PAGE_SIZE) as usize];
        reopened.blocks().read(0, &mut check).unwrap();
        for (i, &b) in check.iter().enumerate() {
            assert_eq!(b, ((i * 37) ^ 0xA5) as u8, "shared snapshot byte mismatch at {i}");
        }
        reopened.close().unwrap();
    }

    /// Partial-page discard Phase 3 must hold `stage.state` (preventing races with
    /// `STAGE_UNMAP(Keep)`'s `force_cow_break` and promoting the COW-broken host page into
    /// `private_hps`) and revalidate that the host page was not evicted/reclaimed to `PROT_NONE`
    /// or released during `quiesce_fn()` (board 15984).
    #[test]
    fn partial_discard_phase3_serializes_with_stage_and_revalidates_mapping() {
        use crate::daemon::create_disk_cell;
        use std::io::Write as _;

        let _daemon = test_daemon();
        let host_ps = (16 * 1024u64).max(slabs::page_size());
        let sub_pages = host_ps / DAX_PAGE_SIZE;
        assert!(sub_pages >= 4, "test requires >= 4 subpages per host page");
        let disk_size = 4 * host_ps;
        let window_len = 4 * host_ps;
        let capacity = 4 * 1024 * 1024u64;

        let backend = Arc::new(create_disk_cell(DEFAULT_TENANT, capacity, disk_size).unwrap());
        let seed = vec![0xABu8; disk_size as usize];
        backend.blocks().write(0, &seed).unwrap();
        backend.blocks().flush().unwrap();

        let ram_bytes = (4 * host_ps) as usize;
        let phys_base = 4 * host_ps;
        let total_bytes = (phys_base + window_len) as usize;
        // Over-allocate by one 64 KiB Wasm page so we can align `aligned_mem` to `host_ps`
        // (16 KiB) even on 4 KiB x86_64 hosts where `mmap` only guarantees 4 KiB alignment.
        let reserve_bytes = total_bytes + 64 * 1024;
        let mem = reserve_external_memory64(ram_bytes, reserve_bytes).unwrap();
        let align_pad = ((host_ps - ((mem as usize as u64) % host_ps)) % host_ps) as usize;
        // SAFETY: `align_pad < host_ps <= 64 KiB`, so `[aligned_mem, aligned_mem + total_bytes)`
        // lies strictly inside the `reserve_bytes` allocation rooted at `mem`.
        let aligned_mem = unsafe { mem.add(align_pad) };
        // SAFETY: `aligned_mem` is a freshly reserved exclusive `total_bytes` slice aligned to
        // `host_ps` kept alive until after `att` drops.
        let att = unsafe {
            DaxAttachment::new_with_host_ps(
                Arc::clone(&backend),
                aligned_mem,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: host_ps,
                    dirty_cap: None,
                },
                host_ps,
            )
        }
        .unwrap();

        // Attach a `V8CustomStage` backed by a real temporary arena file filled with `0xAB`.
        let mut arena_file = tempfile::tempfile().unwrap();
        arena_file.write_all(&seed).unwrap();
        arena_file.flush().unwrap();
        let arena_id = ArenaId(1);
        let mut arenas = HashMap::new();
        arenas.insert(arena_id, OwnedFd::from(arena_file));
        let stage =
            Arc::new(V8CustomStage::new(Arc::downgrade(&att), arenas, window_len, host_ps, false));
        att.custom_stage.set(Arc::clone(&stage)).ok().expect("stage not previously set");

        let map_clean_hp = |hp_idx: u64| {
            let hp = hp_idx * host_ps;
            stage.map(hp, PhysLocation { arena: arena_id, offset: hp }, host_ps).unwrap();
            for sub in 0..sub_pages {
                att.state_table[att.disk_to_pfn(hp + sub * DAX_PAGE_SIZE)]
                    .store(1, Ordering::Release);
            }
        };

        // Case 1: Normal partial discard of the first 4 KiB of host page 0 zeroes sub-page 0,
        // preserves sibling sub-pages, and marks host page 0 private so a subsequent
        // `STAGE_REMAP(Keep, Anew::Map)` cannot restore old `0xAB` arena bytes over the zeros.
        map_clean_hp(0);
        // SAFETY: Unshared single-threaded test attachment.
        unsafe { att.unmap_with_quiesce(0, DAX_PAGE_SIZE, || ()) }.unwrap();
        assert_eq!(att.state_table[att.disk_to_pfn(0)].load(Ordering::Acquire), 1);
        assert_eq!(att.state_table[att.disk_to_pfn(DAX_PAGE_SIZE)].load(Ordering::Acquire), 1);
        // SAFETY: Host page 0 is mapped RW with sub-page 0 zeroed and sibling sub-page 1 live.
        let (p0, p1) = unsafe {
            (
                std::slice::from_raw_parts(
                    aligned_mem.add(phys_base as usize),
                    DAX_PAGE_SIZE as usize,
                ),
                std::slice::from_raw_parts(
                    aligned_mem.add(phys_base as usize + DAX_PAGE_SIZE as usize),
                    DAX_PAGE_SIZE as usize,
                ),
            )
        };
        assert!(p0.iter().all(|&b| b == 0), "discarded 4 KiB slice must be zeroed");
        assert!(p1.iter().all(|&b| b == 0xAB), "live sibling 4 KiB slice must stay intact");
        assert!(att.mapped_phys(0).is_none(), "COW-broken host page must leave mapped_hps");
        stage
            .remap(
                0,
                host_ps,
                Private::Keep,
                &[Anew::Map {
                    offset: 0,
                    phys: PhysLocation { arena: arena_id, offset: 0 },
                    len: host_ps,
                }],
            )
            .unwrap();
        assert_eq!(
            // SAFETY: Host page 0 remains mapped RW after private remap preservation.
            unsafe { *aligned_mem.add(phys_base as usize) },
            0,
            "STAGE_REMAP(Keep) must not resurrect discarded bytes over private zeroed slice"
        );

        // Case 2: Concurrent `STAGE_UNMAP(Keep)` + `reclaim_with_quiesce` runs during
        // `quiesce_fn()` on host page 1, evicting all siblings and installing `PROT_NONE`.
        // Phase 3 must revalidate and skip zeroing instead of SIGSEGVing or resurrecting state=1.
        map_clean_hp(1);
        let hp1 = host_ps;
        // SAFETY: Unshared single-threaded test attachment.
        unsafe {
            att.unmap_with_quiesce(hp1, DAX_PAGE_SIZE, || {
                stage.unmap(hp1, host_ps, Private::Keep).unwrap();
                let reclaimed = att.reclaim_with_quiesce(None, || ()).unwrap();
                assert!(
                    reclaimed >= sub_pages,
                    "evicted host page 1 must be reclaimed to PROT_NONE"
                );
            })
        }
        .unwrap();
        assert_eq!(
            att.state_table[att.disk_to_pfn(hp1)].load(Ordering::Acquire),
            0,
            "discarded sub-page on reclaimed host page must remain state 0"
        );
        // Re-faulting host page 1 loads zeros for discarded sub-page 0 and 0xAB for sibling 1.
        att.handle_fault((phys_base - ram_bytes as u64) + hp1, 8, false);
        // SAFETY: Host page 1 was just re-faulted RW.
        unsafe {
            assert_eq!(*aligned_mem.add(phys_base as usize + hp1 as usize), 0);
            assert_eq!(
                *aligned_mem.add(phys_base as usize + hp1 as usize + DAX_PAGE_SIZE as usize),
                0xAB
            );
        }

        // Case 3: `STAGE_UNMAP(Keep)` without reclaim runs during `quiesce_fn()`, evicting all
        // siblings into `evicted_private_hps`. Phase 3 must leave state 0 so subsequent reclaim
        // can release the evicted host page cleanly.
        // SAFETY: Unshared single-threaded test attachment.
        let _ = unsafe { att.reclaim_with_quiesce(None, || ()) }.unwrap();
        map_clean_hp(1);
        // SAFETY: Unshared single-threaded test attachment.
        unsafe {
            att.unmap_with_quiesce(hp1 + DAX_PAGE_SIZE, DAX_PAGE_SIZE, || {
                stage.unmap(hp1, host_ps, Private::Keep).unwrap();
            })
        }
        .unwrap();
        assert_eq!(
            att.state_table[att.disk_to_pfn(hp1 + DAX_PAGE_SIZE)].load(Ordering::Acquire),
            0
        );
        assert_eq!(stage.evicted_private_hps_len(), 1);
        // SAFETY: Unshared single-threaded test attachment.
        let reclaimed = unsafe { att.reclaim_with_quiesce(None, || ()) }.unwrap();
        assert_eq!(reclaimed, sub_pages);
        assert_eq!(stage.evicted_private_hps_len(), 0);

        // Case 3b: A read refault during `quiesce_fn()` marks the host page private so a
        // subsequent `STAGE_REMAP(Keep, Anew::Map)` cannot resurrect discarded bytes, AND Phase 3
        // re-zeroes any stale pre-discard byte written before `quiesce_fn()` completed
        // (review 547 #3537).
        map_clean_hp(2);
        let hp2 = 2 * host_ps;
        // SAFETY: Unshared single-threaded test attachment.
        unsafe {
            att.unmap_with_quiesce(hp2, DAX_PAGE_SIZE, || {
                // Peer read-faults the discarded sub-page mid-quiesce.
                att.handle_fault((phys_base - ram_bytes as u64) + hp2, 8, false);
                assert_eq!(att.state_table[att.disk_to_pfn(hp2)].load(Ordering::Acquire), 1);
                assert!(
                    att.mapped_phys(hp2).is_none(),
                    "in-place read refault must mark COW-broken host page private"
                );
                // Simulate a draining pre-discard writer scribbling a stale byte before quiesce
                // completes (without promoting state 1 -> 2).
                *aligned_mem.add(phys_base as usize + hp2 as usize) = 0xEE;
            })
        }
        .unwrap();
        assert_eq!(att.state_table[att.disk_to_pfn(hp2)].load(Ordering::Acquire), 1);
        assert_eq!(
            // SAFETY: Host page 2 is mapped RW; Phase 3 must have wiped the stale pre-discard byte.
            unsafe { *aligned_mem.add(phys_base as usize + hp2 as usize) },
            0,
            "Phase 3 must re-zero stale bytes after a mid-quiesce clean read refault"
        );
        stage
            .remap(
                hp2,
                host_ps,
                Private::Keep,
                &[Anew::Map {
                    offset: hp2,
                    phys: PhysLocation { arena: arena_id, offset: hp2 },
                    len: host_ps,
                }],
            )
            .unwrap();
        assert_eq!(
            // SAFETY: Host page 2 stays mapped RW and private.
            unsafe { *aligned_mem.add(phys_base as usize + hp2 as usize) },
            0,
            "STAGE_REMAP(Keep) after mid-quiesce read refault must not restore discarded bytes"
        );

        // Case 3c: Partial discards charge each newly COW-broken host page once in
        // `charged_private_hps` independently of `stage.private_hps`, so neither a repeated
        // discard on the same host page, nor a full unmap of an unrelated uncharged read-copy
        // page, nor a limited reclaim of an uncharged clean page can corrupt the budget
        // (review 547 #3538, review 549 #3544).
        assert_eq!(att.inner.lock().unwrap().charged_private_hps.len(), 1);
        // SAFETY: Unshared single-threaded test attachment.
        unsafe { att.unmap_with_quiesce(hp2 + DAX_PAGE_SIZE, DAX_PAGE_SIZE, || ()) }.unwrap();
        assert_eq!(
            att.inner.lock().unwrap().charged_private_hps.len(),
            1,
            "second partial discard on an already-charged host page must not double-charge budget"
        );
        map_clean_hp(3);
        let hp3 = 3 * host_ps;
        // SAFETY: Unshared single-threaded test attachment.
        unsafe { att.unmap_with_quiesce(hp3, DAX_PAGE_SIZE, || ()) }.unwrap();
        assert_eq!(att.inner.lock().unwrap().charged_private_hps.len(), 2);

        // Simulate an uncharged read-copy private page on host page 0 (in `stage.private_hps`
        // only, NOT in `charged_private_hps`): fully unmapping it must NOT retire hp 2 or hp 3's
        // charge.
        map_clean_hp(0);
        stage.mark_private_range(0, host_ps);
        // SAFETY: Unshared single-threaded test attachment.
        unsafe { att.unmap_with_quiesce(0, host_ps, || ()) }.unwrap();
        assert_eq!(
            att.inner.lock().unwrap().charged_private_hps.len(),
            2,
            "full unmap of an uncharged stage-private page must not subtract charged pages"
        );

        // Limited reclaim of an uncharged clean page on host page 1 must also preserve the two
        // charged pages on host pages 2 and 3.
        map_clean_hp(1);
        // SAFETY: Unshared single-threaded test attachment.
        let limited = unsafe { att.reclaim_with_quiesce(Some(sub_pages), || ()) }.unwrap();
        assert_eq!(limited, sub_pages);
        assert_eq!(
            att.inner.lock().unwrap().charged_private_hps.len(),
            2,
            "limited reclaim of an uncharged clean page must not retire charged pages"
        );

        let reclaimed_before_commit = att.stats().reclaimed_pages;
        let committed = att.commit_with_rearm(|_| 0).unwrap();
        assert_eq!(committed, 0);
        assert!(
            att.stats().reclaimed_pages > reclaimed_before_commit,
            "zero-dirty commit must auto-reclaim private host pages created by partial discards"
        );
        assert!(att.inner.lock().unwrap().charged_private_hps.is_empty());

        // Case 4: `on_daemon_lost()` runs during `quiesce_fn()`. Phase 3 sees `state.released`
        // and does not resurrect `state_table = 1`.
        map_clean_hp(1);
        // SAFETY: Unshared single-threaded test attachment.
        unsafe {
            att.unmap_with_quiesce(hp1 + 2 * DAX_PAGE_SIZE, DAX_PAGE_SIZE, || {
                stage.on_daemon_lost();
            })
        }
        .unwrap();
        assert_eq!(
            att.state_table[att.disk_to_pfn(hp1 + 2 * DAX_PAGE_SIZE)].load(Ordering::Acquire),
            0
        );

        att.revoke_window();
        drop(att);
        backend.close().unwrap();
        drop(backend);
        // SAFETY: Releasing external mmap reservation after `att` dropped.
        unsafe {
            external_memory_deleter(mem.cast(), reserve_bytes, reserve_bytes as *mut c_void);
        }
    }

    /// Safe test helpers `reclaim()` and `unmap()` must refuse shared `DaxAttachment`s so no
    /// shared caller can bypass the quiesce barrier, while `unsafe` `*_with_quiesce` invokes the
    /// supplied barrier (board 15985).
    #[test]
    fn shared_attachment_rejects_no_barrier_reclaim_and_unmap() {
        use crate::daemon::create_disk_cell;

        let _daemon = test_daemon();
        let disk_size = 256 * 1024u64;
        let window_len = 256 * 1024u64;
        let capacity = 4 * 1024 * 1024u64;
        let backend = Arc::new(create_disk_cell(DEFAULT_TENANT, capacity, disk_size).unwrap());

        let ram_bytes = 64 * 1024usize;
        let phys_base = 64 * 1024u64;
        let total_bytes = (phys_base + window_len) as usize;
        let mem = reserve_external_memory64(ram_bytes, total_bytes).unwrap();
        // SAFETY: `mem` is a freshly reserved exclusive `total_bytes` allocation kept alive until
        // after `att` drops.
        let att = unsafe {
            DaxAttachment::new(
                Arc::clone(&backend),
                mem,
                AttachConfig {
                    ram_limit: ram_bytes as u64,
                    phys_base,
                    window_len,
                    total_bytes: total_bytes as u64,
                    disk_size,
                    read_only: false,
                    is_shared: true,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        att.handle_fault(0, 8, false);
        assert!(
            att.commit_with_rearm(|_| 0).is_err(),
            "no-barrier commit_with_rearm() must refuse shared attachment"
        );
        assert!(att.reclaim(None).is_err(), "no-barrier reclaim() must refuse shared attachment");
        assert!(
            att.unmap(0, DAX_PAGE_SIZE).is_err(),
            "no-barrier unmap() must refuse shared attachment"
        );

        let mut unmap_quiesced = false;
        // SAFETY: Single-threaded test with no peer Wasm isolate accessing `mem`.
        unsafe {
            att.unmap_with_quiesce(0, slabs::page_size(), || {
                unmap_quiesced = true;
            })
        }
        .unwrap();
        assert!(unmap_quiesced, "unmap_with_quiesce must invoke caller quiesce barrier");

        att.handle_fault(slabs::page_size(), 8, false);
        let mut reclaim_quiesced = false;
        // SAFETY: Single-threaded test with no peer Wasm isolate accessing `mem`.
        let reclaimed = unsafe {
            att.reclaim_with_quiesce(None, || {
                reclaim_quiesced = true;
            })
        }
        .unwrap();
        assert!(reclaim_quiesced, "reclaim_with_quiesce must invoke caller quiesce barrier");
        assert!(reclaimed > 0);

        att.revoke_window();
        drop(att);
        backend.close().unwrap();
        drop(backend);
        // SAFETY: Releasing external mmap reservation after `att` dropped.
        unsafe {
            external_memory_deleter(mem.cast(), total_bytes, total_bytes as *mut c_void);
        }

        // On a 16 KiB host, a shared attachment must reject sub-host-page unmaps before touching
        // `BlockDevice` or `state_table` while still allowing host-page-aligned unmaps
        // (review 549 #3543).
        let host_ps = (16 * 1024u64).max(slabs::page_size());
        let shared_disk_size = 4 * host_ps;
        let shared_window_len = 4 * host_ps;
        let shared_backend =
            Arc::new(create_disk_cell(DEFAULT_TENANT, capacity, shared_disk_size).unwrap());
        let seed = vec![0x5Du8; shared_disk_size as usize];
        shared_backend.blocks().write(0, &seed).unwrap();
        shared_backend.blocks().flush().unwrap();

        let shared_ram = (4 * host_ps) as usize;
        let shared_phys_base = 4 * host_ps;
        let shared_total = (shared_phys_base + shared_window_len) as usize;
        let shared_reserve = shared_total + 64 * 1024;
        let raw_mem = reserve_external_memory64(shared_ram, shared_reserve).unwrap();
        let pad = ((host_ps - ((raw_mem as usize as u64) % host_ps)) % host_ps) as usize;
        // SAFETY: `pad < host_ps <= 64 KiB`, within `shared_reserve`.
        let aligned = unsafe { raw_mem.add(pad) };
        // SAFETY: `aligned` is an exclusive `host_ps`-aligned `shared_total` slice.
        let shared_att = unsafe {
            DaxAttachment::new_with_host_ps(
                Arc::clone(&shared_backend),
                aligned,
                AttachConfig {
                    ram_limit: shared_ram as u64,
                    phys_base: shared_phys_base,
                    window_len: shared_window_len,
                    total_bytes: shared_total as u64,
                    disk_size: shared_disk_size,
                    read_only: false,
                    is_shared: true,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
                host_ps,
            )
        }
        .unwrap();

        shared_att.handle_fault(0, 8, false);
        // SAFETY: Single-threaded test with no peer isolate accessing `aligned`.
        let sub_res = unsafe { shared_att.unmap_with_quiesce(0, DAX_PAGE_SIZE, || ()) };
        assert!(
            sub_res.is_err(),
            "shared attachment must refuse sub-host-page unmap when host_ps > 4 KiB"
        );
        assert_eq!(shared_att.state_table[shared_att.disk_to_pfn(0)].load(Ordering::Acquire), 1);
        let mut check_block = [0u8; 16];
        shared_backend.blocks().read(0, &mut check_block).unwrap();
        assert_eq!(
            check_block, [0x5Du8; 16],
            "rejected sub-host-page unmap must not discard bytes in BlockDevice"
        );

        let mut aligned_quiesced = false;
        // SAFETY: Single-threaded test with no peer isolate accessing `aligned`.
        unsafe {
            shared_att.unmap_with_quiesce(0, host_ps, || {
                aligned_quiesced = true;
            })
        }
        .unwrap();
        assert!(aligned_quiesced);
        assert_eq!(shared_att.state_table[shared_att.disk_to_pfn(0)].load(Ordering::Acquire), 0);

        shared_att.revoke_window();
        drop(shared_att);
        shared_backend.close().unwrap();
        drop(shared_backend);
        // SAFETY: Releasing external mmap reservation after `shared_att` dropped.
        unsafe {
            external_memory_deleter(raw_mem.cast(), shared_reserve, shared_reserve as *mut c_void);
        }
    }

    /// Board 16025 (review 547 #3541): Phase 3 of `reclaim_with_quiesce` and `unmap_with_quiesce`
    /// must not install `PROT_NONE` on a host page that was concurrently re-faulted (republished)
    /// and then evicted back to `state == 0` during `quiesce_fn()`, because the original barrier
    /// did not drain readers admitted after the re-fault.
    #[test]
    fn reclaim_and_unmap_do_not_reuse_obsolete_quiesce_barrier_after_refault_and_eviction() {
        use crate::daemon::create_disk_cell;

        let _daemon = test_daemon();
        let host_ps = slabs::page_size();
        let disk_size = (4 * host_ps).max(64 * 1024);
        let capacity = 4 * 1024 * 1024u64;
        let backend = Arc::new(create_disk_cell(DEFAULT_TENANT, capacity, disk_size).unwrap());
        backend.blocks().write(0, &vec![0xABu8; host_ps as usize]).unwrap();
        backend.blocks().write(host_ps, &vec![0xCDu8; host_ps as usize]).unwrap();
        backend.blocks().flush().unwrap();

        let ram_limit = (4 * host_ps).max(64 * 1024);
        let phys_base = ram_limit;
        let window_len = disk_size;
        let total_bytes = phys_base + window_len;
        let raw_mem = reserve_external_memory64(ram_limit as usize, total_bytes as usize).unwrap();
        // SAFETY: `raw_mem` is an exclusive `total_bytes`-byte `mmap` reservation.
        let att = unsafe {
            DaxAttachment::new(
                Arc::clone(&backend),
                raw_mem,
                AttachConfig {
                    ram_limit,
                    phys_base,
                    window_len,
                    total_bytes,
                    disk_size,
                    read_only: false,
                    is_shared: true,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        let sub_pages = host_ps / DAX_PAGE_SIZE;

        // 1. `reclaim_with_quiesce`: re-fault + second eviction back to `state == 0` during
        //    `quiesce_fn()` must prevent Phase 3 from installing `PROT_NONE`.
        att.handle_fault(0, 8, false);
        assert_eq!(att.state_table[att.disk_to_pfn(0)].load(Ordering::Acquire), 1);
        // SAFETY: Single-threaded test simulating a concurrent re-fault + eviction inside quiesce.
        let reclaimed = unsafe {
            att.reclaim_with_quiesce(Some(sub_pages), || {
                // Concurrent reader re-faults page 0 after barrier ack, bumping `hp_publish_gen`.
                att.handle_fault(0, 8, false);
                assert_eq!(att.state_table[att.disk_to_pfn(0)].load(Ordering::Acquire), 1);
                // Simulated `STAGE_UNMAP(Keep)` flips clean PFNs back `1 -> 0` while retaining a
                // readable copy for the post-barrier reader.
                for sub in 0..sub_pages {
                    let pfn = att.disk_to_pfn(sub * DAX_PAGE_SIZE);
                    att.state_table[pfn].store(0, Ordering::Release);
                }
            })
        }
        .unwrap();
        assert_eq!(reclaimed, 0, "Phase 3 must not reclaim a host page republished after Phase 1");
        // Reading the window page proves it was NOT replaced with `PROT_NONE`.
        // SAFETY: Page 0 remained mapped readable after Phase 3 skipped it.
        let byte0 = unsafe { *att.window_ptr(0).unwrap() };
        assert_eq!(byte0, 0xAB, "page 0 bytes must stay readable for post-barrier reader");

        // 2. `unmap_with_quiesce`: same ABA race on page 1 must prevent Phase 3 from installing
        //    `PROT_NONE` under an obsolete barrier.
        att.handle_fault(host_ps, 8, false);
        assert_eq!(att.state_table[att.disk_to_pfn(host_ps)].load(Ordering::Acquire), 1);
        // SAFETY: Single-threaded test simulating a concurrent re-fault + eviction inside quiesce.
        unsafe {
            att.unmap_with_quiesce(host_ps, host_ps, || {
                att.handle_fault(host_ps, 8, false);
                assert_eq!(att.state_table[att.disk_to_pfn(host_ps)].load(Ordering::Acquire), 1);
                for sub in 0..sub_pages {
                    let pfn = att.disk_to_pfn(host_ps + sub * DAX_PAGE_SIZE);
                    att.state_table[pfn].store(0, Ordering::Release);
                }
            })
        }
        .unwrap();
        // Reading page 1 via `read_volatile` proves Phase 3 did not install `PROT_NONE` underneath
        // the new reader and cannot be optimized away (review 558 #3595).
        // SAFETY: Page 1 remained mapped readable (zeroed after discard) after Phase 3 skipped it.
        let byte1 = unsafe { std::ptr::read_volatile(att.window_ptr(host_ps).unwrap()) };
        assert_eq!(
            byte1, 0,
            "discarded page 1 must remain mapped readable (zeroed) for post-barrier reader"
        );

        // A fresh `reclaim_with_quiesce` (with a new barrier after the second eviction) can still
        // reclaim once `state == 1` again.
        att.handle_fault(0, 8, false);
        // SAFETY: Single-threaded test with no concurrent accesses.
        let fresh_reclaimed = unsafe { att.reclaim_with_quiesce(Some(sub_pages), || ()) }.unwrap();
        assert_eq!(fresh_reclaimed, sub_pages, "fresh barrier must reclaim cleanly");

        att.revoke_window();
        drop(att);
        backend.close().unwrap();
        drop(backend);
        // SAFETY: Releasing external mmap reservation after `att` dropped.
        unsafe {
            external_memory_deleter(
                raw_mem.cast(),
                total_bytes as usize,
                total_bytes as usize as *mut c_void,
            );
        }
    }

    /// Board 15854: creating a disk cell with `capacity == disk_size` must still provision the
    /// required CoW reserve (`disk_cell_capacity(disk_size)`), and resizing an external DAX disk
    /// must enforce `disk_cell_capacity(new_size) <= client.capacity()` rather than consuming the
    /// CoW reserve up to raw `client.capacity()`.
    #[test]
    fn external_disk_create_and_resize_preserve_cow_reserve() {
        use crate::daemon::{create_disk_cell_with_socket, fork_disk_cell_with_socket};

        let daemon = test_daemon();
        let sock_dir = tempfile::tempdir().unwrap();
        let sock_path = sock_dir.path().join("cladefsd-15854.sock");
        daemon.serve_vm_processes(&sock_path).unwrap();

        // 1. Creating an external disk with `capacity == disk_size` automatically expands cell
        //    capacity to at least `disk_cell_capacity(disk_size)`.
        let disk_size = 512 * 1024u64;
        let expected_cap = cladefs_core::memory::disk_cell_capacity(disk_size);
        let created =
            create_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, disk_size, disk_size)
                .unwrap();
        assert!(
            created.client().unwrap().capacity() >= expected_cap,
            "created external disk cell must include CoW reserve ({} >= {expected_cap})",
            created.client().unwrap().capacity()
        );
        let v1 = created.make_version(None).unwrap();
        created.close().unwrap();
        drop(created);

        // 2. Fork with an explicit external cell capacity large enough for `disk_size` (including
        //    CoW reserve) but too small for `disk_cell_capacity(grown_size)`, even though
        //    `grown_size <= cap`.
        let grown_size = 2 * 1024 * 1024u64;
        let tight_cap = cladefs_core::memory::disk_cell_capacity(disk_size);
        assert!(
            grown_size < tight_cap
                && cladefs_core::memory::disk_cell_capacity(grown_size) > tight_cap,
            "precondition: grown_size fits inside raw cap but its CoW-reserved capacity exceeds cap"
        );
        let fork = Arc::new(
            fork_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, v1, tight_cap, false)
                .unwrap(),
        );
        let host_ps = slabs::page_size();
        let window_len = 4 * 1024 * 1024u64;
        let ram_limit = (4 * host_ps).max(64 * 1024);
        let phys_base = ram_limit;
        let total_bytes = phys_base + window_len;
        let raw_mem = reserve_external_memory64(ram_limit as usize, total_bytes as usize).unwrap();
        // SAFETY: `raw_mem` is an exclusive `total_bytes`-byte `mmap` reservation.
        let att = unsafe {
            DaxAttachment::new(
                Arc::clone(&fork),
                raw_mem,
                AttachConfig {
                    ram_limit,
                    phys_base,
                    window_len,
                    total_bytes,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();

        // Resizing to `grown_size` must fail because `disk_cell_capacity(grown_size) > tight_cap`.
        let err = att.resize(grown_size).unwrap_err();
        assert!(
            err.to_string().contains("CoW reserve"),
            "expected CoW reserve capacity refusal, got: {err:#}"
        );
        assert_eq!(fork.blocks().size().unwrap(), disk_size);
        // Unattached helper (`ensure_capacity_for`) enforces the exact same rule.
        assert!(fork.ensure_capacity_for(grown_size).is_err());

        att.revoke_window();
        drop(att);
        fork.close().unwrap();
        drop(fork);
        // SAFETY: Releasing external mmap reservation after `att` dropped.
        unsafe {
            external_memory_deleter(
                raw_mem.cast(),
                total_bytes as usize,
                total_bytes as usize as *mut c_void,
            );
        }

        // 3. Fork with capacity covering `disk_cell_capacity(grown_size)` allows resize cleanly.
        let roomy_cap = cladefs_core::memory::disk_cell_capacity(grown_size);
        let roomy = Arc::new(
            fork_disk_cell_with_socket(Some(&sock_path), DEFAULT_TENANT, v1, roomy_cap, false)
                .unwrap(),
        );
        let raw_mem2 = reserve_external_memory64(ram_limit as usize, total_bytes as usize).unwrap();
        // SAFETY: `raw_mem2` is an exclusive `total_bytes`-byte `mmap` reservation.
        let att2 = unsafe {
            DaxAttachment::new(
                Arc::clone(&roomy),
                raw_mem2,
                AttachConfig {
                    ram_limit,
                    phys_base,
                    window_len,
                    total_bytes,
                    disk_size,
                    read_only: false,
                    is_shared: false,
                    private_budget_bytes: 0,
                    dirty_cap: None,
                },
            )
        }
        .unwrap();
        att2.resize(grown_size).unwrap();
        assert_eq!(roomy.blocks().size().unwrap(), grown_size);

        att2.revoke_window();
        drop(att2);
        roomy.close().unwrap();
        drop(roomy);
        // SAFETY: Releasing external mmap reservation after `att2` dropped.
        unsafe {
            external_memory_deleter(
                raw_mem2.cast(),
                total_bytes as usize,
                total_bytes as usize as *mut c_void,
            );
        }
    }
}
