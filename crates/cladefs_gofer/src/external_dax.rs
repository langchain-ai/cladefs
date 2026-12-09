// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! External `cladefsd` VM-socket DAX backing device for `unkernel_host` (board 16864).
//!
//! Connects to `cladefsd`'s existing tenant VM socket via `cladefs_wire::DaemonConnection` /
//! `CellClient` + `CustomStage` (the exact same untrusted wire boundary Firecracker uses) and
//! maps `cladefsd`'s shared read-only tenant slab arenas directly into `v8_wasm`'s `memory64`
//! DAX window with zero changes to `cladefsd`.

use anyhow::{Context, Result, bail, ensure};
use block_device::{BlockDevice, Contents};
use cladefs_core::dax::{Anew, Private};
use cladefs_core::pages::{ArenaId, PhysLocation};
use cladefs_core::{CellId, MappingContents, WindowMapping, slabs};
use cladefs_wire::{CellClient, CustomStage, DaemonConnection, DaemonDevice};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use storage_device::DeviceHolder;
use unkernel_host::{
    DAX_DEFAULT_BASE, DAX_PAGE_SIZE, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE, DaxDevice,
    DaxMemoryLayout,
};
use v8_wasm::{DaxOptions, Isolate, WasmMemory};

/// Maximum blocks per `BlockDevice` extent (512 * 4 KiB = 2 MiB, matching `cladefsd` `F_DISK`).
const MAX_EXTENT_BLOCKS: u32 = 512;

/// Demand-fault coalescing window size (64 KiB).
const FAULT_CHUNK_BYTES: u64 = 64 * 1024;

#[derive(Default)]
struct StageState {
    /// Host pages currently backed by a shared `cladefsd` arena FD (`hp_idx = window_off / host_ps`).
    mapped_hps: HashMap<u64, PhysLocation>,
    /// Host pages holding private anonymous/COW bytes (never overwritten by `STAGE_MAP` until
    /// explicitly released on `Private::End` or cleared before a fresh `map_many_warm`).
    private_hps: HashSet<u64>,
    released: bool,
}

/// Executes a hardware atomic read-modify-write directly at `dest` that adds zero, guaranteeing a
/// physical write access to the page so Linux breaks `MAP_PRIVATE` COW without unmapping the page
/// or clobbering concurrent writes.
///
/// Unlike `AtomicU64::fetch_or(0, SeqCst)` — which LLVM optimizes to a stack fence on x86-64
/// without writing `*dest` — inline assembly guarantees the store hits `dest` in every build mode.
///
/// # Safety
/// `dest` must be 8-byte aligned and mapped `PROT_READ | PROT_WRITE`.
unsafe fn atomic_cow_touch(dest: *mut u8) {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `dest` is 8-byte aligned and mapped RW; `lock add [dest], 0` atomically adds 0
        // in place, forcing a write fault on a COW PTE without altering the stored value.
        unsafe {
            std::arch::asm!(
                "lock add qword ptr [{ptr}], 0",
                ptr = in(reg) dest,
                options(nostack),
            );
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `dest` is 8-byte aligned and mapped RW; the LL/SC loop atomically writes back
        // the unchanged value, forcing a write fault on a COW PTE without clobbering concurrent
        // stores.
        unsafe {
            std::arch::asm!(
                "2:",
                "ldaxr {tmp}, [{ptr}]",
                "stlxr {status:w}, {tmp}, [{ptr}]",
                "cbnz {status:w}, 2b",
                ptr = in(reg) dest,
                tmp = out(reg) _,
                status = out(reg) _,
                options(nostack),
            );
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        compile_error!("atomic_cow_touch requires x86_64 or aarch64");
    }
}

/// Forces an atomic OS copy-on-write break away from `arena_fd` on a host-page-aligned `MAP_PRIVATE`
/// window page without unmapping it underneath an in-flight Wasm load or clobbering concurrent
/// writes. Propagates any `mprotect` failure so `cladefsd` never receives `Made::Ack` for an
/// unrevoked arena mapping.
fn force_cow_break(dest: *mut u8, host_ps: u64, read_only: bool) -> std::io::Result<()> {
    if read_only {
        // SAFETY: `dest` is host-page-aligned (8-byte aligned) and mapped `MAP_PRIVATE`.
        unsafe {
            if libc::mprotect(
                dest.cast::<c_void>(),
                host_ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            atomic_cow_touch(dest);
            if libc::mprotect(dest.cast::<c_void>(), host_ps as usize, libc::PROT_READ) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    } else {
        // SAFETY: `dest` is host-page-aligned (8-byte aligned) and mapped `PROT_READ|PROT_WRITE|MAP_PRIVATE`.
        unsafe {
            atomic_cow_touch(dest);
        }
    }
    Ok(())
}

/// Safe concurrent host-side reader over a guest DAX block device's linear memory window.
///
/// Allows `cladefs-gofer` to satisfy verified `FIEMAP`-mapped `PRead` requests directly from the
/// host DAX mapping across all host CPUs, bypassing `AF_VSOCK` and single-vCPU Wasm64 execution.
pub trait DaxHostReader: Send + Sync + 'static {
    /// Copies `out.len()` bytes starting at block-device offset `disk_off` into `out`,
    /// demand-faulting cold pages on demand.
    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> std::io::Result<()>;
}

/// Cloneable handle providing safe host-side reads into an attached [`ExternalDaxDisk`].
#[derive(Clone)]
pub struct ExternalDaxReader {
    slot: Arc<RwLock<Option<Weak<ExternalDaxState>>>>,
}

impl DaxHostReader for ExternalDaxReader {
    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> std::io::Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let state = {
            let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().and_then(Weak::upgrade)
        }
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))?;
        state.read_disk_bytes(disk_off, out)
    }
}

struct ExternalDaxState {
    client: Arc<CellClient>,
    blocks: Arc<BlockDevice>,
    base_ptr: *mut u8,
    ram_limit: u64,
    phys_base: u64,
    disk_size: u64,
    host_ps: u64,
    read_only: bool,
    state_table: Box<[AtomicU8]>,
    dirty_list: Box<[AtomicU32]>,
    dirty_count: Box<AtomicU32>,
    dirty_cap: u32,
    stage: OnceLock<Arc<GoferCustomStage>>,
    /// Serializes demand faults, commits, and discards, and retains dirty 4 KiB disk page offsets
    /// across failed `blocks.write` / `blocks.flush` calls so a retried `fsync` never drops
    /// unwritten pages after `begin_dax_commit` has already rearmed V8's dirty list.
    fault_lock: Mutex<BTreeSet<u64>>,
    fatal_err: Mutex<Option<String>>,
    /// Innermost leaf lock synchronizing concurrent host-side reads (`read_disk_bytes`) against
    /// `map_prot_none` during discard (`unmap_range`) and teardown (`revoke_all_mappings_locked`,
    /// `detach_and_close`, `Drop`). Holds `true` while `base_ptr` mappings are live; set to
    /// `false` before revoking or detaching `WasmMemory`.
    ///
    /// Lock ordering: `read_guard` is strictly the innermost leaf lock — no code holding
    /// `read_guard` may ever acquire `fault_lock`, `stage.state`, or perform blocking IPC.
    read_guard: RwLock<bool>,
}

// SAFETY: `ExternalDaxState` synchronizes faults/commits with `fault_lock`, uses atomics for
// V8's `state_table`/`dirty_list`/`dirty_count`, and `base_ptr` remains valid until
// `mem.detach_dax()` and `client.detach_custom_window()` complete before drop.
unsafe impl Send for ExternalDaxState {}
// SAFETY: Same as `Send`.
unsafe impl Sync for ExternalDaxState {}

/// Leaf-locked [`CustomStage`] bridging `cladefsd`'s `STAGE_MAP` / `STAGE_REMAP` / `STAGE_UNMAP`
/// messages directly into V8's `memory64` DAX window.
///
/// Lock ordering rule: `state` is strictly a leaf lock and MUST NEVER acquire
/// `ExternalDaxState::fault_lock` or issue blocking IPC (`client.*`).
struct GoferCustomStage {
    dax: Weak<ExternalDaxState>,
    arenas: HashMap<ArenaId, OwnedFd>,
    window_len: u64,
    host_ps: u64,
    read_only: bool,
    state: Mutex<StageState>,
}

impl GoferCustomStage {
    fn clear_private_ranges(&self, ranges: impl IntoIterator<Item = (u64, u64)>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let host_ps = self.host_ps;
        for (offset, len) in ranges {
            let mut hp = offset;
            let end = offset.saturating_add(len).min(self.window_len);
            while hp < end {
                st.private_hps.remove(&(hp / host_ps));
                hp = hp.saturating_add(host_ps);
            }
        }
    }

    fn mapped_mask(&self, window_offset: u64, count_hp: usize) -> Vec<bool> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let base_hp = window_offset / self.host_ps;
        (0..count_hp).map(|i| st.mapped_hps.contains_key(&(base_hp + i as u64))).collect()
    }

    fn zero_subpage_edge(&self, dax: &ExternalDaxState, edge_start: u64, edge_end: u64) {
        if edge_start >= edge_end {
            return;
        }
        let hp_idx = edge_start / self.host_ps;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.released {
            return;
        }
        let dst = (dax.phys_base + edge_start) as usize;
        let zero_len = (edge_end - edge_start) as usize;
        // SAFETY: Host page `hp_idx` is mapped `PROT_READ|PROT_WRITE|MAP_PRIVATE` inside our
        // exclusive DAX window; writing zeros breaks COW away from any arena FD and zeroes the
        // discarded 4 KiB subpages without disturbing sibling subpages in the same host page.
        unsafe {
            ptr::write_bytes(dax.base_ptr.add(dst), 0, zero_len);
        }
        st.mapped_hps.remove(&hp_idx);
        st.private_hps.insert(hp_idx);
    }

    fn revoke_all_mappings_locked(&self, dax: &ExternalDaxState, st: &mut StageState) {
        // Hold the leaf `read_guard` write lock while marking mappings dead and transitioning
        // arena-backed pages to `PROT_NONE` so no concurrent host `read_disk_bytes` can touch
        // a page as it is unmapped.
        let mut alive = dax.read_guard.write().unwrap_or_else(|e| e.into_inner());
        *alive = false;
        for slot in &dax.state_table {
            slot.store(0, Ordering::Release);
        }
        // Coalesce contiguous arena-mapped host pages and replace them with anonymous `PROT_NONE`
        // (which requires zero physical RAM) BEFORE returning to `cladefs_wire` so `cladefsd` can
        // never recycle an arena slab while a live file-backed VMA still points at it.
        let mut hps: Vec<u64> = st.mapped_hps.keys().copied().collect();
        hps.sort_unstable();
        let mut idx = 0usize;
        while idx < hps.len() {
            let start_idx = hps[idx];
            let mut end_idx = start_idx + 1;
            idx += 1;
            while idx < hps.len() && hps[idx] == end_idx {
                end_idx += 1;
                idx += 1;
            }
            let start = start_idx * self.host_ps;
            let end = (end_idx * self.host_ps).min(self.window_len);
            if start < end
                && let Err(err) = dax.map_prot_none(start, end - start)
            {
                // Fail closed: never allow `cladefs_wire` to ACK detach/disconnect while a
                // file-backed arena VMA could still reference a recycled daemon slab.
                log::error!(
                    "cladefs-gofer: fatal: failed to revoke arena mapping {start:#x}..{end:#x}: {err:#}; aborting fail-closed"
                );
                std::process::abort();
            }
        }
        drop(alive);
        st.mapped_hps.clear();
        st.private_hps.clear();
    }

    fn map_locked(
        &self,
        dax: &ExternalDaxState,
        st: &mut StageState,
        offset: u64,
        phys: PhysLocation,
        len: u64,
    ) -> std::io::Result<()> {
        if st.released || len == 0 {
            return Ok(());
        }
        let alive = dax.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !*alive {
            return Ok(());
        }
        let host_ps = self.host_ps;
        if !offset.is_multiple_of(host_ps)
            || !len.is_multiple_of(host_ps)
            || !phys.offset.is_multiple_of(host_ps)
            || offset.checked_add(len).is_none_or(|end| end > self.window_len)
        {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let arena_fd = self
            .arenas
            .get(&phys.arena)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;

        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };

        let mut cur = 0u64;
        while cur < len {
            let hp = offset + cur;
            let hp_idx = hp / host_ps;
            if st.private_hps.contains(&hp_idx) {
                cur += host_ps;
                continue;
            }
            let dst = (dax.phys_base + hp) as usize;
            let arena_off = (phys.offset + cur) as libc::off_t;
            // SAFETY: `[dst..dst+host_ps]` is host-page-aligned inside our exclusive `memory64` window.
            let rc = unsafe {
                libc::mmap(
                    dax.base_ptr.add(dst).cast::<c_void>(),
                    host_ps as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    arena_fd.as_raw_fd(),
                    arena_off,
                )
            };
            if rc == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            st.mapped_hps
                .insert(hp_idx, PhysLocation { arena: phys.arena, offset: phys.offset + cur });
            cur += host_ps;
        }
        Ok(())
    }

    fn unmap_locked(
        &self,
        dax: &ExternalDaxState,
        st: &mut StageState,
        offset: u64,
        len: u64,
        private: Private,
    ) -> std::io::Result<()> {
        if st.released || len == 0 {
            return Ok(());
        }
        let host_ps = self.host_ps;
        if !offset.is_multiple_of(host_ps)
            || !len.is_multiple_of(host_ps)
            || offset.checked_add(len).is_none_or(|end| end > self.window_len)
        {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }

        let mut hp = offset;
        let end = offset + len;
        while hp < end {
            let hp_idx = hp / host_ps;
            if st.mapped_hps.contains_key(&hp_idx) {
                // SAFETY: `hp` is a host-page-aligned mapped offset inside our window.
                let dest = unsafe { dax.base_ptr.add((dax.phys_base + hp) as usize) };
                force_cow_break(dest, host_ps, self.read_only)?;
                st.mapped_hps.remove(&hp_idx);
                if matches!(private, Private::Keep) {
                    st.private_hps.insert(hp_idx);
                } else {
                    st.private_hps.remove(&hp_idx);
                }
            } else if matches!(private, Private::End) {
                st.private_hps.remove(&hp_idx);
            }
            hp += host_ps;
        }
        Ok(())
    }
}

impl CustomStage for GoferCustomStage {
    fn size(&self) -> u64 {
        self.window_len
    }

    fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        let Some(dax) = self.dax.upgrade() else {
            return Ok(());
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.map_locked(&dax, &mut st, offset, phys, len)
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        let Some(dax) = self.dax.upgrade() else {
            return Ok(());
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.unmap_locked(&dax, &mut st, offset, len, private)
    }

    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) -> std::io::Result<()> {
        let Some(dax) = self.dax.upgrade() else {
            return Ok(());
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.released {
            return Ok(());
        }
        self.unmap_locked(&dax, &mut st, offset, len, private)?;
        for entry in anew {
            if let Anew::Map { offset, phys, len } = *entry {
                self.map_locked(&dax, &mut st, offset, phys, len)?;
            }
        }
        Ok(())
    }

    fn release(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.released = true;
        if let Some(dax) = self.dax.upgrade() {
            self.revoke_all_mappings_locked(&dax, &mut st);
        } else {
            st.mapped_hps.clear();
            st.private_hps.clear();
        }
    }

    fn on_daemon_lost(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.released = true;
        if let Some(dax) = self.dax.upgrade() {
            self.revoke_all_mappings_locked(&dax, &mut st);
        } else {
            st.mapped_hps.clear();
            st.private_hps.clear();
        }
    }

    fn installed(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).mapped_hps.len() as u64
    }
}

impl ExternalDaxState {
    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> std::io::Result<()> {
        let len = out.len() as u64;
        let end = disk_off
            .checked_add(len)
            .filter(|&e| e <= self.disk_size)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let host_ps = self.host_ps;
        let mut cur = disk_off;
        let mut out_pos = 0usize;

        while cur < end {
            let hp = (cur / host_ps) * host_ps;
            let chunk = ((hp + host_ps).min(end) - cur) as usize;

            {
                let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
                if !*alive {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                if self.is_host_page_mapped(hp) {
                    let src_off = (self.phys_base + cur) as usize;
                    // SAFETY: Under `read_guard.read()` with `*alive == true` and
                    // `is_host_page_mapped(hp) == true`, `[src_off..src_off+chunk]` lies inside a
                    // live, readable host page of our `memory64` DAX window. `STAGE_UNMAP` breaks
                    // COW in place without unmapping, and `map_prot_none` requires `read_guard.write()`.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            self.base_ptr.add(src_off),
                            out.as_mut_ptr().add(out_pos),
                            chunk,
                        );
                    }
                    cur += chunk as u64;
                    out_pos += chunk;
                    continue;
                }
            }

            // Cold page: drop `read_guard` before calling `handle_fault` (preserves strict leaf
            // lock ordering: `fault_lock -> stage.state -> read_guard`).
            let lin_off = self
                .phys_base
                .checked_add(hp)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            let dax_offset = lin_off
                .checked_sub(self.ram_limit)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            self.handle_fault(dax_offset)
                .map_err(|err| std::io::Error::other(format!("DAX host read fault: {err:#}")))?;
        }
        Ok(())
    }

    fn dax_pfn_for_disk_off(&self, disk_off: u64) -> Option<usize> {
        let lin = self.phys_base.checked_add(disk_off)?;
        let rel = lin.checked_sub(self.ram_limit)?;
        let pfn = (rel / DAX_PAGE_SIZE) as usize;
        (pfn < self.state_table.len()).then_some(pfn)
    }

    fn set_host_page_clean(&self, disk_hp: u64) {
        let sub_pages = self.host_ps / DAX_PAGE_SIZE;
        for i in 0..sub_pages {
            if let Some(pfn) = self.dax_pfn_for_disk_off(disk_hp + i * DAX_PAGE_SIZE) {
                self.state_table[pfn].store(1, Ordering::Release);
            }
        }
    }

    fn is_host_page_mapped(&self, disk_hp: u64) -> bool {
        let sub_pages = self.host_ps / DAX_PAGE_SIZE;
        for i in 0..sub_pages {
            let Some(pfn) = self.dax_pfn_for_disk_off(disk_hp + i * DAX_PAGE_SIZE) else {
                return false;
            };
            if self.state_table[pfn].load(Ordering::Acquire) == 0 {
                return false;
            }
        }
        true
    }

    fn map_prot_none(&self, disk_at: u64, len: u64) -> Result<()> {
        let dst = (self.phys_base + disk_at) as usize;
        // SAFETY: `[dst..dst+len]` is host-page-aligned inside our exclusive `memory64` window.
        let rc = unsafe {
            libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if rc == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap(PROT_NONE, {len}) at disk {disk_at:#x}"));
        }
        Ok(())
    }

    fn map_anon_zero(&self, disk_at: u64, len: u64) -> Result<()> {
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !*alive {
            bail!("external DAX window detached or revoked");
        }
        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        let dst = (self.phys_base + disk_at) as usize;
        // SAFETY: Under `read_guard.read()` with `*alive == true`, `[dst..dst+len]` is
        // host-page-aligned inside our live exclusive `memory64` window.
        let rc = unsafe {
            libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                len as usize,
                prot,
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

    fn populate_read_copy_host_page(&self, hp: u64) -> Result<()> {
        let host_ps = self.host_ps;
        let read_len = host_ps.min(self.disk_size.saturating_sub(hp)) as usize;
        let mut buf = vec![0u8; host_ps as usize];
        if read_len > 0 {
            self.blocks
                .read(hp, &mut buf[..read_len])
                .with_context(|| format!("blocks.read({hp:#x}, {read_len})"))?;
        }
        let alive = self.read_guard.read().unwrap_or_else(|e| e.into_inner());
        if !*alive {
            bail!("external DAX window detached or revoked");
        }
        let dst = (self.phys_base + hp) as usize;
        // SAFETY: Under `read_guard.read()` with `*alive == true`, map RW anonymous page inside
        // our live exclusive `memory64` window, copy bytes, then restore RO if read-only.
        unsafe {
            let rc = libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                host_ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            if rc == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("mmap(RW anon) at disk {hp:#x}"));
            }
            ptr::copy_nonoverlapping(buf.as_ptr(), self.base_ptr.add(dst), host_ps as usize);
            if self.read_only
                && libc::mprotect(
                    self.base_ptr.add(dst).cast::<c_void>(),
                    host_ps as usize,
                    libc::PROT_READ,
                ) != 0
            {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("mprotect(RO) at disk {hp:#x}"));
            }
        }
        self.set_host_page_clean(hp);
        Ok(())
    }

    fn handle_fault(&self, dax_offset: u64) -> Result<()> {
        let _guard = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !*self.read_guard.read().unwrap_or_else(|e| e.into_inner()) {
            bail!("external DAX window detached or revoked");
        }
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

        let num_hps = (chunk_len / host_ps) as usize;
        let mut handled = vec![false; num_hps];
        let mut ext_batch: Vec<(WindowMapping, usize, usize)> = Vec::new();

        for (bytes, contents) in extents {
            let run_start = bytes.start.max(hp_start);
            let run_end = bytes.end.min(chunk_end);
            let aligned_start = (run_start + host_ps - 1) & !(host_ps - 1);
            let aligned_end = run_end & !(host_ps - 1);
            if aligned_start >= aligned_end {
                continue;
            }
            let len = aligned_end - aligned_start;
            let first_hp = ((aligned_start - hp_start) / host_ps) as usize;
            let count_hp = (len / host_ps) as usize;
            match contents {
                Some(Contents::Zeros) => {
                    self.map_anon_zero(aligned_start, len)?;
                    for i in 0..count_hp {
                        let hp = aligned_start + (i as u64) * host_ps;
                        self.set_host_page_clean(hp);
                        handled[first_hp + i] = true;
                    }
                }
                Some(Contents::Extent { extent, offset }) => {
                    let ext_off = offset + (aligned_start - bytes.start);
                    if ext_off.is_multiple_of(host_ps) {
                        ext_batch.push((
                            WindowMapping {
                                window_offset: aligned_start,
                                len,
                                contents: MappingContents::Extent { extent, offset: ext_off },
                            },
                            first_hp,
                            count_hp,
                        ));
                    }
                }
                None => {}
            }
        }

        if !ext_batch.is_empty() {
            let stage = self.stage.get().context("GoferCustomStage not attached")?;
            stage.clear_private_ranges(ext_batch.iter().map(|(m, _, _)| (m.window_offset, m.len)));
            let mappings: Vec<WindowMapping> =
                ext_batch.iter().map(|(m, _, _)| m.clone()).collect();
            self.client.map_many_warm(&mappings).map_err(|errno| {
                anyhow::anyhow!(
                    "external map_many_warm({} extents, {hp_start:#x}..{chunk_end:#x}): {errno}",
                    mappings.len()
                )
            })?;
            for (m, first_hp, count_hp) in &ext_batch {
                let mut mask = stage.mapped_mask(m.window_offset, *count_hp);
                if mask.iter().any(|&mapped| !mapped) {
                    for (i, &mapped) in mask.iter().enumerate() {
                        if !mapped {
                            let hp = m.window_offset + (i as u64) * host_ps;
                            self.client.fault_in(hp).map_err(|errno| {
                                anyhow::anyhow!("external fault_in({hp:#x}): {errno}")
                            })?;
                        }
                    }
                    mask = stage.mapped_mask(m.window_offset, *count_hp);
                }
                for (i, mapped) in mask.into_iter().enumerate() {
                    if mapped {
                        let hp = m.window_offset + (i as u64) * host_ps;
                        self.set_host_page_clean(hp);
                        handled[*first_hp + i] = true;
                    }
                }
            }
        }

        for (idx, done) in handled.into_iter().enumerate() {
            if !done {
                let hp = hp_start + (idx as u64) * host_ps;
                self.populate_read_copy_host_page(hp)?;
            }
        }
        Ok(())
    }

    /// Writes every newly-dirtied PFN plus any previously failed/unflushed dirty disk pages in
    /// `pending_dirty` to `BlockDevice` and flushes them. Only clears `pending_dirty` after both
    /// all writes and `flush` succeed so a retried `fsync` never drops unwritten dirty pages.
    fn commit_dirty_pages_with<W, F>(
        &self,
        pending_dirty: &mut BTreeSet<u64>,
        new_pfns: &[u32],
        disk_size: u64,
        mut write_run: W,
        mut flush: F,
    ) -> Result<()>
    where
        W: FnMut(u64, &[u8]) -> Result<()>,
        F: FnMut() -> Result<()>,
    {
        for &pfn in new_pfns {
            let lin = self.ram_limit + u64::from(pfn) * DAX_PAGE_SIZE;
            if lin >= self.phys_base {
                let disk_off = lin - self.phys_base;
                if disk_off < disk_size {
                    pending_dirty.insert(disk_off);
                }
            }
        }
        if pending_dirty.is_empty() {
            return Ok(());
        }

        let dirty_disk_pages: Vec<u64> = pending_dirty.iter().copied().collect();
        let mut idx = 0;
        while idx < dirty_disk_pages.len() {
            let start_off = dirty_disk_pages[idx];
            let mut end_off = start_off + DAX_PAGE_SIZE;
            idx += 1;
            while idx < dirty_disk_pages.len()
                && dirty_disk_pages[idx] == end_off
                && (end_off - start_off) < (512 * DAX_PAGE_SIZE)
            {
                end_off += DAX_PAGE_SIZE;
                idx += 1;
            }
            let len = (end_off - start_off).min(disk_size - start_off) as usize;
            let src = (self.phys_base + start_off) as usize;
            // SAFETY: `[src..src+len]` is mapped RW inside our exclusive DAX window and quiesced
            // by `begin_dax_commit`.
            let slice = unsafe { std::slice::from_raw_parts(self.base_ptr.add(src), len) };
            write_run(start_off, slice)?;
        }
        flush()?;
        for &off in &dirty_disk_pages {
            if let Some(pfn) = self.dax_pfn_for_disk_off(off) {
                self.state_table[pfn].store(1, Ordering::Release);
            }
        }
        pending_dirty.clear();
        Ok(())
    }

    /// Discards `[offset..offset+len)` on `BlockDevice`, clears any pending dirty records in the
    /// range, invalidates fully covered host pages via `client.unmap` + `PROT_NONE`, and zeroes
    /// partially covered 4 KiB subpages inside already-mapped larger host pages.
    fn unmap_range<Q>(&self, offset: u64, len: u64, mut quiesce: Q) -> Result<()>
    where
        Q: FnMut(),
    {
        if self.read_only || len == 0 {
            return Ok(());
        }
        let mut pending_dirty = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let end = offset.saturating_add(len).min(self.disk_size);
        if offset >= end {
            return Ok(());
        }
        let aligned_start = (offset + DAX_PAGE_SIZE - 1) & !(DAX_PAGE_SIZE - 1);
        let aligned_end = end & !(DAX_PAGE_SIZE - 1);
        if aligned_start >= aligned_end {
            return Ok(());
        }

        self.blocks.discard(aligned_start, aligned_end - aligned_start).with_context(|| {
            format!("blocks.discard({aligned_start:#x}, {})", aligned_end - aligned_start)
        })?;
        for off in (aligned_start..aligned_end).step_by(DAX_PAGE_SIZE as usize) {
            pending_dirty.remove(&off);
        }

        let host_ps = self.host_ps;
        let full_start = unkernel_host::dax::align_up(aligned_start, host_ps);
        let full_end = (aligned_end / host_ps) * host_ps;
        let mut quiesced = false;

        if full_start < full_end {
            for off in (full_start..full_end).step_by(DAX_PAGE_SIZE as usize) {
                if let Some(pfn) = self.dax_pfn_for_disk_off(off) {
                    self.state_table[pfn].store(0, Ordering::Release);
                }
            }
            quiesce();
            quiesced = true;
            self.client.unmap(full_start, full_end - full_start).map_err(|errno| {
                anyhow::anyhow!(
                    "external client.unmap({full_start:#x}, {}): {errno}",
                    full_end - full_start
                )
            })?;
            // Acquire leaf `read_guard` write lock AFTER `client.unmap` IPC completes, re-clearing
            // `state_table` before `map_prot_none` so no concurrent host `read_disk_bytes` can
            // read across the `PROT_NONE` transition.
            let _rguard = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
            for off in (full_start..full_end).step_by(DAX_PAGE_SIZE as usize) {
                if let Some(pfn) = self.dax_pfn_for_disk_off(off) {
                    self.state_table[pfn].store(0, Ordering::Release);
                }
            }
            self.map_prot_none(full_start, full_end - full_start)?;
        }

        // Partition sub-host-page edge ranges so each edge lies within a single host page.
        let mut edges: [(u64, u64); 2] = [(0, 0), (0, 0)];
        if full_start < full_end {
            edges[0] = (aligned_start, full_start);
            edges[1] = (full_end, aligned_end);
        } else if aligned_start / host_ps == (aligned_end - 1) / host_ps {
            edges[0] = (aligned_start, aligned_end);
        } else {
            // Spans the single host-page boundary `full_start` (`== full_end`).
            edges[0] = (aligned_start, full_start);
            edges[1] = (full_start, aligned_end);
        }

        for (edge_start, edge_end) in edges {
            if edge_start >= edge_end {
                continue;
            }
            let hp = (edge_start / host_ps) * host_ps;
            if self.is_host_page_mapped(hp) {
                if !quiesced {
                    quiesce();
                    quiesced = true;
                }
                if let Some(stage) = self.stage.get() {
                    stage.zero_subpage_edge(self, edge_start, edge_end);
                } else {
                    let dst = (self.phys_base + edge_start) as usize;
                    let zero_len = (edge_end - edge_start) as usize;
                    // SAFETY: Host page `hp` is mapped RW inside our exclusive DAX window.
                    unsafe {
                        ptr::write_bytes(self.base_ptr.add(dst), 0, zero_len);
                    }
                }
                for off in (edge_start..edge_end).step_by(DAX_PAGE_SIZE as usize) {
                    if let Some(pfn) = self.dax_pfn_for_disk_off(off) {
                        self.state_table[pfn].store(1, Ordering::Release);
                    }
                }
            }
        }
        Ok(())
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
    // SAFETY: `ctx` is an `Arc<ExternalDaxState>` kept alive by `ExternalDaxDisk` until `detach_dax`.
    let state = unsafe { &*ctx.cast::<ExternalDaxState>() };
    let res = catch_unwind(AssertUnwindSafe(|| state.handle_fault(dax_offset)));
    match res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let msg = format!("external DAX demand fault failed at {dax_offset:#x}: {err:#}");
            log::error!("cladefs-gofer: {msg}");
            let mut fatal = state.fatal_err.lock().unwrap_or_else(|e| e.into_inner());
            if fatal.is_none() {
                *fatal = Some(msg);
            }
        }
        Err(_) => {
            let msg = format!("panic in external DAX demand fault at {dax_offset:#x}");
            log::error!("cladefs-gofer: {msg}");
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let mut fatal = state.fatal_err.lock().unwrap_or_else(|e| e.into_inner());
                if fatal.is_none() {
                    *fatal = Some(msg);
                }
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

/// `unkernel_host::DaxDevice` backed by an external `cladefsd` VM socket (`cladefs_wire::CellClient`).
pub struct ExternalDaxDisk {
    client: Option<Arc<CellClient>>,
    blocks: Option<Arc<BlockDevice>>,
    disk_size: u64,
    window_len: u64,
    phys_base: u64,
    read_only: bool,
    host_ps: u64,
    state: Option<Arc<ExternalDaxState>>,
    reader_slot: Arc<RwLock<Option<Weak<ExternalDaxState>>>>,
    commit_pfns: Vec<u32>,
}

impl ExternalDaxDisk {
    /// Connects to `cladefsd`'s tenant VM socket at `vm_socket` and opens `cell` as a `BlockDevice`.
    pub fn open(vm_socket: &Path, cell: CellId, read_only: bool) -> Result<Self> {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let conn = DaemonConnection::connect(vm_socket)
            .with_context(|| format!("connecting to cladefsd VM socket {}", vm_socket.display()))?;
        let client = Arc::new(
            conn.open_cell(cell).with_context(|| format!("opening cell {cell} on cladefsd"))?,
        );
        Self::from_client(client, read_only, host_ps)
    }

    /// Wraps an already-opened [`CellClient`] as an [`ExternalDaxDisk`].
    pub fn from_client(client: Arc<CellClient>, read_only: bool, host_ps: u64) -> Result<Self> {
        let device =
            DaemonDevice::new(Arc::clone(&client)).context("creating DaemonDevice over client")?;
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let blocks = if read_only {
            BlockDevice::open_read_only(DeviceHolder::new(device), opts)
                .context("opening read-only BlockDevice over external cladefsd cell")?
        } else {
            let b = BlockDevice::open(DeviceHolder::new(device), opts)
                .context("opening BlockDevice over external cladefsd cell")?;
            b.set_sparse_denom(8);
            b
        };
        let disk_size = blocks.size().context("querying BlockDevice size")?;
        ensure!(
            disk_size > 0 && disk_size.is_multiple_of(host_ps),
            "cell disk size ({disk_size}) must be a positive multiple of host page size ({host_ps})"
        );
        let window_len =
            unkernel_host::dax::align_up(disk_size, DAX_SUBSECTION_SIZE).max(DAX_SECTION_SIZE);
        Ok(Self {
            client: Some(client),
            blocks: Some(blocks),
            disk_size,
            window_len,
            phys_base: DAX_DEFAULT_BASE,
            read_only,
            host_ps,
            state: None,
            reader_slot: Arc::new(RwLock::new(None)),
            commit_pfns: Vec::new(),
        })
    }

    /// Returns a cloneable [`ExternalDaxReader`] backed by this disk's live DAX window.
    ///
    /// May be obtained before [`UnkernelVm::boot`](unkernel_host::UnkernelVm::boot) consumes this
    /// disk; reads become active once `attach_memory` completes and return `EIO` after teardown.
    pub fn host_reader(&self) -> ExternalDaxReader {
        ExternalDaxReader { slot: Arc::clone(&self.reader_slot) }
    }
}

impl DaxDevice for ExternalDaxDisk {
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
        // SAFETY: Reserve `[0, total)` as `PROT_NONE`, then enable RW on `[0, ram)`.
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
        let client = self.client.as_ref().context("ExternalDaxDisk already closed")?;
        let blocks = self.blocks.as_ref().context("ExternalDaxDisk already closed")?;
        if !self.read_only {
            blocks.flush().context("flushing BlockDevice before DAX attach")?;
        }

        let span = mem.span();
        ensure!(
            !span.data.is_null()
                && (span.byte_length as u64) >= layout.ram_bytes
                && (span.byte_capacity as u64) >= layout.total_bytes,
            "DAX backing span too small"
        );
        ensure!(
            layout.ram_limit == layout.ram_bytes && layout.ram_limit <= span.byte_length as u64,
            "DAX ram_limit must equal mapped RAM prefix"
        );

        let dax_bytes =
            layout.total_bytes.checked_sub(layout.ram_limit).context("total_bytes < ram_limit")?;
        let state_len = (dax_bytes / DAX_PAGE_SIZE) as usize;
        let dirty_cap =
            ((layout.window_len / DAX_PAGE_SIZE) * 2).clamp(1024, u32::MAX as u64) as u32;

        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(client),
            blocks: Arc::clone(blocks),
            base_ptr: span.data,
            ram_limit: layout.ram_limit,
            phys_base: layout.phys_base,
            disk_size: self.disk_size,
            host_ps: self.host_ps,
            read_only: self.read_only,
            state_table: (0..state_len).map(|_| AtomicU8::new(0)).collect(),
            dirty_list: (0..dirty_cap as usize).map(|_| AtomicU32::new(0)).collect(),
            dirty_count: Box::new(AtomicU32::new(0)),
            dirty_cap,
            stage: OnceLock::new(),
            fault_lock: Mutex::new(BTreeSet::new()),
            fatal_err: Mutex::new(None),
            read_guard: RwLock::new(true),
        });

        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().context("cloning cladefsd arena FDs")?.into_iter().collect();
        let stage = Arc::new(GoferCustomStage {
            dax: Arc::downgrade(&state),
            arenas,
            window_len: layout.window_len,
            host_ps: self.host_ps,
            read_only: self.read_only,
            state: Mutex::new(StageState::default()),
        });
        client
            .attach_custom_window(stage.clone())
            .context("attaching custom DAX window to cladefsd VM socket")?;
        // Fresh `OnceLock` on a newly constructed `ExternalDaxState` cannot already be set.
        let _ = state.stage.set(stage);

        let opts = DaxOptions {
            ram_limit: layout.ram_limit,
            dax_total_size: layout.total_bytes,
            state_table: state.state_table.as_ptr().cast_mut().cast::<u8>(),
            state_table_len: state.state_table.len(),
            dirty_list: state.dirty_list.as_ptr().cast_mut().cast::<u32>(),
            dirty_count: state.dirty_count.as_ptr(),
            dirty_cap: state.dirty_cap,
            fault_cb: Some(on_dax_fault),
            fault_ctx: Arc::as_ptr(&state).cast_mut().cast::<c_void>(),
            fast_wp_dirty_list: true,
            read_only: self.read_only,
        };
        // SAFETY: `state` is kept alive in `self.state` until after `mem.detach_dax()`.
        if let Err(err) = unsafe { mem.attach_dax(&opts) } {
            // Returning the primary `attach_dax` error; best-effort detach while `state` is alive.
            let _ = client.detach_custom_window();
            return Err(anyhow::anyhow!("WasmMemory::attach_dax: {err}"));
        }
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&state));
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
        if let Some(err) = state.fatal_err.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            bail!("refusing commit after DAX fault failure: {err}");
        }

        let mut pending_dirty = state.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let max_unique_dirty = (state.disk_size / DAX_PAGE_SIZE) as usize;
        let cap = (state.dirty_cap as usize).max(max_unique_dirty);
        if self.commit_pfns.len() < cap {
            self.commit_pfns.resize(cap, 0);
        }
        let total = mem.begin_dax_commit(&mut self.commit_pfns[..cap]);
        if total > cap {
            mem.end_dax_commit();
            let msg = format!("DAX commit dirty count ({total}) exceeded buffer capacity ({cap})");
            let mut fatal = state.fatal_err.lock().unwrap_or_else(|e| e.into_inner());
            if fatal.is_none() {
                *fatal = Some(msg.clone());
            }
            bail!("{msg}");
        }

        let write_res = state.commit_dirty_pages_with(
            &mut pending_dirty,
            &self.commit_pfns[..total],
            disk_size,
            |start_off, slice| {
                state
                    .blocks
                    .write(start_off, slice)
                    .with_context(|| format!("blocks.write({start_off:#x}, {})", slice.len()))
            },
            || state.blocks.flush().context("blocks.flush()"),
        );
        mem.end_dax_commit();
        write_res
    }

    fn unmap(&mut self, mem: &WasmMemory, offset: u64, len: u64) -> Result<()> {
        if self.read_only || len == 0 {
            return Ok(());
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        state.unmap_range(offset, len, || mem.quiesce_dax())
    }

    fn detach_and_close(&mut self, mem: &WasmMemory, commit_dirty: bool) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        if commit_dirty
            && !self.read_only
            && let Err(err) = self.commit(mem, self.disk_size)
        {
            first_err = Some(err);
        }
        // Quiesce and permanently disable host-side readers AND cold-page demand faults BEFORE
        // detaching V8/cladefsd DAX mappings so no host `memcpy` or `handle_fault` `mmap(MAP_FIXED)`
        // can race `detach_dax` or `WasmMemory` drop (lock order: `fault_lock -> read_guard`).
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(state) = &self.state {
            let _fault = state.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
            *state.read_guard.write().unwrap_or_else(|e| e.into_inner()) = false;
        }
        mem.detach_dax();
        if let Some(client) = &self.client
            && let Err(err) = client.detach_custom_window()
            && first_err.is_none()
        {
            first_err = Some(anyhow::anyhow!("detach_custom_window: {err:#}"));
        }
        self.state = None;
        if let Some(blocks) = self.blocks.take()
            && !self.read_only
            && let Err(err) = blocks.close()
            && first_err.is_none()
        {
            first_err = Some(anyhow::Error::from(err).context("closing BlockDevice"));
        }
        self.client = None;
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for ExternalDaxDisk {
    fn drop(&mut self) {
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(state) = &self.state {
            let _fault = state.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
            *state.read_guard.write().unwrap_or_else(|e| e.into_inner()) = false;
        }
        if let Some(client) = &self.client
            && self.state.is_some()
        {
            // Best-effort cleanup if dropped without `detach_and_close`: detach while `self.state`
            // is still alive so `GoferCustomStage::release()` revokes every arena VMA first.
            let _ = client.detach_custom_window();
        }
        self.state = None;
        self.blocks = None;
        self.client = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek as _, SeekFrom, Write as _};

    fn vma_line_for(addr: usize) -> String {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        for line in maps.lines() {
            let Some(range) = line.split_whitespace().next() else { continue };
            let Some((start_s, end_s)) = range.split_once('-') else { continue };
            let Ok(start) = usize::from_str_radix(start_s, 16) else { continue };
            let Ok(end) = usize::from_str_radix(end_s, 16) else { continue };
            if addr >= start && addr < end {
                return line.to_owned();
            }
        }
        panic!("address {addr:#x} not found in /proc/self/maps");
    }

    #[test]
    fn force_cow_break_detaches_from_shared_backing() {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE) as usize;
        for read_only in [false, true] {
            let mut backing = tempfile::tempfile().unwrap();
            backing.write_all(&vec![0xA5u8; host_ps]).unwrap();
            backing.flush().unwrap();

            let prot = if read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
            // SAFETY: Mapping a valid backing file of length `host_ps` with `MAP_PRIVATE`.
            let ptr = unsafe {
                let p = libc::mmap(
                    ptr::null_mut(),
                    host_ps,
                    prot,
                    libc::MAP_PRIVATE,
                    backing.as_raw_fd(),
                    0,
                );
                assert_ne!(p, libc::MAP_FAILED);
                p.cast::<u8>()
            };

            // Read before COW break to ensure PTE is populated from the shared file page.
            // SAFETY: `ptr` is mapped readable for `host_ps` bytes.
            assert_eq!(unsafe { std::ptr::read_volatile(ptr) }, 0xA5);

            force_cow_break(ptr, host_ps as u64, read_only).unwrap();

            // Mutate the underlying backing file directly; a COW-broken private page MUST retain
            // `0xA5`, whereas an unbroken shared mapping would observe `0x5A`.
            backing.seek(SeekFrom::Start(0)).unwrap();
            backing.write_all(&vec![0x5Au8; host_ps]).unwrap();
            backing.flush().unwrap();

            // SAFETY: `ptr` remains mapped readable for `host_ps` bytes.
            assert_eq!(
                unsafe { std::ptr::read_volatile(ptr) },
                0xA5,
                "force_cow_break(read_only={read_only}) failed to break COW away from shared file"
            );

            // SAFETY: Unmapping the test mapping.
            unsafe {
                libc::munmap(ptr.cast::<c_void>(), host_ps);
            }
        }
    }

    #[test]
    fn external_dax_vm_socket_fault_eviction_commit_retry_and_detach() {
        let sock_path = crate::test_vm_socket();

        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let disk_size = 256 * 1024;
        let capacity = 4 * 1024 * 1024;

        // 1. Seed a Kind::Disk cell via cladefsd's VM socket and close cleanly.
        let seed_conn = DaemonConnection::connect(sock_path).unwrap();
        let seed_client = Arc::new(seed_conn.create_disk_cell(0, capacity).unwrap());
        let cell_id = CellId { tenant: seed_client.tenant(), id: seed_client.cell() };
        {
            let dev = DaemonDevice::new(Arc::clone(&seed_client)).unwrap();
            let blocks = BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
            )
            .unwrap();
            blocks.resize(disk_size).unwrap();
            blocks.write(0, &vec![0xA5u8; 64 * 1024]).unwrap();
            blocks.flush().unwrap();
            blocks.close().unwrap();
        }
        drop(seed_client);

        // 2. Reopen via ExternalDaxDisk::open over the real VM socket.
        let disk = ExternalDaxDisk::open(sock_path, cell_id, false).unwrap();
        assert_eq!(disk.disk_size(), disk_size);

        let ram_bytes = 64 * 1024u64;
        let phys_base = ram_bytes;
        let window_len = disk.window_len();
        let total_bytes = (phys_base + window_len) as usize;
        // SAFETY: Anonymous PROT_NONE reservation for test memory64 window.
        let base_ptr = unsafe {
            let p = libc::mmap(
                ptr::null_mut(),
                total_bytes,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            p.cast::<u8>()
        };

        let client = disk.client.as_ref().unwrap();
        let blocks = disk.blocks.as_ref().unwrap();
        let state_len = ((total_bytes as u64 - ram_bytes) / DAX_PAGE_SIZE) as usize;
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(client),
            blocks: Arc::clone(blocks),
            base_ptr,
            ram_limit: ram_bytes,
            phys_base,
            disk_size,
            host_ps,
            read_only: false,
            state_table: (0..state_len).map(|_| AtomicU8::new(0)).collect(),
            dirty_list: Vec::new().into_boxed_slice(),
            dirty_count: Box::new(AtomicU32::new(0)),
            dirty_cap: 0,
            stage: OnceLock::new(),
            fault_lock: Mutex::new(BTreeSet::new()),
            fatal_err: Mutex::new(None),
            read_guard: RwLock::new(true),
        });
        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().unwrap().into_iter().collect();
        let stage = Arc::new(GoferCustomStage {
            dax: Arc::downgrade(&state),
            arenas,
            window_len,
            host_ps,
            read_only: false,
            state: Mutex::new(StageState::default()),
        });
        client.attach_custom_window(stage.clone()).unwrap();
        // Fresh `OnceLock` in test setup.
        let _ = state.stage.set(Arc::clone(&stage));

        // 3. Demand-fault offset 0 (sealed extent) and offset 128 KiB (zero hole).
        state.handle_fault(0).unwrap();
        assert!(stage.installed() > 0, "extent pages must be zero-copy mapped from cladefsd arena");
        // SAFETY: Offset 0 was just faulted in via STAGE_MAP.
        assert_eq!(unsafe { *base_ptr.add(phys_base as usize) }, 0xA5);

        state.handle_fault(128 * 1024).unwrap();
        // SAFETY: Zero hole at 128 KiB was mapped by map_anon_zero.
        assert_eq!(unsafe { *base_ptr.add(phys_base as usize + 128 * 1024) }, 0x00);

        // 4. Simulate STAGE_UNMAP(Private::Keep) eviction: force_cow_break preserves bytes.
        stage.unmap(0, 64 * 1024, Private::Keep).unwrap();
        assert_eq!(stage.installed(), 0);
        // SAFETY: Page 0 was COW-broken onto anonymous memory and remains readable.
        assert_eq!(unsafe { *base_ptr.add(phys_base as usize) }, 0xA5);

        // 5. Commit retry after mid-commit write failure retains unwritten dirty pages (#5505).
        let pfn_a = state.dax_pfn_for_disk_off(0).unwrap() as u32;
        let pfn_b = state.dax_pfn_for_disk_off(128 * 1024).unwrap() as u32;
        // SAFETY: Both disk pages 0 and 128 KiB are mapped RW in the test window.
        unsafe {
            ptr::write_bytes(base_ptr.add(phys_base as usize), 0xB1, DAX_PAGE_SIZE as usize);
            ptr::write_bytes(
                base_ptr.add(phys_base as usize + 128 * 1024),
                0xC2,
                DAX_PAGE_SIZE as usize,
            );
        }
        {
            let mut pending = state.fault_lock.lock().unwrap();
            let mut calls = 0usize;
            let err = state.commit_dirty_pages_with(
                &mut pending,
                &[pfn_a, pfn_b],
                disk_size,
                |off, slice| {
                    calls += 1;
                    if calls == 2 {
                        bail!("injected mid-commit write failure at {off:#x}");
                    }
                    state.blocks.write(off, slice).map_err(Into::into)
                },
                || state.blocks.flush().map_err(Into::into),
            );
            assert!(err.is_err());
            assert!(pending.contains(&0) && pending.contains(&(128 * 1024)));

            // Retry with empty `new_pfns` (as V8 produces after `begin_dax_commit` already
            // drained `dirty_list`): both pages must be written and flushed.
            state
                .commit_dirty_pages_with(
                    &mut pending,
                    &[],
                    disk_size,
                    |off, slice| state.blocks.write(off, slice).map_err(Into::into),
                    || state.blocks.flush().map_err(Into::into),
                )
                .unwrap();
            assert!(pending.is_empty());
        }

        // 6. Verify `ExternalDaxState::read_disk_bytes` demand-faults cold pages, reads COW pages,
        //    and returns `EIO` (never touching `PROT_NONE`) after `detach_custom_window` ->
        //    `release()` revokes arena VMAs while memory is alive (#5508).
        stage.clear_private_ranges([(16 * 1024, host_ps)]);
        state.state_table[state.dax_pfn_for_disk_off(16 * 1024).unwrap()]
            .store(0, Ordering::Release);
        let mut cow_read = [0u8; 4096];
        state.read_disk_bytes(0, &mut cow_read).unwrap();
        assert!(cow_read.iter().all(|&b| b == 0xB1));
        let mut cold_read = [0u8; 4096];
        state.read_disk_bytes(16 * 1024, &mut cold_read).unwrap();
        assert!(cold_read.iter().all(|&b| b == 0xA5));
        assert!(stage.installed() > 0);
        let mapped_addr = base_ptr as usize + phys_base as usize + 16 * 1024;
        let before = vma_line_for(mapped_addr);
        assert!(
            before.contains("rw-p") || before.contains("r--p"),
            "expected mapped arena VMA before detach, got: {before}"
        );

        client.detach_custom_window().unwrap();
        let after = vma_line_for(mapped_addr);
        assert!(
            after.contains("---p"),
            "expected arena VMA revoked to PROT_NONE on release() while memory is alive, got: {after}"
        );
        let revoked_err = state.read_disk_bytes(16 * 1024, &mut cold_read).unwrap_err();
        assert_eq!(revoked_err.raw_os_error(), Some(libc::EIO));
        // A late `handle_fault` (e.g. a host reader that released `read_guard` and blocked on
        // `fault_lock` while teardown ran) must fail without remapping `PROT_NONE`.
        let late_dax_off = phys_base - ram_bytes + 16 * 1024;
        assert!(state.handle_fault(late_dax_off).is_err());
        let still_revoked = vma_line_for(mapped_addr);
        assert!(
            still_revoked.contains("---p"),
            "expected late handle_fault not to remap revoked VMA, got: {still_revoked}"
        );

        drop(state);
        blocks.close().unwrap();
        drop(disk);
        // SAFETY: Releasing test mmap after detaching custom window.
        unsafe {
            libc::munmap(base_ptr.cast::<c_void>(), total_bytes);
        }

        // 7. Reopen the cell and confirm both retried dirty pages survived `blocks.close()`.
        let reopened = ExternalDaxDisk::open(sock_path, cell_id, true).unwrap();
        let ro_blocks = reopened.blocks.as_ref().unwrap();
        let mut check_a = [0u8; 4096];
        let mut check_b = [0u8; 4096];
        ro_blocks.read(0, &mut check_a).unwrap();
        ro_blocks.read(128 * 1024, &mut check_b).unwrap();
        assert!(check_a.iter().all(|&b| b == 0xB1));
        assert!(check_b.iter().all(|&b| b == 0xC2));
        drop(reopened);
    }

    #[test]
    fn unmap_range_zeroes_partial_4k_subpages_on_16k_host_page() {
        let sock_path = crate::test_vm_socket();

        let sim_host_ps = 16 * 1024u64;
        let disk_size = 64 * 1024u64;
        let seed_conn = DaemonConnection::connect(sock_path).unwrap();
        let seed_client = Arc::new(seed_conn.create_disk_cell(0, 4 * 1024 * 1024).unwrap());
        let cell_id = CellId { tenant: seed_client.tenant(), id: seed_client.cell() };
        {
            let dev = DaemonDevice::new(Arc::clone(&seed_client)).unwrap();
            let blocks = BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
            )
            .unwrap();
            blocks.resize(disk_size).unwrap();
            blocks.write(0, &vec![0x77u8; 32 * 1024]).unwrap();
            blocks.flush().unwrap();
            blocks.close().unwrap();
        }
        drop(seed_client);

        let conn = DaemonConnection::connect(sock_path).unwrap();
        let client = Arc::new(conn.open_cell(cell_id).unwrap());
        let disk = ExternalDaxDisk::from_client(Arc::clone(&client), false, sim_host_ps).unwrap();
        let ram_bytes = 64 * 1024u64;
        let phys_base = ram_bytes;
        let window_len = disk.window_len();
        let total_bytes = (phys_base + window_len) as usize;
        // SAFETY: Anonymous RW test window simulating a 16 KiB host-page DAX layout.
        let base_ptr = unsafe {
            let p = libc::mmap(
                ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            ptr::write_bytes(p.cast::<u8>().add(phys_base as usize), 0x77, 32 * 1024);
            p.cast::<u8>()
        };

        let state_len = ((total_bytes as u64 - ram_bytes) / DAX_PAGE_SIZE) as usize;
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(&client),
            blocks: Arc::clone(disk.blocks.as_ref().unwrap()),
            base_ptr,
            ram_limit: ram_bytes,
            phys_base,
            disk_size,
            host_ps: sim_host_ps,
            read_only: false,
            state_table: (0..state_len).map(|_| AtomicU8::new(0)).collect(),
            dirty_list: Vec::new().into_boxed_slice(),
            dirty_count: Box::new(AtomicU32::new(0)),
            dirty_cap: 0,
            stage: OnceLock::new(),
            fault_lock: Mutex::new(BTreeSet::new()),
            fatal_err: Mutex::new(None),
            read_guard: RwLock::new(true),
        });
        state.set_host_page_clean(0);
        state.set_host_page_clean(sim_host_ps);

        // Discard 8 KiB spanning the 16 KiB host-page boundary [12 KiB .. 20 KiB).
        let mut quiesce_calls = 0usize;
        state.unmap_range(12 * 1024, 8 * 1024, || quiesce_calls += 1).unwrap();
        assert_eq!(quiesce_calls, 1);

        // SAFETY: Reading back subpages of `[0..32 KiB)` from the test window.
        unsafe {
            assert_eq!(*base_ptr.add(phys_base as usize + 8 * 1024), 0x77);
            assert_eq!(*base_ptr.add(phys_base as usize + 12 * 1024), 0x00);
            assert_eq!(*base_ptr.add(phys_base as usize + 16 * 1024), 0x00);
            assert_eq!(*base_ptr.add(phys_base as usize + 20 * 1024), 0x77);
        }

        drop(state);
        disk.blocks.as_ref().unwrap().close().unwrap();
        drop(disk);
        // SAFETY: Unmapping test window.
        unsafe {
            libc::munmap(base_ptr.cast::<c_void>(), total_bytes);
        }
    }
}
