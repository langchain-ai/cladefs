// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! External `cladefsd` VM-socket DAX backing device for `unkernel_host` (board 16864).
//!
//! Connects to `cladefsd`'s existing tenant VM socket via `cladefs_wire::DaemonConnection` /
//! `CellClient` + `CustomStage` (the exact same untrusted wire boundary Firecracker uses) and
//! maps `cladefsd`'s shared read-only tenant slab arenas directly into `wasm2c`'s `memory64`
//! DAX window.

use anyhow::{Context, Result, bail, ensure};
use block_device::{BlockDevice, Contents};
use cladefs_core::dax::{Anew, Private};
use cladefs_core::pages::{ArenaId, PhysLocation};
use cladefs_core::protocol::MAX_WINDOW;
use cladefs_core::{CellId, MappingContents, WindowMapping, slabs};
use cladefs_wire::{CellClient, CustomStage, DaemonConnection, DaemonDevice};
use extent_device::DeviceHolder;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};
use unkernel_host::dax::dirty::{DirtyCommit, DirtyPages, DirtyReport};
use unkernel_host::{
    DAX_DEFAULT_BASE, DAX_MAX_LINEAR_BYTES, DAX_PAGE_SIZE, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE,
    DaxDevice, DaxMemory, DaxMemoryLayout, MemorySpan,
};

/// Maximum blocks per `BlockDevice` extent (512 * 4 KiB = 2 MiB, matching `cladefsd` `F_DISK`).
const MAX_EXTENT_BLOCKS: u32 = 512;

/// Default cap on anonymous/private DAX pages retained in `cladefs-gofer` before clean private
/// pages are reclaimed back to `PROT_NONE` (board 17007). Set to `0` to disable reclaim.
pub const DEFAULT_DAX_PRIVATE_MIB: u64 = 64;

/// Demand-fault coalescing window size (64 KiB).
const FAULT_CHUNK_BYTES: u64 = 64 * 1024;

#[derive(Default)]
struct StageState {
    /// Host pages currently backed by a shared `cladefsd` arena FD (`hp_idx = window_off / host_ps`).
    mapped_hps: HashMap<u64, PhysLocation>,
    /// Host pages holding private anonymous/COW bytes mapped to their monotonic insertion seq
    /// (never overwritten by `STAGE_MAP` until explicitly released on `Private::End`, cleared
    /// before a fresh `map_many_warm`, or reclaimed back to `PROT_NONE` by `reclaim_private_pages`).
    private_hps: HashMap<u64, u64>,
    /// Insertion-order FIFO queue of `(hp_idx, seq)` entries for bounded-memory reclaim
    /// (board 17007). Compacted whenever stale entries exceed `private_hps.len() + 64` so its
    /// size stays O(live private pages) even when pages churn under budget or reclaim is disabled.
    private_order: VecDeque<(u64, u64)>,
    next_private_seq: u64,
    released: bool,
}

impl StageState {
    fn insert_private(&mut self, hp_idx: u64) {
        if self.private_hps.contains_key(&hp_idx) {
            return;
        }
        self.next_private_seq = self.next_private_seq.wrapping_add(1);
        let seq = self.next_private_seq;
        self.private_hps.insert(hp_idx, seq);
        self.private_order.push_back((hp_idx, seq));
        self.compact_private_order_if_needed();
    }

    fn remove_private(&mut self, hp_idx: u64) {
        if self.private_hps.remove(&hp_idx).is_some() {
            self.compact_private_order_if_needed();
        }
    }

    fn compact_private_order_if_needed(&mut self) {
        let limit = self.private_hps.len().saturating_mul(2).saturating_add(64);
        if self.private_order.len() > limit {
            self.private_order.retain(|&(hp, seq)| self.private_hps.get(&hp) == Some(&seq));
            self.private_order.shrink_to(self.private_order.len().saturating_mul(2).max(64));
        }
    }

    fn clear_all(&mut self) {
        self.mapped_hps.clear();
        self.private_hps.clear();
        self.private_order.clear();
        self.private_order.shrink_to(0);
    }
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

    /// Returns live DAX reclaim and commit counters when supported by the backing reader.
    fn dax_stats(&self) -> Option<DaxRuntimeStats> {
        None
    }
}

/// Runtime observability counters for an attached [`ExternalDaxDisk`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DaxRuntimeStats {
    pub host_page_size: u64,
    pub private_pages: u64,
    pub reclaimed_pages: u64,
    pub commits: u64,
}

/// Cloneable handle providing safe host-side reads into an attached [`ExternalDaxDisk`].
#[derive(Clone)]
pub struct ExternalDaxReader {
    slot: Arc<RwLock<Option<Weak<ExternalDaxState>>>>,
}

impl ExternalDaxReader {
    /// Returns live DAX reclaim and commit counters while the disk is attached.
    pub fn stats(&self) -> Option<DaxRuntimeStats> {
        let state = {
            let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().and_then(Weak::upgrade)
        }?;
        Some(DaxRuntimeStats {
            host_page_size: state.host_ps,
            private_pages: state.private_hp_count.load(Ordering::Acquire) as u64,
            reclaimed_pages: state.reclaimed_pages.load(Ordering::Acquire),
            commits: state.commit_count.load(Ordering::Acquire),
        })
    }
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

    fn dax_stats(&self) -> Option<DaxRuntimeStats> {
        self.stats()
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
    dirty: DirtyPages,
    /// Approximate count of private anonymous/COW host pages tracked in `stage.state.private_hps`,
    /// checked lock-free by `maybe_reclaim` between VM turns (board 17007).
    private_hp_count: AtomicUsize,
    /// Cumulative host pages reclaimed back to `PROT_NONE` by `reclaim_private_pages` (board 17007).
    reclaimed_pages: AtomicU64,
    /// Cumulative successful host DAX commits (`ExternalDaxDisk::commit`; board 17008).
    commit_count: AtomicU64,
    stage: OnceLock<Arc<GoferCustomStage>>,
    /// Serializes demand faults, commits, and discards, and retains dirty 4 KiB disk page offsets
    /// across failed `blocks.write` / `blocks.flush` calls so a retried `fsync` never drops
    /// unwritten pages after `begin_dax_commit` has already rearmed V8's dirty list.
    fault_lock: Mutex<DirtyCommit>,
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
    copying_window: bool,
    state: Mutex<StageState>,
}

impl GoferCustomStage {
    fn sync_private_count(&self, st: &StageState) {
        if let Some(dax) = self.dax.upgrade() {
            dax.private_hp_count.store(st.private_hps.len(), Ordering::Release);
        }
    }

    fn note_private_range(&self, dax: &ExternalDaxState, offset: u64, len: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.released {
            return;
        }
        let host_ps = self.host_ps;
        let mut hp = (offset / host_ps) * host_ps;
        let end = offset.saturating_add(len).min(self.window_len);
        while hp < end {
            st.insert_private(hp / host_ps);
            hp = hp.saturating_add(host_ps);
        }
        dax.private_hp_count.store(st.private_hps.len(), Ordering::Release);
    }

    /// Called on the stopped VM thread with fault_lock held. The stage can
    /// remap or revoke on another thread. Exclude both while copying, then
    /// release both locks before the write can block on IPC (board 17063).
    fn copy_commit_run(&self, dax: &ExternalDaxState, off: u64, buf: &mut [u8]) -> Result<()> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let alive = dax.read_guard.read().unwrap_or_else(|e| e.into_inner());
        ensure!(!st.released && *alive, "external DAX window detached or revoked");
        // SAFETY: the run consists of rearmed or pending disk pages. The VM
        // thread excludes guest writes, fault_lock excludes discard and reclaim,
        // and the guards above keep the mapping readable throughout the copy.
        unsafe {
            ptr::copy_nonoverlapping(
                dax.base_ptr.add((dax.phys_base + off) as usize),
                buf.as_mut_ptr(),
                buf.len(),
            );
        }
        Ok(())
    }

    fn note_private_disk_pages(&self, dax: &ExternalDaxState, disk_offs: &[u64]) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(
            !st.released && *dax.read_guard.read().unwrap_or_else(|e| e.into_inner()),
            "external DAX window detached or revoked"
        );
        let host_ps = self.host_ps;
        let mut prev_hp = u64::MAX;
        for &off in disk_offs {
            let hp_idx = off / host_ps;
            if hp_idx != prev_hp {
                st.insert_private(hp_idx);
                prev_hp = hp_idx;
            }
        }
        dax.private_hp_count.store(st.private_hps.len(), Ordering::Release);
        Ok(())
    }

    fn clear_private_ranges(&self, ranges: impl IntoIterator<Item = (u64, u64)>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let host_ps = self.host_ps;
        for (offset, len) in ranges {
            let mut hp = offset;
            let end = offset.saturating_add(len).min(self.window_len);
            while hp < end {
                st.remove_private(hp / host_ps);
                hp = hp.saturating_add(host_ps);
            }
        }
        self.sync_private_count(&st);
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
        st.insert_private(hp_idx);
        dax.private_hp_count.store(st.private_hps.len(), Ordering::Release);
    }

    fn revoke_all_mappings_locked(&self, dax: &ExternalDaxState, st: &mut StageState) {
        // Hold the leaf `read_guard` write lock while marking mappings dead and transitioning
        // arena-backed pages to `PROT_NONE` so no concurrent host `read_disk_bytes` can touch
        // a page as it is unmapped.
        let mut alive = dax.read_guard.write().unwrap_or_else(|e| e.into_inner());
        *alive = false;
        // Sweep `state_table` fail-closed (clearing even pages left untracked by
        // `unmap_locked(Private::End)`), storing `0` only on non-zero slots so untouched
        // zero-page regions of a 512 GiB cell stay on Linux's shared zero page with 0 RSS
        // (board 17016).
        for slot in &dax.dirty.state_table {
            if slot.load(Ordering::Acquire) != 0 {
                slot.store(0, Ordering::Release);
            }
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
        st.clear_all();
        dax.private_hp_count.store(0, Ordering::Release);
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
            if st.private_hps.contains_key(&hp_idx) {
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
                    st.insert_private(hp_idx);
                } else {
                    st.remove_private(hp_idx);
                }
            } else if matches!(private, Private::End) {
                st.remove_private(hp_idx);
            }
            hp += host_ps;
        }
        dax.private_hp_count.store(st.private_hps.len(), Ordering::Release);
        Ok(())
    }
}

impl CustomStage for GoferCustomStage {
    fn size(&self) -> u64 {
        self.window_len
    }

    fn copying(&self) -> bool {
        self.copying_window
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
            st.clear_all();
        }
    }

    fn on_daemon_lost(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.released = true;
        if let Some(dax) = self.dax.upgrade() {
            self.revoke_all_mappings_locked(&dax, &mut st);
        } else {
            st.clear_all();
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

    fn set_host_page_clean(&self, disk_hp: u64) {
        self.dirty.mark_clean(disk_hp, self.host_ps);
    }

    fn is_host_page_mapped(&self, disk_hp: u64) -> bool {
        self.dirty.is_mapped(disk_hp, self.host_ps)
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
        drop(alive);
        if let Some(stage) = self.stage.get() {
            stage.note_private_range(self, disk_at, len);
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
        drop(alive);
        if let Some(stage) = self.stage.get() {
            stage.note_private_range(self, hp, host_ps);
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

    fn commit(&self, report: &impl DirtyReport) -> Result<()> {
        self.commit_with(
            report,
            |off, bytes| {
                self.blocks
                    .write(off, bytes)
                    .with_context(|| format!("blocks.write({off:#x}, {})", bytes.len()))
            },
            || self.blocks.flush().context("blocks.flush()"),
        )
    }

    fn commit_with(
        &self,
        report: &impl DirtyReport,
        mut write: impl FnMut(u64, &[u8]) -> Result<()>,
        flush: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut commit = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let stage = self.stage.get().context("GoferCustomStage not attached")?;
        let discarded = commit.has_pending_discard();
        let mut flushed = false;
        commit.commit(
            &self.dirty,
            report,
            |off, buf| {
                // The single vCPU stays stopped even on pending-only retries
                // where V8 need not freeze an empty report.
                stage.copy_commit_run(self, off, buf)?;
                write(off, buf)
            },
            |offsets, _paused| {
                if !offsets.is_empty() || discarded {
                    // On a discard-only barrier there was no capture to check
                    // stage liveness. Do not start a flush after revocation.
                    if offsets.is_empty() {
                        ensure!(
                            *self.read_guard.read().unwrap_or_else(|e| e.into_inner()),
                            "external DAX window detached or revoked"
                        );
                    }
                    flush()?;
                    flushed = true;
                }
                // V8 already rearmed the pages. Never store clean over a new write
                // or revocation. Keep the freeze through the gofer's Ordered barrier.
                // Also run on empty offsets: `revoke_all_mappings_locked` zeroes
                // `state_table`, turning uncommitted dirty pages into an empty report,
                // so checking stage liveness fails closed instead of confirming fsync.
                stage.note_private_disk_pages(self, offsets)
            },
        )?;
        // Count only commits that actually issued a host storage flush (`blocks.flush()`), not
        // empty no-op `REQ_OP_FLUSH` barriers (e.g. XFS's `blkdev_issue_flush` after a synchronous
        // CIL iclog push already persisted all dirty pages).
        if flushed {
            self.commit_count.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    fn is_host_page_dirty(&self, hp_idx: u64, pending_dirty: &DirtyCommit) -> bool {
        let hp = hp_idx * self.host_ps;
        let sub_pages = self.host_ps / DAX_PAGE_SIZE;
        for i in 0..sub_pages {
            let off = hp + i * DAX_PAGE_SIZE;
            if pending_dirty.contains(off) {
                return true;
            }
            if let Some(pfn) = self.dirty.pfn(off)
                && self.dirty.state_table[pfn].load(Ordering::Acquire) == 2
            {
                return true;
            }
        }
        false
    }

    /// Reclaims clean private anonymous/COW DAX host pages down to `target_hps`, unmapping them
    /// back to `PROT_NONE` so Linux releases their physical RAM immediately (board 17007).
    ///
    /// Returns the number of host pages reclaimed. Runs between VM turns off the `fsync` reply
    /// path; any subsequent guest or host `FIEMAP` read demand-faults the page back zero-copy from
    /// `cladefsd`'s shared read-only arenas.
    fn reclaim_private_pages<Q>(&self, target_hps: usize, quiesce: Q) -> Result<usize>
    where
        Q: FnMut(),
    {
        self.reclaim_private_pages_with(
            target_hps,
            |start, len| {
                self.client.unmap(start, len).map_err(|err| {
                    anyhow::anyhow!("reclaim client.unmap({start:#x}, {len}): {err}")
                })
            },
            quiesce,
        )
    }

    fn reclaim_private_pages_with<U, Q>(
        &self,
        target_hps: usize,
        mut unmap_client: U,
        mut quiesce: Q,
    ) -> Result<usize>
    where
        U: FnMut(u64, u64) -> Result<()>,
        Q: FnMut(),
    {
        let Some(stage) = self.stage.get() else {
            return Ok(0);
        };
        let pending_dirty = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let host_ps = self.host_ps;
        let mut evict_entries: Vec<(u64, u64)> = Vec::new();
        let mut arena_unmap_hps: Vec<u64> = Vec::new();

        {
            let mut st = stage.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.released || st.private_hps.len() <= target_hps {
                self.private_hp_count.store(st.private_hps.len(), Ordering::Release);
                return Ok(0);
            }
            let scan_limit = st.private_order.len();
            let mut live_remaining = st.private_hps.len();
            for _ in 0..scan_limit {
                if live_remaining <= target_hps {
                    break;
                }
                let Some((hp_idx, seq)) = st.private_order.pop_front() else {
                    break;
                };
                if st.private_hps.get(&hp_idx) != Some(&seq) {
                    // Stale queue entry from an earlier cycle before remove + re-insert.
                    continue;
                }
                if self.is_host_page_dirty(hp_idx, &pending_dirty) {
                    st.private_order.push_back((hp_idx, seq));
                    continue;
                }
                // Keep `hp_idx` in `st.private_hps` until after `client.unmap` finishes so no
                // concurrent `STAGE_MAP`/`STAGE_REMAP` can reinstall an arena VMA on it before
                // `map_prot_none` runs below.
                if st.mapped_hps.contains_key(&hp_idx) {
                    arena_unmap_hps.push(hp_idx);
                }
                evict_entries.push((hp_idx, seq));
                live_remaining = live_remaining.saturating_sub(1);
            }
            st.compact_private_order_if_needed();
        }

        if evict_entries.is_empty() {
            return Ok(0);
        }
        let mut evict_hps: Vec<u64> = evict_entries.iter().map(|&(hp, _)| hp).collect();
        evict_hps.sort_unstable();
        evict_hps.dedup();

        let sub_pages = host_ps / DAX_PAGE_SIZE;
        for &hp_idx in &evict_hps {
            let hp = hp_idx * host_ps;
            for i in 0..sub_pages {
                if let Some(pfn) = self.dirty.pfn(hp + i * DAX_PAGE_SIZE) {
                    self.dirty.state_table[pfn].store(0, Ordering::Release);
                }
            }
        }
        quiesce();

        if !arena_unmap_hps.is_empty() {
            arena_unmap_hps.sort_unstable();
            arena_unmap_hps.dedup();
            let mut i = 0;
            while i < arena_unmap_hps.len() {
                let start_hp = arena_unmap_hps[i];
                let mut end_hp = start_hp + 1;
                i += 1;
                while i < arena_unmap_hps.len() && arena_unmap_hps[i] == end_hp {
                    end_hp += 1;
                    i += 1;
                }
                let start = start_hp * host_ps;
                let len = (end_hp - start_hp) * host_ps;
                if let Err(err) = unmap_client(start, len) {
                    // Put still-live evicted entries back in `private_order` since we did not unmap.
                    let mut st = stage.state.lock().unwrap_or_else(|e| e.into_inner());
                    for &(hp_idx, seq) in &evict_entries {
                        if st.private_hps.get(&hp_idx) == Some(&seq) {
                            st.private_order.push_back((hp_idx, seq));
                        }
                    }
                    st.compact_private_order_if_needed();
                    self.private_hp_count.store(st.private_hps.len(), Ordering::Release);
                    return Err(err);
                }
            }
        }

        // Strict lock order: `fault_lock` (held) -> `stage.state` -> `read_guard.write()`.
        let mut st = stage.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.released {
            self.private_hp_count.store(0, Ordering::Release);
            return Ok(0);
        }
        let _rguard = self.read_guard.write().unwrap_or_else(|e| e.into_inner());
        for &hp_idx in &evict_hps {
            st.remove_private(hp_idx);
            st.mapped_hps.remove(&hp_idx);
            let hp = hp_idx * host_ps;
            for i in 0..sub_pages {
                if let Some(pfn) = self.dirty.pfn(hp + i * DAX_PAGE_SIZE) {
                    self.dirty.state_table[pfn].store(0, Ordering::Release);
                }
            }
        }
        let mut i = 0;
        while i < evict_hps.len() {
            let start_hp = evict_hps[i];
            let mut end_hp = start_hp + 1;
            i += 1;
            while i < evict_hps.len() && evict_hps[i] == end_hp {
                end_hp += 1;
                i += 1;
            }
            let start = start_hp * host_ps;
            let len = (end_hp - start_hp) * host_ps;
            self.map_prot_none(start, len)?;
        }
        self.private_hp_count.store(st.private_hps.len(), Ordering::Release);
        self.reclaimed_pages.fetch_add(evict_hps.len() as u64, Ordering::Release);
        Ok(evict_hps.len())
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
        pending_dirty.discard(aligned_start..aligned_end);

        let host_ps = self.host_ps;
        let full_start = unkernel_host::dax::align_up(aligned_start, host_ps);
        let full_end = (aligned_end / host_ps) * host_ps;
        let mut quiesced = false;

        if full_start < full_end {
            for off in (full_start..full_end).step_by(DAX_PAGE_SIZE as usize) {
                if let Some(pfn) = self.dirty.pfn(off)
                    && self.dirty.state_table[pfn].load(Ordering::Acquire) != 0
                {
                    self.dirty.state_table[pfn].store(0, Ordering::Release);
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
                if let Some(pfn) = self.dirty.pfn(off)
                    && self.dirty.state_table[pfn].load(Ordering::Acquire) != 0
                {
                    self.dirty.state_table[pfn].store(0, Ordering::Release);
                }
            }
            self.map_prot_none(full_start, full_end - full_start)?;
            drop(_rguard);
            if let Some(stage) = self.stage.get() {
                stage.clear_private_ranges([(full_start, full_end - full_start)]);
            }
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
                    if let Some(pfn) = self.dirty.pfn(off) {
                        self.dirty.state_table[pfn].store(1, Ordering::Release);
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
            state.dirty.fault_failed(msg);
        }
        // Report failure to the caller even on panic.
        Err(_) => {
            let msg = format!("panic in external DAX demand fault at {dax_offset:#x}");
            log::error!("cladefs-gofer: {msg}");
            // Contain a second panic during FFI cleanup.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                state.dirty.fault_failed(msg);
            }));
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
    copying_window: bool,
    host_ps: u64,
    max_private_bytes: u64,
    reclaim_backoff_until: Option<Instant>,
    state: Option<Arc<ExternalDaxState>>,
    reader_slot: Arc<RwLock<Option<Weak<ExternalDaxState>>>>,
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
        ensure!(
            window_len <= MAX_WINDOW,
            "cell disk size ({disk_size} bytes, aligned DAX window {window_len} bytes) exceeds cladefsd maximum DAX window ({MAX_WINDOW} bytes)"
        );
        ensure!(
            DAX_DEFAULT_BASE.checked_add(window_len).is_some_and(|end| end <= DAX_MAX_LINEAR_BYTES),
            "cell DAX window ({window_len} bytes at {DAX_DEFAULT_BASE:#x}) exceeds unkernel 1 TiB linear-memory ceiling ({DAX_MAX_LINEAR_BYTES:#x})"
        );
        Ok(Self {
            client: Some(client),
            blocks: Some(blocks),
            disk_size,
            window_len,
            phys_base: DAX_DEFAULT_BASE,
            read_only,
            copying_window: true,
            host_ps,
            max_private_bytes: DEFAULT_DAX_PRIVATE_MIB * 1024 * 1024,
            reclaim_backoff_until: None,
            state: None,
            reader_slot: Arc::new(RwLock::new(None)),
        })
    }

    /// Configures whether the backing `cladefsd` VM socket opened an immutable `ReadOnlyCell`
    /// (such as a pinned version export), which requires `copying = false` on `Request::Window`.
    pub fn set_read_only_cell(&mut self, read_only_cell: bool) {
        self.copying_window = !read_only_cell;
    }

    /// Sets the cap (in bytes) on anonymous/private DAX pages retained in this process before
    /// clean private pages are reclaimed back to `PROT_NONE` (board 17007). `0` disables reclaim.
    pub fn set_max_private_bytes(&mut self, max_private_bytes: u64) {
        self.max_private_bytes = max_private_bytes;
    }

    /// Returns a cloneable [`ExternalDaxReader`] backed by this disk's live DAX window.
    ///
    /// May be obtained before [`UnkernelVm::boot`](unkernel_host::UnkernelVm::boot) consumes this
    /// disk; reads become active once `attach_memory` completes and return `EIO` after teardown.
    pub fn host_reader(&self) -> ExternalDaxReader {
        ExternalDaxReader { slot: Arc::clone(&self.reader_slot) }
    }

    fn prepare(&self, span: MemorySpan, layout: DaxMemoryLayout) -> Result<Arc<ExternalDaxState>> {
        let client = self.client.as_ref().context("ExternalDaxDisk already closed")?;
        let blocks = self.blocks.as_ref().context("ExternalDaxDisk already closed")?;
        if !self.read_only {
            blocks.flush().context("flushing BlockDevice before DAX attach")?;
        }

        ensure!(
            !span.data.is_null()
                && (span.byte_length as u64) >= layout.ram_bytes
                && (span.byte_capacity as u64) >= layout.total_bytes,
            "DAX backing span too small"
        );
        let dirty =
            DirtyPages::new(layout, self.disk_size, self.max_private_bytes, span.is_shared)?;
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(client),
            blocks: Arc::clone(blocks),
            base_ptr: span.data,
            ram_limit: layout.ram_limit,
            phys_base: layout.phys_base,
            disk_size: self.disk_size,
            host_ps: self.host_ps,
            read_only: self.read_only,
            dirty,
            private_hp_count: AtomicUsize::new(0),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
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
            copying_window: self.copying_window,
            state: Mutex::new(StageState::default()),
        });
        client
            .attach_custom_window(stage.clone())
            .context("attaching custom DAX window to cladefsd VM socket")?;
        // Fresh `OnceLock` on a newly constructed `ExternalDaxState` cannot already be set.
        let _ = state.stage.set(stage);

        Ok(state)
    }

    fn close_with(
        &mut self,
        report: &impl DirtyReport,
        commit_dirty: bool,
        detach: impl FnOnce(),
    ) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        if commit_dirty
            && !self.read_only
            && let Some(state) = &self.state
            && let Err(err) = state.commit(report)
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
        detach();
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

    fn atomic_commit(&self) -> bool {
        true
    }

    fn attach_memory(&mut self, mem: &DaxMemory, layout: DaxMemoryLayout) -> Result<()> {
        let state = self.prepare(mem.span(), layout)?;
        let opts = state.dirty.options(
            Some(on_dax_fault),
            Arc::as_ptr(&state).cast_mut().cast(),
            self.read_only,
        );
        // SAFETY: `state` is kept alive in `self.state` until after `mem.detach_dax()`.
        if let Err(err) = unsafe { mem.attach_dax(opts) } {
            // Returning the primary `attach_dax` error; best-effort detach while `state` is alive.
            let _ = state.client.detach_custom_window();
            return Err(anyhow::anyhow!("DaxMemory::attach_dax: {err}"));
        }
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&state));
        self.state = Some(state);
        Ok(())
    }

    fn commit(&mut self, mem: &DaxMemory, disk_size: u64) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        ensure!(disk_size == state.disk_size, "DAX commit size changed");
        state.commit(mem)
    }

    fn maybe_reclaim(&mut self, mem: &DaxMemory) -> Result<()> {
        if self.read_only || self.max_private_bytes == 0 {
            return Ok(());
        }
        if self.reclaim_backoff_until.is_some_and(|until| Instant::now() < until) {
            return Ok(());
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        if state.dirty.failed() {
            // Fatal demand-fault error is already logged and surfaced on guest `commit()`; do not
            // retry or flood logs on every VM loop iteration.
            return Ok(());
        }

        // Each dirty 4 KiB subpage can COW-break a distinct `host_ps` page (e.g. 16 KiB on Asahi
        // or 64 KiB on large-page ARM64), so charge `host_ps` per dirty entry as a conservative
        // upper bound on uncommitted private RSS.
        let dirty_bytes = u64::from(state.dirty.count()).saturating_mul(self.host_ps);
        let private_bytes = (state.private_hp_count.load(Ordering::Acquire) as u64) * self.host_ps;
        // Bound the combined private footprint (clean committed private pages + uncommitted dirty
        // pages) to `max_private_bytes` rather than letting each independently hit the cap.
        let combined_bytes = private_bytes.saturating_add(dirty_bytes);
        if combined_bytes <= self.max_private_bytes {
            return Ok(());
        }

        let mut made_progress = false;
        let target_bytes = (self.max_private_bytes / 4) * 3;

        // 1. Reclaim already-clean private pages first so we avoid extra background commits when
        //    evicting clean pages alone brings total private memory back under budget.
        let clean_target_bytes =
            self.max_private_bytes.saturating_sub(dirty_bytes).min(target_bytes);
        if private_bytes > clean_target_bytes {
            let target_hps = (clean_target_bytes / self.host_ps) as usize;
            match state.reclaim_private_pages(target_hps, || mem.quiesce_dax()) {
                Ok(evicted) => {
                    if evicted > 0 {
                        made_progress = true;
                    }
                }
                Err(err) => {
                    self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                    return Err(err);
                }
            }
        }

        // 2. If uncommitted dirty pages still push combined private memory over budget, persist
        //    them via a background commit and reclaim down to 75% of budget.
        //    Note: this runs between JSPI turns without taking `kwdax->copying`, which is
        //    crash-safe under XFS (iclogs are CRC-checked and uncommitted Linux block writes prior
        //    to `REQ_PREFLUSH`/`REQ_FUA` carry no multi-page atomicity guarantee).
        let Some(state) = &self.state else {
            return Ok(());
        };
        let dirty_bytes = u64::from(state.dirty.count()).saturating_mul(self.host_ps);
        let private_bytes = (state.private_hp_count.load(Ordering::Acquire) as u64) * self.host_ps;
        if dirty_bytes > 0 && private_bytes.saturating_add(dirty_bytes) > self.max_private_bytes {
            if let Err(err) = self.commit(mem, self.disk_size) {
                self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                return Err(err);
            }
            made_progress = true;
            let Some(state) = &self.state else {
                return Ok(());
            };
            let private_bytes =
                (state.private_hp_count.load(Ordering::Acquire) as u64) * self.host_ps;
            if private_bytes > target_bytes {
                let target_hps = (target_bytes / self.host_ps) as usize;
                if let Err(err) = state.reclaim_private_pages(target_hps, || mem.quiesce_dax()) {
                    self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                    return Err(err);
                }
            }
        }

        if !made_progress {
            // All tracked private pages are currently pinned (e.g. `pending_dirty` after a failed
            // flush); back off briefly so we do not spin taking `fault_lock` on every VM turn.
            self.reclaim_backoff_until = Some(Instant::now() + Duration::from_millis(250));
        } else {
            self.reclaim_backoff_until = None;
        }
        Ok(())
    }

    fn unmap(&mut self, mem: &DaxMemory, offset: u64, len: u64) -> Result<()> {
        if self.read_only || len == 0 {
            return Ok(());
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        state.unmap_range(offset, len, || mem.quiesce_dax())
    }

    fn detach_and_close(&mut self, mem: &DaxMemory, commit_dirty: bool) -> Result<()> {
        self.close_with(mem, commit_dirty, || mem.detach_dax())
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

/// Maximum single read length serviced over `--dax-read-fd` (16 MiB).
const MAX_DAX_READ_IPC_BYTES: usize = 16 * 1024 * 1024;
const DAX_READ_OP_READ: u8 = 1;
const DAX_READ_OP_STATS: u8 = 2;

/// Host-side [`DaxHostReader`] proxy talking to `cladefs-unkernel-dax`'s `--dax-read-fd`
/// socketpair so `cladefs-gofer` preserves zero-copy `FIEMAP` direct reads and DAX telemetry
/// across the GPL-2.0 process boundary.
pub struct SubprocessDaxReader {
    stream: Mutex<UnixStream>,
}

impl SubprocessDaxReader {
    pub fn new(fd: OwnedFd) -> Self {
        Self { stream: Mutex::new(UnixStream::from(fd)) }
    }
}

impl DaxHostReader for SubprocessDaxReader {
    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> std::io::Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let Ok(len_u32) = u32::try_from(out.len()) else {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        };
        if out.len() > MAX_DAX_READ_IPC_BYTES {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut req = [0u8; 13];
        req[0] = DAX_READ_OP_READ;
        req[1..9].copy_from_slice(&disk_off.to_le_bytes());
        req[9..13].copy_from_slice(&len_u32.to_le_bytes());
        let mut s = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        s.write_all(&req)?;
        let mut status = [0u8; 4];
        s.read_exact(&mut status)?;
        let errno = i32::from_le_bytes(status);
        if errno != 0 {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        s.read_exact(out)
    }

    fn dax_stats(&self) -> Option<DaxRuntimeStats> {
        let mut s = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        // Diagnostic telemetry only; return `None` if the helper closed the stats socket.
        s.write_all(&[DAX_READ_OP_STATS]).ok()?;
        let mut resp = [0u8; 33];
        // Diagnostic telemetry only; return `None` if the helper closed the stats socket.
        s.read_exact(&mut resp).ok()?;
        if resp[0] == 0 {
            return None;
        }
        // `resp` is fixed at 33 bytes, so each 8-byte slice conversion is infallible.
        Some(DaxRuntimeStats {
            host_page_size: u64::from_le_bytes(resp[1..9].try_into().unwrap()),
            private_pages: u64::from_le_bytes(resp[9..17].try_into().unwrap()),
            reclaimed_pages: u64::from_le_bytes(resp[17..25].try_into().unwrap()),
            commits: u64::from_le_bytes(resp[25..33].try_into().unwrap()),
        })
    }
}

/// Server loop run inside `cladefs-unkernel-dax` when `--dax-read-fd` is passed.
pub fn serve_dax_read_fd(fd: OwnedFd, reader: ExternalDaxReader) {
    let mut stream = UnixStream::from(fd);
    let mut op = [0u8; 1];
    let mut scratch: Vec<u8> = Vec::new();
    while stream.read_exact(&mut op).is_ok() {
        match op[0] {
            DAX_READ_OP_READ => {
                let mut hdr = [0u8; 12];
                if stream.read_exact(&mut hdr).is_err() {
                    break;
                }
                let disk_off = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
                let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
                if len > MAX_DAX_READ_IPC_BYTES {
                    if stream.write_all(&(libc::EINVAL as i32).to_le_bytes()).is_err() {
                        break;
                    }
                    continue;
                }
                scratch.resize(len, 0);
                match reader.read_disk_bytes(disk_off, &mut scratch[..len]) {
                    Ok(()) => {
                        if stream.write_all(&0i32.to_le_bytes()).is_err()
                            || stream.write_all(&scratch[..len]).is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        let errno = err.raw_os_error().unwrap_or(libc::EIO);
                        if stream.write_all(&errno.to_le_bytes()).is_err() {
                            break;
                        }
                    }
                }
            }
            DAX_READ_OP_STATS => {
                let mut resp = [0u8; 33];
                if let Some(st) = reader.dax_stats() {
                    resp[0] = 1;
                    resp[1..9].copy_from_slice(&st.host_page_size.to_le_bytes());
                    resp[9..17].copy_from_slice(&st.private_pages.to_le_bytes());
                    resp[17..25].copy_from_slice(&st.reclaimed_pages.to_le_bytes());
                    resp[25..33].copy_from_slice(&st.commits.to_le_bytes());
                }
                if stream.write_all(&resp).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn test_dirty(disk_size: u64) -> DirtyPages {
        DirtyPages::new(
            DaxMemoryLayout {
                ram_bytes: 0,
                ram_limit: 0,
                phys_base: 0,
                window_len: disk_size,
                total_bytes: disk_size,
            },
            disk_size,
            0,
            false,
        )
        .unwrap()
    }

    struct GuardedWindow {
        ptr: *mut u8,
        len: usize,
    }

    impl Drop for GuardedWindow {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `mmap(len)` below.
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
        }
    }

    #[test]
    fn stage_state_private_order_stays_bounded_under_churn() {
        let mut st = StageState::default();
        // Repeatedly cycle the same 16 pages through insert -> remove -> insert (as happens
        // under rewrite + Private::End or discard/rewrite cycles even with `--dax-private-mib 0`).
        for round in 0..2_000u64 {
            for hp in 0..16u64 {
                st.insert_private(hp);
            }
            for hp in 0..16u64 {
                st.remove_private(hp);
            }
            assert!(
                st.private_order.len() <= st.private_hps.len() * 2 + 64,
                "round {round}: private_order grew unboundedly to {}",
                st.private_order.len()
            );
        }
        assert!(st.private_hps.is_empty());

        // Re-insert 8 pages and confirm no stale entry aliases a live entry.
        for hp in 0..8u64 {
            st.insert_private(hp);
        }
        let live_in_queue = st
            .private_order
            .iter()
            .filter(|&&(hp, seq)| st.private_hps.get(&hp) == Some(&seq))
            .count();
        assert_eq!(live_in_queue, 8);
    }

    #[test]
    fn reclaim_private_pages_skips_dirty_rolls_back_on_error_and_synchronizes_readers() {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let num_hps: u64 = 16;
        let disk_size = num_hps * host_ps;
        let vm_sock = crate::test_vm_socket();
        let conn = DaemonConnection::connect(vm_sock).unwrap();
        let client = Arc::new(conn.create_disk_cell(0, disk_size * 2).unwrap());
        let dev = DaemonDevice::new(Arc::clone(&client)).unwrap();
        let blocks = Arc::new(
            BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
            )
            .unwrap(),
        );
        blocks.resize(disk_size).unwrap();
        // Seed deterministic byte patterns per host page so re-faulted reads verify data integrity.
        for hp in 0..num_hps {
            let page = vec![(hp as u8).wrapping_add(1); host_ps as usize];
            blocks.write(hp * host_ps, &page).unwrap();
        }
        blocks.flush().unwrap();

        let window_len = disk_size as usize;
        // SAFETY: Anonymous RW private mapping simulating a DAX window.
        let base_ptr = unsafe {
            let p = libc::mmap(
                ptr::null_mut(),
                window_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            p.cast::<u8>()
        };
        let _window = GuardedWindow { ptr: base_ptr, len: window_len };
        for hp in 0..num_hps {
            let slice = unsafe {
                std::slice::from_raw_parts_mut(
                    base_ptr.add((hp * host_ps) as usize),
                    host_ps as usize,
                )
            };
            slice.fill((hp as u8).wrapping_add(1));
        }

        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(&client),
            blocks: Arc::clone(&blocks),
            base_ptr,
            ram_limit: 0,
            phys_base: 0,
            disk_size,
            host_ps,
            read_only: false,
            dirty: test_dirty(disk_size),
            private_hp_count: AtomicUsize::new(0),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
            read_guard: RwLock::new(true),
        });
        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().unwrap().into_iter().collect();
        let stage = Arc::new(GoferCustomStage {
            dax: Arc::downgrade(&state),
            arenas,
            window_len: disk_size,
            host_ps,
            read_only: false,
            copying_window: true,
            state: Mutex::new(StageState::default()),
        });
        client.attach_custom_window(stage.clone()).unwrap();
        let _ = state.stage.set(Arc::clone(&stage));

        // Mark all 16 pages mapped clean (state_table=1) and private; mark hp 0 dirty in
        // state_table (=2) and hp 1 dirty in pending_dirty.
        for pfn in 0..state.dirty.state_table.len() {
            state.dirty.state_table[pfn].store(1, Ordering::Release);
        }
        state.dirty.state_table[0].store(2, Ordering::Release);
        let report = scenarios::Report::new(&state.dirty, &[host_ps], false);
        let failed = state.commit_with(&report, |_, _| Ok(()), || bail!("interrupted flush"));
        assert!(failed.is_err());
        assert!(state.fault_lock.lock().unwrap().contains(host_ps));
        {
            let mut st = stage.state.lock().unwrap();
            for hp in 0..num_hps {
                st.insert_private(hp);
                if hp == 2 {
                    st.mapped_hps
                        .insert(hp, PhysLocation { arena: ArenaId(0), offset: hp * host_ps });
                }
            }
            state.private_hp_count.store(st.private_hps.len(), Ordering::Release);
        }

        // 1. Simulate `client.unmap` failure: must roll back `private_order` without losing pages.
        let err = state
            .reclaim_private_pages_with(4, |_start, _len| bail!("injected unmap failure"), || {})
            .unwrap_err();
        assert!(err.to_string().contains("injected unmap failure"));
        assert_eq!(state.private_hp_count.load(Ordering::Acquire), num_hps as usize);
        assert_eq!(state.reclaimed_pages.load(Ordering::Acquire), 0);

        // 2. Concurrent `read_disk_bytes` threads while reclaim evicts 12 clean pages down to 4.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_r = Arc::clone(&stop);
        let state_r = Arc::clone(&state);
        let reader_thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            while !stop_r.load(Ordering::Acquire) {
                for hp in 0..num_hps {
                    state_r.read_disk_bytes(hp * host_ps, &mut buf).unwrap();
                    let expected = (hp as u8).wrapping_add(1);
                    assert!(
                        buf.iter().all(|&b| b == expected),
                        "hp {hp}: data mismatch after concurrent reclaim/refault"
                    );
                }
            }
        });

        let evicted = state.reclaim_private_pages_with(4, |_start, _len| Ok(()), || {}).unwrap();
        assert_eq!(evicted, 12);
        assert_eq!(state.reclaimed_pages.load(Ordering::Acquire), 12);
        // Dirty pages (hp 0 and hp 1) must NOT have been evicted.
        {
            let st = stage.state.lock().unwrap();
            assert!(st.private_hps.contains_key(&0));
            assert!(st.private_hps.contains_key(&1));
            assert!(st.private_hps.len() <= 4);
        }

        std::thread::sleep(Duration::from_millis(20));
        stop.store(true, Ordering::Release);
        reader_thread.join().unwrap();

        // Mark mappings dead and detach custom window before GuardedWindow munmaps `base_ptr`.
        *state.read_guard.write().unwrap() = false;
        client.detach_custom_window().unwrap();
        blocks.close().unwrap();
    }

    #[test]
    fn revoke_all_mappings_clears_all_non_zero_entries_fail_closed() {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let num_hps: u64 = 16;
        let disk_size = num_hps * host_ps;
        let vm_sock = crate::test_vm_socket();
        let conn = DaemonConnection::connect(vm_sock).unwrap();
        let client = Arc::new(conn.create_disk_cell(0, disk_size * 2).unwrap());
        let dev = DaemonDevice::new(Arc::clone(&client)).unwrap();
        let blocks = Arc::new(
            BlockDevice::open(
                DeviceHolder::new(dev),
                block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
            )
            .unwrap(),
        );
        blocks.resize(disk_size).unwrap();
        blocks.flush().unwrap();

        let window_len = disk_size as usize;
        // SAFETY: Anonymous RW mapping simulating a DAX window.
        let base_ptr = unsafe {
            let p = libc::mmap(
                ptr::null_mut(),
                window_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            p.cast::<u8>()
        };
        let _window = GuardedWindow { ptr: base_ptr, len: window_len };

        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(&client),
            blocks: Arc::clone(&blocks),
            base_ptr,
            ram_limit: 0,
            phys_base: 0,
            disk_size,
            host_ps,
            read_only: false,
            dirty: test_dirty(disk_size),
            private_hp_count: AtomicUsize::new(0),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
            read_guard: RwLock::new(true),
        });
        let stage = Arc::new(GoferCustomStage {
            dax: Arc::downgrade(&state),
            arenas: HashMap::new(),
            window_len: disk_size,
            host_ps,
            read_only: false,
            copying_window: true,
            state: Mutex::new(StageState::default()),
        });
        assert!(state.stage.set(stage.clone()).is_ok());

        // Mark hp 1 (mapped), hp 3 (private), and hp 10 (untracked, as after
        // unmap_locked(Private::End)) non-zero in state_table; revoke_all_mappings_locked must
        // clear ALL non-zero entries fail-closed while leaving untouched zero slots unwritten.
        // SAFETY: the fixture exclusively owns this writable host page.
        unsafe { ptr::write_bytes(base_ptr.add(host_ps as usize), 0x51, host_ps as usize) };
        state.set_host_page_clean(host_ps);
        state.set_host_page_clean(3 * host_ps);
        state.dirty.state_table[(3 * host_ps / DAX_PAGE_SIZE) as usize].store(2, Ordering::Release);
        state.set_host_page_clean(10 * host_ps);
        {
            let mut st = stage.state.lock().unwrap();
            st.mapped_hps.insert(1, PhysLocation { arena: ArenaId(0), offset: 0 });
            st.insert_private(3);
        }

        // Revoke the mapped page while the last write is in flight. The
        // callback must still own readable bytes and the flush must never
        // republish clean state for the revoked page (board 17063).
        let report = scenarios::Report::new(&state.dirty, &[host_ps], false);
        let mut flushed = false;
        let result = state.commit_with(
            &report,
            |off, bytes| {
                assert_eq!(off, host_ps);
                std::thread::scope(|s| s.spawn(|| stage.on_daemon_lost()).join().unwrap());
                assert_eq!(bytes, &[0x51; DAX_PAGE_SIZE as usize]);
                Ok(())
            },
            || {
                flushed = true;
                Ok(())
            },
        );
        assert!(flushed);
        assert!(result.is_err());
        report.resumed();
        assert!(state.fault_lock.lock().unwrap().contains(host_ps));
        let retry = state.commit_with(
            &scenarios::Report::new(&state.dirty, &[], false),
            |_, _| panic!("capture accessed a released mapping"),
            || panic!("retry flushed a released mapping"),
        );
        assert!(retry.is_err());
        // After revocation zeroes `state_table`, V8's `RearmDirtyLocked` reports
        // 0 dirty PFNs; an empty commit must still fail closed rather than
        // confirming durability over dropped dirty writes.
        state.fault_lock.lock().unwrap().discard(host_ps..host_ps + DAX_PAGE_SIZE);
        let empty_after_revoke = state.commit_with(
            &scenarios::Report::new(&state.dirty, &[], false),
            |_, _| panic!("empty commit after revocation must not write"),
            || panic!("empty commit after revocation must not flush"),
        );
        assert!(empty_after_revoke.is_err());

        assert!(!state.is_host_page_mapped(host_ps));
        assert!(!state.is_host_page_mapped(3 * host_ps));
        assert!(!state.is_host_page_mapped(10 * host_ps));
        assert!(state.dirty.state_table.iter().all(|s| s.load(Ordering::Acquire) == 0));
        assert!(!*state.read_guard.read().unwrap());
        blocks.close().unwrap();
    }
}

#[cfg(test)]
mod scenarios {
    use super::{ExternalDaxDisk as Disk, ExternalDaxState as State};
    include!("../../unkernel_host/test_support/dirty.rs");
}

#[cfg(test)]
fn scenario_disk() -> ExternalDaxDisk {
    let conn = DaemonConnection::connect(crate::test_vm_socket()).unwrap();
    let client = Arc::new(conn.create_disk_cell(0, scenarios::SIZE * 2).unwrap());
    let dev = DaemonDevice::new(Arc::clone(&client)).unwrap();
    let blocks = BlockDevice::open(
        DeviceHolder::new(dev),
        block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
    )
    .unwrap();
    blocks.resize(scenarios::SIZE).unwrap();
    blocks.flush().unwrap();
    drop(blocks);
    ExternalDaxDisk::from_client(client, false, slabs::page_size()).unwrap()
}

#[test]
fn dirty_commit_scenarios() {
    scenarios::run(scenario_disk(), |_| {});
}

#[test]
fn revoke_during_capture() {
    let disk = scenario_disk();
    scenarios::exercise(
        disk,
        |state| {
            let last = state.disk_size - DAX_PAGE_SIZE;
            // Board 17063: revoke while the first write is in flight. A borrowed
            // arena slice here could be PROT_NONE by the time the write reads it.
            let last_hp = (last / state.host_ps) * state.host_ps;
            scenarios::write(state, 0, 51);
            scenarios::write(state, last, 52);
            assert!(state.is_host_page_mapped(0));
            assert!(state.is_host_page_mapped(last_hp));
            let interrupted = scenarios::Report::new(&state.dirty, &[0, last], false);
            let stage = state.stage.get().unwrap();
            let result = state.commit_with(
                &interrupted,
                |off, bytes| {
                    assert_eq!(off, 0, "capture accessed a released mapping");
                    std::thread::scope(|s| s.spawn(|| stage.on_daemon_lost()).join().unwrap());
                    assert!(bytes.iter().all(|&b| b == 51));
                    Ok(())
                },
                || panic!("revoked capture must not flush"),
            );
            assert!(result.is_err());
            interrupted.resumed();
            assert!(state.commit(&scenarios::Report::new(&state.dirty, &[], false)).is_err());
            assert!(!state.is_host_page_mapped(0));
            assert!(!state.is_host_page_mapped(last_hp));
        },
        false,
    );
}
