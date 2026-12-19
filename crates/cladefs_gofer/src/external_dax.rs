// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! External `cladefsd` VM-socket DAX backing device for `unkernel_host` (board 16864).
//!
//! Connects to `cladefsd`'s existing tenant VM socket via `cladefs_wire::DaemonConnection` /
//! `CellClient` + `CustomStage` (the exact same untrusted wire boundary Firecracker uses) and
//! maps `cladefsd`'s shared read-only tenant slab arenas directly into `wasm2c`'s `memory64`
//! DAX window.

use anyhow::{Context, Result, ensure};
use block_device::{BlockDevice, Contents, Extents, PinnedRuns};
use cladefs_core::dax::{
    Anew, ArenaReclaimError, DaxWindowTracker, PageOps, PageStateTable, Private,
};
use cladefs_core::pages::{ArenaId, PhysLocation};
use cladefs_core::protocol::MAX_WINDOW;
use cladefs_core::{CellId, Errno, ExtentId, MappingContents, WindowMapping, slabs};
use cladefs_wire::{CellClient, CustomStage, DaemonConnection, DaemonDevice};
use extent_device::DeviceHolder;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};
use unkernel_host::dax::FAULT_RETRY_BUDGET;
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

/// Maximum contiguous shared-arena VMA runs and private host pages retained in a single helper
/// process before clean mappings are reclaimed back to `PROT_NONE` (board 19169, hotbed review
/// #1527 #6437).
///
/// Even in the worst case of completely non-contiguous mappings separated by `PROT_NONE` gaps,
/// `2 * (MAX_ARENA_VMAS + MAX_PRIVATE_VMAS) = 49_152 < 65_530` (`vm.max_map_count`), independent
/// of `--dax-private-mib` and on read-only disks too.
const MAX_ARENA_VMAS: usize = 8_192;
const TARGET_ARENA_VMAS: usize = 6_144;
const MAX_PRIVATE_VMAS: usize = 16_384;
const TARGET_PRIVATE_VMAS: usize = 12_288;

/// Demand-fault coalescing window size (64 KiB).
const FAULT_CHUNK_BYTES: u64 = 64 * 1024;

/// A demand fault's first wait after transient storage trouble, which doubles up to
/// [`FAULT_RETRY_MAX_DELAY`] until [`FAULT_RETRY_BUDGET`] runs out.
const FAULT_RETRY_FIRST_DELAY: Duration = Duration::from_millis(10);
const FAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(1);

/// How soon a demand fault waiting out storage trouble notices it was told to stop: well inside
/// the 2 s its parent waits after `SIGTERM` before `SIGKILL`.
const FAULT_STOP_POLL: Duration = Duration::from_millis(10);

/// Why a demand fault could not populate its page (board 17375).
#[derive(Debug)]
enum FaultError {
    /// The daemon or its storage refused for now (an errno of [`transient`]): the same fault may
    /// succeed once the trouble passes, and waits for it to.
    Transient(anyhow::Error),
    /// Nothing a retry changes: the window was revoked or the disk detached, the offset is
    /// outside the disk, an invariant broke, or the storage refused for good (`EINVAL`, an error
    /// with no errno).
    Fatal(anyhow::Error),
}

impl FaultError {
    /// The error of a storage call (`BlockDevice`, the VM socket's client): transient or fatal
    /// by its errno.
    fn storage(err: anyhow::Error) -> Self {
        // This crate runs on Linux alone, whose errno values `Errno`'s are.
        let errno = err.chain().find_map(|cause| {
            cause.downcast_ref::<Errno>().copied().or_else(|| {
                cause.downcast_ref::<std::io::Error>()?.raw_os_error().map(Errno::from_raw)
            })
        });
        if errno.is_some_and(transient) { Self::Transient(err) } else { Self::Fatal(err) }
    }
}

/// Whether a storage call that failed with `errno` may succeed later, the host's trouble past:
/// I/O that failed or timed out, memory, descriptors or space run out, a call interrupted.
fn transient(errno: Errno) -> bool {
    [
        Errno::EIO,
        Errno::EAGAIN,
        Errno::EINTR,
        Errno::EBUSY,
        Errno::ETIMEDOUT,
        Errno::ENOMEM,
        Errno::ENOBUFS,
        Errno::EMFILE,
        Errno::ENFILE,
        Errno::ENOSPC,
    ]
    .contains(&errno)
}

impl From<anyhow::Error> for FaultError {
    fn from(err: anyhow::Error) -> Self {
        Self::Fatal(err)
    }
}

/// The window's own calls (the tracker's mappings) fail for good: the fault can't tell how far
/// one got.
impl From<std::io::Error> for FaultError {
    fn from(err: std::io::Error) -> Self {
        Self::Fatal(err.into())
    }
}

impl std::fmt::Display for FaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(err) => write!(f, "transient: {err:#}"),
            Self::Fatal(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for FaultError {}

/// The storage calls a demand fault makes ([`ExternalDaxState`]'s own), which tests fail.
trait FaultIo {
    fn runs(&self, offset: u64, len: u64) -> Result<Extents>;
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;
    fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<(), Errno>;
    fn fault_in(&self, offset: u64) -> Result<(), Errno>;
    fn unmap(&self, offset: u64, len: u64) -> Result<(), Errno>;
}

/// Tells a `cladefs-unkernel-dax` helper's demand faults to stop waiting out storage trouble
/// (its parent is stopping it): a fault waiting gives up at once, and its guest traps.
#[derive(Clone)]
pub struct FaultStopper(Arc<AtomicBool>);

impl FaultStopper {
    pub fn stop(&self) {
        self.0.store(true, Ordering::Release);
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

/// Production [`PageOps`] operating on `wasm2c`'s `memory64` DAX reservation via `mmap`,
/// `mprotect`, and atomic COW breaks. All raw virtual-memory `unsafe` operations for
/// `ExternalDaxDisk` are consolidated here behind [`DaxWindowTracker`].
struct MmapPageOps {
    base_ptr: *mut u8,
    phys_base: u64,
    arenas: HashMap<ArenaId, OwnedFd>,
}

// SAFETY: `base_ptr` points to the VM's exclusive linear-memory reservation which outlives
// `ExternalDaxState` (`detach_dax()` and `detach_custom_window()` complete before drop);
// concurrent access is synchronized by `DaxWindowTracker`.
unsafe impl Send for MmapPageOps {}
// SAFETY: Same as `Send`.
unsafe impl Sync for MmapPageOps {}

impl PageOps for MmapPageOps {
    fn map_shared(
        &self,
        window_off: u64,
        phys: PhysLocation,
        len: u64,
        read_only: bool,
    ) -> std::io::Result<()> {
        let arena_fd = self
            .arenas
            .get(&phys.arena)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        let prot = if read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        let dst = (self.phys_base + window_off) as usize;
        // SAFETY: `[dst..dst+len]` is host-page-aligned inside our exclusive `memory64` window.
        let rc = unsafe {
            libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                len as usize,
                prot,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                arena_fd.as_raw_fd(),
                phys.offset as libc::off_t,
            )
        };
        if rc == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn map_anon_zero(&self, window_off: u64, len: u64, read_only: bool) -> std::io::Result<()> {
        let prot = if read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        let dst = (self.phys_base + window_off) as usize;
        // SAFETY: `[dst..dst+len]` is host-page-aligned inside our live exclusive `memory64` window.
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
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn map_read_copy(&self, window_off: u64, bytes: &[u8], read_only: bool) -> std::io::Result<()> {
        let dst = (self.phys_base + window_off) as usize;
        // SAFETY: Map RW anonymous page inside our live exclusive `memory64` window, copy bytes,
        // then restore RO if read-only.
        unsafe {
            let rc = libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                bytes.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            if rc == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.base_ptr.add(dst), bytes.len());
            if read_only
                && libc::mprotect(
                    self.base_ptr.add(dst).cast::<c_void>(),
                    bytes.len(),
                    libc::PROT_READ,
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn map_prot_none(&self, window_off: u64, len: u64) -> std::io::Result<()> {
        let dst = (self.phys_base + window_off) as usize;
        // Include `MAP_NORESERVE` to match `uk_memory_reserve()` in `gpl/host/memory.c` so Linux
        // merges reclaimed/discarded `PROT_NONE` ranges back into the surrounding reservation VMA
        // instead of leaving permanent unmergeable islands that exhaust `vm.max_map_count`
        // (board 19169, hotbed review #1528 #6442).
        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
        // SAFETY: `[dst..dst+len]` is host-page-aligned inside our exclusive `memory64` window.
        let rc = unsafe {
            libc::mmap(
                self.base_ptr.add(dst).cast::<c_void>(),
                len as usize,
                libc::PROT_NONE,
                flags,
                -1,
                0,
            )
        };
        if rc == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn force_cow_break(
        &self,
        window_off: u64,
        host_ps: u64,
        read_only: bool,
    ) -> std::io::Result<()> {
        // SAFETY: `window_off` is host-page-aligned inside our exclusive window.
        let dest = unsafe { self.base_ptr.add((self.phys_base + window_off) as usize) };
        force_cow_break(dest, host_ps, read_only)
    }

    fn zero_subpage(&self, edge_start: u64, edge_end: u64) -> std::io::Result<()> {
        let dst = (self.phys_base + edge_start) as usize;
        let zero_len = (edge_end - edge_start) as usize;
        // SAFETY: Enclosing host page is verified mapped RW under `DaxWindowTracker`'s lock;
        // writing zeros breaks COW away from any arena FD without disturbing sibling subpages.
        unsafe {
            ptr::write_bytes(self.base_ptr.add(dst), 0, zero_len);
        }
        Ok(())
    }

    fn read_bytes(&self, window_off: u64, out: &mut [u8]) -> std::io::Result<()> {
        let src_off = (self.phys_base + window_off) as usize;
        // SAFETY: `DaxWindowTracker` holds `read_guard.read()` (and `stage_lock` for commits)
        // proving `[src_off..src_off+out.len()]` is live and mapped readable throughout the copy.
        unsafe {
            ptr::copy_nonoverlapping(self.base_ptr.add(src_off), out.as_mut_ptr(), out.len());
        }
        Ok(())
    }
}

/// [`PageStateTable`] adapter over `unkernel_host::dax::dirty::DirtyPages`.
struct DirtyStateTable(Arc<DirtyPages>);

impl PageStateTable for DirtyStateTable {
    fn guest_page_size(&self) -> u64 {
        DAX_PAGE_SIZE
    }

    fn load(&self, disk_off: u64) -> Option<u8> {
        let pfn = self.0.pfn(disk_off)?;
        Some(self.0.state_table[pfn].load(Ordering::Acquire))
    }

    fn store(&self, disk_off: u64, state: u8) {
        if let Some(pfn) = self.0.pfn(disk_off) {
            self.0.state_table[pfn].store(state, Ordering::Release);
        }
    }

    fn compare_exchange(&self, disk_off: u64, current: u8, new: u8) -> Result<u8, u8> {
        let Some(pfn) = self.0.pfn(disk_off) else {
            return Err(u8::MAX);
        };
        self.0.state_table[pfn].compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
    }

    fn clear_all_nonzero(&self) {
        // Store `0` only on non-zero slots so untouched zero-page regions of a 512 GiB cell stay
        // on Linux's shared zero page with 0 RSS (board 17016).
        for slot in &self.0.state_table {
            if slot.load(Ordering::Acquire) != 0 {
                slot.store(0, Ordering::Release);
            }
        }
    }
}

type GoferTracker = DaxWindowTracker<MmapPageOps, DirtyStateTable>;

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
            private_pages: state.tracker.private_hp_count() as u64,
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

/// Tracks which host pages of the daemon's `DaxWindow` currently map each `ExtentId`, serialized
/// under `ExternalDaxState::fault_lock`.
///
/// Used to:
/// 1. Unmap stale daemon `Window` entries on `reclaim_private_pages` even after a prior
///    `STAGE_UNMAP(Private::Keep)` removed the page from `tracker.mapped_hps` or `OpenCell::free`
///    replaced a dying extent with `Zeros`.
/// 2. Privatize live arena-mapped pages of compacted `dying` extents BEFORE the background reclaim
///    thread invokes `BlockDevice::reclaim_deferred_dying` -> `OpenCell::free` (board 16110).
#[derive(Default)]
struct WindowExtents {
    client_mapped_hps: HashSet<u64>,
    by_hp: HashMap<u64, Vec<ExtentId>>,
    by_extent: HashMap<ExtentId, HashSet<u64>>,
}

impl WindowExtents {
    fn record_range(&mut self, window_offset: u64, len: u64, extent: ExtentId, host_ps: u64) {
        if len == 0 || host_ps == 0 {
            return;
        }
        let first_hp = window_offset / host_ps;
        let last_hp = window_offset.saturating_add(len - 1) / host_ps;
        for hp_idx in first_hp..=last_hp {
            self.client_mapped_hps.insert(hp_idx);
            let exts = self.by_hp.entry(hp_idx).or_default();
            if !exts.contains(&extent) {
                exts.push(extent);
            }
            self.by_extent.entry(extent).or_default().insert(hp_idx);
        }
    }

    fn remove_range(&mut self, window_offset: u64, len: u64, host_ps: u64) {
        if len == 0 || host_ps == 0 {
            return;
        }
        let first_hp = window_offset / host_ps;
        let last_hp = window_offset.saturating_add(len - 1) / host_ps;
        for hp_idx in first_hp..=last_hp {
            self.client_mapped_hps.remove(&hp_idx);
            if let Some(exts) = self.by_hp.remove(&hp_idx) {
                for extent in exts {
                    if let Some(hps) = self.by_extent.get_mut(&extent) {
                        hps.remove(&hp_idx);
                        if hps.is_empty() {
                            self.by_extent.remove(&extent);
                        }
                    }
                }
            }
        }
    }

    /// Removes `extents` from the extent index after their live mapped pages have been privatized,
    /// keeping their `hp_idx` entries in `client_mapped_hps` so future `reclaim_private_pages`
    /// still unmaps any `Zeros` entries left in `cladefsd`'s `DaxWindow` by `OpenCell::free`.
    fn remove_extents(&mut self, extents: &[ExtentId]) {
        for extent in extents {
            if let Some(hps) = self.by_extent.remove(extent) {
                for hp_idx in hps {
                    if let Some(exts) = self.by_hp.get_mut(&hp_idx) {
                        exts.retain(|e| e != extent);
                        if exts.is_empty() {
                            self.by_hp.remove(&hp_idx);
                        }
                    }
                }
            }
        }
    }

    fn contains_hp(&self, hp_idx: u64) -> bool {
        self.client_mapped_hps.contains(&hp_idx)
    }

    fn hps_of_extents(&self, extents: &[ExtentId]) -> Vec<u64> {
        let mut hps = Vec::new();
        for extent in extents {
            if let Some(set) = self.by_extent.get(extent) {
                hps.extend(set.iter().copied());
            }
        }
        hps.sort_unstable();
        hps.dedup();
        hps
    }
}

#[derive(Default)]
struct DyingReclaimState {
    pending: bool,
    stop: bool,
}

#[derive(Default)]
struct DyingReclaimSignal {
    state: Mutex<DyingReclaimState>,
    cv: Condvar,
}

impl DyingReclaimSignal {
    fn wake(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.stop {
            st.pending = true;
            self.cv.notify_one();
        }
    }

    fn stop(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.stop = true;
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct FaultLockState {
    dirty: DirtyCommit,
    window_extents: WindowExtents,
    /// Retained if `privatize_mapped_hps` fails after a durable flush, keeping `active_runs > 0`
    /// so the background `dax-dying-reclaim` thread cannot free unprivatized dying extents until a
    /// subsequent commit succeeds or teardown detaches the window.
    reclaim_hold_pin: Option<PinnedRuns>,
    /// SMP DAX quiescence hook installed while attached; cleared under `fault_lock` before
    /// `detach_dax` / VM teardown so inline arena VMA reclaim can safely quiesce guest vCPUs.
    quiesce_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(test)]
impl FaultLockState {
    fn contains(&self, offset: u64) -> bool {
        self.dirty.contains(offset)
    }
}

struct ExternalDaxState {
    client: Arc<CellClient>,
    blocks: Arc<BlockDevice>,
    ram_limit: u64,
    phys_base: u64,
    disk_size: u64,
    host_ps: u64,
    read_only: bool,
    dirty: Arc<DirtyPages>,
    /// Shared revocation, stage-pinning, fault-publication, reclaim, and partial-discard tracker.
    tracker: Arc<GoferTracker>,
    /// Cumulative host pages reclaimed back to `PROT_NONE` by `reclaim_private_pages` (board 17007).
    reclaimed_pages: AtomicU64,
    /// Cumulative successful host DAX commits (`ExternalDaxDisk::commit`; board 17008).
    commit_count: AtomicU64,
    /// Arena VMA run high/low watermarks (board 19169; atomic for test configurability).
    max_arena_vmas: AtomicUsize,
    target_arena_vmas: AtomicUsize,
    stage: OnceLock<Arc<GoferCustomStage>>,
    /// Outer operation lock serializing demand faults, commits, discards, and reclaims, retaining
    /// dirty 4 KiB disk page offsets across transient `blocks.write` / `blocks.flush` errors, and
    /// tracking daemon `DaxWindow` extent mappings for compaction privatization and reclaim unmaps.
    fault_lock: Mutex<FaultLockState>,
    /// Set by [`FaultStopper::stop`]: demand faults and dying-extent frees stop waiting.
    stop_waiting: Arc<AtomicBool>,
    /// Wakes the background thread that calls `BlockDevice::reclaim_deferred_dying` off the
    /// `fsync` reply path once live mapped pages of ready dying extents have been privatized.
    dying_reclaim: Arc<DyingReclaimSignal>,
}

/// Thin leaf-locked [`CustomStage`] adapter bridging `cladefsd`'s `STAGE_MAP` / `STAGE_REMAP` /
/// `STAGE_UNMAP` / `release` / `on_daemon_lost` callbacks directly onto [`DaxWindowTracker`].
///
/// Holds a `Weak<GoferTracker>` so `GoferCustomStage` never extends `MmapPageOps` (`base_ptr`)
/// past `ExternalDaxState` drop.
struct GoferCustomStage {
    tracker: Weak<GoferTracker>,
    window_len: u64,
    copying_window: bool,
}

impl GoferCustomStage {
    fn revoke_fail_closed(&self) {
        let Some(tracker) = self.tracker.upgrade() else {
            return;
        };
        if let Err(err) = tracker.revoke_all() {
            // Fail closed: never allow `cladefs_wire` to ACK detach/disconnect while a
            // file-backed arena VMA could still reference a recycled daemon slab.
            log::error!(
                "cladefs-gofer: fatal: failed to revoke arena mappings: {err:#}; aborting fail-closed"
            );
            std::process::abort();
        }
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
        let Some(tracker) = self.tracker.upgrade() else {
            return Ok(());
        };
        tracker.stage_map(offset, phys, len)
    }

    fn unmap(&self, offset: u64, len: u64, private: Private) -> std::io::Result<()> {
        let Some(tracker) = self.tracker.upgrade() else {
            return Ok(());
        };
        tracker.stage_unmap(offset, len, private)
    }

    fn remap(&self, offset: u64, len: u64, private: Private, anew: &[Anew]) -> std::io::Result<()> {
        let Some(tracker) = self.tracker.upgrade() else {
            return Ok(());
        };
        tracker.stage_remap(offset, len, private, anew)
    }

    fn release(&self) {
        self.revoke_fail_closed();
    }

    fn on_daemon_lost(&self) {
        self.revoke_fail_closed();
    }

    fn installed(&self) -> u64 {
        self.tracker.upgrade().map_or(0, |t| t.installed_arena_hps())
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
            if self.tracker.try_read_mapped_slice(cur, &mut out[out_pos..out_pos + chunk])? {
                cur += chunk as u64;
                out_pos += chunk;
                continue;
            }
            // Cold page: `try_read_mapped_slice` dropped `read_guard` before returning `Ok(false)`,
            // preserving strict lock order `fault_lock -> stage_lock -> read_guard`.
            let lin_off = self
                .phys_base
                .checked_add(hp)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            let dax_offset = lin_off
                .checked_sub(self.ram_limit)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            self.handle_fault(dax_offset)
                .map_err(|err| std::io::Error::other(format!("DAX host read fault: {err}")))?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn set_host_page_clean(&self, disk_hp: u64) {
        self.dirty.mark_clean(disk_hp, self.host_ps);
    }

    fn is_host_page_mapped(&self, disk_hp: u64) -> bool {
        self.tracker.is_host_page_mapped(disk_hp)
    }

    fn populate_read_copy_host_page(&self, hp: u64, io: &impl FaultIo) -> Result<(), FaultError> {
        let host_ps = self.host_ps;
        let read_len = host_ps.min(self.disk_size.saturating_sub(hp)) as usize;
        let mut buf = vec![0u8; host_ps as usize];
        if read_len > 0 {
            io.read(hp, &mut buf[..read_len])
                .with_context(|| format!("blocks.read({hp:#x}, {read_len})"))
                .map_err(FaultError::storage)?;
        }
        Ok(self
            .tracker
            .install_read_copy(hp, &buf)
            .with_context(|| format!("install_read_copy at disk {hp:#x}"))?)
    }

    /// The guest's demand fault at `dax_offset`, waiting out transient storage trouble with
    /// backoff for up to `budget` (board 17375): each attempt takes the fault lock afresh and
    /// rechecks that the window is live (a revoked window or detached disk fails at once). Told
    /// to stop waiting, it starts no further attempt and leaves a wait within
    /// [`FAULT_STOP_POLL`]. Never returns [`FaultError::Transient`].
    fn fault_retrying(
        &self,
        dax_offset: u64,
        io: &impl FaultIo,
        budget: Duration,
    ) -> Result<(), FaultError> {
        let start = Instant::now();
        let mut delay = FAULT_RETRY_FIRST_DELAY;
        let mut attempts = 0u32;
        loop {
            let err = match self.handle_fault_with(dax_offset, io) {
                Err(FaultError::Transient(err)) => err,
                done => return done,
            };
            attempts += 1;
            let waited = start.elapsed();
            let give_up = |err: anyhow::Error, waited: Duration| {
                FaultError::Fatal(err.context(format!(
                    "gave up on transient storage errors after {attempts} attempts in {waited:?}"
                )))
            };
            if self.stop_waiting.load(Ordering::Acquire) || waited >= budget {
                return Err(give_up(err, waited));
            }
            if attempts == 1 {
                log::warn!(
                    "cladefs-gofer: DAX demand fault at {dax_offset:#x} waiting out storage \
                     trouble (up to {budget:?}): {err:#}"
                );
            }
            if !self.wait_unless_stopped(delay.min(budget - waited)) {
                return Err(give_up(err, start.elapsed()));
            }
            delay = (delay * 2).min(FAULT_RETRY_MAX_DELAY);
        }
    }

    /// Sleeps for `wait`, in slices of [`FAULT_STOP_POLL`]; false once told to stop waiting.
    fn wait_unless_stopped(&self, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            if self.stop_waiting.load(Ordering::Acquire) {
                return false;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(FAULT_STOP_POLL));
        }
    }

    fn handle_fault(&self, dax_offset: u64) -> Result<(), FaultError> {
        self.handle_fault_with(dax_offset, self)
    }

    fn handle_fault_with(&self, dax_offset: u64, io: &impl FaultIo) -> Result<(), FaultError> {
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _fault_gen = self.tracker.begin_fault().context("DAX fault on revoked window")?;
        let lin_off =
            self.ram_limit.checked_add(dax_offset).context("DAX fault linear offset overflow")?;
        if lin_off < self.phys_base {
            return Err(anyhow::anyhow!(
                "DAX fault in PROT_NONE hole at {lin_off:#x} < physBase {:#x}",
                self.phys_base
            )
            .into());
        }
        let disk_off = lin_off - self.phys_base;
        if disk_off >= self.disk_size {
            return Err(anyhow::anyhow!(
                "DAX fault at disk offset {disk_off:#x} >= disk_size {:#x}",
                self.disk_size
            )
            .into());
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
        let extents = io
            .runs(hp_start, chunk_len)
            .with_context(|| format!("blocks.runs({hp_start:#x}, {chunk_len})"))
            .map_err(FaultError::storage)?;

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
                    if self.tracker.private_hp_count().saturating_add(count_hp) > MAX_PRIVATE_VMAS {
                        let quiesce_hook = fault.quiesce_hook.clone();
                        self.reclaim_private_pages_locked(
                            &mut fault,
                            TARGET_PRIVATE_VMAS,
                            |s, l| io.unmap(s, l),
                            || {
                                if let Some(q) = &quiesce_hook {
                                    q();
                                }
                            },
                        )?;
                    }
                    self.tracker
                        .install_anon_zero(aligned_start, len)
                        .with_context(|| format!("install_anon_zero({aligned_start:#x}, {len})"))?;
                    for slot in &mut handled[first_hp..first_hp + count_hp] {
                        *slot = true;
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
            let _stage = self.stage.get().context("GoferCustomStage not attached")?;
            let max_vmas = self.max_arena_vmas.load(Ordering::Acquire);
            if self.tracker.arena_vma_runs().saturating_add(ext_batch.len()) > max_vmas {
                let target_vmas = self.target_arena_vmas.load(Ordering::Acquire).min(max_vmas);
                let quiesce_hook = fault.quiesce_hook.clone();
                self.reclaim_arena_pages_locked(
                    &mut fault,
                    target_vmas,
                    |s, l| io.unmap(s, l),
                    || {
                        if let Some(q) = &quiesce_hook {
                            q();
                        }
                    },
                )?;
            }
            self.tracker
                .clear_private_ranges(ext_batch.iter().map(|(m, _, _)| (m.window_offset, m.len)))?;
            let mappings: Vec<WindowMapping> =
                ext_batch.iter().map(|(m, _, _)| m.clone()).collect();
            for m in &mappings {
                if let MappingContents::Extent { extent, .. } = m.contents {
                    fault.window_extents.record_range(m.window_offset, m.len, extent, host_ps);
                }
            }
            io.map_many_warm(&mappings).map_err(|errno| {
                FaultError::storage(anyhow::Error::new(errno).context(format!(
                    "external map_many_warm({} extents, {hp_start:#x}..{chunk_end:#x})",
                    mappings.len()
                )))
            })?;
            for m in &mappings {
                fault.window_extents.remove_range(m.window_offset, m.len, host_ps);
                if let MappingContents::Extent { extent, .. } = m.contents {
                    fault.window_extents.record_range(m.window_offset, m.len, extent, host_ps);
                }
            }
            for (m, first_hp, count_hp) in &ext_batch {
                let mask = self.tracker.backed_mask(m.window_offset, *count_hp)?;
                if mask.iter().any(|&mapped| !mapped) {
                    for (i, &mapped) in mask.iter().enumerate() {
                        if !mapped {
                            let hp = m.window_offset + (i as u64) * host_ps;
                            io.fault_in(hp).map_err(|errno| {
                                FaultError::storage(
                                    anyhow::Error::new(errno)
                                        .context(format!("external fault_in({hp:#x})")),
                                )
                            })?;
                        }
                    }
                }
                // Atomically verify liveness and publish `state_table = 1` under `stage_lock` so
                // concurrent `revoke_all` can never race publication (board 17073).
                let published = self.tracker.publish_mapped_pages(m.window_offset, *count_hp)?;
                for (i, done) in published.into_iter().enumerate() {
                    if done {
                        handled[*first_hp + i] = true;
                    }
                }
            }
        }

        for (idx, done) in handled.into_iter().enumerate() {
            if !done {
                if self.tracker.private_hp_count().saturating_add(1) > MAX_PRIVATE_VMAS {
                    let quiesce_hook = fault.quiesce_hook.clone();
                    self.reclaim_private_pages_locked(
                        &mut fault,
                        TARGET_PRIVATE_VMAS,
                        |s, l| io.unmap(s, l),
                        || {
                            if let Some(q) = &quiesce_hook {
                                q();
                            }
                        },
                    )?;
                }
                let hp = hp_start + (idx as u64) * host_ps;
                self.populate_read_copy_host_page(hp, io)?;
            }
        }
        Ok(())
    }

    fn commit(&self, report: &impl DirtyReport) -> Result<()> {
        // Hold a `PinnedRuns` lease across `blocks.flush()` (board 16110) so `BlockDevice` sparse
        // compaction never calls `OpenCell::free` inline while `cladefsd`'s `DaxWindow` still maps
        // live arena pages of the compacted extent.
        let pin = self.blocks.pin_runs();
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let flushed = self.commit_locked(
            &mut fault.dirty,
            report,
            |off, bytes| {
                self.blocks
                    .write(off, bytes)
                    .with_context(|| format!("blocks.write({off:#x}, {})", bytes.len()))
            },
            || self.blocks.flush().context("blocks.flush()"),
        )?;
        let mut wake_reclaim = false;
        if flushed || fault.reclaim_hold_pin.is_some() {
            // Privatize ALL queued dying extents regardless of the `DYING_KEPT` threshold while
            // `pin` is held, so a concurrent `dax-dying-reclaim` loop that already drained an
            // earlier batch can never free a newly-added below-threshold extent unprivatized.
            let dying = self.blocks.dying_extents();
            if !dying.is_empty() {
                let hps = fault.window_extents.hps_of_extents(&dying);
                match self.tracker.privatize_mapped_hps(&hps) {
                    Ok(()) => {
                        fault.window_extents.remove_extents(&dying);
                        fault.reclaim_hold_pin = None;
                        wake_reclaim = true;
                    }
                    Err(err) => {
                        // Flush is already durable; never turn housekeeping errors into a failed
                        // fsync, and retain `pin` so `reclaim_deferred_dying` cannot free
                        // unprivatized extents even from an earlier pending wake.
                        log::warn!(
                            "cladefs-gofer: privatizing {} mapped pages of {} dying extents \
                             failed after durable flush: {err}",
                            hps.len(),
                            dying.len()
                        );
                        fault.reclaim_hold_pin.get_or_insert(pin);
                        return Ok(());
                    }
                }
            } else {
                fault.reclaim_hold_pin = None;
            }
        }
        drop(fault);
        drop(pin);
        if wake_reclaim && self.blocks.has_deferred_dying() {
            self.dying_reclaim.wake();
        }
        Ok(())
    }

    #[cfg(test)]
    fn commit_with(
        &self,
        report: &impl DirtyReport,
        write: impl FnMut(u64, &[u8]) -> Result<()>,
        flush: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.commit_locked(&mut fault.dirty, report, write, flush)?;
        Ok(())
    }

    fn commit_locked(
        &self,
        commit: &mut DirtyCommit,
        report: &impl DirtyReport,
        mut write: impl FnMut(u64, &[u8]) -> Result<()>,
        flush: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        let _stage = self.stage.get().context("GoferCustomStage not attached")?;
        let discarded = commit.has_pending_discard();
        let mut flushed = false;
        commit.commit(
            &self.dirty,
            report,
            |off, buf| {
                // Copy into owned buffer under `stage_lock -> read_guard.read()` before any
                // blocking storage IPC (board 17063).
                self.tracker.copy_commit_run(off, buf)?;
                write(off, buf)
            },
            |offsets, _paused| {
                if !offsets.is_empty() || discarded {
                    // On a discard-only barrier there was no capture to check stage liveness. Do
                    // not start a flush after revocation.
                    if offsets.is_empty() {
                        self.tracker.check_live()?;
                    }
                    flush()?;
                    flushed = true;
                }
                // Check liveness even on empty offsets so `revoke_all` zeroing `state_table` can
                // never turn uncommitted dirty pages into a silent confirmed fsync.
                self.tracker.finish_commit_handoff(offsets)?;
                Ok(())
            },
        )?;
        // Count only commits that actually issued a host storage flush (`blocks.flush()`), not
        // empty no-op `REQ_OP_FLUSH` barriers (e.g. XFS's `blkdev_issue_flush` after a synchronous
        // CIL iclog push already persisted all dirty pages).
        if flushed {
            self.commit_count.fetch_add(1, Ordering::Release);
        }
        Ok(flushed)
    }

    /// Reclaims clean private anonymous/COW DAX host pages down to `target_hps`, unmapping them
    /// back to `PROT_NONE` so Linux releases their physical RAM immediately (board 17007).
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

    fn reclaim_private_pages_locked<U, Q>(
        &self,
        fault: &mut FaultLockState,
        target_hps: usize,
        mut unmap_client: U,
        quiesce: Q,
    ) -> Result<usize, FaultError>
    where
        U: FnMut(u64, u64) -> Result<(), Errno>,
        Q: FnMut(),
    {
        if self.stage.get().is_none() {
            return Ok(0);
        }
        let mut client_err: Option<FaultError> = None;
        let mut unmapped_ranges: Vec<(u64, u64)> = Vec::new();
        let res = self.tracker.reclaim_private_pages_unmapping(
            target_hps,
            |off| fault.dirty.contains(off),
            |hp_idx| fault.window_extents.contains_hp(hp_idx),
            |start, len| match unmap_client(start, len) {
                Ok(()) => {
                    unmapped_ranges.push((start, len));
                    Ok(())
                }
                Err(errno) => {
                    client_err = Some(FaultError::storage(
                        anyhow::Error::new(errno)
                            .context(format!("reclaim client.unmap({start:#x}, {len})")),
                    ));
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            quiesce,
        );
        for (start, len) in unmapped_ranges {
            fault.window_extents.remove_range(start, len, self.host_ps);
        }
        match res {
            Ok(evicted) => {
                if evicted > 0 {
                    self.reclaimed_pages.fetch_add(evicted as u64, Ordering::Release);
                }
                Ok(evicted)
            }
            Err(io_err) => match client_err {
                Some(err) => Err(err),
                None => Err(FaultError::Fatal(io_err.into())),
            },
        }
    }

    fn reclaim_private_pages_with<U, Q>(
        &self,
        target_hps: usize,
        mut unmap_client: U,
        quiesce: Q,
    ) -> Result<usize>
    where
        U: FnMut(u64, u64) -> Result<()>,
        Q: FnMut(),
    {
        if self.stage.get().is_none() {
            return Ok(0);
        }
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut client_err: Option<anyhow::Error> = None;
        let mut unmapped_ranges: Vec<(u64, u64)> = Vec::new();
        let res = self.tracker.reclaim_private_pages_unmapping(
            target_hps,
            |off| fault.dirty.contains(off),
            |hp_idx| fault.window_extents.contains_hp(hp_idx),
            |start, len| match unmap_client(start, len) {
                Ok(()) => {
                    unmapped_ranges.push((start, len));
                    Ok(())
                }
                Err(err) => {
                    client_err = Some(err);
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            quiesce,
        );
        for (start, len) in unmapped_ranges {
            fault.window_extents.remove_range(start, len, self.host_ps);
        }
        match res {
            Ok(evicted) => {
                if evicted > 0 {
                    self.reclaimed_pages.fetch_add(evicted as u64, Ordering::Release);
                }
                Ok(evicted)
            }
            Err(io_err) => match client_err {
                Some(err) => Err(err),
                None => Err(io_err.into()),
            },
        }
    }

    /// Reclaims clean, unpinned shared-arena VMA runs down to `target_vma_runs` while holding
    /// `fault_lock` so fragmented workloads never approach Linux's `vm.max_map_count` (board 19169).
    fn reclaim_arena_pages_locked<U, Q>(
        &self,
        fault: &mut FaultLockState,
        target_vma_runs: usize,
        mut unmap_client: U,
        quiesce: Q,
    ) -> Result<usize, FaultError>
    where
        U: FnMut(u64, u64) -> Result<(), Errno>,
        Q: FnMut(),
    {
        if self.stage.get().is_none() {
            return Ok(0);
        }
        let mut client_err: Option<FaultError> = None;
        let mut unmapped_ranges: Vec<(u64, u64)> = Vec::new();
        let res = self.tracker.reclaim_arena_pages(
            target_vma_runs,
            |off| fault.dirty.contains(off),
            |start, len| match unmap_client(start, len) {
                Ok(()) => {
                    unmapped_ranges.push((start, len));
                    Ok(())
                }
                Err(errno) => {
                    client_err = Some(FaultError::storage(
                        anyhow::Error::new(errno)
                            .context(format!("arena reclaim client.unmap({start:#x}, {len})")),
                    ));
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            quiesce,
        );
        for (start, len) in unmapped_ranges {
            fault.window_extents.remove_range(start, len, self.host_ps);
        }
        match res {
            Ok(evicted) => Ok(evicted),
            Err(ArenaReclaimError::PageOps(io_err)) => Err(FaultError::Fatal(io_err.into())),
            Err(ArenaReclaimError::Client(io_err)) => match client_err {
                Some(err) => Err(err),
                None => Err(FaultError::Fatal(io_err.into())),
            },
        }
    }

    fn reclaim_arena_pages<Q>(&self, target_vma_runs: usize, quiesce: Q) -> Result<usize>
    where
        Q: FnMut(),
    {
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.reclaim_arena_pages_locked(
            &mut fault,
            target_vma_runs,
            |start, len| self.client.unmap(start, len),
            quiesce,
        )
        .map_err(anyhow::Error::from)
    }

    /// Discards `[offset..offset+len)` on `BlockDevice`, clears any pending dirty records in the
    /// range, invalidates fully covered host pages via `client.unmap` + `PROT_NONE`, and zeroes
    /// partially covered 4 KiB subpages inside already-mapped larger host pages (serialized
    /// atomically with revocation via `DaxWindowTracker`, board 17073).
    fn unmap_range<Q>(&self, offset: u64, len: u64, mut quiesce: Q) -> Result<()>
    where
        Q: FnMut(),
    {
        if self.read_only || len == 0 {
            return Ok(());
        }
        let mut fault = self.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        fault.dirty.discard(aligned_start..aligned_end);

        let host_ps = self.host_ps;
        let full_start = unkernel_host::dax::align_up(aligned_start, host_ps);
        let full_end = (aligned_end / host_ps) * host_ps;
        let mut quiesced = false;

        if full_start < full_end {
            let mut client_err: Option<anyhow::Error> = None;
            let res = self.tracker.discard_full_pages(
                full_start,
                full_end,
                || {
                    quiesce();
                    quiesced = true;
                },
                |s, l| match self.client.unmap(s, l) {
                    Ok(()) => {
                        fault.window_extents.remove_range(s, l, host_ps);
                        Ok(())
                    }
                    Err(errno) => {
                        client_err =
                            Some(anyhow::anyhow!("external client.unmap({s:#x}, {l}): {errno}"));
                        Err(std::io::Error::from_raw_os_error(libc::EIO))
                    }
                },
            );
            if let Err(io_err) = res {
                return Err(client_err.unwrap_or_else(|| io_err.into()));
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
            self.tracker.discard_subpage_edge(edge_start, edge_end, || {
                if !quiesced {
                    quiesce();
                    quiesced = true;
                }
            })?;
        }
        Ok(())
    }
}

impl FaultIo for ExternalDaxState {
    fn runs(&self, offset: u64, len: u64) -> Result<Extents> {
        self.blocks.runs(offset, len)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.blocks.read(offset, buf)
    }

    fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<(), Errno> {
        self.client.map_many_warm(mappings)
    }

    fn fault_in(&self, offset: u64) -> Result<(), Errno> {
        self.client.fault_in(offset)
    }

    fn unmap(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.client.unmap(offset, len)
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
    let res = catch_unwind(AssertUnwindSafe(|| {
        state.fault_retrying(dax_offset, state, FAULT_RETRY_BUDGET)
    }));
    match res {
        Ok(Ok(())) => {}
        // Transient errors were waited out above; what is left the page can't be made from, and
        // the guest traps on its unpopulated page.
        Ok(Err(err)) => {
            let msg = format!("external DAX demand fault failed at {dax_offset:#x}: {err}");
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
    stop_waiting: Arc<AtomicBool>,
    dying_reclaim_thread: Option<std::thread::JoinHandle<()>>,
}

impl ExternalDaxDisk {
    /// Connects to `cladefsd`'s tenant VM socket at `vm_socket` and opens `cell` as a `BlockDevice`.
    pub fn open(vm_socket: &Path, cell: CellId, read_only: bool) -> Result<Self> {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let conn = DaemonConnection::connect(vm_socket)
            .with_context(|| format!("connecting to cladefsd VM socket {}", vm_socket.display()))?;
        let client = Arc::new(
            if read_only { conn.open_disk_read_only(cell) } else { conn.open_cell(cell) }
                .with_context(|| format!("opening cell {cell} on cladefsd"))?,
        );
        Self::from_client(client, read_only, host_ps)
    }

    /// What tells this disk's demand faults to stop waiting out storage trouble.
    pub fn fault_stopper(&self) -> FaultStopper {
        FaultStopper(Arc::clone(&self.stop_waiting))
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
            copying_window: !client.is_read_only(),
            client: Some(client),
            blocks: Some(blocks),
            disk_size,
            window_len,
            phys_base: DAX_DEFAULT_BASE,
            read_only,
            host_ps,
            max_private_bytes: DEFAULT_DAX_PRIVATE_MIB * 1024 * 1024,
            reclaim_backoff_until: None,
            state: None,
            reader_slot: Arc::new(RwLock::new(None)),
            stop_waiting: Arc::default(),
            dying_reclaim_thread: None,
        })
    }

    /// Configures whether the backing `cladefsd` VM socket opened an immutable `ReadOnlyCell`
    /// (such as a pinned version export), which requires `copying = false` on `Request::Window`.
    pub fn set_read_only_cell(&mut self, read_only_cell: bool) {
        self.copying_window &= !read_only_cell;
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
        let dirty = Arc::new(DirtyPages::new(
            layout,
            self.disk_size,
            self.max_private_bytes,
            span.is_shared,
        )?);
        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().context("cloning cladefsd arena FDs")?.into_iter().collect();
        let tracker = Arc::new(
            DaxWindowTracker::new(
                MmapPageOps { base_ptr: span.data, phys_base: layout.phys_base, arenas },
                DirtyStateTable(Arc::clone(&dirty)),
                layout.window_len,
                self.disk_size,
                self.host_ps,
                self.read_only,
            )
            .context("creating DaxWindowTracker")?,
        );
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(client),
            blocks: Arc::clone(blocks),
            ram_limit: layout.ram_limit,
            phys_base: layout.phys_base,
            disk_size: self.disk_size,
            host_ps: self.host_ps,
            read_only: self.read_only,
            dirty,
            tracker: Arc::clone(&tracker),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            max_arena_vmas: AtomicUsize::new(MAX_ARENA_VMAS),
            target_arena_vmas: AtomicUsize::new(TARGET_ARENA_VMAS),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
            stop_waiting: Arc::clone(&self.stop_waiting),
            dying_reclaim: Arc::default(),
        });

        let stage = Arc::new(GoferCustomStage {
            tracker: Arc::downgrade(&tracker),
            window_len: layout.window_len,
            copying_window: self.copying_window,
        });
        client
            .attach_custom_window(stage.clone())
            .context("attaching custom DAX window to cladefsd VM socket")?;
        // Fresh `OnceLock` on a newly constructed `ExternalDaxState` cannot already be set.
        let _ = state.stage.set(stage);

        Ok(state)
    }

    fn stop_dying_reclaim(&mut self) {
        self.stop_waiting.store(true, Ordering::Release);
        if let Some(state) = &self.state {
            state.dying_reclaim.stop();
        }
        if let Some(handle) = self.dying_reclaim_thread.take() {
            // Joining a daemon housekeeping thread on teardown; ignore unwind payload.
            let _ = handle.join();
        }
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
        self.stop_dying_reclaim();
        // Quiesce and permanently disable host-side readers AND cold-page demand faults BEFORE
        // detaching DAX mappings so no host `memcpy` or `handle_fault` `mmap(MAP_FIXED)` can race
        // `detach_dax` or `WasmMemory` drop (lock order: `fault_lock -> stage_lock -> read_guard`).
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(state) = &self.state {
            let mut fault = state.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
            fault.reclaim_hold_pin = None;
            fault.quiesce_hook = None;
            state.tracker.quiesce_for_detach();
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
        state.fault_lock.lock().unwrap_or_else(|e| e.into_inner()).quiesce_hook = mem.quiesce_fn();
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
        if !self.read_only {
            let blocks = Arc::clone(&state.blocks);
            let signal = Arc::clone(&state.dying_reclaim);
            let cancel = Arc::clone(&state.stop_waiting);
            let handle = std::thread::Builder::new()
                .name("dax-dying-reclaim".to_owned())
                .spawn(move || {
                    loop {
                        {
                            let mut st = signal.state.lock().unwrap_or_else(|e| e.into_inner());
                            while !st.pending && !st.stop {
                                st = signal.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                            if st.stop {
                                return;
                            }
                            st.pending = false;
                        }
                        blocks.reclaim_deferred_dying(&cancel);
                    }
                })
                .context("spawning dax-dying-reclaim thread")?;
            self.dying_reclaim_thread = Some(handle);
        }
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

        // Bound fragmented shared-arena VMA runs and private pages even on read-only disks or
        // when private-page byte reclaim is disabled (`max_private_bytes == 0`), so the helper
        // never approaches Linux's `vm.max_map_count` (board 19169, hotbed review #1527 #6437).
        let max_vmas = state.max_arena_vmas.load(Ordering::Acquire);
        if state.tracker.arena_vma_runs() > max_vmas {
            let target_vmas = state.target_arena_vmas.load(Ordering::Acquire).min(max_vmas);
            if let Err(err) = state.reclaim_arena_pages(target_vmas, || mem.quiesce_dax()) {
                self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                return Err(err);
            }
        }
        if state.tracker.private_hp_count() > MAX_PRIVATE_VMAS {
            if let Err(err) = state.reclaim_private_pages(TARGET_PRIVATE_VMAS, || mem.quiesce_dax())
            {
                self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                return Err(err);
            }
        }

        if self.read_only || self.max_private_bytes == 0 {
            return Ok(());
        }

        // Each dirty 4 KiB subpage can COW-break a distinct `host_ps` page (e.g. 16 KiB on Asahi
        // or 64 KiB on large-page ARM64), so charge `host_ps` per dirty entry as a conservative
        // upper bound on uncommitted private RSS.
        let dirty_bytes = u64::from(state.dirty.count()).saturating_mul(self.host_ps);
        let private_bytes = (state.tracker.private_hp_count() as u64) * self.host_ps;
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
        //    Note: this runs between turns without taking `kwdax->copying`, which is
        //    crash-safe under XFS (iclogs are CRC-checked and uncommitted Linux block writes prior
        //    to `REQ_PREFLUSH`/`REQ_FUA` carry no multi-page atomicity guarantee).
        let Some(state) = &self.state else {
            return Ok(());
        };
        let dirty_bytes = u64::from(state.dirty.count()).saturating_mul(self.host_ps);
        let private_bytes = (state.tracker.private_hp_count() as u64) * self.host_ps;
        if dirty_bytes > 0 && private_bytes.saturating_add(dirty_bytes) > self.max_private_bytes {
            if let Err(err) = self.commit(mem, self.disk_size) {
                self.reclaim_backoff_until = Some(Instant::now() + Duration::from_secs(1));
                return Err(err);
            }
            made_progress = true;
            let Some(state) = &self.state else {
                return Ok(());
            };
            let private_bytes = (state.tracker.private_hp_count() as u64) * self.host_ps;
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
        self.stop_dying_reclaim();
        *self.reader_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(state) = &self.state {
            let mut fault = state.fault_lock.lock().unwrap_or_else(|e| e.into_inner());
            fault.reclaim_hold_pin = None;
            fault.quiesce_hook = None;
            state.tracker.quiesce_for_detach();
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
        struct NoopPageOps;
        impl PageOps for NoopPageOps {
            fn map_shared(&self, _: u64, _: PhysLocation, _: u64, _: bool) -> std::io::Result<()> {
                Ok(())
            }
            fn map_anon_zero(&self, _: u64, _: u64, _: bool) -> std::io::Result<()> {
                Ok(())
            }
            fn map_read_copy(&self, _: u64, _: &[u8], _: bool) -> std::io::Result<()> {
                Ok(())
            }
            fn map_prot_none(&self, _: u64, _: u64) -> std::io::Result<()> {
                Ok(())
            }
            fn force_cow_break(&self, _: u64, _: u64, _: bool) -> std::io::Result<()> {
                Ok(())
            }
            fn zero_subpage(&self, _: u64, _: u64) -> std::io::Result<()> {
                Ok(())
            }
            fn read_bytes(&self, _: u64, _: &mut [u8]) -> std::io::Result<()> {
                Ok(())
            }
        }
        let host_ps = DAX_PAGE_SIZE;
        let disk_size = 16 * host_ps;
        let dirty = Arc::new(test_dirty(disk_size));
        let tracker = DaxWindowTracker::new(
            NoopPageOps,
            DirtyStateTable(dirty),
            disk_size,
            disk_size,
            host_ps,
            false,
        )
        .unwrap();
        // Repeatedly cycle the same 16 pages through insert -> remove -> insert (as happens
        // under rewrite + Private::End or discard/rewrite cycles even with `--dax-private-mib 0`).
        for round in 0..2_000u64 {
            tracker.install_anon_zero(0, disk_size).unwrap();
            tracker.clear_private_ranges([(0, disk_size)]).unwrap();
            assert!(
                tracker.private_order_len() <= tracker.private_hp_count() * 2 + 64,
                "round {round}: private_order grew unboundedly to {}",
                tracker.private_order_len()
            );
        }
        assert_eq!(tracker.private_hp_count(), 0);

        // Re-insert 8 pages and confirm reclaim sees all 8 cleanly.
        tracker.install_anon_zero(0, 8 * host_ps).unwrap();
        assert_eq!(tracker.private_hp_count(), 8);
        let evicted = tracker.reclaim_private_pages(0, |_| false, |_, _| Ok(()), || {}).unwrap();
        assert_eq!(evicted, 8);
    }

    #[test]
    fn reclaim_private_pages_skips_dirty_rolls_back_on_error_and_synchronizes_readers() {
        let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
        let num_hps: u64 = 16;
        let disk_size = num_hps * host_ps;
        let vm_sock = crate::test_vm_socket();
        let conn = DaemonConnection::connect(vm_sock).unwrap();
        let client = Arc::new(conn.create_cell(0, disk_size * 2).unwrap());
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

        let dirty = Arc::new(test_dirty(disk_size));
        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().unwrap().into_iter().collect();
        let tracker = Arc::new(
            DaxWindowTracker::new(
                MmapPageOps { base_ptr, phys_base: 0, arenas },
                DirtyStateTable(Arc::clone(&dirty)),
                disk_size,
                disk_size,
                host_ps,
                false,
            )
            .unwrap(),
        );
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(&client),
            blocks: Arc::clone(&blocks),
            ram_limit: 0,
            phys_base: 0,
            disk_size,
            host_ps,
            read_only: false,
            dirty,
            tracker: Arc::clone(&tracker),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            max_arena_vmas: AtomicUsize::new(MAX_ARENA_VMAS),
            target_arena_vmas: AtomicUsize::new(TARGET_ARENA_VMAS),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
            stop_waiting: Arc::default(),
            dying_reclaim: Arc::default(),
        });
        let stage = Arc::new(GoferCustomStage {
            tracker: Arc::downgrade(&tracker),
            window_len: disk_size,
            copying_window: true,
        });
        client.attach_custom_window(stage.clone()).unwrap();
        let _ = state.stage.set(Arc::clone(&stage));

        // Populate all 16 pages via the tracker: hp 2 via real arena demand fault (so
        // `arena_unmap_hps` exercises the `unmap_client` error rollback path) + commit handoff
        // marking it private, and the remaining 15 pages via `install_read_copy`.
        state.handle_fault(2 * host_ps).unwrap();
        tracker.finish_commit_handoff(&[2 * host_ps]).unwrap();
        for hp in 0..num_hps {
            if hp == 2 {
                continue;
            }
            let page = vec![(hp as u8).wrapping_add(1); host_ps as usize];
            tracker.install_read_copy(hp * host_ps, &page).unwrap();
        }
        assert_eq!(tracker.private_hp_count(), num_hps as usize);
        // Mark hp 0 dirty in state_table (=2) and hp 1 dirty in pending_dirty.
        state.dirty.state_table[0].store(2, Ordering::Release);
        let report = scenarios::Report::new(&state.dirty, &[host_ps], false);
        let failed =
            state.commit_with(&report, |_, _| Ok(()), || anyhow::bail!("interrupted flush"));
        assert!(failed.is_err());
        assert!(state.fault_lock.lock().unwrap().dirty.contains(host_ps));

        // 1. Simulate `client.unmap` failure: must roll back `private_order` and state_table
        //    without losing pages.
        let err = state
            .reclaim_private_pages_with(
                4,
                |_start, _len| anyhow::bail!("injected unmap failure"),
                || {},
            )
            .unwrap_err();
        assert!(err.to_string().contains("injected unmap failure"));
        assert_eq!(state.tracker.private_hp_count(), num_hps as usize);
        assert_eq!(state.reclaimed_pages.load(Ordering::Acquire), 0);
        assert!(state.is_host_page_mapped(3 * host_ps));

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
        assert!(tracker.is_private_hp(0));
        assert!(tracker.is_private_hp(1));
        assert!(tracker.private_hp_count() <= 4);

        std::thread::sleep(Duration::from_millis(20));
        stop.store(true, Ordering::Release);
        reader_thread.join().unwrap();

        // Quiesce and detach custom window before GuardedWindow munmaps `base_ptr`.
        state.tracker.quiesce_for_detach();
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
        let client = Arc::new(conn.create_cell(0, disk_size * 2).unwrap());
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

        let dirty = Arc::new(test_dirty(disk_size));
        let arenas: HashMap<ArenaId, OwnedFd> =
            client.arena_memories().unwrap().into_iter().collect();
        let tracker = Arc::new(
            DaxWindowTracker::new(
                MmapPageOps { base_ptr, phys_base: 0, arenas },
                DirtyStateTable(Arc::clone(&dirty)),
                disk_size,
                disk_size,
                host_ps,
                false,
            )
            .unwrap(),
        );
        let state = Arc::new(ExternalDaxState {
            client: Arc::clone(&client),
            blocks: Arc::clone(&blocks),
            ram_limit: 0,
            phys_base: 0,
            disk_size,
            host_ps,
            read_only: false,
            dirty,
            tracker: Arc::clone(&tracker),
            reclaimed_pages: AtomicU64::new(0),
            commit_count: AtomicU64::new(0),
            max_arena_vmas: AtomicUsize::new(MAX_ARENA_VMAS),
            target_arena_vmas: AtomicUsize::new(TARGET_ARENA_VMAS),
            stage: OnceLock::new(),
            fault_lock: Mutex::default(),
            stop_waiting: Arc::default(),
            dying_reclaim: Arc::default(),
        });
        let stage = Arc::new(GoferCustomStage {
            tracker: Arc::downgrade(&tracker),
            window_len: disk_size,
            copying_window: true,
        });
        assert!(state.stage.set(stage.clone()).is_ok());

        // Populate hp 1 (mapped private copy), hp 3 (dirty private), and hp 10 (untracked, as
        // after unmap(Private::End)) non-zero in state_table; revoke_all must clear ALL non-zero
        // entries fail-closed while leaving untouched zero slots unwritten.
        tracker.install_read_copy(host_ps, &vec![0x51; host_ps as usize]).unwrap();
        tracker.install_anon_zero(3 * host_ps, host_ps).unwrap();
        state.dirty.state_table[(3 * host_ps / DAX_PAGE_SIZE) as usize].store(2, Ordering::Release);
        state.set_host_page_clean(10 * host_ps);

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
        assert!(state.fault_lock.lock().unwrap().dirty.contains(host_ps));
        let retry = state.commit_with(
            &scenarios::Report::new(&state.dirty, &[], false),
            |_, _| panic!("capture accessed a released mapping"),
            || panic!("retry flushed a released mapping"),
        );
        assert!(retry.is_err());
        // After revocation zeroes `state_table`, empty commit must still fail closed rather than
        // confirming durability over dropped dirty writes.
        state.fault_lock.lock().unwrap().dirty.discard(host_ps..host_ps + DAX_PAGE_SIZE);
        let empty_after_revoke = state.commit_with(
            &scenarios::Report::new(&state.dirty, &[], false),
            |_, _| panic!("empty commit after revocation must not write"),
            || panic!("empty commit after revocation must not flush"),
        );
        assert!(empty_after_revoke.is_err());

        // Board 17073: demand fault and partial-host-page discard after revocation must fail
        // closed without republishing any non-zero slot in `state_table`.
        assert!(state.handle_fault(host_ps).is_err());
        assert!(state.unmap_range(0, DAX_PAGE_SIZE, || {}).is_err());

        assert!(!state.is_host_page_mapped(host_ps));
        assert!(!state.is_host_page_mapped(3 * host_ps));
        assert!(!state.is_host_page_mapped(10 * host_ps));
        assert!(state.dirty.state_table.iter().all(|s| s.load(Ordering::Acquire) == 0));
        assert!(state.tracker.is_revoked());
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
    let client = Arc::new(conn.create_cell(0, scenarios::SIZE * 2).unwrap());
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

/// A demand fault's storage call.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Runs,
    Read,
    MapManyWarm,
    FaultIn,
    Unmap,
}

/// The storage of a demand fault, failing its next calls of kind `failing` with `errnos`, in
/// order, then answering as `state`'s own.
#[cfg(test)]
struct Flaky<'a> {
    state: &'a ExternalDaxState,
    failing: Call,
    errnos: Mutex<std::collections::VecDeque<Errno>>,
    calls: AtomicU64,
}

#[cfg(test)]
impl<'a> Flaky<'a> {
    fn new(
        state: &'a ExternalDaxState,
        failing: Call,
        errnos: impl IntoIterator<Item = Errno>,
    ) -> Self {
        let errnos = Mutex::new(errnos.into_iter().collect());
        Self { state, failing, errnos, calls: AtomicU64::new(0) }
    }

    fn next(&self, call: Call) -> Result<(), Errno> {
        if call != self.failing {
            return Ok(());
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.errnos.lock().unwrap().pop_front().map_or(Ok(()), Err)
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
impl FaultIo for Flaky<'_> {
    fn runs(&self, offset: u64, len: u64) -> Result<Extents> {
        self.next(Call::Runs)?;
        FaultIo::runs(self.state, offset, len)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.next(Call::Read)?;
        FaultIo::read(self.state, offset, buf)
    }

    fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<(), Errno> {
        self.next(Call::MapManyWarm)?;
        FaultIo::map_many_warm(self.state, mappings)
    }

    fn fault_in(&self, offset: u64) -> Result<(), Errno> {
        self.next(Call::FaultIn)?;
        FaultIo::fault_in(self.state, offset)
    }

    fn unmap(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.next(Call::Unmap)?;
        FaultIo::unmap(self.state, offset, len)
    }
}

/// Board 17375: a demand fault's storage failing for a moment (`EIO`, `ENOSPC`, `EAGAIN`,
/// `ENOMEM`, `EMFILE`, `ETIMEDOUT`), in its first call (`runs`) or after it mapped nothing yet
/// (`map_many_warm`), is waited out, and the image stays good: the page is mapped, nothing
/// latches, the next commit goes through. A refusal no retry changes (`EINVAL`, `ERANGE`) fails
/// at once; trouble outlasting the budget, or a fault told to stop waiting, gives up rather than
/// holding the guest; none of them as `Transient`, which the caller would take for a page.
#[test]
fn transient_storage_errors_during_a_demand_fault_are_waited_out() {
    scenarios::exercise(
        scenario_disk(),
        |state| {
            let dax = |off: u64| state.phys_base + off - state.ram_limit;
            let budget = Duration::from_secs(30);
            // Sealed extents no fault mapped yet, far apart.
            let (first, second, refused, outlasting, stopped) =
                (8 << 20, 16 << 20, 24 << 20, 32 << 20, 40 << 20);
            for off in [first, second, refused, outlasting, stopped] {
                state.blocks.write(off, &[9; 65536]).unwrap();
            }
            state.blocks.flush().unwrap();

            for (off, call, errnos) in [
                (first, Call::Runs, &[Errno::EIO, Errno::ENOSPC, Errno::EAGAIN][..]),
                (
                    second,
                    Call::MapManyWarm,
                    &[Errno::ENOMEM, Errno::EMFILE, Errno::ETIMEDOUT, Errno::EIO][..],
                ),
            ] {
                let flaky = Flaky::new(state, call, errnos.iter().copied());
                state.fault_retrying(dax(off), &flaky, budget).unwrap();
                assert!(state.is_host_page_mapped(off), "{call:?}: {off:#x} not mapped");
                assert!(flaky.errnos.lock().unwrap().is_empty(), "{call:?} never failed");
                assert_eq!(flaky.calls(), errnos.len() as u64 + 1, "{call:?}");
            }
            assert!(!state.dirty.failed());
            state.commit(&scenarios::Report::new(&state.dirty, &[], false)).unwrap();

            for errno in [Errno::EINVAL, Errno::ERANGE] {
                let flaky = Flaky::new(state, Call::Runs, [errno]);
                let err = state.fault_retrying(dax(refused), &flaky, budget).unwrap_err();
                assert!(matches!(err, FaultError::Fatal(_)), "{errno:?}: {err}");
                assert_eq!(flaky.calls(), 1, "{errno:?} was retried");
            }

            let flaky = Flaky::new(state, Call::Runs, std::iter::repeat_n(Errno::EIO, 10_000));
            let short = Duration::from_secs(1);
            let err = state.fault_retrying(dax(outlasting), &flaky, short).unwrap_err();
            assert!(matches!(err, FaultError::Fatal(_)), "{err}");
            assert!(flaky.calls() > 1);

            // Told to stop in the middle of a 1 s wait (its waits double from 10 ms: the eighth
            // attempt's is the first of 1 s): it leaves the wait at once, and asks storage no more.
            let flaky = Flaky::new(state, Call::Runs, std::iter::repeat_n(Errno::EIO, 10_000));
            let (err, stopped_at, calls_when_stopped) = std::thread::scope(|s| {
                let stopper = s.spawn(|| {
                    while flaky.calls() < 8 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // Well inside that 1 s wait.
                    std::thread::sleep(Duration::from_millis(200));
                    let calls = flaky.calls();
                    let stopped_at = Instant::now();
                    state.stop_waiting.store(true, Ordering::Release);
                    (stopped_at, calls)
                });
                let err = state.fault_retrying(dax(outlasting), &flaky, budget).unwrap_err();
                let (stopped_at, calls) = stopper.join().unwrap();
                (err, stopped_at, calls)
            });
            let left = stopped_at.elapsed();
            state.stop_waiting.store(false, Ordering::Release);
            assert!(matches!(err, FaultError::Fatal(_)), "{err}");
            assert_eq!(calls_when_stopped, 8, "the stop came outside the eighth attempt's wait");
            assert!(left < Duration::from_millis(500), "left its wait {left:?} after the stop");
            assert_eq!(flaky.calls(), calls_when_stopped, "asked storage again after the stop");

            let flaky = Flaky::new(state, Call::Runs, std::iter::repeat_n(Errno::EIO, 10_000));
            state.stop_waiting.store(true, Ordering::Release);
            let err = state.fault_retrying(dax(stopped), &flaky, budget).unwrap_err();
            state.stop_waiting.store(false, Ordering::Release);
            assert!(matches!(err, FaultError::Fatal(_)), "{err}");
            assert_eq!(flaky.calls(), 1);
            for off in [refused, outlasting, stopped] {
                assert!(!state.is_host_page_mapped(off));
            }
            // A page the latch never saw still faults in for real once the trouble is gone.
            state.handle_fault(dax(refused)).unwrap();
            assert!(!state.dirty.failed());

            // Transient `unmap` errors during inline arena VMA reclaim (hotbed review #1527 #6439)
            // are waited out cleanly without duplicating `mapped_order` entries or losing mappings.
            let reclaim_target_off = 48 << 20;
            state.blocks.write(reclaim_target_off, &[0x42; 65536]).unwrap();
            state.blocks.flush().unwrap();
            state.max_arena_vmas.store(2, Ordering::Release);
            state.target_arena_vmas.store(1, Ordering::Release);
            let order_before = state.tracker.mapped_order_len();
            let flaky = Flaky::new(state, Call::Unmap, [Errno::EIO, Errno::EAGAIN]);
            state.fault_retrying(dax(reclaim_target_off), &flaky, budget).unwrap();
            assert!(state.is_host_page_mapped(reclaim_target_off));
            assert!(flaky.errnos.lock().unwrap().is_empty(), "Call::Unmap never failed");
            assert!(flaky.calls() >= 3);
            assert!(state.tracker.arena_vma_runs() <= 2);
            assert!(
                state.tracker.mapped_order_len()
                    <= order_before.max(state.tracker.installed_arena_hps() as usize * 2 + 64)
            );
        },
        false,
    );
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

#[test]
fn compaction_free_preserves_live_mapped_pages_and_uncommitted_writes() {
    let disk = scenario_disk();
    scenarios::exercise(
        disk,
        |state| {
            let host_ps = state.host_ps;
            // 1. Write 20 contiguous host pages in one extent E_old, commit, reclaim to PROT_NONE,
            //    and re-fault pages 0 and 1 via `read_disk_bytes` so E_old is live in `DaxWindow`
            //    and `tracker.mapped_hps`.
            let mut initial_offs = Vec::new();
            for hp in 0..20u64 {
                let off = hp * host_ps;
                scenarios::write(state, off, (hp as u8) + 0x20);
                initial_offs.push(off);
            }
            let report = scenarios::Report::new(&state.dirty, &initial_offs, false);
            state.commit(&report).unwrap();
            assert!(state.reclaim_private_pages(0, || {}).unwrap() > 0);
            let mut buf = vec![0u8; host_ps as usize];
            state.read_disk_bytes(0, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0x20));
            state.read_disk_bytes(host_ps, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0x21));
            assert!(state.tracker.is_arena_mapped_hp(0));
            assert!(state.tracker.is_arena_mapped_hp(1));

            // 2. Write uncommitted guest bytes `0xee` to page 1 (still tracked as mapped to E_old
            //    in `DaxWindow`, NOT included in subsequent commit reports) — reproduces the
            //    concurrent-write window flagged in hotbed review #1524 (#6433).
            scenarios::write(state, host_ps, 0xee);

            // 3. First verify a single below-threshold dying extent (hotbed review #1525 #6435):
            //    overwrite pages 2..20 ONCE (so E_old compacts on the next commit with dying.len()
            //    < DYING_KEPT), then immediately invoke `reclaim_deferred_dying` (simulating a
            //    concurrent background reclaim loop that already drained an earlier batch).
            //    Then drive 70 more commits across `DYING_KEPT`.
            for round in 0..70u8 {
                let mut offs = Vec::new();
                for hp in 2..20u64 {
                    let off = hp * host_ps;
                    scenarios::write(state, off, round.wrapping_add(hp as u8).wrapping_add(1));
                    offs.push(off);
                }
                let r = scenarios::Report::new(&state.dirty, &offs, false);
                state.commit(&r).unwrap();
                if round <= 3 {
                    // Below DYING_KEPT threshold: `reclaim_deferred_dying` frees any queued dying
                    // extent immediately once `commit` releases its pin, so `commit` MUST have
                    // privatized E_old even below threshold.
                    assert!(
                        state.blocks.ready_dying_extents().is_empty(),
                        "round {round} should be below DYING_KEPT"
                    );
                }
                state.blocks.reclaim_deferred_dying(&state.stop_waiting);
            }

            // 4. Page 0 (clean, arena-mapped to E_old) must still read 0x20 — never zeros.
            //    Page 1 (dirty, uncommitted write over E_old) must still read 0xee — never 0x21
            //    or zeros.
            let mut after0 = vec![0u8; host_ps as usize];
            state.read_disk_bytes(0, &mut after0).unwrap();
            assert!(
                after0.iter().all(|&b| b == 0x20),
                "clean page 0 corrupted after compaction free: first8={:02x?}",
                &after0[..8]
            );
            let mut after1 = vec![0u8; host_ps as usize];
            state.read_disk_bytes(host_ps, &mut after1).unwrap();
            assert!(
                after1.iter().all(|&b| b == 0xee),
                "uncommitted dirty page 1 overwritten after compaction free: first8={:02x?}",
                &after1[..8]
            );
        },
        false,
    );
}

/// Board 19169: fragmented demand faults against a real `cladefsd` must stay bounded under the
/// arena VMA cap by reclaiming oldest whole arena runs back to `PROT_NONE` and transparently
/// re-faulting evicted pages without data corruption.
#[test]
fn fragmented_arena_faults_stay_bounded_and_refault_cleanly() {
    scenarios::exercise(
        scenario_disk(),
        |state| {
            let host_ps = state.host_ps;
            // Write 10 single-page extents spaced by `FAULT_CHUNK_BYTES` starting at 8 MiB across
            // 10 separate commits so each demand fault maps one distinct arena VMA run.
            let base_hp = (8 << 20) / host_ps;
            let stride = (FAULT_CHUNK_BYTES / host_ps).max(2);
            let pages: [u64; 10] = std::array::from_fn(|i| base_hp + (i as u64) * stride);
            for (idx, &hp) in pages.iter().enumerate() {
                let off = hp * host_ps;
                let byte = 0x30u8 + idx as u8;
                scenarios::write(state, off, byte);
                let report = scenarios::Report::new(&state.dirty, &[off], false);
                state.commit(&report).unwrap();
            }
            assert!(state.reclaim_private_pages(0, || {}).unwrap() > 0);
            state.reclaim_arena_pages(0, || {}).unwrap();
            assert_eq!(state.tracker.arena_vma_runs(), 0);

            // Enforce a tight cap: max 4 arena VMA runs, reclaim down to 2.
            state.max_arena_vmas.store(4, Ordering::Release);
            state.target_arena_vmas.store(2, Ordering::Release);

            // Demand-fault all 10 fragmented pages in sequence via `read_disk_bytes`: arena VMA
            // runs must stay bounded (never growing to 10) and every page must read its exact byte.
            for (idx, &hp) in pages.iter().enumerate() {
                let expected = 0x30u8 + idx as u8;
                let mut buf = vec![0u8; host_ps as usize];
                state.read_disk_bytes(hp * host_ps, &mut buf).unwrap();
                assert!(
                    buf.iter().all(|&b| b == expected),
                    "page {hp} mismatch on first pass: got {:02x?}, expected {expected:#x}",
                    &buf[..8]
                );
                assert!(
                    state.tracker.arena_vma_runs() <= 4,
                    "arena_vma_runs exceeded cap after page {hp}: {}",
                    state.tracker.arena_vma_runs()
                );
            }

            // Re-read the earliest (evicted) pages to prove transparent re-faulting after eviction.
            for (idx, &hp) in pages[..4].iter().enumerate() {
                let expected = 0x30u8 + idx as u8;
                let mut buf = vec![0u8; host_ps as usize];
                state.read_disk_bytes(hp * host_ps, &mut buf).unwrap();
                assert!(
                    buf.iter().all(|&b| b == expected),
                    "evicted page {hp} corrupted on re-fault: got {:02x?}, expected {expected:#x}",
                    &buf[..8]
                );
                assert!(state.tracker.arena_vma_runs() <= 4);
            }
        },
        false,
    );
}

/// Hotbed review #1528 (#6442): `MmapPageOps::map_prot_none` must pass `MAP_NORESERVE` to match
/// `uk_memory_reserve()` in `gpl/host/memory.c`, so Linux merges reclaimed/discarded `PROT_NONE`
/// ranges back into the surrounding reservation VMA instead of leaking permanent islands.
#[cfg(target_os = "linux")]
#[test]
fn map_prot_none_merges_with_noreserve_reservation_in_proc_self_maps() {
    let host_ps = slabs::page_size().max(DAX_PAGE_SIZE);
    let len = (256 * host_ps) as usize;
    // SAFETY: reserve an anonymous `PROT_NONE | MAP_NORESERVE` range matching `uk_memory_reserve()`.
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let base_addr = base as usize;
    let end_addr = base_addr + len;

    let count_vmas = || -> usize {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .filter(|line| {
                let Some(range) = line.split_whitespace().next() else {
                    return false;
                };
                let Some((s, e)) = range.split_once('-') else {
                    return false;
                };
                let Ok(start) = usize::from_str_radix(s, 16) else {
                    return false;
                };
                let Ok(end) = usize::from_str_radix(e, 16) else {
                    return false;
                };
                start < end_addr && end > base_addr
            })
            .count()
    };

    let ops = MmapPageOps { base_ptr: base.cast::<u8>(), phys_base: 0, arenas: HashMap::new() };
    assert_eq!(count_vmas(), 1, "fresh reservation must be 1 VMA");

    // Map 100 non-contiguous pages (every 2nd page) -> fragments the reservation into >= 200 VMAs.
    for i in 0..100u64 {
        ops.map_anon_zero((i * 2 + 1) * host_ps, host_ps, false).unwrap();
    }
    assert!(count_vmas() >= 100, "expected fragmented VMAs before reclaim");

    // Reclaim each mapped page back to `PROT_NONE` via `MmapPageOps::map_prot_none`. Without
    // `MAP_NORESERVE`, Linux refuses to merge with the surrounding reservation and leaves 201 VMAs.
    for i in 0..100u64 {
        ops.map_prot_none((i * 2 + 1) * host_ps, host_ps).unwrap();
    }
    let after = count_vmas();
    // SAFETY: `base` was returned by `mmap(len)` above.
    unsafe {
        libc::munmap(base, len);
    }
    assert_eq!(
        after, 1,
        "reclaimed PROT_NONE ranges did not merge back into MAP_NORESERVE reservation ({after} VMAs left)"
    );
}
