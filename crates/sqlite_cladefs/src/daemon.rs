// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A database on a cell the host's extent daemon serves (TASK-300): its pages are mapped directly
//! into a writable copy-on-write DAX window (`CustomStage` + `MAP_PRIVATE` arena mappings), while
//! `cladefsd` owns `BlockDevice` and coalesced asynchronous `Ordered` commits (`BLOCK_ATTACH`,
//! `BLOCK_FAULT`, `BLOCK_COMMIT`).
//!
//! Reads and `PRAGMA mmap_size` fetches (`xFetch`) access the mapped window directly with zero
//! mutexes and zero socket traffic; writes mutate the writable window in place and commit dirty
//! page runs in a single `BLOCK_COMMIT` round trip.
//!
//! Or, embedded, a database on a cell of this process's own daemon ([`create_embedded`], board
//! 13909): the open cell itself, with no connection, window or thread of its own, as a process
//! holding many databases needs.
//!
//! Or a VFS's databases, the SQLite cells the daemon serves, each by a name granted for it
//! ([`Cells`], boards 16879 and 16904): what a SQLite that loads this crate as an extension opens
//! (`extension`).

use crate::vfs::Databases;
use crate::{Database, Failed, Options};
use anyhow::{Context as _, Error, bail, ensure};
use cladefs::pages::{ArenaId, PhysLocation};
use cladefs::{Anew, BlockRun, CellClient, CellId, CustomStage, Errno, Private, VolatileSlice};
use extent_device::DeviceHolder;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// Demand-fault coalescing chunk size (256 KiB = 64 × 4 KiB pages).
const FAULT_CHUNK_BYTES: u64 = 256 << 10;

/// Growth mapping chunk size (2 MiB) so bulk inserts do not issue a per-page `mmap` syscall.
const ANON_GROW_CHUNK_BYTES: u64 = 2 << 20;

/// Maximum dirty payload per `BLOCK_COMMIT` chunk (4 MiB), matching `cladefsd`'s async commit cap.
const MAX_COMMIT_CHUNK_BYTES: u64 = 4 << 20;

/// Maximum dirty runs per `BLOCK_COMMIT` request (matching `cladefs_wire::wire::MAX_BLOCK_COMMIT_RUNS`).
const MAX_COMMIT_RUNS: usize = 16_384;

/// Global count of active in-memory SQLite journals/auxiliary files across `Cells` so `xAccess`
/// for `-journal` can return `false` lock-free in the common case when no transaction is open.
pub(crate) struct FastJournalTracker {
    active: AtomicUsize,
}

impl Default for FastJournalTracker {
    fn default() -> Self {
        Self { active: AtomicUsize::new(0) }
    }
}

impl FastJournalTracker {
    #[inline]
    pub(crate) fn none_active(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(crate) fn inc(&self) {
        self.active.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn dec(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Executes a hardware atomic read-modify-write adding zero at `dest`, breaking `MAP_PRIVATE` COW
/// away from an arena FD in place without unmapping the page or clobbering concurrent writes.
///
/// # Safety
/// `dest` must be 8-byte aligned and mapped `PROT_READ | PROT_WRITE`.
unsafe fn atomic_cow_touch(dest: *mut u8) {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `dest` is 8-byte aligned and mapped RW; `lock add qword ptr [dest], 0` forces a
        // hardware write fault on a COW PTE without altering the stored value.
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
        // the unchanged value, forcing a COW break without clobbering concurrent stores.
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

/// Forces an atomic in-place COW break away from an arena FD on a host-page-aligned `MAP_PRIVATE`
/// mapping without ever unmapping the page underneath live `xFetch` or `xRead` accesses.
fn force_cow_break(dest: *mut u8, host_ps: u64, read_only: bool) -> std::io::Result<()> {
    if read_only {
        // SAFETY: `dest` is host-page-aligned inside our live window mapping; `PROT_READ` remains
        // set throughout so concurrent readers never fault.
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
        // SAFETY: `dest` is host-page-aligned and mapped `PROT_READ | PROT_WRITE | MAP_PRIVATE`.
        unsafe {
            atomic_cow_touch(dest);
        }
    }
    Ok(())
}

/// Owns the virtual-memory reservation for a daemon-backed SQLite DAX window and unmaps it only
/// after both [`DaemonBlock`] and [`SqliteStage`] have dropped.
struct WindowMem {
    base: NonNull<u8>,
    len: u64,
}

// SAFETY: `base..base + len` is an exclusive process virtual-memory reservation whose mapping
// transitions preserve readability for all mapped pages until `WindowMem::drop`.
unsafe impl Send for WindowMem {}
// SAFETY: Concurrent access is synchronized via `StateTable` acquire/release and `SqliteStage`.
unsafe impl Sync for WindowMem {}

impl WindowMem {
    fn reserve(len: u64) -> Result<Self, Error> {
        // SAFETY: Reserving anonymous `PROT_NONE` address space (`MAP_NORESERVE` uses zero RSS).
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        ensure!(
            ptr != libc::MAP_FAILED,
            "reserving {len} bytes for SQLite DAX window: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self { base: NonNull::new(ptr.cast::<u8>()).expect("non-null mmap"), len })
    }
}

impl Drop for WindowMem {
    fn drop(&mut self) {
        // SAFETY: `base..base + len` was reserved by `WindowMem::reserve`, and `Arc` refcounting
        // ensures neither `DaemonBlock` nor `SqliteStage` accesses it once dropped.
        unsafe {
            libc::munmap(self.base.as_ptr().cast::<c_void>(), self.len as usize);
        }
    }
}

/// Demand-paged 1-byte-per-block state table (`0 = unmapped`, `1 = mapped clean`,
/// `2 = mapped dirty`), backed by anonymous memory so untouched window tails consume zero RSS.
struct StateTable {
    ptr: NonNull<AtomicU8>,
    len: usize,
    mmap_bytes: usize,
}

// SAFETY: Every element is an `AtomicU8` living for the lifetime of `StateTable`.
unsafe impl Send for StateTable {}
// SAFETY: Concurrent loads/stores use atomic operations.
unsafe impl Sync for StateTable {}

impl StateTable {
    fn new(pages: usize) -> Result<Self, Error> {
        let host_ps = cladefs::pages::page_size() as usize;
        let mmap_bytes = pages.max(1).next_multiple_of(host_ps);
        // SAFETY: Anonymous zero-initialized RW mapping; untouched pages stay on the shared zero
        // page with zero RSS.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mmap_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        ensure!(
            ptr != libc::MAP_FAILED,
            "mapping {mmap_bytes} bytes for SQLite page state table: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self {
            ptr: NonNull::new(ptr.cast::<AtomicU8>()).expect("non-null mmap"),
            len: pages,
            mmap_bytes,
        })
    }

    #[inline]
    fn as_slice(&self) -> &[AtomicU8] {
        // SAFETY: `ptr` points to `mmap_bytes >= len` valid zero-initialized `AtomicU8`s.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for StateTable {
    fn drop(&mut self) {
        // SAFETY: Mapping created by `StateTable::new`.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast::<c_void>(), self.mmap_bytes);
        }
    }
}

#[derive(Default)]
struct StageInner {
    revoked: bool,
    /// Host-page-aligned offsets currently mapped `MAP_PRIVATE` from a daemon arena FD.
    backed: HashMap<u64, PhysLocation>,
    /// Host-page-aligned offsets permanently owned privately by this process (anonymous zero,
    /// written, or COW-broken on eviction) so late `STAGE_MAP` never overwrites them.
    private: HashSet<u64>,
}

/// [`CustomStage`] receiving `cladefsd`'s `STAGE_MAP` / `STAGE_UNMAP` / `STAGE_REMAP` operations
/// directly into [`WindowMem`] via `MAP_PRIVATE` and atomic in-place COW breaks.
struct SqliteStage {
    window: Arc<WindowMem>,
    arenas: HashMap<ArenaId, OwnedFd>,
    host_ps: u64,
    block_size: u64,
    read_only: bool,
    failed: Arc<AtomicBool>,
    state_table: Arc<StateTable>,
    inner: Mutex<StageInner>,
}

impl SqliteStage {
    fn has_dirty_in_host_page(&self, hp: u64) -> bool {
        let first = (hp / self.block_size) as usize;
        let count = (self.host_ps / self.block_size).max(1) as usize;
        let slice = self.state_table.as_slice();
        (first..(first + count).min(slice.len())).any(|pfn| slice[pfn].load(Ordering::Acquire) == 2)
    }

    fn map_arena_page(&self, hp: u64, phys: PhysLocation) -> std::io::Result<()> {
        let arena_fd = self
            .arenas
            .get(&phys.arena)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        // SAFETY: `hp..hp + host_ps` is host-page-aligned inside our exclusive `WindowMem`.
        let rc = unsafe {
            libc::mmap(
                self.window.base.as_ptr().add(hp as usize).cast::<c_void>(),
                self.host_ps as usize,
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

    fn is_mapped_in_stage(&self, hp: u64) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.backed.contains_key(&hp) || inner.private.contains(&hp)
    }

    /// Moves every arena-backed host page overlapping `start..end` out of `inner.backed` and into
    /// `inner.private`, breaking `MAP_PRIVATE` COW under `self.inner` lock before removing it from
    /// `inner.backed`.
    ///
    /// Must be called before writing or zeroing into `WindowMem` so that:
    /// - subsequent `STAGE_MAP` / `STAGE_REMAP(Private::Keep)` never overwrite written or zeroed
    ///   bytes even after an async `Ordered` commit resets `state_table[pfn]` from `2` to `1`, and
    /// - `STAGE_UNMAP` / `STAGE_REMAP` / `release` never ACK `cladefsd` while a host PTE still
    ///   references a daemon arena slab.
    ///
    /// Unmapped (`PROT_NONE`) host pages (present in neither `backed` nor `private`, e.g. cold
    /// tails during `DaemonBlock::truncate`) are left untouched so they are never mistaken for
    /// mapped private pages.
    fn mark_private_range(&self, start: u64, end: u64) -> Result<(), Error> {
        if start >= end {
            return Ok(());
        }
        let hp_start = (start / self.host_ps) * self.host_ps;
        let hp_end = end.next_multiple_of(self.host_ps).min(self.window.len);
        let mut inner = self.inner.lock().unwrap();
        if inner.revoked {
            bail!(Failed("the window's backing daemon was lost".to_owned()));
        }
        if inner.backed.is_empty() {
            return Ok(());
        }
        let mut hp = hp_start;
        while hp < hp_end {
            if inner.backed.contains_key(&hp) {
                // SAFETY: `hp` is a host-page-aligned mapped page inside `WindowMem`.
                let dest = unsafe { self.window.base.as_ptr().add(hp as usize) };
                if let Err(err) = force_cow_break(dest, self.host_ps, self.read_only) {
                    log::error!("sqlite_cladefs: COW break before write at {hp:#x}: {err}");
                    self.failed.store(true, Ordering::Release);
                    return Err(
                        Error::new(err).context(format!("privatizing SQLite page at {hp:#x}"))
                    );
                }
                inner.backed.remove(&hp);
                inner.private.insert(hp);
            }
            hp += self.host_ps;
        }
        Ok(())
    }

    fn map_anon_range(&self, start: u64, len: u64) -> Result<(), Error> {
        let mut inner = self.inner.lock().unwrap();
        if inner.revoked {
            bail!(Failed("the window's backing daemon was lost".to_owned()));
        }
        let prot =
            if self.read_only { libc::PROT_READ } else { libc::PROT_READ | libc::PROT_WRITE };
        let mut hp = start;
        let end = start + len;
        while hp < end {
            // Skip pages already private or backed by the daemon.
            if inner.private.contains(&hp) || inner.backed.contains_key(&hp) {
                hp += self.host_ps;
                continue;
            }
            let run_start = hp;
            while hp < end && !inner.private.contains(&hp) && !inner.backed.contains_key(&hp) {
                hp += self.host_ps;
            }
            let run_len = hp - run_start;
            // SAFETY: `run_start..run_start + run_len` is host-page-aligned inside `WindowMem`,
            // currently `PROT_NONE` (neither private nor backed).
            let rc = unsafe {
                libc::mmap(
                    self.window.base.as_ptr().add(run_start as usize).cast::<c_void>(),
                    run_len as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            ensure!(
                rc != libc::MAP_FAILED,
                "mapping {run_len} anonymous bytes at {run_start:#x}: {}",
                std::io::Error::last_os_error()
            );
            let mut p = run_start;
            while p < hp {
                inner.private.insert(p);
                p += self.host_ps;
            }
        }
        Ok(())
    }

    fn map_copy_page(&self, hp: u64, bytes: &[u8]) -> Result<(), Error> {
        let mut inner = self.inner.lock().unwrap();
        if inner.revoked {
            bail!(Failed("the window's backing daemon was lost".to_owned()));
        }
        if inner.private.contains(&hp) || inner.backed.contains_key(&hp) {
            return Ok(());
        }
        // SAFETY: `hp..hp + host_ps` is host-page-aligned inside `WindowMem`, currently `PROT_NONE`.
        unsafe {
            let dst = self.window.base.as_ptr().add(hp as usize);
            let rc = libc::mmap(
                dst.cast::<c_void>(),
                self.host_ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            ensure!(
                rc != libc::MAP_FAILED,
                "mapping anonymous copy page at {hp:#x}: {}",
                std::io::Error::last_os_error()
            );
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            if self.read_only
                && libc::mprotect(dst.cast::<c_void>(), self.host_ps as usize, libc::PROT_READ) != 0
            {
                bail!(
                    "mprotect(PROT_READ) on copy page at {hp:#x}: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        inner.private.insert(hp);
        Ok(())
    }
}

impl CustomStage for SqliteStage {
    fn size(&self) -> u64 {
        self.window.len
    }

    fn copying(&self) -> bool {
        !self.read_only
    }

    fn map(&self, offset: u64, phys: PhysLocation, len: u64) -> std::io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.revoked {
            return Ok(());
        }
        let mut at = 0u64;
        while at < len {
            let hp = offset + at;
            if hp + self.host_ps > self.window.len {
                break;
            }
            if !inner.private.contains(&hp) && !self.has_dirty_in_host_page(hp) {
                let page_phys = PhysLocation { arena: phys.arena, offset: phys.offset + at };
                if let Err(err) = self.map_arena_page(hp, page_phys) {
                    log::error!("sqlite_cladefs: STAGE_MAP at {hp:#x}: {err}");
                    self.failed.store(true, Ordering::Release);
                    return Err(err);
                }
                inner.backed.insert(hp, page_phys);
            }
            at += self.host_ps;
        }
        Ok(())
    }

    fn unmap(&self, offset: u64, len: u64, _private: Private) -> std::io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let mut at = 0u64;
        while at < len {
            let hp = offset + at;
            if inner.backed.contains_key(&hp) {
                // SAFETY: `hp` is a host-page-aligned mapped page inside `WindowMem`.
                let dest = unsafe { self.window.base.as_ptr().add(hp as usize) };
                if let Err(err) = force_cow_break(dest, self.host_ps, self.read_only) {
                    log::error!("sqlite_cladefs: COW break on STAGE_UNMAP at {hp:#x}: {err}");
                    self.failed.store(true, Ordering::Release);
                    return Err(err);
                }
                inner.backed.remove(&hp);
                inner.private.insert(hp);
            }
            at += self.host_ps;
        }
        Ok(())
    }

    fn remap(
        &self,
        offset: u64,
        len: u64,
        _private: Private,
        anew: &[Anew],
    ) -> std::io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let mut replaced = HashSet::new();
        if !inner.revoked {
            for item in anew {
                if let Anew::Map { offset: mo, phys, len: ml } = *item {
                    let mut at = 0u64;
                    while at < ml {
                        let hp = mo + at;
                        if hp + self.host_ps <= self.window.len
                            && !inner.private.contains(&hp)
                            && !self.has_dirty_in_host_page(hp)
                        {
                            let page_phys =
                                PhysLocation { arena: phys.arena, offset: phys.offset + at };
                            if let Err(err) = self.map_arena_page(hp, page_phys) {
                                log::error!("sqlite_cladefs: STAGE_REMAP at {hp:#x}: {err}");
                                self.failed.store(true, Ordering::Release);
                                return Err(err);
                            }
                            inner.backed.insert(hp, page_phys);
                            replaced.insert(hp);
                        }
                        at += self.host_ps;
                    }
                }
            }
        }
        let mut at = 0u64;
        while at < len {
            let hp = offset + at;
            if !replaced.contains(&hp) && inner.backed.contains_key(&hp) {
                // SAFETY: `hp` is a host-page-aligned mapped page inside `WindowMem`.
                let dest = unsafe { self.window.base.as_ptr().add(hp as usize) };
                if let Err(err) = force_cow_break(dest, self.host_ps, self.read_only) {
                    log::error!("sqlite_cladefs: COW break on STAGE_REMAP at {hp:#x}: {err}");
                    self.failed.store(true, Ordering::Release);
                    return Err(err);
                }
                inner.backed.remove(&hp);
                inner.private.insert(hp);
            }
            at += self.host_ps;
        }
        Ok(())
    }

    fn release(&self) {
        self.failed.store(true, Ordering::Release);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.revoked = true;
        let drained: Vec<u64> = inner.backed.drain().map(|(hp, _)| hp).collect();
        for hp in drained {
            // SAFETY: `hp` is a host-page-aligned mapped page inside `WindowMem`.
            let dest = unsafe { self.window.base.as_ptr().add(hp as usize) };
            // Best-effort COW break on teardown/loss so arena FD references drop before munmap.
            let _ = force_cow_break(dest, self.host_ps, self.read_only);
            inner.private.insert(hp);
        }
    }

    fn on_daemon_lost(&self) {
        self.release();
    }

    fn installed(&self) -> u64 {
        self.inner.lock().unwrap().backed.len() as u64
    }
}

struct WriteState {
    dirty_pages: Vec<u64>,
    runs_scratch: Vec<BlockRun>,
    size_dirty: bool,
    anon_mapped_to: u64,
    /// Lowest logical size reached by a `truncate` shrink since the last successful `sync()`, used
    /// to discard intermediate truncated blocks on the daemon if the file grows before `sync()`.
    truncated_below: Option<u64>,
    /// Logical size last committed to `cladefsd` (distinct from `DaemonBlock::committed_size`,
    /// which is clamped down immediately on `truncate` so unmapped blocks past `new_size` never
    /// re-fault stale daemon data).
    daemon_committed_size: u64,
}

/// Writable-DAX, daemon-managed block-image backend for SQLite cells served by `cladefsd`.
pub(crate) struct DaemonBlock {
    client: Arc<CellClient>,
    window: Arc<WindowMem>,
    stage: Arc<SqliteStage>,
    state_table: Arc<StateTable>,
    host_ps: u64,
    block_size: u64,
    read_only: bool,
    size: AtomicU64,
    committed_size: AtomicU64,
    has_dirty: AtomicBool,
    failed: Arc<AtomicBool>,
    fetched: AtomicU64,
    fault_lock: Mutex<()>,
    write_state: Mutex<WriteState>,
}

impl DaemonBlock {
    fn open(cell: Arc<CellClient>, window_len: u64) -> Result<Arc<Self>, Error> {
        let host_ps = cladefs::pages::page_size();
        let window_len = window_len.next_multiple_of(host_ps);
        ensure!(window_len > 0, "SQLite DAX window length must be positive");
        let attached =
            cell.block_attach().map_err(Error::new).context("attaching daemon block image")?;
        let block_size = u64::from(attached.block_size);
        ensure!(
            block_size > 0 && block_size.is_power_of_two() && block_size <= host_ps,
            "unsupported daemon block size {block_size} on host page size {host_ps}"
        );
        ensure!(
            attached.size <= window_len,
            "SQLite image size {} exceeds DAX window {}",
            attached.size,
            window_len
        );

        let window = Arc::new(WindowMem::reserve(window_len)?);
        let num_blocks = usize::try_from(window_len / block_size)
            .context("SQLite window block count overflows usize")?;
        let state_table = Arc::new(StateTable::new(num_blocks)?);
        let arenas: HashMap<ArenaId, OwnedFd> = cell
            .arena_memories()
            .map_err(Error::new)
            .context("cloning daemon arena FDs")?
            .into_iter()
            .collect();
        let read_only = cell.is_read_only();
        let failed = Arc::new(AtomicBool::new(false));
        let stage = Arc::new(SqliteStage {
            window: Arc::clone(&window),
            arenas,
            host_ps,
            block_size,
            read_only,
            failed: Arc::clone(&failed),
            state_table: Arc::clone(&state_table),
            inner: Mutex::default(),
        });
        cell.attach_custom_window(stage.clone())
            .map_err(Error::new)
            .context("attaching SQLite DAX window")?;
        let initial_committed_end = attached.size.next_multiple_of(host_ps).min(window_len);
        Ok(Arc::new(Self {
            client: cell,
            window,
            stage,
            state_table,
            host_ps,
            block_size,
            read_only,
            size: AtomicU64::new(attached.size),
            committed_size: AtomicU64::new(attached.size),
            has_dirty: AtomicBool::new(false),
            failed,
            fetched: AtomicU64::new(0),
            fault_lock: Mutex::new(()),
            write_state: Mutex::new(WriteState {
                dirty_pages: Vec::new(),
                runs_scratch: Vec::new(),
                size_dirty: false,
                anon_mapped_to: initial_committed_end,
                truncated_below: None,
                daemon_committed_size: attached.size,
            }),
        }))
    }

    #[inline]
    pub(crate) fn block_size(&self) -> u64 {
        self.block_size
    }

    #[inline]
    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[inline]
    pub(crate) fn is_mapped(&self) -> bool {
        true
    }

    #[inline]
    pub(crate) fn fetched(&self) -> u64 {
        self.fetched.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire) || self.client.daemon_lost()
    }

    #[inline]
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.is_failed() {
            bail!(Failed("the window's backing daemon was lost".to_owned()));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn size(&self) -> Result<u64, Error> {
        self.check()?;
        Ok(self.size.load(Ordering::Acquire))
    }

    #[inline]
    fn all_mapped(&self, offset: u64, end: u64) -> bool {
        let first = (offset / self.block_size) as usize;
        let last = end.div_ceil(self.block_size) as usize;
        let slice = self.state_table.as_slice();
        if last > slice.len() {
            return false;
        }
        let mut pfn = first;
        while pfn < last {
            if slice[pfn].load(Ordering::Acquire) == 0 {
                return false;
            }
            pfn += 1;
        }
        true
    }

    fn mark_host_pages_clean(&self, start: u64, end: u64) {
        let first = (start / self.block_size) as usize;
        let last = (end / self.block_size) as usize;
        let slice = self.state_table.as_slice();
        for pfn in first..last.min(slice.len()) {
            // Preserve `2` (dirty) if a concurrent writer marked a sibling sub-page dirty.
            let _ = slice[pfn].compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// Demand-faults any unmapped host pages in `offset..end`, coalescing daemon `BLOCK_FAULT`
    /// requests in `FAULT_CHUNK_BYTES` spans.
    fn fault_range(&self, offset: u64, end: u64) -> Result<(), Error> {
        let _guard = self.fault_lock.lock().unwrap();
        self.fault_range_locked(offset, end)
    }

    /// Demand-faults any unmapped host pages in `offset..end` while the caller already holds
    /// `self.fault_lock`.
    fn fault_range_locked(&self, offset: u64, end: u64) -> Result<(), Error> {
        self.check()?;
        if self.all_mapped(offset, end) {
            return Ok(());
        }
        let hp_start = (offset / self.host_ps) * self.host_ps;
        let hp_end = end.next_multiple_of(self.host_ps).min(self.window.len);
        let committed_end = self
            .committed_size
            .load(Ordering::Acquire)
            .next_multiple_of(self.host_ps)
            .min(self.window.len);
        let unit = cladefs::pages::page_size().min(self.block_size);
        let units_per_hp = (self.host_ps / unit) as usize;
        let mut fallback_buf = Vec::new();

        let mut hp = hp_start;
        while hp < hp_end {
            if self.all_mapped(hp, hp + self.host_ps) {
                hp += self.host_ps;
                continue;
            }
            if hp >= committed_end {
                let anon_end = hp_end;
                self.stage.map_anon_range(hp, anon_end - hp)?;
                self.mark_host_pages_clean(hp, anon_end);
                break;
            }
            // Coalesce a contiguous unmapped span inside `[hp .. committed_end]` up to
            // `FAULT_CHUNK_BYTES`.
            let chunk_limit = (hp + FAULT_CHUNK_BYTES).min(committed_end);
            let mut span_end = hp + self.host_ps;
            while span_end < chunk_limit && !self.all_mapped(span_end, span_end + self.host_ps) {
                span_end += self.host_ps;
            }
            let zero_mask = self
                .client
                .block_fault(hp, span_end - hp)
                .map_err(Error::new)
                .with_context(|| format!("faulting SQLite pages {hp:#x}..{span_end:#x}"))?;
            let mut p = hp;
            let mut hp_idx = 0usize;
            while p < span_end {
                if !self.all_mapped(p, p + self.host_ps) {
                    let first_unit = hp_idx * units_per_hp;
                    let all_zero = (first_unit..first_unit + units_per_hp).all(|u| {
                        zero_mask.get(u / 8).is_some_and(|&byte| (byte & (1u8 << (u % 8))) != 0)
                    });
                    if all_zero {
                        self.stage.map_anon_range(p, self.host_ps)?;
                    } else if !self.stage.is_mapped_in_stage(p) {
                        fallback_buf.resize(self.host_ps as usize, 0);
                        let n = self
                            .client
                            .block_read(p, &mut fallback_buf)
                            .map_err(Error::new)
                            .with_context(|| format!("reading SQLite fallback page {p:#x}"))?;
                        fallback_buf[n..].fill(0);
                        self.stage.map_copy_page(p, &fallback_buf)?;
                    }
                    self.mark_host_pages_clean(p, p + self.host_ps);
                }
                p += self.host_ps;
                hp_idx += 1;
            }
            hp = span_end;
        }
        Ok(())
    }

    /// Reads up to `len` bytes at `offset` directly into `dst` without pre-zeroing `dst`.
    ///
    /// # Safety
    /// `dst` must be valid for writes of `len` bytes and not alias `self.window`.
    pub(crate) unsafe fn read_raw(
        &self,
        offset: u64,
        dst: *mut u8,
        len: usize,
    ) -> Result<usize, Error> {
        self.check()?;
        let size = self.size.load(Ordering::Acquire);
        let end = offset.saturating_add(len as u64).min(size).max(offset);
        let total = (end - offset) as usize;
        if total == 0 {
            return Ok(0);
        }
        if !self.all_mapped(offset, end) {
            self.fault_range(offset, end)?;
        }
        // SAFETY: `offset..end` is verified mapped and readable in `WindowMem` (pages never return
        // to `PROT_NONE` before `WindowMem::drop`), and `dst` holds `len >= total` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.window.base.as_ptr().add(offset as usize),
                dst,
                total,
            );
        }
        Ok(total)
    }

    /// Returns a direct pointer into the mapped DAX window for SQLite's `xFetch` (mmap reads).
    #[inline]
    pub(crate) fn fetch(&self, offset: u64, len: u64) -> Result<Option<*const u8>, Error> {
        self.check()?;
        if len == 0 {
            return Ok(None);
        }
        let size = self.size.load(Ordering::Acquire);
        let Some(end) = offset.checked_add(len) else {
            return Ok(None);
        };
        if end > size || end > self.window.len {
            return Ok(None);
        }
        if !self.all_mapped(offset, end) {
            self.fault_range(offset, end)?;
        }
        self.fetched.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `offset..end` is within `self.window` and verified mapped readable for the
        // lifetime of `WindowMem`.
        Ok(Some(unsafe { self.window.base.as_ptr().add(offset as usize) }))
    }

    /// No-op: mapped window pages stay readable for the lifetime of [`DaemonBlock`].
    #[inline]
    pub(crate) fn unfetch(&self) {}

    pub(crate) fn write(&self, offset: u64, data: &[u8]) -> Result<(), Error> {
        ensure!(!self.read_only, crate::ReadOnly);
        self.check()?;
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&end| end <= self.window.len)
            .with_context(|| {
                format!(
                    "SQLite write {} bytes at {offset:#x} exceeds window {}",
                    data.len(),
                    self.window.len
                )
            })?;

        let mut ws = self.write_state.lock().unwrap();
        if !self.all_mapped(offset, end) {
            let committed_end = self
                .committed_size
                .load(Ordering::Acquire)
                .next_multiple_of(self.host_ps)
                .min(self.window.len);
            let hp_start = (offset / self.host_ps) * self.host_ps;
            let hp_end = end.next_multiple_of(self.host_ps).min(self.window.len);
            let mut hp = hp_start;
            while hp < hp_end {
                if !self.all_mapped(hp, hp + self.host_ps) {
                    let full_overwrite = offset <= hp && end >= hp + self.host_ps;
                    if hp >= committed_end {
                        // Growing past committed EOF: map a 2 MiB anonymous chunk once so bulk
                        // loads do not pay a per-page `mmap` syscall.
                        let grow_end = hp_end
                            .max(ws.anon_mapped_to.max(hp).saturating_add(ANON_GROW_CHUNK_BYTES))
                            .min(self.window.len);
                        let map_start = hp.max(committed_end);
                        if grow_end > map_start {
                            self.stage.map_anon_range(map_start, grow_end - map_start)?;
                            self.mark_host_pages_clean(map_start, grow_end);
                            ws.anon_mapped_to = ws.anon_mapped_to.max(grow_end);
                        }
                    } else if full_overwrite {
                        self.stage.map_anon_range(hp, self.host_ps)?;
                        self.mark_host_pages_clean(hp, hp + self.host_ps);
                    } else {
                        self.fault_range(hp, hp + self.host_ps)?;
                    }
                }
                hp += self.host_ps;
            }
        }

        self.stage.mark_private_range(offset, end)?;

        // SAFETY: `offset..end` is verified mapped RW and privatized in `SqliteStage` (removed
        // from `inner.backed` and inserted into `inner.private` with COW broken), and `data` is a
        // separate SQLite caller buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.window.base.as_ptr().add(offset as usize),
                data.len(),
            );
        }

        let first_pfn = (offset / self.block_size) as usize;
        let last_pfn = end.div_ceil(self.block_size) as usize;
        let slice = self.state_table.as_slice();
        for pfn in first_pfn..last_pfn {
            if slice[pfn].load(Ordering::Relaxed) != 2 {
                slice[pfn].store(2, Ordering::Release);
                ws.dirty_pages.push(pfn as u64);
            }
        }
        let cur_size = self.size.load(Ordering::Acquire);
        if end > cur_size {
            self.size.store(end, Ordering::Release);
            ws.size_dirty = true;
        }
        self.has_dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn truncate(&self, new_size: u64) -> Result<(), Error> {
        ensure!(!self.read_only, crate::ReadOnly);
        self.check()?;
        ensure!(
            new_size <= self.window.len,
            "SQLite truncate to {new_size} exceeds window {}",
            self.window.len
        );
        let mut ws = self.write_state.lock().unwrap();
        let old_size = self.size.load(Ordering::Acquire);
        if new_size == old_size {
            return Ok(());
        }
        let _fault = (new_size < old_size).then(|| self.fault_lock.lock().unwrap());
        if new_size < old_size {
            let committed = self.committed_size.load(Ordering::Acquire);
            // If shrinking into the middle of a host page that is still unmapped and covered by
            // `committed_size`, fault that tail host page BEFORE clamping `committed_size` so
            // bytes before `new_size` are preserved while `new_size..` is privatized and zeroed
            // (and never later re-faulted from pre-truncate daemon state on sub-block or
            // sub-host-page truncates; board 19196).
            if !new_size.is_multiple_of(self.host_ps) {
                let tail_hp = (new_size / self.host_ps) * self.host_ps;
                let tail_end = (tail_hp + self.host_ps).min(self.window.len);
                if tail_hp < committed && !self.all_mapped(tail_hp, tail_end) {
                    self.fault_range_locked(tail_hp, tail_end)?;
                }
            }
            // Privatize every mapped host page in `new_size..old_size` before zeroing `WindowMem`
            // (lock order: `write_state -> fault_lock -> stage.inner`), so a subsequent
            // `STAGE_REMAP(Private::Keep)` never restores stale arena bytes over zeroed pages.
            self.stage.mark_private_range(new_size, old_size)?;
            // Zero any already-mapped bytes in `new_size..old_size` so a subsequent growth reads
            // zeros rather than stale pre-truncate data.
            let bs = self.block_size;
            let first_pfn = (new_size / bs) as usize;
            let last_pfn = old_size.div_ceil(bs) as usize;
            let slice = self.state_table.as_slice();
            for pfn in first_pfn..last_pfn.min(slice.len()) {
                let state = slice[pfn].load(Ordering::Acquire);
                if state != 0 {
                    let page_start = (pfn as u64) * bs;
                    let zero_start = page_start.max(new_size);
                    let zero_end = (page_start + bs).min(old_size);
                    if zero_end > zero_start {
                        // SAFETY: `pfn` is mapped RW and privatized inside `WindowMem`.
                        unsafe {
                            std::ptr::write_bytes(
                                self.window.base.as_ptr().add(zero_start as usize),
                                0,
                                (zero_end - zero_start) as usize,
                            );
                        }
                    }
                    if page_start >= new_size && state == 2 {
                        slice[pfn].store(1, Ordering::Release);
                    }
                }
            }
            let keep_blocks = new_size.div_ceil(bs);
            ws.dirty_pages.retain(|&pfn| pfn < keep_blocks);
            if !new_size.is_multiple_of(bs) {
                let tail_pfn = (new_size / bs) as usize;
                if slice[tail_pfn].load(Ordering::Acquire) == 1 {
                    slice[tail_pfn].store(2, Ordering::Release);
                    ws.dirty_pages.push(tail_pfn as u64);
                }
            }
            // Clamp `committed_size` down to `new_size` so subsequent `fault_range`/`write` past
            // `new_size` maps anonymous zeros instead of faulting pre-truncate daemon blocks, and
            // record the low-water mark so `sync()` discards those blocks on the daemon if the
            // file grows before `sync()` (board 19196).
            if new_size < committed {
                self.committed_size.store(new_size, Ordering::Release);
            }
            ws.truncated_below =
                Some(ws.truncated_below.map_or(new_size, |prev| prev.min(new_size)));
        }
        self.size.store(new_size, Ordering::Release);
        drop(_fault);
        ws.size_dirty = true;
        self.has_dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn sync(&self) -> Result<(), Error> {
        ensure!(!self.read_only, crate::ReadOnly);
        if !self.has_dirty.load(Ordering::Acquire) {
            return self.check();
        }
        self.check()?;
        let mut ws = self.write_state.lock().unwrap();
        if ws.dirty_pages.is_empty() && !ws.size_dirty && ws.truncated_below.is_none() {
            self.has_dirty.store(false, Ordering::Release);
            return Ok(());
        }
        let cur_size = self.size.load(Ordering::Acquire);
        let bs = self.block_size;
        if ws.dirty_pages.len() > 1 {
            ws.dirty_pages.sort_unstable();
            ws.dirty_pages.dedup();
        }

        // Coalesce sorted dirty blocks into contiguous `BlockRun`s using `runs_scratch` (zero
        // allocations on steady-state commits).
        let mut total_bytes = 0u64;
        let WriteState {
            dirty_pages,
            runs_scratch,
            size_dirty,
            truncated_below,
            daemon_committed_size,
            ..
        } = &mut *ws;
        runs_scratch.clear();
        for &pfn in dirty_pages.iter() {
            let start = pfn * bs;
            if start >= cur_size {
                continue;
            }
            let len = bs.min(cur_size - start);
            total_bytes += len;
            match runs_scratch.last_mut() {
                Some(last) if last.offset + last.len == start => last.len += len,
                _ => runs_scratch.push(BlockRun { offset: start, len }),
            }
        }

        // If an intermediate `truncate` shrunk below the daemon's last committed size and the file
        // subsequently grew above that low-water mark before `sync()`, discard the truncated whole
        // blocks ahead of `BLOCK_COMMIT`. `cladefsd`'s `apply_and_flush_batch` applies
        // `pending_discards` before `runs` and `resize` in the same atomic batch, so newly written
        // runs overwrite discarded blocks while unrewritten blocks become zeros (board 19196).
        // Any partial leading block containing `low` was faulted, zeroed, and marked dirty during
        // `truncate`, so `runs` rewrites it with its truncated tail zeroed.
        if let Some(low) = *truncated_below
            && low < *daemon_committed_size
            && cur_size > low
        {
            let discard_start = low.next_multiple_of(bs);
            let discard_end = (*daemon_committed_size).next_multiple_of(bs).min(self.window.len);
            if discard_end > discard_start
                && let Err(errno) =
                    self.client.block_discard(discard_start, discard_end - discard_start)
            {
                if errno != Errno::ENOSPC || self.client.daemon_lost() {
                    self.failed.store(true, Ordering::Release);
                }
                return Err(Error::new(errno).context("discarding truncated SQLite blocks"));
            }
        }

        // Fast path: single-chunk commit (`<= 4 MiB` and `<= MAX_COMMIT_RUNS`, 99.9% of commits).
        if total_bytes <= MAX_COMMIT_CHUNK_BYTES && runs_scratch.len() <= MAX_COMMIT_RUNS {
            let mut slices: Vec<VolatileSlice<'_>> = Vec::with_capacity(runs_scratch.len());
            for run in runs_scratch.iter() {
                // SAFETY: Every dirty run lies within mapped `WindowMem` (`ws` serializes writers
                // and mapped pages never return to `PROT_NONE` before `WindowMem::drop`).
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        self.window.base.as_ptr().add(run.offset as usize),
                        run.len as usize,
                    )
                };
                slices.push(VolatileSlice::from(slice));
            }
            let resize = (*size_dirty).then_some(cur_size);
            if let Err(errno) =
                self.client.block_commit(runs_scratch, &slices, resize, false, false, false)
            {
                if errno != Errno::ENOSPC || self.client.daemon_lost() {
                    self.failed.store(true, Ordering::Release);
                }
                return Err(Error::new(errno).context("committing SQLite block image"));
            }
        } else {
            // Partition multi-MiB commits (e.g. bulk load) into chunks streamed via
            // `BLOCK_COMMIT_MORE`.
            let mut chunks: Vec<Vec<BlockRun>> = Vec::new();
            let mut current: Vec<BlockRun> = Vec::new();
            let mut current_bytes = 0u64;
            for &(mut run) in runs_scratch.iter() {
                while run.len > 0 {
                    if current.len() >= MAX_COMMIT_RUNS || current_bytes >= MAX_COMMIT_CHUNK_BYTES {
                        chunks.push(std::mem::take(&mut current));
                        current_bytes = 0;
                    }
                    let take = run.len.min(MAX_COMMIT_CHUNK_BYTES - current_bytes);
                    current.push(BlockRun { offset: run.offset, len: take });
                    current_bytes += take;
                    run.offset += take;
                    run.len -= take;
                }
            }
            if !current.is_empty() || chunks.is_empty() {
                chunks.push(current);
            }

            let num_chunks = chunks.len();
            let mut slices: Vec<VolatileSlice<'_>> = Vec::new();
            for (idx, chunk_runs) in chunks.into_iter().enumerate() {
                let is_last = idx + 1 == num_chunks;
                slices.clear();
                slices.reserve(chunk_runs.len());
                for run in &chunk_runs {
                    // SAFETY: Every dirty run lies within mapped `WindowMem`.
                    let slice = unsafe {
                        std::slice::from_raw_parts(
                            self.window.base.as_ptr().add(run.offset as usize),
                            run.len as usize,
                        )
                    };
                    slices.push(VolatileSlice::from(slice));
                }
                let resize = (is_last && *size_dirty).then_some(cur_size);
                if let Err(errno) =
                    self.client.block_commit(&chunk_runs, &slices, resize, false, false, !is_last)
                {
                    if errno != Errno::ENOSPC || self.client.daemon_lost() {
                        self.failed.store(true, Ordering::Release);
                    }
                    return Err(Error::new(errno).context("committing SQLite block image"));
                }
            }
        }

        let slice = self.state_table.as_slice();
        for &pfn in &ws.dirty_pages {
            slice[pfn as usize].store(1, Ordering::Release);
        }
        ws.dirty_pages.clear();
        ws.size_dirty = false;
        ws.truncated_below = None;
        ws.daemon_committed_size = cur_size;
        self.has_dirty.store(false, Ordering::Release);
        self.committed_size.store(cur_size, Ordering::Release);
        Ok(())
    }

    pub(crate) fn close(&self) -> Result<(), Error> {
        if self.read_only {
            return Ok(());
        }
        self.sync()?;
        // Wait for bucket upload matching `BlockDevice::close` -> `DaemonDevice::close`.
        self.client.commit(None).map_err(Error::new).context("uploading SQLite cell on close")
    }
}

impl Drop for DaemonBlock {
    fn drop(&mut self) {
        // Detach the custom stage before releasing `self.client` so no receiver-thread stage
        // callback can run during teardown. Best-effort on already-closed daemon connections.
        let _ = self.client.detach_custom_window();
    }
}

/// The database on the cell at `cell_dir` that the daemon listening at `socket` serves, made with
/// `capacity` bytes if it doesn't exist, its file mapped into a writable DAX window of `window`
/// bytes of this process's address space.
pub fn open(
    socket: &Path,
    cell_dir: &Path,
    capacity: u64,
    window: u64,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let opened = cladefs::DaemonConnection::connect(socket)
        .and_then(|daemon| daemon.open_sqlite(cell_dir, capacity));
    let cell = opened.map_err(Error::new).with_context(|| {
        format!("opening {} on the daemon at {}", cell_dir.display(), socket.display())
    })?;
    over(Arc::new(cell), window, options)
}

/// The database on `cell`, a SQLite cell already open on the daemon, mapped into a writable DAX
/// window of `window` bytes backed by `cladefsd`'s daemon-managed block image.
pub fn over(cell: Arc<CellClient>, window: u64, _options: Options) -> Result<Arc<Database>, Error> {
    let block = u64::from(cladefs::Storage::BLOCK_SIZE);
    cladefs::pages::window_fits_host(block, cladefs::pages::page_size())
        .map_err(Error::new)
        .context(
            "a SQLite cell's database reads the daemon's pages in a window, which none maps",
        )?;
    let daemon_block = DaemonBlock::open(cell, window)?;
    Ok(Database::from_daemon(daemon_block))
}

/// The database on the existing SQLite cell `cell` (or immutable `version`, strictly read-only)
/// that the daemon listening at `socket` serves, mapped as [`open`] maps it, into a window as large
/// as the cell's capacity; and its opening, told if the daemon goes. A cell of another kind is
/// refused (`EINVAL`).
fn open_cell(
    socket: &Path,
    cell: CellId,
    version: Option<u64>,
    options: Options,
    journals: Option<Arc<FastJournalTracker>>,
) -> Result<(Opened, Arc<Database>), Error> {
    let opened = cladefs::DaemonConnection::connect(socket).and_then(|daemon| match version {
        Some(version) => daemon.open_sqlite_version(cell, version),
        None => daemon.open_sqlite_cell(cell),
    });
    let client = opened.map_err(Error::new).with_context(|| match version {
        Some(version) => {
            format!("opening SQLite cell {cell}@{version} read-only on {}", socket.display())
        }
        None => format!("opening SQLite cell {cell} on the daemon at {}", socket.display()),
    })?;
    let lost = Arc::new(AtomicBool::new(false));
    let told = lost.clone();
    client.on_daemon_lost(move || told.store(true, Ordering::Release));
    let window = client.capacity().next_multiple_of(cladefs::pages::page_size());
    let database = over(Arc::new(client), window, options)?;
    if let Some(tracker) = journals {
        database.set_journal_tracker(tracker);
    }
    Ok((Opened { database: Arc::downgrade(&database), lost }, database))
}

/// The databases on SQLite cells the daemon serves, as one VFS serves them ([`Databases`], board
/// 16879), each by a name granted for it ([`Cells::grant`]): the cell, and the socket of the daemon
/// its tenant's processes connect to, are the grant's, never the SQL's.
pub struct Cells {
    options: Options,
    grants: Mutex<Grants>,
    cells: Mutex<HashMap<String, Arc<Slot>>>,
    journals: Arc<FastJournalTracker>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Grant {
    socket: PathBuf,
    cell: CellId,
    version: Option<u64>,
}

#[derive(Default)]
struct Grants {
    by_name: HashMap<String, Grant>,
    names: HashMap<Grant, String>,
}

#[derive(Default)]
struct Slot(Mutex<Opened>);

#[derive(Default)]
struct Opened {
    database: Weak<Database>,
    lost: Arc<AtomicBool>,
}

impl Opened {
    fn live(&self) -> Option<Arc<Database>> {
        let lost = self.lost.load(Ordering::Acquire);
        self.database.upgrade().filter(|_| !lost)
    }
}

fn random_name() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    let mut filled = 0;
    while filled < bytes.len() {
        let rest = &mut bytes[filled..];
        // SAFETY: `rest` is `rest.len()` writable bytes.
        let got = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if got < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(Error::new(error).context("drawing a name's random bits"));
            }
            continue;
        }
        filled += usize::try_from(got).expect("a count of bytes got, not negative");
    }
    let (high, low) = bytes.split_at(8);
    let id = |half: &[u8]| u64::from_le_bytes(half.try_into().expect("eight bytes"));
    Ok(format!("{}{}", base32_id::Padded(id(high)), base32_id::Padded(id(low))))
}

impl Cells {
    /// The cells' databases, opened with `options`.
    pub fn new(options: Options) -> Self {
        Self {
            options,
            grants: Mutex::default(),
            cells: Mutex::default(),
            journals: Arc::default(),
        }
    }

    /// The name the database on SQLite cell `cell`, which the daemon listening at `socket` serves,
    /// opens by from now on (`file:NAME?vfs=cladefs`).
    pub fn grant(&self, socket: &Path, cell: CellId) -> Result<String, Error> {
        self.grant_with(socket, cell, None)
    }

    /// Grants an uploaded immutable `version` of SQLite cell `cell` on the daemon at `socket` for
    /// strictly read-only opens without placing the cell.
    pub fn grant_read_only(
        &self,
        socket: &Path,
        cell: CellId,
        version: u64,
    ) -> Result<String, Error> {
        if version == 0 {
            anyhow::bail!("version must be non-zero");
        }
        self.grant_with(socket, cell, Some(version))
    }

    fn grant_with(
        &self,
        socket: &Path,
        cell: CellId,
        version: Option<u64>,
    ) -> Result<String, Error> {
        let grant = Grant { socket: socket.to_owned(), cell, version };
        let mut grants = self.grants.lock().unwrap();
        if let Some(name) = grants.names.get(&grant) {
            return Ok(name.clone());
        }
        let name = random_name()?;
        grants.by_name.insert(name.clone(), grant.clone());
        grants.names.insert(grant, name.clone());
        Ok(name)
    }

    /// No longer opens a database by `name`, a name [`Cells::grant`] gave: whether it had. The
    /// connections that have it open keep it.
    pub fn revoke(&self, name: &str) -> bool {
        let mut grants = self.grants.lock().unwrap();
        let Some(grant) = grants.by_name.remove(name) else { return false };
        grants.names.remove(&grant);
        true
    }

    fn slot(&self, name: &str) -> Arc<Slot> {
        self.cells.lock().unwrap().entry(name.to_owned()).or_default().clone()
    }

    fn forget(&self, name: &str, slot: Arc<Slot>) {
        let mut cells = self.cells.lock().unwrap();
        if Arc::strong_count(&slot) == 2 && slot.0.lock().unwrap().database.strong_count() == 0 {
            cells.remove(name);
        }
    }

    fn open_in(&self, slot: &Slot, name: &str) -> Result<Arc<Database>, Error> {
        let mut opened = slot.0.lock().unwrap();
        let database = match opened.live() {
            Some(database) => database,
            None => {
                let granted = self.grants.lock().unwrap().by_name.get(name).cloned();
                let Grant { socket, cell, version } = granted.ok_or(NotGranted)?;
                let (opening, database) =
                    open_cell(&socket, cell, version, self.options, Some(self.journals.clone()))?;
                *opened = opening;
                database
            }
        };
        database.open_database(name)?;
        Ok(database)
    }
}

/// The error of opening a database by a name [`Cells::grant`] did not give, or took back.
#[derive(Debug, thiserror::Error)]
#[error(
    "no cell is granted by this name: a database of the VFS opens by a name its program granted"
)]
pub struct NotGranted;

fn name_of(file: &str) -> &str {
    file.split_once('-').map_or(file, |(name, _)| name)
}

impl Databases for Cells {
    fn open(&self, name: &str) -> Result<Arc<Database>, Error> {
        if name_of(name) != name || !self.grants.lock().unwrap().by_name.contains_key(name) {
            return Err(NotGranted.into());
        }
        let slot = self.slot(name);
        let opened = self.open_in(&slot, name);
        self.forget(name, slot);
        opened
    }

    fn close(&self, database: Arc<Database>) -> Result<(), Error> {
        let name = database.name().expect("a database opened has its name");
        let slot = self.slot(&name);
        {
            let mut opened = slot.0.lock().unwrap();
            database.close_database();
            let current = opened.database.ptr_eq(&Arc::downgrade(&database));
            if database.opens() == 0 && current {
                *opened = Opened::default();
                drop(database);
            }
        }
        self.forget(&name, slot);
        Ok(())
    }

    fn find(&self, file: &str) -> Option<Arc<Database>> {
        let slot = self.cells.lock().unwrap().get(name_of(file))?.clone();
        slot.0.lock().unwrap().database.upgrade()
    }

    fn fast_journal_absent(&self, file: &str) -> bool {
        name_of(file) != file && self.journals.none_active()
    }
}

/// cladefs: a database on a new SQLite cell of `tenant`'s, of `capacity` bytes, on a disk of this
/// process's own daemon, open in its process with no VM-process wire (`cladefsd::embedded`, board
/// 13909).
pub fn create_embedded(
    daemon: &Arc<cladefs::cladefsd::Daemon>,
    tenant: u64,
    capacity: u64,
    options: Options,
) -> Result<(cladefs::CellId, Arc<Database>), Error> {
    use cladefs::cladefsd::embedded::Kind;
    let made = futures::executor::block_on(daemon.create_embedded(tenant, capacity, Kind::Sqlite));
    let cell = made.map_err(Error::new).context("making an embedded SQLite cell")?;
    let id = cell.id();
    Ok((id, over_embedded(cell, options)?))
}

/// cladefs: the database on the existing SQLite cell `cell`, kept on a disk of this process's own
/// daemon, open in its process as [`create_embedded`]'s is.
pub fn open_embedded(
    daemon: &Arc<cladefs::cladefsd::Daemon>,
    cell: cladefs::CellId,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let opened = futures::executor::block_on(daemon.open_embedded(cell));
    let opened = opened.map_err(Error::new).with_context(|| format!("opening cell {cell}"))?;
    over_embedded(opened, options)
}

fn over_embedded(
    cell: Arc<cladefs::cladefsd::embedded::EmbeddedCell>,
    options: Options,
) -> Result<Arc<Database>, Error> {
    let device = cell.device()?;
    drop(cell);
    Database::open(DeviceHolder::new(device), options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn start_test_daemon(dir: &Path, name: &str) -> (Arc<cladefs::cladefsd::Daemon>, PathBuf) {
        let host = cladefs::Host::new();
        let mut cfg = cladefs::config::Config::default();
        cfg.bucket.url = Some(format!("memory:///{name}"));
        cfg.daemon.token = Some(1);
        host.configure(&cfg).unwrap();
        let daemon = cladefs::cladefsd::Daemon::with_host(host);
        let socket = dir.join("cladefsd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let serving = Arc::clone(&daemon);
        std::thread::spawn(move || serving.serve(listener));
        (daemon, socket)
    }

    fn open_block(socket: &Path, cell_dir: &Path, capacity: u64, window: u64) -> Arc<DaemonBlock> {
        let cell = cladefs::DaemonConnection::connect(socket)
            .and_then(|daemon| daemon.open_sqlite(cell_dir, capacity))
            .unwrap();
        DaemonBlock::open(Arc::new(cell), window).unwrap()
    }

    fn read_page(block: &DaemonBlock, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        // SAFETY: `buf` is a freshly allocated writable buffer disjoint from `WindowMem`.
        let n = unsafe { block.read_raw(offset, buf.as_mut_ptr(), len) }.unwrap();
        assert_eq!(n, len);
        buf
    }

    /// Regression test (board 19195): `DaemonBlock::write` + async `sync` (which resets
    /// `state_table[pfn]` from `2` back to `1`) and `DaemonBlock::truncate` must move arena-backed
    /// host pages out of `SqliteStage::inner.backed` into `inner.private` before mutating
    /// `WindowMem`, so a subsequent `STAGE_REMAP(Private::Keep, [Anew::Map])` (as sent by
    /// `reclaim_dying_safely`) never overwrites written or zeroed bytes with stale arena pages.
    #[test]
    fn stage_remap_keep_preserves_written_and_truncated_pages() {
        let sock_dir = tempfile::tempdir().unwrap();
        let cell_root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let (_daemon, socket) =
            start_test_daemon(sock_dir.path(), "sqlite-stage-remap-privatization");
        let cell_dir = cell_root.path().join("cell");
        let host_ps = cladefs::pages::page_size();
        let ps = host_ps as usize;
        let capacity = 64 << 20;
        let window = 16 << 20;

        // 1. Populate 4 host pages on the daemon and close so they live in sealed arena extents.
        let p0_init = vec![0x11u8; ps];
        let p1_init = vec![0x22u8; ps];
        let p2_init = vec![0x33u8; ps];
        let p3_init = vec![0x44u8; ps];
        {
            let block = open_block(&socket, &cell_dir, capacity, window);
            block.write(0, &p0_init).unwrap();
            block.write(host_ps, &p1_init).unwrap();
            block.write(2 * host_ps, &p2_init).unwrap();
            block.write(3 * host_ps, &p3_init).unwrap();
            block.close().unwrap();
        }

        // 2. Reopen and fault all 4 pages via reads so every page is arena-backed (`inner.backed`).
        let block = open_block(&socket, &cell_dir, capacity, window);
        assert_eq!(read_page(&block, 0, ps), p0_init);
        assert_eq!(read_page(&block, host_ps, ps), p1_init);
        assert_eq!(read_page(&block, 2 * host_ps, ps), p2_init);
        assert_eq!(read_page(&block, 3 * host_ps, ps), p3_init);

        let (phys0, phys1, phys2, phys3) = {
            let inner = block.stage.inner.lock().unwrap();
            (
                *inner.backed.get(&0).expect("page 0 should be arena-backed after fault"),
                *inner.backed.get(&host_ps).expect("page 1 should be arena-backed after fault"),
                *inner
                    .backed
                    .get(&(2 * host_ps))
                    .expect("page 2 should be arena-backed after fault"),
                *inner
                    .backed
                    .get(&(3 * host_ps))
                    .expect("page 3 should be arena-backed after fault"),
            )
        };

        // 3. Case A: full write + async `sync()` (resets state_table 2 -> 1), then
        // `STAGE_REMAP(Private::Keep, [Anew::Map { phys0 }])` must NOT revert page 0.
        let p0_new = vec![0xAAu8; ps];
        block.write(0, &p0_new).unwrap();
        let p0_privatized_on_write = {
            let inner = block.stage.inner.lock().unwrap();
            inner.private.contains(&0) && !inner.backed.contains_key(&0)
        };
        block.sync().unwrap();
        block
            .stage
            .remap(0, host_ps, Private::Keep, &[Anew::Map { offset: 0, phys: phys0, len: host_ps }])
            .unwrap();
        assert_eq!(
            read_page(&block, 0, ps),
            p0_new,
            "STAGE_REMAP(Private::Keep) clobbered written+synced page 0 with stale arena bytes"
        );
        assert!(
            p0_privatized_on_write,
            "page 0 must move from backed to private immediately on write"
        );
        // Verify xFetch pointer also sees the preserved bytes.
        let fetched = block.fetch(0, host_ps).unwrap().expect("page 0 fetch");
        // SAFETY: `fetched` points to `ps` live readable bytes in `WindowMem`.
        let fetched_slice = unsafe { std::slice::from_raw_parts(fetched, ps) };
        assert_eq!(fetched_slice, p0_new.as_slice());

        // 4. Case B: partial sub-page write + sync + `STAGE_REMAP(Private::Keep)` preserves both
        // the newly written slice and untouched sibling bytes.
        let patch = vec![0xBBu8; 128];
        block.write(host_ps + 64, &patch).unwrap();
        block.sync().unwrap();
        block
            .stage
            .remap(
                host_ps,
                host_ps,
                Private::Keep,
                &[Anew::Map { offset: host_ps, phys: phys1, len: host_ps }],
            )
            .unwrap();
        let mut p1_expected = p1_init.clone();
        p1_expected[64..64 + 128].copy_from_slice(&patch);
        assert_eq!(
            read_page(&block, host_ps, ps),
            p1_expected,
            "STAGE_REMAP(Private::Keep) clobbered partially written page 1"
        );

        // 5. Case C: `truncate` zeroes mapped page 2 and page 3, then
        // `STAGE_REMAP(Private::Keep, [Anew::Map { phys2/phys3 }])` must NOT restore pre-truncate
        // bytes. First verify unmodified clean page 3 stays arena-backed and accepts a compaction
        // remap before shrinking past it.
        block
            .stage
            .remap(
                3 * host_ps,
                host_ps,
                Private::Keep,
                &[Anew::Map { offset: 3 * host_ps, phys: phys0, len: host_ps }],
            )
            .unwrap();
        let p3_still_backed = {
            let inner = block.stage.inner.lock().unwrap();
            inner.backed.get(&(3 * host_ps)) == Some(&phys0)
                && !inner.private.contains(&(3 * host_ps))
        };
        assert!(
            p3_still_backed,
            "unmodified clean page 3 should stay arena-backed and accept compaction remap"
        );
        assert_eq!(read_page(&block, 3 * host_ps, ps), p0_init);
        // Restore page 3 mapping before truncate check.
        block
            .stage
            .remap(
                3 * host_ps,
                host_ps,
                Private::Keep,
                &[Anew::Map { offset: 3 * host_ps, phys: phys3, len: host_ps }],
            )
            .unwrap();

        // Now shrink from 4 pages down to `2 * host_ps + 1024` (partial-page truncate on
        // arena-backed page 2, full-page truncate on arena-backed page 3), sync so page 2's
        // `state_table` resets `2 -> 1`, then deliver `STAGE_REMAP(Private::Keep)`.
        let partial_keep = 1024usize;
        block.truncate(2 * host_ps + partial_keep as u64).unwrap();
        let truncated_privatized = {
            let inner = block.stage.inner.lock().unwrap();
            inner.private.contains(&(2 * host_ps))
                && !inner.backed.contains_key(&(2 * host_ps))
                && inner.private.contains(&(3 * host_ps))
                && !inner.backed.contains_key(&(3 * host_ps))
        };
        block.sync().unwrap();
        block
            .stage
            .remap(
                2 * host_ps,
                2 * host_ps,
                Private::Keep,
                &[
                    Anew::Map { offset: 2 * host_ps, phys: phys2, len: host_ps },
                    Anew::Map { offset: 3 * host_ps, phys: phys3, len: host_ps },
                ],
            )
            .unwrap();
        // Grow size back to 4 pages via write at the end of page 3; page 2's truncated tail and
        // page 3's unwritten prefix must still read zeros!
        block.write(4 * host_ps - 8, &[0xCCu8; 8]).unwrap();
        let mut p2_expected = vec![0u8; ps];
        p2_expected[..partial_keep].fill(0x33);
        assert_eq!(
            read_page(&block, 2 * host_ps, ps),
            p2_expected,
            "STAGE_REMAP(Private::Keep) restored stale arena bytes over partially truncated page 2"
        );
        let mut p3_expected = vec![0u8; ps];
        p3_expected[ps - 8..].fill(0xCC);
        assert_eq!(
            read_page(&block, 3 * host_ps, ps),
            p3_expected,
            "STAGE_REMAP(Private::Keep) restored stale arena bytes over truncated page 3"
        );
        assert!(truncated_privatized, "truncated pages 2 and 3 must move from backed to private");

        // 6. Case E: cold unmapped tail pages truncated away must NOT be inserted into `private`.
        let cold_page = 6 * host_ps;
        block.truncate(7 * host_ps).unwrap();
        assert!(!block.stage.is_mapped_in_stage(cold_page));
        block.truncate(4 * host_ps).unwrap();
        assert!(
            !block.stage.is_mapped_in_stage(cold_page),
            "unmapped PROT_NONE page must not enter private on truncate"
        );

        block.close().unwrap();
    }
}
