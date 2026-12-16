// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side `FIEMAP` direct-read bypass for `cladefs-gofer`.
//!
//! Caches XFS physical extent maps (`FS_IOC_FIEMAP`) per `(dev_major, dev_minor, ino)` in
//! `cladefs-gofer` and satisfies `MID_PREAD` directly out of [`DaxHostReader`] (the host-mapped
//! `ExternalDaxDisk` window) in parallel across all host CPUs — completely bypassing `AF_VSOCK`
//! and single-vCPU Wasm64 V8 execution on the read path while keeping XFS as the single source of
//! truth for all metadata, allocation, writes, and `fsync`.
//!
//! Coherency invariants:
//! - Every regular-file inode tracked in the session gets a per-inode `io_lock: RwLock<()>`.
//! - Host `PRead` holds `io_lock.read()` across `FIEMAP` check/fetch and `DaxHostReader` copy.
//! - Mutating RPCs (`MID_PWRITE`, `MID_SET_STAT` with `STATX_SIZE`, `MID_FALLOCATE`, `MID_OPEN_AT`
//!   with `O_TRUNC`) hold `io_lock.write()` across the guest RPC so reads and mutations on the same
//!   inode are strictly linearizable without blocking reads on other inodes.
//! - With XFS `reflink=1`, `FS_IOC_FIEMAP` reports `FIEMAP_EXTENT_SHARED` from the data fork and
//!   refcount btree, NOT XFS's in-memory speculative CoW fork (`ip->i_cowfp`). A write to an
//!   unshared extent can still remap its physical block if an earlier CoW write left speculative
//!   preallocation in `ip->i_cowfp` (either across an adjacent unshared block or after unlinking
//!   the reflink sibling; see Linux `xfs_find_trim_cow_extent`).
//! - Therefore, [`MountCowState`] (shared across all client connections for one mounted XFS
//!   instance) tracks `proven_unshared` inodes fail-closed (relying on LISAFS having no clone/remap
//!   RPC such as `FICLONE` or `copy_file_range`):
//!   - Inodes freshly created via `MID_OPEN_CREATE_AT` (always `O_CREAT | O_EXCL`) are immediately
//!     `proven_unshared`.
//!   - Pre-existing inodes whose first complete `FIEMAP` before any mutation since mount reports
//!     zero `FIEMAP_EXTENT_SHARED` extents are promoted to `proven_unshared` (their CoW fork is
//!     empty at mount and cannot be populated without a shared extent).
//!   - Only `MID_PWRITE` on a `proven_unshared` inode strictly inside existing allocated,
//!     non-unwritten, non-shared extents within `file_size` preserves the cached extent map; any
//!     write to an unproven/shared inode, or extending EOF or touching a hole/unwritten extent,
//!     invalidates the cached map (and marks unproven inodes as mutated so later `FIEMAP`s after a
//!     sibling unlink cannot falsely promote them).
//! - Any extent with non-bypassable Linux `FIEMAP_EXTENT_*` flags (`DELALLOC`, `UNKNOWN`,
//!   `ENCODED`, `DATA_ENCRYPTED`, `NOT_ALIGNED`, `DATA_INLINE`, `DATA_TAIL`) or files exceeding
//!   `MAX_CACHED_EXTENTS` cleanly fall back to guest `MID_PREAD`.

use crate::external_dax::DaxHostReader;
use crate::message_limit::NegotiatedLimit;
use crate::transport::RpcChannel;
use cladefs_lisafs_guest::wire::{
    CreateCommon, Cursor, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_MERGED, FIEMAP_EXTENT_SHARED,
    FIEMAP_EXTENT_UNWRITTEN, Fdid, FiemapExtentWire, FiemapReq, FiemapResp, Inode, MAX_BATCH_FDS,
    MAX_FIEMAP_EXTENTS, MID_CLOSE, MID_FALLOCATE, MID_INTERNAL_FIEMAP, MID_LINK_AT, MID_MOUNT,
    MID_OPEN_AT, MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_SET_STAT, MID_WALK, Mid, MountResp,
    STATX_SIZE, SetStatReq, Writer,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// Maximum extents cached for a single inode; more fragmented files fall back to guest `PRead`.
const MAX_CACHED_EXTENTS: usize = 2048;

/// Maximum total cached extents across all open inodes in one session (~4 MiB of `CachedExtent`
/// entries; board 17007). Beyond this cap, uncached files cleanly fall back to guest `PRead` until
/// open files close and release their cached extents.
const MAX_TOTAL_CACHED_EXTENTS: usize = 131_072;

/// Maximum inode keys tracked in [`MountCowState`]'s `proven_unshared` / `unproven_mutated` sets.
/// Exceeding either cap fails closed (disabling new in-place preservation promotions rather than
/// risking stale extent reads under XFS speculative CoW preallocation).
const MAX_TRACKED_COW_INODES: usize = 65_536;

/// Allowed `FIEMAP_EXTENT_*` flags for host-side direct-read bypass.
/// Any bit outside this mask (e.g. `DELALLOC`, `UNKNOWN`, `ENCODED`, `DATA_INLINE`, `NOT_ALIGNED`)
/// disables direct-read bypass for that file so XFS handles reads directly.
const ALLOWED_FIEMAP_FLAGS: u32 =
    FIEMAP_EXTENT_LAST | FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_MERGED | FIEMAP_EXTENT_SHARED;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct InodeKey {
    dev_major: u32,
    dev_minor: u32,
    ino: u64,
}

impl InodeKey {
    fn from_inode(inode: &Inode) -> Self {
        Self {
            dev_major: inode.stat.dev_major,
            dev_minor: inode.stat.dev_minor,
            ino: inode.stat.ino,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum FdKind {
    Control,
    Open { readable: bool },
}

#[derive(Clone)]
struct FdMeta {
    inode: InodeKey,
    slot: Arc<InodeSlot>,
    kind: FdKind,
    is_regular: bool,
}

#[derive(Clone, Copy, Debug)]
struct CachedExtent {
    logical: u64,
    physical: u64,
    length: u64,
    unwritten: bool,
    shared: bool,
}

impl CachedExtent {
    fn logical_end(&self) -> Option<u64> {
        self.logical.checked_add(self.length)
    }
}

#[derive(Debug)]
struct ExtentMap {
    file_size: u64,
    /// Sorted, non-overlapping extents covering `0..file_size`.
    extents: Vec<CachedExtent>,
}

impl ExtentMap {
    /// Returns `true` iff `[offset, offset + len)` lies strictly within `0..self.file_size` and
    /// every byte in the range is backed by allocated, non-unwritten, non-shared physical extents
    /// (so an in-place XFS `dax=always` overwrite modifies the exact same DAX pages without
    /// altering block mappings or EOF).
    fn is_inplace_mapped(&self, offset: u64, len: u64) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if end > self.file_size {
            return false;
        }
        if len == 0 {
            return true;
        }
        let mut cur = offset;
        let mut idx =
            self.extents.partition_point(|e| e.logical_end().is_some_and(|e_end| e_end <= cur));
        while cur < end {
            let Some(ext) = self.extents.get(idx) else {
                return false;
            };
            if ext.logical > cur || ext.unwritten || ext.shared {
                return false;
            }
            let Some(ext_end) = ext.logical_end() else {
                return false;
            };
            if ext_end <= cur {
                return false;
            }
            cur = ext_end.min(end);
            idx = idx.saturating_add(1);
        }
        true
    }
}

enum CacheState {
    Unloaded,
    Cached(ExtentMap),
    /// Global extent budget rejected this file's `needed`-extent map; do not re-fetch FIEMAP until
    /// `total_extents + needed <= MAX_TOTAL_CACHED_EXTENTS` (or the inode is mutated).
    BudgetRejected {
        needed: usize,
    },
    Unbypassable,
}

struct InodeSlot {
    /// Serializes mutations (`PWrite`, `SetStat(size)`, `FAllocate`) against concurrent host
    /// `PRead`s on this inode while allowing parallel readers across all `flipcall` channels.
    ///
    /// Lock ordering: NEVER acquired while holding `FiemapSessionState::table`.
    io_lock: RwLock<()>,
    cache: RwLock<CacheState>,
    total_extents: Arc<AtomicUsize>,
    /// True once this inode is proven unshared with an empty CoW fork for the remainder of the
    /// mount. Kept directly on open `InodeSlot`s so long-lived open files never lose in-place
    /// preservation when short-lived file creates rotate `MountCowState`'s bounded FIFO cache.
    proven_unshared: AtomicBool,
}

impl InodeSlot {
    fn new(total_extents: Arc<AtomicUsize>, proven_unshared: bool) -> Self {
        Self {
            io_lock: RwLock::new(()),
            cache: RwLock::new(CacheState::Unloaded),
            total_extents,
            proven_unshared: AtomicBool::new(proven_unshared),
        }
    }

    fn set_cache_state(&self, next: CacheState) {
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let CacheState::Cached(old) = std::mem::replace(&mut *cache, next) {
            self.total_extents.fetch_sub(old.extents.len(), Ordering::AcqRel);
        }
    }

    fn invalidate(&self) {
        self.set_cache_state(CacheState::Unloaded);
    }
}

impl Drop for InodeSlot {
    fn drop(&mut self) {
        let cache = self.cache.get_mut().unwrap_or_else(|e| e.into_inner());
        if let CacheState::Cached(old) = std::mem::replace(cache, CacheState::Unloaded) {
            self.total_extents.fetch_sub(old.extents.len(), Ordering::AcqRel);
        }
    }
}

struct InodeEntry {
    slot: Arc<InodeSlot>,
    ref_count: usize,
}

#[derive(Default)]
struct FiemapTable {
    fds: HashMap<Fdid, FdMeta>,
    inodes: HashMap<InodeKey, InodeEntry>,
}

/// Snapshot of host-side `FIEMAP` bypass counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FiemapStats {
    pub pread_bypass_hits: u64,
    pub pread_guest_fallbacks: u64,
    pub fiemap_fetches: u64,
    pub pwrite_inplace_preserved: u64,
    pub pwrite_invalidations: u64,
    pub cow_unproven_overflow: bool,
}

/// Mount-lifetime CoW-fork safety tracker shared across all client connections to one mounted XFS
/// instance (`GoferVm` / `VsockRpcBackend`).
///
/// With XFS `reflink=1`, `FS_IOC_FIEMAP` reflects only the data fork and refcount btree, not
/// XFS's in-memory speculative CoW fork (`ip->i_cowfp`). Once an inode with shared extents has
/// been written, XFS can keep preallocated CoW-fork blocks covering adjacent unshared offsets or
/// formerly-shared offsets after the sibling is unlinked; subsequent writes to those offsets remap
/// the data fork to new physical blocks even though `FIEMAP` reports no `FIEMAP_EXTENT_SHARED`.
///
/// Because XFS clears orphan CoW staging extents on mount and LISAFS exposes no clone/remap RPC
/// (`FICLONE`, `copy_file_range`), an inode is guaranteed to have an empty CoW fork and zero
/// shared extents for the remainder of the mount iff it was either:
/// 1. created during this mount via `MID_OPEN_CREATE_AT` (which always uses `O_CREAT | O_EXCL`),
///    or
/// 2. observed by a complete `FS_IOC_FIEMAP` with zero `FIEMAP_EXTENT_SHARED` extents before any
///    mutating RPC (`MID_PWRITE`, `MID_FALLOCATE`, `MID_SET_STAT(STATX_SIZE)`,
///    `MID_OPEN_AT(O_TRUNC)`) could have targeted it during this mount.
///
/// `proven_unshared` is bounded by `max_tracked` (default [`MAX_TRACKED_COW_INODES`]) with FIFO
/// eviction (evicting an entry is always safe and lets workloads with 100k+ file creates such as
/// `npm install` keep rotating newly created files without spilling into `unproven_mutated`), while
/// open `InodeSlot`s cache their own `proven_unshared` flag so long-lived open files never lose
/// in-place preservation. `unproven_mutated` is bounded by `max_tracked` and fails closed via
/// `unproven_overflow` on overflow.
///
/// Lock ordering: leaf lock — never acquires any other lock or performs I/O while held.
pub struct MountCowState {
    max_tracked: usize,
    inner: RwLock<MountCowInner>,
}

#[derive(Default)]
struct MountCowInner {
    proven_unshared: HashSet<InodeKey>,
    proven_order: VecDeque<InodeKey>,
    unproven_mutated: HashSet<InodeKey>,
    unproven_overflow: bool,
}

impl MountCowInner {
    fn insert_proven_fifo(&mut self, key: InodeKey, max_tracked: usize) {
        if max_tracked == 0 || self.proven_unshared.contains(&key) {
            return;
        }
        while self.proven_unshared.len() >= max_tracked {
            let Some(oldest) = self.proven_order.pop_front() else {
                self.proven_unshared.clear();
                break;
            };
            self.proven_unshared.remove(&oldest);
        }
        if self.proven_unshared.insert(key) {
            self.proven_order.push_back(key);
        }
    }

    fn remove_proven(&mut self, key: &InodeKey) {
        if self.proven_unshared.remove(key) {
            // Compact stale queue entries only when queue slack exceeds 2x live entries.
            if self.proven_order.len() > self.proven_unshared.len().saturating_mul(2).max(64) {
                self.proven_order.retain(|k| self.proven_unshared.contains(k));
            }
        }
    }
}

impl Default for MountCowState {
    fn default() -> Self {
        Self { max_tracked: MAX_TRACKED_COW_INODES, inner: RwLock::new(MountCowInner::default()) }
    }
}

impl MountCowState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    fn with_cap(max_tracked: usize) -> Arc<Self> {
        Arc::new(Self { max_tracked, inner: RwLock::new(MountCowInner::default()) })
    }

    fn is_proven_unshared(&self, key: InodeKey) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.proven_unshared.contains(&key)
    }

    fn has_unproven_overflow(&self) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.unproven_overflow
    }

    fn mark_freshly_created(&self, key: InodeKey) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.unproven_mutated.remove(&key);
        inner.insert_proven_fifo(key, self.max_tracked);
    }

    /// Updates CoW tracking from a complete `FIEMAP` scan and returns `true` iff `key` is now
    /// proven unshared with an empty CoW fork for the remainder of the mount.
    fn observe_complete_fiemap(&self, key: InodeKey, has_shared: bool) -> bool {
        if !has_shared {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if inner.proven_unshared.contains(&key) {
                return true;
            }
            if inner.unproven_overflow || inner.unproven_mutated.contains(&key) {
                return false;
            }
        }
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if has_shared {
            inner.remove_proven(&key);
            false
        } else if inner.proven_unshared.contains(&key) {
            true
        } else if !inner.unproven_overflow && !inner.unproven_mutated.contains(&key) {
            inner.insert_proven_fifo(key, self.max_tracked);
            true
        } else {
            false
        }
    }

    fn record_mutation_and_check_inplace_safe(&self, key: InodeKey) -> bool {
        {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if inner.proven_unshared.contains(&key) {
                return true;
            }
            if inner.unproven_overflow || inner.unproven_mutated.contains(&key) {
                return false;
            }
        }
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.proven_unshared.contains(&key) {
            return true;
        }
        if !inner.unproven_overflow {
            if inner.unproven_mutated.len() < self.max_tracked {
                inner.unproven_mutated.insert(key);
            } else {
                inner.unproven_overflow = true;
            }
        }
        false
    }

    fn record_mutation(&self, key: InodeKey) {
        // Only invalidate here. No in-place write depends on the answer.
        let _ = self.record_mutation_and_check_inplace_safe(key);
    }

    fn record_untracked_mutation(&self) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.unproven_overflow = true;
    }
}

/// Shared per-connection `FIEMAP` read-bypass state spanning the main LISAFS UDS and all
/// `flipcall` channels of one mounted LISAFS client session.
pub struct FiemapSessionState {
    reader: Arc<dyn DaxHostReader>,
    mount_cow: Arc<MountCowState>,
    max_message_size: NegotiatedLimit,
    table: RwLock<FiemapTable>,
    total_extents: Arc<AtomicUsize>,
    pread_bypass_hits: AtomicU64,
    pread_guest_fallbacks: AtomicU64,
    fiemap_fetches: AtomicU64,
    pwrite_inplace_preserved: AtomicU64,
    pwrite_invalidations: AtomicU64,
}

impl FiemapSessionState {
    pub fn new(reader: Arc<dyn DaxHostReader>) -> Arc<Self> {
        Self::with_mount_cow(reader, MountCowState::new())
    }

    pub fn with_mount_cow(
        reader: Arc<dyn DaxHostReader>,
        mount_cow: Arc<MountCowState>,
    ) -> Arc<Self> {
        Arc::new(Self {
            reader,
            mount_cow,
            max_message_size: NegotiatedLimit::new(),
            table: RwLock::new(FiemapTable::default()),
            total_extents: Arc::new(AtomicUsize::new(0)),
            pread_bypass_hits: AtomicU64::new(0),
            pread_guest_fallbacks: AtomicU64::new(0),
            fiemap_fetches: AtomicU64::new(0),
            pwrite_inplace_preserved: AtomicU64::new(0),
            pwrite_invalidations: AtomicU64::new(0),
        })
    }

    pub fn stats(&self) -> FiemapStats {
        FiemapStats {
            pread_bypass_hits: self.pread_bypass_hits.load(Ordering::Relaxed),
            pread_guest_fallbacks: self.pread_guest_fallbacks.load(Ordering::Relaxed),
            fiemap_fetches: self.fiemap_fetches.load(Ordering::Relaxed),
            pwrite_inplace_preserved: self.pwrite_inplace_preserved.load(Ordering::Relaxed),
            pwrite_invalidations: self.pwrite_invalidations.load(Ordering::Relaxed),
            cow_unproven_overflow: self.mount_cow.has_unproven_overflow(),
        }
    }

    fn record_fd_with_proven(
        &self,
        fdid: Fdid,
        inode: InodeKey,
        kind: FdKind,
        is_regular: bool,
        force_proven_unshared: bool,
    ) {
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        // If `fdid` was somehow reused without observing an intermediate close, release old ref.
        if let Some(old) = table.fds.remove(&fdid) {
            decrement_inode_ref(&mut table.inodes, old.inode);
        }
        let slot = match table.inodes.get_mut(&inode) {
            Some(entry) => {
                entry.ref_count = entry.ref_count.saturating_add(1);
                if force_proven_unshared {
                    entry.slot.proven_unshared.store(true, Ordering::Release);
                }
                Arc::clone(&entry.slot)
            }
            None => {
                let proven = force_proven_unshared || self.mount_cow.is_proven_unshared(inode);
                let slot = Arc::new(InodeSlot::new(Arc::clone(&self.total_extents), proven));
                table.inodes.insert(inode, InodeEntry { slot: Arc::clone(&slot), ref_count: 1 });
                slot
            }
        };
        table.fds.insert(fdid, FdMeta { inode, slot, kind, is_regular });
    }

    fn record_fd(&self, fdid: Fdid, inode: InodeKey, kind: FdKind, is_regular: bool) {
        self.record_fd_with_proven(fdid, inode, kind, is_regular, false);
    }

    fn record_inode_control(&self, inode: &Inode) {
        let key = InodeKey::from_inode(inode);
        let is_regular = (u32::from(inode.stat.mode) & libc::S_IFMT) == libc::S_IFREG;
        self.record_fd(inode.control_fd, key, FdKind::Control, is_regular);
    }

    fn record_open_from_control(&self, control_fd: Fdid, open_fd: Fdid, flags: u32) {
        let acc = (flags as i32) & libc::O_ACCMODE;
        let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
        let existing = {
            let table = self.table.read().unwrap_or_else(|e| e.into_inner());
            table.fds.get(&control_fd).map(|m| (m.inode, m.is_regular))
        };
        if let Some((inode, is_regular)) = existing {
            self.record_fd(open_fd, inode, FdKind::Open { readable }, is_regular);
        }
    }

    fn remove_fds(&self, fds: &[Fdid]) {
        if fds.is_empty() {
            return;
        }
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        for &fdid in fds {
            if let Some(old) = table.fds.remove(&fdid) {
                decrement_inode_ref(&mut table.inodes, old.inode);
            }
        }
    }

    fn lookup_fd(&self, fdid: Fdid) -> Option<FdMeta> {
        let table = self.table.read().unwrap_or_else(|e| e.into_inner());
        table.fds.get(&fdid).cloned()
    }

    fn invalidate_all(&self) {
        let slots: Vec<Arc<InodeSlot>> = {
            let table = self.table.read().unwrap_or_else(|e| e.into_inner());
            table.inodes.values().map(|e| Arc::clone(&e.slot)).collect()
        };
        for slot in slots {
            let _io = slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
            slot.invalidate();
        }
    }
}

fn try_reserve_extents(total: &AtomicUsize, add: usize) -> bool {
    if add == 0 {
        return true;
    }
    let mut cur = total.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(add) else {
            return false;
        };
        if next > MAX_TOTAL_CACHED_EXTENTS {
            return false;
        }
        match total.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn decrement_inode_ref(inodes: &mut HashMap<InodeKey, InodeEntry>, key: InodeKey) {
    if let Some(entry) = inodes.get_mut(&key) {
        entry.ref_count = entry.ref_count.saturating_sub(1);
        if entry.ref_count == 0 {
            inodes.remove(&key);
        }
    }
}

/// [`RpcChannel`] decorator intercepting LISAFS RPCs to track open FDs, invalidate extents on
/// mutating RPCs, and satisfy `MID_PREAD` directly from [`DaxHostReader`].
pub struct FiemapInterceptChannel<C: RpcChannel> {
    inner: C,
    session: Arc<FiemapSessionState>,
}

impl<C: RpcChannel> FiemapInterceptChannel<C> {
    pub fn new(inner: C, session: Arc<FiemapSessionState>) -> Self {
        Self { inner, session }
    }

    fn handle_pread(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let Some((offset, fd_id, count)) = parse_pread_req(payload) else {
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        };
        let max_msg = u64::from(self.session.max_message_size.bytes());
        if offset > i64::MAX as u64 || 8u64.saturating_add(u64::from(count)) > max_msg {
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        }
        let Some(meta) = self.session.lookup_fd(fd_id) else {
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        };
        if !meta.is_regular || !matches!(meta.kind, FdKind::Open { readable: true }) {
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        }

        let _io = meta.slot.io_lock.read().unwrap_or_else(|e| e.into_inner());
        let needs_load = match *meta.slot.cache.read().unwrap_or_else(|e| e.into_inner()) {
            CacheState::Unloaded => {
                self.session.total_extents.load(Ordering::Acquire) < MAX_TOTAL_CACHED_EXTENTS
            }
            CacheState::BudgetRejected { needed } => self
                .session
                .total_extents
                .load(Ordering::Acquire)
                .checked_add(needed)
                .is_some_and(|total| total <= MAX_TOTAL_CACHED_EXTENTS),
            CacheState::Cached(_) | CacheState::Unbypassable => false,
        };
        if needs_load {
            let loaded = self.fetch_full_fiemap(fd_id, meta.inode)?;
            if let Some(map) = &loaded {
                let has_shared = map.extents.iter().any(|e| e.shared);
                if self.session.mount_cow.observe_complete_fiemap(meta.inode, has_shared) {
                    meta.slot.proven_unshared.store(true, Ordering::Release);
                }
            }
            let mut cache = meta.slot.cache.write().unwrap_or_else(|e| e.into_inner());
            if matches!(*cache, CacheState::Unloaded | CacheState::BudgetRejected { .. }) {
                *cache = match loaded {
                    Some(map) => {
                        let count = map.extents.len();
                        if try_reserve_extents(&self.session.total_extents, count) {
                            CacheState::Cached(map)
                        } else {
                            CacheState::BudgetRejected { needed: count }
                        }
                    }
                    None => CacheState::Unbypassable,
                };
            }
        }

        let cache = meta.slot.cache.read().unwrap_or_else(|e| e.into_inner());
        let CacheState::Cached(map) = &*cache else {
            drop(cache);
            drop(_io);
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        };

        let Some(out) = read_via_extents(map, offset, count, &*self.session.reader)? else {
            drop(cache);
            drop(_io);
            self.session.pread_guest_fallbacks.fetch_add(1, Ordering::Relaxed);
            return self.inner.call(MID_PREAD, payload);
        };
        self.session.pread_bypass_hits.fetch_add(1, Ordering::Relaxed);
        Ok((MID_PREAD, out))
    }

    fn fetch_full_fiemap(
        &mut self,
        fd_id: Fdid,
        expected: InodeKey,
    ) -> io::Result<Option<ExtentMap>> {
        self.session.fiemap_fetches.fetch_add(1, Ordering::Relaxed);
        let mut extents: Vec<CachedExtent> = Vec::new();
        let mut start: u64 = 0;
        let mut file_size: Option<u64> = None;

        loop {
            let req = FiemapReq { fd: fd_id, start, max_extents: MAX_FIEMAP_EXTENTS };
            let mut w = Writer::with_capacity(20);
            req.encode(&mut w);
            let (resp_mid, resp_body) = self.inner.call(MID_INTERNAL_FIEMAP, w.as_slice())?;
            if resp_mid != MID_INTERNAL_FIEMAP {
                // Non-regular file, EOPNOTSUPP on non-FIEMAP FS, etc.: fall back to guest PRead.
                return Ok(None);
            }
            let Ok(resp) = FiemapResp::decode(&mut Cursor::new(&resp_body)) else {
                return Ok(None);
            };
            let got_key =
                InodeKey { dev_major: resp.dev_major, dev_minor: resp.dev_minor, ino: resp.ino };
            if got_key != expected {
                return Ok(None);
            }
            match file_size {
                None => file_size = Some(resp.file_size),
                Some(prev) if prev != resp.file_size => return Ok(None),
                Some(_) => {}
            }

            if !append_validated_extents(&mut extents, &resp.extents) {
                return Ok(None);
            }
            if extents.len() > MAX_CACHED_EXTENTS {
                return Ok(None);
            }
            if resp.complete || resp.extents.is_empty() {
                break;
            }
            let Some(last) = extents.last() else {
                break;
            };
            let Some(next_start) = last.logical_end() else {
                return Ok(None);
            };
            if next_start <= start {
                return Ok(None);
            }
            start = next_start;
        }

        Ok(Some(ExtentMap { file_size: file_size.unwrap_or(0), extents }))
    }

    fn handle_pwrite(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let parsed = parse_pwrite_header(payload);
        let Some((offset, fd_id)) = parsed else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_PWRITE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        let Some(meta) = self.session.lookup_fd(fd_id) else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_PWRITE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };

        let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
        let inplace_safe = meta.slot.proven_unshared.load(Ordering::Acquire)
            || self.session.mount_cow.record_mutation_and_check_inplace_safe(meta.inode);
        let res = self.inner.call(MID_PWRITE, payload)?;
        if res.0 == MID_PWRITE
            && let Ok(written) = Cursor::new(&res.1).u64()
        {
            let mut cache = meta.slot.cache.write().unwrap_or_else(|e| e.into_inner());
            let preserve = inplace_safe
                && match &*cache {
                    CacheState::Cached(map) => {
                        written > 0 && map.is_inplace_mapped(offset, written)
                    }
                    _ => false,
                };
            if preserve {
                self.session.pwrite_inplace_preserved.fetch_add(1, Ordering::Relaxed);
            } else {
                if let CacheState::Cached(old) =
                    std::mem::replace(&mut *cache, CacheState::Unloaded)
                {
                    meta.slot.total_extents.fetch_sub(old.extents.len(), Ordering::AcqRel);
                }
                self.session.pwrite_invalidations.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            meta.slot.invalidate();
            self.session.pwrite_invalidations.fetch_add(1, Ordering::Relaxed);
        }
        Ok(res)
    }

    fn handle_set_stat(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let Ok(req) = SetStatReq::decode(&mut Cursor::new(payload)) else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_SET_STAT, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        if req.mask & STATX_SIZE == 0 {
            return self.inner.call(MID_SET_STAT, payload);
        }
        if let Some(meta) = self.session.lookup_fd(req.fd) {
            let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
            if !meta.slot.proven_unshared.load(Ordering::Acquire) {
                self.session.mount_cow.record_mutation(meta.inode);
            }
            let res = self.inner.call(MID_SET_STAT, payload)?;
            meta.slot.invalidate();
            Ok(res)
        } else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_SET_STAT, payload)?;
            self.session.invalidate_all();
            Ok(res)
        }
    }

    fn handle_open_at(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let mut rc = Cursor::new(payload);
        // An incomplete request gives no cacheable range.
        let parsed = (rc.u64().ok(), rc.u32().ok());
        let (Some(ctrl_fd), Some(flags)) = parsed else {
            return self.inner.call(MID_OPEN_AT, payload);
        };
        let truncates = (flags as i32 & libc::O_TRUNC) != 0;
        if truncates {
            if let Some(meta) = self.session.lookup_fd(ctrl_fd) {
                let res = {
                    let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
                    if !meta.slot.proven_unshared.load(Ordering::Acquire) {
                        self.session.mount_cow.record_mutation(meta.inode);
                    }
                    let res = self.inner.call(MID_OPEN_AT, payload)?;
                    meta.slot.invalidate();
                    res
                };
                if res.0 == MID_OPEN_AT
                    && let Ok(open_fd) = Cursor::new(&res.1).u64()
                {
                    self.session.record_open_from_control(ctrl_fd, open_fd, flags);
                }
                return Ok(res);
            }
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_OPEN_AT, payload)?;
            self.session.invalidate_all();
            if res.0 == MID_OPEN_AT
                && let Ok(open_fd) = Cursor::new(&res.1).u64()
            {
                self.session.record_open_from_control(ctrl_fd, open_fd, flags);
            }
            return Ok(res);
        }
        let res = self.inner.call(MID_OPEN_AT, payload)?;
        if res.0 == MID_OPEN_AT
            && let Ok(open_fd) = Cursor::new(&res.1).u64()
        {
            self.session.record_open_from_control(ctrl_fd, open_fd, flags);
        }
        Ok(res)
    }

    fn handle_fallocate(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let Ok(fd_id) = Cursor::new(payload).u64() else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        if let Some(meta) = self.session.lookup_fd(fd_id) {
            let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
            if !meta.slot.proven_unshared.load(Ordering::Acquire) {
                self.session.mount_cow.record_mutation(meta.inode);
            }
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            meta.slot.invalidate();
            Ok(res)
        } else {
            self.session.mount_cow.record_untracked_mutation();
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            self.session.invalidate_all();
            Ok(res)
        }
    }

    fn observe_success(&self, req_mid: Mid, req_payload: &[u8], resp_body: &[u8]) {
        match req_mid {
            MID_MOUNT => {
                if let Ok(mount) = MountResp::decode(&mut Cursor::new(resp_body)) {
                    self.session.max_message_size.set(mount.max_message_size);
                    self.session.record_inode_control(&mount.root);
                }
            }
            MID_WALK => {
                let mut c = Cursor::new(resp_body);
                if c.u8().is_ok()
                    && let Ok(num) = c.u16()
                {
                    for _ in 0..num {
                        let Ok(inode) = Inode::decode(&mut c) else {
                            break;
                        };
                        self.session.record_inode_control(&inode);
                    }
                }
            }
            MID_OPEN_AT => {
                let mut rc = Cursor::new(req_payload);
                let mut sc = Cursor::new(resp_body);
                if let (Ok(ctrl_fd), Ok(flags), Ok(open_fd)) = (rc.u64(), rc.u32(), sc.u64()) {
                    self.session.record_open_from_control(ctrl_fd, open_fd, flags);
                }
            }
            MID_OPEN_CREATE_AT => {
                let mut rc = Cursor::new(req_payload);
                let flags_res = CreateCommon::decode(&mut rc).and_then(|_| rc.u32());
                let mut sc = Cursor::new(resp_body);
                if let (Ok(flags), Ok(inode), Ok(open_fd)) =
                    (flags_res, Inode::decode(&mut sc), sc.u64())
                {
                    let key = InodeKey::from_inode(&inode);
                    let is_regular = (u32::from(inode.stat.mode) & libc::S_IFMT) == libc::S_IFREG;
                    let acc = (flags as i32) & libc::O_ACCMODE;
                    let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
                    if is_regular {
                        self.session.mount_cow.mark_freshly_created(key);
                    }
                    self.session.record_fd_with_proven(
                        inode.control_fd,
                        key,
                        FdKind::Control,
                        is_regular,
                        is_regular,
                    );
                    self.session.record_fd_with_proven(
                        open_fd,
                        key,
                        FdKind::Open { readable },
                        is_regular,
                        is_regular,
                    );
                }
            }
            MID_LINK_AT => {
                if let Ok(inode) = Inode::decode(&mut Cursor::new(resp_body)) {
                    self.session.record_inode_control(&inode);
                }
            }
            MID_CLOSE => {
                if let Ok(fds) = Cursor::new(req_payload).fd_array(MAX_BATCH_FDS) {
                    self.session.remove_fds(&fds);
                }
            }
            _ => {}
        }
    }
}

impl<C: RpcChannel> RpcChannel for FiemapInterceptChannel<C> {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        match mid {
            MID_PREAD => self.handle_pread(payload),
            MID_PWRITE => self.handle_pwrite(payload),
            MID_OPEN_AT => self.handle_open_at(payload),
            MID_SET_STAT => self.handle_set_stat(payload),
            MID_FALLOCATE => self.handle_fallocate(payload),
            MID_CLOSE => {
                let res = self.inner.call(mid, payload)?;
                if res.0 == MID_CLOSE {
                    self.observe_success(mid, payload, &res.1);
                }
                Ok(res)
            }
            _ => {
                let res = self.inner.call(mid, payload)?;
                if res.0 == mid {
                    self.observe_success(mid, payload, &res.1);
                }
                Ok(res)
            }
        }
    }
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_pread_req(payload: &[u8]) -> Option<(u64, Fdid, u32)> {
    let mut c = Cursor::new(payload);
    // An incomplete request gives no cacheable range.
    let offset = c.u64().ok()?;
    // An incomplete request gives no cacheable range.
    let fd_id = c.u64().ok()?;
    // An incomplete request gives no cacheable range.
    let count = c.u32().ok()?;
    // An incomplete request gives no cacheable range.
    let _pad = c.u32().ok()?;
    Some((offset, fd_id, count))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_pwrite_header(payload: &[u8]) -> Option<(u64, Fdid)> {
    let mut c = Cursor::new(payload);
    // An incomplete request gives no cacheable range.
    let offset = c.u64().ok()?;
    // An incomplete request gives no cacheable range.
    let fd_id = c.u64().ok()?;
    Some((offset, fd_id))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn append_validated_extents(out: &mut Vec<CachedExtent>, raw: &[FiemapExtentWire]) -> bool {
    for ext in raw {
        if ext.length == 0 {
            continue;
        }
        if ext.flags & !ALLOWED_FIEMAP_FLAGS != 0 {
            return false;
        }
        if ext.logical.checked_add(ext.length).is_none()
            || ext.physical.checked_add(ext.length).is_none()
        {
            return false;
        }
        if let Some(prev) = out.last() {
            let Some(prev_end) = prev.logical_end() else {
                return false;
            };
            if ext.logical < prev_end {
                return false;
            }
        }
        out.push(CachedExtent {
            logical: ext.logical,
            physical: ext.physical,
            length: ext.length,
            unwritten: (ext.flags & FIEMAP_EXTENT_UNWRITTEN) != 0,
            shared: (ext.flags & FIEMAP_EXTENT_SHARED) != 0,
        });
    }
    true
}

/// Satisfies a LISAFS `PRead` response (`[num_read: u64][bytes]`) from `map` and `reader`.
///
/// Returns `Ok(None)` if an arithmetic bound check fails (caller falls back to guest `PRead`).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn read_via_extents(
    map: &ExtentMap,
    offset: u64,
    count: u32,
    reader: &dyn DaxHostReader,
) -> io::Result<Option<Vec<u8>>> {
    if count == 0 || offset >= map.file_size {
        return Ok(Some(0u64.to_le_bytes().to_vec()));
    }
    let avail = map.file_size.saturating_sub(offset);
    let to_read_u64 = u64::from(count).min(avail);
    let Ok(to_read) = usize::try_from(to_read_u64) else {
        return Ok(None);
    };
    let Some(buf_len) = 8usize.checked_add(to_read) else {
        return Ok(None);
    };
    let Some(end) = offset.checked_add(to_read_u64) else {
        return Ok(None);
    };

    let mut out = vec![0u8; buf_len];
    if let Some(hdr) = out.get_mut(..8) {
        hdr.copy_from_slice(&to_read_u64.to_le_bytes());
    } else {
        return Ok(None);
    }

    let mut cur = offset;
    let mut idx =
        map.extents.partition_point(|e| e.logical_end().is_some_and(|e_end| e_end <= cur));

    while cur < end {
        let Some(ext) = map.extents.get(idx) else {
            // Trailing sparse hole: `out` is already zeroed.
            break;
        };
        if ext.logical >= end {
            // Sparse hole covers the remainder: `out` is already zeroed.
            break;
        }
        if ext.logical > cur {
            // Sparse hole before `ext`: advance `cur`; bytes are already zeroed.
            cur = ext.logical;
        }
        let Some(ext_end) = ext.logical_end() else {
            return Ok(None);
        };
        if ext_end <= cur {
            let Some(next_idx) = idx.checked_add(1) else {
                return Ok(None);
            };
            idx = next_idx;
            continue;
        }
        let seg_end = ext_end.min(end);
        let seg_len_u64 = seg_end.saturating_sub(cur);
        if !ext.unwritten && seg_len_u64 > 0 {
            let Some(in_ext) = cur.checked_sub(ext.logical) else {
                return Ok(None);
            };
            let Some(disk_off) = ext.physical.checked_add(in_ext) else {
                return Ok(None);
            };
            let Some(rel_off_u64) = cur.checked_sub(offset) else {
                return Ok(None);
            };
            let Ok(rel_off) = usize::try_from(rel_off_u64) else {
                return Ok(None);
            };
            let Ok(seg_len) = usize::try_from(seg_len_u64) else {
                return Ok(None);
            };
            let Some(dst_start) = 8usize.checked_add(rel_off) else {
                return Ok(None);
            };
            let Some(dst_end) = dst_start.checked_add(seg_len) else {
                return Ok(None);
            };
            let Some(dst) = out.get_mut(dst_start..dst_end) else {
                return Ok(None);
            };
            reader.read_disk_bytes(disk_off, dst)?;
        }
        cur = seg_end;
        let Some(next_idx) = idx.checked_add(1) else {
            return Ok(None);
        };
        idx = next_idx;
    }

    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cladefs_lisafs_guest::wire::{
        DEFAULT_MAX_MESSAGE_SIZE, FiemapExtentWire, MAX_ALLOWED_MESSAGE_SIZE, Statx,
    };

    struct DummyReader;
    impl DaxHostReader for DummyReader {
        fn read_disk_bytes(&self, _disk_off: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0x5a);
            Ok(())
        }
    }

    struct MockChannel {
        extents_per_file: usize,
        fiemap_calls: usize,
        pread_calls: usize,
    }

    impl RpcChannel for MockChannel {
        fn call(&mut self, mid: Mid, _payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
            match mid {
                MID_INTERNAL_FIEMAP => {
                    self.fiemap_calls += 1;
                    let mut exts = Vec::with_capacity(self.extents_per_file);
                    for i in 0..self.extents_per_file {
                        let flags =
                            if i + 1 == self.extents_per_file { FIEMAP_EXTENT_LAST } else { 0 };
                        exts.push(FiemapExtentWire {
                            logical: (i as u64) * 4096,
                            physical: (i as u64) * 4096,
                            length: 4096,
                            flags,
                        });
                    }
                    let resp = FiemapResp {
                        dev_major: 1,
                        dev_minor: 0,
                        ino: 42,
                        file_size: (self.extents_per_file as u64) * 4096,
                        complete: true,
                        extents: exts,
                    };
                    let mut w = Writer::new();
                    resp.encode(&mut w).unwrap();
                    Ok((MID_INTERNAL_FIEMAP, w.into_vec()))
                }
                MID_PREAD => {
                    self.pread_calls += 1;
                    let mut w = Writer::new();
                    w.u64(4096);
                    w.bytes(&[0x33u8; 4096]);
                    Ok((MID_PREAD, w.into_vec()))
                }
                other => Ok((other, Vec::new())),
            }
        }
    }

    #[test]
    fn budget_rejected_inode_does_not_refetch_fiemap_until_budget_frees() {
        let session = FiemapSessionState::new(Arc::new(DummyReader));
        let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 42 };
        session.record_fd(7, key, FdKind::Open { readable: true }, true);

        // Leave room for only 2 extents globally while the file has 4.
        session.total_extents.store(MAX_TOTAL_CACHED_EXTENTS - 2, Ordering::Release);

        let mut ch = FiemapInterceptChannel::new(
            MockChannel { extents_per_file: 4, fiemap_calls: 0, pread_calls: 0 },
            Arc::clone(&session),
        );
        let mut req = Writer::new();
        req.u64(0);
        req.u64(7);
        req.u32(4096);
        req.u32(0);

        // First PRead fetches FIEMAP once, gets budget-rejected, and falls back to guest PRead.
        let (mid, _) = ch.call(MID_PREAD, req.as_slice()).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(ch.inner.fiemap_calls, 1);
        assert_eq!(ch.inner.pread_calls, 1);

        // Repeated PReads while budget is still tight must NOT re-fetch FIEMAP.
        for _ in 0..5 {
            let (mid, _) = ch.call(MID_PREAD, req.as_slice()).unwrap();
            assert_eq!(mid, MID_PREAD);
        }
        assert_eq!(ch.inner.fiemap_calls, 1, "BudgetRejected inode must not thrash FIEMAP");
        assert_eq!(ch.inner.pread_calls, 6);

        // Free enough budget for the 4 extents -> next PRead caches and bypasses directly.
        session.total_extents.store(MAX_TOTAL_CACHED_EXTENTS - 4, Ordering::Release);
        let (mid, body) = ch.call(MID_PREAD, req.as_slice()).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(ch.inner.fiemap_calls, 2);
        assert_eq!(ch.inner.pread_calls, 6);
        assert_eq!(&body[8..12], &[0x5a; 4]);
    }

    /// A guest whose mount reply claims a message limit LISAFS doesn't allow, over a 64 MiB file.
    struct HostileLimitGuest {
        pread_calls: usize,
    }

    impl RpcChannel for HostileLimitGuest {
        fn call(&mut self, mid: Mid, _payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
            let mut w = Writer::new();
            match mid {
                MID_MOUNT => {
                    Inode { control_fd: 1, stat: Statx::default() }.encode(&mut w);
                    w.u32(u32::MAX);
                    w.u16(0);
                }
                MID_INTERNAL_FIEMAP => FiemapResp {
                    dev_major: 1,
                    dev_minor: 0,
                    ino: 42,
                    file_size: 64 << 20,
                    complete: true,
                    extents: vec![FiemapExtentWire {
                        logical: 0,
                        physical: 0,
                        length: 64 << 20,
                        flags: FIEMAP_EXTENT_LAST,
                    }],
                }
                .encode(&mut w)
                .unwrap(),
                MID_PREAD => {
                    self.pread_calls += 1;
                    w.u64(0);
                }
                _ => {}
            }
            Ok((mid, w.into_vec()))
        }
    }

    /// Board 17731: a mount reply's limit of `u32::MAX` once became the bound of the bypass's
    /// reads, which then allocated whatever a `PRead` asked for (~4 GiB). The reply is refused,
    /// the session keeps the default limit, and a read past it goes to the guest.
    #[test]
    fn hostile_mount_limit_does_not_size_bypass_reads() {
        let session = FiemapSessionState::new(Arc::new(DummyReader));
        let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 42 };
        session.record_fd(7, key, FdKind::Open { readable: true }, true);
        let mut ch =
            FiemapInterceptChannel::new(HostileLimitGuest { pread_calls: 0 }, Arc::clone(&session));
        ch.call(MID_MOUNT, &[]).unwrap();

        let largest = DEFAULT_MAX_MESSAGE_SIZE - 8;
        for (count, bypassed) in [
            (largest, true),
            (largest + 1, false),
            (MAX_ALLOWED_MESSAGE_SIZE, false),
            (u32::MAX, false),
        ] {
            let hits = session.stats().pread_bypass_hits;
            let guest_reads = ch.inner.pread_calls;
            let mut req = Writer::new();
            req.u64(0);
            req.u64(7);
            req.u32(count);
            req.u32(0);
            let (mid, _) = ch.call(MID_PREAD, req.as_slice()).unwrap();
            assert_eq!(mid, MID_PREAD);
            assert_eq!(session.stats().pread_bypass_hits > hits, bypassed, "count {count}");
            assert_eq!(ch.inner.pread_calls > guest_reads, !bypassed, "count {count}");
        }
    }

    #[test]
    fn poisoned_inode_slot_drop_releases_extent_budget() {
        let total = Arc::new(AtomicUsize::new(10));
        let slot = Arc::new(InodeSlot::new(Arc::clone(&total), false));
        slot.set_cache_state(CacheState::Cached(ExtentMap {
            file_size: 40960,
            extents: vec![
                CachedExtent {
                    logical: 0,
                    physical: 0,
                    length: 4096,
                    unwritten: false,
                    shared: false,
                };
                10
            ],
        }));

        // Poison the RwLock on a helper thread.
        let slot_clone = Arc::clone(&slot);
        let _ = std::thread::spawn(move || {
            let _guard = slot_clone.cache.write().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(slot.cache.is_poisoned());

        drop(slot);
        assert_eq!(total.load(Ordering::Acquire), 0);
    }

    struct MemDiskReader(Arc<std::sync::Mutex<Vec<u8>>>);
    impl DaxHostReader for MemDiskReader {
        fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> io::Result<()> {
            let disk = self.0.lock().unwrap();
            let start = disk_off as usize;
            let end = start + out.len();
            out.copy_from_slice(&disk[start..end]);
            Ok(())
        }
    }

    /// Simulates XFS `reflink=1` CoW remapping, including XFS's speculative CoW fork
    /// (`xfs_find_trim_cow_extent`): writing any block when `cow_fork_active` is true (or when
    /// the block is marked `shared`) relocates that logical block to a fresh physical block on
    /// `disk`, leaving the old physical block untouched with stale bytes.
    struct CowMockChannel {
        disk: Arc<std::sync::Mutex<Vec<u8>>>,
        ino: u64,
        /// Per-4K-block `(physical_offset, shared)`.
        blocks: Vec<(u64, bool)>,
        cow_fork_active: bool,
        next_phys: u64,
        fiemap_calls: usize,
    }

    impl CowMockChannel {
        fn pwrite_req(fd: Fdid, offset: u64, data: &[u8]) -> Vec<u8> {
            let mut w = Writer::with_capacity(20 + data.len());
            w.u64(offset);
            w.u64(fd);
            w.u32(data.len() as u32);
            w.bytes(data);
            w.into_vec()
        }

        fn pread_req(fd: Fdid, offset: u64, count: u32) -> Vec<u8> {
            let mut w = Writer::with_capacity(24);
            w.u64(offset);
            w.u64(fd);
            w.u32(count);
            w.u32(0);
            w.into_vec()
        }
    }

    impl RpcChannel for CowMockChannel {
        fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
            match mid {
                MID_INTERNAL_FIEMAP => {
                    self.fiemap_calls += 1;
                    let mut exts = Vec::with_capacity(self.blocks.len());
                    for (i, &(phys, shared)) in self.blocks.iter().enumerate() {
                        let mut flags = if shared { FIEMAP_EXTENT_SHARED } else { 0 };
                        if i + 1 == self.blocks.len() {
                            flags |= FIEMAP_EXTENT_LAST;
                        }
                        exts.push(FiemapExtentWire {
                            logical: (i as u64) * 4096,
                            physical: phys,
                            length: 4096,
                            flags,
                        });
                    }
                    let resp = FiemapResp {
                        dev_major: 1,
                        dev_minor: 0,
                        ino: self.ino,
                        file_size: (self.blocks.len() as u64) * 4096,
                        complete: true,
                        extents: exts,
                    };
                    let mut w = Writer::new();
                    resp.encode(&mut w).unwrap();
                    Ok((MID_INTERNAL_FIEMAP, w.into_vec()))
                }
                MID_PWRITE => {
                    let mut c = Cursor::new(payload);
                    let offset = c.u64().unwrap();
                    let _fd = c.u64().unwrap();
                    let count = c.u32().unwrap() as usize;
                    let data = c.take(count).unwrap();
                    let blk = (offset / 4096) as usize;
                    assert_eq!(offset % 4096, 0);
                    assert_eq!(count, 4096);
                    let (phys, shared) = self.blocks[blk];
                    let target_phys = if shared || self.cow_fork_active {
                        // First CoW write populates XFS's speculative CoW fork across the file.
                        self.cow_fork_active = true;
                        let new_phys = self.next_phys;
                        self.next_phys += 4096;
                        self.blocks[blk] = (new_phys, false);
                        new_phys
                    } else {
                        phys
                    };
                    let mut disk = self.disk.lock().unwrap();
                    let start = target_phys as usize;
                    disk[start..start + 4096].copy_from_slice(data);
                    let mut w = Writer::new();
                    w.u64(4096);
                    Ok((MID_PWRITE, w.into_vec()))
                }
                other => Ok((other, Vec::new())),
            }
        }
    }

    #[test]
    fn cow_writes_on_shared_and_speculative_cow_fork_extents_invalidate_cache() {
        let disk = Arc::new(std::sync::Mutex::new(vec![0u8; 32 * 4096]));
        {
            let mut d = disk.lock().unwrap();
            d[0..4096].fill(0x11); // block 0 (shared)
            d[4096..8192].fill(0x22); // block 1 (adjacent unshared)
        }
        let mount_cow = MountCowState::new();
        let session = FiemapSessionState::with_mount_cow(
            Arc::new(MemDiskReader(Arc::clone(&disk))),
            Arc::clone(&mount_cow),
        );
        let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 100 };
        session.record_fd(7, key, FdKind::Open { readable: true }, true);

        let mut ch = FiemapInterceptChannel::new(
            CowMockChannel {
                disk: Arc::clone(&disk),
                ino: 100,
                blocks: vec![(0, true), (4096, false)],
                cow_fork_active: false,
                next_phys: 8192,
                fiemap_calls: 0,
            },
            Arc::clone(&session),
        );

        // 1. Initial reads hit host DAX bypass for both shared block 0 and unshared block 1.
        let (_, b0) = ch.call(MID_PREAD, &CowMockChannel::pread_req(7, 0, 4096)).unwrap();
        let (_, b1) = ch.call(MID_PREAD, &CowMockChannel::pread_req(7, 4096, 4096)).unwrap();
        assert!(b0[8..].iter().all(|&x| x == 0x11));
        assert!(b1[8..].iter().all(|&x| x == 0x22));
        assert_eq!(ch.inner.fiemap_calls, 1);

        // 2. CoW write to shared block 0 relocates it and populates XFS's speculative CoW fork.
        ch.call(MID_PWRITE, &CowMockChannel::pwrite_req(7, 0, &[0xAA; 4096])).unwrap();
        let (_, b0_after) = ch.call(MID_PREAD, &CowMockChannel::pread_req(7, 0, 4096)).unwrap();
        assert!(b0_after[8..].iter().all(|&x| x == 0xAA), "must read CoW-remapped block 0");
        assert_eq!(ch.inner.fiemap_calls, 2);

        // 3. Now write adjacent UNSHARED block 1: FIEMAP showed `shared == false`, yet XFS's
        //    speculative CoW fork relocates block 1 to a new physical block. MountCowState must
        //    NOT preserve the stale extent map.
        ch.call(MID_PWRITE, &CowMockChannel::pwrite_req(7, 4096, &[0xBB; 4096])).unwrap();
        let (_, b1_after) = ch.call(MID_PREAD, &CowMockChannel::pread_req(7, 4096, 4096)).unwrap();
        assert!(
            b1_after[8..].iter().all(|&x| x == 0xBB),
            "must read CoW-fork-remapped unshared block 1 (not stale 0x22)"
        );
        assert_eq!(ch.inner.fiemap_calls, 3);
        assert_eq!(session.stats().pwrite_inplace_preserved, 0);
        assert_eq!(session.stats().pwrite_invalidations, 2);
    }

    #[test]
    fn mutation_before_first_fiemap_survives_sibling_unlink_and_reconnect() {
        let disk = Arc::new(std::sync::Mutex::new(vec![0u8; 32 * 4096]));
        {
            let mut d = disk.lock().unwrap();
            d[0..4096].fill(0x11);
            d[4096..8192].fill(0x22);
        }
        let mount_cow = MountCowState::new();
        let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 200 };

        // Connection 1 writes block 0 BEFORE any FIEMAP fetch, creating a speculative CoW fork.
        let mut inner = CowMockChannel {
            disk: Arc::clone(&disk),
            ino: 200,
            blocks: vec![(0, true), (4096, true)],
            cow_fork_active: false,
            next_phys: 8192,
            fiemap_calls: 0,
        };
        {
            let session1 = FiemapSessionState::with_mount_cow(
                Arc::new(MemDiskReader(Arc::clone(&disk))),
                Arc::clone(&mount_cow),
            );
            session1.record_fd(9, key, FdKind::Open { readable: true }, true);
            let mut ch1 = FiemapInterceptChannel::new(inner, session1);
            ch1.call(MID_PWRITE, &CowMockChannel::pwrite_req(9, 0, &[0xCC; 4096])).unwrap();
            inner = ch1.inner;
        }

        // Sibling is unlinked: refcount drops to 1 so FIEMAP reports ZERO shared flags, while
        // XFS's in-memory CoW fork (`cow_fork_active`) still covers block 1 across reconnect.
        inner.blocks[1].1 = false;

        let session2 = FiemapSessionState::with_mount_cow(
            Arc::new(MemDiskReader(Arc::clone(&disk))),
            Arc::clone(&mount_cow),
        );
        session2.record_fd(11, key, FdKind::Open { readable: true }, true);
        let mut ch2 = FiemapInterceptChannel::new(inner, Arc::clone(&session2));

        let (_, b1) = ch2.call(MID_PREAD, &CowMockChannel::pread_req(11, 4096, 4096)).unwrap();
        assert!(b1[8..].iter().all(|&x| x == 0x22));
        assert_eq!(ch2.inner.fiemap_calls, 1);

        // Writing block 1 uses the leftover CoW fork and remaps its physical block; cache must
        // invalidate rather than falsely promoting the inode to proven_unshared.
        ch2.call(MID_PWRITE, &CowMockChannel::pwrite_req(11, 4096, &[0xDD; 4096])).unwrap();
        let (_, b1_after) =
            ch2.call(MID_PREAD, &CowMockChannel::pread_req(11, 4096, 4096)).unwrap();
        assert!(
            b1_after[8..].iter().all(|&x| x == 0xDD),
            "must invalidate across reconnect even after sibling unlink clears FIEMAP_EXTENT_SHARED"
        );
        assert_eq!(ch2.inner.fiemap_calls, 2);
        assert_eq!(session2.stats().pwrite_inplace_preserved, 0);
    }

    #[test]
    fn proven_unshared_preexisting_inode_preserves_inplace_overwrite_cache() {
        let disk = Arc::new(std::sync::Mutex::new(vec![0u8; 16 * 4096]));
        disk.lock().unwrap()[0..4096].fill(0x33);

        let mount_cow = MountCowState::new();
        let session = FiemapSessionState::with_mount_cow(
            Arc::new(MemDiskReader(Arc::clone(&disk))),
            mount_cow,
        );
        let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 300 };
        session.record_fd(5, key, FdKind::Open { readable: true }, true);

        let mut ch = FiemapInterceptChannel::new(
            CowMockChannel {
                disk: Arc::clone(&disk),
                ino: 300,
                blocks: vec![(0, false)],
                cow_fork_active: false,
                next_phys: 4096,
                fiemap_calls: 0,
            },
            Arc::clone(&session),
        );

        // First read observes zero shared extents before any mutation -> proven_unshared.
        let (_, b0) = ch.call(MID_PREAD, &CowMockChannel::pread_req(5, 0, 4096)).unwrap();
        assert!(b0[8..].iter().all(|&x| x == 0x33));
        assert_eq!(ch.inner.fiemap_calls, 1);

        // In-place overwrite preserves cached extent map and reads new bytes without re-fetching.
        ch.call(MID_PWRITE, &CowMockChannel::pwrite_req(5, 0, &[0xEE; 4096])).unwrap();
        let (_, b0_after) = ch.call(MID_PREAD, &CowMockChannel::pread_req(5, 0, 4096)).unwrap();
        assert!(b0_after[8..].iter().all(|&x| x == 0xEE));
        assert_eq!(ch.inner.fiemap_calls, 1);
        assert_eq!(session.stats().pwrite_inplace_preserved, 1);
        assert_eq!(session.stats().pwrite_invalidations, 0);
        assert!(!session.stats().cow_unproven_overflow);
    }

    #[test]
    fn many_fresh_creates_do_not_overflow_unproven_mutated_or_evict_open_inodes() {
        let disk = Arc::new(std::sync::Mutex::new(vec![0x55u8; 4096]));
        // Small FIFO cap (4) simulating >65k file creates (`npm install`).
        let mount_cow = MountCowState::with_cap(4);
        let session = FiemapSessionState::with_mount_cow(
            Arc::new(MemDiskReader(Arc::clone(&disk))),
            Arc::clone(&mount_cow),
        );

        // Long-lived open file #0 (e.g. a database) created first.
        let db_key = InodeKey { dev_major: 1, dev_minor: 0, ino: 1000 };
        mount_cow.mark_freshly_created(db_key);
        session.record_fd_with_proven(1, db_key, FdKind::Open { readable: true }, true, true);

        // Create and write 16 short-lived files (4x the FIFO cap), closing each after write.
        for i in 1u64..=16 {
            let key = InodeKey { dev_major: 1, dev_minor: 0, ino: 1000 + i };
            let fd = 10 + i;
            mount_cow.mark_freshly_created(key);
            session.record_fd_with_proven(fd, key, FdKind::Open { readable: true }, true, true);
            let mut ch = FiemapInterceptChannel::new(
                CowMockChannel {
                    disk: Arc::clone(&disk),
                    ino: key.ino,
                    blocks: vec![(0, false)],
                    cow_fork_active: false,
                    next_phys: 4096,
                    fiemap_calls: 0,
                },
                Arc::clone(&session),
            );
            ch.call(MID_PREAD, &CowMockChannel::pread_req(fd, 0, 4096)).unwrap();
            ch.call(MID_PWRITE, &CowMockChannel::pwrite_req(fd, 0, &[0x77; 4096])).unwrap();
            session.remove_fds(&[fd]);
        }

        // Long-lived open file #0 was evicted from MountCowState's FIFO cache, yet its open
        // InodeSlot still preserves in-place overwrites without spilling into unproven_mutated!
        assert!(!mount_cow.is_proven_unshared(db_key));
        let mut db_ch = FiemapInterceptChannel::new(
            CowMockChannel {
                disk: Arc::clone(&disk),
                ino: db_key.ino,
                blocks: vec![(0, false)],
                cow_fork_active: false,
                next_phys: 4096,
                fiemap_calls: 0,
            },
            Arc::clone(&session),
        );
        db_ch.call(MID_PREAD, &CowMockChannel::pread_req(1, 0, 4096)).unwrap();
        db_ch.call(MID_PWRITE, &CowMockChannel::pwrite_req(1, 0, &[0x99; 4096])).unwrap();
        let (_, after) = db_ch.call(MID_PREAD, &CowMockChannel::pread_req(1, 0, 4096)).unwrap();
        assert!(after[8..].iter().all(|&b| b == 0x99));
        assert_eq!(db_ch.inner.fiemap_calls, 1);

        let stats = session.stats();
        assert_eq!(stats.pwrite_inplace_preserved, 17);
        assert_eq!(stats.pwrite_invalidations, 0);
        assert!(!stats.cow_unproven_overflow);
        assert!(mount_cow.inner.read().unwrap().unproven_mutated.is_empty());
    }
}
