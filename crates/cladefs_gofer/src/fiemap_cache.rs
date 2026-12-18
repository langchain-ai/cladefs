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

    mod proptests {
        use super::*;
        use cladefs_lisafs_guest::wire::{
            ErrorResp, FIEMAP_EXTENT_DELALLOC, FIEMAP_EXTENT_UNKNOWN, MID_ERROR, MID_RENAME_AT,
            MID_UNLINK_AT, MessageLimit, STATX_BASIC_STATS, STATX_MODE,
            WALK_COMPONENT_DOES_NOT_EXIST, WALK_SUCCESS,
        };
        use proptest::prelude::*;
        use std::collections::BTreeMap;

        const BLOCK: u64 = 64;
        const MAX_FILE_BYTES: u64 = 12 * BLOCK;
        const POISON_UNWRITTEN: u8 = 0xDE;
        const NAMES: [&str; 5] = ["pre_unshared", "pre_shared", "pre_sibling", "f_a", "f_b"];

        #[derive(Clone, Debug)]
        struct SimBlock {
            phys: u64,
            unwritten: bool,
        }

        #[derive(Clone, Debug)]
        struct SimFile {
            ino: u64,
            size: u64,
            blocks: BTreeMap<u64, SimBlock>,
            cow_fork_active: bool,
            /// Logical ground-truth bytes for this inode.
            truth: Vec<u8>,
        }

        #[derive(Clone, Debug)]
        struct SimFd {
            ino: u64,
            is_open: bool,
            readable: bool,
            writable: bool,
        }

        /// Simulated XFS-on-DAX backend for [`FiemapInterceptChannel`].
        ///
        /// Relocated (CoW / speculative CoW fork) and deallocated (punch-hole / truncate) blocks
        /// intentionally leave stale bytes at their old physical offsets on `disk`, and unwritten
        /// extents store `POISON_UNWRITTEN` on `disk`, so any stale extent-cache hit or missing
        /// invalidation immediately surfaces as a byte mismatch against `truth`.
        struct SimXfs {
            disk: Arc<std::sync::Mutex<Vec<u8>>>,
            next_ino: u64,
            next_fd: Fdid,
            files: HashMap<u64, SimFile>,
            dir: HashMap<String, u64>,
            fds: HashMap<Fdid, SimFd>,
            max_msg: u32,
        }

        impl SimXfs {
            fn new(max_msg: u32) -> (Self, Arc<std::sync::Mutex<Vec<u8>>>) {
                let disk = Arc::new(std::sync::Mutex::new(Vec::new()));
                let mut xfs = Self {
                    disk: Arc::clone(&disk),
                    next_ino: 100,
                    next_fd: 10,
                    files: HashMap::new(),
                    dir: HashMap::new(),
                    fds: HashMap::new(),
                    max_msg,
                };
                // Root dir FD = 1.
                xfs.fds
                    .insert(1, SimFd { ino: 1, is_open: false, readable: false, writable: false });

                // Pre-existing unshared file with allocated block 0, hole at block 1, unwritten
                // block 2 (poisoned on disk), and allocated block 3 (size = 3.5 blocks).
                let p0 = xfs.alloc_phys(0x11);
                let p2 = xfs.alloc_phys(POISON_UNWRITTEN);
                let p3 = xfs.alloc_phys(0x00);
                // Populate only the in-EOF half of tail block 3 (bytes past EOF remain zero, as on XFS).
                xfs.disk.lock().unwrap()[p3 as usize..p3 as usize + (BLOCK / 2) as usize]
                    .fill(0x33);
                let mut b_unshared = BTreeMap::new();
                b_unshared.insert(0, SimBlock { phys: p0, unwritten: false });
                b_unshared.insert(2, SimBlock { phys: p2, unwritten: true });
                b_unshared.insert(3, SimBlock { phys: p3, unwritten: false });
                let mut truth_unshared = vec![0u8; (3 * BLOCK + BLOCK / 2) as usize];
                truth_unshared[0..BLOCK as usize].fill(0x11);
                truth_unshared[(3 * BLOCK) as usize..].fill(0x33);
                let ino0 = xfs.alloc_ino();
                xfs.files.insert(
                    ino0,
                    SimFile {
                        ino: ino0,
                        size: truth_unshared.len() as u64,
                        blocks: b_unshared,
                        cow_fork_active: false,
                        truth: truth_unshared,
                    },
                );
                xfs.dir.insert(NAMES[0].to_owned(), ino0);

                // Pre-existing reflink-shared file: blocks 0 & 2 shared, block 1 adjacent unshared.
                let s0 = xfs.alloc_phys(0x44);
                let s1 = xfs.alloc_phys(0x55);
                let s2 = xfs.alloc_phys(0x66);
                let mut b_shared = BTreeMap::new();
                b_shared.insert(0, SimBlock { phys: s0, unwritten: false });
                b_shared.insert(1, SimBlock { phys: s1, unwritten: false });
                b_shared.insert(2, SimBlock { phys: s2, unwritten: false });
                let mut truth_shared = vec![0u8; (3 * BLOCK) as usize];
                truth_shared[0..BLOCK as usize].fill(0x44);
                truth_shared[BLOCK as usize..(2 * BLOCK) as usize].fill(0x55);
                truth_shared[(2 * BLOCK) as usize..(3 * BLOCK) as usize].fill(0x66);
                let ino1 = xfs.alloc_ino();
                xfs.files.insert(
                    ino1,
                    SimFile {
                        ino: ino1,
                        size: truth_shared.len() as u64,
                        blocks: b_shared,
                        cow_fork_active: false,
                        truth: truth_shared,
                    },
                );
                xfs.dir.insert(NAMES[1].to_owned(), ino1);

                // Reflink sibling sharing blocks s0 & s2. Once all directory links and open FDs to
                // `ino2` are gone, `is_phys_shared` naturally drops to false while keeping
                // `ino1.cow_fork_active` intact (matching Linux XFS behavior).
                let ino2 = xfs.alloc_ino();
                let mut b_sib = BTreeMap::new();
                b_sib.insert(0, SimBlock { phys: s0, unwritten: false });
                b_sib.insert(2, SimBlock { phys: s2, unwritten: false });
                let mut truth_sib = vec![0u8; (3 * BLOCK) as usize];
                truth_sib[0..BLOCK as usize].fill(0x44);
                truth_sib[(2 * BLOCK) as usize..(3 * BLOCK) as usize].fill(0x66);
                xfs.files.insert(
                    ino2,
                    SimFile {
                        ino: ino2,
                        size: truth_sib.len() as u64,
                        blocks: b_sib,
                        cow_fork_active: false,
                        truth: truth_sib,
                    },
                );
                xfs.dir.insert(NAMES[2].to_owned(), ino2);

                (xfs, disk)
            }

            fn alloc_ino(&mut self) -> u64 {
                let ino = self.next_ino;
                self.next_ino += 1;
                ino
            }

            fn alloc_fd(&mut self) -> Fdid {
                let fd = self.next_fd;
                self.next_fd += 1;
                fd
            }

            fn alloc_phys(&mut self, fill: u8) -> u64 {
                let mut disk = self.disk.lock().unwrap();
                let phys = disk.len() as u64;
                let new_len = disk.len() + BLOCK as usize;
                disk.resize(new_len, fill);
                phys
            }

            fn copy_to_fresh_phys(&mut self, old_phys: u64) -> u64 {
                let mut disk = self.disk.lock().unwrap();
                let new_phys = disk.len() as u64;
                let copy = disk[old_phys as usize..old_phys as usize + BLOCK as usize].to_vec();
                disk.extend_from_slice(&copy);
                new_phys
            }

            fn make_inode(&self, control_fd: Fdid, ino: u64, size: u64) -> Inode {
                Inode {
                    control_fd,
                    stat: Statx {
                        mask: STATX_BASIC_STATS,
                        mode: (libc::S_IFREG as u16) | 0o644,
                        ino,
                        size,
                        dev_major: 1,
                        dev_minor: 0,
                        ..Statx::default()
                    },
                }
            }

            fn err_reply(errno: i32) -> (Mid, Vec<u8>) {
                let mut w = Writer::with_capacity(4);
                ErrorResp { errno: errno as u32 }.encode(&mut w);
                (MID_ERROR, w.into_vec())
            }

            fn is_phys_shared(&self, phys: u64) -> bool {
                // Derive sharing from all currently live inodes (directory entries and open FDs)
                // so unlinking or renaming over a sibling with an open descriptor or extra hard
                // link keeps its physical blocks marked shared until every reference drops.
                let mut live_inos: std::collections::BTreeSet<u64> =
                    self.dir.values().copied().collect();
                for fd in self.fds.values() {
                    live_inos.insert(fd.ino);
                }
                let mut owners = 0usize;
                for ino in live_inos {
                    if let Some(f) = self.files.get(&ino)
                        && f.blocks.values().any(|b| b.phys == phys)
                    {
                        owners += 1;
                        if owners > 1 {
                            return true;
                        }
                    }
                }
                false
            }

            fn truncate_file(&mut self, ino: u64, new_size: u64) {
                let clamped = new_size.min(MAX_FILE_BYTES);
                let Some(file) = self.files.get(&ino) else {
                    return;
                };
                let old_size = file.size;
                let mut old_partial: Option<(u64, u64, bool)> = None;
                if clamped < old_size && !clamped.is_multiple_of(BLOCK) {
                    let partial_blk = clamped / BLOCK;
                    if let Some(sb) = file.blocks.get(&partial_blk) {
                        let shared = self.is_phys_shared(sb.phys);
                        old_partial = Some((partial_blk, sb.phys, shared || file.cow_fork_active));
                    }
                }
                let relocated_phys = old_partial.and_then(|(_, phys, cow)| {
                    if cow { Some(self.copy_to_fresh_phys(phys)) } else { None }
                });
                let file = self.files.get_mut(&ino).unwrap();
                if clamped < old_size {
                    let keep_blocks = clamped.div_ceil(BLOCK);
                    // Deallocated blocks intentionally remain untouched with stale bytes on `disk`.
                    file.blocks.retain(|&blk, _| blk < keep_blocks);
                    if let Some((partial_blk, _orig_phys, cow)) = old_partial
                        && let Some(sb) = file.blocks.get_mut(&partial_blk)
                    {
                        if cow {
                            file.cow_fork_active = true;
                            sb.phys = relocated_phys.unwrap();
                        }
                        if !sb.unwritten {
                            let tail_start = (clamped % BLOCK) as usize;
                            let mut disk = self.disk.lock().unwrap();
                            disk[sb.phys as usize + tail_start..sb.phys as usize + BLOCK as usize]
                                .fill(0);
                        }
                    }
                }
                file.size = clamped;
                file.truth.resize(clamped as usize, 0);
            }

            fn write_file(&mut self, ino: u64, offset: u64, data: &[u8]) -> u64 {
                if data.is_empty() || offset >= MAX_FILE_BYTES {
                    return 0;
                }
                let write_len = (data.len() as u64).min(MAX_FILE_BYTES - offset);
                let data = &data[..write_len as usize];
                let end = offset + write_len;

                let first_blk = offset / BLOCK;
                let last_blk = (end - 1) / BLOCK;
                for blk in first_blk..=last_blk {
                    let blk_start = blk * BLOCK;
                    let seg_start = offset.max(blk_start);
                    let seg_end = end.min(blk_start + BLOCK);
                    let in_blk_start = (seg_start - blk_start) as usize;
                    let in_blk_end = (seg_end - blk_start) as usize;
                    let src_start = (seg_start - offset) as usize;
                    let src_end = (seg_end - offset) as usize;

                    let existing = self
                        .files
                        .get(&ino)
                        .and_then(|f| f.blocks.get(&blk).map(|b| (b.clone(), f.cow_fork_active)));
                    let target_phys = match existing {
                        None => {
                            let p = self.alloc_phys(0);
                            self.files
                                .get_mut(&ino)
                                .unwrap()
                                .blocks
                                .insert(blk, SimBlock { phys: p, unwritten: false });
                            p
                        }
                        Some((sb, _)) if sb.unwritten => {
                            // Converting unwritten -> written: allocate fresh zeroed block so stale
                            // poison bytes remain at old phys.
                            let shared = self.is_phys_shared(sb.phys);
                            let p = self.alloc_phys(0);
                            let file = self.files.get_mut(&ino).unwrap();
                            if shared {
                                file.cow_fork_active = true;
                            }
                            file.blocks.insert(blk, SimBlock { phys: p, unwritten: false });
                            p
                        }
                        Some((sb, cow_active)) if self.is_phys_shared(sb.phys) || cow_active => {
                            // CoW or speculative CoW fork relocation: old phys keeps stale bytes!
                            let p = self.copy_to_fresh_phys(sb.phys);
                            let file = self.files.get_mut(&ino).unwrap();
                            file.cow_fork_active = true;
                            file.blocks.insert(blk, SimBlock { phys: p, unwritten: false });
                            p
                        }
                        Some((sb, _)) => sb.phys,
                    };
                    let mut disk = self.disk.lock().unwrap();
                    disk[target_phys as usize + in_blk_start..target_phys as usize + in_blk_end]
                        .copy_from_slice(&data[src_start..src_end]);
                }

                let file = self.files.get_mut(&ino).unwrap();
                if end > file.size {
                    file.size = end;
                    file.truth.resize(end as usize, 0);
                }
                file.truth[offset as usize..end as usize].copy_from_slice(data);
                write_len
            }

            fn fallocate_file(&mut self, ino: u64, mode: i32, offset: u64, len: u64) {
                if len == 0 || offset >= MAX_FILE_BYTES {
                    return;
                }
                let end = offset.saturating_add(len).min(MAX_FILE_BYTES);
                let first_blk = offset / BLOCK;
                let last_blk = (end - 1) / BLOCK;
                let punch = (mode & libc::FALLOC_FL_PUNCH_HOLE) != 0;
                let zero_range = (mode & libc::FALLOC_FL_ZERO_RANGE) != 0;
                let keep_size = (mode & libc::FALLOC_FL_KEEP_SIZE) != 0;

                if punch || zero_range {
                    for blk in first_blk..=last_blk {
                        let blk_start = blk * BLOCK;
                        let blk_end = blk_start + BLOCK;
                        let seg_start = offset.max(blk_start);
                        let seg_end = end.min(blk_end);
                        let full_block = seg_start == blk_start && seg_end == blk_end;
                        if full_block {
                            if punch {
                                // Drop block mapping, leaving stale non-zero bytes on `disk`.
                                self.files.get_mut(&ino).unwrap().blocks.remove(&blk);
                            } else {
                                // ZERO_RANGE replaces full block with a fresh unwritten block
                                // poisoned with `POISON_UNWRITTEN`.
                                let p = self.alloc_phys(POISON_UNWRITTEN);
                                self.files
                                    .get_mut(&ino)
                                    .unwrap()
                                    .blocks
                                    .insert(blk, SimBlock { phys: p, unwritten: true });
                            }
                        } else {
                            let existing = self.files.get(&ino).and_then(|f| {
                                f.blocks.get(&blk).map(|b| (b.clone(), f.cow_fork_active))
                            });
                            if let Some((sb, cow_active)) = existing
                                && !sb.unwritten
                            {
                                let target_phys = if self.is_phys_shared(sb.phys) || cow_active {
                                    let p = self.copy_to_fresh_phys(sb.phys);
                                    let file = self.files.get_mut(&ino).unwrap();
                                    file.cow_fork_active = true;
                                    file.blocks.insert(blk, SimBlock { phys: p, unwritten: false });
                                    p
                                } else {
                                    sb.phys
                                };
                                let in_start = (seg_start - blk_start) as usize;
                                let in_end = (seg_end - blk_start) as usize;
                                let mut disk = self.disk.lock().unwrap();
                                disk[target_phys as usize + in_start
                                    ..target_phys as usize + in_end]
                                    .fill(0);
                            }
                        }
                    }
                    let file = self.files.get_mut(&ino).unwrap();
                    if zero_range && !keep_size && end > file.size {
                        file.size = end;
                        file.truth.resize(end as usize, 0);
                    }
                    let zero_end = (end as usize).min(file.truth.len());
                    if (offset as usize) < zero_end {
                        file.truth[offset as usize..zero_end].fill(0);
                    }
                } else {
                    // Allocate unwritten extents for any holes in the range.
                    for blk in first_blk..=last_blk {
                        let has = self.files.get(&ino).is_some_and(|f| f.blocks.contains_key(&blk));
                        if !has {
                            let p = self.alloc_phys(POISON_UNWRITTEN);
                            self.files
                                .get_mut(&ino)
                                .unwrap()
                                .blocks
                                .insert(blk, SimBlock { phys: p, unwritten: true });
                        }
                    }
                    if !keep_size {
                        let file = self.files.get_mut(&ino).unwrap();
                        if end > file.size {
                            file.size = end;
                            file.truth.resize(end as usize, 0);
                        }
                    }
                }
            }
        }

        impl RpcChannel for SimXfs {
            fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
                match mid {
                    MID_MOUNT => {
                        let mut w = Writer::new();
                        MountResp {
                            root: Inode {
                                control_fd: 1,
                                stat: Statx {
                                    mask: STATX_BASIC_STATS,
                                    mode: (libc::S_IFDIR as u16) | 0o755,
                                    ino: 1,
                                    dev_major: 1,
                                    dev_minor: 0,
                                    ..Statx::default()
                                },
                            },
                            max_message_size: MessageLimit::new(self.max_msg).unwrap(),
                            supported_ms: vec![MID_MOUNT, MID_PREAD, MID_PWRITE],
                        }
                        .encode(&mut w)
                        .unwrap();
                        Ok((MID_MOUNT, w.into_vec()))
                    }
                    MID_WALK => {
                        let mut c = Cursor::new(payload);
                        let _dir_fd = c.u64().unwrap();
                        let name = std::str::from_utf8(c.sized_bytes().unwrap()).unwrap();
                        let mut w = Writer::new();
                        if let Some(&ino) = self.dir.get(name) {
                            let size = self.files[&ino].size;
                            let ctrl = self.alloc_fd();
                            self.fds.insert(
                                ctrl,
                                SimFd { ino, is_open: false, readable: false, writable: false },
                            );
                            w.u8(WALK_SUCCESS);
                            w.u16(1);
                            self.make_inode(ctrl, ino, size).encode(&mut w);
                        } else {
                            w.u8(WALK_COMPONENT_DOES_NOT_EXIST);
                            w.u16(0);
                        }
                        Ok((MID_WALK, w.into_vec()))
                    }
                    MID_OPEN_CREATE_AT => {
                        let mut c = Cursor::new(payload);
                        let _common = CreateCommon::decode(&mut c).unwrap();
                        let flags = c.u32().unwrap();
                        let name =
                            std::str::from_utf8(c.sized_bytes().unwrap()).unwrap().to_owned();
                        if self.dir.contains_key(&name) {
                            return Ok(Self::err_reply(libc::EEXIST));
                        }
                        let ino = self.alloc_ino();
                        self.files.insert(
                            ino,
                            SimFile {
                                ino,
                                size: 0,
                                blocks: BTreeMap::new(),
                                cow_fork_active: false,
                                truth: Vec::new(),
                            },
                        );
                        self.dir.insert(name, ino);
                        let ctrl = self.alloc_fd();
                        let open = self.alloc_fd();
                        let acc = (flags as i32) & libc::O_ACCMODE;
                        let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
                        let writable = acc == libc::O_WRONLY || acc == libc::O_RDWR;
                        self.fds.insert(
                            ctrl,
                            SimFd { ino, is_open: false, readable: false, writable: false },
                        );
                        self.fds.insert(open, SimFd { ino, is_open: true, readable, writable });
                        let mut w = Writer::new();
                        self.make_inode(ctrl, ino, 0).encode(&mut w);
                        w.u64(open);
                        Ok((MID_OPEN_CREATE_AT, w.into_vec()))
                    }
                    MID_OPEN_AT => {
                        let mut c = Cursor::new(payload);
                        let ctrl_fd = c.u64().unwrap();
                        let flags = c.u32().unwrap();
                        let Some(ctrl) = self.fds.get(&ctrl_fd).cloned() else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if (flags as i32 & libc::O_TRUNC) != 0 {
                            self.truncate_file(ctrl.ino, 0);
                        }
                        let acc = (flags as i32) & libc::O_ACCMODE;
                        let readable = acc == libc::O_RDONLY || acc == libc::O_RDWR;
                        let writable = acc == libc::O_WRONLY || acc == libc::O_RDWR;
                        let open = self.alloc_fd();
                        self.fds.insert(
                            open,
                            SimFd { ino: ctrl.ino, is_open: true, readable, writable },
                        );
                        let mut w = Writer::with_capacity(8);
                        w.u64(open);
                        Ok((MID_OPEN_AT, w.into_vec()))
                    }
                    MID_LINK_AT => {
                        let mut c = Cursor::new(payload);
                        let src_ctrl_fd = c.u64().unwrap();
                        let new_name =
                            std::str::from_utf8(c.sized_bytes().unwrap()).unwrap().to_owned();
                        let Some(src) = self.fds.get(&src_ctrl_fd).cloned() else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if self.dir.contains_key(&new_name) {
                            return Ok(Self::err_reply(libc::EEXIST));
                        }
                        self.dir.insert(new_name, src.ino);
                        let ctrl = self.alloc_fd();
                        let size = self.files[&src.ino].size;
                        self.fds.insert(
                            ctrl,
                            SimFd {
                                ino: src.ino,
                                is_open: false,
                                readable: false,
                                writable: false,
                            },
                        );
                        let mut w = Writer::new();
                        self.make_inode(ctrl, src.ino, size).encode(&mut w);
                        Ok((MID_LINK_AT, w.into_vec()))
                    }
                    MID_INTERNAL_FIEMAP => {
                        let req = FiemapReq::decode(&mut Cursor::new(payload)).unwrap();
                        let Some(fd_info) = self.fds.get(&req.fd) else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        let file = &self.files[&fd_info.ino];
                        // Return at most 2 extents per page to force multi-page pagination.
                        let page_limit = (req.max_extents as usize).min(2);
                        let mut all: Vec<FiemapExtentWire> = file
                            .blocks
                            .iter()
                            .filter_map(|(&blk, sb)| {
                                let logical = blk * BLOCK;
                                if logical + BLOCK <= req.start {
                                    return None;
                                }
                                let mut flags = 0u32;
                                if sb.unwritten {
                                    flags |= FIEMAP_EXTENT_UNWRITTEN;
                                }
                                if self.is_phys_shared(sb.phys) {
                                    flags |= FIEMAP_EXTENT_SHARED;
                                }
                                Some(FiemapExtentWire {
                                    logical,
                                    physical: sb.phys,
                                    length: BLOCK,
                                    flags,
                                })
                            })
                            .collect();
                        let complete = all.len() <= page_limit;
                        if !complete {
                            all.truncate(page_limit);
                        } else if let Some(last) = all.last_mut() {
                            last.flags |= FIEMAP_EXTENT_LAST;
                        }
                        let resp = FiemapResp {
                            dev_major: 1,
                            dev_minor: 0,
                            ino: file.ino,
                            file_size: file.size,
                            complete,
                            extents: all,
                        };
                        let mut w = Writer::new();
                        resp.encode(&mut w).unwrap();
                        Ok((MID_INTERNAL_FIEMAP, w.into_vec()))
                    }
                    MID_PREAD => {
                        let mut c = Cursor::new(payload);
                        let offset = c.u64().unwrap();
                        let fd = c.u64().unwrap();
                        let count = c.u32().unwrap();
                        let Some(fd_info) = self.fds.get(&fd) else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if !fd_info.is_open || !fd_info.readable {
                            return Ok(Self::err_reply(libc::EBADF));
                        }
                        let file = &self.files[&fd_info.ino];
                        let cap = self.max_msg.saturating_sub(8);
                        let want = count.min(cap) as u64;
                        let bytes = if offset >= file.size || want == 0 {
                            &[][..]
                        } else {
                            let end = offset.saturating_add(want).min(file.size) as usize;
                            &file.truth[offset as usize..end]
                        };
                        let mut w = Writer::with_capacity(8 + bytes.len());
                        w.u64(bytes.len() as u64);
                        w.bytes(bytes);
                        Ok((MID_PREAD, w.into_vec()))
                    }
                    MID_PWRITE => {
                        let mut c = Cursor::new(payload);
                        let offset = c.u64().unwrap();
                        let fd = c.u64().unwrap();
                        let count = c.u32().unwrap() as usize;
                        let data = c.take(count).unwrap().to_vec();
                        let Some(fd_info) = self.fds.get(&fd).cloned() else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if !fd_info.is_open || !fd_info.writable {
                            return Ok(Self::err_reply(libc::EBADF));
                        }
                        let written = self.write_file(fd_info.ino, offset, &data);
                        let mut w = Writer::with_capacity(8);
                        w.u64(written);
                        Ok((MID_PWRITE, w.into_vec()))
                    }
                    MID_SET_STAT => {
                        let req = SetStatReq::decode(&mut Cursor::new(payload)).unwrap();
                        let Some(fd_info) = self.fds.get(&req.fd).cloned() else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if req.mask & STATX_SIZE != 0 {
                            self.truncate_file(fd_info.ino, req.size);
                        }
                        Ok((MID_SET_STAT, vec![0u8; 8]))
                    }
                    MID_FALLOCATE => {
                        let mut c = Cursor::new(payload);
                        let fd = c.u64().unwrap();
                        let mode = c.i32().unwrap();
                        let offset = c.u64().unwrap();
                        let len = c.u64().unwrap();
                        let Some(fd_info) = self.fds.get(&fd).cloned() else {
                            return Ok(Self::err_reply(libc::EBADF));
                        };
                        if !fd_info.is_open || !fd_info.writable {
                            return Ok(Self::err_reply(libc::EBADF));
                        }
                        self.fallocate_file(fd_info.ino, mode, offset, len);
                        Ok((MID_FALLOCATE, Vec::new()))
                    }
                    MID_UNLINK_AT => {
                        let mut c = Cursor::new(payload);
                        let name =
                            std::str::from_utf8(c.sized_bytes().unwrap()).unwrap().to_owned();
                        if self.dir.remove(&name).is_none() {
                            return Ok(Self::err_reply(libc::ENOENT));
                        }
                        Ok((MID_UNLINK_AT, Vec::new()))
                    }
                    MID_RENAME_AT => {
                        let mut c = Cursor::new(payload);
                        let from =
                            std::str::from_utf8(c.sized_bytes().unwrap()).unwrap().to_owned();
                        let to = std::str::from_utf8(c.sized_bytes().unwrap()).unwrap().to_owned();
                        let Some(&src_ino) = self.dir.get(&from) else {
                            return Ok(Self::err_reply(libc::ENOENT));
                        };
                        // POSIX rename(2): if `from` and `to` refer to the same inode, do nothing.
                        if self.dir.get(&to) != Some(&src_ino) {
                            self.dir.remove(&from);
                            self.dir.insert(to, src_ino);
                        }
                        Ok((MID_RENAME_AT, Vec::new()))
                    }
                    MID_CLOSE => {
                        let fds = Cursor::new(payload).fd_array(MAX_BATCH_FDS).unwrap();
                        for fd in fds {
                            self.fds.remove(&fd);
                        }
                        Ok((MID_CLOSE, Vec::new()))
                    }
                    other => Ok((other, Vec::new())),
                }
            }
        }

        #[derive(Clone, Debug)]
        enum FsOp {
            OpenCreate { name_idx: usize, flags_kind: u8 },
            WalkAndOpen { name_idx: usize, flags_kind: u8 },
            HardLink { ctrl_idx: usize, to_name_idx: usize },
            PRead { fd_idx: usize, offset: u64, count: u32 },
            PWrite { fd_idx: usize, offset: u64, len: usize, fill: u8 },
            SetStatSize { fd_idx: usize, new_size: u64, size_mask: bool },
            Fallocate { fd_idx: usize, mode_kind: u8, offset: u64, len: u64 },
            Unlink { name_idx: usize },
            Rename { from_idx: usize, to_idx: usize },
            CloseFd { fd_idx: usize },
            ReconnectSession,
        }

        fn edge_offset() -> impl Strategy<Value = u64> {
            prop_oneof![
                4 => prop_oneof![
                    Just(0u64),
                    Just(1u64),
                    Just(BLOCK - 1),
                    Just(BLOCK),
                    Just(BLOCK + 1),
                    Just(2 * BLOCK),
                    Just(3 * BLOCK - 1),
                    Just(3 * BLOCK),
                    Just(3 * BLOCK + BLOCK / 2),
                    Just(MAX_FILE_BYTES - 1),
                    Just(MAX_FILE_BYTES),
                ],
                6 => 0u64..=(MAX_FILE_BYTES + BLOCK),
            ]
        }

        fn edge_read_count() -> impl Strategy<Value = u32> {
            prop_oneof![
                4 => prop_oneof![
                    Just(0u32),
                    Just(1u32),
                    Just((BLOCK - 1) as u32),
                    Just(BLOCK as u32),
                    Just((BLOCK + 1) as u32),
                    Just((4 * BLOCK) as u32),
                    Just(4096u32),
                ],
                6 => 0u32..=(MAX_FILE_BYTES as u32 + BLOCK as u32),
            ]
        }

        fn fs_ops() -> impl Strategy<Value = Vec<FsOp>> {
            let op = prop_oneof![
                3 => (0usize..NAMES.len(), 0u8..3)
                    .prop_map(|(name_idx, flags_kind)| FsOp::OpenCreate { name_idx, flags_kind }),
                4 => (0usize..NAMES.len(), 0u8..4)
                    .prop_map(|(name_idx, flags_kind)| FsOp::WalkAndOpen { name_idx, flags_kind }),
                1 => (any::<usize>(), 0usize..NAMES.len())
                    .prop_map(|(ctrl_idx, to_name_idx)| FsOp::HardLink { ctrl_idx, to_name_idx }),
                8 => (any::<usize>(), edge_offset(), edge_read_count())
                    .prop_map(|(fd_idx, offset, count)| FsOp::PRead { fd_idx, offset, count }),
                7 => (any::<usize>(), edge_offset(), 0usize..=(3 * BLOCK as usize), 1u8..=250)
                    .prop_map(|(fd_idx, offset, len, fill)| FsOp::PWrite {
                        fd_idx,
                        offset,
                        len,
                        fill,
                    }),
                4 => (any::<usize>(), edge_offset(), prop::bool::weighted(0.8))
                    .prop_map(|(fd_idx, new_size, size_mask)| FsOp::SetStatSize {
                        fd_idx,
                        new_size,
                        size_mask,
                    }),
                4 => (any::<usize>(), 0u8..4, edge_offset(), 0u64..=(4 * BLOCK))
                    .prop_map(|(fd_idx, mode_kind, offset, len)| FsOp::Fallocate {
                        fd_idx,
                        mode_kind,
                        offset,
                        len,
                    }),
                2 => (0usize..NAMES.len()).prop_map(|name_idx| FsOp::Unlink { name_idx }),
                2 => (0usize..NAMES.len(), 0usize..NAMES.len())
                    .prop_map(|(from_idx, to_idx)| FsOp::Rename { from_idx, to_idx }),
                2 => any::<usize>().prop_map(|fd_idx| FsOp::CloseFd { fd_idx }),
                1 => Just(FsOp::ReconnectSession),
            ];
            prop::collection::vec(op, 1..=48)
        }

        fn flags_for(kind: u8) -> u32 {
            match kind {
                0 => libc::O_RDONLY as u32,
                1 => libc::O_RDWR as u32,
                2 => libc::O_WRONLY as u32,
                _ => (libc::O_RDWR | libc::O_TRUNC) as u32,
            }
        }

        fn verify_pread(
            ch: &mut FiemapInterceptChannel<SimXfs>,
            fd: Fdid,
            offset: u64,
            count: u32,
            max_msg: u32,
        ) -> Result<(), TestCaseError> {
            let req = CowMockChannel::pread_req(fd, offset, count);
            let (mid, body) = ch.call(MID_PREAD, &req).unwrap();
            let fd_info = ch.inner.fds.get(&fd).cloned();
            match fd_info {
                Some(info) if info.is_open && info.readable => {
                    prop_assert_eq!(mid, MID_PREAD, "readable open fd {} must succeed", fd);
                    let mut c = Cursor::new(&body);
                    let num_read = c.u64().unwrap() as usize;
                    prop_assert_eq!(num_read, c.remaining());
                    let got = &body[8..];
                    let truth = &ch.inner.files[&info.ino].truth;
                    let cap = max_msg.saturating_sub(8) as u64;
                    let want = u64::from(count).min(cap);
                    let expected = if offset >= truth.len() as u64 || want == 0 {
                        &[][..]
                    } else {
                        let end = offset.saturating_add(want).min(truth.len() as u64) as usize;
                        &truth[offset as usize..end]
                    };
                    prop_assert_eq!(
                        got,
                        expected,
                        "STALE/CORRUPT PREAD on fd={} ino={} offset={} count={}",
                        fd,
                        info.ino,
                        offset,
                        count,
                    );
                }
                _ => {
                    prop_assert_eq!(mid, MID_ERROR, "non-readable/closed fd {} must fail", fd);
                }
            }
            Ok(())
        }

        proptest! {
            #[test]
            fn fiemap_intercept_never_returns_stale_bytes_across_mutations_and_cow(
                ops in fs_ops(),
                cow_cap in prop_oneof![Just(0usize), Just(2usize), Just(4usize), Just(64usize)],
            ) {
                let max_msg = 4096u32;
                let (xfs, disk) = SimXfs::new(max_msg);
                let mount_cow = MountCowState::with_cap(cow_cap);
                let mut session = FiemapSessionState::with_mount_cow(
                    Arc::new(MemDiskReader(Arc::clone(&disk))),
                    Arc::clone(&mount_cow),
                );
                let mut ch = FiemapInterceptChannel::new(xfs, Arc::clone(&session));
                ch.call(MID_MOUNT, &[]).unwrap();

                let mut ctrl_fds: Vec<Fdid> = Vec::new();
                let mut open_fds: Vec<Fdid> = Vec::new();

                // Open the two pre-existing files initially so early ops have live FDs.
                for name in [NAMES[0], NAMES[1]] {
                    let mut w = Writer::new();
                    w.u64(1);
                    w.sized_bytes(name.as_bytes()).unwrap();
                    let (mid, body) = ch.call(MID_WALK, w.as_slice()).unwrap();
                    prop_assert_eq!(mid, MID_WALK);
                    let mut c = Cursor::new(&body);
                    prop_assert_eq!(c.u8().unwrap(), WALK_SUCCESS);
                    prop_assert_eq!(c.u16().unwrap(), 1);
                    let inode = Inode::decode(&mut c).unwrap();
                    ctrl_fds.push(inode.control_fd);
                    let mut ow = Writer::new();
                    ow.u64(inode.control_fd);
                    ow.u32(libc::O_RDWR as u32);
                    ow.u32(0);
                    let (omid, obody) = ch.call(MID_OPEN_AT, ow.as_slice()).unwrap();
                    prop_assert_eq!(omid, MID_OPEN_AT);
                    open_fds.push(Cursor::new(&obody).u64().unwrap());
                }

                for op in ops {
                    match op {
                        FsOp::OpenCreate { name_idx, flags_kind } => {
                            let name = NAMES[name_idx];
                            let mut w = Writer::new();
                            CreateCommon { dir_fd: 1, uid: 0, gid: 0, mode: 0o644 }.encode(&mut w);
                            w.u32(flags_for(flags_kind));
                            w.sized_bytes(name.as_bytes()).unwrap();
                            let (mid, body) = ch.call(MID_OPEN_CREATE_AT, w.as_slice()).unwrap();
                            if mid == MID_OPEN_CREATE_AT {
                                let mut c = Cursor::new(&body);
                                let inode = Inode::decode(&mut c).unwrap();
                                let open_fd = c.u64().unwrap();
                                ctrl_fds.push(inode.control_fd);
                                open_fds.push(open_fd);
                            }
                        }
                        FsOp::WalkAndOpen { name_idx, flags_kind } => {
                            let name = NAMES[name_idx];
                            let mut w = Writer::new();
                            w.u64(1);
                            w.sized_bytes(name.as_bytes()).unwrap();
                            let (mid, body) = ch.call(MID_WALK, w.as_slice()).unwrap();
                            if mid == MID_WALK {
                                let mut c = Cursor::new(&body);
                                if c.u8().unwrap() == WALK_SUCCESS && c.u16().unwrap() == 1 {
                                    let inode = Inode::decode(&mut c).unwrap();
                                    ctrl_fds.push(inode.control_fd);
                                    let mut ow = Writer::new();
                                    ow.u64(inode.control_fd);
                                    ow.u32(flags_for(flags_kind));
                                    ow.u32(0);
                                    let (omid, obody) = ch.call(MID_OPEN_AT, ow.as_slice()).unwrap();
                                    if omid == MID_OPEN_AT {
                                        open_fds.push(Cursor::new(&obody).u64().unwrap());
                                    }
                                }
                            }
                        }
                        FsOp::HardLink { ctrl_idx, to_name_idx } => {
                            if !ctrl_fds.is_empty() {
                                let src_ctrl = ctrl_fds[ctrl_idx % ctrl_fds.len()];
                                let mut w = Writer::new();
                                w.u64(src_ctrl);
                                w.sized_bytes(NAMES[to_name_idx].as_bytes()).unwrap();
                                let (mid, body) = ch.call(MID_LINK_AT, w.as_slice()).unwrap();
                                if mid == MID_LINK_AT {
                                    let inode = Inode::decode(&mut Cursor::new(&body)).unwrap();
                                    ctrl_fds.push(inode.control_fd);
                                }
                            }
                        }
                        FsOp::PRead { fd_idx, offset, count } => {
                            if !open_fds.is_empty() {
                                let fd = open_fds[fd_idx % open_fds.len()];
                                verify_pread(&mut ch, fd, offset, count, max_msg)?;
                            }
                        }
                        FsOp::PWrite { fd_idx, offset, len, fill } => {
                            if !open_fds.is_empty() {
                                let fd = open_fds[fd_idx % open_fds.len()];
                                let data: Vec<u8> = (0..len)
                                    .map(|i| fill.wrapping_add((i % 29) as u8))
                                    .collect();
                                let req = CowMockChannel::pwrite_req(fd, offset, &data);
                                ch.call(MID_PWRITE, &req).unwrap();
                            }
                        }
                        FsOp::SetStatSize { fd_idx, new_size, size_mask } => {
                            let all_len = ctrl_fds.len() + open_fds.len();
                            if all_len > 0 {
                                let pick = fd_idx % all_len;
                                let fd = if pick < ctrl_fds.len() {
                                    ctrl_fds[pick]
                                } else {
                                    open_fds[pick - ctrl_fds.len()]
                                };
                                let mut w = Writer::new();
                                SetStatReq {
                                    fd,
                                    mask: if size_mask { STATX_SIZE } else { STATX_MODE },
                                    mode: 0o644,
                                    uid: 0,
                                    gid: 0,
                                    size: new_size,
                                    atime_sec: 0,
                                    atime_nsec: 0,
                                    mtime_sec: 0,
                                    mtime_nsec: 0,
                                }
                                .encode(&mut w);
                                ch.call(MID_SET_STAT, w.as_slice()).unwrap();
                            }
                        }
                        FsOp::Fallocate { fd_idx, mode_kind, offset, len } => {
                            if !open_fds.is_empty() {
                                let fd = open_fds[fd_idx % open_fds.len()];
                                let mode = match mode_kind {
                                    0 => 0,
                                    1 => libc::FALLOC_FL_KEEP_SIZE,
                                    2 => libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                                    _ => libc::FALLOC_FL_ZERO_RANGE,
                                };
                                let mut w = Writer::with_capacity(28);
                                w.u64(fd);
                                w.i32(mode);
                                w.u64(offset);
                                w.u64(len);
                                ch.call(MID_FALLOCATE, w.as_slice()).unwrap();
                            }
                        }
                        FsOp::Unlink { name_idx } => {
                            let mut w = Writer::new();
                            w.sized_bytes(NAMES[name_idx].as_bytes()).unwrap();
                            ch.call(MID_UNLINK_AT, w.as_slice()).unwrap();
                        }
                        FsOp::Rename { from_idx, to_idx } => {
                            let mut w = Writer::new();
                            w.sized_bytes(NAMES[from_idx].as_bytes()).unwrap();
                            w.sized_bytes(NAMES[to_idx].as_bytes()).unwrap();
                            ch.call(MID_RENAME_AT, w.as_slice()).unwrap();
                        }
                        FsOp::CloseFd { fd_idx } => {
                            if !open_fds.is_empty() {
                                let fd = open_fds.swap_remove(fd_idx % open_fds.len());
                                let mut w = Writer::new();
                                w.fd_array(&[fd]).unwrap();
                                ch.call(MID_CLOSE, w.as_slice()).unwrap();
                            }
                        }
                        FsOp::ReconnectSession => {
                            // Close old session FDs and reconnect with a fresh FiemapSessionState
                            // sharing the same mount-lifetime `MountCowState`.
                            let to_close: Vec<Fdid> =
                                ctrl_fds.drain(..).chain(open_fds.drain(..)).collect();
                            if !to_close.is_empty() {
                                let mut w = Writer::new();
                                w.fd_array(&to_close).unwrap();
                                ch.call(MID_CLOSE, w.as_slice()).unwrap();
                            }
                            prop_assert_eq!(
                                session.total_extents.load(Ordering::Acquire),
                                0,
                                "extent budget must return to 0 after closing all FDs",
                            );
                            let inner = ch.inner;
                            session = FiemapSessionState::with_mount_cow(
                                Arc::new(MemDiskReader(Arc::clone(&disk))),
                                Arc::clone(&mount_cow),
                            );
                            ch = FiemapInterceptChannel::new(inner, Arc::clone(&session));
                            ch.call(MID_MOUNT, &[]).unwrap();
                        }
                    }
                }

                // Final full-file verification across every surviving open FD.
                for &fd in &open_fds {
                    verify_pread(&mut ch, fd, 0, max_msg - 8, max_msg)?;
                }

                // Closing every remaining FD must release all cached extent budget cleanly.
                let remaining: Vec<Fdid> = ctrl_fds.drain(..).chain(open_fds.drain(..)).collect();
                if !remaining.is_empty() {
                    let mut w = Writer::new();
                    w.fd_array(&remaining).unwrap();
                    ch.call(MID_CLOSE, w.as_slice()).unwrap();
                }
                prop_assert_eq!(session.total_extents.load(Ordering::Acquire), 0);
            }

            #[test]
            fn extent_map_inplace_and_read_via_extents_match_byte_oracle(
                file_size in 0u64..=256,
                raw_segments in prop::collection::vec(
                    (0u64..=256, 0u64..=64, any::<bool>(), any::<bool>()),
                    0..=12,
                ),
                queries in prop::collection::vec(
                    (
                        prop_oneof![
                            Just(0u64),
                            Just(1u64),
                            Just(u64::MAX - 1),
                            Just(u64::MAX),
                            0u64..=270,
                        ],
                        prop_oneof![
                            Just(0u64),
                            Just(1u64),
                            Just(u64::MAX),
                            0u64..=270,
                        ],
                    ),
                    1..=16,
                ),
            ) {
                // Build a valid sorted, non-overlapping ExtentMap and backing disk with distinct
                // non-zero bytes for every physical offset (so any misread of a hole or unwritten
                // extent immediately differs from 0).
                let mut cursor = 0u64;
                let mut phys = 0u64;
                let mut extents = Vec::new();
                let mut model_bytes = vec![0u8; file_size as usize];
                let mut model_inplace = vec![false; file_size as usize];

                for (gap, len, unwritten, shared) in raw_segments {
                    let logical = cursor.saturating_add(gap % 24);
                    if len == 0 || logical >= 256 {
                        continue;
                    }
                    let clamped_len = len.min(256 - logical);
                    extents.push(CachedExtent {
                        logical,
                        physical: phys,
                        length: clamped_len,
                        unwritten,
                        shared,
                    });
                    for off in 0..clamped_len {
                        let log_idx = (logical + off) as usize;
                        if log_idx < file_size as usize {
                            if !unwritten {
                                model_bytes[log_idx] = (((phys + off) % 251) + 1) as u8;
                            }
                            if !unwritten && !shared {
                                model_inplace[log_idx] = true;
                            }
                        }
                    }
                    cursor = logical + clamped_len;
                    phys += clamped_len;
                }

                struct PatternDisk;
                impl DaxHostReader for PatternDisk {
                    fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> io::Result<()> {
                        for (i, b) in out.iter_mut().enumerate() {
                            *b = (((disk_off + i as u64) % 251) + 1) as u8;
                        }
                        Ok(())
                    }
                }

                let map = ExtentMap { file_size, extents };
                for (offset, len) in queries {
                    let expected_inplace = match offset.checked_add(len) {
                        Some(end) if end <= file_size => {
                            model_inplace[offset as usize..end as usize].iter().all(|&ok| ok)
                        }
                        _ => false,
                    };
                    prop_assert_eq!(
                        map.is_inplace_mapped(offset, len),
                        expected_inplace,
                        "is_inplace_mapped({}, {}) mismatch on file_size={}",
                        offset,
                        len,
                        file_size,
                    );

                    let count = len.min(u64::from(u32::MAX)) as u32;
                    let out = read_via_extents(&map, offset, count, &PatternDisk).unwrap().unwrap();
                    let mut c = Cursor::new(&out);
                    let got_len = c.u64().unwrap() as usize;
                    prop_assert_eq!(got_len, c.remaining());
                    let expected_slice = if count == 0 || offset >= file_size {
                        &[][..]
                    } else {
                        let end = offset.saturating_add(u64::from(count)).min(file_size) as usize;
                        &model_bytes[offset as usize..end]
                    };
                    prop_assert_eq!(&out[8..], expected_slice);
                }
            }

            #[test]
            fn append_validated_extents_rejects_disallowed_flags_overlaps_and_overflows(
                logical in prop_oneof![Just(0u64), Just(u64::MAX - 1), Just(u64::MAX), 0u64..=4096],
                physical in prop_oneof![Just(0u64), Just(u64::MAX - 1), Just(u64::MAX), 0u64..=4096],
                length in prop_oneof![Just(0u64), Just(1u64), Just(2u64), Just(4096u64), Just(u64::MAX)],
                flags in prop_oneof![
                    Just(0u32),
                    Just(ALLOWED_FIEMAP_FLAGS),
                    Just(FIEMAP_EXTENT_DELALLOC),
                    Just(FIEMAP_EXTENT_UNKNOWN),
                    any::<u32>(),
                ],
                prev_end in 0u64..=4096,
            ) {
                let mut out = if prev_end > 0 {
                    vec![CachedExtent {
                        logical: 0,
                        physical: 0,
                        length: prev_end,
                        unwritten: false,
                        shared: false,
                    }]
                } else {
                    Vec::new()
                };
                let raw = [FiemapExtentWire { logical, physical, length, flags }];
                let ok = append_validated_extents(&mut out, &raw);
                let expected_ok = if length == 0 {
                    true
                } else {
                    (flags & !ALLOWED_FIEMAP_FLAGS) == 0
                        && logical.checked_add(length).is_some()
                        && physical.checked_add(length).is_some()
                        && logical >= prev_end
                };
                prop_assert_eq!(ok, expected_ok);
            }

            #[test]
            fn mount_cow_state_never_promotes_mutated_or_overflowed_unproven_inodes(
                cap in 0usize..=4,
                ops in prop::collection::vec((0u8..4, 1u64..=8), 1..=48),
            ) {
                let state = MountCowState::with_cap(cap);
                // Track inodes that have EVER been mutated while not proven_unshared.
                let mut tainted: HashSet<u64> = HashSet::new();
                for (kind, ino) in ops {
                    let key = InodeKey { dev_major: 1, dev_minor: 0, ino };
                    match kind {
                        0 => {
                            // Fresh O_CREAT | O_EXCL inode (or recreated inode number).
                            state.mark_freshly_created(key);
                            tainted.remove(&ino);
                        }
                        1 => {
                            // Complete FIEMAP with zero shared extents.
                            let promoted = state.observe_complete_fiemap(key, false);
                            if tainted.contains(&ino) {
                                prop_assert!(
                                    !promoted,
                                    "tainted unproven inode {ino} must never be promoted",
                                );
                            }
                        }
                        2 => {
                            // Complete FIEMAP with a shared extent.
                            let promoted = state.observe_complete_fiemap(key, true);
                            prop_assert!(!promoted);
                            prop_assert!(!state.is_proven_unshared(key));
                        }
                        _ => {
                            // Mutation on inode.
                            let safe = state.record_mutation_and_check_inplace_safe(key);
                            if !safe {
                                tainted.insert(ino);
                            }
                        }
                    }
                    // `proven_unshared` cardinality must never exceed `cap`.
                    let inner = state.inner.read().unwrap();
                    prop_assert!(inner.proven_unshared.len() <= cap);
                    prop_assert!(inner.unproven_mutated.len() <= cap);
                }
            }
        }
    }
}
