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
//! - Mutating RPCs (`MID_PWRITE`, `MID_SET_STAT` with `STATX_SIZE`, `MID_FALLOCATE`) hold
//!   `io_lock.write()` across the guest RPC so reads and mutations on the same inode are strictly
//!   linearizable without blocking reads on other inodes.
//! - In-place `MID_PWRITE` strictly inside existing non-unwritten, non-shared extents within
//!   `file_size` preserves the cached extent map (XFS with `reflink=0` overwrites the same DAX
//!   blocks in place); any write extending EOF or touching a hole, unwritten, or shared extent
//!   invalidates the cached map.
//! - Any extent with non-bypassable Linux `FIEMAP_EXTENT_*` flags (`DELALLOC`, `UNKNOWN`,
//!   `ENCODED`, `DATA_ENCRYPTED`, `NOT_ALIGNED`, `DATA_INLINE`, `DATA_TAIL`) or files exceeding
//!   `MAX_CACHED_EXTENTS` cleanly fall back to guest `MID_PREAD`.

use crate::external_dax::DaxHostReader;
use crate::transport::RpcChannel;
use cladefs_lisafs_guest::wire::{
    CreateCommon, Cursor, DEFAULT_MAX_MESSAGE_SIZE, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_MERGED,
    FIEMAP_EXTENT_SHARED, FIEMAP_EXTENT_UNWRITTEN, Fdid, FiemapExtentWire, FiemapReq, FiemapResp,
    Inode, MAX_BATCH_FDS, MAX_FIEMAP_EXTENTS, MID_CLOSE, MID_FALLOCATE, MID_INTERNAL_FIEMAP,
    MID_LINK_AT, MID_MOUNT, MID_OPEN_AT, MID_OPEN_CREATE_AT, MID_PREAD, MID_PWRITE, MID_SET_STAT,
    MID_WALK, Mid, MountResp, STATX_SIZE, SetStatReq, Writer,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// Maximum extents cached for a single inode; more fragmented files fall back to guest `PRead`.
const MAX_CACHED_EXTENTS: usize = 2048;

/// Maximum total cached extents across all open inodes in one session (~4 MiB of `CachedExtent`
/// entries; board 17007). Beyond this cap, uncached files cleanly fall back to guest `PRead` until
/// open files close and release their cached extents.
const MAX_TOTAL_CACHED_EXTENTS: usize = 131_072;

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
}

impl InodeSlot {
    fn new(total_extents: Arc<AtomicUsize>) -> Self {
        Self { io_lock: RwLock::new(()), cache: RwLock::new(CacheState::Unloaded), total_extents }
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
}

/// Shared per-connection `FIEMAP` read-bypass state spanning the main LISAFS UDS and all
/// `flipcall` channels of one mounted LISAFS client session.
pub struct FiemapSessionState {
    reader: Arc<dyn DaxHostReader>,
    max_message_size: AtomicU32,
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
        Arc::new(Self {
            reader,
            max_message_size: AtomicU32::new(DEFAULT_MAX_MESSAGE_SIZE),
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
        }
    }

    fn record_fd(&self, fdid: Fdid, inode: InodeKey, kind: FdKind, is_regular: bool) {
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        // If `fdid` was somehow reused without observing an intermediate close, release old ref.
        if let Some(old) = table.fds.remove(&fdid) {
            decrement_inode_ref(&mut table.inodes, old.inode);
        }
        let slot = match table.inodes.get_mut(&inode) {
            Some(entry) => {
                entry.ref_count = entry.ref_count.saturating_add(1);
                Arc::clone(&entry.slot)
            }
            None => {
                let slot = Arc::new(InodeSlot::new(Arc::clone(&self.total_extents)));
                table.inodes.insert(inode, InodeEntry { slot: Arc::clone(&slot), ref_count: 1 });
                slot
            }
        };
        table.fds.insert(fdid, FdMeta { inode, slot, kind, is_regular });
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
        let max_msg = u64::from(self.session.max_message_size.load(Ordering::Acquire));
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
            let res = self.inner.call(MID_PWRITE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        let Some(meta) = self.session.lookup_fd(fd_id) else {
            let res = self.inner.call(MID_PWRITE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };

        let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
        let res = self.inner.call(MID_PWRITE, payload)?;
        if res.0 == MID_PWRITE
            && let Ok(written) = Cursor::new(&res.1).u64()
        {
            let mut cache = meta.slot.cache.write().unwrap_or_else(|e| e.into_inner());
            let preserve = match &*cache {
                CacheState::Cached(map) => written > 0 && map.is_inplace_mapped(offset, written),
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
            let res = self.inner.call(MID_SET_STAT, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        if req.mask & STATX_SIZE == 0 {
            return self.inner.call(MID_SET_STAT, payload);
        }
        if let Some(meta) = self.session.lookup_fd(req.fd) {
            let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
            let res = self.inner.call(MID_SET_STAT, payload)?;
            meta.slot.invalidate();
            Ok(res)
        } else {
            let res = self.inner.call(MID_SET_STAT, payload)?;
            self.session.invalidate_all();
            Ok(res)
        }
    }

    fn handle_open_at(&mut self, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        let mut rc = Cursor::new(payload);
        let parsed = (rc.u64().ok(), rc.u32().ok());
        let (Some(ctrl_fd), Some(flags)) = parsed else {
            return self.inner.call(MID_OPEN_AT, payload);
        };
        let truncates = (flags as i32 & libc::O_TRUNC) != 0;
        if truncates {
            if let Some(meta) = self.session.lookup_fd(ctrl_fd) {
                let res = {
                    let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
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
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            self.session.invalidate_all();
            return Ok(res);
        };
        if let Some(meta) = self.session.lookup_fd(fd_id) {
            let _io = meta.slot.io_lock.write().unwrap_or_else(|e| e.into_inner());
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            meta.slot.invalidate();
            Ok(res)
        } else {
            let res = self.inner.call(MID_FALLOCATE, payload)?;
            self.session.invalidate_all();
            Ok(res)
        }
    }

    fn observe_success(&self, req_mid: Mid, req_payload: &[u8], resp_body: &[u8]) {
        match req_mid {
            MID_MOUNT => {
                if let Ok(mount) = MountResp::decode(&mut Cursor::new(resp_body)) {
                    self.session.max_message_size.store(mount.max_message_size, Ordering::Release);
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
                    self.session.record_fd(inode.control_fd, key, FdKind::Control, is_regular);
                    self.session.record_fd(open_fd, key, FdKind::Open { readable }, is_regular);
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
    let offset = c.u64().ok()?;
    let fd_id = c.u64().ok()?;
    let count = c.u32().ok()?;
    let _pad = c.u32().ok()?;
    Some((offset, fd_id, count))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_pwrite_header(payload: &[u8]) -> Option<(u64, Fdid)> {
    let mut c = Cursor::new(payload);
    let offset = c.u64().ok()?;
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
    use cladefs_lisafs_guest::wire::FiemapExtentWire;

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

    #[test]
    fn poisoned_inode_slot_drop_releases_extent_budget() {
        let total = Arc::new(AtomicUsize::new(10));
        let slot = Arc::new(InodeSlot::new(Arc::clone(&total)));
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
}
