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
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Maximum extents cached for a single inode; more fragmented files fall back to guest `PRead`.
const MAX_CACHED_EXTENTS: usize = 2048;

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
    Unbypassable,
}

struct InodeSlot {
    /// Serializes mutations (`PWrite`, `SetStat(size)`, `FAllocate`) against concurrent host
    /// `PRead`s on this inode while allowing parallel readers across all `flipcall` channels.
    ///
    /// Lock ordering: NEVER acquired while holding `FiemapSessionState::table`.
    io_lock: RwLock<()>,
    cache: RwLock<CacheState>,
}

impl InodeSlot {
    fn new() -> Self {
        Self { io_lock: RwLock::new(()), cache: RwLock::new(CacheState::Unloaded) }
    }

    fn invalidate(&self) {
        *self.cache.write().unwrap_or_else(|e| e.into_inner()) = CacheState::Unloaded;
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
                let slot = Arc::new(InodeSlot::new());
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
        let needs_load = matches!(
            *meta.slot.cache.read().unwrap_or_else(|e| e.into_inner()),
            CacheState::Unloaded
        );
        if needs_load {
            let loaded = self.fetch_full_fiemap(fd_id, meta.inode)?;
            let mut cache = meta.slot.cache.write().unwrap_or_else(|e| e.into_inner());
            if matches!(*cache, CacheState::Unloaded) {
                *cache = match loaded {
                    Some(map) => CacheState::Cached(map),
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
                *cache = CacheState::Unloaded;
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
    use cladefs_lisafs_guest::wire::{MID_ERROR, NO_GID, NO_UID, Statx, StatxTimestamp};

    struct FakeDisk {
        data: Arc<RwLock<Vec<u8>>>,
    }

    impl DaxHostReader for FakeDisk {
        fn read_disk_bytes(&self, disk_off: u64, out: &mut [u8]) -> io::Result<()> {
            let guard = self.data.read().unwrap();
            let start = disk_off as usize;
            let end = start
                .checked_add(out.len())
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            if end > guard.len() {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            out.copy_from_slice(&guard[start..end]);
            Ok(())
        }
    }

    struct FakeGuest {
        disk: Arc<RwLock<Vec<u8>>>,
        file_size: u64,
        extents: Vec<FiemapExtentWire>,
        guest_pread_calls: usize,
        fiemap_calls: usize,
    }

    impl RpcChannel for FakeGuest {
        fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
            match mid {
                MID_OPEN_AT => {
                    let mut c = Cursor::new(payload);
                    let _ctrl = c.u64().unwrap();
                    let flags = c.u32().unwrap();
                    if (flags as i32 & libc::O_TRUNC) != 0 {
                        self.file_size = 0;
                        self.extents.clear();
                    }
                    let mut w = Writer::new();
                    w.u64(12); // second open_fd on same inode
                    Ok((MID_OPEN_AT, w.into_vec()))
                }
                MID_OPEN_CREATE_AT => {
                    let inode = Inode {
                        control_fd: 10,
                        stat: Statx {
                            mode: (libc::S_IFREG as u16) | 0o644,
                            dev_major: 254,
                            dev_minor: 0,
                            ino: 42,
                            size: self.file_size,
                            atime: StatxTimestamp::default(),
                            btime: StatxTimestamp::default(),
                            ctime: StatxTimestamp::default(),
                            mtime: StatxTimestamp::default(),
                            ..Default::default()
                        },
                    };
                    let mut w = Writer::new();
                    inode.encode(&mut w);
                    w.u64(11); // open_fd
                    Ok((MID_OPEN_CREATE_AT, w.into_vec()))
                }
                MID_INTERNAL_FIEMAP => {
                    self.fiemap_calls += 1;
                    let req = FiemapReq::decode(&mut Cursor::new(payload)).unwrap();
                    let exts: Vec<FiemapExtentWire> = self
                        .extents
                        .iter()
                        .copied()
                        .filter(|e| e.logical + e.length > req.start)
                        .collect();
                    let resp = FiemapResp {
                        dev_major: 254,
                        dev_minor: 0,
                        ino: 42,
                        file_size: self.file_size,
                        complete: true,
                        extents: exts,
                    };
                    let mut w = Writer::new();
                    resp.encode(&mut w).unwrap();
                    Ok((MID_INTERNAL_FIEMAP, w.into_vec()))
                }
                MID_PWRITE => {
                    let mut c = Cursor::new(payload);
                    let off = c.u64().unwrap();
                    let _fd = c.u64().unwrap();
                    let len = c.u32().unwrap() as usize;
                    let bytes = c.take(len).unwrap();
                    // Write directly into FakeDisk according to our first extent (or extend).
                    let mut disk = self.disk.write().unwrap();
                    if let Some(ext) = self.extents.first()
                        && off >= ext.logical
                        && off + (len as u64) <= ext.logical + ext.length
                    {
                        let phys = (ext.physical + (off - ext.logical)) as usize;
                        disk[phys..phys + len].copy_from_slice(bytes);
                    }
                    if off + (len as u64) > self.file_size {
                        self.file_size = off + (len as u64);
                    }
                    let mut w = Writer::new();
                    w.u64(len as u64);
                    Ok((MID_PWRITE, w.into_vec()))
                }
                MID_SET_STAT => {
                    let req = SetStatReq::decode(&mut Cursor::new(payload)).unwrap();
                    if req.mask & STATX_SIZE != 0 {
                        self.file_size = req.size;
                    }
                    Ok((MID_SET_STAT, vec![0u8; 8]))
                }
                MID_PREAD => {
                    self.guest_pread_calls += 1;
                    let (off, _fd, cnt) = parse_pread_req(payload).unwrap();
                    let avail = self.file_size.saturating_sub(off).min(u64::from(cnt)) as usize;
                    let mut out = vec![0u8; 8 + avail];
                    out[..8].copy_from_slice(&(avail as u64).to_le_bytes());
                    Ok((MID_PREAD, out))
                }
                MID_CLOSE => Ok((MID_CLOSE, Vec::new())),
                _ => Ok((MID_ERROR, (libc::EOPNOTSUPP as u32).to_le_bytes().to_vec())),
            }
        }
    }

    fn open_create_payload(flags: u32) -> Vec<u8> {
        let mut w = Writer::new();
        CreateCommon { dir_fd: 1, uid: NO_UID, gid: NO_GID, mode: 0o644 }.encode(&mut w);
        w.u32(flags);
        w.sized_bytes(b"f").unwrap();
        w.into_vec()
    }

    fn pread_payload(fd: Fdid, off: u64, count: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(off);
        w.u64(fd);
        w.u32(count);
        w.u32(0);
        w.into_vec()
    }

    #[test]
    fn fiemap_bypass_sparse_unwritten_inplace_overwrite_and_truncate() {
        let disk = Arc::new(RwLock::new(vec![0u8; 64 * 1024]));
        {
            let mut d = disk.write().unwrap();
            // Extent 1: logical 0..4096 -> physical 8192..12288 (0xAA)
            d[8192..12288].fill(0xAA);
            // Extent 2 (UNWRITTEN): logical 8192..12288 -> physical 16384..20480 (non-zero garbage
            // on disk that MUST read as zeros because FIEMAP_EXTENT_UNWRITTEN is set!)
            d[16384..20480].fill(0xFF);
            // Extent 3: logical 12288..16384 -> physical 24576..28672 (0xBB)
            d[24576..28672].fill(0xBB);
        }

        let guest = FakeGuest {
            disk: Arc::clone(&disk),
            file_size: 16384,
            extents: vec![
                FiemapExtentWire { logical: 0, physical: 8192, length: 4096, flags: 0 },
                // Hole at logical 4096..8192
                FiemapExtentWire {
                    logical: 8192,
                    physical: 16384,
                    length: 4096,
                    flags: FIEMAP_EXTENT_UNWRITTEN,
                },
                FiemapExtentWire {
                    logical: 12288,
                    physical: 24576,
                    length: 4096,
                    flags: FIEMAP_EXTENT_LAST,
                },
            ],
            guest_pread_calls: 0,
            fiemap_calls: 0,
        };
        let session = FiemapSessionState::new(Arc::new(FakeDisk { data: Arc::clone(&disk) }));
        let mut ch = FiemapInterceptChannel::new(guest, Arc::clone(&session));

        // 1. OpenCreateAt registers control_fd=10 and open_fd=11.
        let (mid, _) =
            ch.call(MID_OPEN_CREATE_AT, &open_create_payload(libc::O_RDWR as u32)).unwrap();
        assert_eq!(mid, MID_OPEN_CREATE_AT);

        // 2. Full 16 KiB PRead: fetches FIEMAP once, bypasses guest PRead, zeros hole + unwritten!
        let (mid, body) = ch.call(MID_PREAD, &pread_payload(11, 0, 16384)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(u64::from_le_bytes(body[..8].try_into().unwrap()), 16384);
        assert!(body[8..8 + 4096].iter().all(|&b| b == 0xAA));
        assert!(body[8 + 4096..8 + 8192].iter().all(|&b| b == 0x00), "sparse hole must read zeros");
        assert!(
            body[8 + 8192..8 + 12288].iter().all(|&b| b == 0x00),
            "UNWRITTEN extent must read zeros"
        );
        assert!(body[8 + 12288..8 + 16384].iter().all(|&b| b == 0xBB));
        assert_eq!(ch.inner.guest_pread_calls, 0);
        assert_eq!(ch.inner.fiemap_calls, 1);

        // 3. In-place PWrite inside extent 1 (0..4096) preserves FIEMAP (no extra FIEMAP fetch!)
        //    and subsequent PRead sees the new bytes straight from host DAX memory.
        let mut pw = Writer::new();
        pw.u64(100);
        pw.u64(11);
        pw.u32(4);
        pw.bytes(b"WXYZ");
        let (mid, _) = ch.call(MID_PWRITE, pw.as_slice()).unwrap();
        assert_eq!(mid, MID_PWRITE);
        assert_eq!(session.stats().pwrite_inplace_preserved, 1);

        let (mid, body) = ch.call(MID_PREAD, &pread_payload(11, 100, 4)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(&body[8..12], b"WXYZ");
        assert_eq!(ch.inner.fiemap_calls, 1, "in-place overwrite must not refetch FIEMAP");

        // 4. Write into UNWRITTEN extent invalidates FIEMAP so next read refreshes it.
        let mut pw2 = Writer::new();
        pw2.u64(8192);
        pw2.u64(11);
        pw2.u32(4);
        pw2.bytes(b"1234");
        let (mid, _) = ch.call(MID_PWRITE, pw2.as_slice()).unwrap();
        assert_eq!(mid, MID_PWRITE);
        assert_eq!(session.stats().pwrite_invalidations, 1);

        // 5. Truncate via SetStat(STATX_SIZE=2048) invalidates FIEMAP; next PRead sees new EOF.
        let mut ss = Writer::new();
        SetStatReq {
            fd: 10,
            mask: STATX_SIZE,
            mode: 0,
            uid: 0,
            gid: 0,
            size: 2048,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
        }
        .encode(&mut ss);
        let (mid, _) = ch.call(MID_SET_STAT, ss.as_slice()).unwrap();
        assert_eq!(mid, MID_SET_STAT);

        let (mid, body) = ch.call(MID_PREAD, &pread_payload(11, 0, 8192)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(u64::from_le_bytes(body[..8].try_into().unwrap()), 2048);
        assert_eq!(ch.inner.fiemap_calls, 2);
        assert_eq!(ch.inner.guest_pread_calls, 0);

        // 6. Close both FDs evicts the inode entry completely.
        let mut cl = Writer::new();
        cl.fd_array(&[10, 11]).unwrap();
        let (mid, _) = ch.call(MID_CLOSE, cl.as_slice()).unwrap();
        assert_eq!(mid, MID_CLOSE);
        assert!(session.table.read().unwrap().inodes.is_empty());
        assert!(session.table.read().unwrap().fds.is_empty());
    }

    #[test]
    fn fiemap_rejects_delalloc_and_wronly_falls_back_to_guest() {
        let disk = Arc::new(RwLock::new(vec![0u8; 16384]));
        let guest = FakeGuest {
            disk: Arc::clone(&disk),
            file_size: 4096,
            extents: vec![FiemapExtentWire {
                logical: 0,
                physical: 0,
                length: 4096,
                flags: cladefs_lisafs_guest::wire::FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_LAST,
            }],
            guest_pread_calls: 0,
            fiemap_calls: 0,
        };
        let session = FiemapSessionState::new(Arc::new(FakeDisk { data: disk }));
        let mut ch = FiemapInterceptChannel::new(guest, Arc::clone(&session));

        // DELALLOC extent must fall back to guest PRead without corrupting data.
        ch.call(MID_OPEN_CREATE_AT, &open_create_payload(libc::O_RDWR as u32)).unwrap();
        let (mid, _) = ch.call(MID_PREAD, &pread_payload(11, 0, 4096)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(ch.inner.guest_pread_calls, 1);
        assert_eq!(session.stats().pread_bypass_hits, 0);

        // Second read stays on fallback (Unbypassable) without re-querying FIEMAP.
        ch.call(MID_PREAD, &pread_payload(11, 0, 4096)).unwrap();
        assert_eq!(ch.inner.guest_pread_calls, 2);
        assert_eq!(ch.inner.fiemap_calls, 1);
    }

    #[test]
    fn fiemap_multi_fd_same_inode_and_o_trunc_coherency() {
        let disk = Arc::new(RwLock::new(vec![0u8; 16384]));
        disk.write().unwrap()[4096..8192].fill(0x55);
        let guest = FakeGuest {
            disk: Arc::clone(&disk),
            file_size: 4096,
            extents: vec![FiemapExtentWire {
                logical: 0,
                physical: 4096,
                length: 4096,
                flags: FIEMAP_EXTENT_LAST,
            }],
            guest_pread_calls: 0,
            fiemap_calls: 0,
        };
        let session = FiemapSessionState::new(Arc::new(FakeDisk { data: Arc::clone(&disk) }));
        let mut ch = FiemapInterceptChannel::new(guest, Arc::clone(&session));

        // Open FD #11 via OpenCreateAt and warm its FIEMAP cache.
        ch.call(MID_OPEN_CREATE_AT, &open_create_payload(libc::O_RDWR as u32)).unwrap();
        let (mid, body) = ch.call(MID_PREAD, &pread_payload(11, 0, 4096)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(u64::from_le_bytes(body[..8].try_into().unwrap()), 4096);
        assert!(body[8..].iter().all(|&b| b == 0x55));

        // Open FD #12 on the same ControlFD (#10) with O_TRUNC: must invalidate FD #11's cache!
        let mut ow = Writer::new();
        ow.u64(10);
        ow.u32((libc::O_WRONLY | libc::O_TRUNC) as u32);
        let (mid, _) = ch.call(MID_OPEN_AT, ow.as_slice()).unwrap();
        assert_eq!(mid, MID_OPEN_AT);

        // Subsequent PRead on FD #11 must see EOF (0 bytes), NOT stale 4096 bytes.
        let (mid, body) = ch.call(MID_PREAD, &pread_payload(11, 0, 4096)).unwrap();
        assert_eq!(mid, MID_PREAD);
        assert_eq!(u64::from_le_bytes(body[..8].try_into().unwrap()), 0);
        assert_eq!(ch.inner.fiemap_calls, 2);

        // Reading via WRONLY FD #12 must NOT bypass (must fall back to guest).
        let _ = ch.call(MID_PREAD, &pread_payload(12, 0, 16)).unwrap();
        assert_eq!(ch.inner.guest_pread_calls, 1);
    }
}
