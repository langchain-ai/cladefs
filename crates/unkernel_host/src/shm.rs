// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host side of `kwshm` (`drivers/misc/kwshm.c`): guest-exported pinned shmem buffers in Wasm
//! linear memory plus a bounded [`ShmSlotPool`] for zero-fragmentation bulk LISAFS transfers.
//!
//! Guest page tables live in untrusted Wasm linear memory and are decoded/validated once at
//! `wasm_driver_shm_attach` with checked arithmetic, page-alignment checks, duplicate-page
//! rejection, and strict bounds against `ram_bytes` (excluding DAX apertures).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::kernel::UnkernelVm;
use crate::wasi::RamSlice;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Condvar, Mutex};

/// Guest page size in `kwshm` (`PAGE_SIZE` on `unkernel` wasm64).
pub const KWSHM_PAGE_SIZE: usize = 4096;

/// `wasm_driver_shm_attach` flag: host may write into the exported pages.
pub const KWSHM_HOST_WRITABLE: u32 = 1 << 0;

/// `wasm_driver_shm_attach` flag: export was created by guest `KWSHM_IOC_EXPORT`.
pub const KWSHM_HOST_GUEST: u32 = 1 << 1;

const KNOWN_ATTACH_FLAGS: u32 = KWSHM_HOST_WRITABLE | KWSHM_HOST_GUEST;

/// Maximum simultaneous `kwshm` exports tracked per VM.
const MAX_EXPORTS: usize = 64;

/// Maximum bytes accepted for a single export or total across all exports in one VM (64 MiB).
const MAX_TOTAL_EXPORT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum page count accepted in a single `wasm_driver_shm_attach` call.
const MAX_EXPORT_PAGES: usize = MAX_TOTAL_EXPORT_BYTES / KWSHM_PAGE_SIZE;

const ENODEV: i32 = 19;

/// Contiguous run of validated guest physical/linear RAM pages inside a `kwshm` export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShmRun {
    guest_addr: usize,
    len: usize,
}

#[derive(Debug)]
struct ShmExport {
    flags: u32,
    #[allow(dead_code)]
    gen_id: u32,
    size: usize,
    runs: Vec<ShmRun>,
}

/// Host state for `kwshm` exports owned exclusively by the V8 isolate thread.
pub(crate) struct ShmHost {
    enabled: bool,
    exports: HashMap<u32, ShmExport>,
    total_bytes: usize,
}

impl ShmHost {
    pub(crate) fn new(enabled: bool) -> Self {
        Self { enabled, exports: HashMap::new(), total_bytes: 0 }
    }

    /// `wasm_driver_shm_init(req_size: u32) -> i32`
    pub(crate) fn driver_init(&self, req_size: u32) -> i32 {
        if !self.enabled || req_size == 0 {
            return -ENODEV;
        }
        0
    }

    /// `wasm_driver_shm_request(buf_ptr, max) -> u32` (no host-originated `/dev/shm` requests).
    pub(crate) fn driver_request(&self) -> u32 {
        0
    }

    /// `wasm_driver_shm_reply(tag, result)` (no-op when no host-originated requests are queued).
    pub(crate) fn driver_reply(&self, _tag: u32, _result: i32) {}

    /// `wasm_driver_shm_attach(id, flags, gen, size, pages_ptr, npages)`
    ///
    /// Copies and validates the guest's 32-bit linear page table up front, coalescing contiguous
    /// pages into [`ShmRun`] spans. Invalid exports are refused (and any prior mapping for `id` is
    /// dropped so the host never retains stale pages).
    pub(crate) fn driver_attach(
        &mut self,
        ram: &RamSlice,
        id: u32,
        flags: u32,
        gen_id: u32,
        size: u64,
        pages_ptr: usize,
        npages: u32,
    ) -> bool {
        if !self.enabled || id == 0 || (flags & !KNOWN_ATTACH_FLAGS) != 0 {
            return false;
        }
        // Drop any prior entry for `id` first so replacement never leaves a stale mapping on error.
        if let Some(prev) = self.exports.remove(&id) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.size);
        }
        if self.exports.len() >= MAX_EXPORTS {
            log::warn!("kwshm: refusing attach id={id}: export table full ({MAX_EXPORTS})");
            return false;
        }
        let Ok(size_usize) = usize::try_from(size) else {
            return false;
        };
        if size_usize == 0 || size_usize > MAX_TOTAL_EXPORT_BYTES {
            log::warn!("kwshm: refusing attach id={id}: invalid size {size}");
            return false;
        }
        let Some(new_total) = self.total_bytes.checked_add(size_usize) else {
            return false;
        };
        if new_total > MAX_TOTAL_EXPORT_BYTES {
            log::warn!("kwshm: refusing attach id={id}: total bytes {new_total} exceeds cap");
            return false;
        }
        let expected_pages = size_usize.div_ceil(KWSHM_PAGE_SIZE);
        let npages_usize = npages as usize;
        if npages_usize != expected_pages || npages_usize > MAX_EXPORT_PAGES {
            log::warn!(
                "kwshm: refusing attach id={id}: npages={npages_usize} != expected={expected_pages}"
            );
            return false;
        }
        let Some(table_bytes) = npages_usize.checked_mul(4) else {
            return false;
        };
        let Some(table) = ram.get(pages_ptr, table_bytes) else {
            log::warn!("kwshm: refusing attach id={id}: page table out of guest RAM");
            return false;
        };

        let mut seen = HashSet::with_capacity(npages_usize);
        let mut runs: Vec<ShmRun> = Vec::new();
        for chunk in table.chunks_exact(4) {
            let Ok(raw) = <[u8; 4]>::try_from(chunk) else {
                return false;
            };
            let page_addr = u32::from_le_bytes(raw) as usize;
            if (page_addr & (KWSHM_PAGE_SIZE - 1)) != 0 {
                log::warn!("kwshm: refusing attach id={id}: unaligned page {page_addr:#x}");
                return false;
            }
            if ram.get(page_addr, KWSHM_PAGE_SIZE).is_none() {
                log::warn!("kwshm: refusing attach id={id}: page {page_addr:#x} outside guest RAM");
                return false;
            }
            if !seen.insert(page_addr) {
                log::warn!("kwshm: refusing attach id={id}: duplicate page {page_addr:#x}");
                return false;
            }
            if let Some(last) = runs.last_mut()
                && last.guest_addr.checked_add(last.len) == Some(page_addr)
                && let Some(merged) = last.len.checked_add(KWSHM_PAGE_SIZE)
            {
                last.len = merged;
            } else {
                runs.push(ShmRun { guest_addr: page_addr, len: KWSHM_PAGE_SIZE });
            }
        }

        self.total_bytes = new_total;
        self.exports.insert(id, ShmExport { flags, gen_id, size: size_usize, runs });
        true
    }

    /// `wasm_driver_shm_detach(id)`: synchronously drops `id` before Linux unpins its folios.
    pub(crate) fn driver_detach(&mut self, id: u32) {
        if let Some(prev) = self.exports.remove(&id) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.size);
        }
    }

    /// Drops every active export on VM shutdown.
    pub(crate) fn clear(&mut self) {
        self.exports.clear();
        self.total_bytes = 0;
    }

    /// Reads `dst.len()` bytes from export `id` starting at `offset` directly out of guest RAM.
    pub(crate) fn read_export(
        &self,
        ram: &RamSlice,
        id: u32,
        offset: usize,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let exp =
            self.exports.get(&id).ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        let end = offset
            .checked_add(dst.len())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if end > exp.size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        if dst.is_empty() {
            return Ok(());
        }
        let mut cur_file_off: usize = 0;
        let mut dst_pos: usize = 0;
        for run in &exp.runs {
            let Some(run_end) = cur_file_off.checked_add(run.len) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            if run_end <= offset {
                cur_file_off = run_end;
                continue;
            }
            if cur_file_off >= end {
                break;
            }
            let skip = offset.saturating_sub(cur_file_off);
            let Some(avail) = run.len.checked_sub(skip) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let Some(rem) = dst.len().checked_sub(dst_pos) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let take = avail.min(rem);
            let Some(guest_src) = run.guest_addr.checked_add(skip) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let src_slice = ram
                .get(guest_src, take)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
            let Some(dst_end) = dst_pos.checked_add(take) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let dst_slice = dst
                .get_mut(dst_pos..dst_end)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
            dst_slice.copy_from_slice(src_slice);
            dst_pos = dst_end;
            cur_file_off = run_end;
        }
        if dst_pos != dst.len() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }

    /// Writes `src` into writable export `id` starting at `offset` directly in guest RAM.
    pub(crate) fn write_export(
        &self,
        ram: &RamSlice,
        id: u32,
        offset: usize,
        src: &[u8],
    ) -> io::Result<()> {
        let exp =
            self.exports.get(&id).ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        if (exp.flags & KWSHM_HOST_WRITABLE) == 0 {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        let end = offset
            .checked_add(src.len())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if end > exp.size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        if src.is_empty() {
            return Ok(());
        }
        let mut cur_file_off: usize = 0;
        let mut src_pos: usize = 0;
        for run in &exp.runs {
            let Some(run_end) = cur_file_off.checked_add(run.len) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            if run_end <= offset {
                cur_file_off = run_end;
                continue;
            }
            if cur_file_off >= end {
                break;
            }
            let skip = offset.saturating_sub(cur_file_off);
            let Some(avail) = run.len.checked_sub(skip) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let Some(rem) = src.len().checked_sub(src_pos) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let take = avail.min(rem);
            let Some(guest_dst) = run.guest_addr.checked_add(skip) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let Some(src_end) = src_pos.checked_add(take) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let src_slice =
                src.get(src_pos..src_end).ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
            ram.write_bytes(guest_dst, src_slice)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
            src_pos = src_end;
            cur_file_off = run_end;
        }
        if src_pos != src.len() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }
}

/// Host-side byte transport backing a [`ShmSlotPool`].
///
/// Implemented by [`Arc<UnkernelVm>`] in production and by in-memory mocks in unit tests.
pub trait ShmBacking: Send + Sync {
    fn shm_read_slice(&self, export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()>;
    fn shm_write_slice(&self, export_id: u32, offset: usize, src: &[u8]) -> io::Result<()>;
}

impl ShmBacking for Arc<UnkernelVm> {
    fn shm_read_slice(&self, export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        UnkernelVm::shm_read_slice(self, export_id, offset, dst)
    }

    fn shm_write_slice(&self, export_id: u32, offset: usize, src: &[u8]) -> io::Result<()> {
        UnkernelVm::shm_write_slice(self, export_id, offset, src)
    }
}

struct PoolState {
    free: Vec<u32>,
    live_slots: u32,
}

/// Thread-safe fixed-slot allocator over one guest-exported `kwshm` region.
///
/// Shared across concurrent host RPC channels (such as `cladefs-gofer`'s `flipcall` worker pool
/// and `cladefs_fskit`'s `LisafsClient`) so each in-flight bulk read/write holds an exclusive
/// slot index for the duration of the transfer.
///
/// Slots with an uncertain in-flight guest RPC (e.g. transport disconnect before receiving a
/// reply frame) are quarantined permanently for this pool rather than returned to `free`,
/// preventing a stale guest worker from racing a newly leased transfer on the same slot.
pub struct ShmSlotPool<B: ShmBacking = Arc<UnkernelVm>> {
    backing: B,
    export_id: u32,
    slot_size: usize,
    num_slots: u32,
    state: Mutex<PoolState>,
    cv: Condvar,
}

impl<B: ShmBacking> ShmSlotPool<B> {
    /// Creates a slot pool over `export_id` (`num_slots` contiguous logical slots of `slot_size`
    /// bytes each).
    pub fn new(backing: B, export_id: u32, slot_size: usize, num_slots: u32) -> io::Result<Self> {
        if export_id == 0 || slot_size == 0 || num_slots == 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let total = slot_size
            .checked_mul(num_slots as usize)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if total > MAX_TOTAL_EXPORT_BYTES {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let slots: Vec<u32> = (0..num_slots).rev().collect();
        Ok(Self {
            backing,
            export_id,
            slot_size,
            num_slots,
            state: Mutex::new(PoolState { free: slots, live_slots: num_slots }),
            cv: Condvar::new(),
        })
    }

    pub fn export_id(&self) -> u32 {
        self.export_id
    }

    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    pub fn num_slots(&self) -> u32 {
        self.num_slots
    }

    /// Number of non-quarantined slots still usable in this pool.
    pub fn live_slots(&self) -> u32 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).live_slots
    }

    /// Acquires an exclusive slot index, blocking on a condvar until one is released.
    ///
    /// Returns `Err(EIO)` if all slots in this pool have been quarantined after transport errors.
    pub fn acquire(&self) -> io::Result<ShmSlotLease<'_, B>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(slot_idx) = st.free.pop() {
                return Ok(ShmSlotLease { pool: self, slot_idx, in_flight: false });
            }
            if st.live_slots == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Exclusive RAII lease on one bulk transfer slot inside a [`ShmSlotPool`].
pub struct ShmSlotLease<'a, B: ShmBacking = Arc<UnkernelVm>> {
    pool: &'a ShmSlotPool<B>,
    slot_idx: u32,
    /// When `true`, an RPC referencing this slot has been sent to the guest and no reply frame
    /// has been observed yet. Dropping the lease in this state quarantines the slot so a stale
    /// guest worker cannot corrupt a future transfer.
    in_flight: bool,
}

impl<B: ShmBacking> ShmSlotLease<'_, B> {
    pub fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// Marks this slot as actively referenced by an in-flight guest RPC. Must be paired with
    /// [`Self::mark_idle`] once a guest reply frame (success or protocol error) is received.
    pub fn mark_in_flight(&mut self) {
        self.in_flight = true;
    }

    /// Confirms the guest has completed its RPC for this slot so it is safe to return to the
    /// pool's free list on drop.
    pub fn mark_idle(&mut self) {
        self.in_flight = false;
    }

    fn base_offset(&self) -> io::Result<usize> {
        (self.slot_idx as usize)
            .checked_mul(self.pool.slot_size)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))
    }

    /// Copies `src` into the start of this slot in guest `kwshm` memory (zero intermediate alloc).
    pub fn write_from(&self, src: &[u8]) -> io::Result<()> {
        if src.len() > self.pool.slot_size {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        let off = self.base_offset()?;
        self.pool.backing.shm_write_slice(self.pool.export_id, off, src)
    }

    /// Copies `dst.len()` bytes from the start of this slot in guest `kwshm` memory into `dst`.
    pub fn read_into(&self, dst: &mut [u8]) -> io::Result<()> {
        if dst.len() > self.pool.slot_size {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        let off = self.base_offset()?;
        self.pool.backing.shm_read_slice(self.pool.export_id, off, dst)
    }
}

impl<B: ShmBacking> Drop for ShmSlotLease<'_, B> {
    fn drop(&mut self) {
        let mut st = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.in_flight {
            st.live_slots = st.live_slots.saturating_sub(1);
            if st.live_slots == 0 {
                self.pool.cv.notify_all();
            }
        } else {
            st.free.push(self.slot_idx);
            self.pool.cv.notify_one();
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn write_page_table(ram: &mut [u8], ptr: usize, pages: &[u32]) {
        for (i, &p) in pages.iter().enumerate() {
            let off = ptr + i * 4;
            ram[off..off + 4].copy_from_slice(&p.to_le_bytes());
        }
    }

    #[test]
    fn hostile_kwshm_attach_and_rw_validation() {
        let mut mem = vec![0u8; 64 * 1024];
        let mut host = ShmHost::new(true);

        // 1. Unknown flags or zero id/size refused.
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(!host.driver_attach(&ram, 0, KWSHM_HOST_GUEST, 1, 4096, 0, 1));
            assert!(!host.driver_attach(&ram, 1, 0x8000, 1, 4096, 0, 1));
            assert!(!host.driver_attach(&ram, 1, KWSHM_HOST_GUEST, 1, 0, 0, 0));
            assert!(!host.driver_attach(
                &ram,
                1,
                KWSHM_HOST_GUEST,
                1,
                (MAX_TOTAL_EXPORT_BYTES as u64) + 4096,
                0,
                (MAX_EXPORT_PAGES as u32) + 1
            ));
        }

        // 2. Unaligned page refused.
        write_page_table(&mut mem, 0, &[4096 + 16]);
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(!host.driver_attach(&ram, 1, KWSHM_HOST_GUEST, 1, 4096, 0, 1));
        }

        // 3. Duplicate page refused.
        write_page_table(&mut mem, 0, &[8192, 8192]);
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(!host.driver_attach(&ram, 1, KWSHM_HOST_GUEST, 1, 8192, 0, 2));
        }

        // 4. Out-of-bounds page refused.
        let mem_len = mem.len() as u32;
        write_page_table(&mut mem, 0, &[mem_len]);
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(!host.driver_attach(&ram, 1, KWSHM_HOST_GUEST, 1, 4096, 0, 1));
        }

        // 5. Read-only export allows reads but refuses writes with EACCES.
        write_page_table(&mut mem, 0, &[12288, 16384]);
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(host.driver_attach(&ram, 7, KWSHM_HOST_GUEST, 1, 8192, 0, 2));
            let err = host.write_export(&ram, 7, 0, b"nope").unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EACCES));
        }

        // 6. Scattered + contiguous pages coalesce and round-trip across run boundaries.
        // Logical pages: [24576, 28672] (contiguous 8 KiB run), then [8192] (4 KiB run).
        write_page_table(&mut mem, 0, &[24576, 28672, 8192]);
        {
            let ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert!(host.driver_attach(
                &ram,
                9,
                KWSHM_HOST_GUEST | KWSHM_HOST_WRITABLE,
                1,
                12288,
                0,
                3
            ));
            assert_eq!(host.exports[&9].runs.len(), 2);
            let payload: Vec<u8> =
                (0..10_000usize).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
            host.write_export(&ram, 9, 1000, &payload).unwrap();
            let mut readback = vec![0u8; payload.len()];
            host.read_export(&ram, 9, 1000, &mut readback).unwrap();
            assert_eq!(readback, payload);

            // Out-of-bounds offset/len refused.
            assert_eq!(
                host.read_export(&ram, 9, 12000, &mut readback[..500]).unwrap_err().raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(
                host.write_export(&ram, 9, usize::MAX - 4, b"12345678").unwrap_err().raw_os_error(),
                Some(libc::EINVAL)
            );

            // Detach removes access immediately.
            host.driver_detach(9);
            assert_eq!(
                host.read_export(&ram, 9, 0, &mut readback[..16]).unwrap_err().raw_os_error(),
                Some(libc::ENOENT)
            );
        }
    }

    struct MemShmBacking(Mutex<Vec<u8>>);

    impl ShmBacking for MemShmBacking {
        fn shm_read_slice(&self, _export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()> {
            let mem = self.0.lock().unwrap();
            dst.copy_from_slice(&mem[offset..offset + dst.len()]);
            Ok(())
        }

        fn shm_write_slice(&self, _export_id: u32, offset: usize, src: &[u8]) -> io::Result<()> {
            let mut mem = self.0.lock().unwrap();
            mem[offset..offset + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn slot_pool_quarantines_in_flight_slot_on_drop_and_fails_when_exhausted() {
        let pool = Arc::new(
            ShmSlotPool::new(MemShmBacking(Mutex::new(vec![0u8; 8192])), 1, 4096, 2).unwrap(),
        );
        assert_eq!(pool.live_slots(), 2);

        // Normal lifecycle: mark_in_flight + mark_idle returns slot to free list.
        {
            let mut lease = pool.acquire().unwrap();
            assert_eq!(lease.slot_idx(), 0);
            lease.mark_in_flight();
            lease.mark_idle();
        }
        assert_eq!(pool.live_slots(), 2);

        // Dropping while in_flight quarantines slot 0 permanently so it is not reused.
        {
            let mut lease = pool.acquire().unwrap();
            assert_eq!(lease.slot_idx(), 0);
            lease.mark_in_flight();
        }
        assert_eq!(pool.live_slots(), 1);

        // Next acquire gets slot 1; slot 0 is never returned.
        {
            let mut lease = pool.acquire().unwrap();
            assert_eq!(lease.slot_idx(), 1);
            lease.mark_in_flight();
        }
        assert_eq!(pool.live_slots(), 0);

        // With all slots quarantined, acquire() returns EIO immediately instead of deadlocking.
        assert_eq!(pool.acquire().err().and_then(|e| e.raw_os_error()), Some(libc::EIO));
    }
}
