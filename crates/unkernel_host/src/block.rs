// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host side of `kwblk` (`drivers/block/kwblk.c`): standard synchronous block devices (`/dev/wda`,
//! `/dev/wdb`, ...) for stock upstream `unkernel.wasm` builds without requiring `kwdax`.
//!
//! Guest block requests live in untrusted Wasm linear memory and are decoded once at this boundary
//! with checked arithmetic, bounded segment counts/sizes, and exact total-length verification.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::wasi::RamSlice;
use std::io::{self, IoSlice, IoSliceMut};

const MAX_DEVS: usize = 16;

/// Maximum scatter-gather segments accepted per guest `kwblk` request (`drivers/block/kwblk.c`
/// uses `BLK_MAX_SEGMENTS` = 128; 256 leaves headroom while bounding per-request work).
const MAX_SEGMENTS: usize = 256;

/// Maximum total byte length accepted per guest `kwblk` read/write/write-zeroes request (16 MiB).
const MAX_REQ_BYTES: u64 = 16 * 1024 * 1024;

/// Scratch buffer size for `OP_WRITE_ZEROES` (64 KiB).
const ZERO_CHUNK_BYTES: usize = 65_536;

const SECTOR_SIZE: u64 = 512;
const SEG_ENTRY_SIZE: usize = 16;

const OP_READ: u32 = 0;
const OP_WRITE: u32 = 1;
const OP_FLUSH: u32 = 2;
const OP_DISCARD: u32 = 3;
const OP_WRITE_ZEROES: u32 = 4;

const F_RO: u32 = 1;
const F_FLUSH: u32 = 2;
const F_DISCARD: u32 = 4;
const F_WRITE_ZEROES: u32 = 8;

const EIO: i32 = 5;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const EOPNOTSUPP: i32 = 95;

// `struct kwblk_req` layout: dev u32 @0, op u32 @4, sector u64 @8, bytes u64 @16,
// nr_segs u32 @24, status s32 @28, segs[] { addr u64, len u64 } @32.
const REQ_SEGS_OFFSET: usize = 32;

/// Host block device exposed to the `unkernel` guest as `/dev/wda`, `/dev/wdb`, ...
pub trait BlockDisk: Send + Sync {
    /// Total disk capacity in bytes (multiple of 512).
    fn size(&self) -> u64;

    /// Logical block size in bytes (default: 512 so 1K/2K/4K filesystems all mount).
    fn block_size(&self) -> u32 {
        512
    }

    /// Whether the disk is read-only.
    fn read_only(&self) -> bool {
        false
    }

    /// Reads `buf.len()` bytes starting at byte offset `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Writes `data` starting at byte offset `offset`.
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Reads into multiple disjoint scatter-gather buffers starting at `offset`.
    /// Default implementation loops over [`Self::read_at`]; file-backed disks override with
    /// `preadv` to collapse multi-page guest requests into a single syscall.
    fn read_vectored_at(&self, offset: u64, bufs: &mut [IoSliceMut<'_>]) -> io::Result<()> {
        let mut cur = offset;
        for b in bufs {
            if !b.is_empty() {
                self.read_at(cur, b)?;
                cur = cur
                    .checked_add(b.len() as u64)
                    .ok_or_else(|| io::Error::from_raw_os_error(EINVAL))?;
            }
        }
        Ok(())
    }

    /// Writes from multiple scatter-gather buffers starting at `offset`.
    /// Default implementation loops over [`Self::write_at`]; file-backed disks override with
    /// `pwritev`.
    fn write_vectored_at(&self, offset: u64, bufs: &[IoSlice<'_>]) -> io::Result<()> {
        let mut cur = offset;
        for b in bufs {
            if !b.is_empty() {
                self.write_at(cur, b)?;
                cur = cur
                    .checked_add(b.len() as u64)
                    .ok_or_else(|| io::Error::from_raw_os_error(EINVAL))?;
            }
        }
        Ok(())
    }

    /// Flushes durable writes to storage.
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    /// Optional discard/TRIM support.
    fn discard(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct BlockHost {
    disks: Vec<Box<dyn BlockDisk>>,
}

/// Validated guest scatter-gather segment (`addr` and `len` already verified within `ram`).
#[derive(Clone, Copy)]
struct ValidSeg {
    addr: usize,
    len: usize,
}

impl BlockHost {
    pub(crate) fn new(mut disks: Vec<Box<dyn BlockDisk>>) -> Self {
        disks.truncate(MAX_DEVS);
        Self { disks }
    }

    /// `wasm_driver_block_info(dev, info_ptr) -> i32`
    pub(crate) fn driver_info(&self, ram: &RamSlice, dev: u32, info_ptr: usize) -> i32 {
        let Some(disk) = self.disks.get(dev as usize) else {
            return -ENODEV;
        };
        let mut flags = F_FLUSH | F_DISCARD | F_WRITE_ZEROES;
        if disk.read_only() {
            flags |= F_RO;
        }
        let (Some(flags_ptr), Some(bs_ptr)) = (info_ptr.checked_add(8), info_ptr.checked_add(12))
        else {
            return -EIO;
        };
        if ram.write_u64(info_ptr, disk.size()).is_none()
            || ram.write_u32(flags_ptr, flags).is_none()
            || ram.write_u32(bs_ptr, disk.block_size()).is_none()
        {
            return -EIO;
        }
        0
    }

    /// Decodes and validates all scatter-gather descriptors for a read or write request up front:
    /// checks segment count <= [`MAX_SEGMENTS`], `bytes <= MAX_REQ_BYTES`, every segment's guest
    /// RAM range is mapped, the exact checked sum of segment lengths equals `bytes`, and coalesces
    /// adjacent contiguous guest RAM segments.
    fn decode_segments(
        ram: &RamSlice,
        req_ptr: usize,
        nr_segs: u32,
        bytes: u64,
    ) -> Result<Vec<ValidSeg>, i32> {
        if bytes > MAX_REQ_BYTES {
            return Err(-EINVAL);
        }
        let count = usize::try_from(nr_segs).map_err(|_| -EINVAL)?;
        if count > MAX_SEGMENTS {
            return Err(-EINVAL);
        }
        let segs_base = req_ptr.checked_add(REQ_SEGS_OFFSET).ok_or(-EIO)?;
        let mut segs: Vec<ValidSeg> = Vec::with_capacity(count);
        let mut total: u64 = 0;
        for i in 0..count {
            let entry_off = i.checked_mul(SEG_ENTRY_SIZE).ok_or(-EIO)?;
            let seg_ptr = segs_base.checked_add(entry_off).ok_or(-EIO)?;
            let len_ptr = seg_ptr.checked_add(8).ok_or(-EIO)?;
            let addr = ram.read_u64(seg_ptr).ok_or(-EIO)?;
            let len = ram.read_u64(len_ptr).ok_or(-EIO)?;
            total = total.checked_add(len).ok_or(-EINVAL)?;
            if total > bytes {
                return Err(-EINVAL);
            }
            let addr_u = usize::try_from(addr).map_err(|_| -EIO)?;
            let len_u = usize::try_from(len).map_err(|_| -EINVAL)?;
            if ram.get(addr_u, len_u).is_none() {
                return Err(-EIO);
            }
            if len_u == 0 {
                continue;
            }
            if let Some(last) = segs.last_mut()
                && last.addr.checked_add(last.len) == Some(addr_u)
                && let Some(merged) = last.len.checked_add(len_u)
            {
                last.len = merged;
            } else {
                segs.push(ValidSeg { addr: addr_u, len: len_u });
            }
        }
        if total != bytes {
            return Err(-EINVAL);
        }
        Ok(segs)
    }

    /// Returns `true` iff every non-empty segment in `segs` occupies a mutually disjoint guest RAM
    /// interval (required before constructing simultaneous `&mut [u8]` `IoSliceMut` views).
    fn segments_are_disjoint(segs: &[ValidSeg]) -> bool {
        if segs.len() <= 1 {
            return true;
        }
        let mut intervals: Vec<(usize, usize)> = Vec::with_capacity(segs.len());
        for s in segs {
            let Some(end) = s.addr.checked_add(s.len) else {
                return false;
            };
            intervals.push((s.addr, end));
        }
        intervals.sort_unstable_by_key(|&(start, _)| start);
        let mut prev_end: usize = 0;
        for (start, end) in intervals {
            if start < prev_end {
                return false;
            }
            prev_end = end;
        }
        true
    }

    /// `wasm_driver_block_submit(req_ptr) -> i32` (0 = completed synchronously, <0 = -errno).
    pub(crate) fn driver_submit(&self, ram: &mut RamSlice, req_ptr: usize) -> i32 {
        let (Some(op_ptr), Some(sec_ptr), Some(bytes_ptr), Some(nr_ptr)) = (
            req_ptr.checked_add(4),
            req_ptr.checked_add(8),
            req_ptr.checked_add(16),
            req_ptr.checked_add(24),
        ) else {
            return -EIO;
        };
        let Some(dev) = ram.read_u32(req_ptr) else {
            return -EIO;
        };
        let Some(op) = ram.read_u32(op_ptr) else {
            return -EIO;
        };
        let Some(sector) = ram.read_u64(sec_ptr) else {
            return -EIO;
        };
        let Some(bytes) = ram.read_u64(bytes_ptr) else {
            return -EIO;
        };
        let Some(nr_segs) = ram.read_u32(nr_ptr) else {
            return -EIO;
        };

        let Some(disk) = self.disks.get(dev as usize) else {
            return -ENODEV;
        };
        if op == OP_FLUSH {
            if let Err(err) = disk.flush() {
                log::error!("kwblk flush dev={dev}: {err}");
                return -EIO;
            }
            return 0;
        }
        let Some(off) = sector.checked_mul(SECTOR_SIZE) else {
            return -EINVAL;
        };
        let Some(end) = off.checked_add(bytes) else {
            return -EINVAL;
        };
        if end > disk.size() {
            return -EIO;
        }

        match op {
            OP_READ => {
                let segs = match Self::decode_segments(ram, req_ptr, nr_segs, bytes) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                if segs.is_empty() {
                    return 0;
                }
                if let [single] = segs.as_slice() {
                    let Some(dst) = ram.get_mut(single.addr, single.len) else {
                        return -EIO;
                    };
                    if let Err(err) = disk.read_at(off, dst) {
                        log::error!("kwblk read dev={dev} off={off:#x} len={}: {err}", single.len);
                        return -EIO;
                    }
                    return 0;
                }
                if Self::segments_are_disjoint(&segs) {
                    let mut bufs: Vec<IoSliceMut<'_>> = Vec::with_capacity(segs.len());
                    for seg in &segs {
                        let Some(ptr) = ram.checked_ptr(seg.addr, seg.len) else {
                            return -EIO;
                        };
                        // SAFETY: Every segment was checked within `ram` and `segments_are_disjoint`
                        // verified no two segments overlap; `&mut RamSlice` guarantees exclusive
                        // access on the V8 isolate thread while Wasm is paused in this hostcall.
                        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, seg.len) };
                        bufs.push(IoSliceMut::new(slice));
                    }
                    if let Err(err) = disk.read_vectored_at(off, &mut bufs) {
                        log::error!("kwblk readv dev={dev} off={off:#x} len={bytes}: {err}");
                        return -EIO;
                    }
                    return 0;
                }
                // Hostile or unusual overlapping destinations: execute sequentially per segment.
                let mut cur_off = off;
                for seg in segs {
                    let Some(dst) = ram.get_mut(seg.addr, seg.len) else {
                        return -EIO;
                    };
                    if let Err(err) = disk.read_at(cur_off, dst) {
                        log::error!("kwblk read dev={dev} off={cur_off:#x} len={}: {err}", seg.len);
                        return -EIO;
                    }
                    let Some(next_off) = cur_off.checked_add(seg.len as u64) else {
                        return -EIO;
                    };
                    cur_off = next_off;
                }
                0
            }
            OP_WRITE => {
                if disk.read_only() {
                    return -EROFS;
                }
                let segs = match Self::decode_segments(ram, req_ptr, nr_segs, bytes) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                if segs.is_empty() {
                    return 0;
                }
                if let [single] = segs.as_slice() {
                    let Some(src) = ram.get(single.addr, single.len) else {
                        return -EIO;
                    };
                    if let Err(err) = disk.write_at(off, src) {
                        log::error!("kwblk write dev={dev} off={off:#x} len={}: {err}", single.len);
                        return -EIO;
                    }
                    return 0;
                }
                let mut bufs: Vec<IoSlice<'_>> = Vec::with_capacity(segs.len());
                for seg in &segs {
                    let Some(src) = ram.get(seg.addr, seg.len) else {
                        return -EIO;
                    };
                    bufs.push(IoSlice::new(src));
                }
                if let Err(err) = disk.write_vectored_at(off, &bufs) {
                    log::error!("kwblk writev dev={dev} off={off:#x} len={bytes}: {err}");
                    return -EIO;
                }
                0
            }
            OP_DISCARD => {
                if disk.read_only() {
                    return -EROFS;
                }
                if let Err(err) = disk.discard(off, bytes) {
                    log::error!("kwblk discard dev={dev} off={off:#x} len={bytes}: {err}");
                    return -EIO;
                }
                0
            }
            OP_WRITE_ZEROES => {
                if disk.read_only() {
                    return -EROFS;
                }
                // `end <= disk.size()` above already bounds the byte range and the fixed 64 KiB
                // scratch buffer bounds host memory; the guest `kwblk` driver advertises
                // `max_write_zeroes_sectors = UINT_MAX >> SECTOR_SHIFT`, so do not reject valid
                // large zeroout requests with EINVAL.
                let zeros = vec![0u8; ZERO_CHUNK_BYTES];
                let mut rem = bytes;
                let mut cur_off = off;
                while rem > 0 {
                    let chunk_len = usize::try_from(rem).unwrap_or(zeros.len()).min(zeros.len());
                    let Some(chunk) = zeros.get(..chunk_len) else {
                        return -EIO;
                    };
                    if let Err(err) = disk.write_at(cur_off, chunk) {
                        log::error!("kwblk write_zeroes dev={dev} off={cur_off:#x}: {err}");
                        return -EIO;
                    }
                    let Some(next_off) = cur_off.checked_add(chunk_len as u64) else {
                        return -EIO;
                    };
                    let Some(next_rem) = rem.checked_sub(chunk_len as u64) else {
                        return -EIO;
                    };
                    cur_off = next_off;
                    rem = next_rem;
                }
                0
            }
            _ => -EOPNOTSUPP,
        }
    }

    /// `wasm_driver_block_reap() -> i64` (all requests finish synchronously, so always 0).
    pub(crate) fn driver_reap(&self) -> i64 {
        0
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MemDisk {
        data: Mutex<Vec<u8>>,
        read_only: bool,
    }

    impl MemDisk {
        fn new(size: usize, read_only: bool) -> Self {
            Self { data: Mutex::new(vec![0u8; size]), read_only }
        }
    }

    impl BlockDisk for MemDisk {
        fn size(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }

        fn read_only(&self) -> bool {
            self.read_only
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let data = self.data.lock().unwrap();
            let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
            let end = start.checked_add(buf.len()).ok_or(io::ErrorKind::InvalidInput)?;
            let src = data.get(start..end).ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }

        fn write_at(&self, offset: u64, src: &[u8]) -> io::Result<()> {
            if self.read_only {
                return Err(io::Error::from_raw_os_error(EROFS));
            }
            let mut data = self.data.lock().unwrap();
            let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
            let end = start.checked_add(src.len()).ok_or(io::ErrorKind::InvalidInput)?;
            let dst = data.get_mut(start..end).ok_or(io::ErrorKind::UnexpectedEof)?;
            dst.copy_from_slice(src);
            Ok(())
        }
    }

    fn write_req(
        ram: &mut [u8],
        req_ptr: usize,
        dev: u32,
        op: u32,
        sector: u64,
        bytes: u64,
        nr_segs: u32,
        segs: &[(u64, u64)],
    ) {
        ram[req_ptr..req_ptr + 4].copy_from_slice(&dev.to_le_bytes());
        ram[req_ptr + 4..req_ptr + 8].copy_from_slice(&op.to_le_bytes());
        ram[req_ptr + 8..req_ptr + 16].copy_from_slice(&sector.to_le_bytes());
        ram[req_ptr + 16..req_ptr + 24].copy_from_slice(&bytes.to_le_bytes());
        ram[req_ptr + 24..req_ptr + 28].copy_from_slice(&nr_segs.to_le_bytes());
        ram[req_ptr + 28..req_ptr + 32].copy_from_slice(&0i32.to_le_bytes());
        for (i, &(addr, len)) in segs.iter().enumerate() {
            let p = req_ptr + REQ_SEGS_OFFSET + i * SEG_ENTRY_SIZE;
            ram[p..p + 8].copy_from_slice(&addr.to_le_bytes());
            ram[p + 8..p + 16].copy_from_slice(&len.to_le_bytes());
        }
    }

    #[test]
    fn hostile_kwblk_requests_refused() {
        let disk = MemDisk::new(64 * 1024, false);
        let host = BlockHost::new(vec![Box::new(disk)]);
        let mut mem = vec![0u8; 64 * 1024];

        // 1. req_ptr overflow near usize::MAX
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, usize::MAX - 2), -EIO);
            assert_eq!(host.driver_info(&ram, 0, usize::MAX - 4), -EIO);
        }

        // 2. nr_segs exceeding MAX_SEGMENTS
        write_req(&mut mem, 0, 0, OP_READ, 0, 512, (MAX_SEGMENTS as u32) + 1, &[]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }

        // 3. Segment length sum != bytes (too large / u64::MAX / too small)
        write_req(&mut mem, 0, 0, OP_READ, 0, 512, 1, &[(4096, u64::MAX)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }
        write_req(&mut mem, 0, 0, OP_READ, 0, 512, 2, &[(4096, 256), (4352, 128)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }
        write_req(&mut mem, 0, 0, OP_READ, 0, 512, 2, &[(4096, 256), (4352, u64::MAX - 10)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }

        // 4. sector * 512 overflow and off + bytes overflow
        write_req(&mut mem, 0, 0, OP_READ, u64::MAX, 512, 1, &[(4096, 512)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }
        write_req(&mut mem, 0, 0, OP_READ, 1, u64::MAX, 1, &[(4096, 512)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EINVAL);
        }

        // 5. Out-of-bounds guest RAM segment address
        let oob_addr = mem.len() as u64 - 16;
        write_req(&mut mem, 0, 0, OP_READ, 0, 512, 1, &[(oob_addr, 512)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), -EIO);
        }

        // 6. Valid scatter-gather write followed by read round-trip succeeds
        mem[4096..4352].fill(0xAA);
        mem[8192..8448].fill(0xBB);
        write_req(&mut mem, 0, 0, OP_WRITE, 2, 512, 2, &[(4096, 256), (8192, 256)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), 0);
        }
        write_req(&mut mem, 0, 0, OP_READ, 2, 512, 2, &[(12288, 256), (16384, 256)]);
        {
            let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
            assert_eq!(host.driver_submit(&mut ram, 0), 0);
        }
        assert!(mem[12288..12544].iter().all(|&b| b == 0xAA));
        assert!(mem[16384..16640].iter().all(|&b| b == 0xBB));
    }

    #[test]
    fn write_zeroes_above_max_req_bytes_succeeds() {
        struct CountingDisk {
            size: u64,
            written: Mutex<u64>,
        }
        impl BlockDisk for CountingDisk {
            fn size(&self) -> u64 {
                self.size
            }
            fn read_at(&self, _offset: u64, buf: &mut [u8]) -> io::Result<()> {
                buf.fill(0);
                Ok(())
            }
            fn write_at(&self, _offset: u64, src: &[u8]) -> io::Result<()> {
                assert!(src.iter().all(|&b| b == 0));
                *self.written.lock().unwrap() += src.len() as u64;
                Ok(())
            }
        }
        let target_bytes = MAX_REQ_BYTES + 1024 * 1024;
        let host = BlockHost::new(vec![Box::new(CountingDisk {
            size: target_bytes * 2,
            written: Mutex::new(0),
        })]);
        let mut mem = vec![0u8; 4096];
        write_req(&mut mem, 0, 0, OP_WRITE_ZEROES, 0, target_bytes, 0, &[]);
        let mut ram = unsafe { RamSlice::new(mem.as_mut_ptr(), mem.len()) };
        assert_eq!(host.driver_submit(&mut ram, 0), 0);
    }
}
