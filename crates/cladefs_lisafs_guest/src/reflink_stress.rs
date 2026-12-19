// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Shared XFS reflink (`FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE`, `copy_file_range`,
// `FALLOC_FL_UNSHARE_RANGE`, `fallocate`, `ftruncate`, `MAP_SHARED` CoW, `FIEMAP`) stress and
// verification engine.
//
// Compiled into both:
// - `cladefs_lisafs_guest` (running inside `unkernel` `cladefs-unkernel-dax` over `/dev/kwdax0`
//   and replayed on the host in `cladefs_gofer` over LISAFS + `FiemapInterceptChannel`), and
// - `guest/tests/test_cases` (running inside Firecracker KVM guests over `/dev/vext0`).
//
// Uses only `std` and `libc` (no external tools) so it runs identically in Firecracker guests,
// current `cladefs-lisafsd`, and future fused Wasm64 guests.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const PAGE: usize = 4096;
const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const PMD: usize = 2 * MIB;

// Linux UAPI ioctl constants (identical on x86_64, aarch64, and wasm64).
/// `FICLONE = _IOW(0x94, 9, int)`.
const FICLONE: u32 = 0x4004_9409;
/// `FICLONERANGE = _IOW(0x94, 13, struct file_clone_range)`.
const FICLONERANGE: u32 = 0x4020_940d;
/// `FIDEDUPERANGE = _IOWR(0x94, 54, struct file_dedupe_range)`.
const FIDEDUPERANGE: u32 = 0xc018_9436;
/// `FS_IOC_FIEMAP = _IOWR('f', 11, struct fiemap)`.
const FS_IOC_FIEMAP: u32 = 0xc020_660b;
/// `FITRIM = _IOWR('X', 121, struct fstrim_range)`.
const FITRIM: u32 = 0xc018_5879;

const FILE_DEDUPE_RANGE_SAME: i32 = 0;
const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

const FIEMAP_FLAG_SYNC: u32 = 1;
const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;

// Linux `fallocate(2)` mode flags (`include/uapi/linux/falloc.h`).
const FALLOC_FL_KEEP_SIZE: libc::c_int = 0x01;
const FALLOC_FL_PUNCH_HOLE: libc::c_int = 0x02;
const FALLOC_FL_COLLAPSE_RANGE: libc::c_int = 0x08;
const FALLOC_FL_ZERO_RANGE: libc::c_int = 0x10;
const FALLOC_FL_INSERT_RANGE: libc::c_int = 0x20;
const FALLOC_FL_UNSHARE_RANGE: libc::c_int = 0x40;

#[repr(C)]
struct FileCloneRange {
    src_fd: i64,
    src_offset: u64,
    src_length: u64,
    dest_offset: u64,
}
const _: () = assert!(std::mem::size_of::<FileCloneRange>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
struct FileDedupeRangeInfo {
    dest_fd: i64,
    dest_offset: u64,
    bytes_deduped: u64,
    status: i32,
    reserved: u32,
}
const _: () = assert!(std::mem::size_of::<FileDedupeRangeInfo>() == 32);

#[repr(C)]
struct FileDedupeRange<const N: usize> {
    src_offset: u64,
    src_length: u64,
    dest_count: u16,
    reserved1: u16,
    reserved2: u32,
    info: [FileDedupeRangeInfo; N],
}
const _: () = assert!(std::mem::size_of::<FileDedupeRange<1>>() == 56);
const _: () = assert!(std::mem::size_of::<FileDedupeRange<4>>() == 152);

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FiemapExtent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub reserved64: [u64; 2],
    pub flags: u32,
    pub reserved: [u32; 3],
}

#[repr(C)]
struct FiemapBuf {
    start: u64,
    length: u64,
    flags: u32,
    mapped_extents: u32,
    extent_count: u32,
    reserved: u32,
    extents: [FiemapExtent; 64],
}

/// Workload profile controlling sizes, op counts, and platform-specific assertions.
#[derive(Clone, Copy, Debug)]
pub struct ReflinkStressConfig {
    pub seed: u64,
    pub ops: usize,
    pub pool_files: usize,
    pub max_file_len: usize,
    /// Size of the directed multi-MiB PMD-crossing files (must be >= 2 MiB + 12 KiB).
    pub directed_large_len: usize,
    /// Size of the directed dedupe files (must be >= 128 KiB and 4 KiB-aligned).
    pub directed_dedupe_len: usize,
    pub enable_mmap: bool,
    pub enable_threads: bool,
    pub require_dax: bool,
    /// Require 2 MiB PMD-aligned physical extents and verified live PMD mappings/CoW downgrade
    /// in Case 1b (true on Firecracker x86_64 `su=2m,sw=1`, false on `unkernel`).
    pub require_pmd: bool,
    pub require_fitrim: bool,
    pub drop_caches: bool,
    pub verify_every: usize,
}

impl ReflinkStressConfig {
    /// Heavy profile for Firecracker KVM guests on XFS `dax=always` (`su=2m,sw=1`).
    pub fn firecracker(seed: u64, ops: usize) -> Self {
        Self {
            seed,
            ops,
            pool_files: 6,
            max_file_len: 8 * MIB,
            directed_large_len: PMD + 12 * KIB,
            directed_dedupe_len: PMD + 64 * KIB,
            enable_mmap: true,
            enable_threads: true,
            require_dax: true,
            require_pmd: true,
            require_fitrim: true,
            drop_caches: true,
            verify_every: 24,
        }
    }

    /// Profile for `unkernel` (`cladefs-unkernel-dax`) XFS `dax=always` over `/dev/kwdax0`.
    /// Exercises the full reflink matrix (including 2 MiB PMD-crossing ranges, `MAP_SHARED` CoW,
    /// multi-target `FIDEDUPERANGE`, `FICLONERANGE`, self-reflink, `copy_file_range`,
    /// `FALLOC_FL_UNSHARE_RANGE`, and multi-file `reflink-fsx`) while staying fast under
    /// interpreted `kwemu` until fused Wasm64 lands.
    pub fn unkernel(seed: u64, ops: usize) -> Self {
        Self {
            seed,
            ops,
            pool_files: 6,
            max_file_len: 3 * MIB,
            directed_large_len: PMD + 12 * KIB,
            directed_dedupe_len: 256 * KIB,
            enable_mmap: true,
            enable_threads: true,
            require_dax: true,
            require_pmd: false,
            require_fitrim: false,
            drop_caches: false,
            verify_every: 20,
        }
    }
}

/// Summary metrics reported after running the workload.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReflinkStressReport {
    pub directed_files: usize,
    pub fsx_ops: usize,
    pub ficlones: usize,
    pub ficloneranges: usize,
    pub self_clones: usize,
    pub dedupes_same: usize,
    pub dedupes_differs: usize,
    pub copy_file_ranges: usize,
    pub unshares: usize,
    pub mmap_writes: usize,
    pub falloc_ops: usize,
    pub truncates: usize,
}

/// Deterministic SplitMix64 PRNG so every run is reproducible from its seed.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize_lt(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() as usize) % bound
    }

    fn usize_range(&mut self, lo: usize, hi_incl: usize) -> usize {
        assert!(lo <= hi_incl);
        lo + self.usize_lt(hi_incl - lo + 1)
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }

    /// Picks an offset in `0..=limit`, biased toward 0, 4 KiB pages, 680 KiB `BlockDevice` node
    /// edges, 2 MiB PMD edges, and arbitrary unaligned offsets.
    fn pick_offset(&mut self, limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        match self.next_u64() % 10 {
            0 => 0,
            1..=2 => {
                let pages = limit / PAGE;
                if pages == 0 { 0 } else { self.usize_range(0, pages) * PAGE }
            }
            3 => {
                let pages = limit / PAGE;
                if pages == 0 {
                    self.usize_range(0, limit)
                } else {
                    let p = self.usize_range(1, pages) * PAGE;
                    p.saturating_sub(self.usize_range(1, 512)).min(limit)
                }
            }
            4 => {
                const NODE: usize = 680 * KIB;
                let nodes = limit / NODE;
                if nodes == 0 {
                    self.usize_range(0, limit)
                } else {
                    let n = self.usize_range(1, nodes) * NODE;
                    n.saturating_sub(PAGE).saturating_add(self.usize_range(0, 2 * PAGE)).min(limit)
                }
            }
            5 => {
                let pmds = limit / PMD;
                if pmds == 0 {
                    self.usize_range(0, limit)
                } else {
                    let m = self.usize_range(1, pmds) * PMD;
                    m.saturating_sub(PAGE).saturating_add(self.usize_range(0, 2 * PAGE)).min(limit)
                }
            }
            _ => self.usize_range(0, limit),
        }
    }

    /// Picks a block-aligned offset in `0..=limit`.
    fn pick_aligned_offset(&mut self, limit: usize) -> usize {
        let max_pages = limit / PAGE;
        if max_pages == 0 {
            return 0;
        }
        match self.next_u64() % 6 {
            0 => 0,
            1 => {
                let pmds = limit / PMD;
                if pmds == 0 {
                    self.usize_range(0, max_pages) * PAGE
                } else {
                    let m = self.usize_range(1, pmds) * PMD;
                    m.saturating_sub(PAGE * self.usize_range(0, 4)).min(max_pages * PAGE)
                }
            }
            _ => self.usize_range(0, max_pages) * PAGE,
        }
    }

    /// Picks a write/read length in `1..=max_len`.
    fn pick_len(&mut self, max_len: usize) -> usize {
        assert!(max_len > 0);
        let chosen = match self.next_u64() % 10 {
            0..=2 => self.usize_range(1, 2 * PAGE),
            3..=5 => self.usize_range(PAGE, 128 * KIB),
            6..=8 => self.usize_range(64 * KIB, 768 * KIB),
            _ => self.usize_range(512 * KIB, PMD + 64 * KIB),
        };
        chosen.min(max_len).max(1)
    }

    /// Picks a block-aligned length in `PAGE..=max_len` (when `max_len >= PAGE`).
    fn pick_aligned_len(&mut self, max_len: usize) -> usize {
        let max_pages = max_len / PAGE;
        assert!(max_pages > 0);
        let pages = match self.next_u64() % 8 {
            0..=2 => self.usize_range(1, 8),
            3..=5 => self.usize_range(4, 64),
            6 => self.usize_range(32, 256),
            _ => self.usize_range(128, 576), // spans > 2 MiB PMD when available
        };
        pages.min(max_pages).max(1) * PAGE
    }
}

/// Deterministic non-zero payload byte uniquely identifying `(tag, offset)`.
/// Never returns `0x00` so unexpected zero-fills fail immediately.
#[inline]
fn data_byte(tag: u64, offset: usize) -> u8 {
    let mut x = tag.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (offset as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    let b = (x as u8) ^ ((x >> 8) as u8);
    if b == 0 { 0xa5 } else { b }
}

fn fill_payload(buf: &mut [u8], tag: u64, start_offset: usize) {
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = data_byte(tag, start_offset + i);
    }
}

fn make_payload(len: usize, tag: u64, start_offset: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    fill_payload(&mut v, tag, start_offset);
    v
}

fn open_rw_create(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)
}

fn open_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn is_dax(path: &Path) -> io::Result<bool> {
    const STATX_ATTR_DAX: u64 = 0x200000;
    let mut buf = [0u64; 32];
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `c_path` is NUL-terminated and `buf` is a 256-byte aligned buffer for `struct statx`.
    let ret = unsafe {
        crate::sys::statx(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            0,
            0x7ff, // STATX_BASIC_STATS
            buf.as_mut_ptr().cast(),
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let (attributes, mask) = (buf[1], buf[7]);
    if (mask & STATX_ATTR_DAX) == 0 {
        return Err(io::Error::other("kernel statx did not report STATX_ATTR_DAX in mask"));
    }
    Ok((attributes & STATX_ATTR_DAX) != 0)
}

fn assert_dax_if_required(path: &Path, require_dax: bool) -> io::Result<()> {
    if require_dax {
        let dax = is_dax(path)?;
        if !dax {
            return Err(io::Error::other(format!("{} missing STATX_ATTR_DAX", path.display())));
        }
    }
    Ok(())
}

fn ficlone(src: &File, dst: &File) -> io::Result<()> {
    // SAFETY: Both descriptors are valid open regular files; `FICLONE` takes `src_fd` by value.
    // SAFETY: `FICLONE` takes `src`'s fd widened to `c_long` (variadic `ioctl` on wasm64).
    let rc =
        unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, libc::c_long::from(src.as_raw_fd())) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn ficlonerange(
    src: &File,
    src_offset: u64,
    src_length: u64,
    dst: &File,
    dest_offset: u64,
) -> io::Result<()> {
    let range =
        FileCloneRange { src_fd: i64::from(src.as_raw_fd()), src_offset, src_length, dest_offset };
    // SAFETY: Valid descriptors and properly laid-out `struct file_clone_range`.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONERANGE as _, &range) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn fideduperange<const N: usize>(
    src: &File,
    src_offset: u64,
    src_length: u64,
    targets: [(&File, u64); N],
) -> io::Result<[FileDedupeRangeInfo; N]> {
    let mut info = [FileDedupeRangeInfo::default(); N];
    for i in 0..N {
        info[i].dest_fd = i64::from(targets[i].0.as_raw_fd());
        info[i].dest_offset = targets[i].1;
    }
    let mut arg = FileDedupeRange {
        src_offset,
        src_length,
        dest_count: N as u16,
        reserved1: 0,
        reserved2: 0,
        info,
    };
    // SAFETY: Valid descriptors and `struct file_dedupe_range` with `dest_count == N`.
    let rc = unsafe { libc::ioctl(src.as_raw_fd(), FIDEDUPERANGE as _, &mut arg) };
    if rc == 0 { Ok(arg.info) } else { Err(io::Error::last_os_error()) }
}

fn copy_file_range_all(
    src: &File,
    mut src_off: i64,
    dst: &File,
    mut dst_off: i64,
    mut remaining: usize,
) -> io::Result<()> {
    while remaining > 0 {
        // SAFETY: Valid open descriptors and mutable `loff_t` pointers for `copy_file_range(2)`.
        let rc = unsafe {
            crate::sys::copy_file_range(
                src.as_raw_fd(),
                &mut src_off,
                dst.as_raw_fd(),
                &mut dst_off,
                remaining,
                0,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("copy_file_range hit unexpected EOF with {remaining} bytes left"),
            ));
        }
        remaining -= rc as usize;
    }
    Ok(())
}

fn fallocate_raw(file: &File, mode: libc::c_int, off: usize, len: usize) -> io::Result<()> {
    // SAFETY: Valid open descriptor; `off` and `len` fit in `off_t`.
    let rc =
        unsafe { libc::fallocate(file.as_raw_fd(), mode, off as libc::off_t, len as libc::off_t) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn query_fiemap(file: &File) -> io::Result<Vec<FiemapExtent>> {
    let mut out = Vec::new();
    let mut start = 0u64;
    loop {
        let mut buf = FiemapBuf {
            start,
            length: u64::MAX - start,
            flags: FIEMAP_FLAG_SYNC,
            mapped_extents: 0,
            extent_count: 64,
            reserved: 0,
            extents: [FiemapExtent::default(); 64],
        };
        // SAFETY: Valid fd and properly aligned `struct fiemap` with `extent_count = 64`.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, &mut buf) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (buf.mapped_extents as usize).min(buf.extents.len());
        if n == 0 {
            break;
        }
        let mut saw_last = false;
        let mut next_start = start;
        for ext in &buf.extents[..n] {
            out.push(*ext);
            if (ext.flags & FIEMAP_EXTENT_LAST) != 0 {
                saw_last = true;
            }
            next_start = next_start.max(ext.logical.saturating_add(ext.length));
        }
        if saw_last || next_start <= start || out.len() >= 4096 {
            break;
        }
        start = next_start;
    }
    Ok(out)
}

fn fiemap_lookup(extents: &[FiemapExtent], logical: u64) -> Option<(u64, u32)> {
    for ext in extents {
        let end = ext.logical.saturating_add(ext.length);
        if logical >= ext.logical && logical < end {
            return Some((ext.physical.saturating_add(logical - ext.logical), ext.flags));
        }
    }
    None
}

fn fiemap_summary(file: &File, offset: u64) -> String {
    match query_fiemap(file) {
        Ok(extents) => {
            let near: Vec<String> = extents
                .iter()
                .filter(|e| {
                    let end = e.logical.saturating_add(e.length);
                    end >= offset.saturating_sub(64 * KIB as u64)
                        && e.logical <= offset.saturating_add(256 * KIB as u64)
                })
                .take(8)
                .map(|e| {
                    format!(
                        "[log={:#x}..{:#x} phys={:#x} flags={:#x}]",
                        e.logical,
                        e.logical + e.length,
                        e.physical,
                        e.flags
                    )
                })
                .collect();
            if near.is_empty() {
                format!("{} extents (none near {offset:#x})", extents.len())
            } else {
                near.join(", ")
            }
        }
        Err(err) => format!("FIEMAP failed: {err}"),
    }
}

fn run_fitrim(dir: &Path, require_fitrim: bool) -> io::Result<()> {
    let dir_file = File::open(dir)?;
    let mut range = [0u64, u64::MAX, 0];
    // SAFETY: `FITRIM` takes a 3-element `struct fstrim_range`.
    let rc = unsafe { libc::ioctl(dir_file.as_raw_fd(), FITRIM as _, range.as_mut_ptr()) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if !require_fitrim && matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY)) {
        return Ok(());
    }
    Err(io::Error::other(format!("FITRIM {}: {err}", dir.display())))
}

fn try_drop_caches(enabled: bool) {
    if !enabled {
        return;
    }
    // Best-effort cache drop inside guest environments where `/proc/sys/vm/drop_caches` is writable.
    let _ = fs::write("/proc/sys/vm/drop_caches", b"3\n");
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Page-aligned `MAP_SHARED` mapping covering `[off..off + len)`.
struct MmapSlice {
    base: *mut u8,
    map_len: usize,
    delta: usize,
    len: usize,
}

impl MmapSlice {
    fn new(file: &File, off: usize, len: usize, writable: bool) -> io::Result<Self> {
        assert!(len > 0);
        let map_off = off & !(PAGE - 1);
        let delta = off - map_off;
        let map_len = delta + len;
        let prot = if writable { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_READ };
        // SAFETY: Kernel chooses address; caller ensures `off + len <= file_len`.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                prot,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                map_off as libc::off_t,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { base: base.cast(), map_len, delta, len })
    }

    /// Maps `len` bytes starting at file offset 0 at a 2 MiB-aligned virtual address so XFS
    /// `dax=always` establishes 2 MiB PMD mappings when extents are PMD-aligned.
    fn new_pmd_aligned(file: &File, len: usize, writable: bool) -> io::Result<Self> {
        assert!(len > 0);
        let reserve = len + PMD;
        // SAFETY: Anonymous PROT_NONE reservation to locate a 2 MiB-aligned VA range.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                reserve,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let raw_addr = raw as usize;
        let aligned = (raw_addr + PMD - 1) & !(PMD - 1);
        let prot = if writable { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_READ };
        // SAFETY: `aligned..aligned+len` lies inside the reserved `PROT_NONE` region.
        let mapped = unsafe {
            libc::mmap(
                aligned as *mut libc::c_void,
                len,
                prot,
                libc::MAP_SHARED | libc::MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            // SAFETY: Releasing the original reservation on failure; preserving the primary mmap error.
            unsafe {
                // Best-effort cleanup of the PROT_NONE reservation while returning the primary mmap error.
                let _ = libc::munmap(raw, reserve);
            }
            return Err(err);
        }
        if aligned > raw_addr {
            // SAFETY: Unmapping unused prefix of the reservation.
            let rc = unsafe { libc::munmap(raw, aligned - raw_addr) };
            assert_eq!(rc, 0, "munmap prefix failed: {}", io::Error::last_os_error());
        }
        let tail = aligned + len;
        let raw_end = raw_addr + reserve;
        if raw_end > tail {
            // SAFETY: Unmapping unused suffix of the reservation.
            let rc = unsafe { libc::munmap(tail as *mut libc::c_void, raw_end - tail) };
            assert_eq!(rc, 0, "munmap suffix failed: {}", io::Error::last_os_error());
        }
        Ok(Self { base: mapped.cast(), map_len: len, delta: 0, len })
    }

    fn read_into(&self, dst: &mut [u8]) {
        assert_eq!(dst.len(), self.len);
        // SAFETY: `self.delta + self.len <= self.map_len`, readable mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(self.base.add(self.delta), dst.as_mut_ptr(), self.len);
        }
    }

    fn write_at(&mut self, rel_off: usize, src: &[u8]) {
        assert!(rel_off.checked_add(src.len()).unwrap() <= self.len);
        // SAFETY: `self.delta + rel_off + src.len() <= self.map_len`, writable mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                src.as_ptr(),
                self.base.add(self.delta + rel_off),
                src.len(),
            );
        }
    }

    fn write_from(&mut self, src: &[u8]) {
        self.write_at(0, src);
    }

    fn msync(&self, flags: libc::c_int) -> io::Result<()> {
        // SAFETY: `self.base` is page-aligned and mapped for `self.map_len`.
        let rc = unsafe { libc::msync(self.base.cast(), self.map_len, flags) };
        if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

impl Drop for MmapSlice {
    fn drop(&mut self) {
        // SAFETY: Owns this mapping exclusively.
        let rc = unsafe { libc::munmap(self.base.cast(), self.map_len) };
        assert_eq!(rc, 0, "munmap failed: {}", io::Error::last_os_error());
    }
}

/// Maximum window length for PTE-only `MAP_SHARED` helper operations (`< PMD` so Linux never
/// installs an order-9 PMD entry into `i_pages` on a partially-CoW'd reflink sibling — see
/// board 18945 for the upstream Linux 6.18 `fs/dax.c:459` PMD-vs-PTE order mismatch warning).
const PTE_MMAP_CHUNK: usize = MIB;

fn mmap_read_pte_chunked(file: &File, mut off: usize, dst: &mut [u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < dst.len() {
        // Keep `map_len = (off % PAGE) + chunk <= PTE_MMAP_CHUNK < PMD`.
        let max_chunk = PTE_MMAP_CHUNK - (off % PAGE);
        let chunk = (dst.len() - done).min(max_chunk);
        let map = MmapSlice::new(file, off, chunk, false)?;
        map.read_into(&mut dst[done..done + chunk]);
        drop(map);
        off += chunk;
        done += chunk;
    }
    Ok(())
}

fn mmap_write_pte_chunked(
    file: &File,
    mut off: usize,
    src: &[u8],
    msync_mode: u8,
) -> io::Result<()> {
    let mut done = 0usize;
    while done < src.len() {
        let max_chunk = PTE_MMAP_CHUNK - (off % PAGE);
        let chunk = (src.len() - done).min(max_chunk);
        let mut map = MmapSlice::new(file, off, chunk, true)?;
        map.write_from(&src[done..done + chunk]);
        match msync_mode {
            0 => map.msync(libc::MS_SYNC)?,
            1 => map.msync(libc::MS_ASYNC)?,
            _ => {} // Deliberately no msync before munmap.
        }
        drop(map);
        off += chunk;
        done += chunk;
    }
    Ok(())
}

const PM_PRESENT: u64 = 1u64 << 63;
const PM_PFN_MASK: u64 = (1u64 << 55) - 1;

fn read_pagemap_entry(addr: *const u8) -> io::Result<u64> {
    let pagemap = File::open("/proc/self/pagemap")?;
    let page_idx = (addr as usize as u64) / (PAGE as u64);
    let mut buf = [0u8; 8];
    pagemap.read_exact_at(&mut buf, page_idx * 8)?;
    Ok(u64::from_le_bytes(buf))
}

fn verify_live_pmd_fault(label: &str, base: *const u8, expected_byte0: u8) -> io::Result<u64> {
    // Touch ONLY byte 0 of the 2 MiB-aligned VMA. If the kernel installed a 2 MiB PMD entry,
    // `/proc/self/pagemap` immediately reports page 511 present with `pfn(511) == pfn(0) + 511`
    // without userspace ever reading page 511; a 4 KiB PTE fallback leaves page 511 absent.
    // SAFETY: `base` is mapped readable for at least `PMD` bytes.
    let b0 = unsafe { std::ptr::read_volatile(base) };
    if b0 != expected_byte0 {
        return Err(io::Error::other(format!(
            "{label}: byte 0 mismatch on PMD fault: got={b0:#04x} expected={expected_byte0:#04x}"
        )));
    }
    let e0 = read_pagemap_entry(base)?;
    // SAFETY: `base + PMD - PAGE` lies inside the `PMD`-byte mapping.
    let e511 = read_pagemap_entry(unsafe { base.add(PMD - PAGE) })?;
    if (e0 & PM_PRESENT) == 0 || (e511 & PM_PRESENT) == 0 {
        return Err(io::Error::other(format!(
            "{label}: expected 2 MiB PMD fault after touching byte 0, but pagemap shows \
             page0={e0:#018x} page511={e511:#018x} (fell back to 4 KiB PTEs)"
        )));
    }
    let pfn0 = e0 & PM_PFN_MASK;
    let pfn511 = e511 & PM_PFN_MASK;
    if pfn0 == 0 || pfn511 != pfn0 + 511 {
        return Err(io::Error::other(format!(
            "{label}: expected contiguous 2 MiB PMD PFNs (pfn0+511), got pfn0={pfn0:#x} pfn511={pfn511:#x}"
        )));
    }
    Ok(pfn0)
}

fn check_bytes(
    label: &str,
    file: &File,
    base_off: usize,
    actual: &[u8],
    expected: &[u8],
    context: &str,
) -> io::Result<()> {
    if actual.len() != expected.len() {
        return Err(io::Error::other(format!(
            "LENGTH MISMATCH [{label}]: got {} expected {} ({context})",
            actual.len(),
            expected.len()
        )));
    }
    if actual == expected {
        return Ok(());
    }
    let first = actual.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap_or(0);
    let abs = base_off + first;
    let zeros = actual[first..].iter().take_while(|&&b| b == 0).count();
    let mismatch_count = actual.iter().zip(expected.iter()).filter(|(a, b)| a != b).count();
    Err(io::Error::other(format!(
        "DATA CORRUPTION [{label}] at offset {abs:#x} (page {}): got={:#04x} expected={:#04x} \
         mismatched_bytes={mismatch_count} leading_zeros={zeros} fiemap={} ({context})",
        abs / PAGE,
        actual[first],
        expected[first],
        fiemap_summary(file, abs as u64),
    )))
}

fn verify_file_exact(
    path: &Path,
    expected: &[u8],
    enable_mmap: bool,
    require_dax: bool,
    context: &str,
) -> io::Result<()> {
    assert_dax_if_required(path, require_dax)?;
    let file = File::open(path)?;
    let actual_len = file.metadata()?.len() as usize;
    if actual_len != expected.len() {
        return Err(io::Error::other(format!(
            "SIZE MISMATCH {}: disk={} expected={} ({context})",
            path.display(),
            actual_len,
            expected.len()
        )));
    }
    if expected.is_empty() {
        return Ok(());
    }
    let mut got = vec![0u8; expected.len()];
    file.read_exact_at(&mut got, 0)?;
    check_bytes(&format!("pread {}", path.display()), &file, 0, &got, expected, context)?;

    if enable_mmap {
        let mut mapped = vec![0u8; expected.len()];
        mmap_read_pte_chunked(&file, 0, &mut mapped)?;
        check_bytes(&format!("mmap {}", path.display()), &file, 0, &mapped, expected, context)?;
    }
    Ok(())
}

/// Computes the exact expected contents of every kept file from Part 1 (the directed matrix),
/// keyed by relative path under the workload root directory (`directed/<name>`).
pub fn expected_directed_files(cfg: &ReflinkStressConfig) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let large_len = cfg.directed_large_len;
    let dedupe_len = cfg.directed_dedupe_len;

    // 1. Chain & fan-out + selective CoW + unlink.
    let chain_orig = make_payload(large_len, 0x1001, 0);
    let mut chain_b = chain_orig.clone();
    for &(off, len, tag) in &[
        (7usize, 31usize, 0x1010u64),
        (PAGE - 1, 17, 0x1011),
        (680 * KIB - 13, 128, 0x1012),
        (PMD - 17, 64, 0x1013),
        (PMD + 3, 4099, 0x1014),
        // Post-unlink adjacent CoW write (exercises speculative CoW fork after sibling unlink).
        (2 * PAGE, PAGE, 0x1015),
    ] {
        fill_payload(&mut chain_b[off..off + len], tag, off);
    }
    let mut chain_d = chain_orig.clone();
    for &(off, len, tag) in
        &[(0usize, 128usize, 0x1020u64), (MIB + 123, 256, 0x1021), (PMD - 64, 192, 0x1022)]
    {
        fill_payload(&mut chain_d[off..off + len], tag, off);
    }
    out.insert("directed/chain_b.bin".to_owned(), chain_b);
    out.insert("directed/chain_d.bin".to_owned(), chain_d);
    out.insert("directed/fan_0.bin".to_owned(), chain_orig.clone());
    out.insert("directed/fan_1.bin".to_owned(), chain_orig);

    // 1b. Dedicated 2 MiB PMD-aligned reflink pair for PMD shared read + PMD CoW downgrade.
    let pmd_src = make_payload(PMD, 0x1030, 0);
    let mut pmd_cow = pmd_src.clone();
    for &(off, len, tag) in
        &[(0usize, 128usize, 0x1031u64), (MIB + 123, 256, 0x1032), (PMD - 64, 64, 0x1033)]
    {
        fill_payload(&mut pmd_cow[off..off + len], tag, off);
    }
    out.insert("directed/pmd_src.bin".to_owned(), pmd_src);
    out.insert("directed/pmd_cow.bin".to_owned(), pmd_cow);

    // 2. Sub-file FICLONERANGE + holes + unwritten + self-reflink + re-clone.
    let range_src_len = PMD + 256 * KIB;
    let mut range_src = make_payload(range_src_len, 0x2001, 0);
    // Hole at [64 KiB..128 KiB), zero/unwritten at [512 KiB..640 KiB).
    range_src[64 * KIB..128 * KIB].fill(0);
    range_src[512 * KIB..640 * KIB].fill(0);

    let mut range_dst = make_payload(256 * KIB, 0x2002, 0);
    // Clone [0..256 KiB) of range_src into range_dst at 128 KiB (overlapping existing + past EOF).
    range_dst.resize(384 * KIB, 0);
    range_dst[128 * KIB..384 * KIB].copy_from_slice(&range_src[0..256 * KIB]);
    // Clone PMD-crossing [PMD - 64 KiB .. PMD + 128 KiB) into range_dst at 512 KiB (leaves hole).
    range_dst.resize(512 * KIB + 192 * KIB, 0);
    range_dst[512 * KIB..512 * KIB + 192 * KIB]
        .copy_from_slice(&range_src[PMD - 64 * KIB..PMD + 128 * KIB]);
    // Re-clone [512 KiB..640 KiB) (zero/unwritten) over [192 KiB..320 KiB) of range_dst.
    range_dst[192 * KIB..320 * KIB].copy_from_slice(&range_src[512 * KIB..640 * KIB]);
    // CoW-overwrite part of cloned PMD-crossing region in range_dst.
    fill_payload(&mut range_dst[512 * KIB + 64 * KIB - 9..512 * KIB + 64 * KIB + 71], 0x2003, 0);

    // Self-clone inside one file: 2.5 MiB total.
    let mut self_clone = make_payload(512 * KIB, 0x2010, 0);
    self_clone.resize(PMD + 512 * KIB, 0);
    let src_slice = self_clone[0..512 * KIB].to_vec();
    self_clone[MIB..MIB + 512 * KIB].copy_from_slice(&src_slice);
    self_clone[PMD..PMD + 512 * KIB].copy_from_slice(&src_slice);
    // Mutate region 0 via pwrite and region 1 via mmap, leaving region 2 intact.
    fill_payload(&mut self_clone[0..64 * KIB], 0x2011, 0);
    fill_payload(&mut self_clone[MIB + PAGE..MIB + 17 * PAGE], 0x2012, MIB + PAGE);

    out.insert("directed/range_src.bin".to_owned(), range_src);
    out.insert("directed/range_dst.bin".to_owned(), range_dst);
    out.insert("directed/self_clone.bin".to_owned(), self_clone);

    // 3. FIDEDUPERANGE: SAME (3 targets) + DIFFERS (1 target) + CoW mutation.
    let dedupe_orig = make_payload(dedupe_len, 0x3001, 0);
    let mut dedupe_diff = dedupe_orig.clone();
    dedupe_diff[64 * KIB + 1] ^= 0xff;
    let mut dedupe_t0 = dedupe_orig.clone();
    fill_payload(&mut dedupe_t0[12 * KIB + 5..20 * KIB + 11], 0x3002, 12 * KIB + 5);
    let mut dedupe_t1 = dedupe_orig.clone();
    fill_payload(&mut dedupe_t1[64 * KIB..68 * KIB], 0x3003, 64 * KIB);
    out.insert("directed/dedupe_src.bin".to_owned(), dedupe_orig.clone());
    out.insert("directed/dedupe_t0.bin".to_owned(), dedupe_t0);
    out.insert("directed/dedupe_t1.bin".to_owned(), dedupe_t1);
    out.insert("directed/dedupe_t2.bin".to_owned(), dedupe_orig);
    out.insert("directed/dedupe_diff.bin".to_owned(), dedupe_diff);

    // 4. copy_file_range: aligned (reflink path) + unaligned + intra-file.
    let mut cfr_src = make_payload(large_len, 0x4001, 0);
    let mut cfr_aligned = cfr_src[0..PMD].to_vec();
    let mut cfr_unaligned = vec![0u8; 137];
    cfr_unaligned.extend_from_slice(&cfr_src[137..137 + 131_333]);
    // Intra-file copy_file_range inside cfr_aligned: [64 KiB..128 KiB) -> [PMD..PMD+64 KiB).
    let intra = cfr_aligned[64 * KIB..128 * KIB].to_vec();
    cfr_aligned.extend_from_slice(&intra);
    // Mutate both source and destinations after copy_file_range.
    fill_payload(&mut cfr_src[8 * KIB..16 * KIB], 0x4002, 8 * KIB);
    fill_payload(&mut cfr_aligned[64 * KIB + 19..68 * KIB + 19], 0x4003, 64 * KIB + 19);
    fill_payload(&mut cfr_unaligned[4000..8200], 0x4004, 4000);
    out.insert("directed/cfr_src.bin".to_owned(), cfr_src);
    out.insert("directed/cfr_aligned.bin".to_owned(), cfr_aligned);
    out.insert("directed/cfr_unaligned.bin".to_owned(), cfr_unaligned);

    // 5. FALLOC_FL_UNSHARE_RANGE + fallocate modes + ftruncate on shared extents.
    let unshare_orig = make_payload(large_len, 0x5001, 0);
    let mut unshare_clone = unshare_orig.clone();
    fill_payload(&mut unshare_clone[128 * KIB..144 * KIB], 0x5002, 128 * KIB);

    let mut falloc_twin = unshare_orig.clone();
    // PUNCH_HOLE (unaligned + PMD-crossing).
    falloc_twin[12 * KIB + 17..28 * KIB + 3].fill(0);
    falloc_twin[PMD - 8 * KIB..PMD + 4 * KIB].fill(0);
    // ZERO_RANGE (KEEP_SIZE).
    falloc_twin[256 * KIB + 100..320 * KIB + 200].fill(0);
    // COLLAPSE_RANGE [512 KiB..576 KiB).
    falloc_twin.drain(512 * KIB..576 * KIB);
    // INSERT_RANGE 32 KiB at 384 KiB.
    falloc_twin.splice(384 * KIB..384 * KIB, std::iter::repeat_n(0u8, 32 * KIB));

    let mut trunc_twin = unshare_orig.clone();
    trunc_twin.truncate(37_123);
    trunc_twin.resize(512 * KIB, 0);

    out.insert("directed/unshare_src.bin".to_owned(), unshare_orig);
    out.insert("directed/unshare_clone.bin".to_owned(), unshare_clone);
    out.insert("directed/falloc_twin.bin".to_owned(), falloc_twin);
    out.insert("directed/trunc_twin.bin".to_owned(), trunc_twin);

    // 6. Fragmented alternating shared/private/hole/unwritten file (> 680 KiB BlockDevice node).
    const FRAG_SEGMENTS: usize = 96;
    const FRAG_STEP: usize = 2 * PAGE;
    let frag_len = FRAG_SEGMENTS * FRAG_STEP;
    let mut frag_a = vec![0u8; frag_len];
    for s in 0..FRAG_SEGMENTS {
        let off = s * FRAG_STEP;
        match s % 4 {
            0 | 1 => fill_payload(&mut frag_a[off..off + FRAG_STEP], 0x6000 + s as u64, off),
            2 => {} // hole
            _ => {} // unwritten zero range
        }
    }
    let mut frag_b = frag_a.clone();
    for s in 0..FRAG_SEGMENTS {
        let off = s * FRAG_STEP;
        if s % 2 == 1 {
            fill_payload(&mut frag_b[off + 13..off + PAGE + 29], 0x6100 + s as u64, off + 13);
        }
        if s % 4 == 0 {
            fill_payload(&mut frag_b[off..off + 512], 0x6200 + s as u64, off);
        }
    }
    out.insert("directed/frag_a.bin".to_owned(), frag_a);
    out.insert("directed/frag_b.bin".to_owned(), frag_b);

    // 7. Concurrent multi-threaded reflink twins (when enabled).
    if cfg.enable_threads {
        let conc_orig = make_payload(large_len, 0x7001, 0);
        let mut conc_b = conc_orig.clone();
        let mut conc_c = conc_orig.clone();
        for p in (0..64usize).step_by(2) {
            let off = p * PAGE;
            fill_payload(&mut conc_b[off..off + 256], 0x7100 + p as u64, off);
        }
        for p in (1..64usize).step_by(2) {
            let off = p * PAGE;
            fill_payload(&mut conc_c[off + 17..off + 512], 0x7200 + p as u64, off + 17);
        }
        out.insert("directed/conc_a.bin".to_owned(), conc_orig);
        out.insert("directed/conc_b.bin".to_owned(), conc_b);
        out.insert("directed/conc_c.bin".to_owned(), conc_c);
    }

    out
}

/// Runs Part 1 (directed XFS reflink edge-case matrix) inside `root_dir/directed/`, verifying
/// `FIEMAP_EXTENT_SHARED` / physical-block sharing invariants and keeping deterministic files for
/// cold-reboot and LISAFS/FIEMAP verification.
pub fn run_directed(
    root_dir: &Path,
    cfg: &ReflinkStressConfig,
    report: &mut ReflinkStressReport,
) -> io::Result<()> {
    let dir = root_dir.join("directed");
    fs::create_dir_all(&dir)?;
    let expected = expected_directed_files(cfg);
    let large_len = cfg.directed_large_len;
    let dedupe_len = cfg.directed_dedupe_len;

    // --- Case 1: Clone chain (a -> b -> c -> d) + fan-out (a -> fan_0..3) + CoW + unlink ---
    {
        let p_a = dir.join("chain_a.bin");
        let p_b = dir.join("chain_b.bin");
        let p_c = dir.join("chain_c.bin");
        let p_d = dir.join("chain_d.bin");
        let orig = make_payload(large_len, 0x1001, 0);
        let f_a = open_rw_create(&p_a)?;
        fallocate_raw(&f_a, 0, 0, large_len)?;
        f_a.write_all_at(&orig, 0)?;
        f_a.sync_all()?;
        assert_dax_if_required(&p_a, cfg.require_dax)?;

        let f_b = open_rw_create(&p_b)?;
        ficlone(&f_a, &f_b)?;
        let f_c = open_rw_create(&p_c)?;
        ficlone(&f_b, &f_c)?;
        let f_d = open_rw_create(&p_d)?;
        ficlone(&f_c, &f_d)?;
        report.ficlones += 3;

        let mut fans = Vec::new();
        for i in 0..4usize {
            let pf = dir.join(format!("fan_{i}.bin"));
            let ff = open_rw_create(&pf)?;
            ficlone(&f_a, &ff)?;
            report.ficlones += 1;
            fans.push((pf, ff));
        }

        // Verify FIEMAP reports shared physical blocks matching `chain_a`.
        let map_a = query_fiemap(&f_a)?;
        let map_b = query_fiemap(&f_b)?;
        let map_d = query_fiemap(&f_d)?;
        let (phys_a0, flags_a0) = fiemap_lookup(&map_a, 0)
            .ok_or_else(|| io::Error::other("chain_a missing extent at offset 0"))?;
        let (phys_b0, flags_b0) = fiemap_lookup(&map_b, 0)
            .ok_or_else(|| io::Error::other("chain_b missing extent at offset 0"))?;
        let (phys_d_pmd, flags_d_pmd) = fiemap_lookup(&map_d, PMD as u64)
            .ok_or_else(|| io::Error::other("chain_d missing extent at 2 MiB"))?;
        let (phys_a_pmd, _) = fiemap_lookup(&map_a, PMD as u64)
            .ok_or_else(|| io::Error::other("chain_a missing extent at 2 MiB"))?;
        if phys_a0 != phys_b0
            || (flags_a0 & FIEMAP_EXTENT_SHARED) == 0
            || (flags_b0 & FIEMAP_EXTENT_SHARED) == 0
        {
            return Err(io::Error::other(format!(
                "FICLONE chain_a/chain_b not shared at 0: a=({phys_a0:#x},{flags_a0:#x}) b=({phys_b0:#x},{flags_b0:#x})"
            )));
        }
        if phys_d_pmd != phys_a_pmd || (flags_d_pmd & FIEMAP_EXTENT_SHARED) == 0 {
            return Err(io::Error::other(format!(
                "FICLONE chain_a/chain_d not shared at 2 MiB: a={phys_a_pmd:#x} d=({phys_d_pmd:#x},{flags_d_pmd:#x})"
            )));
        }

        // pwrite CoW into chain_b across unaligned, page, node, and PMD edges.
        for &(off, len, tag) in &[
            (7usize, 31usize, 0x1010u64),
            (PAGE - 1, 17, 0x1011),
            (680 * KIB - 13, 128, 0x1012),
            (PMD - 17, 64, 0x1013),
            (PMD + 3, 4099, 0x1014),
        ] {
            let buf = make_payload(len, tag, off);
            f_b.write_all_at(&buf, off as u64)?;
        }

        // Verify chain_b block 0 moved off phys_a0.
        let map_b_after = query_fiemap(&f_b)?;
        let (phys_b0_after, _) = fiemap_lookup(&map_b_after, 0)
            .ok_or_else(|| io::Error::other("chain_b missing extent at 0 after CoW"))?;
        if phys_b0_after == phys_a0 {
            return Err(io::Error::other("chain_b CoW write at 0 kept shared physical block"));
        }

        // MAP_SHARED CoW writes (NO msync!) into chain_d while keeping a live read mapping on
        // fan_0. Each VMA is <= 1 MiB (PTE-only) so chain_b/fan_0/chain_d never mix order-9 PMD
        // and order-0 PTE entries on the same shared 2 MiB block (board 18945, fs/dax.c:459).
        if cfg.enable_mmap {
            // Keep live read mappings on fan_0 across chain_d's CoW writes to catch stale PTEs or
            // cross-mapping CoW bleed before unmapping.
            let fan_lo = MmapSlice::new(&fans[0].1, 0, MIB, false)?;
            let fan_hi = MmapSlice::new(&fans[0].1, MIB, MIB, false)?;
            let mut probe_lo = vec![0u8; MIB];
            let mut probe_hi = vec![0u8; MIB];
            fan_lo.read_into(&mut probe_lo);
            fan_hi.read_into(&mut probe_hi);
            check_bytes(
                "fan_0 live lo before CoW",
                &fans[0].1,
                0,
                &probe_lo,
                &orig[..MIB],
                "case 1a",
            )?;
            check_bytes(
                "fan_0 live hi before CoW",
                &fans[0].1,
                MIB,
                &probe_hi,
                &orig[MIB..PMD],
                "case 1a",
            )?;

            // Live writable PTE mappings on chain_d: pre-fault read, CoW-write without msync, then
            // re-read BOTH chain_d and fan_0 while all mappings remain live.
            let mut d_lo = MmapSlice::new(&f_d, 0, MIB, true)?;
            let mut d_hi = MmapSlice::new(&f_d, MIB, large_len - MIB, true)?;
            let mut d_buf_lo = vec![0u8; MIB];
            let mut d_buf_hi = vec![0u8; large_len - MIB];
            d_lo.read_into(&mut d_buf_lo);
            d_hi.read_into(&mut d_buf_hi);
            check_bytes("chain_d live lo before CoW", &f_d, 0, &d_buf_lo, &orig[..MIB], "case 1a")?;
            check_bytes(
                "chain_d live hi before CoW",
                &f_d,
                MIB,
                &d_buf_hi,
                &orig[MIB..large_len],
                "case 1a",
            )?;

            for &(off, len, tag) in
                &[(0usize, 128usize, 0x1020u64), (MIB + 123, 256, 0x1021), (PMD - 64, 192, 0x1022)]
            {
                let buf = make_payload(len, tag, off);
                if off < MIB {
                    d_lo.write_at(off, &buf);
                } else {
                    d_hi.write_at(off - MIB, &buf);
                }
                report.mmap_writes += 1;
            }

            let exp_d = &expected["directed/chain_d.bin"];
            d_lo.read_into(&mut d_buf_lo);
            d_hi.read_into(&mut d_buf_hi);
            check_bytes("chain_d live lo after CoW", &f_d, 0, &d_buf_lo, &exp_d[..MIB], "case 1a")?;
            check_bytes(
                "chain_d live hi after CoW",
                &f_d,
                MIB,
                &d_buf_hi,
                &exp_d[MIB..large_len],
                "case 1a",
            )?;
            fan_lo.read_into(&mut probe_lo);
            fan_hi.read_into(&mut probe_hi);
            check_bytes(
                "fan_0 live lo after CoW",
                &fans[0].1,
                0,
                &probe_lo,
                &orig[..MIB],
                "case 1a",
            )?;
            check_bytes(
                "fan_0 live hi after CoW",
                &fans[0].1,
                MIB,
                &probe_hi,
                &orig[MIB..PMD],
                "case 1a",
            )?;

            // Deliberately drop without msync to verify DAX dirty tracking on CoW faults.
            drop(d_hi);
            drop(d_lo);
            drop(fan_hi);
            drop(fan_lo);
        } else {
            for &(off, len, tag) in
                &[(0usize, 128usize, 0x1020u64), (MIB + 123, 256, 0x1021), (PMD - 64, 192, 0x1022)]
            {
                let buf = make_payload(len, tag, off);
                f_d.write_all_at(&buf, off as u64)?;
            }
        }

        // Unlink chain_a, chain_c, fan_2, fan_3 while surviving clones stay open, then write
        // adjacent block in chain_b (exercises speculative CoW fork after sibling unlink).
        drop(f_a);
        drop(f_c);
        fs::remove_file(&p_a)?;
        fs::remove_file(&p_c)?;
        for (pf, ff) in fans.drain(2..) {
            drop(ff);
            fs::remove_file(pf)?;
        }
        let adj_buf = make_payload(PAGE, 0x1015, 2 * PAGE);
        f_b.write_all_at(&adj_buf, (2 * PAGE) as u64)?;

        f_b.sync_all()?;
        f_d.sync_all()?;
        for (_, ff) in &fans {
            ff.sync_all()?;
        }

        // Case 1b: Dedicated 2 MiB PMD-aligned shared read + PMD CoW downgrade (no msync!).
        // Isolated from PTE-mapped siblings because of board 18945 (fs/dax.c:459): `pmd_src` and
        // `pmd_cow` are never PTE-mapped on still-shared tail pages after `pmd_src` faults an
        // order-9 PMD folio; post-CoW full-file checks use `pread` and host-side oracles.
        let p_pmd_src = dir.join("pmd_src.bin");
        let p_pmd_cow = dir.join("pmd_cow.bin");
        let pmd_orig = make_payload(PMD, 0x1030, 0);
        let f_pmd_src = open_rw_create(&p_pmd_src)?;
        fallocate_raw(&f_pmd_src, 0, 0, PMD)?;
        f_pmd_src.write_all_at(&pmd_orig, 0)?;
        f_pmd_src.sync_all()?;
        let f_pmd_cow = open_rw_create(&p_pmd_cow)?;
        ficlone(&f_pmd_src, &f_pmd_cow)?;
        report.ficlones += 1;
        if cfg.require_pmd {
            // Verify both files share a single contiguous, 2 MiB-aligned physical extent before
            // attempting PMD faults.
            let m_src = query_fiemap(&f_pmd_src)?;
            let m_cow = query_fiemap(&f_pmd_cow)?;
            let src_ext = m_src
                .iter()
                .find(|e| e.logical == 0 && e.length >= PMD as u64)
                .ok_or_else(|| {
                    io::Error::other(format!("pmd_src lacks contiguous 2 MiB extent: {m_src:?}"))
                })?;
            let cow_ext = m_cow
                .iter()
                .find(|e| e.logical == 0 && e.length >= PMD as u64)
                .ok_or_else(|| {
                    io::Error::other(format!("pmd_cow lacks contiguous 2 MiB extent: {m_cow:?}"))
                })?;
            if src_ext.physical % (PMD as u64) != 0
                || src_ext.physical != cow_ext.physical
                || (src_ext.flags & FIEMAP_EXTENT_SHARED) == 0
                || (cow_ext.flags & FIEMAP_EXTENT_SHARED) == 0
            {
                return Err(io::Error::other(format!(
                    "pmd_src/pmd_cow not sharing a 2 MiB-aligned extent: src={src_ext:?} cow={cow_ext:?}"
                )));
            }
        }
        if cfg.enable_mmap {
            let src_map = MmapSlice::new_pmd_aligned(&f_pmd_src, PMD, false)?;
            let src_pfn0 = if cfg.require_pmd {
                Some(verify_live_pmd_fault("pmd_src", src_map.base, pmd_orig[0])?)
            } else {
                None
            };
            let mut probe = vec![0u8; PMD];
            src_map.read_into(&mut probe);
            check_bytes(
                "pmd_src live PMD before CoW",
                &f_pmd_src,
                0,
                &probe,
                &pmd_orig,
                "case 1b",
            )?;
            let mut cow_map = MmapSlice::new_pmd_aligned(&f_pmd_cow, PMD, true)?;
            if let Some(want_pfn0) = src_pfn0 {
                let cow_pfn0 = verify_live_pmd_fault("pmd_cow", cow_map.base, pmd_orig[0])?;
                if cow_pfn0 != want_pfn0 {
                    return Err(io::Error::other(format!(
                        "pmd_cow did not share pmd_src PMD PFN before CoW: src={want_pfn0:#x} cow={cow_pfn0:#x}"
                    )));
                }
            }
            cow_map.read_into(&mut probe);
            check_bytes(
                "pmd_cow live PMD before CoW",
                &f_pmd_cow,
                0,
                &probe,
                &pmd_orig,
                "case 1b",
            )?;
            let pmd_writes =
                [(0usize, 128usize, 0x1031u64), (MIB + 123, 256, 0x1032), (PMD - 64, 64, 0x1033)];
            for &(off, len, tag) in &pmd_writes {
                let buf = make_payload(len, tag, off);
                cow_map.write_at(off, &buf);
                report.mmap_writes += 1;
            }
            if let Some(orig_pfn0) = src_pfn0 {
                let cow_e0 = read_pagemap_entry(cow_map.base)?;
                let cow_pfn0_after = cow_e0 & PM_PFN_MASK;
                if (cow_e0 & PM_PRESENT) == 0 || cow_pfn0_after == orig_pfn0 {
                    return Err(io::Error::other(format!(
                        "pmd_cow page 0 did not CoW-downgrade off shared PMD PFN {orig_pfn0:#x}: entry={cow_e0:#018x}"
                    )));
                }
            }
            // While both PMD mappings remain live:
            // 1. Re-read ALL 2 MiB of `src_map` (still PMD-mapped) to catch any CoW bleed.
            src_map.read_into(&mut probe);
            check_bytes("pmd_src live PMD after CoW", &f_pmd_src, 0, &probe, &pmd_orig, "case 1b")?;
            // 2. Re-read the 3 CoW-allocated private pages directly through `cow_map` to verify
            //    the live mapping reflects every write (still-shared tail pages are not PTE-faulted
            //    through `cow_map` due to board 18945, fs/dax.c:459; `pread` verifies all 2 MiB).
            let exp_pmd_cow = &expected["directed/pmd_cow.bin"];
            let mut page_buf = [0u8; PAGE];
            for &page_off in &[0usize, MIB, PMD - PAGE] {
                // SAFETY: `page_off + PAGE <= PMD == cow_map.len`, `cow_map.delta == 0`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        cow_map.base.add(page_off),
                        page_buf.as_mut_ptr(),
                        PAGE,
                    );
                }
                check_bytes(
                    "pmd_cow live CoW page after CoW",
                    &f_pmd_cow,
                    page_off,
                    &page_buf,
                    &exp_pmd_cow[page_off..page_off + PAGE],
                    "case 1b",
                )?;
            }
            // Deliberately drop without msync to verify DAX dirty tracking on PMD CoW downgrade.
            drop(cow_map);
            drop(src_map);
        } else {
            for &(off, len, tag) in
                &[(0usize, 128usize, 0x1031u64), (MIB + 123, 256, 0x1032), (PMD - 64, 64, 0x1033)]
            {
                let buf = make_payload(len, tag, off);
                f_pmd_cow.write_all_at(&buf, off as u64)?;
            }
        }
        f_pmd_src.sync_all()?;
        f_pmd_cow.sync_all()?;
    }

    // --- Case 2: Sub-file FICLONERANGE + holes + unwritten + self-reflink + re-clone ---
    {
        let p_src = dir.join("range_src.bin");
        let p_dst = dir.join("range_dst.bin");
        let p_self = dir.join("self_clone.bin");

        let range_src_len = PMD + 256 * KIB;
        let f_src = open_rw_create(&p_src)?;
        let src_data = make_payload(range_src_len, 0x2001, 0);
        f_src.write_all_at(&src_data, 0)?;
        fallocate_raw(&f_src, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 64 * KIB, 64 * KIB)?;
        fallocate_raw(&f_src, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, 512 * KIB, 128 * KIB)?;
        f_src.sync_all()?;

        let f_dst = open_rw_create(&p_dst)?;
        let dst_init = make_payload(256 * KIB, 0x2002, 0);
        f_dst.write_all_at(&dst_init, 0)?;
        ficlonerange(&f_src, 0, (256 * KIB) as u64, &f_dst, (128 * KIB) as u64)?;
        ficlonerange(
            &f_src,
            (PMD - 64 * KIB) as u64,
            (192 * KIB) as u64,
            &f_dst,
            (512 * KIB) as u64,
        )?;
        // Re-clone zero/unwritten slice over already-cloned slice.
        ficlonerange(&f_src, (512 * KIB) as u64, (128 * KIB) as u64, &f_dst, (192 * KIB) as u64)?;
        report.ficloneranges += 3;

        // Verify partial-block unaligned length fails cleanly with EINVAL.
        match ficlonerange(&f_src, 0, 1234, &f_dst, 0) {
            Ok(()) => {
                return Err(io::Error::other(
                    "FICLONERANGE accepted unaligned mid-file length 1234",
                ));
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {}
            Err(err) => {
                return Err(io::Error::other(format!(
                    "FICLONERANGE unaligned length 1234 returned unexpected error (expected EINVAL): {err}"
                )));
            }
        }

        let cow_patch = make_payload(80, 0x2003, 0);
        f_dst.write_all_at(&cow_patch, (512 * KIB + 64 * KIB - 9) as u64)?;
        f_dst.sync_all()?;

        // Self-reflink (src_fd == dst_fd, non-overlapping ranges).
        let f_self = open_rw_create(&p_self)?;
        let self_init = make_payload(512 * KIB, 0x2010, 0);
        f_self.write_all_at(&self_init, 0)?;
        ficlonerange(&f_self, 0, (512 * KIB) as u64, &f_self, MIB as u64)?;
        ficlonerange(&f_self, 0, (512 * KIB) as u64, &f_self, PMD as u64)?;
        report.ficloneranges += 2;
        report.self_clones += 2;

        // Verify self-cloned extents share the exact same physical block.
        let smap = query_fiemap(&f_self)?;
        let (p0, fl0) = fiemap_lookup(&smap, 0)
            .ok_or_else(|| io::Error::other("self_clone missing extent at 0"))?;
        let (p1, fl1) = fiemap_lookup(&smap, MIB as u64)
            .ok_or_else(|| io::Error::other("self_clone missing extent at 1 MiB"))?;
        let (p2, fl2) = fiemap_lookup(&smap, PMD as u64)
            .ok_or_else(|| io::Error::other("self_clone missing extent at 2 MiB"))?;
        if p0 != p1
            || p0 != p2
            || (fl0 & FIEMAP_EXTENT_SHARED) == 0
            || (fl1 & FIEMAP_EXTENT_SHARED) == 0
            || (fl2 & FIEMAP_EXTENT_SHARED) == 0
        {
            return Err(io::Error::other(format!(
                "self_clone extents not shared: 0=({p0:#x},{fl0:#x}) 1M=({p1:#x},{fl1:#x}) 2M=({p2:#x},{fl2:#x})"
            )));
        }

        // CoW region 0 via pwrite and region 1 via MAP_SHARED (no msync).
        let w0 = make_payload(64 * KIB, 0x2011, 0);
        f_self.write_all_at(&w0, 0)?;
        let w1 = make_payload(16 * PAGE, 0x2012, MIB + PAGE);
        if cfg.enable_mmap {
            let mut m = MmapSlice::new(&f_self, MIB + PAGE, 16 * PAGE, true)?;
            m.write_from(&w1);
            report.mmap_writes += 1;
        } else {
            f_self.write_all_at(&w1, (MIB + PAGE) as u64)?;
        }
        f_self.sync_all()?;
    }

    // --- Case 3: FIDEDUPERANGE (multi-target SAME + DIFFERS + CoW) ---
    {
        let orig = make_payload(dedupe_len, 0x3001, 0);
        let mut diff = orig.clone();
        diff[64 * KIB + 1] ^= 0xff;

        let f_src = open_rw_create(&dir.join("dedupe_src.bin"))?;
        let f_t0 = open_rw_create(&dir.join("dedupe_t0.bin"))?;
        let f_t1 = open_rw_create(&dir.join("dedupe_t1.bin"))?;
        let f_t2 = open_rw_create(&dir.join("dedupe_t2.bin"))?;
        let f_diff = open_rw_create(&dir.join("dedupe_diff.bin"))?;
        for f in [&f_src, &f_t0, &f_t1, &f_t2] {
            f.write_all_at(&orig, 0)?;
            f.sync_all()?;
        }
        f_diff.write_all_at(&diff, 0)?;
        f_diff.sync_all()?;

        let results = fideduperange(
            &f_src,
            0,
            dedupe_len as u64,
            [(&f_t0, 0), (&f_t1, 0), (&f_t2, 0), (&f_diff, 0)],
        )?;
        for (idx, info) in results[..3].iter().enumerate() {
            if info.status != FILE_DEDUPE_RANGE_SAME || info.bytes_deduped != dedupe_len as u64 {
                return Err(io::Error::other(format!(
                    "FIDEDUPERANGE target {idx} expected SAME/{dedupe_len}, got {info:?}"
                )));
            }
            report.dedupes_same += 1;
        }
        if results[3].status != FILE_DEDUPE_RANGE_DIFFERS || results[3].bytes_deduped != 0 {
            return Err(io::Error::other(format!(
                "FIDEDUPERANGE differing target expected DIFFERS/0, got {:?}",
                results[3]
            )));
        }
        report.dedupes_differs += 1;

        // Verify FIEMAP confirms deduped targets share physical blocks with source.
        let m_src = query_fiemap(&f_src)?;
        let m_t0 = query_fiemap(&f_t0)?;
        let m_diff = query_fiemap(&f_diff)?;
        let (ps, fs) = fiemap_lookup(&m_src, 0)
            .ok_or_else(|| io::Error::other("dedupe_src missing extent at 0"))?;
        let (pt0, ft0) = fiemap_lookup(&m_t0, 0)
            .ok_or_else(|| io::Error::other("dedupe_t0 missing extent at 0"))?;
        let (pdiff, _) = fiemap_lookup(&m_diff, 0)
            .ok_or_else(|| io::Error::other("dedupe_diff missing extent at 0"))?;
        if ps != pt0 || (fs & FIEMAP_EXTENT_SHARED) == 0 || (ft0 & FIEMAP_EXTENT_SHARED) == 0 {
            return Err(io::Error::other(format!(
                "FIDEDUPERANGE did not share physical block: src=({ps:#x},{fs:#x}) t0=({pt0:#x},{ft0:#x})"
            )));
        }
        if ps == pdiff {
            return Err(io::Error::other("FIDEDUPERANGE unexpectedly shared differing file"));
        }

        // Mutate t0 via pwrite and t1 via MAP_SHARED (no msync).
        let w_t0 = make_payload(8 * KIB + 6, 0x3002, 12 * KIB + 5);
        f_t0.write_all_at(&w_t0, (12 * KIB + 5) as u64)?;
        let w_t1 = make_payload(4 * KIB, 0x3003, 64 * KIB);
        if cfg.enable_mmap {
            let mut m = MmapSlice::new(&f_t1, 64 * KIB, 4 * KIB, true)?;
            m.write_from(&w_t1);
            report.mmap_writes += 1;
        } else {
            f_t1.write_all_at(&w_t1, (64 * KIB) as u64)?;
        }
        f_t0.sync_all()?;
        f_t1.sync_all()?;
    }

    // --- Case 4: copy_file_range (aligned reflink + unaligned + intra-file) ---
    {
        let f_src = open_rw_create(&dir.join("cfr_src.bin"))?;
        let f_al = open_rw_create(&dir.join("cfr_aligned.bin"))?;
        let f_un = open_rw_create(&dir.join("cfr_unaligned.bin"))?;
        let src_data = make_payload(large_len, 0x4001, 0);
        f_src.write_all_at(&src_data, 0)?;
        f_src.sync_all()?;

        copy_file_range_all(&f_src, 0, &f_al, 0, PMD)?;
        copy_file_range_all(&f_src, 137, &f_un, 137, 131_333)?;
        copy_file_range_all(&f_al, (64 * KIB) as i64, &f_al, PMD as i64, 64 * KIB)?;
        report.copy_file_ranges += 3;

        f_src.write_all_at(&make_payload(8 * KIB, 0x4002, 8 * KIB), (8 * KIB) as u64)?;
        f_al.write_all_at(&make_payload(4 * KIB, 0x4003, 64 * KIB + 19), (64 * KIB + 19) as u64)?;
        f_un.write_all_at(&make_payload(4200, 0x4004, 4000), 4000)?;
        f_src.sync_all()?;
        f_al.sync_all()?;
        f_un.sync_all()?;
    }

    // --- Case 5: FALLOC_FL_UNSHARE_RANGE + fallocate modes + ftruncate on shared extents ---
    {
        let f_src = open_rw_create(&dir.join("unshare_src.bin"))?;
        let f_unsh = open_rw_create(&dir.join("unshare_clone.bin"))?;
        let f_fall = open_rw_create(&dir.join("falloc_twin.bin"))?;
        let f_trunc = open_rw_create(&dir.join("trunc_twin.bin"))?;

        let orig = make_payload(large_len, 0x5001, 0);
        f_src.write_all_at(&orig, 0)?;
        f_src.sync_all()?;

        ficlone(&f_src, &f_unsh)?;
        ficlone(&f_src, &f_fall)?;
        ficlone(&f_src, &f_trunc)?;
        report.ficlones += 3;

        // Unshare [64 KiB .. 1 MiB + 64 KiB) in unshare_clone and verify FIEMAP clears SHARED.
        fallocate_raw(&f_unsh, FALLOC_FL_UNSHARE_RANGE | FALLOC_FL_KEEP_SIZE, 64 * KIB, MIB)?;
        report.unshares += 1;
        let m_src = query_fiemap(&f_src)?;
        let m_unsh = query_fiemap(&f_unsh)?;
        let (ps_mid, _) = fiemap_lookup(&m_src, (128 * KIB) as u64)
            .ok_or_else(|| io::Error::other("unshare_src missing 128 KiB extent"))?;
        let (pu_mid, fu_mid) = fiemap_lookup(&m_unsh, (128 * KIB) as u64)
            .ok_or_else(|| io::Error::other("unshare_clone missing 128 KiB extent"))?;
        let (ps_head, _) = fiemap_lookup(&m_src, 0)
            .ok_or_else(|| io::Error::other("unshare_src missing 0 extent"))?;
        let (pu_head, fu_head) = fiemap_lookup(&m_unsh, 0)
            .ok_or_else(|| io::Error::other("unshare_clone missing 0 extent"))?;
        if pu_mid == ps_mid || (fu_mid & FIEMAP_EXTENT_SHARED) != 0 {
            return Err(io::Error::other(format!(
                "FALLOC_FL_UNSHARE_RANGE failed to unshare 128 KiB: src={ps_mid:#x} clone=({pu_mid:#x},{fu_mid:#x})"
            )));
        }
        if pu_head != ps_head || (fu_head & FIEMAP_EXTENT_SHARED) == 0 {
            return Err(io::Error::other(format!(
                "FALLOC_FL_UNSHARE_RANGE disturbed un-requested head at 0: src={ps_head:#x} clone=({pu_head:#x},{fu_head:#x})"
            )));
        }
        f_unsh.write_all_at(&make_payload(16 * KIB, 0x5002, 128 * KIB), (128 * KIB) as u64)?;
        f_unsh.sync_all()?;

        // fallocate modes on shared falloc_twin.
        fallocate_raw(
            &f_fall,
            FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            12 * KIB + 17,
            16 * KIB - 14,
        )?;
        fallocate_raw(
            &f_fall,
            FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            PMD - 8 * KIB,
            12 * KIB,
        )?;
        fallocate_raw(
            &f_fall,
            FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE,
            256 * KIB + 100,
            64 * KIB + 100,
        )?;
        fallocate_raw(&f_fall, FALLOC_FL_COLLAPSE_RANGE, 512 * KIB, 64 * KIB)?;
        fallocate_raw(&f_fall, FALLOC_FL_INSERT_RANGE, 384 * KIB, 32 * KIB)?;
        report.falloc_ops += 5;
        f_fall.sync_all()?;

        // ftruncate unaligned shrink + regrow on shared trunc_twin.
        f_trunc.set_len(37_123)?;
        f_trunc.set_len((512 * KIB) as u64)?;
        report.truncates += 2;
        f_trunc.sync_all()?;
    }

    // --- Case 6: Fragmented alternating shared/private/hole/unwritten file ---
    {
        const FRAG_SEGMENTS: usize = 96;
        const FRAG_STEP: usize = 2 * PAGE;
        let f_a = open_rw_create(&dir.join("frag_a.bin"))?;
        f_a.set_len((FRAG_SEGMENTS * FRAG_STEP) as u64)?;
        for s in 0..FRAG_SEGMENTS {
            let off = s * FRAG_STEP;
            match s % 4 {
                0 | 1 => {
                    let buf = make_payload(FRAG_STEP, 0x6000 + s as u64, off);
                    f_a.write_all_at(&buf, off as u64)?;
                }
                2 => {
                    fallocate_raw(
                        &f_a,
                        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        off,
                        FRAG_STEP,
                    )?;
                }
                _ => {
                    fallocate_raw(
                        &f_a,
                        FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE,
                        off,
                        FRAG_STEP,
                    )?;
                }
            }
        }
        f_a.sync_all()?;

        let f_b = open_rw_create(&dir.join("frag_b.bin"))?;
        ficlone(&f_a, &f_b)?;
        report.ficlones += 1;

        for s in 0..FRAG_SEGMENTS {
            let off = s * FRAG_STEP;
            if s % 2 == 1 {
                let buf = make_payload(PAGE + 16, 0x6100 + s as u64, off + 13);
                f_b.write_all_at(&buf, (off + 13) as u64)?;
            }
            if s % 4 == 0 {
                let buf = make_payload(512, 0x6200 + s as u64, off);
                if cfg.enable_mmap {
                    let mut m = MmapSlice::new(&f_b, off, 512, true)?;
                    m.write_from(&buf);
                    report.mmap_writes += 1;
                } else {
                    f_b.write_all_at(&buf, off as u64)?;
                }
            }
        }
        f_b.sync_all()?;
    }

    // --- Case 7: Concurrent multi-threaded readers, CoW writers, and transient clones ---
    // Note on board 17980 / board 17906: we intentionally keep `pwrite(2)` writes on `conc_c` and
    // `MAP_SHARED` CoW writes on `conc_b` (distinct twins sharing the same underlying extents from
    // `conc_a`) rather than racing `pwrite(2)` against a `MAP_SHARED` write fault on the *same*
    // reflinked page of one inode, which is a known upstream Linux XFS/DAX race tracked in board
    // 17980 and board 17906.
    if cfg.enable_threads {
        let p_a = dir.join("conc_a.bin");
        let p_b = dir.join("conc_b.bin");
        let p_c = dir.join("conc_c.bin");
        let orig = make_payload(large_len, 0x7001, 0);
        let f_a = open_rw_create(&p_a)?;
        fallocate_raw(&f_a, 0, 0, large_len)?;
        f_a.write_all_at(&orig, 0)?;
        f_a.sync_all()?;

        let f_b = open_rw_create(&p_b)?;
        ficlone(&f_a, &f_b)?;
        let f_c = open_rw_create(&p_c)?;
        ficlone(&f_a, &f_c)?;
        report.ficlones += 2;

        let stop = Arc::new(AtomicBool::new(false));
        let reader_errs = Arc::new(AtomicUsize::new(0));
        let p_a_rd = p_a.clone();
        let orig_rd = Arc::new(orig);
        let stop_rd = Arc::clone(&stop);
        let errs_rd = Arc::clone(&reader_errs);
        let start = Arc::new(std::sync::Barrier::new(4));
        let writer_started = Arc::new(AtomicBool::new(false));
        let reader_during_writes = Arc::new(AtomicUsize::new(0));
        let cloner_during_writes = Arc::new(AtomicUsize::new(0));
        let enable_mmap = cfg.enable_mmap;

        let start_rd = Arc::clone(&start);
        let ws_rd = Arc::clone(&writer_started);
        let iters_rd = Arc::clone(&reader_during_writes);
        let reader = std::thread::spawn(move || {
            let Ok(f) = File::open(&p_a_rd) else {
                errs_rd.fetch_add(1, Ordering::Relaxed);
                start_rd.wait();
                return;
            };
            start_rd.wait();
            let mut buf = vec![0u8; PAGE];
            let mut step = 0usize;
            while !stop_rd.load(Ordering::Acquire) {
                let active = ws_rd.load(Ordering::Acquire);
                let page_idx = (step * 17) % (large_len / PAGE);
                let off = page_idx * PAGE;
                if enable_mmap && step % 2 == 0 {
                    let Ok(m) = MmapSlice::new(&f, off, PAGE, false) else {
                        errs_rd.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    m.read_into(&mut buf);
                } else if f.read_exact_at(&mut buf, off as u64).is_err() {
                    errs_rd.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if buf != orig_rd[off..off + PAGE] {
                    errs_rd.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                step += 1;
                if active {
                    iters_rd.fetch_add(1, Ordering::Release);
                }
            }
        });

        // Transient clone/unlink churn racing CoW writers on the same shared extents.
        let dir_churn = dir.clone();
        let p_a_churn = p_a.clone();
        let stop_churn = Arc::clone(&stop);
        let errs_churn = Arc::clone(&reader_errs);
        let start_churn = Arc::clone(&start);
        let ws_churn = Arc::clone(&writer_started);
        let iters_churn = Arc::clone(&cloner_during_writes);
        let cloner = std::thread::spawn(move || {
            let Ok(src) = File::open(&p_a_churn) else {
                errs_churn.fetch_add(1, Ordering::Relaxed);
                start_churn.wait();
                return;
            };
            start_churn.wait();
            let mut iter = 0usize;
            let mut post_start_iters = 0usize;
            while !stop_churn.load(Ordering::Acquire) && post_start_iters < 24 {
                let active = ws_churn.load(Ordering::Acquire);
                let tmp = dir_churn.join(format!("conc_tmp_{}.bin", iter % 24));
                let ok = (|| -> io::Result<()> {
                    let dst = open_rw_create(&tmp)?;
                    ficlone(&src, &dst)?;
                    // Touch one page in the transient clone before unlinking it.
                    let byte = [0x99u8; 64];
                    dst.write_all_at(&byte, ((iter % 32) * PAGE) as u64)?;
                    drop(dst);
                    fs::remove_file(&tmp)?;
                    Ok(())
                })();
                if ok.is_err() {
                    errs_churn.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                iter += 1;
                if active {
                    post_start_iters += 1;
                    iters_churn.fetch_add(1, Ordering::Release);
                }
            }
        });

        let p_b_wr = p_b.clone();
        let start_b = Arc::clone(&start);
        let ws_b = Arc::clone(&writer_started);
        let rd_iters_b = Arc::clone(&reader_during_writes);
        let cl_iters_b = Arc::clone(&cloner_during_writes);
        let errs_b = Arc::clone(&reader_errs);
        let writer_b = std::thread::spawn(move || -> io::Result<(usize, usize, usize)> {
            let f = open_rw(&p_b_wr);
            start_b.wait();
            let f = f?;
            let mut count = 0usize;
            let mut mid_reader = 0usize;
            let mut mid_cloner = 0usize;
            for p in (0..64usize).step_by(2) {
                let off = p * PAGE;
                let buf = make_payload(256, 0x7100 + p as u64, off);
                if enable_mmap {
                    let mut m = MmapSlice::new(&f, off, 256, true)?;
                    m.write_from(&buf);
                    count += 1;
                } else {
                    f.write_all_at(&buf, off as u64)?;
                }
                if p == 0 {
                    // Gate counted reader/cloner overlap strictly after the first write completes.
                    ws_b.store(true, Ordering::Release);
                } else if p == 32 {
                    // Require reader and cloner to both complete >= 1 iteration strictly between
                    // writer_b's first write (p == 0) and its second half (p > 32).
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    loop {
                        let r = rd_iters_b.load(Ordering::Acquire);
                        let c = cl_iters_b.load(Ordering::Acquire);
                        if r > 0 && c > 0 {
                            mid_reader = r;
                            mid_cloner = c;
                            break;
                        }
                        if errs_b.load(Ordering::Acquire) != 0 {
                            return Err(io::Error::other(
                                "concurrent reader/cloner reported error during writer midpoint",
                            ));
                        }
                        if std::time::Instant::now() >= deadline {
                            return Err(io::Error::other(format!(
                                "timed out waiting for concurrent reader/cloner overlap during \
                                 writes: reader_during={r} cloner_during={c}"
                            )));
                        }
                        std::thread::yield_now();
                    }
                } else if p % 8 == 0 {
                    std::thread::yield_now();
                }
            }
            f.sync_all()?;
            Ok((count, mid_reader, mid_cloner))
        });

        let p_c_wr = p_c.clone();
        let start_c = Arc::clone(&start);
        let writer_c = std::thread::spawn(move || -> io::Result<()> {
            let f = open_rw(&p_c_wr);
            start_c.wait();
            let f = f?;
            for p in (1..64usize).step_by(2) {
                let off = p * PAGE;
                let buf = make_payload(512 - 17, 0x7200 + p as u64, off + 17);
                f.write_all_at(&buf, (off + 17) as u64)?;
                if p % 8 == 1 {
                    std::thread::yield_now();
                }
            }
            f.sync_all()?;
            Ok(())
        });

        let wb_res = writer_b.join().map_err(|_| io::Error::other("conc writer_b panicked"))?;
        let wc_res = writer_c.join().map_err(|_| io::Error::other("conc writer_c panicked"))?;
        stop.store(true, Ordering::Release);
        reader.join().map_err(|_| io::Error::other("conc reader panicked"))?;
        cloner.join().map_err(|_| io::Error::other("conc cloner panicked"))?;
        let (mmap_count, reader_during_writers, cloner_during_writers) = wb_res?;
        wc_res?;
        report.mmap_writes += mmap_count;

        let errs = reader_errs.load(Ordering::Acquire);
        if errs != 0 {
            return Err(io::Error::other(format!(
                "concurrent reflink stress hit {errs} reader/cloner errors"
            )));
        }
        if reader_during_writers == 0 || cloner_during_writers == 0 {
            return Err(io::Error::other(format!(
                "concurrent reflink stress workers made no progress during writers: \
                 reader_iters={reader_during_writers} cloner_iters={cloner_during_writers}"
            )));
        }
        drop(f_a);
        drop(f_b);
        drop(f_c);
    }

    sync_dir(&dir)?;
    try_drop_caches(cfg.drop_caches);
    run_fitrim(&dir, cfg.require_fitrim)?;

    for (rel, exp) in &expected {
        // Skip PTE mmap verify on `directed/pmd_*` while `pmd_src` may retain an order-9 PMD
        // entry in `i_pages` (board 18945, fs/dax.c:459); `pread` still checks every byte.
        let use_mmap = cfg.enable_mmap && !rel.starts_with("directed/pmd_");
        verify_file_exact(
            &root_dir.join(rel),
            exp,
            use_mmap,
            cfg.require_dax,
            "directed post-run verify",
        )?;
    }
    report.directed_files = expected.len();
    Ok(())
}

/// Verifies all kept files from Part 1 against [`expected_directed_files`].
pub fn verify_directed(root_dir: &Path, cfg: &ReflinkStressConfig) -> io::Result<()> {
    let expected = expected_directed_files(cfg);
    for (rel, exp) in &expected {
        let use_mmap = cfg.enable_mmap && !rel.starts_with("directed/pmd_");
        verify_file_exact(
            &root_dir.join(rel),
            exp,
            use_mmap,
            cfg.require_dax,
            "directed cold verify",
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum ReflinkOp {
    Pwrite {
        idx: usize,
        off: usize,
        len: usize,
    },
    Pread {
        idx: usize,
        off: usize,
        len: usize,
    },
    MmapWrite {
        idx: usize,
        off: usize,
        len: usize,
        msync_mode: u8,
    },
    MmapRead {
        idx: usize,
        off: usize,
        len: usize,
    },
    Ficlone {
        src: usize,
        dst: usize,
    },
    FicloneRange {
        src: usize,
        dst: usize,
        src_off: usize,
        dst_off: usize,
        len: usize,
    },
    FidedupeRange {
        src: usize,
        dst: usize,
        src_off: usize,
        dst_off: usize,
        len: usize,
        make_equal: bool,
    },
    CopyFileRange {
        src: usize,
        dst: usize,
        src_off: usize,
        dst_off: usize,
        len: usize,
    },
    FallocUnshare {
        idx: usize,
        off: usize,
        len: usize,
    },
    FallocPunchHole {
        idx: usize,
        off: usize,
        len: usize,
    },
    FallocZeroRange {
        idx: usize,
        off: usize,
        len: usize,
        keep_size: bool,
    },
    FallocDefault {
        idx: usize,
        off: usize,
        len: usize,
    },
    FallocKeepSize {
        idx: usize,
        off: usize,
        len: usize,
    },
    FallocCollapseRange {
        idx: usize,
        off: usize,
        len: usize,
    },
    FallocInsertRange {
        idx: usize,
        off: usize,
        len: usize,
    },
    Truncate {
        idx: usize,
        new_len: usize,
    },
    UnlinkAndReclone {
        src: usize,
        dst: usize,
    },
    FsyncAll,
}

/// Deterministic multi-file `reflink-fsx` state machine holding the exact in-memory ground truth
/// for every file in the pool.
pub struct ReflinkFsxModel {
    cfg: ReflinkStressConfig,
    files: Vec<Vec<u8>>,
    op_seq: u64,
    history: VecDeque<String>,
}

impl ReflinkFsxModel {
    pub fn new(cfg: ReflinkStressConfig) -> Self {
        assert!(cfg.pool_files >= 2);
        assert!(cfg.max_file_len >= 2 * PAGE);
        Self {
            cfg,
            files: vec![Vec::new(); cfg.pool_files],
            op_seq: 0,
            history: VecDeque::with_capacity(64),
        }
    }

    pub fn files(&self) -> &[Vec<u8>] {
        &self.files
    }

    /// Replays `rounds` of `(seed, ops)` purely in memory to reconstruct exact ground truth for
    /// cold-reboot or host-side LISAFS/FIEMAP verification.
    pub fn replay_rounds(cfg: ReflinkStressConfig, rounds: &[(u64, usize)]) -> Self {
        let mut model = Self::new(cfg);
        for &(seed, ops) in rounds {
            let mut rng = Rng::new(seed);
            for _ in 0..ops {
                let op = model.next_op(&mut rng);
                model.apply_model(&op);
            }
        }
        model
    }

    fn record(&mut self, desc: String) {
        if self.history.len() == 64 {
            self.history.pop_front();
        }
        self.history.push_back(desc);
    }

    fn pick_distinct_pair(&self, rng: &mut Rng) -> (usize, usize) {
        let a = rng.usize_lt(self.files.len());
        let mut b = rng.usize_lt(self.files.len() - 1);
        if b >= a {
            b += 1;
        }
        (a, b)
    }

    fn next_op(&self, rng: &mut Rng) -> ReflinkOp {
        let n = self.files.len();
        let max_len = self.cfg.max_file_len;

        // Seed any empty file early so every reflink op has rich multi-file data.
        if let Some(empty_idx) = self.files.iter().position(|f| f.is_empty()) {
            let len = rng.usize_range(4 * PAGE, (256 * KIB).min(max_len));
            return ReflinkOp::Pwrite { idx: empty_idx, off: 0, len };
        }

        let roll = rng.next_u64() % 100;
        match roll {
            0..=14 => {
                let idx = rng.usize_lt(n);
                let off = rng.pick_offset(max_len - 1);
                let len = rng.pick_len(max_len - off);
                ReflinkOp::Pwrite { idx, off, len }
            }
            15..=26 if self.cfg.enable_mmap => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let off = rng.pick_offset(cur - 1);
                let len = rng.pick_len(cur - off);
                let msync_mode = (rng.next_u64() % 3) as u8;
                ReflinkOp::MmapWrite { idx, off, len, msync_mode }
            }
            27..=31 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let off = rng.pick_offset(cur - 1);
                let len = rng.pick_len(cur - off);
                ReflinkOp::Pread { idx, off, len }
            }
            32..=36 if self.cfg.enable_mmap => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let off = rng.pick_offset(cur - 1);
                let len = rng.pick_len(cur - off);
                ReflinkOp::MmapRead { idx, off, len }
            }
            37..=44 => {
                let (src, dst) = self.pick_distinct_pair(rng);
                ReflinkOp::Ficlone { src, dst }
            }
            45..=57 => {
                // Sub-file FICLONERANGE: ~25% self-clone, ~75% cross-file.
                let self_clone = rng.chance(1, 4);
                let (src, dst) = if self_clone {
                    let i = rng.usize_lt(n);
                    (i, i)
                } else {
                    self.pick_distinct_pair(rng)
                };
                let src_len = self.files[src].len();
                if src_len < 2 * PAGE {
                    let (a, b) = self.pick_distinct_pair(rng);
                    return ReflinkOp::Ficlone { src: a, dst: b };
                }
                if src == dst {
                    // Guarantee two non-overlapping aligned ranges inside `0..max_len`.
                    let src_pages = src_len / PAGE;
                    let max_pages = max_len / PAGE;
                    let max_chunk = (src_pages / 2).max(1).min(max_pages / 2);
                    let chunk_pages = rng.usize_range(1, max_chunk.min(256));
                    let len = chunk_pages * PAGE;
                    let src_off = rng.pick_aligned_offset(src_len - len);
                    // Choose dst_off strictly before src_off or strictly after src_off + len.
                    let before_room = src_off / PAGE;
                    let after_start = src_off + len;
                    let after_room = max_len.saturating_sub(after_start) / PAGE;
                    if after_room >= chunk_pages && (before_room < chunk_pages || rng.chance(1, 2))
                    {
                        let dst_off =
                            after_start + rng.pick_aligned_offset(max_len - after_start - len);
                        ReflinkOp::FicloneRange { src, dst, src_off, dst_off, len }
                    } else if before_room >= chunk_pages {
                        let dst_off = rng.pick_aligned_offset(src_off - len);
                        ReflinkOp::FicloneRange { src, dst, src_off, dst_off, len }
                    } else {
                        let (a, b) = self.pick_distinct_pair(rng);
                        ReflinkOp::Ficlone { src: a, dst: b }
                    }
                } else {
                    let max_src_aligned = (src_len / PAGE) * PAGE;
                    let src_off = rng.pick_aligned_offset(max_src_aligned - PAGE);
                    let avail = max_src_aligned - src_off;
                    let len = rng.pick_aligned_len(avail.min(max_len));
                    let dst_off = rng.pick_aligned_offset(max_len - len);
                    ReflinkOp::FicloneRange { src, dst, src_off, dst_off, len }
                }
            }
            58..=65 => {
                // FIDEDUPERANGE: 65% make_equal (verifies SAME), 35% natural (mostly DIFFERS).
                let (src, dst) = self.pick_distinct_pair(rng);
                let common = self.files[src].len().min(self.files[dst].len());
                let common_aligned = (common / PAGE) * PAGE;
                if common_aligned < PAGE {
                    return ReflinkOp::Ficlone { src, dst };
                }
                let src_off = rng.pick_aligned_offset(common_aligned - PAGE);
                let dst_off = rng.pick_aligned_offset(common_aligned - PAGE);
                let max_l = (common_aligned - src_off).min(common_aligned - dst_off);
                let len = rng.pick_aligned_len(max_l);
                let make_equal = rng.chance(65, 100);
                ReflinkOp::FidedupeRange { src, dst, src_off, dst_off, len, make_equal }
            }
            66..=72 => {
                // copy_file_range: 50% block-aligned (reflink fast path), 50% unaligned.
                let (src, dst) = self.pick_distinct_pair(rng);
                let src_len = self.files[src].len();
                let aligned = rng.chance(1, 2) && src_len >= PAGE;
                if aligned {
                    let src_al = (src_len / PAGE) * PAGE;
                    let src_off = rng.pick_aligned_offset(src_al - PAGE);
                    let len = rng.pick_aligned_len((src_al - src_off).min(max_len));
                    let dst_off = rng.pick_aligned_offset(max_len - len);
                    ReflinkOp::CopyFileRange { src, dst, src_off, dst_off, len }
                } else {
                    let src_off = rng.pick_offset(src_len - 1);
                    let len = rng.pick_len((src_len - src_off).min(max_len));
                    let dst_off = rng.pick_offset(max_len - len);
                    ReflinkOp::CopyFileRange { src, dst, src_off, dst_off, len }
                }
            }
            73..=77 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let off = rng.pick_offset(cur - 1);
                let len = rng.pick_len(cur - off);
                ReflinkOp::FallocUnshare { idx, off, len }
            }
            78..=82 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let off = rng.pick_offset(cur - 1);
                let len = rng.pick_len(cur - off);
                ReflinkOp::FallocPunchHole { idx, off, len }
            }
            83..=86 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let keep_size = rng.chance(1, 2);
                let off = rng.pick_offset(if keep_size { cur - 1 } else { max_len - 1 });
                let avail = if keep_size { cur - off } else { max_len - off };
                let len = rng.pick_len(avail);
                ReflinkOp::FallocZeroRange { idx, off, len, keep_size }
            }
            87..=89 => {
                let idx = rng.usize_lt(n);
                let off = rng.pick_offset(max_len - 1);
                let len = rng.pick_len(max_len - off);
                if rng.chance(1, 2) {
                    ReflinkOp::FallocDefault { idx, off, len }
                } else {
                    ReflinkOp::FallocKeepSize { idx, off, len }
                }
            }
            90..=91 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let max_end_pages = cur.saturating_sub(1) / PAGE;
                if max_end_pages >= 2 {
                    let off_page = rng.usize_lt(max_end_pages - 1);
                    let len_pages = rng.usize_range(1, (max_end_pages - off_page).min(64));
                    ReflinkOp::FallocCollapseRange {
                        idx,
                        off: off_page * PAGE,
                        len: len_pages * PAGE,
                    }
                } else {
                    ReflinkOp::FsyncAll
                }
            }
            92..=93 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let cur_pages = cur / PAGE;
                let headroom_pages = max_len.saturating_sub(cur) / PAGE;
                if cur_pages >= 1 && headroom_pages >= 1 {
                    let off_page = rng.usize_lt(cur_pages);
                    let len_pages = rng.usize_range(1, headroom_pages.min(64));
                    ReflinkOp::FallocInsertRange {
                        idx,
                        off: off_page * PAGE,
                        len: len_pages * PAGE,
                    }
                } else {
                    ReflinkOp::FsyncAll
                }
            }
            94..=96 => {
                let idx = rng.usize_lt(n);
                let cur = self.files[idx].len();
                let new_len = if rng.chance(1, 2) && cur > PAGE {
                    rng.pick_offset(cur - 1)
                } else {
                    rng.pick_offset(max_len)
                };
                ReflinkOp::Truncate { idx, new_len }
            }
            97..=98 => {
                let (src, dst) = self.pick_distinct_pair(rng);
                ReflinkOp::UnlinkAndReclone { src, dst }
            }
            _ => ReflinkOp::FsyncAll,
        }
    }

    fn apply_model(&mut self, op: &ReflinkOp) {
        self.op_seq += 1;
        let seq = self.op_seq;
        match *op {
            ReflinkOp::Pwrite { idx, off, len } | ReflinkOp::MmapWrite { idx, off, len, .. } => {
                if off + len > self.files[idx].len() {
                    self.files[idx].resize(off + len, 0);
                }
                fill_payload(&mut self.files[idx][off..off + len], seq, off);
            }
            ReflinkOp::Pread { .. }
            | ReflinkOp::MmapRead { .. }
            | ReflinkOp::FallocUnshare { .. }
            | ReflinkOp::FallocKeepSize { .. }
            | ReflinkOp::FsyncAll => {}
            ReflinkOp::Ficlone { src, dst } | ReflinkOp::UnlinkAndReclone { src, dst } => {
                let cloned = self.files[src].clone();
                self.files[dst] = cloned;
            }
            ReflinkOp::FicloneRange { src, dst, src_off, dst_off, len }
            | ReflinkOp::CopyFileRange { src, dst, src_off, dst_off, len } => {
                let slice = self.files[src][src_off..src_off + len].to_vec();
                if dst_off + len > self.files[dst].len() {
                    self.files[dst].resize(dst_off + len, 0);
                }
                self.files[dst][dst_off..dst_off + len].copy_from_slice(&slice);
            }
            ReflinkOp::FidedupeRange { src, dst, src_off, dst_off, len, make_equal } => {
                if make_equal {
                    let payload = make_payload(len, seq, 0);
                    self.files[src][src_off..src_off + len].copy_from_slice(&payload);
                    self.files[dst][dst_off..dst_off + len].copy_from_slice(&payload);
                }
            }
            ReflinkOp::FallocPunchHole { idx, off, len } => {
                let end = (off + len).min(self.files[idx].len());
                if off < end {
                    self.files[idx][off..end].fill(0);
                }
            }
            ReflinkOp::FallocZeroRange { idx, off, len, keep_size } => {
                if !keep_size && off + len > self.files[idx].len() {
                    self.files[idx].resize(off + len, 0);
                }
                let end = (off + len).min(self.files[idx].len());
                if off < end {
                    self.files[idx][off..end].fill(0);
                }
            }
            ReflinkOp::FallocDefault { idx, off, len } => {
                if off + len > self.files[idx].len() {
                    self.files[idx].resize(off + len, 0);
                }
            }
            ReflinkOp::FallocCollapseRange { idx, off, len } => {
                self.files[idx].drain(off..off + len);
            }
            ReflinkOp::FallocInsertRange { idx, off, len } => {
                self.files[idx].splice(off..off, std::iter::repeat_n(0u8, len));
            }
            ReflinkOp::Truncate { idx, new_len } => {
                self.files[idx].resize(new_len, 0);
            }
        }
    }

    fn file_path(fsx_dir: &Path, idx: usize) -> PathBuf {
        fsx_dir.join(format!("fsx_{idx:02}.bin"))
    }

    fn history_dump(&self) -> String {
        let mut s = format!("seed={:#x} op_seq={}\n", self.cfg.seed, self.op_seq);
        for h in &self.history {
            s.push_str("  ");
            s.push_str(h);
            s.push('\n');
        }
        s
    }

    /// Executes one deterministic round of `(seed, ops)` on `root_dir/fsx/`, advancing this model
    /// in lockstep and periodically verifying the entire pool byte-for-byte.
    pub fn run_round(
        &mut self,
        root_dir: &Path,
        seed: u64,
        ops: usize,
        create_fresh: bool,
        report: &mut ReflinkStressReport,
    ) -> io::Result<()> {
        let fsx_dir = root_dir.join("fsx");
        fs::create_dir_all(&fsx_dir)?;
        let mut handles: Vec<File> = Vec::with_capacity(self.files.len());
        for idx in 0..self.files.len() {
            let path = Self::file_path(&fsx_dir, idx);
            let f = if create_fresh { open_rw_create(&path)? } else { open_rw(&path)? };
            handles.push(f);
        }

        let mut rng = Rng::new(seed);
        for step in 0..ops {
            let op = self.next_op(&mut rng);
            let next_seq = self.op_seq + 1;
            self.record(format!("#{next_seq}: {op:?}"));
            self.execute_op(&fsx_dir, &mut handles, &op, next_seq, report).map_err(|err| {
                io::Error::other(format!(
                    "op #{next_seq} {op:?} failed: {err}\n{}",
                    self.history_dump()
                ))
            })?;
            self.apply_model(&op);
            report.fsx_ops += 1;

            if self.cfg.verify_every > 0 && (step + 1) % self.cfg.verify_every == 0 {
                for f in &handles {
                    f.sync_all()?;
                }
                try_drop_caches(self.cfg.drop_caches);
                self.verify_pool(&fsx_dir, &handles)?;
            }
        }

        for f in &handles {
            f.sync_all()?;
        }
        sync_dir(&fsx_dir)?;
        try_drop_caches(self.cfg.drop_caches);
        self.verify_pool(&fsx_dir, &handles)?;
        Ok(())
    }

    fn execute_op(
        &self,
        fsx_dir: &Path,
        handles: &mut [File],
        op: &ReflinkOp,
        next_seq: u64,
        report: &mut ReflinkStressReport,
    ) -> io::Result<()> {
        let ctx = || self.history_dump();
        match *op {
            ReflinkOp::Pwrite { idx, off, len } => {
                let buf = make_payload(len, next_seq, off);
                handles[idx].write_all_at(&buf, off as u64)?;
            }
            ReflinkOp::Pread { idx, off, len } => {
                let mut got = vec![0u8; len];
                handles[idx].read_exact_at(&mut got, off as u64)?;
                check_bytes(
                    &format!("fsx[{idx}] pread"),
                    &handles[idx],
                    off,
                    &got,
                    &self.files[idx][off..off + len],
                    &ctx(),
                )?;
            }
            ReflinkOp::MmapWrite { idx, off, len, msync_mode } => {
                let mut before = vec![0u8; len];
                mmap_read_pte_chunked(&handles[idx], off, &mut before)?;
                check_bytes(
                    &format!("fsx[{idx}] mmap-before-write"),
                    &handles[idx],
                    off,
                    &before,
                    &self.files[idx][off..off + len],
                    &ctx(),
                )?;
                let payload = make_payload(len, next_seq, off);
                mmap_write_pte_chunked(&handles[idx], off, &payload, msync_mode)?;
                report.mmap_writes += 1;
            }
            ReflinkOp::MmapRead { idx, off, len } => {
                let mut got = vec![0u8; len];
                mmap_read_pte_chunked(&handles[idx], off, &mut got)?;
                check_bytes(
                    &format!("fsx[{idx}] mmap-read"),
                    &handles[idx],
                    off,
                    &got,
                    &self.files[idx][off..off + len],
                    &ctx(),
                )?;
            }
            ReflinkOp::Ficlone { src, dst } => {
                // Linux FICLONE does not truncate `dst` first; if `src` has an unaligned EOF and
                // is shorter than `dst`, `remap_verify_area` rejects the mid-file unaligned end
                // with EINVAL. Truncating `dst` to 0 matches full-file replacement in `apply_model`.
                handles[dst].set_len(0)?;
                ficlone(&handles[src], &handles[dst])?;
                report.ficlones += 1;
            }
            ReflinkOp::FicloneRange { src, dst, src_off, dst_off, len } => {
                ficlonerange(
                    &handles[src],
                    src_off as u64,
                    len as u64,
                    &handles[dst],
                    dst_off as u64,
                )?;
                report.ficloneranges += 1;
                if src == dst {
                    report.self_clones += 1;
                }
            }
            ReflinkOp::FidedupeRange { src, dst, src_off, dst_off, len, make_equal } => {
                let (must_same, may_same) = if make_equal {
                    let payload = make_payload(len, next_seq, 0);
                    handles[src].write_all_at(&payload, src_off as u64)?;
                    handles[dst].write_all_at(&payload, dst_off as u64)?;
                    (true, true)
                } else {
                    let s = &self.files[src][src_off..src_off + len];
                    let d = &self.files[dst][dst_off..dst_off + len];
                    if s != d {
                        (false, false)
                    } else if s.contains(&0) {
                        // Linux `dax_range_compare_iter` (fs/dax.c) short-circuits IOMAP_HOLE vs
                        // IOMAP_UNWRITTEN/IOMAP_MAPPED to `*same = false` even when both read as
                        // zeros; accept either SAME or DIFFERS for equal ranges containing zeros.
                        (false, true)
                    } else {
                        (true, true)
                    }
                };
                let [info] = fideduperange(
                    &handles[src],
                    src_off as u64,
                    len as u64,
                    [(&handles[dst], dst_off as u64)],
                )?;
                if must_same {
                    if info.status != FILE_DEDUPE_RANGE_SAME || info.bytes_deduped != len as u64 {
                        return Err(io::Error::other(format!(
                            "fsx FIDEDUPERANGE expected SAME/{len}, got {info:?}\n{}",
                            ctx()
                        )));
                    }
                    report.dedupes_same += 1;
                } else if may_same {
                    if info.status == FILE_DEDUPE_RANGE_SAME && info.bytes_deduped == len as u64 {
                        report.dedupes_same += 1;
                    } else if info.status == FILE_DEDUPE_RANGE_DIFFERS && info.bytes_deduped == 0 {
                        report.dedupes_differs += 1;
                    } else {
                        return Err(io::Error::other(format!(
                            "fsx FIDEDUPERANGE expected SAME/{len} or DIFFERS/0, got {info:?}\n{}",
                            ctx()
                        )));
                    }
                } else {
                    if info.status != FILE_DEDUPE_RANGE_DIFFERS || info.bytes_deduped != 0 {
                        return Err(io::Error::other(format!(
                            "fsx FIDEDUPERANGE expected DIFFERS/0, got {info:?}\n{}",
                            ctx()
                        )));
                    }
                    report.dedupes_differs += 1;
                }
            }
            ReflinkOp::CopyFileRange { src, dst, src_off, dst_off, len } => {
                copy_file_range_all(
                    &handles[src],
                    src_off as i64,
                    &handles[dst],
                    dst_off as i64,
                    len,
                )?;
                report.copy_file_ranges += 1;
            }
            ReflinkOp::FallocUnshare { idx, off, len } => {
                fallocate_raw(
                    &handles[idx],
                    FALLOC_FL_UNSHARE_RANGE | FALLOC_FL_KEEP_SIZE,
                    off,
                    len,
                )?;
                report.unshares += 1;
            }
            ReflinkOp::FallocPunchHole { idx, off, len } => {
                fallocate_raw(&handles[idx], FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::FallocZeroRange { idx, off, len, keep_size } => {
                let mode = if keep_size {
                    FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE
                } else {
                    FALLOC_FL_ZERO_RANGE
                };
                fallocate_raw(&handles[idx], mode, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::FallocDefault { idx, off, len } => {
                fallocate_raw(&handles[idx], 0, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::FallocKeepSize { idx, off, len } => {
                fallocate_raw(&handles[idx], FALLOC_FL_KEEP_SIZE, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::FallocCollapseRange { idx, off, len } => {
                fallocate_raw(&handles[idx], FALLOC_FL_COLLAPSE_RANGE, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::FallocInsertRange { idx, off, len } => {
                fallocate_raw(&handles[idx], FALLOC_FL_INSERT_RANGE, off, len)?;
                report.falloc_ops += 1;
            }
            ReflinkOp::Truncate { idx, new_len } => {
                handles[idx].set_len(new_len as u64)?;
                report.truncates += 1;
            }
            ReflinkOp::UnlinkAndReclone { src, dst } => {
                let dst_path = Self::file_path(fsx_dir, dst);
                fs::remove_file(&dst_path)?;
                let new_dst = open_rw_create(&dst_path)?;
                ficlone(&handles[src], &new_dst)?;
                handles[dst] = new_dst;
                report.ficlones += 1;
            }
            ReflinkOp::FsyncAll => {
                for f in handles.iter() {
                    f.sync_all()?;
                }
                run_fitrim(fsx_dir, self.cfg.require_fitrim)?;
            }
        }
        Ok(())
    }

    fn verify_pool(&self, fsx_dir: &Path, handles: &[File]) -> io::Result<()> {
        let ctx = self.history_dump();
        for (idx, exp) in self.files.iter().enumerate() {
            let path = Self::file_path(fsx_dir, idx);
            let actual_len = handles[idx].metadata()?.len() as usize;
            if actual_len != exp.len() {
                return Err(io::Error::other(format!(
                    "POOL SIZE MISMATCH {}: disk={} expected={}\n{ctx}",
                    path.display(),
                    actual_len,
                    exp.len()
                )));
            }
            if exp.is_empty() {
                continue;
            }
            let mut got = vec![0u8; exp.len()];
            handles[idx].read_exact_at(&mut got, 0)?;
            check_bytes(&format!("pool pread {idx}"), &handles[idx], 0, &got, exp, &ctx)?;
            if self.cfg.enable_mmap {
                mmap_read_pte_chunked(&handles[idx], 0, &mut got)?;
                check_bytes(&format!("pool mmap {idx}"), &handles[idx], 0, &got, exp, &ctx)?;
            }
        }
        Ok(())
    }

    /// Cold-reboot verification of every file in `root_dir/fsx/` against this replayed model.
    pub fn verify_on_disk(&self, root_dir: &Path) -> io::Result<()> {
        let fsx_dir = root_dir.join("fsx");
        for (idx, exp) in self.files.iter().enumerate() {
            let path = Self::file_path(&fsx_dir, idx);
            verify_file_exact(
                &path,
                exp,
                self.cfg.enable_mmap,
                self.cfg.require_dax,
                &format!("fsx cold verify idx={idx}"),
            )?;
        }
        Ok(())
    }
}

/// Runs both Part 1 (directed matrix) and Part 2 (single-round `reflink-fsx`) under `root_dir`,
/// syncing all files and directories cleanly before returning.
pub fn run_full_suite(
    root_dir: &Path,
    cfg: &ReflinkStressConfig,
) -> io::Result<ReflinkStressReport> {
    fs::create_dir_all(root_dir)?;
    let mut report = ReflinkStressReport::default();
    run_directed(root_dir, cfg, &mut report)?;
    let mut model = ReflinkFsxModel::new(*cfg);
    model.run_round(root_dir, cfg.seed, cfg.ops, true, &mut report)?;
    sync_dir(root_dir)?;
    Ok(report)
}

/// Cold-verifies both Part 1 (directed matrix) and Part 2 (`reflink-fsx` for `rounds`) under
/// `root_dir`.
pub fn verify_full_suite(
    root_dir: &Path,
    cfg: &ReflinkStressConfig,
    rounds: &[(u64, usize)],
) -> io::Result<()> {
    verify_directed(root_dir, cfg)?;
    let model = ReflinkFsxModel::replay_rounds(*cfg, rounds);
    model.verify_on_disk(root_dir)?;
    Ok(())
}

/// Computes all expected `(relative_path, contents)` pairs produced by [`run_full_suite`] so host
/// tests (e.g. `cladefs-gofer` over LISAFS + `FiemapInterceptChannel`) can check every byte
/// without storing oracle state on the disk under test.
pub fn expected_full_suite_files(
    cfg: &ReflinkStressConfig,
    rounds: &[(u64, usize)],
) -> BTreeMap<String, Vec<u8>> {
    let mut out = expected_directed_files(cfg);
    let model = ReflinkFsxModel::replay_rounds(*cfg, rounds);
    for (idx, data) in model.files().iter().enumerate() {
        out.insert(format!("fsx/fsx_{idx:02}.bin"), data.clone());
    }
    out
}
