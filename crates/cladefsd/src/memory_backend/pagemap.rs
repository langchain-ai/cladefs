// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM process's private pages, as its pagemap says (`PAGEMAP_SCAN`,
//! `include/uapi/linux/fs.h`, Linux 6.7+, falling back to `pread` on `/proc/<pid>/pagemap` on
//! older kernels such as Linux 6.5–6.6; board 15517): those in memory or swapped, of no file's,
//! nor the zero page. What a guest stored since its memory was mapped, and pages a copy installed:
//! what a persist keeps.

use cladefs_core::pages::page_size;
use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const PAGE_IS_FILE: u64 = 1 << 2;
const PAGE_IS_PRESENT: u64 = 1 << 3;
const PAGE_IS_SWAPPED: u64 = 1 << 4;
const PAGE_IS_PFNZERO: u64 = 1 << 5;

/// `/proc/<pid>/pagemap` 64-bit entry flags (`Documentation/admin-guide/mm/pagemap.rst`).
const PM_PRESENT: u64 = 1 << 63;
const PM_SWAP: u64 = 1 << 62;
const PM_FILE: u64 = 1 << 61;
const PM_MMAP_EXCLUSIVE: u64 = 1 << 56;
const PM_PFN_MASK: u64 = (1 << 55) - 1;

/// `/proc/kpageflags` bit 24 (`include/uapi/linux/kernel-page-flags.h`, Linux 2.6.29+).
const KPF_ZERO_PAGE: u64 = 1 << 24;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageRegion {
    start: u64,
    end: u64,
    categories: u64,
}

#[repr(C)]
#[derive(Default)]
struct ScanArg {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

/// `_IOWR('f', 16, struct pm_scan_arg)`.
pub(super) const PAGEMAP_SCAN: u64 =
    (3 << 30) | ((size_of::<ScanArg>() as u64) << 16) | (0x66 << 8) | 16;

/// How many regions a `PAGEMAP_SCAN` ioctl returns at a time.
const REGIONS: usize = 512;

/// How many 8-byte `/proc/<pid>/pagemap` entries the fallback `pread`s per syscall (32 KiB =
/// 16 MiB of 4 KiB VA space per read).
const PREAD_ENTRIES: usize = 4096;

/// Whether the running kernel supports `PAGEMAP_SCAN` (Linux 6.7+). Cleared once `ENOTTY`,
/// `ENOSYS`, or `EOPNOTSUPP` is observed so Linux 6.5–6.6 hosts fall back to `pread` without
/// retrying the ioctl on every scan (board 15517).
static PAGEMAP_SCAN_SUPPORTED: AtomicBool = AtomicBool::new(true);

static KPAGEFLAGS: OnceLock<Option<File>> = OnceLock::new();

fn kpageflags() -> Option<&'static File> {
    KPAGEFLAGS.get_or_init(|| File::open("/proc/kpageflags").ok()).as_ref()
}

/// The private pages from `start` to `end` of the process whose pagemap is `pagemap`, as runs of
/// its addresses, in order, apart.
pub(super) fn private_runs(pagemap: &File, start: u64, end: u64) -> io::Result<Vec<Range<u64>>> {
    private_runs_with(pagemap, start, end, &PAGEMAP_SCAN_SUPPORTED)
}

fn private_runs_with(
    pagemap: &File,
    start: u64,
    end: u64,
    scan_supported: &AtomicBool,
) -> io::Result<Vec<Range<u64>>> {
    if start >= end {
        return Ok(Vec::new());
    }
    if scan_supported.load(Ordering::Acquire) {
        match private_runs_ioctl(pagemap, start, end) {
            Ok(runs) => return Ok(runs),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOTTY | libc::ENOSYS | libc::EOPNOTSUPP)
                ) =>
            {
                if scan_supported.swap(false, Ordering::Release) {
                    log::info!(
                        "cladefsd: PAGEMAP_SCAN ioctl unsupported ({err}); falling back to \
                         /proc/<pid>/pagemap pread"
                    );
                }
            }
            Err(err) => return Err(err),
        }
    }
    private_runs_pread(pagemap, start, end)
}

fn private_runs_ioctl(pagemap: &File, start: u64, end: u64) -> io::Result<Vec<Range<u64>>> {
    let mut runs: Vec<Range<u64>> = Vec::new();
    let mut regions = vec![PageRegion::default(); REGIONS];
    let mut at = start;
    while at < end {
        let mut arg = ScanArg {
            size: size_of::<ScanArg>() as u64,
            start: at,
            end,
            vec: regions.as_mut_ptr() as u64,
            vec_len: REGIONS as u64,
            // Of no file's, not the zero page: both clear.
            category_inverted: PAGE_IS_FILE | PAGE_IS_PFNZERO,
            category_mask: PAGE_IS_FILE | PAGE_IS_PFNZERO,
            category_anyof_mask: PAGE_IS_PRESENT | PAGE_IS_SWAPPED,
            return_mask: PAGE_IS_PRESENT | PAGE_IS_SWAPPED,
            ..ScanArg::default()
        };
        // SAFETY: PAGEMAP_SCAN, with its argument and the regions it fills, which outlive it.
        let found = unsafe { libc::ioctl(pagemap.as_raw_fd(), PAGEMAP_SCAN as _, &mut arg) };
        if found < 0 {
            return Err(io::Error::last_os_error());
        }
        for region in &regions[..found as usize] {
            push_run(&mut runs, region.start, region.end);
        }
        if arg.walk_end <= at {
            return Err(io::Error::other(format!("a pagemap scan stuck at {at:#x}")));
        }
        at = arg.walk_end;
    }
    Ok(runs)
}

/// Fallback scanner for Linux < 6.7 (`ENOTTY` on `PAGEMAP_SCAN`): reads 8-byte entries from
/// `/proc/<pid>/pagemap` in chunks and selects `(PM_PRESENT || PM_SWAP) && !PM_FILE && !zero_page`.
fn private_runs_pread(pagemap: &File, start: u64, end: u64) -> io::Result<Vec<Range<u64>>> {
    let ps = page_size();
    if start >= end {
        return Ok(Vec::new());
    }
    if !start.is_multiple_of(ps) || !end.is_multiple_of(ps) {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut runs: Vec<Range<u64>> = Vec::new();
    let mut raw = vec![0u8; PREAD_ENTRIES * size_of::<u64>()];
    let mut zero_pfns: HashSet<u64> = HashSet::new();
    let kpf = kpageflags();
    let mut at = start;
    while at < end {
        let pages = ((end - at) / ps).min(PREAD_ENTRIES as u64) as usize;
        let want = pages * size_of::<u64>();
        let byte_off = (at / ps)
            .checked_mul(size_of::<u64>() as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let got = read_at_to_eof(pagemap, byte_off, &mut raw[..want])?;
        let count = got / size_of::<u64>();
        for (i, chunk) in raw[..count * size_of::<u64>()].chunks_exact(size_of::<u64>()).enumerate()
        {
            let entry = u64::from_ne_bytes(chunk.try_into().expect("8-byte pagemap entry"));
            let present = (entry & PM_PRESENT) != 0;
            let swapped = (entry & PM_SWAP) != 0;
            let file = (entry & PM_FILE) != 0;
            if (!present && !swapped) || file {
                continue;
            }
            let is_private = if swapped || (entry & PM_MMAP_EXCLUSIVE) != 0 {
                true
            } else {
                // Present, non-file, non-exclusive: shared zero page (`ZERO_PAGE` /
                // `huge_zero_page`) or a CoW-shared/KSM private page. Check `/proc/kpageflags`
                // (`KPF_ZERO_PAGE`) when `CAP_SYS_ADMIN` exposes PFNs; otherwise non-exclusive
                // present anonymous pages in a VM process are shared zero pages.
                let pfn = entry & PM_PFN_MASK;
                match (pfn, kpf) {
                    (pfn, Some(kpf)) if pfn != 0 => !is_zero_pfn(kpf, pfn, &mut zero_pfns),
                    _ => false,
                }
            };
            if is_private {
                let page_start = at + (i as u64) * ps;
                push_run(&mut runs, page_start, page_start + ps);
            }
        }
        if got < want {
            break;
        }
        at += (count as u64) * ps;
    }
    Ok(runs)
}

fn is_zero_pfn(kpf: &File, pfn: u64, zero_pfns: &mut HashSet<u64>) -> bool {
    if zero_pfns.contains(&pfn) {
        return true;
    }
    let Some(off) = pfn.checked_mul(size_of::<u64>() as u64) else {
        return false;
    };
    let mut raw = [0u8; size_of::<u64>()];
    if read_at_to_eof(kpf, off, &mut raw).ok() != Some(size_of::<u64>()) {
        return false;
    }
    let flags = u64::from_ne_bytes(raw);
    if (flags & KPF_ZERO_PAGE) != 0 {
        zero_pfns.insert(pfn);
        true
    } else {
        false
    }
}

fn read_at_to_eof(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn push_run(runs: &mut Vec<Range<u64>>, start: u64, end: u64) {
    match runs.last_mut() {
        Some(last) if last.end == start => last.end = end,
        _ => runs.push(start..end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// board 15517: `private_runs_pread` must match `PAGEMAP_SCAN` across untouched pages,
    /// read-only shared zero pages, written anonymous pages, clean file-backed `MAP_PRIVATE`
    /// pages, and CoW-written file-backed `MAP_PRIVATE` pages.
    #[test]
    fn pread_fallback_matches_pagemap_scan_on_anon_zero_and_cow_file_pages() {
        let ps = page_size() as usize;
        let anon_len = 8 * ps;
        // SAFETY: Anonymous private mapping owned by this test and unmapped before return.
        let anon = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                anon_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(anon, libc::MAP_FAILED);

        // Page 0: untouched.
        // Page 1: read-only (faults in the shared ZERO_PAGE — must NOT appear as private!).
        // Pages 2..=3: written (private, coalesced into one run).
        // Page 4: untouched.
        // Page 5: written (separate private run).
        // Pages 6..=7: read-only zero pages.
        // SAFETY: Within the valid `anon_len` mapping.
        unsafe {
            let p = anon as *mut u8;
            let z1 = std::ptr::read_volatile(p.add(ps));
            assert_eq!(z1, 0);
            std::ptr::write_volatile(p.add(2 * ps), 0xAA);
            std::ptr::write_volatile(p.add(3 * ps), 0xBB);
            std::ptr::write_volatile(p.add(5 * ps), 0xCC);
            let z6 = std::ptr::read_volatile(p.add(6 * ps));
            let z7 = std::ptr::read_volatile(p.add(7 * ps));
            assert_eq!((z6, z7), (0, 0));
        }

        let mut tmp = tempfile::tempfile().unwrap();
        tmp.write_all(&vec![0x55u8; 4 * ps]).unwrap();
        tmp.flush().unwrap();
        let file_len = 4 * ps;
        // SAFETY: File-backed `MAP_PRIVATE` mapping owned by this test and unmapped before return.
        let fmap = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                file_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                tmp.as_raw_fd(),
                0,
            )
        };
        assert_ne!(fmap, libc::MAP_FAILED);
        // Page 0: untouched file page.
        // Page 1: read-only file page (`PM_FILE` — must NOT appear as private!).
        // Page 2: CoW-written file page (private!).
        // Page 3: read-only file page.
        // SAFETY: Within the valid `file_len` mapping.
        unsafe {
            let p = fmap as *mut u8;
            assert_eq!(std::ptr::read_volatile(p.add(ps)), 0x55);
            std::ptr::write_volatile(p.add(2 * ps), 0x99);
            assert_eq!(std::ptr::read_volatile(p.add(3 * ps)), 0x55);
        }

        let pagemap = File::open("/proc/self/pagemap").unwrap();
        let anon_base = anon as u64;
        let expected_anon = vec![
            anon_base + 2 * ps as u64..anon_base + 4 * ps as u64,
            anon_base + 5 * ps as u64..anon_base + 6 * ps as u64,
        ];
        let got_anon_pread =
            private_runs_pread(&pagemap, anon_base, anon_base + anon_len as u64).unwrap();
        assert_eq!(got_anon_pread, expected_anon);

        let file_base = fmap as u64;
        let expected_file = vec![file_base + 2 * ps as u64..file_base + 3 * ps as u64];
        let got_file_pread =
            private_runs_pread(&pagemap, file_base, file_base + file_len as u64).unwrap();
        assert_eq!(got_file_pread, expected_file);

        // If this host supports `PAGEMAP_SCAN`, confirm exact parity.
        if let Ok(ioctl_anon) = private_runs_ioctl(&pagemap, anon_base, anon_base + anon_len as u64)
        {
            assert_eq!(ioctl_anon, got_anon_pread);
        }
        if let Ok(ioctl_file) = private_runs_ioctl(&pagemap, file_base, file_base + file_len as u64)
        {
            assert_eq!(ioctl_file, got_file_pread);
        }

        // SAFETY: Unmapping the two regions mapped above.
        unsafe {
            libc::munmap(anon, anon_len);
            libc::munmap(fmap, file_len);
        }
    }

    /// board 15517: on Linux < 6.7 (`ENOTTY` on `PAGEMAP_SCAN`), `private_runs_with` caches the
    /// fallback flag and returns the right runs via `pread`.
    #[test]
    fn enotty_caches_pread_fallback() {
        fault_injection::seccomp::refuse_system_call(
            libc::SYS_ioctl,
            &[(1, PAGEMAP_SCAN as u32)],
            libc::ENOTTY as u16,
        );
        let ps = page_size() as usize;
        // SAFETY: Anonymous mapping owned by this test and unmapped before return.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        // SAFETY: Within the valid mapping.
        unsafe { std::ptr::write_volatile((ptr as *mut u8).add(ps), 0x42) };

        let pagemap = File::open("/proc/self/pagemap").unwrap();
        let supported = AtomicBool::new(true);
        let base = ptr as u64;
        let runs = private_runs_with(&pagemap, base, base + (2 * ps) as u64, &supported).unwrap();
        assert!(!supported.load(Ordering::Acquire), "ENOTTY must cache fallback");
        assert_eq!(runs, vec![base + ps as u64..base + 2 * ps as u64]);

        // Second call stays on the cached `pread` path and returns identical runs.
        let runs2 = private_runs_with(&pagemap, base, base + (2 * ps) as u64, &supported).unwrap();
        assert_eq!(runs2, runs);

        // SAFETY: Unmapping the region mapped above.
        unsafe { libc::munmap(ptr, 2 * ps) };
    }
}
