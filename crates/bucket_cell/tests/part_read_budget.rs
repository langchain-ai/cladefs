// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 2530 (TASK-567): each part read on a `RECENT` miss must run CRC32 once per part and
//! allocate at most ~2 MiB per MiB delivered (stored + unpacked/output) from both a warm part
//! cache and the bucket.

use bucket_cell::Writer;
use bucket_cell::batch::{Commit, SegmentBuilder};
use bucket_cell::bucket_kms::BucketKms;
use bucket_cell::cache::Cache;
use bucket_cell::fetch::{Budget, Fetcher, Limits, Memory, PartMemory, Priority};
use bucket_cell::keys::CachingKms;
use bucket_cell::layout::{CellId, Location};
use bucket_cell::object_bucket::{ObjectBucket, Request};
use extent_frame::PART;
use extent_keys::Secret;
use extent_keys::kms::master::MasterKeys;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use storage_device::ExtentId;

struct CountingAlloc;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: Delegates directly to `System` while tracking allocation bytes when `COUNTING` is set.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        // SAFETY: Forwards valid `layout` to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        // SAFETY: Forwards valid `layout` to `System::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwards valid `(ptr, layout)` allocated by `System` to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && new_size > layout.size() {
            ALLOC_BYTES.fetch_add((new_size - layout.size()) as u64, Ordering::Relaxed);
        }
        // SAFETY: Forwards valid `(ptr, layout, new_size)` to `System::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_alloc_counter() {
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, u64) {
    reset_alloc_counter();
    COUNTING.store(true, Ordering::SeqCst);
    let out = f();
    COUNTING.store(false, Ordering::SeqCst);
    (out, ALLOC_BYTES.load(Ordering::SeqCst))
}

fn pseudo_noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 56) as u8);
    }
    out
}

fn compressible_part(seed: u8) -> Vec<u8> {
    // Semi-compressible (~50% ratio with zstd) so `Packing` selects `Encoding::Zstd`.
    let mut out = vec![0u8; PART as usize];
    for (i, chunk) in out.chunks_mut(64).enumerate() {
        let tag = seed.wrapping_add((i & 0xff) as u8);
        chunk[..32].fill(tag);
        for (j, b) in chunk[32..].iter_mut().enumerate() {
            *b = tag.wrapping_mul(31).wrapping_add(j as u8);
        }
    }
    out
}

#[test]
fn part_read_allocations_and_crc_stay_within_budget() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let bucket_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let url = url::Url::from_directory_path(bucket_dir.path()).unwrap().to_string();
    let bucket = Arc::new(ObjectBucket::from_url(&url).unwrap());
    let master = MasterKeys::new(vec![Secret::from_bytes(&[0x5a; 32])]).unwrap();
    let kms = CachingKms::new(Arc::new(BucketKms::new(bucket.clone(), master)));
    let cell = CellId { tenant: 1, id: 42 };

    const PARTS: usize = 8;
    // Object 1: part 0 is compressible (so parts 1..=PARTS start at unaligned file offsets),
    // followed by `PARTS` incompressible Raw-encrypted 1 MiB parts.
    let mut raw_data = Vec::with_capacity((PARTS + 1) * PART as usize);
    raw_data.extend_from_slice(&vec![0x11u8; PART as usize]);
    for p in 0..PARTS {
        raw_data.extend_from_slice(&pseudo_noise(PART as usize, 0x100 + p as u64));
    }
    // Object 2: 1 warmup part + `PARTS` Zstd-compressed encrypted 1 MiB parts.
    let mut zstd_data = Vec::with_capacity((PARTS + 1) * PART as usize);
    zstd_data.extend_from_slice(&compressible_part(0));
    for p in 0..PARTS {
        zstd_data.extend_from_slice(&compressible_part((p + 1) as u8));
    }

    let (raw_ext, raw_loc, zstd_ext, zstd_loc, ring) = rt.block_on(async {
        bucket_cell::lifecycle::create(&*bucket, cell, 0).await.unwrap();
        let writer = Writer::open_under(bucket.clone(), cell, (10, 1), &kms).await.unwrap();
        let raw_ext = ExtentId::new(cell.id, 1);
        let raw_commit =
            Commit { tag: 1, extents: vec![(raw_ext, raw_data.clone())], ..Commit::default() };
        let framed1 = SegmentBuilder::from(raw_commit)
            .close(&mut writer.chain())
            .frame(writer.keys().encrypting());
        let raw_own = framed1.footer.own().find(|(e, _)| *e == raw_ext).map(|(_, loc)| loc.clone());
        let seg1 = writer.add_segment(framed1).unwrap();
        writer.upload(seg1).await.unwrap();
        let raw_loc = raw_own.unwrap_or_else(|| Location {
            key: bucket_cell::layout::segment(cell, seg1, writer.epoch()),
            offset: 0,
            len: raw_data.len() as u64,
        });

        let zstd_ext = ExtentId::new(cell.id, 2);
        let zstd_commit =
            Commit { tag: 2, extents: vec![(zstd_ext, zstd_data.clone())], ..Commit::default() };
        let framed2 = SegmentBuilder::from(zstd_commit)
            .close(&mut writer.chain())
            .frame(writer.keys().encrypting());
        let zstd_own =
            framed2.footer.own().find(|(e, _)| *e == zstd_ext).map(|(_, loc)| loc.clone());
        let seg2 = writer.add_segment(framed2).unwrap();
        writer.upload(seg2).await.unwrap();
        let zstd_loc = zstd_own.unwrap_or_else(|| Location {
            key: bucket_cell::layout::segment(cell, seg2, writer.epoch()),
            offset: 0,
            len: zstd_data.len() as u64,
        });
        writer.acknowledge().await.unwrap();

        (raw_ext, raw_loc, zstd_ext, zstd_loc, writer.keys().clone())
    });

    let cache = Arc::new(Cache::open(cache_dir.path(), 64 * PART).unwrap());
    // 1-part PartMemory ensures each distinct part read misses RECENT while recycling the spare
    // unpack buffer across reads.
    let mem = Memory::with_parts(PartMemory::new(PART));
    let _hold = mem.keys().hold(ring);
    let limits = Limits { requests: 8, bytes: 16 * PART };
    let fetcher = Fetcher::new(bucket.clone(), Budget::new(limits), mem, Some(cache.clone()));

    let delivered = (PARTS as u64) * PART;
    // Acceptance criterion #1: at most ~2 MiB allocated per MiB delivered (stored + unpacked/out),
    // leaving a small margin for metadata, paths, and futures while catching any extra 1 MiB copy
    // or per-part unaligned bounce allocation.
    let max_alloc = delivered * 2 + delivered / 4;

    for (label, ext, loc, expected) in
        [("raw-unaligned", raw_ext, &raw_loc, &raw_data), ("zstd", zstd_ext, &zstd_loc, &zstd_data)]
    {
        // Warm up part 0 so the object's tail is loaded into Memory::tails and the thread-local
        // direct-I/O bounce buffer is initialized once.
        rt.block_on(async {
            let got = fetcher.read(ext, loc, 0, PART, Priority::Demand).await.unwrap();
            assert_eq!(got, expected[..PART as usize]);
        });

        // 1. Read PARTS parts from the bucket (RECENT miss, written into PartCache).
        let crc_before = extent_frame::crc_checks();
        let ((), alloc_bucket) = measure_allocs(|| {
            rt.block_on(async {
                for p in 1..=PARTS {
                    let off = (p as u64) * PART;
                    let got = fetcher.read(ext, loc, off, PART, Priority::Demand).await.unwrap();
                    assert_eq!(got, expected[off as usize..off as usize + PART as usize]);
                }
            });
        });
        let crc_bucket = extent_frame::crc_checks() - crc_before;
        assert_eq!(
            crc_bucket, PARTS as u64,
            "{label} bucket reads must run CRC32 exactly once per part, got {crc_bucket}"
        );
        assert!(
            alloc_bucket <= max_alloc,
            "{label} bucket reads allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_bucket as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            max_alloc as f64 / (1024.0 * 1024.0),
        );

        // Push the last part out of RECENT (1-part PartMemory) by reading part 0.
        rt.block_on(async {
            let _ = fetcher.read(ext, loc, 0, PART, Priority::Demand).await.unwrap();
        });

        // 2. Read PARTS parts again from the warm PartCache (0 bucket GETs, RECENT miss).
        let gets_before = bucket.stats().requests(Request::GetRange);
        let crc_before = extent_frame::crc_checks();
        let ((), alloc_cache) = measure_allocs(|| {
            rt.block_on(async {
                for p in 1..=PARTS {
                    let off = (p as u64) * PART;
                    let got = fetcher.read(ext, loc, off, PART, Priority::Demand).await.unwrap();
                    assert_eq!(got, expected[off as usize..off as usize + PART as usize]);
                }
            });
        });
        let crc_cache = extent_frame::crc_checks() - crc_before;
        let gets_cache = bucket.stats().requests(Request::GetRange) - gets_before;
        assert_eq!(gets_cache, 0, "{label} warm PartCache reads must make 0 bucket GETs");
        assert_eq!(
            crc_cache, PARTS as u64,
            "{label} warm PartCache reads must run CRC32 exactly once per part, got {crc_cache}"
        );
        assert!(
            alloc_cache <= max_alloc,
            "{label} warm PartCache reads allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_cache as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            max_alloc as f64 / (1024.0 * 1024.0),
        );
    }
}
