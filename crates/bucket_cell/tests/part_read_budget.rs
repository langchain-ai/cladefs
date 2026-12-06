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
#[allow(unused_imports)]
use bucket_cell::layout::Keys as _;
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

// Relaxed in the allocator: a count, no synchronizer. Every thread's allocations count while
// COUNTING is set; the measuring thread's SeqCst store that opens the window, and its SeqCst
// load of the total once the window is closed, order it on that thread. Other threads' allocations
// inside the window count too: the total bounds the measured closure's own from above.
static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: Delegates directly to `System` while tracking allocation bytes when `COUNTING` is set.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Relaxed: see COUNTING.
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        // SAFETY: Forwards valid `layout` to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // Relaxed: see COUNTING.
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
        // Relaxed: see COUNTING.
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

fn compressible_part(seed: u64) -> Vec<u8> {
    // Half incompressible pseudo-random bytes + half zeros (~50% ratio with zstd) so `Packing`
    // selects `Encoding::Zstd` while keeping stored ciphertext large (~512 KiB/part) to catch
    // extra ciphertext copies.
    let half = (PART / 2) as usize;
    let mut out = Vec::with_capacity(PART as usize);
    out.extend_from_slice(&pseudo_noise(half, 0x200 + seed));
    out.resize(PART as usize, 0u8);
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

    const WARMUP: usize = 2;
    const PARTS: usize = 8;
    // Object 1: 2 warmup parts + `PARTS` measured incompressible Raw-encrypted 1 MiB parts (note:
    // `extent_frame::ALIGN == 4096` aligns all parts on disk; unaligned 1 MiB direct-I/O bounce
    // reuse is tested directly below and in `direct::tests::unaligned_1mib_read_reuses_spare_bounce_buffer`).
    let mut raw_data = Vec::with_capacity((WARMUP + PARTS) * PART as usize);
    for p in 0..(WARMUP + PARTS) {
        raw_data.extend_from_slice(&pseudo_noise(PART as usize, 0x100 + p as u64));
    }
    // Object 2: 2 warmup parts + `PARTS` measured Zstd-compressed encrypted 1 MiB parts.
    let mut zstd_data = Vec::with_capacity((WARMUP + PARTS) * PART as usize);
    for p in 0..(WARMUP + PARTS) {
        zstd_data.extend_from_slice(&compressible_part(p as u64));
    }

    let (raw_ext, raw_loc, raw_stored_total, zstd_ext, zstd_loc, zstd_stored_total, ring) = rt
        .block_on(async {
            bucket_cell::lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open_under(bucket.clone(), cell, (10, 1), &kms).await.unwrap();
            let raw_ext = ExtentId::new(cell.id, 1);
            let raw_commit =
                Commit { tag: 1, extents: vec![(raw_ext, raw_data.clone())], ..Commit::default() };
            let framed1 = SegmentBuilder::from(raw_commit)
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let raw_bytes = framed1.segment.read().unwrap();
            let raw_parts = extent_frame::Parts::of(&raw_bytes, &extent_frame::NoKeys).unwrap();
            let mut raw_stored_total = 0u64;
            for p in WARMUP..(WARMUP + PARTS) {
                assert_eq!(
                    raw_parts.stored[p].encoding,
                    extent_frame::Encoding::Raw,
                    "part {p} of raw object must use Encoding::Raw"
                );
                raw_stored_total += raw_parts.stored[p].len;
            }
            let raw_own = framed1
                .footer
                .own(writer.paths())
                .find(|(e, _)| *e == raw_ext)
                .map(|(_, loc)| loc.clone());
            let seg1 = writer.add_segment(framed1).unwrap();
            writer.upload(seg1).await.unwrap();
            let raw_loc = raw_own.unwrap_or_else(|| Location {
                key: writer.paths().segment(cell, seg1, writer.epoch()).into(),
                offset: 0,
                len: raw_data.len() as u64,
            });

            let zstd_ext = ExtentId::new(cell.id, 2);
            let zstd_commit = Commit {
                tag: 2,
                extents: vec![(zstd_ext, zstd_data.clone())],
                ..Commit::default()
            };
            let framed2 = SegmentBuilder::from(zstd_commit)
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let zstd_bytes = framed2.segment.read().unwrap();
            let zstd_parts = extent_frame::Parts::of(&zstd_bytes, &extent_frame::NoKeys).unwrap();
            let mut zstd_stored_total = 0u64;
            for p in WARMUP..(WARMUP + PARTS) {
                let stored = &zstd_parts.stored[p];
                assert_eq!(
                    stored.encoding,
                    extent_frame::Encoding::Zstd,
                    "part {p} of zstd object must use Encoding::Zstd"
                );
                assert!(
                    (350 * 1024..=750 * 1024).contains(&stored.len),
                    "zstd part {p} stored length {} must be ~512 KiB (350..=750 KiB)",
                    stored.len
                );
                zstd_stored_total += stored.len;
            }
            let zstd_own = framed2
                .footer
                .own(writer.paths())
                .find(|(e, _)| *e == zstd_ext)
                .map(|(_, loc)| loc.clone());
            let seg2 = writer.add_segment(framed2).unwrap();
            writer.upload(seg2).await.unwrap();
            let zstd_loc = zstd_own.unwrap_or_else(|| Location {
                key: writer.paths().segment(cell, seg2, writer.epoch()).into(),
                offset: 0,
                len: zstd_data.len() as u64,
            });
            writer.acknowledge().await.unwrap();

            (
                raw_ext,
                raw_loc,
                raw_stored_total,
                zstd_ext,
                zstd_loc,
                zstd_stored_total,
                writer.keys().clone(),
            )
        });

    let cache = Arc::new(Cache::open(cache_dir.path(), 64 * PART).unwrap());
    // 1-part PartMemory ensures each distinct part read misses RECENT while recycling the spare
    // unpack buffer across reads.
    let mem = Memory::with_parts(PartMemory::new(PART));
    let _hold = mem.keys().hold(ring.clone());
    let limits = Limits { requests: 8, bytes: 16 * PART };
    let fetcher = Fetcher::new(bucket.clone(), Budget::new(limits), mem, Some(cache.clone()));

    let delivered = (PARTS as u64) * PART;
    // Acceptance criterion #1: at most ~2 MiB allocated per MiB delivered (stored + unpacked/out)
    // across bucket reads, steady-state `PartCache` reads, and fresh default 64 MiB `Memory` reads
    // (both single-part and multi-part). For warm `PartCache` Zstd reads, `Cache::with_part`
    // unpacks directly from the reused direct-I/O bounce buffer (`0` stored `Vec<u8>` allocs), so
    // steady-state allocates ~1 MiB/MiB and fresh default 64 MiB `Memory` allocates ~2 MiB/MiB.
    let raw_max_alloc = delivered + raw_stored_total + delivered / 8;
    let zstd_bucket_max_alloc = delivered + zstd_stored_total + delivered / 8;
    let zstd_steady_cache_max_alloc = delivered + delivered / 8;
    let default_mem_max_alloc = delivered * 2 + delivered / 8;

    for (label, ext, loc, expected, bucket_max_alloc, steady_cache_max_alloc) in [
        ("raw", raw_ext, &raw_loc, &raw_data, raw_max_alloc, raw_max_alloc),
        (
            "zstd",
            zstd_ext,
            &zstd_loc,
            &zstd_data,
            zstd_bucket_max_alloc,
            zstd_steady_cache_max_alloc,
        ),
    ] {
        // Warm up parts 0..WARMUP so `Memory::tails`, `PartMemory`'s recycled spare buffer, and
        // the thread-local 1 MiB direct-I/O bounce buffer are initialized before measuring steady
        // state.
        rt.block_on(async {
            for p in 0..WARMUP {
                let off = (p as u64) * PART;
                let got = fetcher.read(ext, loc, off, PART, Priority::Demand).await.unwrap();
                assert_eq!(got, expected[off as usize..off as usize + PART as usize]);
            }
        });

        // 1. Read PARTS parts from the bucket (RECENT miss, written into PartCache).
        let crc_before = extent_frame::crc_checks();
        let ((), alloc_bucket) = measure_allocs(|| {
            rt.block_on(async {
                for p in WARMUP..(WARMUP + PARTS) {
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
            alloc_bucket <= bucket_max_alloc,
            "{label} bucket reads allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_bucket as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            bucket_max_alloc as f64 / (1024.0 * 1024.0),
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
                for p in WARMUP..(WARMUP + PARTS) {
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
            alloc_cache <= steady_cache_max_alloc,
            "{label} warm PartCache reads allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_cache as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            steady_cache_max_alloc as f64 / (1024.0 * 1024.0),
        );

        // Push the last part out of RECENT again before testing `read_local_cached`.
        rt.block_on(async {
            let _ = fetcher.read(ext, loc, 0, PART, Priority::Demand).await.unwrap();
        });

        // 3. Read PARTS parts from the warm PartCache via `read_local_cached` (0 bucket GETs,
        // in-place unpack without cloning cached bytes).
        let gets_before = bucket.stats().requests(Request::GetRange);
        let crc_before = extent_frame::crc_checks();
        let ((), alloc_local) = measure_allocs(|| {
            rt.block_on(async {
                for p in WARMUP..(WARMUP + PARTS) {
                    let off = (p as u64) * PART;
                    let got = fetcher
                        .read_local_cached(ext, loc, off, PART)
                        .await
                        .unwrap()
                        .expect("part must remain locally cached");
                    assert_eq!(got, expected[off as usize..off as usize + PART as usize]);
                }
            });
        });
        let crc_local = extent_frame::crc_checks() - crc_before;
        let gets_local = bucket.stats().requests(Request::GetRange) - gets_before;
        assert_eq!(gets_local, 0, "{label} read_local_cached must make 0 bucket GETs");
        assert_eq!(
            crc_local, PARTS as u64,
            "{label} read_local_cached must run CRC32 exactly once per part, got {crc_local}"
        );
        assert!(
            alloc_local <= steady_cache_max_alloc,
            "{label} read_local_cached allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_local as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            steady_cache_max_alloc as f64 / (1024.0 * 1024.0),
        );

        // 3b. Review 505 #3195: multi-part owned `read_local_cached` under the 1-part `PartMemory`
        // must still recycle its spare unpack buffer between parts rather than retaining all
        // slices until `to_vec()`.
        rt.block_on(async {
            let _ = fetcher.read(ext, loc, 0, PART, Priority::Demand).await.unwrap();
        });
        let gets_before = bucket.stats().requests(Request::GetRange);
        let crc_before = extent_frame::crc_checks();
        let start_off = (WARMUP as u64) * PART;
        let ((), alloc_local_multi) = measure_allocs(|| {
            rt.block_on(async {
                let got = fetcher
                    .read_local_cached(ext, loc, start_off, delivered)
                    .await
                    .unwrap()
                    .expect("all parts must remain locally cached");
                assert_eq!(got, expected[start_off as usize..(start_off + delivered) as usize]);
            });
        });
        assert_eq!(
            bucket.stats().requests(Request::GetRange) - gets_before,
            0,
            "{label} multipart read_local_cached must make 0 bucket GETs"
        );
        assert_eq!(
            extent_frame::crc_checks() - crc_before,
            PARTS as u64,
            "{label} multipart read_local_cached must run CRC32 once per part"
        );
        assert!(
            alloc_local_multi <= steady_cache_max_alloc,
            "{label} multipart read_local_cached under 1-part PartMemory allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
            alloc_local_multi as f64 / (1024.0 * 1024.0),
            delivered as f64 / (1024.0 * 1024.0),
            steady_cache_max_alloc as f64 / (1024.0 * 1024.0),
        );

        // 4. Review 492 #3097: fresh default 64 MiB `Memory::default()` (where `take_spare_buf`
        // returns `None`) over the prewarmed `PartCache`, both single-part loop and single
        // multi-part `Fetcher::read` + `read_local_cached`, must stay within <= ~2 MiB/MiB.
        for mode in ["default-single", "default-multipart", "default-local-multipart"] {
            let fresh_mem = Arc::new(Memory::default());
            let _fresh_hold = fresh_mem.keys().hold(ring.clone());
            let fresh_fetcher =
                Fetcher::new(bucket.clone(), Budget::new(limits), fresh_mem, Some(cache.clone()));
            // Warm up part 0 so the tail is loaded from PartCache into fresh_mem.tails.
            rt.block_on(async {
                let got = fresh_fetcher.read(ext, loc, 0, PART, Priority::Demand).await.unwrap();
                assert_eq!(got, expected[..PART as usize]);
            });
            let gets_before = bucket.stats().requests(Request::GetRange);
            let crc_before = extent_frame::crc_checks();
            let start_off = (WARMUP as u64) * PART;
            let ((), alloc_fresh) = measure_allocs(|| {
                rt.block_on(async {
                    match mode {
                        "default-single" => {
                            for p in WARMUP..(WARMUP + PARTS) {
                                let off = (p as u64) * PART;
                                let got = fresh_fetcher
                                    .read(ext, loc, off, PART, Priority::Demand)
                                    .await
                                    .unwrap();
                                assert_eq!(
                                    got,
                                    expected[off as usize..off as usize + PART as usize]
                                );
                            }
                        }
                        "default-multipart" => {
                            let got = fresh_fetcher
                                .read(ext, loc, start_off, delivered, Priority::Demand)
                                .await
                                .unwrap();
                            assert_eq!(
                                got,
                                expected[start_off as usize..(start_off + delivered) as usize]
                            );
                        }
                        "default-local-multipart" => {
                            let got = fresh_fetcher
                                .read_local_cached(ext, loc, start_off, delivered)
                                .await
                                .unwrap()
                                .expect("all parts must remain locally cached");
                            assert_eq!(
                                got,
                                expected[start_off as usize..(start_off + delivered) as usize]
                            );
                        }
                        _ => unreachable!(),
                    }
                });
            });
            let crc_fresh = extent_frame::crc_checks() - crc_before;
            let gets_fresh = bucket.stats().requests(Request::GetRange) - gets_before;
            assert_eq!(gets_fresh, 0, "{label} {mode} must make 0 bucket GETs");
            assert_eq!(
                crc_fresh, PARTS as u64,
                "{label} {mode} must run CRC32 exactly once per part, got {crc_fresh}"
            );
            assert!(
                alloc_fresh <= default_mem_max_alloc,
                "{label} {mode} allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
                alloc_fresh as f64 / (1024.0 * 1024.0),
                delivered as f64 / (1024.0 * 1024.0),
                default_mem_max_alloc as f64 / (1024.0 * 1024.0),
            );
        }

        // 4b. Board 15886 (review 493 #3099): cold bucket reads with fresh default 64 MiB
        // `Memory::default()` (where `take_spare_buf` returns `None`) and an empty `PartCache`.
        // Warm only part 0, then read 8 distinct 1 MiB parts directly from the bucket via the
        // zero-copy `read_chunks` / `read_into` paths: total heap allocations must stay within
        // `delivered + stored_total + delivered / 8` (<= ~13 MiB for 50%-compressed Zstd, well
        // below the 17 MiB default-memory ceiling) and run CRC32 exactly once per part.
        for mode in [
            "cold-default-single-chunks",
            "cold-default-multipart-chunks",
            "cold-default-ahead-chunks",
            "cold-default-read-into",
        ] {
            let cold_dir = tempfile::tempdir().unwrap();
            let cold_cache = Arc::new(Cache::open(cold_dir.path(), 64 * PART).unwrap());
            let cold_parts = PartMemory::new(bucket_cell::fetch::RECENT);
            let cold_mem = Memory::with_parts(cold_parts.clone());
            let _cold_hold = cold_mem.keys().hold(ring.clone());
            let cold_fetcher = Fetcher::new(
                bucket.clone(),
                Budget::new(limits),
                cold_mem.clone(),
                Some(cold_cache.clone()),
            );
            // Warm only part 0 so the object tail is cached; parts WARMUP..(WARMUP + PARTS)
            // remain absent from both `PartMemory` and `PartCache`.
            rt.block_on(async {
                let got =
                    cold_fetcher.read_chunks(ext, loc, 0, PART, Priority::Demand).await.unwrap();
                assert_eq!(got, &expected[..PART as usize]);
            });
            let mut reusable = vec![0u8; PART as usize];
            let gets_before = bucket.stats().requests(Request::GetRange);
            let crc_before = extent_frame::crc_checks();
            let start_off = (WARMUP as u64) * PART;
            let ((), alloc_cold) = measure_allocs(|| {
                rt.block_on(async {
                    match mode {
                        "cold-default-single-chunks" => {
                            for p in WARMUP..(WARMUP + PARTS) {
                                let off = (p as u64) * PART;
                                let got = cold_fetcher
                                    .read_chunks(ext, loc, off, PART, Priority::Demand)
                                    .await
                                    .unwrap();
                                assert_eq!(
                                    got,
                                    &expected[off as usize..off as usize + PART as usize]
                                );
                            }
                        }
                        "cold-default-multipart-chunks" => {
                            let got = cold_fetcher
                                .read_chunks(ext, loc, start_off, delivered, Priority::Demand)
                                .await
                                .unwrap();
                            assert_eq!(
                                got,
                                &expected[start_off as usize..(start_off + delivered) as usize]
                            );
                        }
                        "cold-default-ahead-chunks" => {
                            // Review 505 #3196: relocation reads use `Priority::Ahead` with
                            // `read_chunks` directly into aligned buffers (no intermediate Vec).
                            let got = cold_fetcher
                                .read_chunks(ext, loc, start_off, delivered, Priority::Ahead)
                                .await
                                .unwrap();
                            assert_eq!(
                                got,
                                &expected[start_off as usize..(start_off + delivered) as usize]
                            );
                        }
                        "cold-default-read-into" => {
                            for p in WARMUP..(WARMUP + PARTS) {
                                let off = (p as u64) * PART;
                                let n = cold_fetcher
                                    .read_into(ext, loc, off, PART, Priority::Demand, &mut reusable)
                                    .await
                                    .unwrap();
                                assert_eq!(n, PART as usize);
                                assert_eq!(
                                    &reusable[..n],
                                    &expected[off as usize..off as usize + PART as usize]
                                );
                            }
                        }
                        _ => unreachable!(),
                    }
                });
            });
            let crc_cold = extent_frame::crc_checks() - crc_before;
            let gets_cold = bucket.stats().requests(Request::GetRange) - gets_before;
            assert_eq!(
                gets_cold, PARTS as u64,
                "{label} {mode} must fetch all {PARTS} cold parts from bucket, got {gets_cold}"
            );
            assert_eq!(
                crc_cold, PARTS as u64,
                "{label} {mode} must run CRC32 exactly once per part, got {crc_cold}"
            );
            assert!(
                alloc_cold <= bucket_max_alloc,
                "{label} {mode} allocated {:.2} MiB for {:.2} MiB delivered (budget {:.2} MiB)",
                alloc_cold as f64 / (1024.0 * 1024.0),
                delivered as f64 / (1024.0 * 1024.0),
                bucket_max_alloc as f64 / (1024.0 * 1024.0),
            );
            assert!(
                alloc_cold <= default_mem_max_alloc,
                "{label} {mode} allocated {:.2} MiB for {:.2} MiB delivered (default-memory ceiling {:.2} MiB)",
                alloc_cold as f64 / (1024.0 * 1024.0),
                delivered as f64 / (1024.0 * 1024.0),
                default_mem_max_alloc as f64 / (1024.0 * 1024.0),
            );

            // Re-reading the same 8 parts now resident in `PartMemory` via `read_chunks` must
            // incur 0 bucket GETs, 0 CRC checks, and virtually zero heap allocation (no 1 MiB
            // output buffer copies).
            let gets_before = bucket.stats().requests(Request::GetRange);
            let crc_before = extent_frame::crc_checks();
            let ((), alloc_hot) = measure_allocs(|| {
                rt.block_on(async {
                    let got = cold_fetcher
                        .read_chunks(ext, loc, start_off, delivered, Priority::Demand)
                        .await
                        .unwrap();
                    assert_eq!(
                        got,
                        &expected[start_off as usize..(start_off + delivered) as usize]
                    );
                });
            });
            assert_eq!(
                bucket.stats().requests(Request::GetRange) - gets_before,
                0,
                "{label} {mode} hot PartMemory read_chunks must make 0 bucket GETs"
            );
            assert_eq!(
                extent_frame::crc_checks() - crc_before,
                0,
                "{label} {mode} hot PartMemory read_chunks must run 0 CRC checks"
            );
            assert!(
                alloc_hot < 64 * 1024,
                "{label} {mode} hot PartMemory read_chunks allocated {} bytes (expected < 64 KiB)",
                alloc_hot
            );

            // Review 506 #3201: partial `read_into` (4 KiB from a resident 1 MiB part) must copy
            // straight into the caller's destination buffer without allocating a temporary 4 KiB
            // small-slice buffer.
            if mode == "cold-default-read-into" {
                let mut small_dst = [0u8; 4096];
                let ((), alloc_partial_into) = measure_allocs(|| {
                    rt.block_on(async {
                        let n = cold_fetcher
                            .read_into(ext, loc, start_off, 4096, Priority::Demand, &mut small_dst)
                            .await
                            .unwrap();
                        assert_eq!(n, 4096);
                        assert_eq!(
                            &small_dst[..],
                            &expected[start_off as usize..start_off as usize + 4096]
                        );
                    });
                });
                assert!(
                    alloc_partial_into < 4096,
                    "{label} hot 4 KiB read_into allocated {alloc_partial_into} bytes (expected < 4 KiB)"
                );
            }

            // Review 505 #3194: holding full-part `ReadChunks` across `evict_to(0)` must keep
            // `PartMemory::bytes()` charging the live backing buffers until the handles drop,
            // while holding 4 KiB subrange `ReadChunks` from all 8 parts must copy only the small
            // 4 KiB slices (32 KiB total, never pinning 8 MiB of backing parts after eviction).
            if mode == "cold-default-multipart-chunks" {
                let held_full = rt.block_on(async {
                    cold_fetcher
                        .read_chunks(ext, loc, start_off, delivered, Priority::Demand)
                        .await
                        .unwrap()
                });
                let after_evict = cold_parts.evict_to(0);
                assert_eq!(
                    after_evict, delivered,
                    "{label} full-part ReadChunks must remain charged in PartMemory after evict_to(0)"
                );
                assert_eq!(cold_mem.recent_bytes(), delivered);
                drop(held_full);
                assert_eq!(
                    cold_mem.recent_bytes(),
                    0,
                    "{label} dropping last full-part ReadChunks must release PartMemory charge"
                );

                let held_small: Vec<_> = rt.block_on(async {
                    let mut out = Vec::with_capacity(PARTS);
                    for p in WARMUP..(WARMUP + PARTS) {
                        let off = (p as u64) * PART;
                        let got = cold_fetcher
                            .read_chunks(ext, loc, off, 4096, Priority::Demand)
                            .await
                            .unwrap();
                        assert_eq!(got, &expected[off as usize..off as usize + 4096]);
                        out.push(got);
                    }
                    out
                });
                let small_expected = (PARTS as u64) * 4096;
                assert_eq!(
                    cold_parts.evict_to(0),
                    small_expected,
                    "{label} small 4 KiB ReadChunks must pin only their 4 KiB copies after evict_to(0), not full 1 MiB parts"
                );
                drop(held_small);
                assert_eq!(cold_mem.recent_bytes(), 0);

                // Review 506 #3199: taking a small 4 KiB `ReadChunks` slice on a full 2-part
                // `PartMemory` hit must trim an unpinned resident part so `bytes()` stays within
                // the cache limit rather than exceeding 2 MiB while entries remain evictable.
                let two_parts = PartMemory::new(2 * PART);
                let two_mem = Memory::with_parts(two_parts.clone());
                let _two_hold = two_mem.keys().hold(ring.clone());
                let two_fetcher = Fetcher::new(
                    bucket.clone(),
                    Budget::new(limits),
                    two_mem.clone(),
                    Some(cold_cache.clone()),
                );
                rt.block_on(async {
                    let _ = two_fetcher
                        .read_chunks(ext, loc, 0, 2 * PART, Priority::Demand)
                        .await
                        .unwrap();
                    assert_eq!(two_parts.bytes(), 2 * PART);
                    let small = two_fetcher
                        .read_chunks(ext, loc, PART, 4096, Priority::Demand)
                        .await
                        .unwrap();
                    assert_eq!(small, &expected[PART as usize..PART as usize + 4096]);
                    assert!(
                        two_parts.bytes() <= 2 * PART,
                        "{label} small-slice hit exceeded 2-part limit: {}",
                        two_parts.bytes()
                    );
                    assert_eq!(two_parts.bytes(), PART + 4096);
                    drop(small);
                    assert_eq!(two_parts.bytes(), PART);
                });

                // Review 506 #3198: `put_local` on a zero-byte `PartMemory` must still attach a
                // `PartLease` to the returned handle so `bytes()` charges the live buffer until
                // the caller drops it.
                let zero_parts = PartMemory::new(0);
                let held_local = zero_parts.put_local(
                    1,
                    0,
                    bucket_cell::fetch::PartBytes::from_box(
                        vec![7u8; PART as usize].into_boxed_slice(),
                    ),
                );
                assert_eq!(zero_parts.bytes(), PART);
                assert!(zero_parts.peak() >= PART);
                drop(held_local);
                assert_eq!(zero_parts.bytes(), 0);
            }
        }
    }

    // 5. Review 492 #3098: unaligned 1 MiB direct-I/O bounce buffers (`1 MiB + DIRECT_BLOCK`)
    // must be retained in the thread-local spare and incur 0 allocations on repeated calls.
    let unaligned_bounce_len = (PART + bucket_cell::direct::DIRECT_BLOCK) as usize;
    drop(bucket_cell::direct::Buffer::new(unaligned_bounce_len));
    let ((), alloc_bounce) = measure_allocs(|| {
        for _ in 0..PARTS {
            let mut buf = bucket_cell::direct::Buffer::new(unaligned_bounce_len);
            buf.bytes_mut()[0] = 1;
            drop(buf);
        }
    });
    assert_eq!(
        alloc_bounce, 0,
        "1 MiB + DIRECT_BLOCK bounce buffer must be reused from SPARE without reallocating"
    );
}
