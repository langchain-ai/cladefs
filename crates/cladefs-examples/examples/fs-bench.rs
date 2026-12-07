// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Filesystem & storage-subsystem benchmark baseline for evaluating async filesystem backends
//! (e.g., naive `tokio::fs` vs zero-copy `host_fs` / `block_in_place` / `io_uring`).
//!
//! Measures throughput (`ops/s`), per-request wall latency (`mean`, `p50`, `p99`), CPU time
//! (`getrusage`), and process-wide heap allocations (`allocs/op`, `bytes/op`, `peak KiB`) across
//! both raw `host_fs` operations (buffered and `O_DIRECT`) and previously unbenchmarked
//! `host_fs`-heavy subsystems (`part-cache`, `ephemeral-host`, `cas-store`, plus `local-cell` with
//! allocation accounting).
//!
//! Usage:
//! ```sh
//! fs-bench [CASE...]
//! ```
//!
//! Cases: `raw-io`, `raw-meta`, `part-cache`, `ephemeral-host`, `local-cell`, `cas-store`
//! (default: all). `CLADEFS_BENCH_DIR` overrides the directory used for benchmark files.

use bucket_cell::cache::Cache;
use bucket_cell::direct;
use bucket_cell::layout::{CellId, Origin};
use bucket_cell::object::Tail;
use cladefs::ephemeral_host::{self, Entry};
use cladefs::testing::heap::{self, Bounded};
use extent_frame::Packer;
use extent_keys::{KeyId, Secret};
use host_fs::FileExt as _;
use local_cell::{Description, HostDir, LocalCell, Options};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use storage_device::ExtentId;

#[global_allocator]
static ALLOCATOR: Bounded = Bounded;

const BLOCK: usize = 4096;
const CONCURRENCY: usize = 16;

/// 4 KiB-aligned page buffer for `O_DIRECT` raw I/O benchmarks.
#[repr(C, align(4096))]
#[derive(Clone)]
struct AlignedPage([u8; BLOCK]);

struct AlignedBuf(Vec<AlignedPage>);

impl AlignedBuf {
    fn zeroed(bytes: usize) -> Self {
        assert!(bytes.is_multiple_of(BLOCK));
        Self(vec![AlignedPage([0u8; BLOCK]); bytes / BLOCK])
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `AlignedPage` is `#[repr(C, align(4096))]` wrapping `[u8; BLOCK]` with no
        // padding, so `self.0.len() * BLOCK` contiguous initialized bytes begin at `as_ptr()`.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast::<u8>(), self.0.len() * BLOCK) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: same layout guarantees as `as_slice`, with exclusive `&mut self` access.
        unsafe {
            std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast::<u8>(), self.0.len() * BLOCK)
        }
    }
}

fn bench_dir() -> tempfile::TempDir {
    match std::env::var_os("CLADEFS_BENCH_DIR") {
        Some(dir) => tempfile::tempdir_in(dir).unwrap(),
        None => tempfile::tempdir().unwrap(),
    }
}

fn cpu_micros() -> f64 {
    // SAFETY: `getrusage` populates the provided `libc::rusage` struct.
    let usage = unsafe {
        let mut usage = std::mem::zeroed::<libc::rusage>();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let micros = |time: libc::timeval| time.tv_sec as f64 * 1e6 + time.tv_usec as f64;
    micros(usage.ru_utime) + micros(usage.ru_stime)
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn print_header() {
    println!(
        "| {:<32} | {:>6} | {:>10} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>10} | {:>9} |",
        "case",
        "ops",
        "ops/s",
        "mean µs",
        "p50 µs",
        "p99 µs",
        "cpu µs",
        "allocs/op",
        "bytes/op",
        "peak KiB",
    );
    println!(
        "|{:-<34}|{:-<8}|{:-<12}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<12}|{:-<11}|",
        "", "", "", "", "", "", "", "", "", ""
    );
}

fn report(
    name: &str,
    ops: usize,
    total_wall: Duration,
    latencies: &mut [Duration],
    cpu_us: f64,
    alloc: heap::Stats,
) {
    let count = ops.max(1) as f64;
    let ops_per_sec = if total_wall.is_zero() { 0.0 } else { count / total_wall.as_secs_f64() };
    let (mean_us, p50_us, p99_us) = if latencies.is_empty() {
        let wall_us = total_wall.as_secs_f64() * 1e6 / count;
        (wall_us, wall_us, wall_us)
    } else {
        let sum_us: f64 = latencies.iter().map(|d| d.as_secs_f64() * 1e6).sum();
        let mean = sum_us / latencies.len() as f64;
        latencies.sort_unstable();
        let at = |q: f64| {
            let idx = ((latencies.len() - 1) as f64 * q) as usize;
            latencies[idx].as_secs_f64() * 1e6
        };
        (mean, at(0.50), at(0.99))
    };
    println!(
        "| {name:<32} | {ops:>6} | {ops_per_sec:>10.0} | {mean_us:>9.1} | {p50_us:>9.1} | {p99_us:>9.1} | {:>9.1} | {:>9.2} | {:>10.1} | {:>9.1} |",
        cpu_us / count,
        alloc.allocations as f64 / count,
        alloc.bytes as f64 / count,
        alloc.peak_delta as f64 / 1024.0,
    );
}

/// Raw `host_fs::File` buffered and `O_DIRECT` read_at / write_at / sync_data on Tokio.
async fn bench_raw_io() {
    let dir = bench_dir();
    let file_size: u64 = 64 << 20;
    let path = dir.path().join("io-buf.bin");
    let file = Arc::new(
        local_cell::upload::blocking(|| {
            let f = host_fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)?;
            f.set_len(file_size)?;
            // Pre-populate so reads hit allocated blocks rather than holes.
            let chunk = pattern(1, 1 << 20);
            for i in 0..(file_size >> 20) {
                f.write_all_at(&chunk, i << 20)?;
            }
            f.sync_all()?;
            std::io::Result::Ok(f)
        })
        .unwrap(),
    );

    // Single-threaded strided/random buffered read_at / write_at for 4 KiB, 64 KiB, 1 MiB.
    for &(label, size, ops) in
        &[("4k", 4096usize, 4000usize), ("64k", 65536, 1000), ("1m", 1 << 20, 200)]
    {
        let slots = (file_size / size as u64) as usize;
        let payload = pattern(size as u64, size);
        let mut buf = vec![0u8; size];

        // Buffered random read
        let case_name = format!("raw-io/read-{label}-rand-buf");
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let off = ((i.wrapping_mul(2654435761) % slots) * size) as u64;
            let op_start = Instant::now();
            local_cell::upload::blocking(|| file.read_exact_at(&mut buf, off)).unwrap();
            lats.push(op_start.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report(&case_name, ops, wall, &mut lats, cpu, alloc);

        // Buffered random write
        let case_name = format!("raw-io/write-{label}-rand-buf");
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let off = ((i.wrapping_mul(2654435761) % slots) * size) as u64;
            let op_start = Instant::now();
            local_cell::upload::blocking(|| file.write_all_at(&payload, off)).unwrap();
            lats.push(op_start.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report(&case_name, ops, wall, &mut lats, cpu, alloc);
    }

    // 16-task concurrent 4 KiB random buffered reads (exposes blocking-pool contention & allocation).
    {
        let per_task = 250usize;
        let total_ops = per_task * CONCURRENCY;
        let slots = (file_size / BLOCK as u64) as usize;
        let task_buffers: Vec<(Vec<u8>, Vec<Duration>)> =
            (0..CONCURRENCY).map(|_| (vec![0u8; BLOCK], Vec::with_capacity(per_task))).collect();
        let mut handles = Vec::with_capacity(CONCURRENCY);
        let mut per_task_lats = Vec::with_capacity(CONCURRENCY);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (task_id, (mut buf, mut lats)) in task_buffers.into_iter().enumerate() {
            let f = Arc::clone(&file);
            handles.push(tokio::spawn(async move {
                for i in 0..per_task {
                    let off =
                        (((i + task_id * 997).wrapping_mul(2654435761) % slots) * BLOCK) as u64;
                    let s = Instant::now();
                    local_cell::upload::blocking(|| f.read_exact_at(&mut buf, off)).unwrap();
                    lats.push(s.elapsed());
                }
                lats
            }));
        }
        for h in handles {
            per_task_lats.push(h.await.unwrap());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        let mut all_lats = Vec::with_capacity(total_ops);
        for lats in per_task_lats {
            all_lats.extend(lats);
        }
        report("raw-io/read-4k-rand-buf-16t", total_ops, wall, &mut all_lats, cpu, alloc);
    }

    // Direct I/O (`O_DIRECT` / `F_NOCACHE`) random read_at / write_at, matching `HostDir`.
    {
        let direct_path = dir.path().join("io-direct.bin");
        let direct_file = local_cell::upload::blocking(|| {
            let f = host_fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&direct_path)?;
            f.set_len(file_size)?;
            let chunk = pattern(2, 1 << 20);
            for i in 0..(file_size >> 20) {
                f.write_all_at(&chunk, i << 20)?;
            }
            f.sync_all()?;
            direct::bypass(&f, &direct_path)?;
            std::io::Result::Ok(f)
        })
        .unwrap();

        for &(label, size, ops, measure_write) in
            &[("4k", 4096usize, 1000usize, true), ("64k", 65536, 500, false)]
        {
            let slots = (file_size / size as u64) as usize;
            let mut buf = AlignedBuf::zeroed(size);

            let case_name = format!("raw-io/read-{label}-rand-direct");
            let mut lats = Vec::with_capacity(ops);
            let snap = heap::Snapshot::start();
            let cpu0 = cpu_micros();
            let t0 = Instant::now();
            for i in 0..ops {
                let off = ((i.wrapping_mul(2654435761) % slots) * size) as u64;
                let op_start = Instant::now();
                local_cell::upload::blocking(|| direct_file.read_exact_at(buf.as_mut_slice(), off))
                    .unwrap();
                lats.push(op_start.elapsed());
            }
            let wall = t0.elapsed();
            let cpu = cpu_micros() - cpu0;
            let alloc = snap.elapsed();
            report(&case_name, ops, wall, &mut lats, cpu, alloc);

            if measure_write {
                let write_ops = 500usize;
                let mut payload = AlignedBuf::zeroed(size);
                payload.as_mut_slice().copy_from_slice(&pattern(3, size));
                let case_name = format!("raw-io/write-{label}-rand-direct");
                let mut lats = Vec::with_capacity(write_ops);
                let snap = heap::Snapshot::start();
                let cpu0 = cpu_micros();
                let t0 = Instant::now();
                for i in 0..write_ops {
                    let off = ((i.wrapping_mul(2654435761) % slots) * size) as u64;
                    let op_start = Instant::now();
                    local_cell::upload::blocking(|| {
                        direct_file.write_all_at(payload.as_slice(), off)
                    })
                    .unwrap();
                    lats.push(op_start.elapsed());
                }
                let wall = t0.elapsed();
                let cpu = cpu_micros() - cpu0;
                let alloc = snap.elapsed();
                report(&case_name, write_ops, wall, &mut lats, cpu, alloc);
            }
        }
    }

    // Write + sync_data loop (small journal-style durable buffered append).
    // Flush dirty pages left by earlier buffered write rows so the first timed sync only flushes
    // this loop's 4 KiB write.
    {
        local_cell::upload::blocking(|| file.sync_all()).unwrap();
        let ops = 200usize;
        let payload = pattern(99, BLOCK);
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let off = ((i % 256) * BLOCK) as u64;
            let op_start = Instant::now();
            local_cell::upload::blocking(|| {
                file.write_all_at(&payload, off)?;
                file.sync_data()
            })
            .unwrap();
            lats.push(op_start.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("raw-io/write-4k+sync-buf", ops, wall, &mut lats, cpu, alloc);
    }
}

/// Raw `host_fs` metadata burst: exists/metadata, read_dir (64 files), atomic durable replace.
async fn bench_raw_meta() {
    let dir = bench_dir();
    let files_dir = dir.path().join("entries");
    local_cell::upload::blocking(|| {
        host_fs::create_dir(&files_dir)?;
        for i in 0..64 {
            host_fs::write(files_dir.join(format!("entry-{i:03}")), b"metadata-entry")?;
        }
        host_fs::sync_dir(&files_dir)
    })
    .unwrap();

    // stat / exists
    {
        let ops = 4000usize;
        let paths: Vec<PathBuf> =
            (0..64).map(|i| files_dir.join(format!("entry-{i:03}"))).collect();
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let p = &paths[i & 63];
            let s = Instant::now();
            assert!(local_cell::upload::blocking(|| host_fs::exists(p)).unwrap());
            lats.push(s.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("raw-meta/exists", ops, wall, &mut lats, cpu, alloc);
    }

    // read_dir (64 entries)
    {
        let ops = 1000usize;
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for _ in 0..ops {
            let s = Instant::now();
            let count = local_cell::upload::blocking(|| -> std::io::Result<usize> {
                let mut n = 0;
                for entry in host_fs::read_dir(&files_dir)? {
                    let _ = entry?.file_name();
                    n += 1;
                }
                Ok(n)
            })
            .unwrap();
            let elapsed = s.elapsed();
            assert_eq!(count, 64);
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("raw-meta/read-dir-64", ops, wall, &mut lats, cpu, alloc);
    }

    // Atomic durable replace (tmp write + sync_all + rename + sync_dir)
    {
        let ops = 150usize;
        let payload = pattern(7, 512);
        let tmp = dir.path().join("record.tmp");
        let dst = dir.path().join("record");
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for _ in 0..ops {
            let s = Instant::now();
            local_cell::upload::blocking(|| -> std::io::Result<()> {
                let mut f = host_fs::File::create(&tmp)?;
                f.write_all(&payload)?;
                f.sync_all()?;
                drop(f);
                host_fs::rename(&tmp, &dst)?;
                host_fs::sync_dir(dir.path())
            })
            .unwrap();
            lats.push(s.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("raw-meta/atomic-replace", ops, wall, &mut lats, cpu, alloc);
    }
}

/// `bucket_cell::cache::Cache` (52 `host_fs` sites): keep_part, part hit (seq & 16t), tail hit, eviction.
async fn bench_part_cache() {
    let dir = bench_dir();
    let cache =
        Arc::new(local_cell::upload::blocking(|| Cache::open(dir.path(), 512 << 20)).unwrap());

    let build_single_part = |key: &str, part_len: usize, seed: u64| -> (Tail, Vec<u8>) {
        let secret = Secret::random();
        let id = KeyId { cell: 1, generation: 1 };
        let mut packer = Packer::new((&secret, id));
        let raw = pattern(seed, part_len);
        let part = packer.push(&raw);
        let tail_bytes = packer.finish(b"bench-footer");
        (Tail::of(key, tail_bytes).unwrap(), part)
    };

    let build_multi_part = |key: &str, count: usize, seed: u64| -> (Tail, Vec<Vec<u8>>) {
        let secret = Secret::random();
        let id = KeyId { cell: 1, generation: 1 };
        let mut packer = Packer::new((&secret, id));
        let mut parts = Vec::with_capacity(count);
        for i in 0..count {
            let raw = pattern(seed + i as u64, extent_frame::PART as usize);
            parts.push(packer.push(&raw));
        }
        let tail_bytes = packer.finish(b"bench-footer");
        (Tail::of(key, tail_bytes).unwrap(), parts)
    };

    let ops_64k = 128usize;
    let objects_64k: Vec<(String, Tail, Vec<u8>)> = (0..ops_64k as u64)
        .map(|i| {
            let k = format!("0000000000000/0000000000001/s/{i:013x}");
            let (t, p) = build_single_part(&k, 64 << 10, 100 + i);
            (k, t, p)
        })
        .collect();
    for (k, t, _) in &objects_64k {
        local_cell::upload::blocking(|| cache.keep_tail(k, t)).unwrap();
    }

    // keep_part (64 KiB single-part objects)
    {
        let mut lats = Vec::with_capacity(ops_64k);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (k, _, part_bytes) in &objects_64k {
            let s = Instant::now();
            let kept =
                local_cell::upload::blocking(|| cache.keep_part_checked(k, 0, part_bytes)).unwrap();
            let elapsed = s.elapsed();
            assert!(kept, "part-cache/keep-64k {k} was not stored");
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/keep-64k", ops_64k, wall, &mut lats, cpu, alloc);
    }

    // part read hit (64 KiB, sequential)
    {
        let ops = 1000usize;
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let (k, _, part_bytes) = &objects_64k[i % ops_64k];
            let s = Instant::now();
            let got = local_cell::upload::blocking(|| cache.part(k, 0)).unwrap();
            let elapsed = s.elapsed();
            assert_eq!(got.as_deref().map(<[u8]>::len), Some(part_bytes.len()));
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/read-64k-seq", ops, wall, &mut lats, cpu, alloc);
    }

    // part read hit (64 KiB, 16-task concurrent)
    {
        let per_task = 64usize;
        let total_ops = per_task * CONCURRENCY;
        let keys_and_lens: Arc<Vec<(String, usize)>> =
            Arc::new(objects_64k.iter().map(|(k, _, p)| (k.clone(), p.len())).collect());
        let task_lats: Vec<Vec<Duration>> =
            (0..CONCURRENCY).map(|_| Vec::with_capacity(per_task)).collect();
        let mut handles = Vec::with_capacity(CONCURRENCY);
        let mut per_task_lats = Vec::with_capacity(CONCURRENCY);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (task_id, mut lats) in task_lats.into_iter().enumerate() {
            let c = Arc::clone(&cache);
            let kl = Arc::clone(&keys_and_lens);
            handles.push(tokio::spawn(async move {
                for i in 0..per_task {
                    let (k, expected_len) = &kl[(i + task_id * 17) % ops_64k];
                    let s = Instant::now();
                    let got = local_cell::upload::blocking(|| c.part(k, 0)).unwrap();
                    let elapsed = s.elapsed();
                    assert_eq!(got.as_deref().map(<[u8]>::len), Some(*expected_len));
                    lats.push(elapsed);
                }
                lats
            }));
        }
        for h in handles {
            per_task_lats.push(h.await.unwrap());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        let mut all_lats = Vec::with_capacity(total_ops);
        for lats in per_task_lats {
            all_lats.extend(lats);
        }
        report("part-cache/read-64k-16t", total_ops, wall, &mut all_lats, cpu, alloc);
    }

    // keep_part + part hit (1 MiB multi-part object)
    {
        let key_1m = "0000000000000/0000000000001/s/0000000010000";
        let ops = 32usize;
        let (tail_1m, parts_1m) = build_multi_part(key_1m, ops, 500);
        local_cell::upload::blocking(|| cache.keep_tail(key_1m, &tail_1m)).unwrap();

        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (i, part_bytes) in parts_1m.iter().enumerate() {
            let s = Instant::now();
            let kept = local_cell::upload::blocking(|| {
                cache.keep_part_checked(key_1m, i as u64, part_bytes)
            })
            .unwrap();
            let elapsed = s.elapsed();
            assert!(kept, "part-cache/keep-1m part {i} was not stored");
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/keep-1m", ops, wall, &mut lats, cpu, alloc);

        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (i, part_bytes) in parts_1m.iter().enumerate() {
            let s = Instant::now();
            let got = local_cell::upload::blocking(|| cache.part(key_1m, i as u64)).unwrap();
            let elapsed = s.elapsed();
            assert_eq!(got.as_deref().map(<[u8]>::len), Some(part_bytes.len()));
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/read-1m-seq", ops, wall, &mut lats, cpu, alloc);
    }

    // tail read
    {
        let ops = 1000usize;
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let (k, _, _) = &objects_64k[i % ops_64k];
            let s = Instant::now();
            let got = local_cell::upload::blocking(|| cache.tail(k)).unwrap();
            let elapsed = s.elapsed();
            assert!(got.is_some());
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/tail-read", ops, wall, &mut lats, cpu, alloc);
    }

    // eviction churn (tight 4 MiB cap while inserting 128 x 64 KiB single-part objects = ~8 MiB)
    {
        let evict_dir = bench_dir();
        let tight =
            local_cell::upload::blocking(|| Cache::open(evict_dir.path(), 4 << 20)).unwrap();
        let mut lats = Vec::with_capacity(ops_64k);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for (k, t, part_bytes) in &objects_64k {
            let s = Instant::now();
            let kept = local_cell::upload::blocking(|| {
                tight.keep_tail(k, t)?;
                tight.keep_part_checked(k, 0, part_bytes)
            })
            .unwrap();
            let elapsed = s.elapsed();
            assert!(kept, "part-cache/evict-64k {k} was not stored");
            lats.push(elapsed);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("part-cache/evict-64k", ops_64k, wall, &mut lats, cpu, alloc);
    }
}

/// `cladefs::ephemeral_host::Host` (33 `host_fs` sites): note -> accept -> entries -> release -> forget.
async fn bench_ephemeral_host() {
    let dir = bench_dir();
    let host_ctx = cladefs::Host::new();
    let eph =
        local_cell::upload::blocking(|| ephemeral_host::open_on(&host_ctx, dir.path())).unwrap();

    let ops = 80usize;
    let cases: Vec<(Entry, u64)> = (0..ops as u64)
        .map(|i| {
            let child = CellId { tenant: 1, id: 1000 + i };
            let entry = Entry {
                child,
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                path: dir.path().join(format!("cells/{i}")),
                bucket: "memory:///bench".to_owned(),
                epoch: 0,
                migrating: None,
            };
            (entry, 10_000 + i)
        })
        .collect();

    let mut lats = Vec::with_capacity(ops);
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();
    for (entry, migration) in &cases {
        let child = entry.child;
        let migration = *migration;
        let s = Instant::now();
        let listed_non_empty = local_cell::upload::blocking(|| -> anyhow::Result<bool> {
            eph.note(entry)?;
            eph.accept(migration, child)?;
            let listed = eph.entries()?;
            eph.release(migration)?;
            eph.forget(child)?;
            Ok(!listed.is_empty())
        })
        .unwrap();
        let elapsed = s.elapsed();
        assert!(listed_non_empty);
        lats.push(elapsed);
    }
    let wall = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report("ephemeral-host/lifecycle", ops, wall, &mut lats, cpu, alloc);
}

/// `LocalCell<HostDir>`: write + commit_ordered, flush, and read with wall/CPU/alloc accounting.
async fn bench_local_cell() {
    let dir = bench_dir();
    let cell_id = CellId { tenant: 0, id: 1 };
    let desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: cell_id };
    let cell = local_cell::upload::blocking(|| {
        LocalCell::create(HostDir::new(dir.path()).unwrap(), desc, Options::default())
    })
    .unwrap();

    // 4 KiB write + commit_ordered
    {
        let ops = 500usize;
        let payload = pattern(21, BLOCK);
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 1..=ops as u64 {
            let s = Instant::now();
            cell.write(ExtentId::new(cell_id.id, i), 0, &payload).await.unwrap();
            cell.commit_ordered(None).await.unwrap();
            lats.push(s.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("local-cell/write-4k+ordered", ops, wall, &mut lats, cpu, alloc);
        cell.flush().await.unwrap();
    }

    // 4 KiB write + commit (durable flush)
    {
        let ops = 100usize;
        let payload = pattern(22, BLOCK);
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 1..=ops as u64 {
            let s = Instant::now();
            cell.write(ExtentId::new(cell_id.id, 10_000 + i), 0, &payload).await.unwrap();
            cell.commit(None).await.unwrap();
            lats.push(s.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("local-cell/write-4k+durable", ops, wall, &mut lats, cpu, alloc);
    }

    // 4 KiB sealed read
    {
        let ops = 2000usize;
        let mut buf = vec![0u8; BLOCK];
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops as u64 {
            let ext = ExtentId::new(cell_id.id, 1 + (i % 500));
            let s = Instant::now();
            local_cell::upload::blocking(|| cell.read(ext, 0, &mut buf)).unwrap();
            lats.push(s.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report("local-cell/read-4k", ops, wall, &mut lats, cpu, alloc);
    }

    cell.close().await.unwrap();
}

/// In-process `cladefsd` CAS (`cas::store`, 29 `host_fs` sites): BatchPutBlobs + Flush + BatchGetBlobs.
#[cfg(all(target_os = "linux", not(madsim)))]
async fn bench_cas_store() {
    use cladefs::cladefsd::Daemon;
    use cladefs::cladefsd::cas::proto::{
        BatchGetBlobsRequest, BatchPutBlobsRequest, Digest, FlushRequest, PutBlobRequest,
    };
    use cladefs::config::{Config, DiskEntryConfig, PlacementSpec};
    use cladefs::testing::Cas;

    let dir = bench_dir();
    let disk = dir.path().join("disk0");
    let key_path = dir.path().join("master.key");
    local_cell::upload::blocking(|| {
        host_fs::create_dir_all(&disk)?;
        host_fs::write(&key_path, [0x42u8; 32])
    })
    .unwrap();
    let control = dir.path().join("control.sock");

    let mut cfg = Config::default();
    cfg.daemon.control_socket = Some(control.clone());
    cfg.daemon.token = Some(1);
    cfg.bucket.url = Some("memory:///cas-bench".to_owned());
    cfg.kms.master_key_file = Some(key_path);
    cfg.memory.bytes = Some(cladefs::config::ByteSize(512 << 20));
    cfg.disks.push(DiskEntryConfig {
        id: Some("disk0".to_owned()),
        path: disk,
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: PlacementSpec::ReadWrite,
    });
    cfg.cas.enabled = true;
    cfg.cas.flush_ms = Some(3_600_000);
    cfg.cas.manifest_secs = Some(60);

    let daemon = Daemon::with_host(cladefs::Host::new());
    daemon.boot_embedded(cfg).await.unwrap();

    // Connect from a blocking thread because `testing::Cas` owns a current-thread runtime.
    let cas = tokio::task::spawn_blocking(move || Cas::connect(&control).unwrap()).await.unwrap();
    let cas = Arc::new(cas);

    for &(label, blob_size, batches, batch_len) in
        &[("4k", 4096usize, 50usize, 16usize), ("64k", 65536, 30, 8)]
    {
        let all_batches: Vec<Vec<(Digest, Vec<u8>)>> = (0..batches)
            .map(|b| {
                (0..batch_len)
                    .map(|j| {
                        let data = pattern(((b * batch_len + j + 1) * blob_size) as u64, blob_size);
                        let sha = cladefs::cladefsd::cas::sha256(&data).to_vec();
                        (Digest { sha256: sha, size: data.len() as u64 }, data)
                    })
                    .collect()
            })
            .collect();

        // BatchPutBlobs (pre-build requests outside the allocation snapshot)
        let put_name = format!("cas-store/put-{label}x{batch_len}");
        let put_reqs: Vec<BatchPutBlobsRequest> = all_batches
            .iter()
            .map(|batch| BatchPutBlobsRequest {
                blobs: batch
                    .iter()
                    .map(|(d, data)| PutBlobRequest {
                        digest: Some(d.clone()),
                        data: data.clone(),
                        offset: 0,
                    })
                    .collect(),
            })
            .collect();
        let c = Arc::clone(&cas);
        let (wall, mut lats, cpu_us, alloc) = tokio::task::spawn_blocking(move || {
            let mut lats = Vec::with_capacity(batches);
            let snap = heap::Snapshot::start();
            let cpu0 = cpu_micros();
            let t0 = Instant::now();
            for req in put_reqs {
                let s = Instant::now();
                let resp = c.call(async |client| client.batch_put_blobs(req).await).unwrap();
                let elapsed = s.elapsed();
                assert_eq!(resp.statuses.len(), batch_len, "cas-store put status count mismatch");
                for st in &resp.statuses {
                    assert_eq!(
                        st.code, 0,
                        "cas-store put failed: code={} msg={}",
                        st.code, st.message
                    );
                }
                lats.push(elapsed);
            }
            (t0.elapsed(), lats, cpu_micros() - cpu0, snap.elapsed())
        })
        .await
        .unwrap();
        report(&put_name, batches, wall, &mut lats, cpu_us, alloc);

        // Flush packs to disk + bucket
        let c = Arc::clone(&cas);
        tokio::task::spawn_blocking(move || {
            c.call(async |client| client.flush(FlushRequest {}).await).unwrap();
        })
        .await
        .unwrap();

        // BatchGetBlobs (pre-build requests and expected digests outside the snapshot)
        let get_name = format!("cas-store/get-{label}x{batch_len}");
        let get_reqs: Vec<(BatchGetBlobsRequest, Vec<Digest>)> = all_batches
            .iter()
            .map(|batch| {
                let digests: Vec<Digest> = batch.iter().map(|(d, _)| d.clone()).collect();
                (
                    BatchGetBlobsRequest { digests: digests.clone(), hint_peer: String::new() },
                    digests,
                )
            })
            .collect();
        let c = Arc::clone(&cas);
        let (wall, mut lats, cpu_us, alloc) = tokio::task::spawn_blocking(move || {
            let mut lats = Vec::with_capacity(batches);
            let snap = heap::Snapshot::start();
            let cpu0 = cpu_micros();
            let t0 = Instant::now();
            for (req, expected) in get_reqs {
                let s = Instant::now();
                let resp = c.call(async |client| client.batch_get_blobs(req).await).unwrap();
                let elapsed = s.elapsed();
                assert_eq!(resp.blobs.len(), expected.len(), "cas-store get blob count mismatch");
                for (blob, want) in resp.blobs.iter().zip(&expected) {
                    let st = blob.status.as_ref().expect("cas-store get missing BlobStatus");
                    assert_eq!(
                        st.code, 0,
                        "cas-store get failed: code={} msg={}",
                        st.code, st.message
                    );
                    assert_eq!(st.digest.as_ref(), Some(want), "cas-store get digest mismatch");
                    assert_eq!(
                        blob.data.len() as u64,
                        want.size,
                        "cas-store get payload length mismatch"
                    );
                }
                lats.push(elapsed);
            }
            (t0.elapsed(), lats, cpu_micros() - cpu0, snap.elapsed())
        })
        .await
        .unwrap();
        report(&get_name, batches, wall, &mut lats, cpu_us, alloc);
    }

    daemon.stop_serving().await;
    tokio::task::spawn_blocking(move || {
        drop(cas);
        drop(daemon);
    })
    .await
    .unwrap();
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
async fn bench_cas_store() {}

fn main() {
    let selected: Vec<String> = std::env::args().skip(1).collect();
    let run_case = |name: &str| selected.is_empty() || selected.iter().any(|s| s == name);

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    print_header();
    runtime.block_on(async {
        if run_case("raw-io") {
            bench_raw_io().await;
        }
        if run_case("raw-meta") {
            bench_raw_meta().await;
        }
        if run_case("part-cache") {
            bench_part_cache().await;
        }
        if run_case("ephemeral-host") {
            bench_ephemeral_host().await;
        }
        if run_case("local-cell") {
            bench_local_cell().await;
        }
        if run_case("cas-store") {
            bench_cas_store().await;
        }
    });
}
