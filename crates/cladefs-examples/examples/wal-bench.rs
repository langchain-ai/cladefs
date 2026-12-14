// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mandatory POSIX WAL write-path microbenchmark and phase profiler.
//!
//! Measures single-cell and multi-cell `Commit::Ordered` (`Fsync::Wal`) latency (`mean`, `p50`,
//! `p99`, `max`), throughput (`ops/s`), CPU time (`getrusage`), heap allocations (`allocs/op`,
//! `bytes/op`, `peak KiB` via `Bounded`), phase breakdown (`write`, `local_commit`,
//! `make_wal_durable`), raw `PosixWal::append_commits` floor, and burst-after-idle latency under
//! simulated 20 ms object-store RTT.
//!
//! Usage:
//! ```sh
//! wal-bench [CASE...]
//! ```
//!
//! Cases: `local-only`, `raw-wal`, `cell-wal`, `multi-cell`, `multi-wal`, `burst-idle` (default: all).
//! `CLADEFS_BENCH_DIR` overrides the directory used for benchmark files.
//! `CLADEFS_BENCH_DIRS` (colon-separated paths, e.g. `/mnt/nvme0:/mnt/nvme1`) specifies multiple
//! disk directories for the `multi-wal` comparison (defaults to 4 subdirs in `CLADEFS_BENCH_DIR`).

use bucket_cell::object_bucket::ObjectBucket;
use cladefs::testing::heap::{self, Bounded};
use extent_device::ExtentId;
use extent_keys::{KeyId, Secret};
use local_cell::posix_wal::{PosixWal, WalAppendItem, WalCommitPayload, WalOptions};
use local_cell::{Description, HeldParts, HostDir, LocalCell, Options};
use object_store::memory::InMemory;
use object_store::throttle::{ThrottleConfig, ThrottledStore};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOCATOR: Bounded = Bounded;

const BLOCK: usize = 4096;
const TENANT: u64 = 1;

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
        "| {:<28} | {:>5} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>8} | {:>8} | {:>10} | {:>8} |",
        "case",
        "ops",
        "ops/s",
        "mean µs",
        "p50 µs",
        "p99 µs",
        "max µs",
        "cpu µs",
        "alloc/op",
        "bytes/op",
        "peak KiB",
    );
    println!(
        "|{:-<30}|{:-<7}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|{:-<10}|{:-<10}|{:-<12}|{:-<10}|",
        "", "", "", "", "", "", "", "", "", "", ""
    );
}

fn report(
    name: &str,
    ops: usize,
    total_wall: Duration,
    latencies: &mut [Duration],
    cpu_us: f64,
    alloc: heap::Stats,
    phases: &[(&str, f64)],
) {
    let count = ops.max(1) as f64;
    let ops_per_sec = if total_wall.is_zero() { 0.0 } else { count / total_wall.as_secs_f64() };
    let (mean_us, p50_us, p99_us, max_us) = if latencies.is_empty() {
        let w = total_wall.as_secs_f64() * 1e6 / count;
        (w, w, w, w)
    } else {
        let sum_us: f64 = latencies.iter().map(|d| d.as_secs_f64() * 1e6).sum();
        let mean = sum_us / latencies.len() as f64;
        latencies.sort_unstable();
        let at = |q: f64| {
            let idx = ((latencies.len() - 1) as f64 * q) as usize;
            latencies[idx].as_secs_f64() * 1e6
        };
        (mean, at(0.50), at(0.99), latencies.last().unwrap().as_secs_f64() * 1e6)
    };
    println!(
        "| {name:<28} | {ops:>5} | {ops_per_sec:>9.0} | {mean_us:>9.1} | {p50_us:>9.1} | {p99_us:>9.1} | {max_us:>9.1} | {:>8.1} | {:>8.1} | {:>10.1} | {:>8.1} |",
        cpu_us / count,
        alloc.allocations as f64 / count,
        alloc.bytes as f64 / count,
        alloc.peak_delta as f64 / 1024.0,
    );
    if !phases.is_empty() {
        let total: f64 = phases.iter().map(|(_, us)| *us).sum();
        let parts: Vec<String> = phases
            .iter()
            .map(|(p, us)| {
                let pct = if total > 0.0 { us / total * 100.0 } else { 0.0 };
                format!("{p}={us:.1}µs ({pct:.1}%)")
            })
            .collect();
        println!("  phases[{name}]: {}", parts.join(", "));
    }
}

struct BenchEnv {
    bucket: Arc<bucket_cell::routed::RoutedBucket>,
    upload: local_cell::upload::Runtime,
    wal: Arc<PosixWal>,
    _dir: tempfile::TempDir,
}

impl BenchEnv {
    async fn new(put_rtt: Duration) -> Self {
        let dir = bench_dir();
        let mem = InMemory::new();
        let objects: Arc<dyn object_store::ObjectStore> = if put_rtt.is_zero() {
            Arc::new(mem)
        } else {
            Arc::new(ThrottledStore::new(
                mem,
                ThrottleConfig {
                    wait_put_per_call: put_rtt,
                    wait_get_per_call: put_rtt,
                    ..ThrottleConfig::default()
                },
            ))
        };
        let bucket = Arc::new(ObjectBucket::new(objects, "").unrouted());
        let local_kms = extent_keys::kms::LocalKms::open(dir.path().join("kms")).unwrap();
        local_kms.create(TENANT).unwrap();
        let keys = bucket_cell::keys::Host::new(
            bucket_cell::keys::CachingKms::new(Arc::new(local_kms)),
            bucket_cell::fetch::Memory::new().keys().clone(),
        );
        let uploads = bucket_cell::fetch::Budget::new(bucket_cell::fetch::Limits::UNBOUNDED);
        let upload = local_cell::upload::Runtime {
            handle: tokio::runtime::Handle::current(),
            uploads,
            keys,
        };
        let wal = PosixWal::open(
            dir.path().join("wal"),
            WalOptions { segment_bytes: 64 << 20, preallocate_segments: 2, max_bytes: None },
        )
        .await
        .unwrap();
        Self { bucket, upload, wal, _dir: dir }
    }

    async fn open_cell(
        &self,
        id: u64,
        interval: Duration,
    ) -> (Arc<LocalCell<HostDir>>, local_cell::upload::Uploader<HostDir>) {
        let cell_dir = self._dir.path().join(format!("cell-{id}"));
        std::fs::create_dir_all(&cell_dir).unwrap();
        let dir = HostDir::new(&cell_dir).unwrap();
        let cell = local_cell::CellId { tenant: TENANT, id };
        let description = Description { block_size: BLOCK as u32, capacity: 64 << 30, cell };
        let kind = bucket_cell::cell::Kind::Disk;
        LocalCell::make(&dir, description, Some("memory:///wal-bench"), Some(kind)).unwrap();
        bucket_cell::lifecycle::create(&*self.bucket, cell, id).await.unwrap();
        let recovering = LocalCell::recover_unmade(dir).unwrap();
        let uploading = local_cell::upload::Options {
            interval,
            ack_coalesce: if interval < Duration::from_secs(1) {
                Duration::ZERO
            } else {
                local_cell::upload::ACK_COALESCE
            },
            upload_closed: false,
            held: Some(HeldParts::new()),
            wal: Some(Arc::clone(&self.wal)),
            fsync: bucket_cell::layout::Fsync::Wal,
            ..Default::default()
        };
        let (local, uploader) = local_cell::upload::open(
            recovering,
            Options::default(),
            Arc::clone(&self.bucket),
            (id, uploading),
            &self.upload,
        )
        .await
        .unwrap();
        local.made().unwrap();
        (local, uploader)
    }
}

async fn bench_local_only() {
    let dir = bench_dir();
    let cell_id = local_cell::CellId { tenant: 0, id: 1 };
    let desc = Description { block_size: BLOCK as u32, capacity: 64 << 30, cell: cell_id };
    let cell =
        LocalCell::create(HostDir::new(dir.path()).unwrap(), desc, Options::default()).unwrap();

    let mut next_seq = 1u64;
    for &(label, size, ops) in &[("4k", 4096usize, 1000usize), ("64k", 65536, 400)] {
        let payload = pattern(size as u64, size);
        // Warmup
        for _ in 0..20u64 {
            let ext = ExtentId::new(cell_id.id, next_seq);
            next_seq += 1;
            cell.write(ext, 0, &payload).await.unwrap();
            cell.commit_ordered(None).await.unwrap();
        }
        let mut lats = Vec::with_capacity(ops);
        let mut write_us = 0.0f64;
        let mut commit_us = 0.0f64;
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for _ in 0..ops {
            let ext = ExtentId::new(cell_id.id, next_seq);
            next_seq += 1;
            let s0 = Instant::now();
            cell.write(ext, 0, &payload).await.unwrap();
            let s1 = Instant::now();
            cell.commit_ordered(None).await.unwrap();
            let s2 = Instant::now();
            write_us += (s1 - s0).as_secs_f64() * 1e6;
            commit_us += (s2 - s1).as_secs_f64() * 1e6;
            lats.push(s2 - s0);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        let n = ops as f64;
        report(
            &format!("local-ordered/{label}"),
            ops,
            wall,
            &mut lats,
            cpu,
            alloc,
            &[("write", write_us / n), ("local_commit", commit_us / n)],
        );
    }
}

async fn bench_raw_wal() {
    let dir = bench_dir();
    let wal = PosixWal::open(
        dir.path().join("wal"),
        WalOptions { segment_bytes: 64 << 20, preallocate_segments: 2, max_bytes: None },
    )
    .await
    .unwrap();
    let dek = Secret::from_bytes(&[0x42; 32]);
    let key_id = KeyId { cell: 1, generation: 1 };
    let cell = local_cell::CellId { tenant: TENANT, id: 1 };

    for &(label, size, ops) in &[("4k", 4096usize, 500usize), ("64k", 65536, 250)] {
        let data = pattern(size as u64, size);
        // Warmup
        for seq in 1..=10u64 {
            let payload = WalCommitPayload::Data {
                extents: vec![(ExtentId::new(1, seq), data.clone())],
                frees: Vec::new(),
                root: None,
                capacity: None,
                next_sequence: seq + 1,
            };
            let item = WalAppendItem {
                cell,
                head_epoch: 1,
                commit_seq: seq,
                dek: &dek,
                key_id,
                payload: &payload,
            };
            wal.append_commits(&[item]).await.unwrap();
        }
        let mut lats = Vec::with_capacity(ops);
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for i in 0..ops {
            let seq = 100 + i as u64;
            let payload = WalCommitPayload::Data {
                extents: vec![(ExtentId::new(1, seq), data.clone())],
                frees: Vec::new(),
                root: None,
                capacity: None,
                next_sequence: seq + 1,
            };
            let item = WalAppendItem {
                cell,
                head_epoch: 1,
                commit_seq: seq,
                dek: &dek,
                key_id,
                payload: &payload,
            };
            let s0 = Instant::now();
            wal.append_commits(&[item]).await.unwrap();
            lats.push(s0.elapsed());
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report(&format!("raw-wal/{label}"), ops, wall, &mut lats, cpu, alloc, &[]);
    }
    wal.close();
}

async fn bench_cell_wal() {
    let env = BenchEnv::new(Duration::ZERO).await;
    let (cell, uploader) = env.open_cell(1, Duration::from_secs(3600)).await;

    // Warmup including initial `ensure_attached` CAS.
    let warm = pattern(1, BLOCK);
    for seq in 1..=10u64 {
        cell.write(ExtentId::new(1, seq), 0, &warm).await.unwrap();
        cell.commit_ordered(None).await.unwrap();
        let epoch = cell.last_commit().unwrap();
        uploader.make_wal_durable(epoch).await.unwrap();
    }

    let mut next_seq = 100u64;
    for &(label, size, ops) in
        &[("4k", 4096usize, 500usize), ("64k", 65536, 250), ("256k", 262144, 100)]
    {
        let payload = pattern(size as u64, size);
        let mut lats = Vec::with_capacity(ops);
        let mut write_us = 0.0f64;
        let mut commit_us = 0.0f64;
        let mut wal_us = 0.0f64;
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        for _ in 0..ops {
            let ext = ExtentId::new(1, next_seq);
            next_seq += 1;
            let s0 = Instant::now();
            cell.write(ext, 0, &payload).await.unwrap();
            let s1 = Instant::now();
            cell.commit_ordered(None).await.unwrap();
            let s2 = Instant::now();
            let epoch = cell.last_commit().unwrap();
            uploader.make_wal_durable(epoch).await.unwrap();
            let s3 = Instant::now();
            write_us += (s1 - s0).as_secs_f64() * 1e6;
            commit_us += (s2 - s1).as_secs_f64() * 1e6;
            wal_us += (s3 - s2).as_secs_f64() * 1e6;
            lats.push(s3 - s0);
        }
        let wall = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        let n = ops as f64;
        report(
            &format!("cell-wal/{label}"),
            ops,
            wall,
            &mut lats,
            cpu,
            alloc,
            &[
                ("write", write_us / n),
                ("local_commit", commit_us / n),
                ("make_wal_durable", wal_us / n),
            ],
        );
    }
    uploader.close().await;
    env.wal.close();
}

async fn bench_multi_cell() {
    const CELLS: usize = 8;
    const OPS_PER_CELL: usize = 200;
    let env = BenchEnv::new(Duration::ZERO).await;
    let mut cells = Vec::with_capacity(CELLS);
    for id in 1..=(CELLS as u64) {
        let (cell, uploader) = env.open_cell(id, Duration::from_secs(3600)).await;
        // Warmup attach.
        cell.write(ExtentId::new(id, 1), 0, &pattern(id, BLOCK)).await.unwrap();
        cell.commit_ordered(None).await.unwrap();
        uploader.make_wal_durable(cell.last_commit().unwrap()).await.unwrap();
        cells.push((id, cell, Arc::new(uploader)));
    }

    let payload = Arc::new(pattern(99, BLOCK));
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(CELLS);
    for (id, cell, uploader) in &cells {
        let id = *id;
        let cell = Arc::clone(cell);
        let uploader = Arc::clone(uploader);
        let payload = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(OPS_PER_CELL);
            for i in 0..OPS_PER_CELL {
                let ext = ExtentId::new(id, 100 + i as u64);
                let s0 = Instant::now();
                cell.write(ext, 0, &payload).await.unwrap();
                cell.commit_ordered(None).await.unwrap();
                let epoch = cell.last_commit().unwrap();
                uploader.make_wal_durable(epoch).await.unwrap();
                lats.push(s0.elapsed());
            }
            lats
        }));
    }
    let mut all_lats = Vec::with_capacity(CELLS * OPS_PER_CELL);
    for h in handles {
        all_lats.extend(h.await.unwrap());
    }
    let wall = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report("cell-wal/4k-8cells", CELLS * OPS_PER_CELL, wall, &mut all_lats, cpu, alloc, &[]);
    for (_, _, uploader) in cells {
        Arc::try_unwrap(uploader).ok().unwrap().close().await;
    }
    env.wal.close();
}

async fn bench_burst_idle() {
    const BURSTS: usize = 8;
    let env = BenchEnv::new(Duration::from_millis(20)).await;
    // Short upload interval so cold uploads catch up quickly between bursts (as in production
    // when a VM writes a burst, goes idle for a few seconds, and writes again).
    let (cell, uploader) = env.open_cell(1, Duration::from_millis(50)).await;
    let payload = pattern(7, BLOCK);

    // Initial write + wait for background cold upload to catch up (without calling SyncCell,
    // which explicitly detaches head.wal for host handoff).
    cell.write(ExtentId::new(1, 1), 0, &payload).await.unwrap();
    cell.commit_ordered(None).await.unwrap();
    let ep = cell.last_commit().unwrap();
    uploader.make_wal_durable(ep).await.unwrap();
    while uploader.status().unwrap().uploaded < ep {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Allow background `maybe_detach` to run if it detaches eagerly on catch-up.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut lats = Vec::with_capacity(BURSTS);
    let mut wal_us = 0.0f64;
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let mut total_burst_wall = Duration::ZERO;
    for i in 0..BURSTS {
        let ext = ExtentId::new(1, 10 + i as u64);
        let s0 = Instant::now();
        cell.write(ext, 0, &payload).await.unwrap();
        cell.commit_ordered(None).await.unwrap();
        let s1 = Instant::now();
        let ep = cell.last_commit().unwrap();
        uploader.make_wal_durable(ep).await.unwrap();
        let s2 = Instant::now();
        wal_us += (s2 - s1).as_secs_f64() * 1e6;
        let dt = s2 - s0;
        total_burst_wall += dt;
        lats.push(dt);

        // Wait for background cold upload + detach window before next burst (not timed).
        while uploader.status().unwrap().uploaded < ep {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report(
        "burst-after-idle/20ms-rtt",
        BURSTS,
        total_burst_wall,
        &mut lats,
        cpu,
        alloc,
        &[("make_wal_durable", wal_us / BURSTS as f64)],
    );
    uploader.close().await;
    env.wal.close();
}

/// Compares 1 shared `PosixWal` against `N` independent per-disk `PosixWal` instances across
/// concurrent cells (board 16996). Set `CLADEFS_BENCH_DIRS=dir0:dir1:...` to spread per-disk WALs
/// across distinct physical NVMe mounts; otherwise creates 4 independent WAL directories inside
/// `CLADEFS_BENCH_DIR` (still exercising multi-queue NVMe parallelism and writer/lock isolation).
async fn bench_multi_wal() {
    let wal_dirs: Vec<tempfile::TempDir> = match std::env::var_os("CLADEFS_BENCH_DIRS") {
        Some(raw) => std::env::split_paths(&raw)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| tempfile::tempdir_in(p).unwrap())
            .collect(),
        None => (0..4).map(|_| bench_dir()).collect(),
    };
    let n_wals = wal_dirs.len().max(2);

    for &(label, size, cells_per_wal, ops_per_cell) in &[
        ("4k", 4096usize, 1usize, 400usize),
        ("64k", 65536usize, 1usize, 250usize),
        ("64k-2x", 65536usize, 2usize, 200usize),
    ] {
        let total_cells = n_wals * cells_per_wal;
        let total_ops = total_cells * ops_per_cell;
        let payload = Arc::new(pattern(size as u64 ^ 0x55, size));

        // 1. Shared single PosixWal on disk 0 (all cells contend on one writer + one fdatasync queue).
        let shared_env = BenchEnv::new(Duration::ZERO).await;
        let mut shared_cells = Vec::with_capacity(total_cells);
        for id in 1..=(total_cells as u64) {
            let (cell, uploader) = shared_env.open_cell(id, Duration::from_secs(3600)).await;
            cell.write(ExtentId::new(id, 1), 0, &pattern(id, BLOCK)).await.unwrap();
            cell.commit_ordered(None).await.unwrap();
            uploader.make_wal_durable(cell.last_commit().unwrap()).await.unwrap();
            shared_cells.push((id, cell, Arc::new(uploader)));
        }
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(total_cells);
        for (id, cell, uploader) in &shared_cells {
            let id = *id;
            let cell = Arc::clone(cell);
            let uploader = Arc::clone(uploader);
            let payload = Arc::clone(&payload);
            handles.push(tokio::spawn(async move {
                let mut lats = Vec::with_capacity(ops_per_cell);
                for i in 0..ops_per_cell {
                    let ext = ExtentId::new(id, 100 + i as u64);
                    let s0 = Instant::now();
                    cell.write(ext, 0, &payload).await.unwrap();
                    cell.commit_ordered(None).await.unwrap();
                    let epoch = cell.last_commit().unwrap();
                    uploader.make_wal_durable(epoch).await.unwrap();
                    lats.push(s0.elapsed());
                }
                lats
            }));
        }
        let mut shared_lats = Vec::with_capacity(total_ops);
        for h in handles {
            shared_lats.extend(h.await.unwrap());
        }
        let shared_wall = t0.elapsed();
        let shared_cpu = cpu_micros() - cpu0;
        let shared_alloc = snap.elapsed();
        report(
            &format!("multi-wal/1wal-{total_cells}c/{label}"),
            total_ops,
            shared_wall,
            &mut shared_lats,
            shared_cpu,
            shared_alloc,
            &[],
        );
        for (_, _, uploader) in shared_cells {
            Arc::try_unwrap(uploader).ok().unwrap().close().await;
        }
        shared_env.wal.close();

        // 2. Per-disk multi-WAL: N independent PosixWal instances (one per disk dir).
        let base_env = BenchEnv::new(Duration::ZERO).await;
        let mut wals = Vec::with_capacity(n_wals);
        for (idx, d) in wal_dirs.iter().enumerate() {
            let wal = PosixWal::open(
                d.path().join(format!("wal-{label}-{idx}")),
                WalOptions { segment_bytes: 64 << 20, preallocate_segments: 2, max_bytes: None },
            )
            .await
            .unwrap();
            wals.push(wal);
        }
        let mut multi_cells = Vec::with_capacity(total_cells);
        for idx in 0..total_cells {
            let id = 100 + idx as u64;
            let wal_idx = idx % n_wals;
            let cell_dir = wal_dirs[wal_idx].path().join(format!("cell-{label}-{id}"));
            std::fs::create_dir_all(&cell_dir).unwrap();
            let dir = HostDir::new(&cell_dir).unwrap();
            let cell_id = local_cell::CellId { tenant: TENANT, id };
            let description =
                Description { block_size: BLOCK as u32, capacity: 64 << 30, cell: cell_id };
            LocalCell::make(
                &dir,
                description,
                Some("memory:///wal-bench"),
                Some(bucket_cell::cell::Kind::Disk),
            )
            .unwrap();
            bucket_cell::lifecycle::create(&*base_env.bucket, cell_id, id).await.unwrap();
            let recovering = LocalCell::recover_unmade(dir).unwrap();
            let uploading = local_cell::upload::Options {
                interval: Duration::from_secs(3600),
                ack_coalesce: local_cell::upload::ACK_COALESCE,
                upload_closed: false,
                held: Some(HeldParts::new()),
                wal: Some(Arc::clone(&wals[wal_idx])),
                fsync: bucket_cell::layout::Fsync::Wal,
                ..Default::default()
            };
            let (local, uploader) = local_cell::upload::open(
                recovering,
                Options::default(),
                Arc::clone(&base_env.bucket),
                (id, uploading),
                &base_env.upload,
            )
            .await
            .unwrap();
            local.made().unwrap();
            local.write(ExtentId::new(id, 1), 0, &pattern(id, BLOCK)).await.unwrap();
            local.commit_ordered(None).await.unwrap();
            uploader.make_wal_durable(local.last_commit().unwrap()).await.unwrap();
            multi_cells.push((id, local, Arc::new(uploader)));
        }
        let snap = heap::Snapshot::start();
        let cpu0 = cpu_micros();
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(total_cells);
        for (id, cell, uploader) in &multi_cells {
            let id = *id;
            let cell = Arc::clone(cell);
            let uploader = Arc::clone(uploader);
            let payload = Arc::clone(&payload);
            handles.push(tokio::spawn(async move {
                let mut lats = Vec::with_capacity(ops_per_cell);
                for i in 0..ops_per_cell {
                    let ext = ExtentId::new(id, 100 + i as u64);
                    let s0 = Instant::now();
                    cell.write(ext, 0, &payload).await.unwrap();
                    cell.commit_ordered(None).await.unwrap();
                    let epoch = cell.last_commit().unwrap();
                    uploader.make_wal_durable(epoch).await.unwrap();
                    lats.push(s0.elapsed());
                }
                lats
            }));
        }
        let mut multi_lats = Vec::with_capacity(total_ops);
        for h in handles {
            multi_lats.extend(h.await.unwrap());
        }
        let multi_wall = t0.elapsed();
        let multi_cpu = cpu_micros() - cpu0;
        let multi_alloc = snap.elapsed();
        report(
            &format!("multi-wal/{n_wals}wal-{total_cells}c/{label}"),
            total_ops,
            multi_wall,
            &mut multi_lats,
            multi_cpu,
            multi_alloc,
            &[],
        );
        let shared_ops = total_ops as f64 / shared_wall.as_secs_f64();
        let multi_ops = total_ops as f64 / multi_wall.as_secs_f64();
        let shared_p99 =
            shared_lats[((shared_lats.len() - 1) as f64 * 0.99) as usize].as_secs_f64() * 1e6;
        let multi_p99 =
            multi_lats[((multi_lats.len() - 1) as f64 * 0.99) as usize].as_secs_f64() * 1e6;
        println!(
            "  speedup[{label}]: {n_wals} WALs vs 1 WAL = {:.2}x ops/s ({multi_ops:.0} vs {shared_ops:.0}), p99 {:.1}µs vs {:.1}µs ({:.2}x)",
            multi_ops / shared_ops,
            multi_p99,
            shared_p99,
            shared_p99 / multi_p99.max(1e-9),
        );
        for (_, _, uploader) in multi_cells {
            Arc::try_unwrap(uploader).ok().unwrap().close().await;
        }
        for wal in wals {
            wal.close();
        }
        base_env.wal.close();
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    assert!(!cfg!(debug_assertions), "measure an optimized build: run with --config=release");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run_all = args.is_empty();
    let want = |name: &str| run_all || args.iter().any(|a| a == name);

    print_header();
    if want("local-only") {
        bench_local_only().await;
    }
    if want("raw-wal") {
        bench_raw_wal().await;
    }
    if want("cell-wal") {
        bench_cell_wal().await;
    }
    if want("multi-cell") {
        bench_multi_cell().await;
    }
    if want("multi-wal") {
        bench_multi_wal().await;
    }
    if want("burst-idle") {
        bench_burst_idle().await;
    }
}
