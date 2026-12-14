// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Durable-volume (`cell_dir` on EBS/PVC) write-path microbenchmark (board 17308).
//!
//! Measures single-cell and multi-cell `Commit::Ordered` (`Fsync::Wal`) latency (`mean`, `p50`,
//! `p99`, `max`), throughput (`ops/s`), CPU time (`getrusage`), heap allocations (`allocs/op`,
//! `bytes/op`, `peak KiB` via `Bounded`), phase breakdown (`write`, `local_commit`,
//! `make_wal_durable`), and burst-after-idle latency under simulated 20 ms object-store RTT.
//!
//! Usage:
//! ```sh
//! wal-bench [CASE...]
//! ```
//!
//! Cases: `local-only`, `cell-wal`, `multi-cell`, `burst-idle`, `overwrite-coalesce` (default: all).
//! `CLADEFS_BENCH_DIR` overrides the directory used for benchmark files.

use bucket_cell::object_bucket::ObjectBucket;
use cladefs::testing::heap::{self, Bounded};
use extent_device::ExtentId;
use futures::TryStreamExt as _;
use local_cell::wal_volume::WalVolume;
use local_cell::{Description, HeldParts, HostDir, LocalCell, Options};
use object_store::ObjectStore as _;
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
    mem: Arc<InMemory>,
    bucket: Arc<bucket_cell::routed::RoutedBucket>,
    upload: local_cell::upload::Runtime,
    volume: Arc<WalVolume>,
    _dir: tempfile::TempDir,
}

impl BenchEnv {
    async fn new(put_rtt: Duration) -> Self {
        let dir = bench_dir();
        let mem = Arc::new(InMemory::new());
        let objects: Arc<dyn object_store::ObjectStore> = if put_rtt.is_zero() {
            Arc::clone(&mem) as Arc<dyn object_store::ObjectStore>
        } else {
            Arc::new(ThrottledStore::new(
                Arc::clone(&mem),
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
        let volume = WalVolume::open(dir.path(), None).await.unwrap();
        Self { mem, bucket, upload, volume, _dir: dir }
    }

    async fn open_cell(
        &self,
        id: u64,
        interval: Duration,
    ) -> (Arc<LocalCell<HostDir>>, local_cell::upload::Uploader<HostDir>) {
        let cell_dir = self._dir.path().join(format!("cell-{id}"));
        let cell = local_cell::CellId { tenant: TENANT, id };
        let description = Description { block_size: BLOCK as u32, capacity: 64 << 30, cell };
        let kind = bucket_cell::cell::Kind::Disk;
        bucket_cell::lifecycle::create(&*self.bucket, cell, id).await.unwrap();
        let recovering = host_fs::blocking_async(move || {
            std::fs::create_dir_all(&cell_dir).unwrap();
            let dir = HostDir::new(&cell_dir).unwrap();
            LocalCell::make(&dir, description, Some("memory:///wal-bench"), Some(kind)).unwrap();
            LocalCell::recover_unmade(dir).unwrap()
        })
        .await;
        let uploading = local_cell::upload::Options {
            interval,
            ack_coalesce: if interval < Duration::from_secs(1) {
                Duration::ZERO
            } else {
                local_cell::upload::ACK_COALESCE
            },
            upload_closed: false,
            held: Some(HeldParts::new()),
            volume: Some(Arc::clone(&self.volume)),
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
        let local_made = Arc::clone(&local);
        host_fs::blocking_async(move || local_made.made().unwrap()).await;
        (local, uploader)
    }
}

async fn bench_local_only() {
    let dir = bench_dir();
    let cell_id = local_cell::CellId { tenant: 0, id: 1 };
    let desc = Description { block_size: BLOCK as u32, capacity: 64 << 30, cell: cell_id };
    let dir_path = dir.path().to_path_buf();
    let cell = host_fs::blocking_async(move || {
        LocalCell::create(HostDir::new(&dir_path).unwrap(), desc, Options::default()).unwrap()
    })
    .await;

    let mut next_seq = 1u64;
    for &(label, size, ops) in &[("4k", 4096usize, 1000usize), ("64k", 65536, 400)] {
        let payload = pattern(size as u64, size);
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
            write_us += s0.elapsed().as_secs_f64() * 1e6;
            let s1 = Instant::now();
            cell.commit_ordered(None).await.unwrap();
            commit_us += s1.elapsed().as_secs_f64() * 1e6;
            lats.push(s0.elapsed());
        }
        let total = t0.elapsed();
        let cpu = cpu_micros() - cpu0;
        let alloc = snap.elapsed();
        report(
            &format!("local-only ({label})"),
            ops,
            total,
            &mut lats,
            cpu,
            alloc,
            &[("write", write_us / ops as f64), ("commit_ordered", commit_us / ops as f64)],
        );
    }
    cell.close().await.unwrap();
}

async fn bench_cell_wal(name: &str, payload_len: usize, ops: usize) {
    let env = BenchEnv::new(Duration::from_millis(20)).await;
    let (cell, uploader) = env.open_cell(10, Duration::from_secs(60)).await;
    let payload = pattern(77, payload_len);
    let mut seq = 1u64;
    for _ in 0..8 {
        cell.write(ExtentId::new(10, seq), 0, &payload).await.unwrap();
        cell.commit_ordered(Some(&seq.to_le_bytes())).await.unwrap();
        let ep = cell.last_commit().unwrap();
        uploader.make_wal_durable(ep).await.unwrap();
        seq += 1;
    }

    let mut lats = Vec::with_capacity(ops);
    let mut write_us = 0.0;
    let mut commit_us = 0.0;
    let mut durable_us = 0.0;
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();
    for _ in 0..ops {
        let op0 = Instant::now();
        let w0 = Instant::now();
        cell.write(ExtentId::new(10, seq), 0, &payload).await.unwrap();
        write_us += w0.elapsed().as_secs_f64() * 1e6;
        let c0 = Instant::now();
        cell.commit_ordered(Some(&seq.to_le_bytes())).await.unwrap();
        let ep = cell.last_commit().unwrap();
        commit_us += c0.elapsed().as_secs_f64() * 1e6;
        let d0 = Instant::now();
        uploader.make_wal_durable(ep).await.unwrap();
        durable_us += d0.elapsed().as_secs_f64() * 1e6;
        lats.push(op0.elapsed());
        seq += 1;
    }
    let total = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report(
        name,
        ops,
        total,
        &mut lats,
        cpu,
        alloc,
        &[
            ("write", write_us / ops as f64),
            ("commit_ordered", commit_us / ops as f64),
            ("make_wal_durable", durable_us / ops as f64),
        ],
    );
    uploader.close().await;
    cell.close().await.unwrap();
}

async fn bench_multi_cell(cells: usize, ops_per_cell: usize) {
    let env = BenchEnv::new(Duration::from_millis(20)).await;
    let mut handles = Vec::with_capacity(cells);
    for i in 0..cells {
        let id = 100 + i as u64;
        let (cell, uploader) = env.open_cell(id, Duration::from_secs(60)).await;
        let payload = pattern(i as u64 + 1, BLOCK);
        cell.write(ExtentId::new(id, 1), 0, &payload).await.unwrap();
        cell.commit_ordered(Some(b"warm")).await.unwrap();
        let ep = cell.last_commit().unwrap();
        uploader.make_wal_durable(ep).await.unwrap();
        handles.push((id, cell, uploader));
    }

    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(cells);
    for (id, cell, uploader) in &handles {
        let id = *id;
        let cell = cell.clone();
        tasks.push(async move {
            let payload = pattern(id, BLOCK);
            let mut lats = Vec::with_capacity(ops_per_cell);
            for op in 0..ops_per_cell {
                let seq = 10 + op as u64;
                let op0 = Instant::now();
                cell.write(ExtentId::new(id, seq), 0, &payload).await.unwrap();
                cell.commit_ordered(Some(&seq.to_le_bytes())).await.unwrap();
                let ep = cell.last_commit().unwrap();
                uploader.make_wal_durable(ep).await.unwrap();
                lats.push(op0.elapsed());
            }
            lats
        });
    }
    let mut lats: Vec<Duration> =
        futures::future::join_all(tasks).await.into_iter().flatten().collect();
    let total = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report(
        &format!("multi-cell ({cells}x{ops_per_cell})"),
        lats.len(),
        total,
        &mut lats,
        cpu,
        alloc,
        &[],
    );
    for (_, cell, uploader) in handles {
        uploader.close().await;
        cell.close().await.unwrap();
    }
}

async fn bench_burst_idle() {
    let env = BenchEnv::new(Duration::from_millis(20)).await;
    let (cell, uploader) = env.open_cell(999, Duration::from_secs(60)).await;
    let payload = pattern(99, BLOCK);
    cell.write(ExtentId::new(999, 1), 0, &payload).await.unwrap();
    cell.commit_ordered(Some(b"seed")).await.unwrap();
    let ep = cell.last_commit().unwrap();
    uploader.make_wal_durable(ep).await.unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut lats = Vec::with_capacity(32);
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();
    for i in 0..32u64 {
        let seq = 10 + i;
        let op0 = Instant::now();
        cell.write(ExtentId::new(999, seq), 0, &payload).await.unwrap();
        cell.commit_ordered(Some(&seq.to_le_bytes())).await.unwrap();
        let ep = cell.last_commit().unwrap();
        uploader.make_wal_durable(ep).await.unwrap();
        lats.push(op0.elapsed());
    }
    let total = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report("burst-idle (sticky head)", 32, total, &mut lats, cpu, alloc, &[]);
    uploader.close().await;
    cell.close().await.unwrap();
}

fn dir_tree_bytes(root: &std::path::Path) -> u64 {
    let mut sum = 0u64;
    let Ok(entries) = std::fs::read_dir(root) else { return 0 };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            sum = sum.saturating_add(dir_tree_bytes(&path));
        } else {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

/// Benchmarks heavy overwrite bursts while object storage is too slow to keep up (boards 17308-10):
/// writes `slots * block_len` of incompressible data and overwrites every slot `rounds` times
/// against a throttled object store (`put_rtt`), measuring guest write latency/throughput (never
/// waiting on object storage), peak local WAL-volume footprint, and actual bytes uploaded to
/// object storage after pre-upload coalescing.
async fn bench_overwrite_coalesce(
    name: &str,
    slots: usize,
    block_len: usize,
    rounds: usize,
    put_rtt: Duration,
) {
    const CELL_ID: u64 = 777;
    let env = BenchEnv::new(put_rtt).await;
    let (cell, uploader) = env.open_cell(CELL_ID, Duration::from_secs(2)).await;
    let cell_dir = env._dir.path().join(format!("cell-{CELL_ID}"));

    // Warm-attach `<C>head.wal = Some(volume.id())` before starting the overwrite burst.
    let warm_payload = pattern(1, block_len);
    cell.write(ExtentId::new(CELL_ID, 1), 0, &warm_payload).await.unwrap();
    cell.commit_ordered(Some(b"warm")).await.unwrap();
    let warm_ep = cell.last_commit().unwrap();
    uploader.make_wal_durable(warm_ep).await.unwrap();
    uploader.uploaded(warm_ep).await.unwrap();

    // Baseline object-store segment bytes before the overwrite burst begins.
    let baseline_segs = async {
        let metas: Vec<_> = env.mem.list(None).try_collect().await.unwrap();
        let mut bytes = 0u64;
        let mut count = 0usize;
        for m in metas {
            if m.location.as_ref().contains("/seg/") {
                bytes += m.size;
                count += 1;
            }
        }
        (bytes, count)
    }
    .await;

    let mut live_seqs: Vec<Option<u64>> = vec![None; slots];
    let mut next_seq = 10u64;
    let total_ops = rounds * slots;
    let mut lats = Vec::with_capacity(total_ops);
    let mut peak_local_bytes = 0u64;
    let snap = heap::Snapshot::start();
    let cpu0 = cpu_micros();
    let t0 = Instant::now();

    for round in 0..rounds {
        for slot in 0..slots {
            let seq = next_seq;
            next_seq += 1;
            let payload = pattern((round as u64 + 1) * 100_003 + slot as u64, block_len);
            let op0 = Instant::now();
            cell.write(ExtentId::new(CELL_ID, seq), 0, &payload).await.unwrap();
            if let Some(prev) = live_seqs[slot].replace(seq) {
                cell.free(ExtentId::new(CELL_ID, prev)).unwrap();
            }
            cell.commit_ordered(Some(&seq.to_le_bytes())).await.unwrap();
            let ep = cell.last_commit().unwrap();
            uploader.make_wal_durable(ep).await.unwrap();
            lats.push(op0.elapsed());
        }
        peak_local_bytes = peak_local_bytes.max(dir_tree_bytes(&cell_dir));
    }

    let write_wall = t0.elapsed();
    let cpu = cpu_micros() - cpu0;
    let alloc = snap.elapsed();
    report(name, total_ops, write_wall, &mut lats, cpu, alloc, &[]);

    // Drain remaining coalesced uploads to object storage and measure actual bytes uploaded.
    let drain_t0 = Instant::now();
    let last_ep = cell.last_commit().unwrap();
    uploader.uploaded(last_ep).await.unwrap();
    let drain_wall = drain_t0.elapsed();

    let after_segs = async {
        let metas: Vec<_> = env.mem.list(None).try_collect().await.unwrap();
        let mut bytes = 0u64;
        let mut count = 0usize;
        for m in metas {
            if m.location.as_ref().contains("/seg/") {
                bytes += m.size;
                count += 1;
            }
        }
        (bytes, count)
    }
    .await;

    let raw_bytes = (total_ops * block_len) as u64;
    let live_bytes = (slots * block_len) as u64;
    let uploaded_bytes = after_segs.0.saturating_sub(baseline_segs.0);
    let uploaded_segs = after_segs.1.saturating_sub(baseline_segs.1);
    let reduction = if uploaded_bytes > 0 { raw_bytes as f64 / uploaded_bytes as f64 } else { 0.0 };
    let live_amp = if live_bytes > 0 { uploaded_bytes as f64 / live_bytes as f64 } else { 0.0 };
    println!(
        "  coalesce[{name}]: raw={:.2} MiB, live={:.2} MiB, uploaded={:.2} MiB ({uploaded_segs} segs), \
         reduction={reduction:.2}x, write_amp={live_amp:.2}x, peak_local={:.2} MiB, drain={:.1} ms",
        raw_bytes as f64 / (1024.0 * 1024.0),
        live_bytes as f64 / (1024.0 * 1024.0),
        uploaded_bytes as f64 / (1024.0 * 1024.0),
        peak_local_bytes as f64 / (1024.0 * 1024.0),
        drain_wall.as_secs_f64() * 1e3,
    );

    uploader.close().await;
    cell.close().await.unwrap();
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = |name: &str| args.is_empty() || args.iter().any(|a| a == name);
    print_header();
    if run("local-only") {
        bench_local_only().await;
    }
    if run("cell-wal") {
        bench_cell_wal("cell-wal (4K)", BLOCK, 400).await;
        bench_cell_wal("cell-wal (64K)", 64 << 10, 200).await;
    }
    if run("multi-cell") {
        bench_multi_cell(8, 50).await;
    }
    if run("burst-idle") {
        bench_burst_idle().await;
    }
    if run("overwrite-coalesce") {
        bench_overwrite_coalesce(
            "overwrite-coalesce (10x64K)",
            32,
            64 << 10,
            10,
            Duration::from_millis(100),
        )
        .await;
        bench_overwrite_coalesce(
            "overwrite-coalesce (10x4K)",
            128,
            BLOCK,
            10,
            Duration::from_millis(100),
        )
        .await;
    }
}
