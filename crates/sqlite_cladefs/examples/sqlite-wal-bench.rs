// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Real-workload SQLite OLTP overwrite benchmark exercising `WalVolume` (`cell_dir` on EBS/PVC),
//! v21 local hole-punching, and pre-upload overwrite coalescing against a throttled object store
//! (board 17271 / 17309).
//!
//! Unlike a synthetic extent-level microbenchmark, every operation runs real SQLite transactions
//! through `rusqlite` → `sqlite_cladefs::Database` → `BlockDevice` → `OpenCellDevice` →
//! `OpenCell` → `LocalCell<HostDir>` (`Fsync::Wal` on `WalVolume`) → `Uploader` → throttled
//! `ObjectStore`, using pseudo-random incompressible payloads so upload reduction comes from real
//! overwrite coalescing rather than zstd compression.
//!
//! Usage:
//! ```sh
//! sqlite-wal-bench [CASE...]
//! ```
//!
//! Cases: `hot-accounts`, `kv-overwrite` (default: all).
//! `CLADEFS_BENCH_DIR` overrides the directory used for benchmark files.

use anyhow::Error;
use async_trait::async_trait;
use bucket_cell::object_bucket::ObjectBucket;
use cladefs::{Host, OpenCell, OpenCellDevice, Opening};
use cladefs_core::host_cell::Opened;
use extent_device::buffer::{BufferFuture, BufferRef, MutableBufferRef};
use extent_device::{Device, DeviceHolder, DurableCallback, ExtentId, WriteOptions};
use futures::TryStreamExt as _;
use local_cell::peer_wal::{InProcessPeerWalClient, PeerWalClient, PeerWalDisk, PeerWalStore};
use local_cell::{Description, HeldParts, HostDir, LocalCell, Options as LocalOptions};
use object_store::ObjectStore as _;
use object_store::memory::InMemory;
use object_store::throttle::{ThrottleConfig, ThrottledStore};
use rusqlite::{Connection, OpenFlags, params};
use sqlite_cladefs::{Database, Options as DbOptions, register};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const BLOCK: u32 = 4096;
const TENANT: u64 = 1;

fn bench_dir() -> tempfile::TempDir {
    match std::env::var_os("CLADEFS_BENCH_DIR") {
        Some(dir) => tempfile::tempdir_in(dir).unwrap(),
        None => tempfile::tempdir().unwrap(),
    }
}

/// Pseudo-random incompressible bytes keyed by `seed`, so zstd compression stays ~1x and upload
/// savings reflect genuine pre-upload overwrite coalescing.
fn incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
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

/// Allocated disk bytes under `path` (`st_blocks * 512`), reflecting sparse hole-punching.
fn allocated_bytes(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.blocks() * 512;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries.filter_map(|e| e.ok()).map(|e| allocated_bytes(&e.path())).sum()
}

/// Logical file sizes under `path`.
fn logical_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries.filter_map(|e| e.ok()).map(|e| logical_bytes(&e.path())).sum()
}

/// Transparent wrapper around `OpenCellDevice` that counts exact raw extent bytes written and
/// extents freed by `BlockDevice` under the SQLite workload.
struct CountingDevice {
    inner: OpenCellDevice,
    written_bytes: Arc<AtomicU64>,
    write_ops: Arc<AtomicU64>,
    freed_extents: Arc<AtomicU64>,
}

impl CountingDevice {
    fn new(inner: OpenCellDevice) -> (Self, DeviceCounters) {
        let counters = DeviceCounters {
            written_bytes: Arc::new(AtomicU64::new(0)),
            write_ops: Arc::new(AtomicU64::new(0)),
            freed_extents: Arc::new(AtomicU64::new(0)),
        };
        let dev = Self {
            inner,
            written_bytes: Arc::clone(&counters.written_bytes),
            write_ops: Arc::clone(&counters.write_ops),
            freed_extents: Arc::clone(&counters.freed_extents),
        };
        (dev, counters)
    }
}

#[derive(Clone)]
struct DeviceCounters {
    written_bytes: Arc<AtomicU64>,
    write_ops: Arc<AtomicU64>,
    freed_extents: Arc<AtomicU64>,
}

impl DeviceCounters {
    fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.written_bytes.load(Ordering::Relaxed),
            self.write_ops.load(Ordering::Relaxed),
            self.freed_extents.load(Ordering::Relaxed),
        )
    }
}

#[async_trait]
impl Device for CountingDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.inner.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let len = buffer.len();
        let res = self.inner.read(extent, offset, buffer).await;
        if let Err(ref err) = res {
            eprintln!("BENCH READ ERR ext={extent:?} off={offset} len={len}: {err:#}");
        }
        res
    }

    async fn read_no_fill(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let len = buffer.len();
        let res = self.inner.read_no_fill(extent, offset, buffer).await;
        if let Err(ref err) = res {
            eprintln!("BENCH READ_NO_FILL ERR ext={extent:?} off={offset} len={len}: {err:#}");
        }
        res
    }

    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        self.written_bytes.fetch_add(buffer.len() as u64, Ordering::Relaxed);
        self.write_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.write_with_opts(extent, offset, buffer, write_opts).await
    }

    async fn write_slices_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        let len: u64 = slices.iter().map(|s| s.len() as u64).sum();
        self.written_bytes.fetch_add(len, Ordering::Relaxed);
        self.write_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.write_slices_with_opts(extent, offset, slices, write_opts).await
    }

    async fn write_slices_with_post_durable(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
        on_durable: Option<DurableCallback<'_>>,
    ) -> Result<(), Error> {
        let len: u64 = slices.iter().map(|s| s.len() as u64).sum();
        self.written_bytes.fetch_add(len, Ordering::Relaxed);
        self.write_ops.fetch_add(1, Ordering::Relaxed);
        self.inner
            .write_slices_with_post_durable(extent, offset, slices, write_opts, on_durable)
            .await
    }

    fn cell(&self) -> u64 {
        self.inner.cell()
    }

    async fn next_sequence(&self) -> Result<u64, Error> {
        self.inner.next_sequence().await
    }

    async fn sequence_floor(&self) -> Result<u64, Error> {
        self.inner.sequence_floor().await
    }

    fn supports_exact_orphan_scan(&self) -> bool {
        self.inner.supports_exact_orphan_scan()
    }

    async fn live_extents_since(&self, since: u64) -> Result<Option<Vec<ExtentId>>, Error> {
        self.inner.live_extents_since(since).await
    }

    async fn free(&self, extent: ExtentId) -> Result<(), Error> {
        self.freed_extents.fetch_add(1, Ordering::Relaxed);
        self.inner.free(extent).await
    }

    async fn root(&self) -> Result<Vec<u8>, Error> {
        self.inner.root().await
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), Error> {
        self.inner.commit_root(root).await
    }

    async fn commit_root_with_capacity(&self, root: &[u8], capacity: u64) -> Result<(), Error> {
        self.inner.commit_root_with_capacity(root, capacity).await
    }

    async fn close(&self) -> Result<(), Error> {
        self.inner.close().await
    }

    async fn flush(&self) -> Result<(), Error> {
        self.inner.flush().await
    }

    fn atomic_commits(&self) -> bool {
        self.inner.atomic_commits()
    }

    fn storage_version(&self) -> Option<u32> {
        self.inner.storage_version()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

struct SqliteEnv {
    host: Arc<Host>,
    mem: Arc<InMemory>,
    bucket: Arc<bucket_cell::object_bucket::ObjectBucket>,
    upload: local_cell::upload::Runtime,
    peer_wal: Arc<dyn PeerWalClient>,
    dir: tempfile::TempDir,
}

impl SqliteEnv {
    fn new(put_rtt: Duration) -> Self {
        let host = Host::new();
        let rt = local_cell::upload::bucket_runtime_on(host.local()).unwrap();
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
        let bucket = Arc::new(ObjectBucket::new(objects, ""));
        let local_kms = extent_keys::kms::LocalKms::open(dir.path().join("kms")).unwrap();
        local_kms.create(TENANT).unwrap();
        cladefs_core::bucket::set_kms_on(&host, Arc::new(local_kms)).unwrap();
        let upload = cladefs_core::bucket::runtime_on(&host).unwrap();
        let root = dir.path().to_path_buf();
        let host_disk = bucket_cell::host_disk::HostDisk::of(&root).unwrap();
        let store = rt.block_on(PeerWalStore::open(vec![PeerWalDisk { root, host_disk }])).unwrap();
        let peer_wal: Arc<dyn PeerWalClient> = InProcessPeerWalClient::new("in-process:1", store);
        Self { host, mem, bucket, upload, peer_wal, dir }
    }

    fn open_cell(
        &self,
        id: u64,
        subdir: &str,
        create_in_bucket: bool,
        interval: Duration,
    ) -> (Arc<OpenCell>, PathBuf) {
        let rt = local_cell::upload::bucket_runtime_on(self.host.local()).unwrap();
        let cell_dir = self.dir.path().join(subdir);
        let cell = local_cell::CellId { tenant: TENANT, id };
        let description = Description { block_size: BLOCK, capacity: 64 << 30, cell };
        let kind = bucket_cell::cell::Kind::Sqlite;
        let open_cell = rt.block_on(async {
            if create_in_bucket {
                bucket_cell::lifecycle::create(&*self.bucket, cell, id).await.unwrap();
            }
            let dir_for_make = cell_dir.clone();
            let recovering = host_fs::blocking_async(move || {
                std::fs::create_dir_all(&dir_for_make).unwrap();
                let dir = HostDir::new(&dir_for_make).unwrap();
                LocalCell::make(&dir, description, Some("memory:///sqlite-wal-bench"), Some(kind))
                    .unwrap();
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
                peer_wal: Some(Arc::clone(&self.peer_wal)),
                fsync: bucket_cell::layout::Fsync::Wal,
                ..Default::default()
            };
            let (local, uploader) = local_cell::upload::open(
                recovering,
                LocalOptions::default(),
                Arc::clone(&self.bucket),
                (id + if create_in_bucket { 0 } else { 1000 }, uploading.clone()),
                &self.upload,
            )
            .await
            .unwrap();
            let local_made = Arc::clone(&local);
            host_fs::blocking_async(move || local_made.made().unwrap()).await;
            let opened = Opened {
                local,
                bucket: Arc::clone(&self.bucket),
                uploader,
                owned_bucket_child: false,
                created_dir_inode: None,
                holder: id + if create_in_bucket { 0 } else { 1000 },
                token: 1,
            };
            let arena = cladefs_core::pages::Arena::new_on(&self.host).unwrap();
            let opening = Opening::keeping_on(
                Arc::clone(&self.host),
                uploading,
                cladefs_core::ArenaChoice::Tenant(arena),
            )
            .for_host();
            OpenCell::new(&cell_dir, opened, opening).await.unwrap()
        });
        (Arc::new(open_cell), cell_dir)
    }

    fn close_cell(&self, cell: Arc<OpenCell>) {
        let rt = local_cell::upload::bucket_runtime_on(self.host.local()).unwrap();
        let owned = Arc::try_unwrap(cell).ok().expect("sole OpenCell owner on close");
        rt.block_on(owned.close());
    }

    /// Returns `(segment_count, total_segment_bytes)` currently stored in the in-memory bucket.
    fn bucket_segments(&self) -> (usize, u64) {
        let rt = local_cell::upload::bucket_runtime_on(self.host.local()).unwrap();
        rt.block_on(async {
            let metas: Vec<_> = self.mem.list(None).try_collect().await.unwrap();
            let mut segs = 0usize;
            let mut bytes = 0u64;
            for m in metas {
                if m.location.as_ref().contains("/seg/") {
                    segs += 1;
                    bytes += m.size;
                }
            }
            (segs, bytes)
        })
    }
}

fn db_size_bytes(conn: &Connection) -> u64 {
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    (pages * page_size) as u64
}

fn percentiles(lats: &mut [Duration]) -> (f64, f64) {
    lats.sort_unstable();
    let at = |q: f64| {
        let idx = ((lats.len() - 1) as f64 * q) as usize;
        lats[idx].as_secs_f64() * 1e6
    };
    (at(0.50), at(0.99))
}

fn print_header() {
    println!(
        "| {:<24} | {:>5} | {:>7} | {:>7} | {:>8} | {:>8} | {:>8} | {:>8} | {:>6} | {:>6} | {:>8} | {:>7} |",
        "workload (S3 RTT)",
        "txs",
        "tx/s",
        "p50 µs",
        "p99 µs",
        "live MiB",
        "raw MiB",
        "S3 MiB",
        "S3 seg",
        "reduc",
        "disk MiB",
        "drain ms",
    );
    println!(
        "|{:-<26}|{:-<7}|{:-<9}|{:-<9}|{:-<10}|{:-<10}|{:-<10}|{:-<10}|{:-<8}|{:-<8}|{:-<10}|{:-<9}|",
        "", "", "", "", "", "", "", "", "", "", "", ""
    );
}

struct Xorshift(u64);
impl Xorshift {
    fn next_range(&mut self, max: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % max as u64) as i64
    }
}

static NEXT_VFS: AtomicU64 = AtomicU64::new(1);

fn next_vfs(prefix: &str) -> String {
    format!("{prefix}-{}", NEXT_VFS.fetch_add(1, Ordering::Relaxed))
}

/// Real OLTP workload: 2,000 accounts seeded, then 1,500 individual durable transfer transactions
/// repeatedly updating a hot working set of 64 accounts (rewriting 512-byte incompressible notes).
fn bench_hot_accounts(cell_id: u64, put_rtt: Duration, upload_interval: Duration) {
    let label = format!("hot-accounts ({}ms)", put_rtt.as_millis());
    let env = SqliteEnv::new(put_rtt);
    let (open_cell, cell_dir) = env.open_cell(cell_id, "cell-primary", true, upload_interval);
    let (counting, counters) =
        CountingDevice::new(OpenCellDevice::new_cached(Arc::clone(&open_cell), None).unwrap());
    let db = Database::open(DeviceHolder::new(counting), DbOptions::default()).unwrap();
    let vfs = next_vfs("hot-accounts");
    let reg = register(&vfs, Arc::clone(&db)).unwrap();
    let conn = Connection::open_with_flags_and_vfs("bench.db", OpenFlags::default(), vfs.as_str())
        .unwrap();

    const ACCOUNTS: i64 = 2_000;
    const HOT_SET: i64 = 64;
    const INIT_BAL: i64 = 10_000;
    const NOTE_LEN: usize = 512;
    const TXS: usize = 1_500;

    conn.execute_batch(
        "CREATE TABLE accounts (
            id INTEGER PRIMARY KEY,
            balance INTEGER NOT NULL,
            ver INTEGER NOT NULL,
            note BLOB NOT NULL
        )",
    )
    .unwrap();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut ins = tx
                .prepare("INSERT INTO accounts (id, balance, ver, note) VALUES (?1, ?2, 0, ?3)")
                .unwrap();
            for id in 0..ACCOUNTS {
                let note = incompressible(id as u64 + 1, NOTE_LEN);
                ins.execute(params![id, INIT_BAL, note]).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    // Drain the initial seed so we measure the UPDATE phase cleanly.
    let rt = local_cell::upload::bucket_runtime_on(env.host.local()).unwrap();
    rt.block_on(open_cell.commit(None)).unwrap();
    let (raw_before, _, _) = counters.snapshot();
    let (segs_before, s3_before) = env.bucket_segments();

    let mut rng = Xorshift(0x1234_5678_9abc_def1);
    let mut lats = Vec::with_capacity(TXS);
    let mut peak_alloc = allocated_bytes(&cell_dir);
    let mut peak_logical = logical_bytes(&cell_dir);
    let t0 = Instant::now();
    for step in 0..TXS {
        let a = rng.next_range(HOT_SET);
        let mut b = rng.next_range(HOT_SET);
        if b == a {
            b = (b + 1) % HOT_SET;
        }
        let note_a = incompressible((step as u64) * 2 + 10_000, NOTE_LEN);
        let note_b = incompressible((step as u64) * 2 + 10_001, NOTE_LEN);
        let op0 = Instant::now();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute(
            "UPDATE accounts SET balance = balance - 1, ver = ver + 1, note = ?2 WHERE id = ?1",
            params![a, note_a],
        )
        .unwrap();
        tx.execute(
            "UPDATE accounts SET balance = balance + 1, ver = ver + 1, note = ?2 WHERE id = ?1",
            params![b, note_b],
        )
        .unwrap();
        tx.commit().unwrap();
        lats.push(op0.elapsed());
        if step % 64 == 63 {
            peak_alloc = peak_alloc.max(allocated_bytes(&cell_dir));
            peak_logical = peak_logical.max(logical_bytes(&cell_dir));
        }
    }
    let elapsed = t0.elapsed();
    peak_alloc = peak_alloc.max(allocated_bytes(&cell_dir));
    peak_logical = peak_logical.max(logical_bytes(&cell_dir));
    let live_bytes = db_size_bytes(&conn);
    let (raw_after, _, freed_after) = counters.snapshot();
    let raw_written = raw_after - raw_before;

    let drain0 = Instant::now();
    drop(conn);
    drop(reg);
    db.close().unwrap();
    drop(db);
    env.close_cell(open_cell);
    let drain = drain0.elapsed();

    let (segs_after, s3_after) = env.bucket_segments();
    let uploaded_bytes = s3_after.saturating_sub(s3_before);
    let uploaded_segs = segs_after.saturating_sub(segs_before);
    let (p50, p99) = percentiles(&mut lats);
    let tx_per_s = TXS as f64 / elapsed.as_secs_f64();
    let reduction =
        if uploaded_bytes > 0 { raw_written as f64 / uploaded_bytes as f64 } else { 0.0 };

    println!(
        "| {:<24} | {:>5} | {:>7.0} | {:>7.0} | {:>8.0} | {:>8.2} | {:>8.2} | {:>8.2} | {:>6} | {:>5.1}x | {:>8.2} | {:>7.1} |",
        label,
        TXS,
        tx_per_s,
        p50,
        p99,
        live_bytes as f64 / (1024.0 * 1024.0),
        raw_written as f64 / (1024.0 * 1024.0),
        uploaded_bytes as f64 / (1024.0 * 1024.0),
        uploaded_segs,
        reduction,
        peak_alloc as f64 / (1024.0 * 1024.0),
        drain.as_secs_f64() * 1e3,
    );
    println!(
        "  detail[{label}]: freed_extents={freed_after}, peak_logical={:.2} MiB, peak_alloc={:.2} MiB, s3_write_amp={:.2}x",
        peak_logical as f64 / (1024.0 * 1024.0),
        peak_alloc as f64 / (1024.0 * 1024.0),
        uploaded_bytes as f64 / live_bytes.max(1) as f64,
    );

    // End-to-end verification: reopen in a brand-new empty directory strictly from object storage.
    let (reopened_cell, _) = env.open_cell(cell_id, "cell-verify", false, Duration::from_secs(60));
    let (verify_dev, _) =
        CountingDevice::new(OpenCellDevice::new_cached(Arc::clone(&reopened_cell), None).unwrap());
    let verify_db = Database::open(DeviceHolder::new(verify_dev), DbOptions::default()).unwrap();
    let vfs_verify = next_vfs("hot-accounts-verify");
    let reg_verify = register(&vfs_verify, Arc::clone(&verify_db)).unwrap();
    let vconn =
        Connection::open_with_flags_and_vfs("bench.db", OpenFlags::default(), vfs_verify.as_str())
            .unwrap();
    let check: String = vconn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(check, "ok", "reopened SQLite integrity_check failed");
    let (sum_bal, sum_ver, count): (i64, i64, i64) = vconn
        .query_row("SELECT SUM(balance), SUM(ver), COUNT(*) FROM accounts", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(count, ACCOUNTS);
    assert_eq!(sum_bal, ACCOUNTS * INIT_BAL);
    assert_eq!(sum_ver, (TXS * 2) as i64);
    drop(vconn);
    drop(reg_verify);
    verify_db.close().unwrap();
    drop(verify_db);
    env.close_cell(reopened_cell);
}

/// Real KV-churn workload: 256 keys × 4 KiB incompressible blobs (~1.1 MiB live DB), then 320
/// batch transactions each overwriting 16 random keys (~20 MiB of incompressible row overwrites).
fn bench_kv_overwrite(cell_id: u64, put_rtt: Duration, upload_interval: Duration) {
    let label = format!("kv-overwrite ({}ms)", put_rtt.as_millis());
    let env = SqliteEnv::new(put_rtt);
    let (open_cell, cell_dir) = env.open_cell(cell_id, "cell-primary", true, upload_interval);
    let (counting, counters) =
        CountingDevice::new(OpenCellDevice::new_cached(Arc::clone(&open_cell), None).unwrap());
    let db = Database::open(DeviceHolder::new(counting), DbOptions::default()).unwrap();
    let vfs = next_vfs("kv-overwrite");
    let reg = register(&vfs, Arc::clone(&db)).unwrap();
    let conn = Connection::open_with_flags_and_vfs("bench.db", OpenFlags::default(), vfs.as_str())
        .unwrap();

    const KEYS: i64 = 256;
    const VAL_LEN: usize = 4096;
    const BATCHES: usize = 320;
    const PER_BATCH: usize = 16;

    conn.execute_batch(
        "CREATE TABLE kv (
            k INTEGER PRIMARY KEY,
            gen INTEGER NOT NULL,
            val BLOB NOT NULL
        )",
    )
    .unwrap();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut ins = tx.prepare("INSERT INTO kv (k, gen, val) VALUES (?1, 0, ?2)").unwrap();
            for k in 0..KEYS {
                ins.execute(params![k, incompressible(k as u64 + 1, VAL_LEN)]).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let rt = local_cell::upload::bucket_runtime_on(env.host.local()).unwrap();
    rt.block_on(open_cell.commit(None)).unwrap();
    let (raw_before, _, _) = counters.snapshot();
    let (segs_before, s3_before) = env.bucket_segments();

    let mut rng = Xorshift(0xfedc_ba98_7654_3211);
    let mut lats = Vec::with_capacity(BATCHES);
    let mut peak_alloc = allocated_bytes(&cell_dir);
    let mut peak_logical = logical_bytes(&cell_dir);
    let t0 = Instant::now();
    for batch in 0..BATCHES {
        let op0 = Instant::now();
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut upd =
                tx.prepare_cached("UPDATE kv SET gen = gen + 1, val = ?2 WHERE k = ?1").unwrap();
            for i in 0..PER_BATCH {
                let k = rng.next_range(KEYS);
                let val = incompressible(((batch * PER_BATCH + i) as u64) + 100_000, VAL_LEN);
                upd.execute(params![k, val]).unwrap();
            }
        }
        tx.commit().unwrap();
        lats.push(op0.elapsed());
        if batch % 16 == 15 {
            peak_alloc = peak_alloc.max(allocated_bytes(&cell_dir));
            peak_logical = peak_logical.max(logical_bytes(&cell_dir));
        }
    }
    let elapsed = t0.elapsed();
    peak_alloc = peak_alloc.max(allocated_bytes(&cell_dir));
    peak_logical = peak_logical.max(logical_bytes(&cell_dir));
    let live_bytes = db_size_bytes(&conn);
    let (raw_after, _, freed_after) = counters.snapshot();
    let raw_written = raw_after - raw_before;

    let drain0 = Instant::now();
    drop(conn);
    drop(reg);
    db.close().unwrap();
    drop(db);
    env.close_cell(open_cell);
    let drain = drain0.elapsed();

    let (segs_after, s3_after) = env.bucket_segments();
    let uploaded_bytes = s3_after.saturating_sub(s3_before);
    let uploaded_segs = segs_after.saturating_sub(segs_before);
    let (p50, p99) = percentiles(&mut lats);
    let tx_per_s = BATCHES as f64 / elapsed.as_secs_f64();
    let reduction =
        if uploaded_bytes > 0 { raw_written as f64 / uploaded_bytes as f64 } else { 0.0 };

    println!(
        "| {:<24} | {:>5} | {:>7.0} | {:>7.0} | {:>8.0} | {:>8.2} | {:>8.2} | {:>8.2} | {:>6} | {:>5.1}x | {:>8.2} | {:>7.1} |",
        label,
        BATCHES,
        tx_per_s,
        p50,
        p99,
        live_bytes as f64 / (1024.0 * 1024.0),
        raw_written as f64 / (1024.0 * 1024.0),
        uploaded_bytes as f64 / (1024.0 * 1024.0),
        uploaded_segs,
        reduction,
        peak_alloc as f64 / (1024.0 * 1024.0),
        drain.as_secs_f64() * 1e3,
    );
    println!(
        "  detail[{label}]: freed_extents={freed_after}, peak_logical={:.2} MiB, peak_alloc={:.2} MiB, s3_write_amp={:.2}x",
        peak_logical as f64 / (1024.0 * 1024.0),
        peak_alloc as f64 / (1024.0 * 1024.0),
        uploaded_bytes as f64 / live_bytes.max(1) as f64,
    );

    // End-to-end verification: reopen strictly from object storage.
    let (reopened_cell, _) = env.open_cell(cell_id, "cell-verify", false, Duration::from_secs(60));
    let verify_dev = OpenCellDevice::new_cached(Arc::clone(&reopened_cell), None).unwrap();
    let verify_db = Database::open(DeviceHolder::new(verify_dev), DbOptions::default()).unwrap();
    let vfs_verify = next_vfs("kv-overwrite-verify");
    let reg_verify = register(&vfs_verify, Arc::clone(&verify_db)).unwrap();
    let vconn =
        Connection::open_with_flags_and_vfs("bench.db", OpenFlags::default(), vfs_verify.as_str())
            .unwrap();
    let check: String = vconn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(check, "ok", "reopened SQLite integrity_check failed");
    let (sum_gen, count): (i64, i64) = vconn
        .query_row("SELECT SUM(gen), COUNT(*) FROM kv", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!(count, KEYS);
    assert_eq!(sum_gen, (BATCHES * PER_BATCH) as i64);
    drop(vconn);
    drop(reg_verify);
    verify_db.close().unwrap();
    drop(verify_db);
    env.close_cell(reopened_cell);
}

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Error
    }
    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("[{} {}] {}", record.level(), record.target(), record.args());
        }
    }
    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn main() {
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Error);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = |name: &str| args.is_empty() || args.iter().any(|a| a == name);

    println!("SQLite OLTP Overwrite & Coalescing Benchmark (Fsync::Wal on WalVolume)");
    println!("Incompressible payloads; upload_interval = 1s (real background uploader active)");
    println!();
    print_header();

    let upload_interval = Duration::from_secs(1);
    if run("hot-accounts") {
        bench_hot_accounts(101, Duration::from_millis(20), upload_interval);
        bench_hot_accounts(102, Duration::from_millis(250), upload_interval);
        bench_hot_accounts(103, Duration::from_millis(500), upload_interval);
    }
    if run("kv-overwrite") {
        bench_kv_overwrite(201, Duration::from_millis(20), upload_interval);
        bench_kv_overwrite(202, Duration::from_millis(250), upload_interval);
        bench_kv_overwrite(203, Duration::from_millis(500), upload_interval);
    }
}
