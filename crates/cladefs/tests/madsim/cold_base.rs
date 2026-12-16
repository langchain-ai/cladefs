// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 15556 (parent board 15555): deterministic multi-node `madsim` reproducers and benchmarks
//! for cold-fork latency on large multi-segment bases under simulated WAN bucket latency (R2-like
//! RTT + per-stream throughput) and simulated inter-node LAN latency (`CLADEFSD_PEERS`).
//!
//! These tests use virtual time (`madsim::time::Instant` / `tokio::time::sleep` inside [`WanBucket`]
//! and `madsim::net::NetSim`) so multi-second WAN stall scenarios execute deterministically in ~1 s
//! of real wall time while exposing the exact current bottlenecks:
//!
//! 1. **Peerless cold node (`cold_fork_peerless_sequential_and_scattered_wan_stalls`)**:
//!    - Sequential scan across 12 segments (48 × 2 MiB extents = 96 MiB): `CachedExtent` readahead
//!      cannot cross 2 MiB disk extent boundaries (`PARTS_AHEAD = 2`), and `Fetcher::read_ahead`
//!      resets at every segment boundary with a synchronous tail GET RTT.
//!    - Scattered random reads across all 12 segments: every read stalls serially on tail + part
//!      WAN RTTs with no cross-segment hydration and wasted `window = 1` neighbor fetches.
//! 2. **4-node distributed peer-cache cluster (`cold_cluster_4_nodes_newly_captured_base_distributed_peer_cache`)**:
//!    - `host1` captures a 12-segment base and adopts all segments into its own local `PartCache`.
//!    - `host2` forks the newly captured base cold: rendezvous hashing maps ~75% of parts to
//!      `{host2, host3, host4}` (which are cold), so ~75% of reads still pay 40 ms R2 WAN RTTs even
//!      though `host1` holds 100% of the base on the same 1 ms LAN.
//!    - `host3` then forks the same base and reads the same working set: proves the distributed
//!      peer cache works once warm (~0 R2 GETs, ~10× faster virtual time over 1 ms LAN).
//!    - `host4` reads the untouched half of the base: still cold across `{host2, host3, host4}`
//!      (~75% R2 misses again) because there is no background base hydration yet.
//! 3. **Foreground `Demand` QoS starvation under `Priority::Ahead` saturation (`cold_fork_foreground_demand_latency_under_ahead_saturation`)**:
//!    - Directly evinces board 15557: 128 concurrent `Priority::Ahead` fetches fill all 64 slots of
//!      `bucket_cell::fetch::Budget`, inflating foreground `Priority::Demand` read latency from
//!      ~1× WAN RTT (~45 ms) to ~2× WAN RTT (~80+ ms) and filling `PartMemory` (`RECENT`).
//! 4. **Short-lived ephemeral fork guardrail (`cold_fork_short_lived_ephemeral_stays_bounded`)**:
//!    - A short-lived ephemeral fork on a 4-node cluster reads 8 MiB and exits; verifies R2 fetches
//!      remain tightly bounded (regression guardrail for future board 15562 adaptive hydration).
//! 5. **Concurrent multi-node forks cluster-wide coalescing (`cold_cluster_concurrent_forks_coalesce_bucket_fetches_across_peers`)**:
//!    - `host2` and `host3` concurrently fork and read the same cold extents in a 4-node peer
//!      cluster; verifies rendezvous peer owners coalesce concurrent requests into at most one R2
//!      GET per part cluster-wide.

use crate::{Kept, connect, current_daemon, daemon_on, guest, hosts_keeping, manager};
use bucket_cell::fetch::FetchCounts;
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use bucket_cell::trace::Source;
use cladefs::cladefsd::control::proto::{ForkCellRequest, SyncCellRequest};
use cladefs::{CellId, Commit, ExtentId};
use futures::StreamExt as _;
use futures::stream::BoxStream;
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetRange, GetResult, ListResult, MultipartUpload, ObjectMeta,
    ObjectStore, PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use rand::SeedableRng as _;
use rand::seq::SliceRandom as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// 1 MiB bucket part size (`extent_frame::PART`).
const PART: u64 = extent_frame::PART;

/// 2 MiB extent size matching `attach_disk` (`max_extent_blocks: 512`, `handler.rs:1484`).
const DISK_EXTENT_BYTES: u64 = 2 << 20;

/// Simulated R2 WAN round-trip time per HTTP request.
const WAN_RTT: Duration = Duration::from_millis(40);

/// Simulated per-stream WAN transfer rate (100 MiB/s -> ~5 ms per 500 KiB compressed part).
const WAN_BYTES_PER_SEC: u64 = 100 << 20;

/// Simulated inter-node LAN one-way latency (1–2 ms -> ~2–4 ms gRPC peer RTT).
const LAN_LATENCY_MIN: Duration = Duration::from_millis(1);
const LAN_LATENCY_MAX: Duration = Duration::from_millis(2);

/// Deterministic WAN-latency and telemetry wrapper over an in-memory `ObjectStore`.
///
/// Uses `tokio::time::sleep` (which is `madsim` virtual time under `--cfg madsim`) to model WAN
/// RTT plus per-stream transfer time without slowing down real wall-clock test execution.
#[derive(Debug)]
struct WanBucket {
    inner: Arc<object_store::memory::InMemory>,
    blocked: std::sync::Mutex<Option<madsim::task::NodeId>>,
    stalled: AtomicU64,
    rtt_ms: AtomicU64,
    bytes_per_sec: AtomicU64,
    gets: AtomicU64,
    range_gets: AtomicU64,
    tail_gets: AtomicU64,
    full_gets: AtomicU64,
    heads: AtomicU64,
    puts: AtomicU64,
    lists: AtomicU64,
    get_bytes: AtomicU64,
    in_flight_gets: AtomicU64,
    peak_in_flight_gets: AtomicU64,
    /// Per-`(key, start, end)` bounded part-range GET counts so Scenario 5 can verify no single
    /// cold part is fetched twice across the cluster (review 372 finding 2235).
    per_range_gets: std::sync::Mutex<std::collections::HashMap<(String, u64, u64), u64>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct WanSnapshot {
    gets: u64,
    range_gets: u64,
    tail_gets: u64,
    full_gets: u64,
    lists: u64,
    get_bytes: u64,
    peak_in_flight_gets: u64,
}

struct InFlightGuard<'a>(&'a AtomicU64);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl WanBucket {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(object_store::memory::InMemory::new()),
            blocked: Default::default(),
            stalled: AtomicU64::new(0),
            rtt_ms: AtomicU64::new(0),
            bytes_per_sec: AtomicU64::new(0),
            gets: AtomicU64::new(0),
            range_gets: AtomicU64::new(0),
            tail_gets: AtomicU64::new(0),
            full_gets: AtomicU64::new(0),
            heads: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            lists: AtomicU64::new(0),
            get_bytes: AtomicU64::new(0),
            in_flight_gets: AtomicU64::new(0),
            peak_in_flight_gets: AtomicU64::new(0),
            per_range_gets: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn set_wan(&self, rtt: Duration, bytes_per_sec: u64) {
        self.rtt_ms.store(rtt.as_millis() as u64, Ordering::Relaxed);
        self.bytes_per_sec.store(bytes_per_sec, Ordering::Relaxed);
    }

    fn reset_metrics(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.range_gets.store(0, Ordering::Relaxed);
        self.tail_gets.store(0, Ordering::Relaxed);
        self.full_gets.store(0, Ordering::Relaxed);
        self.heads.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
        self.lists.store(0, Ordering::Relaxed);
        self.get_bytes.store(0, Ordering::Relaxed);
        self.peak_in_flight_gets
            .store(self.in_flight_gets.load(Ordering::Relaxed), Ordering::Relaxed);
        self.per_range_gets.lock().unwrap().clear();
    }

    fn max_part_range_gets(&self) -> u64 {
        self.per_range_gets.lock().unwrap().values().copied().max().unwrap_or(0)
    }

    fn snapshot(&self) -> WanSnapshot {
        WanSnapshot {
            gets: self.gets.load(Ordering::Relaxed),
            range_gets: self.range_gets.load(Ordering::Relaxed),
            tail_gets: self.tail_gets.load(Ordering::Relaxed),
            full_gets: self.full_gets.load(Ordering::Relaxed),
            lists: self.lists.load(Ordering::Relaxed),
            get_bytes: self.get_bytes.load(Ordering::Relaxed),
            peak_in_flight_gets: self.peak_in_flight_gets.load(Ordering::Relaxed),
        }
    }

    async fn sleep_wan(&self, bytes: u64) {
        let rtt = Duration::from_millis(self.rtt_ms.load(Ordering::Relaxed));
        let bps = self.bytes_per_sec.load(Ordering::Relaxed);
        let xfer = if bps > 0 && bytes > 0 {
            Duration::from_nanos(((u128::from(bytes) * 1_000_000_000u128) / u128::from(bps)) as u64)
        } else {
            Duration::ZERO
        };
        let total = rtt + xfer;
        if !total.is_zero() {
            tokio::time::sleep(total).await;
        }
    }

    fn enter_get(&self) -> InFlightGuard<'_> {
        let now = self.in_flight_gets.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak_in_flight_gets.fetch_max(now, Ordering::Relaxed);
        InFlightGuard(&self.in_flight_gets)
    }
}

impl std::fmt::Display for WanBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WanBucket(rtt={}ms)", self.rtt_ms.load(Ordering::Relaxed))
    }
}

#[async_trait::async_trait]
impl ObjectStore for WanBucket {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        let len = payload.content_length() as u64;
        self.sleep_wan(len).await;
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.sleep_wan(0).await;
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        while *self.blocked.lock().unwrap() == Some(madsim::plugin::node()) {
            self.stalled.fetch_add(1, Ordering::Relaxed);
            madsim::time::sleep(Duration::from_secs(1)).await;
        }
        if options.head {
            self.heads.fetch_add(1, Ordering::Relaxed);
            self.sleep_wan(0).await;
            return self.inner.get_opts(location, options).await;
        }
        let _guard = self.enter_get();
        self.gets.fetch_add(1, Ordering::Relaxed);
        let req_range = options.range.clone();
        let result = self.inner.get_opts(location, options).await;
        match &req_range {
            None => {
                self.full_gets.fetch_add(1, Ordering::Relaxed);
            }
            Some(GetRange::Suffix(_)) => {
                self.range_gets.fetch_add(1, Ordering::Relaxed);
                self.tail_gets.fetch_add(1, Ordering::Relaxed);
            }
            Some(GetRange::Bounded(r))
                if r.start == 0
                    && result.as_ref().is_ok_and(|res| {
                        res.range.start == 0
                            && (res.range.end as u64) == (res.meta.size as u64)
                            && (r.end as u64) > (res.meta.size as u64)
                    }) =>
            {
                // Bounded whole-object hydration GET (`0..MAX_WHOLE_HYDRATE_BYTES + 1`, review
                // 372 finding 2211) where the entire object fit below the cap.
                self.full_gets.fetch_add(1, Ordering::Relaxed);
            }
            Some(_) => {
                self.range_gets.fetch_add(1, Ordering::Relaxed);
                if let Ok(res) = &result {
                    *self
                        .per_range_gets
                        .lock()
                        .unwrap()
                        .entry((location.to_string(), res.range.start as u64, res.range.end as u64))
                        .or_insert(0) += 1;
                }
            }
        }
        let bytes = match &result {
            Ok(res) => (res.range.end - res.range.start) as u64,
            Err(_) => 0,
        };
        if bytes > 0 {
            self.get_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        self.sleep_wan(bytes).await;
        result
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        let rtt = Duration::from_millis(self.rtt_ms.load(Ordering::Relaxed));
        let inner = self.inner.list(prefix);
        let waited = async move {
            if !rtt.is_zero() {
                tokio::time::sleep(rtt).await;
            }
            inner
        };
        futures::stream::once(waited).flatten().boxed()
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.sleep_wan(0).await;
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.sleep_wan(0).await;
        self.inner.copy_opts(from, to, options).await
    }
}

/// Creates a clean, deterministic simulation bucket backed by [`WanBucket`] (no random buggify
/// faults) wrapped in [`RoutedBucket`].
fn wan_world() -> (Arc<RoutedBucket>, Arc<WanBucket>) {
    let _ = cladefs::cladefsd::logging::to_stderr();
    let wan = WanBucket::new();
    let bucket = ObjectBucket::new(wan.clone(), "");
    (Arc::new(bucket.unrouted()), wan)
}

/// Configures realistic intra-cluster LAN latency (1–2 ms one-way, zero packet loss) on madsim's
/// simulated network.
fn configure_lan_latency() {
    madsim::net::NetSim::current().update_config(|config| {
        config.packet_loss_rate = 0.0;
        config.send_latency = LAN_LATENCY_MIN..LAN_LATENCY_MAX;
    });
}

/// Generates a deterministic, ~50% compressible 2 MiB extent payload (matching a real ~50 GB
/// uncompressed / ~25 GB compressed build base) whose first 16 bytes of each 1 MiB part uniquely
/// encode `(sequence, part)` for integrity checking.
fn extent_payload(sequence: u64) -> Vec<u8> {
    let len = DISK_EXTENT_BYTES as usize;
    let mut data = vec![0u8; len];
    for part in 0..2usize {
        let base = part * (PART as usize);
        let tag = ((sequence * 31 + part as u64 * 17) & 0xff) as u8;
        for (i, b) in data[base..base + (PART as usize / 2)].iter_mut().enumerate() {
            *b = tag ^ ((i % 64) as u8);
        }
        let mut state: u64 =
            sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((part as u64) << 40) ^ 0xA5A5_5A5A;
        for chunk in data[base + (PART as usize / 2)..base + (PART as usize)].chunks_exact_mut(8) {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        data[base..base + 8].copy_from_slice(&sequence.to_le_bytes());
        data[base + 8..base + 16].copy_from_slice(&(part as u64).to_le_bytes());
    }
    data
}

fn verify_part_header(sequence: u64, part: u64, bytes: &[u8]) {
    assert!(bytes.len() >= 16, "short read for extent {sequence} part {part}");
    let got_seq = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let got_part = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    assert_eq!(
        (got_seq, got_part),
        (sequence, part),
        "data mismatch for extent {sequence} part {part}"
    );
}

struct CapturedBase {
    parent: u64,
    version: u64,
    /// Second distinct version over the identical committed segments so a test can run two
    /// genuinely cold, read-evidence-isolated phases against the same multi-segment base.
    version2: u64,
    extents: u64,
}

/// Writes `segments * extents_per_segment` 2 MiB extents on `host1`, closing and uploading one
/// segment per batch (`Commit::Uploaded`) so the base spans `segments` distinct bucket segment
/// objects, then cuts two versions over those segments and syncs to the bucket.
async fn create_multi_segment_base(
    host1: &madsim::runtime::NodeHandle,
    mgr: &madsim::runtime::NodeHandle,
    segments: u64,
    extents_per_segment: u64,
) -> CapturedBase {
    let total_extents = segments * extents_per_segment;
    let capacity = (total_extents * DISK_EXTENT_BYTES).max(256 << 20);
    let (parent, version, version2) = host1
        .spawn(async move {
            let g = guest().await;
            let cell = g.open_new(0, capacity).await.unwrap();
            let mut seq = 1u64;
            for _seg in 0..segments {
                for _i in 0..extents_per_segment {
                    let extent = ExtentId { cell, sequence: seq };
                    let payload = extent_payload(seq);
                    g.write(extent, 0, &payload).await.unwrap();
                    seq += 1;
                }
                g.commit(Commit::Uploaded).await.unwrap();
            }
            let version = g.make_version().await.unwrap();
            let version2 = g.make_version().await.unwrap();
            assert_ne!(version, version2, "expected two distinct version IDs");
            g.commit(Commit::Uploaded).await.unwrap();
            g.close();
            (cell, version, version2)
        })
        .await
        .unwrap();

    mgr.spawn(async move {
        let mut client = connect(1).await;
        client.sync_cell(SyncCellRequest { tenant: 0, cell: parent }).await.unwrap();
    })
    .await
    .unwrap();

    CapturedBase { parent, version, version2, extents: total_extents }
}

/// Snapshot of a single node's fetch source counters for computing deltas.
#[derive(Clone, Copy, Debug)]
struct NodeFetchSnapshot {
    counts: FetchCounts,
    peers: Option<cladefs::bucket::peers::Counts>,
}

#[derive(Clone, Copy, Debug)]
struct NodeFetchDelta {
    mem_parts: u64,
    part_cache_parts: u64,
    peer_parts: u64,
    bucket_parts: u64,
    bucket_tails: u64,
    peers_asked: u64,
    peers_given: u64,
}

fn snapshot_node(node: &madsim::runtime::NodeHandle) -> NodeFetchSnapshot {
    let daemon = daemon_on(node.id()).expect("daemon booted on node");
    let counts = cladefs::bucket::memory_on(daemon.host()).fetches();
    let peers = cladefs::bucket::peers_on(daemon.host()).map(|p| p.counts());
    NodeFetchSnapshot { counts, peers }
}

/// Scrapes `node`'s live Prometheus exposition text (`cladefsd::metrics::render_on`) and returns
/// the integer value of `series` (e.g. `cladefsd_fetch_bucket_gets_total{kind="whole"}`).
fn scrape_prom_u64(node: &madsim::runtime::NodeHandle, series: &str) -> u64 {
    let daemon = daemon_on(node.id()).expect("daemon booted on node");
    let text = cladefs::cladefsd::metrics::render_on(&daemon);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(series)
            && let Some(val) = rest.strip_prefix(' ')
        {
            return val.trim().parse::<u64>().unwrap_or_else(|err| {
                panic!("failed to parse Prometheus value for {series} from {line:?}: {err}")
            });
        }
    }
    panic!("Prometheus series {series:?} not found in render_on output");
}

fn delta_node(before: NodeFetchSnapshot, after: NodeFetchSnapshot) -> NodeFetchDelta {
    let dp = |s: Source| after.counts.parts(s).count.saturating_sub(before.counts.parts(s).count);
    let dt = |s: Source| after.counts.tails(s).saturating_sub(before.counts.tails(s));
    let (asked, given) = match (before.peers, after.peers) {
        (Some(b), Some(a)) => (a.asked.saturating_sub(b.asked), a.given.saturating_sub(b.given)),
        _ => (0, 0),
    };
    NodeFetchDelta {
        mem_parts: dp(Source::Memory),
        part_cache_parts: dp(Source::PartCache),
        peer_parts: dp(Source::Peer),
        bucket_parts: dp(Source::Bucket),
        bucket_tails: dt(Source::Bucket),
        peers_asked: asked,
        peers_given: given,
    }
}

/// Waits until all booted nodes have finished `boot()` and are serving.
async fn wait_cluster_ready(nodes: &[madsim::runtime::NodeHandle]) {
    for node in nodes {
        let id = node.id();
        loop {
            if daemon_on(id).is_some_and(|d| d.serving()) {
                break;
            }
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Scenario 1: Peerless cold nodes reading a 12-segment (48 × 2 MiB = 96 MiB) base over a 40 ms
/// WAN bucket.
///
/// Evinces:
/// - **Sequential scan (`host2`)**: even sequential reads across 2 MiB extents and 12 segments pay
///   12 separate tail GETs (one per segment boundary) plus individual 1 MiB part GETs (~96+
///   parts total), stalling on serial WAN RTTs across every segment boundary.
/// - **Scattered random workload (`host3`)**: reading 24 scattered extents (2 per segment across
///   all 12 segments, modeling a Chromium compile/link) pays serial WAN RTTs for all 12 tails and
///   all 24 demand parts plus wasted `window = 1` neighbor `Ahead` GETs, taking >1.4 s of virtual
///   time for just 24 MiB (extrapolating to >15 minutes for 25 GB).
#[madsim::test]
async fn cold_fork_peerless_sequential_and_scattered_wan_stalls() {
    let (bucket, wan) = wan_world();
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::part_cache());
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 12u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);

    // --- Phase A: Sequential cross-segment scan on cold host2 ---
    let h2_before = snapshot_node(&nodes[1]);
    let parent = base.parent;
    let version = base.version;
    let total_extents = base.extents;
    let wan_for_h2 = wan.clone();
    let seq_elapsed = nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            // Let one-time fork-open metadata / evidence::predict finish so WAN metrics reflect
            // strictly the read scan + BaseHydrator traffic.
            madsim::time::sleep(Duration::from_millis(120)).await;
            wan_for_h2.reset_metrics();
            let start = madsim::time::Instant::now();
            for seq in 1..=total_extents {
                let extent = ExtentId { cell: parent, sequence: seq };
                for part in 0..2u64 {
                    let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                    verify_part_header(seq, part, &bytes);
                }
            }
            let elapsed = start.elapsed();
            g.close();
            elapsed
        })
        .await
        .unwrap();
    madsim::time::sleep(Duration::from_millis(200)).await;
    let seq_wan = wan.snapshot();
    let h2_delta = delta_node(h2_before, snapshot_node(&nodes[1]));
    let h2_p1 = scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"1\"}");
    let h2_p2 = scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"2\"}");
    let h2_whole_parts =
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_parts_total{mode=\"whole\"}");
    let h2_coalesced_parts =
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_parts_total{mode=\"coalesced\"}");
    let h2_demand_bucket = scrape_prom_u64(
        &nodes[1],
        "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"demand\"}",
    );
    eprintln!(
        "[cold_base/peerless_seq] 12 segs / 96 MiB: virtual={seq_elapsed:?}, \
         wan_gets={} (range={}, tails={}, full={}, lists={}, bytes={} MiB, peak_inflight={}), \
         host2(bucket_parts={}, cache_parts={}, mem_parts={}, bucket_tails={}, demand_bucket={}), \
         hydrator(p1={h2_p1}, p2={h2_p2}, whole_parts={h2_whole_parts}, coalesced_parts={h2_coalesced_parts})",
        seq_wan.gets,
        seq_wan.range_gets,
        seq_wan.tail_gets,
        seq_wan.full_gets,
        seq_wan.lists,
        seq_wan.get_bytes >> 20,
        seq_wan.peak_in_flight_gets,
        h2_delta.bucket_parts,
        h2_delta.part_cache_parts,
        h2_delta.mem_parts,
        h2_delta.bucket_tails,
        h2_demand_bucket,
    );
    // Board 15562: BaseHydrator automatically escalates Stage 0 -> Stage 1 -> Stage 2 on the
    // cold 12-segment scan with zero bucket LISTs, cutting WAN range GETs and demand stalls
    // dramatically vs the pre-fix 108+ range GETs / 1.07 s baseline.
    assert_eq!(seq_wan.lists, 0, "BaseHydrator must never issue bucket LISTs");
    assert!(
        h2_p1 >= 1,
        "expected BaseHydrator to promote to Stage 1 during 12-segment cold scan (got p1={h2_p1})"
    );
    assert!(
        h2_p2 >= 1 || h2_coalesced_parts > 0,
        "expected BaseHydrator to hydrate segments during 12-segment scan \
         (p2={h2_p2}, whole={h2_whole_parts}, coalesced={h2_coalesced_parts})"
    );
    assert!(
        h2_delta.part_cache_parts > 0,
        "expected sequential scan to hit hydrated segments in local PartCache \
         (got part_cache_parts={})",
        h2_delta.part_cache_parts
    );
    assert!(
        seq_wan.range_gets < segments + total_extents * 2,
        "expected BaseHydrator coalescing/whole-segment hydration to cut range GETs below \
         unhydrated part-by-part baseline ({}), got {}",
        segments + total_extents * 2,
        seq_wan.range_gets
    );

    // --- Phase B: Scattered random reads across all 12 segments on cold host3 ---
    // Uses `base.version2` so host2's Phase A read-evidence recording does not trigger
    // `evidence::prefetch` on host3 (modeling a genuinely fresh base version with no recordings).
    wan.reset_metrics();
    let h3_before = snapshot_node(&nodes[2]);
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xC01D_BA5E);
    let mut scattered: Vec<u64> = (0..segments)
        .flat_map(|seg| {
            let first = seg * extents_per_seg + 1;
            [first, first + 2]
        })
        .collect();
    scattered.shuffle(&mut rng);
    let scattered_count = scattered.len() as u64;
    let version2 = base.version2;

    let scat_start = madsim::time::Instant::now();
    nodes[2]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version2, 256 << 20)
                .await
                .unwrap();
            for seq in scattered {
                let extent = ExtentId { cell: parent, sequence: seq };
                let bytes = g.read(extent, 0, 4096).await.unwrap();
                verify_part_header(seq, 0, &bytes);
            }
            g.close();
        })
        .await
        .unwrap();
    let scat_elapsed = scat_start.elapsed();
    madsim::time::sleep(Duration::from_millis(200)).await;
    let scat_wan = wan.snapshot();
    let h3_delta = delta_node(h3_before, snapshot_node(&nodes[2]));
    let h3_p1 = scrape_prom_u64(&nodes[2], "cladefsd_base_hydration_promotions_total{stage=\"1\"}");
    let h3_coalesced =
        scrape_prom_u64(&nodes[2], "cladefsd_base_hydration_parts_total{mode=\"coalesced\"}");
    eprintln!(
        "[cold_base/peerless_scattered] 24 scattered reads across 12 segs: virtual={scat_elapsed:?}, \
         wan_gets={} (range={}, tails={}, full={}, bytes={} MiB, peak_inflight={}), \
         host3(bucket_parts={}, cache_parts={}, mem_parts={}, bucket_tails={}), \
         hydrator(p1={h3_p1}, coalesced_parts={h3_coalesced})",
        scat_wan.gets,
        scat_wan.range_gets,
        scat_wan.tail_gets,
        scat_wan.full_gets,
        scat_wan.get_bytes >> 20,
        scat_wan.peak_in_flight_gets,
        h3_delta.bucket_parts,
        h3_delta.part_cache_parts,
        h3_delta.mem_parts,
        h3_delta.bucket_tails,
    );
    assert!(
        h3_p1 >= 1,
        "expected BaseHydrator Stage 1 to trigger on 24 MiB scattered scan across 12 segments \
         (got p1={h3_p1})"
    );
    assert!(
        h3_delta.part_cache_parts > 0 || h3_coalesced > 0,
        "expected Stage 1 segment completion to populate PartCache for scattered reads \
         (cache_parts={}, coalesced={h3_coalesced}, scattered={scattered_count})",
        h3_delta.part_cache_parts
    );
}

/// The peers' address of the rendezvous owner of each of `reads`' parts `(sequence, part)` of
/// `parent`'s `version`, among the first `hosts` hosts: as each host's peers rank them
/// (`peers::owner_of` over its own address and its peers', the object's key, and the part's number
/// in it), recovered on `node` (board 16186).
async fn part_owners(
    node: &madsim::runtime::NodeHandle,
    bucket: &Arc<RoutedBucket>,
    parent: u64,
    version: u64,
    reads: Vec<(u64, u64)>,
    hosts: u8,
) -> Vec<String> {
    let bucket = bucket.clone();
    node.spawn(async move {
        let daemon = current_daemon().expect("a daemon");
        let parent_id = CellId { tenant: 0, id: parent };
        let head = bucket_cell::head::get(&*bucket, parent_id).await.unwrap().expect("parent head");
        let at = head.versions.iter().find(|v| v.id == version).expect("parent version").at;
        let ring = cladefs::bucket::memory_on(daemon.host()).keys().ring();
        let recovered =
            bucket_cell::recovery::recover_version(&*bucket, parent_id, at, &ring).await.unwrap();
        let addresses: Vec<String> =
            (1..=hosts).map(|host| crate::peer(host).to_string()).collect();
        reads
            .into_iter()
            .map(|(sequence, part)| {
                let extent = ExtentId { cell: parent, sequence };
                let location = recovered.state.extents.get(&extent).expect("its location");
                let key = location.key.to_string();
                let number = location.offset / PART + part;
                let owner = cladefs::bucket::peers::owner_of(
                    addresses.iter().map(String::as_str),
                    &key,
                    number,
                );
                owner.expect("an owner").to_owned()
            })
            .collect()
    })
    .await
    .unwrap()
}

/// Scenario 2: 4-node distributed cluster with `CLADEFSD_PEERS` (1 ms LAN vs 40 ms R2 WAN).
///
/// Directly tests how CladeFS's existing distributed cooperative peer cache (`CLADEFSD_PEERS`)
/// behaves when a large base is freshly captured on `host1` and forked on cold nodes `host2..host4`:
///
/// - **Step 1 (`host2` forks newly captured base):** `host1` already adopted 100% of the 12
///   segments into its local `PartCache`, yet rendezvous hashing assigns ~75% of parts to
///   `{host2, host3, host4}` (all cold). Only ~25% of parts hit `host1` over 1 ms LAN without
///   touching R2; the remaining ~75% still miss to R2 at 40 ms WAN RTT.
/// - **Step 2 (`host3` forks same base, same 48-part working set):** Distributed peer cache IS warm
///   for those 48 parts -> near-zero R2 GETs and dramatically lower virtual latency.
/// - **Step 3 (`host4` forks same base, reads the *other* 48 untouched parts):** Without background
///   base hydration, the untouched half is still cold across `{host2, host3, host4}` and hits R2
///   ~75% of the time again.
#[madsim::test]
async fn cold_cluster_4_nodes_newly_captured_base_distributed_peer_cache() {
    let (bucket, wan) = wan_world();
    configure_lan_latency();
    let (nodes, _roots) = hosts_keeping(4, &bucket, Kept::peers(4));
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 12u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    // Split the 12-segment base into two segment-disjoint halves (segments 0..6 vs 6..12),
    // matching two workloads touching different subtrees of a large build base (so Step 1's
    // intra-segment read-ahead and read-evidence recording cannot pre-warm half B).
    let half_extents = base.extents / 2;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xD157_CACE);
    let mut half_a: Vec<(u64, u64)> =
        (1..=half_extents).flat_map(|seq| [(seq, 0), (seq, 1)]).collect();
    half_a.shuffle(&mut rng);

    let mut half_b: Vec<(u64, u64)> =
        (half_extents + 1..=base.extents).flat_map(|seq| [(seq, 0), (seq, 1)]).collect();
    half_b.shuffle(&mut rng);

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    let parent = base.parent;
    let version = base.version;

    // --- Step 1: host2 forks the freshly captured base cold and reads half A (48 parts) ---
    wan.reset_metrics();
    let before_s1: Vec<_> = nodes.iter().map(snapshot_node).collect();
    let s1_start = madsim::time::Instant::now();
    let reads_a = half_a.clone();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            for (seq, part) in reads_a {
                let extent = ExtentId { cell: parent, sequence: seq };
                let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                verify_part_header(seq, part, &bytes);
            }
            g.close();
        })
        .await
        .unwrap();
    let s1_elapsed = s1_start.elapsed();
    madsim::time::sleep(Duration::from_millis(300)).await;
    let s1_wan = wan.snapshot();
    let s1_deltas: Vec<_> =
        nodes.iter().enumerate().map(|(i, n)| delta_node(before_s1[i], snapshot_node(n))).collect();
    let s1_cluster_bucket_parts: u64 = s1_deltas.iter().map(|d| d.bucket_parts).sum();
    eprintln!(
        "[cold_base/4node_step1_cold_host2] 48 parts (half A): virtual={s1_elapsed:?}, \
         wan_gets={} (tails={}, bytes={} MiB), cluster_bucket_parts={s1_cluster_bucket_parts}, \
         host1(cache={}, bucket={}), host2(peer={}, bucket={}, asked={}, given={}), \
         host3(bucket={}), host4(bucket={})",
        s1_wan.gets,
        s1_wan.tail_gets,
        s1_wan.get_bytes >> 20,
        s1_deltas[0].part_cache_parts,
        s1_deltas[0].bucket_parts,
        s1_deltas[1].peer_parts,
        s1_deltas[1].bucket_parts,
        s1_deltas[1].peers_asked,
        s1_deltas[1].peers_given,
        s1_deltas[2].bucket_parts,
        s1_deltas[3].bucket_parts,
    );
    assert!(
        s1_deltas[0].part_cache_parts > 0,
        "expected host1 to serve its rendezvous-owned parts from its adopted PartCache"
    );
    assert!(
        s1_cluster_bucket_parts >= 24,
        "expected >= 24 of 48 parts (~75% outside host1's 1/4 ring share) to miss to R2, got {s1_cluster_bucket_parts}"
    );
    assert!(
        s1_deltas[2].bucket_parts > 0 && s1_deltas[3].bucket_parts > 0,
        "expected cold peer owners host3 ({}) and host4 ({}) to miss to R2 on host2's reads",
        s1_deltas[2].bucket_parts,
        s1_deltas[3].bucket_parts,
    );
    // Board 15591: Prometheus `cladefsd_peer_served_parts_by_source_total` exposes true peer
    // cache hits vs cold-peer R2 pass-throughs (which `outcome="given"` alone hides).
    let h1_served_cache = scrape_prom_u64(
        &nodes[0],
        "cladefsd_peer_served_parts_by_source_total{source=\"part_cache\"}",
    );
    let h1_served_bucket =
        scrape_prom_u64(&nodes[0], "cladefsd_peer_served_parts_by_source_total{source=\"bucket\"}");
    let cold_peers_served_bucket =
        scrape_prom_u64(&nodes[2], "cladefsd_peer_served_parts_by_source_total{source=\"bucket\"}")
            + scrape_prom_u64(
                &nodes[3],
                "cladefsd_peer_served_parts_by_source_total{source=\"bucket\"}",
            );
    assert!(
        h1_served_cache > 0 && h1_served_bucket == 0,
        "expected host1 to serve peers from local part_cache with 0 bucket pass-throughs \
         (part_cache={h1_served_cache}, bucket={h1_served_bucket})"
    );
    let expected_cold_peer_bucket_parts = s1_deltas[2].bucket_parts + s1_deltas[3].bucket_parts;
    assert_eq!(
        cold_peers_served_bucket, expected_cold_peer_bucket_parts,
        "expected Prometheus peer_served_parts_by_source{{source=\"bucket\"}} on cold host3+host4 \
         to match every cold-peer R2 pass-through (got {cold_peers_served_bucket}, expected \
         {expected_cold_peer_bucket_parts})"
    );

    // --- Step 2: host3 forks the same base and reads the SAME half A (now warm in cluster!) ---
    wan.reset_metrics();
    let before_s2: Vec<_> = nodes.iter().map(snapshot_node).collect();
    let peer_bucket_before_s2: u64 = [0, 1, 3]
        .iter()
        .map(|&i| {
            scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"bucket\"}",
            )
        })
        .sum();
    let peer_warm_before_s2: u64 = [0, 1, 3]
        .iter()
        .map(|&i| {
            scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"memory\"}",
            ) + scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"part_cache\"}",
            )
        })
        .sum();
    let s2_start = madsim::time::Instant::now();
    let reads_a2 = half_a.clone();
    nodes[2]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            for (seq, part) in reads_a2 {
                let extent = ExtentId { cell: parent, sequence: seq };
                let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                verify_part_header(seq, part, &bytes);
            }
            g.close();
        })
        .await
        .unwrap();
    let s2_elapsed = s2_start.elapsed();
    madsim::time::sleep(Duration::from_millis(300)).await;
    let s2_wan = wan.snapshot();
    let s2_deltas: Vec<_> =
        nodes.iter().enumerate().map(|(i, n)| delta_node(before_s2[i], snapshot_node(n))).collect();
    let s2_cluster_bucket_parts: u64 = s2_deltas.iter().map(|d| d.bucket_parts).sum();
    eprintln!(
        "[cold_base/4node_step2_warm_host3] 48 parts (half A, warm cluster): virtual={s2_elapsed:?}, \
         wan_gets={} (tails={}), cluster_bucket_parts={s2_cluster_bucket_parts}, \
         host3(peer={}, mem={}, cache={}, bucket={})",
        s2_wan.gets,
        s2_wan.tail_gets,
        s2_deltas[2].peer_parts,
        s2_deltas[2].mem_parts,
        s2_deltas[2].part_cache_parts,
        s2_deltas[2].bucket_parts,
    );
    assert!(
        s2_deltas[2].peer_parts + s2_deltas[2].mem_parts + s2_deltas[2].part_cache_parts >= 40,
        "expected host3 to serve warm half A predominantly from peers + local memory/PartCache \
         (got peer={}, mem={}, cache={})",
        s2_deltas[2].peer_parts,
        s2_deltas[2].mem_parts,
        s2_deltas[2].part_cache_parts
    );
    assert!(
        s2_cluster_bucket_parts <= 4,
        "expected warm-cluster host3 to incur near-zero R2 part GETs, got {s2_cluster_bucket_parts}"
    );
    assert!(
        s2_elapsed * 2 < s1_elapsed,
        "expected warm-cluster host3 ({s2_elapsed:?}) to be >2x faster than cold host2 ({s1_elapsed:?})"
    );
    let peer_bucket_after_s2: u64 = [0, 1, 3]
        .iter()
        .map(|&i| {
            scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"bucket\"}",
            )
        })
        .sum();
    let peer_warm_after_s2: u64 = [0, 1, 3]
        .iter()
        .map(|&i| {
            scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"memory\"}",
            ) + scrape_prom_u64(
                &nodes[i],
                "cladefsd_peer_served_parts_by_source_total{source=\"part_cache\"}",
            )
        })
        .sum();
    assert_eq!(
        peer_bucket_after_s2 - peer_bucket_before_s2,
        0,
        "warm Step 2 peers must have 0 bucket pass-throughs"
    );
    // Every part host3 was given by a peer, its peers served warm. How many that is depends on
    // how many of half A's parts the seed's keys give host3 itself as their rendezvous owner,
    // which it has in its own PartCache from Step 1's pass-throughs (28 of 48 at seed 62): at
    // least each part of half A a peer owns, which host3 held nothing of before, asked of that
    // peer, or of the bucket if it failed to answer.
    assert_eq!(
        peer_warm_after_s2 - peer_warm_before_s2,
        s2_deltas[2].peer_parts,
        "warm Step 2 peers must serve from memory/part_cache every part host3 was given by a peer"
    );
    let owners = part_owners(&nodes[2], &bucket, parent, version, half_a.clone(), 4).await;
    let host3 = crate::peer(3).to_string();
    let peer_owned = owners.iter().filter(|owner| **owner != host3).count() as u64;
    assert!(
        s2_deltas[2].peer_parts + s2_deltas[2].bucket_parts >= peer_owned,
        "host3 must ask peers (or the bucket) for each of the {peer_owned} parts of half A its \
         peers own (got peer={}, bucket={})",
        s2_deltas[2].peer_parts,
        s2_deltas[2].bucket_parts,
    );
    assert_eq!(
        scrape_prom_u64(&nodes[2], "cladefsd_base_hydration_promotions_total{stage=\"1\"}"),
        0,
        "warm peer cluster hits must not trigger redundant R2 base hydration on host3"
    );

    // --- Step 3: host4 forks same base and reads untouched half B (still cold in cluster!) ---
    wan.reset_metrics();
    let before_s3: Vec<_> = nodes.iter().map(snapshot_node).collect();
    let s3_start = madsim::time::Instant::now();
    nodes[3]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            for (seq, part) in half_b {
                let extent = ExtentId { cell: parent, sequence: seq };
                let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                verify_part_header(seq, part, &bytes);
            }
            g.close();
        })
        .await
        .unwrap();
    let s3_elapsed = s3_start.elapsed();
    madsim::time::sleep(Duration::from_millis(300)).await;
    let s3_wan = wan.snapshot();
    let s3_deltas: Vec<_> =
        nodes.iter().enumerate().map(|(i, n)| delta_node(before_s3[i], snapshot_node(n))).collect();
    let s3_cluster_bucket_parts: u64 = s3_deltas.iter().map(|d| d.bucket_parts).sum();
    eprintln!(
        "[cold_base/4node_step3_untouched_halfB_host4] 48 parts (half B): virtual={s3_elapsed:?}, \
         wan_gets={} (tails={}), cluster_bucket_parts={s3_cluster_bucket_parts}, \
         host4(peer={}, bucket={})",
        s3_wan.gets, s3_wan.tail_gets, s3_deltas[3].peer_parts, s3_deltas[3].bucket_parts,
    );
    assert!(
        s3_cluster_bucket_parts >= 24,
        "expected untouched half B (segments 6..12) to still suffer ~75% cold R2 misses across cluster, got {s3_cluster_bucket_parts}"
    );
    assert!(
        s3_elapsed > s2_elapsed * 2,
        "expected untouched half B ({s3_elapsed:?}) to remain >2x slower than warm half A ({s2_elapsed:?})"
    );
}

/// Scenario 3 (board 15557 reproducer): Foreground `Priority::Demand` latency under 128 concurrent
/// `Priority::Ahead` fetches (matching `evidence::prefetch`'s `PREFETCHED_AT_ONCE = 128` against
/// `Budget`'s 64-slot limit).
///
/// Evinces:
/// - `Budget::admit` currently lets `Priority::Ahead` fill all 64 in-flight slots, forcing newly
///   arriving foreground `Priority::Demand` reads to wait for an in-flight `Ahead` GET to finish
///   before starting their own WAN RTT (~2× latency inflation vs uncontended ~1× WAN RTT).
/// - `Fetching::part` also inserts `Priority::Ahead` stored bytes into the 64 MiB `PartMemory`
///   LRU (`RECENT`), competing with foreground demand entries.
#[madsim::test]
async fn cold_fork_foreground_demand_latency_under_ahead_saturation() {
    let (bucket, wan) = wan_world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::part_cache());
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    // 20 segments × 4 extents × 2 MiB = 160 MiB (80 extents, 160 × 1 MiB parts):
    // - Segments 1–2  (extents 1..=8):   uncontended foreground Demand probes
    // - Segments 3–18 (extents 9..=72):  128 parts for Priority::Ahead saturation
    // - Segments 19–20 (extents 73..=80): contended foreground Demand probes
    let segments = 20u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    let parent = base.parent;
    let version = base.version;
    let bucket_for_h2 = bucket.clone();

    let (uncontended_max, contended_max, recent_before_ahead, recent_after_ahead) = nodes[1]
        .spawn(async move {
            let daemon = current_daemon().expect("host2 daemon");
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();

            let parent_id = CellId { tenant: 0, id: parent };
            let head = bucket_cell::head::get(&*bucket_for_h2, parent_id)
                .await
                .unwrap()
                .expect("parent head");
            let at = head.versions.iter().find(|v| v.id == version).expect("parent version").at;
            let ring = cladefs::bucket::memory_on(daemon.host()).keys().ring();
            let recovered =
                bucket_cell::recovery::recover_version(&*bucket_for_h2, parent_id, at, &ring)
                    .await
                    .unwrap();

            // Warm tails of probe segments 1, 2, 19, 20 via their first extent (part 0), leaving
            // extents 3, 4 (seg 1), 7, 8 (seg 2), 75, 76 (seg 19), 79, 80 (seg 20) completely cold.
            for primer_seq in [1u64, 5, 73, 77] {
                let extent = ExtentId { cell: parent, sequence: primer_seq };
                let bytes = g.read(extent, 0, 4096).await.unwrap();
                verify_part_header(primer_seq, 0, &bytes);
            }
            // Wait for any window=1 read-ahead triggered by primers to settle.
            madsim::time::sleep(Duration::from_millis(250)).await;

            // --- Uncontended Demand baseline (4 cold parts on warm-tail segments 1 & 2) ---
            let mut uncontended = Vec::new();
            for seq in [3u64, 4, 7, 8] {
                let extent = ExtentId { cell: parent, sequence: seq };
                let t0 = madsim::time::Instant::now();
                let bytes = g.read(extent, 0, 4096).await.unwrap();
                uncontended.push(t0.elapsed());
                verify_part_header(seq, 0, &bytes);
            }
            madsim::time::sleep(Duration::from_millis(250)).await;

            let recent_before = cladefs::bucket::memory_on(daemon.host()).recent_bytes();
            let cache = daemon.part_cache().expect("host2 part cache");
            let fetcher = cladefs::bucket::HostFetcher::new_on(
                daemon.host(),
                bucket_for_h2.clone(),
                Some(cache.clone()),
            )
            .unwrap();

            // --- Launch 128 concurrent Priority::Ahead fetches across segments 3–18 ---
            let mut ahead_tasks = Vec::with_capacity(128);
            let mut ahead_keys = Vec::with_capacity(128);
            for seq in 9..=72u64 {
                let id = ExtentId { cell: parent, sequence: seq };
                let loc = recovered.state.extents.get(&id).unwrap().clone();
                for part in 0..2u64 {
                    let f = fetcher.clone();
                    let loc_clone = loc.clone();
                    ahead_keys.push((loc.key.to_string(), loc.offset / PART + part));
                    ahead_tasks.push(madsim::task::spawn(async move {
                        f.fetch_ahead(id, &loc_clone, part * PART, PART)
                            .await
                            .expect("fetch_ahead in Scenario 3 must succeed")
                    }));
                }
            }
            // Let Priority::Ahead saturate all 64 slots of Budget (tails + first wave of parts).
            madsim::time::sleep(Duration::from_millis(5)).await;

            // --- Contended Demand probes while 128 Ahead fetches saturate Budget ---
            let mut contended = Vec::new();
            for seq in [75u64, 76, 79, 80] {
                let extent = ExtentId { cell: parent, sequence: seq };
                let t0 = madsim::time::Instant::now();
                let bytes = g.read(extent, 0, 4096).await.unwrap();
                contended.push(t0.elapsed());
                verify_part_header(seq, 0, &bytes);
            }

            for task in ahead_tasks {
                task.await.expect("ahead task must not panic");
            }
            for (key, part) in ahead_keys {
                assert!(
                    cache.holds(&key, part),
                    "expected ahead-fetched {key} part {part} to be held in PartCache \
                     (review 372 finding 2232)"
                );
            }
            let recent_after = cladefs::bucket::memory_on(daemon.host()).recent_bytes();
            g.close();

            let uncontended_max = uncontended.into_iter().max().unwrap();
            let contended_max = contended.into_iter().max().unwrap();
            (uncontended_max, contended_max, recent_before, recent_after)
        })
        .await
        .unwrap();

    let snap = wan.snapshot();
    eprintln!(
        "[cold_base/qos_ahead_saturation] uncontended_max={uncontended_max:?}, \
         contended_max={contended_max:?}, peak_inflight_gets={}, \
         part_memory_before={} MiB, part_memory_after={} MiB",
        snap.peak_in_flight_gets,
        recent_before_ahead >> 20,
        recent_after_ahead >> 20,
    );
    // Verified board 15557 QoS contract:
    // 1) `AheadLimits` reserves half of the 64-slot Budget for foreground Demand (idle_requests=32)
    //    and throttles Ahead while Demand is active, so peak in-flight stays well below 64.
    // 2) Contended foreground Demand latency stays right near the uncontended ~1× WAN RTT baseline
    //    (down from +35.6 ms queueing inflation before board 15557).
    // 3) Bulk `fetch_ahead` writes `PartCacheOnly` without polluting the 64 MiB PartMemory LRU
    //    (down from +45 MiB pollution before board 15557).
    assert!(
        snap.peak_in_flight_gets <= 36,
        "expected AheadLimits to reserve foreground Demand headroom (<= 36 peak in-flight), \
         got peak {}",
        snap.peak_in_flight_gets
    );
    assert!(
        contended_max >= Duration::from_millis(35),
        "expected contended Demand probes to genuinely hit WAN (not pre-cached), got {contended_max:?}"
    );
    assert!(
        contended_max <= uncontended_max + Duration::from_millis(10),
        "expected contended Demand max ({contended_max:?}) to incur negligible queueing delay \
         under 128 Ahead fetches vs uncontended ({uncontended_max:?})"
    );
    assert!(
        recent_after_ahead <= recent_before_ahead + (12 << 20),
        "expected PartCacheOnly fetch_ahead not to pollute PartMemory LRU \
         (before={} MiB, after={} MiB)",
        recent_before_ahead >> 20,
        recent_after_ahead >> 20
    );
    // Board 15591: assert directly against host2's live Prometheus exposition metrics.
    let demand_waits =
        scrape_prom_u64(&nodes[1], "cladefsd_fetch_budget_wait_events_total{priority=\"demand\"}");
    let ahead_waits =
        scrape_prom_u64(&nodes[1], "cladefsd_fetch_budget_wait_events_total{priority=\"ahead\"}");
    let unpacked_evictions =
        scrape_prom_u64(&nodes[1], "cladefsd_part_memory_evictions_total{kind=\"unpacked\"}");
    assert_eq!(
        demand_waits, 0,
        "foreground Demand must experience 0 budget queue wait events under Ahead saturation"
    );
    assert!(
        ahead_waits > 0,
        "expected 128 concurrent Ahead fetches to queue under AheadLimits (got {ahead_waits})"
    );
    assert_eq!(
        unpacked_evictions, 0,
        "PartCacheOnly fetch_ahead must not evict foreground unpacked entries from PartMemory"
    );
}

/// Scenario 4: Short-lived ephemeral fork guardrail on a 4-node cluster.
///
/// An ephemeral fork on cold `host2` reads only 4 × 2 MiB extents (8 MiB) across 2 segments and
/// exits immediately. Establishes the baseline guardrail ensuring future adaptive hydration
/// (board 15562) keeps short-lived ephemeral forks in Stage 0 without pulling the whole base.
#[madsim::test]
async fn cold_fork_short_lived_ephemeral_stays_bounded() {
    let (bucket, wan) = wan_world();
    configure_lan_latency();
    let (nodes, _roots) = hosts_keeping(4, &bucket, Kept::ephemeral(4));
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 12u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);

    let parent = base.parent;
    let version = base.version;
    let child = mgr
        .spawn(async move {
            let mut h2 = connect(2).await;
            h2.fork_cell(ForkCellRequest {
                version,
                tenant: 0,
                cell: parent,
                persistent: Some(false),
                ..ForkCellRequest::default()
            })
            .await
            .unwrap()
            .into_inner()
            .cell
        })
        .await
        .unwrap();

    // Measure everything triggered by opening + running the short-lived ephemeral fork (excluding
    // one-time fork_cell version metadata recovery).
    wan.reset_metrics();
    let before: Vec<_> = nodes.iter().map(snapshot_node).collect();
    let start = madsim::time::Instant::now();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(CellId { tenant: 0, id: child }).await.unwrap(), child);
            // Read only 4 extents (2 in seg 1, 2 in seg 2 = 8 MiB) and exit immediately.
            for seq in [1u64, 2, 5, 6] {
                let extent = ExtentId { cell: parent, sequence: seq };
                let bytes = g.read(extent, 0, 4096).await.unwrap();
                verify_part_header(seq, 0, &bytes);
            }
            g.close();
        })
        .await
        .unwrap();
    let elapsed = start.elapsed();
    madsim::time::sleep(Duration::from_millis(300)).await;
    let snap = wan.snapshot();
    let deltas: Vec<_> =
        nodes.iter().enumerate().map(|(i, n)| delta_node(before[i], snapshot_node(n))).collect();
    let cluster_bucket_parts: u64 = deltas.iter().map(|d| d.bucket_parts).sum();
    eprintln!(
        "[cold_base/short_ephemeral_4node] 4 extents (8 MiB) then close: virtual={elapsed:?}, \
         wan_gets={} (range={}, tails={}, bytes={} MiB), cluster_bucket_parts={cluster_bucket_parts}",
        snap.gets,
        snap.range_gets,
        snap.tail_gets,
        snap.get_bytes >> 20,
    );
    // Must stay tightly bounded to the 2 touched segments (<= 16 parts / <= 20 MiB), nowhere near
    // the 96-part / 96 MiB full base.
    assert!(
        cluster_bucket_parts <= 16,
        "short-lived ephemeral fork reading 4 extents must not hydrate the full 96-part base \
         (got {cluster_bucket_parts} cluster bucket parts)"
    );
    assert!(
        snap.get_bytes <= 20 << 20,
        "short-lived ephemeral fork must stay <= 20 MiB of R2 GET bytes (got {} MiB)",
        snap.get_bytes >> 20
    );
    assert_eq!(
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"1\"}"),
        0,
        "short-lived ephemeral fork must stay strictly in Stage 0 (0 Stage 1 promotions)"
    );
    assert_eq!(
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"2\"}"),
        0,
        "short-lived ephemeral fork must stay strictly in Stage 0 (0 Stage 2 promotions)"
    );
}

/// Scenario 5: Concurrent cold forks across multiple nodes in a 4-node peer cluster.
///
/// `host2` and `host3` concurrently fork the cold base and read the same 32 parts across 8
/// segments at the exact same virtual time. Verifies cluster-wide flight coalescing through
/// rendezvous peer owners: each cold part is fetched from R2 at most once cluster-wide.
#[madsim::test]
async fn cold_cluster_concurrent_forks_coalesce_bucket_fetches_across_peers() {
    let (bucket, wan) = wan_world();
    configure_lan_latency();
    let (nodes, _roots) = hosts_keeping(4, &bucket, Kept::peers(4));
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 8u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    // Derive each host's exact rendezvous-owned share of the 32 exercised `(segment, part)` pairs
    // across all 4 configured peers before enabling WAN latency or snapshotting metrics (board
    // 16727, review 877 #5111). Each 8-part segment holds 4 × 2 MiB extents at parts 0..2, 2..4,
    // 4..6, 6..8; reading offset 0 of non-adjacent extents `[first, first + 2]` demands parts 0
    // and 4 and triggers `window = 1` read-ahead on parts 1 and 5.
    let parent_id = CellId { tenant: 0, id: base.parent };
    let mut seg_keys: Vec<String> = Vec::new();
    for meta in bucket_cell::bucket::list(&*bucket, &parent_id.prefix()).await.unwrap() {
        if matches!(bucket_cell::layout::kind(&meta.key), bucket_cell::layout::Kind::Segment { .. })
            && meta.size > PART
        {
            let tail = bucket_cell::object::tail(&*bucket, &meta.key)
                .await
                .unwrap()
                .expect("data segment has a readable tail");
            assert_eq!(
                tail.parts.frame.parts(),
                extents_per_seg * 2,
                "expected data segment {} to span {} parts",
                meta.key,
                extents_per_seg * 2
            );
            seg_keys.push(meta.key);
        }
    }
    seg_keys.sort();
    assert_eq!(
        seg_keys.len(),
        segments as usize,
        "expected {segments} data segment objects for parent {parent_id}"
    );
    let peer_addrs: [String; 4] = std::array::from_fn(|i| crate::peer((i + 1) as u8).to_string());
    let mut expected_owner_parts = [0u64; 4];
    for seg_key in &seg_keys {
        for part in [0u64, 1, 4, 5] {
            let owner = cladefs::bucket::peers::owner_of(
                peer_addrs.iter().map(String::as_str),
                seg_key,
                part,
            )
            .expect("4-peer ring is non-empty");
            let idx = peer_addrs.iter().position(|addr| addr == owner).unwrap();
            expected_owner_parts[idx] += 1;
        }
    }
    let expected_exercised: u64 = expected_owner_parts.iter().sum();
    assert_eq!(expected_exercised, segments * 4);

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    wan.reset_metrics();
    let before: Vec<_> = nodes.iter().map(snapshot_node).collect();

    // Target 16 extents (2 non-adjacent extents per segment × 8 segments, part 0 each = 16 parts)
    // read concurrently by both host2 and host3.
    let targets: Vec<u64> = (0..segments)
        .flat_map(|seg| {
            let first = seg * extents_per_seg + 1;
            [first, first + 2]
        })
        .collect();
    let parent = base.parent;
    let version = base.version;

    let start = madsim::time::Instant::now();
    let t_h2 = targets.clone();
    let h2 = nodes[1].spawn(async move {
        let g = guest().await;
        let _child =
            g.open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20).await.unwrap();
        for seq in t_h2 {
            let extent = ExtentId { cell: parent, sequence: seq };
            let bytes = g.read(extent, 0, 4096).await.unwrap();
            verify_part_header(seq, 0, &bytes);
        }
        g.close();
    });
    let t_h3 = targets.clone();
    let h3 = nodes[2].spawn(async move {
        let g = guest().await;
        let _child =
            g.open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20).await.unwrap();
        for seq in t_h3 {
            let extent = ExtentId { cell: parent, sequence: seq };
            let bytes = g.read(extent, 0, 4096).await.unwrap();
            verify_part_header(seq, 0, &bytes);
        }
        g.close();
    });
    let (r2, r3) = futures::future::join(h2, h3).await;
    r2.unwrap();
    r3.unwrap();
    let elapsed = start.elapsed();
    madsim::time::sleep(Duration::from_millis(300)).await;

    let snap = wan.snapshot();
    let deltas: Vec<_> =
        nodes.iter().enumerate().map(|(i, n)| delta_node(before[i], snapshot_node(n))).collect();
    let total_bucket_parts: u64 = deltas.iter().map(|d| d.bucket_parts).sum();
    let total_parts = segments * extents_per_seg * 2;
    let max_part_gets = wan.max_part_range_gets();
    eprintln!(
        "[cold_base/4node_concurrent_h2_h3] 2 concurrent forks × 16 extents (8 segs / {total_parts} parts): \
         virtual={elapsed:?}, wan_gets={} (tails={}, bytes={} MiB, peak_inflight={}, max_part_gets={max_part_gets}), \
         cluster_bucket_parts={total_bucket_parts}, \
         h1(cache={}, bucket={}), h2(peer={}, bucket={}), h3(peer={}, bucket={}), h4(bucket={})",
        snap.gets,
        snap.tail_gets,
        snap.get_bytes >> 20,
        snap.peak_in_flight_gets,
        deltas[0].part_cache_parts,
        deltas[0].bucket_parts,
        deltas[1].peer_parts,
        deltas[1].bucket_parts,
        deltas[2].peer_parts,
        deltas[2].bucket_parts,
        deltas[3].bucket_parts,
    );
    // 1) host1 serves its exact rendezvous-owned share purely from its adopted PartCache (0 R2
    //    GETs; note `deltas[0].part_cache_parts` can exceed distinct host1 parts when both peers
    //    issue `ahead: true` RPCs with `keep_in_memory = false`).
    assert_eq!(
        deltas[0].bucket_parts, 0,
        "expected host1 to serve its ring share ({}) from PartCache without hitting R2 \
         (cache={}, bucket={})",
        expected_owner_parts[0], deltas[0].part_cache_parts, deltas[0].bucket_parts
    );
    if expected_owner_parts[0] > 0 {
        assert!(
            deltas[0].part_cache_parts >= expected_owner_parts[0],
            "expected host1 to serve at least its {} rendezvous-owned parts from PartCache \
             (got cache={})",
            expected_owner_parts[0],
            deltas[0].part_cache_parts
        );
    } else {
        assert_eq!(
            deltas[0].part_cache_parts, 0,
            "expected host1 to serve 0 PartCache parts when its rendezvous share is 0 \
             (got cache={})",
            deltas[0].part_cache_parts
        );
    }
    // 2) Third-party rendezvous owner host4 coalesces concurrent GetPart RPCs from host2 and host3
    //    (both hit `stored_part` with `need_stored = true`), fetching its exact ring share once
    //    from R2 (board 16727, review 877 #5111).
    assert_eq!(
        deltas[3].bucket_parts, expected_owner_parts[3],
        "expected third-party rendezvous owner host4 to fetch exactly its {} ring-owned parts \
         from R2 (got {})",
        expected_owner_parts[3], deltas[3].bucket_parts
    );
    // 3) Both concurrent forks satisfy 100% of peer-owned parts over 1 ms LAN with zero peer
    //    misses/fallbacks and match their exact rendezvous-owned bucket vs peer shares (board
    //    16727, review 877 #5111).
    assert!(
        deltas[1].peers_given == deltas[1].peers_asked
            && deltas[2].peers_given == deltas[2].peers_asked,
        "expected zero peer fallbacks on host2 (asked={}, given={}) and host3 (asked={}, given={})",
        deltas[1].peers_asked,
        deltas[1].peers_given,
        deltas[2].peers_asked,
        deltas[2].peers_given
    );
    assert_eq!(
        (deltas[1].bucket_parts, deltas[1].peer_parts),
        (expected_owner_parts[1], expected_exercised - expected_owner_parts[1]),
        "expected host2 bucket/peer split to match its rendezvous assignment {expected_owner_parts:?}"
    );
    assert_eq!(
        (deltas[2].bucket_parts, deltas[2].peer_parts),
        (expected_owner_parts[2], expected_exercised - expected_owner_parts[2]),
        "expected host3 bucket/peer split to match its rendezvous assignment {expected_owner_parts:?}"
    );
    // 4) Board 15572 + review 372 #2235: local demand reads (`need_stored = false`) and concurrent
    //    peer `GetPart` RPCs (`need_stored = true`) on the rendezvous owner coalesce into a single
    //    bucket GET, so cluster-wide bucket parts equal the exact non-host1 rendezvous share and
    //    no individual cold part range is ever fetched more than once cluster-wide.
    let expected_cluster_bucket_parts =
        expected_owner_parts[1] + expected_owner_parts[2] + expected_owner_parts[3];
    assert_eq!(
        total_bucket_parts, expected_cluster_bucket_parts,
        "expected cluster-wide bucket parts ({total_bucket_parts}) to equal the exact cold \
         rendezvous share ({expected_cluster_bucket_parts}, owners={expected_owner_parts:?})"
    );
    assert!(
        max_part_gets <= 1,
        "expected no individual cold part range to be fetched more than once across the cluster \
         (got max {max_part_gets} GETs for a single part range, review 372 finding 2235)"
    );
    // Board 15591: verify peer_stored coalescing directly in Prometheus across the cold nodes.
    let peer_stored_coalesced: u64 = (1..4)
        .map(|i| {
            scrape_prom_u64(
                &nodes[i],
                "cladefsd_fetch_flights_coalesced_total{kind=\"peer_stored\"}",
            )
        })
        .sum();
    assert!(
        peer_stored_coalesced > 0,
        "expected Prometheus fetch_flights_coalesced{{kind=\"peer_stored\"}} > 0 across concurrent forks"
    );
}

/// Scenario 6 (board 15561): Whole-segment single-GET hydration into `PartCache` under 40 ms WAN.
///
/// Hydrates all 12 cold segments (96 parts / 96 MiB) of the base on `host2` using
/// `HostFetcher::hydrate_object`:
/// - Issues exactly 1 full-object GET per segment (12 GETs total vs 145 GETs in Scenario 1).
/// - Leaves `PartMemory` LRU untouched (`0` bytes) while populating `PartCache`.
/// - Respects `Budget`'s `Ahead` byte cap (bounded peak concurrency).
/// - Subsequent full sequential + scattered reads across all 12 segments hit 100% local
///   `PartCache` with 0 bucket part/tail GETs and sub-100 ms virtual time.
#[madsim::test]
async fn cold_base_whole_segment_hydration_cuts_wan_gets_and_stalls() {
    let (bucket, wan) = wan_world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::part_cache());
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 12u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    let parent = base.parent;
    let version = base.version;
    let total_extents = base.extents;
    let bucket_for_h2 = bucket.clone();

    // Discover the base's 12 segment keys on host2 before resetting WAN counters.
    let seg_keys: Vec<String> = nodes[1]
        .spawn(async move {
            let daemon = current_daemon().expect("host2 daemon");
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            let parent_id = CellId { tenant: 0, id: parent };
            let head = bucket_cell::head::get(&*bucket_for_h2, parent_id)
                .await
                .unwrap()
                .expect("parent head");
            let at = head.versions.iter().find(|v| v.id == version).expect("parent version").at;
            let ring = cladefs::bucket::memory_on(daemon.host()).keys().ring();
            let recovered =
                bucket_cell::recovery::recover_version(&*bucket_for_h2, parent_id, at, &ring)
                    .await
                    .unwrap();
            let mut keys: Vec<String> =
                recovered.state.extents.values().map(|loc| loc.key.to_string()).collect();
            keys.sort();
            keys.dedup();
            g.close();
            keys
        })
        .await
        .unwrap();
    assert_eq!(seg_keys.len() as u64, segments, "expected {segments} distinct segment keys");

    // --- Phase A: Hydrate all 12 segments in parallel via `HostFetcher::hydrate_object` ---
    wan.reset_metrics();
    let hyd_start = madsim::time::Instant::now();
    let bucket_hyd = bucket.clone();
    let keys_hyd = seg_keys.clone();
    let (total_parts, total_gets, recent_after_hyd) = nodes[1]
        .spawn(async move {
            let daemon = current_daemon().expect("host2 daemon");
            let cache = daemon.part_cache().expect("host2 part cache");
            let fetcher = cladefs::bucket::HostFetcher::new_on(
                daemon.host(),
                bucket_hyd.clone(),
                Some(cache),
            )
            .unwrap();
            let mut tasks = Vec::with_capacity(keys_hyd.len());
            for key in keys_hyd {
                let f = fetcher.clone();
                tasks.push(madsim::task::spawn(
                    async move { f.hydrate_object(&key).await.unwrap() },
                ));
            }
            let mut parts = 0u64;
            let mut gets = 0u64;
            for t in tasks {
                let h = t.await.unwrap();
                parts += h.parts;
                gets += h.gets;
            }
            let recent = cladefs::bucket::memory_on(daemon.host()).recent_bytes();
            (parts, gets, recent)
        })
        .await
        .unwrap();
    let hyd_elapsed = hyd_start.elapsed();
    let hyd_wan = wan.snapshot();
    eprintln!(
        "[cold_base/whole_seg_hydrate] 12 segs / 96 MiB: virtual={hyd_elapsed:?}, \
         wan_gets={} (full={}, range={}, tails={}, bytes={} MiB, peak_inflight={}), \
         hydrated_parts={total_parts}, hydrated_gets={total_gets}, part_memory={} MiB",
        hyd_wan.gets,
        hyd_wan.full_gets,
        hyd_wan.range_gets,
        hyd_wan.tail_gets,
        hyd_wan.get_bytes >> 20,
        hyd_wan.peak_in_flight_gets,
        recent_after_hyd >> 20,
    );
    assert_eq!(total_parts, segments * extents_per_seg * 2);
    assert_eq!(total_gets, segments);
    assert_eq!(
        hyd_wan.gets, segments,
        "expected exactly {segments} full-object WAN GETs (1 per segment), got {}",
        hyd_wan.gets
    );
    assert_eq!(hyd_wan.tail_gets, 0, "whole-segment hydration must not issue separate tail GETs");
    assert_eq!(
        recent_after_hyd, 0,
        "whole-segment hydration must not pollute PartMemory LRU (got {recent_after_hyd} bytes)"
    );
    assert!(
        hyd_wan.peak_in_flight_gets <= 4,
        "whole-segment hydration must stay bounded by Budget Ahead bytes cap (got peak {})",
        hyd_wan.peak_in_flight_gets
    );
    // Board 15591: verify GET amplification & priority split directly in Prometheus.
    assert_eq!(
        scrape_prom_u64(&nodes[1], "cladefsd_fetch_bucket_gets_total{kind=\"whole\"}"),
        segments
    );
    assert_eq!(scrape_prom_u64(&nodes[1], "cladefsd_fetch_bucket_gets_total{kind=\"part\"}"), 0);
    assert_eq!(scrape_prom_u64(&nodes[1], "cladefsd_fetch_bucket_gets_total{kind=\"tail\"}"), 0);
    assert_eq!(
        scrape_prom_u64(
            &nodes[1],
            "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"ahead\"}"
        ),
        segments * extents_per_seg * 2
    );
    assert_eq!(
        scrape_prom_u64(
            &nodes[1],
            "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"demand\"}"
        ),
        0
    );
    assert_eq!(scrape_prom_u64(&nodes[1], "cladefsd_part_memory_bytes"), 0);

    // --- Phase B: Read all 96 parts on host2 -> 100% local PartCache, 0 bucket part/tail GETs ---
    wan.reset_metrics();
    let by_priority = |source: &str, priority: &str| {
        scrape_prom_u64(
            &nodes[1],
            &format!(
                "cladefsd_part_fetches_by_priority_total{{source=\"{source}\",priority=\"{priority}\"}}"
            ),
        )
    };
    let cache_demand_before = by_priority("part_cache", "demand");
    let cache_ahead_before = by_priority("part_cache", "ahead");
    let h2_before = snapshot_node(&nodes[1]);
    let read_start = madsim::time::Instant::now();
    let version2 = base.version2;
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version2, 256 << 20)
                .await
                .unwrap();
            for seq in 1..=total_extents {
                let extent = ExtentId { cell: parent, sequence: seq };
                for part in 0..2u64 {
                    let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                    verify_part_header(seq, part, &bytes);
                }
            }
            g.close();
        })
        .await
        .unwrap();
    let read_elapsed = read_start.elapsed();
    let h2_delta = delta_node(h2_before, snapshot_node(&nodes[1]));
    eprintln!(
        "[cold_base/post_hydrate_scan] 96 parts read from hydrated PartCache: virtual={read_elapsed:?}, \
         host2(bucket_parts={}, cache_parts={}, bucket_tails={})",
        h2_delta.bucket_parts, h2_delta.part_cache_parts, h2_delta.bucket_tails,
    );
    assert_eq!(h2_delta.bucket_parts, 0, "hydrated base must serve 0 parts from R2");
    assert_eq!(h2_delta.bucket_tails, 0, "hydrated base must serve 0 tails from R2");
    assert!(
        h2_delta.part_cache_parts >= total_extents * 2,
        "expected all {} parts served from local PartCache, got {}",
        total_extents * 2,
        h2_delta.part_cache_parts
    );
    assert_eq!(
        scrape_prom_u64(
            &nodes[1],
            "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"demand\"}"
        ),
        0,
        "post-hydration scan must experience 0 foreground demand R2 stalls"
    );
    // Each extent's part 0 is demanded, and its part 1, held in the local PartCache, is read ahead
    // with it on that first touch (board 15816's zero-amplification local read-ahead): Prometheus
    // records each of the 96 parts once, from part_cache, by the priority it was asked at.
    assert_eq!(
        (
            by_priority("part_cache", "demand") - cache_demand_before,
            by_priority("part_cache", "ahead") - cache_ahead_before,
        ),
        (total_extents, total_extents),
        "post-hydration scan must record every part served from part_cache in Prometheus: \
         (demand, ahead)"
    );
}

/// Scenario 7 (board 15562): End-to-end adaptive `BaseHydrator` verification:
/// - **Part A (automatic Stage 0 -> Stage 1 -> Stage 2 escalation):** A cold peerless node opens a
///   fork of a 12-segment (96 MiB) base, performs sustained cross-segment reads, and lets Stage 2
///   stream the remaining parent segments into disk `PartCache` via whole-object GETs (zero bucket
///   `LIST`s, zero `PartMemory` eviction). A second fork of the same base then scans all 96 parts
///   100% from local `PartCache` with 0 demand R2 misses in sub-50 ms virtual time.
/// - **Part B (`PartCache` capacity guardrail):** A cold node whose `PartCache` is capped at 32 MiB
///   (< remaining base size) refuses Stage 2 (`reason="capacity"`) and never enters an LRU
///   self-eviction thrash loop.
#[madsim::test]
async fn cold_base_adaptive_hydrator_escalates_and_respects_guardrails() {
    let (bucket, wan) = wan_world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::part_cache());
    let mgr = manager();
    wait_cluster_ready(&nodes).await;

    let segments = 12u64;
    let extents_per_seg = 4u64;
    let base = create_multi_segment_base(&nodes[0], &mgr, segments, extents_per_seg).await;
    let total_extents = base.extents;
    let parent = base.parent;
    let version = base.version;

    wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    wan.reset_metrics();

    // --- Part A: Cold fork drives sustained cross-segment reads -> Stage 1 -> Stage 2 ---
    // Read 48 distinct parts across segments 1..8 (part 0 of all 32 extents + part 1 of the first
    // 16 extents = 48 MiB < 64 MiB PartMemory LRU) with 4 concurrent foreground readers so Stage 1
    // background completion cannot race ahead and keep demand `Source::Bucket` misses under Stage
    // 2's 28 MiB threshold on fast seeds (board 15638), while leaving segments 9..12 (32 parts)
    // completely untouched before Stage 2 runs.
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xB45E_A7D0);
    let mut scattered_8segs: Vec<(u64, u64)> = (1..=(8 * extents_per_seg))
        .map(|seq| (seq, 0u64))
        .chain((1..=(4 * extents_per_seg)).map(|seq| (seq, 1u64)))
        .collect();
    scattered_8segs.shuffle(&mut rng);
    let wan_for_part_a = wan.clone();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            // Let one-time fork-open metadata / evidence::predict finish before measuring
            // BaseHydrator WAN requests (verifying 0 bucket LISTs).
            madsim::time::sleep(Duration::from_millis(120)).await;
            wan_for_part_a.reset_metrics();
            let g_ref = &g;
            futures::stream::iter(scattered_8segs)
                .map(|(seq, part)| async move {
                    let extent = ExtentId { cell: parent, sequence: seq };
                    let bytes = g_ref.read(extent, part * PART, 4096).await.unwrap();
                    verify_part_header(seq, part, &bytes);
                })
                .buffer_unordered(4)
                .collect::<Vec<()>>()
                .await;
            // Keep the fork alive briefly while Stage 2 finishes hydrating remaining segments
            // (including untouched segments 9..12) into disk PartCache via whole-object GETs.
            madsim::time::sleep(Duration::from_millis(800)).await;
            g.close();
        })
        .await
        .unwrap();

    let part_a_wan = wan.snapshot();
    let p1 = scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"1\"}");
    let p2 = scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"2\"}");
    let whole_parts =
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_parts_total{mode=\"whole\"}");
    let stopped_complete =
        scrape_prom_u64(&nodes[1], "cladefsd_base_hydration_stopped_total{reason=\"complete\"}");
    let unpacked_evictions =
        scrape_prom_u64(&nodes[1], "cladefsd_part_memory_evictions_total{kind=\"unpacked\"}");
    eprintln!(
        "[cold_base/adaptive_hydrator_partA] p1={p1}, p2={p2}, whole_parts={whole_parts}, \
         stopped_complete={stopped_complete}, wan_gets={} (full={}, lists={}), \
         part_memory_unpacked_evictions={unpacked_evictions}",
        part_a_wan.gets, part_a_wan.full_gets, part_a_wan.lists,
    );
    assert_eq!(part_a_wan.lists, 0, "BaseHydrator must never issue bucket LISTs");
    assert_eq!(
        p1, 1,
        "expected exactly 1 Stage 1 promotion without re-promotion thrash (got {p1})"
    );
    assert_eq!(
        p2, 1,
        "expected exactly 1 Stage 2 promotion without re-promotion thrash (got {p2})"
    );
    assert!(
        whole_parts >= 32,
        "expected Stage 2 to hydrate untouched segments 9..12 (>= 32 parts) via whole-object GETs, \
         got {whole_parts}"
    );
    assert_eq!(
        stopped_complete, 1,
        "expected Stage 2 to finish cleanly once with reason=complete (got {stopped_complete})"
    );
    assert_eq!(
        unpacked_evictions, 0,
        "BaseHydrator must hydrate PartCacheOnly without evicting foreground PartMemory entries"
    );

    // Second fork of the same base on host2 now reads ALL 96 parts (including segments 9..12 that
    // the first fork never touched!) -> 100% local PartCache, 0 R2 GETs!
    let before_second = snapshot_node(&nodes[1]);
    let second_elapsed = nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: parent }, version, 256 << 20)
                .await
                .unwrap();
            let start = madsim::time::Instant::now();
            for seq in 1..=total_extents {
                let extent = ExtentId { cell: parent, sequence: seq };
                for part in 0..2u64 {
                    let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                    verify_part_header(seq, part, &bytes);
                }
            }
            let elapsed = start.elapsed();
            g.close();
            elapsed
        })
        .await
        .unwrap();
    let second_delta = delta_node(before_second, snapshot_node(&nodes[1]));
    eprintln!(
        "[cold_base/adaptive_hydrator_second_fork] all 96 parts: virtual={second_elapsed:?}, \
         bucket_parts={}, bucket_tails={}, part_cache_parts={}, mem_parts={}",
        second_delta.bucket_parts,
        second_delta.bucket_tails,
        second_delta.part_cache_parts,
        second_delta.mem_parts,
    );
    assert_eq!(second_delta.bucket_parts, 0, "hydrated base must serve 0 parts from R2");
    assert_eq!(second_delta.bucket_tails, 0, "hydrated base must serve 0 tails from R2");
    // Segments 1..8 (64 parts) are already warm in `ExtentCache` RAM from the first fork, while
    // all 32 previously untouched parts of segments 9..12 must be served from `PartCache` hydrated
    // by Stage 2 with zero R2 GETs.
    assert!(
        second_delta.part_cache_parts >= 32,
        "expected >= 32 previously untouched parts (segments 9..12) served from hydrated PartCache, \
         got {}",
        second_delta.part_cache_parts
    );
    assert!(
        second_elapsed < Duration::from_millis(50),
        "second fork reading all 96 parts from hydrated ExtentCache+PartCache should complete in \
         <50 ms, got {second_elapsed:?}"
    );
}

/// Scenario 8 (board 15562): `PartCache` capacity guardrail — a cold node whose `PartCache` is
/// capped at 32 MiB (< 75% of the remaining 96 MiB base) refuses Stage 2 (`reason="capacity"`)
/// and never enters an LRU self-eviction thrash loop.
#[madsim::test]
async fn cold_base_adaptive_hydrator_respects_part_cache_capacity_guardrail() {
    let segments = 12u64;
    let extents_per_seg = 4u64;
    let (tight_bucket, tight_wan) = wan_world();
    let tight_kept = Kept { part_cache: true, cache_bytes: Some(32 << 20), ..Kept::NONE };
    let (tight_nodes, _tight_roots) = hosts_keeping(2, &tight_bucket, tight_kept);
    let tight_mgr = manager();
    wait_cluster_ready(&tight_nodes).await;
    let tight_base =
        create_multi_segment_base(&tight_nodes[0], &tight_mgr, segments, extents_per_seg).await;
    tight_wan.set_wan(WAN_RTT, WAN_BYTES_PER_SEC);
    tight_wan.reset_metrics();

    let tight_parent = tight_base.parent;
    let tight_ver = tight_base.version2;
    tight_nodes[1]
        .spawn(async move {
            let g = guest().await;
            let _child = g
                .open_forked(0, CellId { tenant: 0, id: tight_parent }, tight_ver, 256 << 20)
                .await
                .unwrap();
            for seq in 1..=(8 * extents_per_seg) {
                let extent = ExtentId { cell: tight_parent, sequence: seq };
                for part in 0..2u64 {
                    let bytes = g.read(extent, part * PART, 4096).await.unwrap();
                    verify_part_header(seq, part, &bytes);
                }
            }
            madsim::time::sleep(Duration::from_millis(300)).await;
            g.close();
        })
        .await
        .unwrap();

    let tight_p2 =
        scrape_prom_u64(&tight_nodes[1], "cladefsd_base_hydration_promotions_total{stage=\"2\"}");
    let tight_cap = scrape_prom_u64(
        &tight_nodes[1],
        "cladefsd_base_hydration_stopped_total{reason=\"capacity\"}",
    );
    let tight_cache = daemon_on(tight_nodes[1].id()).unwrap().part_cache().unwrap();
    eprintln!(
        "[cold_base/adaptive_hydrator_capacity_guardrail] p2={tight_p2}, stopped_capacity={tight_cap}, \
         cache_bytes={} MiB / capacity={} MiB",
        tight_cache.bytes() >> 20,
        tight_cache.capacity() >> 20,
    );
    assert_eq!(
        tight_p2, 0,
        "32 MiB PartCache must refuse Stage 2 hydration of 96 MiB base (got p2={tight_p2})"
    );
    assert!(
        tight_cap >= 1,
        "expected capacity guardrail stop counter >= 1 on 32 MiB PartCache (got {tight_cap})"
    );
    assert!(
        tight_cache.bytes() <= tight_cache.capacity(),
        "PartCache must never exceed its configured capacity"
    );
}

/// The last untouched extent must remain fetchable on another host even
/// after the owner and its versions disappear for longer than a pin lease.
#[madsim::test]
async fn named_reader_survives_remote_drop_and_collection() {
    use cladefs::cladefsd::control::proto::{DeleteCellRequest, DropVersionsRequest};
    let (bucket, wan) = wan_world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept { more_shards: 1, ..Kept::part_cache() });
    let mgr = manager();
    wait_cluster_ready(&nodes).await;
    let base = create_multi_segment_base(&nodes[0], &mgr, 2, 1).await;
    let cell = CellId { tenant: 0, id: base.parent };
    let version = base.version;
    let (ready, opened) = futures::channel::oneshot::channel();
    let (resume, collected) = futures::channel::oneshot::channel();
    let reading = nodes[1].spawn(async move {
        let host = current_daemon().unwrap();
        let open = || host.open_version_reader(cell, version);
        let (a, b) = futures::join!(open(), open());
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(Arc::ptr_eq(&a, &b));
        drop(a);
        let vm = guest().await;
        assert_eq!(vm.open_disk_version(cell, version).await, Ok(cell.id));
        let extent = ExtentId { cell: cell.id, sequence: 2 };
        assert_eq!(vm.write(extent, PART, &[1; 4096]).await, Err(cladefs::Errno::EROFS));
        ready.send(()).unwrap();
        collected.await.unwrap();
        let mut data = vec![0; 4096];
        b.read_uncached(extent, PART, &mut data).await.unwrap();
        verify_part_header(2, 1, &data);
        drop(b);
        assert_eq!(vm.read(extent, PART, 4096).await.unwrap(), data);
        let late = guest().await;
        assert_eq!(late.open_disk_version(cell, version).await, Err(cladefs::Errno::ENOENT));
        late.close();
        vm.close();
        assert!(matches!(open().await, Err(cladefs::Errno::ENOENT)));
    });
    opened.await.unwrap();
    mgr.spawn(async move {
        let mut client = connect(1).await;
        client
            .drop_versions(DropVersionsRequest {
                tenant: 0,
                cell: cell.id,
                versions: vec![version, base.version2],
            })
            .await
            .unwrap();
        client.delete_cell(DeleteCellRequest { tenant: 0, cell: cell.id }).await.unwrap();
    })
    .await
    .unwrap();
    *wan.blocked.lock().unwrap() = Some(nodes[1].id());
    resume.send(()).unwrap();
    madsim::time::sleep(Duration::from_secs(11 * 60)).await;
    assert!(wan.stalled.load(Ordering::Relaxed) >= 600);
    bucket_cell::collector::collect_cell(&*bucket, cell, 77).await.unwrap();
    assert_eq!(bucket_cell::lifecycle::referenced_at(&*bucket, cell).await.unwrap().len(), 1);
    wan.reset_metrics();
    *wan.blocked.lock().unwrap() = None;
    reading.await.unwrap();
    assert!(wan.get_bytes.load(Ordering::Relaxed) >= 4096);
    for _ in 0..100 {
        if bucket_cell::lifecycle::referenced_at(&*bucket, cell).await.unwrap().is_empty() {
            break;
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(bucket_cell::lifecycle::referenced_at(&*bucket, cell).await.unwrap().is_empty());
    bucket_cell::collector::collect_cell(&*bucket, cell, 78).await.unwrap();
}

/// Boot degraded on disk 1, lose a live reader there, then recover with
/// disk 0 healthy again. No further open should be needed to retire it.
#[madsim::test]
async fn named_reader_recovers_after_disk_order_changes() {
    let (bucket, _) = wan_world();
    let (nodes, roots) =
        hosts_keeping(2, &bucket, Kept { extra_rw_disks: 1, ..Kept::part_cache() });
    let mgr = manager();
    wait_cluster_ready(&nodes).await;
    let base = create_multi_segment_base(&nodes[0], &mgr, 2, 1).await;
    let cell = CellId { tenant: 0, id: base.parent };
    let host = nodes[1].id();
    let first = roots[1].join("disk0");
    host_fs::faults::kill_disk(host, &first);
    crate::restart_host(host).await;
    wait_cluster_ready(&nodes).await;
    let (ready, opened) = futures::channel::oneshot::channel();
    let node = madsim::runtime::Handle::current().get_node(host).unwrap();
    let reading = node.spawn(async move {
        let reader =
            current_daemon().unwrap().open_version_reader(cell, base.version).await.unwrap();
        ready.send(()).unwrap();
        std::future::pending::<()>().await;
        drop(reader);
    });
    opened.await.unwrap();
    let members = bucket.ephemeral_buckets().await.unwrap();
    let inventory = || bucket_cell::lifecycle::ephemeral_hosts(&*bucket, &members);
    let (old, _) =
        inventory().await.unwrap().into_iter().find(|(_, info)| info.references == 1).unwrap();
    host_fs::faults::revive_disk(host, &first);
    crate::restart_host(host).await;
    drop(reading);
    wait_cluster_ready(&nodes).await;
    for _ in 0..100 {
        if inventory()
            .await
            .unwrap()
            .get(&old)
            .is_some_and(|h| h.decommissioned && h.references == 0)
        {
            assert!(
                bucket_cell::lifecycle::referenced_at(&*bucket, cell).await.unwrap().is_empty()
            );
            return;
        }
        madsim::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("old reader on the second disk survived restart: {:?}", inventory().await.unwrap());
}
