// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 15644 (parent board 15555): real-KVM XFS `-o dax=always` cold-fork benchmark over
//! `/dev/vext0` (`F_DISK`) under simulated WAN bucket latency (`CLADEFS_BUCKET_LATENCY_MS`,
//! default 40 ms).
//!
//! Seeds a multi-segment (>= 8 segments) XFS DAX disk base on a warm daemon, drains all uploads
//! to a local `file://` bucket, and then benchmarks five directly comparable regimes on fresh
//! forks of that uploaded version (4 vCPUs, 1024 MiB RAM) while scraping live Prometheus `/metrics`
//! after every phase:
//!
//! 1. `cold-seq-1t`: cold daemon (empty `PartCache`, empty `ExtentCache`, WAN latency), 1-thread
//!    sequential read of every file in the base.
//! 2. `cold-scat-1t`: fresh cold daemon, 1-thread shuffled 64 KiB scattered reads across all files.
//! 3. `cold-scat-4t`: fresh cold daemon, 4-thread (1 per vCPU) parallel execution of the exact
//!    same shuffled scattered reads (isolates real multi-vCPU UFFD concurrency vs single-vCPU stall).
//! 4. `partcache-scat-4t` & `partcache-seq-1t`: fresh daemons reusing Phase 1's populated NVMe
//!    `PartCache` with empty `ExtentCache` RAM (isolates local NVMe + decrypt + zstd unpack ceiling
//!    and the exact upside of `warm_base` / peer-cache pre-warming).
//! 5. `ram-scat-4t` & `ram-seq-1t`: subsequent forks on the already-warm daemon (hot `ExtentCache`
//!    RAM ceiling).

use macros::{guest, host};

pub struct TestDaxDiskColdFork;

const ROLE_ENV: &str = "CLADEFS_COLD_FORK_ROLE";
const FILES_ENV: &str = "CLADEFS_COLD_FORK_FILES";
const SCATTER_READS_ENV: &str = "CLADEFS_COLD_FORK_SCATTER_READS";

/// Default file count in the seeded XFS base (`96 × 4 MiB = 384 MiB` uncompressed; ~260 MiB
/// compressed across ~9–12 distinct 32 MiB bucket segments).
const DEFAULT_FILES: usize = 96;
const FILE_BYTES: usize = 4 << 20;
#[cfg(feature = "guest")]
const CHUNK_BYTES: usize = 64 << 10;
#[cfg(feature = "guest")]
const PAGE_BYTES: usize = 4096;
const DEFAULT_SCATTER_READS: usize = 512;

fn configured_files() -> usize {
    std::env::var(FILES_ENV)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 8)
        .unwrap_or(DEFAULT_FILES)
}

fn configured_scatter_reads() -> usize {
    std::env::var(SCATTER_READS_ENV)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 16)
        .unwrap_or(DEFAULT_SCATTER_READS)
}

#[cfg(feature = "guest")]
#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Deterministic page header tag (`u64`) for `(file_idx, page_idx)` verified on every read.
#[cfg(feature = "guest")]
#[inline]
fn page_tag(file_idx: usize, page_idx: usize) -> u64 {
    splitmix64(((file_idx as u64) << 32) ^ (page_idx as u64) ^ 0xC01D_BA5E_0001_u64)
}

/// Fills a 4 KiB page with ~70% incompressible pseudo-random bytes and ~30% structured repeating
/// words so zstd achieves realistic ~1.4× compression (preventing segments from collapsing while
/// keeping generation fast).
#[cfg(feature = "guest")]
fn fill_page(buf: &mut [u8], file_idx: usize, page_idx: usize) {
    debug_assert_eq!(buf.len(), PAGE_BYTES);
    let tag = page_tag(file_idx, page_idx);
    let mut state = tag;
    // First 358 words (2,864 bytes ≈ 70%): pseudo-random.
    for i in 0..358usize {
        let word = if i == 0 {
            tag
        } else {
            state = splitmix64(state);
            state
        };
        let off = i * 8;
        buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
    }
    // Remaining 154 words (~30%): compressible structured words derived from tag.
    let repeat_word = tag ^ 0x55AA_33CC_0F0F_F0F0;
    for i in 358..511usize {
        let off = i * 8;
        buf[off..off + 8].copy_from_slice(&repeat_word.to_le_bytes());
    }
    // Trailer word at end of page for quick integrity check.
    buf[PAGE_BYTES - 8..PAGE_BYTES].copy_from_slice(&(!tag).to_le_bytes());
}

#[cfg(feature = "guest")]
fn verify_chunk(buf: &[u8], file_idx: usize, start_offset: usize) -> u64 {
    debug_assert_eq!(buf.len() % PAGE_BYTES, 0);
    debug_assert_eq!(start_offset % PAGE_BYTES, 0);
    let start_page = start_offset / PAGE_BYTES;
    let pages = buf.len() / PAGE_BYTES;
    let mut acc = 0u64;
    for p in 0..pages {
        let page = &buf[p * PAGE_BYTES..(p + 1) * PAGE_BYTES];
        let expected = page_tag(file_idx, start_page + p);
        let head = u64::from_le_bytes(page[0..8].try_into().unwrap());
        let tail = u64::from_le_bytes(page[PAGE_BYTES - 8..PAGE_BYTES].try_into().unwrap());
        assert_eq!(
            head,
            expected,
            "corrupt head word in file {file_idx} page {} (offset {:#x})",
            start_page + p,
            start_offset + p * PAGE_BYTES
        );
        assert_eq!(
            tail,
            !expected,
            "corrupt tail word in file {file_idx} page {} (offset {:#x})",
            start_page + p,
            start_offset + p * PAGE_BYTES
        );
        acc ^= head.wrapping_add(tail);
    }
    acc
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, create_disk_cell, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context as _;
    use cladefs::cladefsd::control::proto::{ForkCellRequest, MakeVersionRequest};
    use std::collections::BTreeMap;
    use std::ffi::{CString, OsStr};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::Child;
    use std::time::{Duration, Instant};

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs util-linux
";

    const WINDOW: u64 = 1024 << 20;
    const CAPACITY: u64 = 2048 << 20;
    const VM_CPUS: u8 = 4;
    const VM_RAM_MIB: u32 = 1024;
    const DAEMON_MEMORY: u64 = 2 << 30;
    const DEFAULT_LATENCY_MS: &str = "40";

    const EXPECTED_PHASES: &[&str] = &[
        "cold-seq-1t",
        "cold-scat-1t",
        "cold-scat-4t",
        "partcache-scat-4t",
        "partcache-seq-1t",
        "ram-scat-4t",
        "ram-seq-1t",
    ];

    fn configured_latency_ms() -> String {
        std::env::var("CLADEFS_COLD_FORK_LATENCY_MS")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var("CLADEFS_BUCKET_LATENCY_MS").ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| DEFAULT_LATENCY_MS.to_owned())
    }

    struct RunningDaemon {
        child: Child,
        _sockets: tempfile::TempDir,
        socket: PathBuf,
        metrics: SocketAddr,
    }

    impl RunningDaemon {
        fn spawn(
            test_setup: &TestSetup,
            name: &str,
            bucket_url: &str,
            disk_root: &Path,
            latency_ms: &str,
        ) -> anyhow::Result<Self> {
            let sockets = tempfile::Builder::new().prefix("cladefs-cf").tempdir()?;
            let socket = sockets.path().join("cladefsd.sock");
            let metrics = crate::measure::metrics_address()?;
            let metrics_str = metrics.to_string();
            std::fs::create_dir_all(disk_root)?;
            let part_cache = disk_root.join("part-cache");
            let env = [
                ("CLADEFSD_BUCKET", OsStr::new(bucket_url)),
                ("CLADEFSD_ROOTS", disk_root.as_os_str()),
                // Explicitly enable `<disk_root>/part-cache` so warm-cache phases cannot be
                // silently disabled by an ambient `CLADEFSD_PART_CACHE=""` (review 427 #2668).
                ("CLADEFSD_PART_CACHE", part_cache.as_os_str()),
                ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new(latency_ms)),
                ("CLADEFSD_METRICS", OsStr::new(&metrics_str)),
            ];
            let child =
                crate::common::spawn_daemon(test_setup, &socket, name, &env, Some(DAEMON_MEMORY))?;
            Ok(Self { child, _sockets: sockets, socket, metrics })
        }

        fn stop(mut self) -> anyhow::Result<()> {
            // SAFETY: SIGTERM tells our own spawned cladefsd to drain uploads and exit cleanly.
            unsafe { nix::libc::kill(self.child.id() as nix::libc::pid_t, nix::libc::SIGTERM) };
            let status = self.child.wait()?;
            anyhow::ensure!(status.success(), "daemon exited {status}");
            Ok(())
        }
    }

    fn clear_disk_cells(disk_root: &Path) -> anyhow::Result<()> {
        let cells = disk_root.join("cells");
        if cells.exists() {
            std::fs::remove_dir_all(&cells)?;
        }
        Ok(())
    }

    fn scrape_metrics(addr: SocketAddr) -> anyhow::Result<BTreeMap<String, f64>> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .with_context(|| format!("connecting to metrics at {addr}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp)?;
        let (head, body) =
            resp.split_once("\r\n\r\n").context("malformed metrics HTTP response")?;
        anyhow::ensure!(head.starts_with("HTTP/1.1 200"), "metrics HTTP status: {head}");
        let mut out = BTreeMap::new();
        for line in body.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once(' ')
                && let Ok(val) = v.trim().parse::<f64>()
            {
                out.insert(k.to_owned(), val);
            }
        }
        Ok(out)
    }

    fn delta_f64(before: &BTreeMap<String, f64>, after: &BTreeMap<String, f64>, key: &str) -> f64 {
        after.get(key).copied().unwrap_or(0.0) - before.get(key).copied().unwrap_or(0.0)
    }

    fn delta_u64(before: &BTreeMap<String, f64>, after: &BTreeMap<String, f64>, key: &str) -> u64 {
        delta_f64(before, after, key).max(0.0).round() as u64
    }

    /// Estimates a percentile (e.g. 0.50 or 0.99) in milliseconds from a Prometheus histogram's
    /// `_bucket{...,le="..."}` delta.
    fn histogram_quantile_ms(
        before: &BTreeMap<String, f64>,
        after: &BTreeMap<String, f64>,
        metric_prefix: &str,
        quantile: f64,
    ) -> f64 {
        let mut buckets: Vec<(f64, f64)> = Vec::new();
        for (k, &v) in after {
            if let Some(rest) = k.strip_prefix(metric_prefix)
                && let Some(le_start) = rest.find("le=\"")
            {
                let after_le = &rest[le_start + 4..];
                if let Some(le_end) = after_le.find('"') {
                    let le_str = &after_le[..le_end];
                    let upper = if le_str == "+Inf" {
                        f64::INFINITY
                    } else if let Ok(x) = le_str.parse::<f64>() {
                        x
                    } else {
                        continue;
                    };
                    let d = (v - before.get(k).copied().unwrap_or(0.0)).max(0.0);
                    if let Some(existing) = buckets.iter_mut().find(|(b, _)| {
                        (*b - upper).abs() < 1e-12 || (b.is_infinite() && upper.is_infinite())
                    }) {
                        existing.1 += d;
                    } else {
                        buckets.push((upper, d));
                    }
                }
            }
        }
        buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        let total = buckets.last().map(|(_, c)| *c).unwrap_or(0.0);
        if total <= 0.0 {
            return 0.0;
        }
        let target = total * quantile;
        let mut prev_bound = 0.0;
        let mut prev_count = 0.0;
        for (bound, count) in buckets {
            if count >= target {
                if bound.is_infinite() {
                    return prev_bound * 1000.0;
                }
                let span = (count - prev_count).max(1e-9);
                let frac = ((target - prev_count) / span).clamp(0.0, 1.0);
                return (prev_bound + frac * (bound - prev_bound)) * 1000.0;
            }
            prev_bound = bound;
            prev_count = count;
        }
        0.0
    }

    fn count_bucket_segments(bucket_dir: &Path) -> anyhow::Result<(u64, u64)> {
        let mut segs = 0u64;
        let mut bytes = 0u64;
        let mut stack = vec![bucket_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let meta = entry.metadata()?;
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() {
                    let s = path.to_string_lossy();
                    if s.contains("/segments/") {
                        segs += 1;
                        bytes += meta.len();
                    }
                }
            }
        }
        Ok((segs, bytes))
    }

    fn boot_vm(
        test_setup: &TestSetup,
        root: &Path,
        name: &str,
        role: &str,
        cell: cladefs::CellId,
        cladefsd: &Path,
        files: usize,
        scatter_reads: usize,
    ) -> anyhow::Result<Duration> {
        let mut vm = Vm::new(VM_CPUS, VM_RAM_MIB)?;
        vm.memory_backend(cladefsd);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, CAPACITY, 0, cladefsd);
        vm.disk_window(WINDOW);
        vm.env(&CString::new(format!("{ROLE_ENV}={role}"))?);
        vm.env(&CString::new(format!("{FILES_ENV}={files}"))?);
        vm.env(&CString::new(format!("{SCATTER_READS_ENV}={scatter_reads}"))?);
        vm.root_image(&format!("{name}.rootfs.ext4"));
        let start = Instant::now();
        let fc = vm.spawn_api(root, &test_setup.test_case, name, &Vm::api_socket(name))?;
        let (status, console) = fc.wait()?;
        let elapsed = start.elapsed();
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "VM {name} ({role}) exited {status}");
        Ok(elapsed)
    }

    fn fork_version(
        cladefsd: &Path,
        base: cladefs::CellId,
        version: u64,
        warm: bool,
    ) -> anyhow::Result<cladefs::CellId> {
        let control = crate::common::control(cladefsd)?;
        let resp = control.call(async |client| {
            client
                .fork_cell(ForkCellRequest {
                    tenant: base.tenant,
                    cell: base.id,
                    version,
                    warm: warm.then_some(true),
                    ..Default::default()
                })
                .await
        })?;
        Ok(cladefs::CellId { tenant: resp.tenant, id: resp.cell })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_phase_on_daemon(
        test_setup: &TestSetup,
        root: &Path,
        daemon: &RunningDaemon,
        base: cladefs::CellId,
        version: u64,
        phase: &str,
        role: &str,
        files: usize,
        scatter_reads: usize,
        warm: bool,
    ) -> anyhow::Result<()> {
        let before = scrape_metrics(daemon.metrics)?;
        let fork_start = Instant::now();
        let fork = fork_version(&daemon.socket, base, version, warm)?;
        let fork_ms = fork_start.elapsed().as_secs_f64() * 1e3;
        let vm_elapsed =
            boot_vm(test_setup, root, phase, role, fork, &daemon.socket, files, scatter_reads)?;
        let after = scrape_metrics(daemon.metrics)?;

        let get_tail =
            delta_u64(&before, &after, "cladefsd_fetch_bucket_gets_total{kind=\"tail\"}");
        let get_part =
            delta_u64(&before, &after, "cladefsd_fetch_bucket_gets_total{kind=\"part\"}");
        let get_coal =
            delta_u64(&before, &after, "cladefsd_fetch_bucket_gets_total{kind=\"coalesced\"}");
        let get_whole =
            delta_u64(&before, &after, "cladefsd_fetch_bucket_gets_total{kind=\"whole\"}");
        let gets_total = get_tail + get_part + get_coal + get_whole;

        let bytes_mib =
            (delta_f64(&before, &after, "cladefsd_fetch_bucket_get_bytes_total{kind=\"tail\"}")
                + delta_f64(
                    &before,
                    &after,
                    "cladefsd_fetch_bucket_get_bytes_total{kind=\"part\"}",
                )
                + delta_f64(
                    &before,
                    &after,
                    "cladefsd_fetch_bucket_get_bytes_total{kind=\"coalesced\"}",
                )
                + delta_f64(
                    &before,
                    &after,
                    "cladefsd_fetch_bucket_get_bytes_total{kind=\"whole\"}",
                ))
                / (1024.0 * 1024.0);

        let dem_bucket = delta_u64(
            &before,
            &after,
            "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"demand\"}",
        );
        let dem_cache = delta_u64(
            &before,
            &after,
            "cladefsd_part_fetches_by_priority_total{source=\"part_cache\",priority=\"demand\"}",
        );
        let dem_mem = delta_u64(
            &before,
            &after,
            "cladefsd_part_fetches_by_priority_total{source=\"memory\",priority=\"demand\"}",
        );
        let ahead_bucket = delta_u64(
            &before,
            &after,
            "cladefsd_part_fetches_by_priority_total{source=\"bucket\",priority=\"ahead\"}",
        );

        let p1 =
            delta_u64(&before, &after, "cladefsd_base_hydration_promotions_total{stage=\"1\"}");
        let p2 =
            delta_u64(&before, &after, "cladefsd_base_hydration_promotions_total{stage=\"2\"}");
        let hyd_whole =
            delta_u64(&before, &after, "cladefsd_base_hydration_parts_total{mode=\"whole\"}");
        let hyd_coal =
            delta_u64(&before, &after, "cladefsd_base_hydration_parts_total{mode=\"coalesced\"}");

        let uffd_ok_count = delta_u64(&before, &after, "cladefsd_uffd_fault_queue_seconds_count");
        let uffd_ok_sum_ms =
            delta_f64(&before, &after, "cladefsd_uffd_fault_queue_seconds_sum") * 1e3;
        let uffd_mean_ms =
            if uffd_ok_count > 0 { uffd_ok_sum_ms / uffd_ok_count as f64 } else { 0.0 };
        let uffd_p50_ms = histogram_quantile_ms(
            &before,
            &after,
            "cladefsd_uffd_fault_queue_seconds_bucket{",
            0.50,
        );
        let uffd_p99_ms = histogram_quantile_ms(
            &before,
            &after,
            "cladefsd_uffd_fault_queue_seconds_bucket{",
            0.99,
        );

        let la_extents = delta_u64(&before, &after, "cladefsd_disk_lookahead_extents_total");
        let la_supp = delta_u64(&before, &after, "cladefsd_disk_lookahead_suppressed_total");
        let page_ins = delta_u64(&before, &after, "cladefsd_page_ins_total");
        let unpacks = delta_u64(&before, &after, "cladefsd_part_unpacks_total");
        let pm_evict =
            delta_u64(&before, &after, "cladefsd_part_memory_evictions_total{kind=\"unpacked\"}");
        let demand_wait_events = delta_u64(
            &before,
            &after,
            "cladefsd_fetch_budget_wait_events_total{priority=\"demand\"}",
        );

        eprintln!(
            "cold-fork-host phase={phase} fork_ms={fork_ms:.1} vm_ms={:.1} \
             wan_gets={gets_total} (tail={get_tail} part={get_part} coal={get_coal} whole={get_whole} mib={bytes_mib:.1}) \
             demand_src=(bucket={dem_bucket} cache={dem_cache} mem={dem_mem}) ahead_bucket={ahead_bucket} \
             hydrator=(p1={p1} p2={p2} whole_parts={hyd_whole} coal_parts={hyd_coal}) \
             uffd_cold=(n={uffd_ok_count} mean_ms={uffd_mean_ms:.2} p50_ms={uffd_p50_ms:.2} p99_ms={uffd_p99_ms:.2}) \
             lookahead=(extents={la_extents} supp={la_supp}) \
             daemon=(page_ins={page_ins} unpacks={unpacks} pm_evict={pm_evict} dem_waits={demand_wait_events})",
            vm_elapsed.as_secs_f64() * 1e3,
        );
        println!("OK {phase}");
        Ok(())
    }

    impl Test for TestDaxDiskColdFork {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn linux_only(&self) -> Option<&'static str> {
            Some("measures Linux KVM UFFD + XFS DAX cold-fork latency")
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            420
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let dir = &test_setup.tmp_dir;
            let files = configured_files();
            let scatter_reads = configured_scatter_reads();
            let latency_ms = configured_latency_ms();

            let bucket_dir = dir.join("cold-fork-bucket");
            std::fs::create_dir_all(&bucket_dir)?;
            let bucket_url = format!("file://{}/", bucket_dir.display());

            // --- Step 0: Seed multi-segment XFS -o dax base with 0 ms bucket latency ---
            let seed_disk = dir.join("disk-seed");
            let seed_daemon =
                RunningDaemon::spawn(&test_setup, "seed-daemon", &bucket_url, &seed_disk, "0")?;
            let base = create_disk_cell(&seed_daemon.socket, CAPACITY)?;
            let seed_elapsed = boot_vm(
                &test_setup,
                &root,
                "seed",
                "seed",
                base,
                &seed_daemon.socket,
                files,
                scatter_reads,
            )?;
            let version = crate::common::control(&seed_daemon.socket)?
                .call(async |client| {
                    client
                        .make_version(MakeVersionRequest {
                            keep_last: 0,
                            tenant: base.tenant,
                            cell: base.id,
                        })
                        .await
                })?
                .version;
            anyhow::ensure!(version != 0, "expected non-zero version after seed");
            // Drain all uploads and stop the seed daemon cleanly so no local state is shared.
            seed_daemon.stop()?;

            let (base_segments, base_seg_bytes) = count_bucket_segments(&bucket_dir)?;
            eprintln!(
                "cold-fork-base files={files} file_mib={} total_mib={} seed_ms={:.1} \
                 bucket_segments={base_segments} bucket_compressed_mib={:.1} latency_ms={latency_ms}",
                FILE_BYTES >> 20,
                (files * FILE_BYTES) >> 20,
                seed_elapsed.as_secs_f64() * 1e3,
                base_seg_bytes as f64 / (1024.0 * 1024.0),
            );
            anyhow::ensure!(
                base_segments >= 8,
                "expected >= 8 uploaded bucket segments for multi-segment cold benchmark, got {base_segments}"
            );

            // --- Phase 1: Cold 1-thread sequential scan (populates `<seq_disk>/part-cache` for Phase 4) ---
            let seq_disk = dir.join("disk-cold-seq");
            let d1 = RunningDaemon::spawn(
                &test_setup,
                "cold-seq-daemon",
                &bucket_url,
                &seq_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d1,
                base,
                version,
                "cold-seq-1t",
                "seq-1t",
                files,
                scatter_reads,
                false,
            )?;
            d1.stop()?;

            // --- Phase 2: Fresh cold daemon, 1-thread scattered reads ---
            let scat1_disk = dir.join("disk-cold-scat-1t");
            let d2 = RunningDaemon::spawn(
                &test_setup,
                "cold-scat-1t-daemon",
                &bucket_url,
                &scat1_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d2,
                base,
                version,
                "cold-scat-1t",
                "scat-1t",
                files,
                scatter_reads,
                false,
            )?;
            d2.stop()?;

            // --- Phase 3: Fresh cold daemon, 4-thread (4-vCPU) scattered reads ---
            let scat4_disk = dir.join("disk-cold-scat-4t");
            let d3 = RunningDaemon::spawn(
                &test_setup,
                "cold-scat-4t-daemon",
                &bucket_url,
                &scat4_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d3,
                base,
                version,
                "cold-scat-4t",
                "scat-4t",
                files,
                scatter_reads,
                false,
            )?;
            d3.stop()?;

            // --- Phase 3b: Fresh cold daemon, 4-thread scattered with ForkCell(warm=true) (board 15656) ---
            let warmed_scat4_disk = dir.join("disk-cold-warmed-scat-4t");
            let d3b = RunningDaemon::spawn(
                &test_setup,
                "cold-warmed-scat-4t-daemon",
                &bucket_url,
                &warmed_scat4_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d3b,
                base,
                version,
                "cold-warmed-scat-4t",
                "scat-4t",
                files,
                scatter_reads,
                true,
            )?;
            d3b.stop()?;

            // --- Phase 4a: Warm NVMe PartCache (from Phase 1), cold ExtentCache RAM, scattered 4t ---
            // Keep `<seq_disk>/part-cache` populated by Phase 1 while clearing Phase 1's local cells.
            clear_disk_cells(&seq_disk)?;
            let d4a = RunningDaemon::spawn(
                &test_setup,
                "partcache-scat-4t-daemon",
                &bucket_url,
                &seq_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d4a,
                base,
                version,
                "partcache-scat-4t",
                "scat-4t",
                files,
                scatter_reads,
                false,
            )?;
            d4a.stop()?;

            // --- Phase 4b: Warm NVMe PartCache, cold ExtentCache RAM, sequential 1t ---
            clear_disk_cells(&seq_disk)?;
            let d4b = RunningDaemon::spawn(
                &test_setup,
                "partcache-seq-1t-daemon",
                &bucket_url,
                &seq_disk,
                &latency_ms,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d4b,
                base,
                version,
                "partcache-seq-1t",
                "seq-1t",
                files,
                scatter_reads,
                false,
            )?;

            // --- Phase 5: Hot ExtentCache RAM (reusing running d4b daemon) ---
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d4b,
                base,
                version,
                "ram-scat-4t",
                "scat-4t",
                files,
                scatter_reads,
                false,
            )?;
            run_phase_on_daemon(
                &test_setup,
                &root,
                &d4b,
                base,
                version,
                "ram-seq-1t",
                "seq-1t",
                files,
                scatter_reads,
                false,
            )?;
            d4b.stop()?;

            Ok(())
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            for phase in EXPECTED_PHASES {
                let marker = format!("OK {phase}");
                if !output.lines().any(|line| line.trim() == marker) {
                    return TestOutcome::Fail(format!("missing {marker:?} in stdout:\n{output}"));
                }
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::is_dax;
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::FileExt as _;
    use std::sync::Arc;
    use std::time::Instant;

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_xfs_dax() {
        fs::create_dir_all(MNT).unwrap();
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                c"xfs".as_ptr(),
                0,
                c"dax=always".as_ptr().cast(),
            )
        };
        assert_eq!(ret, 0, "mount xfs -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn file_path(idx: usize) -> String {
        format!("{MNT}/f-{idx:04}.bin")
    }

    fn percentile_ms(sorted_us: &[u64], q: f64) -> f64 {
        if sorted_us.is_empty() {
            return 0.0;
        }
        let idx = (((sorted_us.len() - 1) as f64) * q).round() as usize;
        sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
    }

    /// Generates `count` deterministic shuffled `(file_idx, chunk_offset)` reads spanning all files.
    fn scatter_plan(files: usize, count: usize) -> Vec<(usize, usize)> {
        let chunks_per_file = FILE_BYTES / CHUNK_BYTES;
        let mut plan: Vec<(usize, usize)> = Vec::with_capacity(count);
        let mut rng = 0x5CA7_7E12_C01D_BA5Eu64;
        for i in 0..count {
            let file_idx = i % files;
            rng = splitmix64(rng);
            let chunk_idx = (rng as usize) % chunks_per_file;
            plan.push((file_idx, chunk_idx * CHUNK_BYTES));
        }
        // Fisher-Yates shuffle with deterministic splitmix64 PRNG.
        for i in (1..plan.len()).rev() {
            rng = splitmix64(rng);
            let j = (rng as usize) % (i + 1);
            plan.swap(i, j);
        }
        plan
    }

    impl Test for TestDaxDiskColdFork {
        fn in_guest(self: Box<Self>) {
            // Wait for virtio_extent to probe `/dev/vext0` after boot.
            let deadline = Instant::now() + std::time::Duration::from_secs(30);
            while !std::path::Path::new("/sys/block/vext0").exists() {
                assert!(Instant::now() < deadline, "no /sys/block/vext0 30 s after boot");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let role = std::env::var(ROLE_ENV).expect("CLADEFS_COLD_FORK_ROLE");
            let files = configured_files();
            let scatter_reads = configured_scatter_reads();

            match role.as_str() {
                "seed" => {
                    run("mkfs.xfs", &["-f", "-q", DEVICE]);
                    mount_xfs_dax();
                    let mut buf = vec![0u8; CHUNK_BYTES];
                    let pages_per_chunk = CHUNK_BYTES / PAGE_BYTES;
                    let chunks_per_file = FILE_BYTES / CHUNK_BYTES;
                    for file_idx in 0..files {
                        let path = file_path(file_idx);
                        let mut f = fs::File::create(&path).unwrap();
                        for chunk in 0..chunks_per_file {
                            for p in 0..pages_per_chunk {
                                let page_idx = chunk * pages_per_chunk + p;
                                fill_page(
                                    &mut buf[p * PAGE_BYTES..(p + 1) * PAGE_BYTES],
                                    file_idx,
                                    page_idx,
                                );
                            }
                            f.write_all(&buf).unwrap();
                        }
                        f.sync_all().unwrap();
                    }
                    assert!(is_dax(&file_path(0)), "seeded XFS file must be DAX");
                    fs::File::open(MNT).unwrap().sync_all().unwrap();
                    umount();
                    println!("OK seed");
                }
                "seq-1t" => {
                    let mount_start = Instant::now();
                    mount_xfs_dax();
                    let mount_ms = mount_start.elapsed().as_secs_f64() * 1e3;
                    assert!(is_dax(&file_path(0)), "forked XFS file must be DAX");

                    let mut buf = vec![0u8; CHUNK_BYTES];
                    let mut file_us = Vec::with_capacity(files);
                    let mut total_bytes = 0usize;
                    let mut checksum = 0u64;
                    let scan_start = Instant::now();
                    for file_idx in 0..files {
                        let f_start = Instant::now();
                        let f = fs::File::open(file_path(file_idx)).unwrap();
                        let mut off = 0usize;
                        while off < FILE_BYTES {
                            f.read_exact_at(&mut buf, off as u64).unwrap();
                            checksum ^= verify_chunk(&buf, file_idx, off);
                            off += CHUNK_BYTES;
                            total_bytes += CHUNK_BYTES;
                        }
                        file_us.push(f_start.elapsed().as_micros() as u64);
                    }
                    let scan_s = scan_start.elapsed().as_secs_f64();
                    file_us.sort_unstable();
                    let mib = total_bytes as f64 / (1024.0 * 1024.0);
                    let mib_s = mib / scan_s.max(1e-9);
                    // Second pass inside the same VM (already mapped in Firecracker + KVM EPT) to
                    // separate first-touch mapping/fault cost from pure in-VM DAX read + verify.
                    let pass2_start = Instant::now();
                    for file_idx in 0..files {
                        let f = fs::File::open(file_path(file_idx)).unwrap();
                        let mut off = 0usize;
                        while off < FILE_BYTES {
                            f.read_exact_at(&mut buf, off as u64).unwrap();
                            checksum ^= verify_chunk(&buf, file_idx, off);
                            off += CHUNK_BYTES;
                        }
                    }
                    let pass2_s = pass2_start.elapsed().as_secs_f64();
                    let pass2_mib_s = mib / pass2_s.max(1e-9);
                    eprintln!(
                        "cold-fork-guest role=seq-1t mount_ms={mount_ms:.1} scan_ms={:.1} \
                         mib={mib:.1} mib_s={mib_s:.1} file_p50_ms={:.2} file_p99_ms={:.2} \
                         pass2_ms={:.1} pass2_mib_s={pass2_mib_s:.1} checksum={checksum:#x}",
                        scan_s * 1e3,
                        percentile_ms(&file_us, 0.50),
                        percentile_ms(&file_us, 0.99),
                        pass2_s * 1e3,
                    );
                    umount();
                }
                "scat-1t" | "scat-4t" => {
                    let threads: usize = if role == "scat-4t" { 4 } else { 1 };
                    let mount_start = Instant::now();
                    mount_xfs_dax();
                    let mount_ms = mount_start.elapsed().as_secs_f64() * 1e3;
                    assert!(is_dax(&file_path(0)), "forked XFS file must be DAX");

                    // Pre-open file descriptors so measured scatter time reflects read/fault
                    // latency rather than repeated path lookups.
                    let open_start = Instant::now();
                    let fds: Arc<Vec<fs::File>> = Arc::new(
                        (0..files).map(|i| fs::File::open(file_path(i)).unwrap()).collect(),
                    );
                    let open_ms = open_start.elapsed().as_secs_f64() * 1e3;
                    let plan = Arc::new(scatter_plan(files, scatter_reads));

                    let scan_start = Instant::now();
                    let mut handles = Vec::with_capacity(threads);
                    for tid in 0..threads {
                        let fds = Arc::clone(&fds);
                        let plan = Arc::clone(&plan);
                        handles.push(std::thread::spawn(move || {
                            let mut buf = vec![0u8; CHUNK_BYTES];
                            let mut lats_us = Vec::with_capacity(plan.len() / threads + 1);
                            let mut acc = 0u64;
                            for &(file_idx, off) in plan.iter().skip(tid).step_by(threads) {
                                let t0 = Instant::now();
                                fds[file_idx].read_exact_at(&mut buf, off as u64).unwrap();
                                let dt = t0.elapsed().as_micros() as u64;
                                acc ^= verify_chunk(&buf, file_idx, off);
                                lats_us.push(dt);
                            }
                            (lats_us, acc)
                        }));
                    }
                    let mut all_us = Vec::with_capacity(scatter_reads);
                    let mut checksum = 0u64;
                    for h in handles {
                        let (mut lats, acc) = h.join().unwrap();
                        all_us.append(&mut lats);
                        checksum ^= acc;
                    }
                    let scan_s = scan_start.elapsed().as_secs_f64();
                    all_us.sort_unstable();
                    let mib = (scatter_reads * CHUNK_BYTES) as f64 / (1024.0 * 1024.0);
                    let ops_s = scatter_reads as f64 / scan_s.max(1e-9);
                    let mib_s = mib / scan_s.max(1e-9);
                    // Second pass inside the same VM (already mapped in Firecracker + KVM EPT).
                    let pass2_start = Instant::now();
                    let mut p2_handles = Vec::with_capacity(threads);
                    for tid in 0..threads {
                        let fds = Arc::clone(&fds);
                        let plan = Arc::clone(&plan);
                        p2_handles.push(std::thread::spawn(move || {
                            let mut buf = vec![0u8; CHUNK_BYTES];
                            let mut acc = 0u64;
                            for &(file_idx, off) in plan.iter().skip(tid).step_by(threads) {
                                fds[file_idx].read_exact_at(&mut buf, off as u64).unwrap();
                                acc ^= verify_chunk(&buf, file_idx, off);
                            }
                            acc
                        }));
                    }
                    for h in p2_handles {
                        checksum ^= h.join().unwrap();
                    }
                    let pass2_s = pass2_start.elapsed().as_secs_f64();
                    let pass2_mib_s = mib / pass2_s.max(1e-9);
                    eprintln!(
                        "cold-fork-guest role={role} threads={threads} mount_ms={mount_ms:.1} \
                         open_ms={open_ms:.1} scan_ms={:.1} reads={scatter_reads} mib={mib:.1} \
                         ops_s={ops_s:.1} mib_s={mib_s:.1} p50_ms={:.2} p95_ms={:.2} p99_ms={:.2} \
                         max_ms={:.2} pass2_ms={:.1} pass2_mib_s={pass2_mib_s:.1} checksum={checksum:#x}",
                        scan_s * 1e3,
                        percentile_ms(&all_us, 0.50),
                        percentile_ms(&all_us, 0.95),
                        percentile_ms(&all_us, 0.99),
                        percentile_ms(&all_us, 1.00),
                        pass2_s * 1e3,
                    );
                    drop(fds);
                    umount();
                }
                other => panic!("unknown role {other:?}"),
            }
        }
    }
}
